//! `status-updater` Lambda handler (R-DSP-04, R-DSP-05, R-DSP-08).
//!
//! Receives S3 `ObjectCreated` notifications for `outputs/*/_status.json`. Each record goes to
//! `StatusUpdater::handle`, which validates the key, task state, size and marker schema, then
//! starts the finalizer asynchronously. This handler never changes task state: the finalizer owns
//! the terminal transition. A rejected marker is logged with its fixed reason and skipped (a retry
//! cannot change the outcome); a dependency failure fails the invocation after every record has
//! been tried.
use std::sync::Arc;

use hermit_finalization::status_updater::{
    FinalizerTrigger, ObjectCreatedEvent, ObjectReader, StatusUpdater, UpdaterError,
};
use hermit_handlers::finalization_support::{now_ms, HandlerError};
use hermit_lambda_common::clients::Bridge;
use hermit_lambda_common::config::{need, ENV_FINALIZER_FUNCTION};
use hermit_lambda_common::dynamo::DynamoTaskTable;
use hermit_lambda_common::invoke::LambdaFinalizerTrigger;
use hermit_lambda_common::s3::S3ObjectReader;
use hermit_lambda_common::LambdaEvent;
use hermit_store::{TaskStore, TaskTable};
use serde::Deserialize;

type Updater = StatusUpdater<DynamoTaskTable, S3ObjectReader, LambdaFinalizerTrigger>;

#[derive(Clone)]
struct State {
    updater: Option<Arc<Updater>>,
    bucket: String,
}

#[derive(Debug, Deserialize)]
struct S3Notification {
    #[serde(rename = "Records", default)]
    records: Vec<S3Record>,
}

#[derive(Debug, Deserialize)]
struct S3Record {
    s3: S3Entity,
}

#[derive(Debug, Deserialize)]
struct S3Entity {
    bucket: S3Bucket,
    object: S3Object,
}

#[derive(Debug, Deserialize)]
struct S3Bucket {
    name: String,
}

#[derive(Debug, Deserialize)]
struct S3Object {
    key: String,
    #[serde(default)]
    size: u64,
}

/// Decodes the URL encoding S3 applies to notification keys (`+` is a space). Returns `None` for
/// malformed escapes or non-UTF-8 output.
fn decode_key(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(hex, 16).ok()?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Processes every record; returns the first dependency error after trying all of them.
fn process<T: TaskTable, R: ObjectReader, F: FinalizerTrigger>(
    updater: &StatusUpdater<T, R, F>,
    bucket: &str,
    n: &S3Notification,
) -> Result<(), HandlerError> {
    let mut failed = false;
    for rec in &n.records {
        if rec.s3.bucket.name != bucket {
            tracing::warn!(event = "marker_rejected", reason = "unexpected bucket");
            continue;
        }
        let Some(key) = decode_key(&rec.s3.object.key) else {
            tracing::warn!(event = "marker_rejected", reason = "undecodable key");
            continue;
        };
        let ev = ObjectCreatedEvent {
            key,
            size: rec.s3.object.size,
        };
        match updater.handle(&ev, now_ms()) {
            Ok(a) => tracing::info!(event = "marker_accepted", task_id = %a.task_id),
            Err(UpdaterError::Rejected(r)) => {
                tracing::warn!(event = "marker_rejected", reason = %r);
            }
            Err(e) => {
                // Store, read and trigger errors carry service error codes only.
                tracing::error!(event = "marker_failed", error = %e);
                failed = true;
            }
        }
    }
    if failed {
        Err(HandlerError::Dependency)
    } else {
        Ok(())
    }
}

async fn handle(
    state: State,
    ev: LambdaEvent<serde_json::Value>,
) -> Result<serde_json::Value, HandlerError> {
    let Some(updater) = state.updater else {
        tracing::error!(event = "misconfigured");
        return Err(HandlerError::Config);
    };
    let n: S3Notification =
        serde_json::from_value(ev.payload).map_err(|_| HandlerError::InvalidRequest)?;
    let bucket = state.bucket;
    Bridge::blocking(move || process(&updater, &bucket, &n))
        .await
        .map_err(|_| HandlerError::Internal)??;
    Ok(serde_json::json!({}))
}

#[tokio::main]
async fn main() -> Result<(), hermit_lambda_common::Error> {
    hermit_lambda_common::run(
        "status-updater",
        |cfg, c| {
            let table = DynamoTaskTable::new(c.dynamodb.clone(), &cfg.task_table, c.bridge.clone());
            let updater = TaskStore::with_retention(table, cfg.retention)
                .ok()
                .zip(need(&cfg.finalizer_function, ENV_FINALIZER_FUNCTION).ok())
                .map(|(store, function)| {
                    Arc::new(StatusUpdater::new(
                        store,
                        S3ObjectReader::new(c.s3.clone(), &cfg.output_bucket, c.bridge.clone()),
                        LambdaFinalizerTrigger::new(c.lambda.clone(), c.bridge.clone(), function),
                    ))
                });
            State {
                updater,
                bucket: cfg.output_bucket,
            }
        },
        handle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_url_decoded() {
        assert_eq!(
            decode_key("outputs/a/b/_status.json").unwrap(),
            "outputs/a/b/_status.json"
        );
        assert_eq!(decode_key("a+b%2Bc%20d").unwrap(), "a b+c d");
        assert!(decode_key("bad%2").is_none());
        assert!(decode_key("bad%zz").is_none());
        assert!(decode_key("%ff").is_none());
    }

    #[test]
    fn notification_parses_records() {
        let v = serde_json::json!({"Records":[{"eventName":"ObjectCreated:Put",
            "s3":{"bucket":{"name":"b"},"object":{"key":"k","size":12}}}]});
        let n: S3Notification = serde_json::from_value(v).unwrap();
        assert_eq!(n.records[0].s3.object.size, 12);
        assert!(serde_json::from_value::<S3Notification>(serde_json::json!("x")).is_err());
    }

    // ---- Handler flow against fake adapters ----

    use std::collections::HashMap;
    use std::sync::Mutex;

    use hermit_core::{Principal, TaskId, TaskState, TaskTypeId};
    use hermit_finalization::status_updater::{MarkerAccepted, ReadError, TriggerError};
    use hermit_store::memory::InMemoryTable;

    const BUCKET: &str = "out-bucket";

    struct Reader(HashMap<String, Vec<u8>>);
    impl ObjectReader for Reader {
        fn read(&self, key: &str, _: u64) -> Result<Vec<u8>, ReadError> {
            self.0.get(key).cloned().ok_or(ReadError::NotFound)
        }
    }

    #[derive(Default)]
    struct Trigger {
        fail: bool,
        accepted: Mutex<Vec<TaskId>>,
    }
    impl FinalizerTrigger for &Trigger {
        fn trigger(&self, a: &MarkerAccepted) -> Result<(), TriggerError> {
            if self.fail {
                return Err(TriggerError("lambda down".into()));
            }
            self.accepted.lock().unwrap().push(a.task_id);
            Ok(())
        }
    }

    fn key(id: &TaskId) -> String {
        format!("outputs/screenshot/{id}/_status.json")
    }

    /// A task in `RUNNING` (or left `PENDING`), plus an updater whose reader serves `body`.
    fn updater<'a>(
        running: bool,
        body: &[u8],
        trigger: &'a Trigger,
    ) -> (StatusUpdater<InMemoryTable, Reader, &'a Trigger>, TaskId) {
        let store = TaskStore::new(InMemoryTable::new());
        let id = TaskId::new();
        let now = now_ms();
        store
            .create(
                id,
                TaskTypeId::parse("screenshot").unwrap(),
                Principal::parse("arn:aws:iam::123456789012:role/c").unwrap(),
                now,
            )
            .unwrap();
        if running {
            store
                .transition(&id, TaskState::Running, now, None)
                .unwrap();
        }
        let reader = Reader(HashMap::from([(key(&id), body.to_vec())]));
        (StatusUpdater::new(store, reader, trigger), id)
    }

    fn notification(bucket: &str, key: &str) -> S3Notification {
        serde_json::from_value(serde_json::json!({"Records":[{
            "s3":{"bucket":{"name":bucket},"object":{"key":key,"size":15}}}]}))
        .unwrap()
    }

    #[test]
    fn an_accepted_marker_triggers_the_finalizer() {
        let t = Trigger::default();
        let (u, id) = updater(true, br#"{"status":"ok"}"#, &t);
        process(&u, BUCKET, &notification(BUCKET, &key(&id))).unwrap();
        assert_eq!(*t.accepted.lock().unwrap(), vec![id]);
    }

    #[test]
    fn url_encoded_keys_are_decoded_before_validation() {
        let t = Trigger::default();
        let (u, id) = updater(true, br#"{"status":"ok"}"#, &t);
        let encoded = key(&id).replace('/', "%2F");
        process(&u, BUCKET, &notification(BUCKET, &encoded)).unwrap();
        assert_eq!(t.accepted.lock().unwrap().len(), 1);
    }

    #[test]
    fn rejected_markers_are_skipped_without_failing_the_invocation() {
        // Task not RUNNING, wrong bucket, undecodable key, and a bad marker body.
        let t = Trigger::default();
        let (u, id) = updater(false, br#"{"status":"ok"}"#, &t);
        assert!(process(&u, BUCKET, &notification(BUCKET, &key(&id))).is_ok());
        assert!(process(&u, BUCKET, &notification("other", &key(&id))).is_ok());
        assert!(process(&u, BUCKET, &notification(BUCKET, "bad%zz")).is_ok());
        let (u, id) = updater(true, b"not json", &t);
        assert!(process(&u, BUCKET, &notification(BUCKET, &key(&id))).is_ok());
        assert!(t.accepted.lock().unwrap().is_empty());
    }

    #[test]
    fn a_trigger_failure_fails_the_invocation_after_all_records_are_tried() {
        let t = Trigger {
            fail: true,
            ..Default::default()
        };
        let (u, id) = updater(true, br#"{"status":"ok"}"#, &t);
        let n: S3Notification = serde_json::from_value(serde_json::json!({"Records":[
            {"s3":{"bucket":{"name":BUCKET},"object":{"key":key(&id),"size":15}}},
            {"s3":{"bucket":{"name":BUCKET},"object":{"key":"bad%zz","size":1}}}]}))
        .unwrap();
        assert_eq!(process(&u, BUCKET, &n), Err(HandlerError::Dependency));
    }
}
