//! `finalizer` Lambda handler (R-DSP-08, R-OUT-02, R-OUT-05, R-OUT-11, R-OUT-12).
//!
//! Invoked asynchronously by the status updater with `{task_id, task_type, marker}`. For a task
//! type whose `output_access` is not `none`, an `ok` marker leads to a bounded copy of the task's
//! outputs to the locked results prefix, and only then to `SUCCEEDED`; a failed or oversized copy
//! ends the task `FAILED`. An `error` marker ends the task `FAILED` without a copy. The task type
//! is read from the task record, not from the payload. If the registry cannot be read the handler
//! fails without touching the task, which stays `RUNNING` for the sweeper to end.
use std::sync::Arc;

use hermit_core::{MarkerStatus, StatusMarker, TaskId};
use hermit_finalization::finalizer::{
    FinalizeError, Finalized, Finalizer, FinalizerConfig, ObjectStore, Outcome,
};
use hermit_handlers::finalization_support::{copy_limits, now_ms, HandlerError, RESULTS_ROOT};
use hermit_lambda_common::clients::Bridge;
use hermit_lambda_common::dynamo::DynamoTaskTable;
use hermit_lambda_common::registry::RuntimeRegistry;
use hermit_lambda_common::s3::S3ObjectStore;
use hermit_lambda_common::LambdaEvent;
use hermit_registry::OutputAccess;
use hermit_store::{TaskStore, TaskTable};
use serde::Deserialize;

type Core = Finalizer<DynamoTaskTable, S3ObjectStore>;

#[derive(Clone)]
struct State {
    /// Present when configuration loaded; `None` fails every event closed.
    finalizer: Option<Arc<Core>>,
    tasks: Option<Arc<TaskStore<DynamoTaskTable>>>,
    ssm: aws_sdk_ssm::Client,
    registry_parameter: String,
}

#[derive(Debug, Deserialize)]
struct Request {
    task_id: String,
    marker: StatusMarker,
}

fn parse_request(v: serde_json::Value) -> Result<(TaskId, Outcome), HandlerError> {
    let req: Request = serde_json::from_value(v).map_err(|_| HandlerError::InvalidRequest)?;
    let id = TaskId::parse(&req.task_id).map_err(|_| HandlerError::InvalidRequest)?;
    if !req.marker.is_consistent() {
        return Err(HandlerError::InvalidRequest);
    }
    let outcome = match req.marker.status {
        MarkerStatus::Ok => Outcome::Ok,
        MarkerStatus::Error => Outcome::Error(req.marker.error_code),
    };
    Ok((id, outcome))
}

/// Whether results must be copied: every `output_access` other than `none`. A task type that is
/// no longer in the registry is copied too, so no result is served without the copy.
fn copies_results(registry: &RuntimeRegistry, task_type: &str) -> bool {
    registry
        .get(task_type)
        .is_none_or(|c| c.output_access != OutputAccess::None)
}

fn run_finalize<T: TaskTable, S: ObjectStore>(
    finalizer: &Finalizer<T, S>,
    tasks: &TaskStore<impl TaskTable>,
    registry: &RuntimeRegistry,
    id: TaskId,
    outcome: Outcome,
) -> Result<Finalized, HandlerError> {
    let now = now_ms();
    let record = tasks
        .get(&id, now)
        .map_err(|_| HandlerError::Dependency)?
        .ok_or(HandlerError::InvalidRequest)?;
    let copy = copies_results(registry, record.task_type.as_str());
    finalizer
        .finalize(&id, outcome, copy, now)
        .map_err(|e| match e {
            FinalizeError::NotFound => HandlerError::InvalidRequest,
            FinalizeError::Store(_) => HandlerError::Dependency,
        })
}

async fn handle(
    state: State,
    ev: LambdaEvent<serde_json::Value>,
) -> Result<serde_json::Value, HandlerError> {
    let (Some(finalizer), Some(tasks)) = (state.finalizer, state.tasks) else {
        tracing::error!(event = "misconfigured");
        return Err(HandlerError::Config);
    };
    let (id, outcome) = parse_request(ev.payload)?;
    let registry = RuntimeRegistry::load(&state.ssm, &state.registry_parameter)
        .await
        .map_err(|e| {
            tracing::error!(event = "registry_unavailable", error = %e);
            HandlerError::Registry
        })?;
    let result = Bridge::blocking(move || run_finalize(&finalizer, &tasks, &registry, id, outcome))
        .await
        .map_err(|_| HandlerError::Internal)??;
    let label = match &result {
        Finalized::Succeeded => "succeeded",
        Finalized::Failed(code) => {
            tracing::warn!(event = "task_failed", task_id = %id, error_code = code.as_str());
            "failed"
        }
        Finalized::Skipped => "skipped",
    };
    tracing::info!(event = "finalized", task_id = %id, result = label);
    Ok(serde_json::json!({ "result": label }))
}

#[tokio::main]
async fn main() -> Result<(), hermit_lambda_common::Error> {
    hermit_lambda_common::run(
        "finalizer",
        |cfg, c| {
            let limits = copy_limits(&|k| std::env::var(k).ok()).ok();
            let config = limits.and_then(|l| FinalizerConfig::new(RESULTS_ROOT, l).ok());
            let mk_store = || {
                let table =
                    DynamoTaskTable::new(c.dynamodb.clone(), &cfg.task_table, c.bridge.clone());
                TaskStore::with_retention(table, cfg.retention).ok()
            };
            let finalizer = mk_store().zip(config).map(|(store, config)| {
                Arc::new(Finalizer::new(
                    store,
                    S3ObjectStore::new(c.s3.clone(), &cfg.output_bucket, c.bridge.clone()),
                    config,
                ))
            });
            State {
                finalizer,
                tasks: mk_store().map(Arc::new),
                ssm: c.ssm.clone(),
                registry_parameter: cfg.registry_parameter,
            }
        },
        handle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::ErrorCode;
    use serde_json::json;

    const ID: &str = "00000000-0000-4000-8000-000000000001";

    #[test]
    fn ok_and_error_markers_map_to_outcomes() {
        let (id, o) =
            parse_request(json!({"task_id": ID, "task_type": "t", "marker": {"status": "ok"}}))
                .unwrap();
        assert_eq!(id.to_string(), ID);
        assert_eq!(o, Outcome::Ok);
        let (_, o) = parse_request(
            json!({"task_id": ID, "marker": {"status": "error", "error_code": "TIMEOUT"}}),
        )
        .unwrap();
        assert_eq!(o, Outcome::Error(Some(ErrorCode::Timeout)));
        let (_, o) = parse_request(json!({"task_id": ID, "marker": {"status": "error"}})).unwrap();
        assert_eq!(o, Outcome::Error(None));
    }

    #[test]
    fn bad_requests_are_rejected() {
        for v in [
            json!({"marker": {"status": "ok"}}),
            json!({"task_id": "nope", "marker": {"status": "ok"}}),
            json!({"task_id": ID}),
            json!({"task_id": ID, "marker": {"status": "ok", "error_code": "TIMEOUT"}}),
            json!({"task_id": ID, "marker": {"status": "weird"}}),
            json!("x"),
        ] {
            assert_eq!(parse_request(v).unwrap_err(), HandlerError::InvalidRequest);
        }
    }

    #[test]
    fn copy_depends_on_output_access_and_defaults_to_copy() {
        let text = |access: &str| {
            format!(
                r#"{{"task_types":[{{"id":"t","function":"arn:aws:lambda:us-east-1:111122223333:function:f",
                "delivery":"stream","output_access":"{access}","credentials":"none","timeout_seconds":60,
                "max_input_bytes":1,"input_mode":"inline","network":"none"}}]}}"#
            )
        };
        let none = RuntimeRegistry::parse(&text("none")).unwrap();
        let presigned = RuntimeRegistry::parse(&text("presigned")).unwrap();
        assert!(!copies_results(&none, "t"));
        assert!(copies_results(&presigned, "t"));
        assert!(copies_results(&none, "missing"));
    }

    // ---- Handler flow against fake adapters ----

    use std::sync::Mutex;

    use hermit_core::{Principal, TaskState, TaskTypeId};
    use hermit_finalization::finalizer::{CopyLimits, Listing, ObjectMeta, ObjectStoreError};
    use hermit_store::memory::InMemoryTable;
    use hermit_store::{Item, TableError, TransitionWrite, WriteResult};

    /// One in-memory table behind two stores, as the handler's two stores share DynamoDB.
    struct Shared(Arc<InMemoryTable>);
    impl TaskTable for Shared {
        fn put_new(&self, i: Item) -> Result<WriteResult, TableError> {
            self.0.put_new(i)
        }
        fn get(&self, id: &TaskId) -> Result<Option<Item>, TableError> {
            self.0.get(id)
        }
        fn transition(&self, id: &TaskId, w: &TransitionWrite) -> Result<WriteResult, TableError> {
            self.0.transition(id, w)
        }
        fn set_hook_audit(
            &self,
            id: &TaskId,
            a: &hermit_core::HookAudit,
        ) -> Result<WriteResult, TableError> {
            self.0.set_hook_audit(id, a)
        }
    }

    #[derive(Default)]
    struct FakeObjects {
        objects: Vec<ObjectMeta>,
        fail_copy: bool,
        copied: Mutex<Vec<(String, String)>>,
    }
    #[derive(Clone)]
    struct Objs(Arc<FakeObjects>);
    impl std::ops::Deref for Objs {
        type Target = FakeObjects;
        fn deref(&self) -> &FakeObjects {
            &self.0
        }
    }
    impl ObjectStore for Objs {
        fn list(&self, prefix: &str, limit: usize) -> Result<Listing, ObjectStoreError> {
            let all: Vec<_> = self
                .objects
                .iter()
                .filter(|o| o.key.starts_with(prefix))
                .cloned()
                .collect();
            Ok(Listing {
                truncated: all.len() > limit,
                objects: all.into_iter().take(limit).collect(),
            })
        }
        fn copy(&self, src: &str, dst: &str, _: &str) -> Result<(), ObjectStoreError> {
            if self.fail_copy {
                return Err(ObjectStoreError("boom".into()));
            }
            self.copied.lock().unwrap().push((src.into(), dst.into()));
            Ok(())
        }
    }

    const REGISTRY_TEXT: &str = r#"{"task_types":[
      {"id":"shot","function":"arn:aws:lambda:us-east-1:111122223333:function:f","delivery":"s3",
       "output_access":"presigned","credentials":"none","timeout_seconds":60,"max_input_bytes":1,
       "input_mode":"inline","network":"none"},
      {"id":"quiet","function":"arn:aws:lambda:us-east-1:111122223333:function:g","delivery":"s3",
       "output_access":"none","credentials":"none","timeout_seconds":60,"max_input_bytes":1,
       "input_mode":"inline","network":"none"}]}"#;

    struct Fx {
        fin: Finalizer<Shared, Objs>,
        tasks: TaskStore<Shared>,
        objects: Arc<FakeObjects>,
        registry: RuntimeRegistry,
        id: TaskId,
    }

    fn fx(task_type: &str, fail_copy: bool, running: bool) -> Fx {
        let table = Arc::new(InMemoryTable::new());
        let id = TaskId::new();
        let now = now_ms();
        let tasks = TaskStore::new(Shared(table.clone()));
        tasks
            .create(
                id,
                TaskTypeId::parse(task_type).unwrap(),
                Principal::parse("arn:aws:iam::123456789012:role/c").unwrap(),
                now,
            )
            .unwrap();
        if running {
            tasks
                .transition(&id, TaskState::Running, now, None)
                .unwrap();
        }
        let src = format!("outputs/{task_type}/{id}/");
        let objects = Arc::new(FakeObjects {
            objects: ["out.png", "_started", "_status.json"]
                .iter()
                .map(|n| ObjectMeta {
                    key: format!("{src}{n}"),
                    size: 10,
                    etag: "e".into(),
                })
                .collect(),
            fail_copy,
            ..Default::default()
        });
        let config = FinalizerConfig::new(
            RESULTS_ROOT,
            CopyLimits {
                max_object_bytes: 100,
                max_objects: 5,
                max_total_bytes: 1000,
            },
        )
        .unwrap();
        Fx {
            fin: Finalizer::new(TaskStore::new(Shared(table)), Objs(objects.clone()), config),
            tasks,
            objects,
            registry: RuntimeRegistry::parse(REGISTRY_TEXT).unwrap(),
            id,
        }
    }

    fn state(f: &Fx) -> TaskState {
        f.tasks
            .get(&f.id, now_ms())
            .unwrap()
            .unwrap()
            .state()
            .unwrap()
    }

    #[test]
    fn ok_marker_copies_results_then_succeeds() {
        let f = fx("shot", false, true);
        let r = run_finalize(&f.fin, &f.tasks, &f.registry, f.id, Outcome::Ok).unwrap();
        assert_eq!(r, Finalized::Succeeded);
        assert_eq!(state(&f), TaskState::Succeeded);
        let copied = f.objects.copied.lock().unwrap();
        assert_eq!(copied.len(), 1, "claim and marker are excluded");
        assert_eq!(copied[0].1, format!("results/shot/{}/out.png", f.id));
    }

    #[test]
    fn a_failed_copy_fails_the_task() {
        let f = fx("shot", true, true);
        let r = run_finalize(&f.fin, &f.tasks, &f.registry, f.id, Outcome::Ok).unwrap();
        assert!(matches!(r, Finalized::Failed(_)));
        assert_eq!(state(&f), TaskState::Failed);
    }

    #[test]
    fn a_task_type_without_output_skips_the_copy() {
        let f = fx("quiet", false, true);
        let r = run_finalize(&f.fin, &f.tasks, &f.registry, f.id, Outcome::Ok).unwrap();
        assert_eq!(r, Finalized::Succeeded);
        assert!(f.objects.copied.lock().unwrap().is_empty());
    }

    #[test]
    fn an_error_marker_fails_the_task_without_copying() {
        let f = fx("shot", false, true);
        let outcome = Outcome::Error(Some(ErrorCode::Timeout));
        let r = run_finalize(&f.fin, &f.tasks, &f.registry, f.id, outcome).unwrap();
        assert_eq!(r, Finalized::Failed(ErrorCode::Timeout));
        assert_eq!(state(&f), TaskState::Failed);
        assert!(f.objects.copied.lock().unwrap().is_empty());
    }

    #[test]
    fn terminal_tasks_are_left_alone_and_unknown_tasks_are_invalid() {
        let f = fx("shot", false, false); // still PENDING
        let r = run_finalize(&f.fin, &f.tasks, &f.registry, f.id, Outcome::Ok).unwrap();
        assert_eq!(r, Finalized::Skipped);
        assert_eq!(state(&f), TaskState::Pending);
        let other = TaskId::new();
        assert_eq!(
            run_finalize(&f.fin, &f.tasks, &f.registry, other, Outcome::Ok).unwrap_err(),
            HandlerError::InvalidRequest
        );
    }
}
