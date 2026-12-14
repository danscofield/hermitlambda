//! Status updater (R-DSP-04, R-DSP-05, R-DSP-07).
//!
//! Consumes S3 `ObjectCreated` events for `_status.json` and accepts a marker only if every
//! condition holds: the key is exactly `outputs/<task_type>/<uuid>/_status.json`, the task exists
//! and is `RUNNING`, the object is within the size cap, and the content matches the marker schema.
//! Any single failure rejects the whole marker. Marker content is untrusted and is never echoed
//! into rejection reasons.
//!
//! Accepting a marker does not change task state. The finalizer owns the transition to a terminal
//! state, so the task stays `RUNNING` until finalization completes (R-DSP-08). Terminal states stay
//! immutable because a marker for a non-`RUNNING` task is rejected here and the store makes the
//! finalizer's later writes no-ops (R-DSP-07).
//!
//! Event keys must already be URL-decoded by the caller (S3 notifications URL-encode keys).

use hermit_core::parse::{parse_marker, MARKER_LIMITS};
use hermit_core::{StatusMarker, TaskId, TaskState, TaskTypeId, Timestamp};
use hermit_store::{StoreError, TaskStore, TaskTable};

/// Marker object name under a task's output prefix.
pub const MARKER_NAME: &str = "_status.json";

/// Default marker size cap in bytes, equal to the parser's bound.
pub const DEFAULT_MARKER_SIZE_CAP: u64 = MARKER_LIMITS.max_bytes as u64;

/// The fields of an S3 `ObjectCreated` event record the updater needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectCreatedEvent {
    pub key: String,
    pub size: u64,
}

/// Reads an object's bytes. Implementations must read at most `max_bytes + 1` bytes and return
/// them, so oversized objects are detected without being fully buffered.
pub trait ObjectReader: Send + Sync {
    fn read(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>, ReadError>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    #[error("object not found")]
    NotFound,
    #[error("object read failed: {0}")]
    Other(String),
}

/// Starts finalization for a task whose marker was accepted.
pub trait FinalizerTrigger: Send + Sync {
    fn trigger(&self, accepted: &MarkerAccepted) -> Result<(), TriggerError>;
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("finalizer trigger failed: {0}")]
pub struct TriggerError(pub String);

/// A marker that passed every acceptance condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarkerAccepted {
    pub task_id: TaskId,
    pub task_type: TaskTypeId,
    pub marker: StatusMarker,
}

/// Why a marker was rejected. Carries no marker content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MarkerRejected {
    #[error("key does not match outputs/<task_type>/<uuid>/_status.json")]
    BadKey,
    #[error("task does not exist")]
    UnknownTask,
    #[error("task is not RUNNING")]
    NotRunning,
    #[error("object exceeds the size cap")]
    TooLarge,
    #[error("content does not match the marker schema")]
    BadSchema,
}

/// Infrastructure failure while evaluating a marker. The event should be retried; this is not a
/// verdict on the marker.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UpdaterError {
    #[error(transparent)]
    Rejected(#[from] MarkerRejected),
    #[error("task store error: {0}")]
    Store(#[from] StoreError),
    #[error("object read error: {0}")]
    Read(ReadError),
    #[error(transparent)]
    Trigger(#[from] TriggerError),
}

/// Parses `outputs/<task_type>/<uuid>/_status.json` with no extra segments.
pub fn parse_marker_key(key: &str) -> Result<(TaskTypeId, TaskId), MarkerRejected> {
    let mut parts = key.split('/');
    let (Some("outputs"), Some(ty), Some(id), Some(name), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(MarkerRejected::BadKey);
    };
    if name != MARKER_NAME {
        return Err(MarkerRejected::BadKey);
    }
    let ty = TaskTypeId::parse(ty).map_err(|_| MarkerRejected::BadKey)?;
    let id = TaskId::parse(id).map_err(|_| MarkerRejected::BadKey)?;
    Ok((ty, id))
}

pub struct StatusUpdater<T: TaskTable, R: ObjectReader, F: FinalizerTrigger> {
    store: TaskStore<T>,
    reader: R,
    finalizer: F,
    size_cap: u64,
}

impl<T: TaskTable, R: ObjectReader, F: FinalizerTrigger> StatusUpdater<T, R, F> {
    pub fn new(store: TaskStore<T>, reader: R, finalizer: F) -> Self {
        Self {
            store,
            reader,
            finalizer,
            size_cap: DEFAULT_MARKER_SIZE_CAP,
        }
    }

    /// Overrides the size cap. It is clamped to the parser bound, which is the hard maximum.
    pub fn with_size_cap(mut self, cap: u64) -> Self {
        self.size_cap = cap.min(DEFAULT_MARKER_SIZE_CAP);
        self
    }

    /// Evaluates every acceptance condition. Has no side effects.
    pub fn accept(
        &self,
        event: &ObjectCreatedEvent,
        now: Timestamp,
    ) -> Result<MarkerAccepted, UpdaterError> {
        let (task_type, task_id) = parse_marker_key(&event.key)?;
        if event.size > self.size_cap {
            return Err(MarkerRejected::TooLarge.into());
        }
        let record = self
            .store
            .get(&task_id, now)?
            .ok_or(MarkerRejected::UnknownTask)?;
        // The key's task type must be the task's own type, so a marker cannot be planted under
        // another type's prefix.
        if record.task_type != task_type {
            return Err(MarkerRejected::UnknownTask.into());
        }
        if record.state() != Some(TaskState::Running) {
            return Err(MarkerRejected::NotRunning.into());
        }
        let bytes = match self.reader.read(&event.key, self.size_cap) {
            Ok(b) => b,
            Err(ReadError::NotFound) => return Err(MarkerRejected::BadSchema.into()),
            Err(e) => return Err(UpdaterError::Read(e)),
        };
        // The event size is advisory; the bytes actually read are authoritative.
        if bytes.len() as u64 > self.size_cap {
            return Err(MarkerRejected::TooLarge.into());
        }
        let marker = parse_marker(&bytes).map_err(|_| MarkerRejected::BadSchema)?;
        Ok(MarkerAccepted {
            task_id,
            task_type,
            marker,
        })
    }

    /// Accepts the marker and triggers the finalizer.
    pub fn handle(
        &self,
        event: &ObjectCreatedEvent,
        now: Timestamp,
    ) -> Result<MarkerAccepted, UpdaterError> {
        let accepted = self.accept(event, now)?;
        self.finalizer.trigger(&accepted)?;
        Ok(accepted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::Principal;
    use hermit_store::memory::InMemoryTable;
    use std::collections::HashMap;
    use std::sync::Mutex;

    const T0: Timestamp = 1_000_000;

    #[derive(Default)]
    struct FakeReader(HashMap<String, Vec<u8>>);
    impl ObjectReader for FakeReader {
        fn read(&self, key: &str, _max: u64) -> Result<Vec<u8>, ReadError> {
            self.0.get(key).cloned().ok_or(ReadError::NotFound)
        }
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<MarkerAccepted>>);
    impl FinalizerTrigger for &Recorder {
        fn trigger(&self, a: &MarkerAccepted) -> Result<(), TriggerError> {
            self.0.lock().unwrap().push(a.clone());
            Ok(())
        }
    }

    fn key(ty: &str, id: &TaskId) -> String {
        format!("outputs/{ty}/{id}/_status.json")
    }

    fn setup(running: bool) -> (TaskStore<InMemoryTable>, TaskId) {
        let store = TaskStore::new(InMemoryTable::new());
        let id = TaskId::new();
        store
            .create(
                id,
                TaskTypeId::parse("screenshot").unwrap(),
                Principal::parse("arn:aws:iam::123456789012:role/caller").unwrap(),
                T0,
            )
            .unwrap();
        if running {
            store
                .transition(&id, TaskState::Running, T0 + 1, None)
                .unwrap();
        }
        (store, id)
    }

    fn updater<'a>(
        store: TaskStore<InMemoryTable>,
        id: &TaskId,
        body: &[u8],
        rec: &'a Recorder,
    ) -> StatusUpdater<InMemoryTable, FakeReader, &'a Recorder> {
        let mut r = FakeReader::default();
        r.0.insert(key("screenshot", id), body.to_vec());
        StatusUpdater::new(store, r, rec)
    }

    fn ev(id: &TaskId, size: u64) -> ObjectCreatedEvent {
        ObjectCreatedEvent {
            key: key("screenshot", id),
            size,
        }
    }

    #[test]
    fn accepts_valid_marker_and_triggers_finalizer() {
        let (store, id) = setup(true);
        let rec = Recorder::default();
        let u = updater(store, &id, br#"{"status":"ok"}"#, &rec);
        let a = u.handle(&ev(&id, 15), T0 + 2).unwrap();
        assert_eq!(a.task_id, id);
        assert_eq!(rec.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn accepts_error_marker_with_code() {
        let (store, id) = setup(true);
        let rec = Recorder::default();
        let u = updater(
            store,
            &id,
            br#"{"status":"error","error_code":"TIMEOUT"}"#,
            &rec,
        );
        assert!(u.accept(&ev(&id, 40), T0 + 2).is_ok());
    }

    #[test]
    fn rejects_bad_keys() {
        let (store, id) = setup(true);
        let rec = Recorder::default();
        let u = updater(store, &id, br#"{"status":"ok"}"#, &rec);
        for k in [
            format!("outputs/screenshot/{id}/sub/_status.json"),
            format!("outputs/screenshot/{id}/_status.json/"),
            format!("outputs/screenshot/{id}/_status.jsonx"),
            format!("outputs/screenshot/{id}/_STATUS.json"),
            format!("/outputs/screenshot/{id}/_status.json"),
            format!(
                "outputs/screenshot/{}/_status.json",
                id.to_string().to_uppercase()
            ),
            "outputs/screenshot/not-a-uuid/_status.json".to_string(),
            format!("results/screenshot/{id}/_status.json"),
        ] {
            let e = ObjectCreatedEvent {
                key: k.clone(),
                size: 15,
            };
            assert_eq!(
                u.handle(&e, T0 + 2),
                Err(UpdaterError::Rejected(MarkerRejected::BadKey)),
                "{k}"
            );
        }
        assert!(rec.0.lock().unwrap().is_empty());
    }

    #[test]
    fn rejects_unknown_wrong_type_and_non_running_tasks() {
        let (store, id) = setup(false);
        let rec = Recorder::default();
        let u = updater(store, &id, br#"{"status":"ok"}"#, &rec);
        assert_eq!(
            u.accept(&ev(&id, 15), T0 + 2),
            Err(UpdaterError::Rejected(MarkerRejected::NotRunning))
        );
        let other = TaskId::new();
        assert_eq!(
            u.accept(&ev(&other, 15), T0 + 2),
            Err(UpdaterError::Rejected(MarkerRejected::UnknownTask))
        );
        let wrong = ObjectCreatedEvent {
            key: key("other-type", &id),
            size: 15,
        };
        assert_eq!(
            u.accept(&wrong, T0 + 2),
            Err(UpdaterError::Rejected(MarkerRejected::UnknownTask))
        );
    }

    #[test]
    fn rejects_terminal_task() {
        let (store, id) = setup(true);
        store
            .transition(&id, TaskState::Succeeded, T0 + 2, None)
            .unwrap();
        let rec = Recorder::default();
        let u = updater(store, &id, br#"{"status":"ok"}"#, &rec);
        assert_eq!(
            u.handle(&ev(&id, 15), T0 + 3),
            Err(UpdaterError::Rejected(MarkerRejected::NotRunning))
        );
        assert!(rec.0.lock().unwrap().is_empty());
    }

    #[test]
    fn rejects_oversized_by_event_or_actual_bytes() {
        let (store, id) = setup(true);
        let rec = Recorder::default();
        let big = vec![b' '; 2000];
        let u = updater(store, &id, &big, &rec);
        assert_eq!(
            u.accept(&ev(&id, 2000), T0 + 2),
            Err(UpdaterError::Rejected(MarkerRejected::TooLarge))
        );
        // Event understates the size; the bytes read decide.
        assert_eq!(
            u.accept(&ev(&id, 10), T0 + 2),
            Err(UpdaterError::Rejected(MarkerRejected::TooLarge))
        );
    }

    #[test]
    fn rejects_schema_violations() {
        for body in [
            &br#"{"status":"ok","error_code":"TIMEOUT"}"#[..],
            br#"{"status":"done"}"#,
            br#"{"status":"ok","extra":1}"#,
            br#"{"status":"error","error_code":"lower"}"#,
            b"not json",
            b"",
        ] {
            let (store, id) = setup(true);
            let rec = Recorder::default();
            let u = updater(store, &id, body, &rec);
            assert_eq!(
                u.handle(&ev(&id, body.len() as u64), T0 + 2),
                Err(UpdaterError::Rejected(MarkerRejected::BadSchema)),
                "{}",
                String::from_utf8_lossy(body)
            );
            assert!(rec.0.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn missing_object_is_rejected_and_read_failure_is_retryable() {
        struct Failing;
        impl ObjectReader for Failing {
            fn read(&self, _: &str, _: u64) -> Result<Vec<u8>, ReadError> {
                Err(ReadError::Other("boom".into()))
            }
        }
        let (store, id) = setup(true);
        let rec = Recorder::default();
        let u = StatusUpdater::new(store, FakeReader::default(), &rec);
        assert_eq!(
            u.accept(&ev(&id, 15), T0 + 2),
            Err(UpdaterError::Rejected(MarkerRejected::BadSchema))
        );
        let (store, id) = setup(true);
        let u = StatusUpdater::new(store, Failing, &rec);
        assert!(matches!(
            u.accept(&ev(&id, 15), T0 + 2),
            Err(UpdaterError::Read(_))
        ));
    }
}
