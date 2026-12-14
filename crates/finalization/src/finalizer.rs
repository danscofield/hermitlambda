//! The finalizer (R-DSP-08, R-OUT-02, R-OUT-05, R-OUT-11, R-OUT-12).
//!
//! For a task with `output_access != none`, an accepted `ok` marker (or a successful stream end)
//! leads here. The finalizer copies the task's output objects to the locked results prefix and
//! only then sets `SUCCEEDED`. The task stays `RUNNING` during the copy, a failed copy ends it as
//! `FAILED`, and [`Finalizer::results_location`] returns a location only for a `SUCCEEDED` task,
//! so no result URL can be issued before the copy completes.
//!
//! Everything under the output prefix is untrusted (R-OUT-05): keys are validated, sizes and
//! counts are bounded, and the claim (`_started`) and marker (`_status.json`) objects are never
//! copied. The S3 listing and copy operations sit behind [`ObjectStore`]. Only the finalizing
//! role may write the locked prefix (R-OUT-11); the store implementation must run under that
//! role, and no tenant credential or presigned target may address [`FinalizerConfig::results_prefix`].

use hermit_core::{ErrorCode, TaskId, TaskState, TaskTypeId, Timestamp};
use hermit_store::{StoreError, TaskStore, TaskTable, Transition};

/// Claim object name, never copied.
pub const CLAIM_OBJECT: &str = "_started";
/// Completion marker object name, never copied.
pub const MARKER_OBJECT: &str = "_status.json";
/// Root of tenant-writable output keys (R-OUT-01).
pub const OUTPUTS_ROOT: &str = "outputs/";
/// Default root of the locked results prefix (R-OUT-11).
pub const DEFAULT_RESULTS_ROOT: &str = "results/";
const MAX_KEY_BYTES: usize = 1024;

/// An object found under the output prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectMeta {
    /// Full key.
    pub key: String,
    pub size: u64,
    /// Version identity at listing time; the copy must fail if the object has changed since.
    pub etag: String,
}

/// Result of a bounded listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub objects: Vec<ObjectMeta>,
    /// True when more objects exist than were returned.
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("object store error: {0}")]
pub struct ObjectStoreError(pub String);

/// The S3 operations the finalizer needs. Implementations run under the finalizing role.
pub trait ObjectStore: Send + Sync {
    /// Lists at most `limit` objects under `prefix`, setting `truncated` if there are more.
    fn list(&self, prefix: &str, limit: usize) -> Result<Listing, ObjectStoreError>;
    /// Copies `src_key` to `dst_key` server-side, failing if the source's current ETag differs
    /// from `expected_etag` (S3 `CopySourceIfMatch`), so an object the tenant replaced after
    /// listing is never copied.
    fn copy(
        &self,
        src_key: &str,
        dst_key: &str,
        expected_etag: &str,
    ) -> Result<(), ObjectStoreError>;
}

/// Bounds on a task's results (R-OUT-02, R-OUT-12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyLimits {
    pub max_object_bytes: u64,
    pub max_objects: usize,
    pub max_total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizerConfig {
    /// Root of the locked results prefix, ending in `/`. Must be disjoint from `outputs/`.
    pub results_prefix: String,
    pub limits: CopyLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("results prefix must be non-empty and end with '/'")]
    BadResultsPrefix,
    #[error("results prefix must be separate from the tenant-writable outputs prefix")]
    OverlapsOutputs,
}

impl FinalizerConfig {
    pub fn new(results_prefix: &str, limits: CopyLimits) -> Result<Self, ConfigError> {
        if results_prefix.is_empty() || !results_prefix.ends_with('/') || results_prefix == "/" {
            return Err(ConfigError::BadResultsPrefix);
        }
        if results_prefix.starts_with(OUTPUTS_ROOT) || OUTPUTS_ROOT.starts_with(results_prefix) {
            return Err(ConfigError::OverlapsOutputs);
        }
        Ok(FinalizerConfig {
            results_prefix: results_prefix.to_owned(),
            limits,
        })
    }
}

/// Why a copy set could not be built. All of these end the task `FAILED`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CopyViolation {
    #[error("too many objects")]
    TooManyObjects,
    #[error("object exceeds the per-object size limit")]
    ObjectTooLarge,
    #[error("results exceed the total size limit")]
    TotalTooLarge,
    #[error("unsafe or unexpected object key")]
    BadKey,
}

impl CopyViolation {
    fn error_code(&self) -> ErrorCode {
        match self {
            CopyViolation::BadKey => ErrorCode::Internal,
            _ => ErrorCode::OutputTooLarge,
        }
    }
}

/// One object to copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyItem {
    pub src_key: String,
    pub dst_key: String,
    pub etag: String,
}

/// Source prefix for a task's output.
pub fn output_prefix(task_type: &TaskTypeId, task_id: &TaskId) -> String {
    format!("{OUTPUTS_ROOT}{task_type}/{task_id}/")
}

/// Locked results prefix for a task.
pub fn results_prefix(root: &str, task_type: &TaskTypeId, task_id: &TaskId) -> String {
    format!("{root}{task_type}/{task_id}/")
}

fn relative_key_ok(rel: &str) -> bool {
    !rel.is_empty()
        && rel.len() <= MAX_KEY_BYTES
        && !rel.chars().any(char::is_control)
        && !rel.contains('\\')
        && rel
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Computes the copy set from a listing. Pure: excludes exactly the claim and marker objects at
/// the top of the prefix, validates every other key, and applies the limits to what remains.
pub fn plan_copy(
    src_prefix: &str,
    dst_prefix: &str,
    listing: &Listing,
    limits: &CopyLimits,
) -> Result<Vec<CopyItem>, CopyViolation> {
    let mut items = Vec::new();
    let mut total: u64 = 0;
    for o in &listing.objects {
        let Some(rel) = o.key.strip_prefix(src_prefix) else {
            return Err(CopyViolation::BadKey);
        };
        if rel == CLAIM_OBJECT || rel == MARKER_OBJECT {
            continue;
        }
        if !relative_key_ok(rel) {
            return Err(CopyViolation::BadKey);
        }
        if o.size > limits.max_object_bytes {
            return Err(CopyViolation::ObjectTooLarge);
        }
        total = total.saturating_add(o.size);
        if total > limits.max_total_bytes {
            return Err(CopyViolation::TotalTooLarge);
        }
        if items.len() >= limits.max_objects {
            return Err(CopyViolation::TooManyObjects);
        }
        items.push(CopyItem {
            src_key: o.key.clone(),
            dst_key: format!("{dst_prefix}{rel}"),
            etag: o.etag.clone(),
        });
    }
    if listing.truncated {
        // The listing asked for room for every excluded object plus `max_objects`, so a
        // truncated listing holds more than `max_objects` includable objects.
        return Err(CopyViolation::TooManyObjects);
    }
    Ok(items)
}

/// How a task's work ended, as reported to the finalizer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// `ok` marker accepted, or the stream ended successfully.
    Ok,
    /// `error` marker accepted, or the stream ended in failure.
    Error(Option<ErrorCode>),
}

/// What [`Finalizer::finalize`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finalized {
    Succeeded,
    Failed(ErrorCode),
    /// The task was not `RUNNING` (late marker or repeat); nothing changed.
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FinalizeError {
    #[error("task not found")]
    NotFound,
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub struct Finalizer<T: TaskTable, S: ObjectStore> {
    tasks: TaskStore<T>,
    objects: S,
    config: FinalizerConfig,
}

impl<T: TaskTable, S: ObjectStore> Finalizer<T, S> {
    pub fn new(tasks: TaskStore<T>, objects: S, config: FinalizerConfig) -> Self {
        Finalizer {
            tasks,
            objects,
            config,
        }
    }

    /// Finalizes a `RUNNING` task. `copy_results` is true when the task type's `output_access`
    /// is not `none`. A task that is not `RUNNING` is left untouched.
    pub fn finalize(
        &self,
        task_id: &TaskId,
        outcome: Outcome,
        copy_results: bool,
        now: Timestamp,
    ) -> Result<Finalized, FinalizeError> {
        let record = self
            .tasks
            .get(task_id, now)?
            .ok_or(FinalizeError::NotFound)?;
        if record.state() != Some(TaskState::Running) {
            return Ok(Finalized::Skipped);
        }
        match outcome {
            Outcome::Error(code) => {
                let code = code.unwrap_or(ErrorCode::Internal);
                self.set_failed(task_id, code, now)
            }
            Outcome::Ok if !copy_results => self.set_succeeded(task_id, now),
            Outcome::Ok => match self.copy(&record.task_type, task_id) {
                Ok(()) => self.set_succeeded(task_id, now),
                Err(code) => self.set_failed(task_id, code, now),
            },
        }
    }

    /// Where callers may read results: the locked prefix, and only once the task is
    /// `SUCCEEDED`. Any other state exposes nothing (R-DSP-08).
    pub fn results_location(
        &self,
        task_id: &TaskId,
        now: Timestamp,
    ) -> Result<Option<String>, FinalizeError> {
        let Some(r) = self.tasks.get(task_id, now)? else {
            return Ok(None);
        };
        Ok((r.state() == Some(TaskState::Succeeded))
            .then(|| results_prefix(&self.config.results_prefix, &r.task_type, task_id)))
    }

    /// Runs the bounded copy; the error is the code the task fails with.
    fn copy(&self, task_type: &TaskTypeId, task_id: &TaskId) -> Result<(), ErrorCode> {
        let src = output_prefix(task_type, task_id);
        let dst = results_prefix(&self.config.results_prefix, task_type, task_id);
        // Room for the two excluded objects plus one more than the cap, to detect overflow.
        let limit = self.config.limits.max_objects.saturating_add(3);
        let listing = self
            .objects
            .list(&src, limit)
            .map_err(|_| ErrorCode::Internal)?;
        let plan =
            plan_copy(&src, &dst, &listing, &self.config.limits).map_err(|v| v.error_code())?;
        for item in &plan {
            self.objects
                .copy(&item.src_key, &item.dst_key, &item.etag)
                .map_err(|_| ErrorCode::Internal)?;
        }
        Ok(())
    }

    fn set_succeeded(&self, id: &TaskId, now: Timestamp) -> Result<Finalized, FinalizeError> {
        Ok(
            match self.tasks.transition(id, TaskState::Succeeded, now, None)? {
                Transition::Applied => Finalized::Succeeded,
                Transition::NoOp => Finalized::Skipped,
            },
        )
    }

    fn set_failed(
        &self,
        id: &TaskId,
        code: ErrorCode,
        now: Timestamp,
    ) -> Result<Finalized, FinalizeError> {
        Ok(
            match self
                .tasks
                .transition(id, TaskState::Failed, now, Some(code.clone()))?
            {
                Transition::Applied => Finalized::Failed(code),
                Transition::NoOp => Finalized::Skipped,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::Principal;
    use hermit_store::memory::InMemoryTable;
    use std::sync::Mutex;

    const T0: Timestamp = 1_000_000;

    #[derive(Default)]
    struct FakeStore {
        objects: Vec<ObjectMeta>,
        fail_copy_of: Option<String>,
        copied: Mutex<Vec<(String, String)>>,
    }

    impl ObjectStore for FakeStore {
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
        fn copy(&self, src: &str, dst: &str, _etag: &str) -> Result<(), ObjectStoreError> {
            if self.fail_copy_of.as_deref() == Some(src) {
                return Err(ObjectStoreError("boom".into()));
            }
            self.copied.lock().unwrap().push((src.into(), dst.into()));
            Ok(())
        }
    }

    fn limits() -> CopyLimits {
        CopyLimits {
            max_object_bytes: 100,
            max_objects: 3,
            max_total_bytes: 250,
        }
    }

    fn obj(prefix: &str, rel: &str, size: u64) -> ObjectMeta {
        ObjectMeta {
            key: format!("{prefix}{rel}"),
            size,
            etag: "e".into(),
        }
    }

    struct Fixture {
        fin: Finalizer<InMemoryTable, FakeStore>,
        id: TaskId,
        ty: TaskTypeId,
    }

    fn fixture(rels: &[(&str, u64)], fail_copy_of: Option<&str>) -> Fixture {
        let ty = TaskTypeId::parse("screenshot").unwrap();
        let tasks = TaskStore::new(InMemoryTable::new());
        let id = TaskId::new();
        tasks
            .create(
                id,
                ty.clone(),
                Principal::parse("arn:aws:iam::123456789012:role/c").unwrap(),
                T0,
            )
            .unwrap();
        tasks.transition(&id, TaskState::Running, T0, None).unwrap();
        let src = output_prefix(&ty, &id);
        let store = FakeStore {
            objects: rels.iter().map(|(r, s)| obj(&src, r, *s)).collect(),
            fail_copy_of: fail_copy_of.map(|r| format!("{src}{r}")),
            copied: Mutex::default(),
        };
        let cfg = FinalizerConfig::new(DEFAULT_RESULTS_ROOT, limits()).unwrap();
        Fixture {
            fin: Finalizer::new(tasks, store, cfg),
            id,
            ty,
        }
    }

    fn state(f: &Fixture) -> TaskState {
        f.fin
            .tasks
            .get(&f.id, T0)
            .unwrap()
            .unwrap()
            .state()
            .unwrap()
    }

    #[test]
    fn config_rejects_results_prefix_overlapping_outputs() {
        let l = limits();
        assert_eq!(
            FinalizerConfig::new("outputs/", l),
            Err(ConfigError::OverlapsOutputs)
        );
        assert_eq!(
            FinalizerConfig::new("outputs/results/", l),
            Err(ConfigError::OverlapsOutputs)
        );
        assert_eq!(
            FinalizerConfig::new("out", l),
            Err(ConfigError::BadResultsPrefix)
        );
        assert_eq!(
            FinalizerConfig::new("", l),
            Err(ConfigError::BadResultsPrefix)
        );
        assert!(FinalizerConfig::new("results/", l).is_ok());
    }

    #[test]
    fn copies_everything_except_claim_and_marker_then_succeeds() {
        let f = fixture(
            &[
                ("_started", 1),
                ("_status.json", 10),
                ("a.png", 50),
                ("d/b.txt", 5),
            ],
            None,
        );
        assert_eq!(
            f.fin.finalize(&f.id, Outcome::Ok, true, T0 + 1),
            Ok(Finalized::Succeeded)
        );
        assert_eq!(state(&f), TaskState::Succeeded);
        let dst = results_prefix("results/", &f.ty, &f.id);
        let copied = f.fin.objects.copied.lock().unwrap().clone();
        let dsts: Vec<_> = copied.iter().map(|(_, d)| d.clone()).collect();
        assert_eq!(dsts, [format!("{dst}a.png"), format!("{dst}d/b.txt")]);
        assert_eq!(f.fin.results_location(&f.id, T0).unwrap(), Some(dst));
    }

    #[test]
    fn failed_copy_fails_task_and_exposes_nothing() {
        let f = fixture(&[("a", 1), ("b", 1)], Some("b"));
        assert_eq!(
            f.fin.finalize(&f.id, Outcome::Ok, true, T0 + 1),
            Ok(Finalized::Failed(ErrorCode::Internal))
        );
        assert_eq!(state(&f), TaskState::Failed);
        assert_eq!(f.fin.results_location(&f.id, T0).unwrap(), None);
    }

    #[test]
    fn running_task_has_no_results_location() {
        let f = fixture(&[("a", 1)], None);
        assert_eq!(state(&f), TaskState::Running);
        assert_eq!(f.fin.results_location(&f.id, T0).unwrap(), None);
    }

    #[test]
    fn limits_fail_with_output_too_large_and_copy_nothing() {
        for rels in [
            vec![("a", 101)],
            vec![("a", 100), ("b", 100), ("c", 100)],
            vec![("a", 1), ("b", 1), ("c", 1), ("d", 1)],
        ] {
            let f = fixture(&rels, None);
            assert_eq!(
                f.fin.finalize(&f.id, Outcome::Ok, true, T0 + 1),
                Ok(Finalized::Failed(ErrorCode::OutputTooLarge))
            );
            assert!(f.fin.objects.copied.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn excluded_objects_do_not_count_toward_limits() {
        let f = fixture(
            &[
                ("_started", 1),
                ("_status.json", 1),
                ("a", 1),
                ("b", 1),
                ("c", 1),
            ],
            None,
        );
        assert_eq!(
            f.fin.finalize(&f.id, Outcome::Ok, true, T0 + 1),
            Ok(Finalized::Succeeded)
        );
    }

    #[test]
    fn unsafe_keys_fail_the_task() {
        for bad in ["../x", "a/../b", "a//b", "a/./b"] {
            let f = fixture(&[(bad, 1)], None);
            assert_eq!(
                f.fin.finalize(&f.id, Outcome::Ok, true, T0 + 1),
                Ok(Finalized::Failed(ErrorCode::Internal)),
                "{bad}"
            );
        }
    }

    #[test]
    fn nested_claim_name_is_ordinary_content() {
        let f = fixture(&[("d/_started", 1)], None);
        assert_eq!(
            f.fin.finalize(&f.id, Outcome::Ok, true, T0 + 1),
            Ok(Finalized::Succeeded)
        );
        assert_eq!(f.fin.objects.copied.lock().unwrap().len(), 1);
    }

    #[test]
    fn late_finalize_is_a_noop() {
        let f = fixture(&[("a", 1)], None);
        f.fin.finalize(&f.id, Outcome::Ok, true, T0 + 1).unwrap();
        assert_eq!(
            f.fin.finalize(&f.id, Outcome::Error(None), true, T0 + 2),
            Ok(Finalized::Skipped)
        );
        assert_eq!(state(&f), TaskState::Succeeded);
        assert_eq!(
            f.fin.finalize(&TaskId::new(), Outcome::Ok, true, T0),
            Err(FinalizeError::NotFound)
        );
    }

    #[test]
    fn error_outcome_fails_without_copying_and_no_copy_succeeds_directly() {
        let f = fixture(&[("a", 1)], None);
        assert_eq!(
            f.fin.finalize(
                &f.id,
                Outcome::Error(Some(ErrorCode::Timeout)),
                true,
                T0 + 1
            ),
            Ok(Finalized::Failed(ErrorCode::Timeout))
        );
        assert!(f.fin.objects.copied.lock().unwrap().is_empty());

        let g = fixture(&[("a", 1)], None);
        assert_eq!(
            g.fin.finalize(&g.id, Outcome::Ok, false, T0 + 1),
            Ok(Finalized::Succeeded)
        );
        assert!(g.fin.objects.copied.lock().unwrap().is_empty());
    }
}
