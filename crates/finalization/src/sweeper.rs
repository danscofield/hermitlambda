//! The sweeper (R-DSP-06, R-OUT-02, R-OUT-10).
//!
//! Run on a schedule. Each pass does two things:
//! 1. Finalizes every task still `RUNNING` past `timeout_seconds` plus the configured margin as
//!    `TIMED_OUT`, or as `UNKNOWN` when the cause cannot be determined (R-DSP-06). This is the
//!    backstop for a marker that never arrives. The state machine absorbs races with a late
//!    marker: if the task already went terminal, the write is a no-op and nothing changes.
//! 2. For `RUNNING` tasks whose output is a prefix, measures the prefix and raises an alarm when it
//!    exceeds the configured limits (R-OUT-02, R-OUT-10). A prefix has no enforced object-count
//!    bound, so detection is the control. Detection latency is bounded by the schedule interval.
//!
//! Listing running tasks and measuring a prefix sit behind [`RunningTaskSource`] and
//! [`PrefixSizer`]; alarms go to an [`AlarmSink`].

use hermit_core::{ErrorCode, TaskId, TaskState, TaskTypeId, Timestamp};
use hermit_store::{StoreError, TaskStore, TaskTable, Transition};
use std::time::Duration;

use crate::finalizer::output_prefix;

/// How a task type declares its output (R-OUT-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputKind {
    /// `output_access = none`.
    None,
    /// A fixed set of keys; the object count is enforced, so no detection is needed.
    FixedKeys,
    /// A prefix; only detection applies.
    Prefix,
}

/// The sweeper's belief about why a task is overdue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CauseHint {
    /// Evidence that the invocation ran out of time.
    TimedOut,
    /// Nothing identifies the cause (crash, OOM-kill, partition, lost event).
    Unclear,
}

/// A task seen in `RUNNING` by the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningTask {
    pub task_id: TaskId,
    pub task_type: TaskTypeId,
    /// When the task entered `RUNNING`.
    pub running_since: Timestamp,
    /// The task type's `timeout_seconds`.
    pub timeout_seconds: u32,
    pub output: OutputKind,
    pub cause: CauseHint,
}

/// Total usage under a prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixUsage {
    pub objects: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("sweeper dependency error: {0}")]
pub struct SweepDependencyError(pub String);

/// Lists tasks currently `RUNNING` (for example a DynamoDB index on state).
pub trait RunningTaskSource: Send + Sync {
    fn list_running(&self) -> Result<Vec<RunningTask>, SweepDependencyError>;
}

/// Measures the objects and bytes under a prefix.
pub trait PrefixSizer: Send + Sync {
    fn usage(&self, prefix: &str) -> Result<PrefixUsage, SweepDependencyError>;
}

/// An output prefix over its limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefixAlarm {
    pub task_id: TaskId,
    pub prefix: String,
    pub usage: PrefixUsage,
    pub limits: PrefixLimits,
}

/// Receives alarms (for example a CloudWatch metric or SNS publish).
pub trait AlarmSink: Send + Sync {
    fn raise(&self, alarm: &PrefixAlarm) -> Result<(), SweepDependencyError>;
}

/// Per-task storage limits for prefix outputs (R-OUT-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixLimits {
    pub max_objects: u64,
    pub max_total_bytes: u64,
}

impl PrefixLimits {
    fn exceeded_by(&self, u: &PrefixUsage) -> bool {
        u.objects > self.max_objects || u.bytes > self.max_total_bytes
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SweeperConfig {
    /// Margin added to `timeout_seconds` before a task counts as overdue.
    pub margin: Duration,
    pub prefix_limits: PrefixLimits,
}

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SweepReport {
    /// Tasks this pass moved to a terminal state, with the state set.
    pub finalized: Vec<(TaskId, TaskState)>,
    /// Tasks that went terminal first (late marker); left unchanged.
    pub already_terminal: Vec<TaskId>,
    /// Tasks whose prefix exceeded the limits, for which an alarm was delivered.
    pub alarmed: Vec<TaskId>,
    /// Per-task failures (store write, size query, alarm delivery). They do not stop the pass,
    /// and the task is retried on the next one.
    pub errors: Vec<(TaskId, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SweepError {
    #[error(transparent)]
    Source(#[from] SweepDependencyError),
}

pub struct Sweeper<T: TaskTable, R: RunningTaskSource, P: PrefixSizer, A: AlarmSink> {
    tasks: TaskStore<T>,
    source: R,
    sizer: P,
    alarms: A,
    config: SweeperConfig,
}

/// True when `now` is past `running_since + timeout_seconds + margin`.
pub fn is_overdue(task: &RunningTask, margin: Duration, now: Timestamp) -> bool {
    let allowed_ms = (u64::from(task.timeout_seconds))
        .saturating_mul(1000)
        .saturating_add(u64::try_from(margin.as_millis()).unwrap_or(u64::MAX));
    now > task.running_since.saturating_add(allowed_ms)
}

impl<T: TaskTable, R: RunningTaskSource, P: PrefixSizer, A: AlarmSink> Sweeper<T, R, P, A> {
    pub fn new(tasks: TaskStore<T>, source: R, sizer: P, alarms: A, config: SweeperConfig) -> Self {
        Sweeper {
            tasks,
            source,
            sizer,
            alarms,
            config,
        }
    }

    /// Runs one pass at `now`.
    pub fn sweep(&self, now: Timestamp) -> Result<SweepReport, SweepError> {
        let running = self.source.list_running()?;
        let mut report = SweepReport::default();
        for task in &running {
            if is_overdue(task, self.config.margin, now) {
                self.finalize_overdue(task, now, &mut report);
            } else if task.output == OutputKind::Prefix {
                self.check_prefix(task, &mut report);
            }
        }
        Ok(report)
    }

    fn finalize_overdue(&self, task: &RunningTask, now: Timestamp, report: &mut SweepReport) {
        let (to, code) = match task.cause {
            CauseHint::TimedOut => (TaskState::TimedOut, Some(ErrorCode::Timeout)),
            CauseHint::Unclear => (TaskState::Unknown, None),
        };
        match self.tasks.transition(&task.task_id, to, now, code) {
            Ok(Transition::Applied) => report.finalized.push((task.task_id, to)),
            Ok(Transition::NoOp) => report.already_terminal.push(task.task_id),
            Err(StoreError::NotFound) => {}
            Err(e) => report.errors.push((task.task_id, e.to_string())),
        }
    }

    fn check_prefix(&self, task: &RunningTask, report: &mut SweepReport) {
        let prefix = output_prefix(&task.task_type, &task.task_id);
        let usage = match self.sizer.usage(&prefix) {
            Ok(u) => u,
            Err(e) => {
                report.errors.push((task.task_id, e.to_string()));
                return;
            }
        };
        let limits = self.config.prefix_limits;
        if !limits.exceeded_by(&usage) {
            return;
        }
        let alarm = PrefixAlarm {
            task_id: task.task_id,
            prefix,
            usage,
            limits,
        };
        match self.alarms.raise(&alarm) {
            Ok(()) => report.alarmed.push(task.task_id),
            Err(e) => report.errors.push((task.task_id, e.to_string())),
        }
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
    const MARGIN: Duration = Duration::from_secs(60);

    struct Source(Vec<RunningTask>);
    impl RunningTaskSource for Source {
        fn list_running(&self) -> Result<Vec<RunningTask>, SweepDependencyError> {
            Ok(self.0.clone())
        }
    }

    #[derive(Default)]
    struct Sizer(HashMap<String, PrefixUsage>);
    impl PrefixSizer for Sizer {
        fn usage(&self, prefix: &str) -> Result<PrefixUsage, SweepDependencyError> {
            self.0
                .get(prefix)
                .copied()
                .ok_or_else(|| SweepDependencyError("no usage".into()))
        }
    }

    #[derive(Default)]
    struct Alarms(Mutex<Vec<PrefixAlarm>>);
    impl AlarmSink for Alarms {
        fn raise(&self, a: &PrefixAlarm) -> Result<(), SweepDependencyError> {
            self.0.lock().unwrap().push(a.clone());
            Ok(())
        }
    }

    fn config() -> SweeperConfig {
        SweeperConfig {
            margin: MARGIN,
            prefix_limits: PrefixLimits {
                max_objects: 10,
                max_total_bytes: 1000,
            },
        }
    }

    /// Creates a task in `RUNNING` since `T0`.
    fn running(
        tasks: &TaskStore<InMemoryTable>,
        output: OutputKind,
        cause: CauseHint,
    ) -> RunningTask {
        let ty = TaskTypeId::parse("screenshot").unwrap();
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
        RunningTask {
            task_id: id,
            task_type: ty,
            running_since: T0,
            timeout_seconds: 30,
            output,
            cause,
        }
    }

    fn state(s: &Sweeper<InMemoryTable, Source, Sizer, Alarms>, id: &TaskId) -> TaskState {
        s.tasks.get(id, T0).unwrap().unwrap().state().unwrap()
    }

    fn sweeper(
        tasks: TaskStore<InMemoryTable>,
        list: Vec<RunningTask>,
        sizer: Sizer,
    ) -> Sweeper<InMemoryTable, Source, Sizer, Alarms> {
        Sweeper::new(tasks, Source(list), sizer, Alarms::default(), config())
    }

    const DEADLINE: Timestamp = T0 + 30_000 + 60_000;

    #[test]
    fn overdue_boundary_is_strictly_past_timeout_plus_margin() {
        let tasks = TaskStore::new(InMemoryTable::new());
        let t = running(&tasks, OutputKind::None, CauseHint::TimedOut);
        assert!(!is_overdue(&t, MARGIN, DEADLINE));
        assert!(is_overdue(&t, MARGIN, DEADLINE + 1));
    }

    #[test]
    fn overdue_task_with_known_cause_is_timed_out() {
        let tasks = TaskStore::new(InMemoryTable::new());
        let t = running(&tasks, OutputKind::None, CauseHint::TimedOut);
        let s = sweeper(tasks, vec![t.clone()], Sizer::default());
        let r = s.sweep(DEADLINE + 1).unwrap();
        assert_eq!(r.finalized, vec![(t.task_id, TaskState::TimedOut)]);
        assert_eq!(state(&s, &t.task_id), TaskState::TimedOut);
        let rec = s.tasks.get(&t.task_id, T0).unwrap().unwrap();
        assert_eq!(rec.error_code, Some(ErrorCode::Timeout));
    }

    #[test]
    fn overdue_task_with_unclear_cause_is_unknown() {
        let tasks = TaskStore::new(InMemoryTable::new());
        let t = running(&tasks, OutputKind::None, CauseHint::Unclear);
        let s = sweeper(tasks, vec![t.clone()], Sizer::default());
        let r = s.sweep(DEADLINE + 1).unwrap();
        assert_eq!(r.finalized, vec![(t.task_id, TaskState::Unknown)]);
        assert_eq!(state(&s, &t.task_id), TaskState::Unknown);
    }

    #[test]
    fn task_within_deadline_is_untouched() {
        let tasks = TaskStore::new(InMemoryTable::new());
        let t = running(&tasks, OutputKind::None, CauseHint::TimedOut);
        let s = sweeper(tasks, vec![t.clone()], Sizer::default());
        let r = s.sweep(DEADLINE).unwrap();
        assert_eq!(r, SweepReport::default());
        assert_eq!(state(&s, &t.task_id), TaskState::Running);
    }

    #[test]
    fn task_that_finished_first_keeps_its_state() {
        let tasks = TaskStore::new(InMemoryTable::new());
        let t = running(&tasks, OutputKind::None, CauseHint::TimedOut);
        tasks
            .transition(&t.task_id, TaskState::Succeeded, T0 + 5, None)
            .unwrap();
        let s = sweeper(tasks, vec![t.clone()], Sizer::default());
        let r = s.sweep(DEADLINE + 1).unwrap();
        assert_eq!(r.already_terminal, vec![t.task_id]);
        assert!(r.finalized.is_empty());
        assert_eq!(state(&s, &t.task_id), TaskState::Succeeded);
    }

    #[test]
    fn oversized_prefix_raises_alarm_and_within_limits_does_not() {
        let tasks = TaskStore::new(InMemoryTable::new());
        let big = running(&tasks, OutputKind::Prefix, CauseHint::TimedOut);
        let many = running(&tasks, OutputKind::Prefix, CauseHint::TimedOut);
        let ok = running(&tasks, OutputKind::Prefix, CauseHint::TimedOut);
        let fixed = running(&tasks, OutputKind::FixedKeys, CauseHint::TimedOut);
        let mut sizer = Sizer::default();
        let key = |t: &RunningTask| output_prefix(&t.task_type, &t.task_id);
        sizer.0.insert(
            key(&big),
            PrefixUsage {
                objects: 1,
                bytes: 1001,
            },
        );
        sizer.0.insert(
            key(&many),
            PrefixUsage {
                objects: 11,
                bytes: 1,
            },
        );
        sizer.0.insert(
            key(&ok),
            PrefixUsage {
                objects: 10,
                bytes: 1000,
            },
        );
        let s = sweeper(tasks, vec![big.clone(), many.clone(), ok, fixed], sizer);
        let r = s.sweep(T0 + 1).unwrap();
        assert_eq!(r.alarmed, vec![big.task_id, many.task_id]);
        assert!(r.errors.is_empty());
        let raised = s.alarms.0.lock().unwrap();
        assert_eq!(raised.len(), 2);
        assert_eq!(
            raised[0].prefix,
            output_prefix(&big.task_type, &big.task_id)
        );
    }

    #[test]
    fn size_query_failure_is_reported_and_does_not_stop_the_pass() {
        let tasks = TaskStore::new(InMemoryTable::new());
        let mut unsized_ = running(&tasks, OutputKind::Prefix, CauseHint::TimedOut);
        unsized_.running_since = DEADLINE; // not overdue at DEADLINE + 1
        let overdue = running(&tasks, OutputKind::None, CauseHint::Unclear);
        let s = sweeper(
            tasks,
            vec![unsized_.clone(), overdue.clone()],
            Sizer::default(),
        );
        let r = s.sweep(DEADLINE + 1).unwrap();
        assert_eq!(r.errors.len(), 1);
        assert_eq!(r.errors[0].0, unsized_.task_id);
        assert_eq!(r.finalized, vec![(overdue.task_id, TaskState::Unknown)]);
    }
}
