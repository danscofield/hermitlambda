//! `sweeper` Lambda handler (R-DSP-06, R-OUT-02, R-OUT-10).
//!
//! Runs on an EventBridge schedule. Each pass ends every `RUNNING` task past `timeout_seconds`
//! plus the margin as `TIMED_OUT` (or `UNKNOWN` when its task type is no longer in the registry),
//! and measures the output prefix of the other running tasks that have one, alarming when it passes
//! the configured limits. Each finalized task writes one `sweeper_finalized` log line, which the
//! control plane alarm counts. A late marker is absorbed by the state machine: the write is a
//! no-op for a task that already reached a terminal state. The task states are set by the
//! sweeper itself, as the other terminal writers do; the finalizer function is not needed here.
use std::sync::Arc;
use std::time::Duration;

use hermit_core::Timestamp;
use hermit_finalization::sweeper::{
    AlarmSink, OutputKind, PrefixAlarm, PrefixSizer, RunningTaskSource, SweepDependencyError,
    SweepReport, Sweeper, SweeperConfig,
};
use hermit_handlers::finalization_support::{
    log_event, now_ms, positive, prefix_limits, HandlerError, DEFAULT_SWEEPER_MARGIN_SECONDS,
    ENV_SWEEPER_MARGIN_SECONDS,
};
use hermit_lambda_common::clients::Bridge;
use hermit_lambda_common::dynamo::{DynamoRunningTasks, DynamoTaskTable, TaskTypeLimits};
use hermit_lambda_common::registry::RuntimeRegistry;
use hermit_lambda_common::s3::S3PrefixSizer;
use hermit_lambda_common::LambdaEvent;
use hermit_registry::OutputAccess;
use hermit_store::{TaskStore, TaskTable};

/// Raises the R-OUT-02 alarm as an error log line with a top-level `event` field.
struct LogAlarm;

impl AlarmSink for LogAlarm {
    fn raise(&self, a: &PrefixAlarm) -> Result<(), SweepDependencyError> {
        log_event(&serde_json::json!({
            "event": "output_prefix_over_limit",
            "level": "ERROR",
            "task_id": a.task_id.to_string(),
            "objects": a.usage.objects,
            "bytes": a.usage.bytes,
            "max_objects": a.limits.max_objects,
            "max_total_bytes": a.limits.max_total_bytes,
        }));
        Ok(())
    }
}

#[derive(Clone)]
struct State {
    clients: Option<hermit_lambda_common::clients::Clients>,
    settings: Option<Arc<Settings>>,
}

struct Settings {
    task_table: String,
    output_bucket: String,
    registry_parameter: String,
    retention: Duration,
    config: SweeperConfig,
}

fn limits_for(registry: &RuntimeRegistry, task_type: &str) -> Option<TaskTypeLimits> {
    registry.get(task_type).map(|c| {
        let kind = if c.output_access == OutputAccess::None {
            OutputKind::None
        } else if c.output_keys.is_empty() {
            OutputKind::Prefix
        } else {
            OutputKind::FixedKeys
        };
        (c.timeout_seconds, kind)
    })
}

fn report_events(report: &SweepReport) {
    for (id, state) in &report.finalized {
        log_event(&serde_json::json!({
            "event": "sweeper_finalized",
            "task_id": id.to_string(),
            "state": format!("{state:?}"),
        }));
    }
    for (id, err) in &report.errors {
        tracing::error!(event = "sweep_task_error", task_id = %id, error = %err);
    }
}

async fn handle(
    state: State,
    _ev: LambdaEvent<serde_json::Value>,
) -> Result<serde_json::Value, HandlerError> {
    let (Some(c), Some(s)) = (state.clients, state.settings) else {
        tracing::error!(event = "misconfigured");
        return Err(HandlerError::Config);
    };
    let registry = Arc::new(
        RuntimeRegistry::load(&c.ssm, &s.registry_parameter)
            .await
            .map_err(|e| {
                tracing::error!(event = "registry_unavailable", error = %e);
                HandlerError::Registry
            })?,
    );
    Bridge::blocking(move || {
        let tasks = TaskStore::with_retention(
            DynamoTaskTable::new(c.dynamodb.clone(), &s.task_table, c.bridge.clone()),
            s.retention,
        )
        .map_err(|_| HandlerError::Config)?;
        let source = DynamoRunningTasks::new(
            c.dynamodb.clone(),
            &s.task_table,
            c.bridge.clone(),
            move |ty: &str| limits_for(&registry, ty),
        );
        let sizer = S3PrefixSizer::new(
            c.s3.clone(),
            &s.output_bucket,
            c.bridge.clone(),
            s.config.prefix_limits,
        );
        run_sweep(
            &Sweeper::new(tasks, source, sizer, LogAlarm, s.config),
            now_ms(),
        )
    })
    .await
    .map_err(|_| HandlerError::Internal)?
}

/// One sweep pass: logs what it did and turns per-task errors into a failed invocation.
fn run_sweep<T: TaskTable, R: RunningTaskSource, P: PrefixSizer, A: AlarmSink>(
    sweeper: &Sweeper<T, R, P, A>,
    now: Timestamp,
) -> Result<serde_json::Value, HandlerError> {
    let report = sweeper.sweep(now).map_err(|_| HandlerError::Dependency)?;
    report_events(&report);
    tracing::info!(
        event = "sweep_complete",
        finalized = report.finalized.len(),
        already_terminal = report.already_terminal.len(),
        alarmed = report.alarmed.len(),
        errors = report.errors.len()
    );
    // A per-task error means a task may have been left past its deadline: surface it so the
    // invocation shows as failed, after the whole pass has run.
    if report.errors.is_empty() {
        Ok(serde_json::json!({ "finalized": report.finalized.len() }))
    } else {
        Err(HandlerError::Dependency)
    }
}

fn load_settings(cfg: &hermit_lambda_common::config::CommonConfig) -> Option<Settings> {
    let get = |k: &str| std::env::var(k).ok();
    let margin = positive(
        &get,
        ENV_SWEEPER_MARGIN_SECONDS,
        DEFAULT_SWEEPER_MARGIN_SECONDS,
    )
    .ok()?;
    Some(Settings {
        task_table: cfg.task_table.clone(),
        output_bucket: cfg.output_bucket.clone(),
        registry_parameter: cfg.registry_parameter.clone(),
        retention: cfg.retention,
        config: SweeperConfig {
            margin: Duration::from_secs(margin),
            prefix_limits: prefix_limits(&get).ok()?,
        },
    })
}

#[tokio::main]
async fn main() -> Result<(), hermit_lambda_common::Error> {
    hermit_lambda_common::run(
        "sweeper",
        |cfg, c| {
            let settings = load_settings(&cfg).map(Arc::new);
            State {
                clients: settings.is_some().then_some(c),
                settings,
            }
        },
        handle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEXT: &str = r#"{"task_types":[
      {"id":"a","function":"arn:aws:lambda:us-east-1:111122223333:function:f","delivery":"s3",
       "output_access":"presigned","credentials":"none","timeout_seconds":60,"max_input_bytes":1,
       "input_mode":"inline","network":"none"},
      {"id":"k","function":"arn:aws:lambda:us-east-1:111122223333:function:k","delivery":"s3",
       "output_access":"presigned","credentials":"none","timeout_seconds":60,"max_input_bytes":1,
       "input_mode":"inline","network":"none","output_keys":["out.png","_status.json"]},
      {"id":"b","function":"arn:aws:lambda:us-east-1:111122223333:function:g","delivery":"stream",
       "output_access":"none","credentials":"none","timeout_seconds":30,"max_input_bytes":1,
       "input_mode":"inline","network":"none"}]}"#;

    #[test]
    fn registry_types_map_to_timeout_and_output_kind() {
        let r = RuntimeRegistry::parse(TEXT).unwrap();
        assert_eq!(limits_for(&r, "a"), Some((60, OutputKind::Prefix)));
        assert_eq!(limits_for(&r, "b"), Some((30, OutputKind::None)));
        assert_eq!(limits_for(&r, "k"), Some((60, OutputKind::FixedKeys)));
        assert_eq!(limits_for(&r, "c"), None);
    }

    // ---- Handler flow against fake adapters ----

    use std::collections::HashMap;
    use std::sync::Arc;

    use hermit_core::{Principal, TaskId, TaskState, TaskTypeId};
    use hermit_finalization::sweeper::{CauseHint, PrefixLimits, PrefixUsage, RunningTask};
    use hermit_store::memory::InMemoryTable;
    use hermit_store::{Item, TableError, TransitionWrite, WriteResult};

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

    struct Source(Result<Vec<RunningTask>, SweepDependencyError>);
    impl RunningTaskSource for Source {
        fn list_running(&self) -> Result<Vec<RunningTask>, SweepDependencyError> {
            self.0.clone()
        }
    }

    struct Sizer(HashMap<String, PrefixUsage>);
    impl PrefixSizer for Sizer {
        fn usage(&self, prefix: &str) -> Result<PrefixUsage, SweepDependencyError> {
            self.0
                .get(prefix)
                .copied()
                .ok_or_else(|| SweepDependencyError("no usage".into()))
        }
    }

    const T0: Timestamp = 1_000_000;

    fn config() -> SweeperConfig {
        SweeperConfig {
            margin: Duration::from_secs(60),
            prefix_limits: PrefixLimits {
                max_objects: 10,
                max_total_bytes: 1000,
            },
        }
    }

    /// A task `RUNNING` since `T0` with a 30 s timeout.
    fn running_task(tasks: &TaskStore<Shared>, output: OutputKind) -> RunningTask {
        let ty = TaskTypeId::parse("a").unwrap();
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
            cause: CauseHint::TimedOut,
        }
    }

    fn sweeper(
        table: &Arc<InMemoryTable>,
        source: Result<Vec<RunningTask>, SweepDependencyError>,
        sizer: Sizer,
    ) -> Sweeper<Shared, Source, Sizer, LogAlarm> {
        let tasks = TaskStore::new(Shared(table.clone()));
        Sweeper::new(tasks, Source(source), sizer, LogAlarm, config())
    }

    fn state_of(table: &Arc<InMemoryTable>, id: &TaskId) -> TaskState {
        TaskStore::new(Shared(table.clone()))
            .get(id, T0)
            .unwrap()
            .unwrap()
            .state()
            .unwrap()
    }

    const OVERDUE: Timestamp = T0 + 30_000 + 60_000 + 1;

    #[test]
    fn an_overdue_task_is_timed_out_and_the_invocation_succeeds() {
        let table = Arc::new(InMemoryTable::new());
        let t = running_task(&TaskStore::new(Shared(table.clone())), OutputKind::None);
        let s = sweeper(&table, Ok(vec![t.clone()]), Sizer(HashMap::new()));
        let out = run_sweep(&s, OVERDUE).unwrap();
        assert_eq!(out["finalized"], 1);
        assert_eq!(state_of(&table, &t.task_id), TaskState::TimedOut);
    }

    #[test]
    fn a_task_within_its_deadline_is_untouched() {
        let table = Arc::new(InMemoryTable::new());
        let t = running_task(&TaskStore::new(Shared(table.clone())), OutputKind::None);
        let s = sweeper(&table, Ok(vec![t.clone()]), Sizer(HashMap::new()));
        assert_eq!(run_sweep(&s, T0 + 1000).unwrap()["finalized"], 0);
        assert_eq!(state_of(&table, &t.task_id), TaskState::Running);
    }

    #[test]
    fn a_source_failure_fails_the_invocation() {
        let table = Arc::new(InMemoryTable::new());
        let s = sweeper(
            &table,
            Err(SweepDependencyError("index down".into())),
            Sizer(HashMap::new()),
        );
        assert_eq!(
            run_sweep(&s, OVERDUE).unwrap_err(),
            HandlerError::Dependency
        );
    }

    #[test]
    fn a_per_task_error_fails_the_invocation_after_the_pass() {
        // The prefix size query fails for the in-time task; the overdue one is still finalized.
        let table = Arc::new(InMemoryTable::new());
        let store = TaskStore::new(Shared(table.clone()));
        let overdue = running_task(&store, OutputKind::None);
        let mut fresh = running_task(&store, OutputKind::Prefix);
        fresh.running_since = OVERDUE;
        let s = sweeper(
            &table,
            Ok(vec![fresh, overdue.clone()]),
            Sizer(HashMap::new()),
        );
        assert_eq!(
            run_sweep(&s, OVERDUE).unwrap_err(),
            HandlerError::Dependency
        );
        assert_eq!(state_of(&table, &overdue.task_id), TaskState::TimedOut);
    }
}
