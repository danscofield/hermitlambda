//! `dispatcher` Lambda handler (R-DSP-01, R-DSP-03, R-TEN-01).
//!
//! The API invokes this function for `delivery = s3` tasks. The handler loads the registry,
//! then runs `Dispatcher::dispatch` on a blocking thread: optional CVM vend, envelope build,
//! asynchronous cross-account invoke of the tenant function with `TenantId = task_id`, and
//! `RUNNING` only on HTTP 202. Library logic is unchanged; this file only wires adapters.
//!
//! Event (JSON):
//! `{"task_id", "task_type", "owner", "input": {"kind":"inline","data_b64"} |
//! {"kind":"s3","url","key","size","sha256"}}`. The event holds the input and, for S3 input, a
//! presigned URL, so it is never logged or formatted.
#[path = "../delivery_support.rs"]
mod delivery_support;

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use delivery_support::{vend_config, DeliveryError, DeliverySettings, PRESIGN_VALIDITY_SECONDS};
use hermit_core::{Principal, TaskId, TaskTypeId};
use hermit_cvm::vend::{Clock, Cvm, SystemClock};
use hermit_dispatcher::{
    DispatchConfig, DispatchError, DispatchTask, Dispatcher, TaskInput, TenantInvoker,
};
use hermit_lambda_common::clients::{Bridge, Clients};
use hermit_lambda_common::config::{self, CommonConfig};
use hermit_lambda_common::cvm_client::LambdaCvm;
use hermit_lambda_common::dynamo::DynamoTaskTable;
use hermit_lambda_common::invoke::LambdaTenantInvoker;
use hermit_lambda_common::registry::RuntimeRegistry;
use hermit_lambda_common::LambdaEvent;
use hermit_store::{TaskStore, TaskTable};
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DispatchEvent {
    task_id: TaskId,
    task_type: TaskTypeId,
    owner: Principal,
    input: EventInput,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum EventInput {
    Inline {
        data_b64: String,
    },
    S3 {
        url: String,
        key: String,
        size: u64,
        sha256: String,
    },
}

impl EventInput {
    fn into_input(self) -> Result<TaskInput, DeliveryError> {
        Ok(match self {
            EventInput::Inline { data_b64 } => TaskInput::Inline(
                STANDARD
                    .decode(data_b64)
                    .map_err(|_| DeliveryError::InvalidRequest)?,
            ),
            EventInput::S3 {
                url,
                key,
                size,
                sha256,
            } => TaskInput::S3 {
                url,
                key,
                size,
                sha256,
            },
        })
    }
}

#[derive(Clone)]
struct State {
    clients: Clients,
    cfg: Arc<CommonConfig>,
    settings: Arc<DeliverySettings>,
    cvm_function: Arc<String>,
}

fn dispatch_config(
    event: &DispatchEvent,
    registry: &RuntimeRegistry,
    settings: &DeliverySettings,
    output_bucket: &str,
) -> Result<DispatchConfig, DeliveryError> {
    let tt = registry
        .get(event.task_type.as_str())
        .ok_or(DeliveryError::InvalidRequest)?;
    if tt.delivery != hermit_registry::Delivery::S3 {
        return Err(DeliveryError::InvalidRequest);
    }
    Ok(DispatchConfig {
        function: tt.function.clone(),
        timeout_seconds: tt.timeout_seconds,
        vend: vend_config(tt, settings, output_bucket),
        region: settings.region.clone(),
        presign_validity_seconds: PRESIGN_VALIDITY_SECONDS,
        output_layout: (tt.output_access == hermit_registry::OutputAccess::Presigned)
            .then(|| settings.output_layout(tt)),
    })
}

/// Runs one dispatch over the given ports, mapping failures to the fixed handler errors.
fn run_dispatch<T: TaskTable>(
    store: &TaskStore<T>,
    cvm: &dyn Cvm,
    invoker: &dyn TenantInvoker,
    clock: &dyn Clock,
    task: &DispatchTask,
    config: &DispatchConfig,
) -> Result<(), DeliveryError> {
    Dispatcher {
        store,
        cvm,
        invoker,
        clock,
    }
    .dispatch(task, config)
    .map_err(map_error)
}

fn map_error(e: DispatchError) -> DeliveryError {
    match e {
        DispatchError::NotDispatchable => DeliveryError::NotDispatchable,
        DispatchError::Store(_) => DeliveryError::Dependency,
        DispatchError::Cvm(_) | DispatchError::Envelope | DispatchError::NotAccepted => {
            DeliveryError::DispatchFailed
        }
    }
}

async fn handle(
    s: State,
    ev: LambdaEvent<DispatchEvent>,
) -> Result<serde_json::Value, DeliveryError> {
    let event = ev.payload;
    let registry = RuntimeRegistry::load(&s.clients.ssm, &s.cfg.registry_parameter)
        .await
        .map_err(|_| DeliveryError::Registry)?;
    let config = dispatch_config(&event, &registry, &s.settings, &s.cfg.output_bucket)?;
    let task = DispatchTask {
        task_id: event.task_id,
        task_type: event.task_type,
        owner: event.owner,
        input: event.input.into_input()?,
    };
    let task_id = task.task_id;
    let outcome = Bridge::blocking(move || {
        let bridge = s.clients.bridge.clone();
        let store = TaskStore::with_retention(
            DynamoTaskTable::new(
                s.clients.dynamodb.clone(),
                s.cfg.task_table.clone(),
                bridge.clone(),
            ),
            s.cfg.retention,
        )
        .map_err(|_| DeliveryError::Config)?;
        let cvm = LambdaCvm::new(
            s.clients.lambda.clone(),
            bridge.clone(),
            s.cvm_function.as_str(),
        );
        let invoker = LambdaTenantInvoker::new(s.clients.lambda.clone(), bridge);
        run_dispatch(&store, &cvm, &invoker, &SystemClock, &task, &config)
    })
    .await
    .map_err(|_| DeliveryError::Dependency)?;
    match outcome {
        Ok(()) => {
            tracing::info!(task_id = %task_id, "task dispatched");
            Ok(serde_json::json!({ "status": "dispatched" }))
        }
        Err(e) => {
            tracing::warn!(task_id = %task_id, error = %e, "dispatch did not complete");
            Err(e)
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), hermit_lambda_common::Error> {
    hermit_lambda_common::run(
        "dispatcher",
        |cfg: CommonConfig, clients: Clients| {
            let settings = DeliverySettings::from_env();
            let cvm = config::need(&cfg.cvm_function, config::ENV_CVM_FUNCTION);
            // A misconfigured function must fail closed on every event, not panic at start.
            let (settings, cvm) = match (settings, cvm) {
                (Ok(s), Ok(c)) => (s, c),
                _ => {
                    tracing::error!("dispatcher is misconfigured");
                    std::process::exit(1);
                }
            };
            State {
                clients,
                cfg: Arc::new(cfg),
                settings: Arc::new(settings),
                cvm_function: Arc::new(cvm),
            }
        },
        handle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGISTRY: &str = r#"{"task_types":[
      {"id":"screenshot","function":"arn:aws:lambda:us-east-1:111122223333:function:f",
       "delivery":"s3","output_access":"presigned","credentials":"none","timeout_seconds":60,
       "max_input_bytes":1024,"input_mode":"inline","network":"none",
       "base_role":"arn:aws:iam::999999999999:role/base","output_bucket":"arn:aws:s3:::b"},
      {"id":"live","function":"arn:aws:lambda:us-east-1:111122223333:function:g",
       "delivery":"stream","output_access":"none","credentials":"none","timeout_seconds":60,
       "max_input_bytes":1024,"input_mode":"inline","network":"none",
       "max_stream_bytes":1000,"idle_timeout_seconds":10}]}"#;

    fn event(task_type: &str, input: serde_json::Value) -> DispatchEvent {
        serde_json::from_value(serde_json::json!({
            "task_id": TaskId::new().to_string(),
            "task_type": task_type,
            "owner": "arn:aws:iam::123456789012:role/caller",
            "input": input,
        }))
        .unwrap()
    }

    fn state_parts() -> (RuntimeRegistry, DeliverySettings) {
        (
            RuntimeRegistry::parse(REGISTRY).unwrap(),
            DeliverySettings::load(|k| (k == "AWS_REGION").then(|| "us-east-1".to_owned()))
                .unwrap(),
        )
    }

    #[test]
    fn inline_input_decodes_and_bad_base64_is_rejected() {
        let ok = event(
            "screenshot",
            serde_json::json!({"kind":"inline","data_b64":"YWJj"}),
        );
        assert!(matches!(ok.input.into_input(), Ok(TaskInput::Inline(b)) if b == b"abc"));
        let bad = event(
            "screenshot",
            serde_json::json!({"kind":"inline","data_b64":"!!"}),
        );
        assert!(matches!(
            bad.input.into_input(),
            Err(DeliveryError::InvalidRequest)
        ));
    }

    #[test]
    fn unknown_event_fields_are_rejected() {
        let r: Result<DispatchEvent, _> = serde_json::from_value(serde_json::json!({
            "task_id": TaskId::new().to_string(), "task_type": "screenshot",
            "owner": "arn:aws:iam::123456789012:role/caller",
            "input": {"kind":"inline","data_b64":""}, "extra": 1
        }));
        assert!(r.is_err());
    }

    #[test]
    fn dispatch_errors_map_to_fixed_handler_errors() {
        assert_eq!(
            map_error(DispatchError::NotDispatchable),
            DeliveryError::NotDispatchable
        );
        assert_eq!(
            map_error(DispatchError::NotAccepted),
            DeliveryError::DispatchFailed
        );
        assert_eq!(
            map_error(DispatchError::Envelope),
            DeliveryError::DispatchFailed
        );
    }

    #[test]
    fn registry_lookup_requires_s3_delivery_and_sets_the_layout_for_presigned() {
        let (reg, settings) = state_parts();
        let cfg = CommonConfig {
            task_table: "t".into(),
            output_bucket: "bucket-name".into(),
            registry_parameter: "p".into(),
            retention: std::time::Duration::from_secs(60),
            hook_function: None,
            cvm_function: Some("cvm".into()),
            finalizer_function: None,
            dispatcher_function: None,
            streamer_function: None,
        };
        let tt = reg.get("screenshot").unwrap();
        let vend = vend_config(tt, &settings, &cfg.output_bucket);
        assert_eq!(vend.output_bucket.as_deref(), Some("bucket-name"));
        assert!(matches!(
            settings.output_layout(tt),
            hermit_dispatcher::OutputLayout::Prefix(_)
        ));
        let mut fixed = tt.clone();
        fixed.output_keys = vec!["screenshot.png".into(), "_status.json".into()];
        let hermit_dispatcher::OutputLayout::Keys(keys) = settings.output_layout(&fixed) else {
            panic!("a declared key set gives a fixed layout");
        };
        let names: Vec<_> = keys.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["screenshot.png", "_status.json"]);
        // Wrong delivery for this handler.
        assert_eq!(
            reg.get("live").unwrap().delivery,
            hermit_registry::Delivery::Stream
        );
    }

    // ---- Handler flow against fake adapters (in-memory table, fake CVM, fake tenant invoker) ----

    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use hermit_core::{HookAudit, TaskState, Timestamp};
    use hermit_cvm::presign::SigningSession;
    use hermit_cvm::vend::{CvmError, Session, VendConfig, VendTask};
    use hermit_dispatcher::InvokeError;
    use hermit_store::memory::InMemoryTable;

    const T0: Timestamp = 1_700_000_000_000;

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> Timestamp {
            T0
        }
    }

    struct FakeCvm {
        refuse: bool,
    }
    impl Cvm for FakeCvm {
        fn vend(&self, task: &VendTask, _: &VendConfig) -> Result<Session, CvmError> {
            if self.refuse {
                return Err(CvmError::HookFailed);
            }
            let m = &task.metadata;
            Ok(Session {
                credentials: None,
                presign: Some(
                    SigningSession::new(
                        "AKIDEXAMPLE",
                        "secret",
                        "token",
                        T0 / 1000 + 900,
                        format!("outputs/{}/{}/", m.task_type, m.task_id),
                    )
                    .unwrap(),
                ),
                expires_at: T0 + 900_000,
                audit: HookAudit {
                    hook_id: "builtin".into(),
                    hook_version: "1".into(),
                    api_version: 1,
                    session_policy_sha256: "ab".repeat(32),
                    session_tags: BTreeMap::new(),
                    issued_at: T0,
                    expires_at: T0 + 900_000,
                },
            })
        }
    }

    struct FakeInvoker {
        status: Result<u16, InvokeError>,
        calls: RefCell<Vec<(String, String)>>,
        payloads: RefCell<Vec<Vec<u8>>>,
    }
    impl TenantInvoker for FakeInvoker {
        fn invoke_async(&self, f: &str, tenant: &str, p: &[u8]) -> Result<u16, InvokeError> {
            self.calls.borrow_mut().push((f.into(), tenant.into()));
            self.payloads.borrow_mut().push(p.to_vec());
            self.status
        }
    }

    struct Fixture {
        store: TaskStore<InMemoryTable>,
        event: DispatchEvent,
        config: DispatchConfig,
    }

    fn fixture() -> Fixture {
        let (reg, settings) = state_parts();
        let ev = event(
            "screenshot",
            serde_json::json!({"kind":"inline","data_b64":"YWJj"}),
        );
        let config = dispatch_config(&ev, &reg, &settings, "bucket-name").unwrap();
        let store = TaskStore::new(InMemoryTable::new());
        store
            .create(ev.task_id, ev.task_type.clone(), ev.owner.clone(), T0)
            .unwrap();
        Fixture {
            store,
            event: ev,
            config,
        }
    }

    fn run(
        f: Fixture,
        cvm: &FakeCvm,
        inv: &FakeInvoker,
    ) -> (Result<(), DeliveryError>, TaskState, TaskId) {
        let id = f.event.task_id;
        let task = DispatchTask {
            task_id: id,
            task_type: f.event.task_type,
            owner: f.event.owner,
            input: f.event.input.into_input().unwrap(),
        };
        let r = run_dispatch(&f.store, cvm, inv, &FixedClock, &task, &f.config);
        let state = f.store.get(&id, T0).unwrap().unwrap().state().unwrap();
        (r, state, id)
    }

    fn invoker(status: Result<u16, InvokeError>) -> FakeInvoker {
        FakeInvoker {
            status,
            calls: RefCell::new(Vec::new()),
            payloads: RefCell::new(Vec::new()),
        }
    }

    #[test]
    fn success_invokes_the_tenant_with_the_task_id_and_marks_running() {
        let inv = invoker(Ok(202));
        let (r, state, id) = run(fixture(), &FakeCvm { refuse: false }, &inv);
        assert_eq!(r, Ok(()));
        assert_eq!(state, TaskState::Running);
        let calls = inv.calls.borrow();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].1, id.to_string());
        assert!(calls[0].0.ends_with(":function:f"));
    }

    /// The envelope for a declared key set has the claim plus one exact-key POST per name
    /// (`envelope.schema.json`, `output.kind = presigned`).
    #[test]
    fn declared_output_keys_give_exact_key_posts_in_the_envelope() {
        let mut f = fixture();
        let (_, settings) = state_parts();
        let mut tt = RuntimeRegistry::parse(REGISTRY)
            .unwrap()
            .get("screenshot")
            .unwrap()
            .clone();
        tt.output_keys = vec!["screenshot.png".into(), "_status.json".into()];
        f.config.output_layout = Some(settings.output_layout(&tt));
        let inv = invoker(Ok(202));
        let (r, _, id) = run(f, &FakeCvm { refuse: false }, &inv);
        assert_eq!(r, Ok(()));
        let env: serde_json::Value = serde_json::from_slice(&inv.payloads.borrow()[0]).unwrap();
        let out = &env["output"];
        let prefix = format!("outputs/screenshot/{id}/");
        assert_eq!(out["kind"], "presigned");
        assert!(out["claim"]["url"].as_str().unwrap().contains("_started"));
        let mut keys: Vec<String> = out["objects"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["fields"]["key"].as_str().unwrap().to_owned())
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                format!("{prefix}_status.json"),
                format!("{prefix}screenshot.png")
            ]
        );
        assert!(env.get("credentials").is_none_or(|c| c.is_null()));
    }

    #[test]
    fn cvm_refusal_fails_the_task_and_never_invokes_the_tenant() {
        let inv = invoker(Ok(202));
        let (r, state, _) = run(fixture(), &FakeCvm { refuse: true }, &inv);
        assert_eq!(r, Err(DeliveryError::DispatchFailed));
        assert_eq!(state, TaskState::Failed);
        assert!(inv.calls.borrow().is_empty());
    }

    #[test]
    fn a_non_202_or_failed_invoke_fails_the_task() {
        for status in [Ok(500), Err(InvokeError)] {
            let inv = invoker(status);
            let (r, state, _) = run(fixture(), &FakeCvm { refuse: false }, &inv);
            assert_eq!(r, Err(DeliveryError::DispatchFailed));
            assert_eq!(state, TaskState::Failed);
        }
    }

    #[test]
    fn a_task_that_was_already_dispatched_is_not_dispatched_again() {
        let f = fixture();
        let inv = invoker(Ok(202));
        let id = f.event.task_id;
        let task = DispatchTask {
            task_id: id,
            task_type: f.event.task_type.clone(),
            owner: f.event.owner.clone(),
            input: TaskInput::Inline(vec![]),
        };
        let cvm = FakeCvm { refuse: false };
        assert!(run_dispatch(&f.store, &cvm, &inv, &FixedClock, &task, &f.config).is_ok());
        assert_eq!(
            run_dispatch(&f.store, &cvm, &inv, &FixedClock, &task, &f.config),
            Err(DeliveryError::NotDispatchable)
        );
        assert_eq!(inv.calls.borrow().len(), 1);
    }

    #[test]
    fn unknown_and_stream_task_types_are_invalid_requests() {
        let (reg, settings) = state_parts();
        let inline = serde_json::json!({"kind":"inline","data_b64":""});
        for ty in ["nope", "live"] {
            let ev = event(ty, inline.clone());
            assert!(matches!(
                dispatch_config(&ev, &reg, &settings, "b"),
                Err(DeliveryError::InvalidRequest)
            ));
        }
    }

    /// The exact payload shape `api.rs` sends (pinned by its own test of the same literal).
    #[test]
    fn parses_the_payload_the_api_sends() {
        let _: DispatchEvent = serde_json::from_value(serde_json::json!({
            "task_id": "00000000-0000-4000-8000-000000000001", "task_type": "screenshot",
            "owner": "arn:aws:iam::123456789012:role/caller",
            "input": {"kind": "inline", "data_b64": "YWJj"},
        }))
        .unwrap();
    }
}
