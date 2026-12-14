//! hermit-dispatcher: S3-delivery front end (R-DSP-01..03, R-TEN-01, R-CVM-07).
//!
//! `Dispatcher::dispatch` runs these steps in order:
//! 1. the task must still be `PENDING` and its tenant ID unretired (R-TEN-02);
//! 2. when the task type needs a session, the CVM vends it. A task that needs none never
//!    reaches the CVM (R-STR-07). Any CVM failure ends the task failed and the tenant is never
//!    invoked (R-CVM-07);
//! 3. the versioned envelope is built. `credentials` is present only when credentials were
//!    vended; `output` follows `output_access` (R-DSP-02);
//! 4. the tenant is invoked asynchronously with `TenantId = task_id` (R-DSP-01, R-TEN-01);
//! 5. only an HTTP 202 moves the task to `RUNNING`. Anything else ends it `FAILED`, which retires
//!    the tenant ID (R-DSP-03).
//!
//! The Lambda `Invoke` call sits behind [`TenantInvoker`]. Envelopes hold secrets, so nothing in
//! this crate logs or formats them, and errors carry fixed codes only.
//!
//! Invocation retry settings (zero retries, no destinations) are deploy-time configuration,
//! not per-dispatch (R-TEN-03).

use std::collections::BTreeMap;

use hermit_core::{
    Credentials, Delivery, Envelope, ErrorCode, HookTaskMetadata, InputRef, OutputAccess,
    OutputTarget, PresignedPostTarget, PresignedPutTarget, Principal, TaskId, TaskState,
    TaskTypeId, Timestamp, SCHEMA_VERSION,
};
use hermit_cvm::presign::{
    build_claim, build_post, KeyScope, PostSpec, PresignError, SigningSession, TargetContext,
};
use hermit_cvm::vend::{Clock, Cvm, CvmError, Session, VendConfig, VendTask};
use hermit_store::{StoreError, TaskStore, TaskTable, Transition};
use sha2::{Digest, Sha256};

/// Object name of the claim object under the task's output prefix.
pub const CLAIM_OBJECT: &str = "_started";

// ---------------------------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------------------------

/// Failure to reach Lambda at all. Fixed code; no service text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("lambda invoke failed")]
pub struct InvokeError;

/// Asynchronous Lambda invocation (`InvocationType = Event`). The real implementation lives with
/// the deployment glue.
pub trait TenantInvoker {
    /// Invokes `function` asynchronously with the Lambda tenant identifier set to `tenant_id`
    /// and returns the HTTP status Lambda answered with (202 when the event was accepted).
    fn invoke_async(
        &self,
        function: &str,
        tenant_id: &str,
        payload: &[u8],
    ) -> Result<u16, InvokeError>;
}

// ---------------------------------------------------------------------------------------------
// Inputs
// ---------------------------------------------------------------------------------------------

/// Task input as the dispatcher receives it. Never stored (R-OBS-01).
#[derive(Clone)]
pub enum TaskInput {
    Inline(Vec<u8>),
    /// `input_mode = s3`: a presigned GET and the pinned key, already prepared by the API.
    S3 {
        url: String,
        key: String,
        size: u64,
        sha256: String,
    },
}

impl std::fmt::Debug for TaskInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TaskInput(<redacted>)")
    }
}

#[derive(Debug, Clone)]
pub struct DispatchTask {
    pub task_id: TaskId,
    pub task_type: TaskTypeId,
    pub owner: Principal,
    pub input: TaskInput,
}

/// Size and content bounds for one presigned POST (R-OUT-07).
#[derive(Debug, Clone)]
pub struct ObjectLimits {
    pub min_bytes: u64,
    pub max_bytes: u64,
    pub content_type: Option<String>,
}

/// Declared output of a `presigned` task type (R-OUT-10).
#[derive(Debug, Clone)]
pub enum OutputLayout {
    /// A fixed set of object names under the task's output prefix. Include the completion
    /// marker `_status.json` here; the claim `_started` is issued separately.
    Keys(Vec<(String, ObjectLimits)>),
    /// Any key under the task's output prefix.
    Prefix(ObjectLimits),
}

/// Per-task-type dispatch configuration.
#[derive(Debug, Clone)]
pub struct DispatchConfig {
    /// Tenant Lambda function ARN.
    pub function: String,
    pub timeout_seconds: u32,
    pub vend: VendConfig,
    pub region: String,
    /// Requested lifetime of presigned targets; clamped to the signing session.
    pub presign_validity_seconds: u64,
    /// Required when `vend.output_access` is `Presigned`.
    pub output_layout: Option<OutputLayout>,
}

impl DispatchConfig {
    /// Whether the CVM is needed at all (R-STR-07): output access, or scoped credentials.
    pub fn needs_session(&self) -> bool {
        self.vend.output_access != OutputAccess::None
            || self.vend.credentials == Credentials::Scoped
    }
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DispatchError {
    /// The task is unknown, already dispatched, or retired. Nothing was done.
    #[error("task is not dispatchable")]
    NotDispatchable,
    /// The CVM refused. The task is failed and the tenant was not invoked.
    #[error("credential vending failed")]
    Cvm(CvmError),
    /// The envelope could not be built. The task is failed and the tenant was not invoked.
    #[error("envelope could not be built")]
    Envelope,
    /// Lambda did not accept the invocation. The task is failed and its tenant ID retired.
    #[error("invocation not accepted")]
    NotAccepted,
    /// The task store failed. The task may still be `PENDING` (the sweeper handles it).
    #[error("task store error")]
    Store(StoreError),
}

// ---------------------------------------------------------------------------------------------
// Dispatcher
// ---------------------------------------------------------------------------------------------

pub struct Dispatcher<'a, T: TaskTable> {
    pub store: &'a TaskStore<T>,
    pub cvm: &'a dyn Cvm,
    pub invoker: &'a dyn TenantInvoker,
    pub clock: &'a dyn Clock,
}

impl<T: TaskTable> Dispatcher<'_, T> {
    pub fn dispatch(
        &self,
        task: &DispatchTask,
        config: &DispatchConfig,
    ) -> Result<(), DispatchError> {
        let now = self.clock.now_ms();
        self.store
            .check_dispatchable(&task.task_id, now)
            .map_err(|e| match e {
                StoreError::Table(_) => DispatchError::Store(e),
                _ => DispatchError::NotDispatchable,
            })?;

        let (input_ref, input_bytes, input_size, input_sha256) = prepare_input(&task.input);

        // Vend only when a session is needed (R-STR-07). Fail closed on any error (R-CVM-07).
        let session = if config.needs_session() {
            let vend_task = VendTask {
                metadata: HookTaskMetadata {
                    task_id: task.task_id,
                    task_type: task.task_type.clone(),
                    owner: task.owner.to_string(),
                    delivery: Delivery::S3,
                    timeout_seconds: config.timeout_seconds,
                    input_size,
                    input_sha256,
                },
                input: if config.vend.pass_input {
                    input_bytes
                } else {
                    Vec::new()
                },
            };
            match self.cvm.vend(&vend_task, &config.vend) {
                Ok(s) => Some(s),
                Err(e) => {
                    self.fail(task, now)?;
                    return Err(DispatchError::Cvm(e));
                }
            }
        } else {
            None
        };

        if let Some(s) = &session {
            if self
                .store
                .record_hook_audit(&task.task_id, &s.audit, now)
                .is_err()
            {
                self.fail(task, now)?;
                return Err(DispatchError::Envelope);
            }
        }

        let envelope = match build_envelope(task, config, input_ref, session.as_ref(), now) {
            Ok(e) => e,
            Err(e) => {
                self.fail(task, now)?;
                return Err(e);
            }
        };
        let payload = match serde_json::to_vec(&envelope) {
            Ok(p) => p,
            Err(_) => {
                self.fail(task, now)?;
                return Err(DispatchError::Envelope);
            }
        };
        drop(envelope);

        // The tenant ID is the task ID and nothing else (R-TEN-01).
        match self
            .invoker
            .invoke_async(&config.function, &task.task_id.to_string(), &payload)
        {
            Ok(202) => {
                let at = self.clock.now_ms();
                self.store
                    .transition(&task.task_id, TaskState::Running, at, None)
                    .map(|_: Transition| ())
                    .map_err(DispatchError::Store)
            }
            Ok(_) | Err(InvokeError) => {
                self.fail(task, self.clock.now_ms())?;
                Err(DispatchError::NotAccepted)
            }
        }
    }

    /// Ends the task failed; a terminal state retires the tenant ID (R-TEN-02).
    fn fail(&self, task: &DispatchTask, at: Timestamp) -> Result<(), DispatchError> {
        self.store
            .transition(
                &task.task_id,
                TaskState::Failed,
                at,
                Some(ErrorCode::Internal),
            )
            .map(|_| ())
            .map_err(DispatchError::Store)
    }
}

fn prepare_input(input: &TaskInput) -> (InputRef, Vec<u8>, u64, String) {
    match input {
        TaskInput::Inline(bytes) => (
            InputRef::Inline {
                data_b64: base64_encode(bytes),
            },
            bytes.clone(),
            bytes.len() as u64,
            hex(&Sha256::digest(bytes)),
        ),
        TaskInput::S3 {
            url,
            key,
            size,
            sha256,
        } => (
            InputRef::S3 {
                url: url.clone(),
                key: key.clone(),
            },
            Vec::new(),
            *size,
            sha256.clone(),
        ),
    }
}

/// Builds the versioned envelope (R-DSP-02).
fn build_envelope(
    task: &DispatchTask,
    config: &DispatchConfig,
    input: InputRef,
    session: Option<&Session>,
    now_ms: Timestamp,
) -> Result<Envelope, DispatchError> {
    let credentials = session.and_then(|s| s.credentials.clone());
    let prefix = format!("outputs/{}/{}/", task.task_type, task.task_id);
    let output = match config.vend.output_access {
        OutputAccess::None => OutputTarget::None,
        OutputAccess::Scoped => {
            // The grant lives in the delivered credentials; the tenant needs both.
            if credentials.is_none() {
                return Err(DispatchError::Envelope);
            }
            OutputTarget::Scoped {
                bucket: config
                    .vend
                    .output_bucket
                    .clone()
                    .ok_or(DispatchError::Envelope)?,
                prefix,
            }
        }
        OutputAccess::Presigned => {
            let signer = session
                .and_then(|s| s.presign.as_ref())
                .ok_or(DispatchError::Envelope)?;
            presigned_output(config, signer, &prefix, now_ms)?
        }
    };
    Ok(Envelope {
        schema_version: SCHEMA_VERSION,
        task_id: task.task_id,
        task_type: task.task_type.clone(),
        input,
        output,
        credentials,
    })
}

fn presigned_output(
    config: &DispatchConfig,
    signer: &SigningSession,
    prefix: &str,
    now_ms: Timestamp,
) -> Result<OutputTarget, DispatchError> {
    let layout = config
        .output_layout
        .as_ref()
        .ok_or(DispatchError::Envelope)?;
    let ctx = TargetContext {
        bucket: config
            .vend
            .output_bucket
            .clone()
            .ok_or(DispatchError::Envelope)?,
        region: config.region.clone(),
        now: now_ms / 1000,
        validity_seconds: config.presign_validity_seconds,
    };
    let err = |_: PresignError| DispatchError::Envelope;

    // Create-if-absent is signed into the claim (R-OUT-09); the tenant must send the header.
    let claim_url = build_claim(signer, &ctx, &format!("{prefix}{CLAIM_OBJECT}"))
        .map_err(err)?
        .url;
    let claim = PresignedPutTarget {
        url: claim_url,
        headers: BTreeMap::from([("If-None-Match".to_owned(), "*".to_owned())]),
    };

    let specs: Vec<PostSpec> = match layout {
        OutputLayout::Keys(keys) => keys
            .iter()
            .filter(|(name, _)| name != CLAIM_OBJECT)
            .map(|(name, l)| post_spec(KeyScope::Exact(format!("{prefix}{name}")), l))
            .collect(),
        OutputLayout::Prefix(l) => vec![post_spec(KeyScope::Prefix(prefix.to_owned()), l)],
    };
    let mut objects = Vec::with_capacity(specs.len());
    for spec in &specs {
        let p = build_post(signer, &ctx, spec).map_err(err)?;
        objects.push(PresignedPostTarget {
            url: p.url.clone(),
            fields: p.fields.clone(),
        });
    }
    Ok(OutputTarget::Presigned { claim, objects })
}

fn post_spec(key: KeyScope, l: &ObjectLimits) -> PostSpec {
    PostSpec {
        key,
        min_bytes: l.min_bytes,
        max_bytes: l.max_bytes,
        content_type: l.content_type.clone(),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Standard padded base64 (RFC 4648).
fn base64_encode(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::wire::ScopedCredentials;
    use hermit_core::HookAudit;
    use hermit_store::memory::InMemoryTable;
    use proptest::prelude::*;
    use std::cell::{Cell, RefCell};

    const T0: Timestamp = 1_700_000_000_000;
    const FN_ARN: &str = "arn:aws:lambda:us-east-1:111122223333:function:tenant";

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> Timestamp {
            T0
        }
    }

    struct FakeInvoker {
        status: Result<u16, InvokeError>,
        calls: RefCell<Vec<(String, String, Vec<u8>)>>,
    }
    impl FakeInvoker {
        fn new(status: Result<u16, InvokeError>) -> Self {
            Self {
                status,
                calls: RefCell::new(Vec::new()),
            }
        }
    }
    impl TenantInvoker for FakeInvoker {
        fn invoke_async(&self, f: &str, t: &str, p: &[u8]) -> Result<u16, InvokeError> {
            self.calls
                .borrow_mut()
                .push((f.into(), t.into(), p.to_vec()));
            self.status
        }
    }

    struct FakeCvm {
        result: Result<(), CvmError>,
        calls: Cell<u32>,
    }
    impl FakeCvm {
        fn ok() -> Self {
            Self {
                result: Ok(()),
                calls: Cell::new(0),
            }
        }
    }
    impl Cvm for FakeCvm {
        fn vend(&self, task: &VendTask, config: &VendConfig) -> Result<Session, CvmError> {
            self.calls.set(self.calls.get() + 1);
            self.result.clone()?;
            let creds = (config.output_access == OutputAccess::Scoped
                || config.credentials == Credentials::Scoped)
                .then(|| ScopedCredentials {
                    access_key_id: "AKIDEXAMPLE".into(),
                    secret_access_key: "secret".into(),
                    session_token: "token".into(),
                    expiration: "2023-11-14T23:13:20Z".into(),
                });
            let id = task.metadata.task_id;
            let presign = (config.output_access == OutputAccess::Presigned).then(|| {
                SigningSession::new(
                    "AKIDEXAMPLE",
                    "secret",
                    "token",
                    T0 / 1000 + 900,
                    format!("outputs/{}/{}/", task.metadata.task_type, id),
                )
                .unwrap()
            });
            Ok(Session {
                credentials: creds,
                presign,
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

    fn vend_config(output: OutputAccess, creds: Credentials) -> VendConfig {
        VendConfig {
            output_access: output,
            credentials: creds,
            base_role_arn: Some("arn:aws:iam::111122223333:role/base".into()),
            output_bucket: Some("hermit-output".into()),
            hook: hermit_cvm::vend::HookRef::Builtin,
            scope_down_config: serde_json::Value::Null,
            pass_input: false,
            relax_task_id_scoping: false,
            base_role_max_session_seconds: 3600,
        }
    }

    fn config(output: OutputAccess, creds: Credentials) -> DispatchConfig {
        let limits = ObjectLimits {
            min_bytes: 0,
            max_bytes: 1024,
            content_type: None,
        };
        DispatchConfig {
            function: FN_ARN.into(),
            timeout_seconds: 60,
            vend: vend_config(output, creds),
            region: "us-east-1".into(),
            presign_validity_seconds: 600,
            output_layout: Some(OutputLayout::Keys(vec![
                ("out.png".into(), limits.clone()),
                ("_status.json".into(), limits),
            ])),
        }
    }

    type Store = TaskStore<InMemoryTable>;

    fn new_task(store: &Store) -> DispatchTask {
        let t = DispatchTask {
            task_id: TaskId::new(),
            task_type: TaskTypeId::parse("screenshot").unwrap(),
            owner: Principal::parse("arn:aws:iam::123456789012:user/alice").unwrap(),
            input: TaskInput::Inline(b"hello".to_vec()),
        };
        store
            .create(t.task_id, t.task_type.clone(), t.owner.clone(), T0)
            .unwrap();
        t
    }

    fn state(store: &Store, t: &DispatchTask) -> TaskState {
        store.get(&t.task_id, T0).unwrap().unwrap().state().unwrap()
    }

    fn run(
        cfg: &DispatchConfig,
        cvm: &FakeCvm,
        inv: &FakeInvoker,
    ) -> (Store, DispatchTask, Result<(), DispatchError>) {
        let store = Store::new(InMemoryTable::new());
        let task = new_task(&store);
        let r = Dispatcher {
            store: &store,
            cvm,
            invoker: inv,
            clock: &FixedClock,
        }
        .dispatch(&task, cfg);
        (store, task, r)
    }

    fn sent(inv: &FakeInvoker) -> (String, serde_json::Value) {
        let calls = inv.calls.borrow();
        assert_eq!(calls.len(), 1);
        (
            calls[0].1.clone(),
            serde_json::from_slice(&calls[0].2).unwrap(),
        )
    }

    #[test]
    fn credential_less_task_skips_the_cvm_and_has_no_credentials() {
        let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Ok(202)));
        let (store, task, r) = run(&config(OutputAccess::None, Credentials::None), &cvm, &inv);
        assert_eq!(r, Ok(()));
        assert_eq!(cvm.calls.get(), 0);
        let (tenant, env) = sent(&inv);
        assert_eq!(tenant, task.task_id.to_string());
        assert_eq!(env["schema_version"], 1);
        assert_eq!(env["output"]["kind"], "none");
        assert_eq!(env["input"]["data_b64"], "aGVsbG8=");
        assert!(env.get("credentials").is_none());
        assert_eq!(state(&store, &task), TaskState::Running);
    }

    #[test]
    fn scoped_output_delivers_credentials_and_prefix() {
        let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Ok(202)));
        let (store, task, r) = run(
            &config(OutputAccess::Scoped, Credentials::Scoped),
            &cvm,
            &inv,
        );
        assert_eq!(r, Ok(()));
        let (_, env) = sent(&inv);
        assert_eq!(env["output"]["kind"], "scoped");
        assert_eq!(env["output"]["bucket"], "hermit-output");
        assert_eq!(
            env["output"]["prefix"],
            format!("outputs/screenshot/{}/", task.task_id)
        );
        assert_eq!(env["credentials"]["access_key_id"], "AKIDEXAMPLE");
        assert_eq!(state(&store, &task), TaskState::Running);
        let rec = store.get(&task.task_id, T0).unwrap().unwrap();
        assert!(rec.hook_audit.is_some());
    }

    #[test]
    fn presigned_output_has_claim_and_objects_but_no_credentials() {
        let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Ok(202)));
        let (_, task, r) = run(
            &config(OutputAccess::Presigned, Credentials::None),
            &cvm,
            &inv,
        );
        assert_eq!(r, Ok(()));
        let (_, env) = sent(&inv);
        assert!(env.get("credentials").is_none());
        let out = &env["output"];
        assert_eq!(out["kind"], "presigned");
        let claim_url = out["claim"]["url"].as_str().unwrap();
        assert!(claim_url.contains(&format!("outputs/screenshot/{}/_started", task.task_id)));
        assert_eq!(out["claim"]["headers"]["If-None-Match"], "*");
        let objs = out["objects"].as_array().unwrap();
        assert_eq!(objs.len(), 2);
        assert_eq!(
            objs[0]["fields"]["key"],
            format!("outputs/screenshot/{}/out.png", task.task_id)
        );
    }

    #[test]
    fn cvm_failure_fails_the_task_and_never_invokes_the_tenant() {
        let cvm = FakeCvm {
            result: Err(CvmError::HookTimeout),
            calls: Cell::new(0),
        };
        let inv = FakeInvoker::new(Ok(202));
        let (store, task, r) = run(
            &config(OutputAccess::Scoped, Credentials::Scoped),
            &cvm,
            &inv,
        );
        assert_eq!(r, Err(DispatchError::Cvm(CvmError::HookTimeout)));
        assert!(inv.calls.borrow().is_empty());
        assert_eq!(state(&store, &task), TaskState::Failed);
        assert_eq!(store.is_retired(&task.task_id, T0), Ok(true));
    }

    #[test]
    fn missing_presigned_layout_fails_closed() {
        let mut cfg = config(OutputAccess::Presigned, Credentials::None);
        cfg.output_layout = None;
        let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Ok(202)));
        let (store, task, r) = run(&cfg, &cvm, &inv);
        assert_eq!(r, Err(DispatchError::Envelope));
        assert!(inv.calls.borrow().is_empty());
        assert_eq!(state(&store, &task), TaskState::Failed);
    }

    #[test]
    fn invoke_transport_error_fails_and_retires() {
        let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Err(InvokeError)));
        let (store, task, r) = run(&config(OutputAccess::None, Credentials::None), &cvm, &inv);
        assert_eq!(r, Err(DispatchError::NotAccepted));
        assert_eq!(state(&store, &task), TaskState::Failed);
        assert_eq!(store.is_retired(&task.task_id, T0), Ok(true));
    }

    #[test]
    fn a_dispatched_task_cannot_be_dispatched_again() {
        let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Ok(202)));
        let cfg = config(OutputAccess::None, Credentials::None);
        let (store, task, _) = run(&cfg, &cvm, &inv);
        let d = Dispatcher {
            store: &store,
            cvm: &cvm,
            invoker: &inv,
            clock: &FixedClock,
        };
        assert_eq!(d.dispatch(&task, &cfg), Err(DispatchError::NotDispatchable));
        assert_eq!(inv.calls.borrow().len(), 1);
    }

    #[test]
    fn base64_known_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64_encode(i.as_bytes()), o);
        }
    }

    proptest! {
        /// Only HTTP 202 leaves a task RUNNING; every other status fails and retires it.
        /// **Validates: Requirements R-DSP-03**
        #[test]
        fn only_202_sets_running(status in 100u16..600) {
            let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Ok(status)));
            let (store, task, r) = run(&config(OutputAccess::None, Credentials::None), &cvm, &inv);
            if status == 202 {
                prop_assert_eq!(r, Ok(()));
                prop_assert_eq!(state(&store, &task), TaskState::Running);
            } else {
                prop_assert_eq!(r, Err(DispatchError::NotAccepted));
                prop_assert_eq!(state(&store, &task), TaskState::Failed);
                prop_assert_eq!(store.is_retired(&task.task_id, T0), Ok(true));
            }
        }

        /// The tenant ID is always the task ID.
        /// **Validates: Requirements R-TEN-01, R-DSP-01**
        #[test]
        fn tenant_id_equals_task_id(_n in 0u8..8) {
            let (cvm, inv) = (FakeCvm::ok(), FakeInvoker::new(Ok(202)));
            let (_, task, _) = run(&config(OutputAccess::None, Credentials::None), &cvm, &inv);
            let (tenant, env) = sent(&inv);
            prop_assert_eq!(&tenant, &task.task_id.to_string());
            prop_assert_eq!(env["task_id"].as_str().unwrap(), tenant);
        }
    }
}
