//! hermit-streamer: stream-delivery front end (R-STR-01..06, R-STR-08, R-STR-09, R-API-10).
//!
//! `Streamer::stream` runs these steps in order:
//! 1. the task must still be `PENDING` and its tenant ID unretired (R-TEN-02);
//! 2. the caller connection is opened with a fixed content type and the `task_id` is sent before
//!    any tenant byte (R-API-10, R-STR-04);
//! 3. when the task type needs a session the CVM vends it; a task that needs none never reaches
//!    the CVM (R-STR-07). A CVM failure ends the task failed and the tenant is never invoked;
//! 4. the task moves to `RUNNING` and the tenant is invoked once with response streaming and
//!    `TenantId = task_id` (R-STR-01, R-TEN-01);
//! 5. bytes are forwarded opaquely through one fixed-size buffer. A blocking write to the caller
//!    is the backpressure: no further read happens until the write returns (R-STR-02, R-STR-04).
//!    Bytes are never parsed, stored, or written to S3;
//! 6. `max_stream_bytes`, `idle_timeout_seconds`, and `timeout_seconds` are checked on every
//!    iteration. A breach stops forwarding, aborts the caller connection and ends the task
//!    (R-STR-03);
//! 7. the stream's terminal event sets the state. For `output_access != none` the finalizer
//!    copies results before `SUCCEEDED` (R-STR-05, R-DSP-08). A caller that goes away first
//!    yields `CLIENT_DISCONNECTED`.
//!
//! The tenant invocation is never cancelled and never retried (R-STR-06, R-STR-09): exactly one
//! [`StreamInvoker::invoke_stream`] call is made per task, and implementations must disable
//! automatic client retries ([`STREAM_INVOKE_MAX_ATTEMPTS`]). Lambda `InvokeWithResponseStream`,
//! the caller connection, and envelope building sit behind traits; nothing in this crate logs or
//! formats envelopes, credentials, or streamed bytes.
use std::time::Duration;

use hermit_core::{
    Credentials, Delivery, ErrorCode, HookTaskMetadata, OutputAccess, Principal, TaskId, TaskState,
    TaskTypeId, Timestamp,
};
use hermit_cvm::vend::{Clock, Cvm, Session, VendConfig, VendTask};
use hermit_finalization::finalizer::{FinalizeError, Finalized, Finalizer, ObjectStore, Outcome};
use hermit_store::{StoreError, TaskStore, TaskTable};

/// Fixed response content type (R-STR-04). The streamed bytes are opaque.
pub const STREAM_CONTENT_TYPE: &str = "application/octet-stream";
/// Attempts the Lambda client may make for one invocation (R-STR-09). Adapters must configure
/// their SDK client with exactly this many (no automatic retries).
pub const STREAM_INVOKE_MAX_ATTEMPTS: u32 = 1;
/// Lambda's hard function timeout, in seconds.
pub const MAX_FUNCTION_TIMEOUT_SECONDS: u32 = 15 * 60;
/// Default size of the single forwarding buffer.
pub const DEFAULT_BUFFER_BYTES: usize = 16 * 1024;

// ---------------------------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------------------------

/// Failure to start the Lambda invocation. Fixed code; no service text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("lambda streaming invoke failed")]
pub struct InvokeError;

/// One result of reading the tenant's response stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRead {
    /// `n` bytes were written to the front of the caller's buffer.
    Data(usize),
    /// Nothing arrived within the requested wait.
    Idle,
    /// The terminal event. `function_error` is true when Lambda reported a function error.
    End { function_error: bool },
    /// The transport broke before a terminal event.
    Broken,
}

/// The tenant's response stream.
pub trait TenantStream {
    /// Reads at most `buf.len()` bytes, waiting at most `wait`.
    fn read(&mut self, buf: &mut [u8], wait: Duration) -> StreamRead;
}

/// Lambda `InvokeWithResponseStream`. The real implementation lives with the deployment glue.
pub trait StreamInvoker {
    /// Starts one synchronous streaming invocation with the Lambda tenant identifier set to
    /// `tenant_id`. Must make a single attempt ([`STREAM_INVOKE_MAX_ATTEMPTS`]).
    fn invoke_stream(
        &self,
        function: &str,
        tenant_id: &str,
        payload: &[u8],
    ) -> Result<Box<dyn TenantStream>, InvokeError>;
}

/// The caller connection, as provided by the API's stream-delivery path.
pub trait CallerSink {
    /// Starts the response with `content_type` and sends `task_id` ahead of any other byte.
    fn open(&mut self, content_type: &'static str, task_id: &TaskId) -> Result<(), Disconnected>;
    /// Writes all of `bytes`, blocking until the caller accepts them (backpressure).
    fn write(&mut self, bytes: &[u8]) -> Result<(), Disconnected>;
    /// False once the caller has gone away.
    fn is_open(&self) -> bool;
    /// Ends the response normally.
    fn finish(&mut self);
    /// Closes the connection abnormally so the caller sees a truncated or failed stream.
    fn abort(&mut self);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("caller disconnected")]
pub struct Disconnected;

/// Builds the tenant payload (the versioned envelope) from the task and any vended session.
/// The dispatcher owns the envelope layout; wiring passes the same builder to both.
pub trait EnvelopeSource {
    fn build(
        &self,
        task: &StreamTask,
        config: &StreamConfig,
        session: Option<&Session>,
        now: Timestamp,
    ) -> Result<Vec<u8>, EnvelopeError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("envelope could not be built")]
pub struct EnvelopeError;

/// Terminal handling for a stream that ended on its own (R-DSP-08). Implemented by
/// [`Finalizer`].
pub trait StreamFinalizer {
    fn finalize(
        &self,
        task_id: &TaskId,
        outcome: Outcome,
        copy_results: bool,
        now: Timestamp,
    ) -> Result<Finalized, FinalizeError>;
}

impl<T: TaskTable, S: ObjectStore> StreamFinalizer for Finalizer<T, S> {
    fn finalize(
        &self,
        task_id: &TaskId,
        outcome: Outcome,
        copy_results: bool,
        now: Timestamp,
    ) -> Result<Finalized, FinalizeError> {
        Finalizer::finalize(self, task_id, outcome, copy_results, now)
    }
}

// ---------------------------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------------------------

/// Per-task-type stream limits (R-STR-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    pub max_stream_bytes: u64,
    pub idle_timeout_seconds: u32,
    pub timeout_seconds: u32,
}

#[derive(Debug, Clone)]
pub struct StreamConfig {
    /// Tenant Lambda function ARN.
    pub function: String,
    pub vend: VendConfig,
    pub limits: StreamLimits,
    /// Size of the one forwarding buffer; the only buffering the streamer does (R-STR-04).
    pub buffer_bytes: usize,
}

impl StreamConfig {
    /// Whether the CVM is needed at all (R-STR-07).
    pub fn needs_session(&self) -> bool {
        self.vend.output_access != OutputAccess::None
            || self.vend.credentials == Credentials::Scoped
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TimeoutConfigError {
    #[error("streamer function timeout must be at least the task timeout plus the margin")]
    TooShort,
    #[error("streamer function timeout must not exceed 15 minutes")]
    TooLong,
}

/// R-STR-08: `task_timeout + margin <= function_timeout <= 15 min`.
pub fn check_streamer_timeout(
    function_timeout_seconds: u32,
    task_timeout_seconds: u32,
    margin_seconds: u32,
) -> Result<(), TimeoutConfigError> {
    if function_timeout_seconds > MAX_FUNCTION_TIMEOUT_SECONDS {
        return Err(TimeoutConfigError::TooLong);
    }
    let needed = u64::from(task_timeout_seconds) + u64::from(margin_seconds);
    if u64::from(function_timeout_seconds) < needed {
        return Err(TimeoutConfigError::TooShort);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Inputs, outputs, errors
// ---------------------------------------------------------------------------------------------

/// Task input as the streamer receives it. Never stored (R-OBS-01) and never formatted.
#[derive(Clone)]
pub struct StreamTask {
    pub task_id: TaskId,
    pub task_type: TaskTypeId,
    pub owner: Principal,
    pub input_size: u64,
    pub input_sha256: String,
    /// Inline input bytes for the hook; empty for `input_mode = s3`. Read only when the task
    /// type's `pass_input` is set.
    pub input: Vec<u8>,
}

impl std::fmt::Debug for StreamTask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StreamTask(<redacted>)")
    }
}

/// How a stream ended. The task is terminal in every case except `Skipped`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEnd {
    Succeeded,
    /// The tenant reported failure, the copy failed, or the transport broke.
    Failed(ErrorCode),
    /// `max_stream_bytes` was exceeded: `FAILED` with `OUTPUT_TOO_LARGE`.
    ByteLimit,
    /// `idle_timeout_seconds` or `timeout_seconds` elapsed: `TIMED_OUT`.
    TimedOut,
    ClientDisconnected,
    /// The task was no longer `RUNNING` when the stream ended (swept or finalized elsewhere).
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StreamError {
    /// The task is unknown, already dispatched, or retired. Nothing was done.
    #[error("task is not dispatchable")]
    NotDispatchable,
    /// The CVM refused. The task is failed and the tenant was not invoked.
    #[error("credential vending failed")]
    Cvm,
    #[error("envelope could not be built")]
    Envelope,
    /// Lambda did not start the invocation. The task is failed; there is no retry.
    #[error("invocation not started")]
    NotStarted,
    #[error("task store error")]
    Store(StoreError),
    #[error("finalizer error")]
    Finalize(FinalizeError),
}

// ---------------------------------------------------------------------------------------------
// Streamer
// ---------------------------------------------------------------------------------------------

pub struct Streamer<'a, T: TaskTable> {
    pub store: &'a TaskStore<T>,
    pub cvm: &'a dyn Cvm,
    pub invoker: &'a dyn StreamInvoker,
    pub envelopes: &'a dyn EnvelopeSource,
    pub finalizer: &'a dyn StreamFinalizer,
    pub clock: &'a dyn Clock,
}

impl<T: TaskTable> Streamer<'_, T> {
    pub fn stream(
        &self,
        task: &StreamTask,
        config: &StreamConfig,
        caller: &mut dyn CallerSink,
    ) -> Result<StreamEnd, StreamError> {
        let id = &task.task_id;
        let now = self.clock.now_ms();
        self.store
            .check_dispatchable(id, now)
            .map_err(|e| match e {
                StoreError::Table(_) => StreamError::Store(e),
                _ => StreamError::NotDispatchable,
            })?;

        // The task_id reaches the caller before anything else (R-API-10).
        if caller.open(STREAM_CONTENT_TYPE, id).is_err() {
            self.set(id, TaskState::ClientDisconnected, None)?;
            return Ok(StreamEnd::ClientDisconnected);
        }

        let session = if config.needs_session() {
            let vend_task = VendTask {
                metadata: HookTaskMetadata {
                    task_id: *id,
                    task_type: task.task_type.clone(),
                    owner: task.owner.to_string(),
                    delivery: Delivery::Stream,
                    timeout_seconds: config.limits.timeout_seconds,
                    input_size: task.input_size,
                    input_sha256: task.input_sha256.clone(),
                },
                input: if config.vend.pass_input {
                    task.input.clone()
                } else {
                    Vec::new()
                },
            };
            match self.cvm.vend(&vend_task, &config.vend) {
                Ok(s) => Some(s),
                Err(_) => return self.fail_before_invoke(id, caller, StreamError::Cvm),
            }
        } else {
            None
        };
        if let Some(s) = &session {
            if self.store.record_hook_audit(id, &s.audit, now).is_err() {
                return self.fail_before_invoke(id, caller, StreamError::Envelope);
            }
        }
        let payload = match self.envelopes.build(task, config, session.as_ref(), now) {
            Ok(p) => p,
            Err(EnvelopeError) => {
                return self.fail_before_invoke(id, caller, StreamError::Envelope)
            }
        };
        drop(session);

        self.store
            .transition(id, TaskState::Running, self.clock.now_ms(), None)
            .map_err(StreamError::Store)?;

        // One attempt only; a failure is final (R-STR-09, R-TEN-02).
        let mut stream =
            match self
                .invoker
                .invoke_stream(&config.function, &id.to_string(), &payload)
            {
                Ok(s) => s,
                Err(InvokeError) => {
                    return self.fail_before_invoke(id, caller, StreamError::NotStarted)
                }
            };
        drop(payload);

        self.forward(id, config, &mut *stream, caller)
        // `stream` is dropped here. The invocation is not cancelled (R-STR-06).
    }

    fn forward(
        &self,
        id: &TaskId,
        config: &StreamConfig,
        stream: &mut dyn TenantStream,
        caller: &mut dyn CallerSink,
    ) -> Result<StreamEnd, StreamError> {
        let limits = &config.limits;
        let total_ms = u64::from(limits.timeout_seconds) * 1000;
        let idle_ms = u64::from(limits.idle_timeout_seconds) * 1000;
        let start = self.clock.now_ms();
        let mut last_data = start;
        let mut forwarded: u64 = 0;
        // The one buffer; its capacity bounds memory regardless of stream length (R-STR-04).
        let mut buf = vec![0u8; config.buffer_bytes.max(1)];

        loop {
            if !caller.is_open() {
                return self.disconnected(id, caller);
            }
            let now = self.clock.now_ms();
            let total_left = total_ms.saturating_sub(now.saturating_sub(start));
            let idle_left = idle_ms.saturating_sub(now.saturating_sub(last_data));
            if total_left == 0 || idle_left == 0 {
                return self.limit(
                    id,
                    caller,
                    StreamEnd::TimedOut,
                    TaskState::TimedOut,
                    Some(ErrorCode::Timeout),
                );
            }
            let wait = Duration::from_millis(total_left.min(idle_left));
            match stream.read(&mut buf, wait) {
                StreamRead::Data(0) | StreamRead::Idle => {}
                StreamRead::Data(n) => {
                    let n = n.min(buf.len());
                    let room = limits.max_stream_bytes.saturating_sub(forwarded);
                    // Forward only what fits, then stop (R-STR-03).
                    let take = usize::try_from(room).map_or(n, |r| r.min(n));
                    if take > 0 && caller.write(&buf[..take]).is_err() {
                        return self.disconnected(id, caller);
                    }
                    forwarded += take as u64;
                    if take < n {
                        return self.limit(
                            id,
                            caller,
                            StreamEnd::ByteLimit,
                            TaskState::Failed,
                            Some(ErrorCode::OutputTooLarge),
                        );
                    }
                    last_data = self.clock.now_ms();
                }
                StreamRead::End { function_error } => {
                    let outcome = if function_error {
                        Outcome::Error(None)
                    } else {
                        Outcome::Ok
                    };
                    let copy = config.vend.output_access != OutputAccess::None;
                    let done = self
                        .finalizer
                        .finalize(id, outcome, copy, self.clock.now_ms())
                        .map_err(StreamError::Finalize)?;
                    return Ok(match done {
                        Finalized::Succeeded => {
                            caller.finish();
                            StreamEnd::Succeeded
                        }
                        Finalized::Failed(code) => {
                            caller.abort();
                            StreamEnd::Failed(code)
                        }
                        Finalized::Skipped => {
                            caller.finish();
                            StreamEnd::Skipped
                        }
                    });
                }
                StreamRead::Broken => {
                    caller.abort();
                    self.set(id, TaskState::Failed, Some(ErrorCode::Internal))?;
                    return Ok(StreamEnd::Failed(ErrorCode::Internal));
                }
            }
        }
    }

    fn disconnected(
        &self,
        id: &TaskId,
        caller: &mut dyn CallerSink,
    ) -> Result<StreamEnd, StreamError> {
        caller.abort();
        self.set(id, TaskState::ClientDisconnected, None)?;
        Ok(StreamEnd::ClientDisconnected)
    }

    fn limit(
        &self,
        id: &TaskId,
        caller: &mut dyn CallerSink,
        end: StreamEnd,
        state: TaskState,
        code: Option<ErrorCode>,
    ) -> Result<StreamEnd, StreamError> {
        caller.abort();
        self.set(id, state, code)?;
        Ok(end)
    }

    /// Ends the task failed before the tenant ran; a terminal state retires the tenant ID.
    fn fail_before_invoke(
        &self,
        id: &TaskId,
        caller: &mut dyn CallerSink,
        err: StreamError,
    ) -> Result<StreamEnd, StreamError> {
        caller.abort();
        self.set(id, TaskState::Failed, Some(ErrorCode::Internal))?;
        Err(err)
    }

    fn set(&self, id: &TaskId, to: TaskState, code: Option<ErrorCode>) -> Result<(), StreamError> {
        self.store
            .transition(id, to, self.clock.now_ms(), code)
            .map(|_| ())
            .map_err(StreamError::Store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_cvm::vend::{CvmError, HookRef};
    use hermit_store::memory::InMemoryTable;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::rc::Rc;

    const T0: Timestamp = 1_700_000_000_000;

    #[derive(Clone)]
    struct TestClock(Rc<Cell<u64>>);
    impl Clock for TestClock {
        fn now_ms(&self) -> Timestamp {
            self.0.get()
        }
    }

    enum Step {
        Data(Vec<u8>),
        Idle(u64),
        End(bool),
    }
    struct ScriptStream {
        steps: VecDeque<Step>,
        clock: Rc<Cell<u64>>,
        max_read: Rc<Cell<usize>>,
    }
    impl TenantStream for ScriptStream {
        fn read(&mut self, buf: &mut [u8], _wait: Duration) -> StreamRead {
            self.max_read.set(self.max_read.get().max(buf.len()));
            match self.steps.pop_front() {
                Some(Step::Data(mut d)) => {
                    let n = d.len().min(buf.len());
                    buf[..n].copy_from_slice(&d[..n]);
                    if n < d.len() {
                        self.steps.push_front(Step::Data(d.split_off(n)));
                    }
                    StreamRead::Data(n)
                }
                Some(Step::Idle(ms)) => {
                    self.clock.set(self.clock.get() + ms);
                    StreamRead::Idle
                }
                Some(Step::End(e)) => StreamRead::End { function_error: e },
                None => StreamRead::Broken,
            }
        }
    }

    struct FakeInvoker {
        steps: RefCell<Option<VecDeque<Step>>>,
        fail: bool,
        calls: RefCell<Vec<(String, String)>>,
        clock: Rc<Cell<u64>>,
        max_read: Rc<Cell<usize>>,
    }
    impl StreamInvoker for FakeInvoker {
        fn invoke_stream(
            &self,
            f: &str,
            t: &str,
            _p: &[u8],
        ) -> Result<Box<dyn TenantStream>, InvokeError> {
            self.calls.borrow_mut().push((f.into(), t.into()));
            if self.fail {
                return Err(InvokeError);
            }
            Ok(Box::new(ScriptStream {
                steps: self.steps.borrow_mut().take().unwrap_or_default(),
                clock: self.clock.clone(),
                max_read: self.max_read.clone(),
            }))
        }
    }

    #[derive(Default)]
    struct FakeCaller {
        events: Vec<String>,
        bytes: Vec<u8>,
        disconnect_after: Option<usize>,
        open: bool,
    }
    impl CallerSink for FakeCaller {
        fn open(&mut self, ct: &'static str, id: &TaskId) -> Result<(), Disconnected> {
            assert_eq!(ct, STREAM_CONTENT_TYPE);
            self.events.push(format!("open:{id}"));
            self.open = true;
            Ok(())
        }
        fn write(&mut self, b: &[u8]) -> Result<(), Disconnected> {
            if self
                .disconnect_after
                .is_some_and(|n| self.bytes.len() + b.len() > n)
            {
                self.open = false;
                return Err(Disconnected);
            }
            self.events.push("write".into());
            self.bytes.extend_from_slice(b);
            Ok(())
        }
        fn is_open(&self) -> bool {
            self.open
        }
        fn finish(&mut self) {
            self.events.push("finish".into());
        }
        fn abort(&mut self) {
            self.events.push("abort".into());
        }
    }

    struct FakeCvm {
        ok: bool,
        calls: Cell<u32>,
    }
    impl Cvm for FakeCvm {
        fn vend(&self, _: &VendTask, _: &VendConfig) -> Result<Session, CvmError> {
            self.calls.set(self.calls.get() + 1);
            if !self.ok {
                return Err(CvmError::HookFailed);
            }
            Ok(Session {
                credentials: None,
                presign: None,
                expires_at: T0 + 900_000,
                audit: hermit_core::HookAudit {
                    hook_id: "builtin".into(),
                    hook_version: "1".into(),
                    api_version: 1,
                    session_policy_sha256: "ab".repeat(32),
                    session_tags: Default::default(),
                    issued_at: T0,
                    expires_at: T0 + 900_000,
                },
            })
        }
    }

    struct FakeEnvelopes;
    impl EnvelopeSource for FakeEnvelopes {
        fn build(
            &self,
            _: &StreamTask,
            _: &StreamConfig,
            _: Option<&Session>,
            _: Timestamp,
        ) -> Result<Vec<u8>, EnvelopeError> {
            Ok(b"{}".to_vec())
        }
    }

    /// Finalizer double that records what the streamer asked for and mirrors the real one.
    struct FakeFinalizer<'a> {
        store: &'a TaskStore<InMemoryTable>,
        copy_fails: bool,
        calls: RefCell<Vec<(bool, bool)>>,
    }
    impl StreamFinalizer for FakeFinalizer<'_> {
        fn finalize(
            &self,
            id: &TaskId,
            o: Outcome,
            copy: bool,
            now: Timestamp,
        ) -> Result<Finalized, FinalizeError> {
            self.calls
                .borrow_mut()
                .push((matches!(o, Outcome::Ok), copy));
            let (to, code, r) = match o {
                Outcome::Ok if !(copy && self.copy_fails) => {
                    (TaskState::Succeeded, None, Finalized::Succeeded)
                }
                Outcome::Ok => (
                    TaskState::Failed,
                    Some(ErrorCode::Internal),
                    Finalized::Failed(ErrorCode::Internal),
                ),
                Outcome::Error(_) => (
                    TaskState::Failed,
                    Some(ErrorCode::Internal),
                    Finalized::Failed(ErrorCode::Internal),
                ),
            };
            self.store.transition(id, to, now, code)?;
            Ok(r)
        }
    }

    struct Rig {
        store: TaskStore<InMemoryTable>,
        clock: TestClock,
        id: TaskId,
        task: StreamTask,
    }
    fn rig() -> Rig {
        let store = TaskStore::new(InMemoryTable::new());
        let id = TaskId::new();
        let ty = TaskTypeId::parse("chat").unwrap();
        let owner = Principal::parse("arn:aws:iam::123456789012:role/caller").unwrap();
        store.create(id, ty.clone(), owner.clone(), T0).unwrap();
        let task = StreamTask {
            task_id: id,
            task_type: ty,
            owner,
            input_size: 0,
            input_sha256: String::new(),
            input: vec![],
        };
        Rig {
            store,
            clock: TestClock(Rc::new(Cell::new(T0))),
            id,
            task,
        }
    }
    fn config(output: OutputAccess, creds: Credentials) -> StreamConfig {
        StreamConfig {
            function: "arn:aws:lambda:us-east-1:1:function:t".into(),
            vend: VendConfig {
                output_access: output,
                credentials: creds,
                base_role_arn: None,
                output_bucket: None,
                hook: HookRef::Builtin,
                scope_down_config: serde_json::Value::Null,
                pass_input: false,
                relax_task_id_scoping: false,
                base_role_max_session_seconds: 3600,
            },
            limits: StreamLimits {
                max_stream_bytes: 100,
                idle_timeout_seconds: 5,
                timeout_seconds: 30,
            },
            buffer_bytes: 8,
        }
    }
    struct Out {
        res: Result<StreamEnd, StreamError>,
        caller: FakeCaller,
        calls: Vec<(String, String)>,
        max_read: usize,
        cvm_calls: u32,
        fin_calls: Vec<(bool, bool)>,
        state: Option<TaskState>,
    }
    fn run(
        r: &Rig,
        cfg: &StreamConfig,
        steps: Vec<Step>,
        caller: FakeCaller,
        invoke_fails: bool,
        cvm_ok: bool,
        copy_fails: bool,
    ) -> Out {
        let max_read = Rc::new(Cell::new(0));
        let inv = FakeInvoker {
            steps: RefCell::new(Some(steps.into())),
            fail: invoke_fails,
            calls: RefCell::new(vec![]),
            clock: r.clock.0.clone(),
            max_read: max_read.clone(),
        };
        let cvm = FakeCvm {
            ok: cvm_ok,
            calls: Cell::new(0),
        };
        let fin = FakeFinalizer {
            store: &r.store,
            copy_fails,
            calls: RefCell::new(vec![]),
        };
        let s = Streamer {
            store: &r.store,
            cvm: &cvm,
            invoker: &inv,
            envelopes: &FakeEnvelopes,
            finalizer: &fin,
            clock: &r.clock,
        };
        let mut caller = caller;
        let res = s.stream(&r.task, cfg, &mut caller);
        Out {
            res,
            caller,
            calls: inv.calls.into_inner(),
            max_read: max_read.get(),
            cvm_calls: cvm.calls.get(),
            fin_calls: fin.calls.into_inner(),
            state: r.store.get(&r.id, T0).unwrap().unwrap().state(),
        }
    }
    fn caller() -> FakeCaller {
        FakeCaller::default()
    }
    fn data(n: usize) -> Step {
        Step::Data(vec![7u8; n])
    }

    #[test]
    fn task_id_is_sent_first_and_bytes_forwarded_through_the_fixed_buffer() {
        let r = rig();
        let cfg = config(OutputAccess::None, Credentials::None);
        let o = run(
            &r,
            &cfg,
            vec![data(20), Step::End(false)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.res, Ok(StreamEnd::Succeeded));
        assert_eq!(o.caller.events[0], format!("open:{}", r.id));
        assert_eq!(o.caller.events.last().unwrap(), "finish");
        assert_eq!(o.caller.bytes.len(), 20);
        assert_eq!(o.max_read, 8, "reads never exceed the fixed buffer");
        assert_eq!(o.calls, vec![(cfg.function.clone(), r.id.to_string())]);
        assert_eq!(o.state, Some(TaskState::Succeeded));
        assert_eq!(o.fin_calls, vec![(true, false)]);
    }

    #[test]
    fn credential_less_output_less_task_never_calls_cvm() {
        let r = rig();
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::None),
            vec![Step::End(false)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.cvm_calls, 0);
        assert!(o.res.is_ok());
    }

    #[test]
    fn cvm_failure_fails_task_without_invoking_tenant() {
        let r = rig();
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::Scoped),
            vec![],
            caller(),
            false,
            false,
            false,
        );
        assert_eq!(o.res, Err(StreamError::Cvm));
        assert!(o.calls.is_empty());
        assert_eq!(o.state, Some(TaskState::Failed));
        assert_eq!(o.caller.events.last().unwrap(), "abort");
    }

    #[test]
    fn byte_limit_stops_forwarding_at_the_limit_and_aborts() {
        let r = rig();
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::None),
            vec![data(60), data(60), data(60)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.res, Ok(StreamEnd::ByteLimit));
        assert_eq!(o.caller.bytes.len(), 100);
        assert_eq!(o.caller.events.last().unwrap(), "abort");
        assert_eq!(o.state, Some(TaskState::Failed));
    }

    #[test]
    fn idle_timeout_aborts_and_times_out() {
        let r = rig();
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::None),
            vec![data(4), Step::Idle(5000), data(4)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.res, Ok(StreamEnd::TimedOut));
        assert_eq!(o.caller.bytes.len(), 4);
        assert_eq!(o.state, Some(TaskState::TimedOut));
    }

    #[test]
    fn total_timeout_aborts_even_when_data_keeps_flowing() {
        let r = rig();
        let steps = vec![
            data(1),
            Step::Idle(4000),
            data(1),
            Step::Idle(4000),
            data(1),
            Step::Idle(4000),
            data(1),
            Step::Idle(4000),
            data(1),
            Step::Idle(4000),
            data(1),
            Step::Idle(4000),
            data(1),
            Step::Idle(4000),
            data(1),
        ];
        let mut cfg = config(OutputAccess::None, Credentials::None);
        cfg.limits.timeout_seconds = 10;
        let o = run(&r, &cfg, steps, caller(), false, true, false);
        assert_eq!(o.res, Ok(StreamEnd::TimedOut));
        assert!(o.caller.bytes.len() <= 3);
    }

    #[test]
    fn caller_disconnect_sets_client_disconnected_without_retry() {
        let r = rig();
        let mut c = caller();
        c.disconnect_after = Some(8);
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::None),
            vec![data(20), Step::End(false)],
            c,
            false,
            true,
            false,
        );
        assert_eq!(o.res, Ok(StreamEnd::ClientDisconnected));
        assert_eq!(o.state, Some(TaskState::ClientDisconnected));
        assert_eq!(o.calls.len(), 1);
    }

    #[test]
    fn output_access_follows_finalizer_copy_before_succeeded() {
        let r = rig();
        let cfg = config(OutputAccess::Scoped, Credentials::None);
        let o = run(
            &r,
            &cfg,
            vec![data(3), Step::End(false)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.res, Ok(StreamEnd::Succeeded));
        assert_eq!(o.cvm_calls, 1);
        assert_eq!(o.fin_calls, vec![(true, true)]);
        assert_eq!(o.state, Some(TaskState::Succeeded));
    }

    #[test]
    fn failed_copy_aborts_caller_and_never_succeeds() {
        let r = rig();
        let cfg = config(OutputAccess::Scoped, Credentials::None);
        let o = run(
            &r,
            &cfg,
            vec![Step::End(false)],
            caller(),
            false,
            true,
            true,
        );
        assert_eq!(o.res, Ok(StreamEnd::Failed(ErrorCode::Internal)));
        assert_eq!(o.state, Some(TaskState::Failed));
        assert_eq!(o.caller.events.last().unwrap(), "abort");
    }

    #[test]
    fn tenant_error_event_fails_task() {
        let r = rig();
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::None),
            vec![Step::End(true)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.res, Ok(StreamEnd::Failed(ErrorCode::Internal)));
        assert_eq!(o.state, Some(TaskState::Failed));
    }

    #[test]
    fn invoke_failure_fails_task_and_is_not_retried() {
        let r = rig();
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::None),
            vec![],
            caller(),
            true,
            true,
            false,
        );
        assert_eq!(o.res, Err(StreamError::NotStarted));
        assert_eq!(o.calls.len(), 1);
        assert_eq!(o.state, Some(TaskState::Failed));
    }

    #[test]
    fn broken_transport_fails_without_retry() {
        let r = rig();
        let o = run(
            &r,
            &config(OutputAccess::None, Credentials::None),
            vec![data(2)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.res, Ok(StreamEnd::Failed(ErrorCode::Internal)));
        assert_eq!(o.calls.len(), 1);
    }

    #[test]
    fn second_stream_for_same_task_is_refused() {
        let r = rig();
        let cfg = config(OutputAccess::None, Credentials::None);
        run(
            &r,
            &cfg,
            vec![Step::End(false)],
            caller(),
            false,
            true,
            false,
        );
        let o = run(
            &r,
            &cfg,
            vec![Step::End(false)],
            caller(),
            false,
            true,
            false,
        );
        assert_eq!(o.res, Err(StreamError::NotDispatchable));
        assert!(o.calls.is_empty());
    }

    #[test]
    fn function_timeout_bounds() {
        assert_eq!(check_streamer_timeout(900, 840, 60), Ok(()));
        assert_eq!(
            check_streamer_timeout(900, 841, 60),
            Err(TimeoutConfigError::TooShort)
        );
        assert_eq!(
            check_streamer_timeout(901, 10, 5),
            Err(TimeoutConfigError::TooLong)
        );
        assert_eq!(check_streamer_timeout(15, 10, 5), Ok(()));
    }
}
