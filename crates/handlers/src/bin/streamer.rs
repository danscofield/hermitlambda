//! `streamer` Lambda handler (R-STR-01..R-STR-05, R-TEN-01).
//!
//! The API invokes this function with `InvokeWithResponseStream` for `delivery = stream` tasks.
//! The handler loads the registry and checks the task is dispatchable, then returns a
//! response-streaming Lambda response at once. A blocking thread runs `Streamer::stream`:
//! optional CVM vend, `RUNNING`, one `InvokeWithResponseStream` of the tenant function with
//! `TenantId = task_id`, and forwarding through the library's single fixed buffer. A write into
//! the response channel waits until the runtime has taken the previous chunk, which is the
//! backpressure; nothing is stored or parsed (R-STR-02). Limits and the terminal state are the
//! library's (R-STR-03, R-STR-05).
//!
//! Response body: the first bytes are the `task_id` (36 characters) and a newline, written
//! before any tenant byte (R-API-10); everything after is the tenant's stream, unmodified.
//! Headers are fixed: `application/octet-stream`, `Content-Disposition: attachment`, `nosniff`.
//!
//! Event (JSON): `{"task_id", "task_type", "owner", "input_b64"}`. The input is never logged.
#[path = "../delivery_support.rs"]
mod delivery_support;
#[path = "../stream_envelope.rs"]
mod stream_envelope;

use std::cell::RefCell;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use delivery_support::{vend_config, DeliveryError, DeliverySettings, PRESIGN_VALIDITY_SECONDS};
use hermit_core::{Principal, TaskId, TaskTypeId};
use hermit_cvm::vend::{Clock, SystemClock};
use hermit_lambda_common::clients::{Bridge, Clients};
use hermit_lambda_common::config::{self, CommonConfig};
use hermit_lambda_common::cvm_client::LambdaCvm;
use hermit_lambda_common::dynamo::DynamoTaskTable;
use hermit_lambda_common::finalizer_client::LambdaStreamFinalizer;
use hermit_lambda_common::registry::RuntimeRegistry;
use hermit_lambda_common::stream_invoke::LambdaStreamInvoker;
use hermit_lambda_common::LambdaEvent;
use hermit_store::{StoreError, TaskStore, TaskTable};
use hermit_streamer::{
    CallerSink, Disconnected, StreamConfig, StreamEnd, StreamLimits, StreamTask, Streamer,
    DEFAULT_BUFFER_BYTES, STREAM_CONTENT_TYPE,
};
use lambda_runtime::streaming::Sender;
use lambda_runtime::streaming::{channel, Body, Response};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use stream_envelope::StreamEnvelopes;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StreamEvent {
    task_id: TaskId,
    task_type: TaskTypeId,
    owner: Principal,
    #[serde(default)]
    input_b64: String,
}

#[derive(Clone)]
struct State {
    clients: Clients,
    cfg: Arc<CommonConfig>,
    settings: Arc<DeliverySettings>,
    cvm_function: Arc<String>,
    finalizer_function: Arc<String>,
}

/// The caller connection: the response body channel of the Lambda runtime.
struct ChannelSink {
    tx: RefCell<Option<Sender>>,
    bridge: Bridge,
}

impl ChannelSink {
    fn new(tx: Sender, bridge: Bridge) -> Self {
        ChannelSink {
            tx: RefCell::new(Some(tx)),
            bridge,
        }
    }
}

impl CallerSink for ChannelSink {
    fn open(&mut self, content_type: &'static str, task_id: &TaskId) -> Result<(), Disconnected> {
        // The content type is fixed in the response prelude before the body starts.
        if content_type != STREAM_CONTENT_TYPE {
            return Err(Disconnected);
        }
        self.write(format!("{task_id}\n").as_bytes())
    }

    fn write(&mut self, bytes: &[u8]) -> Result<(), Disconnected> {
        let mut guard = self.tx.borrow_mut();
        let tx = guard.as_mut().ok_or(Disconnected)?;
        // Waits until the runtime has accepted the previous chunk.
        if self
            .bridge
            .run(tx.send_data(Bytes::copy_from_slice(bytes)))
            .is_err()
        {
            *guard = None;
            return Err(Disconnected);
        }
        Ok(())
    }

    fn is_open(&self) -> bool {
        let mut guard = self.tx.borrow_mut();
        match guard.as_mut() {
            None => false,
            Some(tx) => {
                let mut cx = Context::from_waker(Waker::noop());
                !matches!(tx.poll_ready(&mut cx), Poll::Ready(Err(_)))
            }
        }
    }

    fn finish(&mut self) {
        // Dropping the sender ends the body normally.
        self.tx.borrow_mut().take();
    }

    fn abort(&mut self) {
        if let Some(tx) = self.tx.borrow_mut().take() {
            tx.abort();
        }
    }
}

fn stream_config(
    tt: &hermit_registry::TaskTypeConfig,
    settings: &DeliverySettings,
    output_bucket: &str,
) -> Result<StreamConfig, DeliveryError> {
    // A stream task type must declare its limits; missing ones fail closed (R-STR-03).
    let (Some(max_stream_bytes), Some(idle_timeout_seconds)) =
        (tt.max_stream_bytes, tt.idle_timeout_seconds)
    else {
        return Err(DeliveryError::Config);
    };
    Ok(StreamConfig {
        function: tt.function.clone(),
        vend: vend_config(tt, settings, output_bucket),
        limits: StreamLimits {
            max_stream_bytes,
            idle_timeout_seconds,
            timeout_seconds: tt.timeout_seconds,
        },
        buffer_bytes: DEFAULT_BUFFER_BYTES,
    })
}

fn open_store(s: &State) -> Result<TaskStore<DynamoTaskTable>, DeliveryError> {
    TaskStore::with_retention(
        DynamoTaskTable::new(
            s.clients.dynamodb.clone(),
            s.cfg.task_table.clone(),
            s.clients.bridge.clone(),
        ),
        s.cfg.retention,
    )
    .map_err(|_| DeliveryError::Config)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Fixed prelude: content type, attachment disposition, no sniffing (R-STR-04).
fn response(body: Body) -> Response<Body> {
    let mut r = Response::from(body);
    let h = &mut r.metadata_prelude.headers;
    h.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(STREAM_CONTENT_TYPE),
    );
    h.insert(
        http::header::CONTENT_DISPOSITION,
        http::HeaderValue::from_static("attachment"),
    );
    h.insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        http::HeaderValue::from_static("nosniff"),
    );
    r
}

/// Runs one stream over the given ports. Library failures abort the caller themselves.
fn stream_task<T: TaskTable>(
    streamer: &Streamer<'_, T>,
    task: &StreamTask,
    config: &StreamConfig,
    sink: &mut dyn CallerSink,
) -> Result<StreamEnd, DeliveryError> {
    streamer.stream(task, config, sink).map_err(|e| {
        tracing::warn!(task_id = %task.task_id, error = %e, "stream did not complete");
        DeliveryError::DispatchFailed
    })
}

/// Runs the delivery on a blocking thread and always ends the response.
fn run_stream(
    s: State,
    task: StreamTask,
    config: StreamConfig,
    envelopes: StreamEnvelopes,
    mut sink: ChannelSink,
) {
    let task_id = task.task_id;
    let result = (|| -> Result<_, DeliveryError> {
        let bridge = s.clients.bridge.clone();
        let store = open_store(&s)?;
        let cvm = LambdaCvm::new(
            s.clients.lambda.clone(),
            bridge.clone(),
            s.cvm_function.as_str(),
        );
        let invoker = LambdaStreamInvoker::new(s.clients.lambda.clone(), bridge.clone());
        let finalizer = LambdaStreamFinalizer::new(
            s.clients.lambda.clone(),
            bridge,
            s.finalizer_function.as_str(),
            task.task_type.clone(),
            open_store(&s)?,
        );
        stream_task(
            &Streamer {
                store: &store,
                cvm: &cvm,
                invoker: &invoker,
                envelopes: &envelopes,
                finalizer: &finalizer,
                clock: &SystemClock,
            },
            &task,
            &config,
            &mut sink,
        )
    })();
    match result {
        Ok(end) => tracing::info!(task_id = %task_id, end = ?end, "stream ended"),
        // The library aborts the caller on its own failures; this covers the rest.
        Err(_) => sink.abort(),
    }
}

/// Everything the stream needs from the event and the registry.
struct Prepared {
    task: StreamTask,
    config: StreamConfig,
    envelopes: StreamEnvelopes,
}

fn prepare(
    event: StreamEvent,
    registry: &RuntimeRegistry,
    settings: &DeliverySettings,
    output_bucket: &str,
) -> Result<Prepared, DeliveryError> {
    let tt = registry
        .get(event.task_type.as_str())
        .ok_or(DeliveryError::InvalidRequest)?;
    if tt.delivery != hermit_registry::Delivery::Stream {
        return Err(DeliveryError::InvalidRequest);
    }
    let config = stream_config(tt, settings, output_bucket)?;
    let output_layout = (tt.output_access == hermit_registry::OutputAccess::Presigned)
        .then(|| settings.output_layout(tt));
    let input = STANDARD
        .decode(&event.input_b64)
        .map_err(|_| DeliveryError::InvalidRequest)?;
    let task = StreamTask {
        task_id: event.task_id,
        task_type: event.task_type,
        owner: event.owner,
        input_size: input.len() as u64,
        input_sha256: hex(&Sha256::digest(&input)),
        input,
    };
    let envelopes = StreamEnvelopes {
        region: settings.region.clone(),
        presign_validity_seconds: PRESIGN_VALIDITY_SECONDS,
        output_layout,
    };
    Ok(Prepared {
        task,
        config,
        envelopes,
    })
}

async fn handle(s: State, ev: LambdaEvent<StreamEvent>) -> Result<Response<Body>, DeliveryError> {
    let registry = RuntimeRegistry::load(&s.clients.ssm, &s.cfg.registry_parameter)
        .await
        .map_err(|_| DeliveryError::Registry)?;
    let Prepared {
        task,
        config,
        envelopes,
    } = prepare(ev.payload, &registry, &s.settings, &s.cfg.output_bucket)?;

    // Refuse before the response starts, so the API sees an error instead of an empty stream.
    let check = {
        let s = s.clone();
        let id = task.task_id;
        Bridge::blocking(move || {
            open_store(&s)?
                .check_dispatchable(&id, SystemClock.now_ms())
                .map_err(|e| match e {
                    StoreError::Table(_) => DeliveryError::Dependency,
                    _ => DeliveryError::NotDispatchable,
                })
        })
        .await
        .map_err(|_| DeliveryError::Dependency)?
    };
    check?;

    let (tx, body) = channel();
    let sink = ChannelSink::new(tx, s.clients.bridge.clone());
    // Detached: the runtime keeps reading the body until the sender ends it.
    drop(tokio::task::spawn_blocking(move || {
        run_stream(s, task, config, envelopes, sink)
    }));
    Ok(response(body))
}

#[tokio::main]
async fn main() -> Result<(), hermit_lambda_common::Error> {
    hermit_lambda_common::streaming_run::run_streaming(
        "streamer",
        |cfg: CommonConfig, clients: Clients| {
            let settings = DeliverySettings::from_env();
            let cvm = config::need(&cfg.cvm_function, config::ENV_CVM_FUNCTION);
            let fin = config::need(&cfg.finalizer_function, config::ENV_FINALIZER_FUNCTION);
            // A misconfigured function must not serve events.
            let (Ok(settings), Ok(cvm), Ok(fin)) = (settings, cvm, fin) else {
                tracing::error!("streamer is misconfigured");
                std::process::exit(1);
            };
            State {
                clients,
                cfg: Arc::new(cfg),
                settings: Arc::new(settings),
                cvm_function: Arc::new(cvm),
                finalizer_function: Arc::new(fin),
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
    fn response_prelude_has_the_fixed_headers() {
        let (_tx, body) = channel();
        let r = response(body);
        let h = &r.metadata_prelude.headers;
        assert_eq!(h[http::header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(h[http::header::CONTENT_DISPOSITION], "attachment");
        assert_eq!(h[http::header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    }

    #[test]
    fn events_reject_unknown_fields_and_default_to_empty_input() {
        let base = serde_json::json!({
            "task_id": TaskId::new().to_string(), "task_type": "live",
            "owner": "arn:aws:iam::123456789012:role/caller"
        });
        let e: StreamEvent = serde_json::from_value(base.clone()).unwrap();
        assert!(e.input_b64.is_empty());
        let mut extra = base;
        extra["x"] = serde_json::json!(1);
        assert!(serde_json::from_value::<StreamEvent>(extra).is_err());
    }

    #[test]
    fn stream_types_need_declared_limits() {
        let reg = RuntimeRegistry::parse(
            r#"{"task_types":[{"id":"live","function":"arn:aws:lambda:us-east-1:111122223333:function:g",
            "delivery":"stream","output_access":"none","credentials":"none","timeout_seconds":60,
            "max_input_bytes":1024,"input_mode":"inline","network":"none"}]}"#,
        )
        .unwrap();
        let tt = reg.get("live").unwrap();
        assert!(tt.max_stream_bytes.is_none());
    }

    #[tokio::test]
    async fn sink_sends_the_task_id_first_then_data_and_reports_a_closed_caller() {
        use futures_util_free::collect_first;
        let (tx, mut body) = channel();
        let bridge = Bridge::current();
        let id = TaskId::new();
        let sink = Bridge::blocking(move || {
            let mut sink = ChannelSink::new(tx, bridge);
            sink.open(STREAM_CONTENT_TYPE, &id).unwrap();
            sink
        })
        .await
        .unwrap();
        let first = collect_first(&mut body).await;
        assert_eq!(first, format!("{id}\n").into_bytes());
        // Dropping the receiver makes the sink report closed.
        drop(body);
        let (open, write) = Bridge::blocking(move || {
            let mut sink = sink;
            (sink.is_open(), sink.write(b"x"))
        })
        .await
        .unwrap();
        assert!(!open);
        assert_eq!(write, Err(Disconnected));
    }

    mod futures_util_free {
        use lambda_runtime::streaming::Body;
        use std::pin::Pin;

        pub async fn collect_first(body: &mut Body) -> Vec<u8> {
            use http_body::Body as _;
            let frame = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx))
                .await
                .unwrap()
                .unwrap();
            frame.into_data().unwrap().to_vec()
        }
    }

    // ---- Handler flow against fake adapters ----

    use std::cell::RefCell;
    use std::time::Duration;

    use hermit_core::{TaskState, Timestamp};
    use hermit_cvm::vend::{Cvm, CvmError, Session, VendConfig, VendTask};
    use hermit_finalization::finalizer::{FinalizeError, Finalized, Outcome};
    use hermit_store::memory::InMemoryTable;
    use hermit_streamer::{
        EnvelopeError, InvokeError, StreamFinalizer, StreamInvoker, StreamRead, TenantStream,
    };

    const T0: Timestamp = 1_700_000_000_000;
    const LIVE: &str = r#"{"task_types":[
      {"id":"live","function":"arn:aws:lambda:us-east-1:111122223333:function:g",
       "delivery":"stream","output_access":"none","credentials":"none","timeout_seconds":60,
       "max_input_bytes":1024,"input_mode":"inline","network":"none",
       "max_stream_bytes":1000,"idle_timeout_seconds":10},
      {"id":"nolimits","function":"arn:aws:lambda:us-east-1:111122223333:function:h",
       "delivery":"stream","output_access":"none","credentials":"none","timeout_seconds":60,
       "max_input_bytes":1024,"input_mode":"inline","network":"none"},
      {"id":"batch","function":"arn:aws:lambda:us-east-1:111122223333:function:i",
       "delivery":"s3","output_access":"none","credentials":"none","timeout_seconds":60,
       "max_input_bytes":1024,"input_mode":"inline","network":"none"}]}"#;

    fn settings() -> DeliverySettings {
        DeliverySettings::load(|k| (k == "AWS_REGION").then(|| "us-east-1".to_owned())).unwrap()
    }

    fn event(task_type: &str, input_b64: &str) -> StreamEvent {
        serde_json::from_value(serde_json::json!({
            "task_id": TaskId::new().to_string(), "task_type": task_type,
            "owner": "arn:aws:iam::123456789012:role/caller", "input_b64": input_b64,
        }))
        .unwrap()
    }

    fn prepared(task_type: &str, input_b64: &str) -> Result<Prepared, DeliveryError> {
        let reg = RuntimeRegistry::parse(LIVE).unwrap();
        prepare(
            event(task_type, input_b64),
            &reg,
            &settings(),
            "bucket-name",
        )
    }

    #[test]
    fn prepare_builds_the_task_config_and_input_digest() {
        let p = prepared("live", "YWJj").unwrap();
        assert_eq!(p.task.input, b"abc");
        assert_eq!(p.task.input_size, 3);
        assert_eq!(
            p.task.input_sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(p.config.limits.max_stream_bytes, 1000);
        assert_eq!(p.config.limits.idle_timeout_seconds, 10);
        assert!(!p.config.needs_session());
    }

    #[test]
    fn prepare_rejects_unknown_batch_undeclared_limits_and_bad_input() {
        assert!(matches!(
            prepared("nope", ""),
            Err(DeliveryError::InvalidRequest)
        ));
        assert!(matches!(
            prepared("batch", ""),
            Err(DeliveryError::InvalidRequest)
        ));
        assert!(matches!(
            prepared("nolimits", ""),
            Err(DeliveryError::Config)
        ));
        assert!(matches!(
            prepared("live", "!!"),
            Err(DeliveryError::InvalidRequest)
        ));
    }

    struct NoCvm;
    impl Cvm for NoCvm {
        fn vend(&self, _: &VendTask, _: &VendConfig) -> Result<Session, CvmError> {
            panic!("a credential-less task never reaches the CVM");
        }
    }

    struct Scripted(RefCell<Vec<StreamRead>>, Vec<u8>);
    impl TenantStream for Scripted {
        fn read(&mut self, buf: &mut [u8], _: Duration) -> StreamRead {
            let next = self.0.borrow_mut().remove(0);
            if let StreamRead::Data(n) = next {
                buf[..n].copy_from_slice(&self.1[..n]);
            }
            next
        }
    }

    struct FakeInvoker {
        reads: Vec<StreamRead>,
        refuse: bool,
        calls: RefCell<Vec<String>>,
    }
    impl StreamInvoker for FakeInvoker {
        fn invoke_stream(
            &self,
            _: &str,
            tenant_id: &str,
            _: &[u8],
        ) -> Result<Box<dyn TenantStream>, InvokeError> {
            self.calls.borrow_mut().push(tenant_id.to_owned());
            if self.refuse {
                return Err(InvokeError);
            }
            Ok(Box::new(Scripted(
                RefCell::new(self.reads.clone()),
                b"hello".to_vec(),
            )))
        }
    }

    struct FakeFinalizer;
    impl StreamFinalizer for FakeFinalizer {
        fn finalize(
            &self,
            _: &TaskId,
            outcome: Outcome,
            _: bool,
            _: Timestamp,
        ) -> Result<Finalized, FinalizeError> {
            // The real finalizer owns the terminal write; the stream ends as it reports.
            Ok(match outcome {
                Outcome::Ok => Finalized::Succeeded,
                Outcome::Error(code) => {
                    Finalized::Failed(code.unwrap_or(hermit_core::ErrorCode::Internal))
                }
            })
        }
    }

    struct Clk;
    impl Clock for Clk {
        fn now_ms(&self) -> Timestamp {
            T0
        }
    }

    #[derive(Default)]
    struct VecSink {
        opened_with: Option<TaskId>,
        data: Vec<u8>,
        finished: bool,
        aborted: bool,
    }
    impl CallerSink for VecSink {
        fn open(&mut self, ct: &'static str, id: &TaskId) -> Result<(), Disconnected> {
            assert_eq!(ct, STREAM_CONTENT_TYPE);
            self.opened_with = Some(*id);
            Ok(())
        }
        fn write(&mut self, b: &[u8]) -> Result<(), Disconnected> {
            self.data.extend_from_slice(b);
            Ok(())
        }
        fn is_open(&self) -> bool {
            true
        }
        fn finish(&mut self) {
            self.finished = true;
        }
        fn abort(&mut self) {
            self.aborted = true;
        }
    }

    fn run_flow(
        invoker: &FakeInvoker,
        pending: bool,
    ) -> (Result<StreamEnd, DeliveryError>, VecSink, TaskState, TaskId) {
        let Prepared {
            task,
            config,
            envelopes,
        } = prepared("live", "YWJj").unwrap();
        let store = TaskStore::new(InMemoryTable::new());
        if pending {
            store
                .create(task.task_id, task.task_type.clone(), task.owner.clone(), T0)
                .unwrap();
        }
        let mut sink = VecSink::default();
        let r = stream_task(
            &Streamer {
                store: &store,
                cvm: &NoCvm,
                invoker,
                envelopes: &envelopes,
                finalizer: &FakeFinalizer,
                clock: &Clk,
            },
            &task,
            &config,
            &mut sink,
        );
        let state = store
            .get(&task.task_id, T0)
            .unwrap()
            .and_then(|r| r.state())
            .unwrap_or(TaskState::Pending);
        (r, sink, state, task.task_id)
    }

    #[test]
    fn a_stream_forwards_task_id_then_tenant_bytes_and_succeeds() {
        let inv = FakeInvoker {
            reads: vec![
                StreamRead::Data(5),
                StreamRead::End {
                    function_error: false,
                },
            ],
            refuse: false,
            calls: RefCell::new(Vec::new()),
        };
        let (r, sink, state, id) = run_flow(&inv, true);
        assert_eq!(r, Ok(StreamEnd::Succeeded));
        assert_eq!(sink.opened_with, Some(id));
        assert_eq!(sink.data, b"hello");
        assert!(sink.finished && !sink.aborted);
        assert_eq!(state, TaskState::Running);
        assert_eq!(*inv.calls.borrow(), vec![id.to_string()]);
    }

    #[test]
    fn a_tenant_function_error_aborts_the_caller_stream() {
        let inv = FakeInvoker {
            reads: vec![StreamRead::End {
                function_error: true,
            }],
            refuse: false,
            calls: RefCell::new(Vec::new()),
        };
        let (r, sink, _, _) = run_flow(&inv, true);
        assert!(matches!(r, Ok(StreamEnd::Failed(_))));
        assert!(
            sink.aborted && !sink.finished,
            "the caller sees a failed stream"
        );
    }

    #[test]
    fn a_refused_invoke_or_unknown_task_is_a_handler_error() {
        let refuse = FakeInvoker {
            reads: vec![],
            refuse: true,
            calls: RefCell::new(Vec::new()),
        };
        let (r, _, state, _) = run_flow(&refuse, true);
        assert_eq!(r, Err(DeliveryError::DispatchFailed));
        assert_eq!(state, TaskState::Failed);
        let (r, sink, _, _) = run_flow(&refuse, false);
        assert_eq!(r, Err(DeliveryError::DispatchFailed));
        assert!(sink.data.is_empty() && sink.opened_with.is_none());
    }

    #[test]
    fn envelope_errors_are_not_exposed() {
        assert_eq!(EnvelopeError.to_string(), "envelope could not be built");
    }

    /// The exact payload shape `api.rs` sends (pinned by its own test of the same literal).
    #[test]
    fn parses_the_payload_the_api_sends() {
        let _: StreamEvent = serde_json::from_value(serde_json::json!({
            "task_id": "00000000-0000-4000-8000-000000000001", "task_type": "live",
            "owner": "arn:aws:iam::123456789012:role/caller", "input_b64": "YWJj",
        }))
        .unwrap();
    }
}
