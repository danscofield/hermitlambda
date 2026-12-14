//! `api` Lambda handler (R-API-01, R-API-05, R-API-06, R-API-11, R-API-12, R-API-13).
//!
//! Sits behind an API Gateway REST API (Lambda proxy integration, `AWS_IAM` authorization):
//!
//! * `POST /tasks/<task_type>`: submit; the request body is the task input.
//! * `GET  /tasks/<task_id>`: read status.
//!
//! The caller is taken from `requestContext.identity.userArn`, which API Gateway fills in only
//! after SigV4 verification. A request without it is rejected as unauthenticated. The owner is
//! derived by `hermit_api::auth` (user ARN, or role ARN without the session name). Per-task-type
//! permission is the IAM grant on the exact gateway route (`execute-api:Invoke` on
//! `POST tasks/<type>`), enforced by the gateway before this function runs, so the in-process
//! [`GatewayAuthorized`] evaluator accepts every request that carries an authenticated identity.
//!
//! Dispatch contract with the `dispatcher` and `streamer` functions (JSON payload):
//! `dispatcher`: `{"task_id", "task_type", "owner", "input": {"kind": "inline", "data_b64"}}`;
//! `streamer`: `{"task_id", "task_type", "owner", "input_b64"}`.
//! `dispatcher` is invoked synchronously (`RequestResponse`; a 200 without a function error
//! means the dispatcher handled the task); `streamer` through `InvokeWithResponseStream`.
//! The task is recorded `PENDING` before either call (R-API-05).
//!
//! Responses: JSON bodies and fixed error codes (`{"error": "<Code>"}`); stream results use
//! `application/octet-stream` with `Content-Disposition: attachment`. API Gateway REST APIs do
//! not stream, so a stream-delivery response is the buffered stream, `task_id` frame first.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_config::BehaviorVersion;
use aws_sdk_lambda::primitives::event_stream::EventReceiver;
use aws_sdk_lambda::types::error::InvokeWithResponseStreamResponseEventError;
use aws_sdk_lambda::types::{InvocationType, InvokeWithResponseStreamResponseEvent};
use aws_sdk_s3::presigning::PresigningConfig;
use base64::Engine;
use hermit_api::auth::{authenticate, PolicyEvaluator, Principal, RequestAuth};
use hermit_api::submit::{
    ApiError, Delivery, Dispatch, DispatchError, IdSource, OsIdSource, PresignError,
    ResultPresigner, StatusResponse, StoreError, SubmitRequest, SubmitResponse, TaskApi,
    TaskRecord, TaskState, TaskStore, TaskTypeInfo, TaskTypeLookup, TenantStream,
};
use hermit_api::throttle::{Limits, Throttle};
use hermit_core::{TaskId, TaskTypeId};
use hermit_lambda_common::clients::{Bridge, Clients};
use hermit_lambda_common::config::CommonConfig;
use hermit_lambda_common::dynamo::DynamoTaskTable;
use hermit_lambda_common::LambdaEvent;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// API Gateway proxy event and response
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApiEvent {
    http_method: Option<String>,
    path: Option<String>,
    path_parameters: Option<HashMap<String, Option<String>>>,
    body: Option<String>,
    #[serde(default)]
    is_base64_encoded: bool,
    request_context: Option<RequestContext>,
}

#[derive(Debug, Deserialize)]
struct RequestContext {
    identity: Option<Identity>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Identity {
    user_arn: Option<String>,
}

#[derive(Debug, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
struct ApiResponse {
    status_code: u16,
    headers: HashMap<String, String>,
    body: String,
    is_base64_encoded: bool,
}

impl ApiResponse {
    fn json(status: u16, body: serde_json::Value) -> Self {
        ApiResponse {
            status_code: status,
            headers: HashMap::from([
                ("Content-Type".into(), "application/json".into()),
                ("Cache-Control".into(), "no-store".into()),
            ]),
            body: body.to_string(),
            is_base64_encoded: false,
        }
    }

    fn error(e: &ApiError) -> Self {
        let mut r = Self::json(e.status(), serde_json::json!({ "error": e.code() }));
        if let ApiError::Throttled(t) = e {
            r.headers
                .insert("Retry-After".into(), t.retry_after_secs().to_string());
        }
        r
    }

    fn stream(body: &[u8]) -> Self {
        ApiResponse {
            status_code: 200,
            headers: HashMap::from([
                (
                    "Content-Type".into(),
                    StatusResponse::CONTENT_TYPE.to_string(),
                ),
                (
                    "Content-Disposition".into(),
                    StatusResponse::CONTENT_DISPOSITION.to_string(),
                ),
                ("Cache-Control".into(), "no-store".into()),
            ]),
            body: base64::engine::general_purpose::STANDARD.encode(body),
            is_base64_encoded: true,
        }
    }
}

/// `Err` type of the Lambda handler. Every request outcome is an [`ApiResponse`], so this is
/// never constructed; it exists to satisfy the runtime's type bounds.
#[derive(Debug, thiserror::Error)]
#[error("api handler failed")]
struct HandlerFailed;

impl From<HandlerFailed> for lambda_runtime::Diagnostic {
    fn from(e: HandlerFailed) -> Self {
        lambda_runtime::Diagnostic {
            error_type: "HandlerFailed".into(),
            error_message: e.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------------------------

fn request_auth(ev: &ApiEvent) -> RequestAuth {
    match ev
        .request_context
        .as_ref()
        .and_then(|c| c.identity.as_ref())
        .and_then(|i| i.user_arn.as_deref())
        .filter(|a| !a.is_empty())
    {
        Some(arn) => RequestAuth::SigV4 {
            caller_arn: arn.to_string(),
        },
        None => RequestAuth::Unauthenticated,
    }
}

/// The path segment after `tasks`, for `/tasks/<x>` with an optional leading stage segment.
fn task_segment(ev: &ApiEvent) -> Option<String> {
    let raw = ev
        .path_parameters
        .as_ref()
        .and_then(|p| p.get("proxy"))
        .and_then(|v| v.clone())
        .or_else(|| ev.path.clone())?;
    let mut segs: Vec<&str> = raw.split('/').filter(|s| !s.is_empty()).collect();
    if segs.len() == 3 {
        segs.remove(0);
    }
    match segs[..] {
        ["tasks", x] => Some(x.to_string()),
        _ => None,
    }
}

fn input_bytes(ev: &ApiEvent) -> Result<Vec<u8>, ApiError> {
    let body = ev.body.clone().unwrap_or_default();
    if ev.is_base64_encoded {
        base64::engine::general_purpose::STANDARD
            .decode(body)
            .map_err(|_| ApiError::Internal)
    } else {
        Ok(body.into_bytes())
    }
}

fn route(api: &TaskApi<'_>, ev: &ApiEvent, now_ms: u64) -> Result<ApiResponse, ApiError> {
    let auth = request_auth(ev);
    // No operation is anonymous, including unknown routes (R-API-11).
    authenticate(&auth)?;
    let method = ev.http_method.as_deref().unwrap_or("");
    let Some(segment) = task_segment(ev) else {
        return Err(ApiError::NotFound);
    };
    match method {
        "POST" => {
            let req = SubmitRequest {
                task_type: segment,
                input: input_bytes(ev)?,
            };
            match api.submit(&auth, req, now_ms)? {
                SubmitResponse::Accepted { task_id } => Ok(ApiResponse::json(
                    202,
                    serde_json::json!({ "task_id": task_id.hyphenated().to_string() }),
                )),
                SubmitResponse::Stream { body, .. } => {
                    let bytes: Vec<u8> = body.flatten().collect();
                    Ok(ApiResponse::stream(&bytes))
                }
            }
        }
        "GET" => {
            // An id that cannot exist is indistinguishable from an absent task (R-API-06).
            let id = Uuid::parse_str(&segment)
                .ok()
                .filter(|u| u.hyphenated().to_string() == segment)
                .ok_or(ApiError::NotFound)?;
            let s = api.get_status(&auth, id)?;
            let mut body = serde_json::json!({
                "task_id": s.task_id.hyphenated().to_string(),
                "state": s.state.as_str(),
                "result_urls": s.result_urls,
            });
            if let Some(code) = s.error_code {
                body["error_code"] = serde_json::Value::String(code);
            }
            Ok(ApiResponse::json(200, body))
        }
        _ => Err(ApiError::NotFound),
    }
}

fn respond(api: &TaskApi<'_>, ev: &ApiEvent, now_ms: u64) -> ApiResponse {
    route(api, ev, now_ms).unwrap_or_else(|e| ApiResponse::error(&e))
}

// ---------------------------------------------------------------------------------------------
// Adapters
// ---------------------------------------------------------------------------------------------

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// API Gateway has already verified SigV4 and checked `execute-api:Invoke` on the exact route
/// (`POST tasks/<type>`, `GET tasks/*`) before invoking this function (R-API-12). Authentication
/// of the identity itself is re-checked by `hermit_api::auth`.
struct GatewayAuthorized;

impl PolicyEvaluator for GatewayAuthorized {
    fn is_allowed(&self, _caller_arn: &str, _action: &str, _resource: &str) -> bool {
        true
    }
}

type Registry = HashMap<String, TaskTypeInfo>;

struct RegistryLookup(Arc<Registry>);

impl TaskTypeLookup for RegistryLookup {
    fn get(&self, task_type: &str) -> Option<TaskTypeInfo> {
        self.0.get(task_type).cloned()
    }
}

fn parse_registry(text: &str) -> Option<Registry> {
    let file = hermit_registry::RegistryFile::parse(text).ok()?;
    Some(
        file.task_types
            .into_iter()
            .map(|t| {
                let delivery = match t.delivery {
                    hermit_registry::Delivery::S3 => Delivery::S3,
                    hermit_registry::Delivery::Stream => Delivery::Stream,
                };
                (
                    t.id,
                    TaskTypeInfo {
                        delivery,
                        max_input_bytes: t.max_input_bytes,
                        extra_error_codes: t.extra_error_codes,
                    },
                )
            })
            .collect(),
    )
}

async fn load_registry(parameter: &str) -> Option<Registry> {
    let http = aws_smithy_http_client::Builder::new()
        .tls_provider(aws_smithy_http_client::tls::Provider::Rustls(
            aws_smithy_http_client::tls::rustls_provider::CryptoMode::Ring,
        ))
        .build_https();
    let conf = aws_config::defaults(BehaviorVersion::latest())
        .http_client(http)
        .load()
        .await;
    let out = aws_sdk_ssm::Client::new(&conf)
        .get_parameter()
        .name(parameter)
        .send()
        .await
        .ok()?;
    parse_registry(out.parameter()?.value()?)
}

/// `hermit_api`'s task store over the DynamoDB-backed `hermit_store`.
struct DynamoApiStore {
    store: hermit_store::TaskStore<DynamoTaskTable>,
    s3: aws_sdk_s3::Client,
    bucket: String,
    bridge: Bridge,
}

fn core_id(id: Uuid) -> Result<TaskId, StoreError> {
    TaskId::parse(&id.hyphenated().to_string()).map_err(|_| StoreError)
}

fn api_state(s: hermit_core::TaskState) -> TaskState {
    use hermit_core::TaskState as C;
    match s {
        C::Pending => TaskState::Pending,
        C::Running => TaskState::Running,
        C::Succeeded => TaskState::Succeeded,
        C::Failed => TaskState::Failed,
        C::TimedOut => TaskState::TimedOut,
        C::ClientDisconnected => TaskState::ClientDisconnected,
        C::Unknown => TaskState::Unknown,
    }
}

/// Upper bound on result objects listed for one task.
const MAX_RESULT_KEYS: usize = 1000;

impl DynamoApiStore {
    /// Object keys under the locked results prefix for a finalized task.
    fn list_results(&self, task_type: &str, task_id: Uuid) -> Result<Vec<String>, StoreError> {
        let prefix = format!(
            "{}{task_type}/{}/",
            hermit_api::submit::LOCKED_RESULTS_PREFIX,
            task_id.hyphenated()
        );
        let mut keys = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let call = self
                .s3
                .list_objects_v2()
                .bucket(&self.bucket)
                .prefix(&prefix)
                .set_continuation_token(token.take())
                .send();
            let page = self.bridge.run(call).map_err(|_| StoreError)?;
            for o in page.contents() {
                let key = o.key().ok_or(StoreError)?;
                if keys.len() == MAX_RESULT_KEYS {
                    return Err(StoreError);
                }
                keys.push(key.to_string());
            }
            match page.next_continuation_token() {
                Some(t) if page.is_truncated() == Some(true) => token = Some(t.to_string()),
                _ => return Ok(keys),
            }
        }
    }
}

impl TaskStore for DynamoApiStore {
    fn insert_pending(
        &self,
        task_id: Uuid,
        task_type: &str,
        owner: &Principal,
    ) -> Result<(), StoreError> {
        let ty = TaskTypeId::parse(task_type).map_err(|_| StoreError)?;
        let owner = hermit_core::Principal::parse(owner.as_str()).map_err(|_| StoreError)?;
        self.store
            .create(core_id(task_id)?, ty, owner, now_ms())
            .map_err(|_| StoreError)
    }

    fn get(&self, task_id: Uuid) -> Result<Option<TaskRecord>, StoreError> {
        let Some(rec) = self
            .store
            .get(&core_id(task_id)?, now_ms())
            .map_err(|_| StoreError)?
        else {
            return Ok(None);
        };
        let state = rec.state().map_or(TaskState::Unknown, api_state);
        // Owner strings were validated on write; an unparsable one never matches a caller.
        let owner =
            hermit_api::auth::parse_stored_owner(rec.owner.as_str()).map_err(|_| StoreError)?;
        let result_keys = if state == TaskState::Succeeded {
            self.list_results(rec.task_type.as_str(), task_id)?
        } else {
            Vec::new()
        };
        Ok(Some(TaskRecord {
            task_id,
            task_type: rec.task_type.as_str().to_string(),
            owner,
            state,
            error_code: rec.error_code.as_ref().map(|c| c.as_str().to_string()),
            result_keys,
        }))
    }
}

/// Invokes the `dispatcher` (synchronously) and `streamer` (response stream) functions.
struct LambdaDispatch {
    client: aws_sdk_lambda::Client,
    bridge: Bridge,
    dispatcher: Option<String>,
    streamer: Option<String>,
}

/// Payload for the `dispatcher` function (`DispatchEvent` in `bin/dispatcher.rs`).
#[derive(Serialize)]
struct DispatcherPayload<'a> {
    task_id: String,
    task_type: &'a str,
    owner: &'a str,
    input: InlineInput,
}
#[derive(Serialize)]
struct InlineInput {
    kind: &'static str,
    data_b64: String,
}
/// Payload for the `streamer` function (`StreamEvent` in `bin/streamer.rs`).
#[derive(Serialize)]
struct StreamerPayload<'a> {
    task_id: String,
    task_type: &'a str,
    owner: &'a str,
    input_b64: String,
}
fn dispatcher_payload(
    task_id: Uuid,
    task_type: &str,
    owner: &Principal,
    input: &[u8],
) -> Result<Vec<u8>, DispatchError> {
    serde_json::to_vec(&DispatcherPayload {
        task_id: task_id.hyphenated().to_string(),
        task_type,
        owner: owner.as_str(),
        input: InlineInput {
            kind: "inline",
            data_b64: base64::engine::general_purpose::STANDARD.encode(input),
        },
    })
    .map_err(|_| DispatchError)
}
fn streamer_payload(
    task_id: Uuid,
    task_type: &str,
    owner: &Principal,
    input: &[u8],
) -> Result<Vec<u8>, DispatchError> {
    serde_json::to_vec(&StreamerPayload {
        task_id: task_id.hyphenated().to_string(),
        task_type,
        owner: owner.as_str(),
        input_b64: base64::engine::general_purpose::STANDARD.encode(input),
    })
    .map_err(|_| DispatchError)
}
impl Dispatch for LambdaDispatch {
    fn dispatch(
        &self,
        task_id: Uuid,
        task_type: &str,
        owner: &Principal,
        input: &[u8],
    ) -> Result<(), DispatchError> {
        let function = self.dispatcher.as_deref().ok_or(DispatchError)?;
        let payload = dispatcher_payload(task_id, task_type, owner, input)?;
        let out = self
            .bridge
            .run(
                self.client
                    .invoke()
                    .function_name(function)
                    .invocation_type(InvocationType::RequestResponse)
                    .payload(aws_smithy_types::Blob::new(payload))
                    .send(),
            )
            .map_err(|_| DispatchError)?;
        if out.status_code == 200 && out.function_error().is_none() {
            Ok(())
        } else {
            Err(DispatchError)
        }
    }

    fn start_stream(
        &self,
        task_id: Uuid,
        task_type: &str,
        owner: &Principal,
        input: &[u8],
    ) -> Result<TenantStream, DispatchError> {
        let function = self.streamer.as_deref().ok_or(DispatchError)?;
        let payload = streamer_payload(task_id, task_type, owner, input)?;
        let out = self
            .bridge
            .run(
                self.client
                    .invoke_with_response_stream()
                    .function_name(function)
                    .invocation_type(
                        aws_sdk_lambda::types::ResponseStreamingInvocationType::RequestResponse,
                    )
                    .payload(aws_smithy_types::Blob::new(payload))
                    .send(),
            )
            .map_err(|_| DispatchError)?;
        if out.status_code != 200 {
            return Err(DispatchError);
        }
        Ok(Box::new(EventChunks {
            rx: out.event_stream,
            bridge: self.bridge.clone(),
            done: false,
            head: HeadStripper::default(),
        }))
    }
}

/// Removes what the streamer puts in front of the tenant's bytes, so the caller sees only the
/// API's own `task_id` frame and then the tenant stream (R-API-10, R-STR-02).
///
/// The Lambda runtime starts every streaming response with a JSON metadata prelude and eight NUL
/// bytes (the HTTP-integration framing), and the streamer's first body bytes are `<task_id>\n`.
/// An invoker that is not a function URL receives both unchanged. Tenant bytes are never touched:
/// only the header is parsed, and a header that does not fit `MAX_HEAD` ends the stream.
#[derive(Default)]
struct HeadStripper {
    buf: Vec<u8>,
    state: HeadState,
}

#[derive(Default, PartialEq, Eq)]
enum HeadState {
    #[default]
    Prelude,
    TaskId,
    Body,
}

impl HeadStripper {
    const MAX_HEAD: usize = 4096;
    const DELIMITER: [u8; 8] = [0; 8];

    /// Feeds one chunk and returns the bytes to forward. `Err` means the head is malformed.
    fn push(&mut self, chunk: &[u8]) -> Result<Vec<u8>, ()> {
        if self.state == HeadState::Body {
            return Ok(chunk.to_vec());
        }
        self.buf.extend_from_slice(chunk);
        if self.state == HeadState::Prelude {
            match self
                .buf
                .windows(Self::DELIMITER.len())
                .position(|w| w == Self::DELIMITER)
            {
                Some(at) => {
                    self.buf.drain(..at + Self::DELIMITER.len());
                    self.state = HeadState::TaskId;
                }
                None if self.buf.len() > Self::MAX_HEAD => return Err(()),
                None => return Ok(Vec::new()),
            }
        }
        // HeadState::TaskId: drop everything up to and including the first newline.
        match self.buf.iter().position(|b| *b == b'\n') {
            Some(at) => {
                let rest = self.buf.split_off(at + 1);
                self.buf = Vec::new();
                self.state = HeadState::Body;
                Ok(rest)
            }
            None if self.buf.len() > Self::MAX_HEAD => Err(()),
            None => Ok(Vec::new()),
        }
    }
}

/// Payload chunks of a Lambda response stream, read on demand.
struct EventChunks {
    rx: EventReceiver<
        InvokeWithResponseStreamResponseEvent,
        InvokeWithResponseStreamResponseEventError,
    >,
    bridge: Bridge,
    done: bool,
    head: HeadStripper,
}

impl Iterator for EventChunks {
    type Item = Vec<u8>;

    fn next(&mut self) -> Option<Vec<u8>> {
        while !self.done {
            match self.bridge.run(self.rx.recv()) {
                Ok(Some(InvokeWithResponseStreamResponseEvent::PayloadChunk(c))) => {
                    if let Some(b) = c.payload() {
                        match self.head.push(b.as_ref()) {
                            Ok(out) if !out.is_empty() => return Some(out),
                            Ok(_) => {}
                            Err(()) => self.done = true,
                        }
                    }
                }
                Ok(Some(InvokeWithResponseStreamResponseEvent::InvokeComplete(_)))
                | Ok(None)
                | Err(_) => {
                    self.done = true;
                }
                Ok(Some(_)) => {}
            }
        }
        None
    }
}

/// Presigned GET for result objects, with the fixed response headers forced.
struct S3Presigner {
    client: aws_sdk_s3::Client,
    bucket: String,
    bridge: Bridge,
}

impl ResultPresigner for S3Presigner {
    fn presign_get(
        &self,
        key: &str,
        content_type: &str,
        content_disposition: &str,
        ttl_secs: u32,
    ) -> Result<String, PresignError> {
        let cfg = PresigningConfig::expires_in(Duration::from_secs(u64::from(ttl_secs)))
            .map_err(|_| PresignError)?;
        let req = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(key)
            .response_content_type(content_type)
            .response_content_disposition(content_disposition)
            .presigned(cfg);
        let signed = self.bridge.run(req).map_err(|_| PresignError)?;
        Ok(signed.uri().to_string())
    }
}

// ---------------------------------------------------------------------------------------------
// Lambda wiring
// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct State {
    cfg: Arc<CommonConfig>,
    clients: Clients,
    throttle: Arc<Mutex<Throttle>>,
    registry: Arc<OnceLock<Arc<Registry>>>,
}

async fn registry_for(state: &State) -> Option<Arc<Registry>> {
    if let Some(r) = state.registry.get() {
        return Some(r.clone());
    }
    let loaded = Arc::new(load_registry(&state.cfg.registry_parameter).await?);
    Some(state.registry.get_or_init(|| loaded).clone())
}

async fn handle(state: State, event: LambdaEvent<ApiEvent>) -> Result<ApiResponse, HandlerFailed> {
    let ev = event.payload;
    // Authenticate before any registry, store or dispatch work (R-API-11).
    if authenticate(&request_auth(&ev)).is_err() {
        return Ok(ApiResponse::error(&ApiError::Unauthenticated));
    }
    let Some(registry) = registry_for(&state).await else {
        tracing::error!("task type registry unavailable");
        return Ok(ApiResponse::error(&ApiError::Internal));
    };
    let work = Bridge::blocking(move || {
        let c = &state.clients;
        let store = match hermit_store::TaskStore::with_retention(
            DynamoTaskTable::new(c.dynamodb.clone(), &state.cfg.task_table, c.bridge.clone()),
            state.cfg.retention,
        ) {
            Ok(s) => s,
            Err(_) => return ApiResponse::error(&ApiError::Internal),
        };
        let store = DynamoApiStore {
            store,
            s3: c.s3.clone(),
            bucket: state.cfg.output_bucket.clone(),
            bridge: c.bridge.clone(),
        };
        let dispatch = LambdaDispatch {
            client: c.lambda.clone(),
            bridge: c.bridge.clone(),
            dispatcher: state.cfg.dispatcher_function.clone(),
            streamer: state.cfg.streamer_function.clone(),
        };
        let presigner = S3Presigner {
            client: c.s3.clone(),
            bucket: state.cfg.output_bucket.clone(),
            bridge: c.bridge.clone(),
        };
        let lookup = RegistryLookup(registry);
        let ids: &dyn IdSource = &OsIdSource;
        let api = TaskApi {
            policy: &GatewayAuthorized,
            registry: &lookup,
            store: &store,
            dispatch: &dispatch,
            presigner: &presigner,
            ids,
            throttle: &state.throttle,
        };
        respond(&api, &ev, now_ms())
    })
    .await;
    Ok(work.unwrap_or_else(|_| ApiResponse::error(&ApiError::Internal)))
}

#[tokio::main]
async fn main() -> Result<(), hermit_lambda_common::Error> {
    hermit_lambda_common::run(
        "api",
        |cfg, clients| State {
            cfg: Arc::new(cfg),
            clients,
            throttle: Arc::new(Mutex::new(Throttle::new(Limits::default()))),
            registry: Arc::new(OnceLock::new()),
        },
        handle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_api::submit::TenantStream;
    use std::cell::RefCell;

    const ROLE_SESSION: &str = "arn:aws:sts::123456789012:assumed-role/Caller/s1";
    const OTHER_SESSION: &str = "arn:aws:sts::123456789012:assumed-role/Caller/s2";
    const STRANGER: &str = "arn:aws:sts::123456789012:assumed-role/Other/s1";

    #[derive(Default)]
    struct Mem(RefCell<HashMap<Uuid, TaskRecord>>);

    impl TaskStore for Mem {
        fn insert_pending(&self, id: Uuid, ty: &str, owner: &Principal) -> Result<(), StoreError> {
            self.0.borrow_mut().insert(
                id,
                TaskRecord {
                    task_id: id,
                    task_type: ty.into(),
                    owner: owner.clone(),
                    state: TaskState::Pending,
                    error_code: None,
                    result_keys: vec![],
                },
            );
            Ok(())
        }
        fn get(&self, id: Uuid) -> Result<Option<TaskRecord>, StoreError> {
            Ok(self.0.borrow().get(&id).cloned())
        }
    }

    struct Disp;
    impl Dispatch for Disp {
        fn dispatch(&self, _: Uuid, _: &str, _: &Principal, _: &[u8]) -> Result<(), DispatchError> {
            Ok(())
        }
        fn start_stream(
            &self,
            _: Uuid,
            _: &str,
            _: &Principal,
            _: &[u8],
        ) -> Result<TenantStream, DispatchError> {
            Ok(Box::new(vec![b"hi".to_vec()].into_iter()))
        }
    }

    struct Pre;
    impl ResultPresigner for Pre {
        fn presign_get(&self, k: &str, _: &str, _: &str, _: u32) -> Result<String, PresignError> {
            Ok(format!("https://example.invalid/{k}"))
        }
    }

    fn registry() -> Registry {
        parse_registry(
            r#"{"task_types":[
              {"id":"echo","function":"arn:aws:lambda:us-east-1:111111111111:function:f",
               "delivery":"s3","output_access":"none","credentials":"none",
               "timeout_seconds":30,"max_input_bytes":16,"input_mode":"inline","network":"none"},
              {"id":"live","function":"arn:aws:lambda:us-east-1:111111111111:function:g",
               "delivery":"stream","output_access":"none","credentials":"none",
               "timeout_seconds":30,"max_input_bytes":16,"input_mode":"inline","network":"none",
               "max_stream_bytes":100,"idle_timeout_seconds":5}]}"#,
        )
        .expect("registry parses")
    }

    fn event(method: &str, path: &str, arn: Option<&str>, body: &str) -> ApiEvent {
        serde_json::from_value(serde_json::json!({
            "httpMethod": method,
            "path": path,
            "pathParameters": {"proxy": path.trim_start_matches('/')},
            "body": body,
            "isBase64Encoded": false,
            "requestContext": {"identity": {"userArn": arn}},
        }))
        .expect("event parses")
    }

    fn call(store: &Mem, ev: &ApiEvent) -> ApiResponse {
        let lookup = RegistryLookup(Arc::new(registry()));
        let throttle = Mutex::new(Throttle::new(Limits::default()));
        let api = TaskApi {
            policy: &GatewayAuthorized,
            registry: &lookup,
            store,
            dispatch: &Disp,
            presigner: &Pre,
            ids: &OsIdSource,
            throttle: &throttle,
        };
        respond(&api, ev, 1_000)
    }

    fn json(r: &ApiResponse) -> serde_json::Value {
        serde_json::from_str(&r.body).unwrap()
    }

    #[test]
    fn dispatch_payloads_match_the_dispatcher_and_streamer_events() {
        let id = Uuid::new_v4();
        let owner = authenticate(&RequestAuth::SigV4 {
            caller_arn: "arn:aws:sts::123456789012:assumed-role/caller/session".into(),
        })
        .unwrap();
        let d: serde_json::Value =
            serde_json::from_slice(&dispatcher_payload(id, "screenshot", &owner, b"abc").unwrap())
                .unwrap();
        assert_eq!(
            d,
            serde_json::json!({
                "task_id": id.to_string(), "task_type": "screenshot",
                "owner": "arn:aws:iam::123456789012:role/caller",
                "input": {"kind": "inline", "data_b64": "YWJj"},
            })
        );
        let st: serde_json::Value =
            serde_json::from_slice(&streamer_payload(id, "live", &owner, b"abc").unwrap()).unwrap();
        assert_eq!(
            st,
            serde_json::json!({
                "task_id": id.to_string(), "task_type": "live",
                "owner": "arn:aws:iam::123456789012:role/caller", "input_b64": "YWJj",
            })
        );
    }

    #[test]
    fn missing_identity_is_unauthenticated_even_for_unknown_routes() {
        let s = Mem::default();
        for path in ["/tasks/echo", "/nope"] {
            let r = call(&s, &event("POST", path, None, "{}"));
            assert_eq!(r.status_code, 401);
            assert_eq!(json(&r), serde_json::json!({"error": "Unauthenticated"}));
        }
        assert!(s.0.borrow().is_empty());
    }

    #[test]
    fn submit_records_pending_for_role_owner_and_returns_202() {
        let s = Mem::default();
        let r = call(&s, &event("POST", "/tasks/echo", Some(ROLE_SESSION), "{}"));
        assert_eq!(r.status_code, 202);
        let id: Uuid = json(&r)["task_id"].as_str().unwrap().parse().unwrap();
        let rec = s.0.borrow()[&id].clone();
        assert_eq!(rec.state, TaskState::Pending);
        assert_eq!(rec.owner.as_str(), "arn:aws:iam::123456789012:role/Caller");
    }

    #[test]
    fn submit_errors_use_fixed_codes() {
        let s = Mem::default();
        let r = call(&s, &event("POST", "/tasks/nope", Some(ROLE_SESSION), "{}"));
        assert_eq!(
            (r.status_code, json(&r)["error"].clone()),
            (400, "UnknownTaskType".into())
        );
        let r = call(
            &s,
            &event("POST", "/tasks/echo", Some(ROLE_SESSION), &"x".repeat(17)),
        );
        assert_eq!(
            (r.status_code, json(&r)["error"].clone()),
            (413, "InputTooLarge".into())
        );
        let root = "arn:aws:iam::123456789012:root";
        let r = call(&s, &event("POST", "/tasks/echo", Some(root), "{}"));
        assert_eq!(r.status_code, 403);
        assert!(s.0.borrow().is_empty());
    }

    #[test]
    fn status_is_shared_by_role_sessions_and_hidden_from_others() {
        let s = Mem::default();
        let r = call(&s, &event("POST", "/tasks/echo", Some(ROLE_SESSION), "{}"));
        let id = json(&r)["task_id"].as_str().unwrap().to_string();
        let path = format!("/tasks/{id}");
        let ok = call(&s, &event("GET", &path, Some(OTHER_SESSION), ""));
        assert_eq!(ok.status_code, 200);
        assert_eq!(json(&ok)["state"], "PENDING");
        assert_eq!(json(&ok)["result_urls"], serde_json::json!([]));
        let foreign = call(&s, &event("GET", &path, Some(STRANGER), ""));
        let absent_path = format!("/tasks/{}", Uuid::new_v4());
        let absent = call(&s, &event("GET", &absent_path, Some(STRANGER), ""));
        let malformed = call(&s, &event("GET", "/tasks/not-a-uuid", Some(STRANGER), ""));
        assert_eq!(foreign, absent);
        assert_eq!(foreign, malformed);
        assert_eq!(foreign.status_code, 404);
    }

    #[test]
    fn head_stripper_drops_the_runtime_prelude_and_task_id_line_only() {
        let mut h = HeadStripper::default();
        let prelude = br#"{"statusCode":200,"headers":{},"cookies":[]}"#;
        let mut wire = prelude.to_vec();
        wire.extend_from_slice(&[0; 8]);
        wire.extend_from_slice(b"00000000-0000-4000-8000-000000000001\nA\nB\n");
        // Split inside the prelude, inside the delimiter and inside the id line.
        let mut out = Vec::new();
        for part in [
            &wire[..10],
            &wire[10..prelude.len() + 3],
            &wire[prelude.len() + 3..prelude.len() + 20],
            &wire[prelude.len() + 20..],
        ] {
            out.extend(h.push(part).unwrap());
        }
        assert_eq!(out, b"A\nB\n");
        // After the head, every byte passes unchanged, including NULs and newlines.
        assert_eq!(
            h.push(b"\0\0\0\0\0\0\0\0\n").unwrap(),
            b"\0\0\0\0\0\0\0\0\n"
        );
    }

    #[test]
    fn head_stripper_rejects_a_head_that_never_ends() {
        let mut h = HeadStripper::default();
        assert!(h.push(&vec![b'x'; HeadStripper::MAX_HEAD + 1]).is_err());
    }

    #[test]
    fn stream_delivery_sends_task_id_frame_first() {
        let s = Mem::default();
        let r = call(&s, &event("POST", "/tasks/live", Some(ROLE_SESSION), "{}"));
        assert_eq!(r.status_code, 200);
        assert_eq!(r.headers["Content-Disposition"], "attachment");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&r.body)
            .unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("{\"task_id\":\""));
        assert!(text.ends_with("hi"));
    }
}
