//! `submit` and `get_status` (R-API-01..07, R-API-09, R-API-10, R-INP-01).
//!
//! Registry lookup, task store, dispatch/stream and result presigning are traits so the
//! service can be exercised without AWS. Submission order is fixed:
//! authenticate+authorize -> throttle -> registry lookup -> size check -> record `PENDING`
//! -> dispatch. Nothing that vends credentials or invokes a tenant runs before the first
//! four steps succeed (R-API-02, R-API-03, R-API-12).
use crate::auth::{
    authorize_read, authorize_submit, AuthError, PolicyEvaluator, Principal, RequestAuth,
};
use crate::throttle::{Throttle, Throttled};
use std::fmt;
use std::sync::Mutex;
use uuid::Uuid;

/// Fixed content type for every result delivery (R-API-07).
pub const RESULT_CONTENT_TYPE: &str = "application/octet-stream";
/// Fixed `Content-Disposition` for every result delivery (R-API-07).
pub const RESULT_CONTENT_DISPOSITION: &str = "attachment";
/// Lifetime of result presigned URLs, in seconds.
pub const RESULT_URL_TTL_SECS: u32 = 300;
/// Root of the locked results prefix. Result URLs may only address keys under
/// `results/<task_type>/<task_id>/`.
pub const LOCKED_RESULTS_PREFIX: &str = "results/";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    S3,
    Stream,
}

/// The subset of a task type's configuration the API needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskTypeInfo {
    pub delivery: Delivery,
    pub max_input_bytes: u32,
    /// Documented per-task-type error code extensions (R-FN-08).
    pub extra_error_codes: Vec<String>,
}

/// Registry lookup. Unknown ids return `None`.
pub trait TaskTypeLookup {
    fn get(&self, task_type: &str) -> Option<TaskTypeInfo>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Pending,
    Running,
    Succeeded,
    Failed,
    TimedOut,
    ClientDisconnected,
    Unknown,
}

impl TaskState {
    pub fn as_str(&self) -> &'static str {
        match self {
            TaskState::Pending => "PENDING",
            TaskState::Running => "RUNNING",
            TaskState::Succeeded => "SUCCEEDED",
            TaskState::Failed => "FAILED",
            TaskState::TimedOut => "TIMED_OUT",
            TaskState::ClientDisconnected => "CLIENT_DISCONNECTED",
            TaskState::Unknown => "UNKNOWN",
        }
    }
}

/// A task as stored. Never holds credentials or caller input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskRecord {
    pub task_id: Uuid,
    pub task_type: String,
    pub owner: Principal,
    pub state: TaskState,
    /// Raw error code as recorded; filtered to the fixed set before it leaves the API.
    pub error_code: Option<String>,
    /// Object keys of finalized results (relative to the bucket).
    pub result_keys: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreError;

/// Durable task store.
pub trait TaskStore {
    /// Durably record a new task as `PENDING`.
    fn insert_pending(
        &self,
        task_id: Uuid,
        task_type: &str,
        owner: &Principal,
    ) -> Result<(), StoreError>;
    fn get(&self, task_id: Uuid) -> Result<Option<TaskRecord>, StoreError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DispatchError;

/// Output of stream delivery after the tenant has been started.
pub type TenantStream = Box<dyn Iterator<Item = Vec<u8>> + Send>;

/// Vends credentials (if needed) and invokes the tenant.
pub trait Dispatch {
    /// S3 delivery: invoke asynchronously and return without waiting (R-API-05).
    fn dispatch(
        &self,
        task_id: Uuid,
        task_type: &str,
        owner: &Principal,
        input: &[u8],
    ) -> Result<(), DispatchError>;
    /// Stream delivery: start the tenant and return its output stream.
    fn start_stream(
        &self,
        task_id: Uuid,
        task_type: &str,
        owner: &Principal,
        input: &[u8],
    ) -> Result<TenantStream, DispatchError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PresignError;

/// Presigns a GET for a results-prefix object with the given fixed response headers.
pub trait ResultPresigner {
    fn presign_get(
        &self,
        key: &str,
        content_type: &str,
        content_disposition: &str,
        ttl_secs: u32,
    ) -> Result<String, PresignError>;
}

/// Source of task ids. Production uses [`OsIdSource`].
pub trait IdSource {
    fn new_task_id(&self) -> Uuid;
}

/// UUIDv4 from the operating system CSPRNG (R-API-04).
pub struct OsIdSource;

impl IdSource for OsIdSource {
    fn new_task_id(&self) -> Uuid {
        Uuid::new_v4()
    }
}

/// A submission. There is deliberately no task-id field: nothing the caller sends can
/// influence `task_id` (R-API-04). Extra caller fields are dropped by the transport layer.
#[derive(Debug, Clone)]
pub struct SubmitRequest {
    pub task_type: String,
    pub input: Vec<u8>,
}

/// Stream body: the `task_id` frame is always the first item, before any tenant byte
/// (R-API-10).
pub struct StreamBody {
    head: Option<Vec<u8>>,
    tenant: TenantStream,
}

impl StreamBody {
    fn new(task_id: Uuid, tenant: TenantStream) -> Self {
        Self {
            head: Some(format!("{{\"task_id\":\"{task_id}\"}}\n").into_bytes()),
            tenant,
        }
    }
}

impl Iterator for StreamBody {
    type Item = Vec<u8>;
    fn next(&mut self) -> Option<Vec<u8>> {
        self.head.take().or_else(|| self.tenant.next())
    }
}

pub enum SubmitResponse {
    /// S3 delivery: HTTP 202.
    Accepted { task_id: Uuid },
    /// Stream delivery: `task_id` first, then tenant bytes.
    Stream { task_id: Uuid, body: StreamBody },
}

impl SubmitResponse {
    pub fn status(&self) -> u16 {
        match self {
            SubmitResponse::Accepted { .. } => 202,
            SubmitResponse::Stream { .. } => 200,
        }
    }
    pub fn task_id(&self) -> Uuid {
        match self {
            SubmitResponse::Accepted { task_id } | SubmitResponse::Stream { task_id, .. } => {
                *task_id
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusResponse {
    pub task_id: Uuid,
    pub state: TaskState,
    /// Empty unless `state == Succeeded`.
    pub result_urls: Vec<String>,
    /// One of the fixed codes (or a documented extension of the task type); never tenant text.
    pub error_code: Option<String>,
}

impl StatusResponse {
    pub const CONTENT_TYPE: &'static str = RESULT_CONTENT_TYPE;
    pub const CONTENT_DISPOSITION: &'static str = RESULT_CONTENT_DISPOSITION;
}

/// API failures. Display text and codes are fixed strings; no tenant or internal detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Unauthenticated,
    Forbidden,
    UnknownTaskType,
    InputTooLarge,
    Throttled(Throttled),
    /// Task absent or not owned by the caller; the two are indistinguishable (R-API-06).
    NotFound,
    /// Store, dispatch or presign failure.
    Internal,
}

impl ApiError {
    pub fn status(&self) -> u16 {
        match self {
            ApiError::Unauthenticated => 401,
            ApiError::Forbidden => 403,
            ApiError::UnknownTaskType => 400,
            ApiError::InputTooLarge => 413,
            ApiError::Throttled(t) => t.status(),
            ApiError::NotFound => 404,
            ApiError::Internal => 500,
        }
    }
    pub fn code(&self) -> &'static str {
        match self {
            ApiError::Unauthenticated => "Unauthenticated",
            ApiError::Forbidden => "Forbidden",
            ApiError::UnknownTaskType => "UnknownTaskType",
            ApiError::InputTooLarge => "InputTooLarge",
            ApiError::Throttled(t) => t.code(),
            ApiError::NotFound => "NotFound",
            ApiError::Internal => "Internal",
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for ApiError {}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Unauthenticated => ApiError::Unauthenticated,
            AuthError::UnsupportedPrincipal | AuthError::Forbidden => ApiError::Forbidden,
        }
    }
}

/// The fixed error-code set (R-FN-08, `error-codes.schema.json`), spelled as stored.
const FIXED_ERROR_CODES: [&str; 4] = ["INVALID_INPUT", "TIMEOUT", "OUTPUT_TOO_LARGE", "INTERNAL"];

fn public_error_code(raw: &str, info: Option<&TaskTypeInfo>) -> String {
    if FIXED_ERROR_CODES.contains(&raw)
        || info.is_some_and(|i| i.extra_error_codes.iter().any(|c| c == raw))
    {
        raw.to_string()
    } else {
        "INTERNAL".to_string()
    }
}

fn result_key_allowed(key: &str, task_type: &str, task_id: Uuid) -> bool {
    let prefix = format!("{LOCKED_RESULTS_PREFIX}{task_type}/{task_id}/");
    key.len() > prefix.len()
        && key.starts_with(&prefix)
        && !key.split('/').any(|s| s == ".." || s == ".")
}

/// The task API service.
pub struct TaskApi<'a> {
    pub policy: &'a dyn PolicyEvaluator,
    pub registry: &'a dyn TaskTypeLookup,
    pub store: &'a dyn TaskStore,
    pub dispatch: &'a dyn Dispatch,
    pub presigner: &'a dyn ResultPresigner,
    pub ids: &'a dyn IdSource,
    pub throttle: &'a Mutex<Throttle>,
}

impl TaskApi<'_> {
    /// Submit a task. `now_ms` feeds the rate limiter.
    pub fn submit(
        &self,
        auth: &RequestAuth,
        req: SubmitRequest,
        now_ms: u64,
    ) -> Result<SubmitResponse, ApiError> {
        let owner = authorize_submit(self.policy, auth, &req.task_type)?;
        self.throttle
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .check(&owner, now_ms)
            .map_err(ApiError::Throttled)?;
        let info = self
            .registry
            .get(&req.task_type)
            .ok_or(ApiError::UnknownTaskType)?;
        if req.input.len() as u64 > u64::from(info.max_input_bytes) {
            return Err(ApiError::InputTooLarge);
        }
        let task_id = self.ids.new_task_id();
        self.store
            .insert_pending(task_id, &req.task_type, &owner)
            .map_err(|_| ApiError::Internal)?;
        match info.delivery {
            Delivery::S3 => {
                self.dispatch
                    .dispatch(task_id, &req.task_type, &owner, &req.input)
                    .map_err(|_| ApiError::Internal)?;
                Ok(SubmitResponse::Accepted { task_id })
            }
            Delivery::Stream => {
                let tenant = self
                    .dispatch
                    .start_stream(task_id, &req.task_type, &owner, &req.input)
                    .map_err(|_| ApiError::Internal)?;
                Ok(SubmitResponse::Stream {
                    task_id,
                    body: StreamBody::new(task_id, tenant),
                })
            }
        }
    }

    /// Read a task's status. Absent and non-owned tasks yield the identical `NotFound`.
    pub fn get_status(
        &self,
        auth: &RequestAuth,
        task_id: Uuid,
    ) -> Result<StatusResponse, ApiError> {
        let caller = crate::auth::authenticate(auth)?;
        let rec = match self.store.get(task_id).map_err(|_| ApiError::Internal)? {
            Some(r) if r.owner == caller => r,
            _ => return Err(ApiError::NotFound),
        };
        authorize_read(self.policy, auth, &rec.task_type)?;
        let info = self.registry.get(&rec.task_type);
        let result_urls = if rec.state == TaskState::Succeeded {
            rec.result_keys
                .iter()
                .map(|k| {
                    if !result_key_allowed(k, &rec.task_type, rec.task_id) {
                        return Err(ApiError::Internal);
                    }
                    self.presigner
                        .presign_get(
                            k,
                            RESULT_CONTENT_TYPE,
                            RESULT_CONTENT_DISPOSITION,
                            RESULT_URL_TTL_SECS,
                        )
                        .map_err(|_| ApiError::Internal)
                })
                .collect::<Result<Vec<_>, _>>()?
        } else {
            Vec::new()
        };
        Ok(StatusResponse {
            task_id: rec.task_id,
            state: rec.state,
            result_urls,
            error_code: rec
                .error_code
                .as_deref()
                .map(|c| public_error_code(c, info.as_ref())),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::derive_owner;
    use crate::throttle::Limits;
    use proptest::prelude::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    const ALICE: &str = "arn:aws:iam::123456789012:user/alice";
    const BOB: &str = "arn:aws:iam::123456789012:user/bob";

    struct AllowAll;
    impl PolicyEvaluator for AllowAll {
        fn is_allowed(&self, _: &str, _: &str, _: &str) -> bool {
            true
        }
    }
    struct DenyAll;
    impl PolicyEvaluator for DenyAll {
        fn is_allowed(&self, _: &str, _: &str, _: &str) -> bool {
            false
        }
    }
    struct Reg(HashMap<String, TaskTypeInfo>);
    impl TaskTypeLookup for Reg {
        fn get(&self, t: &str) -> Option<TaskTypeInfo> {
            self.0.get(t).cloned()
        }
    }
    #[derive(Default)]
    struct Store(RefCell<HashMap<Uuid, TaskRecord>>);
    impl TaskStore for Store {
        fn insert_pending(&self, id: Uuid, tt: &str, owner: &Principal) -> Result<(), StoreError> {
            self.0.borrow_mut().insert(
                id,
                TaskRecord {
                    task_id: id,
                    task_type: tt.into(),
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
    #[derive(Default)]
    struct Disp {
        calls: RefCell<u32>,
    }
    impl Dispatch for Disp {
        fn dispatch(&self, _: Uuid, _: &str, _: &Principal, _: &[u8]) -> Result<(), DispatchError> {
            *self.calls.borrow_mut() += 1;
            Ok(())
        }
        fn start_stream(
            &self,
            _: Uuid,
            _: &str,
            _: &Principal,
            _: &[u8],
        ) -> Result<TenantStream, DispatchError> {
            *self.calls.borrow_mut() += 1;
            Ok(Box::new(
                vec![b"tenant-1".to_vec(), b"tenant-2".to_vec()].into_iter(),
            ))
        }
    }
    struct Signer;
    impl ResultPresigner for Signer {
        fn presign_get(
            &self,
            key: &str,
            ct: &str,
            cd: &str,
            ttl: u32,
        ) -> Result<String, PresignError> {
            Ok(format!("https://s3/{key}?ct={ct}&cd={cd}&ttl={ttl}"))
        }
    }
    struct Fixed(Uuid);
    impl IdSource for Fixed {
        fn new_task_id(&self) -> Uuid {
            self.0
        }
    }

    fn reg(delivery: Delivery, max: u32) -> Reg {
        let mut m = HashMap::new();
        m.insert(
            "t".to_string(),
            TaskTypeInfo {
                delivery,
                max_input_bytes: max,
                extra_error_codes: vec!["Custom".into()],
            },
        );
        Reg(m)
    }
    fn who(arn: &str) -> RequestAuth {
        RequestAuth::SigV4 {
            caller_arn: arn.into(),
        }
    }
    fn thr() -> Mutex<Throttle> {
        Mutex::new(Throttle::new(Limits {
            burst: 1000,
            per_second: 1000,
            quota: 100_000,
            quota_window_ms: 1_000_000,
        }))
    }
    macro_rules! api {
        ($name:ident, $policy:expr, $reg:expr, $store:expr, $disp:expr, $ids:expr, $thr:expr) => {
            let $name = TaskApi {
                policy: $policy,
                registry: $reg,
                store: $store,
                dispatch: $disp,
                presigner: &Signer,
                ids: $ids,
                throttle: $thr,
            };
        };
    }
    fn req(input: &[u8]) -> SubmitRequest {
        SubmitRequest {
            task_type: "t".into(),
            input: input.to_vec(),
        }
    }

    #[test]
    fn s3_submit_returns_202_and_records_pending() {
        let (r, s, d, t) = (
            reg(Delivery::S3, 10),
            Store::default(),
            Disp::default(),
            thr(),
        );
        api!(a, &AllowAll, &r, &s, &d, &OsIdSource, &t);
        let resp = a.submit(&who(ALICE), req(b"hi"), 0).unwrap();
        assert_eq!(resp.status(), 202);
        let rec = s.get(resp.task_id()).unwrap().unwrap();
        assert_eq!(rec.state, TaskState::Pending);
        assert_eq!(rec.owner.as_str(), ALICE);
        assert_eq!(*d.calls.borrow(), 1);
        assert_eq!(resp.task_id().get_version_num(), 4);
    }

    #[test]
    fn rejections_have_no_side_effects() {
        let (r, s, d, t) = (
            reg(Delivery::S3, 3),
            Store::default(),
            Disp::default(),
            thr(),
        );
        {
            api!(a, &DenyAll, &r, &s, &d, &OsIdSource, &t);
            assert_eq!(
                a.submit(&who(ALICE), req(b"x"), 0).err(),
                Some(ApiError::Forbidden)
            );
            assert_eq!(
                a.submit(&RequestAuth::Unauthenticated, req(b"x"), 0).err(),
                Some(ApiError::Unauthenticated)
            );
        }
        api!(a, &AllowAll, &r, &s, &d, &OsIdSource, &t);
        let unknown = SubmitRequest {
            task_type: "nope".into(),
            input: vec![],
        };
        assert_eq!(
            a.submit(&who(ALICE), unknown, 0).err(),
            Some(ApiError::UnknownTaskType)
        );
        assert_eq!(
            a.submit(&who(ALICE), req(b"1234"), 0).err(),
            Some(ApiError::InputTooLarge)
        );
        assert!(a.submit(&who(ALICE), req(b"123"), 0).is_ok());
        assert_eq!(s.0.borrow().len(), 1);
        assert_eq!(*d.calls.borrow(), 1);
    }

    #[test]
    fn throttled_before_any_effect_and_distinguishable() {
        let (r, s, d) = (reg(Delivery::S3, 10), Store::default(), Disp::default());
        let t = Mutex::new(Throttle::new(Limits {
            burst: 1,
            per_second: 0,
            quota: 10,
            quota_window_ms: 1_000_000,
        }));
        api!(a, &AllowAll, &r, &s, &d, &OsIdSource, &t);
        assert!(a.submit(&who(ALICE), req(b"x"), 0).is_ok());
        let e = a.submit(&who(ALICE), req(b"x"), 0).err().unwrap();
        assert!(matches!(e, ApiError::Throttled(_)));
        assert_eq!((e.status(), e.code()), (429, "Throttled"));
        assert_eq!(*d.calls.borrow(), 1);
    }

    #[test]
    fn stream_sends_task_id_first() {
        let (r, s, d, t) = (
            reg(Delivery::Stream, 10),
            Store::default(),
            Disp::default(),
            thr(),
        );
        let id = Uuid::new_v4();
        let ids = Fixed(id);
        api!(a, &AllowAll, &r, &s, &d, &ids, &t);
        let SubmitResponse::Stream { task_id, body } = a.submit(&who(ALICE), req(b"x"), 0).unwrap()
        else {
            panic!("expected stream")
        };
        assert_eq!(task_id, id);
        let chunks: Vec<_> = body.collect();
        assert_eq!(chunks.len(), 3);
        assert!(String::from_utf8(chunks[0].clone())
            .unwrap()
            .contains(&id.to_string()));
        assert_eq!(chunks[1], b"tenant-1");
    }

    #[test]
    fn status_not_found_identical_for_other_owner_and_missing() {
        let (r, s, d, t) = (
            reg(Delivery::S3, 10),
            Store::default(),
            Disp::default(),
            thr(),
        );
        api!(a, &AllowAll, &r, &s, &d, &OsIdSource, &t);
        let id = a.submit(&who(ALICE), req(b"x"), 0).unwrap().task_id();
        let other = a.get_status(&who(BOB), id).err();
        let missing = a.get_status(&who(BOB), Uuid::new_v4()).err();
        assert_eq!(other, Some(ApiError::NotFound));
        assert_eq!(other, missing);
        assert_eq!(
            a.get_status(&who(ALICE), id).unwrap().state,
            TaskState::Pending
        );
        // role sessions share ownership
        let owner = derive_owner("arn:aws:sts::123456789012:assumed-role/R/s1").unwrap();
        s.insert_pending(Uuid::new_v4(), "t", &owner).unwrap();
        let rid =
            *s.0.borrow()
                .keys()
                .find(|k| s.0.borrow()[k].owner == owner)
                .unwrap();
        assert!(a
            .get_status(&who("arn:aws:sts::123456789012:assumed-role/R/s2"), rid)
            .is_ok());
    }

    #[test]
    fn status_results_and_error_codes_are_constrained() {
        let (r, s, d, t) = (
            reg(Delivery::S3, 10),
            Store::default(),
            Disp::default(),
            thr(),
        );
        api!(a, &AllowAll, &r, &s, &d, &OsIdSource, &t);
        let id = a.submit(&who(ALICE), req(b"x"), 0).unwrap().task_id();
        {
            let mut m = s.0.borrow_mut();
            let rec = m.get_mut(&id).unwrap();
            rec.state = TaskState::Succeeded;
            rec.result_keys = vec![format!("results/t/{id}/out.bin")];
        }
        let st = a.get_status(&who(ALICE), id).unwrap();
        assert_eq!(st.result_urls.len(), 1);
        assert!(
            st.result_urls[0].contains("cd=attachment")
                && st.result_urls[0].contains("application/octet-stream")
        );
        // key outside the locked prefix is never presigned
        s.0.borrow_mut().get_mut(&id).unwrap().result_keys =
            vec![format!("outputs/t/{id}/out.bin")];
        assert_eq!(
            a.get_status(&who(ALICE), id).err(),
            Some(ApiError::Internal)
        );
        // error codes
        {
            let mut m = s.0.borrow_mut();
            let rec = m.get_mut(&id).unwrap();
            rec.state = TaskState::Failed;
            rec.error_code = Some("secret tenant text".into());
        }
        let st = a.get_status(&who(ALICE), id).unwrap();
        assert_eq!(st.error_code.as_deref(), Some("INTERNAL"));
        s.0.borrow_mut().get_mut(&id).unwrap().error_code = Some("TIMEOUT".into());
        assert_eq!(
            a.get_status(&who(ALICE), id).unwrap().error_code.as_deref(),
            Some("TIMEOUT")
        );
        assert!(st.result_urls.is_empty());
        s.0.borrow_mut().get_mut(&id).unwrap().error_code = Some("Custom".into());
        assert_eq!(
            a.get_status(&who(ALICE), id).unwrap().error_code.as_deref(),
            Some("Custom")
        );
    }

    proptest! {
        /// Task ids are server-generated: no input can select them.
        /// **Validates: Requirements R-API-04**
        #[test]
        fn caller_input_never_determines_task_id(input in proptest::collection::vec(any::<u8>(), 0..10)) {
            let (r, s, d, t) = (reg(Delivery::S3, 10), Store::default(), Disp::default(), thr());
            api!(a, &AllowAll, &r, &s, &d, &OsIdSource, &t);
            let text = String::from_utf8_lossy(&input).to_string();
            let id1 = a.submit(&who(ALICE), req(&input), 0).unwrap().task_id();
            let id2 = a.submit(&who(ALICE), req(&input), 0).unwrap().task_id();
            prop_assert_ne!(id1, id2);
            prop_assert!(!text.contains(&id1.to_string()));
        }
    }
}
