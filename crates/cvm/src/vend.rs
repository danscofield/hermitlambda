//! `Cvm::vend`: the only place that assumes base roles (R-CVM-01).
//!
//! Flow: check config and session duration, call the hook, lint its response, merge the
//! mandatory output grant, assume the base role, and return a [`Session`]. Every failure is
//! fail-closed (R-CVM-07): no credentials are issued and the caller must not invoke the tenant.
//!
//! Secrets: [`AssumedCredentials`], `ScopedCredentials` and `SigningSession` redact their `Debug`
//! output, [`CvmError`] carries only fixed codes (never hook text, STS text, or policy
//! contents), and this module has no logging, metrics, or tracing calls (R-CVM-06, R-SEC-01).
//!
//! Session layout by `(output_access, credentials)`:
//! * `scoped` output: one session, hook policy plus the output grant, delivered to the tenant.
//! * `presigned` output: a signer session holding only the output grant (R-OUT-08). It is
//!   returned in [`Session::presign`] and never as credentials. If `credentials = scoped`, a
//!   second session with the hook policy only is vended as [`Session::credentials`].
//! * `none` output with `credentials = scoped`: one session, hook policy only.
//!
//! The hook response is always called and linted, but its grants only reach the delivered
//! credentials session. The audit record describes the delivered session when there is one,
//! otherwise the signer session. A hook's `duration_seconds` is ignored: the duration comes from
//! R-CVM-05.

use std::collections::BTreeMap;
use std::time::Duration;

use hermit_core::wire::ScopedCredentials;
use hermit_core::{Credentials, HookAudit, OutputAccess, TaskId, Timestamp};
use hermit_hooks::builtin::builtin_hook;
use hermit_hooks::invoker::{invoke_hook, HookError, HookLambda, LambdaError};
use hermit_hooks::request::build_request;
use hermit_hooks::{
    lint, HookKind, HookResponse, HookTaskMetadata, LintContext, Violation, MAX_POLICY_CHARS,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::presign::SigningSession;
use crate::session_duration::{compute_session_duration, SessionBounds};

const POLICY_VERSION: &str = "2012-10-17";
const BUILTIN_HOOK_ID: &str = "builtin";

// ---------------------------------------------------------------------------------------------
// Ports
// ---------------------------------------------------------------------------------------------

/// Time source, so tests control issue and expiry times.
pub trait Clock {
    fn now_ms(&self) -> Timestamp;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> Timestamp {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// One `sts:AssumeRole` call. Contains no secrets, so it may be inspected freely.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssumeRoleRequest {
    pub role_arn: String,
    pub role_session_name: String,
    /// Compact inline session policy JSON.
    pub policy: String,
    pub policy_arns: Vec<String>,
    pub tags: Vec<(String, String)>,
    pub duration_seconds: u32,
}

/// Credentials returned by STS. `Debug` is redacted.
#[derive(Clone, PartialEq, Eq)]
pub struct AssumedCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    /// Unix seconds.
    pub expires_at_secs: u64,
}

impl std::fmt::Debug for AssumedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AssumedCredentials(<redacted>)")
    }
}

/// Why STS refused. Fixed codes only; implementations must not copy service text into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StsError {
    #[error("sts access denied")]
    AccessDenied,
    #[error("sts throttled")]
    Throttled,
    #[error("sts error")]
    Other,
}

/// STS behind a trait so it can be faked. The real implementation lives with the deployment.
pub trait Sts {
    fn assume_role(&self, req: &AssumeRoleRequest) -> Result<AssumedCredentials, StsError>;
}

// ---------------------------------------------------------------------------------------------
// Inputs and outputs
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookRef {
    /// Built-in hook: no additional grants (R-HOOK-01). Evaluated in-process.
    Builtin,
    Custom {
        function: String,
        id: String,
        version: String,
    },
}

/// The slice of task-type configuration `vend` needs.
#[derive(Debug, Clone)]
pub struct VendConfig {
    pub output_access: OutputAccess,
    pub credentials: Credentials,
    pub base_role_arn: Option<String>,
    pub output_bucket: Option<String>,
    pub hook: HookRef,
    /// `scope_down_config`, passed to the hook untouched.
    pub scope_down_config: Value,
    pub pass_input: bool,
    /// Task type setting that relaxes task-ID scoping of hook `Allow` resources (R-HOOK-07).
    pub relax_task_id_scoping: bool,
    /// The base role's maximum session duration (R-CVM-05).
    pub base_role_max_session_seconds: u64,
}

/// Deployment-wide CVM settings.
#[derive(Debug, Clone, Default)]
pub struct CvmSettings {
    pub max_async_event_age_seconds: u64,
    pub margin_seconds: u64,
    /// `None` uses the default hook bound of 2 seconds (R-HOOK-09).
    pub hook_timeout: Option<Duration>,
    pub managed_policy_allowlist: Vec<String>,
}

/// A task to vend for. `input` is read only when `VendConfig::pass_input` is set (R-SEC-02).
#[derive(Debug, Clone)]
pub struct VendTask {
    pub metadata: HookTaskMetadata,
    pub input: Vec<u8>,
}

/// Result of a successful vend. It is not `Serialize`; the envelope builder takes the parts.
#[derive(Debug, Clone)]
pub struct Session {
    /// Credentials to deliver to the tenant. `None` for signer-only tasks.
    pub credentials: Option<ScopedCredentials>,
    /// Session used only to sign presigned targets. Never delivered.
    pub presign: Option<SigningSession>,
    /// Earliest expiry across the sessions, milliseconds since the epoch.
    pub expires_at: Timestamp,
    /// What the task record stores (R-CVM-10). Holds no credentials.
    pub audit: HookAudit,
}

/// Failure reasons. Display strings are fixed and carry no hook, STS, or caller-supplied text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CvmError {
    #[error("task needs no session")]
    NothingToVend,
    #[error("task type has no base role")]
    MissingBaseRole,
    #[error("task type has no valid output bucket")]
    InvalidOutputBucket,
    #[error("no valid session duration")]
    Duration,
    #[error("hook timed out")]
    HookTimeout,
    #[error("hook call failed")]
    HookFailed,
    #[error("hook response invalid")]
    HookInvalid,
    #[error("hook response rejected by lint ({} violations)", .0.len())]
    LintRejected(Vec<&'static str>),
    #[error("hook response denies the mandatory output grant")]
    DeniesOutputGrant,
    #[error("composed session policy is empty")]
    EmptyPolicy,
    #[error("composed session policy exceeds the size limit")]
    PolicyTooLarge,
    #[error("sts assume-role failed")]
    Sts(StsError),
    #[error("sts session does not last long enough")]
    SessionTooShort,
}

pub trait Cvm {
    fn vend(&self, task: &VendTask, config: &VendConfig) -> Result<Session, CvmError>;
}

// ---------------------------------------------------------------------------------------------
// Implementation
// ---------------------------------------------------------------------------------------------

pub struct CredentialVendor<'a> {
    pub sts: &'a dyn Sts,
    pub hooks: &'a dyn HookLambda,
    pub clock: &'a dyn Clock,
    pub settings: CvmSettings,
}

impl Cvm for CredentialVendor<'_> {
    fn vend(&self, task: &VendTask, config: &VendConfig) -> Result<Session, CvmError> {
        let meta = &task.metadata;
        let wants_output = config.output_access != OutputAccess::None;
        let wants_creds = config.output_access == OutputAccess::Scoped
            || config.credentials == Credentials::Scoped;
        if !wants_output && !wants_creds {
            return Err(CvmError::NothingToVend);
        }
        let role = config
            .base_role_arn
            .as_deref()
            .ok_or(CvmError::MissingBaseRole)?;
        let grant = if wants_output {
            let bucket = config
                .output_bucket
                .as_deref()
                .ok_or(CvmError::InvalidOutputBucket)?;
            Some(OutputGrant::new(
                bucket,
                meta.task_type.as_str(),
                &meta.task_id,
            )?)
        } else {
            None
        };
        let duration = compute_session_duration(SessionBounds {
            timeout_seconds: u64::from(meta.timeout_seconds),
            max_async_event_age_seconds: self.settings.max_async_event_age_seconds,
            margin_seconds: self.settings.margin_seconds,
            base_role_max_session_seconds: config.base_role_max_session_seconds,
        })
        .map_err(|_| CvmError::Duration)?;
        let duration_seconds = u32::try_from(duration).map_err(|_| CvmError::Duration)?;

        let (hook_id, hook_version, resp) = self.call_hook(task, config)?;
        let allowlist = &self.settings.managed_policy_allowlist;
        let ctx = LintContext {
            task_id: &meta.task_id,
            kind: match config.hook {
                HookRef::Builtin => HookKind::Builtin,
                HookRef::Custom { .. } => HookKind::Custom,
            },
            relax_task_id_scoping: config.relax_task_id_scoping,
            managed_policy_allowlist: allowlist,
            reserved_policy_chars: grant.as_ref().map_or(0, |g| g.statement_chars() + 1),
        };
        lint(&resp, &ctx)
            .map_err(|v| CvmError::LintRejected(v.iter().map(violation_code).collect()))?;
        if let Some(g) = &grant {
            let hook_statements = statements_of(&resp.session_policy);
            if hook_statements
                .iter()
                .any(|s| denies_grant(s, &g.resource_prefix()))
            {
                return Err(CvmError::DeniesOutputGrant);
            }
        }

        let session_name = meta.task_id.to_string();
        // Delivered credentials session. Scoped output carries the grant; otherwise hook only.
        let creds_session = if wants_creds {
            let merge = (config.output_access == OutputAccess::Scoped)
                .then_some(grant.as_ref())
                .flatten();
            let policy = compose_policy(&resp.session_policy, merge.map(OutputGrant::statement))?;
            let tags = session_tags(&resp.session_tags, meta.task_type.as_str(), &session_name);
            let req = AssumeRoleRequest {
                role_arn: role.to_owned(),
                role_session_name: session_name.clone(),
                policy: policy.to_string(),
                policy_arns: resp.managed_policy_arns.clone(),
                tags,
                duration_seconds,
            };
            Some(self.assume(req)?)
        } else {
            None
        };
        // Signer session: output grant only, no hook grants or managed policies (R-OUT-08).
        let signer_session = if config.output_access == OutputAccess::Presigned {
            let g = grant.as_ref().ok_or(CvmError::InvalidOutputBucket)?;
            let policy = compose_policy(&json!({}), Some(g.statement()))?;
            let tags = session_tags(&BTreeMap::new(), meta.task_type.as_str(), &session_name);
            let req = AssumeRoleRequest {
                role_arn: role.to_owned(),
                role_session_name: session_name.clone(),
                policy: policy.to_string(),
                policy_arns: Vec::new(),
                tags,
                duration_seconds,
            };
            Some((self.assume(req)?, g))
        } else {
            None
        };

        let issued_at = creds_session
            .as_ref()
            .map(|s| s.issued_at)
            .or(signer_session.as_ref().map(|(s, _)| s.issued_at))
            .ok_or(CvmError::NothingToVend)?;
        let mut expiries = Vec::new();
        let credentials = creds_session.as_ref().map(|s| {
            expiries.push(s.creds.expires_at_secs);
            ScopedCredentials {
                access_key_id: s.creds.access_key_id.clone(),
                secret_access_key: s.creds.secret_access_key.clone(),
                session_token: s.creds.session_token.clone(),
                expiration: iso8601(s.creds.expires_at_secs),
            }
        });
        let presign = match &signer_session {
            Some((s, g)) => {
                expiries.push(s.creds.expires_at_secs);
                Some(
                    SigningSession::new(
                        s.creds.access_key_id.clone(),
                        s.creds.secret_access_key.clone(),
                        s.creds.session_token.clone(),
                        s.creds.expires_at_secs,
                        g.key_prefix(),
                    )
                    .map_err(|_| CvmError::Sts(StsError::Other))?,
                )
            }
            None => None,
        };
        let primary = creds_session
            .as_ref()
            .or(signer_session.as_ref().map(|(s, _)| s))
            .ok_or(CvmError::NothingToVend)?;
        let expires_secs = expiries.into_iter().min().ok_or(CvmError::NothingToVend)?;
        Ok(Session {
            credentials,
            presign,
            expires_at: expires_secs.saturating_mul(1000),
            audit: HookAudit {
                hook_id,
                hook_version,
                api_version: resp.api_version,
                session_policy_sha256: hex(&Sha256::digest(primary.request.policy.as_bytes())),
                session_tags: primary.request.tags.iter().cloned().collect(),
                issued_at,
                expires_at: expires_secs.saturating_mul(1000),
            },
        })
    }
}

/// An assumed session together with the request that produced it (for the audit record).
struct Assumed {
    request: AssumeRoleRequest,
    creds: AssumedCredentials,
    issued_at: Timestamp,
}

impl CredentialVendor<'_> {
    fn call_hook(
        &self,
        task: &VendTask,
        config: &VendConfig,
    ) -> Result<(String, String, HookResponse), CvmError> {
        let request = build_request(
            task.metadata.clone(),
            config.scope_down_config.clone(),
            config.pass_input,
            &task.input,
        );
        match &config.hook {
            HookRef::Builtin => {
                let resp = builtin_hook(&request).map_err(|_| CvmError::HookInvalid)?;
                Ok((
                    BUILTIN_HOOK_ID.to_owned(),
                    env!("CARGO_PKG_VERSION").to_owned(),
                    resp,
                ))
            }
            HookRef::Custom {
                function,
                id,
                version,
            } => {
                let resp = invoke_hook(self.hooks, function, &request, self.settings.hook_timeout)
                    .map_err(|e| match e {
                        HookError::Lambda(LambdaError::Timeout) => CvmError::HookTimeout,
                        HookError::Lambda(_) | HookError::Serialize => CvmError::HookFailed,
                        HookError::InvalidResponse(_) => CvmError::HookInvalid,
                    })?;
                Ok((id.clone(), version.clone(), resp))
            }
        }
    }

    fn assume(&self, request: AssumeRoleRequest) -> Result<Assumed, CvmError> {
        let issued_at = self.clock.now_ms();
        let creds = self.sts.assume_role(&request).map_err(CvmError::Sts)?;
        // The session must last at least as long as requested (R-CVM-05).
        let required_secs = issued_at / 1000 + u64::from(request.duration_seconds);
        if creds.expires_at_secs < required_secs {
            return Err(CvmError::SessionTooShort);
        }
        Ok(Assumed {
            request,
            creds,
            issued_at,
        })
    }
}

fn session_tags(
    hook_tags: &BTreeMap<String, String>,
    task_type: &str,
    task_id: &str,
) -> Vec<(String, String)> {
    let mut tags = hook_tags.clone();
    // Inserted last so a hook can never override them (R-CVM-02).
    tags.insert("tenant_id".into(), task_id.to_owned());
    tags.insert("task_type".into(), task_type.to_owned());
    tags.into_iter().collect()
}

// ---------------------------------------------------------------------------------------------
// Policy composition
// ---------------------------------------------------------------------------------------------

/// The mandatory grant: `s3:PutObject` on exactly `outputs/<task_type>/<task_id>/*` (R-CVM-04).
#[derive(Debug, Clone)]
pub struct OutputGrant {
    bucket: String,
    task_type: String,
    task_id: String,
}

impl OutputGrant {
    pub fn new(bucket: &str, task_type: &str, task_id: &TaskId) -> Result<Self, CvmError> {
        let ok = (3..=63).contains(&bucket.len())
            && bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !ok {
            return Err(CvmError::InvalidOutputBucket);
        }
        Ok(Self {
            bucket: bucket.to_owned(),
            task_type: task_type.to_owned(),
            task_id: task_id.to_string(),
        })
    }

    /// Object key prefix, `outputs/<task_type>/<task_id>/`.
    pub fn key_prefix(&self) -> String {
        format!("outputs/{}/{}/", self.task_type, self.task_id)
    }

    /// ARN prefix without the trailing wildcard.
    fn resource_prefix(&self) -> String {
        format!("arn:aws:s3:::{}/{}", self.bucket, self.key_prefix())
    }

    pub fn statement(&self) -> Value {
        json!({
            "Effect": "Allow",
            "Action": "s3:PutObject",
            "Resource": format!("{}*", self.resource_prefix()),
        })
    }

    fn statement_chars(&self) -> usize {
        self.statement().to_string().chars().count()
    }
}

/// Merges hook statements and the optional mandatory grant into one policy document.
/// The result contains exactly the hook's statements plus the grant, nothing else (Property 12).
/// An empty result is an error: STS would accept it but it grants nothing, which is a
/// misconfiguration, and the CVM fails closed.
pub fn compose_policy(hook_policy: &Value, grant: Option<Value>) -> Result<Value, CvmError> {
    let mut statements: Vec<Value> = statements_of(hook_policy).into_iter().cloned().collect();
    statements.extend(grant);
    if statements.is_empty() {
        return Err(CvmError::EmptyPolicy);
    }
    let doc = json!({ "Version": POLICY_VERSION, "Statement": statements });
    if doc.to_string().chars().count() > MAX_POLICY_CHARS {
        return Err(CvmError::PolicyTooLarge);
    }
    Ok(doc)
}

fn statements_of(policy: &Value) -> Vec<&Value> {
    match policy.get("Statement") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        _ => Vec::new(),
    }
}

/// True when a hook `Deny` statement could block `s3:PutObject` on the grant's resources.
/// Conservative: conditions are ignored, and any overlap of the resource patterns counts.
fn denies_grant(statement: &Value, grant_prefix: &str) -> bool {
    let Some(st) = statement.as_object() else {
        return false;
    };
    if st.get("Effect").and_then(Value::as_str) != Some("Deny") {
        return false;
    }
    let (Some(actions), Some(resources)) = (string_list(st, "Action"), string_list(st, "Resource"))
    else {
        return true; // Malformed Deny: cannot prove it is harmless.
    };
    actions
        .iter()
        .any(|a| glob_match(&a.to_ascii_lowercase(), "s3:putobject"))
        && resources.iter().any(|r| patterns_overlap(r, grant_prefix))
}

fn patterns_overlap(resource: &str, grant_prefix: &str) -> bool {
    match resource.find(['*', '?']) {
        None => resource.starts_with(grant_prefix),
        Some(i) => {
            let literal = &resource[..i];
            literal.starts_with(grant_prefix) || grant_prefix.starts_with(literal)
        }
    }
}

fn string_list(st: &Map<String, Value>, key: &str) -> Option<Vec<String>> {
    match st.get(key)? {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Array(a) if !a.is_empty() => {
            a.iter().map(|x| x.as_str().map(str::to_owned)).collect()
        }
        _ => None,
    }
}

/// `*` and `?` glob match.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pattern.chars().collect(), text.chars().collect());
    let (mut pi, mut ti, mut star, mut mark) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// Fixed code per violation, so errors never echo hook-supplied strings.
fn violation_code(v: &Violation) -> &'static str {
    match v {
        Violation::UnsupportedApiVersion(_) => "unsupported_api_version",
        Violation::MalformedPolicy(_) => "malformed_policy",
        Violation::WildcardResource(_) => "wildcard_resource",
        Violation::WildcardAction(_) => "wildcard_action",
        Violation::ForbiddenElement(..) => "forbidden_element",
        Violation::ForbiddenService(..) => "forbidden_service",
        Violation::ResourceNotTaskScoped(..) => "resource_not_task_scoped",
        Violation::ReservedTagKey(_) => "reserved_tag_key",
        Violation::ManagedPolicyNotAllowed(_) => "managed_policy_not_allowed",
        Violation::TooManyManagedPolicies(_) => "too_many_managed_policies",
        Violation::PolicyTooLarge { .. } => "policy_too_large",
        Violation::TooManyTags(_) => "too_many_tags",
        Violation::TagKeyLength(_) => "tag_key_length",
        Violation::TagValueLength(_) => "tag_value_length",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `YYYY-MM-DDTHH:MM:SSZ` for unix seconds.
fn iso8601(t: u64) -> String {
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::{Delivery, TaskTypeId};
    use std::cell::RefCell;

    const NOW_MS: u64 = 1_700_000_000_000;
    const SECRET: &str = "SECRETKEY-do-not-leak";
    const TOKEN: &str = "TOKEN-do-not-leak";

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> Timestamp {
            NOW_MS
        }
    }

    #[derive(Default)]
    struct FakeSts {
        calls: RefCell<Vec<AssumeRoleRequest>>,
        fail: Option<StsError>,
        short: bool,
    }
    impl Sts for FakeSts {
        fn assume_role(&self, req: &AssumeRoleRequest) -> Result<AssumedCredentials, StsError> {
            self.calls.borrow_mut().push(req.clone());
            if let Some(e) = self.fail {
                return Err(e);
            }
            let life = if self.short {
                1
            } else {
                u64::from(req.duration_seconds)
            };
            Ok(AssumedCredentials {
                access_key_id: "AKIAFAKE".into(),
                secret_access_key: SECRET.into(),
                session_token: TOKEN.into(),
                expires_at_secs: NOW_MS / 1000 + life,
            })
        }
    }

    struct FakeHook(Result<Vec<u8>, LambdaError>);
    impl HookLambda for FakeHook {
        fn invoke(&self, _: &str, _: &[u8], _: Duration) -> Result<Vec<u8>, LambdaError> {
            self.0.clone()
        }
    }

    fn task() -> VendTask {
        VendTask {
            metadata: HookTaskMetadata {
                task_id: TaskId::new(),
                task_type: TaskTypeId::parse("shot").unwrap(),
                owner: "arn:aws:iam::1:user/u".into(),
                delivery: Delivery::S3,
                timeout_seconds: 60,
                input_size: 0,
                input_sha256: "00".repeat(32),
            },
            input: vec![],
        }
    }

    fn config(output: OutputAccess, creds: Credentials, hook: HookRef) -> VendConfig {
        VendConfig {
            output_access: output,
            credentials: creds,
            base_role_arn: Some("arn:aws:iam::1:role/base".into()),
            output_bucket: Some("out-bucket".into()),
            hook,
            scope_down_config: json!({}),
            pass_input: false,
            relax_task_id_scoping: false,
            base_role_max_session_seconds: 3600,
        }
    }

    fn custom() -> HookRef {
        HookRef::Custom {
            function: "fn".into(),
            id: "my-hook".into(),
            version: "7".into(),
        }
    }

    fn hook_reply(task: &VendTask, policy: Value, tags: Value) -> FakeHook {
        let _ = task;
        FakeHook(Ok(
            json!({"api_version":1,"session_policy":policy,"session_tags":tags})
                .to_string()
                .into_bytes(),
        ))
    }

    fn run(
        sts: &FakeSts,
        hook: &FakeHook,
        t: &VendTask,
        c: &VendConfig,
    ) -> Result<Session, CvmError> {
        let v = CredentialVendor {
            sts,
            hooks: hook,
            clock: &FixedClock,
            settings: CvmSettings {
                max_async_event_age_seconds: 60,
                margin_seconds: 60,
                ..Default::default()
            },
        };
        v.vend(t, c)
    }

    fn no_hook() -> FakeHook {
        FakeHook(Err(LambdaError::Failed("unused".into())))
    }

    #[test]
    fn presigned_only_signs_and_never_delivers_credentials() {
        let (sts, t) = (FakeSts::default(), task());
        let c = config(OutputAccess::Presigned, Credentials::None, HookRef::Builtin);
        let s = run(&sts, &no_hook(), &t, &c).unwrap();
        assert!(s.credentials.is_none());
        assert!(s.presign.is_some());
        let calls = sts.calls.borrow();
        assert_eq!(calls.len(), 1);
        let id = t.metadata.task_id.to_string();
        assert_eq!(calls[0].role_session_name, id);
        assert_eq!(
            calls[0].tags,
            vec![
                ("task_type".into(), "shot".into()),
                ("tenant_id".into(), id.clone())
            ]
        );
        let policy: Value = serde_json::from_str(&calls[0].policy).unwrap();
        assert_eq!(
            policy["Statement"],
            json!([{"Effect":"Allow","Action":"s3:PutObject",
                    "Resource": format!("arn:aws:s3:::out-bucket/outputs/shot/{id}/*")}])
        );
        assert_eq!(s.audit.hook_id, "builtin");
        assert_eq!(s.audit.session_policy_sha256.len(), 64);
        assert_eq!(s.audit.issued_at, NOW_MS);
        assert_eq!(s.audit.expires_at, NOW_MS + 900_000);
    }

    #[test]
    fn scoped_output_merges_hook_statements_with_grant_and_pins_tags() {
        let (sts, t) = (FakeSts::default(), task());
        let id = t.metadata.task_id.to_string();
        let hook_stmt = json!({"Effect":"Allow","Action":"s3:GetObject",
            "Resource": format!("arn:aws:s3:::in/{id}/*")});
        let hook = hook_reply(
            &t,
            json!({"Version":"2012-10-17","Statement":[hook_stmt]}),
            json!({"team":"a"}),
        );
        let c = config(OutputAccess::Scoped, Credentials::Scoped, custom());
        let s = run(&sts, &hook, &t, &c).unwrap();
        assert!(s.credentials.is_some() && s.presign.is_none());
        let calls = sts.calls.borrow();
        assert_eq!(calls.len(), 1);
        let policy: Value = serde_json::from_str(&calls[0].policy).unwrap();
        assert_eq!(policy["Statement"].as_array().unwrap().len(), 2);
        assert_eq!(policy["Statement"][0], hook_stmt);
        assert!(calls[0].tags.contains(&("team".into(), "a".into())));
        assert!(calls[0].tags.contains(&("tenant_id".into(), id)));
        assert_eq!(
            (s.audit.hook_id.as_str(), s.audit.hook_version.as_str()),
            ("my-hook", "7")
        );
        assert_eq!(s.audit.session_tags.len(), 3);
    }

    #[test]
    fn presigned_with_credentials_uses_separate_sessions() {
        let (sts, t) = (FakeSts::default(), task());
        let id = t.metadata.task_id.to_string();
        let hook_stmt = json!({"Effect":"Allow","Action":"s3:GetObject",
            "Resource": format!("arn:aws:s3:::in/{id}/*")});
        let hook = hook_reply(&t, json!({"Statement":[hook_stmt]}), json!({}));
        let c = config(OutputAccess::Presigned, Credentials::Scoped, custom());
        let s = run(&sts, &hook, &t, &c).unwrap();
        assert!(s.credentials.is_some() && s.presign.is_some());
        let calls = sts.calls.borrow();
        assert_eq!(calls.len(), 2);
        assert!(
            !calls[0].policy.contains("PutObject"),
            "delivered credentials get no output grant"
        );
        assert!(calls[1].policy.contains("PutObject") && !calls[1].policy.contains("GetObject"));
    }

    #[test]
    fn no_output_means_no_grant() {
        let (sts, t) = (FakeSts::default(), task());
        let id = t.metadata.task_id.to_string();
        let hook = hook_reply(
            &t,
            json!({"Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":format!("arn:aws:s3:::in/{id}")}]}),
            json!({}),
        );
        let c = config(OutputAccess::None, Credentials::Scoped, custom());
        run(&sts, &hook, &t, &c).unwrap();
        assert!(!sts.calls.borrow()[0].policy.contains("PutObject"));
    }

    #[test]
    fn nothing_to_vend_and_empty_policy_fail_closed() {
        let (sts, t) = (FakeSts::default(), task());
        let c = config(OutputAccess::None, Credentials::None, HookRef::Builtin);
        assert_eq!(
            run(&sts, &no_hook(), &t, &c).unwrap_err(),
            CvmError::NothingToVend
        );
        let c = config(OutputAccess::None, Credentials::Scoped, HookRef::Builtin);
        assert_eq!(
            run(&sts, &no_hook(), &t, &c).unwrap_err(),
            CvmError::EmptyPolicy
        );
        assert!(sts.calls.borrow().is_empty());
    }

    #[test]
    fn hook_failures_and_lint_failures_never_reach_sts() {
        let t = task();
        let c = config(OutputAccess::Scoped, Credentials::Scoped, custom());
        let cases = [
            (FakeHook(Err(LambdaError::Timeout)), CvmError::HookTimeout),
            (
                FakeHook(Err(LambdaError::Failed("boom".into()))),
                CvmError::HookFailed,
            ),
            (FakeHook(Ok(b"nope".to_vec())), CvmError::HookInvalid),
        ];
        for (hook, want) in cases {
            let sts = FakeSts::default();
            assert_eq!(run(&sts, &hook, &t, &c).unwrap_err(), want);
            assert!(sts.calls.borrow().is_empty());
        }
        let sts = FakeSts::default();
        let bad = hook_reply(
            &t,
            json!({"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}),
            json!({}),
        );
        assert!(matches!(
            run(&sts, &bad, &t, &c).unwrap_err(),
            CvmError::LintRejected(_)
        ));
        let tag = hook_reply(&t, json!({}), json!({"tenant_id":"other"}));
        assert!(matches!(
            run(&sts, &tag, &t, &c).unwrap_err(),
            CvmError::LintRejected(_)
        ));
        assert!(sts.calls.borrow().is_empty());
    }

    #[test]
    fn hook_deny_of_output_writes_is_rejected() {
        let t = task();
        let id = t.metadata.task_id.to_string();
        let c = config(OutputAccess::Scoped, Credentials::Scoped, custom());
        let denies = [
            (
                "s3:PutObject",
                format!("arn:aws:s3:::out-bucket/outputs/shot/{id}/*"),
            ),
            ("s3:*", "arn:aws:s3:::*".to_owned()),
            (
                "S3:Put*",
                format!("arn:aws:s3:::out-bucket/outputs/shot/{id}/x"),
            ),
            ("*", "*".to_owned()),
        ];
        for (action, resource) in denies {
            let sts = FakeSts::default();
            let hook = hook_reply(
                &t,
                json!({"Statement":[{"Effect":"Deny","Action":action,"Resource":resource}]}),
                json!({}),
            );
            assert_eq!(
                run(&sts, &hook, &t, &c).unwrap_err(),
                CvmError::DeniesOutputGrant,
                "{action} {resource}"
            );
            assert!(sts.calls.borrow().is_empty());
        }
        // An unrelated Deny is kept.
        let sts = FakeSts::default();
        let hook = hook_reply(
            &t,
            json!({"Statement":[{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"arn:aws:s3:::other/*"}]}),
            json!({}),
        );
        run(&sts, &hook, &t, &c).unwrap();
    }

    #[test]
    fn sts_errors_and_short_sessions_fail_closed() {
        let t = task();
        let c = config(OutputAccess::Presigned, Credentials::None, HookRef::Builtin);
        let sts = FakeSts {
            fail: Some(StsError::AccessDenied),
            ..Default::default()
        };
        assert_eq!(
            run(&sts, &no_hook(), &t, &c).unwrap_err(),
            CvmError::Sts(StsError::AccessDenied)
        );
        let sts = FakeSts {
            short: true,
            ..Default::default()
        };
        assert_eq!(
            run(&sts, &no_hook(), &t, &c).unwrap_err(),
            CvmError::SessionTooShort
        );
    }

    #[test]
    fn duration_failure_happens_before_hook_and_sts() {
        let (sts, t) = (FakeSts::default(), task());
        let mut c = config(OutputAccess::Presigned, Credentials::None, custom());
        c.base_role_max_session_seconds = 100;
        // The hook would fail, but the duration error comes first.
        assert_eq!(
            run(&sts, &no_hook(), &t, &c).unwrap_err(),
            CvmError::Duration
        );
        assert!(sts.calls.borrow().is_empty());
        let mut c = config(OutputAccess::Presigned, Credentials::None, HookRef::Builtin);
        c.output_bucket = Some("Bad/Bucket*".into());
        assert_eq!(
            run(&sts, &no_hook(), &t, &c).unwrap_err(),
            CvmError::InvalidOutputBucket
        );
        c.output_bucket = Some("out-bucket".into());
        c.base_role_arn = None;
        assert_eq!(
            run(&sts, &no_hook(), &t, &c).unwrap_err(),
            CvmError::MissingBaseRole
        );
    }

    #[test]
    fn duration_is_requested_from_r_cvm_05_bounds() {
        let (sts, t) = (FakeSts::default(), task());
        let c = config(OutputAccess::Presigned, Credentials::None, HookRef::Builtin);
        run(&sts, &no_hook(), &t, &c).unwrap();
        assert_eq!(sts.calls.borrow()[0].duration_seconds, 900); // 60+60+60 floors to 900
    }

    #[test]
    fn nothing_observable_carries_secrets() {
        let t = task();
        let c = config(OutputAccess::Scoped, Credentials::Scoped, HookRef::Builtin);
        let sts = FakeSts::default();
        let s = run(&sts, &no_hook(), &t, &c).unwrap();
        let audit_json = serde_json::to_string(&s.audit).unwrap();
        let shown = format!("{s:?} {audit_json} {:?}", sts.calls.borrow());
        for secret in [SECRET, TOKEN] {
            assert!(!shown.contains(secret));
        }
        let c = config(OutputAccess::Presigned, Credentials::None, HookRef::Builtin);
        let s = run(&sts, &no_hook(), &t, &c).unwrap();
        assert!(!format!("{s:?}").contains(SECRET));
        for e in [
            CvmError::Sts(StsError::Other),
            CvmError::LintRejected(vec!["wildcard_resource"]),
            CvmError::HookFailed,
        ] {
            let m = format!("{e} {e:?}");
            assert!(!m.contains(SECRET) && !m.contains(TOKEN));
        }
    }

    #[test]
    fn iso8601_formats() {
        assert_eq!(iso8601(1_700_000_000), "2023-11-14T22:13:20Z");
    }
}
