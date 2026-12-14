//! hermit-hooks: scope-down hook protocol checks and the hook response lint.
//!
//! Request/response wire types live in `hermit-core` and are re-exported here. The lint is a
//! pure function the CVM runs on every hook response before composing a session policy
//! (R-HOOK-02, R-HOOK-06, R-HOOK-07, R-HOOK-08). Any violation means the response is rejected;
//! the CVM fails closed.

pub mod builtin;
pub mod invoker;
pub mod request;

use hermit_core::parse::{parse_hook_response, ParseError};
use hermit_core::SCHEMA_VERSION;
pub use hermit_core::{HookRequest, HookResponse, HookTaskMetadata, TaskId};
use serde_json::Value;

/// Hook API versions this build accepts (R-HOOK-02).
pub const SUPPORTED_API_VERSIONS: [u32; 1] = [SCHEMA_VERSION];

/// STS inline session policy limit, plain-text characters (Assumption A-7).
pub const MAX_POLICY_CHARS: usize = 2048;
/// STS allows at most 10 managed policy ARNs per AssumeRole call.
pub const MAX_MANAGED_POLICY_ARNS: usize = 10;
/// STS allows 50 session tags; the CVM always adds `tenant_id` and `task_type`.
pub const MAX_HOOK_TAGS: usize = 48;
pub const MAX_TAG_KEY_CHARS: usize = 128;
pub const MAX_TAG_VALUE_CHARS: usize = 256;
/// Tag keys the CVM owns. Comparison is case-insensitive, as in STS.
pub const RESERVED_TAG_KEYS: [&str; 2] = ["tenant_id", "task_type"];
/// Tag key prefix reserved by AWS.
pub const RESERVED_TAG_PREFIX: &str = "aws:";

/// Whether the response came from the built-in hook or a deployer-supplied one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookKind {
    Builtin,
    Custom,
}

/// Everything the lint needs besides the response itself.
#[derive(Debug, Clone)]
pub struct LintContext<'a> {
    pub task_id: &'a TaskId,
    pub kind: HookKind,
    /// Task type setting that disables default task-ID scoping of `Allow` resources (R-HOOK-07).
    pub relax_task_id_scoping: bool,
    /// Exact managed policy ARNs a hook may return. Empty means none are allowed.
    pub managed_policy_allowlist: &'a [String],
    /// Policy characters the CVM will add itself (mandatory output grant), counted against
    /// [`MAX_POLICY_CHARS`].
    pub reserved_policy_chars: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Violation {
    #[error("unsupported hook api_version {0}")]
    UnsupportedApiVersion(u32),
    #[error("session policy is not a valid policy document: {0}")]
    MalformedPolicy(&'static str),
    #[error("statement {0}: wildcard resource in Allow")]
    WildcardResource(usize),
    #[error("statement {0}: wildcard action in Allow")]
    WildcardAction(usize),
    #[error("statement {0}: forbidden element {1}")]
    ForbiddenElement(usize, &'static str),
    #[error("statement {0}: action {1:?} may grant iam or sts permissions")]
    ForbiddenService(usize, String),
    #[error("statement {0}: resource {1:?} is not scoped to the task id")]
    ResourceNotTaskScoped(usize, String),
    #[error("reserved session tag key {0:?}")]
    ReservedTagKey(String),
    #[error("managed policy ARN {0:?} is not on the allowlist")]
    ManagedPolicyNotAllowed(String),
    #[error("{0} managed policy ARNs exceed the limit of {MAX_MANAGED_POLICY_ARNS}")]
    TooManyManagedPolicies(usize),
    #[error("session policy is {actual} characters, limit is {limit}")]
    PolicyTooLarge { actual: usize, limit: usize },
    #[error("{0} session tags exceed the limit of {MAX_HOOK_TAGS}")]
    TooManyTags(usize),
    #[error("session tag key {0:?} has invalid length")]
    TagKeyLength(String),
    #[error("session tag value for key {0:?} is too long")]
    TagValueLength(String),
}

/// Parses raw hook response bytes with bounds, and checks `api_version` (R-HOOK-02).
pub fn parse_response(bytes: &[u8]) -> Result<HookResponse, ParseError> {
    parse_hook_response(bytes)
}

/// Rejects hook requests or responses with an unsupported `api_version` (R-HOOK-02).
pub fn check_api_version(v: u32) -> Result<(), Violation> {
    if SUPPORTED_API_VERSIONS.contains(&v) {
        Ok(())
    } else {
        Err(Violation::UnsupportedApiVersion(v))
    }
}

/// Lints a hook response. Returns every violation found; `Ok(())` means the response may be used.
pub fn lint(resp: &HookResponse, ctx: &LintContext<'_>) -> Result<(), Vec<Violation>> {
    let mut out = Vec::new();
    if let Err(v) = check_api_version(resp.api_version) {
        out.push(v);
    }
    lint_policy(&resp.session_policy, ctx, &mut out);
    lint_managed(&resp.managed_policy_arns, ctx, &mut out);
    lint_tags(&resp.session_tags, &mut out);
    if out.is_empty() {
        Ok(())
    } else {
        Err(out)
    }
}

fn lint_policy(policy: &Value, ctx: &LintContext<'_>, out: &mut Vec<Violation>) {
    let Some(doc) = policy.as_object() else {
        out.push(Violation::MalformedPolicy("not an object"));
        return;
    };
    // An empty object is the built-in hook's "no additional grants" response.
    if doc.is_empty() {
        return;
    }
    // Size limit (R-HOOK-08), measured on the compact serialization.
    let chars = policy.to_string().chars().count();
    let limit = MAX_POLICY_CHARS.saturating_sub(ctx.reserved_policy_chars);
    if chars > limit {
        out.push(Violation::PolicyTooLarge {
            actual: chars,
            limit,
        });
    }
    if doc.keys().any(|k| k == "Principal" || k == "NotPrincipal") {
        out.push(Violation::ForbiddenElement(0, "Principal"));
    }
    let statements: Vec<&Value> = match doc.get("Statement") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(v @ Value::Object(_)) => vec![v],
        _ => {
            out.push(Violation::MalformedPolicy("missing Statement"));
            return;
        }
    };
    for (i, st) in statements.iter().enumerate() {
        match st.as_object() {
            Some(st) => lint_statement(i, st, ctx, out),
            None => out.push(Violation::MalformedPolicy("statement is not an object")),
        }
    }
}

fn lint_statement(
    i: usize,
    st: &serde_json::Map<String, Value>,
    ctx: &LintContext<'_>,
    out: &mut Vec<Violation>,
) {
    // Forbidden elements are rejected regardless of Effect.
    for (key, name) in [
        ("NotAction", "NotAction"),
        ("NotResource", "NotResource"),
        ("Principal", "Principal"),
        ("NotPrincipal", "Principal"),
    ] {
        if st.contains_key(key) {
            out.push(Violation::ForbiddenElement(i, name));
        }
    }
    match st.get("Effect").and_then(Value::as_str) {
        Some("Deny") => return,
        Some("Allow") => {}
        _ => {
            out.push(Violation::MalformedPolicy("Effect must be Allow or Deny"));
            return;
        }
    }
    let (Some(actions), Some(resources)) = (
        string_list(st.get("Action")),
        string_list(st.get("Resource")),
    ) else {
        // Allow without Action/Resource (e.g. only NotAction) is already reported or malformed.
        if !st.contains_key("NotAction") && !st.contains_key("NotResource") {
            out.push(Violation::MalformedPolicy(
                "Allow needs string Action and Resource",
            ));
        }
        return;
    };
    for a in &actions {
        lint_action(i, a, out);
    }
    let task = ctx.task_id.to_string();
    let scope = ctx.kind == HookKind::Custom && !ctx.relax_task_id_scoping;
    for r in &resources {
        if r == "*" {
            out.push(Violation::WildcardResource(i));
        } else if scope && !r.contains(&task) {
            out.push(Violation::ResourceNotTaskScoped(i, r.clone()));
        }
    }
}

/// Accepts a JSON string or non-empty array of strings.
fn string_list(v: Option<&Value>) -> Option<Vec<String>> {
    match v? {
        Value::String(s) => Some(vec![s.clone()]),
        Value::Array(a) if !a.is_empty() => {
            a.iter().map(|x| x.as_str().map(str::to_owned)).collect()
        }
        _ => None,
    }
}

fn lint_action(i: usize, action: &str, out: &mut Vec<Violation>) {
    if action == "*" {
        out.push(Violation::WildcardAction(i));
        return;
    }
    let Some((service, _)) = action.split_once(':') else {
        out.push(Violation::MalformedPolicy("action must be service:Name"));
        return;
    };
    // Reject any service pattern that is, or could expand to, iam or sts.
    if ["iam", "sts"]
        .iter()
        .any(|s| glob_match(&service.to_ascii_lowercase(), s))
    {
        out.push(Violation::ForbiddenService(i, action.to_owned()));
    }
}

/// `*` and `?` glob match of `pattern` against `text`.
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

fn lint_managed(arns: &[String], ctx: &LintContext<'_>, out: &mut Vec<Violation>) {
    if arns.len() > MAX_MANAGED_POLICY_ARNS {
        out.push(Violation::TooManyManagedPolicies(arns.len()));
    }
    for a in arns {
        if !ctx.managed_policy_allowlist.iter().any(|ok| ok == a) {
            out.push(Violation::ManagedPolicyNotAllowed(a.clone()));
        }
    }
}

fn lint_tags(tags: &std::collections::BTreeMap<String, String>, out: &mut Vec<Violation>) {
    if tags.len() > MAX_HOOK_TAGS {
        out.push(Violation::TooManyTags(tags.len()));
    }
    for (k, v) in tags {
        let lower = k.to_lowercase();
        if RESERVED_TAG_KEYS.contains(&lower.as_str()) || lower.starts_with(RESERVED_TAG_PREFIX) {
            out.push(Violation::ReservedTagKey(k.clone()));
        }
        let klen = k.chars().count();
        if klen == 0 || klen > MAX_TAG_KEY_CHARS {
            out.push(Violation::TagKeyLength(k.clone()));
        }
        if v.chars().count() > MAX_TAG_VALUE_CHARS {
            out.push(Violation::TagValueLength(k.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn resp(policy: Value) -> HookResponse {
        HookResponse {
            api_version: SCHEMA_VERSION,
            session_policy: policy,
            managed_policy_arns: vec![],
            session_tags: BTreeMap::new(),
            duration_seconds: None,
        }
    }

    fn ctx<'a>(id: &'a TaskId, allow: &'a [String]) -> LintContext<'a> {
        LintContext {
            task_id: id,
            kind: HookKind::Custom,
            relax_task_id_scoping: false,
            managed_policy_allowlist: allow,
            reserved_policy_chars: 0,
        }
    }

    fn allow(action: Value, resource: Value) -> Value {
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":action,"Resource":resource}]})
    }

    #[test]
    fn empty_policy_passes() {
        let id = TaskId::new();
        assert!(lint(&resp(json!({})), &ctx(&id, &[])).is_ok());
    }

    #[test]
    fn scoped_allow_passes() {
        let id = TaskId::new();
        let r = format!("arn:aws:s3:::b/in/{id}/*");
        let p = allow(json!("s3:GetObject"), json!([r]));
        assert!(lint(&resp(p), &ctx(&id, &[])).is_ok());
    }

    #[test]
    fn rejects_forbidden_constructs() {
        let id = TaskId::new();
        let r = format!("arn:aws:s3:::b/{id}");
        let cases = vec![
            allow(json!("s3:GetObject"), json!("*")),
            allow(json!("*"), json!(r)),
            allow(json!("iam:PassRole"), json!(r)),
            allow(json!("STS:AssumeRole"), json!(r)),
            allow(json!("iam:*"), json!(r)),
            allow(json!("*:Get*"), json!(r)),
            allow(json!("i*:Get"), json!(r)),
            json!({"Statement":[{"Effect":"Allow","NotAction":"s3:*","Resource":r}]}),
            json!({"Statement":[{"Effect":"Allow","Action":"s3:Get*","NotResource":r}]}),
            json!({"Statement":[{"Effect":"Allow","Action":"s3:Get*","Resource":r,"Principal":"*"}]}),
            json!({"Principal":"*","Statement":[]}),
        ];
        for p in cases {
            assert!(lint(&resp(p.clone()), &ctx(&id, &[])).is_err(), "{p}");
        }
    }

    #[test]
    fn scoping_default_relax_and_builtin() {
        let id = TaskId::new();
        let p = allow(json!("s3:GetObject"), json!("arn:aws:s3:::b/shared/*"));
        assert!(lint(&resp(p.clone()), &ctx(&id, &[])).is_err());
        let mut c = ctx(&id, &[]);
        c.relax_task_id_scoping = true;
        assert!(lint(&resp(p.clone()), &c).is_ok());
        c.relax_task_id_scoping = false;
        c.kind = HookKind::Builtin;
        assert!(lint(&resp(p), &c).is_ok());
        // Wildcard resource stays forbidden even when relaxed.
        c.relax_task_id_scoping = true;
        assert!(lint(&resp(allow(json!("s3:GetObject"), json!("*"))), &c).is_err());
    }

    #[test]
    fn api_version_checked() {
        let id = TaskId::new();
        let mut r = resp(json!({}));
        r.api_version = 999;
        assert!(lint(&r, &ctx(&id, &[])).is_err());
        assert!(check_api_version(SCHEMA_VERSION).is_ok());
    }

    #[test]
    fn managed_policy_allowlist() {
        let id = TaskId::new();
        let ok = "arn:aws:iam::aws:policy/ReadOnlyAccess".to_owned();
        let allow = [ok.clone()];
        let mut r = resp(json!({}));
        r.managed_policy_arns = vec![ok];
        assert!(lint(&r, &ctx(&id, &allow)).is_ok());
        r.managed_policy_arns = vec!["arn:aws:iam::aws:policy/AdministratorAccess".into()];
        assert!(lint(&r, &ctx(&id, &allow)).is_err());
    }

    #[test]
    fn reserved_tags_and_limits() {
        let id = TaskId::new();
        for k in ["tenant_id", "Task_Type", "aws:foo"] {
            let mut r = resp(json!({}));
            r.session_tags.insert(k.into(), "x".into());
            assert!(lint(&r, &ctx(&id, &[])).is_err(), "{k}");
        }
        let mut r = resp(json!({}));
        for n in 0..MAX_HOOK_TAGS {
            r.session_tags.insert(format!("k{n}"), "v".into());
        }
        assert!(lint(&r, &ctx(&id, &[])).is_ok());
        r.session_tags.insert("extra".into(), "v".into());
        assert!(lint(&r, &ctx(&id, &[])).is_err());
        let mut r = resp(json!({}));
        r.session_tags
            .insert("k".into(), "v".repeat(MAX_TAG_VALUE_CHARS + 1));
        assert!(lint(&r, &ctx(&id, &[])).is_err());
    }

    #[test]
    fn policy_size_boundary() {
        let id = TaskId::new();
        let mut c = ctx(&id, &[]);
        c.relax_task_id_scoping = true;
        let base = allow(json!("s3:GetObject"), json!("arn:aws:s3:::"));
        let overhead = base.to_string().chars().count();
        let fill = |n: usize| {
            allow(
                json!("s3:GetObject"),
                json!(format!("arn:aws:s3:::{}", "a".repeat(n))),
            )
        };
        let fit = fill(MAX_POLICY_CHARS - overhead);
        assert_eq!(fit.to_string().chars().count(), MAX_POLICY_CHARS);
        assert!(lint(&resp(fit), &c).is_ok());
        assert!(lint(&resp(fill(MAX_POLICY_CHARS - overhead + 1)), &c).is_err());
    }

    #[test]
    fn parse_response_rejects_bad_version() {
        let ok = br#"{"api_version":1,"session_policy":{}}"#;
        assert!(parse_response(ok).is_ok());
        let bad = br#"{"api_version":2,"session_policy":{}}"#;
        assert!(parse_response(bad).is_err());
    }

    proptest! {
        // **Validates: Requirements R-HOOK-06**
        #[test]
        fn forbidden_actions_always_rejected(
            svc in prop_oneof![Just("iam"), Just("sts"), Just("IAM"), Just("*"), Just("i*"), Just("s?s")],
            name in "[A-Za-z*]{0,12}",
        ) {
            let id = TaskId::new();
            let p = allow(json!(format!("{svc}:{name}")), json!(format!("arn:x:{id}")));
            prop_assert!(lint(&resp(p), &ctx(&id, &[])).is_err());
        }

        // **Validates: Requirements R-HOOK-07**
        #[test]
        fn custom_allow_accepted_iff_every_resource_has_task_id(
            flags in proptest::collection::vec(any::<bool>(), 1..5),
            relax in any::<bool>(),
        ) {
            let id = TaskId::new();
            let res: Vec<String> = flags.iter().enumerate()
                .map(|(i, &s)| if s { format!("arn:aws:s3:::b/{id}/{i}") } else { format!("arn:aws:s3:::b/o/{i}") })
                .collect();
            let mut c = ctx(&id, &[]);
            c.relax_task_id_scoping = relax;
            let ok = lint(&resp(allow(json!("s3:GetObject"), json!(res))), &c).is_ok();
            prop_assert_eq!(ok, relax || flags.iter().all(|&s| s));
        }

        // **Validates: Requirements R-HOOK-06**
        #[test]
        fn reserved_tag_keys_rejected_any_case(
            base in prop_oneof![Just("tenant_id"), Just("task_type"), Just("aws:foo")],
            flips in proptest::collection::vec(any::<bool>(), 8),
        ) {
            let key: String = base.chars().zip(flips.iter().cycle())
                .map(|(c, &up)| if up { c.to_ascii_uppercase() } else { c })
                .collect();
            let id = TaskId::new();
            let mut r = resp(json!({}));
            r.session_tags.insert(key, "v".into());
            prop_assert!(lint(&r, &ctx(&id, &[])).is_err());
        }
    }
}
