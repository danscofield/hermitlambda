//! hermit-registry
//!
//! Task type registry: deploy-time configuration (`TaskTypeConfig`) and the pure,
//! whole-registry validator `validate_registry` (R-REG-01..03, R-REG-05, R-REG-06,
//! R-TOP-01, R-TOP-02).
//!
//! Configuration is JSON (`RegistryFile`). Deploy-time only: nothing here is reachable
//! from a caller (R-REG-01). Unknown fields are rejected so typos cannot silently
//! weaken a task type.
//!
//! The enums below are local to this crate until `hermit-core` exports the shared
//! domain types; their serialized names are the lowercase/kebab-case names used in
//! the requirements.

pub mod deploy_checks;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------------
// Configuration types
// ---------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Delivery {
    S3,
    Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OutputAccess {
    Presigned,
    Scoped,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Credentials {
    None,
    Scoped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Network {
    None,
    EgressFiltered,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InputMode {
    Inline,
    S3,
}

/// Which scope-down hook a task type uses (R-HOOK-01).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum HookSelector {
    /// The built-in hook: no additional grants.
    Builtin,
    /// A deployer-supplied hook Lambda function.
    Custom { function_arn: String },
}

/// One task type, as written in deploy-time configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskTypeConfig {
    pub id: String,
    /// Full Lambda function ARN (account is taken from it, R-TOP-01).
    pub function: String,
    pub delivery: Delivery,
    pub output_access: OutputAccess,
    pub credentials: Credentials,
    #[serde(default)]
    pub base_role: Option<String>,
    #[serde(default)]
    pub output_bucket: Option<String>,
    #[serde(default)]
    pub scope_down: Option<HookSelector>,
    #[serde(default)]
    pub scope_down_config: serde_json::Value,
    #[serde(default)]
    pub pass_input: bool,
    pub timeout_seconds: u32,
    pub max_input_bytes: u32,
    pub input_mode: InputMode,
    pub network: Network,
    #[serde(default)]
    pub max_stream_bytes: Option<u64>,
    #[serde(default)]
    pub idle_timeout_seconds: Option<u32>,
    #[serde(default)]
    pub reserved_concurrency: Option<u32>,
    #[serde(default)]
    pub extra_error_codes: Vec<String>,
    /// Declared output (R-OUT-10): object names under `outputs/<task_type>/<task_id>/`. Empty
    /// means a prefix output, bounded only by detection (R-OUT-02). For `presigned` output a
    /// fixed set must include the completion marker `_status.json`; the claim `_started` is
    /// always issued separately and must not be listed.
    #[serde(default)]
    pub output_keys: Vec<String>,
}

/// Registry-wide settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrySettings {
    /// Account that hosts the control plane. When set, a tenant function in the same
    /// account produces a warning (R-TOP-02). When unset, the check is skipped.
    #[serde(default)]
    pub control_plane_account: Option<String>,
    /// Turns the same-account warning into an error (R-TOP-02).
    #[serde(default)]
    pub same_account_is_error: bool,
}

/// The whole deploy-time configuration file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryFile {
    #[serde(default)]
    pub settings: RegistrySettings,
    pub task_types: Vec<TaskTypeConfig>,
}

impl RegistryFile {
    /// Parse deploy-time configuration (JSON) into typed configs.
    pub fn parse(text: &str) -> Result<Self, ConfigParseError> {
        serde_json::from_str(text).map_err(|e| ConfigParseError(e.to_string()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid registry configuration: {0}")]
pub struct ConfigParseError(String);

// ---------------------------------------------------------------------------------
// Errors and warnings
// ---------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigErrorKind {
    /// Task type id is empty, too long, or has characters unsafe in an S3 key.
    InvalidId,
    DuplicateId,
    /// Two task types share one tenant function (R-REG-05).
    DuplicateFunction,
    /// A required field is absent.
    MissingField,
    /// A field is set but must not be for this task type's settings.
    UnexpectedField,
    /// A field's value is malformed or out of range.
    InvalidValue,
    /// (delivery, output_access, credentials) is not in the R-REG-03 table.
    InvalidCombination,
    /// Tenant function shares the control-plane account and the deployer asked for
    /// that to be an error (R-TOP-02).
    SameAccount,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub struct ConfigError {
    /// `None` for registry-wide errors.
    pub task_type: Option<String>,
    pub field: &'static str,
    pub kind: ConfigErrorKind,
    pub message: String,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.task_type {
            Some(t) => write!(f, "task type `{t}`: {}: {}", self.field, self.message),
            None => write!(f, "registry: {}: {}", self.field, self.message),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigWarning {
    /// Tenant function is in the same account as the control plane (R-TOP-02).
    SameAccount { task_type: String, account: String },
}

impl fmt::Display for ConfigWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigWarning::SameAccount { task_type, account } => write!(
                f,
                "task type `{task_type}`: tenant function is in the control-plane account \
                 {account}; tenant isolation from the control plane is weaker"
            ),
        }
    }
}

// ---------------------------------------------------------------------------------
// Validated registry
// ---------------------------------------------------------------------------------

/// A complete, internally consistent registry. Only `validate_registry` builds one.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedRegistry {
    task_types: BTreeMap<String, TaskTypeConfig>,
    warnings: Vec<ConfigWarning>,
}

impl ValidatedRegistry {
    pub fn get(&self, id: &str) -> Option<&TaskTypeConfig> {
        self.task_types.get(id)
    }
    pub fn iter(&self) -> impl Iterator<Item = &TaskTypeConfig> {
        self.task_types.values()
    }
    pub fn len(&self) -> usize {
        self.task_types.len()
    }
    pub fn is_empty(&self) -> bool {
        self.task_types.is_empty()
    }
    pub fn warnings(&self) -> &[ConfigWarning] {
        &self.warnings
    }
}

// ---------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------

/// Lambda's maximum function timeout (R-STR-08 / R-REG-04 context).
pub const MAX_TIMEOUT_SECONDS: u32 = 900;
const MAX_ID_LEN: usize = 64;

/// Longest accepted output object name.
const MAX_OUTPUT_KEY_LEN: usize = 256;

/// R-OUT-10: a fixed output key set is a list of plain object names.
fn validate_output_keys(c: &TaskTypeConfig, needs_output: bool, errors: &mut Vec<ConfigError>) {
    use ConfigErrorKind::*;
    if c.output_keys.is_empty() {
        return;
    }
    if !needs_output {
        errors.push(err(
            c,
            "output_keys",
            UnexpectedField,
            "must not be set when output_access is none",
        ));
        return;
    }
    let mut seen = std::collections::BTreeSet::new();
    for k in &c.output_keys {
        let plain = !k.is_empty()
            && k.len() <= MAX_OUTPUT_KEY_LEN
            && k != "."
            && k != ".."
            && k.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !plain || k == "_started" || !seen.insert(k.as_str()) {
            errors.push(err(
                c,
                "output_keys",
                InvalidValue,
                "each entry must be a unique object name of letters, digits, `.`, `_`, `-` \
                 (at most 256 characters), and must not be `_started`",
            ));
            return;
        }
    }
    if c.output_access == OutputAccess::Presigned && !seen.contains("_status.json") {
        errors.push(err(
            c,
            "output_keys",
            InvalidValue,
            "a presigned fixed key set must include `_status.json`",
        ));
    }
}

/// Whether `(delivery, output_access, credentials)` is in the R-REG-03 table.
pub fn is_valid_combination(d: Delivery, o: OutputAccess, c: Credentials) -> bool {
    use Credentials as C;
    use Delivery as D;
    use OutputAccess as O;
    matches!(
        (d, o, c),
        (D::S3, O::Presigned, C::None)
            | (D::S3, O::Presigned, C::Scoped)
            | (D::S3, O::Scoped, C::Scoped)
            | (D::Stream, O::None, C::None)
            | (D::Stream, O::None, C::Scoped)
            | (D::Stream, O::Presigned, C::None)
            | (D::Stream, O::Presigned, C::Scoped)
            | (D::Stream, O::Scoped, C::Scoped)
    )
}

/// Validate with default settings (no control-plane account, so no same-account check).
pub fn validate_registry(
    configs: &[TaskTypeConfig],
) -> Result<ValidatedRegistry, Vec<ConfigError>> {
    validate_registry_with(configs, &RegistrySettings::default())
}

/// Validate the whole registry. Pure. Returns either a complete registry or every error
/// found across all task types, never a partial result (R-REG-06).
pub fn validate_registry_with(
    configs: &[TaskTypeConfig],
    settings: &RegistrySettings,
) -> Result<ValidatedRegistry, Vec<ConfigError>> {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();

    if let Some(acct) = &settings.control_plane_account {
        if !is_account_id(acct) {
            errors.push(ConfigError {
                task_type: None,
                field: "settings.control_plane_account",
                kind: ConfigErrorKind::InvalidValue,
                message: "must be a 12-digit AWS account id".into(),
            });
        }
    }

    let mut seen_ids = BTreeSet::new();
    let mut fn_owner: BTreeMap<&str, &str> = BTreeMap::new();
    for c in configs {
        validate_one(c, settings, &mut errors, &mut warnings);

        if !seen_ids.insert(c.id.as_str()) {
            errors.push(err(
                c,
                "id",
                ConfigErrorKind::DuplicateId,
                "task type id is defined more than once",
            ));
        }
        // R-REG-05: each tenant function serves exactly one task type.
        if let Some(first) = fn_owner.insert(c.function.as_str(), c.id.as_str()) {
            if first != c.id {
                errors.push(err(
                    c,
                    "function",
                    ConfigErrorKind::DuplicateFunction,
                    format!("function is already used by task type `{first}`"),
                ));
            }
        }
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(ValidatedRegistry {
        task_types: configs.iter().map(|c| (c.id.clone(), c.clone())).collect(),
        warnings,
    })
}

fn err(
    c: &TaskTypeConfig,
    field: &'static str,
    kind: ConfigErrorKind,
    message: impl Into<String>,
) -> ConfigError {
    ConfigError {
        task_type: Some(c.id.clone()),
        field,
        kind,
        message: message.into(),
    }
}

fn validate_one(
    c: &TaskTypeConfig,
    settings: &RegistrySettings,
    errors: &mut Vec<ConfigError>,
    warnings: &mut Vec<ConfigWarning>,
) {
    use ConfigErrorKind::*;

    // id: becomes an S3 key segment, so keep it to a safe alphabet.
    let id_ok = !c.id.is_empty()
        && c.id.len() <= MAX_ID_LEN
        && c.id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !id_ok {
        errors.push(err(
            c,
            "id",
            InvalidId,
            format!("must be 1-{MAX_ID_LEN} chars of [a-z0-9_-]"),
        ));
    }

    // function (R-REG-02, R-TOP-01: the account comes from the ARN).
    match parse_arn(&c.function) {
        Some(a) if a.service == "lambda" && a.resource.starts_with("function:") => {
            if let Some(cp) = &settings.control_plane_account {
                if *cp == a.account {
                    if settings.same_account_is_error {
                        errors.push(err(
                            c,
                            "function",
                            SameAccount,
                            format!("tenant function is in the control-plane account {cp}"),
                        ));
                    } else {
                        warnings.push(ConfigWarning::SameAccount {
                            task_type: c.id.clone(),
                            account: cp.clone(),
                        });
                    }
                }
            }
        }
        _ => errors.push(err(
            c,
            "function",
            InvalidValue,
            "must be a full Lambda function ARN (arn:<partition>:lambda:<region>:<account>:function:<name>)",
        )),
    }

    // R-REG-03 combination table.
    if !is_valid_combination(c.delivery, c.output_access, c.credentials) {
        errors.push(err(
            c,
            "delivery/output_access/credentials",
            InvalidCombination,
            format!(
                "combination (delivery={:?}, output_access={:?}, credentials={:?}) is not allowed",
                c.delivery, c.output_access, c.credentials
            ),
        ));
    }

    let needs_output = c.output_access != OutputAccess::None;
    let needs_scoped = c.credentials == Credentials::Scoped;

    // base_role: required iff output_access != none or credentials == scoped.
    match (&c.base_role, needs_output || needs_scoped) {
        (None, true) => errors.push(err(
            c,
            "base_role",
            MissingField,
            "required when output_access is not none or credentials is scoped",
        )),
        (Some(_), false) => errors.push(err(
            c,
            "base_role",
            UnexpectedField,
            "must not be set when output_access is none and credentials is none",
        )),
        (Some(r), true) => {
            if !matches!(parse_arn(r), Some(a) if a.service == "iam" && a.resource.starts_with("role/"))
            {
                errors.push(err(c, "base_role", InvalidValue, "must be an IAM role ARN"));
            }
        }
        (None, false) => {}
    }

    // output_bucket: required iff output_access != none.
    match (&c.output_bucket, needs_output) {
        (None, true) => errors.push(err(
            c,
            "output_bucket",
            MissingField,
            "required when output_access is not none",
        )),
        (Some(_), false) => errors.push(err(
            c,
            "output_bucket",
            UnexpectedField,
            "must not be set when output_access is none",
        )),
        (Some(b), true) => {
            let name = b.strip_prefix("arn:").and_then(|_| parse_arn(b));
            if !matches!(name, Some(a) if a.service == "s3" && is_bucket_name(a.resource)) {
                errors.push(err(
                    c,
                    "output_bucket",
                    InvalidValue,
                    "must be an S3 bucket ARN (arn:<partition>:s3:::<bucket>)",
                ));
            }
        }
        (None, false) => {}
    }

    // scope_down: required iff credentials == scoped.
    match (&c.scope_down, needs_scoped) {
        (None, true) => errors.push(err(
            c,
            "scope_down",
            MissingField,
            "required when credentials is scoped",
        )),
        (Some(_), false) => errors.push(err(
            c,
            "scope_down",
            UnexpectedField,
            "must not be set when credentials is none",
        )),
        (Some(HookSelector::Custom { function_arn }), true) => {
            if !matches!(parse_arn(function_arn), Some(a) if a.service == "lambda" && a.resource.starts_with("function:"))
            {
                errors.push(err(
                    c,
                    "scope_down",
                    InvalidValue,
                    "custom hook must be a full Lambda function ARN",
                ));
            }
        }
        _ => {}
    }

    validate_output_keys(c, needs_output, errors);
    if c.pass_input && !needs_scoped {
        errors.push(err(
            c,
            "pass_input",
            UnexpectedField,
            "only meaningful when a scope-down hook runs (credentials is scoped)",
        ));
    }

    if c.timeout_seconds == 0 || c.timeout_seconds > MAX_TIMEOUT_SECONDS {
        errors.push(err(
            c,
            "timeout_seconds",
            InvalidValue,
            format!("must be between 1 and {MAX_TIMEOUT_SECONDS}"),
        ));
    }
    if c.max_input_bytes == 0 {
        errors.push(err(
            c,
            "max_input_bytes",
            InvalidValue,
            "must be greater than 0",
        ));
    }
    if c.reserved_concurrency == Some(0) {
        errors.push(err(
            c,
            "reserved_concurrency",
            InvalidValue,
            "must be greater than 0 when set",
        ));
    }

    // Stream-only settings (R-STR-03): required for stream, forbidden for s3.
    match c.delivery {
        Delivery::Stream => {
            match c.max_stream_bytes {
                None => errors.push(err(
                    c,
                    "max_stream_bytes",
                    MissingField,
                    "required for stream delivery",
                )),
                Some(0) => errors.push(err(
                    c,
                    "max_stream_bytes",
                    InvalidValue,
                    "must be greater than 0",
                )),
                Some(_) => {}
            }
            match c.idle_timeout_seconds {
                None => errors.push(err(
                    c,
                    "idle_timeout_seconds",
                    MissingField,
                    "required for stream delivery",
                )),
                Some(0) => errors.push(err(
                    c,
                    "idle_timeout_seconds",
                    InvalidValue,
                    "must be greater than 0",
                )),
                Some(_) => {}
            }
        }
        Delivery::S3 => {
            if c.max_stream_bytes.is_some() {
                errors.push(err(
                    c,
                    "max_stream_bytes",
                    UnexpectedField,
                    "only valid for stream delivery",
                ));
            }
            if c.idle_timeout_seconds.is_some() {
                errors.push(err(
                    c,
                    "idle_timeout_seconds",
                    UnexpectedField,
                    "only valid for stream delivery",
                ));
            }
        }
    }

    // Extension error codes (R-FN-08): upper snake case, not shadowing the fixed set.
    for code in &c.extra_error_codes {
        let shape_ok = !code.is_empty()
            && code.len() <= 64
            && code
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        let fixed = ["INVALID_INPUT", "TIMEOUT", "OUTPUT_TOO_LARGE", "INTERNAL"];
        if !shape_ok || fixed.contains(&code.as_str()) {
            errors.push(err(
                c,
                "extra_error_codes",
                InvalidValue,
                format!("`{code}` must be UPPER_SNAKE_CASE and not one of the fixed codes"),
            ));
        }
    }
}

// ---------------------------------------------------------------------------------
// ARN helpers (identifiers only; no AWS calls, R-TOP-01)
// ---------------------------------------------------------------------------------

struct Arn<'a> {
    service: &'a str,
    account: &'a str,
    resource: &'a str,
}

fn parse_arn(s: &str) -> Option<Arn<'_>> {
    let mut it = s.splitn(6, ':');
    if it.next()? != "arn" {
        return None;
    }
    let partition = it.next()?;
    let service = it.next()?;
    let _region = it.next()?;
    let account = it.next()?;
    let resource = it.next()?;
    if !partition.starts_with("aws") || service.is_empty() || resource.is_empty() {
        return None;
    }
    // S3 bucket ARNs have an empty account; everything else needs a 12-digit one.
    if service == "s3" {
        if !account.is_empty() {
            return None;
        }
    } else if !is_account_id(account) {
        return None;
    }
    Some(Arn {
        service,
        account,
        resource,
    })
}

fn is_account_id(s: &str) -> bool {
    s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit())
}

/// Bucket name only: no object path.
fn is_bucket_name(s: &str) -> bool {
    (3..=63).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
}

// ---------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const FN_A: &str = "arn:aws:lambda:us-west-2:222222222222:function:shot";
    const HERMIT: &str = "111111111111";

    fn base(id: &str) -> TaskTypeConfig {
        TaskTypeConfig {
            id: id.into(),
            function: format!("arn:aws:lambda:us-west-2:222222222222:function:{id}"),
            delivery: Delivery::S3,
            output_access: OutputAccess::Presigned,
            credentials: Credentials::None,
            base_role: Some("arn:aws:iam::111111111111:role/base".into()),
            output_bucket: Some("arn:aws:s3:::hermit-out".into()),
            scope_down: None,
            scope_down_config: serde_json::Value::Null,
            pass_input: false,
            timeout_seconds: 60,
            max_input_bytes: 1024,
            input_mode: InputMode::Inline,
            network: Network::None,
            max_stream_bytes: None,
            idle_timeout_seconds: None,
            reserved_concurrency: None,
            extra_error_codes: vec![],
            output_keys: vec![],
        }
    }

    /// Make `c` internally consistent for its (delivery, output, credentials) triple.
    fn fit(mut c: TaskTypeConfig) -> TaskTypeConfig {
        let out = c.output_access != OutputAccess::None;
        let scoped = c.credentials == Credentials::Scoped;
        c.base_role = (out || scoped).then(|| "arn:aws:iam::111111111111:role/base".into());
        c.output_bucket = out.then(|| "arn:aws:s3:::hermit-out".into());
        c.scope_down = scoped.then_some(HookSelector::Builtin);
        if c.delivery == Delivery::Stream {
            c.max_stream_bytes = Some(1 << 20);
            c.idle_timeout_seconds = Some(10);
        }
        c
    }

    fn kinds(
        r: Result<ValidatedRegistry, Vec<ConfigError>>,
    ) -> Vec<(Option<String>, ConfigErrorKind)> {
        r.unwrap_err()
            .into_iter()
            .map(|e| (e.task_type, e.kind))
            .collect()
    }

    #[test]
    fn output_keys_are_plain_unique_names_with_the_marker_for_presigned() {
        let with = |keys: &[&str]| {
            let mut c = base("shot");
            c.output_keys = keys.iter().map(|k| (*k).to_owned()).collect();
            c
        };
        assert!(validate_registry(&[with(&["screenshot.png", "_status.json"])]).is_ok());
        for bad in [
            &["screenshot.png"][..],
            &["_status.json", "_started"],
            &["_status.json", "a/b"],
            &["_status.json", ".."],
            &["_status.json", ""],
            &["_status.json", "_status.json"],
        ] {
            assert_eq!(
                kinds(validate_registry(&[with(bad)])),
                vec![(Some("shot".into()), ConfigErrorKind::InvalidValue)],
                "{bad:?}"
            );
        }
        let mut none = base("live");
        none.delivery = Delivery::Stream;
        none.output_access = OutputAccess::None;
        let mut none = fit(none);
        none.output_keys = vec!["_status.json".into()];
        assert_eq!(
            kinds(validate_registry(&[none])),
            vec![(Some("live".into()), ConfigErrorKind::UnexpectedField)]
        );
    }
    #[test]
    fn valid_minimal_registry_is_accepted() {
        let reg = validate_registry(&[base("shot")]).unwrap();
        assert_eq!(reg.len(), 1);
        assert!(reg.get("shot").is_some());
        assert!(reg.warnings().is_empty());
    }

    #[test]
    fn combination_table_is_exact() {
        use Credentials as C;
        use Delivery as D;
        use OutputAccess as O;
        let valid = [
            (D::S3, O::Presigned, C::None),
            (D::S3, O::Presigned, C::Scoped),
            (D::S3, O::Scoped, C::Scoped),
            (D::Stream, O::None, C::None),
            (D::Stream, O::None, C::Scoped),
            (D::Stream, O::Presigned, C::None),
            (D::Stream, O::Presigned, C::Scoped),
            (D::Stream, O::Scoped, C::Scoped),
        ];
        for d in [D::S3, D::Stream] {
            for o in [O::Presigned, O::Scoped, O::None] {
                for c in [C::None, C::Scoped] {
                    let mut t = base("t");
                    t.delivery = d;
                    t.output_access = o;
                    t.credentials = c;
                    let res = validate_registry(&[fit(t)]);
                    let expect = valid.contains(&(d, o, c));
                    assert_eq!(res.is_ok(), expect, "{d:?} {o:?} {c:?}: {res:?}");
                    if !expect {
                        assert!(res
                            .unwrap_err()
                            .iter()
                            .any(|e| e.kind == ConfigErrorKind::InvalidCombination));
                    }
                }
            }
        }
    }

    #[test]
    fn required_fields_follow_settings() {
        let mut t = base("t");
        t.base_role = None;
        t.output_bucket = None;
        let errs = validate_registry(&[t]).unwrap_err();
        let fields: Vec<_> = errs.iter().map(|e| e.field).collect();
        assert!(fields.contains(&"base_role") && fields.contains(&"output_bucket"));

        let mut t = fit({
            let mut t = base("t");
            t.credentials = Credentials::Scoped;
            t
        });
        t.scope_down = None;
        let errs = validate_registry(&[t]).unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.field == "scope_down" && e.kind == ConfigErrorKind::MissingField));
    }

    #[test]
    fn stream_requires_limits_and_s3_forbids_them() {
        let mut t = fit({
            let mut t = base("t");
            t.delivery = Delivery::Stream;
            t.output_access = OutputAccess::None;
            t
        });
        assert!(validate_registry(&[t.clone()]).is_ok());
        t.max_stream_bytes = None;
        t.idle_timeout_seconds = None;
        assert_eq!(kinds(validate_registry(&[t])).len(), 2);

        let mut s = base("s");
        s.max_stream_bytes = Some(5);
        assert_eq!(
            kinds(validate_registry(&[s]))[0].1,
            ConfigErrorKind::UnexpectedField
        );
    }

    #[test]
    fn all_errors_reported_and_no_partial_result() {
        let good = base("good");
        let mut bad1 = base("bad-one");
        bad1.timeout_seconds = 0;
        let mut bad2 = base("bad-two");
        bad2.output_bucket = None;
        let errs = validate_registry(&[bad1, good, bad2]).unwrap_err();
        let who: BTreeSet<_> = errs.iter().filter_map(|e| e.task_type.clone()).collect();
        assert_eq!(
            who,
            BTreeSet::from(["bad-one".to_string(), "bad-two".to_string()])
        );
    }

    #[test]
    fn duplicate_ids_and_shared_functions_rejected() {
        let a = base("a");
        let errs = validate_registry(&[a.clone(), a.clone()]).unwrap_err();
        assert!(errs.iter().any(|e| e.kind == ConfigErrorKind::DuplicateId));

        let mut b = base("b");
        b.function = a.function.clone();
        let errs = validate_registry(&[a, b]).unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.kind == ConfigErrorKind::DuplicateFunction));
    }

    #[test]
    fn invalid_ids_and_arns_rejected() {
        for id in ["", "A", "a/b", "a b", &"x".repeat(65)] {
            let t = base(id);
            assert!(
                validate_registry(&[t])
                    .unwrap_err()
                    .iter()
                    .any(|e| e.kind == ConfigErrorKind::InvalidId),
                "{id:?}"
            );
        }
        let mut t = base("t");
        t.function = "not-an-arn".into();
        t.base_role = Some("arn:aws:iam::123:role/x".into());
        t.output_bucket = Some("arn:aws:s3:::bucket/with/path".into());
        let fields: Vec<_> = validate_registry(&[t])
            .unwrap_err()
            .iter()
            .map(|e| e.field)
            .collect();
        assert_eq!(fields, ["function", "base_role", "output_bucket"]);
    }

    #[test]
    fn same_account_warns_and_can_be_an_error() {
        let mut t = base("t");
        t.function = format!("arn:aws:lambda:us-west-2:{HERMIT}:function:t");
        let mut s = RegistrySettings {
            control_plane_account: Some(HERMIT.into()),
            same_account_is_error: false,
        };
        let reg = validate_registry_with(&[t.clone()], &s).unwrap();
        assert_eq!(
            reg.warnings(),
            [ConfigWarning::SameAccount {
                task_type: "t".into(),
                account: HERMIT.into()
            }]
        );

        s.same_account_is_error = true;
        let errs = validate_registry_with(&[t], &s).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].kind, ConfigErrorKind::SameAccount);

        // Different account: neither warning nor error.
        let reg = validate_registry_with(&[base("u")], &s).unwrap();
        assert!(reg.warnings().is_empty());
    }

    #[test]
    fn parses_json_config_and_rejects_unknown_fields() {
        let text = format!(
            r#"{{
              "settings": {{ "control_plane_account": "{HERMIT}" }},
              "task_types": [{{
                "id": "shot", "function": "{FN_A}",
                "delivery": "s3", "output_access": "presigned", "credentials": "none",
                "base_role": "arn:aws:iam::{HERMIT}:role/base",
                "output_bucket": "arn:aws:s3:::hermit-out",
                "timeout_seconds": 60, "max_input_bytes": 2048,
                "input_mode": "inline", "network": "egress-filtered"
              }}]
            }}"#
        );
        let file = RegistryFile::parse(&text).unwrap();
        let reg = validate_registry_with(&file.task_types, &file.settings).unwrap();
        assert_eq!(reg.get("shot").unwrap().network, Network::EgressFiltered);

        let bad = text.replace("\"input_mode\"", "\"bogus\": 1, \"input_mode\"");
        assert!(RegistryFile::parse(&bad).is_err());
    }
}
