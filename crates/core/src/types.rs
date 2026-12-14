//! Core domain types (design: "Data Models").

use serde::{Deserialize, Serialize};
use std::fmt;
use uuid::Uuid;

/// Milliseconds since the Unix epoch.
pub type Timestamp = u64;

/// Errors from constructing validated newtypes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TypeError {
    #[error("task id must be a UUIDv4")]
    InvalidTaskId,
    #[error("invalid task type id")]
    InvalidTaskTypeId,
    #[error("invalid principal")]
    InvalidPrincipal,
    #[error("invalid error code")]
    InvalidErrorCode,
}

/// Server-generated UUIDv4 (R-API-04). There is no way to build one from caller data other than
/// [`TaskId::parse`], which accepts only canonical lowercase UUIDv4 text.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TaskId(Uuid);

impl TaskId {
    /// Generates a fresh UUIDv4 from the OS CSPRNG.
    pub fn new() -> Self {
        TaskId(Uuid::new_v4())
    }

    /// Parses canonical hyphenated lowercase UUIDv4 text.
    pub fn parse(s: &str) -> Result<Self, TypeError> {
        let u = Uuid::parse_str(s).map_err(|_| TypeError::InvalidTaskId)?;
        if u.get_version_num() != 4
            || u.get_variant() != uuid::Variant::RFC4122
            || u.hyphenated().to_string() != s
        {
            return Err(TypeError::InvalidTaskId);
        }
        Ok(TaskId(u))
    }
}

impl Default for TaskId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0.hyphenated())
    }
}

impl fmt::Debug for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TaskId({self})")
    }
}

impl TryFrom<String> for TaskId {
    type Error = TypeError;
    fn try_from(s: String) -> Result<Self, TypeError> {
        TaskId::parse(&s)
    }
}

impl From<TaskId> for String {
    fn from(t: TaskId) -> String {
        t.to_string()
    }
}

/// Task type identifier: `[a-z0-9][a-z0-9_-]{0,63}`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TaskTypeId(String);

impl TaskTypeId {
    pub fn parse(s: &str) -> Result<Self, TypeError> {
        let b = s.as_bytes();
        let ok = !b.is_empty()
            && b.len() <= 64
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-');
        if ok {
            Ok(TaskTypeId(s.to_owned()))
        } else {
            Err(TypeError::InvalidTaskTypeId)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TaskTypeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for TaskTypeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TaskTypeId({})", self.0)
    }
}

impl TryFrom<String> for TaskTypeId {
    type Error = TypeError;
    fn try_from(s: String) -> Result<Self, TypeError> {
        TaskTypeId::parse(&s)
    }
}

impl From<TaskTypeId> for String {
    fn from(t: TaskTypeId) -> String {
        t.0
    }
}

/// Authenticated caller identity as used for task ownership (R-API-13): an IAM user ARN, or a
/// role ARN without a session name. Deriving it from a session ARN belongs to the API crate.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Principal(String);

impl Principal {
    pub const MAX_LEN: usize = 2048;

    pub fn parse(s: &str) -> Result<Self, TypeError> {
        if s.starts_with("arn:") && s.len() <= Self::MAX_LEN && !s.chars().any(char::is_control) {
            Ok(Principal(s.to_owned()))
        } else {
            Err(TypeError::InvalidPrincipal)
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Principal({})", self.0)
    }
}

impl TryFrom<String> for Principal {
    type Error = TypeError;
    fn try_from(s: String) -> Result<Self, TypeError> {
        Principal::parse(&s)
    }
}

impl From<Principal> for String {
    fn from(p: Principal) -> String {
        p.0
    }
}

/// Task lifecycle states (R-DSP-07).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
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
    /// Every state except `Pending` and `Running` is terminal.
    pub fn is_terminal(self) -> bool {
        !matches!(self, TaskState::Pending | TaskState::Running)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    S3,
    Stream,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutputAccess {
    Presigned,
    Scoped,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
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
#[serde(rename_all = "lowercase")]
pub enum InputMode {
    Inline,
    S3,
}

/// Error codes a tenant may report (R-FN-08): the fixed core set plus documented per-task-type
/// extensions, which must match `[A-Z][A-Z0-9_]{0,63}`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub enum ErrorCode {
    InvalidInput,
    Timeout,
    OutputTooLarge,
    Internal,
    Extension(String),
}

impl ErrorCode {
    /// The fixed core set, in schema order.
    pub const CORE: [ErrorCode; 4] = [
        ErrorCode::InvalidInput,
        ErrorCode::Timeout,
        ErrorCode::OutputTooLarge,
        ErrorCode::Internal,
    ];

    pub fn parse(s: &str) -> Result<Self, TypeError> {
        match s {
            "INVALID_INPUT" => return Ok(ErrorCode::InvalidInput),
            "TIMEOUT" => return Ok(ErrorCode::Timeout),
            "OUTPUT_TOO_LARGE" => return Ok(ErrorCode::OutputTooLarge),
            "INTERNAL" => return Ok(ErrorCode::Internal),
            _ => {}
        }
        let b = s.as_bytes();
        let ok = !b.is_empty()
            && b.len() <= 64
            && b[0].is_ascii_uppercase()
            && b.iter()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_');
        if ok {
            Ok(ErrorCode::Extension(s.to_owned()))
        } else {
            Err(TypeError::InvalidErrorCode)
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            ErrorCode::InvalidInput => "INVALID_INPUT",
            ErrorCode::Timeout => "TIMEOUT",
            ErrorCode::OutputTooLarge => "OUTPUT_TOO_LARGE",
            ErrorCode::Internal => "INTERNAL",
            ErrorCode::Extension(s) => s,
        }
    }

    pub fn is_core(&self) -> bool {
        !matches!(self, ErrorCode::Extension(_))
    }
}

impl TryFrom<String> for ErrorCode {
    type Error = TypeError;
    fn try_from(s: String) -> Result<Self, TypeError> {
        ErrorCode::parse(&s)
    }
}

impl From<ErrorCode> for String {
    fn from(c: ErrorCode) -> String {
        c.as_str().to_owned()
    }
}

/// One entry in a task's state history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateEntry {
    pub state: TaskState,
    pub at: Timestamp,
}

/// Session audit data recorded by the CVM (R-CVM-10). Never holds credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookAudit {
    pub hook_id: String,
    pub hook_version: String,
    pub api_version: u32,
    pub session_policy_sha256: String,
    pub session_tags: std::collections::BTreeMap<String, String>,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
}

/// Durable task record. By construction it has no field for credentials, presigned URLs, or
/// caller input (R-OBS-01, R-CVM-06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRecord {
    pub task_id: TaskId,
    pub task_type: TaskTypeId,
    pub owner: Principal,
    pub state_history: Vec<StateEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_audit: Option<HookAudit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
}

impl TaskRecord {
    /// Current state: the last history entry, if any.
    pub fn state(&self) -> Option<TaskState> {
        self.state_history.last().map(|e| e.state)
    }
}
