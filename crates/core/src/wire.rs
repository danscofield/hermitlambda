//! Wire types for the language-neutral interfaces (R-NFR-08). Each mirrors a JSON Schema in
//! `schemas/v1/`; the unit tests validate serialized values against those schemas.

use crate::types::{Delivery, ErrorCode, TaskId, TaskTypeId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Current schema/API version for every interface.
pub const SCHEMA_VERSION: u32 = 1;

/// Temporary AWS credentials delivered to the tenant. `Debug` redacts secrets (R-CVM-06).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    pub expiration: String,
}

impl fmt::Debug for ScopedCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScopedCredentials(<redacted>)")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum InputRef {
    Inline { data_b64: String },
    S3 { url: String, key: String },
}

impl fmt::Debug for InputRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputRef::Inline { data_b64 } => write!(f, "Inline({} bytes b64)", data_b64.len()),
            InputRef::S3 { .. } => f.write_str("S3(<redacted>)"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresignedPutTarget {
    pub url: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PresignedPostTarget {
    pub url: String,
    pub fields: BTreeMap<String, String>,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum OutputTarget {
    None,
    Scoped {
        bucket: String,
        prefix: String,
    },
    Presigned {
        claim: PresignedPutTarget,
        objects: Vec<PresignedPostTarget>,
    },
}

impl fmt::Debug for OutputTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputTarget::None => f.write_str("None"),
            OutputTarget::Scoped { bucket, prefix } => {
                write!(f, "Scoped {{ bucket: {bucket}, prefix: {prefix} }}")
            }
            OutputTarget::Presigned { .. } => f.write_str("Presigned(<redacted>)"),
        }
    }
}

/// Invocation payload (R-DSP-02).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub schema_version: u32,
    pub task_id: TaskId,
    pub task_type: TaskTypeId,
    pub input: InputRef,
    pub output: OutputTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<ScopedCredentials>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MarkerStatus {
    Ok,
    Error,
}

/// Completion marker `_status.json` (R-DSP-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusMarker {
    pub status: MarkerStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
}

impl StatusMarker {
    /// `error_code` is allowed only when `status` is `error`.
    pub fn is_consistent(&self) -> bool {
        !(self.status == MarkerStatus::Ok && self.error_code.is_some())
    }
}

/// Task metadata sent to hooks (R-HOOK-04).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookTaskMetadata {
    pub task_id: TaskId,
    pub task_type: TaskTypeId,
    pub owner: String,
    pub delivery: Delivery,
    pub timeout_seconds: u32,
    pub input_size: u64,
    pub input_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookRequest {
    pub api_version: u32,
    pub task: HookTaskMetadata,
    pub config: serde_json::Value,
    /// Present only when the task type sets `pass_input = true`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_b64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookResponse {
    pub api_version: u32,
    pub session_policy: serde_json::Value,
    #[serde(default)]
    pub managed_policy_arns: Vec<String>,
    #[serde(default)]
    pub session_tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u32>,
}
