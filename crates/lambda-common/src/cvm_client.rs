//! Client for the `cvm` Lambda function, behind `hermit_cvm::vend::Cvm`, for the dispatcher and
//! streamer (R-CVM-07: any failure here is a vend failure and the tenant is never invoked).
//!
//! The wire types are the contract with the `cvm` handler. A reply carries credentials, so
//! nothing here logs or formats a request or reply, and every error is a fixed code (R-SEC-01).
//! The reply is returned over a synchronous invoke only, never stored.
use std::time::Duration;

use aws_sdk_lambda::types::InvocationType;
use aws_sdk_lambda::Client;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hermit_core::wire::ScopedCredentials;
use hermit_core::{Credentials, HookAudit, HookTaskMetadata, OutputAccess, Timestamp};
use hermit_cvm::presign::SigningSession;
use hermit_cvm::vend::{Cvm, CvmError, HookRef, Session, VendConfig, VendTask};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::clients::Bridge;

/// Upper bound on one CVM call (the CVM function's own timeout is 30 s).
const CVM_CALL_LIMIT: Duration = Duration::from_secs(28);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum WireHook {
    Builtin,
    Custom {
        function: String,
        id: String,
        version: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireVendConfig {
    pub output_access: OutputAccess,
    pub credentials: Credentials,
    pub base_role_arn: Option<String>,
    pub output_bucket: Option<String>,
    pub hook: WireHook,
    pub scope_down_config: Value,
    pub pass_input: bool,
    pub relax_task_id_scoping: bool,
    pub base_role_max_session_seconds: u64,
}

impl From<&VendConfig> for WireVendConfig {
    fn from(c: &VendConfig) -> Self {
        WireVendConfig {
            output_access: c.output_access,
            credentials: c.credentials,
            base_role_arn: c.base_role_arn.clone(),
            output_bucket: c.output_bucket.clone(),
            hook: match &c.hook {
                HookRef::Builtin => WireHook::Builtin,
                HookRef::Custom {
                    function,
                    id,
                    version,
                } => WireHook::Custom {
                    function: function.clone(),
                    id: id.clone(),
                    version: version.clone(),
                },
            },
            scope_down_config: c.scope_down_config.clone(),
            pass_input: c.pass_input,
            relax_task_id_scoping: c.relax_task_id_scoping,
            base_role_max_session_seconds: c.base_role_max_session_seconds,
        }
    }
}

impl From<WireVendConfig> for VendConfig {
    fn from(c: WireVendConfig) -> Self {
        VendConfig {
            output_access: c.output_access,
            credentials: c.credentials,
            base_role_arn: c.base_role_arn,
            output_bucket: c.output_bucket,
            hook: match c.hook {
                WireHook::Builtin => HookRef::Builtin,
                WireHook::Custom {
                    function,
                    id,
                    version,
                } => HookRef::Custom {
                    function,
                    id,
                    version,
                },
            },
            scope_down_config: c.scope_down_config,
            pass_input: c.pass_input,
            relax_task_id_scoping: c.relax_task_id_scoping,
            base_role_max_session_seconds: c.base_role_max_session_seconds,
        }
    }
}

/// Request to the `cvm` function.
#[derive(Serialize, Deserialize)]
pub struct CvmRequest {
    pub task: HookTaskMetadata,
    /// Task input; present only when the task type sets `pass_input`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_b64: Option<String>,
    pub config: WireVendConfig,
}

impl CvmRequest {
    pub fn new(task: &VendTask, config: &VendConfig) -> Self {
        CvmRequest {
            task: task.metadata.clone(),
            input_b64: (config.pass_input && !task.input.is_empty())
                .then(|| STANDARD.encode(&task.input)),
            config: config.into(),
        }
    }

    /// Server side: the task and config to vend for. `None` for undecodable input.
    pub fn into_vend(self) -> Option<(VendTask, VendConfig)> {
        let input = match self.input_b64 {
            Some(b) => STANDARD.decode(b).ok()?,
            None => Vec::new(),
        };
        Some((
            VendTask {
                metadata: self.task,
                input,
            },
            self.config.into(),
        ))
    }
}

/// Material for a signer-only session. Never delivered to a tenant.
#[derive(Serialize, Deserialize)]
pub struct WirePresign {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: String,
    /// Unix seconds.
    pub expires_at: u64,
    pub scoped_prefix: String,
}

/// A vended session on the wire. Not `Debug`: it holds credentials.
#[derive(Serialize, Deserialize)]
pub struct WireSession {
    pub credentials: Option<ScopedCredentials>,
    pub presign: Option<WirePresign>,
    pub expires_at: Timestamp,
    pub audit: HookAudit,
}

/// Reply from the `cvm` function.
#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "kebab-case")]
#[allow(clippy::large_enum_variant)]
pub enum CvmReply {
    Session {
        session: WireSession,
    },
    /// The vend was refused. Carries no detail.
    Refused,
}

impl WireSession {
    /// Client side: rebuilds the session. Fails closed on malformed signer material.
    pub fn into_session(self) -> Result<Session, CvmError> {
        let presign = match self.presign {
            None => None,
            Some(p) => Some(
                SigningSession::new(
                    p.access_key_id,
                    p.secret_access_key,
                    p.session_token,
                    p.expires_at,
                    p.scoped_prefix,
                )
                .map_err(|_| CvmError::HookInvalid)?,
            ),
        };
        Ok(Session {
            credentials: self.credentials,
            presign,
            expires_at: self.expires_at,
            audit: self.audit,
        })
    }
}

pub struct LambdaCvm {
    client: Client,
    bridge: Bridge,
    function: String,
}

impl LambdaCvm {
    pub fn new(client: Client, bridge: Bridge, function: impl Into<String>) -> Self {
        LambdaCvm {
            client,
            bridge,
            function: function.into(),
        }
    }
}

/// Decodes a CVM reply payload. Any malformed or refused reply is a fixed error.
pub fn parse_reply(payload: &[u8]) -> Result<Session, CvmError> {
    match serde_json::from_slice::<CvmReply>(payload) {
        Ok(CvmReply::Session { session }) => session.into_session(),
        Ok(CvmReply::Refused) | Err(_) => Err(CvmError::HookFailed),
    }
}

impl Cvm for LambdaCvm {
    fn vend(&self, task: &VendTask, config: &VendConfig) -> Result<Session, CvmError> {
        let payload =
            serde_json::to_vec(&CvmRequest::new(task, config)).map_err(|_| CvmError::HookFailed)?;
        let call = self
            .client
            .invoke()
            .function_name(&self.function)
            .invocation_type(InvocationType::RequestResponse)
            .payload(aws_smithy_types::Blob::new(payload))
            .send();
        let out = self
            .bridge
            .run(async { tokio::time::timeout(CVM_CALL_LIMIT, call).await })
            .map_err(|_| CvmError::HookTimeout)?
            .map_err(|_| CvmError::HookFailed)?;
        if out.status_code != 200 || out.function_error.is_some() {
            return Err(CvmError::HookFailed);
        }
        parse_reply(&out.payload.map(|b| b.into_inner()).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_core::{TaskId, TaskTypeId};

    fn vend_config() -> VendConfig {
        VendConfig {
            output_access: OutputAccess::Presigned,
            credentials: Credentials::None,
            base_role_arn: Some("arn:aws:iam::111122223333:role/base".into()),
            output_bucket: Some("bucket-name".into()),
            hook: HookRef::Custom {
                function: "arn:aws:lambda:us-east-1:111122223333:function:h".into(),
                id: "h".into(),
                version: "1".into(),
            },
            scope_down_config: serde_json::json!({"a": 1}),
            pass_input: true,
            relax_task_id_scoping: false,
            base_role_max_session_seconds: 3600,
        }
    }

    #[test]
    fn request_round_trips_task_config_and_input() {
        let task = VendTask {
            metadata: HookTaskMetadata {
                task_id: TaskId::new(),
                task_type: TaskTypeId::parse("screenshot").unwrap(),
                owner: "arn:aws:iam::111122223333:role/c".into(),
                delivery: hermit_core::Delivery::S3,
                timeout_seconds: 60,
                input_size: 3,
                input_sha256: "00".into(),
            },
            input: b"abc".to_vec(),
        };
        let cfg = vend_config();
        let bytes = serde_json::to_vec(&CvmRequest::new(&task, &cfg)).unwrap();
        let (t2, c2) = serde_json::from_slice::<CvmRequest>(&bytes)
            .unwrap()
            .into_vend()
            .unwrap();
        assert_eq!(t2.metadata, task.metadata);
        assert_eq!(t2.input, b"abc");
        assert_eq!(c2.hook, cfg.hook);
        assert_eq!(c2.base_role_max_session_seconds, 3600);
        assert_eq!(c2.output_access, OutputAccess::Presigned);
    }

    #[test]
    fn input_is_withheld_unless_pass_input() {
        let mut cfg = vend_config();
        cfg.pass_input = false;
        let task = VendTask {
            metadata: HookTaskMetadata {
                task_id: TaskId::new(),
                task_type: TaskTypeId::parse("screenshot").unwrap(),
                owner: "o".into(),
                delivery: hermit_core::Delivery::S3,
                timeout_seconds: 60,
                input_size: 3,
                input_sha256: "00".into(),
            },
            input: b"abc".to_vec(),
        };
        assert!(CvmRequest::new(&task, &cfg).input_b64.is_none());
    }

    #[test]
    fn malformed_and_refused_replies_fail_closed() {
        assert_eq!(parse_reply(b"nope").unwrap_err(), CvmError::HookFailed);
        assert_eq!(
            parse_reply(br#"{"result":"refused"}"#).unwrap_err(),
            CvmError::HookFailed
        );
    }

    #[test]
    fn session_reply_rebuilds_a_session_and_rejects_bad_signer_material() {
        let audit = HookAudit {
            hook_id: "builtin".into(),
            hook_version: "1".into(),
            api_version: 1,
            session_policy_sha256: "00".into(),
            session_tags: Default::default(),
            issued_at: 1,
            expires_at: 2,
        };
        let reply = |prefix: &str| {
            serde_json::to_vec(&CvmReply::Session {
                session: WireSession {
                    credentials: None,
                    presign: Some(WirePresign {
                        access_key_id: "AKIA".into(),
                        secret_access_key: "s".into(),
                        session_token: "t".into(),
                        expires_at: 100,
                        scoped_prefix: prefix.into(),
                    }),
                    expires_at: 2,
                    audit: audit.clone(),
                },
            })
            .unwrap()
        };
        let ok = parse_reply(&reply(
            "outputs/screenshot/6f0c6f1e-0000-4000-8000-000000000000/",
        ))
        .unwrap();
        assert!(ok.presign.is_some());
        assert_eq!(ok.audit, audit);
        assert!(parse_reply(&reply("")).is_err());
    }
}
