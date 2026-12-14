//! Settings and conversions shared by the `dispatcher` and `streamer` handlers. Included into
//! each bin with `#[path]`, so it adds nothing to the other handlers.
#![allow(dead_code)]

use hermit_cvm::vend::{HookRef, VendConfig};
use hermit_dispatcher::{ObjectLimits, OutputLayout};
use hermit_registry::{HookSelector, TaskTypeConfig};

pub const ENV_REGION: &str = "AWS_REGION";
/// Maximum session duration of the base role (R-CVM-05). The stack's default base role allows
/// one hour.
pub const ENV_BASE_ROLE_MAX_SESSION_SECONDS: &str = "BASE_ROLE_MAX_SESSION_SECONDS";
pub const DEFAULT_BASE_ROLE_MAX_SESSION_SECONDS: u64 = 3600;
/// Per-object cap for presigned output targets. Same variable and default as the finalizer's
/// per-object copy limit, so a target never admits an object the finalizer would refuse.
pub const ENV_MAX_OBJECT_BYTES: &str = "OUTPUT_MAX_OBJECT_BYTES";
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 100 * 1024 * 1024;
/// Requested lifetime of presigned targets; the presigner clamps it to the signing session.
pub const PRESIGN_VALIDITY_SECONDS: u64 = 3600;

/// Fixed-text handler error. Messages never carry event, registry or tenant content (R-SEC-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DeliveryError {
    #[error("handler is misconfigured")]
    Config,
    #[error("request is invalid")]
    InvalidRequest,
    #[error("registry could not be loaded")]
    Registry,
    #[error("task is not dispatchable")]
    NotDispatchable,
    #[error("dispatch failed")]
    DispatchFailed,
    #[error("dependency failed")]
    Dependency,
}

impl From<DeliveryError> for lambda_runtime::Diagnostic {
    fn from(e: DeliveryError) -> Self {
        Self {
            error_type: format!("{e:?}"),
            error_message: e.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverySettings {
    pub region: String,
    pub base_role_max_session_seconds: u64,
    pub max_object_bytes: u64,
}

fn positive(
    get: &impl Fn(&str) -> Option<String>,
    var: &str,
    default: u64,
) -> Result<u64, DeliveryError> {
    match get(var) {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| *n >= 1)
            .ok_or(DeliveryError::Config),
    }
}

impl DeliverySettings {
    pub fn from_env() -> Result<Self, DeliveryError> {
        Self::load(|k| std::env::var(k).ok())
    }

    pub fn load(get: impl Fn(&str) -> Option<String>) -> Result<Self, DeliveryError> {
        let region = get(ENV_REGION)
            .filter(|r| !r.trim().is_empty())
            .ok_or(DeliveryError::Config)?;
        Ok(DeliverySettings {
            region,
            base_role_max_session_seconds: positive(
                &get,
                ENV_BASE_ROLE_MAX_SESSION_SECONDS,
                DEFAULT_BASE_ROLE_MAX_SESSION_SECONDS,
            )?,
            max_object_bytes: positive(&get, ENV_MAX_OBJECT_BYTES, DEFAULT_MAX_OBJECT_BYTES)?,
        })
    }

    /// Output layout of a `presigned` task type (R-OUT-10). A declared `output_keys` set gives
    /// one exact-key POST per name, so the object count is enforced; otherwise any key under the
    /// task's output prefix is allowed and R-OUT-02 detection covers the count. Every object is
    /// bounded by the per-object cap.
    pub fn output_layout(&self, tt: &TaskTypeConfig) -> OutputLayout {
        let limits = ObjectLimits {
            min_bytes: 0,
            max_bytes: self.max_object_bytes,
            content_type: None,
        };
        if tt.output_keys.is_empty() {
            OutputLayout::Prefix(limits)
        } else {
            OutputLayout::Keys(
                tt.output_keys
                    .iter()
                    .map(|k| (k.clone(), limits.clone()))
                    .collect(),
            )
        }
    }
}

pub fn output_access(a: hermit_registry::OutputAccess) -> hermit_core::OutputAccess {
    match a {
        hermit_registry::OutputAccess::Presigned => hermit_core::OutputAccess::Presigned,
        hermit_registry::OutputAccess::Scoped => hermit_core::OutputAccess::Scoped,
        hermit_registry::OutputAccess::None => hermit_core::OutputAccess::None,
    }
}

pub fn credentials(c: hermit_registry::Credentials) -> hermit_core::Credentials {
    match c {
        hermit_registry::Credentials::None => hermit_core::Credentials::None,
        hermit_registry::Credentials::Scoped => hermit_core::Credentials::Scoped,
    }
}

/// The CVM's view of a task type. `output_bucket` is the deployment's bucket name from the
/// environment: the registry holds the bucket as an ARN, but the CVM and the presigner need the
/// name.
pub fn vend_config(
    tt: &TaskTypeConfig,
    settings: &DeliverySettings,
    output_bucket: &str,
) -> VendConfig {
    let hook = match &tt.scope_down {
        None | Some(HookSelector::Builtin) => HookRef::Builtin,
        Some(HookSelector::Custom { function_arn }) => HookRef::Custom {
            function: function_arn.clone(),
            id: function_arn
                .rsplit(':')
                .next()
                .unwrap_or(function_arn)
                .to_owned(),
            version: "$LATEST".to_owned(),
        },
    };
    VendConfig {
        output_access: output_access(tt.output_access),
        credentials: credentials(tt.credentials),
        base_role_arn: tt.base_role.clone(),
        output_bucket: (tt.output_access != hermit_registry::OutputAccess::None)
            .then(|| output_bucket.to_owned()),
        hook,
        scope_down_config: tt.scope_down_config.clone(),
        pass_input: tt.pass_input,
        relax_task_id_scoping: false,
        base_role_max_session_seconds: settings.base_role_max_session_seconds,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermit_lambda_common::registry::RuntimeRegistry;

    const REGISTRY: &str = r#"{"task_types":[
      {"id":"screenshot","function":"arn:aws:lambda:us-east-1:111122223333:function:f",
       "delivery":"s3","output_access":"presigned","credentials":"none","timeout_seconds":60,
       "max_input_bytes":1024,"input_mode":"inline","network":"none",
       "base_role":"arn:aws:iam::999999999999:role/base","output_bucket":"arn:aws:s3:::b",
       "scope_down":{"kind":"custom","function_arn":"arn:aws:lambda:us-east-1:999999999999:function:myhook"}}]}"#;

    fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn settings_default_and_reject_bad_values() {
        let s = DeliverySettings::load(env(&[("AWS_REGION", "us-east-1")])).unwrap();
        assert_eq!(s.base_role_max_session_seconds, 3600);
        assert_eq!(s.max_object_bytes, DEFAULT_MAX_OBJECT_BYTES);
        assert_eq!(DeliverySettings::load(env(&[])), Err(DeliveryError::Config));
        assert_eq!(
            DeliverySettings::load(env(&[
                ("AWS_REGION", "us-east-1"),
                ("OUTPUT_MAX_OBJECT_BYTES", "0")
            ])),
            Err(DeliveryError::Config)
        );
    }

    #[test]
    fn vend_config_uses_bucket_name_and_custom_hook() {
        let reg = RuntimeRegistry::parse(REGISTRY).unwrap();
        let s = DeliverySettings::load(env(&[("AWS_REGION", "us-east-1")])).unwrap();
        let v = vend_config(reg.get("screenshot").unwrap(), &s, "real-bucket");
        assert_eq!(v.output_bucket.as_deref(), Some("real-bucket"));
        assert_eq!(
            v.base_role_arn.as_deref(),
            Some("arn:aws:iam::999999999999:role/base")
        );
        assert!(matches!(&v.hook, HookRef::Custom { id, .. } if id == "myhook"));
        assert_eq!(v.base_role_max_session_seconds, 3600);
    }
}
