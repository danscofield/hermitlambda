//! `hook` Lambda handler: the built-in scope-down hook (R-HOOK-01, R-HOOK-03).
//!
//! A pure function of the request: it reads nothing but the request, returns no additional
//! grants, and holds no state. A request that does not parse or carries an unsupported
//! `api_version` is rejected with a fixed error (R-HOOK-02); the CVM then fails closed.
use hermit_core::parse::parse_hook_request;
use hermit_core::HookResponse;
use hermit_hooks::builtin::builtin_hook;
use hermit_lambda_common::{Error, LambdaEvent};

/// Fixed-text error: never echoes request content (R-SEC-01).
#[derive(Debug, thiserror::Error)]
enum HookFailure {
    #[error("hook request invalid")]
    InvalidRequest,
    #[error("hook api_version unsupported")]
    UnsupportedVersion,
}

impl From<HookFailure> for lambda_runtime::Diagnostic {
    fn from(e: HookFailure) -> Self {
        Self {
            error_type: format!("{e:?}"),
            error_message: e.to_string(),
        }
    }
}

fn handle_value(event: &serde_json::Value) -> Result<HookResponse, HookFailure> {
    let bytes = serde_json::to_vec(event).map_err(|_| HookFailure::InvalidRequest)?;
    let req = parse_hook_request(&bytes).map_err(|_| HookFailure::InvalidRequest)?;
    builtin_hook(&req).map_err(|_| HookFailure::UnsupportedVersion)
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    hermit_lambda_common::run(
        "hook",
        |_cfg, _clients| (),
        |(), ev: LambdaEvent<serde_json::Value>| async move { handle_value(&ev.payload) },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(version: u32) -> serde_json::Value {
        json!({
            "api_version": version,
            "task": {
                "task_id": "00000000-0000-4000-8000-000000000001",
                "task_type": "shot",
                "owner": "o",
                "delivery": "s3",
                "timeout_seconds": 60,
                "input_size": 0,
                "input_sha256": "00".repeat(32),
            },
            "config": {},
        })
    }

    #[test]
    fn returns_no_additional_grants() {
        let r = handle_value(&request(hermit_core::SCHEMA_VERSION)).unwrap();
        assert_eq!(r.session_policy, json!({}));
        assert!(r.managed_policy_arns.is_empty() && r.session_tags.is_empty());
    }

    #[test]
    fn rejects_unsupported_version_and_garbage() {
        assert!(handle_value(&request(99)).is_err());
        assert!(handle_value(&json!({"x": 1})).is_err());
        assert!(handle_value(&json!("nope")).is_err());
    }
}
