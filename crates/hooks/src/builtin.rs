//! Built-in scope-down hook: returns no additional grants (R-HOOK-01). The only effective
//! permission is then the CVM's mandatory output grant. The hook is a pure function of its
//! request (R-HOOK-03): it reads nothing but the API version and holds no state or identity.

use crate::{check_api_version, HookRequest, HookResponse, Violation};
use hermit_core::SCHEMA_VERSION;
use serde_json::json;
use std::collections::BTreeMap;

/// Handles a hook request: empty session policy, no managed policies, no extra tags.
pub fn builtin_hook(req: &HookRequest) -> Result<HookResponse, Violation> {
    check_api_version(req.api_version)?;
    Ok(HookResponse {
        api_version: SCHEMA_VERSION,
        session_policy: json!({}),
        managed_policy_arns: Vec::new(),
        session_tags: BTreeMap::new(),
        duration_seconds: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::build_request;
    use crate::{lint, HookKind, HookTaskMetadata, LintContext};
    use hermit_core::{Delivery, TaskId, TaskTypeId};

    #[test]
    fn returns_no_grants_and_passes_lint() {
        let id = TaskId::new();
        let r = build_request(
            HookTaskMetadata {
                task_id: id,
                task_type: TaskTypeId::try_from("shot".to_owned()).unwrap(),
                owner: "o".into(),
                delivery: Delivery::S3,
                timeout_seconds: 60,
                input_size: 0,
                input_sha256: "00".repeat(32),
            },
            serde_json::json!({"x": 1}),
            false,
            b"",
        );
        let resp = builtin_hook(&r).unwrap();
        assert_eq!(resp.session_policy, json!({}));
        assert!(resp.managed_policy_arns.is_empty() && resp.session_tags.is_empty());
        let ctx = LintContext {
            task_id: &id,
            kind: HookKind::Builtin,
            relax_task_id_scoping: false,
            managed_policy_allowlist: &[],
            reserved_policy_chars: 0,
        };
        assert!(lint(&resp, &ctx).is_ok());
    }

    #[test]
    fn rejects_unsupported_version() {
        let mut r = build_request(
            HookTaskMetadata {
                task_id: TaskId::new(),
                task_type: TaskTypeId::try_from("shot".to_owned()).unwrap(),
                owner: "o".into(),
                delivery: Delivery::S3,
                timeout_seconds: 60,
                input_size: 0,
                input_sha256: "00".repeat(32),
            },
            json!({}),
            false,
            b"",
        );
        r.api_version = 99;
        assert!(builtin_hook(&r).is_err());
    }
}
