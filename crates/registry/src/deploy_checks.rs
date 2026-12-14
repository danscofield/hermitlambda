//! Deploy-time tenant function checks (R-REG-04, R-REG-05).
//!
//! The Lambda API is reached through the [`LambdaApi`] trait so tests can fake it. An
//! implementation for the real service aggregates `GetFunctionConfiguration`,
//! `GetFunctionUrlConfig`, `ListProvisionedConcurrencyConfigs` and the SnapStart setting
//! into one [`FunctionDescription`].
//!
//! The canary role of a task type is the tenant function's execution role, so "one canary
//! role per task type" is checked as: no two task types share an execution role.

use std::collections::BTreeMap;
use std::fmt;

use crate::TaskTypeConfig;

/// What the checks need to know about one deployed Lambda function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionDescription {
    /// `TenantIsolationMode` as reported by Lambda (`PER_TENANT`), if any.
    pub tenant_isolation_mode: Option<String>,
    pub timeout_seconds: u32,
    /// Execution (canary) role ARN.
    pub role_arn: String,
    pub has_function_url: bool,
    pub has_provisioned_concurrency: bool,
    /// SnapStart `ApplyOn` value (`None` or `PublishedVersions`), if reported.
    pub snap_start_apply_on: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("lambda api error: {0}")]
pub struct LambdaApiError(pub String);

/// Read-only view of the Lambda API.
pub trait LambdaApi {
    /// `Ok(None)` when the function does not exist.
    fn describe_function(
        &self,
        function_arn: &str,
    ) -> Result<Option<FunctionDescription>, LambdaApiError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FunctionCheckKind {
    ApiError,
    NotFound,
    NotPerTenant,
    TimeoutTooLow,
    HasFunctionUrl,
    HasProvisionedConcurrency,
    HasSnapStart,
    /// Another task type uses the same function (R-REG-05).
    SharedFunction,
    /// Another task type uses the same execution/canary role (R-REG-05).
    SharedCanaryRole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionCheckError {
    pub task_type: String,
    pub kind: FunctionCheckKind,
    pub message: String,
}

impl fmt::Display for FunctionCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task type `{}`: {}", self.task_type, self.message)
    }
}

impl std::error::Error for FunctionCheckError {}

/// Check every task type against the deployed functions. Returns every failure found.
pub fn check_deployed_functions(
    api: &dyn LambdaApi,
    configs: &[TaskTypeConfig],
) -> Result<(), Vec<FunctionCheckError>> {
    let mut errors = Vec::new();
    let mut fn_owner: BTreeMap<&str, &str> = BTreeMap::new();
    let mut role_owner: BTreeMap<String, &str> = BTreeMap::new();

    for c in configs {
        let mut push = |kind, message: String| {
            errors.push(FunctionCheckError {
                task_type: c.id.clone(),
                kind,
                message,
            })
        };

        if let Some(first) = fn_owner.insert(c.function.as_str(), c.id.as_str()) {
            if first != c.id {
                push(
                    FunctionCheckKind::SharedFunction,
                    format!(
                        "function {} is already used by task type `{first}`",
                        c.function
                    ),
                );
            }
        }

        let desc = match api.describe_function(&c.function) {
            Err(e) => {
                push(
                    FunctionCheckKind::ApiError,
                    format!("could not describe function {}: {}", c.function, e.0),
                );
                continue;
            }
            Ok(None) => {
                push(
                    FunctionCheckKind::NotFound,
                    format!("function {} does not exist", c.function),
                );
                continue;
            }
            Ok(Some(d)) => d,
        };

        if desc.tenant_isolation_mode.as_deref() != Some("PER_TENANT") {
            push(
                FunctionCheckKind::NotPerTenant,
                format!(
                    "function {} must have TenantIsolationMode = PER_TENANT (found {})",
                    c.function,
                    desc.tenant_isolation_mode.as_deref().unwrap_or("none")
                ),
            );
        }
        if desc.timeout_seconds < c.timeout_seconds {
            push(
                FunctionCheckKind::TimeoutTooLow,
                format!(
                    "function {} timeout {}s is below timeout_seconds {}s",
                    c.function, desc.timeout_seconds, c.timeout_seconds
                ),
            );
        }
        if desc.has_function_url {
            push(
                FunctionCheckKind::HasFunctionUrl,
                format!("function {} must not have a function URL", c.function),
            );
        }
        if desc.has_provisioned_concurrency {
            push(
                FunctionCheckKind::HasProvisionedConcurrency,
                format!(
                    "function {} must not use provisioned concurrency",
                    c.function
                ),
            );
        }
        if matches!(desc.snap_start_apply_on.as_deref(), Some(v) if v != "None") {
            push(
                FunctionCheckKind::HasSnapStart,
                format!("function {} must not use SnapStart", c.function),
            );
        }
        if let Some(first) = role_owner.insert(desc.role_arn.clone(), c.id.as_str()) {
            if first != c.id {
                push(
                    FunctionCheckKind::SharedCanaryRole,
                    format!(
                        "canary role {} is already used by task type `{first}`",
                        desc.role_arn
                    ),
                );
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Credentials, Delivery, InputMode, Network, OutputAccess};
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        fns: HashMap<String, Result<Option<FunctionDescription>, LambdaApiError>>,
    }

    impl LambdaApi for Fake {
        fn describe_function(
            &self,
            arn: &str,
        ) -> Result<Option<FunctionDescription>, LambdaApiError> {
            self.fns.get(arn).cloned().unwrap_or(Ok(None))
        }
    }

    fn cfg(id: &str) -> TaskTypeConfig {
        TaskTypeConfig {
            id: id.into(),
            function: format!("arn:aws:lambda:us-west-2:222222222222:function:{id}"),
            delivery: Delivery::S3,
            output_access: OutputAccess::Presigned,
            credentials: Credentials::None,
            base_role: None,
            output_bucket: None,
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

    fn good(id: &str) -> FunctionDescription {
        FunctionDescription {
            tenant_isolation_mode: Some("PER_TENANT".into()),
            timeout_seconds: 60,
            role_arn: format!("arn:aws:iam::222222222222:role/canary-{id}"),
            has_function_url: false,
            has_provisioned_concurrency: false,
            snap_start_apply_on: Some("None".into()),
        }
    }

    fn fake(entries: Vec<(&TaskTypeConfig, FunctionDescription)>) -> Fake {
        let mut f = Fake::default();
        for (c, d) in entries {
            f.fns.insert(c.function.clone(), Ok(Some(d)));
        }
        f
    }

    fn run(c: &TaskTypeConfig, d: FunctionDescription) -> Vec<FunctionCheckError> {
        check_deployed_functions(&fake(vec![(c, d)]), std::slice::from_ref(c)).unwrap_err()
    }

    #[test]
    fn accepts_conforming_functions() {
        let (a, b) = (cfg("a"), cfg("b"));
        let api = fake(vec![(&a, good("a")), (&b, good("b"))]);
        assert!(check_deployed_functions(&api, &[a, b]).is_ok());
    }

    #[test]
    fn rejects_missing_function() {
        let c = cfg("a");
        let errs = check_deployed_functions(&Fake::default(), &[c]).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].kind, FunctionCheckKind::NotFound);
        assert_eq!(
            errs[0].to_string(),
            "task type `a`: function arn:aws:lambda:us-west-2:222222222222:function:a does not exist"
        );
    }

    #[test]
    fn reports_api_error() {
        let c = cfg("a");
        let mut api = Fake::default();
        api.fns
            .insert(c.function.clone(), Err(LambdaApiError("throttled".into())));
        let errs = check_deployed_functions(&api, &[c]).unwrap_err();
        assert_eq!(errs[0].kind, FunctionCheckKind::ApiError);
        assert!(errs[0].message.ends_with("throttled"));
    }

    #[test]
    fn rejects_non_per_tenant() {
        let c = cfg("a");
        let mut d = good("a");
        d.tenant_isolation_mode = None;
        let errs = run(&c, d);
        assert_eq!(errs[0].kind, FunctionCheckKind::NotPerTenant);
        assert!(errs[0]
            .message
            .contains("must have TenantIsolationMode = PER_TENANT (found none)"));
    }

    #[test]
    fn rejects_short_timeout() {
        let c = cfg("a");
        let mut d = good("a");
        d.timeout_seconds = 59;
        let errs = run(&c, d);
        assert_eq!(errs.len(), 1);
        assert!(errs[0]
            .message
            .contains("timeout 59s is below timeout_seconds 60s"));
        // Equal is fine.
        let mut ok = good("a");
        ok.timeout_seconds = 60;
        assert!(check_deployed_functions(&fake(vec![(&c, ok)]), std::slice::from_ref(&c)).is_ok());
    }

    #[test]
    fn rejects_function_url() {
        let c = cfg("a");
        let mut d = good("a");
        d.has_function_url = true;
        let errs = run(&c, d);
        assert_eq!(errs[0].kind, FunctionCheckKind::HasFunctionUrl);
        assert!(errs[0].message.contains("must not have a function URL"));
    }

    #[test]
    fn rejects_provisioned_concurrency() {
        let c = cfg("a");
        let mut d = good("a");
        d.has_provisioned_concurrency = true;
        let errs = run(&c, d);
        assert_eq!(errs[0].kind, FunctionCheckKind::HasProvisionedConcurrency);
        assert!(errs[0]
            .message
            .contains("must not use provisioned concurrency"));
    }

    #[test]
    fn rejects_snap_start() {
        let c = cfg("a");
        let mut d = good("a");
        d.snap_start_apply_on = Some("PublishedVersions".into());
        let errs = run(&c, d);
        assert_eq!(errs[0].kind, FunctionCheckKind::HasSnapStart);
        assert!(errs[0].message.contains("must not use SnapStart"));
    }

    #[test]
    fn rejects_shared_function_and_shared_canary_role() {
        let (a, mut b) = (cfg("a"), cfg("b"));
        b.function = a.function.clone();
        let api = fake(vec![(&a, good("a"))]);
        let errs = check_deployed_functions(&api, &[a.clone(), b]).unwrap_err();
        assert!(errs
            .iter()
            .any(|e| e.kind == FunctionCheckKind::SharedFunction
                && e.message.contains("already used by task type `a`")));

        let b = cfg("b");
        let mut db = good("b");
        db.role_arn = good("a").role_arn;
        let api = fake(vec![(&a, good("a")), (&b, db)]);
        let errs = check_deployed_functions(&api, &[a, b]).unwrap_err();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].kind, FunctionCheckKind::SharedCanaryRole);
        assert!(errs[0].message.contains("canary role"));
        assert_eq!(errs[0].task_type, "b");
    }
}
