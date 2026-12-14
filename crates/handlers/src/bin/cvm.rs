//! `cvm` Lambda handler: wires `Cvm::vend` to its Lambda entry point (R-CVM-01).
//!
//! The wire contract is the one in `hermit_lambda_common::cvm_client`, which the dispatcher and
//! streamer use as the client: the event is a [`CvmRequest`] and the reply is a [`CvmReply`].
//! There is a single definition of both, so the two sides cannot drift.
//!
//! Any failure (bad event, missing base role, hook, lint, STS) is answered with
//! [`CvmReply::Refused`], which carries no detail. No credentials are issued and the caller must
//! not invoke the tenant (R-CVM-07). The handler logs only the fixed error text, never the event,
//! hook output, or credentials (R-SEC-01, R-CVM-06).
//!
//! Presigned output: the signer session is returned to the caller in `WireSession::presign`
//! over this synchronous response only. The caller (dispatcher or streamer) uses it to sign the
//! envelope targets and drops it; it is never delivered to a tenant, stored, or logged.
//!
//! Environment (all optional): `BASE_ROLE_ARN` is the default base role used when the request
//! names none; `MAX_ASYNC_EVENT_AGE_SECONDS` (default 300, matching the stack default) and
//! `SESSION_MARGIN_SECONDS` (default 60) feed the session duration bounds (R-CVM-05).
use std::sync::Arc;

use hermit_cvm::vend::{Clock, CredentialVendor, Cvm, CvmError, CvmSettings, Sts, SystemClock};
use hermit_hooks::invoker::HookLambda;
use hermit_lambda_common::clients::Bridge;
use hermit_lambda_common::cvm_client::{CvmReply, CvmRequest, WirePresign, WireSession};
use hermit_lambda_common::invoke::LambdaHookInvoker;
use hermit_lambda_common::sts::AwsSts;
use hermit_lambda_common::{Error, LambdaEvent};

const DEFAULT_MAX_ASYNC_EVENT_AGE_SECONDS: u64 = 300;
const DEFAULT_MARGIN_SECONDS: u64 = 60;

/// Fixed-text failure. `Display` never carries hook, STS, or caller-supplied text.
#[derive(Debug, thiserror::Error)]
enum CvmFailure {
    #[error("cvm: invalid request")]
    Internal,
    #[error("cvm: no base role configured")]
    NoBaseRole,
    #[error("{0}")]
    Vend(CvmError),
}

#[derive(Clone)]
struct State {
    sts: Arc<AwsSts>,
    hooks: Arc<LambdaHookInvoker>,
    settings: CvmSettings,
    default_base_role: Option<String>,
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(default)
}

/// Resolves the base role: the request's role, else the configured default. Blank means none.
fn resolve_role(request_role: Option<String>, default: &Option<String>) -> Option<String> {
    request_role
        .filter(|r| !r.trim().is_empty())
        .or_else(|| default.clone().filter(|r| !r.trim().is_empty()))
}

/// Vends for one request and builds the wire session. Pure over its ports, so tests use fakes.
fn vend_session(
    sts: &dyn Sts,
    hooks: &dyn HookLambda,
    clock: &dyn Clock,
    settings: &CvmSettings,
    default_role: &Option<String>,
    request: CvmRequest,
) -> Result<WireSession, CvmFailure> {
    let (task, mut config) = request.into_vend().ok_or(CvmFailure::Internal)?;
    config.base_role_arn = Some(
        resolve_role(config.base_role_arn.take(), default_role).ok_or(CvmFailure::NoBaseRole)?,
    );
    let vendor = CredentialVendor {
        sts,
        hooks,
        clock,
        settings: settings.clone(),
    };
    let session = vendor.vend(&task, &config).map_err(CvmFailure::Vend)?;
    let presign = session.presign.as_ref().map(|p| {
        let (access_key_id, secret_access_key, session_token) = p.secret_parts();
        WirePresign {
            access_key_id: access_key_id.to_owned(),
            secret_access_key: secret_access_key.to_owned(),
            session_token: session_token.to_owned(),
            expires_at: p.expires_at(),
            scoped_prefix: p.scoped_prefix().to_owned(),
        }
    });
    Ok(WireSession {
        credentials: session.credentials,
        presign,
        expires_at: session.expires_at,
        audit: session.audit,
    })
}

fn reply_for(result: Result<WireSession, CvmFailure>) -> CvmReply {
    match result {
        Ok(session) => CvmReply::Session { session },
        Err(e) => {
            tracing::error!(handler = "cvm", error = %e, "vend refused");
            CvmReply::Refused
        }
    }
}

async fn handle(state: State, ev: LambdaEvent<serde_json::Value>) -> Result<CvmReply, Error> {
    let parsed = serde_json::from_value::<CvmRequest>(ev.payload).map_err(|_| CvmFailure::Internal);
    let result = match parsed {
        Err(e) => Err(e),
        // The vend path is blocking (STS and hook calls bridge into the async clients).
        Ok(request) => Bridge::blocking(move || {
            vend_session(
                state.sts.as_ref(),
                state.hooks.as_ref(),
                &SystemClock,
                &state.settings,
                &state.default_base_role,
                request,
            )
        })
        .await
        .unwrap_or(Err(CvmFailure::Internal)),
    };
    Ok(reply_for(result))
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    hermit_lambda_common::run(
        "cvm",
        |_cfg, clients| State {
            sts: Arc::new(AwsSts::new(clients.sts.clone(), clients.bridge.clone())),
            hooks: Arc::new(LambdaHookInvoker::new(
                clients.lambda.clone(),
                clients.bridge.clone(),
            )),
            settings: CvmSettings {
                max_async_event_age_seconds: env_u64(
                    "MAX_ASYNC_EVENT_AGE_SECONDS",
                    DEFAULT_MAX_ASYNC_EVENT_AGE_SECONDS,
                ),
                margin_seconds: env_u64("SESSION_MARGIN_SECONDS", DEFAULT_MARGIN_SECONDS),
                hook_timeout: None,
                managed_policy_allowlist: Vec::new(),
            },
            default_base_role: std::env::var("BASE_ROLE_ARN")
                .ok()
                .filter(|v| !v.trim().is_empty()),
        },
        handle,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::time::Duration;

    use hermit_core::{
        Credentials, Delivery, HookTaskMetadata, OutputAccess, TaskId, TaskTypeId, Timestamp,
    };
    use hermit_cvm::vend::{
        AssumeRoleRequest, AssumedCredentials, HookRef, StsError, VendConfig, VendTask,
    };
    use hermit_hooks::invoker::LambdaError;
    use hermit_lambda_common::cvm_client::{parse_reply, WireVendConfig};

    const NOW_MS: u64 = 1_700_000_000_000;
    const SECRET: &str = "SECRETKEY-do-not-leak";

    struct FixedClock;
    impl Clock for FixedClock {
        fn now_ms(&self) -> Timestamp {
            NOW_MS
        }
    }

    #[derive(Default)]
    struct FakeSts {
        calls: RefCell<Vec<AssumeRoleRequest>>,
        fail: bool,
    }
    impl Sts for FakeSts {
        fn assume_role(&self, req: &AssumeRoleRequest) -> Result<AssumedCredentials, StsError> {
            self.calls.borrow_mut().push(req.clone());
            if self.fail {
                return Err(StsError::AccessDenied);
            }
            Ok(AssumedCredentials {
                access_key_id: "AKIAFAKE".into(),
                secret_access_key: SECRET.into(),
                session_token: "TOKEN".into(),
                expires_at_secs: NOW_MS / 1000 + u64::from(req.duration_seconds),
            })
        }
    }

    struct NoHook;
    impl HookLambda for NoHook {
        fn invoke(&self, _: &str, _: &[u8], _: Duration) -> Result<Vec<u8>, LambdaError> {
            Err(LambdaError::Failed("unused".into()))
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

    fn config(output: OutputAccess, creds: Credentials, role: Option<&str>) -> VendConfig {
        VendConfig {
            output_access: output,
            credentials: creds,
            base_role_arn: role.map(str::to_owned),
            output_bucket: Some("out-bucket".into()),
            hook: HookRef::Builtin,
            scope_down_config: serde_json::json!({}),
            pass_input: false,
            relax_task_id_scoping: false,
            base_role_max_session_seconds: 3600,
        }
    }

    fn run(
        sts: &FakeSts,
        default_role: Option<&str>,
        t: &VendTask,
        c: &VendConfig,
    ) -> Result<WireSession, CvmFailure> {
        let settings = CvmSettings {
            max_async_event_age_seconds: 60,
            margin_seconds: 60,
            ..Default::default()
        };
        vend_session(
            sts,
            &NoHook,
            &FixedClock,
            &settings,
            &default_role.map(str::to_owned),
            CvmRequest::new(t, c),
        )
    }

    #[test]
    fn scoped_request_returns_credentials_and_uses_default_role() {
        let (sts, t) = (FakeSts::default(), task());
        let c = config(OutputAccess::Scoped, Credentials::None, None);
        let s = run(&sts, Some("arn:aws:iam::1:role/default"), &t, &c).unwrap();
        assert!(s.credentials.is_some() && s.presign.is_none());
        let calls = sts.calls.borrow();
        assert_eq!(calls[0].role_arn, "arn:aws:iam::1:role/default");
        assert_eq!(calls[0].role_session_name, t.metadata.task_id.to_string());
    }

    #[test]
    fn request_role_wins_over_default() {
        let (sts, t) = (FakeSts::default(), task());
        let c = config(
            OutputAccess::Scoped,
            Credentials::None,
            Some("arn:aws:iam::1:role/own"),
        );
        run(&sts, Some("arn:aws:iam::1:role/default"), &t, &c).unwrap();
        assert_eq!(sts.calls.borrow()[0].role_arn, "arn:aws:iam::1:role/own");
    }

    #[test]
    fn presigned_request_returns_signer_material_that_round_trips() {
        let (sts, t) = (FakeSts::default(), task());
        let c = config(
            OutputAccess::Presigned,
            Credentials::None,
            Some("arn:aws:iam::1:role/r"),
        );
        let reply = reply_for(run(&sts, None, &t, &c));
        let bytes = serde_json::to_vec(&reply).unwrap();
        let session = parse_reply(&bytes).unwrap();
        assert!(session.credentials.is_none());
        let signer = session.presign.unwrap();
        assert_eq!(
            signer.scoped_prefix(),
            format!("outputs/shot/{}/", t.metadata.task_id)
        );
        assert_eq!(signer.secret_parts().1, SECRET);
    }

    #[test]
    fn missing_base_role_and_sts_failure_are_refused_without_detail() {
        let t = task();
        let c = config(OutputAccess::Scoped, Credentials::None, Some("  "));
        let sts = FakeSts::default();
        assert!(matches!(
            run(&sts, None, &t, &c),
            Err(CvmFailure::NoBaseRole)
        ));
        assert!(sts.calls.borrow().is_empty());

        let failing = FakeSts {
            fail: true,
            ..Default::default()
        };
        let c = config(
            OutputAccess::Scoped,
            Credentials::None,
            Some("arn:aws:iam::1:role/r"),
        );
        let reply = reply_for(run(&failing, None, &t, &c));
        assert_eq!(
            serde_json::to_string(&reply).unwrap(),
            r#"{"result":"refused"}"#
        );
    }

    #[test]
    fn undecodable_input_is_refused() {
        let t = task();
        let mut c = config(
            OutputAccess::Scoped,
            Credentials::None,
            Some("arn:aws:iam::1:role/r"),
        );
        c.pass_input = true;
        let mut req = CvmRequest::new(&t, &c);
        req.input_b64 = Some("!!not base64!!".into());
        let sts = FakeSts::default();
        let r = vend_session(
            &sts,
            &NoHook,
            &FixedClock,
            &CvmSettings::default(),
            &None,
            req,
        );
        assert!(matches!(r, Err(CvmFailure::Internal)));
    }

    #[test]
    fn request_event_shape_is_the_client_contract() {
        let t = task();
        let c = config(OutputAccess::Scoped, Credentials::None, None);
        let v = serde_json::to_value(CvmRequest::new(&t, &c)).unwrap();
        assert!(v.get("task").is_some() && v.get("config").is_some());
        let _: WireVendConfig = serde_json::from_value(v["config"].clone()).unwrap();
        assert!(serde_json::from_value::<CvmRequest>(v).is_ok());
    }
}
