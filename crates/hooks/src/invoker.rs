//! Hook invoker. Hooks are always separate Lambda functions (Decision D-8); the Lambda call is
//! behind [`HookLambda`] so it can be faked.

use crate::{parse_response, HookRequest, HookResponse};
use std::time::{Duration, Instant};

/// Default hook execution bound (R-HOOK-09).
pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LambdaError {
    #[error("hook invocation timed out")]
    Timeout,
    #[error("hook invocation failed: {0}")]
    Failed(String),
}

/// Synchronous Lambda invoke of a hook function. Implementations MUST give up after `timeout`.
pub trait HookLambda {
    /// Invokes `function` with `payload` and returns the raw response bytes.
    fn invoke(
        &self,
        function: &str,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, LambdaError>;
}

#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error("could not serialize hook request")]
    Serialize,
    #[error(transparent)]
    Lambda(#[from] LambdaError),
    #[error("invalid hook response: {0}")]
    InvalidResponse(#[from] hermit_core::parse::ParseError),
}

/// Calls the hook and parses its response. Any error means the CVM must fail closed
/// (R-CVM-07); there is no retry. A call that returns after the bound is a timeout even if the
/// implementation did not enforce it.
pub fn invoke_hook(
    lambda: &dyn HookLambda,
    function: &str,
    request: &HookRequest,
    timeout: Option<Duration>,
) -> Result<HookResponse, HookError> {
    let timeout = timeout.unwrap_or(DEFAULT_HOOK_TIMEOUT);
    let payload = serde_json::to_vec(request).map_err(|_| HookError::Serialize)?;
    let start = Instant::now();
    let bytes = lambda.invoke(function, &payload, timeout)?;
    if start.elapsed() > timeout {
        return Err(LambdaError::Timeout.into());
    }
    Ok(parse_response(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::request::build_request;
    use crate::HookTaskMetadata;
    use hermit_core::{Delivery, TaskId, TaskTypeId};
    use serde_json::json;
    use std::cell::RefCell;

    struct Fake {
        reply: Result<Vec<u8>, LambdaError>,
        seen: RefCell<Option<(Vec<u8>, Duration)>>,
    }

    impl HookLambda for Fake {
        fn invoke(&self, _f: &str, p: &[u8], t: Duration) -> Result<Vec<u8>, LambdaError> {
            *self.seen.borrow_mut() = Some((p.to_vec(), t));
            self.reply.clone()
        }
    }

    fn req() -> HookRequest {
        build_request(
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
        )
    }

    #[test]
    fn success_uses_default_bound_and_sends_request() {
        let f = Fake {
            reply: Ok(br#"{"api_version":1,"session_policy":{}}"#.to_vec()),
            seen: RefCell::default(),
        };
        let r = req();
        assert!(invoke_hook(&f, "fn", &r, None).is_ok());
        let (payload, t) = f.seen.borrow().clone().unwrap();
        assert_eq!(t, Duration::from_secs(2));
        assert_eq!(serde_json::from_slice::<HookRequest>(&payload).unwrap(), r);
    }

    #[test]
    fn errors_are_surfaced() {
        let r = req();
        let f = Fake {
            reply: Err(LambdaError::Timeout),
            seen: RefCell::default(),
        };
        assert!(matches!(
            invoke_hook(&f, "fn", &r, None),
            Err(HookError::Lambda(LambdaError::Timeout))
        ));
        let f = Fake {
            reply: Ok(b"not json".to_vec()),
            seen: RefCell::default(),
        };
        assert!(matches!(
            invoke_hook(&f, "fn", &r, None),
            Err(HookError::InvalidResponse(_))
        ));
        let f = Fake {
            reply: Ok(br#"{"api_version":2,"session_policy":{}}"#.to_vec()),
            seen: RefCell::default(),
        };
        assert!(invoke_hook(&f, "fn", &r, None).is_err());
    }

    #[test]
    fn slow_call_is_timeout() {
        struct Slow;
        impl HookLambda for Slow {
            fn invoke(&self, _: &str, _: &[u8], _: Duration) -> Result<Vec<u8>, LambdaError> {
                std::thread::sleep(Duration::from_millis(30));
                Ok(br#"{"api_version":1,"session_policy":{}}"#.to_vec())
            }
        }
        let e = invoke_hook(&Slow, "fn", &req(), Some(Duration::from_millis(5))).unwrap_err();
        assert!(matches!(e, HookError::Lambda(LambdaError::Timeout)));
    }
}
