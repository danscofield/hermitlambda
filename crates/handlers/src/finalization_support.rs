//! Helpers shared by the `status-updater`, `finalizer` and `sweeper` handlers: output limits from
//! the environment, the clock, and the fixed-text handler error.
use std::time::{SystemTime, UNIX_EPOCH};

use hermit_core::Timestamp;
use hermit_finalization::finalizer::CopyLimits;
use hermit_finalization::sweeper::PrefixLimits;

/// Locked results prefix (R-OUT-11), separate from `outputs/`.
pub const RESULTS_ROOT: &str = "results/";

pub const ENV_MAX_OBJECTS: &str = "OUTPUT_MAX_OBJECTS";
pub const ENV_MAX_OBJECT_BYTES: &str = "OUTPUT_MAX_OBJECT_BYTES";
pub const ENV_MAX_TOTAL_BYTES: &str = "OUTPUT_MAX_TOTAL_BYTES";
pub const ENV_SWEEPER_MARGIN_SECONDS: &str = "SWEEPER_MARGIN_SECONDS";

/// Defaults used when the stack sets none of the variables above (R-OUT-02, R-OUT-12).
pub const DEFAULT_MAX_OBJECTS: u64 = 1_000;
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 100 * 1024 * 1024;
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_SWEEPER_MARGIN_SECONDS: u64 = 60;

/// Fixed-text handler error. Messages never carry event, marker or object content (R-SEC-01).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HandlerError {
    #[error("handler is misconfigured")]
    Config,
    #[error("request is invalid")]
    InvalidRequest,
    #[error("registry could not be loaded")]
    Registry,
    #[error("dependency failed")]
    Dependency,
    #[error("internal error")]
    Internal,
}

impl From<HandlerError> for lambda_runtime::Diagnostic {
    fn from(e: HandlerError) -> Self {
        Self {
            error_type: format!("{e:?}"),
            error_message: e.to_string(),
        }
    }
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> Timestamp {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Reads a positive integer variable through `get`. Unset gives `default`; a set but malformed
/// or zero value is an error, so a typo cannot silently loosen a bound.
pub fn positive(
    get: &impl Fn(&str) -> Option<String>,
    var: &str,
    default: u64,
) -> Result<u64, HandlerError> {
    match get(var) {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|n| *n >= 1)
            .ok_or(HandlerError::Config),
    }
}

pub fn copy_limits(get: &impl Fn(&str) -> Option<String>) -> Result<CopyLimits, HandlerError> {
    Ok(CopyLimits {
        max_object_bytes: positive(get, ENV_MAX_OBJECT_BYTES, DEFAULT_MAX_OBJECT_BYTES)?,
        max_objects: usize::try_from(positive(get, ENV_MAX_OBJECTS, DEFAULT_MAX_OBJECTS)?)
            .map_err(|_| HandlerError::Config)?,
        max_total_bytes: positive(get, ENV_MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_BYTES)?,
    })
}

pub fn prefix_limits(get: &impl Fn(&str) -> Option<String>) -> Result<PrefixLimits, HandlerError> {
    Ok(PrefixLimits {
        max_objects: positive(get, ENV_MAX_OBJECTS, DEFAULT_MAX_OBJECTS)?,
        max_total_bytes: positive(get, ENV_MAX_TOTAL_BYTES, DEFAULT_MAX_TOTAL_BYTES)?,
    })
}

/// Writes one top-level JSON line, so CloudWatch metric filters can match `$.event`.
pub fn log_event(value: &serde_json::Value) {
    println!("{value}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    #[test]
    fn defaults_apply_when_unset_and_overrides_are_read() {
        let l = copy_limits(&env(&[])).unwrap();
        assert_eq!(l.max_objects, 1_000);
        let l = copy_limits(&env(&[("OUTPUT_MAX_OBJECTS", "5")])).unwrap();
        assert_eq!(l.max_objects, 5);
        assert_eq!(
            prefix_limits(&env(&[])).unwrap().max_total_bytes,
            DEFAULT_MAX_TOTAL_BYTES
        );
    }

    #[test]
    fn malformed_or_zero_limits_fail_closed() {
        for bad in ["0", "-1", "abc", ""] {
            assert!(copy_limits(&env(&[("OUTPUT_MAX_OBJECT_BYTES", bad)])).is_err());
            assert!(prefix_limits(&env(&[("OUTPUT_MAX_TOTAL_BYTES", bad)])).is_err());
        }
    }
}
