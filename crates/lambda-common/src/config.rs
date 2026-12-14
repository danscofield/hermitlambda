//! Configuration from the environment variables the control plane stack sets
//! (`infra/lib/control-plane-stack.ts`, `mkFn`):
//!
//! | Variable              | Set on                                  |
//! |-----------------------|-----------------------------------------|
//! | `TASK_TABLE`          | every function                          |
//! | `OUTPUT_BUCKET`       | every function                          |
//! | `REGISTRY_PARAMETER`  | every function                          |
//! | `RETENTION_SECONDS`   | every function                          |
//! | `HOOK_FUNCTION`       | cvm                                     |
//! | `CVM_FUNCTION`        | dispatcher, streamer                    |
//! | `FINALIZER_FUNCTION`  | streamer, status-updater, sweeper       |
//! | `DISPATCHER_FUNCTION` | api                                     |
//! | `STREAMER_FUNCTION`   | api                                     |
//!
//! Loading is fail-closed: a missing or malformed required variable is an error, and error
//! messages name only the variable, never its value.

use std::time::Duration;

pub const ENV_TASK_TABLE: &str = "TASK_TABLE";
pub const ENV_OUTPUT_BUCKET: &str = "OUTPUT_BUCKET";
pub const ENV_REGISTRY_PARAMETER: &str = "REGISTRY_PARAMETER";
pub const ENV_RETENTION_SECONDS: &str = "RETENTION_SECONDS";
pub const ENV_HOOK_FUNCTION: &str = "HOOK_FUNCTION";
pub const ENV_CVM_FUNCTION: &str = "CVM_FUNCTION";
pub const ENV_FINALIZER_FUNCTION: &str = "FINALIZER_FUNCTION";
pub const ENV_DISPATCHER_FUNCTION: &str = "DISPATCHER_FUNCTION";
pub const ENV_STREAMER_FUNCTION: &str = "STREAMER_FUNCTION";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("required environment variable {0} is not set")]
    Missing(&'static str),
    #[error("environment variable {0} is invalid")]
    Invalid(&'static str),
}

/// Settings every control-plane function receives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonConfig {
    pub task_table: String,
    pub output_bucket: String,
    pub registry_parameter: String,
    pub retention: Duration,
    /// Lambda function names of peer components; present only where the stack sets them.
    pub hook_function: Option<String>,
    pub cvm_function: Option<String>,
    pub finalizer_function: Option<String>,
    pub dispatcher_function: Option<String>,
    pub streamer_function: Option<String>,
}

impl CommonConfig {
    /// Loads from the process environment.
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::load(|k| std::env::var(k).ok())
    }

    /// Loads through `get`, so tests do not touch the process environment.
    pub fn load(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let required = |k: &'static str| match get(k) {
            Some(v) if !v.trim().is_empty() => Ok(v),
            _ => Err(ConfigError::Missing(k)),
        };
        let optional = |k: &'static str| get(k).filter(|v| !v.trim().is_empty());
        let retention = required(ENV_RETENTION_SECONDS)?
            .trim()
            .parse::<u64>()
            .ok()
            .filter(|s| *s >= 1)
            .ok_or(ConfigError::Invalid(ENV_RETENTION_SECONDS))?;
        Ok(CommonConfig {
            task_table: required(ENV_TASK_TABLE)?,
            output_bucket: required(ENV_OUTPUT_BUCKET)?,
            registry_parameter: required(ENV_REGISTRY_PARAMETER)?,
            retention: Duration::from_secs(retention),
            hook_function: optional(ENV_HOOK_FUNCTION),
            cvm_function: optional(ENV_CVM_FUNCTION),
            finalizer_function: optional(ENV_FINALIZER_FUNCTION),
            dispatcher_function: optional(ENV_DISPATCHER_FUNCTION),
            streamer_function: optional(ENV_STREAMER_FUNCTION),
        })
    }
}

/// Returns a peer function name or the error naming the missing variable.
pub fn need(value: &Option<String>, var: &'static str) -> Result<String, ConfigError> {
    value.clone().ok_or(ConfigError::Missing(var))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        move |k| m.get(k).cloned()
    }

    const BASE: [(&str, &str); 4] = [
        ("TASK_TABLE", "tasks"),
        ("OUTPUT_BUCKET", "bucket"),
        ("REGISTRY_PARAMETER", "/hermit/registry"),
        ("RETENTION_SECONDS", "86400"),
    ];

    #[test]
    fn loads_required_and_optional_variables() {
        let mut v = BASE.to_vec();
        v.push(("CVM_FUNCTION", "cvm-fn"));
        let c = CommonConfig::load(env(&v)).unwrap();
        assert_eq!(c.task_table, "tasks");
        assert_eq!(c.retention, Duration::from_secs(86400));
        assert_eq!(c.cvm_function.as_deref(), Some("cvm-fn"));
        assert_eq!(c.hook_function, None);
        assert_eq!(
            need(&c.hook_function, ENV_HOOK_FUNCTION),
            Err(ConfigError::Missing("HOOK_FUNCTION"))
        );
    }

    #[test]
    fn missing_or_bad_values_fail_closed_without_echoing_values() {
        for skip in 0..BASE.len() {
            let v: Vec<_> = BASE
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != skip)
                .map(|(_, p)| *p)
                .collect();
            assert!(matches!(
                CommonConfig::load(env(&v)),
                Err(ConfigError::Missing(_))
            ));
        }
        for bad in ["0", "-5", "abc", ""] {
            let mut v = BASE.to_vec();
            v[3] = ("RETENTION_SECONDS", bad);
            assert!(CommonConfig::load(env(&v)).is_err());
        }
        let mut v = BASE.to_vec();
        v[3] = ("RETENTION_SECONDS", "secret-value");
        let msg = CommonConfig::load(env(&v)).unwrap_err().to_string();
        assert!(!msg.contains("secret-value"));
    }
}
