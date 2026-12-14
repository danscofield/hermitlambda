//! Session duration calculation (R-CVM-05).
//!
//! Vended credentials and presigner sessions must last at least 900 s, at least
//! `timeout + max async event age + margin`, and at most the base role's maximum
//! session duration. If no duration satisfies all bounds the task fails before invocation.

/// Minimum STS session duration in seconds.
pub const MIN_SESSION_SECONDS: u64 = 900;

/// Inputs to the session duration calculation, all in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBounds {
    pub timeout_seconds: u64,
    pub max_async_event_age_seconds: u64,
    pub margin_seconds: u64,
    pub base_role_max_session_seconds: u64,
}

/// No duration satisfies every bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionDurationError {
    /// The required lifetime exceeds the base role's maximum session duration
    /// (or the sum overflowed).
    RequiredExceedsRoleMaximum {
        required_seconds: Option<u64>,
        role_max_seconds: u64,
    },
    /// The base role's maximum is below the 900 s STS floor.
    RoleMaximumBelowFloor { role_max_seconds: u64 },
}

impl std::fmt::Display for SessionDurationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RequiredExceedsRoleMaximum {
                required_seconds: Some(r),
                role_max_seconds,
            } => write!(
                f,
                "required session lifetime {r}s exceeds base role maximum {role_max_seconds}s"
            ),
            Self::RequiredExceedsRoleMaximum {
                required_seconds: None,
                role_max_seconds,
            } => write!(
                f,
                "required session lifetime overflows; base role maximum is {role_max_seconds}s"
            ),
            Self::RoleMaximumBelowFloor { role_max_seconds } => write!(
                f,
                "base role maximum {role_max_seconds}s is below the {MIN_SESSION_SECONDS}s minimum"
            ),
        }
    }
}

impl std::error::Error for SessionDurationError {}

/// Returns the smallest duration satisfying all bounds, or an error if none exists.
pub fn compute_session_duration(b: SessionBounds) -> Result<u64, SessionDurationError> {
    if b.base_role_max_session_seconds < MIN_SESSION_SECONDS {
        return Err(SessionDurationError::RoleMaximumBelowFloor {
            role_max_seconds: b.base_role_max_session_seconds,
        });
    }
    let required = b
        .timeout_seconds
        .checked_add(b.max_async_event_age_seconds)
        .and_then(|v| v.checked_add(b.margin_seconds));
    match required {
        Some(r) if r <= b.base_role_max_session_seconds => Ok(r.max(MIN_SESSION_SECONDS)),
        _ => Err(SessionDurationError::RequiredExceedsRoleMaximum {
            required_seconds: required,
            role_max_seconds: b.base_role_max_session_seconds,
        }),
    }
}

/// Presigner sessions are bound identically to vended credentials (R-CVM-05).
pub fn compute_presigner_session_duration(b: SessionBounds) -> Result<u64, SessionDurationError> {
    compute_session_duration(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b(t: u64, a: u64, m: u64, max: u64) -> SessionBounds {
        SessionBounds {
            timeout_seconds: t,
            max_async_event_age_seconds: a,
            margin_seconds: m,
            base_role_max_session_seconds: max,
        }
    }

    #[test]
    fn floor_applies_when_required_is_small() {
        assert_eq!(compute_session_duration(b(60, 60, 60, 3600)), Ok(900));
    }

    #[test]
    fn required_used_when_above_floor() {
        assert_eq!(compute_session_duration(b(900, 300, 60, 43200)), Ok(1260));
    }

    #[test]
    fn exact_ceiling_is_accepted() {
        assert_eq!(compute_session_duration(b(3000, 500, 100, 3600)), Ok(3600));
    }

    #[test]
    fn required_over_ceiling_fails() {
        assert!(compute_session_duration(b(3600, 1, 0, 3600)).is_err());
        assert!(compute_presigner_session_duration(b(3600, 1, 0, 3600)).is_err());
    }

    #[test]
    fn ceiling_below_floor_fails() {
        assert_eq!(
            compute_session_duration(b(1, 1, 1, 899)),
            Err(SessionDurationError::RoleMaximumBelowFloor {
                role_max_seconds: 899
            })
        );
    }

    #[test]
    fn overflow_fails() {
        assert!(compute_session_duration(b(u64::MAX, 1, 0, 3600)).is_err());
    }
}
