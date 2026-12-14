//! Per-caller submission rate limits and quotas (R-API-08).
//!
//! Callers are keyed by the derived owner [`Principal`]. A throttled submission yields a
//! [`Throttled`] value that maps to a response (HTTP 429, code `Throttled`) distinguishable
//! from every other failure. Time is injected as milliseconds so behavior is deterministic.
//! The check must run before any vend/invoke, and a rejected submission consumes nothing.

use crate::auth::Principal;
use std::collections::HashMap;
use std::fmt;

/// HTTP status for a throttled submission.
pub const THROTTLE_STATUS: u16 = 429;
/// Stable error code carried in the response body for throttling.
pub const THROTTLE_CODE: &str = "Throttled";

/// Which limit rejected the submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThrottleKind {
    /// Short-term rate limit (token bucket) exhausted.
    RateLimit,
    /// Per-window quota exhausted.
    Quota,
}

/// A throttled submission. Not an `AuthError` or validation error, so callers can back off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Throttled {
    pub kind: ThrottleKind,
    /// Milliseconds until a retry can succeed (rounded up, at least 1).
    pub retry_after_ms: u64,
}

impl Throttled {
    pub fn status(&self) -> u16 {
        THROTTLE_STATUS
    }

    pub fn code(&self) -> &'static str {
        THROTTLE_CODE
    }

    /// `Retry-After` header value in whole seconds (rounded up, at least 1).
    pub fn retry_after_secs(&self) -> u64 {
        self.retry_after_ms.div_ceil(1000).max(1)
    }
}

impl fmt::Display for Throttled {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ThrottleKind::RateLimit => "rate limit exceeded",
            ThrottleKind::Quota => "quota exceeded",
        };
        write!(f, "throttled: {what}")
    }
}

impl std::error::Error for Throttled {}

/// Limits applied to each caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum burst of submissions (bucket capacity).
    pub burst: u32,
    /// Sustained submissions per second (bucket refill rate).
    pub per_second: u32,
    /// Maximum submissions per quota window.
    pub quota: u32,
    /// Quota window length in milliseconds.
    pub quota_window_ms: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            burst: 10,
            per_second: 5,
            quota: 10_000,
            quota_window_ms: 24 * 60 * 60 * 1000,
        }
    }
}

/// Token cost in milli-tokens: one submission costs 1000.
const COST: u64 = 1000;

#[derive(Debug, Clone)]
struct CallerState {
    /// Milli-tokens currently available.
    tokens: u64,
    last_refill_ms: u64,
    window_start_ms: u64,
    used_in_window: u32,
}

/// Tracks per-caller state. Callers do not share counters.
#[derive(Debug, Default)]
pub struct Throttle {
    limits: Limits,
    callers: HashMap<Principal, CallerState>,
}

impl Throttle {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            callers: HashMap::new(),
        }
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Admit or throttle one submission by `caller` at `now_ms`. On `Err` no capacity is
    /// consumed. Quota is checked first so its longer retry hint is not masked by the bucket.
    pub fn check(&mut self, caller: &Principal, now_ms: u64) -> Result<(), Throttled> {
        let lim = self.limits;
        let cap = u64::from(lim.burst) * COST;
        let st = self.callers.entry(caller.clone()).or_insert(CallerState {
            tokens: cap,
            last_refill_ms: now_ms,
            window_start_ms: now_ms,
            used_in_window: 0,
        });

        // Clock moving backwards is treated as no elapsed time.
        let now_ms = now_ms.max(st.last_refill_ms).max(st.window_start_ms);

        if now_ms - st.window_start_ms >= lim.quota_window_ms {
            st.window_start_ms = now_ms;
            st.used_in_window = 0;
        }

        // Refill: per_second tokens/sec == per_second milli-tokens per ms.
        let elapsed = now_ms - st.last_refill_ms;
        st.tokens = st
            .tokens
            .saturating_add(elapsed.saturating_mul(u64::from(lim.per_second)))
            .min(cap);
        st.last_refill_ms = now_ms;

        if st.used_in_window >= lim.quota {
            let end = st.window_start_ms.saturating_add(lim.quota_window_ms);
            return Err(Throttled {
                kind: ThrottleKind::Quota,
                retry_after_ms: end.saturating_sub(now_ms).max(1),
            });
        }

        if st.tokens < COST {
            let retry_after_ms = if lim.per_second == 0 || cap < COST {
                // Bucket can never refill to a full token; retry when the quota window rolls.
                (st.window_start_ms.saturating_add(lim.quota_window_ms))
                    .saturating_sub(now_ms)
                    .max(1)
            } else {
                (COST - st.tokens)
                    .div_ceil(u64::from(lim.per_second))
                    .max(1)
            };
            return Err(Throttled {
                kind: ThrottleKind::RateLimit,
                retry_after_ms,
            });
        }

        st.tokens -= COST;
        st.used_in_window += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::derive_owner;
    use proptest::prelude::*;

    fn who(n: u32) -> Principal {
        derive_owner(&format!("arn:aws:iam::123456789012:user/u{n}")).unwrap()
    }

    fn lim(burst: u32, per_second: u32, quota: u32) -> Limits {
        Limits {
            burst,
            per_second,
            quota,
            quota_window_ms: 60_000,
        }
    }

    #[test]
    fn burst_then_rate_limited_with_retry_hint() {
        let mut t = Throttle::new(lim(2, 1, 100));
        let c = who(1);
        assert!(t.check(&c, 0).is_ok());
        assert!(t.check(&c, 0).is_ok());
        let e = t.check(&c, 0).unwrap_err();
        assert_eq!(e.kind, ThrottleKind::RateLimit);
        assert_eq!(e.retry_after_ms, 1000);
        assert_eq!(e.status(), 429);
        assert_eq!(e.code(), "Throttled");
        assert_eq!(e.retry_after_secs(), 1);
        assert!(t.check(&c, 999).is_err());
        assert!(t.check(&c, 1000).is_ok());
    }

    #[test]
    fn quota_distinct_from_rate_limit_and_resets() {
        let mut t = Throttle::new(lim(100, 100, 3));
        let c = who(1);
        for _ in 0..3 {
            assert!(t.check(&c, 0).is_ok());
        }
        let e = t.check(&c, 10).unwrap_err();
        assert_eq!(e.kind, ThrottleKind::Quota);
        assert_eq!(e.retry_after_ms, 59_990);
        assert!(t.check(&c, 60_000).is_ok());
    }

    #[test]
    fn callers_are_independent() {
        let mut t = Throttle::new(lim(1, 1, 1));
        assert!(t.check(&who(1), 0).is_ok());
        assert!(t.check(&who(1), 0).is_err());
        assert!(t.check(&who(2), 0).is_ok());
    }

    #[test]
    fn zero_quota_rejects_everything() {
        let mut t = Throttle::new(lim(5, 5, 0));
        assert_eq!(t.check(&who(1), 0).unwrap_err().kind, ThrottleKind::Quota);
    }

    #[test]
    fn backwards_clock_does_not_panic_or_grant() {
        let mut t = Throttle::new(lim(1, 1, 10));
        let c = who(1);
        assert!(t.check(&c, 5000).is_ok());
        assert!(t.check(&c, 1000).is_err());
    }

    proptest! {
        /// Admitted submissions never exceed burst + refill, nor the quota, per caller.
        /// **Validates: Requirements R-API-08**
        #[test]
        fn admitted_never_exceeds_limits(
            burst in 1u32..20,
            rate in 0u32..20,
            quota in 0u32..50,
            steps in proptest::collection::vec(0u64..2000, 1..100),
        ) {
            let mut t = Throttle::new(Limits { burst, per_second: rate, quota, quota_window_ms: u64::MAX / 2 });
            let c = who(1);
            let (mut now, mut ok) = (0u64, 0u64);
            for s in steps {
                now += s;
                match t.check(&c, now) {
                    Ok(()) => ok += 1,
                    Err(e) => prop_assert!(e.retry_after_ms >= 1),
                }
            }
            prop_assert!(ok <= u64::from(quota));
            prop_assert!(ok <= u64::from(burst) + now * u64::from(rate) / 1000);
        }
    }
}
