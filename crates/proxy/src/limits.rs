//! Resource limits (R-PRX-08).
//!
//! Every limit is a separate field of [`Limits`] and is enforced on its own: a breach of one limit
//! closes the affected connection with a distinct reason and does not depend on any other limit.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// Configurable resource limits. Zero is never a valid value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Maximum size of the CONNECT header block, in bytes.
    pub max_header_bytes: usize,
    /// Total time allowed to receive the CONNECT header block.
    pub header_timeout: Duration,
    /// Total time, after the `200`, allowed to receive the whole ClientHello.
    pub hello_timeout: Duration,
    /// Time allowed to open the upstream connection.
    pub connect_timeout: Duration,
    /// Time with no bytes in either direction before a tunnel is closed.
    pub idle_timeout: Duration,
    /// Maximum lifetime of a tunnel.
    pub max_duration: Duration,
    /// Maximum bytes per connection, both directions combined.
    pub max_bytes: u64,
    /// Maximum simultaneous connections.
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 8192,
            header_timeout: Duration::from_secs(10),
            hello_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_duration: Duration::from_secs(3600),
            max_bytes: 1 << 30,
            max_connections: 256,
        }
    }
}

impl Limits {
    /// Reads limits through `get`, falling back to the defaults for unset names. A set but
    /// malformed or zero value is an error, so the proxy refuses to start rather than run
    /// without a limit.
    ///
    /// Names: `LIMIT_HEADER_BYTES`, `LIMIT_HEADER_TIMEOUT_MS`, `LIMIT_HELLO_TIMEOUT_MS`,
    /// `LIMIT_CONNECT_TIMEOUT_MS`, `LIMIT_IDLE_TIMEOUT_MS`, `LIMIT_MAX_DURATION_MS`,
    /// `LIMIT_MAX_BYTES`, `LIMIT_MAX_CONNECTIONS`.
    pub fn from_lookup<F: Fn(&str) -> Option<String>>(get: F) -> Result<Self, String> {
        fn num(
            get: &dyn Fn(&str) -> Option<String>,
            name: &str,
            default: u64,
        ) -> Result<u64, String> {
            match get(name) {
                None => Ok(default),
                Some(v) => match v.trim().parse::<u64>() {
                    Ok(n) if n >= 1 => Ok(n),
                    _ => Err(format!("{name} must be a positive integer")),
                },
            }
        }
        let d = Self::default();
        let get: &dyn Fn(&str) -> Option<String> = &get;
        let usize_of = |name: &str, default: usize| -> Result<usize, String> {
            usize::try_from(num(get, name, default as u64)?)
                .map_err(|_| format!("{name} is too large"))
        };
        let ms = |name: &str, default: Duration| -> Result<Duration, String> {
            let default_ms = u64::try_from(default.as_millis()).unwrap_or(u64::MAX);
            Ok(Duration::from_millis(num(get, name, default_ms)?))
        };
        Ok(Self {
            max_header_bytes: usize_of("LIMIT_HEADER_BYTES", d.max_header_bytes)?,
            header_timeout: ms("LIMIT_HEADER_TIMEOUT_MS", d.header_timeout)?,
            hello_timeout: ms("LIMIT_HELLO_TIMEOUT_MS", d.hello_timeout)?,
            connect_timeout: ms("LIMIT_CONNECT_TIMEOUT_MS", d.connect_timeout)?,
            idle_timeout: ms("LIMIT_IDLE_TIMEOUT_MS", d.idle_timeout)?,
            max_duration: ms("LIMIT_MAX_DURATION_MS", d.max_duration)?,
            max_bytes: num(get, "LIMIT_MAX_BYTES", d.max_bytes)?,
            max_connections: usize_of("LIMIT_MAX_CONNECTIONS", d.max_connections)?,
        })
    }
}

/// Counts live connections against `max_connections`.
#[derive(Debug, Clone)]
pub struct ConnLimiter {
    live: Arc<AtomicUsize>,
    max: usize,
}

/// Holds one connection slot until dropped.
#[derive(Debug)]
pub struct Permit {
    live: Arc<AtomicUsize>,
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

impl ConnLimiter {
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            live: Arc::new(AtomicUsize::new(0)),
            max,
        }
    }

    /// Takes a slot, or returns `None` when `max` connections are already live.
    #[must_use]
    pub fn try_acquire(&self) -> Option<Permit> {
        let mut cur = self.live.load(Ordering::SeqCst);
        loop {
            if cur >= self.max {
                return None;
            }
            match self
                .live
                .compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => {
                    return Some(Permit {
                        live: Arc::clone(&self.live),
                    })
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[must_use]
    pub fn live(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_when_unset() {
        assert_eq!(Limits::from_lookup(|_| None).unwrap(), Limits::default());
    }

    #[test]
    fn each_limit_is_independently_configurable() {
        let l = Limits::from_lookup(|n| (n == "LIMIT_IDLE_TIMEOUT_MS").then(|| "250".to_owned()))
            .unwrap();
        assert_eq!(l.idle_timeout, Duration::from_millis(250));
        assert_eq!(
            Limits {
                idle_timeout: l.idle_timeout,
                ..Limits::default()
            },
            l
        );
    }

    #[test]
    fn malformed_or_zero_values_are_refused() {
        for v in ["0", "-1", "abc", ""] {
            assert!(
                Limits::from_lookup(|n| (n == "LIMIT_MAX_BYTES").then(|| v.to_owned())).is_err()
            );
        }
    }

    #[test]
    fn limiter_caps_and_releases() {
        let l = ConnLimiter::new(2);
        let a = l.try_acquire().unwrap();
        let _b = l.try_acquire().unwrap();
        assert!(l.try_acquire().is_none());
        drop(a);
        assert_eq!(l.live(), 1);
        assert!(l.try_acquire().is_some());
    }
}
