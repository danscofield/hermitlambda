//! Byte relay with idle, duration, and byte limits (R-PRX-08).
//!
//! Bytes are copied unchanged and never inspected or logged. Only counts are kept.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::limits::Limits;

/// Why a tunnel closed.
pub const CLOSED: &str = "closed";
pub const IDLE_TIMEOUT: &str = "idle-timeout";
pub const DURATION_LIMIT: &str = "duration-limit";
pub const BYTES_LIMIT: &str = "bytes-limit";
pub const IO_ERROR: &str = "io-error";

/// Outcome of a finished tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub reason: &'static str,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

struct Shared {
    start: Instant,
    last_activity_ms: AtomicU64,
    total: AtomicU64,
    up: AtomicU64,
    down: AtomicU64,
    reason: Mutex<Option<&'static str>>,
}

impl Shared {
    fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }
    fn set_reason(&self, r: &'static str) {
        if let Ok(mut g) = self.reason.lock() {
            g.get_or_insert(r);
        }
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Copies `client` and `upstream` into each other until EOF or a limit is hit.
/// `already_sent_up` counts bytes already written upstream (the replayed ClientHello) against the
/// byte limit.
pub fn relay(
    client: TcpStream,
    upstream: TcpStream,
    limits: &Limits,
    already_sent_up: u64,
) -> Report {
    let shared = Shared {
        start: Instant::now(),
        last_activity_ms: AtomicU64::new(0),
        total: AtomicU64::new(already_sent_up),
        up: AtomicU64::new(already_sent_up),
        down: AtomicU64::new(0),
        reason: Mutex::new(None),
    };
    let (Ok(c_read), Ok(u_write), Ok(u_read), Ok(c_write)) = (
        client.try_clone(),
        upstream.try_clone(),
        upstream.try_clone(),
        client.try_clone(),
    ) else {
        return Report {
            reason: IO_ERROR,
            bytes_up: already_sent_up,
            bytes_down: 0,
        };
    };
    let both = (&client, &upstream);
    std::thread::scope(|s| {
        s.spawn(|| pump(c_read, u_write, true, &shared, limits, both));
        pump(u_read, c_write, false, &shared, limits, both);
    });
    let reason = shared.reason.lock().ok().and_then(|g| *g).unwrap_or(CLOSED);
    Report {
        reason,
        bytes_up: shared.up.load(Ordering::SeqCst),
        bytes_down: shared.down.load(Ordering::SeqCst),
    }
}

fn pump(
    mut from: TcpStream,
    mut to: TcpStream,
    is_up: bool,
    shared: &Shared,
    limits: &Limits,
    both: (&TcpStream, &TcpStream),
) {
    let mut buf = [0u8; 16 * 1024];
    let close_both = || {
        let _ = both.0.shutdown(Shutdown::Both);
        let _ = both.1.shutdown(Shutdown::Both);
    };
    loop {
        let now = shared.elapsed();
        if now >= limits.max_duration {
            shared.set_reason(DURATION_LIMIT);
            return close_both();
        }
        let idle_for = now.saturating_sub(Duration::from_millis(
            shared.last_activity_ms.load(Ordering::SeqCst),
        ));
        if idle_for >= limits.idle_timeout {
            shared.set_reason(IDLE_TIMEOUT);
            return close_both();
        }
        let wait = (limits.max_duration - now).min(limits.idle_timeout - idle_for);
        let _ = from.set_read_timeout(Some(wait.max(Duration::from_millis(1))));
        let n = match from.read(&mut buf) {
            Ok(0) => {
                let _ = to.shutdown(Shutdown::Write);
                return;
            }
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                // A shutdown by the other direction after a limit also lands here; keep its reason.
                shared.set_reason(IO_ERROR);
                return close_both();
            }
        };
        shared
            .last_activity_ms
            .store(millis(shared.elapsed()), Ordering::SeqCst);
        let prev = shared.total.fetch_add(n as u64, Ordering::SeqCst);
        let allowed = limits.max_bytes.saturating_sub(prev).min(n as u64);
        let allowed_len = usize::try_from(allowed).unwrap_or(n);
        if allowed_len > 0 {
            if to.write_all(&buf[..allowed_len]).is_err() {
                shared.set_reason(IO_ERROR);
                return close_both();
            }
            let ctr = if is_up { &shared.up } else { &shared.down };
            ctr.fetch_add(allowed, Ordering::SeqCst);
        }
        if allowed_len < n {
            shared.set_reason(BYTES_LIMIT);
            return close_both();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    /// Returns (client_side_test_end, proxy_client_end).
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (b, _) = l.accept().unwrap();
        (a, b)
    }

    fn limits() -> Limits {
        Limits {
            idle_timeout: Duration::from_secs(30),
            max_duration: Duration::from_secs(30),
            max_bytes: 1 << 20,
            ..Limits::default()
        }
    }

    /// Runs a relay between two socket pairs. Returns the outer ends and the report handle.
    fn run(l: Limits) -> (TcpStream, TcpStream, std::thread::JoinHandle<Report>) {
        let (client_out, client_in) = pair();
        let (up_in, up_out) = pair();
        let h = std::thread::spawn(move || relay(client_in, up_in, &l, 0));
        (client_out, up_out, h)
    }

    #[test]
    fn copies_both_ways_and_counts_bytes() {
        let (mut c, mut u, h) = run(limits());
        c.write_all(b"hello").unwrap();
        let mut b = [0u8; 5];
        u.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"hello");
        u.write_all(b"abc").unwrap();
        let mut b = [0u8; 3];
        c.read_exact(&mut b).unwrap();
        drop(c);
        drop(u);
        let r = h.join().unwrap();
        assert_eq!((r.bytes_up, r.bytes_down), (5, 3));
        assert_eq!(r.reason, CLOSED);
    }

    #[test]
    fn idle_limit_closes_alone() {
        let (_c, _u, h) = run(Limits {
            idle_timeout: Duration::from_millis(150),
            ..limits()
        });
        assert_eq!(h.join().unwrap().reason, IDLE_TIMEOUT);
    }

    #[test]
    fn duration_limit_closes_even_when_active() {
        let (mut c, mut u, h) = run(Limits {
            max_duration: Duration::from_millis(300),
            ..limits()
        });
        let t = std::thread::spawn(move || {
            let mut b = [0u8; 16];
            while u.read(&mut b).is_ok_and(|n| n > 0) {}
        });
        while c.write_all(b"x").is_ok() {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(h.join().unwrap().reason, DURATION_LIMIT);
        let _ = t.join();
    }

    #[test]
    fn byte_limit_truncates_and_closes() {
        let (mut c, mut u, h) = run(Limits {
            max_bytes: 10,
            ..limits()
        });
        c.write_all(&[7u8; 25]).unwrap();
        let mut got = Vec::new();
        u.read_to_end(&mut got).unwrap();
        assert_eq!(got.len(), 10);
        let r = h.join().unwrap();
        assert_eq!((r.reason, r.bytes_up), (BYTES_LIMIT, 10));
    }
}
