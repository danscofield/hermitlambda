//! Structured decision log (R-PRX-09).
//!
//! One JSON line per allow, deny, and close decision. Entries carry only metadata (host, SNI,
//! addresses, reason, byte counts). There is deliberately no field that could hold tunnelled bytes.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::Mutex;

/// The kind of decision being logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    Allow,
    Deny,
    Close,
}

impl Event {
    fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Close => "close",
        }
    }
}

/// One decision record. Strings are caller-supplied metadata and are escaped on output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub event: Event,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub sni: Option<String>,
    /// Resolved upstream address.
    pub addr: Option<String>,
    /// Client peer address.
    pub peer: Option<String>,
    pub reason: String,
    /// Bytes client to upstream.
    pub bytes_up: u64,
    /// Bytes upstream to client.
    pub bytes_down: u64,
}

impl Entry {
    #[must_use]
    pub fn new(event: Event, reason: impl Into<String>) -> Self {
        Self {
            event,
            host: None,
            port: None,
            sni: None,
            addr: None,
            peer: None,
            reason: reason.into(),
            bytes_up: 0,
            bytes_down: 0,
        }
    }

    /// Renders the entry as one JSON object without a trailing newline.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut s = String::from("{");
        let _ = write!(s, "\"event\":\"{}\"", self.event.as_str());
        for (k, v) in [
            ("host", &self.host),
            ("sni", &self.sni),
            ("addr", &self.addr),
            ("peer", &self.peer),
        ] {
            let _ = write!(s, ",\"{k}\":");
            match v {
                Some(v) => push_str(&mut s, v),
                None => s.push_str("null"),
            }
        }
        match self.port {
            Some(p) => {
                let _ = write!(s, ",\"port\":{p}");
            }
            None => s.push_str(",\"port\":null"),
        }
        s.push_str(",\"reason\":");
        push_str(&mut s, &self.reason);
        let _ = write!(
            s,
            ",\"bytes_up\":{},\"bytes_down\":{}}}",
            self.bytes_up, self.bytes_down
        );
        s
    }
}

fn push_str(out: &mut String, v: &str) {
    out.push('"');
    for c in v.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Destination for decision entries.
pub trait Logger: Send + Sync {
    fn log(&self, entry: &Entry);
}

/// Writes one JSON line per entry to standard output.
pub struct StdoutLogger;

impl Logger for StdoutLogger {
    fn log(&self, entry: &Entry) {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", entry.to_json());
    }
}

/// Collects entries in memory, for tests.
#[derive(Default)]
pub struct MemoryLogger {
    pub entries: Mutex<Vec<Entry>>,
}

impl Logger for MemoryLogger {
    fn log(&self, entry: &Entry) {
        if let Ok(mut e) = self.entries.lock() {
            e.push(entry.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_one_line_json_with_escaping() {
        let mut e = Entry::new(Event::Deny, "sni-mismatch");
        e.host = Some("example.com".into());
        e.port = Some(443);
        e.sni = Some("a\"b\n".into());
        e.bytes_up = 7;
        let j = e.to_json();
        assert_eq!(
            j,
            "{\"event\":\"deny\",\"host\":\"example.com\",\"sni\":\"a\\\"b\\n\",\"addr\":null,\"peer\":null,\"port\":443,\"reason\":\"sni-mismatch\",\"bytes_up\":7,\"bytes_down\":0}"
        );
        assert!(!j.contains('\n'));
    }
}
