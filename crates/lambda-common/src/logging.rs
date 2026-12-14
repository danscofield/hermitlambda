//! Structured JSON logging that never emits credentials or presigned URLs (R-SEC-01).
//!
//! Defence in depth: the types that carry secrets already redact their `Debug` output and the
//! handlers log only fixed codes. As a last line, every log line passes through [`scrub`] before
//! it is written, which replaces presigned URLs and AWS access key IDs.

use std::io::{self, Write};
use tracing_subscriber::fmt::MakeWriter;

const URL_MARKERS: [&str; 5] = [
    "x-amz-",
    "signature=",
    "awsaccesskeyid=",
    "sessiontoken",
    "security-token",
];

fn is_url_end(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\' | ')' | '}' | ']')
}

/// Replaces presigned URLs (any URL carrying signing parameters) and AWS access key IDs
/// (`AKIA…`, `ASIA…`) in `input`.
pub fn scrub(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = find_url_start(rest) {
        out.push_str(&scrub_keys(&rest[..pos]));
        let tail = &rest[pos..];
        let end = tail.find(is_url_end).unwrap_or(tail.len());
        let url = &tail[..end];
        let lower = url.to_ascii_lowercase();
        if URL_MARKERS.iter().any(|m| lower.contains(m)) {
            out.push_str("<redacted-url>");
        } else {
            out.push_str(url);
        }
        rest = &tail[end..];
    }
    out.push_str(&scrub_keys(rest));
    out
}

fn find_url_start(s: &str) -> Option<usize> {
    match (s.find("https://"), s.find("http://")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn scrub_keys(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut last = 0;
    while i + 20 <= bytes.len() {
        let w = &bytes[i..i + 20];
        let prefix_ok = w.starts_with(b"AKIA") || w.starts_with(b"ASIA");
        let body_ok = w[4..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        let bounded_before = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        let bounded_after = i + 20 == bytes.len() || !bytes[i + 20].is_ascii_alphanumeric();
        if prefix_ok && body_ok && bounded_before && bounded_after {
            out.push_str(&s[last..i]);
            out.push_str("<redacted-key>");
            i += 20;
            last = i;
        } else {
            i += 1;
        }
    }
    out.push_str(&s[last..]);
    out
}

/// Writer that scrubs each write before passing it on.
pub struct ScrubWriter<W: Write>(W);

impl<W: Write> Write for ScrubWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let text = String::from_utf8_lossy(buf);
        self.0.write_all(scrub(&text).as_bytes())?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[derive(Clone, Copy, Default)]
struct StdoutScrubbed;

impl<'a> MakeWriter<'a> for StdoutScrubbed {
    type Writer = ScrubWriter<io::Stdout>;
    fn make_writer(&'a self) -> Self::Writer {
        ScrubWriter(io::stdout())
    }
}

/// Installs the JSON logger (one event per line, no ANSI, no span noise). Safe to call more than
/// once; later calls are ignored. Level comes from `RUST_LOG`, default `info`.
pub fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .json()
        .with_env_filter(filter)
        .with_ansi(false)
        .without_time()
        .with_writer(StdoutScrubbed)
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presigned_urls_are_replaced_but_plain_urls_kept() {
        let s = r#"{"u":"https://b.s3.amazonaws.com/k?X-Amz-Signature=abc&X-Amz-Credential=x","v":"https://example.com/a"}"#;
        let out = scrub(s);
        assert!(!out.contains("Signature"));
        assert!(out.contains("<redacted-url>"));
        assert!(out.contains("https://example.com/a"));
        assert!(scrub("get http://h/p?Signature=zz now").contains("<redacted-url> now"));
    }

    #[test]
    fn access_key_ids_are_replaced_at_word_boundaries() {
        assert_eq!(
            scrub("key=ASIAIOSFODNN7EXAMPLE end"),
            "key=<redacted-key> end"
        );
        assert_eq!(scrub("AKIAIOSFODNN7EXAMPLE"), "<redacted-key>");
        assert_eq!(scrub("XAKIAIOSFODNN7EXAMPLE"), "XAKIAIOSFODNN7EXAMPLE");
        assert_eq!(scrub("plain text"), "plain text");
    }

    #[test]
    fn writer_scrubs_output() {
        let mut buf = Vec::new();
        ScrubWriter(&mut buf)
            .write_all(b"u https://x/y?X-Amz-Signature=1\n")
            .unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "u <redacted-url>\n");
    }
}
