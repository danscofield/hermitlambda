//! Bounded-size and bounded-depth parsing for untrusted JSON (R-NFR-06).
//!
//! Size is checked first, then nesting depth with a string-aware byte scan, and only then is the
//! document handed to serde. Parsers never allocate proportionally to input that fails a bound.

use crate::wire::{Envelope, HookRequest, HookResponse, StatusMarker, SCHEMA_VERSION};
use serde::de::DeserializeOwned;

/// Size and depth bounds for one kind of document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_depth: usize,
}

/// Completion markers are tiny (R-DSP-05 size cap).
pub const MARKER_LIMITS: Limits = Limits {
    max_bytes: 1024,
    max_depth: 4,
};
/// Envelopes carry inline input, so the byte bound is generous; the API enforces the
/// per-task-type `max_input_bytes` separately.
pub const ENVELOPE_LIMITS: Limits = Limits {
    max_bytes: 8 * 1024 * 1024,
    max_depth: 16,
};
pub const HOOK_REQUEST_LIMITS: Limits = Limits {
    max_bytes: 8 * 1024 * 1024,
    max_depth: 32,
};
pub const HOOK_RESPONSE_LIMITS: Limits = Limits {
    max_bytes: 64 * 1024,
    max_depth: 16,
};
/// STS session policies are limited to 2048 characters packed; allow unpacked headroom.
pub const POLICY_LIMITS: Limits = Limits {
    max_bytes: 32 * 1024,
    max_depth: 16,
};
pub const CONFIG_LIMITS: Limits = Limits {
    max_bytes: 1024 * 1024,
    max_depth: 32,
};

#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    #[error("document is {actual} bytes, limit is {limit}")]
    TooLarge { actual: usize, limit: usize },
    #[error("document nesting exceeds depth limit {limit}")]
    TooDeep { limit: usize },
    #[error("malformed document: {0}")]
    Malformed(String),
    #[error("unsupported version {0}")]
    UnsupportedVersion(u32),
    #[error("inconsistent document: {0}")]
    Inconsistent(&'static str),
}

/// Returns an error if `bytes` exceed `limits`. Does not validate JSON syntax.
pub fn check_bounds(bytes: &[u8], limits: Limits) -> Result<(), ParseError> {
    if bytes.len() > limits.max_bytes {
        return Err(ParseError::TooLarge {
            actual: bytes.len(),
            limit: limits.max_bytes,
        });
    }
    let (mut depth, mut in_str, mut esc) = (0usize, false, false);
    for &b in bytes {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > limits.max_depth {
                    return Err(ParseError::TooDeep {
                        limit: limits.max_depth,
                    });
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

/// Parses `bytes` into `T` after enforcing `limits`.
pub fn parse_bounded<T: DeserializeOwned>(bytes: &[u8], limits: Limits) -> Result<T, ParseError> {
    check_bounds(bytes, limits)?;
    serde_json::from_slice(bytes).map_err(|e| ParseError::Malformed(e.to_string()))
}

/// Parses to a generic JSON value (policy documents, config files).
pub fn parse_value(bytes: &[u8], limits: Limits) -> Result<serde_json::Value, ParseError> {
    parse_bounded(bytes, limits)
}

fn check_version(v: u32) -> Result<(), ParseError> {
    if v == SCHEMA_VERSION {
        Ok(())
    } else {
        Err(ParseError::UnsupportedVersion(v))
    }
}

pub fn parse_envelope(bytes: &[u8]) -> Result<Envelope, ParseError> {
    let e: Envelope = parse_bounded(bytes, ENVELOPE_LIMITS)?;
    check_version(e.schema_version)?;
    Ok(e)
}

pub fn parse_marker(bytes: &[u8]) -> Result<StatusMarker, ParseError> {
    let m: StatusMarker = parse_bounded(bytes, MARKER_LIMITS)?;
    if !m.is_consistent() {
        return Err(ParseError::Inconsistent(
            "ok marker must not carry error_code",
        ));
    }
    Ok(m)
}

pub fn parse_hook_request(bytes: &[u8]) -> Result<HookRequest, ParseError> {
    let r: HookRequest = parse_bounded(bytes, HOOK_REQUEST_LIMITS)?;
    check_version(r.api_version)?;
    Ok(r)
}

pub fn parse_hook_response(bytes: &[u8]) -> Result<HookResponse, ParseError> {
    let r: HookResponse = parse_bounded(bytes, HOOK_RESPONSE_LIMITS)?;
    check_version(r.api_version)?;
    Ok(r)
}

pub fn parse_policy_document(bytes: &[u8]) -> Result<serde_json::Value, ParseError> {
    parse_value(bytes, POLICY_LIMITS)
}

pub fn parse_config(bytes: &[u8]) -> Result<serde_json::Value, ParseError> {
    parse_value(bytes, CONFIG_LIMITS)
}
