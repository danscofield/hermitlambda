//! Domain allowlist parsing and matching (R-PRX-02).
//!
//! Port of `examples/screenshot-tenant/proxy/src/allowlist.ts`.

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;

/// Error returned when an allowlist cannot be built; the proxy must refuse to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistError {
    /// No usable entries were supplied.
    Empty,
    /// An exact-host entry is not a valid hostname.
    InvalidEntry(String),
    /// A wildcard entry is malformed or has fewer than two labels after the wildcard.
    InvalidWildcard(String),
}

impl fmt::Display for AllowlistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => write!(f, "allowlist is empty"),
            Self::InvalidEntry(e) => write!(f, "invalid allowlist entry: {e:?}"),
            Self::InvalidWildcard(e) => write!(f, "invalid wildcard allowlist entry: {e:?}"),
        }
    }
}

impl std::error::Error for AllowlistError {}

fn valid_label(label: &str) -> bool {
    let b = label.as_bytes();
    if b.is_empty() || b.len() > 63 {
        return false;
    }
    let alnum = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    alnum(b[0]) && alnum(b[b.len() - 1]) && b.iter().all(|&c| alnum(c) || c == b'-')
}

/// Normalizes a hostname: lowercase, one trailing dot removed, strict ASCII DNS syntax.
/// Returns `None` for anything else, including IP literals and single-label names.
#[must_use]
pub fn normalize_host(input: &str) -> Option<String> {
    if input.is_empty() || input.len() > 254 {
        return None;
    }
    let lowered = input.to_ascii_lowercase();
    let host = lowered.strip_suffix('.').unwrap_or(&lowered);
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if host.parse::<IpAddr>().is_ok() || host.starts_with('[') || host.contains(':') {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 || !labels.iter().all(|l| valid_label(l)) {
        return None;
    }
    // An all-numeric or hex final label is not a real TLD (blocks octal/hex IPv4 tricks).
    let tld = labels[labels.len() - 1];
    let hex_tld = tld
        .strip_prefix("0x")
        .is_some_and(|r| r.bytes().all(|c| c.is_ascii_hexdigit()));
    if tld.bytes().all(|c| c.is_ascii_digit()) || hex_tld {
        return None;
    }
    Some(host.to_owned())
}

/// Domain allowlist. Entries are an exact hostname (`example.com`) or a wildcard
/// (`*.example.com`) matching any subdomain of `example.com` but not `example.com` itself.
#[derive(Debug, Clone)]
pub struct DomainAllowlist {
    exact: HashSet<String>,
    /// Suffixes including the leading dot, e.g. `.example.com`.
    suffixes: Vec<String>,
}

impl DomainAllowlist {
    /// Parses the patterns. Blank entries are skipped; any malformed entry, or a list with no
    /// usable entries, is an error.
    pub fn new<I, S>(patterns: I) -> Result<Self, AllowlistError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut exact = HashSet::new();
        let mut suffixes = Vec::new();
        for raw in patterns {
            let raw = raw.as_ref();
            let pattern = raw.trim().to_ascii_lowercase();
            if pattern.is_empty() {
                continue;
            }
            if let Some(rest) = pattern.strip_prefix("*.") {
                let suffix = normalize_host(rest)
                    .filter(|s| s.split('.').count() >= 2)
                    .ok_or_else(|| AllowlistError::InvalidWildcard(raw.to_owned()))?;
                suffixes.push(format!(".{suffix}"));
            } else {
                let host = normalize_host(&pattern)
                    .ok_or_else(|| AllowlistError::InvalidEntry(raw.to_owned()))?;
                exact.insert(host);
            }
        }
        if exact.is_empty() && suffixes.is_empty() {
            return Err(AllowlistError::Empty);
        }
        Ok(Self { exact, suffixes })
    }

    /// `host` must already be normalized with [`normalize_host`].
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        self.exact.contains(host) || self.suffixes.iter().any(|s| host.ends_with(s.as_str()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_and_wildcard_matching() {
        let l = DomainAllowlist::new(["example.com", " *.cdn.example.org "]).unwrap();
        assert!(l.matches("example.com"));
        assert!(!l.matches("a.example.com"));
        assert!(l.matches("a.cdn.example.org"));
        assert!(l.matches("a.b.cdn.example.org"));
        assert!(!l.matches("cdn.example.org"));
        assert!(!l.matches("evilcdn.example.org"));
    }

    #[test]
    fn rejects_empty_and_malformed() {
        assert_eq!(
            DomainAllowlist::new(Vec::<String>::new()).unwrap_err(),
            AllowlistError::Empty
        );
        assert_eq!(
            DomainAllowlist::new(["", "  "]).unwrap_err(),
            AllowlistError::Empty
        );
        for bad in [
            "*.com",
            "*.",
            "*",
            "localhost",
            "1.2.3.4",
            "a..b.com",
            "-a.com",
            "a.com:80",
            "*.*.a.com",
            "[::1]",
            "a.0x1f",
        ] {
            assert!(DomainAllowlist::new([bad]).is_err(), "{bad}");
        }
        assert!(DomainAllowlist::new(["good.com", "bad"]).is_err());
    }

    #[test]
    fn normalizes_case_and_trailing_dot() {
        assert_eq!(
            normalize_host("Example.COM.").as_deref(),
            Some("example.com")
        );
        assert_eq!(normalize_host("example.com.."), None);
    }
}
