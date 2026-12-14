//! Presigned output targets (R-OUT-06 to R-OUT-09, R-TEN-04).
//!
//! Builds the two kinds of target the tenant envelope carries when `output_access = presigned`:
//!
//! * a presigned POST policy per output object, combining the key (or key-prefix) condition,
//!   a `content-length-range`, and a fixed content type when the task type defines one;
//! * a claim target: a presigned PUT for `<prefix>_started` with `If-None-Match: *` signed in,
//!   so the holder cannot drop the create-if-absent condition without breaking the signature.
//!
//! Everything is signed with SigV4 using only the task's scoped session. The builder refuses
//! any key outside the prefix that session is scoped to. The wire shape matches what
//! `examples/screenshot-tenant/tenant/src/envelope.ts` validates: https, S3 host, the path names
//! the bucket (and the exact key for PUT), `If-None-Match` is in `X-Amz-SignedHeaders`, and a
//! POST's `fields.key` equals the exact key.

use std::collections::BTreeMap;
use std::fmt;

use hmac::{Hmac, Mac};
use serde::Serialize;
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const SERVICE: &str = "s3";
/// SigV4 presigned URLs cannot outlive 7 days.
const MAX_PRESIGN_SECONDS: u64 = 604_800;

/// Why a target could not be built. Messages never contain credentials or URLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresignError {
    InvalidBucket,
    InvalidRegion,
    InvalidKey,
    InvalidPrefix,
    /// The key or prefix is not inside the prefix the signing session is scoped to.
    OutsideSessionScope,
    InvalidContentType,
    InvalidSizeRange,
    /// The session is expired at `now`, or the requested validity is zero.
    SessionExpired,
    InvalidCredentials,
}

impl fmt::Display for PresignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidBucket => "invalid bucket name",
            Self::InvalidRegion => "invalid region",
            Self::InvalidKey => "invalid object key",
            Self::InvalidPrefix => "invalid key prefix",
            Self::OutsideSessionScope => "target lies outside the signing session's scope",
            Self::InvalidContentType => "invalid content type",
            Self::InvalidSizeRange => "invalid content-length range",
            Self::SessionExpired => "signing session has expired",
            Self::InvalidCredentials => "invalid signing credentials",
        })
    }
}

impl std::error::Error for PresignError {}

/// The task's scoped session, used only for signing. It is never serialized or returned.
#[derive(Clone)]
pub struct SigningSession {
    access_key_id: String,
    secret_access_key: String,
    session_token: String,
    /// Unix seconds at which the underlying STS session expires.
    expires_at: u64,
    /// The session's S3 write grant, `outputs/<task_type>/<task_id>/`.
    scoped_prefix: String,
}

impl SigningSession {
    pub fn new(
        access_key_id: impl Into<String>,
        secret_access_key: impl Into<String>,
        session_token: impl Into<String>,
        expires_at: u64,
        scoped_prefix: impl Into<String>,
    ) -> Result<Self, PresignError> {
        let s = Self {
            access_key_id: access_key_id.into(),
            secret_access_key: secret_access_key.into(),
            session_token: session_token.into(),
            expires_at,
            scoped_prefix: scoped_prefix.into(),
        };
        let cred_ok =
            |v: &str| !v.is_empty() && v.is_ascii() && !v.bytes().any(|b| b.is_ascii_control());
        if !cred_ok(&s.access_key_id)
            || !cred_ok(&s.secret_access_key)
            || !cred_ok(&s.session_token)
        {
            return Err(PresignError::InvalidCredentials);
        }
        if !valid_prefix(&s.scoped_prefix) {
            return Err(PresignError::InvalidPrefix);
        }
        Ok(s)
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The prefix this session may write to.
    pub fn scoped_prefix(&self) -> &str {
        &self.scoped_prefix
    }

    /// `(access_key_id, secret_access_key, session_token)`, for handing the signer to the
    /// control-plane caller over a synchronous Lambda response only (the CVM boundary). The
    /// caller must never log or store these values and never deliver them to a tenant.
    pub fn secret_parts(&self) -> (&str, &str, &str) {
        (
            &self.access_key_id,
            &self.secret_access_key,
            &self.session_token,
        )
    }
}

impl fmt::Debug for SigningSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningSession")
            .field("expires_at", &self.expires_at)
            .field("scoped_prefix", &self.scoped_prefix)
            .finish_non_exhaustive()
    }
}

/// Where the output lives and how long targets must stay usable.
#[derive(Debug, Clone)]
pub struct TargetContext {
    pub bucket: String,
    pub region: String,
    /// Unix seconds.
    pub now: u64,
    /// Requested validity. Clamped to the session's remaining lifetime and the SigV4 maximum.
    pub validity_seconds: u64,
}

/// Which keys a POST target accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyScope {
    /// Exactly this key. The key is also placed in the form fields.
    Exact(String),
    /// Any key starting with this prefix. The tenant supplies the `key` field itself.
    Prefix(String),
}

/// Constraints for one presigned POST.
#[derive(Debug, Clone)]
pub struct PostSpec {
    pub key: KeyScope,
    pub min_bytes: u64,
    pub max_bytes: u64,
    /// Fixed content type, when the task type defines one.
    pub content_type: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PresignedPut {
    pub url: String,
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct PresignedPost {
    pub url: String,
    pub fields: BTreeMap<String, String>,
}

// The URL and fields are bearer secrets: keep them out of any Debug output.
impl fmt::Debug for PresignedPut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresignedPut(<redacted>)")
    }
}

impl fmt::Debug for PresignedPost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresignedPost(<redacted>)")
    }
}

/// Builds the presigned POST for one output object.
pub fn build_post(
    session: &SigningSession,
    ctx: &TargetContext,
    spec: &PostSpec,
) -> Result<PresignedPost, PresignError> {
    let ep = Endpoint::new(&ctx.bucket, &ctx.region)?;
    let (key_cond, key_field, scope_check): (serde_json::Value, Option<&str>, &str) =
        match &spec.key {
            KeyScope::Exact(k) => {
                if !valid_key(k) {
                    return Err(PresignError::InvalidKey);
                }
                (serde_json::json!({ "key": k }), Some(k), k)
            }
            KeyScope::Prefix(p) => {
                if !valid_prefix(p) {
                    return Err(PresignError::InvalidPrefix);
                }
                (serde_json::json!(["starts-with", "$key", p]), None, p)
            }
        };
    if !scope_check.starts_with(&session.scoped_prefix) {
        return Err(PresignError::OutsideSessionScope);
    }
    if spec.max_bytes == 0 || spec.min_bytes > spec.max_bytes {
        return Err(PresignError::InvalidSizeRange);
    }
    if let Some(ct) = &spec.content_type {
        if ct.is_empty() || !ct.is_ascii() || ct.bytes().any(|b| b.is_ascii_control()) {
            return Err(PresignError::InvalidContentType);
        }
    }
    let expires_at = effective_expiry(session, ctx)?;
    let stamp = Stamp::from_unix(ctx.now);
    let credential = format!("{}/{}", session.access_key_id, stamp.scope(&ctx.region));

    let mut conditions = vec![
        serde_json::json!({ "bucket": ctx.bucket }),
        key_cond,
        serde_json::json!(["content-length-range", spec.min_bytes, spec.max_bytes]),
    ];
    if let Some(ct) = &spec.content_type {
        conditions.push(serde_json::json!({ "Content-Type": ct }));
    }
    conditions.extend([
        serde_json::json!({ "x-amz-algorithm": ALGORITHM }),
        serde_json::json!({ "x-amz-credential": credential }),
        serde_json::json!({ "x-amz-date": stamp.datetime }),
        serde_json::json!({ "x-amz-security-token": session.session_token }),
    ]);
    let policy = serde_json::json!({
        "expiration": Stamp::from_unix(expires_at).iso8601(),
        "conditions": conditions,
    });
    let policy_b64 = base64(policy.to_string().as_bytes());
    let signature = hex(&hmac(
        &signing_key(&session.secret_access_key, &stamp, &ctx.region),
        policy_b64.as_bytes(),
    ));

    let mut fields = BTreeMap::new();
    if let Some(k) = key_field {
        fields.insert("key".to_string(), k.to_string());
    }
    if let Some(ct) = &spec.content_type {
        fields.insert("Content-Type".to_string(), ct.clone());
    }
    fields.insert("policy".into(), policy_b64);
    fields.insert("x-amz-algorithm".into(), ALGORITHM.into());
    fields.insert("x-amz-credential".into(), credential);
    fields.insert("x-amz-date".into(), stamp.datetime.clone());
    fields.insert("x-amz-security-token".into(), session.session_token.clone());
    fields.insert("x-amz-signature".into(), signature);
    Ok(PresignedPost {
        url: ep.post_url(),
        fields,
    })
}

/// Builds the claim target: a presigned PUT of `claim_key` with `If-None-Match: *` signed in.
/// The tenant must send `If-None-Match: *` with the request; S3 rejects it otherwise, and
/// removing it from the signed headers invalidates the signature.
pub fn build_claim(
    session: &SigningSession,
    ctx: &TargetContext,
    claim_key: &str,
) -> Result<PresignedPut, PresignError> {
    if !valid_key(claim_key) {
        return Err(PresignError::InvalidKey);
    }
    if !claim_key.starts_with(&session.scoped_prefix) {
        return Err(PresignError::OutsideSessionScope);
    }
    let ep = Endpoint::new(&ctx.bucket, &ctx.region)?;
    let expires_at = effective_expiry(session, ctx)?;
    let url = presign_url(&PresignParams {
        method: "PUT",
        host: &ep.host,
        path: &ep.object_path(claim_key),
        extra_headers: &[("if-none-match", "*")],
        access_key_id: &session.access_key_id,
        secret_access_key: &session.secret_access_key,
        session_token: Some(&session.session_token),
        region: &ctx.region,
        now: ctx.now,
        expires_seconds: expires_at - ctx.now,
    });
    Ok(PresignedPut { url })
}

fn effective_expiry(session: &SigningSession, ctx: &TargetContext) -> Result<u64, PresignError> {
    if ctx.validity_seconds == 0 || session.expires_at <= ctx.now {
        return Err(PresignError::SessionExpired);
    }
    let remaining = session.expires_at - ctx.now;
    let valid = ctx.validity_seconds.min(remaining).min(MAX_PRESIGN_SECONDS);
    Ok(ctx.now + valid)
}

struct Endpoint {
    host: String,
    /// Path-style addressing puts the bucket in the path (needed for dotted bucket names).
    path_bucket: Option<String>,
}

impl Endpoint {
    fn new(bucket: &str, region: &str) -> Result<Self, PresignError> {
        let b = bucket.as_bytes();
        let edge_ok = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
        if !(3..=63).contains(&b.len())
            || !edge_ok(b[0])
            || !edge_ok(b[b.len() - 1])
            || !b.iter().all(|&c| edge_ok(c) || c == b'-' || c == b'.')
        {
            return Err(PresignError::InvalidBucket);
        }
        if region.is_empty()
            || region.len() > 32
            || !region
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(PresignError::InvalidRegion);
        }
        if bucket.contains('.') {
            Ok(Self {
                host: format!("s3.{region}.amazonaws.com"),
                path_bucket: Some(bucket.to_string()),
            })
        } else {
            Ok(Self {
                host: format!("{bucket}.s3.{region}.amazonaws.com"),
                path_bucket: None,
            })
        }
    }

    fn object_path(&self, key: &str) -> String {
        match &self.path_bucket {
            Some(b) => format!("/{b}/{key}"),
            None => format!("/{key}"),
        }
    }

    fn post_url(&self) -> String {
        match &self.path_bucket {
            Some(b) => format!("https://{}/{b}", self.host),
            None => format!("https://{}/", self.host),
        }
    }
}

/// Keys: non-empty, at most 1024 bytes, no control characters, no empty or dot segments.
fn valid_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 1024
        && !k.starts_with('/')
        && !k.chars().any(|c| c.is_control())
        && !k
            .split('/')
            .any(|seg| seg == "." || seg == ".." || seg.is_empty())
}

/// Prefixes end in `/` and are otherwise valid keys.
fn valid_prefix(p: &str) -> bool {
    p.ends_with('/') && valid_key(p.trim_end_matches('/')) && !p.ends_with("//")
}

struct PresignParams<'a> {
    method: &'a str,
    host: &'a str,
    /// Unencoded absolute path.
    path: &'a str,
    /// Extra signed headers, lowercase names, in sorted order.
    extra_headers: &'a [(&'a str, &'a str)],
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: Option<&'a str>,
    region: &'a str,
    now: u64,
    expires_seconds: u64,
}

fn presign_url(p: &PresignParams<'_>) -> String {
    let stamp = Stamp::from_unix(p.now);
    let mut names = vec!["host"];
    names.extend(p.extra_headers.iter().map(|(n, _)| *n));
    let signed_headers = names.join(";");
    let credential = format!("{}/{}", p.access_key_id, stamp.scope(p.region));

    let mut query: Vec<(&str, String)> = vec![
        ("X-Amz-Algorithm", ALGORITHM.to_string()),
        ("X-Amz-Credential", credential),
        ("X-Amz-Date", stamp.datetime.clone()),
        ("X-Amz-Expires", p.expires_seconds.to_string()),
        ("X-Amz-SignedHeaders", signed_headers.clone()),
    ];
    if let Some(t) = p.session_token {
        query.push(("X-Amz-Security-Token", t.to_string()));
    }
    let mut encoded: Vec<(String, String)> = query
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded.sort();
    let canonical_query = encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let mut canonical_headers = format!("host:{}\n", p.host);
    for (n, v) in p.extra_headers {
        canonical_headers.push_str(&format!("{n}:{v}\n"));
    }
    let canonical_path = uri_encode(p.path, false);
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\nUNSIGNED-PAYLOAD",
        p.method, canonical_path, canonical_query, canonical_headers, signed_headers
    );
    let string_to_sign = format!(
        "{ALGORITHM}\n{}\n{}\n{}",
        stamp.datetime,
        stamp.scope(p.region),
        hex(&Sha256::digest(canonical_request.as_bytes()))
    );
    let signature = hex(&hmac(
        &signing_key(p.secret_access_key, &stamp, p.region),
        string_to_sign.as_bytes(),
    ));
    format!(
        "https://{}{}?{}&X-Amz-Signature={}",
        p.host, canonical_path, canonical_query, signature
    )
}

struct Stamp {
    /// `YYYYMMDDTHHMMSSZ`
    datetime: String,
    /// `YYYYMMDD`
    date: String,
    iso: String,
}

impl Stamp {
    fn from_unix(t: u64) -> Self {
        let days = (t / 86_400) as i64;
        let secs = t % 86_400;
        // Civil-from-days (Howard Hinnant).
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + i64::from(m <= 2);
        let (hh, mm, ss) = (secs / 3600, secs % 3600 / 60, secs % 60);
        Self {
            datetime: format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z"),
            date: format!("{y:04}{m:02}{d:02}"),
            iso: format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z"),
        }
    }

    fn iso8601(&self) -> String {
        self.iso.clone()
    }

    fn scope(&self, region: &str) -> String {
        format!("{}/{region}/{SERVICE}/aws4_request", self.date)
    }
}

fn signing_key(secret: &str, stamp: &Stamp, region: &str) -> Vec<u8> {
    let k = hmac(format!("AWS4{secret}").as_bytes(), stamp.date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, SERVICE.as_bytes());
    hmac(&k, b"aws4_request")
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    // HMAC accepts keys of any length, so this cannot fail.
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// SigV4 URI encoding: everything except `A-Za-z0-9-_.~` is percent-encoded; `/` only if asked.
fn uri_encode(s: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "outputs/screenshot/0b6f3c1e-8a52-4d57-9a43-5f1d3c2b7e10/";

    fn session(expires_at: u64) -> SigningSession {
        SigningSession::new(
            "AKIDEXAMPLE",
            "secretEXAMPLE",
            "tok/en+1=",
            expires_at,
            PREFIX,
        )
        .unwrap()
    }

    fn ctx() -> TargetContext {
        TargetContext {
            bucket: "out-bucket".into(),
            region: "us-east-1".into(),
            now: 1_700_000_000,
            validity_seconds: 900,
        }
    }

    fn query_param(url: &str, name: &str) -> Option<String> {
        let q = url.split_once('?')?.1;
        q.split('&')
            .find_map(|kv| kv.strip_prefix(&format!("{name}=")).map(str::to_string))
    }

    /// The AWS documentation's presigned GET example (S3 SigV4 query authentication).
    #[test]
    fn matches_aws_documented_presigned_get() {
        let url = presign_url(&PresignParams {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            path: "/test.txt",
            extra_headers: &[],
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            session_token: None,
            region: "us-east-1",
            now: 1_369_353_600, // 2013-05-24T00:00:00Z
            expires_seconds: 86_400,
        });
        assert_eq!(
            query_param(&url, "X-Amz-Signature").unwrap(),
            "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
        );
    }

    #[test]
    fn stamp_formats_unix_time() {
        let s = Stamp::from_unix(1_369_353_600);
        assert_eq!(s.datetime, "20130524T000000Z");
        assert_eq!(s.iso8601(), "2013-05-24T00:00:00Z");
    }

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
    }

    #[test]
    fn claim_signs_if_none_match_and_names_exact_key() {
        let key = format!("{PREFIX}_started");
        let put = build_claim(&session(1_700_001_000), &ctx(), &key).unwrap();
        assert!(put.url.starts_with(&format!(
            "https://out-bucket.s3.us-east-1.amazonaws.com/{key}?"
        )));
        assert_eq!(
            query_param(&put.url, "X-Amz-SignedHeaders").unwrap(),
            "host%3Bif-none-match"
        );
        assert!(query_param(&put.url, "X-Amz-Signature").is_some());
        assert_eq!(query_param(&put.url, "X-Amz-Expires").unwrap(), "900");
    }

    #[test]
    fn claim_signature_depends_on_the_signed_condition() {
        let key = format!("{PREFIX}_started");
        let s = session(1_700_001_000);
        let c = ctx();
        let ep = Endpoint::new(&c.bucket, &c.region).unwrap();
        let with = |headers: &[(&str, &str)]| {
            presign_url(&PresignParams {
                method: "PUT",
                host: &ep.host,
                path: &ep.object_path(&key),
                extra_headers: headers,
                access_key_id: &s.access_key_id,
                secret_access_key: &s.secret_access_key,
                session_token: Some(&s.session_token),
                region: &c.region,
                now: c.now,
                expires_seconds: 900,
            })
        };
        let a = query_param(&with(&[("if-none-match", "*")]), "X-Amz-Signature");
        let b = query_param(&with(&[]), "X-Amz-Signature");
        assert_ne!(a, b);
    }

    #[test]
    fn validity_is_clamped_to_session_lifetime() {
        let key = format!("{PREFIX}_started");
        let put = build_claim(&session(1_700_000_300), &ctx(), &key).unwrap();
        assert_eq!(query_param(&put.url, "X-Amz-Expires").unwrap(), "300");
        assert_eq!(
            build_claim(&session(1_700_000_000), &ctx(), &key).unwrap_err(),
            PresignError::SessionExpired
        );
    }

    #[test]
    fn post_exact_key_has_all_three_conditions() {
        let key = format!("{PREFIX}screenshot.png");
        let spec = PostSpec {
            key: KeyScope::Exact(key.clone()),
            min_bytes: 0,
            max_bytes: 1_000_000,
            content_type: Some("image/png".into()),
        };
        let post = build_post(&session(1_700_001_000), &ctx(), &spec).unwrap();
        assert_eq!(post.url, "https://out-bucket.s3.us-east-1.amazonaws.com/");
        assert_eq!(post.fields["key"], key);
        assert_eq!(post.fields["Content-Type"], "image/png");
        let policy = decode_policy(&post.fields["policy"]);
        let conds = policy["conditions"].as_array().unwrap();
        assert!(conds.contains(&serde_json::json!({ "key": key })));
        assert!(conds.contains(&serde_json::json!(["content-length-range", 0, 1_000_000])));
        assert!(conds.contains(&serde_json::json!({ "Content-Type": "image/png" })));
        assert_eq!(policy["expiration"], "2023-11-14T22:28:20Z");
    }

    #[test]
    fn post_prefix_uses_starts_with_and_omits_key_field() {
        let spec = PostSpec {
            key: KeyScope::Prefix(PREFIX.into()),
            min_bytes: 1,
            max_bytes: 10,
            content_type: None,
        };
        let post = build_post(&session(1_700_001_000), &ctx(), &spec).unwrap();
        assert!(!post.fields.contains_key("key"));
        assert!(!post.fields.contains_key("Content-Type"));
        let policy = decode_policy(&post.fields["policy"]);
        let conds = policy["conditions"].as_array().unwrap();
        assert!(conds.contains(&serde_json::json!(["starts-with", "$key", PREFIX])));
        assert!(!conds.iter().any(|c| c.get("Content-Type").is_some()));
    }

    #[test]
    fn rejects_targets_outside_the_session_scope() {
        let s = session(1_700_001_000);
        let other = "outputs/screenshot/ffffffff-8a52-4d57-9a43-5f1d3c2b7e10/_started";
        assert_eq!(
            build_claim(&s, &ctx(), other).unwrap_err(),
            PresignError::OutsideSessionScope
        );
        let spec = PostSpec {
            key: KeyScope::Prefix("outputs/".into()),
            min_bytes: 0,
            max_bytes: 10,
            content_type: None,
        };
        assert_eq!(
            build_post(&s, &ctx(), &spec).unwrap_err(),
            PresignError::OutsideSessionScope
        );
        let traversal = format!("{PREFIX}../x");
        assert_eq!(
            build_claim(&s, &ctx(), &traversal).unwrap_err(),
            PresignError::InvalidKey
        );
    }

    #[test]
    fn rejects_bad_size_ranges_and_debug_is_redacted() {
        let spec = PostSpec {
            key: KeyScope::Exact(format!("{PREFIX}a")),
            min_bytes: 5,
            max_bytes: 4,
            content_type: None,
        };
        assert_eq!(
            build_post(&session(1_700_001_000), &ctx(), &spec).unwrap_err(),
            PresignError::InvalidSizeRange
        );
        let dbg = format!("{:?}", session(1));
        assert!(!dbg.contains("secretEXAMPLE") && !dbg.contains("tok/en"));
    }

    #[test]
    fn dotted_bucket_uses_path_style() {
        let mut c = ctx();
        c.bucket = "my.bucket".into();
        let put = build_claim(&session(1_700_001_000), &c, &format!("{PREFIX}_started")).unwrap();
        assert!(put.url.starts_with(&format!(
            "https://s3.us-east-1.amazonaws.com/my.bucket/{PREFIX}_started?"
        )));
    }

    fn decode_policy(b64: &str) -> serde_json::Value {
        const T: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut bits = 0u32;
        let mut n = 0;
        let mut out = Vec::new();
        for c in b64.trim_end_matches('=').chars() {
            bits = (bits << 6) | T.find(c).unwrap() as u32;
            n += 6;
            if n >= 8 {
                n -= 8;
                out.push((bits >> n) as u8);
                bits &= (1 << n) - 1;
            }
        }
        serde_json::from_slice(&out).unwrap()
    }
}
