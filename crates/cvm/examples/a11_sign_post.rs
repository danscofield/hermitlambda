//! Signs a presigned POST with the real `hermit_cvm::presign::build_post`, for the deployed
//! A-11 verification (task 13.2, `deploy/verify/a11_run.py`).
//!
//! Inputs (environment, so credentials never appear on a command line):
//!   AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN  scoped session credentials
//!   SESSION_EXPIRES_AT   unix seconds at which the session expires
//!   BUCKET, REGION       output bucket and its region
//!   SCOPED_PREFIX        `outputs/<task_type>/<task_id>/`, the prefix the session is scoped to
//!   KEY_MODE             `exact` (KEY is the one allowed key) or `prefix` (KEY is a prefix)
//!   KEY                  exact key or key prefix
//!   MIN_BYTES, MAX_BYTES content-length-range
//!   CONTENT_TYPE         optional fixed content type
//! Prints `{"url": ..., "fields": {...}}`. The output is a bearer secret for its validity window.

use std::time::{SystemTime, UNIX_EPOCH};

use hermit_cvm::presign::{build_post, KeyScope, PostSpec, SigningSession, TargetContext};

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("missing environment variable {name}"))
}

fn num(name: &str) -> Result<u64, String> {
    var(name)?
        .parse()
        .map_err(|_| format!("{name} must be a number"))
}

fn run() -> Result<(), String> {
    let session = SigningSession::new(
        var("AWS_ACCESS_KEY_ID")?,
        var("AWS_SECRET_ACCESS_KEY")?,
        var("AWS_SESSION_TOKEN")?,
        num("SESSION_EXPIRES_AT")?,
        var("SCOPED_PREFIX")?,
    )
    .map_err(|e| e.to_string())?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let ctx = TargetContext {
        bucket: var("BUCKET")?,
        region: var("REGION")?,
        now,
        validity_seconds: 600,
    };
    let key = var("KEY")?;
    let key = match var("KEY_MODE")?.as_str() {
        "exact" => KeyScope::Exact(key),
        "prefix" => KeyScope::Prefix(key),
        _ => return Err("KEY_MODE must be exact or prefix".into()),
    };
    let spec = PostSpec {
        key,
        min_bytes: num("MIN_BYTES")?,
        max_bytes: num("MAX_BYTES")?,
        content_type: var("CONTENT_TYPE").ok().filter(|s| !s.is_empty()),
    };
    let post = build_post(&session, &ctx, &spec).map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::json!({ "url": post.url, "fields": post.fields })
    );
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
