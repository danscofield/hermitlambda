//! Signs a claim target with the real `hermit_cvm::presign::build_claim`, for the deployed
//! A-10 verification (task 13.1, `deploy/verify/a10/run.py`).
//!
//! Inputs (environment, so credentials never appear on a command line):
//!   AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN  scoped session credentials
//!   SESSION_EXPIRES_AT   unix seconds at which the session expires
//!   BUCKET, REGION       output bucket and its region
//!   SCOPED_PREFIX        `outputs/<task_type>/<task_id>/`, the prefix the session is scoped to
//! Prints one JSON object `{"url": "<presigned PUT URL>"}` for `<SCOPED_PREFIX>_started`.
//! The URL is a bearer secret for its validity window; this example prints it for the test only.

use std::time::{SystemTime, UNIX_EPOCH};

use hermit_cvm::presign::{build_claim, SigningSession, TargetContext};

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("missing environment variable {name}"))
}

fn run() -> Result<(), String> {
    let prefix = var("SCOPED_PREFIX")?;
    let expires_at: u64 = var("SESSION_EXPIRES_AT")?
        .parse()
        .map_err(|_| "SESSION_EXPIRES_AT must be unix seconds".to_string())?;
    let session = SigningSession::new(
        var("AWS_ACCESS_KEY_ID")?,
        var("AWS_SECRET_ACCESS_KEY")?,
        var("AWS_SESSION_TOKEN")?,
        expires_at,
        prefix.clone(),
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
    let put =
        build_claim(&session, &ctx, &format!("{prefix}_started")).map_err(|e| e.to_string())?;
    println!("{}", serde_json::json!({ "url": put.url }));
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
