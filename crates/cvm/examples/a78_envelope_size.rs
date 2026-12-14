//! Measures the size of a real dispatcher envelope for the deployed A-8 verification (task 13.9,
//! `deploy/verify/a78_limits.py`; R-INP-01).
//!
//! The envelope is built with the real `build_claim` / `build_post` and the real `Envelope` wire
//! type, with an EMPTY inline input. The caller adds `4 * ceil(n / 3)` bytes for an `n`-byte input.
//!
//! Inputs (environment): AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_SESSION_TOKEN,
//! SESSION_EXPIRES_AT, BUCKET, REGION, TASK_TYPE, OBJECTS (number of presigned POST targets),
//! WITH_CREDENTIALS (`1` adds the delivered scoped credentials, as for `credentials = scoped`).
//! Prints one JSON object `{"overhead_bytes": N}`. No secret is printed.
use hermit_core::{
    Envelope, InputRef, OutputTarget, PresignedPostTarget, PresignedPutTarget, ScopedCredentials,
    TaskId, TaskTypeId, SCHEMA_VERSION,
};
use hermit_cvm::presign::{
    build_claim, build_post, KeyScope, PostSpec, SigningSession, TargetContext,
};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};
fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("missing environment variable {name}"))
}
fn run() -> Result<(), String> {
    let task_id = TaskId::new();
    let task_type = var("TASK_TYPE")?;
    let prefix = format!("outputs/{task_type}/{task_id}/");
    let expires_at: u64 = var("SESSION_EXPIRES_AT")?
        .parse()
        .map_err(|_| "SESSION_EXPIRES_AT must be unix seconds".to_string())?;
    let (ak, sk, tok) = (
        var("AWS_ACCESS_KEY_ID")?,
        var("AWS_SECRET_ACCESS_KEY")?,
        var("AWS_SESSION_TOKEN")?,
    );
    let session = SigningSession::new(
        ak.clone(),
        sk.clone(),
        tok.clone(),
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
    let claim = PresignedPutTarget {
        url: build_claim(&session, &ctx, &format!("{prefix}_started"))
            .map_err(|e| e.to_string())?
            .url,
        headers: BTreeMap::from([("If-None-Match".to_owned(), "*".to_owned())]),
    };
    let n: usize = var("OBJECTS")?.parse().map_err(|_| "OBJECTS".to_string())?;
    let mut objects = Vec::new();
    for i in 0..n {
        let spec = PostSpec {
            key: KeyScope::Exact(format!("{prefix}object-{i}.png")),
            min_bytes: 0,
            max_bytes: 10 * 1024 * 1024,
            content_type: Some("image/png".to_owned()),
        };
        let p = build_post(&session, &ctx, &spec).map_err(|e| e.to_string())?;
        objects.push(PresignedPostTarget {
            url: p.url.clone(),
            fields: p.fields.clone(),
        });
    }
    let credentials = (var("WITH_CREDENTIALS")? == "1").then(|| ScopedCredentials {
        access_key_id: ak,
        secret_access_key: sk,
        session_token: tok,
        expiration: "2030-01-01T00:00:00Z".to_owned(),
    });
    let env = Envelope {
        schema_version: SCHEMA_VERSION,
        task_id,
        task_type: TaskTypeId::parse(&task_type).map_err(|e| e.to_string())?,
        input: InputRef::Inline {
            data_b64: String::new(),
        },
        output: OutputTarget::Presigned { claim, objects },
        credentials,
    };
    let bytes = serde_json::to_vec(&env).map_err(|e| e.to_string())?;
    println!("{}", serde_json::json!({ "overhead_bytes": bytes.len() }));
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
