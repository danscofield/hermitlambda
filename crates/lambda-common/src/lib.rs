//! hermit-lambda-common: shared Lambda runtime glue for the control-plane handlers.
//!
//! * [`config`]: environment variables set by the control plane stack.
//! * [`logging`]: JSON logs with a scrubber for presigned URLs and access key IDs (R-SEC-01).
//! * [`clients`]: DynamoDB, S3, STS and Lambda SDK clients, plus the sync/async [`clients::Bridge`].
//! * [`dynamo`], [`sts`], [`s3`], [`invoke`]: adapters behind the traits of the library crates,
//!   so the library logic is unchanged.
//!
//! Handler convention (tasks 12.10 to 12.13): each handler is a bin in `crates/handlers/src/bin`
//! named exactly as its package directory under `target/lambda/<name>/bootstrap`, and calls
//! [`run`] with a closure that builds its dependencies once per cold start and handles events.

pub mod clients;
pub mod config;
pub mod cvm_client;
pub mod dynamo;
pub mod finalizer_client;
pub mod invoke;
pub mod logging;
pub mod registry;
pub mod s3;
pub mod stream_invoke;
pub mod streaming_run;
pub mod sts;

use std::future::Future;

pub use lambda_runtime::{Error, LambdaEvent};
use serde::{de::DeserializeOwned, Serialize};

/// Handler names, one per `target/lambda/<name>/bootstrap` package.
pub const HANDLERS: [&str; 8] = [
    "hook",
    "cvm",
    "api",
    "dispatcher",
    "streamer",
    "status-updater",
    "finalizer",
    "sweeper",
];

/// Initialises logging and the Lambda runtime. `init` runs once per cold start and returns the
/// per-event handler; it receives the loaded config and ready clients.
pub async fn run<S, F, Fut, Ev, Out, E>(
    name: &'static str,
    init: impl FnOnce(config::CommonConfig, clients::Clients) -> S,
    handler: F,
) -> Result<(), Error>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(S, LambdaEvent<Ev>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Out, E>> + Send,
    Ev: DeserializeOwned + Send + 'static,
    Out: Serialize,
    E: Into<lambda_runtime::Diagnostic> + std::fmt::Debug + Send,
{
    logging::init_logging();
    let cfg = config::CommonConfig::from_env().map_err(|e| {
        tracing::error!(handler = name, error = %e, "configuration invalid");
        e
    })?;
    let state = init(cfg, clients::Clients::from_env().await);
    tracing::info!(handler = name, "cold start complete");
    lambda_runtime::run(lambda_runtime::service_fn(move |ev| {
        handler(state.clone(), ev)
    }))
    .await
}

/// Error returned by skeleton handlers: fail closed until the real handler lands.
#[derive(Debug, thiserror::Error)]
#[error("handler not implemented")]
pub struct NotImplemented;

impl From<NotImplemented> for lambda_runtime::Diagnostic {
    fn from(e: NotImplemented) -> Self {
        lambda_runtime::Diagnostic {
            error_type: "NotImplemented".into(),
            error_message: e.to_string(),
        }
    }
}

/// Entry point for the skeleton bins: loads config, then rejects every event.
pub async fn run_skeleton(name: &'static str) -> Result<(), Error> {
    run(
        name,
        |_cfg, _clients| (),
        |_, _ev: LambdaEvent<serde_json::Value>| async {
            Err::<serde_json::Value, _>(NotImplemented)
        },
    )
    .await
}
