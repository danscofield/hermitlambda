//! Entry point for handlers that return a response-streaming Lambda response (the streamer).
//! Same cold-start sequence as [`crate::run`].
use std::future::Future;

use lambda_runtime::streaming::{Body, Response};
use lambda_runtime::{Error, LambdaEvent};
use serde::de::DeserializeOwned;

use crate::{clients, config, logging};

pub async fn run_streaming<S, F, Fut, Ev, E>(
    name: &'static str,
    init: impl FnOnce(config::CommonConfig, clients::Clients) -> S,
    handler: F,
) -> Result<(), Error>
where
    S: Clone + Send + Sync + 'static,
    F: Fn(S, LambdaEvent<Ev>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Response<Body>, E>> + Send,
    Ev: DeserializeOwned + Send + 'static,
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
