//! AWS SDK client setup (DynamoDB, S3, STS, Lambda) and the sync/async bridge.
//!
//! TLS uses rustls with the `ring` provider (listed in `native-deps.toml`). The workspace
//! library crates are synchronous behind traits, so the adapters in this crate block on the SDK
//! through [`Bridge`]. Handlers must run library logic inside [`Bridge::blocking`] (a tokio
//! blocking thread); calling an adapter directly on an async worker thread panics.

use std::future::Future;

use aws_config::BehaviorVersion;
use aws_smithy_http_client::tls::{rustls_provider::CryptoMode, Provider};

#[derive(Clone)]
pub struct Clients {
    pub dynamodb: aws_sdk_dynamodb::Client,
    pub s3: aws_sdk_s3::Client,
    pub sts: aws_sdk_sts::Client,
    pub lambda: aws_sdk_lambda::Client,
    pub ssm: aws_sdk_ssm::Client,
    pub bridge: Bridge,
}

impl Clients {
    /// Builds all clients from the Lambda execution environment (region and credentials from the
    /// standard environment). Must be called inside the tokio runtime.
    pub async fn from_env() -> Clients {
        let http = aws_smithy_http_client::Builder::new()
            .tls_provider(Provider::Rustls(CryptoMode::Ring))
            .build_https();
        let conf = aws_config::defaults(BehaviorVersion::latest())
            .http_client(http)
            .load()
            .await;
        Clients {
            dynamodb: aws_sdk_dynamodb::Client::new(&conf),
            s3: aws_sdk_s3::Client::new(&conf),
            sts: aws_sdk_sts::Client::new(&conf),
            lambda: aws_sdk_lambda::Client::new(&conf),
            ssm: aws_sdk_ssm::Client::new(&conf),
            bridge: Bridge::current(),
        }
    }
}

/// Runs futures to completion from a blocking thread.
#[derive(Clone)]
pub struct Bridge {
    handle: tokio::runtime::Handle,
}

impl Bridge {
    /// Captures the current runtime. Panics outside a tokio runtime, like `Handle::current`.
    pub fn current() -> Self {
        Bridge {
            handle: tokio::runtime::Handle::current(),
        }
    }

    /// Blocks on `fut`. Call only from a thread started by [`Bridge::blocking`] or
    /// `spawn_blocking`.
    pub fn run<F: Future>(&self, fut: F) -> F::Output {
        self.handle.block_on(fut)
    }

    /// Runs synchronous library logic on a blocking thread so adapters may call [`Bridge::run`].
    pub async fn blocking<T, F>(f: F) -> Result<T, tokio::task::JoinError>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        tokio::task::spawn_blocking(f).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bridge_runs_async_work_from_a_blocking_thread() {
        let bridge = Bridge::current();
        let v = Bridge::blocking(move || bridge.run(async { 40 + 2 }))
            .await
            .unwrap();
        assert_eq!(v, 42);
    }
}
