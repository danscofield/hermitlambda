//! Proxy entry point. Port of `examples/screenshot-tenant/proxy/src/main.ts`.
//! Fails closed on an empty or malformed allowlist or port list (R-PRX-02).

use std::net::TcpListener;
use std::process::ExitCode;
use std::sync::Arc;

use hermit_proxy::allowlist::DomainAllowlist;
use hermit_proxy::connect::{serve_logged, Config, SystemResolver, TcpConnector};
use hermit_proxy::limits::{ConnLimiter, Limits};
use hermit_proxy::log::{Entry, Event, Logger, StdoutLogger};

fn run() -> Result<(), String> {
    let domains = std::env::var("ALLOWED_DOMAINS").unwrap_or_default();
    let allowlist = DomainAllowlist::new(domains.split(',')).map_err(|e| e.to_string())?;
    let ports_raw = std::env::var("ALLOWED_PORTS").unwrap_or_else(|_| "443".to_owned());
    let ports = ports_raw
        .split(',')
        .map(|p| p.trim().parse::<u16>().ok().filter(|p| *p >= 1))
        .collect::<Option<Vec<u16>>>()
        .ok_or("ALLOWED_PORTS must be a comma-separated list of ports")?;
    let port = std::env::var("PORT")
        .ok()
        .map_or(Ok(3128), |p| p.parse::<u16>())
        .map_err(|e| e.to_string())?;

    // A malformed limit is a startup error, never a silently missing limit (R-PRX-08).
    let limits = Limits::from_lookup(|n| std::env::var(n).ok())?;
    let limiter = ConnLimiter::new(limits.max_connections);
    let connect_timeout = limits.connect_timeout;
    let cfg = Arc::new(Config::new(allowlist, ports).with_limits(limits));
    let listener = TcpListener::bind(("0.0.0.0", port)).map_err(|e| e.to_string())?;
    for stream in listener.incoming().flatten() {
        let Some(permit) = limiter.try_acquire() else {
            let mut e = Entry::new(Event::Deny, "connection-limit");
            e.peer = stream.peer_addr().ok().map(|a| a.to_string());
            StdoutLogger.log(&e);
            continue;
        };
        let cfg = Arc::clone(&cfg);
        std::thread::spawn(move || {
            let _permit = permit;
            let connector = TcpConnector {
                timeout: connect_timeout,
            };
            serve_logged(stream, &cfg, &SystemResolver, &connector, &StdoutLogger);
        });
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
