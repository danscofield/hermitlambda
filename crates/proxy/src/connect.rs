//! CONNECT handling and check ordering (R-PRX-01, 03, 04, 05, 06, 07).
//!
//! Port of the request path in `examples/screenshot-tenant/proxy/src/proxy.ts`. The decision
//! logic is generic over [`Resolver`] and [`Connector`] so it can be tested without sockets.
//!
//! Order of checks, none of which may be skipped or reordered:
//! 1. request is `CONNECT`, authority is not an IP literal, host is valid and allowlisted,
//!    port is allowed;
//! 2. the proxy resolves the host itself and every address must be public;
//! 3. `200` is sent, the ClientHello is read, ECH/ESNI refused, SNI must equal the host;
//! 4. only then is an upstream connection opened, to the vetted address (no second lookup).
//!
//! Tunnelled bytes are only forwarded; the buffered ClientHello is replayed unmodified.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use crate::allowlist::{normalize_host, DomainAllowlist};
use crate::ip::is_public_ip;
use crate::limits::Limits;
use crate::log::{Entry, Event, Logger};
use crate::relay;
use crate::sni::{parse_client_hello, ClientHelloResult, MAX_RECORD};

/// Default maximum size of the CONNECT header block (see [`Limits::max_header_bytes`]).
pub const MAX_HEADER_BYTES: usize = 8192;
/// Maximum buffered ClientHello (record header plus record).
pub const MAX_HELLO_BYTES: usize = 5 + MAX_RECORD;

/// A refusal. `status == 0` means the connection is closed without an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deny {
    pub status: u16,
    pub reason: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub sni: Option<String>,
    /// Resolved address that caused the refusal, when there is one.
    pub ip: Option<IpAddr>,
}

impl Deny {
    fn new(status: u16, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: reason.into(),
            host: None,
            port: None,
            sni: None,
            ip: None,
        }
    }
    fn at(mut self, host: &str, port: u16) -> Self {
        self.host = Some(host.to_owned());
        self.port = Some(port);
        self
    }
    /// Status line to send for this refusal, if any.
    #[must_use]
    pub fn response(&self) -> Option<String> {
        if self.status == 0 {
            return None;
        }
        let text = match self.status {
            400 => "Bad Request",
            403 => "Forbidden",
            405 => "Method Not Allowed",
            502 => "Bad Gateway",
            _ => "Error",
        };
        Some(format!(
            "HTTP/1.1 {} {text}\r\nConnection: close\r\n\r\n",
            self.status
        ))
    }
}

/// DNS resolution performed by the proxy itself.
pub trait Resolver {
    fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>>;
}

/// Opens upstream connections. Called only with an already vetted address.
pub trait Connector {
    type Stream: Read + Write;
    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Stream>;
}

/// System resolver (`getaddrinfo`).
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str) -> io::Result<Vec<IpAddr>> {
        use std::net::ToSocketAddrs;
        Ok((host, 0).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
}

/// Plain TCP connector with a connect timeout.
pub struct TcpConnector {
    pub timeout: std::time::Duration,
}

impl Connector for TcpConnector {
    type Stream = std::net::TcpStream;
    fn connect(&self, addr: SocketAddr) -> io::Result<Self::Stream> {
        let s = std::net::TcpStream::connect_timeout(&addr, self.timeout)?;
        s.set_nodelay(true)?;
        Ok(s)
    }
}

/// Static configuration for the decision path.
#[derive(Debug, Clone)]
pub struct Config {
    pub allowlist: DomainAllowlist,
    pub allowed_ports: Vec<u16>,
    pub limits: Limits,
}

impl Config {
    #[must_use]
    pub fn new(allowlist: DomainAllowlist, allowed_ports: Vec<u16>) -> Self {
        Self {
            allowlist,
            allowed_ports,
            limits: Limits::default(),
        }
    }

    /// Replaces the resource limits.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
}

/// A fully vetted tunnel, ready to splice.
pub struct Established<S> {
    pub upstream: S,
    pub host: String,
    pub port: u16,
    pub ip: IpAddr,
    pub sni: String,
    /// The client's buffered bytes (ClientHello and anything after it), to be written upstream
    /// unchanged before splicing.
    pub first_bytes: Vec<u8>,
}

/// Parses the CONNECT request line into `(host, port)` where host is not yet normalized.
pub fn parse_connect(line: &str) -> Result<(String, u16), Deny> {
    let mut parts = line.split(' ');
    let (method, authority, version, extra) =
        (parts.next(), parts.next(), parts.next(), parts.next());
    let authority = match (method, authority, version, extra) {
        (Some("CONNECT"), Some(a), Some("HTTP/1.1" | "HTTP/1.0"), None) if !a.is_empty() => a,
        _ => return Err(Deny::new(405, "method-not-allowed")),
    };
    if authority.starts_with('[') {
        return Err(Deny::new(403, "ip-literal-not-allowed"));
    }
    let colon = match authority.rfind(':') {
        Some(i) if i > 0 => i,
        _ => return Err(Deny::new(400, "missing-port")),
    };
    let port_text = &authority[colon + 1..];
    if port_text.is_empty() || port_text.len() > 5 || !port_text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Deny::new(400, "bad-port"));
    }
    match port_text.parse::<u16>() {
        Ok(p) if p >= 1 => Ok((authority[..colon].to_owned(), p)),
        _ => Err(Deny::new(400, "bad-port")),
    }
}

/// Host and port checks (R-PRX-03). Returns the normalized host.
pub fn check_target(cfg: &Config, host: &str, port: u16) -> Result<String, Deny> {
    let Some(norm) = normalize_host(host) else {
        let mut d = Deny::new(403, "bad-host");
        d.host = Some(truncate(host));
        return Err(d);
    };
    if !cfg.allowlist.matches(&norm) {
        return Err(Deny::new(403, "host-not-allowed").at(&norm, port));
    }
    if !cfg.allowed_ports.contains(&port) {
        return Err(Deny::new(403, "port-not-allowed").at(&norm, port));
    }
    Ok(norm)
}

/// Address vetting (R-PRX-04). Every address must be public. Prefers IPv4, as the TS version.
pub fn vet_addresses(addrs: &[IpAddr], host: &str, port: u16) -> Result<IpAddr, Deny> {
    if addrs.is_empty() {
        return Err(Deny::new(502, "dns-empty").at(host, port));
    }
    if let Some(bad) = addrs.iter().find(|a| !is_public_ip(**a)) {
        let mut d = Deny::new(403, "address-not-allowed").at(host, port);
        d.ip = Some(*bad);
        return Err(d);
    }
    Ok(addrs
        .iter()
        .copied()
        .find(IpAddr::is_ipv4)
        .unwrap_or(addrs[0]))
}

/// ClientHello checks (R-PRX-05). Returns the normalized SNI.
pub fn check_hello(result: ClientHelloResult, host: &str, port: u16) -> Result<String, Deny> {
    match result {
        ClientHelloResult::NeedMore => {
            Err(Deny::new(0, "bad-client-hello:incomplete").at(host, port))
        }
        ClientHelloResult::Invalid(r) => {
            Err(Deny::new(0, format!("bad-client-hello:{r}")).at(host, port))
        }
        ClientHelloResult::Ok { ech: true, .. } => {
            Err(Deny::new(0, "ech-not-allowed").at(host, port))
        }
        ClientHelloResult::Ok { sni: None, .. } => Err(Deny::new(0, "sni-missing").at(host, port)),
        ClientHelloResult::Ok { sni: Some(raw), .. } => match normalize_host(&raw) {
            Some(s) if s == host => Ok(s),
            _ => {
                let mut d = Deny::new(0, "sni-mismatch").at(host, port);
                d.sni = Some(truncate(&raw));
                Err(d)
            }
        },
    }
}

fn truncate(s: &str) -> String {
    match s.char_indices().nth(128) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s.to_owned(),
    }
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// Called before each blocking read with the time left in the current phase, so a real socket
/// can be given a matching read timeout.
type Arm<'a, S> = &'a mut dyn FnMut(&mut S, Duration);

/// Time left of `limit` since `start`, or `None` when it has run out.
fn remaining(start: Instant, limit: Duration) -> Option<Duration> {
    limit.checked_sub(start.elapsed()).filter(|d| !d.is_zero())
}

/// Reads until the end of the header block. Returns the request line and any bytes read past it.
/// `limits.header_timeout` bounds the whole header, not each read.
fn read_head<S: Read>(
    client: &mut S,
    limits: &Limits,
    arm: Arm<'_, S>,
) -> Result<(String, Vec<u8>), Deny> {
    let start = Instant::now();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            let line_end = find(&buf, b"\r\n").unwrap_or(end);
            let line: String = buf[..line_end].iter().map(|&b| char::from(b)).collect();
            return Ok((line, buf[end + 4..].to_vec()));
        }
        if buf.len() > limits.max_header_bytes {
            return Err(Deny::new(400, "header-too-large"));
        }
        let Some(left) = remaining(start, limits.header_timeout) else {
            return Err(Deny::new(0, "header-timeout"));
        };
        arm(client, left);
        match client.read(&mut chunk) {
            Ok(0) => return Err(Deny::new(0, "closed-before-request")),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if is_timeout(&e) => {
                if remaining(start, limits.header_timeout).is_none() {
                    return Err(Deny::new(0, "header-timeout"));
                }
            }
            Err(_) => return Err(Deny::new(0, "closed-before-request")),
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Buffers the first TLS record. Returns the parse result and all bytes read.
/// `limits.hello_timeout` bounds the whole ClientHello, not each read.
fn read_hello<S: Read>(
    client: &mut S,
    mut buf: Vec<u8>,
    host: &str,
    port: u16,
    limits: &Limits,
    arm: Arm<'_, S>,
) -> Result<(ClientHelloResult, Vec<u8>), Deny> {
    let start = Instant::now();
    let mut chunk = [0u8; 4096];
    loop {
        let result = parse_client_hello(&buf);
        match result {
            ClientHelloResult::NeedMore => {
                if buf.len() > MAX_HELLO_BYTES {
                    return Err(Deny::new(0, "hello-too-large").at(host, port));
                }
            }
            other => return Ok((other, buf)),
        }
        let Some(left) = remaining(start, limits.hello_timeout) else {
            return Err(Deny::new(0, "hello-timeout").at(host, port));
        };
        arm(client, left);
        match client.read(&mut chunk) {
            Ok(0) => return Err(Deny::new(0, "closed-before-hello").at(host, port)),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if is_timeout(&e) => {
                if remaining(start, limits.hello_timeout).is_none() {
                    return Err(Deny::new(0, "hello-timeout").at(host, port));
                }
            }
            Err(_) => return Err(Deny::new(0, "closed-before-hello").at(host, port)),
        }
    }
}

/// Runs every check in order and, only if all pass, opens the upstream connection. On refusal
/// the HTTP response (if any) has NOT been written; the caller sends [`Deny::response`] only
/// when nothing was yet written. The `200` is written here, so for denials after the
/// acknowledgement the status is 0 and the caller just closes.
pub fn negotiate<S, R, C>(
    client: &mut S,
    cfg: &Config,
    resolver: &R,
    connector: &C,
) -> Result<Established<C::Stream>, Deny>
where
    S: Read + Write,
    R: Resolver,
    C: Connector,
{
    negotiate_with(client, cfg, resolver, connector, &mut |_, _| {})
}

/// As [`negotiate`], with `arm` called before every client read with the time left in the current
/// phase. The header and ClientHello timeouts are enforced from elapsed time either way; `arm`
/// lets a socket wake up when they expire.
pub fn negotiate_with<S, R, C>(
    client: &mut S,
    cfg: &Config,
    resolver: &R,
    connector: &C,
    arm: Arm<'_, S>,
) -> Result<Established<C::Stream>, Deny>
where
    S: Read + Write,
    R: Resolver,
    C: Connector,
{
    // 1. Request, host, port.
    let (line, rest) = read_head(client, &cfg.limits, &mut *arm)?;
    let (raw_host, port) = parse_connect(&line)?;
    let host = check_target(cfg, &raw_host, port)?;

    // 2. Own DNS resolution and address vetting.
    let addrs = resolver
        .resolve(&host)
        .map_err(|_| Deny::new(502, "dns-failed").at(&host, port))?;
    let ip = vet_addresses(&addrs, &host, port)?;

    // 3. Acknowledge, then inspect the ClientHello before any upstream connection.
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .and_then(|()| client.flush())
        .map_err(|_| Deny::new(0, "client-write-failed").at(&host, port))?;
    let (parsed, first_bytes) = read_hello(client, rest, &host, port, &cfg.limits, arm)?;
    let sni = check_hello(parsed, &host, port)?;

    // 4. Connect to the vetted address only.
    let upstream = connector
        .connect(SocketAddr::new(ip, port))
        .map_err(|_| Deny::new(0, "upstream-connect-failed").at(&host, port))?;
    Ok(Established {
        upstream,
        host,
        port,
        ip,
        sni,
        first_bytes,
    })
}

fn deny_entry(d: &Deny, peer: &str) -> Entry {
    let mut e = Entry::new(Event::Deny, d.reason.clone());
    e.host.clone_from(&d.host);
    e.port = d.port;
    e.sni.clone_from(&d.sni);
    e.addr = d.ip.map(|i| i.to_string());
    e.peer = Some(peer.to_owned());
    e
}

/// Handles a TCP client end to end: negotiate, send any refusal, then relay bytes unchanged under
/// the configured limits. Logs one entry for the allow or deny decision and, after an allow, one
/// for the close. Never logs tunnelled bytes.
pub fn serve_logged<R, C>(
    mut client: std::net::TcpStream,
    cfg: &Config,
    resolver: &R,
    connector: &C,
    logger: &dyn Logger,
) where
    R: Resolver,
    C: Connector<Stream = std::net::TcpStream>,
{
    let peer = client
        .peer_addr()
        .map_or_else(|_| "unknown".to_owned(), |a| a.to_string());
    let _ = client.set_nodelay(true);
    let mut arm = |s: &mut std::net::TcpStream, left: Duration| {
        let _ = s.set_read_timeout(Some(left));
    };
    let est = match negotiate_with(&mut client, cfg, resolver, connector, &mut arm) {
        Ok(e) => e,
        Err(d) => {
            if let Some(resp) = d.response() {
                let _ = client.write_all(resp.as_bytes());
            }
            logger.log(&deny_entry(&d, &peer));
            return;
        }
    };
    let Established {
        mut upstream,
        host,
        port,
        ip,
        sni,
        first_bytes,
    } = est;
    let mut base = Entry::new(Event::Allow, "allowed");
    base.host = Some(host);
    base.port = Some(port);
    base.sni = Some(sni);
    base.addr = Some(ip.to_string());
    base.peer = Some(peer);
    logger.log(&base);

    let mut close = Entry {
        event: Event::Close,
        ..base
    };
    if upstream.write_all(&first_bytes).is_err() {
        close.reason = "upstream-write-failed".to_owned();
        logger.log(&close);
        return;
    }
    let report = relay::relay(client, upstream, &cfg.limits, first_bytes.len() as u64);
    close.reason = report.reason.to_owned();
    close.bytes_up = report.bytes_up;
    close.bytes_down = report.bytes_down;
    logger.log(&close);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::io::Cursor;

    struct Duplex {
        input: Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Duplex {
        fn new(data: Vec<u8>) -> Self {
            Self {
                input: Cursor::new(data),
                output: Vec::new(),
            }
        }
    }
    impl Read for Duplex {
        fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.output.write(b)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct FakeResolver {
        addrs: Vec<IpAddr>,
        calls: RefCell<u32>,
    }
    impl Resolver for FakeResolver {
        fn resolve(&self, _: &str) -> io::Result<Vec<IpAddr>> {
            *self.calls.borrow_mut() += 1;
            Ok(self.addrs.clone())
        }
    }

    struct FakeConnector {
        connected: RefCell<Vec<SocketAddr>>,
    }
    impl Connector for FakeConnector {
        type Stream = Duplex;
        fn connect(&self, addr: SocketAddr) -> io::Result<Duplex> {
            self.connected.borrow_mut().push(addr);
            Ok(Duplex::new(Vec::new()))
        }
    }

    fn cfg() -> Config {
        Config::new(
            DomainAllowlist::new(["example.com", "*.cdn.example.org"]).unwrap(),
            vec![443],
        )
    }

    /// Builds a minimal ClientHello record with an optional SNI and optional extra extension.
    fn hello(sni: Option<&str>, ech: bool) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(n) = sni {
            let name = n.as_bytes();
            let mut e = Vec::new();
            e.extend(((name.len() + 3) as u16).to_be_bytes());
            e.push(0);
            e.extend((name.len() as u16).to_be_bytes());
            e.extend(name);
            exts.extend(0u16.to_be_bytes());
            exts.extend((e.len() as u16).to_be_bytes());
            exts.extend(e);
        }
        if ech {
            exts.extend(0xfe0du16.to_be_bytes());
            exts.extend(0u16.to_be_bytes());
        }
        let mut body = vec![3, 3];
        body.extend([0u8; 32]);
        body.push(0);
        body.extend(2u16.to_be_bytes());
        body.extend([0x13, 0x01]);
        body.extend([1, 0]);
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);
        let mut hs = vec![1];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(body);
        let mut rec = vec![22, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        rec
    }

    fn run(
        req: &str,
        hello_bytes: Vec<u8>,
        addrs: &[&str],
    ) -> (Result<Established<Duplex>, Deny>, Duplex, u32, usize) {
        let mut data = req.as_bytes().to_vec();
        data.extend(hello_bytes);
        let mut client = Duplex::new(data);
        let r = FakeResolver {
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
            calls: RefCell::new(0),
        };
        let c = FakeConnector {
            connected: RefCell::new(Vec::new()),
        };
        let res = negotiate(&mut client, &cfg(), &r, &c);
        let calls = *r.calls.borrow();
        let conns = c.connected.borrow().len();
        (res, client, calls, conns)
    }

    const OK_REQ: &str = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";

    #[test]
    fn happy_path_connects_to_vetted_ip_and_keeps_hello_intact() {
        let h = hello(Some("Example.COM"), false);
        let (res, client, dns, conns) = run(OK_REQ, h.clone(), &["93.184.216.34"]);
        let est = res.ok().unwrap();
        assert_eq!(est.first_bytes, h);
        assert_eq!(est.ip, "93.184.216.34".parse::<IpAddr>().unwrap());
        assert_eq!((dns, conns), (1, 1));
        assert!(client.output.starts_with(b"HTTP/1.1 200"));
    }

    fn denied(req: &str, h: Vec<u8>, addrs: &[&str]) -> (Deny, Duplex, u32, usize) {
        let (res, client, dns, conns) = run(req, h, addrs);
        (res.err().expect("must deny"), client, dns, conns)
    }

    #[test]
    fn non_connect_is_refused_with_405() {
        let (d, _, dns, conns) = denied("GET http://example.com/ HTTP/1.1\r\n\r\n", vec![], &[]);
        assert_eq!((d.status, d.reason.as_str()), (405, "method-not-allowed"));
        assert_eq!((dns, conns), (0, 0));
    }

    #[test]
    fn host_ip_literal_and_port_refused_before_dns() {
        for (req, reason) in [
            ("CONNECT evil.test:443 HTTP/1.1\r\n\r\n", "host-not-allowed"),
            ("CONNECT 1.2.3.4:443 HTTP/1.1\r\n\r\n", "bad-host"),
            (
                "CONNECT [::1]:443 HTTP/1.1\r\n\r\n",
                "ip-literal-not-allowed",
            ),
            (
                "CONNECT example.com:8443 HTTP/1.1\r\n\r\n",
                "port-not-allowed",
            ),
            ("CONNECT example.com HTTP/1.1\r\n\r\n", "missing-port"),
            ("CONNECT example.com:99999 HTTP/1.1\r\n\r\n", "bad-port"),
        ] {
            let (d, _, dns, conns) = denied(req, vec![], &["93.184.216.34"]);
            assert_eq!(d.reason, reason, "{req}");
            assert_eq!((dns, conns), (0, 0));
        }
    }

    #[test]
    fn any_non_public_address_refuses_without_ack_or_connect() {
        let (d, client, _, conns) = denied(
            OK_REQ,
            hello(Some("example.com"), false),
            &["93.184.216.34", "169.254.169.254"],
        );
        assert_eq!(d.reason, "address-not-allowed");
        assert!(client.output.is_empty());
        assert_eq!(conns, 0);
    }

    #[test]
    fn empty_dns_answer_is_refused() {
        let (d, _, _, conns) = denied(OK_REQ, vec![], &[]);
        assert_eq!((d.status, d.reason.as_str()), (502, "dns-empty"));
        assert_eq!(conns, 0);
    }

    #[test]
    fn hello_failures_never_connect_upstream() {
        let cases: Vec<(Vec<u8>, &str)> = vec![
            (hello(None, false), "sni-missing"),
            (hello(Some("other.example.com"), false), "sni-mismatch"),
            (hello(Some("example.com"), true), "ech-not-allowed"),
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), "bad-client-hello"),
            (vec![], "closed-before-hello"),
            (
                hello(Some("example.com"), false)[..20].to_vec(),
                "closed-before-hello",
            ),
        ];
        for (h, reason) in cases {
            let (d, _, _, conns) = denied(OK_REQ, h, &["93.184.216.34"]);
            assert!(d.reason.starts_with(reason), "{} vs {reason}", d.reason);
            assert_eq!(d.status, 0);
            assert_eq!(conns, 0);
        }
    }

    #[test]
    fn oversized_header_refused() {
        let req = format!(
            "CONNECT example.com:443 HTTP/1.1\r\nX: {}",
            "a".repeat(9000)
        );
        let (d, _, _, _) = denied(&req, vec![], &[]);
        assert_eq!(d.reason, "header-too-large");
    }

    #[test]
    fn hello_bytes_sent_with_connect_are_not_lost() {
        let h = hello(Some("example.com"), false);
        let mut data = OK_REQ.as_bytes().to_vec();
        data.extend(&h);
        let mut client = Duplex::new(data);
        let r = FakeResolver {
            addrs: vec!["93.184.216.34".parse().unwrap()],
            calls: RefCell::new(0),
        };
        let c = FakeConnector {
            connected: RefCell::new(Vec::new()),
        };
        let est = negotiate(&mut client, &cfg(), &r, &c).ok().unwrap();
        assert_eq!(est.first_bytes, h);
    }

    /// Reader that never delivers data: each read waits briefly, then reports a timeout.
    struct Stalled;
    impl Read for Stalled {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            std::thread::sleep(Duration::from_millis(10));
            Err(io::ErrorKind::WouldBlock.into())
        }
    }
    impl Write for Stalled {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn header_timeout_is_a_total_deadline() {
        let limits = Limits {
            header_timeout: Duration::from_millis(50),
            ..Limits::default()
        };
        let r = FakeResolver {
            addrs: vec![],
            calls: RefCell::new(0),
        };
        let c = FakeConnector {
            connected: RefCell::new(Vec::new()),
        };
        let d = negotiate(&mut Stalled, &cfg().with_limits(limits), &r, &c)
            .err()
            .unwrap();
        assert_eq!(d.reason, "header-timeout");
    }

    #[test]
    fn hello_timeout_is_independent_of_header_timeout() {
        struct HeaderThenStall(Cursor<Vec<u8>>);
        impl Read for HeaderThenStall {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                match self.0.read(b)? {
                    0 => Stalled.read(b),
                    n => Ok(n),
                }
            }
        }
        impl Write for HeaderThenStall {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let limits = Limits {
            hello_timeout: Duration::from_millis(50),
            ..Limits::default()
        };
        let r = FakeResolver {
            addrs: vec!["93.184.216.34".parse().unwrap()],
            calls: RefCell::new(0),
        };
        let c = FakeConnector {
            connected: RefCell::new(Vec::new()),
        };
        let mut s = HeaderThenStall(Cursor::new(OK_REQ.as_bytes().to_vec()));
        let d = negotiate(&mut s, &cfg().with_limits(limits), &r, &c)
            .err()
            .unwrap();
        assert_eq!(d.reason, "hello-timeout");
        assert!(c.connected.borrow().is_empty());
    }

    #[test]
    fn deny_is_logged_once_with_metadata_only() {
        use crate::log::MemoryLogger;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut c = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (srv, _) = l.accept().unwrap();
        c.write_all(b"CONNECT evil.test:443 HTTP/1.1\r\n\r\n")
            .unwrap();
        let r = FakeResolver {
            addrs: vec![],
            calls: RefCell::new(0),
        };
        struct NoConn;
        impl Connector for NoConn {
            type Stream = std::net::TcpStream;
            fn connect(&self, _: SocketAddr) -> io::Result<Self::Stream> {
                Err(io::ErrorKind::Other.into())
            }
        }
        let log = MemoryLogger::default();
        serve_logged(srv, &cfg(), &r, &NoConn, &log);
        let e = log.entries.lock().unwrap();
        assert_eq!(e.len(), 1);
        assert_eq!(
            (e[0].event, e[0].reason.as_str()),
            (Event::Deny, "host-not-allowed")
        );
        assert_eq!(e[0].host.as_deref(), Some("evil.test"));
    }
}
