# Egress proxy design

The egress proxy (`crates/proxy`, binary `hermit-proxy`) is the only way the screenshot tenant
reaches the internet. It is framework code, written in Rust with `unsafe_code = "forbid"`, and it
replaces an earlier TypeScript prototype that served as its behavioral reference. It is generic: any
tenant with `network = egress-filtered` gets the same proxy with its own allowlist. This document
describes it from the screenshot service's point of view. The tenant side is in `design.md`.

## 1. Purpose and non-goals

The proxy enforces where a compromised tenant may connect. It does so without decrypting traffic.

It does not inspect HTTP, filter content, or see the HTTP `Host` header inside TLS. It cannot stop a
server that hosts several sites at one address from serving an unlisted site under a listed name.
Allowlist only operators who serve nothing else.

## 2. Placement

```
tenant Lambda (isolated subnet)
  -> TLS forwarder in the tenant process
  -> interface endpoint (PrivateLink), security group allows TCP 3128 only
  -> network load balancer
  -> Fargate task, hermit-proxy (2 tasks, 2 availability zones)
  -> internet, public addresses only
```

The proxy lives in its own VPC. The tenant VPC has no route to the internet, and DNS Firewall
blocks every name except S3 and the proxy endpoint, so a tenant that ignores the proxy has nowhere
to go.

## 3. Check order

For every connection, in this order. Failing any check closes the connection, logs the reason, and
makes no upstream connection:

1. **Request.** The CONNECT header block must fit in 8192 bytes by default and arrive within the
   header timeout. Only the `CONNECT` method is accepted.
2. **Host.** The host must match the allowlist. Entries are exact names or wildcard subdomains with
   at least two labels after the wildcard, so `*.com` is invalid. The list must be non-empty and
   well formed, or the proxy refuses to start. IP literals are refused.
3. **Port.** Only the configured ports, `443` by default.
4. **Resolution.** The proxy resolves the name itself and requires every returned address to be
   public. It rejects private, loopback, link-local (including the instance metadata address),
   carrier-grade NAT, multicast, reserved, documentation and IPv4-mapped ranges. The tenant's own
   DNS answer is never used.
5. **Tunnel start.** It sends `200` to the client.
6. **ClientHello.** It reads the whole TLS ClientHello within the hello timeout. An unparseable
   hello, a missing SNI, or an SNI that differs from the CONNECT host closes the connection. Any
   Encrypted Client Hello extension, and the legacy encrypted-SNI extension, are refused because the
   SNI cannot be checked.
7. **Connect.** Only now does it open the upstream connection, to the address it vetted in step 4.
   Then it relays bytes both ways without decrypting or changing them.

Because the proxy checks the address it connects to, a name that resolves to an internal address, or
that changes its answer between lookup and connect, cannot reach an internal target.

## 4. Resource limits

Each limit is separate. A breach closes only the affected connection with its own reason. A set but
malformed or zero value is a startup error, so the proxy never runs without a limit.

| Limit | Variable | Default |
|-------|----------|---------|
| CONNECT header size | `LIMIT_HEADER_BYTES` | 8192 bytes |
| Header timeout | `LIMIT_HEADER_TIMEOUT_MS` | 10 s |
| ClientHello timeout | `LIMIT_HELLO_TIMEOUT_MS` | 10 s |
| Upstream connect timeout | `LIMIT_CONNECT_TIMEOUT_MS` | 10 s |
| Idle time | `LIMIT_IDLE_TIMEOUT_MS` | 60 s |
| Connection duration | `LIMIT_MAX_DURATION_MS` | 3600 s |
| Bytes per connection, both directions | `LIMIT_MAX_BYTES` | 1 GiB |
| Concurrent connections | `LIMIT_MAX_CONNECTIONS` | 256 |

Other configuration: `ALLOWED_DOMAINS` (no default), `ALLOWED_PORTS` (default `443`) and `PORT`
(default `3128`).

## 5. Logging

One structured log line per allow, deny and close decision: the host, the SNI where known, the
decision, the reason, and byte counts. Never payload. The log group is the main diagnostic for the
screenshot tenant, whose own role cannot write logs. Alarms count proxy denies.

## 6. Parsers and testing

- **Modules.** `allowlist.rs`, `ip.rs`, `sni.rs`, `connect.rs`, `relay.rs`, `limits.rs`, `log.rs`.
- **Fuzzing.** `crates/proxy/fuzz` has `cargo-fuzz` targets for the ClientHello parser, the
  allowlist parser and the CONNECT request parser. It is a separate workspace. Run
  `cargo +nightly fuzz run client_hello` from `crates/proxy`.
- **Property tests.** The allowlist parser, SNI gating, host, port and address gating, and the
  resource limits each have a property test. A connection reaches upstream if and only if every
  check passes.
- **Local end to end.** Tests connect through the proxy to a local upstream and confirm that denied
  requests never reach it.
- **Live.** Task 13.7 ran the real path. An allowlisted host was allowed with its SNI logged, and a
  host outside the allowlist was denied with `host-not-allowed`. Task 13.5 confirmed from inside the
  tenant VPC that the proxy endpoint accepts port 3128 but not 443 or 22.

## 7. Why the tenant needs a forwarder

The proxy refuses ECH. Chrome's headless shell in the screenshot tenant always sends a GREASE ECH
extension, so a direct connection fails. The tenant runs a small forwarder in its own process that
terminates Chrome's TLS and opens a fresh connection through the proxy with a plain SNI. The proxy
is unchanged by this and still decrypts nothing. Details are in `design.md`, section 6.

## 8. Packaging and operation

- **Image.** `proxy/Dockerfile` is a multi-stage Rust build with no runtime dependencies. It is built
  for arm64 to match the Fargate task, either locally or in CodeBuild
  (`deploy/build-proxy-image.sh`, see `docs/deployment.md`, section 0b).
- **Availability.** Two tasks across two availability zones. The allowlist is configuration, so
  changing it means redeploying the service.
- **Operations.** Review denies and allowlist changes against the runbooks in `docs/runbooks/`.

## 9. Open items

- The proxy cannot see the HTTP `Host` header. This follows from not decrypting.
- IPv6 was not probed in the live network checks.
- DNS answers come from the proxy VPC's resolver. The only defense against a bad answer is the
  address vetting in section 3.
