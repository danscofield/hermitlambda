# Screenshot service design

The screenshot service is the reference tenant for hermitlambda. It renders a caller-supplied URL
in headless Chrome and returns a PNG. The URL is untrusted and Chrome renders attacker-controlled
pages, so the service is built on the assumption that the browser will be compromised. This
document covers the service. The framework contract it follows is in `/design.md`, and the proxy is
in `proxy-design.md` next to this file.

## 1. What it does

A caller submits `POST /tasks/screenshot` with a JSON body. The service opens the page, waits as
asked, captures a PNG and returns a download URL through `GET /tasks/<id>`.

| Request field | Type | Default | Limit |
|---------------|------|---------|-------|
| `url` | string | required | 2048 characters. `https` only, port 443 only, no credentials, no IP literal, no single-label host |
| `width` | integer | 1280 | 320 to 3840 |
| `height` | integer | 800 | 200 to 4000 |
| `full_page` | boolean | false | Capture height is capped at 16000 px |
| `wait_until` | string | `load` | `load`, `domcontentloaded` or `networkidle2` |
| `delay_ms` | integer | 0 | 0 to 5000 |

The body arrives base64-encoded in the envelope's `input.data_b64`. The PNG is capped at 20 MiB.
Anything outside these limits ends the task as `INVALID_INPUT`.

## 2. Registration

The reference registry entry (`deploy/verify/registry.json`):

| Setting | Value | Why |
|---------|-------|-----|
| `delivery` | `s3` | Results are files, so polling is enough |
| `output_access` | `presigned` | The tenant writes through URLs that each allow one write |
| `credentials` | `none` | The tenant holds no AWS credential. The envelope carries none, and the code that handles the browser never sees one |
| `network` | `egress-filtered` | A browser needs the internet, but only through the proxy |
| `timeout_seconds` | 90 | Navigation plus capture plus upload |
| `max_input_bytes` | 4096 | A URL and a few options |
| `output_keys` | `screenshot.png`, `_status.json` | A fixed key set, so the object count is bounded |
| `extra_error_codes` | `INVALID_URL`, `NAVIGATION_FAILED` | Adds two codes to the fixed set |

The tenant also supports `output_access = scoped`, where the envelope carries a session and a
bucket prefix. That path is covered by unit tests only.

## 3. Components

| Path | Role |
|------|------|
| `tenant/src/handler.ts` | Lambda entry. Orders the checks, claim, work and marker, and classifies errors |
| `tenant/src/envelope.ts` | Validates the whole envelope and decodes the request. Fails closed |
| `tenant/src/url-policy.ts` | Target URL policy and the per-request protocol filter |
| `tenant/src/browser.ts` | Launches Chrome, applies network flags, captures the screenshot |
| `tenant/src/tls-forwarder.ts` | In-process TLS forwarder between Chrome and the egress proxy |
| `tenant/src/output.ts` | Writers for presigned and scoped output |
| `infra/lib/stack.ts` | Tenant stack: function, canary role, VPC, endpoints, DNS Firewall, proxy service, alerts |
| `proxy/Dockerfile` | Builds the Rust proxy from `crates/proxy` |

## 4. Handler flow

```
parse + validate the whole envelope            -> refuse (INVALID_ENVELOPE), no marker
context tenant ID == envelope task_id          -> refuse (TENANT_MISMATCH), no marker
claim _started (create-if-absent)              -> lost claim (DUPLICATE), no marker
decode input, check URL policy                 -> INVALID_INPUT or INVALID_URL
launch Chrome, navigate, capture               -> NAVIGATION_FAILED, TIMEOUT, OUTPUT_TOO_LARGE
upload screenshot.png
write _status.json last                        -> ok, or error with a fixed code
```

Rules the handler keeps:

- **One task per environment.** A module-level flag makes a second invocation in the same
  environment return `ALREADY_USED` without touching anything. The claim covers duplicate delivery
  across environments.
- **Validate before side effects.** The envelope check runs before the context check, and the claim
  runs before the untrusted input is decoded, so a bad request still produces a marker.
- **The input is decoded after the claim.** A malformed body ends as `INVALID_INPUT` in the marker
  rather than as a silent failure.
- **Time budget.** Navigation gets the remaining time minus 15 s reserved for upload and the marker,
  bounded to between 5 s and 60 s. A deadline wrapper turns an overrun into `TIMEOUT`.
- **Error mapping uses the type, never the message.** The only message check is the `net::ERR_`
  prefix that maps to `NAVIGATION_FAILED`. No browser or page text reaches the marker.
- **Output targets.** For presigned output the tenant derives the prefix itself
  (`outputs/screenshot/<task_id>/`) and refuses any target that is not an https S3 URL naming the
  exact key. A claim URL whose signature does not cover `If-None-Match` is refused, and so is a POST
  whose `key` field differs from the expected key.

## 5. Browser confinement

Chrome comes from `@sparticuz/chromium` driven by `puppeteer-core`, in headless shell mode. Chrome
is treated as hostile:

- **Network.** The only proxy is the in-process forwarder on `127.0.0.1`.
  `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1` means Chrome resolves no name at all.
  `--proxy-bypass-list=<-loopback>` sends even loopback names through the forwarder. QUIC is
  disabled.
- **Request filter.** Every request, top-level or subresource, is intercepted. Only `https:`,
  `wss:`, `data:`, `blob:` and `about:` are continued. `file:`, `ftp:`, `chrome:`, `view-source:` and
  plain `http:` are aborted.
- **Downloads** are denied at the browser level, and each task uses a fresh browser context that is
  closed afterwards.
- **Credentials.** The Lambda execution role's key variables are removed from Chrome's environment.
  This is hygiene. The role is a canary and holds only network interface permissions.
- **Isolation.** Each task is a tenant-isolated environment, so a browser that is compromised
  during one task cannot be reached by the next.

## 6. Why there is an in-tenant TLS forwarder

The headless shell in `@sparticuz/chromium` 158 always sends a GREASE Encrypted Client Hello
extension. Disabling the feature by flag has no effect, and only an enterprise policy turns it off,
which the headless shell does not read. The egress proxy refuses every ClientHello that carries ECH,
because it cannot check the SNI of one. Chrome therefore cannot reach the internet through the
proxy directly.

The forwarder resolves this without weakening the proxy:

1. It listens on `127.0.0.1` and is Chrome's only proxy.
2. It terminates Chrome's TLS with a P-256 key generated per launch and held in memory only. Chrome
   trusts exactly that key, through `--ignore-certificate-errors-spki-list`.
3. It accepts only `CONNECT` to a multi-label DNS name on port 443 and forces ALPN to `http/1.1` on
   both sides.
4. It sends `CONNECT host:443` to the egress proxy and opens its own Node TLS session with SNI equal
   to the host. That session carries no ECH.
5. It verifies the origin's certificate against Node's CA store and fails closed with `502` on any
   refusal or verification failure. Chrome reports that as a `net::ERR_` error, which the handler
   maps to `NAVIGATION_FAILED`.

Plaintext exists only inside the tenant process, which already held it. The cost is that origin
certificates are checked against Node's roots and not Chrome's.

## 7. Infrastructure (`infra/lib/stack.ts`)

- **Function.** `PER_TENANT` isolation, `nodejs22.x`, attached to the tenant VPC. Async retries are
  zero, with no destination and no dead-letter queue. A resource policy lets the control plane's
  dispatcher and streamer roles invoke it across accounts.
- **Canary role.** The execution role has only the six VPC network interface actions. It has no
  managed policies and no logging. An event rule alerts on any use of the role by something other
  than the Lambda service, with a configurable baseline exclusion. Failures are diagnosed through
  the marker code, the proxy log and the task record, not tenant logs.
- **VPC.** Isolated subnets with no internet gateway and no NAT. The only routes are the local range
  and the S3 gateway endpoint.
- **S3 endpoint policy.** Allows only `s3:PutObject` on the control-plane bucket's
  `outputs/screenshot/*` (more task types can be added by context). The endpoint ID is exported for
  the control plane's bucket policy.
- **Security group.** Egress is TCP 443 to the S3 prefix list and TCP 3128 to the proxy endpoint's
  security group, nothing else.
- **DNS Firewall.** Allows S3 names, including the regional CNAME that bucket hostnames resolve
  through, and the proxy endpoint's names, then blocks every other name. It fails closed.
- **Proxy service.** The Rust proxy on Fargate in two availability zones behind a network load
  balancer, exposed to the tenant VPC only through a PrivateLink endpoint service. The image is
  built locally or in CodeBuild (`deploy/build-proxy-image.sh`).
- **Parameters.** The allowlist (`allowedDomains`) has no default, so a deployment cannot start
  without one. Account IDs, bucket ARN, invoker role ARNs and region are parameters.

## 8. Output

```
outputs/screenshot/<task_id>/_started        claim, create-if-absent, written first
outputs/screenshot/<task_id>/screenshot.png  the result
outputs/screenshot/<task_id>/_status.json    written last: {"status":"ok"} or an error code
```

After a valid `ok` marker the framework copies `screenshot.png` to the locked results prefix and
returns a presigned GET with `Content-Disposition: attachment`.

Error codes a caller can see: `INVALID_INPUT`, `INVALID_URL`, `NAVIGATION_FAILED`, `TIMEOUT`,
`OUTPUT_TOO_LARGE`, `INTERNAL`.

## 9. Tests and live evidence

| What | Where |
|------|-------|
| Envelope, URL policy, handler ordering, error classification, forwarder | `tenant/test/`, run with `npm run test:tenant` |
| Stack assertions | `infra/test/stack.test.ts`, run with `npm run test:infra` |
| Harness conformance | `conformance/`, driver at `conformance/harnesses/typescript/` |
| Live end to end (A-9) | `deploy/verify/submit_task.py`. An allowlisted page succeeds. A page outside the allowlist ends `NAVIGATION_FAILED`. A plain `http` URL ends `INVALID_URL`. A non-JSON body ends `INVALID_INPUT` |
| Live network checks (A-5), zero-log canary (A-6) | `docs/deployed-verification.md` |

## 10. Limits and open items

- **Host header.** The proxy cannot see the HTTP `Host` header inside TLS. Allowlist only domains
  whose operators serve nothing else.
- **Allowlist scope.** The allowlist applies to every host Chrome contacts, including subresources.
  A page that loads from a second origin needs that origin on the list, otherwise those requests
  fail.
- **Fonts.** The Lambda image has no CJK fonts, so those characters render blank.
- **No tenant logs.** By design. Use the marker, the proxy log and the task record.
- **Block rules checked only in unit tests.** The request filter and download denial have not been
  triggered by a live page.
- **Cold start.** Every task launches Chrome and the forwarder from scratch, because environments
  are never reused.
