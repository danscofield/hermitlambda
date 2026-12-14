# hermitlambda design

This document describes the framework as built and the contract a tenant must follow. It is
tenant-neutral. The reference tenant is described in `examples/screenshot-tenant/docs/`. The
detailed design with correctness properties is `.kiro/specs/tenant-task-runner/design.md`, and the
numbered requirements (R-xxx) are in `.kiro/specs/tenant-task-runner/requirements.md`.

## 1. Goals and threat model

The workload is dangerous and its input is untrusted. The framework assumes the tenant code can be
fully compromised by one task's input. The design goal is that a compromised tenant obtains nothing
beyond that one task's own output prefix, for at most `timeout_seconds`, and cannot affect any other
task, tenant, caller or the control plane.

What the framework enforces, and does not leave to tenant cooperation:

- One execution environment per task (tenant isolation, tenant ID = task ID).
- A network path sized to the task type (none, or filtered egress).
- Credentials and presigned targets limited to one task's prefix, with a short lifetime.
- Results exposed only from a prefix the tenant cannot write, after the task ends.
- No secrets, presigned URLs or caller input in logs, the task store or API responses.

What it does not do: inspect or sanitize tenant output, decrypt tenant network traffic, or make a
tenant's own logic safe. Anything a tenant is allowed to reach, a compromised tenant can use.

## 2. Components

```
Caller --SigV4--> Task API --> Task store (DynamoDB, TTL)
                    |
        s3 delivery |                stream delivery
                    v                       v
               Dispatcher               Streamer
                    \                      /
                     +--> CVM --> Hook (Lambda) --> STS AssumeRole(base role)
                     |
                     v
              Tenant function (PER_TENANT) --> Output bucket  outputs/<type>/<task_id>/
                     |   (egress-filtered only)        |
                     v                                 | S3 event on _status.json
               Egress proxy                            v
                                                 Status updater --> Finalizer --> results/ prefix
                                                 Sweeper (schedule) --> Finalizer
```

| Component | Role | Crate or path |
|-----------|------|---------------|
| Task API | SigV4 only. `POST /tasks/<type>`, `GET /tasks/<id>`. Authorizes per task type, validates, assigns the task ID, shapes responses | `crates/api`, handler `crates/handlers/src/bin/api.rs` |
| Registry | Parses and validates task type configuration as a whole | `crates/registry` |
| Task store | DynamoDB. Monotonic state machine, owner, hook audit, TTL. Never credentials, URLs or input | `crates/store`, `crates/lambda-common/src/dynamo.rs` |
| CVM | The only caller of `sts:AssumeRole` on base roles. Composes the session policy and presigned targets | `crates/cvm` |
| Hook | Optional scope-down Lambda. Returns extra policy and tags for a task | `crates/hooks` |
| Dispatcher | Builds the envelope and invokes the tenant asynchronously | `crates/dispatcher` |
| Streamer | Invokes with response streaming and forwards bytes with a fixed buffer | `crates/streamer` |
| Status updater | Validates `_status.json` markers, triggers the finalizer | `crates/finalization` |
| Finalizer | Bounded copy of output to the locked results prefix, then the final state | `crates/finalization` |
| Sweeper | Ends tasks that stayed `RUNNING` past their timeout | `crates/finalization` |
| Egress proxy | CONNECT allowlist proxy with SNI check, no decryption | `crates/proxy` |

All framework code is Rust with `unsafe_code = "forbid"`, checked by the build. Each Lambda is a
`provided.al2023` arm64 binary built from `crates/handlers`. The library crates hold the logic and
take their AWS access through traits, so the logic is tested against fakes. `crates/lambda-common`
holds the AWS SDK adapters.

## 3. Task type configuration

A task type is one registry entry (`crates/registry`). The settings are:

| Field | Values | Meaning |
|-------|--------|---------|
| `function` | Lambda ARN | The tenant function. Must exist, be created with `PER_TENANT` isolation, have a timeout of at least `timeout_seconds`, and use no function URL, provisioned concurrency or SnapStart. The account comes from the ARN |
| `delivery` | `s3`, `stream` | Poll for results, or receive bytes on the original connection |
| `output_access` | `presigned`, `scoped`, `none` | How the tenant writes output and the claim object |
| `credentials` | `none`, `scoped` | Whether the tenant also gets AWS credentials |
| `network` | `none`, `egress-filtered` | Network path |
| `input_mode` | `inline`, `s3` | Input inside the envelope, or a presigned GET of an uploaded object |
| `timeout_seconds`, `max_input_bytes` | numbers | Task limits |
| `base_role`, `output_bucket` | ARNs | Required when `output_access` is not `none` or credentials are `scoped` |
| `scope_down`, `scope_down_config`, `pass_input` | hook selector, JSON, bool | Required when credentials are `scoped`. `pass_input` is false unless set |
| `output_keys` | names | Fixed output object names (a fixed set must include `_status.json`). Empty means a prefix output |
| `max_stream_bytes`, `idle_timeout_seconds` | numbers | Required for stream delivery |
| `extra_error_codes` | codes | Task-specific additions to the fixed error-code set |

`output_access` and `credentials` are independent. `output_access` covers the claim, output objects
and the completion marker. `credentials` covers anything else the tenant calls in AWS. Prefer
`output_access = presigned` with `credentials = none`: the tenant then holds no AWS credential at
all, only URLs that each allow one write.

`validate_registry` checks every entry against these rules and returns all errors or a complete
registry. Nothing deploys from a partly valid file.

## 4. Task lifecycle

States: `PENDING`, `RUNNING`, then one terminal state of `SUCCEEDED`, `FAILED`, `TIMED_OUT`,
`CLIENT_DISCONNECTED` or `UNKNOWN`. Transitions are conditional writes that only move forward. A
terminal state never changes, so a late marker or stream event is ignored.

### S3 delivery

1. The API rejects unknown or unauthorized task types and oversized input before any other call.
   It generates the `task_id` (UUIDv4, never taken from the caller), records `PENDING`, and
   returns 202.
2. The dispatcher asks the CVM for a session or presigned targets when the task type needs them.
3. It builds the envelope and invokes the tenant asynchronously with `TenantId = task_id`. The task
   becomes `RUNNING` only when Lambda returns 202. Otherwise the task fails and the tenant ID is
   retired.
4. The tenant claims, works and writes `_status.json` last.
5. The status updater accepts a marker only if the key is exactly
   `outputs/<task_type>/<uuid>/_status.json`, the task exists and is `RUNNING`, the size is within a
   cap and the content matches the schema.
6. The finalizer copies the output to the results prefix, excluding `_started` and `_status.json`,
   and bounded by size and object-count limits. The task stays `RUNNING` during the copy. It becomes
   `SUCCEEDED` after, or `FAILED` if the copy fails or the marker reports an error. No result URL is
   issued before then.
7. The sweeper finalizes tasks that stayed `RUNNING` past `timeout_seconds` plus a margin as
   `TIMED_OUT`, or `UNKNOWN` when the cause is unclear.

### Stream delivery

The streamer sends `task_id` first, then forwards the tenant's bytes through a fixed-size buffer
with backpressure. It stops at `max_stream_bytes`, `idle_timeout_seconds` or `timeout_seconds`. The
terminal event sets the state, followed by the finalizer copy when `output_access` is not `none`.
Streamed bytes are never written to S3. Failed, timed-out or abandoned invocations are never
retried, because Lambda cannot cancel an invocation and a retry would run untrusted input again.

A caller disconnect is not guaranteed to be seen. Lambda keeps a streamed response going when the
client drops, and the REST API integration is buffered. The streamer records `CLIENT_DISCONNECTED`
only if it detects the disconnect. Otherwise the task follows the stream's terminal event.

## 5. Credentials and presigned targets

The CVM runs these steps for every task and fails closed on any error:

1. Call the hook (Lambda only, default 2 second bound, input forwarded only when `pass_input`).
2. Lint the response. It rejects wildcard `Allow` resources or actions, `NotAction`, `NotResource`,
   `Principal`, `iam:*`, `sts:*`, reserved tag keys, managed policies outside an allowlist, and
   sizes beyond STS limits. For custom hooks, `Allow` resources must name the task ID unless the
   deployer relaxes that explicitly.
3. Add the mandatory grant: `s3:PutObject` on exactly `outputs/<task_type>/<task_id>/*` when
   `output_access` is not `none`.
4. Compute a session duration: at least 900 s and at least the timeout plus the maximum async event
   age plus a margin, never above the base role's maximum. If none fits, the task fails before
   invocation.
5. `AssumeRole` on the base role with `RoleSessionName = task_id` and session tags `tenant_id` and
   `task_type` that a hook cannot override.
6. Record the hook ID and version, policy hash, tags and issue and expiry times. Never the
   credentials.

For `output_access = presigned` the session is used only to sign. The claim is a presigned PUT with
`If-None-Match: *` signed in. Result objects are presigned POSTs whose policy combines the exact
key (or key prefix), `content-length-range` and, when the task type fixes one, the content type. The
session itself is never sent to the tenant.

The base role trusts only the CVM role, and has an explicit S3 deny outside the output prefix.

## 6. Output bucket

```
outputs/<task_type>/<task_id>/   tenant-writable: _started, output objects, _status.json
results/<task_type>/<task_id>/   locked: written only by the finalizer role
```

The bucket policy:

- Blocks public access, requires TLS, and encrypts at rest.
- Denies `PutObject` under `outputs/*` unless the request comes through the tenant VPC's S3 gateway
  endpoint (`aws:SourceVpce`). Leaked task credentials or presigned URLs are useless elsewhere.
- Denies `PutObject` to any `_started` key without `s3:if-none-match`, so create-if-absent does not
  rely on the tenant or the signer.
- Denies every principal except the finalizer for the results prefix.
- Expires objects within the retention period.

The tenant's S3 gateway endpoint policy lists only the control-plane bucket and the task type's
`outputs/<task_type>/*` prefix.

## 7. Network

`network = none`: the tenant subnets have no route out. S3 is still reachable through the gateway
endpoint, because output has to be written.

`network = egress-filtered`:

- Tenant functions run in isolated subnets with no internet or NAT route.
- The security group allows TCP 443 to the S3 prefix list and TCP 3128 to the proxy endpoint's
  security group.
- Route 53 DNS Firewall allows the S3 and proxy endpoint names and blocks everything else, failing
  closed.
- The proxy runs on Fargate behind a network load balancer and is reached through PrivateLink.

The proxy does the real filtering. For each CONNECT it checks, in order: the host against the
allowlist (exact names or wildcard subdomains with at least two labels after the wildcard), port
443 only, no IP literals, then its own DNS resolution with every address required to be public, then
the TLS ClientHello with an SNI equal to the CONNECT host and no Encrypted Client Hello. It connects
upstream only to the address it checked, and only after every check passes. It never decrypts.
Limits cover header size, handshake timeouts, idle time, connection time, bytes per connection and
concurrent connections. Each decision is logged without payload.

The proxy cannot see the HTTP `Host` header inside TLS. A server that hosts several sites at one
address can serve an unlisted site under a listed name. Allowlist only operators who serve nothing
else.

## 8. Tenant contract

The envelope is defined by `crates/core/schemas/v1/envelope.schema.json`.

```json
{
  "schema_version": 1,
  "task_id": "<uuid>",
  "task_type": "<id>",
  "input": { "kind": "inline", "data_b64": "..." },
  "credentials": { "access_key_id": "...", "secret_access_key": "...", "session_token": "...", "expiration": "..." },
  "output": { "kind": "scoped", "bucket": "<bucket>", "prefix": "outputs/<task_type>/<task_id>/" }
}
```

`credentials` appears only when a session was issued. `output.kind` is `scoped` (bucket and prefix),
`presigned` (a claim target and object targets), or absent for `none`. `input.kind` is `inline` or
`s3` (a presigned GET and a pinned key). The schema is the language-neutral contract. The runtime
context property that carries the tenant ID differs by runtime (`context.tenantId` in Node.js,
`context.tenant_id` in Python).

A tenant MUST:

1. Validate the whole envelope before any side effect, including that every output target is under
   `outputs/<task_type>/<task_id>/` and, for presigned claims, that the signature covers
   `If-None-Match`.
2. Refuse unless the context tenant ID equals `task_id`, and refuse a second task in the same
   environment.
3. Claim the output (create-if-absent `_started`) before doing work. A lost claim ends the
   invocation without work, which absorbs duplicate asynchronous delivery.
4. Use only the credentials or targets in the envelope.
5. Write `_status.json` last, with `status` `ok` or `error` and, for errors, a code from the fixed
   set (`INVALID_INPUT`, `TIMEOUT`, `OUTPUT_TOO_LARGE`, `INTERNAL` and the task type's
   `extra_error_codes`). Never include workload or caller text. A tenant that refuses before it
   holds the claim (invalid envelope, tenant ID mismatch, environment already used) or loses the
   claim writes no marker, and the sweeper ends the task.

The tenant function is configured with zero async retries, no destinations and no dead-letter queue.
Its execution role is a canary: ENI permissions only, with an alert on any use outside the Lambda
service. The tenant therefore cannot write logs. Diagnose failures from the marker error code, the
proxy log and the task record.

`conformance/` runs a harness against the schemas and the rules above. Run it for any new harness.

## 9. Topology

Control plane, tenant functions and callers can be in different accounts. Every reference is by ARN
from configuration. Cross-account pieces:

- Each tenant function has a resource policy allowing the dispatcher and streamer roles to call
  `InvokeFunction` and `InvokeWithResponseStream`.
- The output bucket policy trusts the tenant VPC's S3 endpoint ID, passed as a parameter.
- The tenant S3 endpoint policy names the control-plane bucket ARN.
- Callers in another account assume a caller role in the control-plane account. The task owner is
  that role's ARN without the session name. Per-task-type submit and read grants are IAM policy on
  the role.

A tenant function in the control-plane account is allowed with a warning, which can be made an error.

## 10. Observability and operations

- Task records carry state history, owner, hook audit data and the error code.
- Alarms cover proxy denies, sweeper-finalized tasks, throttled submissions, the tenant environment
  cap, and canary role use.
- `docs/runbooks/` explains how to disable a task type, invalidate sessions and review the window.
- `docs/deployed-verification.md` records the live checks of the open assumptions, including limits.

## 11. Build and supply chain

`scripts/build.sh` fails on `unsafe` code, a native-library dependency without a written
justification, a `cargo deny` finding, formatting, clippy warnings or a test failure. It then writes
an SBOM and the Lambda bundles. The toolchain is pinned and `Cargo.lock` is committed.

## 12. Known limits and open items

- Stream delivery is buffered by the REST API. Nothing reaches the caller until the stream ends, and
  streams over about 29 seconds cannot be delivered.
  - Cause: the REST API integration timeout defaults to 29 seconds, and the `ApiHandler` Lambda is
    set to 29 seconds to match (`infra/lib/control-plane-stack.ts`). It buffers the whole stream
    before responding, so a longer stream times out the `ApiHandler`. The streamer's own timeout is
    the longest stream task timeout plus a 30 second margin (at most 900 s), and the tenant keeps
    running after the API gives up (verified in task 13.3).
  - Remedies: (1) switch the route to REST API response streaming (`responseTransferMode = STREAM`)
    and stream through the `ApiHandler`, which is untested, including whether a disconnect reaches
    the function; (2) give the streamer a Lambda function URL with IAM auth and have callers connect
    to it, which moves the SigV4 check to the URL; (3) have the API return a short-lived streamer
    endpoint instead of proxying the stream. Raising the gateway timeout alone does not remove the
    buffering.
- Lambda's asynchronous payload limit (1 MiB in the tested region) bounds inline input. The registry
  does not yet reject a `max_input_bytes` that, with envelope overhead, exceeds it. An oversized
  envelope fails at invoke, after the task record and session exist.
- The hook lint does not model the combined STS packed-size limit, so STS can refuse a response the
  lint accepted. The task still fails closed.
- Tenant environment cap and teardown timing are assumptions A-3 and A-4. Cap behaviour was not
  reproduced, and teardown time needs long-interval rechecks.
- The DNS allowlist for S3 uses a wildcard, which could carry a few bits per lookup through bucket
  names. Review it against your data-exfiltration requirements.
- Hooks implemented as customer Lambdas, `output_access = scoped` and the stream path have had less
  live use than the presigned S3 path.
