# Design: Tenant Task Runner (hermitlambda)

Status: DRAFT for review. Based on the approved `requirements.md` (136 requirements, decisions
D-1 to D-11 resolved, assumptions A-1 to A-11 open). This phase resolves three of those
assumptions through research (recorded in section "Assumption Resolutions" below) and leaves the
rest open, tracked the same way the requirements document tracks them. `tasks.md` is not created
in this phase.

## Overview

hermitlambda runs dangerous workloads on untrusted input inside single-use, tenant-isolated AWS
Lambda execution environments. A caller submits `(task_type, input)` to the task API; the control
plane vends narrowly scoped, time-limited credentials (when the task type needs any), invokes the
tenant function, and delivers results either by polling (S3 delivery, presigned URLs from a
locked results prefix) or on the original connection (stream delivery). Every boundary — network,
credentials, storage, API responses — is sized to the single task it serves, so a compromised
tenant gets nothing beyond that one task's own output prefix for at most `timeout_seconds`.

The system splits into two trust domains:

- **Framework code** (R-NFR-02): the task API, dispatcher, streamer, CVM, built-in scope-down
  hook, status updater, sweeper, finalizer, egress proxy, and config-validation/deploy-gating
  tooling. Written in a memory-safe compiled language, Rust by default (R-NFR-01, Decision D-9).
- **Tenant code**: one Lambda function per task type, plus its own infrastructure-as-code. Any
  language, including TypeScript (R-NFR-03, Decision D-10). `examples/screenshot-tenant/` is the
  reference tenant.

The example's `proxy/` is a TypeScript behavioral prototype of the egress proxy's logic (allowlist
matching, address vetting, SNI/ClientHello parsing, CONNECT handling). Because the egress proxy is
framework code under R-NFR-02, it must be reimplemented in Rust; the prototype's behavior
(documented in its README's "Verified and not verified" section) is the functional reference for
that rewrite, not code to be reused. `examples/screenshot-tenant/tenant/` and `infra/` remain
valid as tenant code and tenant infrastructure and need no rewrite.

## Assumption Resolutions

Three assumptions were identified as reshaping the design. All three resolve favorably; none
blocks the design, but each has a concrete consequence recorded below and in the relevant
component section.

### A-2: Is the tenant ID exposed in the invocation context?

**Resolved: yes**, and more specifically than the requirements document could state. AWS Lambda's
tenant isolation documentation confirms the tenant identifier is available on the context object
passed to the handler during the invocation phase (not during initialization): `context.tenantId`
in Node.js, `context.tenant_id` in Python ([Accessing tenant identifier in Lambda Event Function
code](https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation-context.html)). The property
name is runtime-specific; there is no single language-neutral field name, which is why R-NFR-08
treats the envelope schema (not the context object) as the language-neutral contract and R-FN-02
is phrased as a comparison the harness must perform using whatever the runtime exposes.

Two further findings from the same research, not previously captured in requirements.md:

- Tenant isolation is set only at function creation (`TenancyConfig.TenantIsolationMode =
  PER_TENANT`) and is immutable afterward — consistent with R-REG-04's existence/isolation check,
  but worth stating explicitly for the deploy-time validator: an existing non-tenant-isolated
  function can never be adopted as a tenant function, so task type changes to `function` must
  always point at a function created this way.
- Tenant isolation mode is **not supported** with function URLs, provisioned concurrency,
  SnapStart, or Lambda Managed Instances; it **is** supported with synchronous invoke,
  asynchronous invoke, and `InvokeWithResponseStream` (used by the streamer). This confirms R-DSP
  (async) and R-STR (response-streaming invoke) are both viable, and rules out function URLs as an
  invocation path for tenant functions — the dispatcher and streamer must call the Lambda `Invoke`
  / `InvokeWithResponseStream` APIs directly, never a function URL.

Design consequence: R-FN-02's harness-side comparison is implemented per runtime (documented per
supported tenant-code language), and the deploy-time validator rejects `network = egress-filtered`
or any tenant function configuration that depends on function URLs, provisioned concurrency, or
SnapStart.

### A-10: Can create-if-absent be enforced through a presigned target?

**Resolved: yes**, confirmed two independent ways:

1. **Signed header.** `If-None-Match: *` is a regular signable request parameter for `PutObject`,
   `CompleteMultipartUpload`, and `CopyObject`
   ([conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)).
   A presigned URL is SigV4-signed over its parameters, so a presigned `PutObject` URL generated
   with `IfNoneMatch: "*"` carries the condition in the signature; the holder of the URL cannot
   strip it without invalidating the signature. This requires the signer to use SigV4 (already
   required for presigned URLs) and `s3:PutObject` permission. The example tenant already relies
   on exactly this (`tenant/src/output.ts`'s `claim()`), and its README reports it as verified
   locally against a fake, though not yet against real S3 (that gap is what A-10 asked to close).
2. **Bucket policy enforcement**, independent of what the signer does: a bucket policy can deny
   `PutObject` unless the request includes `If-None-Match` (or `If-Match`), using the
   `s3:if-none-match` / `s3:if-match` condition keys
   ([Enforce conditional writes on Amazon S3 buckets](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes-enforce.html)).
   This does not depend on the tenant cooperating or on the CVM session being configured
   correctly, which is the "not by tenant cooperation" requirement in R-OUT-09.

Design consequence: the output bucket's policy (section "Data Models" / bucket policy) adds a
`Deny PutObject` statement scoped to every `_started` key (`outputs/*/*/​_started`) unless the
request carries `s3:if-none-match`, as defense in depth alongside the CVM always issuing claim
targets with the header signed in. This still needs a deployed test per the original A-10 "how to
verify" entry (a second write to the same presigned target must fail with 412/409); that
verification moves from "assumption" to "deployment test task," not something resolvable by
research alone, and is called out again in Testing Strategy.

### A-11: Can presigned POST combine a key prefix with a size cap?

**Resolved: yes.** A presigned POST policy document is a list of independent conditions; S3's
POST policy mechanism supports `content-length-range` (min/max byte count), an exact or
`starts-with` match on `$key`, and an exact or `starts-with` match on `$Content-Type`, all in the
same policy
([POST Object](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/RESTObjectPOST.html);
corroborated by the SDK-level walkthrough at
[S3 Presigned POST](https://encore.dev/articles/s3-presigned-post)). The policy is signed by
whatever credentials construct it — for hermitlambda, the CVM's scoped session — and a POST
request fails closed with `EntityTooLarge`/`EntityTooSmall` or an `AccessDenied` "Policy Condition
failed" error if any condition is violated. This also confirms R-OUT-07's three conditions
(prefix/key, content-length-range, content-type) can be expressed as one document, and that the
signer's session expiry bounds the policy's usable lifetime exactly as R-CVM-05 requires for
presigned artifacts generally.

Design consequence: none beyond what R-OUT-07 already specifies; the CVM's POST-policy builder
(see Components) is a direct implementation of the three-condition policy, and its output is a
natural property-test target (see Correctness Properties). The remaining open item is the same
class as A-10: whether an upload through the tenant VPC's S3 gateway endpoint under its endpoint
policy succeeds with these conditions attached, which needs a deployed test, not further research.

## Architecture

```mermaid
flowchart TB
    Caller(["Caller (SigV4)"])

    subgraph ControlPlane["Control plane (framework code, Rust)"]
        API["Task API"]
        Dispatcher["Dispatcher"]
        Streamer["Streamer"]
        CVM["Credential Vending Machine"]
        Hook["Scope-down hook\n(builtin or deployer Lambda)"]
        StatusUpdater["Status updater"]
        Sweeper["Sweeper"]
        Finalizer["Finalizer"]
        TaskStore[("Task store\n(DynamoDB, TTL)")]
    end

    subgraph AWS["AWS account(s)"]
        STS["AWS STS"]
        subgraph TenantVpc["Tenant VPC (isolated subnets)"]
            TenantFn["Tenant function\n(PER_TENANT isolation)"]
        end
        OutputBucket[("Output bucket\noutputs/<type>/<task_id>/*")]
        ResultsPrefix[("Locked results prefix")]
        EgressProxy["Egress proxy\n(Rust, Fargate)"]
    end

    Caller -->|"POST /tasks, GET /tasks/{id}"| API
    API --> TaskStore
    API -->|"s3 delivery"| Dispatcher
    API -->|"stream delivery"| Streamer
    Dispatcher -->|"needs session?"| CVM
    Streamer -->|"needs session?"| CVM
    CVM -->|"hook request"| Hook
    Hook -->|"session policy + tags"| CVM
    CVM -->|"AssumeRole"| STS
    Dispatcher -->|"async Invoke + tenant id"| TenantFn
    Streamer -->|"InvokeWithResponseStream + tenant id"| TenantFn
    TenantFn -->|"claim, output, marker\n(scoped/presigned)"| OutputBucket
    TenantFn -.->|"egress-filtered only"| EgressProxy
    OutputBucket -->|"S3 event: _status.json"| StatusUpdater
    StatusUpdater --> TaskStore
    StatusUpdater --> Finalizer
    Sweeper --> TaskStore
    Sweeper --> Finalizer
    Finalizer -->|"bounded copy"| ResultsPrefix
    API -->|"presigned GET"| ResultsPrefix
    Streamer -->|"bytes"| Caller
```

Two account-topology assumptions carry over unchanged from requirements (R-TOP-01/02): the
control plane and tenant functions may be in different accounts, and nothing in this design
assumes otherwise — all resource references are by ARN/identifier from configuration, never by
implicit same-account defaults.

### Request flow: S3 delivery

```mermaid
sequenceDiagram
    participant C as Caller
    participant A as API
    participant D as Dispatcher
    participant V as CVM
    participant H as Hook
    participant T as Tenant function
    participant S as Output bucket
    participant U as Status updater
    participant F as Finalizer

    C->>A: POST /tasks (task_type, input)
    A->>A: validate task_type, size, quota (before any vend/invoke)
    A->>A: generate task_id (UUIDv4), record PENDING
    A-->>C: 202 + task_id
    A->>D: dispatch
    alt credentials != none or output_access != none
        D->>V: request session
        V->>H: hook request (task metadata, no input unless pass_input)
        H-->>V: session_policy, tags
        V->>V: merge mandatory output grant, lint
        V->>AWS STS: AssumeRole(base_role, session policy, tags)
    end
    D->>D: set task RUNNING
    D->>T: Invoke (async), tenant id = task_id, envelope
    T->>S: claim _started (create-if-absent)
    T->>S: write output object(s)
    T->>S: write _status.json (last)
    S-->>U: S3 event
    U->>U: validate marker (key shape, task RUNNING, size, schema)
    U->>F: finalize(ok)
    F->>F: bounded copy to locked results prefix (excludes claim/marker)
    F->>A: task SUCCEEDED (via task store)
    C->>A: GET /tasks/{id}
    A-->>C: presigned result URL(s) from locked prefix
```

### Request flow: stream delivery

```mermaid
sequenceDiagram
    participant C as Caller
    participant A as API
    participant R as Streamer
    participant V as CVM
    participant T as Tenant function

    C->>A: POST /tasks (task_type, input)
    A->>A: validate, generate task_id, record PENDING
    A->>R: dispatch (streaming response begins)
    R-->>C: task_id (before any tenant byte)
    opt credentials != none
        R->>V: request session (no output grant unless output_access != none)
    end
    R->>R: set task RUNNING
    R->>T: InvokeWithResponseStream, tenant id = task_id
    T-->>R: bytes
    R-->>C: bytes (backpressure applied, no unbounded buffering)
    alt caller disconnect detected (best effort, not guaranteed)
        R->>R: task -> CLIENT_DISCONNECTED
    else stream ends
        opt output_access != none
            R->>R: follow R-DSP-08 (copy, then SUCCEEDED)
        end
        R->>R: task -> SUCCEEDED / FAILED
    end
```

## Components and Interfaces

### Task API

Authenticated (SigV4 only, R-API-11) HTTP service. Two operations: `POST /tasks` and `GET
/tasks/{id}`. It owns task-type authorization (R-API-12: a principal's IAM policy must grant
submission for the specific task type before the dispatcher/streamer is reached — implemented as
an IAM action/resource convention per task type, e.g. `hermitlambda:SubmitTask` scoped by a
task-type resource tag, checked via an authorization decision made before touching the registry
entry's credentials path) and response shaping (fixed content type, `Content-Disposition:
attachment`, never caller- or tenant-controlled text beyond the fixed R-FN-08 error-code set).

```
trait TaskApi {
    fn submit(&self, caller: Principal, task_type: TaskTypeId, input: InputSpec)
        -> Result<SubmitResponse, ApiError>;
    fn get_status(&self, caller: Principal, task_id: TaskId) -> Result<StatusResponse, ApiError>;
}

enum SubmitResponse {
    Accepted { task_id: TaskId },                 // s3 delivery, 202
    Stream { task_id: TaskId, body: ByteStream }, // stream delivery, task_id sent first
}

struct StatusResponse {
    task_id: TaskId,
    state: TaskState,
    result_urls: Vec<PresignedUrl>, // empty unless state == Succeeded
    error_code: Option<ErrorCode>,
}
```

`get_status` for a task not owned by `caller`, and for a task that does not exist, both return the
identical `ApiError::NotFound` — same status code, same body — so ownership cannot be probed
(R-API-06).

### Task type registry

Deploy-time configuration (format left open to the tasks phase; TOML in `spec-draft.md` is
background, not binding). Holds the `TaskTypeConfig` described in Data Models, plus the finite
validation matrix from R-REG-03. The registry is validated as a whole (R-REG-06): a single
`validate_registry(configs: &[TaskTypeConfig]) -> Result<ValidatedRegistry, Vec<ConfigError>>`
pure function that either returns a complete, internally consistent registry or every error found
across all task types, with no partial application to deployed resources.

### Credential Vending Machine (CVM)

The only caller of `sts:AssumeRole` on base roles (R-CVM-01). Composition is strictly
CVM-owned; the hook supplies optional additions, never the mandatory grant:

```
trait Cvm {
    fn vend(&self, task: &TaskMetadata, config: &TaskTypeConfig) -> Result<Session, CvmError>;
}

struct Session {
    credentials: Option<ScopedCredentials>, // None when output_access = presigned and credentials = none
    presign: Option<PresignContext>,        // session used only to sign; never serialized to the tenant
    expires_at: Timestamp,
}
```

`vend` always: (1) calls the configured hook with a bounded timeout (R-HOOK-09, default 2s); (2)
lints the hook response against R-HOOK-06/07/08; (3) merges the mandatory output grant for
`output_access != none` (`s3:PutObject` on exactly `outputs/<task_type>/<task_id>/*`, R-CVM-04);
(4) computes session duration against the R-CVM-05 bounds (timeout + max async event age + margin,
floor 900s, ceiling base role max session duration) and fails the task before any STS call if no
duration satisfies all bounds; (5) calls `AssumeRole` with `RoleSessionName = task_id` and session
tags `tenant_id`, `task_type` that the hook cannot override; (6) records hook id/version, policy
hash, tags, issue/expiry time to the task store, never the credentials themselves (R-CVM-10,
R-CVM-06). Any failure at any step is fail-closed: no credentials, no tenant invocation
(R-CVM-07).

For `output_access = presigned`, step (3)'s "merge" means: build a presigned POST policy (the
A-11 resolution above) using the CVM's own scoped session, return it in `PresignContext`, and
never place the underlying credentials in `Session.credentials`.

### Scope-down hook

Pure function `(HookRequest) -> HookResponse`, invoked as a separate Lambda function the CVM
calls — never in-process (Decision D-8). The built-in hook always returns an empty
`session_policy` (no `managed_policy_arns`, no extra tags), so the only effective permission for a
task type using it is the CVM's mandatory output grant (R-HOOK-01).

```
struct HookRequest {
    api_version: u32,
    task: TaskMetadata,      // task_id, task_type, owner, delivery, timeout, input size+hash
    config: serde_json::Value, // scope_down_config, opaque to the CVM
    input: Option<Bytes>,     // only if pass_input = true
}

struct HookResponse {
    api_version: u32,
    session_policy: IamPolicyDocument,
    managed_policy_arns: Vec<Arn>,
    session_tags: BTreeMap<String, String>,
    duration_seconds: Option<u32>,
}
```

### Dispatcher

S3-delivery front end. `dispatch(task, config) -> Result<(), DispatchError>`: optionally calls the
CVM, builds the envelope (Data Models), sets the task to `RUNNING` only after Lambda accepts the
async invocation (HTTP 202) — if not accepted, the task ends failed and the tenant ID is retired
without ever being reused (R-DSP-03, R-TEN-02). Configures the async event invoke config with zero
retries and no destinations/DLQ (R-TEN-03) at deploy time, not per-dispatch.

### Streamer

Stream-delivery front end. Holds the caller connection open, calls `InvokeWithResponseStream`
with the tenant ID, and forwards bytes with a bounded buffer — implemented as a fixed-size ring
buffer whose capacity is the only "buffering" allowed, so memory use is independent of total
stream length (R-STR-04). Enforces `max_stream_bytes`, `idle_timeout_seconds`, `timeout_seconds`
by closing the caller connection and marking the task with a terminal failure state. It marks
`CLIENT_DISCONNECTED` only when it detects an early disconnect; detection is best effort and not
required (R-STR-05), since a deployed test showed Lambda keeps a streamed response going after the
invoking client drops and the API integration is buffered, so the task then follows the stream's
terminal event; never retries a failed/timed-out/disconnected invocation (R-STR-09) because Lambda cannot
cancel an in-flight invocation (R-STR-06) and a retry would re-process untrusted input in a tenant
that may already have run.

### Status updater

Consumes S3 `ObjectCreated` events scoped to `_status.json` keys only. `accept(event) ->
Result<MarkerAccepted, MarkerRejected>` enforces, as one atomic check, all of: key matches exactly
`outputs/<task_type>/<uuid>/_status.json`; the referenced task exists and is `RUNNING`; object size
is within the cap; content parses against the fixed marker schema. Any single failure rejects the
whole marker; marker content is never trusted beyond what the schema allows (R-DSP-05).

### Sweeper

Scheduled. `sweep(now) -> Vec<TaskId>`: finds tasks still `RUNNING` past `timeout_seconds` + margin
and finalizes them `TIMED_OUT`, or `UNKNOWN` if cause can't be determined (R-DSP-06).

### Finalizer

`finalize(task_id, outcome) -> Result<(), FinalizeError>`. For `output_access != none`, on an `ok`
marker or successful stream completion: copies objects from `outputs/<task_type>/<task_id>/*` to
the locked results prefix, excluding `_started` and `_status.json`, bounded by the same size/count
limits as R-OUT-02 (R-OUT-12), sets `SUCCEEDED` only after the copy succeeds, and sets `FAILED` if
the copy fails — the task stays `RUNNING` during the copy so no result URL can be issued mid-copy
(R-DSP-08). State transitions are monotonic and terminal states are immutable (R-DSP-07); a late
marker or late stream event arriving after a terminal state is a no-op.

### Tenant function contract (language-neutral)

Every tenant function, regardless of language, must satisfy R-FN-01 through R-FN-08. The
TypeScript reference in `examples/screenshot-tenant/tenant/` implements this contract:
`envelope.ts` (validation before any side effect), `handler.ts` (tenant-ID comparison, claim
before processing, marker last, fixed error-code classification), `output.ts` (explicit
credentials only, conditional claim write). A harness bug here weakens R-TEN-04 and R-FN-03
(Decision D-10), so R-NFR-10's conformance check is the thing that keeps a tenant-code harness, in
any language, honest against this contract without framework code having to trust it.

### Screenshot tenant: in-tenant TLS forwarder (task 13.7)
Chromium's headless shell (`@sparticuz/chromium` 158) always sends a GREASE Encrypted Client Hello
extension. `--disable-features=EncryptedClientHello` has no effect, and only enterprise policy can
turn ECH off, which the headless shell does not read. The egress proxy refuses every ClientHello
with ECH (R-PRX-05), so Chrome cannot connect to the internet directly. The tenant therefore runs
an in-process forwarder (`tenant/src/tls-forwarder.ts`) on 127.0.0.1. Chrome's only proxy is the
forwarder, and Chrome resolves no names (R-SHOT-02). The forwarder terminates Chrome's TLS with a
P-256 key generated per launch and kept in memory only. Chrome trusts only that key, through
`--ignore-certificate-errors-spki-list`. The forwarder then sends `CONNECT host:443` to the egress
proxy and opens its own Node TLS session with SNI = host, which carries no ECH. It verifies the
origin certificate against Node's CA store and fails closed with `502` on any refusal or
verification failure, which Chrome reports as a `net::ERR_` error and the tenant maps to
`NAVIGATION_FAILED`. It accepts only `CONNECT` to a multi-label DNS host on port 443 and forces
ALPN to `http/1.1` on both sides. The egress proxy stays unchanged: it still decrypts nothing
(R-PRX-07) and still sees a matching non-ECH SNI. Plaintext exists only inside the tenant process,
which already had it. The cost is that origin certificate checks use Node's root store instead of
Chrome's.

### Egress proxy (Rust rewrite of the TypeScript prototype)

CONNECT-only HTTPS-allowlisting proxy, no TLS termination. The prototype
(`examples/screenshot-tenant/proxy/src/*.ts`) is the behavioral reference:

- `allowlist.ts` → host allowlist matching (exact or wildcard-subdomain, ≥2 labels after the
  wildcard) — R-PRX-02.
- `ip.ts` → public-unicast address classification (rejects private, loopback, link-local
  including instance metadata, CGNAT, multicast, reserved, documentation, IPv4-mapped) — R-PRX-04.
- `sni.ts` → ClientHello parsing, SNI extraction, ECH/legacy-ESNI detection — R-PRX-05.
- `proxy.ts` → CONNECT handling, ordering of checks (allowlist → port → own DNS resolution →
  address vetting → ClientHello → SNI match → only then connect upstream), structured
  allow/deny/close logging without payload, and the resource limits in R-PRX-08.

The Rust version must preserve this behavior and ordering exactly (R-PRX-06 requires no upstream
connection before every check in R-PRX-03 to R-PRX-05 passes), using a memory-safe TLS/byte
parser with `unsafe_code = "forbid"` at the crate level (R-NFR-04). The proxy sees only the
CONNECT host and the SNI, never the HTTP `Host` header inside the TLS session — the design must
carry this limitation forward in documentation (R-PRX-11), it is not something either language
can fix without decrypting traffic, which R-PRX-07 forbids.

## Data Models

```
type TaskId = Uuid; // v4, server-generated only (R-API-04)

enum TaskState {
    Pending, Running,                                  // non-terminal
    Succeeded, Failed, TimedOut, ClientDisconnected, Unknown, // terminal
}

enum Delivery { S3, Stream }
enum OutputAccess { Presigned, Scoped, None }
enum Credentials { None, Scoped }
enum Network { None, EgressFiltered }
enum InputMode { Inline, S3 }

struct TaskTypeConfig {
    id: TaskTypeId,
    function: FunctionArn,          // must exist, tenant isolation enabled, timeout >= timeout_seconds
    delivery: Delivery,
    output_access: OutputAccess,
    credentials: Credentials,
    base_role: Option<RoleArn>,      // required iff output_access != None or credentials == Scoped
    output_bucket: Option<BucketArn>, // required iff output_access != None
    scope_down: HookSelector,        // required iff credentials == Scoped
    scope_down_config: serde_json::Value,
    pass_input: bool,                // default false
    timeout_seconds: u32,
    max_input_bytes: u32,
    input_mode: InputMode,
    network: Network,
    max_stream_bytes: Option<u64>,   // stream delivery only
    idle_timeout_seconds: Option<u32>, // stream delivery only
    reserved_concurrency: Option<u32>,
    extra_error_codes: Vec<ErrorCode>, // documented extensions to R-FN-08's fixed set
    output_keys: Vec<String>,  // R-OUT-10: fixed object names; empty means a prefix output
}

struct TaskRecord {
    task_id: TaskId,
    task_type: TaskTypeId,
    owner: Principal,                // IAM user ARN, or role ARN without session name (R-API-13)
    state_history: Vec<(TaskState, Timestamp)>,
    hook_audit: Option<HookAudit>,   // hook id/version, api_version, session-policy hash, tags, issue/expiry
    error_code: Option<ErrorCode>,
    // Never present: credentials, presigned URLs, caller input (R-OBS-01).
}

struct Envelope {
    task_id: TaskId,
    task_type: TaskTypeId,
    schema_version: u32,
    input: InputRef,                 // inline bytes, or presigned-GET + pinned key for input_mode = s3
    output: OutputTarget,            // presigned upload targets, or { bucket, prefix } for scoped
    credentials: Option<ScopedCredentials>, // present only when a session was issued
}

enum OutputTarget {
    Presigned { claim: PresignedPutTarget, objects: Vec<PresignedPostTarget> },
    Scoped { bucket: BucketArn, prefix: String }, // == outputs/<task_type>/<task_id>/
}

struct PresignedPostTarget {
    url: Url,
    fields: BTreeMap<String, String>, // includes key (or key prefix via starts-with), content-length-range,
                                       // content-type when the task type fixes one — see A-11 resolution
}

struct StatusMarker {
    status: MarkerStatus,             // Ok | Error
    error_code: Option<ErrorCode>,    // present iff status == Error; from the fixed set (+ documented extensions)
}

enum ErrorCode { InvalidInput, Timeout, OutputTooLarge, Internal /* extensible per task type, R-FN-08 */ }
```

Bucket layout, unchanged from requirements: `outputs/<task_type>/<task_id>/` for tenant-writable
output (claim `_started`, completion marker `_status.json`, result objects), and a separate
locked results prefix that no tenant credential or presigned target can ever address — enforced by
a bucket policy `Deny` for every principal except the finalizer's role (R-OUT-11). The bucket
policy additionally denies `PutObject` under `outputs/*` unless the request arrives through a
tenant VPC's S3 endpoint (R-OUT-03) and, per the A-10 resolution, denies `PutObject` to any
`_started` key that lacks `s3:if-none-match`.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid
executions of a system — essentially, a formal statement about what the system should do.
Properties serve as the bridge between human-readable specifications and machine-verifiable
correctness guarantees.*

**Property reflection (redundancy removed before finalizing the list below):**

- R-API-03 and R-INP-01 ("max_input_bytes enforced before any side effect") are the same property
  applied to the API's own entry check and to the inline-input envelope builder; kept as one
  property (Property 2) since both are "no side effect happens unless size is within bound."
- R-STR-03 and R-STR-04 ("enforce limits" and "no unbounded buffering") describe the same
  mechanism from two angles — closing the connection at a limit, and never buffering past a fixed
  capacity to detect that limit. Combined into Property 16.
- R-CVM-06, R-OBS-01, and R-API-09 each forbid secrets/input leaking into a different observable
  surface (logs/task store, task record, API response). Kept as three separate properties
  (Properties 11, 20, 3) rather than one, because each is checked against a different serializer
  with a different schema, and collapsing them would hide a surface that independently regresses.
- R-HOOK-06 and R-HOOK-07 are both "the lint rejects a dangerous hook response," but they test
  independent dimensions (forbidden IAM constructs vs. task-id scoping of resources) with
  different generators; kept separate as Properties 13 and 14.
- R-FN-01 (general envelope validation) and R-FN-02 (tenant-ID comparison specifically) overlap in
  that both are preconditions before any side effect. R-FN-02 is kept separate (Property 18)
  because it is a single sharp comparison with its own fixed outcomes (proceed / TENANT_MISMATCH),
  while R-FN-01 (Property 17) is the broader validator; not combining them keeps each test's
  generator focused.

### Property 1: Unknown or unauthorized task type never reaches credential vending or invocation

For any submission whose task type is not in the registry, or for which the caller's IAM policy
does not grant submission for that task type, the system SHALL reject the submission without
calling the CVM, the hook, STS, or the tenant function.

**Validates: Requirements R-API-02, R-API-12**

### Property 2: Oversized input is rejected before any side effect

For any input whose size exceeds the task type's `max_input_bytes`, the system SHALL reject the
submission — and, for `input_mode = inline`, the envelope builder SHALL refuse to embed it —
before vending any credential, invoking any tenant, or writing anything beyond the rejection
itself.

**Validates: Requirements R-API-03, R-INP-01**

### Property 3: API responses never contain secrets, internal identifiers, or unconstrained tenant text

For any task record and any result object, the API response the system constructs SHALL use only
the fixed content type and `Content-Disposition: attachment`, SHALL contain no credential,
session-policy, or internal-ARN value, and SHALL contain no text beyond the fixed R-FN-08
error-code set that did not originate from the caller's own request.

**Validates: Requirements R-API-07, R-API-09**

### Property 4: `task_id` is always server-generated and caller-supplied values are ignored

For any submission, regardless of any `task_id`-shaped value the caller places in a header,
query parameter, or body field, the `task_id` the system assigns SHALL be a freshly generated
UUIDv4 that is never equal to, or derived from, any caller-supplied value.

**Validates: Requirements R-API-04**

### Property 5: Ownership-scoped reads are indistinguishable from not-found

For any two distinct callers and any task owned by one of them, a status read by the other caller
SHALL produce a response identical in status code and body shape to a status read for a task ID
that does not exist.

**Validates: Requirements R-API-06**

### Property 6: Owner is a pure function of the authenticated principal

For any IAM user ARN, the computed task owner SHALL equal that ARN unchanged. For any assumed-role
session ARN, the computed owner SHALL equal the role ARN with the session name removed, so that
any two sessions of the same role produce the same owner.

**Validates: Requirements R-API-13**

### Property 7: Deploy-time validation accepts exactly the defined (delivery, output_access, credentials) combinations

For any `(delivery, output_access, credentials)` triple, deploy-time validation SHALL accept the
triple if and only if it appears as valid in the R-REG-03 table, and SHALL reject every other
triple with a configuration error that names the invalid combination.

**Validates: Requirements R-REG-02, R-REG-03**

### Property 8: A single invalid task type fails the whole registry validation

For any set of task type configurations containing at least one invalid entry, whole-registry
validation SHALL fail and SHALL report every invalid entry found, and SHALL NOT produce a result
that a deploy step could apply partially.

**Validates: Requirements R-REG-06**

### Property 9: A tenant ID is never reused after its task reaches a terminal state

For any task lifecycle, once the task's tenant ID reaches a terminal state (including failure and
timeout), the system SHALL refuse any subsequent attempt to dispatch a task using that same
tenant ID.

**Validates: Requirements R-TEN-02**

### Property 10: The completion marker is written if and only if the claim succeeded, and always last

For any simulated tenant execution trace composed of a claim attempt, zero or more output writes,
and a marker write, the system SHALL write the completion marker if and only if the claim attempt
succeeded, and the marker write SHALL always be the last write in the trace.

**Validates: Requirements R-TEN-04, R-FN-05**

### Property 11: Secrets never appear in CVM-observable storage

For any session the CVM constructs — including its credentials, any presigned URLs, and its
signer context — the set of fields the CVM writes to the task store, logs, metrics, or traces
SHALL NOT include the credentials or the presigned URLs themselves.

**Validates: Requirements R-CVM-06**

### Property 12: The composed session policy always contains exactly the mandatory grant plus lint-passing hook statements

For any task type configuration and any hook response (including adversarial ones), the CVM's
composed session policy SHALL include the mandatory output grant if and only if `output_access !=
none`, SHALL include every hook-supplied statement that passes the lint, SHALL exclude every
hook-supplied statement that fails the lint, and SHALL NOT include the base role's full
permissions under any circumstance.

**Validates: Requirements R-CVM-03, R-CVM-04**

### Property 13: The lint rejects every forbidden IAM construct in a hook response

For any generated hook response whose session policy contains a wildcard resource, a wildcard
action, `NotAction`, `NotResource`, a `Principal` element, an `iam:*` or `sts:*` action, a reserved
session-tag key, or a managed policy ARN outside the configured allowlist, the CVM SHALL reject
the response before calling STS.

**Validates: Requirements R-HOOK-06**

### Property 14: Custom-hook `Allow` resources must scope to the task ID unless explicitly relaxed

For any custom hook response and any task ID, the CVM SHALL accept an `Allow` statement if and
only if every resource ARN in that statement contains the task ID, or the task type's
configuration explicitly relaxes this check.

**Validates: Requirements R-HOOK-07**

### Property 15: A session duration exists within all configured bounds, or the task fails before invocation

For any combination of `timeout_seconds`, maximum asynchronous event age, configured margin, and
base role maximum session duration, the CVM SHALL compute a session duration that is at least 900
seconds, at least `timeout_seconds` plus the maximum event age plus the margin, and at most the
base role's maximum session duration — or, if no duration satisfies all three bounds
simultaneously, the task SHALL fail before the tenant is invoked and no credentials SHALL be
issued.

**Validates: Requirements R-CVM-05**

### Property 16: The status updater accepts a marker if and only if every acceptance condition holds

For any generated combination of marker object key, marker content, and task state, the status
updater SHALL accept the marker if and only if the key matches exactly
`outputs/<task_type>/<uuid>/_status.json` with no extra path segments, the referenced task exists
and is `RUNNING`, the object size is within the configured cap, and the content matches the marker
schema.

**Validates: Requirements R-DSP-05**

### Property 17: Task state transitions are monotonic and terminal states are immutable

For any sequence of state transition attempts applied to a task, including transitions attempted
after the task has reached a terminal state and including duplicate or late markers or stream
events, the system SHALL only apply transitions that move forward through the defined state
sequence, and SHALL NOT change a task's state once it is terminal.

**Validates: Requirements R-DSP-07**

### Property 18: Results are never visible before finalization completes, and a failed copy never yields success

For any task with `output_access != none` and any simulated finalization sequence, the system
SHALL NOT issue a result URL and SHALL NOT set the task to `SUCCEEDED` until the copy to the
locked results prefix has completed; if that copy fails, the system SHALL set the task to
`FAILED` and SHALL NOT expose any result for it.

**Validates: Requirements R-DSP-08**

### Property 19: Streamer buffering stays within a fixed bound and a breached limit always stops forwarding

For any generated byte stream and any configured `max_stream_bytes`, `idle_timeout_seconds`, or
`timeout_seconds`, the streamer SHALL buffer no more than its fixed capacity regardless of total
stream length, and SHALL stop forwarding and close the caller connection at the point any one
configured limit is first breached, never after exceeding it by more than one buffered chunk.

**Validates: Requirements R-STR-03, R-STR-04**

### Property 20: A fully credential-less, output-less stream task never touches the CVM

For any task type with `credentials = none` and `output_access = none`, building the envelope for
a task of that type SHALL NOT call the CVM, and the resulting envelope SHALL contain no
credentials field and no output-target field.

**Validates: Requirements R-STR-07**

### Property 21: Presigned POST policies always combine the key scope, size cap, and content type in one document

For any task ID, bucket, prefix, maximum object size, and (when the task type fixes one) content
type, the CVM's presigned-POST builder SHALL produce a policy document containing a key or
key-prefix condition scoped to that task's output prefix, a `content-length-range` condition
bounding the object size, and, when a content type is fixed, a content-type condition — and SHALL
NOT produce a policy lacking any of the conditions the task type requires.

**Validates: Requirements R-OUT-07**

### Property 22: The finalizer's copy set always excludes the claim and marker objects

For any generated set of objects under a task's output prefix, including `_started` and
`_status.json`, the finalizer's computed copy set SHALL exclude exactly those two keys and SHALL
include every other object, subject to the same size and count caps as R-OUT-02.

**Validates: Requirements R-OUT-12**

### Property 23: Envelope validation runs before any side effect and rejects any output target outside the task's prefix

For any generated envelope, whether well-formed or adversarially malformed, the tenant harness
SHALL perform validation before any side effect, SHALL accept the envelope if and only if it is
well-formed and every output target lies under `outputs/<task_type>/<task_id>/` in the declared
bucket, and SHALL refuse on any violation.

**Validates: Requirements R-FN-01**

### Property 24: The tenant proceeds if and only if the context tenant ID equals the envelope's task ID

For any pair of a context-provided tenant ID (present or absent) and an envelope `task_id`, the
tenant harness SHALL proceed with processing if and only if the context tenant ID is present and
equal to `task_id` (or the explicit test-only bypass is set), and SHALL otherwise refuse with
`TENANT_MISMATCH`.

**Validates: Requirements R-FN-02**

### Property 25: Error classification always yields a fixed code and never leaks the original message

For any internal error, including one carrying arbitrary free-text content, the tenant harness's
classifier SHALL map it to a code in the fixed set (or a documented task-type extension), and the
written completion marker SHALL NOT contain the original error's free-text message.

**Validates: Requirements R-FN-08**

### Property 26: A task type with `pass_input = false` never forwards caller input to the hook

For any task type configuration and any caller input, the hook request builder SHALL omit the
input field when `pass_input` is false or unset, and SHALL include the input unmodified when
`pass_input` is true.

**Validates: Requirements R-SEC-02**

### Property 27: URL policy accepts a screenshot target if and only if every condition holds

For any generated URL string, the screenshot task type's URL validator SHALL accept it if and only
if the scheme is `https`, there is no userinfo, the port is 443 or absent, the host is not an IP
literal, and the host has at least two labels — and SHALL end the task with `INVALID_URL`
otherwise, without launching a browser.

**Validates: Requirements R-SHOT-01**

### Property 28: The browser's request filter allows exactly the configured schemes

For any generated request scheme, the screenshot tenant's request filter SHALL allow the request
if and only if the scheme is one of `https`, `wss`, `data`, `blob`, or `about`, independent of
host or path, and SHALL abort every other request and deny every download.

**Validates: Requirements R-SHOT-03**

### Property 29: An oversized screenshot always ends the task with `OUTPUT_TOO_LARGE`

For any captured image, the screenshot tenant SHALL end the task with `OUTPUT_TOO_LARGE` if and
only if the image exceeds the configured size limit, regardless of the viewport, delay, or
full-page settings used to produce it.

**Validates: Requirements R-SHOT-04**

### Property 30: The proxy allowlist parser accepts exactly well-formed entries

For any generated allowlist entry string, the proxy's allowlist parser SHALL accept it if and only
if it is an exact hostname or a wildcard subdomain pattern with at least two labels after the
wildcard, and SHALL refuse to start the proxy on an empty or otherwise malformed allowlist.

**Validates: Requirements R-PRX-02**

### Property 31: The proxy connects upstream if and only if host, port, and every resolved address pass vetting

For any generated CONNECT host/port and any generated set of resolved addresses spanning public
unicast, private, loopback, link-local (including instance metadata), carrier-grade NAT,
multicast, reserved, documentation, and IPv4-mapped ranges, the proxy SHALL proceed toward an
upstream connection if and only if the host is allowlisted, is not an IP literal, the port is in
the configured allowed-port set, and every resolved address is public unicast — and SHALL connect
only to the address it vetted, never performing a second resolution.

**Validates: Requirements R-PRX-03, R-PRX-04**

### Property 32: The proxy connects upstream if and only if the ClientHello carries a matching, parseable, non-ECH SNI

For any generated ClientHello byte sequence — well-formed with a matching, mismatched, or missing
SNI; carrying Encrypted Client Hello or legacy ESNI; malformed; or incomplete within the configured
timeout — the proxy SHALL connect upstream if and only if the ClientHello parses successfully, its
SNI is present, is not ECH/ESNI, and equals the normalized CONNECT host, and SHALL do so only
after this check, never before.

**Validates: Requirements R-PRX-05, R-PRX-06**

### Property 33: The proxy enforces every configured resource limit independently

For any generated traffic pattern and timing that breaches exactly one of the proxy's configured
limits (header size, header/ClientHello timeout, upstream connect time, idle time, connection
duration, bytes per connection, concurrent connections), the proxy SHALL close the affected
connection for that reason, and SHALL NOT allow the breached resource to exceed its configured
limit by more than one buffered unit.

**Validates: Requirements R-PRX-08**

## Error Handling

The system fails closed at every trust boundary rather than attempting partial recovery:

- **API**: any validation failure (unknown task type, oversized input, missing authorization,
  quota/throttle) rejects the submission before any credential is vended or any tenant invoked
  (R-API-02, R-API-03, R-API-08, R-API-12). Throttling responses are distinguished from other
  failures so callers can back off correctly (R-API-08).
- **CVM**: hook error, hook timeout, a hook response that fails the lint, an unsatisfiable
  session-duration bound, or an STS error — any one of these means no credentials are issued, the
  tenant is never invoked, and the task ends failed (R-CVM-07). There is no retry of a failed hook
  call within a single task submission; a new submission is a new task ID and a fresh attempt.
- **Dispatcher/Streamer**: an async invocation that Lambda does not accept (not a 202) ends the
  task failed and retires the tenant ID without reuse (R-DSP-03). Stream delivery never retries a
  failed, timed-out, or disconnected invocation, because Lambda invocations cannot be cancelled and
  a retry risks re-processing untrusted input in a tenant that already ran (R-STR-06, R-STR-09).
- **Tenant function**: the harness validates the entire envelope before any side effect and
  refuses on any violation (R-FN-01); refuses on a tenant-ID mismatch or absence (R-FN-02); treats
  a failed claim as "someone else already owns this task" and does nothing further, writing no
  marker (R-TEN-04); reserves time before the deadline for the marker write so a slow workload
  fails as `TIMEOUT` rather than being killed mid-write (R-FN-06); and classifies every internal
  error into the fixed code set, never passing workload error text into the marker (R-FN-08).
- **Status updater / Sweeper / Finalizer**: the status updater treats all marker content as
  untrusted and rejects anything that does not meet every acceptance condition as one unit, with
  no partial acceptance (R-DSP-05). The sweeper is the backstop for a marker that never arrives
  (crash, OOM-kill, network partition) — it finalizes as `TIMED_OUT` or, if the cause is
  ambiguous, `UNKNOWN` (R-DSP-06). The finalizer's copy failing always yields `FAILED`, never a
  partially visible `SUCCEEDED` (R-DSP-08); its copy is bounded, so a tenant that wrote excessive
  objects cannot make finalization itself unbounded (R-OUT-12 working with R-OUT-02).
- **Egress proxy**: every check (allowlist, port, address vetting, SNI) fails closed with a
  refusal before any upstream connection; a ClientHello that cannot be parsed, is incomplete past
  its timeout, or carries ECH/ESNI is refused the same as a mismatched SNI (R-PRX-03 to R-PRX-06).
  Resource-limit breaches (R-PRX-08) close the connection rather than degrading silently.
- **Canary role**: use of the tenant execution role's credentials by anything other than the
  Lambda service itself is not an error path the system recovers from automatically — it is an
  incident, surfaced by the canary alert, with a runbook (disable the task type, invalidate
  sessions, review the time window) rather than an automated response (R-CAN-02 to R-CAN-04).

## Testing Strategy

**Dual approach.** Unit/example tests cover specific scenarios, integration points, and the
inspection-only requirements (IAM policy documents, VPC/DNS/network configuration, lifecycle
rules — R-NET-*, R-OUT-01/03/04, R-CAN-01, R-RET-01) that are declarative configuration rather
than functions of varying input. Property-based tests cover the pure logic identified in the
prework analysis and listed above: validators, the state machine, the CVM's composition and
linting, the parsers (envelope, marker, ClientHello, allowlist entries, URL policy), and the
policy-document builders.

**Why PBT applies here despite the system being mostly infrastructure**: most of hermitlambda's
*infrastructure* (VPC wiring, DNS firewall rules, bucket policies, IAM role trust policies) is
rightly out of scope for PBT and is covered by inspection/snapshot/deployed tests instead. But the
*framework code* that sits in front of that infrastructure — request validation, session-policy
composition and linting, the task state machine, the proxy's parsers — is pure, input-driven logic
with a large input space and genuine universal properties (round trips, invariants, "accept iff
all conditions hold"), which is exactly where PBT earns its cost. Section 13's screenshot tenant,
similarly, has pure validators (`validateTargetUrl`, the request-scheme filter) worth property
testing even though the browser automation around them is not.

**Library and configuration.** Rust framework code uses `proptest` (idiomatic, actively
maintained, integrates with `cargo test`). TypeScript tenant code (the reference screenshot
tenant and any other TypeScript tenant) uses `fast-check`. Every property test runs a minimum of
100 iterations and is tagged with a comment referencing its design property, in the form:

```
// Feature: tenant-task-runner, Property 15: A session duration exists within all configured
// bounds, or the task fails before invocation
```

Each of the 33 correctness properties above is implemented as exactly one property-based test
against the pure function or model it targets (e.g., Property 12 against the CVM's composition
function with a fake STS and generated hook responses; Property 17 against the task-store state
machine with a fake clock and generated transition sequences; Property 32 against the Rust
ClientHello parser with generated byte sequences, consistent with the general PBT guidance that
parsers should always get a round-trip or accept/reject property).

**Unit and integration tests, kept deliberately small in number per the dual-testing balance:**

- Concrete examples for each fixed error code (R-FN-08's set and documented task-type extensions)
  reaching the marker correctly, one example per code.
- Integration tests (1–3 examples each, not property tests, per the PBT decision guide) for:
  genuinely infrastructure-bound behavior such as CloudWatch/CloudTrail-backed canary alerting
  (R-CAN-02), DNS Firewall fail-closed behavior (R-NET-04, Assumption A-5), and the deployed
  verification tasks the two resolved assumptions still require:
  - **A-10 follow-up**: a deployed test that a second write to the same presigned claim target
    fails with a precondition error (412) or conflict (409), confirming the signed
    `If-None-Match` and/or bucket-policy enforcement actually behaves as the research predicts
    against real S3, not just against the fake used in Property 10's test.
  - **A-11 follow-up**: a deployed test that a presigned POST built by Property 21's builder
    succeeds for an in-bounds, in-prefix upload through the tenant VPC's S3 gateway endpoint, and
    is rejected for an oversized upload and for an out-of-prefix key.
  - Other open assumptions (A-1, A-3 through A-9) remain tracked exactly as requirements.md
    tracks them (section 17) and are out of scope for this design phase's testing strategy beyond
    noting they are unaffected by the three resolutions above.
- Example-based tests for the deploy-time registry validator's rejection messages (one example per
  rejection reason), complementing Property 7/8's exhaustive coverage of the accept/reject
  boundary itself.
- A conformance test suite (R-NFR-10) that any tenant-code harness, in any language, can run
  against itself, covering envelope validation, tenant-ID comparison, the S3 claim, explicit
  credential construction, marker-write ordering, and the fixed error-code set — implemented as a
  fixed set of example scenarios plus the reusable property generators from Properties 10, 17 (the
  marker-ordering half), 23, 24, and 25, parameterized so a new-language harness can plug in its
  own envelope/marker (de)serializer.
- A build check enforcing `unsafe_code = "forbid"` (or the deny+justification exception) across
  framework crates (R-NFR-04, R-NFR-07) — a single pass/fail lint run per crate, not a property
  test.

**Explicitly not property-tested**, per the PBT decision guide: canary-role IAM policy documents
(single configuration, inspected), DNS Firewall and VPC routing (AWS service behavior, doesn't
vary meaningfully with our input), S3 lifecycle rule expiration (declarative, inspected), and
teardown timing / environment-cap measurement (A-3, A-4 — measurement tasks, not testable
properties of our code).
