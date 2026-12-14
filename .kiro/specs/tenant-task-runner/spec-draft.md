# Tenant Task Runner: Spec Draft v0.6

Changes from v0.5: the execution role is a canary (4D). Consequences: no async destinations or
DLQs, no CloudWatch Logs from tenants; completion now reported by an S3 marker object plus the
sweeper; invariants 4, 5, 12 rewritten.

Changes from v0.4: added input modes (4B, `inline` | `s3`; streaming input deferred), deployment
topology for separate tenant accounts (4C), and invariant 12 (forged completion events via the
execution role).

Changes from v0.3: the CVM's scope-down logic is now a pluggable hook (section 4A). The
`credentials` setting is `"none" | "scoped"` (renamed from `s3_write`, since a custom scope-down
can grant more than S3 writes).

Changes from v0.2: added `delivery = "s3" | "stream"` per task type; the credential vending
machine (CVM) is now optional per task type (`credentials` setting); added a streamer component
(front function that holds the stream connection).

## 1. Goal
Run dangerous workloads on untrusted input inside single-use, tenant-isolated AWS Lambda
environments. A caller submits `(task_type, input)` and receives results either by polling
(S3 delivery) or on the same connection (stream delivery).

## 2. Non-goals (v1)
- Caller-supplied output destinations (confused-deputy risk; revisit later).
- Delivery types other than `s3` and `stream`.
- Webhook/callback notifications (SSRF surface). Callers poll or stream.
- Tasks longer than the Lambda 15-minute limit.
- Reusing a tenant for more than one task.
- Cold-start optimization / warm pools (separate spec).
- Cancelling a running task (Lambda cannot cancel an in-flight invocation).

## 3. Components
- **API**: authenticated; callers see only their own tasks.
  - `POST /tasks`: for `s3` task types returns `202` + `task_id`. For `stream` task types returns
    a streamed response; the `task_id` is sent first (response header).
  - `GET /tasks/{id}`: status, plus presigned result URLs where results were stored in S3.
- **Task registry**: loaded from the deploy-time TOML (section 4).
- **Credential vending machine (CVM)**: mints per-task scoped credentials. Delegates the
  scope-down decision to a pluggable hook (section 4A), then composes, lints, and applies it. Invoked only for task
  types whose `credentials` setting is not `none`.
- **Dispatcher**: used for `s3` delivery. Wraps input, optionally calls CVM, invokes the tenant
  asynchronously, writes task state.
- **Streamer**: used for `stream` delivery. Front function that wraps input, optionally calls
  CVM, calls `InvokeWithResponseStream` on the tenant, and pipes the stream to the client with
  limits (section 7).
- **Status updater**: consumes S3 completion-marker events (`s3` delivery only).
- **Sweeper**: scheduled; finalizes tasks whose terminal event never arrived.
- **Task store**: DynamoDB, TTL-expired.
- **Tenant functions**: one per task type, created with tenant isolation (immutable at create).
- **Output bucket**: stack-owned, internal. Key layout `outputs/<task_type>/<task_id>/...`.

## 4. Task configuration (deploy-time TOML)
```toml
[tasks.screenshot]
function             = "tenant-screenshot"   # must be created with tenant isolation
delivery             = "s3"                  # "s3" | "stream"
credentials          = "scoped"            # "none" | "scoped"
scope_down           = "builtin:s3-output-prefix"   # or "lambda:<arn>" (section 4A); optional
base_role            = "arn:aws:iam::<acct>:role/tenant-screenshot-base"
output_bucket        = "<stack output bucket>"
timeout_seconds      = 120
max_input_bytes      = 65536                 # well under async payload limit
network              = "egress-filtered"     # none | egress-filtered
reserved_concurrency = 50

[tasks.render-text]
function             = "tenant-render-text"
delivery             = "stream"
credentials          = "none"                # no CVM call, no credentials in the envelope
timeout_seconds      = 60
max_input_bytes      = 65536
max_stream_bytes     = 10485760              # streamer enforces
idle_timeout_seconds = 15                    # streamer aborts if no bytes arrive
network              = "none"
reserved_concurrency = 50
```

### Validation matrix (deploy time)
| delivery | credentials | base_role / output_bucket | Meaning |
|----------|-------------|---------------------------|---------|
| s3       | scoped    | required                  | Tenant writes results to S3 with scoped creds. |
| s3       | none        | invalid                   | Tenant has no way to deliver output. Rejected. |
| stream   | none        | must be absent            | Tenant has zero permissions; output is the stream only. |
| stream   | scoped    | required                  | Stream plus optional artifacts or a tee to S3. |

Other deploy-time validation:
- Function exists, has tenant isolation enabled, function timeout >= `timeout_seconds`.
- Base role (when present) trusts only the CVM role; its S3 permission is limited to
  `arn:aws:s3:::<output_bucket>/outputs/<task_type>/*` (PutObject only).
- Output bucket (when present) is stack-owned.

## 4A. Scope-down hook (pluggable)

The CVM does not hard-code how a session is narrowed. Per task type, the deployer selects a
**scope-down function** that receives the task and config and returns what the CVM should apply
to `sts:AssumeRole`. A built-in default is provided (S3 output prefix); deployers may supply
their own.

### Selection
```toml
[tasks.screenshot]
scope_down = "builtin:s3-output-prefix"      # default
# scope_down = "lambda:arn:aws:lambda:...:function:my-scope-down"

[tasks.screenshot.scope_down_config]         # opaque to the CVM; passed to the function
extra_read_prefix = "inputs/screenshot/"
pass_input        = false                    # default false; see "Inputs" below
```
Custom hooks are deploy-time registered, not caller-selectable. A hook runs as a Lambda
function that has no `sts:*` permissions; only the CVM can call STS. The hook is a pure
function from `(task, config)` to a result.

### Request (CVM -> hook)
```json
{
  "api_version": 1,
  "task": {
    "task_id": "uuid",
    "task_type": "screenshot",
    "owner": "<caller principal id>",
    "delivery": "s3",
    "created_at": "...",
    "timeout_seconds": 120,
    "input_size_bytes": 1234,
    "input_sha256": "..."
  },
  "config": { "...": "scope_down_config + stack context (account, region, output bucket/prefix)" },
  "input": null
}
```
`input` is `null` unless the task type sets `pass_input = true`. Caller input is untrusted;
see invariant 8.

### Response (hook -> CVM)
```json
{
  "session_policy": { "Version": "2012-10-17", "Statement": [ ... ] },
  "managed_policy_arns": [],
  "session_tags": { "customer": "acme" },
  "duration_seconds": 900,
  "source_identity": null
}
```
The response is a **session policy** and tags, not a trust policy. Trust policy conditions
(who may assume the base role) are fixed at deploy time and cannot be changed per task.

### CVM composition and enforcement (the hook is not trusted to be correct)
1. **Mandatory grants merged by the CVM, not the hook.** For `delivery = "s3"`, the CVM adds the
   `PutObject` statement on `outputs/<type>/<task_id>/*`. The hook can add statements (including
   `Deny`) but cannot remove this grant.
2. **Reserved fields set by the CVM.** `RoleSessionName = task_id`; tags `tenant_id` and
   `task_type` are always set and cannot be overridden. Hook tags using reserved keys are
   rejected.
3. **Clamps.** `duration_seconds` clamped to 900..`max_duration` from config. Tag count and
   size within STS limits. Policy size within STS session-policy limits (plain text about 2,048
   characters; verify packed-size limit). Over-limit responses fail closed.
4. **Policy lint (fail closed).** Reject: `Action: "*"`, `NotAction`, `NotResource`,
   `iam:*`, `sts:*`, `Principal`, and `Resource: "*"` on any `Allow`. Optional strict mode
   (default on for custom hooks): every `Allow` resource must contain `task_id`.
5. **Ceiling.** The effective permission is the intersection of the session policy and the base
   role's permissions. The base role stays the maximum a hook can grant.
6. **Failure handling.** Hook error, timeout (default 2 s), invalid schema, or lint failure ->
   task `FAILED` before invoking the tenant; no credentials are issued.
7. **Audit.** The task record stores hook id and version, `api_version`, a hash of the final
   session policy, and the tag set. Not credentials.

### Inputs
Passing caller input to the hook is opt-in per task type. A hook that builds policy from caller
input must validate it itself (allowlist, no wildcards). The CVM lint (4 above) still applies to
the output.

### Built-in hooks
- `builtin:s3-output-prefix`: grants `PutObject` only on `outputs/<type>/<task_id>/*`. No tags
  beyond reserved.
- (Candidate) `builtin:s3-output-prefix+input-read`: adds `GetObject` on a per-task input
  prefix.

## 4B. Input modes

Lambda takes its input as one payload (about 6 MB sync, smaller for async; verify current
limits). There is no way to stream a request body into a Lambda invocation, so true streaming
input is not supported in v1.

```toml
input_mode = "inline"   # default; input embedded in the envelope, capped by max_input_bytes
# input_mode = "s3"     # large input staged in S3, referenced by the envelope
max_input_bytes = 52428800   # for s3 mode; enforced at upload and at submit
```

`input_mode = "s3"` flow:
1. `POST /tasks/uploads` (authenticated) returns an `upload_id` and a presigned POST with a
   content-length cap, fixed content type, and a short expiry. The key is server-generated.
2. Client uploads, then `POST /tasks` with `{task_type, upload_id}`.
3. At submit, the API verifies the object exists and its size and ownership, then **pins the
   object version** (or copies it to `inputs/<type>/<task_id>`) so the client cannot change the
   input after submission.
4. The envelope carries a short-lived presigned GET URL for the pinned object (no credentials
   required, so `credentials = "none"` still works), or the hook grants `GetObject` on that exact
   key (candidate `builtin:s3-output-prefix+input-read`).
5. Input objects expire by lifecycle rule with the task (24h).

Tenant network policy must allow the tenant to reach the input location (for example an S3
gateway endpoint whose policy permits the input and output buckets).

Possible later extension for true streaming input (not v1): the tenant pulls from a per-task
channel that the client writes into (chunked S3 objects, a per-task SQS queue, or Kinesis). This
needs tenant network egress and scoped credentials, adds complexity, and must treat every chunk
as untrusted.

## 4C. Deployment topology (accounts)

Best practice is for tenant functions to run in a **separate AWS account** (or accounts) from
the control plane, so a compromise or quota exhaustion is contained. The deployer might not be
able to enforce that, so the spec supports it without requiring it.

- **Control account**: API, dispatcher, streamer, CVM, hooks, task store, status updater,
  sweeper.
- **Tenant account(s)**: tenant functions, the VPC, base roles, optionally the output bucket.
- Account location is implied by the ARNs in the TOML (`function`, `base_role`,
  `output_bucket`). Nothing in the flow may assume same-account.
- Cross-account requirements:
  - Invoke: the function's resource policy allows the dispatcher/streamer role
    `lambda:InvokeFunction`, or they assume an invoker role in the tenant account.
  - Base roles trust only the CVM role, with an `aws:PrincipalOrgID` condition where available.
  - Output bucket policy allows the base roles and the API's read role. If the bucket is in the
    tenant account, the API reads it cross-account.
  - Completion markers: the status updater's S3 event notification is configured on the bucket
    that holds the outputs; no permissions on the tenant execution role are involved.
- Per-account Lambda concurrency and the 2,500-environment cap then apply per tenant account,
  which bounds noisy-neighbor effects across task types.
- Deploy-time check: if a tenant function shares an account with the control plane, emit a
  warning (not an error). A stack option `require_separate_account = true` turns it into an
  error for deployers who can enforce it.

## 4D. Execution role as a canary

The tenant function's execution role is not used for anything by design. Its credentials are
present in the tenant environment, so any use of them from inside the environment is treated as
evidence of compromise.

- **Role contents:** no data permissions. If the function is VPC-attached (required for
  network control), the role must carry the minimal ENI permissions Lambda needs
  (`ec2:CreateNetworkInterface`, `DescribeNetworkInterfaces`, `DeleteNetworkInterface`, and
  related; verify the current list). This is the only allowed exception. One role per task
  type so alerts identify the source.
- **Consequences of the canary:**
  - No async destinations or DLQs (they need the role to send). Completion is reported another
    way (section 5, steps 7-8).
  - No CloudWatch Logs from the function (log delivery uses the role). Tenant diagnostics, if
    wanted, go to the task's S3 prefix or the stream via the scoped credentials. Lambda
    platform metrics (Duration, Errors, Throttles) are unaffected.
  - No X-Ray.
- **Detection:** an EventBridge rule on CloudTrail management events whose
  `userIdentity.sessionContext.sessionIssuer` is a canary role, excluding calls made by the
  Lambda service itself (for example `invokedBy`/source patterns for ENI management; baseline
  these empirically before enabling the alert). Calls like `sts:GetCallerIdentity` and denied
  calls are logged, so a probe with stolen credentials should alert. Object-level S3 calls are
  only logged if data events are enabled for the relevant bucket.
- **Response:** the alert identifies the task type and, from the session, the time window;
  runbook: disable the task type (set reserved concurrency to 0), rotate the role (deny-all
  policy plus a new session start), and review tasks in that window.
- **Not a prevention control.** It detects use; it does not stop a tenant from using the
  credentials, so the role's permissions must stay minimal regardless.

## 5. Task flow: `delivery = "s3"`
1. API authenticates caller, validates `task_type` and input size.
2. API generates `task_id = uuid4` server-side. Callers can never choose or influence it.
3. Task record written as `PENDING` (owner, type, created_at, expires_at).
4. CVM invokes the task type's scope-down hook (section 4A), composes and lints the result,
   then calls `sts:AssumeRole(base_role)` with:
   - `RoleSessionName = task_id`
   - session tags: `tenant_id=<task_id>`, `task_type=<type>`, plus hook tags
   - inline session policy: the mandatory `s3:PutObject` grant on
     `arn:aws:s3:::<bucket>/outputs/<type>/<task_id>/*`, plus hook statements
   - `DurationSeconds` from the hook, clamped (default 900)
5. Dispatcher builds the envelope
   `{task_id, task_type, input, credentials, output:{bucket, prefix}}` and calls `Invoke` with
   `InvocationType=Event`, `TenantId=task_id`. Retries disabled
   (`MaximumRetryAttempts=0`), short `MaximumEventAgeInSeconds`.
6. On HTTP 202, task becomes `RUNNING`; the API returns `task_id`.
7. Tenant runs the task and writes results under its prefix. Its last write is a small
   completion marker, `outputs/<type>/<task_id>/_status.json`, with a fixed schema
   (`status: "ok" | "error"`, optional short `error_code`). The function's return value is not
   used for status.
8. An S3 event notification for `_status.json` keys goes to the status updater. The updater
   derives `task_id` from the object key (the tenant can only write inside its own prefix),
   requires the task to be `RUNNING`, reads the marker with a strict size cap and schema, and
   sets `SUCCEEDED` or `FAILED`. A task with no marker by `timeout_seconds + margin`
   (timeout, crash, OOM) is finalized by the sweeper as `TIMED_OUT`/`UNKNOWN`. The tenant ID is
   retired and never reused.

## 6. Task flow: `delivery = "stream"`
1. API authenticates caller, validates `task_type` and input size; generates `task_id`;
   writes `PENDING`; hands off to the streamer, which holds the client connection.
2. If `credentials = "scoped"`, the streamer calls the CVM exactly as in section 5, step 4.
   If `credentials = "none"`, no CVM call is made and the envelope contains no credentials.
3. Streamer builds the envelope `{task_id, task_type, input[, credentials, output]}` and calls
   `InvokeWithResponseStream` with `TenantId=task_id`. Task becomes `RUNNING`.
4. The streamer sends `task_id` to the client first, then pipes tenant bytes through, subject to
   the limits in section 7.
5. When the stream ends, the streamer sets `SUCCEEDED` or `FAILED` from the stream's terminal
   event. If the client disconnects first, the task is marked `CLIENT_DISCONNECTED`; the tenant is
   assumed to keep running until it finishes or times out (to be verified), and the sweeper
   finalizes the record.
6. The tenant ID is retired and never reused. There is no replay: unless the task also writes to
   S3 (`credentials = "scoped"`), streamed output cannot be retrieved after the connection
   ends.

## 7. Stream handling (untrusted output)
- Streamed bytes are treated as opaque. The streamer never parses, renders, or stores them
  (except an explicit S3 tee).
- Fixed content type for the client response (`application/octet-stream` by default).
- Hard caps: `max_stream_bytes`, `idle_timeout_seconds`, and total `timeout_seconds`. On breach
  the streamer stops forwarding and closes the client connection (the tenant still runs to its
  own timeout).
- Backpressure: respect client read speed; do not buffer unboundedly in the streamer.
- Streamer function timeout >= task `timeout_seconds` + margin, and <= 15 minutes.

## 8. Status model
`PENDING -> RUNNING -> SUCCEEDED | FAILED | TIMED_OUT | CLIENT_DISCONNECTED | UNKNOWN`
- Sweeper: any task `RUNNING` past `timeout_seconds + margin` is finalized (check for output
  object where applicable; otherwise `TIMED_OUT`/`UNKNOWN`). Needed because tenants can crash
  or time out without writing a marker, and streamer processes can fail.
- Results from S3 are served through the API as presigned GET URLs (short expiry, fixed
  content-disposition/content-type). Output is untrusted; never rendered or interpreted
  server-side.

## 9. Retention ("culling")
- Tenant IDs are single-use. "Culled" means retired, never reused.
- Actual environment teardown is best-effort (idle environments age out; the maximum lifetime is
  not documented). Optionally the handler exits the process after completion.
- Task records (DynamoDB TTL) and S3 outputs (lifecycle rule) expire at 24h, configurable.

## 10. Security invariants
1. One `task_id` = one tenant ID = one invocation. Tenant code enforces this with a
   module-level used-flag; a second invocation fails.
2. When credentials are issued, they are limited by the base role ceiling and the composed
   session policy. With the built-in hook: write-only under the task's own prefix, no read, no
   list. Custom hooks may grant more, within the CVM's lint and ceiling.
3. When `credentials = "none"`, the envelope contains no credentials, and the base role and
   CVM are not involved.
4. Tenant execution role is a canary (section 4D): no data permissions, VPC ENI permissions
   only if VPC-attached, any use of its credentials from inside the environment raises an alert.
5. Credentials appear in the invoke payload. They must never be logged, stored in the task
   store, or returned to callers. There are no destinations or DLQs (canary role), so the payload
   is not copied elsewhere by Lambda.
6. Credentials are short-lived (15 min minimum STS duration).
7. Tenant code never constructs the S3 target; CVM and dispatcher/streamer supply bucket and
   prefix.
8. Caller input does not reach IAM policy construction by default. The built-in hook uses only
   the server-generated `task_id` and registry values. A custom hook receives caller input only
   if the task type sets `pass_input = true`, and the CVM's lint and ceiling apply to whatever it
   returns.
8a. Scope-down hooks cannot call STS, cannot remove CVM-mandated grants, cannot override
    reserved session name or tags, and fail closed (section 4A).
9. Base role has an explicit Deny on non-output buckets and prefixes (defense in depth).
10. The tenant ID is always server-generated. It is never mapped from a client header, query
    parameter, or body field.
11. Not supported with tenant isolation: Function URLs, provisioned concurrency, SnapStart,
    Lambda Managed Instances. API Gateway HTTP APIs cannot set the tenant header.
12. Tenant code can use the execution role's credentials, so those credentials grant nothing
    that matters (section 4D). Completion is reported through a marker object written with the
    task's own scoped credentials, which can only affect the task's own prefix, so a forged or
    early marker can only misreport that task's own status. The status updater treats marker
    contents as untrusted (size cap, strict schema).

13. Tenant code uses only the credentials in its envelope. The handler wrapper builds every AWS
    client with explicit credentials and does not rely on the default credential chain, because
    in Lambda the default chain resolves to the (canary) execution role. As hygiene, the wrapper
    removes `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` from the
    environment passed to the task process. This is not a security control: the credentials
    remain readable by other means, which is why the role is a canary and not an empty
    placeholder.

## 11. Network
Per task type:
- `none`: no route out. If credentials are issued, an S3 gateway endpoint with a policy limited
  to the output bucket.
- `egress-filtered`: filtering proxy or firewall blocking private ranges, link-local, metadata
  and Lambda runtime API addresses, and non-web schemes.

## 12. Limits and abuse controls
- Per-caller rate limit and quota; reserved concurrency per task type.
- Streamer concurrency: each stream task holds one streamer invocation for the task's duration,
  so streamer concurrency must be sized with task concurrency.
- Documented cap: 2,500 tenant-isolated environments (active or idle) per 1,000 concurrent
  executions. Retired environments count until they age out.
- Environment creation is billed per new tenant-isolated environment; every task incurs it.

## 13. Open questions
- Does a tenant invocation keep running after the stream client disconnects? (Assumed yes.)
- Response streaming limits and runtime support: maximum stream size, supported runtimes,
  behavior of mid-stream errors. Verify before fixing `max_stream_bytes` defaults.
- How the streamer delivers a streamed response through the API layer (API Gateway REST
  response streaming vs. other front door) and how it propagates the `task_id` header.
- Authentication and per-caller visibility model for the API.
- Large inputs: hard payload cap, or stage in S3 with a scoped read credential?
- Actual idle/maximum environment lifetime after retirement.
- Single shared output bucket vs. one per task type.
- Separate AWS account for tenant functions?
- Deploy-time TOML validation: where does it run (CDK synth, CI, custom resource)?
- Hook runtime: Lambda function only, or also an in-process library plugin for lower latency?
  A Lambda hook adds a call (and potentially a cold start) before every task.
- Can a hook choose among several allowlisted base roles per task, or is `base_role` fixed per
  task type?
- Policy lint rules: is the proposed deny list sufficient, and should strict mode (`task_id` in
  every Allow resource) be mandatory for custom hooks?
- Tooling: a dry-run command that takes a sample task and config, runs the hook and CVM lint, and
  prints the resulting session policy (and optionally runs the IAM policy simulator in CI).
- Hook API versioning and compatibility policy.
- Streaming input (tenant consumes while the client uploads): deferred; see section 4B.
- Output bucket location: control account or tenant account?
- Account separation: how do deployers register multiple tenant accounts (per task type, or a
  pool)?
- Early or late markers: the tenant can keep writing under its prefix until its credentials
  expire (up to 15 minutes), so results can change after `SUCCEEDED`. Options: serve results
  only after credential expiry, snapshot via object versioning at finalization, or copy to a
  locked location.
- Canary alerting: baseline which CloudTrail events the Lambda service itself produces for the
  role (ENI management) before enabling the alert; confirm whether the role really needs ENI
  permissions in your setup.
- Sync worker alternative for `s3` delivery (worker awaits the invoke and gets exact error and
  timeout info) versus the marker approach; the marker approach was chosen to keep async.
- Do `stream` tasks with `credentials = "scoped"` tee automatically, or only write artifacts
  explicitly from tenant code?
