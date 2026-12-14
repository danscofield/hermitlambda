# Requirements: Tenant Task Runner

Status: DRAFT for review. All decisions D-1 to D-11 are resolved (section 18). Assumptions A-1 to
A-11 (section 17) are still to be verified. This document supersedes `spec-draft.md`, which is kept
as background. The next phases are `design.md` and `tasks.md`; neither is started until this
document is approved.

## 0. Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT",
"RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

- Each requirement has a stable ID (`R-<AREA>-<NN>`). IDs are never reused. Design and task
  documents MUST reference them.
- Each requirement ends with a verification method: **(T)** automated test, **(I)** inspection of
  configuration or code, **(A)** analysis or review, **(D)** demonstration in a deployed
  environment.
- Text marked **[Assumption A-n]** depends on a platform behavior that is not yet verified
  (section 17). Decisions that shaped a requirement are recorded in section 18 and cited by ID.

## 1. Purpose and scope

The system executes tasks that run dangerous workloads on untrusted input. Each task runs in its
own AWS Lambda tenant-isolated execution environment, with credentials and network access limited
to what that single task needs. A caller submits a task type and an input and receives results by
polling (S3 delivery) or on the same connection (stream delivery).

In scope: the task API, the control plane that dispatches tasks and vends credentials, the tenant
function contract, the network and credential boundaries around tenants, completion and retention.

Out of scope for this version (see section 15): caller-supplied output destinations, webhooks,
true streaming input, task cancellation, tasks over 15 minutes, tenant reuse, warm pools.

## 2. Terminology

| Term | Meaning |
|------|---------|
| Caller | An authenticated client of the task API. Untrusted beyond its authentication. |
| Task | One execution of a task type on one input. Identified by `task_id`. |
| Task type | A deploy-time definition: function, delivery, output access, credentials, limits, network. |
| Tenant | The execution environment(s) Lambda dedicates to one tenant ID. |
| Tenant function | The Lambda function created with tenant isolation, one per task type. |
| Tenant ID | The value passed as the Lambda tenant identifier. Equal to `task_id`. |
| Envelope | The invocation payload: task ID, type, input, output targets, and credentials when issued. |
| Control plane | API, dispatcher, streamer, CVM, scope-down hooks, status updater, sweeper, finalizer, task store. |
| CVM | Credential vending machine. The only component that assumes base roles. |
| Base role | The IAM role the CVM assumes. It is the permission ceiling for a task type. |
| Scope-down hook | Deployer-registered function that returns a session policy and tags for a task. |
| Session policy | Inline policy passed to `sts:AssumeRole` that narrows the base role for one task. |
| Output access | How a tenant delivers output: `presigned` targets, `scoped` credentials, or `none`. |
| Claim object | Object `_started`, created if-absent by the tenant before it processes input. |
| Completion marker | Object `_status.json` written last by the tenant under its prefix. |
| Finalization | The steps that move a task to a terminal state, including copying results to the locked results prefix. The status updater and sweeper trigger it; the finalizer performs the copy. |
| Locked results prefix | Bucket prefix that no tenant credential or presigned target can write to, and the only place results are served from. |
| Canary role | The tenant function's execution role, which is never used by design. |
| Egress proxy | Allowlisting HTTPS proxy that is the tenant's only path to the internet. |
| Deployer | The person or pipeline that deploys the stack and its configuration. |

## 3. Task API

- **R-API-01** The system MUST provide an authenticated operation that accepts a task type and an
  input and returns a task identifier or a stream (per delivery mode). (T)
- **R-API-02** The system MUST reject a submission for an unknown task type before vending any
  credential or invoking any tenant. (T)
- **R-API-03** The system MUST reject an input larger than the task type's `max_input_bytes`
  before vending any credential or invoking any tenant. (T)
- **R-API-04** The control plane MUST generate `task_id` as a UUIDv4 from a cryptographically
  secure source. The API MUST NOT accept `task_id`, or any value that determines it, from the
  caller in any header, parameter, or body field. (T)
- **R-API-05** The API MUST durably record the task as `PENDING` before invoking anything. For S3
  delivery it MUST then return without waiting for the tenant to finish. (T)
- **R-API-06** A caller MUST be able to read the status of a task only if the caller owns it. A
  request for another caller's task MUST receive the same response as for a task that does not
  exist. (T)
- **R-API-07** Task results MUST be delivered only as time-limited presigned URLs for objects in the
  locked results prefix, or as the stream (stream delivery). The control plane MUST NOT parse,
  render, or execute result content. Responses MUST use a fixed content type and
  `Content-Disposition: attachment`. (T)
- **R-API-08** The API MUST enforce per-caller rate limits and quotas on submissions, and MUST
  return a response that distinguishes throttling from other failures. (T)
- **R-API-09** No API response MAY contain credentials, session policies, internal ARNs, or text
  produced by tenant code other than the fixed error codes in R-FN-08. (T)
- **R-API-10** For stream delivery, the API MUST send the `task_id` to the caller before any
  tenant-produced byte. (T)
- **R-API-11** The API MUST authenticate every request with AWS IAM (SigV4) and MUST reject
  unauthenticated requests. No operation MAY be anonymous. (T)
- **R-API-12** The deployer MUST be able to grant a principal permission to submit tasks of
  specific task types, and to read tasks, using IAM policies alone. A principal without permission
  for a task type MUST be rejected before the tenant function is invoked. (T)
- **R-API-13** The task `owner` MUST be the authenticated caller's IAM principal: the user ARN for
  an IAM user, and the role ARN without the session name for an assumed role, so that all sessions
  of one role share ownership. R-API-06 and the hook request's `owner` field use this value.
  Callers in other accounts are out of scope for this version. (T)

## 4. Task type registry

- **R-REG-01** Task types MUST be defined only in deploy-time configuration. Callers MUST NOT be
  able to create, change, or select configuration beyond choosing an existing task type. (I)
- **R-REG-02** Each task type MUST declare: tenant function, `delivery` (`s3` or `stream`),
  `output_access` (`presigned`, `scoped`, or `none`), `credentials` (`none` or `scoped`),
  `timeout_seconds`, `max_input_bytes`, `input_mode`, and `network` (`none` or `egress-filtered`).
  These settings are independent, as described in R-REG-03. It MUST declare `base_role` whenever
  `output_access` is not `none` or `credentials` is `scoped`, a scope-down hook whenever
  `credentials` is `scoped`, and an output bucket whenever `output_access` is not `none`. (T)
- **R-REG-03** Two settings control what a tenant is given, and they MUST be independent:

  - `output_access` is how the tenant delivers results, the claim object, and the completion
    marker. `presigned` gives it presigned upload targets and no AWS credentials for output.
    `scoped` gives it vended credentials with a mandatory grant on its output prefix. In both
    cases the CVM obtains a session limited to the task's output prefix: `presigned` uses it only
    to sign the targets and never delivers it to the tenant.
  - `credentials` is any additional AWS access the workload needs for its own work, as granted by
    the task type's scope-down hook. It has nothing to do with output unless `output_access` is
    `scoped`, in which case the output grant is merged into the same vended credentials.

  Deployment MUST fail for combinations other than the following. (T)

  | delivery | output_access | credentials | Meaning |
  |----------|---------------|-------------|---------|
  | s3 | presigned | none | Tenant holds no AWS credentials; the CVM session is used only to sign targets. |
  | s3 | presigned | scoped | Presigned output, plus separately vended credentials for other work. |
  | s3 | scoped | scoped | One vended credential set covers output and any hook-granted work. |
  | s3 | scoped | none | Invalid. `scoped` output requires vended credentials. |
  | s3 | none | any | Invalid. The tenant would have no way to deliver output. |
  | stream | none | none | Tenant has no AWS access; output is the stream only. |
  | stream | none | scoped | Stream plus hook-granted work credentials. |
  | stream | presigned | none or scoped | Stream plus artifacts the tenant uploads itself. |
  | stream | scoped | scoped | Stream plus vended credentials covering output and other work. |
  | stream | scoped | none | Invalid. |

- **R-REG-04** Deployment MUST verify, for each task type, that the tenant function exists, has
  tenant isolation enabled, and has a timeout greater than or equal to `timeout_seconds`. (T)
- **R-REG-05** Each tenant function MUST serve exactly one task type, and each task type MUST have
  its own canary role. (I)
- **R-REG-06** The configuration MUST be validated as a whole before any resource changes, and an
  invalid configuration MUST NOT produce a partial deployment. (T)

## 5. Tenant identity and lifecycle

- **R-TEN-01** The tenant ID of a task MUST equal its `task_id`. The dispatcher and streamer MUST
  pass it using Lambda's tenant identifier parameter and MUST NOT derive it from caller data. (T)
- **R-TEN-02** A tenant ID MUST be used for at most one task. After a task reaches any terminal
  state, including failure and timeout, its tenant ID MUST NOT be used again. (T)
- **R-TEN-03** Asynchronous invocations MUST use zero retries, and the tenant function MUST NOT
  have an on-failure destination, on-success destination, or dead-letter queue. (I)
- **R-TEN-04** For every task with `output_access` other than `none`, and because asynchronous
  delivery is at-least-once, the tenant MUST acquire an atomic claim on its `task_id` before
  processing untrusted input, using a create-if-absent write of `<prefix>_started` that fails if
  the object exists. The write MUST be performed with the task's scoped credentials or with a
  presigned target that enforces create-if-absent (R-OUT-09). If the claim fails, the tenant MUST
  NOT process the input and MUST NOT write a completion marker. Stream tasks with `output_access =
  none` have no claim object and rely on R-TEN-05 and R-STR-09. (T)
- **R-TEN-05** In addition to R-TEN-04, a tenant function MUST refuse any second invocation
  handled by the same execution environment. (T)
- **R-TEN-06** The system MUST NOT depend on teardown of retired execution environments for
  correctness or isolation. (A)
- **R-TEN-07** Retired execution environments SHOULD be torn down within 24 hours.
  **[Assumption A-4]** The deployer SHOULD measure actual teardown time and record it. (D)

## 6. Credential vending

- **R-CVM-01** The CVM MUST be the only principal permitted to call `sts:AssumeRole` on base
  roles. (I)
- **R-CVM-02** For every task that needs a session (credentials delivered to the tenant, or a
  session used only to sign presigned targets), the CVM MUST assume the task type's base role with
  `RoleSessionName` equal to `task_id` and with session tags `tenant_id` (equal to `task_id`) and
  `task_type`. Hooks MUST NOT be able to override these values. (T)
- **R-CVM-03** Every session MUST carry an inline session policy. The CVM MUST NOT use credentials
  with the base role's full permissions, whether delivered to the tenant or used for signing. (T)
- **R-CVM-04** When `output_access` is not `none`, the CVM MUST ensure the session's effective
  permissions include `s3:PutObject` on exactly `outputs/<task_type>/<task_id>/*` in the task type's
  output bucket, and MUST ensure no hook-supplied statement denies those writes. For `scoped`
  output the session is delivered to the tenant; for `presigned` output it is used only to sign
  and MUST NOT be delivered. When `output_access` is `none`, the CVM MUST NOT add any output grant.
  Beyond this grant, the effective permissions MUST include only what the hook returned within the
  lint and ceiling. (T)
- **R-CVM-05** Vended credentials, and presigned output or input URLs, MUST remain valid for at
  least `timeout_seconds` plus the maximum asynchronous event age plus a configured margin. Vended
  credentials MUST also last at least 900 seconds and MUST NOT exceed the base role's maximum
  session duration. A presigned URL signed with temporary credentials expires no later than those
  credentials, so its signer session MUST satisfy the same bound. If these cannot all hold, the task
  MUST fail before invocation. (T)
- **R-CVM-06** Credentials and presigned URLs (which are bearer secrets) MUST appear only in the
  invocation payload. They MUST NOT be written to the task store, logs, queues, metrics, traces, or
  API responses. (T, A)
- **R-CVM-07** The CVM MUST fail closed: on hook error, hook timeout, invalid hook output, lint
  failure, or STS error, no credentials MUST be issued, the tenant MUST NOT be invoked, and the
  task MUST end in a failed state. (T)
- **R-CVM-08** A base role's trust policy MUST allow only the CVM principal, and MUST include
  both `sts:AssumeRole` and `sts:TagSession` for it. It MUST NOT trust the account root unless the
  deployer explicitly opts in, and the opt-in MUST be visible in deployment output. (I)
- **R-CVM-09** A base role MUST grant only the permissions its task type needs, and MUST contain an
  explicit deny for all S3 actions outside the task type's output prefix. (I)
- **R-CVM-10** For each session, the CVM MUST record in the task record: hook identifier and
  version, hook API version, a hash of the final session policy, the session tags, issue time, and
  expiry. It MUST NOT record credentials. (T)

## 7. Scope-down hooks

- **R-HOOK-01** The hook for a task type MUST be selected in deploy-time configuration. The system
  MUST provide a built-in hook that returns no additional grants, so that the only grant is the
  CVM's mandatory output grant (R-CVM-04) when `output_access` is not `none`. (T)
- **R-HOOK-02** Hook requests and responses MUST carry an `api_version`. The CVM MUST reject
  responses with an unsupported version. (T)
- **R-HOOK-03** A hook MUST be a pure function of its request. The hook's execution identity MUST
  NOT have STS permissions. (I)
- **R-HOOK-04** The hook request MUST contain task metadata (task ID, type, owner, delivery,
  timeout, input size and hash) and the task type's hook configuration. It MUST NOT contain
  caller input unless the task type sets `pass_input = true`. (T)
- **R-HOOK-05** A hook that receives caller input SHOULD itself run with tenant isolation, because
  it processes untrusted data. (I)
- **R-HOOK-06** Before use, the CVM MUST reject a hook response that contains any of: an `Allow`
  with `Resource: "*"`, `Action: "*"`, `NotAction`, `NotResource`, `Principal`, any `iam:*` or
  `sts:*` action, a reserved tag key, or `managed_policy_arns` not on an explicit allowlist. (T)
- **R-HOOK-07** For custom hooks, the CVM MUST by default also require that every `Allow`
  resource contains the `task_id`, unless the task type's configuration explicitly relaxes this.
  (T)
- **R-HOOK-08** The CVM MUST reject responses exceeding the STS session policy size limits and
  tag limits. **[Assumption A-7]** (T)
- **R-HOOK-09** The CVM MUST bound hook execution time (default 2 seconds). (T)
- **R-HOOK-10** The deployer SHOULD be given a dry-run command that executes a hook on a sample
  task and prints the composed session policy and lint result. (D)

## 8. Dispatch, completion, and finalization

- **R-DSP-01** The dispatcher MUST invoke the tenant function asynchronously with the envelope as
  payload and the tenant ID per R-TEN-01. (T)
- **R-DSP-02** The envelope MUST contain `task_id`, `task_type`, `input`, and an `output` section
  that depends on `output_access` (upload targets for `presigned`; bucket and prefix for `scoped`).
  It MUST contain `credentials` only when vended credentials were issued. It MUST be validated by
  the tenant per R-FN-01, and its schema MUST be versioned. (T)
- **R-DSP-03** On accepting the invocation (HTTP 202), the dispatcher MUST set the task to
  `RUNNING`. If the invocation is not accepted, the task MUST end in a failed state and the tenant
  ID MUST be retired. (T)
- **R-DSP-04** The tenant MUST signal completion by writing `<prefix>_status.json` as its last
  write. The marker MUST contain only `status` (`ok` or `error`) and an optional `error_code` from
  the fixed set in R-FN-08. (T)
- **R-DSP-05** The status updater MUST accept a marker only if all hold: the object key matches
  exactly `outputs/<task_type>/<uuid>/_status.json` with no other path segments; the task exists
  and is `RUNNING`; the object is within the size cap; and the content matches the schema. It MUST
  treat all marker content as untrusted. (T)
- **R-DSP-06** A sweeper MUST finalize any task still `RUNNING` after `timeout_seconds` plus a
  configured margin as `TIMED_OUT`, or `UNKNOWN` if the cause cannot be determined. (T)
- **R-DSP-07** Task states MUST be `PENDING`, `RUNNING`, `SUCCEEDED`, `FAILED`, `TIMED_OUT`,
  `CLIENT_DISCONNECTED`, and `UNKNOWN`. All except `PENDING` and `RUNNING` are terminal.
  Transitions MUST only move forward, and a terminal state MUST NOT change, including when a
  late marker or a late stream event arrives afterwards. (T)
- **R-DSP-08** Results MUST NOT be made available to callers while the tenant can still write to
  them. For a task with `output_access` other than `none`, finalization MUST work as follows: after
  an `ok` marker is accepted (or the stream ends successfully), the control plane copies the task's
  results to the locked results prefix, and only then sets `SUCCEEDED`. The task stays `RUNNING`
  during the copy, and a failed copy MUST end it as `FAILED`. Callers MUST be served only from the
  copy, and result URLs MUST NOT be issued before it completes. A task that ends in any other state
  exposes no results. [Decision D-2] (T)

## 9. Stream delivery

- **R-STR-01** For stream delivery, the streamer MUST set the task to `RUNNING`, invoke the tenant
  synchronously with response streaming and the tenant ID per R-TEN-01, and forward bytes to the
  caller. (T)
- **R-STR-02** The streamer MUST treat streamed bytes as opaque. It MUST NOT parse, render, or store
  them, and MUST NOT write them to S3 [Decision D-7]. (I)
- **R-STR-03** The streamer MUST enforce `max_stream_bytes`, `idle_timeout_seconds`, and
  `timeout_seconds`, and on breach MUST stop forwarding and close the caller connection. (T)
- **R-STR-04** The streamer MUST send a fixed content type, MUST apply backpressure from the
  caller, and MUST NOT buffer unboundedly. (T)
- **R-STR-05** The streamer MUST set the task state from the stream's terminal event, and for a
  task with `output_access` other than `none` it MUST follow R-DSP-08 before setting `SUCCEEDED`.
  If the streamer detects that the caller disconnected before the stream ended, it MAY set
  `CLIENT_DISCONNECTED`; detecting a disconnect is not required. A caller disconnect MUST NOT stop
  or retry the tenant invocation, and when the streamer does not detect it the task state follows
  the stream's terminal event. **[Assumption A-1]** (T)
- **R-STR-06** The streamer MUST NOT assume a tenant invocation can be cancelled. (A)
- **R-STR-07** A stream task with `credentials = none` and `output_access = none` MUST have no
  credentials or presigned targets in its envelope and MUST NOT cause any call to the CVM. (T)
- **R-STR-08** The streamer function timeout MUST be at least the task timeout plus a margin and
  no greater than 15 minutes. (I)
- **R-STR-09** The streamer MUST NOT retry an invocation that failed, timed out, or lost its
  connection, and MUST disable automatic client retries for the invocation, because a retry would
  run the task again in a tenant that may already have processed untrusted input. (T)

## 10. Input handling

- **R-INP-01** `input_mode = inline` MUST embed the input in the envelope and MUST enforce
  `max_input_bytes`. (T)
- **R-INP-02** `input_mode = s3` MUST use a control-plane-generated object key and a presigned
  upload with an enforced maximum size, fixed content type, and short expiry. (T)
- **R-INP-03** At submission, the API MUST verify the uploaded object's existence, size, and
  ownership, and MUST pin it (by version or by copy to a task-keyed key) so the caller cannot
  change it afterwards. (T)
- **R-INP-04** The tenant MUST read pinned input only through a presigned URL placed in the
  envelope, or through a grant scoped to that exact key. (I)
- **R-INP-05** True streaming input (the tenant consuming data while the caller uploads) MUST NOT
  be supported in this version. (A)

## 11. Output handling

- **R-OUT-01** Tenant output MUST be written only under `outputs/<task_type>/<task_id>/` in a
  control-plane-owned bucket. The bucket MUST block public access, require TLS, and use
  server-side encryption. (I)
- **R-OUT-02** The system MUST bound the storage one task can consume: the size of each object, and
  the number of objects or total bytes. It MUST enforce what the output mechanism can enforce and
  MUST detect and alarm, within a configured time, on anything it cannot. (T)
- **R-OUT-03** The bucket policy MUST deny `s3:PutObject` under `outputs/*` unless the request
  arrives through the S3 endpoint of a tenant VPC. (I)
- **R-OUT-04** Output and results objects MUST expire by lifecycle rule no later than the task
  retention period (R-RET-01). (I)
- **R-OUT-05** Result content MUST be treated as untrusted data by every control-plane component
  (R-API-07). (A)
- **R-OUT-06** When `output_access = presigned`, the control plane MUST give the tenant presigned
  upload targets for exactly the keys or key prefix it may write, and the tenant MUST need no AWS
  credentials to use them. (T)
- **R-OUT-07** Where object size must be bounded, presigned output targets MUST be presigned POST
  policies. Each policy MUST restrict the key to the task's output prefix (or an exact key), cap the
  object size with a content-length range, and fix the content type where the task type defines
  one. **[Assumption A-11]** (T)
- **R-OUT-08** Presigned URLs and POST policies MUST be signed with credentials whose permissions
  are limited to the task's output prefix, such as the CVM's scoped session. The signer MUST NOT
  have write access to other tasks' prefixes. (I)
- **R-OUT-09** The claim object (`_started`) MUST be writable only with create-if-absent semantics.
  For presigned targets this MUST be enforced by the signature or the bucket policy, not by tenant
  cooperation. **[Assumption A-10]** (T)
- **R-OUT-10** A task type with `output_access` other than `none` MUST declare its output as a fixed
  set of keys or as a prefix. A fixed set MUST give the control plane an enforced upper bound on the
  number of objects. A prefix cannot, so R-OUT-02 detection applies. [Decision D-3] (I)
- **R-OUT-11** The locked results prefix MUST be separate from `outputs/<task_type>/<task_id>/` and
  from any prefix a tenant credential or presigned target can write to. The bucket policy MUST
  deny writes to it by every principal except the finalizing control-plane role. (I)
- **R-OUT-12** The control plane MUST NOT trust the content it copies (R-OUT-05). The copy MUST be
  bounded by the same size and object limits as R-OUT-02, and MUST NOT copy the claim and marker
  objects into the served result set. (T)

## 12. Tenant function contract

- **R-FN-01** The tenant MUST validate the entire envelope before performing any side effect, and
  MUST refuse on any violation. In particular, every output target MUST lie under
  `outputs/<task_type>/<task_id>/` in the declared bucket. (T)
- **R-FN-02** The tenant MUST compare the tenant ID provided by Lambda in its invocation context
  with `task_id` and MUST refuse on mismatch or absence. **[Assumption A-2]** (T)
- **R-FN-03** When the envelope contains credentials, the tenant MUST construct every AWS client
  with those explicit credentials. It MUST NOT use the default credential provider chain, which
  would resolve to the canary role. A tenant with no credentials in its envelope MUST NOT make
  signed AWS calls. (T, I)
- **R-FN-04** The tenant MUST NOT log, return, or write the credentials, presigned URLs, or caller
  input anywhere other than the task's own output prefix. (T, I)
- **R-FN-05** When the task has an output channel, the tenant MUST write the completion marker
  last, on both success and handled failure, provided it holds the claim and a valid output
  target. (T)
- **R-FN-06** The tenant MUST reserve time before the function deadline to upload results and the
  marker, and MUST NOT start work it cannot complete in the remaining time. (T)
- **R-FN-07** The tenant SHOULD remove the execution role credentials from the environment of the
  workload process it starts. This is hygiene and MUST NOT be relied on for security. (I)
- **R-FN-08** The marker's `error_code` MUST come from a fixed set: `INVALID_INPUT`, `TIMEOUT`,
  `OUTPUT_TOO_LARGE`, and `INTERNAL`. A task type MAY extend the set, and MUST document each added
  code. Error messages from the workload MUST NOT reach the marker. (T)

## 13. Task type: screenshot (reference tenant)

- **R-SHOT-01** The input URL MUST use `https`, MUST NOT contain userinfo, MUST use port 443 or
  none, MUST NOT have an IP-literal host, and MUST have a multi-label host. Violations MUST end
  the task with `INVALID_URL` without launching a browser. (T)
- **R-SHOT-02** Chrome MUST be launched with all traffic directed to the egress proxy, loopback
  requests included, and with local name resolution disabled except for the proxy host. (T, I)
- **R-SHOT-03** The browser MUST abort every request whose scheme is not `https`, `wss`, `data`,
  `blob`, or `about`, and MUST deny downloads. (T)
- **R-SHOT-04** The viewport and delay MUST be bounded, a full-page capture MUST be bounded in
  height, and an image over the size limit MUST end the task with `OUTPUT_TOO_LARGE`. (T)
- **R-SHOT-05** Each task MUST use a fresh browser context, and the browser MUST be closed before
  the tenant finishes. (T)
- **R-SHOT-06** The screenshot task type extends the error-code set (R-FN-08) with `INVALID_URL`
  (R-SHOT-01) and `NAVIGATION_FAILED` (the browser could not load the page, including a refusal by
  the egress proxy). (T)

## 14. Network and egress

Tenant network:

- **R-NET-01** A tenant function MUST be attached to a VPC whose subnets have no route to an
  internet gateway, NAT gateway, or any other path out except the endpoints named below. (I, D)
- **R-NET-02** The S3 gateway endpoint MUST have a policy permitting only the actions and object
  prefixes the task type needs. (I)
- **R-NET-03** The tenant security group MUST allow egress only to the egress-proxy endpoint and
  to S3. (I)
- **R-NET-04** The tenant VPC MUST use a DNS firewall rule set that blocks every name except S3
  and the egress-proxy endpoint names, MUST fail closed if the firewall is unavailable, and MUST
  NOT allow names the tenant could use as a data channel. **[Assumption A-5]** (D)
- **R-NET-05** A task type with `network = none` MUST NOT have a path to the egress proxy. A task
  type with `network = egress-filtered` MUST reach the internet only through the egress proxy over
  PrivateLink. (I)
- **R-NET-06** An S3 path MUST exist for any task type that reads input via presigned URL, uploads
  to presigned targets, or writes output with credentials. (I)

Egress proxy:

- **R-PRX-01** The proxy MUST accept only HTTP `CONNECT` requests and MUST respond to any other
  method with a refusal. (T)
- **R-PRX-02** The proxy MUST refuse to start with an empty or malformed allowlist. Allowlist
  entries MUST be exact hostnames or wildcard subdomain patterns with at least two labels after the
  wildcard. (T)
- **R-PRX-03** The proxy MUST refuse a `CONNECT` whose host is not in the allowlist, whose host
  is an IP literal, or whose port is not in the configured allowed-port set (default 443). (T)
- **R-PRX-04** The proxy MUST resolve the host itself and MUST refuse if any returned address is
  not a public unicast address (private, loopback, link-local including instance-metadata,
  carrier-grade NAT, multicast, reserved, documentation, or IPv4-mapped). The proxy MUST connect to
  the address it vetted and MUST NOT resolve the name a second time. (T)
- **R-PRX-05** After acknowledging the `CONNECT`, the proxy MUST read the TLS ClientHello and MUST
  require an SNI that equals the `CONNECT` host after normalization. It MUST refuse a missing SNI,
  a mismatched SNI, an Encrypted Client Hello or legacy ESNI extension, a ClientHello it cannot
  parse, and a ClientHello that is not delivered within the configured time. (T)
- **R-PRX-06** The proxy MUST NOT open an upstream connection until the checks in R-PRX-03 to
  R-PRX-05 have passed. (T)
- **R-PRX-07** The proxy MUST NOT decrypt or modify tunnelled traffic. (A)
- **R-PRX-08** The proxy MUST enforce limits on header size, header and ClientHello timeouts,
  upstream connect time, idle time, connection duration, bytes per connection, and concurrent
  connections. (T)
- **R-PRX-09** The proxy MUST log one structured entry for each allow, deny, and close decision
  including host, SNI, address, reason, and byte counts, and MUST NOT log tunnelled payload. (T)
- **R-PRX-10** The proxy SHOULD run in at least two availability zones. (I)
- **R-PRX-11** The documentation MUST state that the proxy sees only the `CONNECT` host and SNI, not
  the HTTP `Host` header inside TLS, so a destination hosting several sites on one address can
  serve a non-allowlisted site under an allowlisted name. (A)

## 15. Canary role and out-of-scope behavior

- **R-CAN-01** The tenant function's execution role MUST have no permissions other than those
  Lambda needs to attach the function to the VPC. It MUST NOT allow logging, data access, or
  sending to destinations. **[Assumption A-6]** (I)
- **R-CAN-02** The system MUST alert within a configured time when the execution role's credentials
  are used by anything other than the Lambda service. (D)
- **R-CAN-03** Before the alert is enabled in production, the deployer MUST baseline the Lambda
  service's own CloudTrail entries for the role and set the exclusion from that baseline. (D)
- **R-CAN-04** A runbook MUST exist for a canary alert: disable the task type, invalidate the
  role's sessions, review tasks in the window. (A)
- **R-CAN-05** The following are out of scope for this version and MUST NOT be implemented as
  hidden behavior: caller-supplied output destinations, completion webhooks, task cancellation,
  true streaming input, tasks over 15 minutes, tenant reuse, warm pools. (I)

## 16. Deployment, observability, limits, retention, security

- **R-TOP-01** The design MUST NOT assume that the control plane and tenant functions share an
  account. Account location MUST follow from resource identifiers in configuration. (I)
- **R-TOP-02** The deployment MUST warn when a tenant function shares an account with the control
  plane, and MUST offer a setting that turns the warning into an error. (T)
- **R-OBS-01** The task record MUST store task ID, owner, type, state history with timestamps,
  hook audit data (R-CVM-10), and the final error code. It MUST NOT store credentials or input. (T)
- **R-OBS-02** The system SHOULD alarm on: canary events, elevated proxy denies, sweeper-finalized
  tasks, throttled submissions, and approach to the tenant environment cap. (D)
- **R-OBS-03** Tenant diagnostics, if provided, MUST be written under the task's output prefix and
  expire with it. They MUST NOT be sent through the execution role. (I)
- **R-LIM-01** Each task type SHOULD have reserved concurrency. The system MUST account for the
  limit of tenant-isolated environments per configured concurrency, including retired
  environments that have not yet aged out. **[Assumption A-3]** (A)
- **R-RET-01** Task records and S3 objects (output, results, and input) MUST expire after a
  configurable retention period, default 24 hours. (I)
- **R-SEC-01** No component MAY include credentials, presigned URLs, or caller input in logs,
  metrics, traces, or error messages. (T, A)
- **R-SEC-02** Caller input MUST NOT reach IAM policy construction unless a task type explicitly
  sets `pass_input = true`. (T)
- **R-SEC-03** Every control-plane role MUST follow least privilege, and no control-plane
  component MAY run in a tenant function's execution role. (I)

## 17. Assumptions to verify

| ID | Assumption | Affects | How to verify |
|----|------------|---------|---------------|
| A-1 | A tenant invocation keeps running when the streaming caller disconnects. The streamer may not observe the disconnect, because Lambda keeps a streamed response going when the invoking client's connection breaks and the REST API integration is buffered. | R-STR-05, R-STR-06 | Deployed test: disconnect, observe completion marker. Verified in 13.3. |
| A-2 | The invocation context exposes the tenant ID to function code. For Node.js the docs imply `context.tenantId`; the Node.js context page does not list it. | R-FN-02 | Deployed test per runtime. If absent, find the correct property or source. |
| A-3 | The cap is 2,500 tenant-isolated environments per 1,000 concurrent executions, counting idle ones, and idle environments age out on an undocumented schedule. | R-LIM-01, R-TEN-07 | Documentation re-check; measure aging. |
| A-4 | Retired environments are torn down within 24 hours. | R-TEN-07 | Measurement. |
| A-5 | Route 53 DNS Firewall accepts `*` as a block-all domain and fails closed as configured. | R-NET-04 | Deployed test. |
| A-6 | VPC-attached functions need only the ENI permissions in the example, and no logging permission is needed for them to run. | R-CAN-01 | Deployed test with a zero-log role. |
| A-7 | STS session policy limits: about 2,048 plain-text characters, plus a packed-size limit. | R-HOOK-08 | Documentation re-check; test at limits. |
| A-8 | Async invocation payload limit is small enough that `max_input_bytes` for inline mode must stay well under it. | R-INP-01 | Documentation re-check. |
| A-9 | `@sparticuz/chromium` with `puppeteer-core` launches and screenshots in this configuration. | R-SHOT-* | Deployed test. |
| A-10 | Create-if-absent (`If-None-Match: *`) can be enforced through a presigned target, by signing the header (presigned PUT) or by a bucket policy that requires it on the `_started` key. | R-OUT-09, R-TEN-04 | Deployed test: a second write to the same presigned target fails with a precondition error. |
| A-11 | A presigned POST policy signed with temporary session credentials can combine a key prefix (or exact key) condition with a content-length range and a content-type condition, and uploads through the tenant VPC's S3 gateway endpoint under its policy. | R-OUT-07 | Deployed test, including an oversize upload and an out-of-prefix key. |

## 18. Decisions

| ID | Question | Options | Resolution |
|----|----------|---------|----------|
| D-1 | Is `credentials = scoped` always S3-output scoped, or general? | (a) S3 only; (b) general; (c) separate output access from work credentials | **RESOLVED: (c).** `output_access` and `credentials` are independent settings (R-REG-03) |
| D-2 | How are results made immutable (R-DSP-08)? | (a) wait out credential expiry; (b) copy to a locked prefix at finalization; (c) object versioning snapshot | **RESOLVED: (b).** At finalization the control plane copies results to a locked prefix and exposes only that copy |
| D-3 | How is per-task storage bounded (R-OUT-02)? | (a) presigned POST (size cap, key prefix); (b) detect and alarm on prefix size; (c) both | **RESOLVED: (c).** Presigned POST bounds object size and key space (R-OUT-07). Object count is bounded only for fixed key sets (R-OUT-10); prefix outputs rely on detection |
| D-4 | Is completion by marker plus sweeper acceptable, or should S3 delivery use a waiting worker with synchronous invoke? | (a) marker; (b) sync worker | **RESOLVED: (a).** Marker plus sweeper; invocation stays async |
| D-5 | Where does the output bucket live? | control account; tenant account | **RESOLVED: control account** |
| D-6 | API authentication and visibility model. | IAM, Cognito/OIDC, API keys | **RESOLVED: IAM (SigV4).** See R-API-11 to R-API-13. Other schemes are future work |
| D-7 | Do stream tasks tee output to S3 automatically? | (a) automatic; (b) only if tenant code writes through its `output_access` | **RESOLVED: (b).** The streamer never tees (R-STR-02) |
| D-8 | Do hooks run only as Lambda functions, or also in-process? | Lambda only; both | **RESOLVED: Lambda only for v1** |
| D-9 | Which memory-safe compiled language for framework code (R-NFR-01)? | Rust; Go; other | **RESOLVED: Rust is the default.** Another memory-safe compiled language MAY be used for a component only with a recorded justification (R-NFR-01) |
| D-10 | Is the tenant-side harness framework code or tenant code? | (a) tenant code in any language, held to a language-neutral conformance contract; (b) framework-maintained libraries; (c) compiled sidecar | **RESOLVED: (a).** The harness is tenant code, conformance is defined by R-NFR-08, and the TypeScript example is the reference. A harness bug weakens R-TEN-04 and R-FN-03, so the conformance contract MUST be testable (R-NFR-10) |
| D-11 | Is the framework's own deployment infrastructure code (CDK) framework code under R-NFR-02? | (a) exempt; (b) not exempt | **RESOLVED: (a), exempt.** Declarative infrastructure definitions MAY be TypeScript (R-NFR-03) |

## 19. Traceability to the example

`examples/screenshot-tenant/` covers or partly covers: R-TEN-03, R-TEN-04, R-TEN-05, R-FN-01
through R-FN-08, R-SHOT-01 through R-SHOT-05, R-NET-01 through R-NET-05, R-PRX-01 through R-PRX-09,
R-OUT-03, R-CAN-01, R-CAN-02 (unbaselined), R-CVM-08, R-CVM-09. It does not yet cover: the API,
dispatcher, streamer, CVM, hooks, status updater, sweeper, task store (all of sections 3, 6 to 9,
and the control-plane parts of 4, 11, 16), the fixes for R-CVM-05, R-OUT-02, and R-DSP-08, the locked results prefix (R-OUT-11, R-OUT-12), the
IAM authentication requirements (R-API-11 to R-API-13), or any of section 20 other than the language
split described below.

Output access (R-REG-03): the example uses `output_access = scoped` (the S3 writer holds vended
credentials). Moving it to `output_access = presigned` would remove its need for AWS credentials; the
example's claim write (`If-None-Match`) would then depend on Assumption A-10.

Language (section 20): in the example, `tenant/` and `infra/` are TypeScript and remain allowed as
tenant code and tenant infrastructure. `proxy/` is also TypeScript, but the proxy is framework
code under R-NFR-02, so it is a prototype of the behavior in R-PRX-01 to R-PRX-11 and MUST be
reimplemented in the language chosen in D-9. Its behavior is the reference for the rewrite.

## 20. Non-functional requirements: implementation language

- **R-NFR-01** All framework code MUST be written in a memory-safe language that is compiled to an
  executable artifact before deployment. Rust is the default language. A framework component MAY
  use a different memory-safe compiled language only with a written justification recorded in the
  design. (I)
- **R-NFR-02** "Framework code" means every component that runs as part of the framework and is
  not specific to one task type: the task API handlers, dispatcher, streamer, CVM, built-in
  scope-down hooks, status updater, sweeper, finalizer, egress proxy, and the tooling that validates
  configuration or gates deployment (including the hook dry-run command). (I)
- **R-NFR-03** Tenant code, meaning the workload implementation of a task type and its tests, MAY
  be written in any language, including TypeScript. Infrastructure definitions that deploy a
  tenant (its function, VPC, endpoints, and roles) MAY be written in TypeScript. The framework's own
  declarative infrastructure definitions are also exempt from R-NFR-01 and MAY be TypeScript. The
  tenant-side harness is tenant code [Decision D-10]. (I)
- **R-NFR-04** Framework code MUST NOT use constructs that bypass the language's memory safety,
  such as `unsafe` blocks in Rust, the `unsafe` package or `cgo` in Go, or their equivalents in
  the chosen language. A build check MUST enforce this. A narrowly scoped exception MAY be granted
  only with a written justification and review, and MUST be confined to a single named module
  that is listed in the repository. For Rust, every framework crate MUST set `unsafe_code` to
  `forbid` (crate attribute or workspace lint), and an exception module MUST instead set it to
  `deny` with each use annotated. (T, I)
- **R-NFR-05** Framework code MUST NOT link to native libraries written in a memory-unsafe
  language unless that dependency is listed with a written justification. Direct dependencies
  SHOULD themselves be written in the chosen memory-safe language. Dependencies MUST be pinned
  by a lockfile, and a software bill of materials SHOULD be produced for each release. (I)
- **R-NFR-06** Framework code that parses untrusted input MUST bound the size and depth of what it
  accepts. This applies to HTTP requests, the TLS ClientHello, envelopes, completion markers,
  hook responses, policy documents, and configuration files. Such parsers SHOULD be exercised by
  fuzzing. (T)
- **R-NFR-07** The build MUST fail when R-NFR-04 or R-NFR-05 is violated. (T)
- **R-NFR-08** The interfaces between the framework and tenants, namely the envelope, the
  completion marker, the hook request and response, and the error-code set, MUST be defined as
  language-neutral, versioned schemas, so that tenants and hooks can be written in any language
  without framework changes. (I)
- **R-NFR-09** Framework artifacts MUST be built from pinned dependencies and pinned toolchain
  versions, and SHOULD be reproducible. (I)
- **R-NFR-10** The conformance contract in R-NFR-08 MUST be accompanied by an executable
  conformance check that a tenant, in any language, can run against its own harness. The check
  MUST cover envelope validation, tenant ID comparison, the S3 claim, explicit credentials, marker
  ordering, and the fixed error-code set. (T)
