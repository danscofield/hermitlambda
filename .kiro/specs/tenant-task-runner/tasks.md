# Implementation Plan: Tenant Task Runner (hermitlambda)

## Overview

Framework code (task API, dispatcher, streamer, CVM, hooks, status updater, sweeper, finalizer,
egress proxy, config validation, hook dry-run CLI) is written in Rust in a Cargo workspace, with
`proptest` for property tests (R-NFR-01, R-NFR-02, Decision D-9). The egress proxy is a Rust
rewrite of the TypeScript prototype in `examples/screenshot-tenant/proxy/`, which is the behavioral
reference and is not reused. Tenant code and tenant infrastructure stay TypeScript
(`examples/screenshot-tenant/tenant/` and `infra/`), with `fast-check` for property tests
(R-NFR-03, Decision D-10). The framework's own CDK definitions are TypeScript (Decision D-11).

Deployment and test account layout (no requirement changes; account IDs, profiles, and region are
deploy parameters, never hard-coded):

- Hermit account 111111111111 (CLI profile `hermit`, full admin, usable for local testing): control
  plane, task API, task store, output bucket and locked results prefix, base roles, CVM, hook
  Lambdas, finalization components, and the caller role.
- Sandbox account 222222222222 (CLI profile `sandbox`): example tenants (PER_TENANT functions,
  canary roles, tenant VPC, S3 gateway endpoint, DNS Firewall, egress proxy Fargate service and
  PrivateLink endpoint service).
- Client account 333333333333 (default CLI profile): plays the caller. Per R-API-13, callers in
  other accounts are out of scope, so the client assumes a caller role in the hermit account (which
  trusts the client account) and signs SigV4 requests with that role's credentials. The task owner
  is that role ARN. This also exercises R-API-12 per-task-type grants.
- The R-TOP-02 same-account warning is expected in some setups of this layout (for example local
  testing with a tenant in the hermit account). It stays a warning and the error setting stays off.
- The target region is us-west-2 for now, kept as a deploy parameter. The task 12.5 preflight
  still verifies that the region supports Lambda tenant isolation.

Order of work: workspace and shared schemas, then registry, task store, CVM and hooks, API,
dispatcher, streamer, finalization, proxy, tenant harness, infrastructure, and last the deployed
verification tests for the open assumptions. Property tests sit next to the code they check.
Each component is wired into its caller in the same group, so nothing is left orphaned.

## Tasks

- [x] 1. Set up the Rust workspace and shared interface schemas
  - [x] 1.1 Create the Cargo workspace and build gates
    - Create crates: `core` (types, schemas), `registry`, `store`, `cvm`, `hooks`, `api`, `dispatcher`, `streamer`, `finalization` (status updater, sweeper, finalizer), `proxy`, `cli`
    - Set `unsafe_code = "forbid"` in workspace lints for every crate, with a build check that fails on `unsafe` or on a native-library dependency without a listed justification
    - Pin the toolchain (`rust-toolchain.toml`), commit `Cargo.lock`, add `cargo deny` and SBOM generation to the build
    - Add `proptest` as a dev-dependency and a shared helper for the 100-iteration minimum and the `// Feature: tenant-task-runner, Property N: ...` tag
    - _Requirements: R-NFR-01, R-NFR-02, R-NFR-04, R-NFR-05, R-NFR-07, R-NFR-09_

  - [x] 1.2 Define core domain types and language-neutral versioned schemas
    - In `core`: `TaskId` (UUIDv4), `TaskState`, `Delivery`, `OutputAccess`, `Credentials`, `Network`, `InputMode`, `ErrorCode`, `TaskRecord`, `Principal`
    - Define JSON Schemas (versioned) for the envelope, completion marker, hook request, hook response, and the fixed error-code set; generate or validate the Rust types against them
    - Implement bounded-size and bounded-depth parsing helpers for envelopes, markers, hook responses, policy documents, and config files
    - Add unit tests that round-trip each schema and reject oversized or too-deep input
    - _Requirements: R-NFR-06, R-NFR-08, R-DSP-02, R-DSP-04, R-HOOK-02, R-FN-08, R-API-04_

- [x] 2. Implement the task type registry and deploy-time validation
  - [x] 2.1 Implement `TaskTypeConfig` and `validate_registry`
    - Parse deploy-time configuration into `TaskTypeConfig`
    - Implement the pure `validate_registry(configs) -> Result<ValidatedRegistry, Vec<ConfigError>>`: required-field rules, the R-REG-03 combination table, whole-registry validation with all errors reported and no partial result
    - Implement the `same-account` warning and the setting that makes it an error
    - _Requirements: R-REG-01, R-REG-02, R-REG-03, R-REG-05, R-REG-06, R-TOP-01, R-TOP-02_

  - [ ]* 2.2 Write property test for combination validation
    - **Property 7: Deploy-time validation accepts exactly the defined (delivery, output_access, credentials) combinations**
    - **Validates: Requirements R-REG-02, R-REG-03**

  - [ ]* 2.3 Write property test for whole-registry validation
    - **Property 8: A single invalid task type fails the whole registry validation**
    - **Validates: Requirements R-REG-06**

  - [x] 2.4 Implement deploy-time function checks
    - Using the Lambda API, verify each tenant function exists, has `TenantIsolationMode = PER_TENANT`, has timeout >= `timeout_seconds`, and uses no function URL, provisioned concurrency, or SnapStart
    - Verify one function and one canary role per task type
    - Add example-based tests for each rejection message
    - _Requirements: R-REG-04, R-REG-05_

- [x] 3. Implement the task store and state machine
  - [x] 3.1 Implement the DynamoDB task store and the monotonic state machine
    - Conditional-write transitions that only move forward; terminal states immutable; late markers and late stream events are no-ops
    - Record state history, owner, hook audit data, and error code; never credentials, presigned URLs, or input
    - Add a TTL attribute from the configured retention (default 24 hours)
    - Add a tenant-ID retirement check so a tenant ID cannot be dispatched again after a terminal state
    - _Requirements: R-DSP-07, R-TEN-02, R-OBS-01, R-RET-01, R-CVM-10_

  - [ ]* 3.2 Write property test for state transitions
    - **Property 17: Task state transitions are monotonic and terminal states are immutable**
    - **Validates: Requirements R-DSP-07**

  - [ ]* 3.3 Write property test for tenant ID reuse
    - **Property 9: A tenant ID is never reused after its task reaches a terminal state**
    - **Validates: Requirements R-TEN-02**

- [x] 4. Implement the CVM and scope-down hooks
  - [x] 4.1 Implement the hook protocol and response lint
    - Hook request/response types with `api_version` check
    - Lint rejecting wildcard `Allow` resource or action, `NotAction`, `NotResource`, `Principal`, `iam:*`, `sts:*`, reserved tag keys, and managed policy ARNs outside the allowlist
    - Default task-ID scoping of `Allow` resources for custom hooks, with the explicit relax setting
    - STS policy and tag size limit checks
    - _Requirements: R-HOOK-02, R-HOOK-06, R-HOOK-07, R-HOOK-08_

  - [ ]* 4.2 Write property test for the lint
    - **Property 13: The lint rejects every forbidden IAM construct in a hook response**
    - **Validates: Requirements R-HOOK-06**

  - [ ]* 4.3 Write property test for task-ID resource scoping
    - **Property 14: Custom-hook `Allow` resources must scope to the task ID unless explicitly relaxed**
    - **Validates: Requirements R-HOOK-07**

  - [x] 4.4 Implement the hook request builder, hook invoker, and built-in hook
    - Build requests from task metadata and hook config; include caller input only when `pass_input = true`
    - Invoke the hook Lambda with a 2-second default bound (Lambda only, Decision D-8)
    - Built-in hook returns no additional grants
    - _Requirements: R-HOOK-01, R-HOOK-03, R-HOOK-04, R-HOOK-09, R-SEC-02_

  - [ ]* 4.5 Write property test for hook input forwarding
    - **Property 26: A task type with `pass_input = false` never forwards caller input to the hook**
    - **Validates: Requirements R-SEC-02, R-HOOK-04**

  - [x] 4.6 Implement session duration calculation
    - Compute duration >= 900 s, >= timeout + max async event age + margin, <= base role maximum session duration
    - Fail the task before invocation when no duration satisfies all bounds; apply the same bound to presigner sessions
    - _Requirements: R-CVM-05_

  - [ ]* 4.7 Write property test for session duration
    - **Property 15: A session duration exists within all configured bounds, or the task fails before invocation**
    - **Validates: Requirements R-CVM-05**

  - [x] 4.8 Implement the presigned target builder
    - Presigned POST policy with key or key-prefix condition, `content-length-range`, and fixed content type when the task type defines one
    - Claim target as a presigned PUT with `If-None-Match: *` signed in
    - Sign only with the task's scoped session
    - _Requirements: R-OUT-06, R-OUT-07, R-OUT-08, R-OUT-09, R-TEN-04_

  - [ ]* 4.9 Write property test for POST policies
    - **Property 21: Presigned POST policies always combine the key scope, size cap, and content type in one document**
    - **Validates: Requirements R-OUT-07**

  - [x] 4.10 Implement `Cvm::vend`
    - Call the hook, lint, merge the mandatory output grant (`s3:PutObject` on exactly `outputs/<task_type>/<task_id>/*`) when `output_access != none`, assume the base role with `RoleSessionName = task_id` and non-overridable `tenant_id` and `task_type` tags
    - For `presigned` output, use the session only to sign and never return it for delivery
    - Fail closed on hook error, timeout, lint failure, or STS error
    - Record hook ID and version, hook API version, policy hash, tags, and issue and expiry times; never credentials
    - Ensure no log, metric, or trace field carries credentials or presigned URLs
    - _Requirements: R-CVM-01, R-CVM-02, R-CVM-03, R-CVM-04, R-CVM-06, R-CVM-07, R-CVM-10, R-SEC-01_

  - [ ]* 4.11 Write property test for policy composition
    - **Property 12: The composed session policy always contains exactly the mandatory grant plus lint-passing hook statements**
    - **Validates: Requirements R-CVM-03, R-CVM-04**

  - [ ]* 4.12 Write property test for secret handling
    - **Property 11: Secrets never appear in CVM-observable storage**
    - **Validates: Requirements R-CVM-06**

  - [x] 4.13 Implement the hook dry-run command
    - `hermitlambda hook dry-run` runs a hook on a sample task and prints the composed session policy and lint result
    - _Requirements: R-HOOK-10, R-NFR-02_

- [x] 5. Implement the task API
  - [x] 5.1 Implement authentication, owner derivation, and per-task-type authorization
    - SigV4 only, no anonymous operation
    - Owner is the user ARN, or the role ARN without session name
    - Per-task-type submit and read permissions through IAM policy, checked before any CVM or tenant call
    - _Requirements: R-API-11, R-API-12, R-API-13_

  - [ ]* 5.2 Write property test for owner derivation
    - **Property 6: Owner is a pure function of the authenticated principal**
    - **Validates: Requirements R-API-13**

  - [x] 5.3 Implement `submit` and `get_status`
    - Reject unknown task type and oversized input before any vend or invoke; generate `task_id` server-side and ignore caller-supplied values; record `PENDING` before dispatch; return 202 for S3 delivery
    - Identical not-found response for non-owned and nonexistent tasks
    - Serve result presigned URLs only from the locked results prefix, with fixed content type and `Content-Disposition: attachment`; expose only the fixed error codes
    - Send `task_id` first on stream delivery
    - _Requirements: R-API-01, R-API-02, R-API-03, R-API-04, R-API-05, R-API-06, R-API-07, R-API-09, R-API-10, R-INP-01_

  - [ ]* 5.4 Write property test for early rejection
    - **Property 1: Unknown or unauthorized task type never reaches credential vending or invocation**
    - **Validates: Requirements R-API-02, R-API-12**

  - [ ]* 5.5 Write property test for input size
    - **Property 2: Oversized input is rejected before any side effect**
    - **Validates: Requirements R-API-03, R-INP-01**

  - [ ]* 5.6 Write property test for response contents
    - **Property 3: API responses never contain secrets, internal identifiers, or unconstrained tenant text**
    - **Validates: Requirements R-API-07, R-API-09**

  - [ ]* 5.7 Write property test for task ID generation
    - **Property 4: `task_id` is always server-generated and caller-supplied values are ignored**
    - **Validates: Requirements R-API-04**

  - [ ]* 5.8 Write property test for ownership responses
    - **Property 5: Ownership-scoped reads are indistinguishable from not-found**
    - **Validates: Requirements R-API-06**

  - [x] 5.9 Implement per-caller rate limits and quotas
    - Distinguishable throttle response
    - _Requirements: R-API-08_

  - [x] 5.10 Implement `input_mode = s3`
    - Control-plane-generated key, presigned upload with size cap, fixed content type, short expiry
    - At submission verify existence, size, and ownership, then pin by version or copy to a task-keyed key; give the tenant a presigned GET or exact-key grant only
    - _Requirements: R-INP-02, R-INP-03, R-INP-04, R-INP-05_

- [x] 6. Implement the dispatcher
  - [x] 6.1 Implement envelope building and async dispatch
    - Build the versioned envelope; include `credentials` only when vended; add the `output` section by `output_access`
    - Invoke asynchronously with `TenantId = task_id`; set `RUNNING` only on HTTP 202, otherwise end failed and retire the tenant ID
    - Skip the CVM entirely when the task type needs no session
    - Wire the dispatcher to the API's S3-delivery path
    - _Requirements: R-DSP-01, R-DSP-02, R-DSP-03, R-TEN-01, R-STR-07, R-CVM-07_

  - [ ]* 6.2 Write property test for credential-less tasks
    - **Property 20: A fully credential-less, output-less stream task never touches the CVM**
    - **Validates: Requirements R-STR-07**

- [x] 7. Implement the streamer
  - [x] 7.1 Implement streaming invocation and forwarding
    - `InvokeWithResponseStream` with `TenantId = task_id`; send `task_id` first; opaque forwarding with a fixed-capacity buffer and caller backpressure
    - Enforce `max_stream_bytes`, `idle_timeout_seconds`, and `timeout_seconds` by closing the caller connection
    - Set state from the stream's terminal event, `CLIENT_DISCONNECTED` when an early disconnect is detected (best effort), and follow the finalizer copy before `SUCCEEDED` when `output_access != none`
    - No retries and automatic client retries disabled; never write streamed bytes to S3
    - Wire the streamer to the API's stream-delivery path
    - _Requirements: R-STR-01, R-STR-02, R-STR-03, R-STR-04, R-STR-05, R-STR-06, R-STR-08, R-STR-09, R-API-10_

  - [ ]* 7.2 Write property test for stream limits and buffering
    - **Property 19: Streamer buffering stays within a fixed bound and a breached limit always stops forwarding**
    - **Validates: Requirements R-STR-03, R-STR-04**

- [x] 8. Implement completion and finalization
  - [x] 8.1 Implement the status updater
    - Handle S3 `ObjectCreated` events for `_status.json`; accept only when the key matches exactly, the task exists and is `RUNNING`, the size is within the cap, and the content matches the schema
    - Trigger the finalizer on an accepted marker
    - _Requirements: R-DSP-04, R-DSP-05, R-DSP-07_

  - [ ]* 8.2 Write property test for marker acceptance
    - **Property 16: The status updater accepts a marker if and only if every acceptance condition holds**
    - **Validates: Requirements R-DSP-05**

  - [x] 8.3 Implement the finalizer
    - Bounded copy to the locked results prefix, excluding `_started` and `_status.json`, with size and object-count limits
    - Keep the task `RUNNING` during the copy; set `SUCCEEDED` after, `FAILED` on copy failure; issue no result URL before the copy completes
    - Only the finalizer role may write the locked prefix
    - _Requirements: R-DSP-08, R-OUT-02, R-OUT-05, R-OUT-11, R-OUT-12_

  - [ ]* 8.4 Write property test for finalization ordering
    - **Property 18: Results are never visible before finalization completes, and a failed copy never yields success**
    - **Validates: Requirements R-DSP-08**

  - [ ]* 8.5 Write property test for the copy set
    - **Property 22: The finalizer's copy set always excludes the claim and marker objects**
    - **Validates: Requirements R-OUT-12**

  - [x] 8.6 Implement the sweeper
    - Scheduled; finalize tasks `RUNNING` past `timeout_seconds` plus margin as `TIMED_OUT`, or `UNKNOWN` when the cause is unclear
    - Add the output-prefix size detection and alarm path for prefix outputs
    - _Requirements: R-DSP-06, R-OUT-02, R-OUT-10_

- [x] 9. Checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 10. Rewrite the egress proxy in Rust
  - [x] 10.1 Implement allowlist parsing and matching
    - Port behavior of `proxy/src/allowlist.ts`: exact hostnames and wildcard subdomains with at least two labels after the wildcard; refuse to start on an empty or malformed list
    - _Requirements: R-PRX-02_

  - [ ]* 10.2 Write property test for allowlist parsing
    - **Property 30: The proxy allowlist parser accepts exactly well-formed entries**
    - **Validates: Requirements R-PRX-02**

  - [x] 10.3 Implement public-address classification
    - Port `proxy/src/ip.ts`: reject private, loopback, link-local (including instance metadata), carrier-grade NAT, multicast, reserved, documentation, and IPv4-mapped addresses
    - _Requirements: R-PRX-04_

  - [x] 10.4 Implement the ClientHello parser
    - Port `proxy/src/sni.ts`: extract SNI, detect ECH and legacy ESNI, bounded and fuzz-safe, reject unparseable hellos
    - _Requirements: R-PRX-05, R-NFR-06_

  - [x] 10.5 Implement CONNECT handling and check ordering
    - Port `proxy/src/proxy.ts` and `main.ts`: CONNECT only, allowlist, IP-literal and port checks, own DNS resolution, address vetting, ClientHello, SNI match, then connect to the vetted address only
    - No upstream connection before every check passes; no decryption or modification of tunnelled bytes
    - _Requirements: R-PRX-01, R-PRX-03, R-PRX-04, R-PRX-05, R-PRX-06, R-PRX-07_

  - [ ]* 10.6 Write property test for SNI gating
    - **Property 32: The proxy connects upstream if and only if the ClientHello carries a matching, parseable, non-ECH SNI**
    - **Validates: Requirements R-PRX-05, R-PRX-06**

  - [ ]* 10.7 Write property test for host, port, and address gating
    - **Property 31: The proxy connects upstream if and only if host, port, and every resolved address pass vetting**
    - **Validates: Requirements R-PRX-03, R-PRX-04**

  - [x] 10.8 Implement resource limits and structured logging
    - Limits for header size, header and ClientHello timeouts, upstream connect, idle, connection duration, bytes per connection, concurrent connections
    - One structured log entry per allow, deny, and close decision, with no payload
    - _Requirements: R-PRX-08, R-PRX-09_

  - [ ]* 10.9 Write property test for resource limits
    - **Property 33: The proxy enforces every configured resource limit independently**
    - **Validates: Requirements R-PRX-08**

  - [x] 10.10 Package the proxy and add fuzz targets
    - Replace the TypeScript Dockerfile with a Rust multi-stage build for Fargate, multi-AZ configuration input
    - Add `cargo-fuzz` targets for the ClientHello parser, allowlist parser, and CONNECT request parser
    - Document the Host-header limitation of an SNI-only proxy
    - _Requirements: R-PRX-10, R-PRX-11, R-NFR-06, R-NFR-09_

- [x] 11. Update and verify the TypeScript tenant code
  - [x] 11.1 Align the example tenant harness with the contract
    - In `tenant/src/envelope.ts`, `handler.ts`, `output.ts`: validate the whole envelope (targets under `outputs/<task_type>/<task_id>/`) before side effects, compare `context.tenantId` to `task_id`, claim before processing, marker last, explicit credentials only, refuse a second invocation per environment
    - Add support for `output_access = presigned` targets (claim PUT, POST uploads) alongside the existing `scoped` path
    - Fixed error-code classification with no workload text in the marker; confirm `INVALID_URL` and `NAVIGATION_FAILED` extensions
    - _Requirements: R-TEN-04, R-TEN-05, R-FN-01, R-FN-02, R-FN-03, R-FN-04, R-FN-05, R-FN-06, R-FN-07, R-FN-08, R-SHOT-06_

  - [ ]* 11.2 Write property test for envelope validation
    - **Property 23: Envelope validation runs before any side effect and rejects any output target outside the task's prefix**
    - **Validates: Requirements R-FN-01**

  - [ ]* 11.3 Write property test for tenant ID comparison
    - **Property 24: The tenant proceeds if and only if the context tenant ID equals the envelope's task ID**
    - **Validates: Requirements R-FN-02**

  - [ ]* 11.4 Write property test for error classification
    - **Property 25: Error classification always yields a fixed code and never leaks the original message**
    - **Validates: Requirements R-FN-08**

  - [ ]* 11.5 Write property test for claim and marker ordering
    - **Property 10: The completion marker is written if and only if the claim succeeded, and always last**
    - **Validates: Requirements R-TEN-04, R-FN-05**

  - [x] 11.6 Build the executable conformance check
    - Language-neutral runner driven by the JSON schemas that a harness in any language can run; covers envelope validation, tenant ID comparison, the S3 claim, explicit credentials, marker ordering, and the error-code set
    - Run it against the TypeScript harness in CI
    - _Requirements: R-NFR-08, R-NFR-10_

  - [ ]* 11.7 Write property test for the URL policy
    - **Property 27: URL policy accepts a screenshot target if and only if every condition holds**
    - **Validates: Requirements R-SHOT-01**

  - [ ]* 11.8 Write property test for the request filter
    - **Property 28: The browser's request filter allows exactly the configured schemes**
    - **Validates: Requirements R-SHOT-03**

  - [ ]* 11.9 Write property test for oversized screenshots
    - **Property 29: An oversized screenshot always ends the task with `OUTPUT_TOO_LARGE`**
    - **Validates: Requirements R-SHOT-04**

- [x] 12. Implement infrastructure (TypeScript CDK)
  - [x] 12.1 Create the control plane stack
    - API with IAM auth, Rust Lambda functions (provided.al2023), DynamoDB task store with TTL, S3 event notification for `_status.json`, sweeper schedule, hook Lambda role without STS permissions
    - Output bucket: block public access, TLS only, SSE, lifecycle expiry <= retention, deny writes under `outputs/*` outside tenant VPC S3 endpoints, locked results prefix writable only by the finalizer role, deny `PutObject` to `_started` keys lacking `s3:if-none-match`
    - Async invoke config with zero retries and no destinations or DLQ; streamer function timeout bound
    - CVM-only trust on base roles with `sts:AssumeRole` and `sts:TagSession`, explicit S3 deny outside the output prefix; least-privilege roles for every control-plane component
    - Registry validation as a deploy gate; the same-account warning is surfaced as a warning only
    - Cross-account (hermit account, deployed with profile `hermit`): grant the dispatcher and streamer roles `lambda:InvokeFunction` and `lambda:InvokeWithResponseStream` on the sandbox tenant function ARNs taken from configuration (or `sts:AssumeRole` on an assumable sandbox invoke role, if that option is chosen over a function resource policy)
    - Output bucket policy: allow tenant writes under `outputs/*` only when `aws:SourceVpce` equals the sandbox tenant VPC S3 endpoint ID, passed as a parameter (replaces any same-account VPC assumption)
    - Take account IDs, profile names, and region from stack parameters or context, with no hard-coded values
    - _Requirements: R-TOP-01, R-TOP-02, R-TEN-03, R-CVM-01, R-CVM-08, R-CVM-09, R-HOOK-03, R-OUT-01, R-OUT-03, R-OUT-04, R-OUT-09, R-OUT-11, R-RET-01, R-STR-08, R-SEC-03, R-REG-06, R-TOP-01_

  - [x] 12.2 Update the tenant stack in `examples/screenshot-tenant/infra/lib/stack.ts`
    - Canary execution role with only VPC ENI permissions; isolated-subnet VPC; S3 gateway endpoint with a prefix-scoped policy; security group egress limited to the proxy endpoint and S3; DNS Firewall block-all with allowlisted names, fail closed; PrivateLink to the Rust proxy service only for `network = egress-filtered`
    - Point the proxy service at the Rust image
    - Cross-account (sandbox account, deployed with profile `sandbox`): add a resource-based policy on each tenant function allowing the hermit dispatcher and streamer roles to call `InvokeFunction` and `InvokeWithResponseStream` (or create the assumable sandbox invoke role), with the hermit account ID and role ARNs as parameters
    - S3 gateway endpoint policy: allow only the hermit output bucket and its needed prefixes (bucket ARN is a parameter), and export the endpoint ID for the hermit bucket policy
    - Export the PrivateLink endpoint service name for the egress proxy; account IDs, profiles, and region are parameters, never hard-coded
    - _Requirements: R-TOP-01, R-NET-01, R-NET-02, R-NET-03, R-NET-04, R-NET-05, R-NET-06, R-CAN-01, R-REG-05_

  - [x] 12.3 Add alarms, canary alert, and runbook
    - Canary alert on execution-role use by anything other than the Lambda service, with the baseline exclusion as configuration
    - Alarms for proxy denies, sweeper-finalized tasks, throttled submissions, and tenant environment cap
    - Runbook file: disable task type, invalidate sessions, review the window
    - _Requirements: R-CAN-02, R-CAN-03, R-CAN-04, R-OBS-02, R-OBS-03, R-LIM-01_

  - [x] 12.4 Write infrastructure assertion tests
    - CDK assertions for bucket policy and lifecycle, role trust, canary permissions, security group, endpoint policy, async config, and no-DLQ
    - Assert the cross-account pieces: tenant function resource policy principals, `aws:SourceVpce` condition on the bucket policy, endpoint policy bucket scope, caller role trust, and that no account ID or region is hard-coded
    - _Requirements: R-OUT-01, R-OUT-03, R-OUT-04, R-CVM-08, R-CAN-01, R-NET-03, R-TEN-03, R-TOP-01_

  - [x] 12.5 Add deployment parameters and a region preflight check
    - Define one parameter file shape (account IDs `111111111111`, `222222222222`, `333333333333` as example values, CLI profile names, region) read by both CDK apps and scripts
    - Add a preflight script that fails when the configured region does not support Lambda tenant isolation (checked by creating or inspecting a throwaway `PER_TENANT` function, or an equivalent API check) and when a profile resolves to an unexpected account ID
    - Default the region parameter to us-west-2, and still fail the preflight if the region lacks support or the parameter is overridden to an unsupported one
    - _Requirements: R-TOP-01, R-REG-04_

  - [x] 12.6 Add the caller role stack in the hermit account
    - Create a caller role that trusts the client account principal, with IAM grants per task type for submit and read (for example one role allowed for the screenshot type and a second role without it, for tests)
    - Task owner is the role ARN without session name; the client account ID and allowed task types are parameters
    - _Requirements: R-API-11, R-API-12, R-API-13, R-TOP-01_

  - [x] 12.7 Write per-account deployment scripts and docs
    - Document and script the deploy order: (1) sandbox tenant stack and PrivateLink endpoint service with profile `sandbox`; (2) hermit control plane with profile `hermit`, using the sandbox outputs (function ARNs, VPC endpoint ID, endpoint service name); (3) caller role in the hermit account; (4) caller-side usage from the client account (default profile) that assumes the caller role and signs SigV4 requests
    - Include teardown in reverse order and the preflight check from 12.5
    - _Requirements: R-TOP-01, R-TOP-02, R-API-13_

  - [x] 12.8 Restrict tenant security group S3 egress to the S3 prefix list
    - In `examples/screenshot-tenant/infra/lib/stack.ts`, replace the TCP 443 egress rule to `0.0.0.0/0` with a rule whose destination is the S3 managed prefix list for the configured region (resolved from a parameter or lookup, not hard-coded)
    - Keep the TCP 3128 rule toward the proxy endpoint security group; allow no other egress
    - Tighten the 12.4 assertion in `examples/screenshot-tenant/test/stack.test.ts` so it fails on any egress rule to a CIDR range and requires the S3 prefix list destination
    - Re-run the tenant infrastructure tests and `tsc --noEmit`
    - _Requirements: R-NET-03_

  - [x] 12.9 Add shared Lambda runtime glue and the build script
    - Add a `lambda-common` crate (or module) with `lambda_runtime` and AWS SDK client setup (DynamoDB, S3, STS, Lambda), config loading from environment variables set by the control plane stack, and structured logging that never emits credentials or presigned URLs
    - Implement the DynamoDB-backed `TaskStore`, S3, STS and Lambda-invoke adapters behind the existing crate traits so the library logic is unchanged
    - Extend `scripts/build.sh` to cross-compile each handler for `aarch64-unknown-linux-musl` and package `target/lambda/<name>/bootstrap` for `hook`, `cvm`, `api`, `dispatcher`, `streamer`, `status-updater`, `finalizer`, `sweeper`
    - Keep `unsafe_code = "forbid"` and the `cargo deny` gate passing
    - _Requirements: R-NFR-01, R-NFR-04, R-NFR-05, R-SEC-01, R-TOP-01_

  - [x] 12.10 Implement the `hook` and `cvm` Lambda handlers
    - `hook`: the built-in scope-down hook entry point returning no additional grants, with `api_version` handling
    - `cvm`: wire `Cvm::vend` to its Lambda entry point using the base role from configuration; fail closed on any error
    - _Requirements: R-HOOK-01, R-HOOK-03, R-CVM-01, R-CVM-02, R-CVM-07, R-SEC-01_

  - [x] 12.11 Implement the `api` Lambda handler
    - Authenticate from the API Gateway IAM identity, derive the owner, and route `submit` and `get_status` to the existing API logic
    - Wire the store, registry, CVM, dispatcher and presigner adapters; return the fixed response shapes and error codes
    - _Requirements: R-API-01, R-API-05, R-API-06, R-API-11, R-API-12, R-API-13_

  - [x] 12.12 Implement the `dispatcher` and `streamer` Lambda handlers
    - `dispatcher`: build the envelope and invoke the tenant function asynchronously with `TenantId = task_id`, cross-account
    - `streamer`: `InvokeWithResponseStream` with the fixed buffer, limits and state updates, returning a response-streaming Lambda response
    - _Requirements: R-DSP-01, R-DSP-03, R-TEN-01, R-STR-01, R-STR-02, R-STR-03, R-STR-04, R-STR-05_

  - [x] 12.13 Implement the `status-updater`, `finalizer` and `sweeper` Lambda handlers
    - `status-updater`: S3 `ObjectCreated` event for `_status.json`, then trigger the finalizer
    - `finalizer`: bounded copy to the locked results prefix, then set the final state
    - `sweeper`: scheduled handler for timed-out tasks
    - _Requirements: R-DSP-04, R-DSP-05, R-DSP-06, R-DSP-08, R-OUT-02, R-OUT-05, R-OUT-11, R-OUT-12_

  - [x] 12.14 Add handler tests and replace the stub bootstraps
    - Unit tests per handler against fake adapters for the main success and failure paths
    - Remove `deploy/stub-lambdas/` and its README; update `docs/deployment.md` and `docs/deployed-verification.md` to use the real build
    - Redeploy the hermit control plane with the real bundles and confirm the stack and `deploy/preflight.py --live` still pass
    - _Requirements: R-NFR-02, R-TOP-01_

  - [x] 12.15 Make the egress-filtered tenant stack deployable without local Docker
    - Provide a path for building and publishing the Rust proxy image (for example a CodeBuild project, a documented remote builder, or an ECR image URI parameter) so `network = egress-filtered` deploys on a machine without Docker
    - Document the chosen path in `docs/deployment.md`
    - _Requirements: R-PRX-10, R-NET-01, R-TOP-01_

- [x] 13. Add deployed verification tests for open assumptions
  - [x]* 13.1 A-10: create-if-absent through a presigned target
    - Deployed test: a second write to the same presigned claim target fails with 412 or 409, and a claim write without `If-None-Match` is denied by the bucket policy
    - _Requirements: R-OUT-09, R-TEN-04_

  - [x]* 13.2 A-11: presigned POST through the tenant VPC endpoint
    - Deployed test: in-bounds, in-prefix upload succeeds; oversized upload, out-of-prefix key, and wrong content type are rejected
    - _Requirements: R-OUT-07, R-OUT-08_

  - [x]* 13.3 A-1: stream invocation survives caller disconnect
    - Deployed test: disconnect mid-stream, then observe the tenant still finishes and writes its completion marker, and that the task ends in the state from the stream's terminal event (`CLIENT_DISCONNECTED` is allowed but not required)
    - _Requirements: R-STR-05, R-STR-06_

  - [x]* 13.4 A-2: tenant ID in the invocation context
    - Deployed test per supported runtime that the context exposes the tenant ID and that the harness refuses a mismatch
    - _Requirements: R-FN-02_

  - [x]* 13.5 A-5: DNS Firewall and network isolation
    - Deployed test that non-allowlisted names are blocked, the firewall fails closed, and the tenant has no route except S3 and the proxy endpoint
    - _Requirements: R-NET-01, R-NET-04, R-NET-05_

  - [x]* 13.6 A-6: zero-log canary role
    - Deployed test that a VPC-attached function runs with only the ENI permissions
    - _Requirements: R-CAN-01, R-CAN-02_

  - [x]* 13.7 A-9: screenshot tenant end to end
    - Deployed test that `@sparticuz/chromium` with `puppeteer-core` launches and captures through the proxy, and that an out-of-allowlist target gives `NAVIGATION_FAILED`
    - _Requirements: R-SHOT-02, R-SHOT-03, R-SHOT-06_

  - [x]* 13.8 A-3 and A-4: environment cap and teardown measurement
    - Script that measures retired environment aging and teardown time and records the results
    - _Requirements: R-LIM-01, R-TEN-07_

  - [x]* 13.9 A-7 and A-8: STS and async payload limits
    - Tests at the session policy size limit and at the async payload limit for `max_input_bytes`
    - _Requirements: R-HOOK-08, R-INP-01_

  - [x]* 13.10 Cross-account caller test
    - Deployed test from the client account (default profile): assume the hermit caller role, submit a screenshot task with SigV4 using that role's credentials, and read it back (owner is the role ARN)
    - Assert denial for a task type the role lacks, and the not-found response for another role's task
    - Assert the hermit dispatcher can invoke the sandbox tenant function across accounts, and that an upload from outside the sandbox VPC endpoint is rejected by the `aws:SourceVpce` bucket policy
    - Take account IDs, profiles, and region from the parameter file (12.5)
    - _Requirements: R-API-06, R-API-11, R-API-12, R-API-13, R-OUT-03, R-TOP-01_

- [x] 14. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- Tasks marked with `*` are optional and can be skipped for a faster MVP. The deployed verification tests in group 13 need a deployed stack and AWS credentials.
- Each task references specific requirements for traceability.
- Property tests validate the 33 correctness properties in the design, one task per property. Rust uses `proptest`, TypeScript uses `fast-check`, each at 100 or more iterations.
- The TypeScript proxy in `examples/screenshot-tenant/proxy/` is a behavioral reference only. Remove it once the Rust proxy in group 10 passes.
- Requirements R-API-08 to R-API-09 and similar response rules are covered by the API tasks. Requirements that are documentation or deployer procedures (R-TEN-06, R-CAN-05, R-PRX-11 text beyond the doc note) have no separate coding task.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2"] },
    { "id": 2, "tasks": ["2.1", "3.1", "4.1", "4.6", "4.8", "10.1", "10.3", "10.4", "11.1"] },
    { "id": 3, "tasks": ["2.2", "2.3", "2.4", "3.2", "3.3", "4.2", "4.3", "4.4", "4.7", "4.9", "5.1", "10.2", "10.5", "11.2", "11.3", "11.4", "11.5", "11.6", "11.7", "11.8", "11.9", "12.5"] },
    { "id": 4, "tasks": ["4.5", "4.10", "5.2", "5.9", "10.6", "10.7", "10.8", "12.1", "12.2"] },
    { "id": 5, "tasks": ["4.11", "4.12", "4.13", "5.3", "6.1", "8.1", "8.3", "8.6", "10.9", "10.10", "12.3", "12.6"] },
    { "id": 6, "tasks": ["5.4", "5.5", "5.6", "5.7", "5.8", "5.10", "6.2", "7.1", "8.2", "8.4", "8.5", "12.4", "12.7"] },
    { "id": 7, "tasks": ["7.2", "12.8", "12.9", "12.15", "13.1"] },
    { "id": 8, "tasks": ["12.10", "12.11", "12.12", "12.13"] },
    { "id": 9, "tasks": ["12.14"] },
    { "id": 10, "tasks": ["13.2", "13.3", "13.4", "13.5", "13.6", "13.7", "13.8", "13.9", "13.10"] }
  ]
}
```
