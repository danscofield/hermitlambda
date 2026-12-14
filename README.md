# hermitlambda

hermitlambda runs dangerous workloads on untrusted input inside single-use, tenant-isolated AWS
Lambda execution environments. A caller submits a task type and an input to an API. The control
plane passes the workload inputs, scoped credentials or presigned upload targets, an output location, and executes it in a constrained environment.

The core framework is workload agnostic and workloads are considered **tenants**: one Lambda function
per task type, written in any language, that follows a small contract. Rendering a web page, parsing
an uploaded document, transcoding media and running a user-supplied script all fit the same shape.
`examples/screenshot-tenant/` is the reference tenant.

## What it gives a tenant

| Boundary | What the tenant gets |
|----------|----------------------|
| Compute | A Lambda environment created for one tenant ID (`TenancyConfig.TenantIsolationMode = PER_TENANT`). The tenant ID is the task ID, so no two tasks share an environment. |
| Network | `none`: no route out at all. `egress-filtered`: a private path to an allowlisting egress proxy, plus S3 through a gateway endpoint. DNS Firewall blocks every other name. |
| Credentials | `none`, or a session scoped to one task (a task-ID-keyed output prefix plus whatever a scope-down hook adds), lasting no longer than the task needs. |
| Output | Presigned upload targets (`presigned`), a scoped S3 write grant (`scoped`), or nothing (`none`). Output lands under `outputs/<task_type>/<task_id>/`. |
| Results | The caller never reads the tenant's prefix. A finalizer copies the output to a locked results prefix after the task completes, and only that copy is exposed. |

A compromised tenant can reach at most its own task's output prefix, for at most `timeout_seconds`.

## How a task runs

1. `POST /tasks/<task_type>` with SigV4. The API checks the task type, the caller's permission, the
   input size and the rate limit before it calls anything else. It assigns a UUID `task_id` and
   records `PENDING`.
2. If the task type needs credentials or presigned targets, the credential vending machine (CVM)
   calls the task type's scope-down hook, lints the answer, adds the mandatory output grant and
   assumes a base role with a session policy and tags.
3. The dispatcher builds a versioned envelope and invokes the tenant function asynchronously with
   `TenantId = task_id`. The task becomes `RUNNING`.
4. The tenant claims its output (`_started`, create-if-absent), does the work, writes its output
   objects, and writes `_status.json` last.
5. A status updater validates the marker, the finalizer copies the output to the results prefix, and
   the task becomes `SUCCEEDED` or `FAILED`. A sweeper ends tasks that never finish.
6. The caller polls `GET /tasks/<task_id>` and receives presigned download URLs.

Task types can also use **stream delivery**: the streamer calls `InvokeWithResponseStream` and
forwards the tenant's bytes to the caller on the original connection.

## Writing a tenant

A tenant is a Lambda function created with tenant isolation, plus the infrastructure it needs. The
contract (full text in `design.md`, section 8):

1. Read the envelope (`crates/core/schemas/v1/envelope.schema.json`). Validate all of it before any
   side effect. Targets must sit under `outputs/<task_type>/<task_id>/`.
2. Compare the invocation context's tenant ID to the envelope's `task_id`. Refuse on mismatch or if
   the environment already ran a task.
3. Claim the output with a create-if-absent write to `_started`. A duplicate asynchronous delivery
   loses the claim and stops.
4. Decode the input and do the work. Use only the credentials or presigned targets in the envelope.
5. Write output objects, then `_status.json` last, with an error code from the fixed set (the
   framework's codes plus the task type's `extra_error_codes`). Never put workload text in the marker.

A language-neutral conformance runner in `conformance/` checks a harness against the schemas. The
TypeScript harness in `examples/screenshot-tenant/tenant/` passes it.

## Registering a task type

Each task type is an entry in the registry file, validated as a whole at deploy time:

```json
{
  "id": "screenshot",
  "function": "arn:aws:lambda:<region>:<tenant-account>:function:<name>",
  "delivery": "s3",
  "output_access": "presigned",
  "credentials": "none",
  "timeout_seconds": 90,
  "max_input_bytes": 4096,
  "input_mode": "inline",
  "network": "egress-filtered",
  "base_role": "arn:aws:iam::<control-plane-account>:role/<base-role>",
  "output_bucket": "arn:aws:s3:::<output-bucket>",
  "output_keys": ["screenshot.png", "_status.json"],
  "extra_error_codes": ["INVALID_URL", "NAVIGATION_FAILED"]
}
```

`output_access` and `credentials` are independent settings. Not every combination is allowed, and
`validate_registry` rejects the whole registry if any entry is invalid. See `docs/design.md` for the
rules (`design.md`, section 3) and `deploy/verify/registry.json` for a working file.

## Repository layout

| Path | Contents |
|------|----------|
| `crates/` | Framework code in Rust: `core` (types, schemas), `registry`, `store`, `cvm`, `hooks`, `api`, `dispatcher`, `streamer`, `finalization`, `proxy`, `cli`, plus `lambda-common` and `handlers` (the Lambda entry points) |
| `infra/` | CDK app for the control plane (API, task store, output bucket, base roles, handlers, alarms) and the caller roles |
| `examples/screenshot-tenant/` | Reference tenant: handler, tenant stack, egress proxy packaging. Has its own `docs/` |
| `conformance/` | Language-neutral harness conformance runner |
| `deploy/` | Parameter file, preflight, per-account deploy script, deployed verification tests |
| `design.md`, `architecture.md` | Framework design and the tenant contract, and the diagrams of how it fits together |
| `docs/` | `deployment.md`, `deployed-verification.md`, `runbooks/` |
| `.kiro/specs/tenant-task-runner/` | Requirements, design and task list |

## Accounts

The control plane and the tenants can live in different accounts. Nothing assumes they share one.
The reference deployment uses three: **hermit** (control plane), **sandbox** (tenant functions and
network), and **client** (a caller that assumes a caller role in the hermit account). Account IDs,
profiles and the region are deploy parameters in `deploy/params.json`, never hard-coded.

## Build, test and deploy

```sh
scripts/build.sh                  # gates: no unsafe, cargo deny, fmt, clippy, tests, SBOM, Lambda bundles
cd infra && npm test              # control plane assertions
cd examples/screenshot-tenant && npm run test:infra && npm run test:tenant
deploy/deploy.sh preflight        # prints commands; set EXECUTE=1 to run
```

Deploy order, parameters and teardown are in `docs/deployment.md`. Deployed checks of the open
assumptions, with what each one did and did not prove, are in `docs/deployed-verification.md`.

## Known limits

- **Stream delivery** goes through a buffered REST API integration. The caller gets nothing until the
  stream ends, and streams that run longer than about 29 seconds cannot be delivered. A caller
  disconnect is not reliably detected, so a task whose caller left usually ends `SUCCEEDED`.
  - *Cause:* the API Gateway REST API integration timeout defaults to 29 seconds, and the `ApiHandler`
    Lambda (29 s in `infra/lib/control-plane-stack.ts`) buffers the whole stream before it responds.
    It is not the streamer's timeout, which is the longest stream task timeout plus 30 s, and the
    tenant keeps running after the API gives up.
  - *Fix options:* (1) switch the REST API route to response streaming
    (`responseTransferMode = STREAM`) and stream through the `ApiHandler`, untested; (2) give the
    streamer a Lambda function URL with IAM auth and have callers connect to it; (3) have the API
    return a short-lived streamer endpoint instead of proxying the stream. Raising the gateway timeout
    alone does not remove the buffering.
- **Inline input** is limited by the 1 MiB asynchronous invoke payload. The registry does not yet cap
  `max_input_bytes` below that once envelope overhead is counted.
- **Environment limits and teardown timing** of tenant-isolated Lambda are only partly measured
  (assumptions A-3, A-4).
- The egress proxy sees the connect host and TLS SNI, not the HTTP `Host` header.
- The 8 control-plane handlers have been exercised by the deployed screenshot path and unit tests.
  Streaming, hooks with custom Lambdas and `output_access = scoped` have had less live use.

The requirements (136 of them, with decisions and open assumptions) are in
`.kiro/specs/tenant-task-runner/requirements.md`. The design is in `design.md`.
