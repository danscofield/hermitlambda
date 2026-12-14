# Per-account deployment

Requirements: R-TOP-01, R-TOP-02, R-API-13. Three accounts: **sandbox** (tenant functions),
**hermit** (control plane), **client** (callers). Account IDs, profile names, and region live in
`deploy/params.json` (copy `deploy/params.example.json`; the IDs there are examples). Both CDK
apps and the scripts read it. The region defaults to `us-west-2`.

`deploy/deploy.sh <step>` prints every command and runs nothing unless `EXECUTE=1` is set.

## Order

| # | Step | Profile | Command |
|---|------|---------|---------|
| 0 | Preflight | all | `deploy/deploy.sh preflight` (add `LIVE=1` to call AWS) |
| 0b | Proxy image (only for `network=egress-filtered` without local Docker) | `sandbox` | `deploy/deploy.sh proxy-image` |
| 1 | Tenant stack `ScreenshotTenant` + PrivateLink endpoint service | `sandbox` | `deploy/deploy.sh sandbox` |
| 2 | Control plane `HermitControlPlane` | `hermit` | `deploy/deploy.sh hermit` |
| 3 | Caller roles `HermitCallerRoles` | `hermit` | `deploy/deploy.sh caller` |
| 4 | Client usage | client (default) | `deploy/caller_example.py` |

### 0. Preflight (task 12.5)
`deploy/preflight.py` checks that each profile resolves to the account ID in the parameter file
and that the region supports Lambda tenant isolation (it creates and deletes a throwaway
`PER_TENANT` function in `preflight.probeAccount`, which needs `--live`). It fails if the region
lacks support, even when set through `--region` or `DEPLOY_REGION`. Without `--live` it only
validates the file. Run it before every deploy.

### 0b. Proxy image without local Docker (task 12.15)
Requirements: R-PRX-10, R-NET-01, R-TOP-01. By default the tenant stack builds
`examples/screenshot-tenant/proxy/Dockerfile` as a CDK image asset, which needs a local Docker
daemon. On a machine without Docker, build the image in CodeBuild instead:

1. `deploy/deploy.sh proxy-image` (with `EXECUTE=1`) deploys the `ProxyImageBuild` stack in the
   sandbox account (`examples/screenshot-tenant/infra/lib/proxy-image-build.ts`): an ECR repository
   (immutable tags, scan on push), a source bucket, and an arm64 CodeBuild project. It then runs
   `deploy/build-proxy-image.sh`, which zips the cargo workspace, uploads it, starts the build,
   waits, and prints the image URI as `<repo>@sha256:<digest>`. Re-run the script after any change
   under `crates/`.
2. Pass the URI to step 1: `PROXY_IMAGE_URI=<uri> deploy/deploy.sh sandbox` (CDK context
   `proxyImageUri`). The tenant stack then pulls the image from ECR and builds nothing locally. The
   image is arm64 to match the Fargate task. An image in the sandbox account's own ECR is referenced
   through the repository so the task execution role gets pull permission (task 13.7). Without `PROXY_IMAGE_URI` the stack falls back to the
   local Docker asset build.

The CodeBuild project needs privileged mode to run its Docker daemon; it is isolated to the
sandbox account and its role can only push to the one repository. `deploy.sh teardown` does not
remove this stack; delete it with `cdk destroy ProxyImageBuild --app "npx tsx infra/bin/proxy-image.ts"`.

### 1. Sandbox tenant stack (`examples/screenshot-tenant/infra/bin/app.ts`)
CDK context names:

| Context | Required | Meaning |
|---------|----------|---------|
| `allowedDomains` | yes | comma list for the egress proxy allowlist; no default (fails closed) |
| `hermitAccountId` | yes | hermit account ID |
| `hermitOutputBucketArn` | yes | ARN of the hermit output bucket (stack output `OutputBucketArn`) |
| `hermitInvokerRoleArns` | yes | comma list: `DispatcherRoleArn`,`StreamerRoleArn` outputs |
| `proxyImageUri` | no | prebuilt proxy image URI from step 0b; unset means a local Docker build |
| `network` | no | `egress-filtered` (default) or `none` |
| `alertEmail`, `canaryBaseline`, `reservedConcurrency` | no | see the canary runbook |

Outputs to carry into step 2: `FunctionArn` (goes into the registry file's `function` field),
`S3EndpointId` (becomes `tenantVpceId`), `ProxyEndpointServiceName` (only with
`network=egress-filtered`), and `CanaryTopicArn`.

### 2. Hermit control plane (`infra/bin/app.ts`)
Build the Lambda bundles first: `scripts/build.sh` runs the build gates and writes one
`target/lambda/<name>/bootstrap` per handler (`hook`, `cvm`, `api`, `dispatcher`, `streamer`,
`status-updater`, `finalizer`, `sweeper`) for `provided.al2023` on arm64. It needs
`cargo-lambda`, `zig`, `cargo-deny` and `cargo-cyclonedx`. The CDK app reads
`target/lambda` by default (`lambdaDir` overrides it).
| Context | Required | Meaning |
|---------|----------|---------|
| `registryFile` | yes | registry JSON; every task type's `function` is the sandbox `FunctionArn` |
| `tenantVpceId` | yes | sandbox `S3EndpointId` (`vpce-...`) |
| `paramsFile` | no | parameter file (default `DEPLOY_PARAMS` or `deploy/params.json`) |
| `lambdaDir`, `retentionDays`, `maxAsyncEventAgeSeconds`, `sweeperRateMinutes`, `registryValidator` | no | see `infra/README.md` |

The registry is validated as a whole before any construct is created (R-REG-06). A tenant
function in the hermit account produces a **warning only** (R-TOP-02). Outputs: `ApiUrl`,
`OutputBucketArn`, `DispatcherRoleArn`, `StreamerRoleArn`, `CvmRoleArn`.

**Circular dependency, first install.** Step 1 needs the hermit bucket ARN and the dispatcher and
streamer role ARNs, and step 2 needs the sandbox function ARN and endpoint ID. Neither side has
fixed names. For a first install, run step 2 once with placeholder values (a registry whose
`function` ARNs point at the sandbox account with the intended function name, and
`tenantVpceId=vpce-00000000`), then run step 1 with the real hermit outputs, then re-run step 2
with the real `S3EndpointId`. The spec has no task to remove this; fixed resource names would.
This flow has not been exercised.

### 3. Caller roles (`HermitCallerRoles`, same app as step 2)
Created only when `-c callerApiId=<ApiUrl's API ID>` is passed. `-c callerTaskTypes=a,b` lists the
task types the `Allowed` role may submit (lower-case letters, digits, `_`, `-`). The `Denied` role
can only read. The client account ID comes from the parameter file. Outputs: `AllowedRoleArn`,
`DeniedRoleArn`. The CDK app evaluates the registry gate on every invocation, so pass
`registryFile` and `tenantVpceId` here as well (the script does).

### 4. Client account usage
1. **Client-side permission.** The caller role trusts the client *account*, which is not enough on
   its own. The client principal (user or role) also needs an identity policy that allows
   `sts:AssumeRole` on the role ARN:
   ```json
   { "Effect": "Allow", "Action": "sts:AssumeRole",
     "Resource": "arn:aws:iam::<hermit-account>:role/<caller role name>" }
   ```
   Without it, `AssumeRole` fails with `AccessDenied` before any API call. The stacks do not
   create this policy because they deploy to the hermit account only.
2. **Route convention.** The caller role grants `execute-api:Invoke` on
   `POST /tasks/<task_type>` (one resource per allowed task type) and `GET /tasks/*`. Anything
   that does not use the `POST /tasks/<task_type>` route shape gets no submit grant, and API
   Gateway rejects the request before any Lambda runs (R-API-12). A task type is submitted by
   putting its ID in the path.
3. **Run:** `python3 deploy/caller_example.py --role-arn <AllowedRoleArn> --api-url <ApiUrl>
   --region <region> --task-type screenshot --body body.json --send`. It assumes the role and
   signs with SigV4 (`execute-api`). Without `--send` it only prints the request.

### Task owner (R-API-13)
The API records the owner as the **role ARN without the session name**
(`arn:aws:iam::<hermit>:role/<name>`, the `RoleArn` output), so every session of one caller role
shares ownership. A different role, even with read access, cannot see another role's tasks.
Callers in other accounts are out of scope: clients always go through a hermit-account role.

### Submitting a test task
`deploy/verify/submit_task.py` submits one task as the `Allowed` caller role from the client
account and waits for the result (see `docs/deployed-verification.md`, 13.7).
## Teardown (reverse order)
`deploy/deploy.sh teardown` destroys `HermitCallerRoles`, then `HermitControlPlane`, then
`ScreenshotTenant`, with the same context values as the deploys. Before it, check the output
bucket's removal policy in `infra/lib/control-plane-stack.ts`; a bucket that retains data must be
emptied and deleted by hand.

## Exercised deploy
`deploy/deploy.sh` itself was only checked in dry-run mode. The first-install order above was
run by hand for task 13.1 with `network=none`, and `HermitControlPlane` was then redeployed with
the real handler bundles from `scripts/build.sh` (task 12.14). See
`docs/deployed-verification.md` for the commands, what was checked, and the stack fixes.
