# Deployed verification (task group 13)

Environment used: region `us-west-2`, profiles `sandbox` (222222222222) and `hermit`
(111111111111), parameter file `deploy/params.json` (a copy of `params.example.json`). Stacks are
left deployed.

## What is deployed

| Stack | Account | Contents |
|-------|---------|----------|
| `CDKToolkit` | both | CDK bootstrap |
| `HermitControlPlane` | hermit | Bucket, bucket policy, roles, table, API, alarms, and the 8 real Rust handlers (api, cvm, dispatcher, finalizer, hook, status-updater, streamer, sweeper) built by `scripts/build.sh` into `target/lambda/<name>/bootstrap` (task 12.14). The 13.1 run below predates them and used non-functional placeholder bootstraps, since removed. |
| `ScreenshotTenant` | sandbox | Since task 13.7: `network=egress-filtered`, `allowedDomains=example.com`, proxy image from `ProxyImageBuild` (`PROXY_IMAGE_URI`, digest `sha256:d77eed7e...`). Tenant function, VPC, S3 gateway endpoint, DNS Firewall, NLB + Fargate proxy (2 tasks) and the PrivateLink endpoint are real. Tasks 13.1 and 12.14 ran with `network=none`. |
| `HermitCallerRoles` | hermit | `Allowed` (may submit `screenshot`) and `Denied` caller roles, trusted by the client account 333333333333 (task 13.7). |
| `ProxyImageBuild` | sandbox | ECR repo and CodeBuild project for the proxy image (task 12.15). |
| `A10Signer` | hermit | Test-only role that stands in for the CVM's scoped task session. |
| `A10Probe` | sandbox | Test-only Lambda in the tenant VPC that makes one HTTPS request and returns the status. |

The sandbox IAM role `example-preflight-probe-role` was created by
`deploy/create-preflight-role.sh` for `deploy/preflight.py --live`, which passed.

Registry used: `deploy/verify/registry.json` (one `screenshot` task type, `output_access =
presigned`, `network = none`, `output_keys = ["screenshot.png", "_status.json"]`). It was first deployed with placeholder ARNs and
`tenantVpceId=vpce-00000000`, then redeployed with the real `FunctionArn`, `S3EndpointId`,
bucket and base role, following the first-install order in `docs/deployment.md`.

### Deploy commands that were run
```sh
# build the handler bundles (target/lambda/<name>/bootstrap), with every build gate
scripts/build.sh
# hermit, placeholder pass, then again with the real values (lambdaDir defaults to target/lambda)
cd infra && AWS_REGION=us-west-2 CDK_DEFAULT_REGION=us-west-2 npx cdk deploy HermitControlPlane --profile hermit \
  -c registryFile=../deploy/verify/registry.json -c tenantVpceId=<vpce-00000000 | S3EndpointId> \
  -c paramsFile=../deploy/params.json \
  -c 'registryValidator=["cargo","run","--quiet","--locked","-p","hermit-cli","--bin","hermit-cli","--","validate-registry","--control-plane-account","111111111111"]'
# sandbox
cd examples/screenshot-tenant && npx cdk deploy ScreenshotTenant --profile sandbox -c network=none \
  -c allowedDomains=example.com -c s3PrefixListId=pl-68a54001 -c hermitAccountId=111111111111 \
  -c hermitOutputBucketArn=<OutputBucketArn> -c hermitInvokerRoleArns=<DispatcherRoleArn>,<StreamerRoleArn>
# test stacks
cd infra && npx cdk deploy A10Signer --app "npx tsx verify/a10-app.ts" --profile hermit -c stack=A10Signer -c outputBucketArn=<OutputBucketArn>
cd infra && npx cdk deploy A10Probe --app "npx tsx verify/a10-app.ts" --profile sandbox -c stack=A10Probe \
  -c outputBucketArn=<OutputBucketArn> -c tenantVpcId=<TenantVpcId> -c tenantAzs=<TenantAvailabilityZones> \
  -c tenantSubnetIds=<TenantSubnetIds> -c tenantSecurityGroupId=<TenantSecurityGroupId>
```
The default `registryValidator` command in `infra/lib/registry-gate.ts` fails because the
`hermit-cli` package has two binaries; the override above adds `--bin hermit-cli`.

## Problems found while deploying (fixed)
1. **`AWS::Route53Resolver::FirewallConfig` with `FirewallFailOpen: DISABLED` fails to create**
   ("DISABLED is the default (unmanaged) value ...; must specify a non-default value"). DISABLED
   (fail closed) is already the default, so the resource was removed from the tenant stack and the
   stack test now asserts that no FirewallConfig exists (so none can fail open).
2. **DNS Firewall blocked every virtual-hosted S3 bucket name.** `<bucket>.s3.us-west-2.amazonaws.com`
   is a CNAME to `s3-r-w.us-west-2.amazonaws.com`, and the firewall inspects the CNAME target,
   which was not allowlisted. Every PUT failed with `ENOTFOUND`. `s3-r-w.<region>.amazonaws.com`
   was added to the allow list. The change took a few minutes to take effect after the deploy.
   The tenant's own S3 uploads would have hit the same failure.

## 13.1 A-10: create-if-absent through a presigned target (R-OUT-09, R-TEN-04)

Run: `python3 deploy/verify/a10_run.py` (needs cargo, boto3, both profiles).

The claim URL is produced by the real `hermit_cvm::presign::build_claim`
(`crates/cvm/examples/a10_sign_claim.rs`) with an STS session from `A10Signer`, narrowed by a
session policy to `outputs/screenshot/<run>/*`, as the CVM's task session would be. Every PUT is
sent from `A10Probe` inside the tenant VPC, so it passes the bucket's `aws:SourceVpce` condition
through the real S3 gateway endpoint. Checks 3 to 5 use botocore-signed URLs to build requests the
CVM never issues.

Recorded run (run id `8978cc20a0bb`), 7/7 passed:

| # | Request | Expected | Got |
|---|---------|----------|-----|
| 1 | CVM claim URL, `If-None-Match: *` | 200 | 200 |
| 2 | same URL again, different body | 412 or 409 | 412 `PreconditionFailed` (`Condition: If-None-Match`) |
| 2b | object after check 2 | unchanged | same ETag (the empty first body) |
| 3 | `_started` URL signed without `If-None-Match`, no header | 403 from bucket policy | 403, "explicit deny in a resource-based policy" |
| 4 | same key, `If-None-Match` signed and sent | 200 | 200 |
| 5 | non-`_started` key, no header (control) | 200 | 200 |
| 6 | CVM claim URL with the header left out | 403 | 403 `SignatureDoesNotMatch` |

Conclusion: A-10 holds on real S3. A second write to a claim target fails with 412, the bucket
policy denies a `_started` write without `If-None-Match` even when the caller's IAM allows it, and
a holder of the CVM's claim URL cannot drop the header without breaking the signature.

Not covered: the CVM Lambda was not involved (the run predates the real handlers), so the session
that signed the URL came from `A10Signer`, not from the CVM's vend path.

## 12.14 Redeploy with the real handlers

`HermitControlPlane` was redeployed with the `scripts/build.sh` bundles and
`tenantVpceId=vpce-0123abcd4567ef89` (the sandbox `S3EndpointId`). The stack reached
`UPDATE_COMPLETE` and `deploy/preflight.py --params deploy/params.json --live` passed afterwards.

Checked against the deployed stack, signing as the `hermit` profile user:

| Check | Result |
|-------|--------|
| `cvm` invoked directly with a `CvmRequest` for a `presigned` task, no base role in the request | `{"result":"session"}`, no tenant credentials, signer scoped to `outputs/screenshot/<id>/`, session tags `tenant_id` and `task_type`; the default base role came from `BASE_ROLE_ARN` |
| `POST /tasks/screenshot` | 202 with a server-generated `task_id`; dispatcher log `task dispatched`; record `RUNNING` with `hook_audit.hook_id = builtin`; the sandbox tenant function shows one invocation |
| `GET /tasks/<unknown id>` | 404 `NotFound` |
| Sweeper on a task the tenant never finished | `TIMED_OUT` with `error_code = TIMEOUT` after timeout plus margin, one `sweeper_finalized` log line |
| `finalizer` invoked with an `ok` marker for a `RUNNING` task | `SUCCEEDED` (no objects under the prefix, so nothing was copied) |
| `status-updater` with a notification for a marker that does not exist | rejected with a dependency error (S3 answers `AccessDenied` for a missing key because the role has no `s3:ListBucket`) |

Not verified live:
- The full screenshot path. The deployed sandbox tenant never wrote its claim or marker: its
  `parseEnvelope` (`examples/screenshot-tenant/tenant/src/envelope.ts`) does not accept the
  envelope that `envelope.schema.json` defines and the dispatcher sends. It reads `input.url`
  where the schema has `input = {kind: "inline", data_b64}` (the conformance driver decodes it
  before calling the tenant, which hides this), and it requires `output.bucket` and
  `output.prefix` for presigned output, which the schema does not allow. The tenant has no log
  permission (R-CAN-01), so this was found by reading the code, not from logs.
- The status updater and finalizer copy on a real marker, and the result presigned GET. Only the
  tenant can write under `outputs/*` (bucket policy `aws:SourceVpce`).
- Stream delivery: the verification registry has no stream task type.

## 13.7 A-9: screenshot tenant end to end (R-SHOT-02, R-SHOT-03, R-SHOT-06)
Run from the client account (default profile, user `client-user`), as the hermit caller role:
```sh
python3 deploy/verify/submit_task.py                                   # example.com -> SUCCEEDED
python3 deploy/verify/submit_task.py --body '{"url":"https://example.org/"}' --expect NAVIGATION_FAILED
python3 deploy/verify/submit_task.py --body '{"url":"http://example.com/"}'  --expect INVALID_URL
python3 deploy/verify/submit_task.py --body 'not json' --expect INVALID_INPUT
```
`submit_task.py` assumes `HermitCallerRoles.AllowedRoleArn`, sends `POST /tasks/<type>` with
SigV4, polls `GET /tasks/<id>`, and exits 0 when the outcome matches `--expect`. It prints object
paths, never the presigned result URLs. `--png FILE` downloads the first result.
Registry `deploy/verify/registry.json` now has `network = egress-filtered`, `timeout_seconds = 90`
and `extra_error_codes = [INVALID_URL, NAVIGATION_FAILED]`. Without the last field the API would
report the extension codes as `INTERNAL`.
Recorded run (all through API Gateway, dispatcher, CVM presign, the tenant, status updater and
finalizer):
| Request | Expected | Got | Proxy log |
|---------|----------|-----|-----------|
| `https://example.com/` | `SUCCEEDED`, PNG | `SUCCEEDED`, 1280x800 PNG of the page from `results/screenshot/<id>/screenshot.png` | `allow` host and SNI `example.com`, then `close` |
| `https://example.com/`, `full_page` | `SUCCEEDED` | `SUCCEEDED` | same |
| `https://example.org/` (not allowlisted) | `NAVIGATION_FAILED` | `FAILED` / `NAVIGATION_FAILED` | `deny host-not-allowed` |
| `http://example.com/` | `INVALID_URL` | `FAILED` / `INVALID_URL` | none (no browser launched) |
| body `not json` | `INVALID_INPUT` | `FAILED` / `INVALID_INPUT` | none |
R-SHOT-02 holds live: the allowed connection reached the proxy over PrivateLink, and the only path
was the proxy. R-SHOT-03 (scheme filter, downloads denied) is checked by unit tests only; this run
did not use a page that triggers a non-https subresource or a download.
Cosmetic: the PNG has no CJK fonts, so the example.com page's CJK lines render as blank.
### Problems found and fixed
1. **Tenant envelope did not match `envelope.schema.json`** (found in 12.14). `parseEnvelope` now
   requires `input = {kind: "inline", data_b64}` (or `s3`), and decodes the screenshot request
   after the claim, so a bad request ends as `INVALID_INPUT` in the marker. Presigned output takes
   only `claim` and `objects`. The tenant derives `outputs/screenshot/<task_id>/` itself and
   refuses any target whose URL path or `fields.key` does not name that exact key. The conformance
   driver no longer decodes the input, so `scripts/conformance.sh` now exercises the real decoder
   (43/43).
2. **Proxy task could not pull its image.** `ContainerImage.fromRegistry` grants nothing, so ECS
   failed with `ecr:GetAuthorizationToken` denied, the circuit breaker fired, and the first deploy
   rolled back. An image URI in the stack's own account and region is now referenced through
   `fromEcrRepository`, which grants pull access (stack test added). The rollback left an empty log
   group `ScreenshotTenant-ProxyLogs-EXAMPLE`; the live one is `...-adW33kM7OrlT`.
3. **`GET /tasks/<id>` returned 500 for every task owned by a role.** The API re-parsed the stored
   owner `arn:aws:iam::<a>:role/<name>` with `derive_owner`, which accepts only caller ARNs.
   `hermit_api::auth::parse_stored_owner` now reads back both stored forms (`crates/api/src/auth.rs`,
   used in `crates/handlers/src/bin/api.rs`). Earlier runs missed this because they called the
   API as an IAM user.
4. **Chromium always sends GREASE ECH, and the proxy refuses ECH (R-PRX-05).** Every allowlisted
   connection was denied with `ech-not-allowed`; `--disable-features=EncryptedClientHello` does
   nothing in the headless shell. Fixed with an in-tenant TLS forwarder (design.md, "Screenshot
   tenant: in-tenant TLS forwarder"); the proxy is unchanged.
### Diagnosing tenant failures without tenant logs
The execution role stays ENI-only (R-CAN-01), so the tenant writes no logs. Failures are diagnosed
from:
- the marker error code, surfaced through `GET /tasks/<id>` (fixed codes only);
- the egress proxy decision log (`ScreenshotTenant-ProxyLogs...`), which carries host, SNI,
  reason and byte counts, and was enough to find items 4 and the allowlist denial;
- a fixed-vocabulary `stage` (`input`, `launch`, `navigate`, `upload`) in the handler's return
  value. Only a synchronous invoker sees it, because async results are discarded and destinations
  would need execution-role permissions. It never contains payload text. The status updater and
  finalizer needed no change on the real path.

## 13.6 A-6: zero-log canary role (R-CAN-01, R-CAN-02)
Sandbox account 222222222222, us-west-2, stack `ScreenshotTenant`, profile `sandbox`. Read-only checks plus
`events test-event-pattern`; nothing was deployed or changed.
| Check | Result |
|-------|--------|
| Role `ScreenshotTenant-TenantExecutionRole-EXAMPLE` (the function's `Role`) | `list-attached-role-policies` is empty. One inline policy, `VpcEni`: `ec2:CreateNetworkInterface`, `DescribeNetworkInterfaces`, `DeleteNetworkInterface`, `AssignPrivateIpAddresses`, `UnassignPrivateIpAddresses`, `DescribeSubnets` on `*`. No `logs:*`, no data access, no destinations. Trust is `lambda.amazonaws.com` only. |
| Function | VPC-attached (`vpc-0123abcd4567ef89`), `State=Active`, `LastUpdateStatus=Successful`. Async config: 0 retries, no OnSuccess/OnFailure destinations. |
| Runs with that role (A-6) | CloudWatch `AWS/Lambda` over the last 3 days: `Invocations` 13, `Errors` 0, `Throttles` 0. These include the 13.7 runs that produced real PNGs through the proxy. |
| No tenant logs | `describe-log-groups --log-group-name-prefix /aws/lambda/ScreenshotTenant` returns `[]`. `/aws/lambda/<function>` (the default group named in `LoggingConfig`) does not exist, so no group or stream was ever created. The only group in the stack is the proxy's. |
| Canary rule | `ScreenshotTenant-ObservabilityCanaryRule-EXAMPLE` is ENABLED, target is the alerts SNS topic. Pattern: CloudTrail API call where `userIdentity.sessionContext.sessionIssuer.arn` is the role and `sourceIPAddress` is not `lambda.amazonaws.com`. Alarm `...CanaryAlarm1418070D-QLYfRTZ6I8Yf` is `OK`, period 300 s. |
| Rule match (`events test-event-pattern`, synthetic events) | role + source IP `203.0.113.9`: matches. role + `lambda.amazonaws.com`: no match. other role + `203.0.113.9`: no match. |
Limits, stated plainly:
- The alert path was not exercised end to end. The role trusts only the Lambda service, so a non-Lambda use cannot be produced without changing the trust policy or the rule, and I did not. The pattern was checked against synthetic events only. SNS delivery and the alarm firing were not observed, and the sandbox account has no email subscription confirmed that I checked.
- R-CAN-03 baseline: the stack is deployed with no baseline (`canaryBaseline` unset). `cloudtrail lookup-events` for the role returned no events (cause not investigated), so no baseline values were derived and the rule stays unbaselined.
- A direct `lambda invoke` as the sandbox IAM user `sandbox-user` failed with "function is enabled with tenancy configuration" (a tenant ID is required), so the invocation evidence is the 13 metric-counted invocations from real tasks, not a fresh manual call. Absence of logs was checked after those runs, not per invocation.
- The account has no CloudTrail trail (`describe-trails` is empty). EventBridge still receives management events from the default bus, but there is no trail log to audit this independently.

## 13.2 A-11: presigned POST through the tenant VPC endpoint (R-OUT-07, R-OUT-08)

Run: `python3 deploy/verify/a11_run.py` (needs cargo, boto3, both profiles). No new stacks: it
reuses `A10Signer` and `A10Probe`, and uses unique keys `outputs/screenshot/a11-<run>-*/` that are
left in the bucket.

POST policies are built by the real `hermit_cvm::presign::build_post`
(`crates/cvm/examples/a11_sign_post.rs`) with an STS session from `A10Signer`, narrowed by a session
policy to one `outputs/screenshot/a11-<run>-<label>/` prefix, as the CVM's task session would be.
Each multipart POST is sent from `A10Probe` inside the tenant VPC, so it goes through the S3 gateway
endpoint and the bucket's `aws:SourceVpce` condition. Task A uses an exact key, range 1..1024 bytes,
`Content-Type: image/png`. Task B uses a key prefix (the tenant picks the key).

Recorded run (run id `1bfdec82a675`), 11/11 passed:

| # | Request | Expected | Got |
|---|---------|----------|-----|
| 1 | exact key, 200 bytes, `image/png` | 204, stored | 204; object 200 bytes, `image/png` |
| 2 | 2048 bytes | rejected | 400 `EntityTooLarge`; nothing stored |
| 3 | 0 bytes | rejected | 400 `EntityTooSmall`; nothing stored |
| 4 | `Content-Type` field `text/html` | rejected | 403 `Policy Condition failed: ["eq", "$Content-Type", "image/png"]` |
| 5 | `Content-Type` field omitted | rejected | 403, same condition |
| 6 | other key in the same prefix, exact-key policy | rejected | 403 `Policy Condition failed: ["eq", "$key", ...]` |
| 7 | prefix policy, key under the prefix, 300 bytes | 204, stored | 204; object 300 bytes, `image/png` |
| 8 | prefix policy, key under another task's prefix | rejected | 403 `Policy Condition failed: ["starts-with", "$key", ...]` |
| 9 | prefix policy, key under `results/` | rejected | 403, same condition |
| 10 | `build_post` for a prefix outside the session's scope | builder error | "target lies outside the signing session's scope" |
| 11 | botocore POST (no policy conditions) outside the session's scope | 403 from IAM | 403 `AccessDenied`, "not authorized to perform: s3:PutObject" (session policy, not a policy condition) |

Conclusion: A-11 holds on real S3. A POST policy signed with temporary session credentials combines
a key condition (exact or `starts-with`), a `content-length-range` and a fixed content type, and
the upload works through the tenant's S3 gateway endpoint under the bucket policy. Each condition
is enforced by S3 on its own (checks 2 to 9), and R-OUT-08's scoping holds in two layers: the
builder refuses out-of-scope targets (10) and the session's IAM policy denies them even for a
policy the builder would never produce (11).

Notes and limits:
- The oversize case uses a 1 KiB cap with a 2 KiB body, not the production cap, because the probe
  Lambda passes the body as a string. The cap logic is the same.
- Bodies are ASCII text (`xxxx...`) labeled `image/png`; S3 does not inspect content.
- The CVM Lambda was not in the signing path (session from `A10Signer`, same as 13.1), so this does
  not check that the CVM's vended session carries the same scope.
- The uploaded test objects remain under `outputs/screenshot/a11-1bfdec82a675-*/` in the output bucket.

## 13.4 A-2: tenant ID in the invocation context (R-FN-02)

Stack `A2TenantIdProbe` (sandbox, us-west-2; a separate test stack, no shared stack touched).
It has two `PER_TENANT` functions on an empty-policy role, no VPC: `Node` (Node.js 22, v22.24.0)
and `Python` (Python 3.13). Deploy and run:
```sh
infra/verify/a2/build.sh
cd infra && AWS_REGION=us-west-2 npx cdk deploy A2TenantIdProbe --app "npx tsx verify/a2-app.ts" --profile sandbox
python3 deploy/verify/a2_run.py
```
The Node function bundles the real screenshot-tenant harness (`createHandler` with its default
`tenantIdFrom`) with a fake output sink whose claim always loses and a stubbed browser. A task that
passes the R-FN-02 check ends as `DUPLICATE` with no AWS call; a refused one ends as
`TENANT_MISMATCH`. Each case uses a fresh random `TenantId` (so a fresh environment) and a
synchronous `Invoke`.

Runtimes covered: Node.js 22 (the runtime the screenshot tenant uses) and Python 3.13. These are the
two the tenant isolation docs name. The framework allows any tenant language, but the only shipped
harness is TypeScript (`conformance/harnesses/typescript`); no other runtime is claimed as
supported, so no more were tested. The Python function has no framework harness, so it replicates
the comparison; it shows the context property, not harness code.

Recorded run, 10/10 checks passed:

| Runtime | Check | Result |
|---------|-------|--------|
| Node 22 | `context.tenantId` equals the `TenantId` of the invoke | yes. `context.tenant_id` is absent. Context keys: `awsRequestId, callbackWaitsForEmptyEventLoop, clientContext, done, fail, functionName, functionVersion, getRemainingTimeInMillis, identity, invokedFunctionArn, logGroupName, logStreamName, memoryLimitInMB, succeed, tenantId` |
| Node 22 | envelope `task_id` == `TenantId` | harness proceeds (`DUPLICATE` from the fake sink) |
| Node 22 | envelope `task_id` != `TenantId` | `TENANT_MISMATCH` |
| Node 22 | `TenantId` = upper-case of `task_id` | `TENANT_MISMATCH` (Lambda accepted the upper-case ID) |
| Python 3.13 | `context.tenant_id` equals the `TenantId` of the invoke | yes. `context.tenantId` is absent |
| Python 3.13 | match / mismatch / upper-case | proceeds / `TENANT_MISMATCH` / `TENANT_MISMATCH` |

Conclusion: A-2 holds. For Node the docs-implied `context.tenantId` is present (the Node.js context
page omits it, as noted in the assumption). The harness's defensive `tenantId ?? tenant_id` read is
correct, and the comparison refuses a mismatch on real Lambda.

Notes and limits:
- Invoking a `PER_TENANT` function with no `TenantId` is rejected by Lambda itself
  (`InvalidParameterValueException: ... Add a valid tenant ID`), before any function code runs. So
  the harness's "context tenant ID absent" branch cannot be reached on a deployed function through
  `Invoke`; it is covered only by the conformance suite (absent and empty IDs).
- The test runs the harness on a fake sink, so it does not exercise the S3 claim, and the function
  is not in the tenant VPC.
- `A2TenantIdProbe` is left deployed.

## 13.5 A-5: DNS Firewall and network isolation (R-NET-01, R-NET-04, R-NET-05)
Run: `python3 deploy/verify/a5_run.py` (needs boto3, sandbox profile). Test-only stack `A5Probe`
(`infra/verify/a5-app.ts`, sandbox) is a Lambda in the `ScreenshotTenant` VPC with the tenant's
subnets and security group. It runs DNS lookups (`resolve` A/CNAME/TXT and `getaddrinfo`), raw
UDP DNS queries, and raw TCP connects, and returns the outcome of each. The script also reads the
route tables, endpoints, security group and DNS Firewall configuration through the EC2 and Route 53
Resolver APIs. Deploy (use `--output` so it does not collide with other agents' `cdk.out`):
```sh
cd infra && npx cdk deploy A5Probe --app "npx tsx verify/a5-app.ts" --output /tmp/cdk-a5.out --profile sandbox \
  -c tenantVpcId=<TenantVpcId> -c tenantAzs=<TenantAvailabilityZones> \
  -c tenantSubnetIds=<TenantSubnetIds> -c tenantSecurityGroupId=<TenantSecurityGroupId> -c paramsFile=../deploy/params.json
```
Result: 30 of 30 checks passed against the `ScreenshotTenant` stack (`network=egress-filtered`,
`allowedDomains=example.com`).
| Check | Result |
|-------|--------|
| Route tables (3) | Only `10.10.0.0/16 local` and, on the two subnet tables, the S3 prefix list `pl-68a54001` via the S3 gateway endpoint. No default route. No IGW, NAT gateway or peering connection on the VPC. Only two endpoints: S3 gateway and the proxy interface endpoint. (R-NET-01) |
| Security group | Egress exactly tcp/3128 to the proxy endpoint SG and tcp/443 to the S3 prefix list. No CIDR rules, no ingress. |
| Allowed names resolve (from inside the VPC) | `s3.us-west-2.amazonaws.com`, a virtual-hosted name `<x>.s3.us-west-2.amazonaws.com` (CNAME to `s3-r-w`), and the proxy endpoint DNS name (resolves to `10.10.0.114`, `10.10.1.226`). |
| Blocked names | `example.com`, `www.google.com`, `one.one.one.one`, a random label under `exfil.example.net`, `amazonaws.com`, `sqs.us-west-2.amazonaws.com`: `ENOTFOUND` for A, CNAME and TXT. A raw UDP query to the VPC resolver (169.254.169.253) returns rcode 3 (NXDOMAIN) for `example.com` and rcode 0 with 8 answers for the S3 name, so the blocking is the firewall, not a broken resolver. (R-NET-04) |
| Public resolvers | UDP/53 to 8.8.8.8 and 1.1.1.1 gets no answer. TCP/53 to 8.8.8.8 times out. |
| Direct connects | TCP to 1.1.1.1:443, 8.8.8.8:443, 8.8.8.8:53, 93.184.215.14:80, 142.250.80.46:443 time out after 5 s. 169.254.169.254:80 is refused. |
| Allowed paths, control | S3 IP :443 connects in 13 ms, :80 times out. Proxy endpoint IP :3128 connects in 13 ms, :443 and :22 time out. (R-NET-05, egress-filtered side) |
| Fail closed | `GetFirewallConfig` for the VPC reports `FirewallFailOpen = DISABLED`, and the rule group association is `COMPLETE`. Rules: priority 100 ALLOW the allowlist, priority 200 BLOCK `*` (NXDOMAIN), redirection action `INSPECT_REDIRECTION_DOMAIN`. |
### What this does not establish
- **Fail-closed behaviour under an actual firewall outage was not exercised.** AWS gives no way to
  take the DNS Firewall down for one VPC, and setting `FirewallFailOpen = ENABLED` would only
  test the opposite setting on the shared VPC (not done; shared stacks were not modified). The
  evidence is the configuration value (`DISABLED`), which AWS documents as the fail-closed
  behaviour. A-5's wording "fails closed as configured" is therefore confirmed as configuration,
  not as observed behaviour. Note the account-level default is also `DISABLED`, and the resolver
  returned `EBUSY` from `getaddrinfo` for blocked names (not a successful answer).
- **`*` as a block-all domain is accepted** (stored as `*.`) and blocks every name tested above.
  The rule order was shown by the results, but I did not test a name that only the BLOCK rule
  could stop in a VPC with the ALLOW rule removed.
- **R-NET-05 `network = none` was not tested live.** The deployed tenant is `egress-filtered`. The
  `none` case (no interface endpoint, no proxy security group rule) is asserted only by the stack
  unit test. A second throwaway stack would be needed to test it live.
- **Possible data channel (R-NET-04):** the allowlist includes the wildcard `*.s3.us-west-2.amazonaws.com`
  and `*.<vpce-svc-id>.us-west-2.vpce.amazonaws.com`. The random bucket-style name resolved. Names
  under those wildcards still resolve only to S3 or to the proxy endpoint IPs, and the resolver is
  the AWS one (an arbitrary label is not delivered to an attacker's name server), so no external
  exfiltration channel through DNS was observed. The wildcard does let tenant code encode data in
  which S3 bucket name it contacts, but S3 traffic is restricted by the endpoint policy. This was
  not tested further.
- Only IPv4 was probed.
- `A5Probe` is left deployed. The AWS-side checks are repeatable and read-only.

## 13.9 A-7 and A-8: STS and async payload limits (R-HOOK-08, R-INP-01)
Run from the hermit account (profile `hermit`, us-west-2):
```sh
python3 deploy/verify/a78_limits.py     # 11/11 checks passed on the recorded run
```
Helpers: `crates/cvm/examples/a78_envelope_size.rs` (builds a real envelope with the real
`build_claim`/`build_post` and a real STS token, prints its size) and
`crates/registry/examples/a78_validate.rs` (runs the real registry validation). Nothing in a shared
stack was changed.

**Deviation: the base role could not be assumed.** `DefaultBaseRole` trusts only the CVM role, and
the test user cannot assume it. The STS checks use a new role, `hermit-t139-sts-limits`
(created with the CLI, outside any stack, trust = the test user for `AssumeRole` and `TagSession`,
permission = `s3:PutObject` on `outputs/screenshot/*`). STS size limits do not depend on the role,
so the results carry over, but the CVM's own `AssumeRole` call was not exercised against the
deployed base role. The Lambda checks send inert filler to the control-plane hook function
(`async` invoke), so they show the Lambda limit, not the dispatcher's own call.
The role is left in place. `A10Signer.SignerRole` could not be used: the test user lacks
`sts:TagSession` on it.

### A-7: STS session policy and tags (real STS)
| Case | Expected | Got |
|------|----------|-----|
| policy of exactly 2048 chars (`MAX_POLICY_CHARS`) | accepted | accepted |
| policy of 2049 chars | rejected | `ValidationError` |
| 2048-char policy + `tenant_id` + `task_type` tags (CVM shape) | accepted | accepted, `PackedPolicySize` 25% |
| 50 tags / 51 tags | accepted / rejected | accepted / `ValidationError` |
| tag key 128 / 129 chars, value 256 / 257 chars | accepted / rejected | accepted / `ValidationError` |
| 2048-char policy + 48 hook tags at 128/256 chars + the 2 CVM tags (the largest request the lint admits) | `PackedPolicyTooLarge` | `PackedPolicyTooLarge` |
| same policy, n max-size hook tags | boundary | 6 tags accepted at `PackedPolicySize` 100%, 7 rejected |

Fail-closed behaviour in the code (Rust unit tests, 49 pass): the lint refuses a policy over
2048 chars (reserved grant included), and `compose_policy` returns `CvmError::PolicyTooLarge`
before STS is called. A STS refusal, including `PackedPolicyTooLarge`, maps to
`CvmError::Sts(StsError::Other)` (`crates/lambda-common/src/sts.rs`), and the CVM Lambda answers
`Refused`. Both are fixed codes with no STS or hook text, and no credentials are issued.

**Finding (A-7):** the hook lint checks the 2048-char policy limit and the tag count/length limits
separately, but STS also has a combined packed-size limit that the lint does not model. A hook
can return a policy and tags that each pass the lint and still exceed it: with a 2048-char policy,
7 max-size tags are enough. The result is safe (STS refuses, the CVM fails closed with
`Sts(Other)`, the task ends `INTERNAL`), but the hook author sees no specific reason. Not changed.

### A-8: async invoke payload and `max_input_bytes` (real Lambda)
- The async payload limit measured in us-west-2 is **1,048,576 bytes (1 MiB)**. A payload of exactly
  1,048,576 B returned 202, and 1,048,577 B returned `RequestEntityTooLargeException`. The
  assumption's wording ("small") holds only relative to this; the older 256 KB figure does not apply
  here (262,145 B was accepted). `DryRun` does not check the size, so only `Event` shows it.
- Real envelope overhead (JSON bytes with an empty inline input, real presigning and STS token):

| Envelope shape | Overhead | Largest inline input that fits |
|----------------|----------|--------------------------------|
| presigned, 2 objects (screenshot) | 8,719 B | 779,892 B |
| presigned, 2 objects + scoped credentials | 9,900 B | 779,007 B |
| presigned, 20 objects + scoped credentials | 72,244 B | 732,249 B |

  The input is base64-encoded, so each input byte costs 4/3 bytes. For the screenshot shape, an
  envelope built for a 779,883 B input is 1,048,573 B and was accepted (202). One base64 quantum
  more (779,886 B input, 1,048,577 B envelope) was rejected. The deployed screenshot task type has
  `max_input_bytes = 4096`, an envelope of about 14 KB, well under the limit.
- **`max_input_bytes` plus envelope overhead can exceed the async limit.** The registry only requires
  `max_input_bytes > 0` (`u32`), with no ceiling. A registry with `max_input_bytes = 782,883` for
  the screenshot task type passed validation. Such a type accepts an input at the API
  (the `InputTooLarge` check uses `max_input_bytes`), the dispatcher vends a session, records the
  audit, builds the envelope, and only then the async invoke fails; the task ends `FAILED` /
  `INTERNAL`. So an oversize envelope is **not** rejected before side effects: the task
  record, the STS session and the audit record already exist. The `max_input_bytes` bound itself
  does keep envelopes within the limit when it is set below about 730 KB (for up to 20 presigned
  objects with credentials), and the shipped value does. Nothing enforces that at deploy time. This
  is the gap R-INP-01 and A-8 imply (inline mode "must stay well under" the limit) and is not
  closed. The failing invoke itself was only exercised against the Lambda API, not through the
  dispatcher, so the `INTERNAL` outcome above comes from reading
  `Dispatcher::dispatch`, not from a deployed run.
- Suggested follow-up (not made, outside this task): reject `input_mode = inline` task types in
  deploy-time validation when `max_input_bytes * 4/3 + worst-case overhead` exceeds a chosen budget,
  or fall back to `s3` mode above it.

## 13.10 Cross-account caller test (R-API-06, R-API-11, R-API-12, R-API-13, R-OUT-03, R-TOP-01)
Run from the client account (default profile): `python3 deploy/verify/cross_account_caller.py`.
It reads account IDs, profiles and region from `deploy/params.json`, uses the `hermit` and `sandbox`
profiles only for read-only lookups, exits non-zero on any failed check, and deploys or changes
nothing. Each run submits one screenshot task. It reuses the `Allowed` and `Denied` roles of
`HermitCallerRoles`; "a type the role lacks" is a made-up type name, so a stream type added by
another task does not affect it.
Recorded run, 19/19 checks passed:
| Check | Result |
|-------|--------|
| Each profile resolves to its parameter-file account | yes (client, hermit, sandbox) |
| Assume `Allowed` from the client account, `POST /tasks/screenshot` with SigV4 | 202; polled `GET` reaches `SUCCEEDED` with result URLs |
| Stored owner (DynamoDB `owner` attribute) | equals the role ARN; the session name `t1310-allowed` is not in it |
| `Denied` role submits `screenshot` | 403 (API Gateway IAM) |
| `Allowed` role submits an ungranted type | 403 |
| `Denied` role reads `Allowed`'s task | 404, identical status and body to a random unknown UUID |
| Owner reads the task again | 200 |
| Unsigned `GET` | 403 |
| Sandbox tenant function resource policy | has an Allow for `lambda:InvokeFunction` to the hermit `DispatcherRoleArn` |
| Dispatcher invokes the tenant across accounts | the task SUCCEEDED with results; only the tenant can write under `outputs/` |
| Presigned PUT to `outputs/screenshot/t1310-<id>/probe.txt` from the local machine (hermit IAM user, outside the VPC endpoint) | 403 `AccessDenied`; body contains "explicit deny in a resource-based policy", so the bucket policy denied it, not IAM or the signature. Nothing was written. |
| Bucket policy | has a Deny with an `aws:SourceVpce` condition (read with the hermit profile) |
Limits:
- The cross-account dispatcher invoke is shown by the resource policy plus a task that succeeded
  through the dispatcher. I did not read the dispatcher's own log line or the Lambda invocation
  metric for this run.
- The VPC-endpoint check covers one presigned PUT (no POST) and only the "outside" side. The "inside"
  side (allowed through the endpoint) is covered by 13.1 and 13.2.
- The 403 text assertion depends on S3's wording for resource-policy denies.

### A-3 and A-4: tenant environment cap and teardown (task 13.8; R-LIM-01, R-TEN-07)

Run: `python3 deploy/verify/a34_run.py` (needs boto3, sandbox profile); later
`python3 deploy/verify/a34_run.py --recheck` to measure aging. Test-only stack `A34EnvProbe`
(`infra/verify/a34-app.ts`, sandbox, us-west-2): one 128 MB Python 3.13 `PER_TENANT` function that returns
a module-level environment id. Deploy: `cd infra && AWS_REGION=us-west-2 npx cdk deploy A34EnvProbe --app "npx tsx verify/a34-app.ts" --profile sandbox`.
Nothing is torn down. The function has no other callers, so the `ScreenshotTenant` function was not used.
Volume: 178 invocations in the main run plus 40 per `--recheck` (the first recheck is included below).
The script briefly sets reserved concurrency 1 on its own function and removes it afterwards. Account limit: 1,000 concurrent executions.

| Phase | Result (recorded run, 2026-12-13) |
|-------|-----------------------------------|
| 1 create: 40 new tenant IDs, sequential | 40 distinct environments (no sharing between tenants), each on its first call |
| 2 reuse: same 40 tenants again | 40/40 served by the same environment |
| 3 cap: reserved concurrency 1 (documented cap 2.5 per unit) with 40 idle environments, then 8 new tenants | 8/8 succeeded, no throttle or error. Re-invoking the 40 original tenants: 40/40 still on the same environment. 48 idle environments existed against a documented cap of about 2-3 |
| 4 retire: function configuration update, then 10 sampled tenants | 10/10 got a new environment, so the old ones were retired as expected |
| `--recheck` right after (0.01 h) | 40 survived, 0 replaced |

**Findings**
- **A-3 (cap): not reproduced, and the cap was not measured.** With reserved concurrency 1, idle
  environments beyond the nominal 2.5 neither caused errors nor evicted older ones, within the
  limits of this test (sequential calls, 48 tenants, minutes). The cap is therefore not a hard limit on idle
  environments at this scale; either it counts something other than idle environments, or it is enforced lazily.
  This test does not show which. The real limit (2,500 environments at 1,000 concurrency) is far beyond a
  cost-safe test, so the documented figure was not exercised. Idle environments surviving 40/40 within minutes is the only aging data so far.
  R-LIM-01 accounting stays a design-time calculation.
- **A-4 (teardown within 24 h): not measured yet, and partly not measurable.** Lambda emits no signal
  when it tears down an environment (no log line, metric or API; I did not add a Lambda extension that
  could log a shutdown event). A retired environment can never be invoked again, so its teardown time cannot be
  observed from outside. What the script can measure is how long an idle current environment survives, by re-invoking
  the saved tenants (`a34_state.json`) and checking whether the environment id is unchanged. Only the 0.01 h
  point exists. Re-run `--recheck` at roughly 1, 6, 24 and 25 hours and append the results here. The 24 h teardown
  claim remains an assumption until then, and even then it only bounds idle-environment aging.
- Not measured: init logs and function-level CloudWatch metrics were not read; the environment id
  returned by the function was used instead. Parallel invocations (the case where the cap would actually throttle
  creation) were not tried, since with reserved concurrency 1 a throttle would come from the concurrency limit, not the environment cap.

## 13.3 A-1: stream invocation survives caller disconnect (R-STR-05, R-STR-06)

Run: `python3 deploy/verify/a13_3_run.py` (needs boto3 and the hermit, sandbox and default
profiles). Exit 0 only if every check holds. The recorded run exits 0 (8 of 8 checks).

Expected result (R-STR-05 as reworded): a caller disconnect must not stop or retry the tenant.
`CLIENT_DISCONNECTED` is optional and set only if the streamer detects an early disconnect;
otherwise the task follows the stream's terminal event. The A-1 checks therefore require: the client
dropped; the tenant still wrote its claim and `{"status":"ok"}` marker; the task reaches a single
terminal state that is `SUCCEEDED` or `CLIENT_DISCONNECTED` (the script prints which one); the late
marker does not change it (R-DSP-07); exactly one tenant invocation per task (CloudWatch
`AWS/Lambda` `Invocations` for `StreamTenantA1`, from the minute the script started, equals the
number of `streamtest` tasks created in that window); and `GET /tasks/<id>` returns the same state.

### What was added (all additive)
| Change | Where |
|--------|-------|
| `StreamTenantA1Stack` (sandbox, new): PER_TENANT Node 22 function `StreamTenantA1` in the `ScreenshotTenant` VPC (same subnets and security group), ENI-only execution role, zero async retries, invoke permission for the streamer role only. It follows the harness contract: one task per environment, the whole envelope validated first, a tenant ID check, a presigned `_started` claim, then slow `chunk NN/M` lines, and the `_status.json` marker written last. Input: `{"chunks": 1..60, "interval_ms": 0..10000}`. | `infra/verify/a13-3-app.ts`, `infra/verify/a13-3/tenant/index.js` |
| Registry task type `streamtest`: `delivery = stream`, `output_access = presigned`, `credentials = none`, `network = egress-filtered`, `timeout_seconds = 100`, `max_stream_bytes = 4096`, `idle_timeout_seconds = 20`, `output_keys = ["_status.json"]`. `screenshot` is unchanged. The streamer timeout went from 31 s to 130 s, and the dispatcher and streamer roles may now invoke `StreamTenantA1`. | `deploy/verify/registry.json` |
| Caller role `HermitCallerRoles.StreamRoleArn` (new; may submit `streamtest` and read tasks). The `Allowed` and `Denied` roles are unchanged (`cdk diff` showed only additions). | `infra/bin/app.ts`, `-c callerStreamTaskTypes=streamtest` |
| `ScreenshotTenant` S3 endpoint policy also allows `outputs/streamtest/*` (approved by the user). New optional context `extraOutputTaskTypes`, empty by default. `cdk diff` showed the endpoint policy as the only change. | `examples/screenshot-tenant/infra/{bin/app.ts,lib/stack.ts}` |

Deploy commands (in addition to the ones at the top; cdk `--output` dirs are per agent):
```sh
cd infra && npx cdk deploy StreamTenantA1Stack --app "npx tsx verify/a13-3-app.ts" --output /tmp/cdk-a133.out --profile sandbox \
  -c tenantVpcId=<TenantVpcId> -c tenantAzs=<TenantAvailabilityZones> -c tenantSubnetIds=<TenantSubnetIds> \
  -c tenantSecurityGroupId=<TenantSecurityGroupId> -c streamerRoleArn=<StreamerRoleArn> -c paramsFile=../deploy/params.json
# HermitControlPlane as before; HermitCallerRoles additionally with
#   -c callerApiId=c6q71cuwo4 -c callerTaskTypes=screenshot -c callerStreamTaskTypes=streamtest
# ScreenshotTenant as in 13.7 plus -c extraOutputTaskTypes=streamtest
```

### Problems found on the real path (fixed)
1. **The 403 on the stream tenant's claim came from the endpoint policy, not from the control plane.**
   The `ScreenshotTenant` S3 endpoint policy allows `PutObject` on `outputs/screenshot/*` only, and the
   bucket policy accepts tenant writes only through that endpoint, so no other task type can write
   from that VPC. It was widened additively, as listed above.
2. **The API returned the stream body as base64 text.** The API handler returns the buffered stream with
   `isBase64Encoded = true`, but the REST API had no binary media types, so API Gateway passed the
   base64 string through. Fixed with `binaryMediaTypes: ["application/octet-stream"]`
   (`infra/lib/control-plane-stack.ts`, stack test added). A caller must send
   `Accept: application/octet-stream`; JSON responses are unaffected.
3. **The caller received the Lambda runtime's HTTP-integration prelude.** The streamer's body reached the
   caller as `{"statusCode":200,"headers":{...}}`, eight NUL bytes, the streamer's `<task_id>\n` line,
   then the tenant bytes. `lambda_runtime` always writes that prelude, and only function URLs strip
   it. The API's `EventChunks` now removes the prelude and the streamer's id line before forwarding
   (`HeadStripper` in `crates/handlers/src/bin/api.rs`, 2 unit tests). It never parses tenant bytes,
   and a head over 4 KiB ends the stream. The caller now sees `{"task_id":"<id>"}\n` and then exactly
   the tenant bytes. `scripts/build.sh` passed with every gate; the Hook, Cvm and ApiHandler bundles
   changed and were redeployed.

### Recorded run
2026-12-14, against the deployed stacks (nothing redeployed or torn down).

Control (3 chunks, 1 s apart, caller stays connected), task `eb4d6b91-0416-418a-b373-4d155df21db3`:
200, the body is the `task_id` frame and then exactly `chunk 01/3..03/3`, the task is `SUCCEEDED`,
and the tenant's `{"status":"ok"}` marker exists.

A-1 (20 chunks, 3 s apart, about 57 s of tenant output; the client drops the connection after 10.1 s),
task `9f4f7b15-9f00-45f3-858d-bfc4b1e51d40`:

| t (s after submit) | Event | Source |
|---|---|---|
| 0.1 | `PENDING` -> `RUNNING` | task record |
| about 2 | tenant claim `_started` written (15:40:21 UTC) | S3 `LastModified` |
| 10.1 | client closes the connection (no byte had arrived; the REST API buffers) | test client |
| 58.8 | task `SUCCEEDED` | task record |
| about 60 | tenant marker `{"status":"ok"}` written (15:41:18 UTC) | S3 `LastModified` |

| Check | Result |
|-------|--------|
| Client dropped the connection before the stream ended | holds (`TimeoutError` after 10.1 s) |
| Tenant ran to completion: claim and ok marker exist | holds; marker written about 49 s after the client left |
| Single terminal state, `SUCCEEDED` or `CLIENT_DISCONNECTED`, unchanged by the late marker | holds. **Observed `SUCCEEDED`**; history `PENDING, RUNNING, SUCCEEDED`, still unchanged 20 s after the marker |
| Exactly one tenant invocation (no retry, R-STR-06, R-STR-09) | holds: 2 `Invocations` for 2 `streamtest` tasks in the window (control + A-1) |
| Owner reads the same state through the API | holds: `GET /tasks/<id>` returns `SUCCEEDED` |

An earlier run the same day (task `48bb47a2-4c5b-49a5-bef2-3978ba70e157`, under the old check that
required `CLIENT_DISCONNECTED`) showed the same timeline and also ended `SUCCEEDED`. The API Lambda
then ended with `Status: timeout` at 29 s while the tenant and streamer kept running. While updating
the script, I accidentally ran it twice at once (15:37 UTC, tasks `094fe253...`, `9ff8fa1a...`,
`69eb9946...`, `78ced224...`). Each of those tasks has exactly one `_started` claim, so the 4
invocations in that minute were 4 tasks, not a retry. That is why the invocation check counts tasks
in the window instead of expecting a fixed total.

### Why the observed state is `SUCCEEDED`, not `CLIENT_DISCONNECTED`
The disconnect never reaches the streamer. Two hops hide it:
- **Lambda response streaming does not tell the function.** AWS documents that streamed responses
  are not interrupted or stopped when the invoking client's connection breaks
  ([Lambda response streaming](https://docs.aws.amazon.com/lambda/latest/dg/configuration-response-streaming.html)).
  This applies to the tenant (the basis for A-1) and also to the streamer, whose writes into its own
  response stream keep succeeding after the API Lambda is gone.
- **The REST API integration is buffered.** API Gateway does not stop the API Lambda when the client
  leaves; the API Lambda runs until its 29 s timeout.

So with the deployed path (caller -> REST API -> API Lambda -> streamer Lambda -> tenant), a caller
disconnect ends with the stream's own terminal state. The reworded R-STR-05 allows this.

### Related findings (not fixed)
- **Streams longer than about 29 s cannot be delivered through the API.** The API Lambda (29 s timeout)
  buffers the whole stream before answering. A longer stream still runs to completion and ends
  `SUCCEEDED` while the API Lambda times out. I did not observe what a caller that stays connected
  receives in that case; API Gateway's own integration timeout applies as well. `timeout_seconds = 100`
  on `streamtest` only works for callers that disconnect.
- **R-API-10 holds only in byte order.** The `task_id` frame comes first, but because of the buffering
  the caller receives nothing until the stream ends.
- A stream that ends without an error becomes `SUCCEEDED` even when the tenant wrote no marker
  (seen while the claim was failing). That matches R-DSP-08 ("or the stream ends successfully"), so it
  is not a bug, but it means the streamer does not use the marker for stream tasks.

`StreamTenantA1Stack`, the `streamtest` type, the `Stream` caller role and the widened endpoint
policy are left deployed. Test objects stay under `outputs/streamtest/` and `results/streamtest/`.
