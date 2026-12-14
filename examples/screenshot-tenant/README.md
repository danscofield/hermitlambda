# Screenshot tenant (example)

An example tenant for the tenant task runner (`.kiro/specs/tenant-task-runner/spec-draft.md`).
It opens a caller-supplied URL in headless Chrome and writes a PNG to S3. The input is untrusted,
so everything the browser can reach is restricted.

Design documents: `docs/design.md` (the service), `docs/proxy-design.md` (the egress proxy) and
`docs/architecture.md` (diagrams). The
framework design is `/design.md`.

## Layout

| Path | What it is |
|------|------------|
| `tenant/src/handler.ts` | Lambda handler: envelope checks, S3 claim, screenshot, completion marker |
| `tenant/src/browser.ts` | Chrome launch (proxy-only networking), request filter, screenshot |
| `tenant/src/envelope.ts`, `url-policy.ts`, `output.ts` | Envelope validation, URL policy, S3 writer |
| `proxy/Dockerfile` | Builds the Rust egress proxy (`crates/proxy`, binary `hermit-proxy`): CONNECT host allowlist + TLS SNI check, no decryption |
| `proxy/Dockerfile` | Builds the proxy image (no runtime dependencies) |
| `infra/lib/stack.ts` | CDK stack: both VPCs, PrivateLink, DNS Firewall, bucket, roles, canary rule |

## How the pieces constrain the tenant

```
tenant Lambda (PER_TENANT isolation, isolated subnets, no internet route)
  |-- S3 gateway endpoint: endpoint policy allows only PutObject on outputs/screenshot/*
  |-- interface endpoint --PrivateLink--> NLB -> Fargate egress proxy -> internet
  `-- Route 53 DNS Firewall: only S3 and the proxy endpoint names resolve (default deny)
```

- **Network:** Chrome runs with `--proxy-server` pointing at the proxy and
  `--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE <proxy>`, so it never resolves or connects to
  anything else. The tenant subnets have no route out except the S3 gateway endpoint.
- **Proxy checks (`crates/proxy`):**
  1. CONNECT host must match the allowlist (`ALLOWED_DOMAINS`), port 443 only, no IP literals.
  2. The proxy resolves the name itself, requires every address to be public (blocks private,
     loopback, link-local and metadata ranges), and connects to the address it checked.
  3. After sending `200`, it reads the TLS ClientHello and requires an SNI equal to the CONNECT
     host. Missing SNI, mismatched SNI, and Encrypted Client Hello are refused before any upstream
     connection is made.
- **Limitation (Host header):** the proxy sees only the CONNECT host and the TLS SNI. It does not
  decrypt traffic, so it cannot see the HTTP `Host` header inside the TLS session. A destination
  that serves several sites from one address can therefore serve a non-allowlisted site under an
  allowlisted name. Allowlist only domains whose operators you trust to serve nothing else.
- **Availability:** the proxy service runs 2 tasks across 2 availability zones (`maxAzs: 2`,
  `desiredCount: 2` in `infra/lib/stack.ts`).
- **Fuzzing:** `crates/proxy/fuzz` holds `cargo-fuzz` targets (`client_hello`, `allowlist`,
  `connect_request`). It is a standalone workspace, outside the main build. Run
  `cargo +nightly fuzz run client_hello` from `crates/proxy`.
- **Credentials:** the handler uses only the credentials in the envelope (from the credential
  vending machine). The execution role is a canary (ENI permissions only, alert rule on use).
- **Output:** `outputs/screenshot/<task_id>/{_started,screenshot.png,_status.json}`. `_started` is
  a conditional write (`If-None-Match: *`) that stops a duplicate async delivery from running the
  task twice. `_status.json` is written last with a fixed error-code set.
- **Bucket:** `PutObject` under `outputs/*` is denied unless it comes through the tenant VPC's S3
  endpoint, so leaked task credentials are useless elsewhere.

## Envelope

The envelope follows `crates/core/schemas/v1/envelope.schema.json`. The screenshot request is a
UTF-8 JSON object, base64-encoded in `input.data_b64`:

```json
{
  "schema_version": 1,
  "task_id": "<uuid>",
  "task_type": "screenshot",
  "input": { "kind": "inline", "data_b64": "<base64 of the request below>" },
  "credentials": { "access_key_id": "...", "secret_access_key": "...", "session_token": "...", "expiration": "..." },
  "output": { "kind": "scoped", "bucket": "<bucket>", "prefix": "outputs/screenshot/<task_id>/" }
}
```

Request: `{ "url": "https://example.com/", "width": 1280, "height": 800, "full_page": false,
"wait_until": "load", "delay_ms": 0 }` (only `url` is required). It is decoded after the claim, so
a bad request ends as `INVALID_INPUT` in the marker.

For `output_access = presigned`, `credentials` is omitted (the tenant makes no signed AWS calls) and
`output` carries only targets, with no bucket or prefix:

```json
"output": { "kind": "presigned",
  "claim": { "url": "<presigned PUT of <prefix>_started, X-Amz-SignedHeaders includes if-none-match>",
             "headers": { "If-None-Match": "*" } },
  "objects": [ { "url": "<bucket endpoint>", "fields": { "key": "<prefix>screenshot.png", "...": "..." } },
               { "url": "<bucket endpoint>", "fields": { "key": "<prefix>_status.json", "...": "..." } } ] }
```

`<prefix>` is `outputs/screenshot/<task_id>/`, which the tenant derives itself. The handler refuses
targets that are not https S3 URLs naming that exact key (POST: the bucket root), a claim URL whose
signature does not cover `If-None-Match`, or a POST whose `key` field differs from the expected key.

Chrome reaches the egress proxy through an in-process TLS forwarder, because the headless shell
always sends GREASE ECH, which the proxy refuses (see `tenant/src/tls-forwarder.ts`).

Invoke with `InvocationType=Event` and `TenantId=<task_id>`. The handler refuses the task if the
context tenant ID differs from `task_id`, if a scoped `output.prefix` is anything other than
`outputs/screenshot/<task_id>/`, or if the environment was already used.

## Deploy

```sh
npm install
npx tsc --noEmit
npx cdk synth  -c 'allowedDomains=example.com,*.wikipedia.org'
npx cdk deploy -c 'allowedDomains=example.com,*.wikipedia.org' \
               -c cvmPrincipalArn=arn:aws:iam::<account>:role/<cvm-role> \
               -c alertEmail=you@example.com
```

`allowedDomains` has no default (the stack refuses to synth without it). Building the proxy image
needs Docker at deploy time. Without `cvmPrincipalArn` the base role trusts the account root.

## Manual run (stands in for the dispatcher and CVM)

```sh
TASK=$(uuidgen | tr A-Z a-z)
CREDS=$(aws sts assume-role --role-arn "$BASE_ROLE_ARN" --role-session-name "$TASK" \
  --tags Key=tenant_id,Value=$TASK Key=task_type,Value=screenshot --duration-seconds 900 \
  --policy "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:PutObject\",\"Resource\":\"arn:aws:s3:::$BUCKET/outputs/screenshot/$TASK/*\"}]}" \
  --query Credentials --output json)
# build the envelope JSON from $CREDS, then:
aws lambda invoke --function-name "$FUNCTION" --invocation-type Event --tenant-id "$TASK" \
  --cli-binary-format raw-in-base64-out --payload file://envelope.json /dev/null
aws s3 cp "s3://$BUCKET/outputs/screenshot/$TASK/_status.json" -
```

## Verified and not verified

Checked locally: the proxy (allowlist matching, address vetting, SNI parsing, end-to-end CONNECT
and SNI enforcement against a local upstream, denied requests never reaching the upstream), the
handler logic against fakes (ordering of writes, claim race, tenant ID check, error codes), type
checking, and `cdk synth`.

Not checked, because it needs AWS or a Linux environment:
- Chrome has not been launched. `@sparticuz/chromium@158.0.1` is paired with `puppeteer-core@25.19.0`
  (targets Chrome 158); verify headless launch and the `--single-process` arguments in a real Lambda.
- The proxy image has not been built, and nothing has been deployed.
- `context.tenantId` is how the handler reads the tenant ID. The tenant isolation docs name that
  property, but the Node.js context page does not list it. If it is absent, every task fails closed
  with `TENANT_MISMATCH`.
- The DNS Firewall default-deny list uses the domain `*`; confirm Route 53 accepts it in your account.
- The canary rule's exclusion of Lambda-service calls (`sourceIPAddress`) needs baselining against
  real CloudTrail events for the role (spec section 4D). The execution role's ENI action list should
  be checked against current Lambda VPC documentation.
- The proxy cannot see the HTTP `Host` header inside TLS. A destination that hosts several sites
  behind one address can serve a non-allowlisted site when addressed by an allowlisted name.
- Tenant logs are not delivered (the execution role has no logging permissions, by design).

Local Node is v23; `@sparticuz/chromium` declares Node `^22.17 || ^24 || >=26`. The Lambda
runtime is `nodejs22.x`, so npm prints an engine warning during bundling that can be ignored.
