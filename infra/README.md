# Control plane CDK app (hermit account)

Account ID, profile, and region come from `deploy/params.json` (see `deploy/params.ts`);
nothing is hard-coded.

```
npm install
npx cdk synth \
  -c registryFile=path/to/registry.json \
  -c tenantVpceId=vpce-XXXX            # sandbox tenant S3 gateway endpoint (tenant stack output)
# deploy (not done by this task): cdk deploy --profile <accounts.hermit.profile> ...
```

Optional context: `paramsFile`, `lambdaDir` (default `target/lambda`, one folder per function
containing `bootstrap`: api, dispatcher, streamer, cvm, hook, status-updater, sweeper, finalizer),
`retentionDays` (default 1), `maxAsyncEventAgeSeconds`, `sweeperRateMinutes`,
`registryValidator` (JSON array; the registry path is appended).

Deploy gate: before any construct is created, `lib/registry-gate.ts` runs the validator
(default `cargo run -p hermit-cli -- validate-registry --control-plane-account <id> <file>`).
A non-zero exit aborts synth; stderr lines starting with `warning` (same-account) become CDK
warnings only.
