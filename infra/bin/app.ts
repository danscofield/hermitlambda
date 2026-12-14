// Control plane app. Deploy with the hermit profile from the parameter file, e.g.
//   cdk deploy -c registryFile=registry.json -c tenantVpceId=vpce-0123abcd \
//     --profile <accounts.hermit.profile>
// Nothing here deploys anything; `cdk synth` only builds templates.
import * as cdk from "aws-cdk-lib";
import { resolve } from "node:path";
import { loadDeployParams } from "../../deploy/params";
import { CallerRoleStack } from "../lib/caller-role-stack";
import { ControlPlaneStack } from "../lib/control-plane-stack";
import { loadRegistry } from "../lib/registry-gate";

const app = new cdk.App();
const ctx = (k: string) => app.node.tryGetContext(k) as string | undefined;
const required = (k: string): string => {
  const v = ctx(k);
  if (!v) throw new Error(`missing context -c ${k}=...`);
  return v;
};
const int = (k: string, dflt: number): number => {
  const v = ctx(k);
  if (v === undefined) return dflt;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1) throw new Error(`context ${k} must be a positive integer`);
  return n;
};

const params = loadDeployParams(ctx("paramsFile"));
const hermit = params.accounts.hermit;

const tenantVpceId = required("tenantVpceId");
if (!/^vpce-[0-9a-f]+$/.test(tenantVpceId)) throw new Error("tenantVpceId must look like vpce-0123abcd");

// Deploy gate (R-REG-06): validate the whole registry before creating any construct.
const validator = ctx("registryValidator");
const registry = loadRegistry(
  resolve(required("registryFile")),
  hermit.accountId,
  validator ? (JSON.parse(validator) as string[]) : undefined,
);

new ControlPlaneStack(app, "HermitControlPlane", {
  env: { account: hermit.accountId, region: params.region },
  params,
  registry,
  tenantVpceId,
  lambdaDir: resolve(ctx("lambdaDir") ?? `${__dirname}/../../target/lambda`),
  retentionDays: int("retentionDays", 1),
  maxAsyncEventAgeSeconds: int("maxAsyncEventAgeSeconds", 300),
  sweeperRateMinutes: int("sweeperRateMinutes", 1),
});
// Caller roles (12.6), only when -c callerApiId and -c callerTaskTypes (comma list) are given.
const callerApiId = ctx("callerApiId");
if (callerApiId) {
  new CallerRoleStack(app, "HermitCallerRoles", {
    env: { account: hermit.accountId, region: params.region },
    clientAccountId: params.accounts.client.accountId,
    apiId: callerApiId,
    roles: [
      { name: "Allowed", submitTaskTypes: required("callerTaskTypes").split(",").map((s) => s.trim()) },
      { name: "Denied", submitTaskTypes: [] },
      // Additive: a separate role for stream task types, so the grants of the roles above do not
      // change (-c callerStreamTaskTypes=streamtest).
      ...(ctx("callerStreamTaskTypes")
        ? [{ name: "Stream", submitTaskTypes: required("callerStreamTaskTypes").split(",").map((s) => s.trim()) }]
        : []),
    ],
  });
}
