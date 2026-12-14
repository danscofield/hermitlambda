import * as cdk from "aws-cdk-lib";
import type { CanaryBaseline } from "../lib/observability";
import { ScreenshotTenantStack } from "../lib/stack";

const app = new cdk.App();

// Fail closed: there is no default allowlist. Example:
//   cdk deploy -c allowedDomains=example.com,*.wikipedia.org
const allowedDomains = String(app.node.tryGetContext("allowedDomains") ?? "")
  .split(",")
  .map((d) => d.trim())
  .filter((d) => d.length > 0);
if (allowedDomains.length === 0) {
  throw new Error("Set the allowlist with: -c allowedDomains=example.com,*.example.org");
}

const required = (key: string): string => {
  const v = app.node.tryGetContext(key) as string | undefined;
  if (!v) throw new Error(`Missing context: -c ${key}=...`);
  return v;
};
const network = String(app.node.tryGetContext("network") ?? "egress-filtered");
if (network !== "none" && network !== "egress-filtered") {
  throw new Error("network must be 'none' or 'egress-filtered'");
}
// Deploy with the sandbox profile, for example:
//   cdk deploy --profile sandbox -c hermitAccountId=... -c hermitOutputBucketArn=... \
//     -c hermitInvokerRoleArns=<dispatcher role ARN>,<streamer role ARN> -c allowedDomains=...
new ScreenshotTenantStack(app, "ScreenshotTenant", {
  env: {
    account: process.env.CDK_DEFAULT_ACCOUNT,
    region: process.env.CDK_DEFAULT_REGION,
  },
  allowedDomains,
  network: network as "none" | "egress-filtered",
  hermitAccountId: required("hermitAccountId"),
  hermitOutputBucketArn: required("hermitOutputBucketArn"),
  hermitInvokerRoleArns: required("hermitInvokerRoleArns")
    .split(",")
    .map((a) => a.trim())
    .filter((a) => a.length > 0),
  // Optional; otherwise the S3 prefix list is looked up by name (com.amazonaws.<region>.s3).
  s3PrefixListId: app.node.tryGetContext("s3PrefixListId") as string | undefined,
  // Prebuilt proxy image (from the ProxyImageBuild stack); skips the local Docker build.
  proxyImageUri: (app.node.tryGetContext("proxyImageUri") as string | undefined) || undefined,
  alertEmail: app.node.tryGetContext("alertEmail") as string | undefined,
  // JSON from the CloudTrail baseline, e.g. -c 'canaryBaseline={"eventNames":["CreateNetworkInterface"]}'
  canaryBaseline: app.node.tryGetContext("canaryBaseline")
    ? (JSON.parse(String(app.node.tryGetContext("canaryBaseline"))) as CanaryBaseline)
    : undefined,
  reservedConcurrency: app.node.tryGetContext("reservedConcurrency")
    ? Number(app.node.tryGetContext("reservedConcurrency"))
    : undefined,
  // Deployed verification only, e.g. -c extraOutputTaskTypes=streamtest (task 13.3).
  extraOutputTaskTypes: String(app.node.tryGetContext("extraOutputTaskTypes") ?? "")
    .split(",")
    .map((t) => t.trim())
    .filter((t) => t.length > 0),
});
