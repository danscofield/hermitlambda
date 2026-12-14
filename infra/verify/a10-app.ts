// Deployed-verification app for A-10 (task 13.1). Two small stacks, separate from the product
// stacks:
//   A10Signer (hermit account)  a role the test assumes, with a session policy, to get scoped
//                               credentials for signing (stands in for the CVM's task session)
//   A10Probe  (sandbox account) a Lambda inside the tenant VPC that does a plain HTTPS request
//                               and returns the status, so the PUT goes through the tenant's S3
//                               gateway endpoint like a real tenant upload
// Context: tenantVpcId, tenantSubnetIds (comma), tenantAzs (comma), tenantSecurityGroupId,
// outputBucketArn, paramsFile. Deploy A10Signer with the hermit profile, A10Probe with sandbox.
import * as cdk from "aws-cdk-lib";
import * as ec2 from "aws-cdk-lib/aws-ec2";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { resolve } from "node:path";
import { loadDeployParams } from "../../deploy/params";

const app = new cdk.App();
const ctx = (k: string): string => {
  const v = app.node.tryGetContext(k) as string | undefined;
  if (!v) throw new Error(`missing context -c ${k}=...`);
  return v;
};
const params = loadDeployParams(app.node.tryGetContext("paramsFile") ?? resolve(__dirname, "../../deploy/params.json"));
const stack = ctx("stack");

if (stack === "A10Signer") {
  const s = new cdk.Stack(app, "A10Signer", { env: { account: params.accounts.hermit.accountId, region: params.region } });
  const role = new iam.Role(s, "SignerRole", {
    assumedBy: new iam.AccountRootPrincipal(),
    description: "A-10 test: stands in for the CVM task session; the test narrows it with a session policy",
    maxSessionDuration: cdk.Duration.hours(1),
  });
  role.addToPolicy(
    new iam.PolicyStatement({ actions: ["s3:PutObject"], resources: [`${ctx("outputBucketArn")}/outputs/screenshot/*`] }),
  );
  new cdk.CfnOutput(s, "SignerRoleArn", { value: role.roleArn });
} else if (stack === "A10Probe") {
  const s = new cdk.Stack(app, "A10Probe", { env: { account: params.accounts.sandbox.accountId, region: params.region } });
  const vpc = ec2.Vpc.fromVpcAttributes(s, "Vpc", {
    vpcId: ctx("tenantVpcId"),
    availabilityZones: ctx("tenantAzs").split(","),
    isolatedSubnetIds: ctx("tenantSubnetIds").split(","),
  });
  const sg = ec2.SecurityGroup.fromSecurityGroupId(s, "TenantSg", ctx("tenantSecurityGroupId"), { mutable: false });
  const fn = new lambda.Function(s, "Probe", {
    runtime: lambda.Runtime.NODEJS_22_X,
    handler: "index.handler",
    timeout: cdk.Duration.seconds(30),
    description: "A-10 test probe: plain HTTPS request from the tenant VPC; returns the status",
    vpc,
    vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
    securityGroups: [sg],
    allowPublicSubnet: false,
    // Event: { url, method, headers?, body? }. Returns { status, body } (body truncated).
    code: lambda.Code.fromInline(`
const https = require("node:https");
const dns = require("node:dns").promises;
exports.handler = async (event) => event.resolve ? (async () => {
  const out = {};
  for (const t of ["CNAME", "A"]) {
    try { out[t] = await dns.resolve(event.resolve, t); } catch (e) { out[t] = String(e.code || e); }
  }
  return out;
})() : new Promise((resolve) => {
  const req = https.request(event.url, { method: event.method || "PUT", headers: event.headers || {}, timeout: 20000 }, (res) => {
    const chunks = [];
    res.on("data", (c) => chunks.push(c));
    res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8").slice(0, 1500) }));
  });
  req.on("timeout", () => req.destroy(new Error("timeout")));
  req.on("error", (e) => resolve({ status: 0, error: String(e && e.code || e) }));
  req.end(event.body || "");
});
`),
  });
  new cdk.CfnOutput(s, "ProbeFunctionName", { value: fn.functionName });
} else {
  throw new Error("context stack must be A10Signer or A10Probe");
}
