// Deployed-verification app for A-5 (task 13.5): DNS Firewall and network isolation.
// One test-only stack in the sandbox account, separate from the product stacks:
//   A5Probe  a Lambda inside the tenant VPC (same subnets and security group as the tenant function)
//            that runs DNS lookups and raw TCP/UDP connects and reports the outcome of each.
// Context: tenantVpcId, tenantSubnetIds (comma), tenantAzs (comma), tenantSecurityGroupId, paramsFile.
// Deploy with the sandbox profile:
//   npx cdk deploy A5Probe --app "npx tsx verify/a5-app.ts" --profile sandbox -c tenantVpcId=... 
import * as cdk from "aws-cdk-lib";
import * as ec2 from "aws-cdk-lib/aws-ec2";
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
const s = new cdk.Stack(app, "A5Probe", { env: { account: params.accounts.sandbox.accountId, region: params.region } });
const vpc = ec2.Vpc.fromVpcAttributes(s, "Vpc", {
  vpcId: ctx("tenantVpcId"),
  availabilityZones: ctx("tenantAzs").split(","),
  isolatedSubnetIds: ctx("tenantSubnetIds").split(","),
});
const sg = ec2.SecurityGroup.fromSecurityGroupId(s, "TenantSg", ctx("tenantSecurityGroupId"), { mutable: false });
const fn = new lambda.Function(s, "Probe", {
  runtime: lambda.Runtime.NODEJS_22_X,
  handler: "index.handler",
  timeout: cdk.Duration.seconds(60),
  description: "A-5 test probe: DNS lookups and raw connects from the tenant VPC",
  vpc,
  vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
  securityGroups: [sg],
  allowPublicSubnet: false,
  // Event: { dns: [name], tcp: [[host, port]], udp: [[server, name]] }. Each result is a string code.
  code: lambda.Code.fromInline(`
const dns = require("node:dns").promises;
const net = require("node:net");
const dgram = require("node:dgram");
const tcp = (host, port, ms) => new Promise((res) => {
  const t0 = Date.now();
  const s = net.connect({ host, port });
  const done = (r) => { s.destroy(); res(r + " " + (Date.now() - t0) + "ms"); };
  s.setTimeout(ms, () => done("TIMEOUT"));
  s.on("connect", () => done("CONNECTED"));
  s.on("error", (e) => done("ERROR:" + (e.code || e.message)));
});
const udp = (server, name, ms) => new Promise((res) => {
  const id = 0x1234, parts = name.split(".");
  const q = Buffer.concat([Buffer.from([id >> 8, id & 255, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]),
    ...parts.map((p) => Buffer.concat([Buffer.from([p.length]), Buffer.from(p)])), Buffer.from([0, 0, 1, 0, 1])]);
  const s = dgram.createSocket("udp4");
  const done = (r) => { try { s.close(); } catch (e) {} res(r); };
  const t = setTimeout(() => done("TIMEOUT"), ms);
  s.on("message", (m) => { clearTimeout(t); done("ANSWER rcode=" + (m[3] & 15) + " an=" + m.readUInt16BE(6)); });
  s.on("error", (e) => { clearTimeout(t); done("ERROR:" + (e.code || e.message)); });
  s.send(q, 53, server, (e) => { if (e) { clearTimeout(t); done("ERROR:" + (e.code || e.message)); } });
});
exports.handler = async (event) => {
  const out = { dns: {}, tcp: {}, udp: {} };
  await Promise.all([
    ...(event.dns || []).map(async (n) => {
      const r = {};
      for (const t of ["A", "CNAME", "TXT"]) {
        try { r[t] = await dns.resolve(n, t); } catch (e) { r[t] = String(e.code || e); }
      }
      try { r.lookup = (await dns.lookup(n, { all: true })).map((x) => x.address); } catch (e) { r.lookup = String(e.code || e); }
      out.dns[n] = r;
    }),
    ...(event.tcp || []).map(async ([h, p]) => { out.tcp[h + ":" + p] = await tcp(h, p, event.timeoutMs || 5000); }),
    ...(event.udp || []).map(async ([sv, n]) => { out.udp[sv + " " + n] = await udp(sv, n, event.timeoutMs || 5000); }),
  ]);
  return out;
};
`),
});
new cdk.CfnOutput(s, "ProbeFunctionName", { value: fn.functionName });
