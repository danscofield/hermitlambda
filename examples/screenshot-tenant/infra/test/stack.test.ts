// Infrastructure assertion tests for the tenant stack (task 12.4).
// The stack is synthesized without an env, so account and region appear only as tokens.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import * as cdk from "aws-cdk-lib";
import { Template } from "aws-cdk-lib/assertions";
import { ProxyImageBuildStack } from "../lib/proxy-image-build";
import { ScreenshotTenantStack } from "../lib/stack";

const S3_PREFIX_LIST = "pl-63a5400a";
const HERMIT = "111111111111";
const BUCKET_ARN = "arn:aws:s3:::hermit-output-bucket";
const DISPATCHER = `arn:aws:iam::${HERMIT}:role/dispatcher`;
const STREAMER = `arn:aws:iam::${HERMIT}:role/streamer`;

function synth(
  network: "none" | "egress-filtered",
  proxyImageUri?: string,
  env?: cdk.Environment,
  extraOutputTaskTypes?: string[],
) {
  // Skip esbuild bundling of the tenant handler; only the template matters here.
  const app = new cdk.App({ context: { "aws:cdk:bundling-stacks": [] } });
  const stack = new ScreenshotTenantStack(app, "Tenant", {
    allowedDomains: ["example.com"],
    network,
    proxyImageUri,
    env,
    s3PrefixListId: S3_PREFIX_LIST,
    hermitAccountId: HERMIT,
    hermitOutputBucketArn: BUCKET_ARN,
    hermitInvokerRoleArns: [DISPATCHER, STREAMER],
    extraOutputTaskTypes,
  });
  return Template.fromStack(stack);
}

const stmts = (doc: any): any[] => [doc.Statement].flat();

describe("tenant stack (egress-filtered)", () => {
  const template = synth("egress-filtered");
  const fnLogicalId = Object.keys(template.findResources("AWS::Lambda::Function")).find((k) =>
    k.startsWith("TenantFunction"),
  )!;
  const fn = (template.findResources("AWS::Lambda::Function") as any)[fnLogicalId];

  it("canary execution role has only VPC ENI permissions (R-CAN-01)", () => {
    const role = Object.values(template.findResources("AWS::IAM::Role")).find(
      (r: any) => r.Properties.Description?.startsWith("CANARY"),
    ) as any;
    assert.ok(role);
    assert.deepEqual(
      stmts(role.Properties.AssumeRolePolicyDocument).map((s) => s.Principal),
      [{ Service: "lambda.amazonaws.com" }],
    );
    assert.equal(role.Properties.ManagedPolicyArns, undefined, "no managed policies (no logging)");
    const policies = role.Properties.Policies as any[];
    assert.equal(policies.length, 1);
    const actions = stmts(policies[0].PolicyDocument).flatMap((s) => [s.Action].flat() as string[]);
    assert.ok(actions.length > 0);
    for (const a of actions) assert.match(a, /^ec2:(Create|Describe|Delete|Assign|Unassign)/);
    assert.ok(!actions.some((a) => /^(logs|s3|sqs|sns|dynamodb|sts|kms):/.test(a)));
    // Nothing else is attached to the role through separate AWS::IAM::Policy resources.
    const attached = Object.values(template.findResources("AWS::IAM::Policy")).filter((p: any) =>
      JSON.stringify(p.Properties.Roles).includes("TenantExecutionRole"),
    );
    assert.equal(attached.length, 0);
  });

  it("function uses per-tenant isolation inside isolated subnets", () => {
    assert.equal(fn.Properties.TenancyConfig.TenantIsolationMode, "PER_TENANT");
    assert.ok(fn.Properties.VpcConfig.SubnetIds.length >= 1);
    // No route to an internet or NAT gateway anywhere in the tenant VPC.
    assert.deepEqual(template.findResources("AWS::EC2::NatGateway"), {});
    const routes = Object.values(template.findResources("AWS::EC2::Route")) as any[];
    const igwRoutes = routes.filter((r) => r.Properties.GatewayId);
    // Only the egress VPC (public subnets) may have an internet gateway route.
    for (const r of igwRoutes) assert.match(JSON.stringify(r.Properties.RouteTableId), /EgressVpc/);
  });

  it("async config has zero retries and no destination or DLQ (R-TEN-03)", () => {
    const configs = Object.values(template.findResources("AWS::Lambda::EventInvokeConfig")) as any[];
    const mine = configs.filter((c) => JSON.stringify(c.Properties.FunctionName).includes(fnLogicalId));
    assert.equal(mine.length, 1);
    assert.equal(mine[0].Properties.MaximumRetryAttempts, 0);
    assert.equal(mine[0].Properties.DestinationConfig, undefined);
    assert.equal(fn.Properties.DeadLetterConfig, undefined);
    assert.deepEqual(template.findResources("AWS::SQS::Queue"), {});
  });

  it("security group egress allows only HTTPS and the proxy endpoint (R-NET-03)", () => {
    const sgs = template.findResources("AWS::EC2::SecurityGroup") as Record<string, any>;
    const tenantSgId = Object.keys(sgs).find((k) => k.startsWith("TenantSg"))!;
    const inline = sgs[tenantSgId].Properties.SecurityGroupEgress as any[] | undefined;
    // allowAllOutbound=false: CDK adds a deny-all placeholder rule instead of 0.0.0.0/0 -1.
    for (const r of inline ?? []) assert.notEqual(r.IpProtocol, "-1", "no all-traffic egress rule");
    const separate = Object.values(template.findResources("AWS::EC2::SecurityGroupEgress")).filter((r: any) =>
      JSON.stringify(r.Properties.GroupId).includes(tenantSgId),
    ) as any[];
    const rules = [...(inline ?? []), ...separate.map((r) => r.Properties)];
    for (const r of rules) {
      assert.equal(r.CidrIp, undefined, "no egress rule to an IPv4 CIDR range");
      assert.equal(r.CidrIpv6, undefined, "no egress rule to an IPv6 CIDR range");
      assert.equal(r.IpProtocol, "tcp");
      if (r.DestinationSecurityGroupId) {
        assert.equal(r.FromPort, 3128);
        assert.equal(r.ToPort, 3128);
        assert.match(JSON.stringify(r.DestinationSecurityGroupId), /ProxyEndpointSg/);
      } else {
        // S3 over the gateway endpoint: HTTPS only, destination is the S3 managed prefix list.
        assert.equal(r.DestinationPrefixListId, S3_PREFIX_LIST, "S3 rule targets the prefix list");
        assert.equal(r.FromPort, 443);
        assert.equal(r.ToPort, 443);
      }
    }
    assert.ok(rules.some((r) => r.DestinationPrefixListId === S3_PREFIX_LIST), "egress to the S3 prefix list exists");
    assert.ok(rules.some((r) => r.DestinationSecurityGroupId), "egress to the proxy endpoint exists");
  });

  it("S3 endpoint policy allows only PutObject on this task type's prefix of the hermit bucket (R-OUT-03)", () => {
    const eps = Object.values(template.findResources("AWS::EC2::VPCEndpoint")).filter(
      (e: any) => e.Properties.VpcEndpointType === "Gateway" || e.Properties.PolicyDocument,
    ) as any[];
    assert.equal(eps.length, 1);
    const [s, ...rest] = stmts(eps[0].Properties.PolicyDocument);
    assert.equal(rest.length, 0);
    assert.equal(s.Effect, "Allow");
    assert.deepEqual([s.Action].flat(), ["s3:PutObject"]);
    assert.deepEqual([s.Resource].flat(), [`${BUCKET_ARN}/outputs/screenshot/*`]);
  });

  it("function resource policy grants only the hermit roles, for both invoke actions (R-TOP-01)", () => {
    const perms = Object.values(template.findResources("AWS::Lambda::Permission")).filter((p: any) =>
      JSON.stringify(p.Properties.FunctionName).includes(fnLogicalId),
    ) as any[];
    assert.equal(perms.length, 4);
    const seen = perms.map((p) => `${p.Properties.Principal}|${p.Properties.Action}`).sort();
    assert.deepEqual(
      seen,
      [DISPATCHER, STREAMER]
        .flatMap((arn) => ["lambda:InvokeFunction", "lambda:InvokeWithResponseStream"].map((a) => `${arn}|${a}`))
        .sort(),
    );
    for (const p of perms) assert.ok(p.Properties.Principal.startsWith(`arn:aws:iam::${HERMIT}:role/`));
  });

  it("DNS firewall blocks everything else and fails closed (R-NET-04)", () => {
    // CloudFormation rejects a FirewallConfig that sets the default (fail closed, DISABLED), so the
    // stack declares none; the test fails if anyone adds one that fails open.
    template.resourcePropertiesCountIs("AWS::Route53Resolver::FirewallConfig", { FirewallFailOpen: "ENABLED" }, 0);
    template.resourceCountIs("AWS::Route53Resolver::FirewallConfig", 0);
    const group = Object.values(template.findResources("AWS::Route53Resolver::FirewallRuleGroup"))[0] as any;
    const rules = (group.Properties.FirewallRules as any[]).sort((a, b) => a.Priority - b.Priority);
    assert.deepEqual(rules.map((r) => r.Action), ["ALLOW", "BLOCK"]);
    template.hasResourceProperties("AWS::Route53Resolver::FirewallDomainList", { Domains: ["*"] });
  });

  it("DNS allowlist includes the S3 CNAME target for virtual-hosted bucket names", () => {
    const lists = Object.values(template.findResources("AWS::Route53Resolver::FirewallDomainList")) as any[];
    const allowed = lists.map((l) => JSON.stringify(l.Properties.Domains)).find((d) => d.includes("s3-r-w"));
    assert.ok(allowed, "an allow list contains s3-r-w.<region>.amazonaws.com");
  });

  it("hard-codes no account ID or region beyond the supplied hermit inputs (R-TOP-01)", () => {
    const text = JSON.stringify(template.toJSON());
    assert.deepEqual([...new Set(text.match(/(?<!\d)\d{12}(?!\d)/g) ?? [])], [HERMIT]);
    assert.equal(/\b(?:us|eu|ap|sa|ca|me|af)-[a-z]+-\d\b/.test(text), false);
  });
});

describe("tenant stack (network = none)", () => {
  const template = synth("none");

  it("has no PrivateLink endpoint, proxy service, or egress rule to a proxy", () => {
    assert.deepEqual(template.findResources("AWS::EC2::VPCEndpointService"), {});
    const interfaceEps = Object.values(template.findResources("AWS::EC2::VPCEndpoint")).filter(
      (e: any) => e.Properties.VpcEndpointType === "Interface",
    );
    assert.equal(interfaceEps.length, 0);
    assert.deepEqual(template.findResources("AWS::ECS::Service"), {});
  });
});

describe("proxy image without local Docker (12.15; R-PRX-10, R-NET-01)", () => {
  const URI = "222222222222.dkr.ecr.us-west-2.amazonaws.com/proxy@sha256:" + "a".repeat(64);
  it("proxyImageUri pulls the registry image instead of building an asset", () => {
    const t = synth("egress-filtered", URI);
    const defs = Object.values(t.findResources("AWS::ECS::TaskDefinition")) as any[];
    assert.equal(defs[0].Properties.ContainerDefinitions[0].Image, URI);
  });
  it("an image in this account's ECR grants the task execution role pull access", () => {
    const t = synth("egress-filtered", URI, { account: "222222222222", region: "us-west-2" });
    const defs = Object.values(t.findResources("AWS::ECS::TaskDefinition")) as any[];
    assert.ok(JSON.stringify(defs[0].Properties.ContainerDefinitions[0].Image).includes("a".repeat(64)));
    const policies = JSON.stringify(Object.values(t.findResources("AWS::IAM::Policy")));
    assert.ok(policies.includes("ecr:GetAuthorizationToken"));
    assert.ok(policies.includes("ecr:BatchGetImage"));
  });
  it("without proxyImageUri the image is built from the Dockerfile asset", () => {
    const t = synth("egress-filtered");
    const defs = Object.values(t.findResources("AWS::ECS::TaskDefinition")) as any[];
    assert.notEqual(defs[0].Properties.ContainerDefinitions[0].Image, URI);
  });
  it("ProxyImageBuild has an immutable scanned ECR repo and a privileged arm64 CodeBuild project", () => {
    const app = new cdk.App();
    const t = Template.fromStack(new ProxyImageBuildStack(app, "Build"));
    t.hasResourceProperties("AWS::ECR::Repository", {
      ImageTagMutability: "IMMUTABLE",
      ImageScanningConfiguration: { ScanOnPush: true },
    });
    t.hasResourceProperties("AWS::CodeBuild::Project", {
      Environment: { PrivilegedMode: true, Type: "ARM_CONTAINER" },
      Source: { Type: "S3" },
    });
  });
});

describe("extra output task types (deployed verification)", () => {
  it("adds exactly outputs/<type>/* to the S3 endpoint policy, and nothing else", () => {
    const t = synth("none", undefined, undefined, ["streamtest"]);
    const eps = Object.values(t.findResources("AWS::EC2::VPCEndpoint")) as any[];
    const [s, ...rest] = stmts(eps[0].Properties.PolicyDocument);
    assert.equal(rest.length, 0);
    assert.deepEqual([s.Action].flat(), ["s3:PutObject"]);
    assert.deepEqual([s.Resource].flat(), [`${BUCKET_ARN}/outputs/screenshot/*`, `${BUCKET_ARN}/outputs/streamtest/*`]);
  });
  it("rejects wildcards and path characters", () => {
    for (const bad of ["*", "a/b", "screenshot", ""]) {
      assert.throws(() => synth("none", undefined, undefined, [bad]), /extraOutputTaskTypes/);
    }
  });
});
