// Infrastructure assertion tests for the control plane and caller role stacks (task 12.4).
// Stacks are synthesized without an env, so any account ID or region that appears in a template
// literal must have come from an input; the "no hard-coded" test checks exactly that.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import * as cdk from "aws-cdk-lib";
import { Match, Template } from "aws-cdk-lib/assertions";
import { parseDeployParams } from "../../deploy/params";
import { CallerRoleStack } from "../lib/caller-role-stack";
import { ControlPlaneStack } from "../lib/control-plane-stack";
import type { RegistryInfo } from "../lib/registry-gate";

const HERMIT = "111111111111";
const SANDBOX = "222222222222";
const CLIENT = "333333333333";
const VPCE = "vpce-0123abcd4567ef89";
const TENANT_FN = `arn:aws:lambda:us-west-2:${SANDBOX}:function:screenshot-tenant`;
const RETENTION_DAYS = 2;

const params = parseDeployParams({
  accounts: {
    hermit: { accountId: HERMIT, profile: "hermit" },
    sandbox: { accountId: SANDBOX, profile: "sandbox" },
    client: { accountId: CLIENT, profile: "default" },
  },
});

function lambdaDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "hermit-lambdas-"));
  for (const d of ["api", "cvm", "dispatcher", "finalizer", "hook", "status-updater", "streamer", "sweeper"]) {
    mkdirSync(join(dir, d));
    writeFileSync(join(dir, d, "bootstrap"), "#!/bin/sh\n");
  }
  return dir;
}

const registry: RegistryInfo = {
  text: "{}",
  tenantFunctionArns: [TENANT_FN],
  baseRoleArns: [],
  maxStreamTimeoutSeconds: 60,
  warnings: [],
};

function controlPlane() {
  const app = new cdk.App();
  const stack = new ControlPlaneStack(app, "CP", {
    params,
    registry,
    tenantVpceId: VPCE,
    lambdaDir: lambdaDir(),
    retentionDays: RETENTION_DAYS,
    maxAsyncEventAgeSeconds: 300,
    sweeperRateMinutes: 1,
  });
  return { stack, template: Template.fromStack(stack) };
}

function bucketStatements(template: Template): any[] {
  const policies = Object.values(template.findResources("AWS::S3::BucketPolicy")) as any[];
  assert.equal(policies.length, 1);
  return policies[0].Properties.PolicyDocument.Statement;
}

const byAction = (statements: any[], sid: string) => {
  const s = statements.find((x) => x.Sid === sid);
  assert.ok(s, `bucket policy statement ${sid} exists`);
  return s;
};

/** Every IAM policy statement in the template, from roles, policies, and resource policies. */
function allStatements(template: Template): any[] {
  const out: any[] = [];
  for (const type of ["AWS::IAM::Policy", "AWS::IAM::Role", "AWS::S3::BucketPolicy"]) {
    for (const r of Object.values(template.findResources(type)) as any[]) {
      const docs = [r.Properties.PolicyDocument, ...(r.Properties.Policies ?? []).map((p: any) => p.PolicyDocument)];
      for (const d of docs) if (d) out.push(...[d.Statement].flat());
    }
  }
  return out;
}

describe("control plane stack", () => {
  const { template } = controlPlane();
  it("API decodes base64 stream responses for octet-stream callers (13.3)", () => {
    template.hasResourceProperties("AWS::ApiGateway::RestApi", {
      BinaryMediaTypes: ["application/octet-stream"],
    });
  });

  it("output bucket blocks public access, encrypts, and enforces TLS (R-OUT-01)", () => {
    template.hasResourceProperties("AWS::S3::Bucket", {
      PublicAccessBlockConfiguration: {
        BlockPublicAcls: true,
        BlockPublicPolicy: true,
        IgnorePublicAcls: true,
        RestrictPublicBuckets: true,
      },
      BucketEncryption: {
        ServerSideEncryptionConfiguration: [
          Match.objectLike({ ServerSideEncryptionByDefault: { SSEAlgorithm: "AES256" } }),
        ],
      },
    });
    const tls = bucketStatements(template).find(
      (s) => s.Effect === "Deny" && s.Condition?.Bool?.["aws:SecureTransport"] === "false",
    );
    assert.ok(tls, "TLS-only deny statement");
  });

  it("lifecycle expiry is enabled and no later than retention (R-OUT-04)", () => {
    const bucket = Object.values(template.findResources("AWS::S3::Bucket"))[0] as any;
    const rules = bucket.Properties.LifecycleConfiguration.Rules as any[];
    assert.ok(rules.length > 0);
    for (const r of rules) {
      assert.equal(r.Status, "Enabled");
      assert.ok(r.ExpirationInDays >= 1 && r.ExpirationInDays <= RETENTION_DAYS);
    }
    // The rule has no prefix filter, so it covers outputs/* and results/*.
    assert.ok(rules.some((r) => !r.Prefix && !r.TagFilters));
  });

  it("denies output writes unless aws:SourceVpce is the tenant endpoint (R-OUT-03, R-TOP-01)", () => {
    const s = byAction(bucketStatements(template), "DenyOutputWritesOutsideTenantVpce");
    assert.equal(s.Effect, "Deny");
    assert.deepEqual([s.Action].flat(), ["s3:PutObject"]);
    assert.deepEqual(s.Condition, { StringNotEquals: { "aws:SourceVpce": VPCE } });
    assert.match(JSON.stringify(s.Resource), /\/outputs\/\*/);
  });

  it("denies _started writes without if-none-match, and locks the results prefix", () => {
    const started = byAction(bucketStatements(template), "DenyStartedWithoutIfNoneMatch");
    assert.deepEqual(started.Condition, { Null: { "s3:if-none-match": "true" } });
    const writes = byAction(bucketStatements(template), "DenyResultsWritesExceptFinalizer");
    assert.equal(writes.Effect, "Deny");
    assert.ok(writes.Condition.ArnNotEquals["aws:PrincipalArn"]);
  });

  it("async invoke configs have zero retries, no destinations (R-TEN-03)", () => {
    const configs = Object.values(template.findResources("AWS::Lambda::EventInvokeConfig")) as any[];
    assert.ok(configs.length >= 2);
    for (const c of configs) {
      assert.equal(c.Properties.MaximumRetryAttempts, 0);
      assert.equal(c.Properties.DestinationConfig, undefined);
    }
  });

  it("no function has a dead-letter queue (R-TEN-03)", () => {
    for (const f of Object.values(template.findResources("AWS::Lambda::Function")) as any[]) {
      assert.equal(f.Properties.DeadLetterConfig, undefined);
    }
    assert.deepEqual(template.findResources("AWS::SQS::Queue"), {});
  });

  it("base role trusts only the CVM role with AssumeRole and TagSession (R-CVM-08)", () => {
    const role = Object.values(template.findResources("AWS::IAM::Role")).find(
      (r: any) => r.Properties.Description?.startsWith("Default base role"),
    ) as any;
    assert.ok(role);
    const statements = [role.Properties.AssumeRolePolicyDocument.Statement].flat() as any[];
    const actions = statements.flatMap((s) => [s.Action].flat()).sort();
    assert.deepEqual(actions, ["sts:AssumeRole", "sts:TagSession"]);
    for (const s of statements) {
      assert.equal(s.Effect, "Allow");
      const arns = [s.Principal.AWS].flat();
      assert.equal(arns.length, 1);
      assert.ok(arns[0]["Fn::GetAtt"], "principal is the CVM role ARN, not an account root");
      assert.match(String(arns[0]["Fn::GetAtt"][0]), /^CvmRole/);
    }
  });

  it("base role denies S3 outside the output prefix", () => {
    const deny = allStatements(template).find((s) => s.Sid === "DenyS3OutsideOutputPrefix");
    assert.ok(deny);
    assert.equal(deny.Effect, "Deny");
    assert.ok(deny.NotResource);
  });

  it("hook role has no permissions other than log writes (R-HOOK-03)", () => {
    const hookPolicy = Object.values(template.findResources("AWS::IAM::Policy")).find((p: any) =>
      JSON.stringify(p.Properties.Roles).includes("HookRole"),
    ) as any;
    const actions = [hookPolicy.Properties.PolicyDocument.Statement].flat().flatMap((s: any) => [s.Action].flat());
    assert.ok(actions.every((a: string) => a.startsWith("logs:")));
  });

  it("dispatcher and streamer may invoke the sandbox tenant function across accounts (R-TOP-01)", () => {
    const policies = Object.values(template.findResources("AWS::IAM::Policy")) as any[];
    for (const name of ["DispatcherRole", "StreamerRole"]) {
      const p = policies.find((x) => JSON.stringify(x.Properties.Roles).includes(name));
      const s = [p.Properties.PolicyDocument.Statement].flat().find((x: any) => x.Sid === "InvokeSandboxTenantFunctions");
      assert.ok(s, `${name} has the tenant invoke statement`);
      assert.deepEqual([s.Resource].flat(), [TENANT_FN, `${TENANT_FN}:*`]);
    }
  });

  const fnEnv = (logicalPrefix: string): Record<string, any> => {
    const fn = Object.entries(template.findResources("AWS::Lambda::Function")).find(([id]) =>
      id.startsWith(logicalPrefix),
    );
    assert.ok(fn, `function ${logicalPrefix} exists`);
    return (fn[1] as any).Properties.Environment.Variables;
  };
  const roleStatements = (roleName: string): any[] =>
    (Object.values(template.findResources("AWS::IAM::Policy")) as any[])
      .filter((p) => JSON.stringify(p.Properties.Roles).includes(roleName))
      .flatMap((p) => [p.Properties.PolicyDocument.Statement].flat());
  const actionsOf = (statements: any[]) => statements.flatMap((s) => [s.Action].flat());

  it("task table matches the attribute names the handlers read and write", () => {
    template.hasResourceProperties("AWS::DynamoDB::Table", {
      KeySchema: [{ AttributeName: "task_id", KeyType: "HASH" }],
      TimeToLiveSpecification: { AttributeName: "expires_at", Enabled: true },
      GlobalSecondaryIndexes: [
        Match.objectLike({
          IndexName: "status-index",
          KeySchema: [
            { AttributeName: "status", KeyType: "HASH" },
            { AttributeName: "deadline", KeyType: "RANGE" },
          ],
          Projection: { ProjectionType: "ALL" },
        }),
      ],
    });
    template.hasResourceProperties("AWS::DynamoDB::Table", {
      AttributeDefinitions: Match.arrayWith([
        { AttributeName: "task_id", AttributeType: "S" },
        { AttributeName: "status", AttributeType: "S" },
        { AttributeName: "deadline", AttributeType: "N" },
      ]),
    });
  });

  it("CVM function gets the base role, async event age, and session margin", () => {
    const env = fnEnv("Cvm");
    assert.equal(env.BASE_ROLE_ARN["Fn::GetAtt"][1], "Arn");
    assert.match(String(env.BASE_ROLE_ARN["Fn::GetAtt"][0]), /^DefaultBaseRole/);
    assert.equal(env.MAX_ASYNC_EVENT_AGE_SECONDS, "300");
    assert.equal(env.SESSION_MARGIN_SECONDS, "60");
    assert.ok(env.HOOK_FUNCTION);
  });

  it("dispatcher and streamer declare the base role maximum session (R-CVM-05)", () => {
    assert.equal(fnEnv("Dispatcher").BASE_ROLE_MAX_SESSION_SECONDS, "3600");
    assert.equal(fnEnv("Streamer").BASE_ROLE_MAX_SESSION_SECONDS, "3600");
    const base = Object.values(template.findResources("AWS::IAM::Role")).find(
      (r: any) => r.Properties.Description?.startsWith("Default base role"),
    ) as any;
    assert.equal(base.Properties.MaxSessionDuration, 3600);
  });

  it("API role lists only results/*, reads the registry, and invokes dispatcher and streamer", () => {
    const st = roleStatements("ApiRole");
    const list = st.find((s) => s.Sid === "ListResultsPrefix");
    assert.ok(list);
    assert.deepEqual([list.Action].flat(), ["s3:ListBucket"]);
    assert.deepEqual(list.Condition, { StringLike: { "s3:prefix": ["results/*"] } });
    assert.ok(actionsOf(st).includes("ssm:GetParameter"));
    const invoke = st.filter((s) => [s.Action].flat().includes("lambda:InvokeFunction"));
    assert.ok(JSON.stringify(invoke).includes("Dispatcher") && JSON.stringify(invoke).includes("Streamer"));
    assert.ok(actionsOf(st).includes("lambda:InvokeWithResponseStream"));
  });

  it("sweeper role may list outputs/* only and query the status index", () => {
    const st = roleStatements("SweeperRole");
    const list = st.find((s) => s.Sid === "ListOutputsPrefix");
    assert.ok(list);
    assert.deepEqual(list.Condition, { StringLike: { "s3:prefix": ["outputs/*"] } });
    const ddbStatement = st.find((s) => [s.Action].flat().includes("dynamodb:Query"));
    assert.ok(JSON.stringify(ddbStatement.Resource).includes("/index/status-index"));
  });

  it("dispatcher, streamer, finalizer and status updater have the permissions their handlers use", () => {
    for (const name of ["DispatcherRole", "StreamerRole", "FinalizerRole", "StatusUpdaterRole"]) {
      const st = roleStatements(name);
      const actions = actionsOf(st);
      for (const a of ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "ssm:GetParameter"]) {
        assert.ok(actions.includes(a), `${name} has ${a}`);
      }
      const ddbStatement = st.find((s) => [s.Action].flat().includes("dynamodb:UpdateItem"));
      assert.ok(JSON.stringify(ddbStatement.Resource).includes("/index/status-index"));
    }
    const finalizer = actionsOf(roleStatements("FinalizerRole"));
    for (const a of ["s3:GetObject", "s3:ListBucket", "s3:PutObject"]) assert.ok(finalizer.includes(a));
    assert.ok(actionsOf(roleStatements("StatusUpdaterRole")).includes("s3:GetObject"));
    assert.ok(actionsOf(roleStatements("StatusUpdaterRole")).includes("lambda:InvokeFunction"));
    assert.ok(actionsOf(roleStatements("StreamerRole")).includes("lambda:InvokeWithResponseStream"));
    assert.ok(actionsOf(roleStatements("DispatcherRole")).includes("lambda:InvokeFunction"));
  });

  it("only the CVM role calls STS, and it has no table access", () => {
    for (const name of ["Api", "Dispatcher", "Streamer", "StatusUpdater", "Sweeper", "Finalizer", "Hook"]) {
      assert.ok(!actionsOf(roleStatements(`${name}Role`)).some((a) => a.startsWith("sts:")), name);
    }
    const cvm = roleStatements("CvmRole");
    assert.ok(actionsOf(cvm).includes("sts:AssumeRole") && actionsOf(cvm).includes("sts:TagSession"));
    assert.ok(!actionsOf(cvm).some((a) => a.startsWith("dynamodb:")));
  });

  it("hard-codes no account ID or region beyond the supplied inputs (R-TOP-01)", () => {
    const text = JSON.stringify(template.toJSON());
    const accounts = new Set(text.match(/(?<!\d)\d{12}(?!\d)/g) ?? []);
    assert.deepEqual([...accounts], [SANDBOX], "only the registry tenant function ARN carries an account");
    // The only region literal is the one inside the registry-supplied tenant function ARN.
    const regions = (text.match(/\b(?:us|eu|ap|sa|ca|me|af)-[a-z]+-\d\b/g) ?? []).filter((r) => r !== "");
    assert.deepEqual([...new Set(regions)], ["us-west-2"]);
    assert.equal(text.split("us-west-2").length - 1, text.split(`:us-west-2:${SANDBOX}:`).length - 1);
  });
});

describe("caller role stack", () => {
  const app = new cdk.App();
  const stack = new CallerRoleStack(app, "Callers", {
    clientAccountId: CLIENT,
    apiId: "abc123",
    roles: [
      { name: "Allowed", submitTaskTypes: ["screenshot"] },
      { name: "Denied", submitTaskTypes: [] },
    ],
  });
  const template = Template.fromStack(stack);

  it("trusts the client account principal only (R-TOP-01)", () => {
    const roles = Object.values(template.findResources("AWS::IAM::Role")) as any[];
    assert.equal(roles.length, 2);
    for (const r of roles) {
      const [s, ...rest] = [r.Properties.AssumeRolePolicyDocument.Statement].flat();
      assert.equal(rest.length, 0);
      assert.equal(s.Action, "sts:AssumeRole");
      assert.deepEqual(s.Principal, { AWS: { "Fn::Join": ["", ["arn:", { Ref: "AWS::Partition" }, `:iam::${CLIENT}:root`]] } });
    }
  });

  it("grants submit only for allowed task types, and none for the denied role", () => {
    const policies = Object.values(template.findResources("AWS::IAM::Policy")) as any[];
    const submit = policies.flatMap((p) => [p.Properties.PolicyDocument.Statement].flat()).filter(
      (s: any) => s.Sid === "SubmitAllowedTaskTypes",
    );
    assert.equal(submit.length, 1);
    assert.match(JSON.stringify(submit[0].Resource), /POST\/tasks\/screenshot/);
    assert.ok(!JSON.stringify(policies).includes("POST/tasks/*"));
  });

  it("hard-codes no account ID or region", () => {
    const text = JSON.stringify(template.toJSON());
    assert.deepEqual([...new Set(text.match(/(?<!\d)\d{12}(?!\d)/g) ?? [])], [CLIENT]);
    assert.equal(/\b(?:us|eu|ap|sa|ca|me|af)-[a-z]+-\d\b/.test(text), false);
  });
});
