// Deployed-verification app for A-1 (task 13.3). One small stack in the sandbox account, separate
// from the product stacks: a PER_TENANT Node 22 function that writes its response stream slowly,
// attached to the ScreenshotTenant VPC (same subnets and security group) so it can reach S3
// through the tenant's gateway endpoint for the claim and the completion marker.
// Like the screenshot tenant, its execution role is ENI-only: no logs, no data access.
// Context: tenantVpcId, tenantAzs, tenantSubnetIds (comma), tenantSecurityGroupId,
// streamerRoleArn (StreamerRoleArn output of HermitControlPlane), paramsFile (optional).
import * as cdk from "aws-cdk-lib";
import * as ec2 from "aws-cdk-lib/aws-ec2";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { resolve } from "node:path";
import { loadDeployParams } from "../../deploy/params";

/** Fixed so the registry can name the function before the stack exists. */
export const STREAM_TENANT_FUNCTION_NAME = "StreamTenantA1";

const app = new cdk.App();
const ctx = (k: string): string => {
  const v = app.node.tryGetContext(k) as string | undefined;
  if (!v) throw new Error(`missing context -c ${k}=...`);
  return v;
};
const params = loadDeployParams(app.node.tryGetContext("paramsFile") ?? resolve(__dirname, "../../deploy/params.json"));
const streamerRoleArn = ctx("streamerRoleArn");
if (!streamerRoleArn.startsWith(`arn:aws:iam::${params.accounts.hermit.accountId}:role/`)) {
  throw new Error("streamerRoleArn must be a role in the hermit account");
}

const s = new cdk.Stack(app, "StreamTenantA1Stack", {
  env: { account: params.accounts.sandbox.accountId, region: params.region },
});
const vpc = ec2.Vpc.fromVpcAttributes(s, "Vpc", {
  vpcId: ctx("tenantVpcId"),
  availabilityZones: ctx("tenantAzs").split(","),
  isolatedSubnetIds: ctx("tenantSubnetIds").split(","),
});
const sg = ec2.SecurityGroup.fromSecurityGroupId(s, "TenantSg", ctx("tenantSecurityGroupId"), { mutable: false });
const role = new iam.Role(s, "ExecutionRole", {
  assumedBy: new iam.ServicePrincipal("lambda.amazonaws.com"),
  description: "A-1 test tenant: ENI only, no logs, no data access (same as the screenshot tenant)",
  inlinePolicies: {
    VpcEni: new iam.PolicyDocument({
      statements: [
        new iam.PolicyStatement({
          actions: [
            "ec2:CreateNetworkInterface",
            "ec2:DescribeNetworkInterfaces",
            "ec2:DeleteNetworkInterface",
            "ec2:AssignPrivateIpAddresses",
            "ec2:UnassignPrivateIpAddresses",
            "ec2:DescribeSubnets",
          ],
          resources: ["*"],
        }),
      ],
    }),
  },
});
const fn = new lambda.Function(s, "Tenant", {
  functionName: STREAM_TENANT_FUNCTION_NAME,
  runtime: lambda.Runtime.NODEJS_22_X,
  handler: "index.handler",
  code: lambda.Code.fromAsset(resolve(__dirname, "a13-3/tenant")),
  timeout: cdk.Duration.seconds(120),
  memorySize: 256,
  role,
  vpc,
  vpcSubnets: { subnetType: ec2.SubnetType.PRIVATE_ISOLATED },
  securityGroups: [sg],
  allowPublicSubnet: false,
  description: "A-1 test (13.3): slow-emitting stream tenant, PER_TENANT",
});
(fn.node.defaultChild as lambda.CfnFunction).addPropertyOverride("TenancyConfig", { TenantIsolationMode: "PER_TENANT" });
// Zero async retries, as for every tenant (R-TEN-03).
new lambda.EventInvokeConfig(s, "AsyncConfig", { function: fn, retryAttempts: 0, maxEventAge: cdk.Duration.minutes(2) });
// Cross-account invoke by the hermit streamer role only. InvokeWithResponseStream is its own action.
for (const action of ["lambda:InvokeFunction", "lambda:InvokeWithResponseStream"]) {
  fn.addPermission(`StreamerInvoke${action.split(":")[1]}`, { principal: new iam.ArnPrincipal(streamerRoleArn), action });
}
new cdk.CfnOutput(s, "FunctionArn", { value: fn.functionArn });
new cdk.CfnOutput(s, "FunctionName", { value: fn.functionName });
