// Deployed-verification app for A-3 / A-4 (task 13.8). One tiny PER_TENANT Python function in the
// sandbox account, separate from the product stacks and from A2TenantIdProbe.
import * as cdk from "aws-cdk-lib";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { resolve } from "node:path";
import { loadDeployParams } from "../../deploy/params";

const app = new cdk.App();
const params = loadDeployParams(app.node.tryGetContext("paramsFile") ?? resolve(__dirname, "../../deploy/params.json"));
const s = new cdk.Stack(app, "A34EnvProbe", { env: { account: params.accounts.sandbox.accountId, region: params.region } });
const role = new iam.Role(s, "Role", {
  assumedBy: new iam.ServicePrincipal("lambda.amazonaws.com"),
  managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName("service-role/AWSLambdaBasicExecutionRole")],
});
const fn = new lambda.Function(s, "Fn", {
  role,
  runtime: lambda.Runtime.PYTHON_3_13,
  handler: "index.handler",
  timeout: cdk.Duration.seconds(10),
  memorySize: 128,
  logRetention: 7,
  description: "A-3/A-4 test (13.8): environment cap and aging, PER_TENANT",
  code: lambda.Code.fromAsset(resolve(__dirname, "a34")),
});
(fn.node.defaultChild as lambda.CfnFunction).addPropertyOverride("TenancyConfig", { TenantIsolationMode: "PER_TENANT" });
new cdk.CfnOutput(s, "Function", { value: fn.functionName });
