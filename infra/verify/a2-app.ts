// Deployed-verification app for A-2 (task 13.4). One small stack in the sandbox account, separate
// from the product stacks: PER_TENANT functions (Node 22 real harness, Python 3.13 probe).
// Build the Node bundle first: infra/verify/a2/build.sh
import * as cdk from "aws-cdk-lib";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import { resolve } from "node:path";
import { loadDeployParams } from "../../deploy/params";

const app = new cdk.App();
const params = loadDeployParams(app.node.tryGetContext("paramsFile") ?? resolve(__dirname, "../../deploy/params.json"));
const s = new cdk.Stack(app, "A2TenantIdProbe", { env: { account: params.accounts.sandbox.accountId, region: params.region } });

const role = new iam.Role(s, "Role", { assumedBy: new iam.ServicePrincipal("lambda.amazonaws.com") });
// No policies at all: the functions do nothing but compare strings.

const tenantFn = (id: string, props: Partial<lambda.FunctionProps> & { runtime: lambda.Runtime; handler: string; code: lambda.Code }) => {
  const fn = new lambda.Function(s, id, { role, timeout: cdk.Duration.seconds(10), ...props });
  (fn.node.defaultChild as lambda.CfnFunction).addPropertyOverride("TenancyConfig", { TenantIsolationMode: "PER_TENANT" });
  return fn;
};

const node = tenantFn("Node", {
  runtime: lambda.Runtime.NODEJS_22_X,
  handler: "index.handler",
  description: "A-2 test (13.4): real tenant harness on Node 22, PER_TENANT",
  code: lambda.Code.fromAsset(resolve(__dirname, "a2/dist")),
});
const py = tenantFn("Python", {
  runtime: lambda.Runtime.PYTHON_3_13,
  handler: "index.handler",
  description: "A-2 test (13.4): context probe on Python 3.13, PER_TENANT",
  code: lambda.Code.fromAsset(resolve(__dirname, "a2/py")),
});
new cdk.CfnOutput(s, "NodeFunction", { value: node.functionName });
new cdk.CfnOutput(s, "PythonFunction", { value: py.functionName });
