import * as cdk from "aws-cdk-lib";
import { ProxyImageBuildStack } from "../lib/proxy-image-build";
// Deploy with: cdk deploy ProxyImageBuild --app "npx tsx infra/bin/proxy-image.ts" --profile sandbox
const app = new cdk.App();
new ProxyImageBuildStack(app, "ProxyImageBuild", {
  env: { account: process.env.CDK_DEFAULT_ACCOUNT, region: process.env.CDK_DEFAULT_REGION },
});
