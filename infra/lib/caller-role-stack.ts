// Caller roles in the hermit account (task 12.6; R-API-11, R-API-12, R-API-13, R-TOP-01).
//
// A client-account principal assumes one of these roles and signs requests with SigV4. Access is
// granted by IAM alone (R-API-12):
//   submit: execute-api:Invoke on POST /tasks/<task_type>, one resource per allowed task type
//   read:   execute-api:Invoke on GET  /tasks/*
// A role without the submit grant for a type is rejected by API Gateway before any Lambda runs.
// The task owner (R-API-13) is the role ARN without the session name, i.e. the `RoleArn` output.
// Account IDs, region, API ID, and task types all come from the caller; nothing is hard-coded.
import * as cdk from "aws-cdk-lib";
import * as iam from "aws-cdk-lib/aws-iam";
import { Construct } from "constructs";

export interface CallerRoleSpec {
  /** Construct id and role-name suffix, e.g. "Screenshot". */
  name: string;
  /** Task types this role may submit. May be empty (read-only role). */
  submitTaskTypes: string[];
  /** Whether the role may read tasks. Ownership is still enforced by the API (R-API-06). */
  canRead?: boolean;
}

export interface CallerRoleStackProps extends cdk.StackProps {
  /** Account whose principals may assume the caller roles (the client account). */
  clientAccountId: string;
  /** ID of the control plane REST API (`ApiUrl` output of HermitControlPlane). */
  apiId: string;
  /** API stage name. CDK RestApi default is "prod". */
  stageName?: string;
  roles: CallerRoleSpec[];
}

const TASK_TYPE_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export class CallerRoleStack extends cdk.Stack {
  public readonly roles: Record<string, iam.Role> = {};

  constructor(scope: Construct, id: string, props: CallerRoleStackProps) {
    super(scope, id, props);
    if (!/^\d{12}$/.test(props.clientAccountId)) throw new Error("clientAccountId must be 12 digits");
    if (!props.apiId) throw new Error("apiId is required");
    const stage = props.stageName ?? "prod";
    const apiArn = (method: string, path: string) =>
      this.formatArn({
        service: "execute-api",
        resource: props.apiId,
        resourceName: `${stage}/${method}/${path}`,
        arnFormat: cdk.ArnFormat.SLASH_RESOURCE_NAME,
      });

    for (const spec of props.roles) {
      for (const t of spec.submitTaskTypes) {
        // Reject wildcards and path characters so a typo cannot widen a grant (least privilege).
        if (!TASK_TYPE_RE.test(t)) throw new Error(`invalid task type '${t}' in role ${spec.name}`);
      }
      const role = new iam.Role(this, `Caller${spec.name}`, {
        assumedBy: new iam.AccountPrincipal(props.clientAccountId),
        description: `Hermit task API caller (${spec.name}); session name is not part of the owner`,
        maxSessionDuration: cdk.Duration.hours(1),
      });
      if (spec.submitTaskTypes.length > 0) {
        role.addToPolicy(
          new iam.PolicyStatement({
            sid: "SubmitAllowedTaskTypes",
            actions: ["execute-api:Invoke"],
            resources: spec.submitTaskTypes.map((t) => apiArn("POST", `tasks/${t}`)),
          }),
        );
      }
      if (spec.canRead ?? true) {
        role.addToPolicy(
          new iam.PolicyStatement({
            sid: "ReadTasks",
            actions: ["execute-api:Invoke"],
            resources: [apiArn("GET", "tasks/*")],
          }),
        );
      }
      this.roles[spec.name] = role;
      // Owner value used by the API (R-API-13): role ARN, no session name.
      new cdk.CfnOutput(this, `${spec.name}RoleArn`, { value: role.roleArn });
    }
  }
}
