// Control plane stack (hermit account). No account ID or region is hard-coded: both come from
// the deploy parameter file (deploy/params.ts) and the stack props.
import * as cdk from "aws-cdk-lib";
import { Duration } from "aws-cdk-lib";
import * as apigw from "aws-cdk-lib/aws-apigateway";
import * as ddb from "aws-cdk-lib/aws-dynamodb";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import * as iam from "aws-cdk-lib/aws-iam";
import * as lambda from "aws-cdk-lib/aws-lambda";
import * as logs from "aws-cdk-lib/aws-logs";
import * as s3 from "aws-cdk-lib/aws-s3";
import * as s3n from "aws-cdk-lib/aws-s3-notifications";
import * as ssm from "aws-cdk-lib/aws-ssm";
import { Construct } from "constructs";
import type { DeployParams } from "../../deploy/params";
import { ControlPlaneAlarms } from "./control-plane-alarms";
import type { RegistryInfo } from "./registry-gate";

export const STREAMER_TIMEOUT_MARGIN_SECONDS = 30;
export const MAX_LAMBDA_TIMEOUT_SECONDS = 900; // R-STR-08
/** Slack added to the session duration beyond timeout + async event age (R-CVM-05). */
export const SESSION_MARGIN_SECONDS = 60;
/** Maximum session duration of the default base role; also the bound the CVM sizes against. */
export const BASE_ROLE_MAX_SESSION_SECONDS = 3600;

export interface ControlPlaneStackProps extends cdk.StackProps {
  params: DeployParams;
  registry: RegistryInfo;
  /** Sandbox tenant VPC S3 gateway endpoint ID (`vpce-...`), exported by the tenant stack. */
  tenantVpceId: string;
  /** Directory holding one sub-directory per Lambda with a `bootstrap` binary. */
  lambdaDir: string;
  /** Retention for task records and S3 objects, in whole days (R-RET-01). Default 1 (24 h). */
  retentionDays: number;
  /** Async event age for control-plane async invocations and base-role session sizing. */
  maxAsyncEventAgeSeconds: number;
  sweeperRateMinutes: number;
  /** Lambda reserved for per-function memory; Rust functions are small. */
  memorySize?: number;
}

export class ControlPlaneStack extends cdk.Stack {
  public readonly outputBucket: s3.Bucket;
  public readonly taskTable: ddb.Table;
  public readonly api: apigw.RestApi;
  public readonly cvmRole: iam.Role;
  public readonly baseRole: iam.Role;

  constructor(scope: Construct, id: string, props: ControlPlaneStackProps) {
    super(scope, id, props);
    const { registry, tenantVpceId, retentionDays } = props;
    if (!Number.isInteger(retentionDays) || retentionDays < 1) {
      throw new Error("retentionDays must be a whole number >= 1");
    }
    const retentionSeconds = retentionDays * 86400;
    const memorySize = props.memorySize ?? 256;

    for (const w of registry.warnings) cdk.Annotations.of(this).addWarningV2("hermit:registry", w);

    // ---- Task store (R-RET-01) -------------------------------------------------------
    this.taskTable = new ddb.Table(this, "TaskStore", {
      partitionKey: { name: "task_id", type: ddb.AttributeType.STRING },
      billingMode: ddb.BillingMode.PAY_PER_REQUEST,
      timeToLiveAttribute: "expires_at",
      removalPolicy: cdk.RemovalPolicy.RETAIN,
    });
    this.taskTable.addGlobalSecondaryIndex({
      indexName: "status-index",
      partitionKey: { name: "status", type: ddb.AttributeType.STRING },
      sortKey: { name: "deadline", type: ddb.AttributeType.NUMBER },
      projectionType: ddb.ProjectionType.ALL,
    });

    // ---- Registry configuration for the runtime ------------------------------------
    const registryParam = new ssm.StringParameter(this, "Registry", {
      stringValue: registry.text,
      tier: ssm.ParameterTier.ADVANCED,
      description: "Validated task type registry (R-REG-06)",
    });

    // ---- Roles (one per component; R-SEC-03) ---------------------------------------
    const mkRole = (name: string) =>
      new iam.Role(this, `${name}Role`, { assumedBy: new iam.ServicePrincipal("lambda.amazonaws.com") });
    const roles = {
      api: mkRole("Api"),
      dispatcher: mkRole("Dispatcher"),
      streamer: mkRole("Streamer"),
      cvm: mkRole("Cvm"),
      hook: mkRole("Hook"), // R-HOOK-03: no STS (or any other) permissions
      statusUpdater: mkRole("StatusUpdater"),
      sweeper: mkRole("Sweeper"),
      finalizer: mkRole("Finalizer"),
    };
    this.cvmRole = roles.cvm;

    // ---- Output bucket (R-OUT-01, R-OUT-03, R-OUT-04, R-OUT-09, R-OUT-11) ----------
    this.outputBucket = new s3.Bucket(this, "OutputBucket", {
      blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL,
      enforceSSL: true,
      encryption: s3.BucketEncryption.S3_MANAGED,
      objectOwnership: s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
      versioned: false,
      removalPolicy: cdk.RemovalPolicy.RETAIN,
      lifecycleRules: [
        {
          id: "expire-all",
          enabled: true,
          expiration: Duration.days(retentionDays), // <= retention (R-OUT-04)
          abortIncompleteMultipartUploadAfter: Duration.days(1),
        },
      ],
    });
    const bucket = this.outputBucket;
    const outputsArn = bucket.arnForObjects("outputs/*");
    const resultsArn = bucket.arnForObjects("results/*");

    // Tenant writes under outputs/* only through the sandbox tenant VPC S3 endpoint.
    bucket.addToResourcePolicy(
      new iam.PolicyStatement({
        sid: "DenyOutputWritesOutsideTenantVpce",
        effect: iam.Effect.DENY,
        principals: [new iam.AnyPrincipal()],
        actions: ["s3:PutObject"],
        resources: [outputsArn],
        conditions: { StringNotEquals: { "aws:SourceVpce": tenantVpceId } },
      }),
    );
    // The claim marker may only be created, never overwritten (R-OUT-09, A-10).
    bucket.addToResourcePolicy(
      new iam.PolicyStatement({
        sid: "DenyStartedWithoutIfNoneMatch",
        effect: iam.Effect.DENY,
        principals: [new iam.AnyPrincipal()],
        actions: ["s3:PutObject"],
        resources: [bucket.arnForObjects("outputs/*/*/_started")],
        conditions: { Null: { "s3:if-none-match": "true" } },
      }),
    );
    // Locked results prefix (R-OUT-11): writable only by the finalizer; readable only by the
    // finalizer and the API (which signs presigned GETs).
    bucket.addToResourcePolicy(
      new iam.PolicyStatement({
        sid: "DenyResultsWritesExceptFinalizer",
        effect: iam.Effect.DENY,
        principals: [new iam.AnyPrincipal()],
        actions: [
          "s3:PutObject",
          "s3:PutObjectTagging",
          "s3:PutObjectAcl",
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
          "s3:AbortMultipartUpload",
          "s3:RestoreObject",
        ],
        resources: [resultsArn],
        conditions: { ArnNotEquals: { "aws:PrincipalArn": roles.finalizer.roleArn } },
      }),
    );
    bucket.addToResourcePolicy(
      new iam.PolicyStatement({
        sid: "DenyResultsAccessExceptFinalizerAndApi",
        effect: iam.Effect.DENY,
        principals: [new iam.AnyPrincipal()],
        actions: ["s3:*"],
        resources: [resultsArn],
        conditions: {
          ArnNotEquals: { "aws:PrincipalArn": [roles.finalizer.roleArn, roles.api.roleArn] },
        },
      }),
    );

    // ---- Lambda helpers ------------------------------------------------------------
    const mkFn = (name: string, dir: string, role: iam.Role, timeout: Duration, env: Record<string, string> = {}) => {
      const logGroup = new logs.LogGroup(this, `${name}Logs`, {
        retention: logs.RetentionDays.ONE_WEEK,
        removalPolicy: cdk.RemovalPolicy.DESTROY,
      });
      logGroup.grantWrite(role);
      return new lambda.Function(this, name, {
        runtime: lambda.Runtime.PROVIDED_AL2023,
        architecture: lambda.Architecture.ARM_64,
        handler: "bootstrap",
        code: lambda.Code.fromAsset(`${props.lambdaDir}/${dir}`),
        role,
        timeout,
        memorySize,
        logGroup,
        environment: {
          TASK_TABLE: this.taskTable.tableName,
          OUTPUT_BUCKET: bucket.bucketName,
          REGISTRY_PARAMETER: registryParam.parameterName,
          RETENTION_SECONDS: String(retentionSeconds),
          ...env,
        },
      });
    };

    // Streamer timeout: longest stream task timeout + margin, at most 15 minutes (R-STR-08).
    const streamerTimeout = Math.max(registry.maxStreamTimeoutSeconds, 1) + STREAMER_TIMEOUT_MARGIN_SECONDS;
    if (streamerTimeout > MAX_LAMBDA_TIMEOUT_SECONDS) {
      throw new Error(
        `streamer timeout ${streamerTimeout}s exceeds the ${MAX_LAMBDA_TIMEOUT_SECONDS}s limit (R-STR-08); ` +
          "lower the stream task type timeout_seconds",
      );
    }

    const hook = mkFn("Hook", "hook", roles.hook, Duration.seconds(5));
    const finalizer = mkFn("Finalizer", "finalizer", roles.finalizer, Duration.minutes(5));
    // BASE_ROLE_ARN is added below, once the default base role exists.
    const cvm = mkFn("Cvm", "cvm", roles.cvm, Duration.seconds(30), {
      HOOK_FUNCTION: hook.functionName,
      MAX_ASYNC_EVENT_AGE_SECONDS: String(props.maxAsyncEventAgeSeconds),
      SESSION_MARGIN_SECONDS: String(SESSION_MARGIN_SECONDS),
    });
    const dispatcher = mkFn("Dispatcher", "dispatcher", roles.dispatcher, Duration.seconds(30), {
      CVM_FUNCTION: cvm.functionName,
      BASE_ROLE_MAX_SESSION_SECONDS: String(BASE_ROLE_MAX_SESSION_SECONDS),
    });
    const streamer = mkFn("Streamer", "streamer", roles.streamer, Duration.seconds(streamerTimeout), {
      CVM_FUNCTION: cvm.functionName,
      FINALIZER_FUNCTION: finalizer.functionName,
      BASE_ROLE_MAX_SESSION_SECONDS: String(BASE_ROLE_MAX_SESSION_SECONDS),
    });
    const statusUpdater = mkFn("StatusUpdater", "status-updater", roles.statusUpdater, Duration.seconds(30), {
      FINALIZER_FUNCTION: finalizer.functionName,
    });
    const sweeper = mkFn("Sweeper", "sweeper", roles.sweeper, Duration.minutes(2), {
      FINALIZER_FUNCTION: finalizer.functionName,
    });
    const apiFn = mkFn("ApiHandler", "api", roles.api, Duration.seconds(29), {
      DISPATCHER_FUNCTION: dispatcher.functionName,
      STREAMER_FUNCTION: streamer.functionName,
    });

    // Alarms (12.3): sweeper-finalized tasks and throttled submissions.
    new ControlPlaneAlarms(this, "Alarms", {
      sweeper,
      submissionFunctions: { Api: apiFn, Dispatcher: dispatcher, Streamer: streamer },
      alertEmail: this.node.tryGetContext("alertEmail") as string | undefined,
    });

    // Async invoke config: zero retries, no destinations, no DLQ (R-TEN-03), for every
    // function the control plane invokes asynchronously. Tenant functions are configured by
    // the tenant stack / dispatcher deploy step in the sandbox account.
    for (const [name, fn] of [["StatusUpdater", statusUpdater], ["Finalizer", finalizer]] as const) {
      new lambda.EventInvokeConfig(this, `${name}AsyncConfig`, {
        function: fn,
        retryAttempts: 0,
        maxEventAge: Duration.seconds(props.maxAsyncEventAgeSeconds),
      });
    }

    // ---- Least-privilege grants ----------------------------------------------------
    const ddbRw = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:Query"];
    const tableArns = [this.taskTable.tableArn, `${this.taskTable.tableArn}/index/status-index`];
    const grantTable = (role: iam.Role, actions: string[] = ddbRw) =>
      role.addToPolicy(new iam.PolicyStatement({ actions, resources: tableArns }));
    const grantRegistry = (role: iam.Role) => registryParam.grantRead(role);
    const grantInvoke = (role: iam.Role, fn: lambda.IFunction) => fn.grantInvoke(role);

    for (const r of [roles.api, roles.dispatcher, roles.streamer, roles.statusUpdater, roles.finalizer]) grantTable(r);
    grantTable(roles.sweeper, ["dynamodb:GetItem", "dynamodb:UpdateItem", "dynamodb:Query"]);
    // The CVM handler returns the session audit to its caller, which records it; the CVM itself
    // has no table access.
    for (const r of Object.values(roles)) if (r !== roles.hook) grantRegistry(r);

    grantInvoke(roles.api, dispatcher);
    // InvokeWithResponseStream is authorized by lambda:InvokeFunction; the explicit action is
    // listed as well so the intent is visible and survives a change in either name.
    grantInvoke(roles.api, streamer);
    roles.api.addToPolicy(
      new iam.PolicyStatement({ actions: ["lambda:InvokeWithResponseStream"], resources: [streamer.functionArn] }),
    );
    grantInvoke(roles.dispatcher, cvm);
    grantInvoke(roles.streamer, cvm);
    grantInvoke(roles.streamer, finalizer);
    grantInvoke(roles.statusUpdater, finalizer);
    grantInvoke(roles.sweeper, finalizer);
    grantInvoke(roles.cvm, hook);

    // Cross-account tenant invoke (R-TOP-01): function ARNs come from the registry file.
    if (registry.tenantFunctionArns.length > 0) {
      const tenantResources = registry.tenantFunctionArns.flatMap((a) => [a, `${a}:*`]);
      for (const r of [roles.dispatcher, roles.streamer]) {
        r.addToPolicy(
          new iam.PolicyStatement({
            sid: "InvokeSandboxTenantFunctions",
            actions: ["lambda:InvokeFunction", "lambda:InvokeWithResponseStream"],
            resources: tenantResources,
          }),
        );
      }
    }

    // Status updater reads only completion markers; finalizer copies outputs -> results.
    roles.statusUpdater.addToPolicy(
      new iam.PolicyStatement({
        actions: ["s3:GetObject"],
        resources: [bucket.arnForObjects("outputs/*/*/_status.json")],
      }),
    );
    roles.finalizer.addToPolicy(
      new iam.PolicyStatement({ actions: ["s3:GetObject"], resources: [outputsArn] }),
    );
    roles.finalizer.addToPolicy(
      new iam.PolicyStatement({
        actions: ["s3:ListBucket"],
        resources: [bucket.bucketArn],
        conditions: { StringLike: { "s3:prefix": ["outputs/*"] } },
      }),
    );
    roles.finalizer.addToPolicy(
      new iam.PolicyStatement({ actions: ["s3:PutObject"], resources: [resultsArn] }),
    );
    roles.api.addToPolicy(new iam.PolicyStatement({ actions: ["s3:GetObject"], resources: [resultsArn] }));
    // The API lists a finalized task's objects under results/<type>/<task_id>/.
    roles.api.addToPolicy(
      new iam.PolicyStatement({
        sid: "ListResultsPrefix",
        actions: ["s3:ListBucket"],
        resources: [bucket.bucketArn],
        conditions: { StringLike: { "s3:prefix": ["results/*"] } },
      }),
    );
    // The sweeper measures the output prefix of running tasks (R-OUT-02, R-OUT-10).
    roles.sweeper.addToPolicy(
      new iam.PolicyStatement({
        sid: "ListOutputsPrefix",
        actions: ["s3:ListBucket"],
        resources: [bucket.bucketArn],
        conditions: { StringLike: { "s3:prefix": ["outputs/*"] } },
      }),
    );
    // Inputs staged by the API for large payloads (retention applies via the lifecycle rule).
    roles.api.addToPolicy(new iam.PolicyStatement({ actions: ["s3:PutObject"], resources: [bucket.arnForObjects("input/*")] }));
    roles.dispatcher.addToPolicy(new iam.PolicyStatement({ actions: ["s3:GetObject"], resources: [bucket.arnForObjects("input/*")] }));

    // ---- S3 event: `_status.json` only (R-OUT-*) -----------------------------------
    bucket.addEventNotification(
      s3.EventType.OBJECT_CREATED,
      new s3n.LambdaDestination(statusUpdater),
      { prefix: "outputs/", suffix: "/_status.json" },
    );

    // ---- Sweeper schedule (R-DSP-06) -----------------------------------------------
    new events.Rule(this, "SweeperSchedule", {
      schedule: events.Schedule.rate(Duration.minutes(props.sweeperRateMinutes)),
      targets: [new targets.LambdaFunction(sweeper, { retryAttempts: 0 })],
    });

    // ---- CVM base role (R-CVM-01, R-CVM-08, R-CVM-09) ------------------------------
    this.baseRole = new iam.Role(this, "DefaultBaseRole", {
      assumedBy: new iam.ArnPrincipal(roles.cvm.roleArn), // CVM only; never the account root
      maxSessionDuration: Duration.seconds(BASE_ROLE_MAX_SESSION_SECONDS),
      description: "Default base role: only the CVM may assume it",
    });
    cvm.addEnvironment("BASE_ROLE_ARN", this.baseRole.roleArn);
    this.baseRole.assumeRolePolicy?.addStatements(
      new iam.PolicyStatement({
        actions: ["sts:TagSession"],
        principals: [new iam.ArnPrincipal(roles.cvm.roleArn)],
      }),
    );
    this.baseRole.addToPolicy(
      new iam.PolicyStatement({ actions: ["s3:PutObject"], resources: [outputsArn] }),
    );
    // Explicit deny for all S3 actions outside the output prefix. Task-scoped narrowing to
    // outputs/<type>/<task_id>/* is added by the CVM session policy (R-CVM-04).
    this.baseRole.addToPolicy(
      new iam.PolicyStatement({
        sid: "DenyS3OutsideOutputPrefix",
        effect: iam.Effect.DENY,
        actions: ["s3:*"],
        notResources: [outputsArn],
      }),
    );
    // The CVM is the only principal that can assume base roles (R-CVM-01). Roles named in the
    // registry are deployer-owned; their trust is checked by the registry validator.
    roles.cvm.addToPolicy(
      new iam.PolicyStatement({
        actions: ["sts:AssumeRole", "sts:TagSession"],
        resources: [this.baseRole.roleArn, ...registry.baseRoleArns],
      }),
    );

    // ---- Task API with IAM auth (R-TOP-02) -----------------------------------------
    this.api = new apigw.RestApi(this, "TaskApi", {
      restApiName: "hermit-task-api",
      endpointTypes: [apigw.EndpointType.REGIONAL],
      // Stream delivery returns the buffered stream base64-encoded as `application/octet-stream`.
      // API Gateway only decodes it for a caller whose first Accept value is listed here. JSON
      // requests and responses are unaffected. Without this a caller received base64 text (13.3).
      binaryMediaTypes: ["application/octet-stream"],
      deployOptions: { throttlingRateLimit: 50, throttlingBurstLimit: 100, tracingEnabled: false },
      defaultMethodOptions: { authorizationType: apigw.AuthorizationType.IAM },
    });
    const integration = new apigw.LambdaIntegration(apiFn, { proxy: true });
    this.api.root.addMethod("ANY", integration);
    this.api.root.addResource("{proxy+}").addMethod("ANY", integration);

    // ---- Outputs consumed by the sandbox tenant stack (12.2) -----------------------
    new cdk.CfnOutput(this, "OutputBucketName", { value: bucket.bucketName });
    new cdk.CfnOutput(this, "OutputBucketArn", { value: bucket.bucketArn });
    new cdk.CfnOutput(this, "CvmRoleArn", { value: roles.cvm.roleArn });
    new cdk.CfnOutput(this, "DispatcherRoleArn", { value: roles.dispatcher.roleArn });
    new cdk.CfnOutput(this, "StreamerRoleArn", { value: roles.streamer.roleArn });
    new cdk.CfnOutput(this, "DefaultBaseRoleArn", { value: this.baseRole.roleArn });
    new cdk.CfnOutput(this, "ApiUrl", { value: this.api.url });
  }
}
