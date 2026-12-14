// Alarms and the canary alert for one tenant (task 12.3; R-CAN-02, R-CAN-03, R-OBS-02, R-LIM-01).
// Kept in its own construct so stack.ts only has to instantiate it.
import * as cdk from "aws-cdk-lib";
import * as cw from "aws-cdk-lib/aws-cloudwatch";
import * as cwActions from "aws-cdk-lib/aws-cloudwatch-actions";
import * as events from "aws-cdk-lib/aws-events";
import * as targets from "aws-cdk-lib/aws-events-targets";
import type * as iam from "aws-cdk-lib/aws-iam";
import type * as lambda from "aws-cdk-lib/aws-lambda";
import * as logs from "aws-cdk-lib/aws-logs";
import * as sns from "aws-cdk-lib/aws-sns";
import * as subscriptions from "aws-cdk-lib/aws-sns-subscriptions";
import { Construct } from "constructs";

/** Hard cap from Assumption A-3: tenant-isolated environments per configured concurrency. */
export const TENANT_ENVIRONMENTS_PER_CONCURRENT_EXECUTION = 2.5;

/**
 * Baseline exclusions for the canary rule (R-CAN-03). Fill these in from the Lambda service's own
 * CloudTrail entries for the execution role BEFORE relying on the alert in production. The Lambda
 * service source (`lambda.amazonaws.com`) is always excluded.
 */
export interface CanaryBaseline {
  /** Extra `sourceIPAddress` values the Lambda service uses (for example service-internal names). */
  sourceIpAddresses?: string[];
  /** CloudTrail `eventName` values the Lambda service itself performs with the role. */
  eventNames?: string[];
  /** CloudTrail `userAgent` values the Lambda service itself uses. */
  userAgents?: string[];
}

export interface TenantObservabilityProps {
  /** Canary execution role (never used by tenant code). */
  executionRole: iam.IRole;
  /** Tenant function. */
  tenantFunction: lambda.IFunction;
  /** Egress proxy log group (JSON lines with `event`); undefined when `network = none`. */
  proxyLogGroup?: logs.ILogGroup;
  /** Optional alert email. */
  alertEmail?: string;
  /** Baseline exclusions from the deployer's CloudTrail review (R-CAN-03). */
  canaryBaseline?: CanaryBaseline;
  /** Alarm period for the canary backstop alarm, i.e. the configured alert time (R-CAN-02). Default 300. */
  canaryAlertWithinSeconds?: number;
  /** Reserved concurrency for the tenant function (R-LIM-01). Default 10. */
  reservedConcurrency?: number;
  /** Fraction of the environment cap at which the cap alarm fires. Default 0.8. */
  environmentCapAlarmFraction?: number;
  /** Proxy deny events per 5 minutes that trigger the alarm. Default 20. */
  proxyDenyThreshold?: number;
}

export class TenantObservability extends Construct {
  public readonly alertTopic: sns.Topic;

  constructor(scope: Construct, id: string, props: TenantObservabilityProps) {
    super(scope, id);

    const reserved = props.reservedConcurrency ?? 10;
    if (!Number.isInteger(reserved) || reserved < 1) throw new Error("reservedConcurrency must be a positive integer");
    const capFraction = props.environmentCapAlarmFraction ?? 0.8;
    if (!(capFraction > 0 && capFraction <= 1)) throw new Error("environmentCapAlarmFraction must be in (0, 1]");
    const canaryPeriod = props.canaryAlertWithinSeconds ?? 300;
    if (!Number.isInteger(canaryPeriod) || canaryPeriod < 60) {
      throw new Error("canaryAlertWithinSeconds must be a whole number of seconds >= 60");
    }

    this.alertTopic = new sns.Topic(this, "Alerts");
    if (props.alertEmail) this.alertTopic.addSubscription(new subscriptions.EmailSubscription(props.alertEmail));
    const snsAction = new cwActions.SnsAction(this.alertTopic);

    // R-LIM-01: reserved concurrency on the tenant function.
    (props.tenantFunction.node.defaultChild as lambda.CfnFunction).addPropertyOverride(
      "ReservedConcurrentExecutions",
      reserved,
    );

    // ---- Canary alert (R-CAN-02, R-CAN-03) ---------------------------------------------------
    const baseline = props.canaryBaseline ?? {};
    const excludedIps = ["lambda.amazonaws.com", ...(baseline.sourceIpAddresses ?? [])];
    const detail: Record<string, unknown> = {
      userIdentity: { sessionContext: { sessionIssuer: { arn: [props.executionRole.roleArn] } } },
      sourceIPAddress: [{ "anything-but": excludedIps }],
    };
    if (baseline.eventNames?.length) detail.eventName = [{ "anything-but": baseline.eventNames }];
    if (baseline.userAgents?.length) detail.userAgent = [{ "anything-but": baseline.userAgents }];
    if (!props.canaryBaseline) {
      cdk.Annotations.of(this).addWarningV2(
        "hermit:canary-baseline",
        "No canary baseline configured. Baseline the Lambda service's CloudTrail entries for the execution " +
          "role and set canaryBaseline before enabling this alert in production (R-CAN-03).",
      );
    }
    const canaryRule = new events.Rule(this, "CanaryRule", {
      description: "Execution role credentials used by anything other than the Lambda service",
      eventPattern: { detailType: ["AWS API Call via CloudTrail"], detail },
      targets: [new targets.SnsTopic(this.alertTopic)],
    });
    // Backstop: an alarm on the rule's match count, with the configured period as the alert time.
    new cw.Alarm(this, "CanaryAlarm", {
      alarmDescription: "CANARY: execution role used outside the Lambda service. See docs/runbooks/canary-alert.md",
      metric: new cw.Metric({
        namespace: "AWS/Events",
        metricName: "TriggeredRules",
        dimensionsMap: { RuleName: canaryRule.ruleName },
        statistic: "Sum",
        period: cdk.Duration.seconds(canaryPeriod),
      }),
      threshold: 1,
      evaluationPeriods: 1,
      comparisonOperator: cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cw.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(snsAction);

    // ---- Elevated proxy denies (R-OBS-02) ----------------------------------------------------
    if (props.proxyLogGroup) {
      const denies = new logs.MetricFilter(this, "ProxyDenyFilter", {
        logGroup: props.proxyLogGroup,
        filterPattern: logs.FilterPattern.stringValue("$.event", "=", "deny"),
        metricNamespace: "Hermit/Proxy",
        metricName: "Denies",
        metricValue: "1",
        defaultValue: 0,
      });
      new cw.Alarm(this, "ProxyDenyAlarm", {
        alarmDescription: "Elevated egress proxy denies (R-OBS-02)",
        metric: denies.metric({ statistic: "Sum", period: cdk.Duration.minutes(5) }),
        threshold: props.proxyDenyThreshold ?? 20,
        evaluationPeriods: 1,
        comparisonOperator: cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
        treatMissingData: cw.TreatMissingData.NOT_BREACHING,
      }).addAlarmAction(snsAction);
    }

    // ---- Approach to the tenant environment cap (R-LIM-01, A-3) -------------------------------
    // Lambda publishes no metric for tenant-isolated environment count. ConcurrentExecutions is a
    // lower bound (idle and retired environments also count against the cap and are not visible),
    // so the alarm fires at a fraction of the cap and Throttles is alarmed separately.
    const cap = reserved * TENANT_ENVIRONMENTS_PER_CONCURRENT_EXECUTION;
    new cw.Alarm(this, "EnvironmentCapAlarm", {
      alarmDescription:
        `Tenant environments approach the cap (${cap} = ${TENANT_ENVIRONMENTS_PER_CONCURRENT_EXECUTION} x ` +
        `${reserved} reserved). ConcurrentExecutions is a lower bound (A-3).`,
      metric: props.tenantFunction.metric("ConcurrentExecutions", {
        statistic: "Maximum",
        period: cdk.Duration.minutes(1),
      }),
      threshold: Math.max(1, Math.floor(reserved * capFraction)),
      evaluationPeriods: 1,
      comparisonOperator: cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cw.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(snsAction);
    new cw.Alarm(this, "TenantThrottleAlarm", {
      alarmDescription: "Tenant function throttled: reserved concurrency or environment cap reached",
      metric: props.tenantFunction.metricThrottles({ statistic: "Sum", period: cdk.Duration.minutes(5) }),
      threshold: 1,
      evaluationPeriods: 1,
      comparisonOperator: cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cw.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(snsAction);
  }
}
