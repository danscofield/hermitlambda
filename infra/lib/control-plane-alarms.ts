// Control plane alarms (task 12.3; R-OBS-02). Kept out of control-plane-stack.ts so the stack
// only needs one `new ControlPlaneAlarms(...)` call.
//
// Log contract: the sweeper writes one JSON log line per task it finalizes, with
// `"event":"sweeper_finalized"`. The metric filter below depends on that field.
import * as cdk from "aws-cdk-lib";
import * as cw from "aws-cdk-lib/aws-cloudwatch";
import * as cwActions from "aws-cdk-lib/aws-cloudwatch-actions";
import type * as lambda from "aws-cdk-lib/aws-lambda";
import * as logs from "aws-cdk-lib/aws-logs";
import * as sns from "aws-cdk-lib/aws-sns";
import * as subscriptions from "aws-cdk-lib/aws-sns-subscriptions";
import { Construct } from "constructs";

export const SWEEPER_FINALIZED_EVENT = "sweeper_finalized";

export interface ControlPlaneAlarmsProps {
  sweeper: lambda.Function;
  /** Functions on the submission path: a throttle on any of them rejects or drops a submission. */
  submissionFunctions: Record<string, lambda.IFunction>;
  /** Email for alarm notifications. Optional; the topic is always created. */
  alertEmail?: string;
  /** Sweeper-finalized tasks per 5 minutes that trigger the alarm. Default 1. */
  sweeperFinalizedThreshold?: number;
  /** Throttles per 5 minutes (summed over submission functions) that trigger the alarm. Default 1. */
  throttleThreshold?: number;
}

export class ControlPlaneAlarms extends Construct {
  public readonly alertTopic: sns.Topic;

  constructor(scope: Construct, id: string, props: ControlPlaneAlarmsProps) {
    super(scope, id);
    this.alertTopic = new sns.Topic(this, "Alerts");
    if (props.alertEmail) this.alertTopic.addSubscription(new subscriptions.EmailSubscription(props.alertEmail));
    const action = new cwActions.SnsAction(this.alertTopic);

    // Tasks the sweeper had to finalize mean a completion marker never arrived.
    const finalized = new logs.MetricFilter(this, "SweeperFinalizedFilter", {
      logGroup: props.sweeper.logGroup,
      filterPattern: logs.FilterPattern.stringValue("$.event", "=", SWEEPER_FINALIZED_EVENT),
      metricNamespace: "Hermit/ControlPlane",
      metricName: "SweeperFinalizedTasks",
      metricValue: "1",
      defaultValue: 0,
    });
    new cw.Alarm(this, "SweeperFinalizedAlarm", {
      alarmDescription: "Sweeper finalized tasks that never reported a completion marker (R-OBS-02)",
      metric: finalized.metric({ statistic: "Sum", period: cdk.Duration.minutes(5) }),
      threshold: props.sweeperFinalizedThreshold ?? 1,
      evaluationPeriods: 1,
      comparisonOperator: cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
      treatMissingData: cw.TreatMissingData.NOT_BREACHING,
    }).addAlarmAction(action);

    // Throttled submissions: Lambda throttles on the submission path.
    const usingMetrics = Object.fromEntries(
      Object.entries(props.submissionFunctions).map(([name, fn]) => [
        `t_${name.replace(/[^A-Za-z0-9]/g, "")}`,
        fn.metricThrottles({ statistic: "Sum", period: cdk.Duration.minutes(5) }),
      ]),
    );
    if (Object.keys(usingMetrics).length > 0) {
      new cw.Alarm(this, "ThrottledSubmissionsAlarm", {
        alarmDescription: "Throttled submissions on the API, dispatcher or streamer (R-OBS-02)",
        metric: new cw.MathExpression({
          expression: Object.keys(usingMetrics).join(" + "),
          usingMetrics,
          period: cdk.Duration.minutes(5),
        }),
        threshold: props.throttleThreshold ?? 1,
        evaluationPeriods: 1,
        comparisonOperator: cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,
        treatMissingData: cw.TreatMissingData.NOT_BREACHING,
      }).addAlarmAction(action);
    }

    new cdk.CfnOutput(this, "AlarmTopicArn", { value: this.alertTopic.topicArn });
  }
}
