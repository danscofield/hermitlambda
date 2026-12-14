# Runbook: canary alert (execution role used outside the Lambda service)

Requirements: R-CAN-02, R-CAN-03, R-CAN-04, R-OBS-02, R-OBS-03.

The tenant execution role is a canary. Tenant code never uses it, and it has only VPC ENI
permissions. A CloudTrail event for that role from any source other than the Lambda service means
its credentials left the tenant environment. Treat it as an incident. Nothing here is automated.

Variables: `SANDBOX` = sandbox profile, `HERMIT` = hermit profile, `TYPE` = affected task type
(for the example tenant: `screenshot`), `FN` = its tenant function name, `ROLE` = its execution
role name (stack `ScreenshotTenant`, resource `TenantExecutionRole`).

## Before enabling the alert in production (R-CAN-03)

1. Deploy once with no baseline. CDK warns `hermit:canary-baseline`.
2. Run tasks of the type, then list the Lambda service's own CloudTrail entries for the role:
   `aws cloudtrail lookup-events --profile $SANDBOX --lookup-attributes AttributeKey=ResourceName,AttributeValue=$ROLE`
3. Note the `sourceIPAddress`, `eventName`, and `userAgent` values the Lambda service produces.
   `lambda.amazonaws.com` is always excluded.
4. Redeploy with those values as the baseline, for example:
   `-c 'canaryBaseline={"eventNames":["AssumeRole"],"userAgents":["lambda.amazonaws.com"]}'`
5. Subscribe an address with `-c alertEmail=...` and confirm the subscription email.
6. The alert time is the CloudWatch alarm period `canaryAlertWithinSeconds` (default 300). The
   EventBridge rule also publishes to SNS directly on each match.

## 1. Disable the task type (stop new tasks)

Do this first. Each step is independent, so use whichever is fastest.

1. Block the tenant function: `aws lambda put-function-concurrency --profile $SANDBOX --function-name $FN --reserved-concurrent-executions 0`.
   Invocations are throttled immediately and no new tenant environment starts.
2. Remove the type from the registry file and redeploy the control plane (hermit profile), or
   remove the dispatcher and streamer role ARNs from the tenant function's resource policy
   (`aws lambda remove-permission --profile $SANDBOX`, one call per statement id `HermitInvoke*`).
3. In-flight tasks keep running until their timeout. The sweeper finalizes any that never report.

## 2. Invalidate the role's sessions

1. In the sandbox account, open IAM, the execution role, "Revoke active sessions". This attaches
   an inline `AWSRevokeOlderSessions` deny with `aws:TokenIssueTime`, so every credential issued
   before now stops working. Equivalent CLI: put that inline policy with the current UTC time.
2. If the role is exposed beyond the window, replace it: create a new execution role, point the
   function at it, and delete the old role.
3. Do not remove the revoke policy until the cause is understood.

## 3. Review tasks in the window

1. Take the alert's CloudTrail event time `T`. Use the interval from `T - retention` to now, where
   retention is `retentionDays` (default 1 day), or from the last known-good task if shorter.
2. List CloudTrail events for the role: `aws cloudtrail lookup-events --profile $SANDBOX --lookup-attributes AttributeKey=ResourceName,AttributeValue=$ROLE --start-time ... --end-time ...`.
   Record `sourceIPAddress`, `userAgent`, `eventName`, `requestParameters`.
3. In the hermit task store, query tasks of type `TYPE` created in the window (`status-index` or
   a scan filtered by type and timestamps). Note owner, input hash, and final error code.
   Task records do not hold credentials or input (R-OBS-01).
4. Check the egress proxy logs (`event`, `reason`, `host`, no payload) for denies and unusual
   hosts in the window. Check output prefixes `outputs/$TYPE/<task_id>/` for unexpected objects.
5. Notify the owners of the tasks in the window. Decide with them whether to re-run tasks.

## 4. Recover

1. Remove the revoke policy only after the new role or fix is deployed.
2. Restore reserved concurrency: `aws lambda put-function-concurrency ... --reserved-concurrent-executions <value>` (stack value: `reservedConcurrency`, default 10).
3. Restore the registry entry or resource policy if removed.
4. Record the incident, the baseline gap if the alert was a false positive, and update `canaryBaseline`.

## Diagnostics (R-OBS-03)

Tenant diagnostics are written under the task's output prefix (`outputs/<type>/<task_id>/`) and
expire with it. They must not go through the execution role. The role has no logging permissions,
so do not add any to collect them.

## Other alarms (R-OBS-02)

| Alarm | Source | First check |
| --- | --- | --- |
| `ProxyDenyAlarm` | Proxy log metric `Hermit/Proxy` `Denies` | Proxy logs: `reason`, `host`. Repeated denies can be a probing tenant. |
| `SweeperFinalizedAlarm` | Sweeper log metric `Hermit/ControlPlane` `SweeperFinalizedTasks` | Tasks never wrote `_status.json`. Check tenant function errors and timeouts. |
| `ThrottledSubmissionsAlarm` | Lambda `Throttles` on API, dispatcher, streamer | Account or reserved concurrency exhausted. Check traffic. |
| `EnvironmentCapAlarm` | Tenant `ConcurrentExecutions` | Cap is 2.5 environments per reserved concurrent execution (A-3), including idle and retired ones. The metric is a lower bound, so raise reserved concurrency early. |
| `TenantThrottleAlarm` | Tenant function `Throttles` | Reserved concurrency or environment cap reached. |
