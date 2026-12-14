#!/usr/bin/env python3
"""Deployed test 13.3 (A-1): a stream invocation survives the caller disconnecting.

Needs: boto3, the three profiles in deploy/params.json, the HermitControlPlane and
HermitCallerRoles stacks (with the Stream role) and the StreamTenantA1Stack tenant.

  1. control: a short stream through the API as the Stream caller role. The body must start with
     the task_id line and carry every tenant chunk; the task must end SUCCEEDED, with the marker
     written by the tenant.
  2. A-1: a slow stream (about 60 s). The client drops the connection after --disconnect-after
     seconds. Then, as the hermit admin, watch the task record (state history) and the output
     prefix. R-STR-05: CLIENT_DISCONNECTED is optional (set only if the streamer detects an early
     disconnect), and a caller disconnect must not stop or retry the tenant; otherwise the task
     follows the stream's terminal event. Checks: the client dropped; the tenant still wrote its
     claim and ok marker; the task has a single terminal state, SUCCEEDED or CLIENT_DISCONNECTED
     (which one is recorded in the output); the late marker does not change it (R-DSP-07); there
     is exactly one tenant invocation per task (CloudWatch AWS/Lambda Invocations of StreamTenantA1
     in the sandbox account since the minute the script started equals the number of streamtest
     tasks created in that window, so nothing was retried; the metric lags by a minute or two, so
     the script waits up to --metric-wait seconds); and the
     owner reads that same state through the API.
Exit 0 when every check holds. Prints one JSON line per check and a final summary.
"""
import argparse, datetime as _dt, http.client, json, os, sys, time, urllib.parse
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
params = json.load(open(os.environ.get("DEPLOY_PARAMS", os.path.join(ROOT, "deploy", "params.json"))))
REGION = params["region"]
TASK_TYPE = "streamtest"
TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CLIENT_DISCONNECTED", "UNKNOWN"}
hermit = boto3.Session(profile_name=params["accounts"]["hermit"]["profile"], region_name=REGION)
client = boto3.Session(profile_name=params["accounts"]["client"]["profile"], region_name=REGION)
results = []


def check(name, ok, **detail):
    results.append(ok)
    print(json.dumps({"check": name, "ok": bool(ok), **detail}, default=str), flush=True)


def outputs(stack):
    d = hermit.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in d.get("Outputs", [])}


def signed(creds, method, url, body=b""):
    req = AWSRequest(method=method, url=url, data=body, headers={"Content-Type": "application/json", "Accept": "application/octet-stream" if method == "POST" else "application/json"})
    SigV4Auth(creds, "execute-api", REGION).add_auth(req)
    return dict(req.headers.items())


def request(creds, method, url, body=b"", timeout=60, read_for=None):
    """Returns (status, body bytes, error). With read_for, drops the connection after that many seconds."""
    u = urllib.parse.urlparse(url)
    conn = http.client.HTTPSConnection(u.netloc, timeout=timeout)
    t0 = time.time()
    try:
        conn.request(method, u.path, body=body or None, headers=signed(creds, method, url, body))
        if read_for is not None:
            conn.sock.settimeout(read_for)
        resp = conn.getresponse()
        return resp.status, resp.read(), None
    except Exception as e:  # noqa: BLE001 - a deliberate disconnect ends here
        return None, b"", f"{type(e).__name__} after {time.time() - t0:.1f}s"
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--disconnect-after", type=float, default=10.0)
    ap.add_argument("--chunks", type=int, default=20)
    ap.add_argument("--interval-ms", type=int, default=3000)
    ap.add_argument("--metric-wait", type=int, default=300, help="seconds to wait for the Invocations metric")
    ap.add_argument("--watch", type=int, default=150, help="seconds to watch after the disconnect")
    a = ap.parse_args()

    script_start = time.time()
    api = outputs("HermitControlPlane")["ApiUrl"].rstrip("/")
    bucket = outputs("HermitControlPlane")["OutputBucketName"]
    role = outputs("HermitCallerRoles")["StreamRoleArn"]
    table = [r["PhysicalResourceId"] for r in hermit.client("cloudformation").describe_stack_resources(
        StackName="HermitControlPlane")["StackResources"] if r["ResourceType"] == "AWS::DynamoDB::Table"][0]
    ddb, s3 = hermit.client("dynamodb"), hermit.client("s3")
    c = client.client("sts").assume_role(RoleArn=role, RoleSessionName="a13-3", DurationSeconds=3600)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])

    def record(tid):
        it = ddb.get_item(TableName=table, Key={"task_id": {"S": tid}}, ConsistentRead=True).get("Item")
        if not it:
            return None, []
        hist = [(h["M"]["state"]["S"], int(h["M"]["at"]["N"])) for h in it["state_history"]["L"]]
        return it, hist

    def marker(tid):
        try:
            o = s3.get_object(Bucket=bucket, Key=f"outputs/{TASK_TYPE}/{tid}/_status.json")
            return json.loads(o["Body"].read()), o["LastModified"]
        except s3.exceptions.NoSuchKey:
            return None, None

    def claim_time(tid):
        try:
            return s3.head_object(Bucket=bucket, Key=f"outputs/{TASK_TYPE}/{tid}/_started")["LastModified"]
        except Exception:  # noqa: BLE001
            return None

    # ---- 1. control: short stream, caller stays connected --------------------------------------
    body = json.dumps({"chunks": 3, "interval_ms": 1000}).encode()
    st, data, err = request(creds, "POST", f"{api}/tasks/{TASK_TYPE}", body)
    text = data.decode("utf8", "replace")
    lines = text.split("\n")
    try:
        tid = json.loads(lines[0])["task_id"]
    except Exception:  # noqa: BLE001
        tid = ""
    check("control: 200, body is the task_id frame then exactly the tenant chunks",
          st == 200 and len(tid) == 36 and text.split("\n", 1)[1] == "chunk 01/3\nchunk 02/3\nchunk 03/3\n",
          status=st, err=err, first_line=lines[0][:60], rest=text.split("\n", 1)[-1][:80])
    state = None
    for _ in range(40):
        st2, d2, _e = request(creds, "GET", f"{api}/tasks/{tid}", timeout=30)
        state = json.loads(d2).get("state") if st2 == 200 else None
        if state in TERMINAL:
            break
        time.sleep(2)
    m, _ = marker(tid)
    check("control: task SUCCEEDED and tenant wrote the marker", state == "SUCCEEDED" and m == {"status": "ok"},
          state=state, marker=m)

    # ---- 2. A-1: disconnect mid-stream ---------------------------------------------------------
    started = time.time()
    emit_s = (a.chunks - 1) * a.interval_ms / 1000
    body = json.dumps({"chunks": a.chunks, "interval_ms": a.interval_ms}).encode()
    st, data, err = request(creds, "POST", f"{api}/tasks/{TASK_TYPE}", body, timeout=a.disconnect_after,
                            read_for=a.disconnect_after)
    t_disc = time.time()
    check("A-1: client dropped the connection before the stream ended", st is None,
          error=err, tenant_emits_for_s=emit_s, disconnected_after_s=round(t_disc - started, 1))
    # The caller never saw the task_id (the REST API buffers the body), so find it as the admin:
    # the newest task owned by the Stream role created since the request started.
    tid2 = None
    for _ in range(20):
        items = []
        kw = dict(TableName=table, FilterExpression="#o = :o AND task_type = :t",
                  ExpressionAttributeNames={"#o": "owner"},
                  ExpressionAttributeValues={":o": {"S": role}, ":t": {"S": TASK_TYPE}})
        while True:
            r = ddb.scan(**kw)
            items += r["Items"]
            if "LastEvaluatedKey" not in r:
                break
            kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]
        fresh = [i for i in items if int(i["state_history"]["L"][0]["M"]["at"]["N"]) / 1000 >= started - 5
                 and i["task_id"]["S"] != tid]
        if fresh:
            tid2 = fresh[0]["task_id"]["S"]
            break
        time.sleep(1)
    check("A-1: located the task record", tid2 is not None, task_id=tid2)
    if tid2 is None:
        return 1

    seen, final, mk, mk_time = [], None, None, None
    t_end = time.time() + a.watch
    while time.time() < t_end:
        it, hist = record(tid2)
        if hist != seen:
            seen = hist
            print(json.dumps({"t": round(time.time() - started, 1), "history": hist}), flush=True)
        mk, mk_time = marker(tid2)
        final = hist[-1][0] if hist else None
        # keep watching a little after both facts are known, to see that the state does not change
        if final in TERMINAL and mk is not None:
            time.sleep(20)
            it, hist = record(tid2)
            seen, final = hist, hist[-1][0]
            break
        time.sleep(2)
    it, hist = record(tid2)
    final = hist[-1][0]
    mk, mk_time = marker(tid2)
    states = [s for s, _ in hist]
    check("A-1: tenant still ran to completion: claim and completion marker exist after the disconnect",
          mk == {"status": "ok"} and claim_time(tid2) is not None, marker=mk,
          marker_written=str(mk_time), claim_written=str(claim_time(tid2)))
    terminal_seen = [s_ for s_ in states if s_ in TERMINAL]
    print(json.dumps({"observed_terminal_state": final}), flush=True)
    check("A-1: single terminal state, SUCCEEDED or CLIENT_DISCONNECTED, not changed by the late marker (R-STR-05, R-DSP-07)",
          len(terminal_seen) == 1 and final in ("SUCCEEDED", "CLIENT_DISCONNECTED") and states[-1] == final,
          observed=final, history=states)
    # Exactly one tenant invocation per task: the Invocations metric for StreamTenantA1 since the
    # start of the minute the script began must equal the number of streamtest tasks created in that
    # window (any owner, so a concurrent run does not break the count). A retry would add one.
    sandbox = boto3.Session(profile_name=params["accounts"]["sandbox"]["profile"], region_name=REGION)
    cw = sandbox.client("cloudwatch")
    floor = int(script_start // 60 * 60)

    def invocations():
        r = cw.get_metric_statistics(Namespace="AWS/Lambda", MetricName="Invocations",
                                     Dimensions=[{"Name": "FunctionName", "Value": "StreamTenantA1"}],
                                     StartTime=_dt.datetime.fromtimestamp(floor, _dt.timezone.utc),
                                     EndTime=_dt.datetime.now(_dt.timezone.utc), Period=60, Statistics=["Sum"])
        return int(sum(p["Sum"] for p in r["Datapoints"]))

    def tasks_in_window():
        kw = dict(TableName=table, FilterExpression="task_type = :t",
                  ExpressionAttributeValues={":t": {"S": TASK_TYPE}})
        ids = []
        while True:
            r = ddb.scan(**kw)
            ids += [i["task_id"]["S"] for i in r["Items"]
                    if int(i["state_history"]["L"][0]["M"]["at"]["N"]) / 1000 >= floor]
            if "LastEvaluatedKey" not in r:
                return ids
            kw["ExclusiveStartKey"] = r["LastEvaluatedKey"]

    expected = tasks_in_window()
    n = invocations()
    t_m = time.time() + a.metric_wait
    while n < len(expected) and time.time() < t_m:
        time.sleep(15)
        n = invocations()
    time.sleep(60)  # a retry would show up as an extra datapoint
    n, expected = invocations(), tasks_in_window()
    check("A-1: exactly one tenant invocation per task (no retry): Invocations == streamtest tasks in the window",
          n == len(expected) and tid2 in expected, invocations=n, tasks=len(expected), task_ids=expected)
    st3, d3, _e = request(creds, "GET", f"{api}/tasks/{tid2}", timeout=30)
    api_state = json.loads(d3).get("state") if st3 == 200 else None
    check("A-1: owner reads the same state through the API", st3 == 200 and api_state == final,
          status=st3, api_state=api_state, record_state=final)
    ok = all(results)
    print(json.dumps({"passed": sum(results), "total": len(results), "ok": ok}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
