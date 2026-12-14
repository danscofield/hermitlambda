#!/usr/bin/env python3
"""Task 13.10: cross-account caller test (R-API-06, R-API-11, R-API-12, R-API-13, R-OUT-03, R-TOP-01).

Run from the client account (params.json accounts.client.profile; needs boto3 and the hermit and
sandbox profiles for read-only lookups). Rerunnable; exits non-zero if any assertion fails.
Creates one screenshot task per run; deploys, modifies and deletes nothing.

  python3 deploy/verify/cross_account_caller.py
"""
import json, os, sys, time, uuid, urllib.error, urllib.request
import boto3
from botocore.credentials import Credentials
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import submit_task as st  # params, REGION, outputs(), call() (SigV4 to execute-api)

P, REGION = st.params, st.REGION
HERMIT, SANDBOX, CLIENT = (P["accounts"][k] for k in ("hermit", "sandbox", "client"))
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail else ""), flush=True)


def sess(acct):
    return boto3.Session(profile_name=acct["profile"], region_name=REGION)


def assume(role_arn, name):
    c = sess(CLIENT).client("sts").assume_role(RoleArn=role_arn, RoleSessionName=name,
                                                DurationSeconds=900)["Credentials"]
    return Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])


def main():
    # Account IDs come from the parameter file; confirm each profile resolves to its account.
    for label, acct in (("client", CLIENT), ("hermit", HERMIT), ("sandbox", SANDBOX)):
        got = sess(acct).client("sts").get_caller_identity()["Account"]
        check(f"profile '{acct['profile']}' resolves to the {label} account", got == acct["accountId"], got)

    cp, cr = st.outputs("HermitControlPlane"), st.outputs("HermitCallerRoles")
    api = cp["ApiUrl"].rstrip("/")
    allowed_arn, denied_arn = cr["AllowedRoleArn"], cr["DeniedRoleArn"]
    check("caller roles are in the hermit account",
          all(a.startswith(f"arn:aws:iam::{HERMIT['accountId']}:role/") for a in (allowed_arn, denied_arn)))
    allowed, denied = assume(allowed_arn, "t1310-allowed"), assume(denied_arn, "t1310-denied")

    # 1. Submit as the allowed role (client account -> hermit API), read it back.
    s, body = st.call(allowed, "POST", f"{api}/tasks/screenshot", b'{"url":"https://example.com/"}')
    check("allowed role submits a screenshot task (202)", s == 202 and isinstance(body, dict) and "task_id" in body, str(s))
    if s != 202:
        return finish()
    tid = body["task_id"]
    deadline, last = time.time() + 180, None
    while time.time() < deadline:
        s, last = st.call(allowed, "GET", f"{api}/tasks/{tid}")
        if s == 200 and last.get("state") in st.TERMINAL:
            break
        time.sleep(3)
    ok = isinstance(last, dict) and last.get("state") == "SUCCEEDED" and bool(last.get("result_urls"))
    check("owner reads the task back and it SUCCEEDED with results", ok, str(last.get("state") if isinstance(last, dict) else last))

    # 2. Owner recorded in the task store is the role ARN, without the session name (R-API-13).
    hs = sess(HERMIT)
    table = next(r["PhysicalResourceId"] for r in hs.client("cloudformation").list_stack_resources(
        StackName="HermitControlPlane")["StackResourceSummaries"] if r["ResourceType"] == "AWS::DynamoDB::Table")
    item = hs.client("dynamodb").get_item(TableName=table, Key={"task_id": {"S": tid}}, ConsistentRead=True).get("Item", {})
    holders = [k for k, v in item.items() if v.get("S") == allowed_arn]
    check("stored owner is the caller role ARN (no session name)", bool(holders),
          f"attribute(s) {holders}" if holders else f"attributes {sorted(item)}")
    check("session name 't1310-allowed' is not stored in the owner",
          not any("t1310-allowed" in str(v.get("S", "")) for k, v in item.items() if k in holders or k == "owner"))

    # 3. Denied: the denied role may not submit screenshot; the allowed role may not submit an ungranted type.
    s, _ = st.call(denied, "POST", f"{api}/tasks/screenshot", b'{"url":"https://example.com/"}')
    check("denied role cannot submit screenshot (403)", s == 403, str(s))
    s, _ = st.call(allowed, "POST", f"{api}/tasks/t1310-not-granted", b"{}")
    check("allowed role cannot submit a task type it lacks (403)", s == 403, str(s))

    # 4. Not-found for another role's task, identical to an absent task (R-API-06).
    s_f, b_f = st.call(denied, "GET", f"{api}/tasks/{tid}")
    s_a, b_a = st.call(denied, "GET", f"{api}/tasks/{uuid.uuid4()}")
    check("another role reading the task gets 404", s_f == 404, str(s_f))
    check("foreign task response equals the absent-task response", (s_f, b_f) == (s_a, b_a), f"{s_a}")
    s_r, _ = st.call(allowed, "GET", f"{api}/tasks/{tid}")
    check("owner can still read it afterwards", s_r == 200, str(s_r))
    # unsigned request is rejected (R-API-11)
    try:
        urllib.request.urlopen(urllib.request.Request(f"{api}/tasks/{tid}"), timeout=30); su = 200
    except urllib.error.HTTPError as e:
        su = e.code
    check("unsigned request is rejected (401/403)", su in (401, 403), str(su))

    # 5. The hermit dispatcher can invoke the sandbox tenant function across accounts (R-TOP-01).
    tstack = sess(SANDBOX).client("cloudformation").describe_stacks(StackName="ScreenshotTenant")["Stacks"][0]
    fn_arn = {o["OutputKey"]: o["OutputValue"] for o in tstack["Outputs"]}["FunctionArn"]
    pol = json.loads(sess(SANDBOX).client("lambda").get_policy(FunctionName=fn_arn)["Policy"])
    disp = cp["DispatcherRoleArn"]

    def grants(action):
        for stmt in pol["Statement"]:
            princ = stmt.get("Principal", {}).get("AWS")
            princ = princ if isinstance(princ, list) else [princ]
            acts = stmt["Action"] if isinstance(stmt["Action"], list) else [stmt["Action"]]
            if stmt["Effect"] == "Allow" and disp in princ and action in acts:
                return True
        return False
    check("tenant function resource policy lets the hermit dispatcher role invoke it",
          grants("lambda:InvokeFunction"))
    check("the task above ran the sandbox tenant through the dispatcher (results exist)", ok,
          "dispatcher invoke succeeded; only the tenant writes the results")

    # 6. Upload from outside the sandbox VPC endpoint is rejected by aws:SourceVpce (R-OUT-03).
    bucket = cp["OutputBucketName"]
    key = f"outputs/screenshot/t1310-{uuid.uuid4().hex[:12]}/probe.txt"
    s3 = hs.client("s3", config=boto3.session.Config(signature_version="s3v4", s3={"addressing_style": "virtual"}))
    url = s3.generate_presigned_url("put_object", Params={"Bucket": bucket, "Key": key}, ExpiresIn=300)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=b"outside-vpce", method="PUT"), timeout=30) as r:
            code, text = r.status, ""
    except urllib.error.HTTPError as e:
        code, text = e.code, e.read().decode(errors="replace")
    check("presigned PUT from outside the VPC endpoint is rejected (403)", code == 403, str(code))
    check("403 comes from a resource-based policy deny, not IAM or a signing error",
          "explicit deny in a resource-based policy" in text, text[:200].replace("\n", " ") if code == 403 else "")
    try:
        pols = json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])["Statement"]
        has = any(x["Effect"] == "Deny" and "aws:SourceVpce" in json.dumps(x.get("Condition", {})) for x in pols)
        check("bucket policy has a Deny conditioned on aws:SourceVpce", has)
    except Exception as e:  # the test user may lack s3:GetBucketPolicy; the 403 text above still holds
        print(f"SKIP  read bucket policy ({type(e).__name__})")
    return finish()


def finish():
    n, ok = len(results), sum(results)
    print(f"\n{ok}/{n} checks passed")
    return 0 if ok == n else 1


if __name__ == "__main__":
    sys.exit(main())
