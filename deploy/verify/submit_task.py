#!/usr/bin/env python3
"""Submit one task as the hermit caller role, from the client account, and wait for the result.
Used by the deployed tests (task 13.x). Reads the API URL and the Allowed role from the
HermitControlPlane / HermitCallerRoles stack outputs (hermit profile) unless given.
  deploy/verify/submit_task.py --body '{"url":"https://example.com/"}'        # screenshot
  deploy/verify/submit_task.py --body '{"url":"https://example.org/"}' --expect NAVIGATION_FAILED
Prints one JSON line {task_id, state, error_code, results} (object paths only; the presigned
URLs are not printed). With --png FILE it also downloads
the first result URL. Exit 0 if the outcome matches --expect (default SUCCEEDED).
"""
import argparse, json, os, sys, time, urllib.error, urllib.request
import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
params = json.load(open(os.environ.get("DEPLOY_PARAMS", os.path.join(ROOT, "deploy", "params.json"))))
REGION = params["region"]
TERMINAL = {"SUCCEEDED", "FAILED", "TIMED_OUT", "CLIENT_DISCONNECTED", "UNKNOWN"}
def outputs(stack):
    s = boto3.Session(profile_name=params["accounts"]["hermit"]["profile"], region_name=REGION)
    d = s.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in d.get("Outputs", [])}
def call(creds, method, url, body=None):
    req = AWSRequest(method=method, url=url, data=body, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", REGION).add_auth(req)
    r = urllib.request.Request(url, data=body, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--body", default='{"url":"https://example.com/"}')
    ap.add_argument("--task-type", default="screenshot")
    ap.add_argument("--role-arn"); ap.add_argument("--api-url")
    ap.add_argument("--expect", default="SUCCEEDED", help="SUCCEEDED or the expected error_code")
    ap.add_argument("--wait", type=int, default=180); ap.add_argument("--png")
    a = ap.parse_args()
    api = (a.api_url or outputs("HermitControlPlane")["ApiUrl"]).rstrip("/")
    role = a.role_arn or outputs("HermitCallerRoles")["AllowedRoleArn"]
    # client account = default profile (an IAM user whose own policy allows sts:AssumeRole)
    c = boto3.Session(profile_name=params["accounts"]["client"]["profile"], region_name=REGION).client("sts") \
        .assume_role(RoleArn=role, RoleSessionName="client-session", DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
    st, resp = call(creds, "POST", f"{api}/tasks/{a.task_type}", a.body.encode())
    if st != 202:
        print(json.dumps({"submit_status": st, "body": resp})); return 2
    tid = resp["task_id"]; deadline = time.time() + a.wait; last = None
    while time.time() < deadline:
        st, last = call(creds, "GET", f"{api}/tasks/{tid}")
        if st == 200 and last.get("state") in TERMINAL: break
        if st != 200: print(json.dumps({"get_status": st, "body": last}), file=sys.stderr)
        time.sleep(3)
    if not isinstance(last, dict): last = {}
    urls = last.get("result_urls") or []
    out = {"task_id": tid, "state": last.get("state"), "error_code": last.get("error_code"),
           # presigned GET URLs are bearer secrets: print only the object paths
           "results": [u.split("?", 1)[0].split(".amazonaws.com", 1)[-1] for u in urls]}
    print(json.dumps(out))
    if a.png and urls:
        open(a.png, "wb").write(urllib.request.urlopen(urls[0], timeout=30).read())
    ok = out["state"] == "SUCCEEDED" if a.expect == "SUCCEEDED" else out["error_code"] == a.expect
    return 0 if ok else 1
if __name__ == "__main__":
    sys.exit(main())
