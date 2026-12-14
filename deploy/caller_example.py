#!/usr/bin/env python3
"""Caller-side example (client account): assume a hermit caller role, then send SigV4 requests.

Task 12.7; R-API-11, R-API-12, R-API-13. The routes are POST /tasks/<task_type> (submit) and
GET /tasks/<task_id> (read). The caller role grants execute-api:Invoke on exactly those routes.

Sends nothing unless --send is given; otherwise it prints the signed request line and exits.
Uses the default AWS profile (or --profile) of the client account.
"""
import argparse
import json
import sys
import urllib.request


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--role-arn", required=True, help="caller role ARN (the task owner, R-API-13)")
    ap.add_argument("--api-url", required=True, help="ApiUrl output of HermitControlPlane (includes the stage)")
    ap.add_argument("--region", required=True)
    ap.add_argument("--profile", default=None, help="client-account profile (default: default credential chain)")
    ap.add_argument("--task-type", help="submit: POST /tasks/<task_type>")
    ap.add_argument("--body", help="submit: path to the JSON request body")
    ap.add_argument("--task-id", help="read: GET /tasks/<task_id>")
    ap.add_argument("--session-name", default="client-session")
    ap.add_argument("--send", action="store_true", help="actually call AWS and the API")
    a = ap.parse_args(argv)
    if bool(a.task_type) == bool(a.task_id):
        ap.error("give exactly one of --task-type (submit) or --task-id (read)")

    method, path, data = "GET", f"tasks/{a.task_id}", None
    if a.task_type:
        method, path = "POST", f"tasks/{a.task_type}"
        data = open(a.body, "rb").read() if a.body else b"{}"
    url = a.api_url.rstrip("/") + "/" + path
    print(f"{method} {url} as {a.role_arn}")
    if not a.send:
        print("dry run: pass --send to assume the role and sign the request", file=sys.stderr)
        return 0

    import boto3
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    session = boto3.Session(profile_name=a.profile)
    c = session.client("sts", region_name=a.region).assume_role(
        RoleArn=a.role_arn, RoleSessionName=a.session_name, DurationSeconds=900)["Credentials"]
    creds = Credentials(c["AccessKeyId"], c["SecretAccessKey"], c["SessionToken"])
    req = AWSRequest(method=method, url=url, data=data, headers={"Content-Type": "application/json"})
    SigV4Auth(creds, "execute-api", a.region).add_auth(req)
    r = urllib.request.Request(url, data=data, method=method, headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            print(resp.status, resp.read().decode())
    except urllib.error.HTTPError as e:  # 403 here means the role lacks the grant for this route
        print(e.code, e.read().decode())
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
