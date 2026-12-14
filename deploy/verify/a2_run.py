#!/usr/bin/env python3
"""Deployed test for Assumption A-2 (task 13.4; R-FN-02).
Invokes the PER_TENANT functions of stack A2TenantIdProbe (sandbox) synchronously with
TenantId set, and checks per runtime:
  probe      the context exposes the tenant ID (Node: context.tenantId, Python: context.tenant_id)
  match      envelope task_id == TenantId        -> the harness proceeds
  mismatch   envelope task_id != TenantId        -> TENANT_MISMATCH
  case       TenantId is the upper-case form of task_id -> TENANT_MISMATCH (if Lambda accepts it)
  no-tenant  invoke with no TenantId             -> reported (Lambda itself rejects it for PER_TENANT)
Node runs the real screenshot-tenant harness (createHandler, default tenantIdFrom) with a fake
output sink whose claim loses: a task that passes R-FN-02 ends as DUPLICATE, with no AWS call.
Python has no framework harness; its function replicates the comparison.
Build/deploy: infra/verify/a2/build.sh, then cdk deploy A2TenantIdProbe (see docs/deployed-verification.md).
Exit 0 only if every check passed. Nothing is torn down.
"""
import json
import os
import sys
import uuid
import base64
import boto3
from botocore.exceptions import ClientError

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
params = json.load(open(os.environ.get("DEPLOY_PARAMS", os.path.join(ROOT, "deploy", "params.json"))))
sess = boto3.Session(profile_name=params["accounts"]["sandbox"]["profile"], region_name=params["region"])
cfn, lam = sess.client("cloudformation"), sess.client("lambda")
outs = {o["OutputKey"]: o["OutputValue"] for o in cfn.describe_stacks(StackName="A2TenantIdProbe")["Stacks"][0]["Outputs"]}

b64 = lambda s: base64.b64encode(s.encode()).decode()


def envelope(task_id):
    return {
        "schema_version": 1, "task_id": task_id, "task_type": "screenshot",
        "input": {"kind": "inline", "data_b64": b64("{}")},
        "output": {"kind": "scoped", "bucket": "a2-bucket", "prefix": f"outputs/screenshot/{task_id}/"},
        "credentials": {"access_key_id": "AKIAA2TESTA2TEST", "secret_access_key": "x" * 40,
                        "session_token": "tok-a2", "expiration": "2099-01-01T00:00:00Z"},
    }


def invoke(fn, payload, tenant):
    kw = dict(FunctionName=fn, Payload=json.dumps(payload).encode())
    if tenant is not None:
        kw["TenantId"] = tenant
    try:
        r = lam.invoke(**kw)
    except ClientError as e:
        return {"client_error": e.response["Error"]["Code"] + ": " + e.response["Error"]["Message"]}
    body = json.loads(r["Payload"].read() or b"null")
    return {"status": r["StatusCode"], "fn_error": r.get("FunctionError"), "body": body}


results = []


def check(name, ok, detail):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}: {detail}")


for rt, fn, proceed_code, key in (("node22", outs["NodeFunction"], "DUPLICATE", "tenantId"),
                                  ("python3.13", outs["PythonFunction"], "PROCEEDED", "tenant_id")):
    t = str(uuid.uuid4())
    r = invoke(fn, {"probe": True}, t)
    b = r.get("body") or {}
    check(f"{rt} probe", b.get(key) == t, f"context.{key} = {b.get(key)!r} for TenantId {t}; other-name = "
          f"{b.get('tenant_id' if key == 'tenantId' else 'tenantId')!r}; "
          f"{'keys=' + ','.join(b.get('keys', [])) if 'keys' in b else 'attrs=' + ','.join(b.get('attrs', []))}"
          f"{' runtime=' + b['runtime'] if 'runtime' in b else ''}")

    t = str(uuid.uuid4())
    r = invoke(fn, envelope(t) if rt == "node22" else {"task_id": t}, t)
    check(f"{rt} match", (r.get("body") or {}).get("code") == proceed_code, json.dumps(r))

    t, other = str(uuid.uuid4()), str(uuid.uuid4())
    r = invoke(fn, envelope(other) if rt == "node22" else {"task_id": other}, t)
    check(f"{rt} mismatch", (r.get("body") or {}).get("code") == "TENANT_MISMATCH", json.dumps(r))

    t = str(uuid.uuid4())
    r = invoke(fn, envelope(t) if rt == "node22" else {"task_id": t}, t.upper())
    got = (r.get("body") or {}).get("code")
    if "client_error" in r:
        print(f"INFO  {rt} case-altered TenantId rejected by Lambda: {r['client_error']}")
    else:
        check(f"{rt} case-altered TenantId", got == "TENANT_MISMATCH", json.dumps(r))

    t = str(uuid.uuid4())
    r = invoke(fn, envelope(t) if rt == "node22" else {"task_id": t}, None)
    print(f"INFO  {rt} no TenantId: {json.dumps(r)}")
    check(f"{rt} no TenantId never proceeds", (r.get("body") or {}).get("code") != proceed_code, "see INFO line")

print(f"{sum(results)}/{len(results)} passed")
sys.exit(0 if all(results) else 1)
