#!/usr/bin/env python3
"""Deployed test for Assumptions A-7 and A-8 (task 13.9; R-HOOK-08, R-INP-01).
Everything runs in us-west-2 with the hermit profile; nothing is created or torn down by this script.

A-7, real STS (role `hermit-t139-sts-limits`, a stand-in for the base role, see docs):
  1  session policy of exactly MAX_POLICY_CHARS (2048) characters           -> accepted
  2  session policy of 2049 characters                                       -> rejected by STS
  3  CVM-shaped session (2048-char policy, tenant_id + task_type tags)       -> accepted
  4  50 tags accepted, 51 rejected; key 128/value 256 accepted, 129/257 rejected
  5  largest lint-accepted request (2048-char policy, 48 hook tags at the
     128/256 limits, plus the 2 CVM tags)                                    -> PackedPolicyTooLarge
  6  bisect the packed-size boundary and report PackedPolicySize at it
  7  Rust: the CVM refuses an over-limit policy with the fixed error and maps a
     STS refusal to a fixed code (cargo tests, real code)
A-8, real Lambda async invoke (a harmless function, payloads are inert filler):
  8  raw async payload of exactly the limit (1 MiB) -> 202, limit + 1 -> RequestEntityTooLargeException
  9  size of the real dispatcher envelope (Rust `a78_envelope_size`, real STS creds, real presigning)
     with empty input, then the largest inline input that keeps it within the limit
 10  envelope at that largest input -> 202; one base64 quantum (3 input bytes) more -> rejected
 11  the registry accepts max_input_bytes far above that bound (no ceiling): reported, not hidden
Exit code 0 only if every check passed (check 11 is informational and never fails the run).
"""
import base64
import json
import os
import subprocess
import sys
import uuid

import boto3
from botocore.exceptions import ClientError

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
params = json.load(open(os.environ.get("DEPLOY_PARAMS", os.path.join(ROOT, "deploy", "params.json"))))
REGION = params["region"]
HERMIT = boto3.Session(profile_name=params["accounts"]["hermit"]["profile"], region_name=REGION)
ACCT = params["accounts"]["hermit"]["accountId"]
ROLE = f"arn:aws:iam::{ACCT}:role/hermit-t139-sts-limits"
cp = {o["OutputKey"]: o["OutputValue"] for o in HERMIT.client("cloudformation")
      .describe_stacks(StackName="HermitControlPlane")["Stacks"][0]["Outputs"]}
BUCKET = cp["OutputBucketName"]
# Any pure function works; the hook is idempotent and reads nothing. Payloads are inert filler.
sts = HERMIT.client("sts")
lam = HERMIT.client("lambda")
HOOK_FN = next(f["FunctionName"] for f in lam.list_functions()["Functions"]
               if f["FunctionName"].startswith("HermitControlPlane-Hook"))
RUN = uuid.uuid4().hex[:12]
MAX_POLICY_CHARS = 2048
LIMIT = 1048576  # asserted by check 8; the sizes below derive from it
results = []


def record(name, ok, detail):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def policy_of(n):
    """Compact policy of exactly n characters, padded through the Sid."""
    doc = '{"Version":"2012-10-17","Statement":[{"Sid":"%s","Effect":"Allow","Action":"s3:PutObject",' \
          '"Resource":"arn:aws:s3:::%s/outputs/screenshot/*"}]}' % ("%s", BUCKET)
    pad = n - len(doc % "")
    assert pad >= 0
    p = doc % ("A" * pad)
    assert len(p) == n
    return p


def assume(policy=None, tags=None):
    kw = dict(RoleArn=ROLE, RoleSessionName=f"t139-{RUN}", DurationSeconds=900)
    if policy is not None:
        kw["Policy"] = policy
    if tags:
        kw["Tags"] = [{"Key": k, "Value": v} for k, v in tags]
    try:
        r = sts.assume_role(**kw)
        return True, r
    except ClientError as e:
        return False, e.response["Error"]["Code"]


def max_tags(n):
    return [(f"{i:03d}".ljust(128, "k"), "v" * 256) for i in range(n)]


def cvm_tags():
    return [("tenant_id", str(uuid.uuid4())), ("task_type", "screenshot")]


def sts_checks():
    ok, r = assume(policy_of(MAX_POLICY_CHARS))
    record("1 policy of 2048 chars accepted", ok, "accepted" if ok else r)
    ok, r = assume(policy_of(MAX_POLICY_CHARS + 1))
    record("2 policy of 2049 chars rejected", (not ok) and r == "ValidationError", f"result={r if not ok else 'accepted'}")
    ok, r = assume(policy_of(MAX_POLICY_CHARS), cvm_tags())
    size = r["PackedPolicySize"] if ok else "-"
    record("3 CVM-shaped session (2048-char policy + 2 tags) accepted", ok, f"PackedPolicySize={size}%" if ok else r)
    a, _ = assume(tags=[(f"k{i}", "v") for i in range(50)])
    b, rb = assume(tags=[(f"k{i}", "v") for i in range(51)])
    record("4a 50 tags accepted, 51 rejected", a and (not b) and rb == "ValidationError", f"50={a} 51={'accepted' if b else rb}")
    pairs = [(("k" * 128, "v"), True), (("k" * 129, "v"), False), (("k", "v" * 256), True), (("k", "v" * 257), False)]
    got = [assume(tags=[kv])[0] for kv, _ in pairs]
    record("4b tag key 128 / value 256 accepted, 129 / 257 rejected", got == [w for _, w in pairs], f"results={got}")
    # 5: the largest request the CVM's own lint admits: 2048 chars incl. the reserved grant, 48 hook tags.
    ok, r = assume(policy_of(MAX_POLICY_CHARS), max_tags(48) + cvm_tags())
    record("5 lint-maximal policy + 48 max-size hook tags + 2 CVM tags fails closed (PackedPolicyTooLarge)",
           (not ok) and r == "PackedPolicyTooLarge", f"result={r if not ok else 'accepted'}")
    # 6: bisect the number of max-size hook tags at a 2048-char policy.
    lo, hi, at_lo = 0, 48, None
    while lo < hi:
        mid = (lo + hi + 1) // 2
        ok, r = assume(policy_of(MAX_POLICY_CHARS), max_tags(mid) + cvm_tags())
        if ok:
            lo, at_lo = mid, r["PackedPolicySize"]
        else:
            hi = mid - 1
    ok_n, r_n = assume(policy_of(MAX_POLICY_CHARS), max_tags(lo + 1) + cvm_tags())
    record("6 packed-size boundary found (n max-size hook tags accepted, n+1 PackedPolicyTooLarge)",
           (not ok_n) and r_n == "PackedPolicyTooLarge" and lo >= 0,
           f"n={lo} accepted (PackedPolicySize={at_lo}%), n+1={lo + 1} -> {r_n if not ok_n else 'accepted'}")


def cargo_checks():
    out = subprocess.run(["cargo", "test", "--quiet", "--locked", "-p", "hermit-hooks", "-p", "hermit-cvm"],
                         cwd=ROOT, capture_output=True, text=True)
    passed = sum(int(x) for x in __import__("re").findall(r"(\d+) passed", out.stdout))
    record("7 Rust unit tests for the CVM size checks (hermit-hooks, hermit-cvm)",
           out.returncode == 0 and passed > 0, f"{passed} tests passed" if out.returncode == 0 else out.stdout[-400:])


def invoke_async(n):
    head, tail = b'{"t139_filler":"', b'"}'
    payload = head + b"x" * (n - len(head) - len(tail)) + tail
    assert len(payload) == n
    try:
        r = lam.invoke(FunctionName=HOOK_FN, InvocationType="Event", Payload=payload)
        return r["StatusCode"]
    except ClientError as e:
        return e.response["Error"]["Code"]


def envelope_overhead(objects, with_creds, label):
    prefix = f"outputs/screenshot/t139-{RUN}-{label}/"
    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "s3:PutObject",
        "Resource": f"arn:aws:s3:::{BUCKET}/{prefix}*"}]}, separators=(",", ":"))
    ok, r = assume(policy, cvm_tags())
    assert ok, r
    c = r["Credentials"]
    env = dict(os.environ, AWS_ACCESS_KEY_ID=c["AccessKeyId"], AWS_SECRET_ACCESS_KEY=c["SecretAccessKey"],
               AWS_SESSION_TOKEN=c["SessionToken"], SESSION_EXPIRES_AT=str(int(c["Expiration"].timestamp())),
               BUCKET=BUCKET, REGION=REGION, TASK_TYPE="screenshot", OBJECTS=str(objects),
               WITH_CREDENTIALS="1" if with_creds else "0")
    out = subprocess.run(["cargo", "run", "--quiet", "--locked", "-p", "hermit-cvm", "--example", "a78_envelope_size"],
                         cwd=ROOT, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"envelope example failed: {out.stderr}")
    return json.loads(out.stdout)["overhead_bytes"]


def b64_len(n):
    return 4 * -(-n // 3)


def lambda_checks():
    under, over = invoke_async(LIMIT), invoke_async(LIMIT + 1)
    record("8 async payload: exactly 1 MiB accepted (202), +1 byte rejected",
           under == 202 and over == "RequestEntityTooLargeException", f"{LIMIT}B -> {under}; {LIMIT + 1}B -> {over}")
    shapes = [("screenshot shape: presigned, 2 objects, no creds", 2, False),
              ("presigned, 2 objects + scoped credentials", 2, True),
              ("presigned, 20 objects + scoped credentials", 20, True)]
    worst = 0
    print("   measured envelope overhead (JSON bytes with empty input; real presigning, real STS token):")
    for i, (name, objects, creds) in enumerate(shapes):
        ov = envelope_overhead(objects, creds, f"s{i}")
        worst = max(worst, ov)
        n_max = (LIMIT - ov) // 4 * 3
        print(f"   - {name}: overhead={ov}B, largest inline input within the limit={n_max}B")
    ov = envelope_overhead(2, False, "edge")
    n_max = (LIMIT - ov) // 4 * 3
    fit = ov + b64_len(n_max)
    # Keep the envelope's real overhead, using inert filler of the exact size.
    r_fit, r_over = invoke_async(fit), invoke_async(ov + b64_len(n_max + 3))
    record("9/10 screenshot envelope at the largest input that fits -> 202; one base64 quantum more -> rejected",
           fit <= LIMIT and r_fit == 202 and r_over == "RequestEntityTooLargeException",
           f"input={n_max}B envelope={fit}B -> {r_fit}; input={n_max + 3}B envelope={ov + b64_len(n_max + 3)}B -> {r_over}")
    # The shipped screenshot task type allows 4096 bytes: it must sit far below the bound.
    reg = json.load(open(os.path.join(ROOT, "deploy", "verify", "registry.json")))
    configured = max(t["max_input_bytes"] for t in reg["task_types"])
    record("9b configured max_input_bytes (deployed registry) keeps the envelope within the limit",
           ov + b64_len(configured) <= LIMIT, f"max_input_bytes={configured}B -> envelope={ov + b64_len(configured)}B of {LIMIT}B")
    return worst, n_max


def registry_ceiling(n_bound):
    reg = json.load(open(os.path.join(ROOT, "deploy", "verify", "registry.json")))
    reg["task_types"][0]["max_input_bytes"] = n_bound + 3 * 1000
    path = f"/tmp/a78-registry-{RUN}.json"
    json.dump(reg, open(path, "w"))
    out = subprocess.run(["cargo", "run", "--quiet", "--locked", "-p", "hermit-registry", "--example", "a78_validate", path],
                         cwd=ROOT, capture_output=True, text=True)
    res = json.loads(out.stdout)
    print(f"[INFO] 11 registry with max_input_bytes={n_bound + 3000} (above the {n_bound}B bound): valid={res['valid']} {res['errors']}")
    return res["valid"]


def main():
    print(f"region={REGION} role={ROLE} bucket={BUCKET} lambda={HOOK_FN} run={RUN}")
    sts_checks()
    cargo_checks()
    _worst, n_max = lambda_checks()
    registry_ceiling(n_max)
    bad = results.count(False)
    print(f"\n{len(results) - bad}/{len(results)} checks passed")
    sys.exit(1 if bad else 0)


main()
