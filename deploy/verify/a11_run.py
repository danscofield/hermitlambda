#!/usr/bin/env python3
"""Deployed test for Assumption A-11 (task 13.2; R-OUT-07, R-OUT-08).

Presigned POST through the tenant VPC's S3 gateway endpoint, against the real hermit output bucket.
Each POST is a multipart/form-data request sent from `A10Probe` (a Lambda in the tenant VPC), so it
passes the bucket's `aws:SourceVpce` condition. POST policies are signed by the real Rust code
(`hermit_cvm::presign::build_post`, via crates/cvm/examples/a11_sign_post.rs) with a scoped STS
session from `A10Signer`, narrowed by a session policy to `outputs/screenshot/<run>-*/*`.

Task A: exact key `<prefix>screenshot.png`, content-length-range 1..1024, Content-Type image/png.
  1. in-bounds upload (200 bytes, right key, right type)           -> 204, object stored
  2. oversized upload (2048 bytes)                                  -> 400 EntityTooLarge, not stored
  3. empty upload (0 bytes, below the minimum)                      -> 400 EntityTooSmall, not stored
  4. wrong content type field (text/html)                           -> 403 policy condition, not stored
  5. content type field omitted                                     -> 403 policy condition, not stored
  6. other key inside the same prefix (exact-key policy)            -> 403 policy condition, not stored
Task B: key prefix `<prefix>`, range 1..1024, Content-Type image/png (tenant picks the key).
  7. key under the prefix                                           -> 204, object stored
  8. key under another task's prefix                                -> 403 policy condition, not stored
  9. key outside outputs/ entirely                                  -> 403 policy condition, not stored
Builder and IAM layers:
 10. build_post refuses a prefix outside the session's scope        -> builder error
 11. botocore POST with no key condition, key outside the session's
     scope (the CVM builder would never issue it)                   -> 403 AccessDenied from IAM
         (session policy), not from a policy condition

Prerequisites (see docs/deployed-verification.md): HermitControlPlane, ScreenshotTenant, A10Signer
(hermit) and A10Probe (sandbox) deployed; deploy/params.json; cargo; boto3. Test keys are unique per
run (`a11-<run>-*`) and nothing is torn down. Exit code 0 only if every check passed.
"""
import json
import os
import subprocess
import sys
import uuid

import boto3
from botocore.config import Config

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
params = json.load(open(os.environ.get("DEPLOY_PARAMS", os.path.join(ROOT, "deploy", "params.json"))))
REGION = params["region"]
HERMIT = boto3.Session(profile_name=params["accounts"]["hermit"]["profile"], region_name=REGION)
SANDBOX = boto3.Session(profile_name=params["accounts"]["sandbox"]["profile"], region_name=REGION)


def outputs(session, stack):
    d = session.client("cloudformation").describe_stacks(StackName=stack)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in d["Outputs"]}


cp = outputs(HERMIT, "HermitControlPlane")
BUCKET = cp["OutputBucketName"]
SIGNER_ROLE = outputs(HERMIT, "A10Signer")["SignerRoleArn"]
PROBE_FN = outputs(SANDBOX, "A10Probe")["ProbeFunctionName"]
RUN = uuid.uuid4().hex[:12]
S3 = HERMIT.client("s3")
results = []


def task_session(label):
    prefix = f"outputs/screenshot/a11-{RUN}-{label}/"
    policy = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Allow", "Action": "s3:PutObject",
                             "Resource": f"arn:aws:s3:::{BUCKET}/{prefix}*"}]}
    c = HERMIT.client("sts").assume_role(RoleArn=SIGNER_ROLE, RoleSessionName=f"a11-{label}",
                                         DurationSeconds=900, Policy=json.dumps(policy))["Credentials"]
    return prefix, c


def rust_post(prefix, c, mode, key, min_bytes, max_bytes, content_type, scoped_prefix=None):
    env = dict(os.environ, AWS_ACCESS_KEY_ID=c["AccessKeyId"], AWS_SECRET_ACCESS_KEY=c["SecretAccessKey"],
               AWS_SESSION_TOKEN=c["SessionToken"], SESSION_EXPIRES_AT=str(int(c["Expiration"].timestamp())),
               BUCKET=BUCKET, REGION=REGION, SCOPED_PREFIX=scoped_prefix or prefix, KEY_MODE=mode, KEY=key,
               MIN_BYTES=str(min_bytes), MAX_BYTES=str(max_bytes), CONTENT_TYPE=content_type or "")
    out = subprocess.run(["cargo", "run", "--quiet", "--locked", "-p", "hermit-cvm", "--example", "a11_sign_post"],
                         cwd=ROOT, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        return None, out.stderr.strip()
    return json.loads(out.stdout), ""


def multipart(fields, size, file_type="image/png"):
    """Body as text; every byte is ASCII so the probe's UTF-8 string body is byte-exact."""
    b = "----a11" + uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n')
    # the file part must be last
    parts.append(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="f.png"\r\n'
                 f'Content-Type: {file_type}\r\n\r\n{"x" * size}\r\n--{b}--\r\n')
    return {"Content-Type": f"multipart/form-data; boundary={b}"}, "".join(parts)


def post(url, fields, size, file_type="image/png"):
    headers, body = multipart(fields, size, file_type)
    r = SANDBOX.client("lambda").invoke(
        FunctionName=PROBE_FN,
        Payload=json.dumps({"url": url, "method": "POST", "headers": headers, "body": body}).encode())
    payload = json.loads(r["Payload"].read())
    if r.get("FunctionError"):
        raise SystemExit(f"probe function error: {payload}")
    return payload


def head(key):
    try:
        h = S3.head_object(Bucket=BUCKET, Key=key)
        return h["ContentLength"], h.get("ContentType")
    except Exception:  # noqa: BLE001
        return None


def record(name, ok, detail):
    results.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def code(body):
    import re
    m = re.search(r"<Code>(.*?)</Code>", body or "")
    msg = re.search(r"<Message>(.*?)</Message>", body or "")
    return f"{m.group(1) if m else ''} {msg.group(1)[:140] if msg else ''}".strip()


def expect_rejected(name, r, status, key, want=""):
    ok = r.get("status") == status and want in r.get("body", "") and head(key) is None
    record(name, ok, f"status={r.get('status')} {code(r.get('body'))} {r.get('error', '')} stored={head(key) is not None}")


def main():
    print(f"bucket={BUCKET} region={REGION} probe={PROBE_FN} run={RUN}")
    print("signing: hermit_cvm::presign::build_post (Rust); botocore only for check 11")

    # ---- Task A: exact key
    pa, ca = task_session("a")
    key_a = pa + "screenshot.png"
    spec, err = rust_post(pa, ca, "exact", key_a, 1, 1024, "image/png")
    if spec is None:
        raise SystemExit(f"signing failed: {err}")
    url, f = spec["url"], spec["fields"]
    r = post(url, f, 200)
    stored = head(key_a)
    record("1 in-bounds upload to the exact key succeeds (204)",
           r.get("status") == 204 and stored == (200, "image/png"),
           f"status={r.get('status')} {code(r.get('body'))} {r.get('error', '')} stored={stored}")

    for label, size in (("2 oversized upload (2048 > 1024) rejected", 2048), ("3 empty upload (0 < 1) rejected", 0)):
        # a fresh exact-key spec per attempt, so a stored object from check 1 cannot mask the result
        key = pa + f"case{label[0]}.png"
        s, err = rust_post(pa, ca, "exact", key, 1, 1024, "image/png")
        rr = post(s["url"], s["fields"], size)
        expect_rejected(label + " (400)", rr, 400, key, "EntityTooLarge" if size else "EntityTooSmall")

    key = pa + "case4.png"
    s, _ = rust_post(pa, ca, "exact", key, 1, 1024, "image/png")
    expect_rejected("4 wrong Content-Type field (text/html) rejected (403)",
                    post(s["url"], dict(s["fields"], **{"Content-Type": "text/html"}), 100, "text/html"), 403, key,
                    "Policy Condition failed")
    key = pa + "case5.png"
    s, _ = rust_post(pa, ca, "exact", key, 1, 1024, "image/png")
    nof = {k: v for k, v in s["fields"].items() if k != "Content-Type"}
    expect_rejected("5 Content-Type field omitted rejected (403)", post(s["url"], nof, 100), 403, key,
                    "Policy Condition failed")
    key = pa + "case6.png"
    s, _ = rust_post(pa, ca, "exact", pa + "allowed.png", 1, 1024, "image/png")
    expect_rejected("6 other key inside the prefix, exact-key policy, rejected (403)",
                    post(s["url"], dict(s["fields"], key=key), 100), 403, key, "Policy Condition failed")

    # ---- Task B: key prefix
    pb, cb = task_session("b")
    sp, err = rust_post(pb, cb, "prefix", pb, 1, 1024, "image/png")
    if sp is None:
        raise SystemExit(f"signing failed: {err}")
    key7 = pb + "sub/tenant-chosen.png"
    r = post(sp["url"], dict(sp["fields"], key=key7), 300)
    stored = head(key7)
    record("7 key under the prefix succeeds (204)", r.get("status") == 204 and stored == (300, "image/png"),
           f"status={r.get('status')} {code(r.get('body'))} {r.get('error', '')} stored={stored}")
    pc = f"outputs/screenshot/a11-{RUN}-other/"
    key8 = pc + "x.png"
    expect_rejected("8 key under another task's prefix rejected (403)", post(sp["url"], dict(sp["fields"], key=key8), 100),
                    403, key8, "Policy Condition failed")
    key9 = f"results/screenshot/a11-{RUN}/x.png"
    expect_rejected("9 key outside outputs/ rejected (403)", post(sp["url"], dict(sp["fields"], key=key9), 100),
                    403, key9, "Policy Condition failed")

    # ---- Builder and IAM layers
    s10, err10 = rust_post(pb, cb, "prefix", "outputs/screenshot/", 1, 1024, "image/png")
    record("10 build_post refuses a prefix outside the session scope", s10 is None and "outside" in err10,
           f"builder error: {err10!r}")
    key11 = pc + "iam.png"
    s3c = boto3.Session(aws_access_key_id=cb["AccessKeyId"], aws_secret_access_key=cb["SecretAccessKey"],
                        aws_session_token=cb["SessionToken"], region_name=REGION).client(
        "s3", config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}))
    bp = s3c.generate_presigned_post(BUCKET, key11, ExpiresIn=600)  # no content or key conditions beyond the key
    r11 = post(bp["url"], bp["fields"], 100)
    record("11 broad POST outside the session scope is denied by IAM (403 AccessDenied)",
           r11.get("status") == 403 and head(key11) is None and "AccessDenied" in r11.get("body", "")
           and "Policy Condition" not in r11.get("body", ""),
           f"status={r11.get('status')} {code(r11.get('body'))}")

    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
