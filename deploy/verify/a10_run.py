#!/usr/bin/env python3
"""Deployed test for Assumption A-10 (task 13.1; R-OUT-09, R-TEN-04).

Create-if-absent through a presigned target, against the real hermit output bucket, with the
PUT made from a Lambda inside the sandbox tenant VPC (through its S3 gateway endpoint).

The claim URL is signed by the real Rust code (`hermit_cvm::presign::build_claim`, via
crates/cvm/examples/a10_sign_claim.rs) with a scoped STS session. Checks:

  1. first claim PUT (If-None-Match: * sent)                      -> 200
  2. second PUT to the same claim URL                              -> 412 or 409
     and the object is unchanged (same ETag)
  3. PUT to a URL signed WITHOUT If-None-Match, no header          -> 403 (bucket policy)
  4. same key, URL signed with If-None-Match, header sent          -> 200 (so 3 is the policy, not
                                                                     the path, principal or endpoint)
  5. control: URL signed without If-None-Match, key is not _started -> 200
  6. claim URL, header omitted from the request                    -> 403 SignatureDoesNotMatch
                                                                     (the signature binds the header)

Prerequisites (see docs/deployed-verification.md): stacks HermitControlPlane, ScreenshotTenant,
A10Signer (hermit) and A10Probe (sandbox) deployed; deploy/params.json; cargo; boto3.
Exit code 0 only if every check passed. Nothing is torn down.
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
signer = outputs(HERMIT, "A10Signer")
probe = outputs(SANDBOX, "A10Probe")
BUCKET = cp["OutputBucketName"]
SIGNER_ROLE = signer["SignerRoleArn"]
PROBE_FN = probe["ProbeFunctionName"]
RUN = uuid.uuid4().hex[:12]
results = []


def task_session(label):
    """Scoped session: the signer role narrowed by a session policy to one task prefix."""
    prefix = f"outputs/screenshot/a10-{RUN}-{label}/"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject",
                       "Resource": f"arn:aws:s3:::{BUCKET}/{prefix}*"}],
    }
    c = HERMIT.client("sts").assume_role(
        RoleArn=SIGNER_ROLE, RoleSessionName=f"a10-{label}", DurationSeconds=900, Policy=json.dumps(policy))["Credentials"]
    return prefix, c


def rust_claim_url(prefix, c):
    env = dict(os.environ, AWS_ACCESS_KEY_ID=c["AccessKeyId"], AWS_SECRET_ACCESS_KEY=c["SecretAccessKey"],
               AWS_SESSION_TOKEN=c["SessionToken"], SESSION_EXPIRES_AT=str(int(c["Expiration"].timestamp())),
               BUCKET=BUCKET, REGION=REGION, SCOPED_PREFIX=prefix)
    out = subprocess.run(["cargo", "run", "--quiet", "--locked", "-p", "hermit-cvm", "--example", "a10_sign_claim"],
                         cwd=ROOT, env=env, capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"signing failed: {out.stderr}")
    return json.loads(out.stdout)["url"]


def boto_put_url(key, c, if_none_match):
    """URL signed by botocore (not the CVM code), to build requests the CVM never issues."""
    s3 = boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                       aws_session_token=c["SessionToken"], region_name=REGION).client(
        "s3", config=Config(signature_version="s3v4", s3={"addressing_style": "virtual"}))
    p = {"Bucket": BUCKET, "Key": key}
    if if_none_match:
        p["IfNoneMatch"] = "*"
    return s3.generate_presigned_url("put_object", Params=p, ExpiresIn=600, HttpMethod="PUT")


def put(url, headers=None, body=""):
    r = SANDBOX.client("lambda").invoke(
        FunctionName=PROBE_FN,
        Payload=json.dumps({"url": url, "method": "PUT", "headers": headers or {}, "body": body}).encode())
    payload = json.loads(r["Payload"].read())
    if r.get("FunctionError"):
        raise SystemExit(f"probe function error: {payload}")
    return payload


def record(name, ok, detail):
    results.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}: {detail}")


def head_etag(key):
    try:
        return HERMIT.client("s3").head_object(Bucket=BUCKET, Key=key)["ETag"]
    except Exception as e:  # noqa: BLE001
        return f"<{type(e).__name__}>"


def main():
    print(f"bucket={BUCKET} region={REGION} probe={PROBE_FN} run={RUN}")
    print("signing: hermit_cvm::presign::build_claim (Rust); botocore only for checks 3-5")
    print("NOTE: the 8 HermitControlPlane Lambdas are NON-FUNCTIONAL stubs (deploy/stub-lambdas). This test")
    print("      exercises only the real bucket, bucket policy, tenant VPC/S3 endpoint and the Rust signer;")
    print("      the A10Signer role stands in for the CVM's scoped task session.")

    # 1 and 2: claim, then claim again.
    prefix, c = task_session("claim")
    url = rust_claim_url(prefix, c)
    key = prefix + "_started"
    sent = {"If-None-Match": "*"}
    r1 = put(url, sent)
    record("1 first claim PUT succeeds", r1.get("status") == 200, f"status={r1.get('status')} {r1.get('error', '')}{r1.get('body', '')[:200]}")
    etag1 = head_etag(key)
    r2 = put(url, sent, body="overwrite attempt")  # different body, so an overwrite changes the ETag
    record("2 second claim PUT fails with 412/409", r2.get("status") in (412, 409), f"status={r2.get('status')} {r2.get('body', '')[:200]}")
    etag2 = head_etag(key)
    record("2b claim object unchanged after second PUT", etag1 == etag2 and not etag1.startswith("<"), f"etag {etag1} -> {etag2}")

    # 3 and 4: URL signed without If-None-Match on a _started key.
    prefix_b, cb = task_session("nomatch")
    key_b = prefix_b + "_started"
    r3 = put(boto_put_url(key_b, cb, if_none_match=False))
    # The signer session allows PutObject on this prefix, so a 403 here must come from the
    # bucket policy's explicit deny (DenyStartedWithoutIfNoneMatch).
    deny = "explicit deny in a resource-based policy" in r3.get("body", "")
    record("3 PUT without If-None-Match to _started is denied (403) by the bucket policy",
           r3.get("status") == 403 and deny, f"status={r3.get('status')} explicit_resource_policy_deny={deny}")
    r4 = put(boto_put_url(key_b, cb, if_none_match=True), sent)
    record("4 same key with signed If-None-Match succeeds", r4.get("status") == 200, f"status={r4.get('status')} {r4.get('body', '')[:200]}")

    # 5: control, non-claim key, no header.
    r5 = put(boto_put_url(prefix_b + "other.txt", cb, if_none_match=False))
    record("5 control: PUT without header to a non-_started key succeeds", r5.get("status") == 200, f"status={r5.get('status')} {r5.get('body', '')[:200]}")

    # 6: CVM claim URL, header omitted.
    prefix_c, cc = task_session("nohdr")
    r6 = put(rust_claim_url(prefix_c, cc))
    record("6 claim URL without the signed header is rejected (403)", r6.get("status") == 403 and "SignatureDoesNotMatch" in r6.get("body", ""), f"status={r6.get('status')} {r6.get('body', '')[:200]}")

    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
