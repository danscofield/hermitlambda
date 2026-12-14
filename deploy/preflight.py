#!/usr/bin/env python3
"""Deployment preflight (R-TOP-01, R-REG-04).

Checks, against the parameter file shared with the CDK apps (deploy/params.ts):
  1. every profile resolves (STS GetCallerIdentity) to its expected account ID;
  2. the region supports Lambda tenant isolation, by creating a throwaway PER_TENANT function
     in the probe account, confirming TenancyConfig on read-back, and deleting it.

Nothing calls AWS unless --live is passed. Without --live the script only validates the
parameter file and prints what it would do. Region precedence: --region, DEPLOY_REGION,
the file's "region", then us-west-2. An unsupported region fails the check however it was set.

Exit codes: 0 ok, 1 check failed, 2 bad parameters.
"""
import argparse
import io
import json
import os
import sys
import uuid
import zipfile

DEFAULT_REGION = "us-west-2"
ROLES = ("hermit", "sandbox", "client")


class ParamError(Exception):
    pass


def load_params(path, region_override=None):
    try:
        with open(path) as f:
            raw = json.load(f)
    except (OSError, ValueError) as e:
        raise ParamError(f"cannot read {path}: {e}")
    return parse_params(raw, region_override)


def parse_params(raw, region_override=None):
    accounts = {}
    for role in ROLES:
        a = (raw.get("accounts") or {}).get(role) or {}
        acct = str(a.get("accountId", ""))
        if len(acct) != 12 or not acct.isdigit() or not a.get("profile"):
            raise ParamError(f"accounts.{role} needs a 12-digit accountId and a profile")
        accounts[role] = {"accountId": acct, "profile": str(a["profile"])}
    pf = raw.get("preflight") or {}
    probe = pf.get("probeAccount", "sandbox")
    if probe not in ROLES:
        raise ParamError(f"preflight.probeAccount must be one of {', '.join(ROLES)}")
    return {
        "region": region_override or raw.get("region") or DEFAULT_REGION,
        "accounts": accounts,
        "probeAccount": probe,
        "probeRoleArn": pf.get("probeRoleArn"),
    }


def check_accounts(params, sts_for_profile):
    """sts_for_profile(profile, region) -> client with get_caller_identity()."""
    errors = []
    for role in ROLES:
        a = params["accounts"][role]
        try:
            actual = sts_for_profile(a["profile"], params["region"]).get_caller_identity()["Account"]
        except Exception as e:  # credentials missing, expired, unknown profile
            errors.append(f"profile '{a['profile']}' ({role}): cannot resolve identity: {e}")
            continue
        if actual != a["accountId"]:
            errors.append(
                f"profile '{a['profile']}' ({role}) resolves to account {actual}, "
                f"expected {a['accountId']}"
            )
    return errors


def _is_unsupported(err):
    code = getattr(err, "response", {}).get("Error", {}).get("Code", "")
    msg = str(err)
    if "Unknown parameter" in msg:  # SDK model lacks TenancyConfig
        return True
    return code in ("ValidationException", "InvalidParameterValueException", "UnknownOperationException") \
        and "tenan" in msg.lower()


def _probe_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.js", "exports.handler = async () => ({});\n")
    return buf.getvalue()


def check_region_tenant_isolation(params, lambda_for_profile):
    """Create a throwaway PER_TENANT function, verify read-back, always delete it."""
    region = params["region"]
    role = params["probeAccount"]
    if not params.get("probeRoleArn"):
        return [f"preflight.probeRoleArn is required for the live region check ({role} account)"]
    lam = lambda_for_profile(params["accounts"][role]["profile"], region)
    name = f"hermit-preflight-{uuid.uuid4().hex[:12]}"
    created = False
    try:
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="nodejs22.x",
                Role=params["probeRoleArn"],
                Handler="index.handler",
                Code={"ZipFile": _probe_zip()},
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                Description="hermitlambda preflight probe; safe to delete",
            )
            created = True
        except Exception as e:
            if _is_unsupported(e):
                return [f"region {region} does not support Lambda tenant isolation: {e}"]
            return [f"region {region}: tenant isolation probe was inconclusive: {e}"]
        try:
            mode = (lam.get_function_configuration(FunctionName=name).get("TenancyConfig") or {}).get(
                "TenantIsolationMode"
            )
        except Exception as e:
            return [f"region {region}: could not read back probe function: {e}"]
        if mode != "PER_TENANT":
            return [f"region {region} created the probe without tenant isolation (got {mode!r})"]
        return []
    finally:
        if created:
            try:
                lam.delete_function(FunctionName=name)
            except Exception as e:
                print(f"WARNING: could not delete probe function {name} in {region}: {e}", file=sys.stderr)


def run(params, sts_for_profile, lambda_for_profile):
    return check_accounts(params, sts_for_profile) + check_region_tenant_isolation(params, lambda_for_profile)


def _boto_client(service):
    def make(profile, region):
        import boto3
        return boto3.Session(profile_name=profile, region_name=region).client(service)
    return make


def main(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--params", default=os.environ.get("DEPLOY_PARAMS", os.path.join(here, "params.json")))
    ap.add_argument("--region", default=os.environ.get("DEPLOY_REGION"))
    ap.add_argument("--live", action="store_true",
                    help="opt in to real AWS calls (STS identity checks and a throwaway Lambda function)")
    args = ap.parse_args(argv)
    try:
        params = load_params(args.params, args.region)
    except ParamError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    print(f"region={params['region']} accounts=" +
          ", ".join(f"{r}:{params['accounts'][r]['accountId']}({params['accounts'][r]['profile']})" for r in ROLES))
    if not args.live:
        print("Dry run: parameters are valid. Re-run with --live to call AWS.")
        return 0
    errors = run(params, _boto_client("sts"), _boto_client("lambda"))
    for e in errors:
        print(f"FAIL: {e}", file=sys.stderr)
    if not errors:
        print("OK: profiles match expected accounts and the region supports tenant isolation.")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
