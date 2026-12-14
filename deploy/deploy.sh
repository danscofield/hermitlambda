#!/usr/bin/env bash
# Per-account deployment driver (task 12.7; R-TOP-01, R-TOP-02, R-API-13).
#
# SAFE BY DEFAULT: every command is printed and NOT run. Set EXECUTE=1 to run them.
# Account IDs, profiles, and region come from the parameter file (deploy/params.json, see
# deploy/params.example.json); nothing is hard-coded here.
#
# Usage: deploy/deploy.sh <step>
#   preflight   region + profile/account check (12.5); dry run unless LIVE=1
#   proxy-image build the proxy image in CodeBuild (no local Docker)  [profile: sandbox]
#   sandbox     (1) tenant stack + PrivateLink endpoint service      [profile: sandbox]
#   hermit      (2) control plane                                    [profile: hermit]
#   caller      (3) caller roles in the hermit account               [profile: hermit]
#   client      (4) print how to call the API from the client account [profile: client/default]
#   teardown    caller -> hermit -> sandbox (reverse order)
#
# Required environment, per step (see docs/deployment.md for where each value comes from):
#   sandbox : ALLOWED_DOMAINS, HERMIT_OUTPUT_BUCKET_ARN, HERMIT_INVOKER_ROLE_ARNS (dispatcher,streamer)
#   hermit  : REGISTRY_FILE, TENANT_VPCE_ID
#   caller  : API_ID, CALLER_TASK_TYPES
# Optional: PROXY_IMAGE_URI (skip the local Docker build), DEPLOY_PARAMS (default deploy/params.json), ALERT_EMAIL, CANARY_BASELINE, LAMBDA_DIR.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export DEPLOY_PARAMS="${DEPLOY_PARAMS:-$ROOT/deploy/params.json}"
[ -f "$DEPLOY_PARAMS" ] || { echo "missing $DEPLOY_PARAMS (copy deploy/params.example.json)" >&2; exit 2; }

# Read values from the parameter file with python (already required by preflight).
param() { python3 - "$DEPLOY_PARAMS" "$1" <<'PY'
import json, os, sys
p = json.load(open(sys.argv[1])); k = sys.argv[2]
a = p["accounts"]
v = {"region": os.environ.get("DEPLOY_REGION") or p.get("region") or "us-west-2",
     **{f"{r}_profile": a[r]["profile"] for r in a}, **{f"{r}_account": a[r]["accountId"] for r in a}}[k]
print(v)
PY
}
REGION="$(param region)"
HERMIT_PROFILE="$(param hermit_profile)"
SANDBOX_PROFILE="$(param sandbox_profile)"
need() { for v in "$@"; do [ -n "${!v:-}" ] || { echo "missing env var $v" >&2; exit 2; }; done; }

run() {
  printf '+'; printf ' %q' "$@"; printf '\n'
  if [ "${EXECUTE:-0}" = "1" ]; then "$@"; fi
}
cdk() { # cdk <dir> <profile> <args...>; the region and account come from the profile and params
  local dir="$1" profile="$2"; shift 2
  ( cd "$ROOT/$dir" && AWS_REGION="$REGION" CDK_DEFAULT_REGION="$REGION" run npx cdk "$@" --profile "$profile" )
}

step_preflight() {
  if [ "${LIVE:-0}" = "1" ]; then
    python3 "$ROOT/deploy/preflight.py" --params "$DEPLOY_PARAMS" --live
  else
    python3 "$ROOT/deploy/preflight.py" --params "$DEPLOY_PARAMS"   # dry run: validates the file only
  fi
}
step_proxy_image() { # build the proxy image in CodeBuild so no local Docker is needed (12.15)
  ( cd "$ROOT/examples/screenshot-tenant" && AWS_REGION="$REGION" CDK_DEFAULT_REGION="$REGION" \
      run npx cdk deploy ProxyImageBuild --app "npx tsx infra/bin/proxy-image.ts" --profile "$SANDBOX_PROFILE" )
  run "$ROOT/deploy/build-proxy-image.sh"
}
step_sandbox() {
  need ALLOWED_DOMAINS HERMIT_OUTPUT_BUCKET_ARN HERMIT_INVOKER_ROLE_ARNS
  local hermit_account; hermit_account="$(param hermit_account)"
  local args=(-c "hermitAccountId=$hermit_account" -c "hermitOutputBucketArn=$HERMIT_OUTPUT_BUCKET_ARN"
              -c "hermitInvokerRoleArns=$HERMIT_INVOKER_ROLE_ARNS" -c "allowedDomains=$ALLOWED_DOMAINS"
              -c "network=${NETWORK:-egress-filtered}")
  [ -z "${PROXY_IMAGE_URI:-}" ] || args+=(-c "proxyImageUri=$PROXY_IMAGE_URI")
  [ -z "${ALERT_EMAIL:-}" ] || args+=(-c "alertEmail=$ALERT_EMAIL")
  [ -z "${CANARY_BASELINE:-}" ] || args+=(-c "canaryBaseline=$CANARY_BASELINE")
  [ -z "${RESERVED_CONCURRENCY:-}" ] || args+=(-c "reservedConcurrency=$RESERVED_CONCURRENCY")
  cdk examples/screenshot-tenant "$SANDBOX_PROFILE" deploy ScreenshotTenant "${args[@]}"
  echo "Record outputs FunctionArn, S3EndpointId, ProxyEndpointServiceName (aws cloudformation describe-stacks --stack-name ScreenshotTenant --profile $SANDBOX_PROFILE)."
}
step_hermit() {
  need REGISTRY_FILE TENANT_VPCE_ID
  local args=(-c "registryFile=$REGISTRY_FILE" -c "tenantVpceId=$TENANT_VPCE_ID" -c "paramsFile=$DEPLOY_PARAMS")
  [ -z "${LAMBDA_DIR:-}" ] || args+=(-c "lambdaDir=$LAMBDA_DIR")
  cdk infra "$HERMIT_PROFILE" deploy HermitControlPlane "${args[@]}"
}
step_caller() {
  need API_ID CALLER_TASK_TYPES REGISTRY_FILE TENANT_VPCE_ID
  # The app synthesizes both stacks from one invocation, so it needs the control-plane context too.
  cdk infra "$HERMIT_PROFILE" deploy HermitCallerRoles -c "registryFile=$REGISTRY_FILE" \
    -c "tenantVpceId=$TENANT_VPCE_ID" -c "paramsFile=$DEPLOY_PARAMS" \
    -c "callerApiId=$API_ID" -c "callerTaskTypes=$CALLER_TASK_TYPES"
}
step_client() {
  cat <<EOF
Client-account usage (default profile; nothing is executed here):
  1. The client principal needs sts:AssumeRole on the caller role ARNs (AllowedRoleArn /
     DeniedRoleArn outputs of HermitCallerRoles). The role trusts the client account, but
     the principal's own identity policy must also allow it. See docs/deployment.md.
  2. python3 $ROOT/deploy/caller_example.py --role-arn <AllowedRoleArn> --api-url <ApiUrl> \\
       --region $REGION --task-type <type> --body body.json
EOF
}
step_teardown() {
  need REGISTRY_FILE TENANT_VPCE_ID
  # Reverse order: caller roles, control plane, then sandbox. Bucket data is not emptied by CDK.
  local common=(-c "registryFile=$REGISTRY_FILE" -c "tenantVpceId=$TENANT_VPCE_ID" -c "paramsFile=$DEPLOY_PARAMS")
  need API_ID CALLER_TASK_TYPES
  cdk infra "$HERMIT_PROFILE" destroy HermitCallerRoles --force "${common[@]}" -c "callerApiId=$API_ID" -c "callerTaskTypes=$CALLER_TASK_TYPES"
  cdk infra "$HERMIT_PROFILE" destroy HermitControlPlane --force "${common[@]}"
  need ALLOWED_DOMAINS HERMIT_OUTPUT_BUCKET_ARN HERMIT_INVOKER_ROLE_ARNS
  cdk examples/screenshot-tenant "$SANDBOX_PROFILE" destroy ScreenshotTenant --force \
    -c "hermitAccountId=$(param hermit_account)" -c "hermitOutputBucketArn=$HERMIT_OUTPUT_BUCKET_ARN" \
    -c "hermitInvokerRoleArns=$HERMIT_INVOKER_ROLE_ARNS" -c "allowedDomains=$ALLOWED_DOMAINS"
}

case "${1:-}" in
  preflight) step_preflight ;;
  proxy-image) step_proxy_image ;;
  sandbox) step_sandbox ;;
  hermit) step_hermit ;;
  caller) step_caller ;;
  client) step_client ;;
  teardown) step_teardown ;;
  *) sed -n 2,20p "${BASH_SOURCE[0]}"; exit 2 ;;
esac
[ "${EXECUTE:-0}" = "1" ] || echo "(dry run: nothing executed; set EXECUTE=1 to run)" >&2
