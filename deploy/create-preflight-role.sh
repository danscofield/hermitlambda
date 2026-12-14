#!/usr/bin/env bash
# Creates the sandbox Lambda execution role used by deploy/preflight.py (preflight.probeRoleArn).
# The probe function never runs, so the role only needs a Lambda trust policy and no permissions.
# Usage: deploy/create-preflight-role.sh [profile] [role-name]
set -euo pipefail
PROFILE="${1:-sandbox}"
ROLE="${2:-example-preflight-probe-role}"
if aws iam get-role --role-name "$ROLE" --profile "$PROFILE" >/dev/null 2>&1; then
  echo "role $ROLE already exists"
else
  aws iam create-role --profile "$PROFILE" --role-name "$ROLE" \
    --description "hermitlambda preflight probe; never invoked" \
    --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]}' \
    --query Role.Arn --output text
  sleep 10 # IAM propagation before Lambda can use the role
fi
