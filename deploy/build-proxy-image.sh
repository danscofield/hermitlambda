#!/usr/bin/env bash
# Build and publish the Rust egress proxy image through CodeBuild; no local Docker needed
# (task 12.15; R-PRX-10, R-NET-01, R-TOP-01). Needs the ProxyImageBuild stack (see docs/deployment.md).
# Prints the image URI (repo@sha256:digest) to pass as -c proxyImageUri=... / PROXY_IMAGE_URI.
# Usage: deploy/build-proxy-image.sh      (uses the sandbox profile and region from deploy/params.json)
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PARAMS="${DEPLOY_PARAMS:-$ROOT/deploy/params.json}"
read -r REGION PROFILE < <(python3 - "$PARAMS" <<'PY'
import json, os, sys
p = json.load(open(sys.argv[1]))
print(os.environ.get("DEPLOY_REGION") or p.get("region") or "us-west-2", p["accounts"]["sandbox"]["profile"])
PY
)
aws_() { aws --profile "$PROFILE" --region "$REGION" "$@"; }
out() { aws_ cloudformation describe-stacks --stack-name ProxyImageBuild \
  --query "Stacks[0].Outputs[?OutputKey=='$1'].OutputValue" --output text; }
BUCKET="$(out SourceBucketName)"; PROJECT="$(out BuildProjectName)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
( cd "$ROOT" && zip -qr "$TMP/proxy-source.zip" Cargo.toml Cargo.lock rust-toolchain.toml crates \
    examples/screenshot-tenant/proxy/Dockerfile -x '*/target/*' -x '*/node_modules/*' )
aws_ s3 cp "$TMP/proxy-source.zip" "s3://$BUCKET/proxy-source.zip" --only-show-errors
BUILD_ID="$(aws_ codebuild start-build --project-name "$PROJECT" --query 'build.id' --output text)"
echo "started $BUILD_ID" >&2
while :; do
  STATUS="$(aws_ codebuild batch-get-builds --ids "$BUILD_ID" --query 'builds[0].buildStatus' --output text)"
  [ "$STATUS" != "IN_PROGRESS" ] && break
  sleep 15
done
[ "$STATUS" = "SUCCEEDED" ] || { echo "build $BUILD_ID finished with $STATUS" >&2; exit 1; }
# The post_build phase logs PROXY_IMAGE_URI=...; read it back from CloudWatch Logs.
GROUP="$(aws_ codebuild batch-get-builds --ids "$BUILD_ID" --query 'builds[0].logs.groupName' --output text)"
STREAM="$(aws_ codebuild batch-get-builds --ids "$BUILD_ID" --query 'builds[0].logs.streamName' --output text)"
aws_ logs get-log-events --log-group-name "$GROUP" --log-stream-name "$STREAM" --start-from-head \
  --query 'events[].message' --output text | tr '\t' '\n' | sed -n 's/.*PROXY_IMAGE_URI=\(.*\)$/\1/p' | tail -1
