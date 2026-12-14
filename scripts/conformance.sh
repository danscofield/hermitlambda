#!/usr/bin/env bash
# Runs the tenant-harness conformance check (R-NFR-10) against the TypeScript reference harness.
# To check another harness: node conformance/run.mjs [options] -- <your driver command>
set -euo pipefail
cd "$(dirname "$0")/.."
EX=examples/screenshot-tenant
if [ ! -d "$EX/node_modules" ]; then
  (cd "$EX" && npm ci)
fi
exec node conformance/run.mjs \
  --task-type screenshot \
  --input-json '{"url":"https://example.com/"}' \
  --extension-codes INVALID_URL,NAVIGATION_FAILED \
  -- "$PWD/$EX/node_modules/.bin/tsx" conformance/harnesses/typescript/driver.ts
