#!/usr/bin/env bash
# Bundle the A-2 Node test function (real harness, browser packages stubbed).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
esb="$here/../../../examples/screenshot-tenant/node_modules/.bin/esbuild"
rm -rf "$here/dist"
"$esb" "$here/node-entry.ts" --bundle --platform=node --target=node22 --format=cjs \
  --external:@aws-sdk/* \
  --alias:@sparticuz/chromium="$here/stub.js" --alias:puppeteer-core="$here/stub.js" \
  --outfile="$here/dist/index.js"
