#!/usr/bin/env bash
# Full build with gates: R-NFR-04/05/07/09. SBOM is written to sbom/.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/check-gates.py
cargo deny --locked check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --release --locked
cargo test --workspace --locked
# Lambda bundles (R-TOP-01): one bootstrap per handler for provided.al2023 on arm64, built
# for aarch64-unknown-linux-musl with zig through cargo-lambda. Output:
# target/lambda/<name>/bootstrap. Handler bins live in crates/handlers/src/bin/<name>.rs.
LAMBDA_TARGET=aarch64-unknown-linux-musl
LAMBDA_HANDLERS=(hook cvm api dispatcher streamer status-updater finalizer sweeper)
rustup target add "$LAMBDA_TARGET"
# ring's C objects must be archived by zig; macOS /usr/bin/ar produces an empty archive.
export AR_aarch64_unknown_linux_musl="$PWD/scripts/zig-ar.sh"
for name in "${LAMBDA_HANDLERS[@]}"; do
  cargo lambda build --release --locked --target "$LAMBDA_TARGET" \
    --package hermit-handlers --bin "$name" --lambda-dir target/lambda
  [ -f "target/lambda/$name/bootstrap" ] || { echo "missing bundle for $name" >&2; exit 1; }
done
mkdir -p sbom
cargo cyclonedx --format json --spec-version 1.5 --override-filename sbom
for d in crates/*/; do
  [ -f "$d/sbom.json" ] && mv -f "$d/sbom.json" "sbom/$(basename "$d").cdx.json"
done
echo "Build OK; SBOMs in sbom/, Lambda bundles in target/lambda/"
