#!/usr/bin/env bash
# Build the explorer's two WebAssembly modules into apps/explorer/web/.
#   explorer.wasm  checkpoints, cosignatures, attestations, chains, receipts (~0.6 MB)
#   zk.wasm        Jolt zero-knowledge append-proof verification (~5.7 MB)
# Needs the wasm32-unknown-unknown target: rustup target add wasm32-unknown-unknown
set -euo pipefail
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
target="${CARGO_TARGET_DIR:-$repo/target}"
# Separate builds: one build would unify features with jolt's dependency tree and give
# explorer.wasm wasm-bindgen imports it does not need.
for package in arbor-explorer-wasm arbor-explorer-zk; do
  cargo build --release --target wasm32-unknown-unknown --manifest-path "$repo/Cargo.toml" -p "$package"
done
cp "$target/wasm32-unknown-unknown/release/arbor_explorer_wasm.wasm" "$repo/apps/explorer/web/explorer.wasm"
cp "$target/wasm32-unknown-unknown/release/arbor_explorer_zk.wasm" "$repo/apps/explorer/web/zk.wasm"
ls -l "$repo/apps/explorer/web/"*.wasm
