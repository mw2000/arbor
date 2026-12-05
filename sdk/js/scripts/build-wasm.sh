#!/usr/bin/env bash
# Build explorer.wasm and zk.wasm from this checkout into sdk/js/wasm/. zk.wasm compiles in the
# verifier-key pin of arbor_verify at this commit, so a package built here trusts that key.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
repo="$(cd "$here/../.." && pwd)"
bash "$repo/apps/explorer/build-wasm.sh"
mkdir -p "$here/wasm"
cp "$repo/apps/explorer/web/explorer.wasm" "$repo/apps/explorer/web/zk.wasm" "$here/wasm/"
