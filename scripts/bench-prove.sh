#!/usr/bin/env bash
# Sweep v2 append proving cost over batch sizes, one process per batch.
# Usage: scripts/bench-prove.sh [leaf_bytes] [batch sizes...]
set -euo pipefail
leaf_bytes="${1:-128}"
shift || true
sizes=("$@")
[ "${#sizes[@]}" -gt 0 ] || sizes=(1 16 256 1024)
cargo build --release -p arbor-bench --bin prove_append >&2
for leaves in "${sizes[@]}"; do
  ./target/release/prove_append "$leaves" "$leaf_bytes" | tail -1
done
