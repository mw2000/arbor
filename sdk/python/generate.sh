#!/usr/bin/env bash
# Regenerate the gRPC stubs from crates/server/proto/arbor.proto (CI checks they are current).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
proto="$here/../../crates/server/proto"
out="$here/src/arbor_client"
cd "$here"
uv run --group dev python -m grpc_tools.protoc -I "$proto" --python_out="$out" --pyi_out="$out" --grpc_python_out="$out" "$proto/arbor.proto"
# grpc_tools writes `import arbor_pb2`; make it package-relative.
sed -i.bak 's/^import arbor_pb2 as/from . import arbor_pb2 as/' "$out/arbor_pb2_grpc.py" && rm "$out/arbor_pb2_grpc.py.bak"
