"""Submit two entries, wait for their proof, and save each owner receipt.

    ARBOR_GRPC=localhost:50052 uv run python examples/submit_and_receipt.py
    ARBOR_GRPC=arbor.example.com:443 ARBOR_CA=ca.pem ARBOR_TOKEN=... uv run python examples/submit_and_receipt.py

Keep each receipt with its entry: together they prove the entry is in the log. Verify them
with @arbor/verify (sdk/js: verifyReceipt({ entryReceipt, entryHex, ... })) against the log and
witness keys you trust.
"""

import os
from pathlib import Path

from arbor_client import ArborClient

entries = [b"payment 1042: 25.00 EUR", b"payment 1043: 7.50 EUR"]

with ArborClient(
    os.environ.get("ARBOR_GRPC", "localhost:50052"),
    ca=os.environ.get("ARBOR_CA"),
    token=os.environ.get("ARBOR_TOKEN"),
) as arbor:
    job_id = arbor.submit(entries)
    print(f"job {job_id} submitted")
    job = arbor.wait(job_id)
    for covering in job.proofs:
        print(f"proved: tree {covering.old_size} -> {covering.new_size}, leaves {list(covering.leaf_indexes)}")
    for index, entry in enumerate(entries):
        receipt = arbor.receipt(job_id, index)
        path = Path(f"receipt-{receipt.leaf_index}.json")
        path.write_bytes(receipt.raw)
        Path(f"entry-{receipt.leaf_index}.bin").write_bytes(entry)
        print(f"entry {index} is leaf {receipt.leaf_index}; receipt saved to {path}")
