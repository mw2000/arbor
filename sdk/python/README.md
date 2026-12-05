# arbor-client

Python client for the Arbor gRPC service: submit entries, follow their proof jobs, and fetch
owner receipts, stored proofs, and Merkle proofs. It lives in the repository and is not
published to PyPI: install it from the checkout (`pip install ./sdk/python` or `uv add ./sdk/python`).

```python
import os
from arbor_client import ArborClient

with ArborClient("arbor.example.com:443", ca="ca.pem", token=os.environ["ARBOR_TOKEN"]) as arbor:
    job_id = arbor.submit([b"payment 1042: 25.00 EUR"])
    job = arbor.wait(job_id)              # polls GetJobStatus; raises ArborError if the job fails
    receipt = arbor.receipt(job_id, 0)    # the owner's receipt for entry 0 (EntryReceipt JSON)
    proofs = arbor.job_proofs(job)        # every proof covering the job; job.proofs lists their leaf indexes
```

- `ca` (PEM path or bytes) turns on TLS; `token` is sent as `authorization: Bearer <token>` and
  needs TLS; `cert` and `key` add a client certificate for mTLS; `server_name` overrides the TLS
  name. Without `ca` the channel is plaintext, for a local service only.
- The log may split one submit across several proof batches. `job.proofs` lists each batch
  (`old_size`, `new_size`, `leaf_indexes`) in log order; `job.old_size`, `job.new_size`, and
  `job.append_proof` describe only the last one and are deprecated.
- Also: `job`, `list_proofs`, `tree_state`, `inclusion_proof`, `consistency_proof`. The generated
  stubs are `arbor_client.pb` and `arbor_client.arbor_pb2_grpc` for anything else.
- The client does not verify what the service returns. Verify receipts and proofs against keys
  you trust with [`@arbor/verify`](../js) or the `arbor` CLI.

Example: [`examples/submit_and_receipt.py`](examples/submit_and_receipt.py).

## Develop

```sh
uv run --group dev pytest                                   # fake service, TLS and token checks
ARBOR_GRPC=localhost:50052 uv run --group dev pytest         # plus a live service (Docker examples stack)
./generate.sh                                               # after changing crates/server/proto/arbor.proto
```
