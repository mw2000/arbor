# @arbor/verify

Verify what an Arbor log hands you, in Node or a browser, without trusting the server that
sent it:

- **`verifyCheckpoint`**: a C2SP checkpoint note is signed by the log and cosigned by a quorum
  of your witnesses (`cosignature/v1`, timestamps not in the future).
- **`verifyChain`**: Arbor's proof statements link root to root and size to size, starting from
  the empty log, and carry the policy state across batches.
- **`verifyReceipt`**: an entry receipt opens its leaf commitment, its inclusion path reaches the
  proven batch root, and that root is a prefix of a cosigned checkpoint.
- **`verifyProof`**: a Jolt zero-knowledge append proof verifies under a pinned verifier key.

The checks are Arbor Explorer's own WebAssembly modules (`explorer.wasm`, `zk.wasm`), built from
the same Rust source as the service, so statement versions and leaf commitments always match the
build. `zk.wasm` has the verifier key ID of its commit compiled in and refuses any other key
unless you pin it yourself.

## Install

This package lives in the repository and is not published to npm (`"private": true`).
Build it here and install it from the checkout or a tarball. The wasm files are built, not committed:

```sh
rustup target add wasm32-unknown-unknown
cd sdk/js && npm run build   # writes wasm/explorer.wasm (0.7 MB) and wasm/zk.wasm (5.6 MB)
npm pack                     # a local tarball; or: npm install /path/to/arbor/sdk/js
```

## Use

```js
import { createVerifier } from "@arbor/verify";

const verifier = await createVerifier(); // loads wasm/ next to the package; or pass explorerWasm/zkWasm (bytes or URL)
const trust = {
  logVkey: "example.com/audit-log+11d2da3d+AYbH…",
  witnessVkeys: ["example.com/witness+cc9519df+BIRv…"],
  quorum: 1,
};

const head = verifier.verifyCheckpoint({ note, trust });            // { ok, size, root_hex, cosigned, signatures, … }
const receipt = verifier.verifyReceipt({ receiptFile, trust, checkpointNote: note, consistency });
const chain = verifier.verifyChain({ links: [{ label: "batch 1", proofFile }], start: "genesis", trust });
const proof = await verifier.verifyProof({ verifierKey, proofFile }); // { ok, keyId, pinnedBy: "build" | "user" }
```

Every report has `ok`, `error`, and for receipts and chain links a `checks` list of
`{ name, status: "pass" | "fail" | "skip", detail }`. Only `ok: true` means it verified;
malformed requests throw.

Notes:

- `consistency` is the list of hex hashes proving the receipt's batch root is a prefix of the
  checkpoint; leave it empty when the sizes are equal. Any server can supply it (the explorer
  serves `GET /api/consistency?old=&new=`); it is checked, not trusted.
- A proof file's anchor is the checkpoint the prover saw, usually signed by the log before
  witnesses cosigned it. Check chains with `{ ...trust, quorum: 0 }`, or match `root_new_hex`
  against a cosigned checkpoint yourself.
- `verifyChain` checks statements, not ZK proofs; call `verifyProof` for each link.
- `nowS` defaults to the system clock; pass it to make checks reproducible.

## Example

[`examples/verify-receipt.mjs`](examples/verify-receipt.mjs) verifies a receipt end to end
against the Docker examples stack (`just example …` or `etc/docker/docker-compose.examples.yml`):

```sh
node examples/verify-receipt.mjs receipt.json --log-vkey "$LOG_VKEY" --witness-vkey "$WITNESS_VKEY" \
  --proof 000000000000-000000000003.arbor-proof.json --verifier-key arbor-verifier.key
```

## Test

```sh
npm test                                            # offline: checkpoints signed in the test, pins, bad input
ARBOR_EXPLORER_URL=http://localhost:8080 npm test   # plus real proofs, chains, receipts from a live explorer
```
