[![Arbor](assets/banner.png)](assets/banner.png)

# Arbor

Zero-knowledge proofs for [Trillian](https://github.com/google/trillian) log updates using [Jolt](https://github.com/a16z/jolt) zkVM.

Arbor syncs leaves from a Trillian log, rebuilds the append-only Merkle tree locally, and generates a zero-knowledge Jolt proof that the update was correct. An auditor checks one statement without seeing any entry:

> "The log with root R_old and size N grew, by appending K entries, to root R_new and size N+K (and, if a policy is named, every new entry satisfied it)."

## Architecture

```
arbor/
  crates/
    core/       -- no_std Merkle tree, RFC 6962 hashing, append statement/witness, receipts
    guest/      -- Jolt guest program: proves append operations inside the zkVM
    policy/     -- no_std policy engine the guest runs over private entries
    log/        -- LogBackend / LogWriter traits
    trillian/   -- Trillian gRPC client: syncs log leaves, verifies roots
    tiles/      -- C2SP tlog-tiles client (Tessera, Sunlight, Rekor v2): checkpoints, witnesses, proofs
    witness/    -- C2SP tlog-witness: cosigns checkpoints of Tessera, Rekor v2, and CT logs
    server/     -- gRPC service layer (library)
    store/      -- Proof + job storage (SQLite)
    verify/     -- Standalone verifier for all proof types
    bench/      -- Criterion benchmarks and the proving benchmark
  bin/
    service/    -- Server binary (arbor-service-bin)
    witness/    -- Witness server binary (arbor-witness)
  examples/     -- Rust examples (bank-ledger, audit-log, supply-chain, CT)
  etc/
    docker/     -- Dockerfile and docker-compose
    sql/        -- Trillian MySQL schema
```

### How it works

1. **Sync**: `TrillianSyncer` fetches new leaves from a Trillian log server and appends them to a local `CompactRange` (frontier). The locally computed root is checked against Trillian's signed root.

2. **Prove**: the old frontier and the new entries with their nonces (an `AppendWitness`) go to the guest `prove_append` as a Jolt `PrivateInput`. The guest recomputes `root_old` from the private frontier, appends the leaves, optionally checks them against a policy, and outputs only the public `AppendStatement`. Proofs use Jolt's BlindFold zero-knowledge mode (`jolt-sdk` feature `zk`).

3. **Verify**: an auditor runs `arbor_verify::Verifier::verify_append` on an `AppendProof`, which holds only the statement and the proof bytes. The auditor needs the verifier key for the guest program, not the entries.

4. **Receipts**: the operator hands the owner of each new entry an `EntryReceipt` (inclusion proof against `root_new` plus that entry's nonce), built locally with `BatchTree::receipt`. The owner checks it with `verify_receipt` and their own entry bytes.

### Append proof format (statement v3)

By default the log stores only commitments: each leaf is `commit_entry(nonce, entry) = SHA-256("arbor/leaf/v1" || nonce || entry)` with a fresh random 32-byte nonce, so readers of the log, witnesses, and monitors learn nothing about entries. `LeafMode::Plain` (leaf = entry) is an explicit opt-in for logs whose leaves are public anyway.

| Public (`AppendStatement`) | Private (`AppendWitness`, never sent to verifiers or written to the log) |
| --- | --- |
| `version` (= 3), `leaf_mode` (`committed` or `plain`) | `frontier_old`: subtree roots of the old tree |
| `root_old`, `tree_size_old` | `tree_size_old` |
| `root_new`, `tree_size_new` | `entries_new`: every appended entry, with its nonce in committed mode |
| `policy`: `None`, or `policy_id`, `state_before`, `state_after` (salted commitments), the timestamp window, `entry_count` | `policy`: policy bytes, policy state, and salts |

What the proof does and does not guarantee:

- In committed mode the guest recomputes every leaf from `(nonce, entry)` and runs the policy over the same entry bytes.
- `root_old` is computed inside the guest from the private frontier, so a prover cannot claim an append onto a history it invented: a verifier who compares `root_old` with the log's previous checkpoint rejects it.
- A verifier must check `root_old` against a root it already trusts (the previous proof's `root_new`, or a signed checkpoint). The proof alone says only that some log with that root grew.
- Older statements (v1 carried leaves in plain text, v2 had no `leaf_mode`) no longer parse.
- The verifier rejects proofs made without zero knowledge.
- Batch size, `tree_size_new - tree_size_old`, is public.

See [`docs/privacy.md`](docs/privacy.md) for the threat model and [`docs/benchmarks.md`](docs/benchmarks.md) for proving cost (committed mode: 1 entry 5.4 s; 992 entries 120 s, 4.4 GiB; proofs under 100 KB, verified in 0.3 s).

## Quick start

Requires [Rust 1.99.1](rust-toolchain.toml), [Docker](https://docs.docker.com/get-docker/), and [just](https://github.com/casey/just).

```bash
# Start the full stack: Trillian + Arbor, Tessera + Arbor, and a witness
docker compose -f etc/docker/docker-compose.examples.yml up -d

# Run an example (against Arbor on Trillian)
just example bank-ledger

# The same against Arbor on the Tessera tile log
ARBOR_ENDPOINT=http://localhost:50052 cargo run --example software-supply-chain
```

`arbor-service-bin --tiles-url URL --tiles-vkey VKEY` runs Arbor on any C2SP tlog-tiles log
instead of Trillian; add `--tiles-add-url` to write with Tessera's `POST /add`, and
`--witness-vkey` (repeatable) with `--witness-quorum` to require witness cosignatures.

See [`examples/README.md`](examples/README.md) for all available examples.

## Development

```bash
just fmt        # format
just lint       # clippy
just check      # type-check
just test       # run tests
just ci         # all of the above
```

## Testing

```bash
# Unit tests (no external deps)
just test-core

# All workspace tests
just test
```
