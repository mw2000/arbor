# arbor-chain

Proves batches larger than one proof can hold, and lets an auditor check the result in one call.

One Jolt proof covers at most `max_trace_length` cycles. Under a full P-256 policy that is 35
entries at the default 2^24. `arbor-chain` splits a batch into chunks whose public statements
link: chunk k+1's `root_old`, `tree_size_old`, and `state_before` are chunk k's `root_new`,
`tree_size_new`, and `state_after`. Once planned, the chunks are independent, so they prove in
parallel.

## API

Operator:

- `plan_chunks(tree, policy: Option<PolicyCarry>, entries, chunk_entries, salt_fresh)` returns
  a `ChunkPlan` with one `AppendWitness` per chunk, the tree after the batch, and the policy
  state and salt to carry into the next batch. Every chunk is checked natively first, so a
  violation is reported (by batch index) before any proving.
- `prove_chunks(prove, witnesses, concurrency)` proves on a bounded thread pool and returns
  `AppendProof`s in order. `prove` is the closure from `guest::build_prover_prove_append`.

Auditor (and the `arbor` CLI):

- `check_links(head, policy: Option<&PolicyRequirement>, statements) -> Result<ChainHead, ChainError>`
  is pure and needs no Jolt. It checks the version, root and size continuity, and that the log
  never shrinks. With a policy requirement it also checks the policy ID, state-commitment
  continuity, that each window lies inside the required one, and that `entry_count` matches.
- `verify_chain(verifier, head, policy, proofs)` runs `check_links`, then verifies every proof.
  A broken sequence costs no proof verification.
- `ChainHead { root, tree_size, policy_state }` is what the auditor trusts. Start from
  `ChainHead::genesis()` or a head saved from the last check. `ChainError { index, kind }`
  names the first proof that breaks the chain.

An auditor must still pin the verifier key (`Verifier::key_id`). The key depends on
`max_trace_length`, so changing the trace size publishes a new key.

## Throughput

Measured on this orb (8 vCPU, 16 GB), Jolt `00df7b6`, ZK (BlindFold) proofs. Entries are
signed bank transfers under the full P-256 policy (signer, schema, time, ledger), proved with the
real guest. Proofs are 87 to 93 KiB at every size. `verify_chain` takes about 0.34 s per proof.

Cores (one 8-entry chunk, 3.8M-row trace, `RAYON_NUM_THREADS`):

| Threads | Prove | Entries/s | Speedup |
| ---: | ---: | ---: | ---: |
| 1 | 281.9 s | 0.028 | 1.00 |
| 2 | 145.4 s | 0.055 | 1.94 |
| 4 | 75.3 s | 0.106 | 3.75 |
| 8 | 40.7 s | 0.197 | 6.93 |

Concurrent chunks on the same 8 cores:

| Batch | Chunks in parallel | Prove | Entries/s | Peak memory |
| --- | ---: | ---: | ---: | ---: |
| 32 entries, chunks of 8 | 1 | 163.9 s | 0.195 | 1.3 GB |
| 32 entries, chunks of 8 | 2 | 157.1 s | 0.204 | 2.1 GB |
| 32 entries, chunks of 8 | 4 | 155.1 s | 0.206 | 3.6 GB |
| 70 entries, chunks of 35 | 1 | 237.1 s | 0.295 | 4.5 GB |
| 70 entries, chunks of 35 | 2 | 231.8 s | 0.302 | 9.1 GB |

`max_trace_length`:

| `max_trace_length` | Entries per proof | Setup | Prove | Entries/s | Peak memory |
| --- | ---: | ---: | ---: | ---: | ---: |
| 2^24 (default) | 35 | 9.5 s | 118.7 s | 0.295 | 4.5 GB |
| 2^25 | 70 | 92.0 s | 251.8 s | 0.278 | 8.5 GB |
| 2^26, 35-entry batch | 35 | 72.5 s | 119.5 s | 0.293 | 4.6 GB |
| 2^26, full | about 140 | not run | about 520 s (estimated) | about 0.27 | about 17 GB (estimated, over this orb's 16 GB) |

What this means:

- Jolt already uses every core inside one proof, and proving scales almost linearly with
  cores (6.9x on 8). Proving several chunks at once on the same machine gains 2 to 5% and
  multiplies memory, so on one machine use `concurrency = 1`. Chunking pays off when chunks
  go to different machines: N provers give about N times the entries per second, and the
  auditor still runs one `verify_chain`.
- Larger traces do not raise throughput (0.278 entries/s at 2^25 against 0.295 at 2^24). They
  only cut the number of proofs an auditor checks, at the cost of latency, memory, and a much
  slower setup. Preprocessing for 2^26 does not slow a small batch (119.5 s against 118.7 s),
  so a larger limit costs nothing until a batch uses it.
- Default to 2^24 everywhere. Raise it to 2^25 only on machines with at least 16 GB that should
  emit fewer, larger proofs, and to 2^26 only with at least 32 GB. Each 2^24 proof needs about
  4.5 GB, so a machine with M GB can run about M / 5 provers. That helps only when they get
  separate cores.
- These runs predate committed leaves (statement v3), which add about 4,000 cycles per entry,
  under 1% of a signed entry. Re-checked on v3: 35 entries still fit 2^24; 36 need 2^25.

## Recursion (investigated, not built)

At the pinned Jolt (`00df7b6`), `examples/recursion` runs Jolt's verifier as a RISC-V guest:

- **Dory lane** (`--features field-inline`): its `verify` command proves the verifier
  execution and checks that outer proof. Recursion is therefore feasible end to end at this
  rev, as an upstream example rather than an SDK API.
- **Akita lane**: trace only. Jolt says the outer `verify` is not implemented.
- **Cost**: `specs/recursion-guest.md` measures the Akita verifier guest at 79.0M rows for one
  Fibonacci inner proof, against a working target of under 2^26 (67M). The Fibonacci example
  sets `max_trace_length` to 2^26 for the Dory lane. Verifying one inner proof therefore takes a
  4x larger trace than an Arbor chunk (2^24).
- **Gaps for Arbor**: the recursion guest uses the Blake2b transcript and verifies non-ZK inner
  proofs. Arbor requires BlindFold ZK proofs, and verifying those in a guest is not
  demonstrated. The guest's output is one `u32` verdict, so a wrapper would have to bind and
  republish each inner `AppendStatement` and check the links inside the guest.

Conclusion: recursion does not raise throughput. Each inner proof costs a larger outer proof
than the chunk it compresses. Its value is a single constant-size proof of a whole chain, for
on-chain verification or one-file audits. Revisit it when Jolt verifies ZK proofs in the guest
and the verifier guest fits under 2^24. Until then, throughput comes from distributing chunks
across machines and checking them with `verify_chain`.

Reproduce:

```sh
cargo run --release -p arbor-chain --example prove_chain -- \
    --entries 70 --chunk 35 --concurrency 2 --trace-log 24
```
