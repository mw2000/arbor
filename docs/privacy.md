# Privacy: committed leaves and private append proofs

Arbor's goal is a log whose growth anyone can check and whose entries only
their owners can read. Two mechanisms get there together:

1. **Committed leaves.** The log never stores an entry. Each leaf is a hiding
   commitment, `commit_entry(nonce, entry)`, so a reader of the log (anyone,
   for a tile log) learns nothing about entries.
2. **Private append proofs.** A zero-knowledge Jolt proof shows that the log
   grew from `(root_old, tree_size_old)` to `(root_new, tree_size_new)` by
   appending commitments to entries that satisfy a policy, without revealing
   the entries, the nonces, or the old frontier.

Either alone hides nothing: private proofs over public leaves leak every entry
to log readers, and committed leaves without a proof say nothing about what
was committed.

## The commitment

```text
leaf  = SHA-256("arbor/leaf/v1" || nonce || entry)      // arbor_core::commit_entry
nonce = 32 bytes, uniformly random, fresh per entry (OS CSPRNG)
tree leaf hash = SHA-256(0x00 || leaf)                  // RFC 6962, unchanged
```

The domain string (13 bytes) and the nonce have fixed lengths, so the
preimage parses one way. The log stores exactly the 32-byte `leaf`; Trillian,
tile logs, witnesses, and monitors handle it like any other leaf.

- **Hiding:** with a random 32-byte nonce the leaf reveals nothing about the
  entry, even one an attacker can guess exactly (a yes/no audit flag, a small
  amount). A reused or predictable nonce breaks this for that entry.
- **Binding:** opening a leaf to two different entries needs a SHA-256
  collision, so the operator cannot later swap an entry.

The operator keeps `(entry, nonce)` for every leaf it may need to prove or
issue a receipt for. Losing a nonce makes that entry unprovable, not exposed.

`LeafMode::Plain` (leaf = entry) remains as an explicit opt-in for logs whose
leaves are public by design and not under Arbor's control, such as proving
appends to a third-party Certificate Transparency or Trillian log that Arbor
only syncs. The mode is part of the public statement, so a verifier always
knows which one it is checking, and a committed proof does not verify as
plain or the other way round.

## Who learns what

| Party | Sees | Learns about entries |
| --- | --- | --- |
| **Log** (Trillian, tile storage) and anyone who reads it | Leaves (commitments), tree heads, inclusion and consistency proofs | Nothing beyond the count and timing of appends. |
| **Witnesses and monitors** | Checkpoints, tiles (commitments), consistency proofs | Same as the log: that it is append-only, how fast it grows. No entry content. |
| **Auditor** (verifier) | `AppendProof { statement, proof_bytes }`, the verifier key | That the log grew from a root it trusts by `k` leaves, each the commitment of an entry satisfying `policy_id`; salted commitments to the policy state before and after. Nothing about any entry, nonce, or the frontier. |
| **Entry owner** | Their `EntryReceipt`: statement, inclusion path, their nonce; their entry | That their entry is in the log at `leaf_index` under a verified root. Siblings on the path are hashes of other entries' commitments, so nothing about other entries. |
| **Operator** (prover) | Every entry, nonce, policy state, salt | Everything. It is trusted for confidentiality, not for integrity. |

What remains public everywhere: the number of entries per batch and the
times batches are appended. The policy's rules are public only if the
operator publishes the policy bytes behind `policy_id`.

## What the proof guarantees

- **Leaves match the policed entries.** In committed mode the guest
  recomputes each leaf from `(nonce, entry)` and runs the policy over the same
  `entry` bytes. The operator cannot append a commitment to one entry while
  the policy checks another.
- **History is bound.** The guest computes `root_old` from the private
  frontier. A proof over an invented history has a different `root_old`, so
  an auditor who compares `root_old` with a root it already trusts (the
  previous proof's `root_new`, or a signed checkpoint) rejects it. The
  auditor must make that comparison; the proof alone says only that some log
  with that root grew.
- **Zero knowledge.** Hosts build `jolt-sdk` with the `zk` feature (BlindFold)
  and `Verifier::verify_append` rejects non-ZK proofs, so the proof bytes do
  not leak the witness.
- **No proof of a rejected batch.** A policy violation or malformed witness
  makes the guest panic, and verifiers require the panic flag to be false.

## Receipts

`BatchTree::new(&witness).receipt(&statement, leaf_index)` returns an
`EntryReceipt` with the owner's nonce. The owner checks it with
`verify_receipt(&receipt, entry)`, which recomputes the commitment and the
inclusion path to `root_new`, after verifying (or obtaining from an auditor
they trust) the append proof for `statement`. A receipt opens exactly one
leaf: give it only to that entry's owner.

## Limits and non-goals

- The operator sees everything. Arbor protects entries from the log's
  readers and from auditors, not from the operator.
- Batch size and timing are public.
- The prover is not constant-time (Jolt's own caveat); run it on hardware the
  operator controls.
- The verifier key commits to the guest program, including its policy code.
  Publish `Verifier::key_id()` so auditors check the right program.
- Older formats do not parse: statement version 1 carried entries in plain
  text, and version 2 had no `leaf_mode`.
