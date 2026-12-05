# Private append proofs (format v2)

An Arbor append proof lets an auditor check that a log only grew, from
`(root_old, tree_size_old)` to `(root_new, tree_size_new)`, without seeing any
entry. This page says what is public, what is hidden, and what the auditor must
still check.

## Parties

- **Operator (prover)**: runs the log, holds every entry, and produces proofs.
- **Auditor (verifier)**: holds the verifier key and a trusted previous root.
  Receives only `AppendProof { statement, proof_bytes }`.
- **Entry owner**: knows their own entry and receives an `EntryReceipt`.

## What each party sees

| Data | Operator | Auditor | Entry owner |
| --- | --- | --- | --- |
| `AppendStatement` (roots, sizes, version, policy statement) | yes | yes | yes, in the receipt |
| Old frontier | yes | no | no |
| New entries | yes | no | only their own |
| Policy rules (`policy_bytes`) | yes | only `policy_id`; the operator publishes the rules separately if auditors should read them | no |
| Policy state (timestamps, balances) and salts | yes | only salted commitments | no |
| Inclusion path of one entry | yes | no | yes |

The statement also reveals the batch size, `tree_size_new - tree_size_old`.

## Mechanism

- The guest `prove_append` takes `jolt::PrivateInput<AppendWitness>`. Jolt
  writes private input to the untrusted-advice region, which the verifier never
  receives; the generated verifier takes only the public output.
- Hosts build `jolt-sdk` with the `zk` feature, which turns on BlindFold:
  sumcheck messages are Pedersen-committed and checked by a folded R1CS, so the
  proof does not reveal polynomial evaluations of the witness.
  `Verifier::verify_append` rejects any proof whose claims are not ZK
  (`VerifyError::NotZeroKnowledge`), so a prover cannot fall back to a
  transparent proof that might leak the witness.
- The guest recomputes `root_old` from the private frontier. A prover who
  makes up a frontier gets a different `root_old`. The proof is still valid for
  that invented root, so **the auditor must compare `root_old` with a root it
  already trusts**: the previous proof's `root_new`, or a signed checkpoint.
  `crates/verify/tests/prove_verify.rs` checks that a proof of a forged
  frontier does not verify against the real `root_old`.
- With a policy, the guest runs `arbor_policy::check_batch` over exactly the
  leaf bytes it appends. A violation panics, and the verifier requires the
  panic flag to be false, so no proof of a rejected batch exists. Auditors chain
  `state_after` of one proof to `state_before` of the next, starting from
  `arbor_policy::State::genesis_commitment()`.

## Receipts

`BatchTree::new(&witness)` builds every node an inclusion proof for a new entry
needs: the old frontier plus the nodes above the new leaves. The operator gives
each entry owner `EntryReceipt { statement, inclusion }`. The owner checks it
with `verify_receipt(&receipt, entry_bytes)` after verifying (or obtaining from
the auditor) the append proof for `statement`. The receipt reveals sibling
hashes, which are hashes of other entries; RFC 6962 leaf hashes are not salted,
so an owner who can guess a neighbouring entry exactly can confirm the guess.
Logs with low-entropy entries should add a random nonce to each entry.

## Limits and non-goals

- Batch size and timing are public.
- The prover is not constant-time (Jolt's own warning); run it on hardware the
  operator controls.
- The verifier key commits to the guest program, including its policy code.
  Publish `Verifier::key_id()` so auditors know they check the right program.
- Bundles from format v1, which carried the frontier and leaves in plain text,
  no longer parse (`#[serde(deny_unknown_fields)]`).
