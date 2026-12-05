# arbor-policy

Proves that every entry in a batch follows a policy, without revealing the entries. A plain
Merkle log can only prove that it grew. This crate runs natively and inside the Jolt guest
(`no_std`). The guest calls `check_batch` on the same private leaf bytes it appends to the
tree, so the policy check and the root cover the same data.

## What a verifier learns

`check_batch` returns a `Statement`:

| Field | Meaning |
| --- | --- |
| `policy_id` | SHA-256 of the policy's canonical bytes. The verifier hashes the policy it expects and compares. |
| `state_before`, `state_after` | Salted commitments to the private state (state v2: last timestamp, signer records, open manifests, and a sparse Merkle tree of account balances and flags). |
| `window` | Every timestamp in the batch is inside `[not_before, not_after]`. The verifier decides whether that window is acceptable. |
| `entry_count` | Number of leaves checked (entries and manifests). |
| `manifest_count` | How many of those leaves are signed manifests, not entries. |
| `entries_pending` | Entries under a signed manifest that is still open after the batch, so not yet proven signed. Must be 0 at any head an auditor reports as fully signed. |

To accept batch k+1, a verifier also checks that its `state_before` equals batch k's
`state_after`. The chain starts at `State::genesis_commitment()`, the empty state under the
all-zero salt. Without this check, a prover could restart from a state of its choosing, for
example one with fake balances. Each batch uses a fresh random salt, so equal states do not
produce equal commitments.

The guest does not need the whole state. `open_for_batch` runs the check natively, records
every account and signer record a rule touches, and returns a `PartialState`: the meta, those
leaves, and a multiproof against the state tree (state v4: accounts and signer records are
leaves of one sparse Merkle tree, under separate BLAKE3 key domains). Checking the batch against it gives the same verdict and
the same commitments as the full state (property-tested in `tests/compose.rs`), at a cost of
about log2(accounts) hashes per touched account instead of one per account in the state.

## Rules

A policy has at most one of each rule. The rules are checked in this order, and the first
violation rejects the batch (the guest panics, so no valid proof exists):

- **Origin and sequence** (every signed message). A policy names the log it governs
  (`Policy::new(origin)`, encoded in `"arbor/p2"`). Every entry, manifest, and transition starts
  with its domain tag and `origin_id = SHA-256("arbor/origin/v1" || origin)`, which must be the
  policy's, so nothing signed for one log is accepted under another log's policy. Verifiers
  check that the policy's origin is the anchored log's (`ProofFile::check_origin`;
  `docs/soundness.md`, F3). Each signer has one sequence counter in the committed state, shared
  by its signed entries and manifests:
  - a signed entry or manifest carries `seq > last` (gaps allowed, so a rejected message never
    blocks the signer's later ones);
  - an entry a manifest covers carries 0.
  A signed entry is therefore accepted once. Counter records are never evicted, so at most
  `STATE_SIGNERS_MAX` (65,535) signers ever sign under one log; the next is refused with
  `SignersTooMany`. See `docs/soundness.md`.
- **Signer.** The entry's signer ID is on the allowlist and the signature over the envelope
  verifies.
  - Ed25519 uses `verify_strict`, which rejects non-canonical `s`, small-order `R`, and weak
    keys.
  - ECDSA P-256 over SHA-256 requires low `s`. Operators must normalize KMS output with
    `rules::p256::normalize_s`.
  - ECDSA secp256k1 over SHA-256 (not Keccak) requires low `s`
    (`rules::secp256k1::normalize_s`). It is the cheapest scheme in the guest.
  - Allowlists can mix schemes. Key IDs are domain-separated per scheme, so the same 64 bytes
    under P-256 and secp256k1 are two different keys.
- **Manifest** (optional, needs a signer rule and a committed log). An allowlisted signer
  signs one manifest leaf (`"arbor/m3"`) over `(origin_id, policy_id, signer, seq, time, count, digest)`
  instead of signing each entry. The next `count` leaves are its entries; `digest` chains
  their leaf commitments `c_i = commit_entry(nonce_i, entry_i)` in order, one SHA-256
  compression each (`link_i = compress(link_{i-1}, c_i || 0^32)`). The commitment binds the
  entry and its nonce, so the signer must compute each `c_i` from an entry it approves. The
  guest chains the very commitments it appends to the tree. The rules:
  - `seq` is exactly the signer's previous sequence number plus 1, tracked in the committed
    state and shared with its signed entries, so replayed, reordered, or withheld manifests fail.
  - Coverage is positional, so no entry is covered twice and a manifest cannot vouch for part
    of its list; a new manifest cannot start while one is open.
  - Covered entries name the manifest's signer, carry sequence number 0 and an all-zero signature, are not
    timestamped after the manifest, and still pass every other rule.
  - A manifest may span proof batches. The open manifest lives in the committed state, and the
    statement's `entries_pending` says how many of its entries are not yet proven signed.
  - Entries outside a manifest still need their own signature.
- **Schema.** Required fields are present and unknown fields are rejected unless allowed.
  Length bounds are inclusive. Field kinds are bytes or printable ASCII. There is a maximum
  envelope size.
- **Time.** Timestamps fall inside the public window and strictly increase (or do not decrease),
  including across batches through the committed state.
- **Ledger.** Every entry is a transaction of 1 to 16 postings.
  - Debits must equal credits, summed in `u128`, so a batch cannot balance by wrapping.
  - Each account's net change is applied atomically, and every balance must fit `i64`.
  - Non-issuer accounts cannot go negative. Issuers (declared in the policy) hold the negative
    side of all issuance, so balances always sum to zero.

The byte formats (entry envelope, policy, state, postings) are documented at the top of
`entry.rs`, `policy.rs`, `state.rs`, and `rules/ledger.rs`. Decoders accept only canonical
bytes, so each policy has exactly one ID.

## Incremental checking

`Checker::new(policy_bytes, window)` then `checker.apply(&mut state, leaf)` checks one leaf at a
time; on error the state is unchanged. `checker.apply_all(&mut state, leaves)` admits a whole
submission or none of it. `check_batch` is exactly `Checker` over each leaf, so batches compose:
checking A then B from the carried state gives the same verdict and final state as checking
A ++ B, at any split point, including inside an open manifest. `tests/compose.rs` checks this,
and that leaves admitted one at a time always form a batch the prover accepts.

## Cost inside the guest

Measured with `crates/policy-guest`, which appends the batch and then checks it, as the
production guest will. Batches have 16 bank transfers of about 190 bytes each (memo,
reference, and two postings). Counts are Jolt trace rows (RV64 instructions plus virtual
instructions), which is what `max_trace_length` limits. Jolt rev `00df7b6`.

| Step | Cycles per entry |
| --- | ---: |
| Signer, Ed25519 (software; Jolt has no Ed25519 or SHA-512 inline) | 741,577 |
| Signer, ECDSA P-256 (Jolt P-256 and SHA-256 inlines) | 450,656 |
| Signer, ECDSA secp256k1 (Jolt secp256k1 and SHA-256 inlines) | 182,702 |
| Ledger (2 postings, balance update) | 2,676 |
| Schema (3 fields) | 440 |
| Time | 35 |
| Envelope parse | 2,490 |
| Append to the Merkle tree (for comparison) | 15,025 |

| Policy | Marginal cycles per entry | Entries per batch at `max_trace_length` 2^24 |
| --- | ---: | ---: |
| No rules (append and parse only) | 21,215 | 789 |
| Schema, time, and ledger | 24,407 | 685 |
| All rules, secp256k1 signer | 208,599 | 80 |
| All rules, P-256 signer | 474,490 | 35 |
| All rules, Ed25519 signer | 763,024 | 21 |

Signature verification is over 90% of the cost of a signed policy. P-256 is 1.65 times cheaper
than Ed25519, and it is what HSMs, cloud KMSs, and passkeys produce, so it is the recommended
scheme. At Jolt `18bfa50`, P-256 measured 286,364 cycles. Jolt later fixed a soundness bug in its
fake-GLV check (one combined 4-scalar check let a prover cancel terms across the two scalar
multiplications), and the sound version costs about 57% more. Only the sound number counts.

### Signature schemes compared

Cycles for one verification of a 190-byte message, inside the guest at Jolt `00df7b6`
(`crates/policy-guest/tests/signatures.rs`). The guest accepts and rejects exactly what
`ed25519-dalek`, `p256`, and `k256` do on the same valid and tampered signatures.

| Scheme | Cycles | Entries per 2^24 proof under a full policy (estimated) |
| --- | ---: | ---: |
| secp256k1 ECDSA (the signer rule, Jolt `ecdsa_verify`, GLV) | 183,397 | 80 (measured) |
| BIP-340 Schnorr on secp256k1 (prototype on Jolt's inlines) | 188,318 | about 79 |
| ECDSA P-256 (the signer rule) | 453,227 | 35 (measured) |
| Ed25519 (the signer rule, software) | 787,904 | 21 (measured) |

secp256k1 is 2.5 times cheaper than P-256 because its endomorphism (GLV) halves the scalar
multiplications, where P-256 relies on prover-supplied fake-GLV advice that the guest must
check. P-256 stays the default because HSMs, cloud KMSs, and passkeys sign with it; the
secp256k1 rule suits wallets and Bitcoin or Ethereum signers. The BIP-340 code is
a measurement prototype in `policy-guest`, not a rule: it takes the key's full point (x and
even y) so the guest needs no square root.

### Signed manifests

The same bank transfers under the full policy with a P-256 signer, signed per entry or in
manifests, committed as the production guest commits them and cut into guest batches as the
prover would (`tests/manifests.rs`):

| Signing | Cycles per entry | Entries per 2^24 proof | Gain |
| --- | ---: | ---: | ---: |
| One P-256 signature per entry | 483,905 | 34 | 1.0x |
| Manifest of 10 | 85,156 | 197 | 5.7x |
| Manifest of 100 | 41,856 | 400 | 11.6x |
| Manifest of 1,000 | 37,520 | 447 | 12.9x |

At 1,000 entries per manifest the signature costs 453 cycles per entry. What remains is the
leaf commitment (9,542), the tree append (8,309), the manifest link (2,831, one SHA-256
compression over the commitment), ledger (2,599), envelope parse (2,500), and schema (442).
The first manifest format chained the raw entry (8,587 per entry, about 4 compressions);
chaining the commitment the guest already computes saves 5,756 cycles per entry, from about
387 to 447 entries per proof (+15.5%).

### Signer records

Every key that signs keeps a record (sequence number, spend) in the state tree. One full
Ed25519 transfer with other signers' records already in the state, from the partial state the
production guest takes (`tests/cycles.rs`, `cycles_per_signer_record`):

| Signers in state | Trace length | Above one signer |
| ---: | ---: | ---: |
| 1 | 898,870 | 0 |
| 256 | 969,033 | 70,163 |
| 1,024 | 992,112 | 93,242 |
| 16,384 | 1,036,598 | 137,728 |
| 65,535 | 1,078,691 | 179,821 |

The limit, 65,535, is the most the meta's `u16` `signer_count` encodes; at it a signed
transfer costs 180k cycles above one signer, 1.1% of a 2^24 trace. Records are inserted in
signer order here; the cost per touched signer grows with log2(n).

State v3 kept these records in the meta and hashed every one into both commitments: 2.59M
cycles above one signer at 256 and 10.56M at 1,024 (63% of a 2^24 trace), almost all in
`state_commit` (8.26M) and `state_decode` (1.02M). As tree leaves they cost one path of
about log2(n) BLAKE3 calls per touched signer.

### Controls pack

Bank transfers under the full policy with a P-256 teller, plain log, marginal cycles per entry
(`tests/controls.rs`):

| Rule | Cycles per entry |
| --- | ---: |
| Per-signer limit (`rule_limit`) | 462 |
| Counterparty allowlist (`rule_counterparty`, plus 880 in `rule_ledger` reading flags) | 138 + 880 |
| Two-person rule, P-256 approver (`rule_approval`) | 451,444 |

| Scenario | Cycles per entry | Entries per 2^24 proof |
| --- | ---: | ---: |
| Full P-256 | 476,331 | 34 |
| + limits + counterparty allowlist | 479,981 | 33 |
| + two-person rule on every entry | 937,573 | 17 |

Limits and the allowlist cost under 1%. The two-person rule costs one more signature
verification, but only on transactions above the threshold, and a manifest cannot amortize it:
each approval is for one transaction. A secp256k1 approver would cost about 183k cycles.

#### Future work: approval manifests

An approver could sign one "arbor/a2" manifest over the leaf commitments of the entries it
approves, as signers do with kind-5 manifests, so approvals cost one link (about 2.8k cycles)
per entry instead of one signature. It is deferred because it is not a small extension of the
kind-5 machinery:

- Kind-5 coverage is positional, with one open manifest in the state. An approved entry can
  also be under its initiator's manifest, so both manifests would be open at once. That needs
  a second open-manifest slot in the committed state, which is a format change.
- Batches must compose at any split point, so an approval manifest that is open across a batch
  boundary must live in the state. Limiting it to one batch would break that.
- Positional coverage makes the approved entries contiguous after their approval manifest. The
  log order then follows the approver's batching, not the order transactions arrived in.
- Segregation of duties stays per entry: the approver must differ from each covered entry's
  initiator. Sequence numbers would need their own space per role, so an approver that also
  signs kind-5 manifests cannot replay one kind as the other.

### Policy transitions

One transition leaf in a batch of 8 Ed25519-signed entries, with 2-of-3 governance and a
224-byte new policy (`tests/transitions.rs`):

| Transition | Cycles over the same batch without it | In `rule_transition` |
| --- | ---: | ---: |
| Revocation, 2 of 3 admins (immediate) | 1,681,803 | 1,603,686 |
| Revocation, 3 of 3 admins | 2,464,182 | 2,381,853 |
| Announcement, 2 of 3 admins (pending) | 1,654,288 | 1,616,474 |
| Activation (unsigned, matches the pending policy) | 97,099 | 24,768 |

Each admin signature costs one Ed25519 verification, about 780k cycles; the rest is parsing and
hashing the carried policy. Activation needs no signature, and most of its cost is decoding the
new policy for the entries after it. A transition is rare, so one per batch fits easily in a
2^24 trace.

Reproduce the measurements (needs the `jolt` CLI):

```sh
cargo test --release -p arbor-policy-guest --test cycles -- --ignored --nocapture --test-threads 1
cargo test --release -p arbor-policy-guest --test signatures -- --ignored --nocapture
cargo test --release -p arbor-policy-guest --test manifests -- --ignored --nocapture
cargo test --release -p arbor-policy-guest --test controls -- --ignored --nocapture --test-threads 1
cargo test --release -p arbor-policy-guest --test transitions -- --ignored --nocapture --test-threads 1
```

The same command also runs a differential check: the guest must accept and reject the same
vectors as the native code (valid signatures, high-s and tampered P-256 and secp256k1,
tampered Ed25519, and a ledger that balances only by wrapping).

## Host requirements

A prover or verifier host that runs a guest using this crate must link the inline
registrations: `extern crate jolt_inlines_sha2; extern crate jolt_inlines_p256;
extern crate jolt_inlines_secp256k1;`, with their `host` features. `arbor-guest` already links
them, so hosts that depend on it need nothing more.
