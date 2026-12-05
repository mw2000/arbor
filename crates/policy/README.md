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
| `state_before`, `state_after` | Salted commitments to the private state (last timestamp, ledger balances). |
| `window` | Every timestamp in the batch is inside `[not_before, not_after]`. The verifier decides whether that window is acceptable. |
| `entry_count` | Number of entries checked. |

To accept batch k+1, a verifier also checks that its `state_before` equals batch k's
`state_after`. The chain starts at `State::genesis_commitment()`, the empty state under the
all-zero salt. Without this check, a prover could restart from a state of its choosing, for
example one with fake balances. Each batch uses a fresh random salt, so equal states do not
produce equal commitments.

## Rules

A policy has at most one of each rule. The rules are checked in this order, and the first
violation rejects the batch (the guest panics, so no valid proof exists):

- **Signer.** The entry's signer ID is on the allowlist and the signature over the envelope
  verifies.
  - Ed25519 uses `verify_strict`, which rejects non-canonical `s`, small-order `R`, and weak
    keys.
  - ECDSA P-256 over SHA-256 requires low `s`. Operators must normalize KMS output with
    `rules::p256::normalize_s`.
  - Allowlists can mix both schemes.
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

## Cost inside the guest

Measured with `crates/policy-guest`, which appends the batch and then checks it, as the
production guest will. Batches have 16 bank transfers of about 190 bytes each (memo,
reference, and two postings). Counts are Jolt trace rows (RV64 instructions plus virtual
instructions), which is what `max_trace_length` limits. Jolt rev `00df7b6`.

| Step | Cycles per entry |
| --- | ---: |
| Signer, Ed25519 (software; Jolt has no Ed25519 or SHA-512 inline) | 741,577 |
| Signer, ECDSA P-256 (Jolt P-256 and SHA-256 inlines) | 450,656 |
| Ledger (2 postings, balance update) | 2,676 |
| Schema (3 fields) | 440 |
| Time | 35 |
| Envelope parse | 2,490 |
| Append to the Merkle tree (for comparison) | 15,025 |

| Policy | Marginal cycles per entry | Entries per batch at `max_trace_length` 2^24 |
| --- | ---: | ---: |
| No rules (append and parse only) | 21,215 | 789 |
| Schema, time, and ledger | 24,407 | 685 |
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
| secp256k1 ECDSA (Jolt `ecdsa_verify`, GLV) | 183,397 | about 80 |
| BIP-340 Schnorr on secp256k1 (prototype on Jolt's inlines) | 188,318 | about 79 |
| ECDSA P-256 (the signer rule) | 453,227 | 35 (measured) |
| Ed25519 (the signer rule, software) | 787,904 | 21 (measured) |

secp256k1 is 2.5 times cheaper than P-256 because its endomorphism (GLV) halves the scalar
multiplications, where P-256 relies on prover-supplied fake-GLV advice that the guest must
check. P-256 stays the default because HSMs, cloud KMSs, and passkeys sign with it. A
secp256k1 signer rule would suit wallets and Bitcoin or Ethereum signers. The BIP-340 code is
a measurement prototype in `policy-guest`, not a rule: it takes the key's full point (x and
even y) so the guest needs no square root.

Reproduce the measurements (needs the `jolt` CLI):

```sh
cargo test --release -p arbor-policy-guest --test cycles -- --ignored --nocapture --test-threads 1
cargo test --release -p arbor-policy-guest --test signatures -- --ignored --nocapture
```

The same command also runs a differential check: the guest must accept and reject the same
vectors as the native code (valid signatures, high-s and tampered P-256, tampered Ed25519, and
a ledger that balances only by wrapping).

## Host requirements

A prover or verifier host that runs a guest using this crate must link the inline
registrations: `extern crate jolt_inlines_sha2; extern crate jolt_inlines_p256;`, with their
`host` features.
