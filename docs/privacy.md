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

## The commitment (leaf v2)

```text
key   = BLAKE3("arbor/leaf/v2")                         // LEAF_COMMITMENT_KEY, public
leaf  = BLAKE3-keyed_hash(key, nonce || entry)          // arbor_core::commit_entry
nonce = 32 bytes, uniformly random, fresh per entry (OS CSPRNG)
tree leaf hash = SHA-256(0x00 || leaf)                  // RFC 6962, unchanged
```

The log stores exactly the 32-byte `leaf`; Trillian, tile logs, witnesses,
and monitors handle it like any other leaf, and the tree above it is
ordinary RFC 6962 SHA-256. The nonce has a fixed length, so
`nonce || entry` parses one way.

- **Hiding:** with a random 32-byte nonce the leaf reveals nothing about the
  entry, even one an attacker can guess exactly (a yes/no audit flag, a small
  amount). A reused or predictable nonce breaks this for that entry.
- **Binding:** opening a leaf to two different entries needs a BLAKE3
  collision, so the operator cannot later swap an entry.

### Why keyed BLAKE3 is a sound commitment

The key is public, so it gives no secrecy; it is a fixed domain separator.
`keyed_hash` starts from the key instead of BLAKE3's IV and sets the
`KEYED_HASH` flag on every compression, so no input to it yields the same
compression chain as plain `hash`, `derive_key`, or a different key: leaf v2
commitments cannot collide with the state tree's BLAKE3 hashes (keys
"arbor/state-key/v3", "arbor/state-leaf/v3", "arbor/state-node/v3",
"arbor/state-signer-key/v4", "arbor/state-signer-leaf/v4") or
any other use of BLAKE3. With a fixed public key, `keyed_hash` is a hash
function with BLAKE3's claimed security: 128-bit collision resistance and
256-bit preimage resistance for its 256-bit output.

- **Binding** reduces to collision resistance: two openings
  `(n, e) != (n', e')` of one leaf are two distinct inputs `n || e` and
  `n' || e'` (distinct because the nonce has a fixed 32-byte length, so the
  inputs determine the openings) with equal `keyed_hash` output.
- **Hiding** holds with BLAKE3 modeled as a random oracle (as SHA-256 was
  for leaf v1): an adversary who does not know the 256-bit nonce gains an
  advantage only by querying the oracle on the right `nonce || entry`, which
  needs about 2^256 guesses. Without the random-oracle idealization, hiding
  rests on the PRF-like behavior of BLAKE3's compression with the nonce in
  the first message block; BLAKE3's analysis (7 rounds, a reduced-round
  ChaCha permutation) supports that the same way it supports its
  `keyed_hash` MAC, whose secret is the key rather than the first block.
  This is the one assumption leaf v2 adds over leaf v1; the account tree
  already relies on BLAKE3.
- A leaf v2 commitment is never a valid leaf v1 commitment by design:
  statement version 7 introduced leaf v2, and every verifier (proofs,
  receipts in `arbor-core`, the CLI, and the Explorer's wasm) rejects
  older statement versions by version before recomputing a leaf, so a v1
  receipt or proof is refused with a version error, never checked against
  the wrong formula.

Why change: inside the Jolt guest a 64-byte BLAKE3 compression costs about
850 cycles, a SHA-256 compression about 2,100. A commitment to a 128-byte
entry is three compressions either way, so it went from 7,108 to 3,110
cycles, and one proof holds a third more entries (`docs/benchmarks.md`).
Known-answer tests in `crates/core/src/commitment.rs` check
`commit_entry` against an independent Python model (`blake3` and `hashlib`
modules), including inputs that span several BLAKE3 chunks.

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
- The verifier key commits to the guest program, including its policy code,
  and to the Dory setup. Both are reproducible from public data; see
  [No trusted setup](#no-trusted-setup).
- Older formats do not parse: statement version 1 carried entries in plain
  text, and version 2 had no `leaf_mode`.

## No trusted setup

Jolt commits to polynomials with Dory, whose public parameters are lists of
elliptic-curve generators. Dory is sound only if nobody knows a discrete-log
relation between them. At the pinned Jolt rev (`dory-pcs` 0.5.0) the
generators come from the OS RNG on each machine's first run and are cached in
`~/.cache/dory/dory_N.urs`. An honest run learns no relations, but nobody can
check how a cached file or a verifier key was made, and an operator that wrote
generators with known logs could forge append and disclosure proofs. Before
this fix, auditors had to take the verifier key from the operator.

Arbor now derives every generator from a public seed
(`arbor_verify::dory_setup`):

- Each generator is the first hashed x-coordinate on the curve:
  `x = SHA-256(…seed…) ‖ SHA-256(…) mod q` with seed
  `"arbor/dory/v1" ‖ max_log_n ‖ label ‖ index ‖ attempt ‖ coordinate`, the
  y sign from another hash, then cofactor clearing. Nobody knows a discrete
  log between two such points.
- RFC 9380 hash-to-curve would be preferable, but `ark-bn254` at our arkworks
  rev implements neither its SWU nor its WB map configuration for BN254, so
  we use try-and-increment over SHA-256, which needs only field reduction and
  square roots. It is not constant time, which does not matter for public
  generators.
- No RNG stream is involved, so the derivation does not depend on `rand` or
  ChaCha versions. A known-answer test pins the first generators byte for
  byte (its G1 values were checked against an independent Python
  derivation), `DORY_URS_PINS` pins the SHA-256 of each whole `dory_N.urs`
  (sizes 28 and 34, the two the guests use), and Cargo.lock pins every crate.
  A dependency change that moves any generator fails CI. Changing the
  derivation means a new domain (`arbor/dory/v2`) and new pins, on purpose.
- `dory_setup::install_pinned()` writes the files before any preprocessing
  and replaces any other file there (tested with a planted random setup).
  Every prover and verifier path calls it: the service, the CLI, examples,
  tests, and benchmarks.

The guest ELFs also rebuild byte for byte (checked from a fresh target
directory and from a copy of the checkout at another path) with the pinned
Rust toolchain and jolt CLI, so the verifier keys are reproducible end to
end. A manual `jolt build` must pass the same flags `compile_prove_*` does,
including `--backtrace off` (jolt-sdk's default; without it the ELF links
backtrace code and differs), plus `--stack-size`/`--heap-size` from the
guest's `#[jolt::provable]` attributes and `--features guest`. The repo pins all four values in `arbor-verify`:

| Pin | Value |
| --- | --- |
| `APPEND_GUEST_ELF_SHA256` | `d7b919b692778cf100cac190ef2f8bae579dba639706f80f24f6f97ed24e230e` |
| `APPEND_VERIFIER_KEY_ID` | `d8bf39f6e66037d0bf1b69455df5ddc29a3c0c29fa1e44109c772b6ffe8b1f41` |
| `DISCLOSURE_GUEST_ELF_SHA256` | `4e71cc5bbf0b56661e1d84c49aafe9ce53ab916370850826f4fb92a5525c1715` |
| `DISCLOSURE_VERIFIER_KEY_ID` | `fd3659e27f359c9fe7865c1caa95472c40ab8b4917e9f80c868734eb26d26bfc` |

The CI job "Verifier keys reproduce from public data" deletes the Dory cache,
rebuilds both guests in an empty directory, and compares all four.
`arbor setup` refuses to write a key unless the ELF and the key match the
pins. An auditor therefore regenerates the key themselves (`arbor setup`, or
`Verifier::new`) or checks `Verifier::check_pinned` on a key they were
given; they never need to trust a key file from the operator. Every change
to guest code changes the pins, in the same commit.

What is still trusted: SHA-256 and BLAKE3 (leaf commitments and the account
tree), the BN254 discrete-log assumption, Jolt's
soundness, and the toolchain that builds the guest. The draft upstream issue
in [`docs/upstream-jolt-dory-setup.md`](upstream-jolt-dory-setup.md) asks
Jolt for a seeded setup so this need not live in Arbor.

## Private disclosures

Append proofs answer "did the log grow honestly?". Disclosure proofs answer a
regulator's or counterparty's question about the same private data, and
reveal the answer and nothing else. They come from a second guest program,
`arbor-disclosure` (`prove_disclosure`), with its own verifier key
(`DisclosureVerifier::key_id()`). The append guest and `append_checked` are
unchanged. Every disclosure has a versioned public statement
(`DisclosureStatement`, version 3) holding a `query_policy_id` and one claim, and that claim names a
commitment or roots the append chain already proved, so an auditor can tie it
to the audited history.

| Disclosure | Public claim | Private witness | Ties to the log via |
| --- | --- | --- | --- |
| **Balance** | `state`, `account`, and `Exact(b)` or `AtLeast(b)` | The policy state's canonical encoding and its salt | `link_balance`: `state` equals a verified append statement's `policy.state_after` |
| **Range** | `root_old`, `tree_size_old`, `root_new`, `tree_size_new`, `leaf_mode`, `filter`, `totals` | The old frontier and every `(nonce, entry)` in the range | `link_range`: the roots and sizes are the first statement's old checkpoint and the last statement's new one |

We chose these two because they cover the most buyer questions with one
mechanism each:

- **Balance** is proof of solvency or reserves ("customer A holds at least
  1,000,000"), a per-customer statement, or a covenant check, at an exact
  checkpoint. `AtLeast` reveals only the threshold.
- **Range** covers volume in a time window, event counts by kind, an
  account's debits and credits, and membership or non-membership of an entry
  ID, depending on the filter. A filter combines an inclusive timestamp
  window, an optional signer, an optional exact field match
  (`tag == value`, value at most 64 bytes), and optional ledger postings
  (all postings, or only one account's). `RangeClaim::concat` adds up
  adjacent proven ranges, so a window can span many proofs.

### What makes them sound

- **Balance.** The guest decodes the private bytes as a canonical
  `arbor_policy::State` (state v4) and recomputes its commitment
  `SHA-256("arbor/state/v4" || salt || SHA-256(meta) || tree_root)`,
  where `tree_root` is the sparse Merkle root over every account and signer
  record (keys, leaves, and nodes are each one BLAKE3 `keyed_hash` of a
  64-byte block under a separate public key per kind; the collision
  argument is at the top of `crates/policy/src/accounts_tree.rs`). The
  witness is usually a `PartialState`: the meta and the one account, with a
  multiproof the guest walks from the root along the account's key, so the
  root, and hence the commitment, comes out right only if the opened balance
  (or its absence) is the committed one. A prover can prove facts
  about a state it made up, but then the claim names that state's
  commitment. Because every append statement's `state_after` is computed in
  the append guest from the state the ledger rule produced, no verified
  statement contains the made-up commitment, and `link_balance` rejects the
  claim. Opening a different salt fails the same way. The balance is the one
  after the batch whose `state_after` it links to, so its checkpoint is that
  statement's `(root_new, tree_size_new)`.
- **Range.** The guest rebuilds the tree from the private frontier and opens
  every leaf in the range: in committed mode it recomputes each
  `commit_entry(nonce, entry)` and appends it, exactly as the append guest
  does. Both roots therefore bind the whole range. Leaving an entry out,
  adding one, or changing one yields a `root_new` that no verified append
  statement has (tested in `hiding_an_entry_changes_root_new`). The totals
  are complete, not just correct for the entries shown. Ledger postings are
  parsed by `arbor_policy::rules::ledger::parse_postings`, the same function
  the ledger rule uses, so a disclosure cannot read a transaction differently
  from the policy that admitted it. Sums are exact (`u128`).
- **Unreadable entries are counted, not skipped.** An entry that is not a
  canonical envelope, or whose postings are missing or malformed when a ledger
  filter asks for them, goes to `totals.entries_unreadable`. A zero count is
  proof of absence (non-membership, "no events of kind K", "no volume") only
  when `entries_unreadable` is also zero. For a log whose policy enforces the
  schema and ledger rules it always is.
- **Non-membership over the whole log** needs a range from `tree_size_old =
  0` to the checkpoint in question. That means proofs covering every entry,
  concatenated with `concat`.
- **Leaf mode is checked.** `link_range` requires the claim's `leaf_mode` to
  match the log's. Otherwise a prover could read a committed log as plain,
  where every leaf is unreadable and every count is zero.
- **Zero knowledge.** Same as append proofs: `jolt-sdk` with `zk`
  (BlindFold). `DisclosureVerifier::verify` rejects non-ZK proofs, and the
  guest panics on any witness that does not support its claim. That includes
  a bound the balance does not meet. Verifiers require the panic flag to be
  false.

Tests that fail if this breaks: `crates/disclosure/src/tests.rs` (forged
state, false bound, hidden entry, unreadable entries, non-membership, concat),
and `crates/verify/tests/disclosure.rs` (real ZK proofs: tampered balance,
account, state, totals, filter, and root all fail to verify; no 16-byte
window of an entry, nonce, state encoding, or salt appears in the proof or
the JSON bundle).

### What a disclosure reveals, and to whom

| Party | Learns |
| --- | --- |
| **Recipient** of a balance disclosure | That `account`'s balance at one checkpoint is exactly `b`, or at least `b`. The account ID is public in the claim. Nothing about other accounts, the number of accounts, or any entry. |
| **Recipient** of a range disclosure | The filter (chosen by the recipient), the number of matching entries, the number of unreadable ones, and the debit and credit totals of the selected postings. Nothing about any single entry beyond what those aggregates imply. |
| **Log readers, witnesses** | Nothing; disclosures are not written to the log. |
| **Operator** | Everything, as before. Only the operator, which holds the witnesses, can produce disclosures. |

### Disclosure query policy

A `QueryPolicy` (`arbor_disclosure::query`, 45 canonical bytes, magic
`arbor/q2`) is the operator's guardrail against answers that single out
individuals. It has two layers:

| Rule | Where it is enforced | What an auditor can rely on |
| --- | --- | --- |
| Which claims are allowed: exact balances, `AtLeast` balances, range counts, range amounts, filters on one account, filters on one signer | **In the guest.** The guest decodes the policy and panics on a forbidden claim. | Proven for every disclosure carrying the policy's ID. |
| Minimum group size: a range that discloses amounts must match 0 or at least `amounts_matched_min` entries | **In the guest.** | Proven. Counts alone (membership, event counts) are allowed below the minimum. |
| Range alignment: range endpoints on epoch checkpoints (tree sizes that are multiples of `range_epoch_leaves`), time filters on whole `time_bucket`s; 0 turns either off | **In the guest.** | Proven. Two allowed ranges differ by whole epochs and buckets, never by one hand-picked entry, so differencing aggregates yields at most bucket-level resolution. |
| Per-requester budget (`requester_queries_max` per `requester_window_ms`) and per-requester-per-account budget (`account_queries_max`) | **By the operator**, in `QueryGuard`, before proving. They need history across proofs, which one proof cannot see. | Declared, not proven: the values are part of the bytes the ID hashes, and the guard's log is the evidence. |

Every disclosure statement (version 2) carries
`query_policy_id = SHA-256("arbor/query-policy/v1" || encoding)`, so an
auditor knows which guardrails applied and can compare it with the policy the
operator published. `QueryPolicy::UNRESTRICTED` allows everything; its ID
says so publicly (the CLI uses it until it gains `--query-policy`).

`QueryGuard::check(requester, witness, time_ms)` runs before proving:

- It refuses empty or overlong requester IDs, a clock that goes backwards,
  and more than `GUARD_ATTEMPTS_MAX` (65,536) attempts in the window.
- Every query that reaches evaluation counts against both budgets, refused
  ones included: a refused `AtLeast` query still tells the requester the
  balance is below the bound. Tell requesters only "refused", never why.
- It runs the guest's own check natively (`disclose`), so a forbidden claim,
  a too-small group, or a false bound fails before any proving.
- It writes a `QueryRecord` for every decision (time, requester, account,
  and the statement or the refusal) to a `QueryLog` the operator must persist.
  Records hold only public data.

Range totals also count signed batch manifests (`arbor/m3` leaves) in
`totals.leaves_manifest`, apart from unreadable entries, so a log with
manifests still supports absence claims.

### Threat model and limits

- **Who is trusted for what.** The operator is trusted to keep data
  confidential, but not to be honest. It cannot make a false claim that links
  to the audited history, barring a SHA-256 collision or a Jolt soundness
  bug. It can refuse to answer. Recipients learn only what claims say.
- **Aggregates can identify individuals.** A range that matches one entry
  reveals that entry's amount, and so does the difference of two overlapping
  ranges. Repeated `AtLeast` queries with different thresholds binary-search
  an exact balance. The disclosure query policy below limits this; it cannot
  remove it. Without range alignment, two allowed ranges that differ by one
  entry reveal it; with alignment, the difference is a whole epoch or time
  bucket, which still reveals an epoch that holds a single matching entry.
  Choose epochs and buckets large enough that they hold many entries, and
  keep the budgets and query log.
- **Timestamps are the signer's.** Window filters compare entry timestamps.
  They mean wall-clock time only as far as the policy's time rule and window
  enforce it.
- **One proof's capacity.** Under the 2^24 trace cap, one range disclosure
  covers about 1,170 ledger entries (`docs/benchmarks.md`); longer ranges are
  split and concatenated. A balance disclosure opens one account of the
  state with a multiproof (`PartialState`), so it costs about 56,000
  cycles even at the 65,536-account maximum. A policed append opens only
  the accounts its batch touches. One proof holds about 504 ledger
  transfers over 1,024 accounts or 217 over 65,536, and under the full
  signed-manifest policy (Ed25519 signers, strict time, manifests, ledger)
  about 369 entries over 1,024 accounts or 193 over 65,536. Larger batches
  are split into several proofs, which chain.
- **Membership of a specific entry** an owner holds is cheaper as an
  `EntryReceipt` (no proof at all). Range membership is for a third party who
  asks "is there an entry with ID I" without being given the entry.
