# Soundness: what each public statement field guarantees

This is the map from every field a verifier reads to the guest check that
binds it, and what a **malicious prover** can and cannot make it say. The
prover is the operator: it controls the whole private witness (the old
frontier, every entry and nonce, the policy bytes, the policy state bytes,
both salts, and the window), chooses which leaves to prove, and can run the
guest as often as it likes. It cannot forge a Jolt proof for a run that
panics, and it cannot change the guest program.

Section "Findings" lists what this review found that the guests do not
bind; each has a status.

## Assumptions

1. **Pinned program.** The verifier uses its own verifier key, rebuilt from
   source and pinned (`APPEND_VERIFIER_KEY_ID`, `DISCLOSURE_VERIFIER_KEY_ID`
   in `arbor-verify`). A proof file's `verifier_key_id` is informational; a
   proof is never checked under a key the file names.
2. **Jolt soundness and zero knowledge** (BlindFold, `jolt-sdk` feature
   `zk`), with the Dory setup derived from the public seed `arbor/dory/v1`.
   The verifier requires the public panic flag to be false, so a run that
   rejects its witness proves nothing. The guests take no public input; the
   statement is the guest's whole public output.
3. **Hashes.** SHA-256 (RFC 6962 tree, policy IDs, state commitments) and
   BLAKE3 (leaf v2 commitments, the account tree) are collision resistant.
   Hiding additionally treats them as random oracles (privacy.md).
4. **Trusted start.** Append statements prove growth *from* a root; they do
   not prove the root is the log's. An auditor must start a chain from a root
   and size it already trusts: the empty tree at size 0 with the genesis
   policy state `State::genesis_commitment()` (salt zero, public), or a
   checkpoint it verified itself (log signature, witness cosignatures), with
   the policy state commitment of the proof that ended there. Everything
   below is relative to that start. A proof file's `anchor` is not covered
   by the proof; the auditor checks the checkpoint signature itself.

## Append statement (version 8)

Produced by `arbor_guest::append_checked` (`crates/guest`); every field is
computed inside the guest from the private witness, never copied from it
unchecked.

| Field | Bound by | A malicious prover cannot | It can |
| --- | --- | --- | --- |
| `version` | Constant `APPEND_STATEMENT_VERSION` in the guest; the verifier rejects any other | Present a v6 (leaf v1) proof as v8, or a v7 proof without `transition_count` as v8 | Nothing |
| `tree_size_old` | Witness value, checked: `frontier_old.len() == popcount(tree_size_old)` | Claim a size its frontier does not have the shape of | Pick any size; the root below binds it |
| `root_old` | Recomputed from the private frontier (`CompactRange::root`) | Invent a history: a different frontier gives a different root (SHA-256 collision otherwise) | Prove growth from a root that is not the log's: only the trusted-start check stops this |
| `tree_size_new` | `tree_size_old + leaf count`, `checked_add`, at most `APPEND_BATCH_LEAVES_MAX` more | Shrink the log or overflow | Append any number of leaves up to the batch limit |
| `root_new` | RFC 6962 appends of the batch's leaves to the frontier | Claim a root other than the frontier plus exactly these leaves | Choose the leaves (with a policy, only leaves the policy accepts) |
| `leaf_mode` | The witness's `EntriesNew` variant; committed leaves are recomputed as `commit_entry(nonce, entry)` from the bytes the policy reads | Append a commitment to one entry while the policy checks another | Prove a committed log's leaves as `plain` (the leaves are the 32-byte commitments it knows). Chains require one mode (`ChainRules::leaf_mode`), and with a policy those bytes fail to parse as entries |
| `policy` | `None` exactly when the witness has no policy | Make a policy statement without running the policy | Omit the policy; `ChainRules` with a policy rejects `None` (`PolicyMissing`) |

### Policy statement

Computed by `arbor_policy::check_batch` over the same entries the tree
appends (committed mode: the opened entries, whose commitments are the
appended leaves). The guest asserts `entry_count == leaves appended`,
`manifest_count <= entry_count`,
`manifest_count + transition_count <= entry_count`, `transition_count >= 1`
whenever `transition_index` is set, `transition_index < entry_count`, and that
the policy changes only at a transition.

| Field | Bound by | A malicious prover cannot | It can |
| --- | --- | --- | --- |
| `policy_id` | `SHA-256("arbor/policy-id/v1" ‖ policy_bytes)` of the bytes the guest decoded and enforced; decoding accepts only the canonical encoding (fuzzed: `fuzz/policy`). Policy v2 (`arbor/p2`) names its log origin, so the ID is per log | Enforce one policy and name another | Use any policy; the chain compares with the required one (`PolicyMismatch`) |
| `state_before` | `commit(state, salt_before)`: SHA-256 over the state meta, the state-tree root recomputed from the opened accounts and signer records and their multiproof, and the salt | Start from a state other than the one committed (fuzzed: partial and full states commit equally; every opened value is bound to the root) | Start from any state; the chain requires the previous `state_after` (`StateNotLinked`) or the genesis commitment |
| `state_after` | `commit(state after the batch, salt_after)` | Leave a state the rules did not produce | Pick the salt; a fresh one per batch hides whether the state changed |
| `window_not_before`, `window_not_after` | Witness values, checked `not_before <= not_after`. Manifest and transition times are always checked against it; **entry timestamps only under a time rule** (finding F2) | Put a manifest or transition outside the window; with a time rule, an entry | Choose any window; the auditor's `ChainRules::window` must contain it |
| `entry_count` | Number of leaves checked; asserted equal to the leaves appended | Skip a leaf | Nothing |
| `manifest_count` | Leaves accepted as signed manifests | Count an entry as a manifest | Nothing |
| `transition_count` | Governance leaves (revocations, announcements, activations), counted in `check_batch` (`crates/policy/tests/transition.rs`). Required in a v8 proof file: `arbor-proof-file` refuses a v8 statement without it rather than reading 0 | Hide an announcement, which leaves `transition_index` unset, or count one as an entry | Nothing |
| `entries_pending` | From the state: entries after the last manifest whose digest is not yet checked | Hide pending entries: they carry into the next `state_before` | Leave entries pending at the head; an auditor claiming "every entry was signed" must require 0 at the head it reports |
| `policy_id_after`, `transition_index` | Set only by a transition leaf signed by the governance quorum of the policy in force, naming its `policy_id`, with a time after the state's last timestamp | Switch policy without the old policy's admins | Nothing beyond what the admins signed |
| `pending_policy_id`, `pending_effective_time` | From the state: an announced transition not yet in force | Hide an announcement | Nothing |

## Disclosure statement (version 3)

Produced by `arbor_disclosure::disclose` (`crates/disclosure`).

| Field | Bound by | A malicious prover cannot | It can |
| --- | --- | --- | --- |
| `version` | Constant; verifiers reject others | Replay a leaf v1 disclosure | Nothing |
| `query_policy_id` | `SHA-256("arbor/query-policy/v1" ‖ encoding)` of the canonical query policy the guest enforced (fuzzed) | Claim a policy it did not enforce | Use `UNRESTRICTED`: the verifier must compare the ID with the one it expects (`arbor verify-disclosure --query-policy-id`, or `--query-policy` with the policy file) |
| Balance `state` | Recomputed commitment of the state bytes (full, or a multiproof opening the account) under the witness salt | Name a commitment the opened balance is not in | Use any state it ever committed to; `link_balance` ties it to a batch's `state_after`, and only a state some audited batch left links (finding F5: which batch) |
| Balance `account`, `bound` | The opened balance satisfies `Exact` or `AtLeast` | Prove a bound the balance misses | Choose which true bound to reveal, within the query policy |
| Range `root_old`, `tree_size_old`, `root_new`, `tree_size_new` | Rebuilt from the private frontier and every leaf (`apply_append`) | Total a different set of leaves | Pick the range; `link_range` requires it to start at the first audited batch's old root and end at the last one's new root |
| Range `leaf_mode` | The witness variant | Read a committed log as plain undetected: `link_range` compares modes | Nothing |
| Range `filter` | Public, applied in the guest | Apply a different filter | Nothing |
| Range `totals` | Counted over every leaf of the range | Omit a matching entry | Leave entries `entries_unreadable` (not canonical envelopes): a zero count proves non-membership only when that is zero too |

## Cross-context replay

- **Another log.** Statements name no log. A proof for `(R_old, N) → (R_new,
  N+K)` is valid wherever those roots are trusted, but the roots are hashes
  of the log's contents, so it says the same true thing about any log with
  that history. The binding to *this* log is the trusted start (assumption
  4). Policy states are salted, so two logs' states never share a
  commitment by accident.
- **Another policy.** `policy_id` is the hash of the enforced bytes; a proof
  under policy A never satisfies a requirement for B. Manifests and
  transitions name their `policy_id` and are rejected under another policy.
  Entry envelopes name the log origin instead, so an entry signed just
  before a policy transition stays valid after it.
- **Another log under the same keys** (finding F3, fixed). Every signed
  envelope (entry `arbor/e2`, manifest `arbor/m3`, transition `arbor/t2`, and
  the approval `arbor/a2` over the entry prefix) starts with its domain tag
  and then `origin_id = SHA-256("arbor/origin/v1" ‖ origin)`. The guest
  requires it to equal the policy's origin (`OriginMismatch`), and a
  transition may not change the origin (`TransitionOriginChanged`).
  Version 1 envelopes and `arbor/p1` policies are refused. The guest alone
  cannot tie the policy's origin to the log whose roots it proves: an
  operator of log B could run a policy declaring origin A and replay A's
  entries. So every party that knows the log checks it. The policy bytes a
  proof file carries must hash to its `policy_id` and name the origin of the
  log the proof is anchored to (`ProofFile::check_origin`): `arbor audit`
  checks every batch's anchor and then the live log (`--log`, `--log-key`),
  witness checkpoints, and attestations against the chain's origin
  (`origin_mismatch`); the attesting witness checks every proof against the
  checkpoint it cosigns; the Explorer reports an `origin` check per link;
  `arbor prove` and the service refuse a `--policy` for another log at
  startup. A tile log's origin is its checkpoint's first line, which the
  log signs. A Trillian log root names no log, so a Trillian tree's origin
  is the convention `trillian/<tree id>` (as the service binds its store,
  `trillian:<tree id>`); Trillian does not sign it, and the auditor's
  trusted start for that tree carries the trust that the tree is the one
  meant.
- **Another chain position.** A statement links only where its `root_old`,
  `tree_size_old` and `state_before` equal the head; replaying an old proof
  fails `RootNotLinked` or `StateNotLinked`. Within the log, manifests carry
  a per-signer sequence number and transitions a time after the last leaf, so
  neither is accepted twice. Signed entries share the manifest counter
  (finding F1, fixed; see "Sequence numbers").
- **Another program or leaf format.** The verifier key pins the guest ELF;
  statement versions separate leaf v1 from leaf v2; `leaf_mode` separates
  plain from committed.

## Sequence numbers

Each signer has one counter in the committed state, shared by its
manifests and its individually signed entries (`EntrySequence`,
`ManifestSequence`). A message is checked only where its signature is:

| Message | Rule | Why |
| --- | --- | --- |
| Signed entry | `seq > last` (gaps allowed) | Admission is exact: an entry the log rejects (an overdraft, say) never reaches it, and the signer's later entries, already signed with higher numbers, must still be accepted. With `== last + 1` one rejection would block every later entry until re-signed. Strictly increasing is all replay protection needs. The log proves what was appended, not what a signer meant to send, so gap detection is not a property it promises. |
| Manifest | `seq > last` (gaps allowed) | The same rule, because the counter is shared. `== last + 1` would not detect a withheld manifest anyway: if a signer signs manifest 10 and then entry 11, an operator can withhold the manifest and append the entry, after which the manifest can never be appended. |
| Entry covered by a manifest | `seq == 0` and a zero signature | The manifest's number and digest stand for it. |

A rejected leaf changes neither the counter nor anything else in the
state (tested: an overdraft with a valid signature and number leaves the
number free for the next entry). Counter records are never evicted, since
dropping one would let its signer's old messages replay; a new signer
beyond `STATE_SIGNERS_MAX` (65,535, counting signers with tracked spending)
is refused with `SignersTooMany`, not a panic. A message signed with
`seq = u64::MAX` locks its own signer out of further signed messages; only
the key holder can sign one, and `arbor sign` never does. A log that rotates keys
often will eventually hit this limit; "Retiring signer records" below
designs how to free records without reopening replay.

Counter records are leaves of the state tree (state v4), next to accounts,
so a batch opens and hashes only the signers it touches. A partial state
that leaves out a touched signer fails the batch (`SignerNotOpened`) and is
never read as "no record": that would let a prover replay a transfer by
hiding its signer's last number (tested in `tests/replay.rs`, with the
mutation that reads it as absent caught). State v3 kept these records in
the meta, hashed into both commitments on every batch: 10.6M cycles at
1,024 signers, against 93k in state v4, and 180k at 65,535
(`crates/policy/README.md`).

`arbor policy create` adds a strict time rule by default when the policy
has a signer or ledger rule. It is defense in depth, not the fix: it would
also reject an exact replay, but sequence numbers do so under any time rule.

### Retiring signer records (design, not implemented)

A log that rotates keys accumulates records for keys that will never sign
again, and `STATE_SIGNERS_MAX` eventually refuses new signers. Freeing a
record is safe only under one invariant:

> Never remove a record while any message its key has signed, or could
> sign, would pass the policy's signer check.

A record that disappears reads as `last = 0`, so every message the key ever
signed would be accepted again. Deleting it when the key leaves the
allowlist is not enough: a later policy transition can add the same key
back, and the operator holds all of its old signed messages. The design
therefore ties each signature to a key epoch that can only move forward.

1. **Epoch in the envelope.** Signed envelope v3 adds `key_epoch: u32`
   inside the signed bytes. The policy's signer rule lists each key with its
   current epoch, and the guest rejects an envelope whose epoch differs from
   the listed one (`SignerEpochStale`). Signatures under an old epoch can
   never verify again, whatever the state holds.
2. **One monotone counter.** The policy carries `epoch_next: u32`. A
   governance transition that adds a key, re-adds a removed one, or rotates
   one gives it `epoch = epoch_next` and increments the counter; the
   transition check refuses any policy whose `epoch_next` is lower than its
   predecessor's or that lists a key at an epoch it did not assign this way.
   So a re-added key always gets an epoch above every epoch it held before,
   and nothing per retired key has to stay in the state.
3. **Retirement.** The signer record gains the epoch it was created under.
   A batch may delete a record whose key is absent from the policy or listed
   at a different epoch. The guest opens the record first (the same rule as
   `SignerNotOpened`), so a prover cannot delete a record it did not show,
   and checks the epoch mismatch against the bound policy. Deletion
   decrements `signer_count`.
4. **Why replay stays impossible.** Every old message names the epoch it
   was signed under. After retirement that epoch is never listed again, so
   the signer check refuses the message before the sequence check reads the
   (now absent) record. A key re-added at a new epoch starts a fresh record
   at `last = 0`, and only messages signed under the new epoch can pass.
   The record's tracked spend resets with it, so a rotation also resets
   that signer's limit window; rotations need the governance quorum, which
   is the same authority that can raise the limit.

Tombstones alone (keep a leaf with `seq = u64::MAX`) also prevent replay,
since no message is above that number, but they free nothing: the
tombstone costs the same leaf as the record. Epochs are what let the record
go, because they move replay protection from the state into the signed
bytes and the policy.

Tests the implementation needs: a retired key's old entry fails after
re-adding it; a transition that lowers `epoch_next` or lists a key at an
unassigned epoch is refused; a retirement that does not open the record fails; and a
mutant that reads a missing record as `last = 0` for a listed key is caught.

## Decoders under fuzzing

Every decoder that reads prover-supplied or untrusted bytes has a cargo-fuzz
target in `fuzz/` (README there), with differential checks where a reference
exists:

| Target | Decoders | Differential and property checks |
| --- | --- | --- |
| `append_witness` | postcard `AppendWitness` (packed `EntriesNew`), as the guest decodes it | Round trip; hashed-first and hash-inside appends agree; every receipt verifies and opens no other entry; admission (`Checker`) and proving (`check_batch`) agree; a partial state proves the full state's statement; under a signer rule no leaf of an accepted batch is accepted again (F1); an accepted batch fails under the same rules for another origin (F3) |
| `policy_state` | `State::decode`, `PartialState::decode` | Accepted bytes are canonical; partial openings commit like the full tree; every opened balance and flag is bound to the commitment |
| `policy` | `Policy::decode` | Canonical; the ID is the hash of the bytes |
| `leaves` | `Entry::parse`, `Manifest::parse`, `Transition::parse` | Total; signed messages are prefixes; signature IDs strictly increasing |
| `disclosure_input` | postcard `DisclosureInput` | Canonical query policy; balance claims from a full and a partial state agree |
| `query_policy` | `QueryPolicy::decode` | Canonical |
| `files` | Proof, receipt, and disclosure JSON files | Total; write and re-read is the identity |

The guest decodes its private input with the same `postcard` and the same
crates as the native code, so the native targets cover the guest's parsing
logic. They do not cover the RISC-V build itself; the trace-only benchmark
(`prove_append`, `ARBOR_BENCH_TRACE_ONLY=1`) asserts the guest's statement
equals the native one.

## Findings

| # | Finding | Status |
| --- | --- | --- |
| F1 | **A signed entry can be appended twice.** An entry envelope's signature covered its timestamp, signer, and fields, but no sequence number. Under a signer + ledger policy without a *strict* time rule, the same signed transfer appended twice passed the policy: a double payment from one signature. | Fixed by envelope v2: entries carry a per-signer sequence number that must exceed the last one in the committed state (see "Sequence numbers"); strict time is the CLI default as defense in depth. Regression tests: `crates/policy/tests/replay.rs` (including a partial state that hides the signer), the guest run in `crates/verify/tests/prove_verify.rs`, and the `append_witness` fuzz target. |
| F2 | **The window binds entry timestamps only under a time rule.** `window_not_before/after` are in every policy statement, but without a `TimeRule` entry timestamps are not checked against it (manifest and transition times always are). A reader of the statement could assume all entries lie in the window. | Documented here; making the window always bind entries is a policy-semantics change, reported with F1. |
| F3 | **Signed leaves replay across logs.** An entry envelope named no log or policy; a manifest or transition named its policy but no log. Two logs under the same policy accepted each other's signed leaves. | Fixed: every signed message carries the log's origin ID, which the policy (v2) names and the guest compares; every verifier checks that the policy's origin is the anchored log's, and the service and `arbor prove` refuse a policy for another log (see "Cross-context replay"). Regression tests: `replay.rs`, `ProofFile::check_origin`, `arbor audit` (`a_policy_for_another_log_fails_the_audit`), the attesting witness (`other log`), and the service (`a_policy_for_another_log_is_refused`). |
| F4 | **`link_range` checks only the ends.** It compares the claim with the first and last statements; that the statements between them form one verified chain in one leaf mode is the caller's job (`arbor-chain::check_links`, as the CLI does). | Documented (API contract). |
| F5 | **A balance claim is "as of" a batch.** It links to whichever audited batch left its state; a claim about an older state still links. The CLI reports the batches it linked to (`linked_batches`); a verifier wanting the current balance must require the head. | Documented. |
| F6 | **A multiproof could carry impossible counts** (found by `fuzz/policy_state`). `PartialState::decode` accepted an account count and counterparty count that no state has: one account in the state, onboarded, while the opened account is present but not onboarded. Onboarding the opened account then broke `counterparty_count <= account_count`, an assertion, so the guest panicked. Not a soundness hole: the counts are in the committed meta and the opened values are bound to the root, so such a state never matches a real `state_before`. | Fixed: decode requires the unopened accounts to hold the unopened onboarded ones. Regression test in `partial.rs` and the crash input in `fuzz/corpus/policy_state`. |

Apart from F6, no fuzz target found a crash, a non-canonical encoding that
decodes, or a differential mismatch (run times in `fuzz/README.md`).
