# Arbor proof, receipt, and disclosure files

Arbor writes three portable files:

- **Proof files** (`*.arbor-proof.json`) are for auditors. Each one proves a
  single batch.
- **Receipt files** (`*.arbor-receipt.json`) are for entry owners. Each one
  covers a single entry.
- **Disclosure files** (`*.arbor-disclosure.json`) are for regulators and
  counterparties. Each one proves a single answer about the private log.

All are JSON documents. The Rust types are in `crates/proof-file`
(`arbor-proof-file`), which has no Jolt dependency for proof and receipt
files, so any tool can read them: the `arbor` CLI, `arbor-witness`, or a
script. The disclosure file is behind the crate's `disclosure` feature,
because its statement type comes from the disclosure guest crate.

This page is the specification. Proof and receipt files are version 2; the
disclosure file is version 1. Version 2
adds `statement.leaf_mode` and the receipt `nonce`: the log stores entry
commitments, not entries (see `docs/privacy.md`).

## Rules for readers

- Read `format` and `version` first. Reject a file whose `format` is not the
  expected string, or whose `version` you do not support, before you read
  anything else. A later version may change any other field.
- Reject unknown fields at every level. A file that carries more than the
  format allows (for example plaintext leaves) is not a valid file.
- Hashes are 64 lowercase hex digits; readers also accept uppercase. Other
  byte strings are hex, except `proof`, which is standard base64 with padding.
- Bound every size before you allocate. These are the limits in
  `arbor-proof-file`:

| Limit | Value |
| --- | --- |
| Whole file | 32 MiB |
| `proof` (decoded) | 16 MiB |
| `policy` (decoded) | 64 KiB |
| `anchor.note`, `anchor.log_root` | 1 MiB |
| `anchor.log` | 1 KiB |
| `anchor.consistency` | 128 hashes |
| `inclusion` | 64 hashes |
| `entry` (decoded) | 64 KiB |

A file that parses is not yet trusted. Parsing checks shape only. Checking
the proof, the policy hash, the anchor, and the chain is the verifier's job;
see [What a verifier checks](#what-a-verifier-checks).

## Proof file (`arbor-proof`, version 2)

```json
{
  "format": "arbor-proof",
  "version": 2,
  "statement": {
    "version": 8,
    "tree_size_old": 0,
    "tree_size_new": 3,
    "root_old": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "root_new": "9a1f…",
    "leaf_mode": "committed",
    "policy": {
      "policy_id": "5c0e…",
      "state_before": "1b7d…",
      "state_after": "c2a4…",
      "window_not_before": 1796083200,
      "window_not_after": 1796169599,
      "entry_count": 3,
      "manifest_count": 0,
      "transition_count": 0,
      "policy_id_after": "5c0e…",
      "transition_index": null,
      "pending_policy_id": null,
      "pending_effective_time": 0,
      "entries_pending": 0
    }
  },
  "verifier_key_id": "8d3e…",
  "proof": "AAEC…",
  "policy": "6172626f722f7031…",
  "anchor": {
    "kind": "checkpoint",
    "log": "http://localhost:2025/",
    "note": "example.com/log/testdata\n3\nmh8…=\n\n— example.com/log/testdata M7S0lg…\n",
    "consistency": []
  }
}
```

| Field | Meaning |
| --- | --- |
| `statement` | The public `arbor_core::AppendStatement`, exactly what the Jolt guest committed to. The zero-knowledge proof attests to it and nothing else. |
| `statement.version` | Statement format version. Version 3 hides the frontier and the entries and records `leaf_mode`. Version 4 adds `policy.entries_pending`. Version 5 adds `policy.manifest_count`. Version 6 adds the policy transition fields `policy_id_after`, `transition_index`, `pending_policy_id`, and `pending_effective_time`. Version 7 switches committed leaves to leaf v2 (BLAKE3 keyed, below); the fields are those of version 6. Version 8 (current) adds `policy.transition_count`, required: a version 8 file without it fails to parse instead of reading 0. Verifiers, receipt checks, the CLI, and the Explorer reject every other version, so a leaf v1 proof or receipt fails with a version error instead of being checked against the wrong leaf formula. |
| `statement.leaf_mode` | `"committed"`: each appended leaf is the leaf v2 commitment `BLAKE3-keyed_hash(BLAKE3("arbor/leaf/v2"), nonce \|\| entry)` for a random 32-byte nonce ([privacy.md](privacy.md#the-commitment-leaf-v2)), and the policy ran over the entries. `"plain"`: each leaf is the entry itself, for logs whose leaves are public anyway. |
| `statement.tree_size_old`, `root_old` | The tree the batch starts from. A verifier must compare these with a root it already trusts: the previous batch's `root_new`, or the empty tree at size 0. |
| `statement.tree_size_new`, `root_new` | The tree after appending `tree_size_new - tree_size_old` leaves. |
| `statement.policy` | `null` when no policy was checked. Otherwise: the policy ID; salted commitments to the private policy state before and after the batch; the public timestamp window; the number of leaves checked (`entry_count`); how many of them are signed manifests rather than entries (`manifest_count`, `transition_count`, how many are governance leaves: revocations, announcements, and activations, so the batch logged `entry_count - manifest_count - transition_count` entries); and `entries_pending`, the entries at the end of the batch covered by a signed manifest whose digest is not yet checked. Those entries are not yet proven signed: a later batch that completes the manifest proves them. Policy transitions: `policy_id_after` is the policy in force after the batch, equal to `policy_id` unless a signed transition switched it; `transition_index` is the batch-relative leaf at which it switched (at most one per batch, `null` without one); `pending_policy_id` and `pending_effective_time` announce a change that takes effect later (`null` and 0 when none), so auditors see it during its delay. |
| `verifier_key_id` | SHA-256 of the verifier key (`arbor_verify::Verifier::key_id`) the prover used. For this release it must be `APPEND_VERIFIER_KEY_ID` (`d8bf39f6…`), which anyone regenerates from the source and the public Dory seed `arbor/dory/v1` ([privacy.md](privacy.md#no-trusted-setup)). Verifiers compare it with their own key's ID for a clear error. They still verify the proof under their own key, never under one the file names. |
| `proof` | The Jolt proof (`jolt_sdk::serialize_verifier_object`), base64. |
| `policy` | The canonical policy encoding (`arbor_policy::Policy::encode`, `arbor/p2`), hex, or `null`. Its policy ID (`SHA-256("arbor/policy-id/v1" ‖ bytes)`) must equal `statement.policy.policy_id`, so an auditor can read the exact rules that were proven. The policy names the log origin it governs, which must be the anchored log's (step 8 below). |
| `anchor` | What ties `root_new` to a tree head the log committed to, or `null`. See below. |

### Anchors

An anchor shows that the proven `root_new` is the root the log itself
publishes, not one the operator made up. The anchor holds a tree head of
size S ≥ `tree_size_new`. `consistency` is the RFC 6962 consistency proof from
(`tree_size_new`, `root_new`) to that head. It is empty when S equals
`tree_size_new`. Because of this, a batch can end before the log's latest
tree head.

**`"kind": "checkpoint"`** is used for C2SP tlog-tiles logs: Tessera,
Sunlight, Static CT, and Rekor v2.

| Field | Meaning |
| --- | --- |
| `log` | Where the log is served, such as `https://log.example/`. Informational only. |
| `note` | The signed checkpoint note ([c2sp.org/tlog-checkpoint](https://c2sp.org/tlog-checkpoint)), byte for byte as served, including witness cosignatures ([c2sp.org/tlog-cosignature](https://c2sp.org/tlog-cosignature)). |
| `consistency` | Hex hashes, as above. |

A verifier checks the note's origin and log signature against log keys it
trusts. When it has a witness policy, it also checks that enough trusted
witnesses cosigned the note. Finally, it checks `consistency` from `root_new`
to the note's root.

**`"kind": "trillian_log_root"`** is used for Trillian logs.

| Field | Meaning |
| --- | --- |
| `log` | `trillian://host:port/<log id>`. Informational only. |
| `log_root` | Trillian's TLS-encoded `LogRootV1` (version, size, root, timestamp, revision, metadata), hex. |
| `consistency` | Hex hashes, as above. |

Its log origin, which the proof's policy must name, is `trillian/<log id>`
from `log`. Trillian signs no origin, so that binding rests on the
auditor's trusted start for the tree ([soundness.md](soundness.md#cross-context-replay)).

Trillian stopped signing log roots, so this anchor is not self-certifying.
`arbor audit --log trillian://…` checks it against the live log: it fetches
a consistency proof from the anchored size to the log's current root. Without
`--log`, the report marks a Trillian anchor as unverified.

## Receipt file (`arbor-receipt`, version 2)

The operator gives one receipt to the owner of each entry. Nobody else
receives it.

```json
{
  "format": "arbor-receipt",
  "version": 2,
  "statement": { "version": 8, "leaf_mode": "committed", "...": "same as the proof file" },
  "leaf_index": 1,
  "inclusion": ["5d2c…", "ab31…"],
  "entry": "6172626f722f6531…",
  "nonce": "8f3e…"
}
```

| Field | Meaning |
| --- | --- |
| `statement` | The statement of the batch that appended the entry. It must equal the `statement` of a proof file the owner (or an auditor they trust) verified. |
| `leaf_index` | The entry's position in the log. |
| `inclusion` | The RFC 6962 inclusion path from the entry to `statement.root_new`, for a tree of `statement.tree_size_new` leaves. |
| `entry` | The entry bytes, hex. For a policed log, this is the signed `arbor/e2` envelope. |
| `nonce` | 32 bytes, hex, when `statement.leaf_mode` is `"committed"`: the log leaf is `BLAKE3-keyed_hash(BLAKE3("arbor/leaf/v2"), nonce \|\| entry)` (leaf v2). `null` in plain mode, where the log leaf is `entry`. A receipt whose nonce presence does not match the mode is invalid. |

The nonce opens the owner's leaf, so a receipt goes only to that entry's
owner. In committed mode the other hashes on the inclusion path cover other
entries' commitments and reveal nothing about those entries.

## What a verifier checks

`arbor verify` (one file) and `arbor audit` (a chain of files) check, in this
order:

1. The file parses (format, version, shapes, limits).
2. `statement.version` is 6, and `tree_size_new ≥ tree_size_old`. An auditor
   that expects a private log also requires `leaf_mode` to be `"committed"`
   (`arbor` does unless given `--allow-plain-leaves`).
3. `verifier_key_id` equals the ID of the auditor's verifier key, and that
   key is the pinned one (`Verifier::check_pinned`), which the auditor can
   regenerate without any file from the operator.
4. If there is a policy: `policy` decodes, and its policy ID equals
   `statement.policy.policy_id`. The policy ID also equals the one the
   auditor expects. `entry_count` equals `tree_size_new - tree_size_old`. The
   window is well formed and inside the bounds the auditor accepts. An auditor
   that reports every entry as signed requires `entries_pending` to be 0 in
   the last proof it accepts.
5. The zero-knowledge proof verifies under the auditor's key. The proof must
   be a BlindFold proof, and the guest must not have panicked.
6. Chain: `tree_size_old` and `root_old` equal the previous batch's
   `tree_size_new` and `root_new`, `state_before` equals the previous
   `state_after`, and `policy_id` equals the previous `policy_id_after`. The first batch must start from a trusted start the auditor
   names explicitly: the empty tree and
   `arbor_policy::State::genesis_commitment()` (`--genesis`), a tree head they
   trust (`--trusted-root`), a proof file they already verified (`--after`), or
   a signed checkpoint (`--checkpoint`). Without one, a valid proof could start
   from a history the operator made up, so `arbor` refuses to run.
7. Anchor: the tree head verifies, as described in [Anchors](#anchors), and
   `consistency` links `root_new` to it. The audit requires the head of the
   chain to be tied to the log: by a signed checkpoint anchor on the last
   batch, or by `--log`, which checks that the live log's tree extends the
   head (no rollback, no fork).
8. Origin: the policy names the anchored log's origin (a checkpoint's first
   line, or `trillian/<log id>`), and the chain's policies all name the same
   one, which is also the origin of `--log`, `--log-key`, and the witnesses'
   checkpoints. Signed entries carry their policy's origin, so this is what
   stops another log's signed entries from being replayed into this one
   (`origin_mismatch`).

## Disclosure file (`arbor-disclosure`, version 1)

A disclosure file holds one zero-knowledge answer to a question about the
private log: an account's balance (exact, or at least a bound) at a proven
checkpoint, or totals over every entry between two proven checkpoints that a
public filter matches. It is produced by `arbor disclose` and checked by
`arbor verify-disclosure`, always together with the `arbor-proof` files of
the chain it is about.

```json
{
  "format": "arbor-disclosure",
  "version": 1,
  "statement": { "version": 3, "claim": { "balance": { "state": [32 numbers], "account": 5500, "bound": { "at_least": 300000 } } } },
  "disclosure_key_id": "<64 hex: SHA-256 of the disclosure verifier key>",
  "append_key_id": "<64 hex: SHA-256 of the append verifier key of the chain>",
  "proof": "<standard base64 of the Jolt proof>"
}
```

| Field | Meaning |
| --- | --- |
| `statement` | `arbor_disclosure::DisclosureStatement`, in that crate's own serde encoding (hashes are arrays of 32 numbers), carried unchanged so the verifier checks exactly what the guest committed. `claim` is `balance` (`state`, `account`, `bound`: `exact` or `at_least`) or `range` (`root_old`, `root_new`, `tree_size_old`, `tree_size_new`, `leaf_mode`, `filter`, `totals`). Unknown fields are rejected. Statement version 2 added `query_policy_id` (`arbor verify-disclosure` prints it when present); version 3 (current) opens leaf v2 commitments and is the only version this release accepts. |
| `disclosure_key_id` | The disclosure program's verifier key. It is a different program from the append guest, so it has its own key. |
| `append_key_id` | The append verifier key the linked chain was proven under. A disclosure links only to proof files with this `verifier_key_id`. |
| `proof` | The Jolt BlindFold proof, at most 16 MiB decoded. |

A verifier checks, in order:

1. The file parses (format, version, shapes, limits).
2. `disclosure_key_id` equals the ID of the verifier's disclosure key, and
   `append_key_id` equals the ID of the append key the chain was audited
   with.
3. `statement.version` is supported.
4. **Link.** The chain audits (every check above, from a trusted start), and
   the claim is about it. A balance claim's `state` equals some audited
   batch's `state_after` (`arbor_verify::link_balance`); the balance is the
   one after that batch. A range claim starts at some audited batch's
   `(tree_size_old, root_old)`, ends at a later or the same batch's
   `(tree_size_new, root_new)`, and has the log's `leaf_mode`
   (`arbor_verify::link_range`). Without a link, the claim is about a state
   or range the operator could have made up.
5. The zero-knowledge proof verifies under the disclosure key, with the panic
   flag false.

A range count of zero proves absence (non-membership, "no payments to
account X") only when `totals.entries_unreadable` is 0; the report says
whether it is.

## Versioning

Any change to the meaning or shape of a field increments `version`. Readers
reject versions they do not know. They never guess. The statement inside the
file has its own version (`statement.version`), which `arbor-verify` checks.
