# The `arbor` command

`arbor` runs a private, provable audit log from the shell. It has three
audiences:

- **Operators** sign entries, append them to a log, and prove each batch.
- **Auditors** verify the proofs.
- **Entry owners** check their own entry.

Build it with `cargo build --release -p arbor-cli`. The binary is
`target/release/arbor`. Proving needs the `jolt` CLI (see
`etc/docker/Dockerfile`), or a pre-built guest passed with `--guest-elf`.
Verifying needs neither.

Exit codes are 0 when everything verified, 1 when a verification ran and
failed, and 2 for a usage or I/O error.

## Files

| File | Who keeps it | What it is |
| --- | --- | --- |
| `signer.key` | operator, secret (0600) | `arbor-signing-key` JSON: a P-256 or Ed25519 secret |
| `signer.key.pub` | public | `p256:<x‖y hex>` or `ed25519:<hex>` |
| `*.policy` | public | Canonical policy bytes (`arbor/p2`, naming the log origin); their hash is the policy_id |
| `*.entries` | operator, private | One signed entry envelope per line, hex |
| `*.entries.nonces` | operator, private | One nonce per entry, which hides it in the log |
| `arbor-operator-state.json` | operator, private | Frontier, policy state (balances, last timestamp), salt |
| `proofs/*.arbor-proof.json` | public | One per batch; see [proof-format.md](proof-format.md) |
| `receipts/*.arbor-receipt.json` | that entry's owner | The entry, its nonce, and its inclusion path |
| `arbor-verifier.key` | public | Verifier key for the guest program (`arbor setup`) |

## Operator

```sh
arbor keys generate --scheme p256 --out hsm.key        # prints the public key
arbor keys generate --scheme ed25519 --out teller.key
arbor keys public hsm.key

arbor policy create --out bank.policy --origin example.com/log/testdata \
  --signer hsm.key.pub --signer teller.key.pub \
  --field 1:ascii:1:64 --field 3:bytes:1:273 \
  --time strict --ledger-tag 3 --issuer 0               # prints the policy_id
arbor policy show bank.policy [--json]

arbor sign --key hsm.key --policy bank.policy --entries day1.entries --timestamp 1796461200 \
  --field "1=Payroll deposit" --postings-tag 3 --posting 0:debit:500000 --posting 1001:credit:500000

arbor prove --log http://localhost:2025/ --log-key "$LOG_VKEY" \
  --policy bank.policy --entries day1.entries
```

Options for each command:

- `--signer` takes `p256:<hex>` (64-byte x‖y, 65-byte uncompressed, or
  33-byte compressed), `ed25519:<hex>`, a P-256 PEM `PUBLIC KEY` (as cloud
  KMS exports it), or a file holding any of these.
- `--field TAG:ascii|bytes:MIN:MAX[:optional]` declares a schema field.
  Fields not listed are rejected unless you pass `--allow-unknown-fields`.
- `--origin` names the log the policy governs: a tile log's checkpoint
  origin (the name in its `--log-key`), or `trillian/<log id>` for a Trillian
  tree. Every signed entry and manifest carries it, so nothing signed for one
  log is accepted by another. `arbor prove` and the service refuse a policy
  for another log, and `arbor audit` fails with `origin_mismatch`.
- `--time strict|non-decreasing|none` requires timestamps inside the batch
  window and in order. The default is `strict` when the policy has a signer
  or ledger rule.
- `--ledger-tag TAG --issuer ACCOUNT...` requires every entry's postings to
  balance. No account other than the issuers may go negative.
- `sign --policy bank.policy` signs the canonical `arbor/e2` envelope for the
  policy's log, with the key's next sequence number: one more than the
  largest of the key's own counter (`<key>.seq`, next to the key file), the
  operator state (`--state`, default `arbor-operator-state.json`), and the
  batch file. The counter is written durably before the signature, so a key
  never hands out a number twice, and signers may sign later batches before
  earlier ones are proven. Keep the counter with the key; a lock file
  (`<key>.seq.lock`) serializes concurrent `arbor sign` runs with one key.
  The log accepts a signed entry only with a number above the signer's last
  (manifests too; gaps are fine), so a replayed entry is refused. P-256
  signatures are normalized to low s.
- `--manifest-entries-max N` lets an allowed signer vouch for up to N
  entries with one signed `arbor/m3` manifest instead of one signature each
  (an HSM signing a whole run of payments). Entries outside a manifest still
  need their own signature.
- `--limit-entry-max AMOUNT [--limit-period S --limit-period-max AMOUNT]` caps
  what one signer moves per transaction and per period (needs `--ledger-tag`
  and `--time`).
- `--admin KEY... --quorum N --delay S` adds governance: `N` of the admins
  (default: a majority) may change the policy with a signed transition. A
  policy without admins can never change.

Signing a batch with one manifest:

```sh
arbor sign --key hsm.key --policy bank.policy --entries day1.entries --pending --field "1=Payroll deposit" ...
arbor sign --key hsm.key --policy bank.policy --entries day1.entries --pending --field "1=Payroll deposit" ...
arbor sign --key hsm.key --policy bank.policy --entries day1.entries --manifest \
  --state arbor-operator-state.json        # reports the manifest's sequence number
```

`--pending` adds the entry with the key's ID and an all-zero signature.
`--manifest` covers this key's trailing run of pending entries. It draws
their nonces (the `<entries>.nonces` file `arbor prove` reuses), chains the
leaf commitments, signs once, and inserts the manifest leaf before them. The
manifest is a log leaf of its own and is not counted as an entry. Its
sequence number comes from the same counter as signed entries. The guest rejects a skipped, replayed, or reordered
number, and any covered entry or nonce changed after signing.

`arbor prove` does the following, in this order:

1. Checks the batch against the policy natively, so a bad batch fails at
   once with the reason (for example `Overdraft { account: 1001 }`).
2. Draws a random nonce per entry and writes them to `<entries>.nonces`
   before submitting anything.
3. Submits `commit_entry(nonce, entry)` for each entry, never the entry
   itself, one at a time, and checks that each lands at the next index.
4. Reads the leaves back from the log and proves exactly those.
5. Checks the root it computed against the log's signed tree head.
6. Proves the batch with the Jolt guest. Proving 1 to 35 signed entries
   takes about 13 to 25 s.
7. Writes `proofs/<old>-<new>.arbor-proof.json`, with the checkpoint anchor,
   and one receipt per entry under `receipts/`.
8. Only then updates the state file.

If `prove` stops after submitting, rerun it with `--no-submit`. It reuses the
same nonces, so the commitments already in the log still open. Use
`--plain-leaves` only for a log whose entries are meant to be public.

With an Arbor service (`bin/service`), the service draws the nonces, appends
the commitments, and proves for you. `arbor submit` sends a batch file and
prints the job ID that entry owners use with `arbor receipt --server`:

```sh
arbor submit --server http://localhost:50051 --entries day1.entries
```

To get a new checkpoint cosigned, `arbor log witness-request --log URL
--log-key VKEY --old N` prints a C2SP tlog-witness `add-checkpoint` body: the
consistency proof from size N (the size the witness last cosigned) to the
log's latest checkpoint, then the signed checkpoint. POST it to
`/add-checkpoint`, or wrap it with proof files for an attesting witness's
`/arbor/attest-checkpoint` (see [witness.md](witness.md) and
`scripts/demo.sh`).

### Changing the policy

A governed policy changes inside the log, at a transition leaf the guest
checks like any other, so every auditor sees and verifies every change.
Write the new policy with `arbor policy create`, then:

```sh
# A leaked key: a change that only takes powers away applies at its leaf.
arbor policy transition revoke --policy bank.policy --to bank-revoked.policy --out revoke.transition
arbor policy transition sign revoke.transition --key board1.key    # each admin, in turn
arbor policy transition sign revoke.transition --key board2.key
arbor policy transition append revoke.transition --entries day2.entries
arbor prove ... --policy bank.policy --entries day2.entries          # the policy in force

# Anything else (a new signer, a higher limit) is announced, then waits out the delay.
arbor policy transition announce --policy bank-revoked.policy --to bank-raised.policy --out raise.transition
#   ... sign by a quorum, append, prove ...
arbor policy transition activate --policy bank-revoked.policy --to bank-raised.policy --out activate.transition
arbor policy transition append activate.transition --entries day3.entries
```

- `revoke` refuses a new policy that does more than remove signers,
  approvers, or onboarding admins. It takes effect at its own `--time`.
- `announce` takes effect at `--time` plus the delay, or a later
  `--effective-time`. Until then every proof's statement shows it as pending.
- `activate` needs no signatures; anyone may append it. Its effective time
  comes from the operator state's pending announcement. The guest refuses it
  before that time (`TransitionTooEarly`), and the CLI does not pre-check
  this, so an early attempt fails in `arbor prove`.
- The transition file (`arbor-policy-transition` version 1, JSON) holds the
  unsigned leaf and the old policy's admin keys. It is public. `sign` checks
  the key is an admin and has not signed yet, `show` lists who signed, and
  `append` checks every signature and the quorum, then appends the leaf.
  `--time` (default now) must be after every earlier leaf in the log.
- Prove each batch with the policy in force at its start. After a batch that
  switches the policy, `arbor prove` records the new policy ID in the state
  file and refuses the old policy file for the next batch.

To create a Trillian tree, run
`arbor log create-trillian-tree --endpoint localhost:8090`, which prints a
`trillian://localhost:8090/<id>` locator to pass as `--log`.

## Auditor

```sh
arbor setup --verifier-key-out arbor-verifier.key   # once; prints the key ID to publish
arbor verify proofs/000000000000-000000000003.arbor-proof.json \
  --verifier-key arbor-verifier.key --genesis --log-key "$LOG_VKEY"
arbor audit proofs --verifier-key arbor-verifier.key --genesis --policy-id "$POLICY_ID" \
  --log http://localhost:2025/ --log-key "$LOG_VKEY" \
  --witness "$WITNESS_VKEY" --quorum 1 --report audit.json
```

**Build the verifier key yourself; never take it from the operator.**
`arbor setup` rebuilds both verifier keys from this source tree and a Dory
setup derived from the public seed `arbor/dory/v1` (no trusted setup; see
[privacy.md](privacy.md#no-trusted-setup)). It refuses unless each guest
program hashes to the ELF pinned in this release and each key to the pinned
key ID (`arbor_verify::APPEND_VERIFIER_KEY_ID` and
`DISCLOSURE_VERIFIER_KEY_ID`). Run it from source (needs the jolt CLI), or
with `--guest-elf` and `--disclosure-elf` pointing at pre-built programs,
such as `/opt/arbor/guest-elf` in the Docker image; those must still match
the pins.

`verify`, `audit`, `receipt`, and `verify-disclosure` refuse a
`--verifier-key` or `--disclosure-key` whose ID is not the pinned one, so a
key file handed over by someone else cannot slip in a different program or
setup. `--allow-unpinned-key` overrides this for development builds of a
changed guest only. A proof made under another key fails with
`verifier_key_mismatch` (or `disclosure_key_mismatch`).

**A trusted start is required.** A valid proof only says that *some* log
with root `root_old` grew. Pass exactly one of these:

| Option | Start |
| --- | --- |
| `--genesis` | The empty log and the genesis policy state. |
| `--trusted-root SIZE:ROOT` | A tree head you already trust. Add `--trusted-state` to also pin the policy state. |
| `--after PREV.arbor-proof.json` | Where a proof you already verified ended. |
| `--checkpoint NOTE` | A signed checkpoint, verified with `--log-key` and your witness policy. |

`verify` and `audit` check how batches link with `arbor_chain::check_links`
(see [crates/chain](../crates/chain/README.md)), one batch at a time so the
report names the failing file, and then each batch's proof.

`audit` takes files and directories in any order. It orders them by
`tree_size_old`, keeps only statements in memory, and verifies one proof at a
time, so chains of thousands of batches are fine. A proof holds about 1,490
leaves, or 35 signed entries. The audit stops at the first failure.

Other options:

- `--policy-id` pins the policy. Without it, the first batch's policy is
  required of every later batch.
- `--window-bounds MIN:MAX` bounds every batch window.
- `--allow-plain-leaves` accepts batches whose log leaves are the entries
  themselves. Without it, they fail with `leaf_mode_plain`.
- `--witness VKEY` (repeatable) and `--quorum N` require N distinct trusted
  witnesses to have cosigned a tree head that contains the audited head. The
  audit counts cosigners from three places: the last batch's anchor, the live
  log's checkpoint (`--log`), and every `--witness-url`.
- `--witness-url URL` (repeatable) fetches a witness's latest cosigned
  checkpoint of the log from `GET URL/<sha256(origin) hex>/checkpoint` (the
  `arbor-witness` monitoring endpoint, port 7380 in compose). The note must
  carry the log's signature. It counts when it equals the head, or is larger
  and consistent with it (checked through `--log`). A witness checkpoint that
  is behind is reported but not counted; one that disagrees with the head is
  a fork and fails the audit (`log_forked`).
- `--require-attestation VKEY` (repeatable) requires an
  `arbor-attestation/v1` note signed by one of these keys, fetched from a
  `--witness-url` (`GET URL/<sha256(origin) hex>/attestation`). It must name
  this log, the chain's policy and verifier key, cover every leaf from the
  trusted start (`attested-since` ≤ start), and end at the head or a tree that
  contains it. See [witness.md](witness.md).
- `--log` checks the head against the live log, and is the only way to anchor
  a Trillian log, whose roots are unsigned. Without `--log`, `audit` fails
  unless the last batch's checkpoint anchor verified. Pass
  `--allow-unanchored` to accept a head that is not tied to the log.

## Reading an audit report

```text
Arbor audit report
==================
Verifier key   4ab98b4f…                       (1)
Policy         91ceddea…
Policy changes leaf 4: 5d1f0b2a… by signed transition                   (7)
Announced      e81c44d0… takes effect at 1796462100 (proven, not yet in force)
Trusted start  size 0, root e3b0c442…7852b855  [genesis (empty log, genesis policy state)]   (2)

Batches (2 verified)
  #1   0 -> 3 (+3 entries), window [1796428800, 1796515199], zk proof ok   (3)
        file proofs/000000000000-000000000003.arbor-proof.json
        root_new 6c3a…
        anchor checkpoint at size 3 (signature verified), consistent   (4)
        witnesses: none                                                  (5)
  #2   3 -> 4 (+1 entry), ...

Head           size 4, root 2f0e…
Anchored by    anchor + live_log                                         (6)
Live log       http://localhost:2025/ at size 4, root 2f0e…: consistent with the head

PASS: 4 entries in 2 batches were appended under the policy, from the trusted start to the head.
```

1. The verifier key every proof was checked against, and the policy every
   batch satisfied. Compare both with what the operator published.
2. Where the chain starts, and why you trust it. `Policy` is the policy the
   chain started under (compare it with `--policy-id`).
3. Each batch has a verified zero-knowledge proof. Its first leaf continues
   the previous batch, and its hidden policy state continues the previous
   batch's. It shows the public window and what it appended: entries, plus
   signed manifest leaves and policy transition leaves when there are any
   (`+3 entries + 1 manifest + 1 transition`).
   The entries, nonces, balances, and signers stay hidden.
4. The log signed a tree head that contains this batch's `root_new`.
5. The witnesses that cosigned that checkpoint, with their timestamps.
6. What ties the head to the real log: a signed `anchor`, the `live_log`,
   or both. `NOT anchored` means the chain is internally valid but you have
   not seen the log commit to it.
7. Every policy switch the guest proved: the transition leaf's index and the
   policy in force after it (the last line is the policy at the head). Each
   needed a quorum of the previous policy's admins, and a loosening one waited
   out its delay. `Announced` is a change signed but not yet in force. In
   JSON: `policy_changes[]` (`leaf_index`, `from`, `to`) and
   `policy_announced`.

When the head batch ends inside a signed manifest that continues into the
next batch, the PASS line adds "The last N entries are under a signed
manifest that the next batch checks: not yet proven signed." (`head.entries_pending`
in JSON). Those entries are appended and policed, but their signature is
proven only once the next batch closes the manifest.

On failure the report names the file and the check, for example:

```text
  FAILED  proofs/000000000003-000000000006.arbor-proof.json
          the batch starts from 3 leaves with root caab…, but the trusted root is 0 leaves with root e3b0… [root_old_untrusted]
FAIL: do not trust this log beyond the last verified batch.
```

`--json` prints, and `--report FILE` writes, the same report as JSON
(`arbor-audit-report` version 3). The JSON fields are `verdict`, `batches[]`,
`entries_total`, `manifests_total`, `transitions_total`, `leaves_total`, `head.anchored_by`, `head.entries_pending`, `live_log.cosigners`, and
`failure.check`. Scripts should
branch on `failure.check`, a stable code:

| Code | Meaning |
| --- | --- |
| `read`, `format` | The file cannot be read, or is not a valid proof file (wrong format, version, unknown field, oversized). |
| `statement_version`, `statement_shrinks` | The statement is not the version this release reads (older proof files are rejected, not misread), or claims the log shrank. |
| `leaf_mode_plain` | The log leaves are the entries themselves (pass `--allow-plain-leaves` for a public log). |
| `verifier_key_mismatch` | The proof was made for a different guest program. |
| `policy_missing`, `policy_bytes_missing`, `policy_bytes_invalid`, `policy_bytes_mismatch` | No policy was proven, or the file's policy bytes are absent, invalid, or not the ones proven. |
| `policy_unexpected` | A different policy than expected, or than the chain's first batch. |
| `entry_count_mismatch`, `window_invalid`, `window_outside_bounds` | The policy statement does not fit the batch or your bounds. |
| `zk_proof_malformed`, `zk_proof_invalid` | The zero-knowledge proof is malformed, not zero-knowledge, or does not verify. |
| `root_old_untrusted` | The batch does not start at the trusted start or where the previous batch ended. This covers a gap, a replay, or a made-up history. |
| `state_not_chained` | The hidden policy state does not continue from the previous batch. |
| `chain_empty`, `chain_too_long` | No proof files were found, or more than 1,048,576 were. |
| `anchor_malformed`, `anchor_signature` | The anchor's tree head does not parse, or its signature does not verify. |
| `witness_quorum` | Fewer than `--quorum` trusted witnesses cosigned a tree head containing the head. |
| `attestation_missing`, `attestation_invalid`, `attestation_mismatch` | No attestation covers the head, its signature does not verify, or it is for another log, policy, verifier key, or range. |
| `anchor_too_small`, `anchor_inconsistent` | The anchored tree head does not contain `root_new`. |
| `head_unanchored` | Nothing ties the head to the log. |
| `log_unavailable`, `log_rolled_back`, `log_forked` | The live log cannot be read, is smaller than the proven head, or disagrees with it. |

## Entry owner

```sh
arbor receipt receipts/000000000001.arbor-receipt.json \
  --proof proofs/000000000000-000000000003.arbor-proof.json \
  --verifier-key arbor-verifier.key --log-key "$LOG_VKEY"
```

`arbor receipt` checks four things:

1. The receipt is for the batch in the proof file.
2. The entry opens the committed leaf with its nonce, and the inclusion path
   leads from it to `root_new`.
3. The batch's proof verifies.
4. `root_new` is anchored to the log: by a signed checkpoint, or the live log
   with `--log`.

With an Arbor service (`bin/service`), the owner fetches the receipt and the
batch's proof instead of holding files. The service never returns the entry,
so the owner supplies it, as hex or as the batch file from `arbor sign` (its
entry at `--index`):

```sh
arbor receipt --server http://localhost:50051 --job "$JOB_ID" --index 0 \
  --entry day1.entries --verifier-key arbor-verifier.key \
  --log http://localhost:2025/ --log-key "$LOG_VKEY" --out my.arbor-receipt.json
```

The service stores no anchor, so pass `--log` to tie the root to the log.
`server_unavailable` means the service could not be reached, or the batch is
still being proven.

The failure codes are `receipt_statement_mismatch`,
`receipt_index_outside_batch`, and `receipt_inclusion_invalid`, plus the proof
and anchor codes above. Because leaves are commitments, the sibling hashes on
the path reveal nothing about other entries.

## Regulator: private disclosures

A regulator or counterparty asks a question about the private ledger and gets
a proof of the answer, not the data. The operator proves it with
`arbor disclose`; the regulator checks it with `arbor verify-disclosure`. The
disclosure program is a second guest with its own verifier key, written once
by `arbor setup --disclosure-key-out disclosure.key` and pinned like the
append key (add `--guest-elf-out` to save `disclosure.elf` for machines
without the source).

```sh
# Totals: payroll volume over every entry of two batches.
arbor disclose range --proof proofs/000000000000-000000000003.arbor-proof.json \
  --proof proofs/000000000003-000000000004.arbor-proof.json \
  --batch monday.entries --batch tuesday.entries \
  --field "1=Payroll deposit" --ledger-tag 3 --out payroll.arbor-disclosure.json

# Non-membership: no posting touches account 666.
arbor disclose range ... --ledger-tag 3 --account 666 --out sanctions.arbor-disclosure.json

# A balance bound, after the operator's latest batch. Reveals only the bound.
arbor disclose balance --proof proofs/000000000003-000000000004.arbor-proof.json \
  --account 5500 --at-least 300000 --out vendor.arbor-disclosure.json

# The regulator: audit the chain, then verify the answer and link it to it.
arbor verify-disclosure vendor.arbor-disclosure.json proofs \
  --disclosure-key disclosure.key --verifier-key arbor-verifier.key \
  --genesis --policy-id "$POLICY_ID" --log http://localhost:2025/ --log-key "$LOG_VKEY"
```

- `disclose range` reads every leaf the given proof files appended, from the
  batch files and the `.nonces` files `arbor prove` wrote next to them, so no
  entry can be left out. Filters: `--since`/`--until` (entry timestamps),
  `--signer KEY`, `--field TAG=VALUE` (exact, at most 64 bytes), and
  `--ledger-tag TAG [--account N]` to total postings. A range that does not
  start at 0 reads its starting frontier from `--log`.
- `disclose balance` discloses the balances in the operator state file
  (`--state`), which must be the state the given proof file left.
- Both check the claim natively and its link to the proof files before
  proving, so a false claim ("2044 holds at least 1,000.00" when it holds
  700.00) fails at once and no proof is made. Proving takes 12 to 15 s.

`verify-disclosure` runs the full `audit` first (every option of `audit`
applies), and fails if the chain does not pass. It then checks the disclosure
against the audited batches and prints the answer, the batches it links to,
and, for range claims, whether the count is complete
(`entries_unreadable == 0`), which a zero count needs to prove absence.
`--report FILE` writes the JSON report (`arbor-disclosure-report`, version 1).

**Query policies.** The operator publishes which questions it answers, and
the guest refuses any claim outside them:

```sh
arbor query-policy create --out bank-queries.policy --deny-balance-exact \
  --amounts-matched-min 2 --time-bucket 3600 --range-epoch-leaves 0 \
  --requester-queries-max 10 --requester-window-ms 86400000   # prints query_policy_id
arbor query-policy show bank-queries.policy
arbor disclose balance ... --query-policy bank-queries.policy \
  --requester regulator.example --query-log queries.jsonl
arbor verify-disclosure ... --query-policy bank-queries.policy
```

- Proven in the guest: which claim kinds and filters are allowed
  (`--deny-*`), the minimum entries behind any disclosed amount
  (`--amounts-matched-min`), and alignment. With `--range-epoch-leaves E`, a
  range must start and end at multiples of E leaves; with `--time-bucket B`,
  its time filter must cover whole B-second buckets. Aligned ranges differ by
  whole epochs or buckets, never by one chosen entry. 0 turns either off.
- Declared and enforced by the operator before proving: query budgets per
  requester and per account. `--query-policy` requires `--query-log`, a
  JSON-lines file of every decision, refusals included (a refused "at least"
  claim still tells the requester something). Each run replays the log before
  deciding (`QueryGuard::resume`), so budgets span runs. Each line is
  `{"query_policy_id": HEX, "record": QueryRecord}`. Keep one log per query policy: every line
  names its `query_policy_id`, and a line under another policy, or a decision
  that replays differently (an edit that changes a later decision), stops the
  run. Replay cannot catch every deleted line, so the log is evidence only as
  far as the operator keeps it append-only. A log
  over 64 MiB is refused; start a new one once a whole budget window has
  passed since its last line. Deleting the log resets the budgets, so it
  belongs with the operator's other durable records.
- `disclose` without `--query-policy` answers under the unrestricted policy,
  and the report says so.

Every disclosure names the query policy the guest enforced
(`query_policy_id`, see [privacy.md](privacy.md#private-disclosures)): which
claims are allowed and the minimum number of matches an amount total needs.
The report prints it and says when it is the unrestricted policy. Pass the
operator's published policy file with `--query-policy FILE` to require it and
print its alignment rules, or just its ID with `--query-policy-id HEX`. Range
reports also list signed batch manifests in the range, which are leaves but
not entries and are not counted.

| Code | Meaning |
| --- | --- |
| `disclosure_key_mismatch` | The disclosure was proven under another disclosure key. |
| `disclosure_chain_key_mismatch` | The claim is about a chain proven under another append key. |
| `disclosure_version` | The disclosure statement version is not supported. |
| `disclosure_query_policy_mismatch` | `--query-policy` or `--query-policy-id` was given and the claim passed a different query policy. |
| `disclosure_not_linked` | The claim's state is not any audited batch's `state_after`, or its range does not start and end at audited checkpoints in the log's leaf mode. |
| `disclosure_proof_invalid`, `disclosure_proof_malformed` | The zero-knowledge proof does not verify, or does not decode. |

The file format is in [proof-format.md](proof-format.md#disclosure-file-arbor-disclosure-version-1);
what disclosures reveal and their limits (aggregates can identify individuals)
are in [privacy.md](privacy.md#private-disclosures).
