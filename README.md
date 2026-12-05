[![Arbor](assets/banner.png)](assets/banner.png)

# Arbor

**Prove your books are honest without showing them.** Banks, payment
processors, and anyone holding sensitive records live with a bad trade-off:
to prove to an auditor or regulator that nothing was altered, dropped, or
slipped in, they hand over the data, and every copy is a breach waiting to
happen. Arbor keeps the records private and hands out proofs instead. Each
batch appended to a transparency log comes with a zero-knowledge proof that
the log only grew and that every entry was signed by an approved key, matched
the schema, and kept the ledger balanced. Witnesses cosign the log so it
cannot be quietly forked. A regulator who asks "did anyone pay this
sanctioned account?" gets a proof that the answer is no across every entry,
and never sees an entry.

![The Arbor bank demo: signers, private proofs, witnesses, an audit, receipts, and a regulator's questions](assets/demo.gif)

Run the same demo yourself (needs Docker, [Rust](rust-toolchain.toml), and `protoc`):

```sh
git clone https://github.com/mw2000/arbor && cd arbor
docker compose -f etc/docker/docker-compose.examples.yml up -d --build --wait
cargo build --release -p arbor-cli && scripts/demo.sh
```

The first build takes a while (Jolt); the demo then runs in about four minutes
with real proofs. [What it shows](#the-bank-demo), step by step.

> The log with root R_old and N entries grew to root R_new and N+K entries.
> Every new entry was signed by an approved key, matched the schema, fell in
> the time window, and kept the ledger balanced. Here is the proof.

## Who it is for

- **Operators** of logs that must be auditable but cannot be public: payment
  ledgers, privileged-access logs, KYC and health-record access, internal
  release approvals. You keep every entry. The log itself stores only salted
  commitments, so reading the log reveals nothing.
- **Auditors, regulators, and partners**, who verify that nothing was
  rewritten, dropped, or slipped in outside the policy. They need only proof
  files, a verifier key, and the log's public key.
- **Entry owners**, who get a receipt proving their own entry is in the log.
  The receipt shows them nothing about anyone else's entries.
- **Regulators and counterparties with a question**, who get a disclosure
  proof that answers exactly that question and nothing more: an account's
  balance at a proven checkpoint, or is at least some amount; the volume or
  event count over a range of the log; whether an entry ID is in the log
  ([private disclosures](docs/privacy.md#private-disclosures)).

Arbor works with [Trillian](https://github.com/google/trillian) and with C2SP
tile logs ([Tessera](https://github.com/transparency-dev/tessera), Sunlight,
Static CT, Rekor v2), including witness cosignatures. Proofs come from the
[Jolt](https://github.com/a16z/jolt) zkVM in zero-knowledge (BlindFold) mode.

## What is public and what stays private

| The auditor sees | Only the operator sees |
| --- | --- |
| Old and new root, old and new size | Every entry, and the nonce that hides it in the log |
| The policy (signers, schema, time, ledger rules) and its `policy_id` | Who signed each entry, amounts, balances |
| Salted commitments to the policy state, chained batch to batch | The policy state itself and its salts |
| The batch's timestamp window and entry count | The exact timestamps |
| The log's signed checkpoint and witness cosignatures | |

The [threat model](docs/privacy.md) covers the rest.

## Quickstart, step by step (5 minutes)

You need [Rust 1.99.1](rust-toolchain.toml), [Docker](https://docs.docker.com/get-docker/),
and the `jolt` CLI, which compiles the guest program:

```sh
rustup target add riscv64imac-unknown-none-elf
GIT_SHORT_HASH=00df7b67 GIT_DATE=unknown cargo install --locked jolt --bin jolt \
  --git https://github.com/a16z/jolt --rev 00df7b6712cb5a79ecbdb4fb4c52ae9f4b050b8d
```

Start a local Tessera tile log and build the CLI:

```sh
docker compose -f etc/docker/docker-compose.examples.yml up -d --wait tessera
cargo build --release -p arbor-cli && export PATH="$PWD/target/release:$PATH"
LOG=http://localhost:2025/
LOG_KEY=example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx   # Tessera's demo key
```

**1. Keys and a policy.** The bank signs with an HSM key (P-256) or a
teller's key (Ed25519). The policy requires an approved signer, a memo and
postings field, timestamps in order, and balanced postings. Only account 0,
external cash, may go negative.

```sh
arbor keys generate --scheme p256 --out hsm.key
arbor keys generate --scheme ed25519 --out teller.key
arbor policy create --out bank.policy --origin "${LOG_KEY%%+*}" --signer hsm.key.pub --signer teller.key.pub \
  --field 1:ascii:1:64 --field 3:bytes:1:273 --time strict --ledger-tag 3 --issuer 0
```

**2. Sign a batch and prove it.**

```sh
T=$(date +%s)
arbor sign --key hsm.key --policy bank.policy --entries day1.entries --timestamp $T \
  --field "1=Payroll deposit" --postings-tag 3 --posting 0:debit:500000 --posting 1001:credit:500000
arbor sign --key teller.key --policy bank.policy --entries day1.entries --timestamp $((T+60)) \
  --field "1=Invoice 1028" --postings-tag 3 --posting 1001:debit:150000 --posting 2044:credit:150000
arbor prove --log $LOG --log-key $LOG_KEY --policy bank.policy --entries day1.entries
```

`prove` checks the batch against the policy and writes one commitment per
entry to the log. It reads the commitments back and proves the batch in
about 20 s. It writes `proofs/<old>-<new>.arbor-proof.json`, anchored to the
log's signed checkpoint, and one receipt per entry under `receipts/`. A batch
that breaks the policy never gets a proof:

```text
error: the batch breaks the policy: Entry { index: 0, violation: Overdraft { account: 1001 } }
```

**3. Audit.** The auditor regenerates the verifier key from this source
tree; `arbor setup` fails unless it matches the key ID pinned in the repo
(no trusted setup: [details](docs/privacy.md#no-trusted-setup)). Then:

```sh
arbor setup --verifier-key-out arbor-verifier.key
arbor audit proofs --verifier-key arbor-verifier.key --genesis \
  --log $LOG --log-key $LOG_KEY --report audit.json
```

**4. An entry owner checks their receipt.**

```sh
arbor receipt receipts/000000000000.arbor-receipt.json \
  --proof proofs/000000000000-000000000002.arbor-proof.json \
  --verifier-key arbor-verifier.key --log-key $LOG_KEY
```

[`scripts/quickstart.sh`](scripts/quickstart.sh) runs all of this, plus a
second batch, a rejected overdraft, and a tampered proof, in a scratch
directory.

### With Trillian and the full Docker stack

`docker compose -f etc/docker/docker-compose.examples.yml up -d` starts the
whole stack:

- MySQL and Trillian, with the Arbor gRPC service on them (port 50051).
- Tessera, with a second Arbor service on it (port 50052).
- A tlog-witness (port 7380) that follows and cosigns the Tessera log.

`arbor-service-bin --tiles-url URL --tiles-vkey VKEY` runs the service on any
C2SP tile log; `--witness-vkey` with `--witness-quorum` requires witness
cosignatures. The CLI works against either log. A log should have a single
writer, so `arbor prove` stops if another writer appends mid-batch. Point the
CLI at a Trillian tree instead of Tessera:

```sh
LOG=$(arbor log create-trillian-tree --endpoint localhost:8090)   # trillian://localhost:8090/<id>
arbor prove --log $LOG --policy bank.policy --entries day1.entries
arbor audit proofs --verifier-key arbor-verifier.key --genesis --log $LOG
```

Trillian no longer signs its roots, so the audit anchors the head by
checking the live log (`--log`). The Rust examples (`just example
bank-ledger`, `audit-log`, `tessera-tiles`) show the same flows as library
code; see [examples/README.md](examples/README.md).

## The bank demo

`scripts/demo.sh` (the recording at the top) runs a whole bank story against
the compose stack with real zero-knowledge proofs:

1. A payments HSM (P-256) and a branch teller (Ed25519) are the only signers
   the bank's policy allows.
2. Two batches of transfers are proven privately; the tile log holds only
   commitments.
3. An attesting witness checks the proofs before it cosigns; a second
   witness cosigns too.
4. An auditor audits the chain with a 2-witness quorum and the attestation.
5. A customer checks the receipt for their own deposit, from files and from
   the Arbor service.
6. A regulator asks three questions (payroll volume, any payment to a
   sanctioned account, is a vendor owed at least 3,000.00) and gets proofs,
   not data.
7. An overdraft, a forged transfer, a false balance claim, an edited answer,
   and a tampered proof are all caught.

CI runs it on every change to the formats, the guests, or the CLI, and
nightly, so the pitch cannot drift from the code.

## Asking a question: private disclosures

```sh
arbor setup --verifier-key-out arbor-verifier.key --disclosure-key-out disclosure.key
arbor disclose range --proof proofs/000000000000-000000000003.arbor-proof.json \
  --batch day1.entries --ledger-tag 3 --account 666 --out sanctions.arbor-disclosure.json
arbor verify-disclosure sanctions.arbor-disclosure.json proofs \
  --disclosure-key disclosure.key --verifier-key arbor-verifier.key --genesis --log-key $LOG_KEY
```

`verify-disclosure` audits the chain first, then checks that the answer is
about that chain (its state or range is one the append proofs published) and
that its proof verifies. It prints the answer, and for counts whether every
entry was read, which a zero count needs to prove absence. See
[docs/cli.md](docs/cli.md#regulator-private-disclosures).

## Reading an audit report

```text
Arbor audit report
==================
Verifier key   d8bf39f6e66037d0bf1b69455df5ddc29a3c0c29fa1e44109c772b6ffe8b1f41
Policy         b119cf013ae3ed4468f66428ede3d884f4d43f42b5a3339d903f930ae1266bcb
Trusted start  size 0, root e3b0c442…7852b855  [genesis (empty log, genesis policy state)]

Batches (2 verified)
  #1   0 -> 3 (+3 entries), window [1796428800, 1796515199], zk proof ok
        file proofs/000000000000-000000000003.arbor-proof.json
        root_new 0c6d592e…ebc45468
        anchor checkpoint at size 3 (signature verified), consistent
        witnesses: none
  #2   3 -> 4 (+1 entry), window [1796428800, 1796515199], zk proof ok
        ...

Head           size 4, root 89af8c00…080de3c3
Anchored by    anchor + live_log
Live log       http://localhost:2025/ at size 4, root 89af8c00…080de3c3: consistent with the head
               witnesses: none

PASS: 4 entries in 2 batches were appended under the policy, from the trusted start to the head.
```

Read it from top to bottom:

- **Verifier key and policy**: compare both with what the operator published.
  The key names the guest program; the policy is the exact rule set every
  entry satisfied. Print the rules with `arbor policy show`.
- **Trusted start**: where your trust begins. `arbor` refuses to run without
  one (`--genesis`, `--trusted-root`, `--after`, or `--checkpoint`). A proof
  that starts from a root you do not already trust could start from a
  made-up history.
- **Each batch**: the zero-knowledge proof verified. The batch starts exactly
  where the previous one ended, both the tree and the hidden policy state, so
  there are no gaps, replays, or reset balances. Its public window is shown,
  and its anchor shows the log signed a tree head containing it, with the
  witnesses that cosigned that head.
- **Head and Anchored by**: what ties the result to the real log. A signed
  checkpoint (`anchor`), the live log (`live_log`, which also rules out a
  later rollback or fork), or both. `NOT anchored` means "internally
  consistent, but you have not seen the log commit to it."
- **Verdict**: `PASS`, or `FAIL` naming the file and a stable check code such
  as `root_old_untrusted`, `state_not_chained`, `zk_proof_invalid`, or
  `witness_quorum`. `--report audit.json` writes the same report as
  JSON for scripts.

The full guide to commands, trust options, and every failure code is in
[docs/cli.md](docs/cli.md). The proof, receipt, and disclosure file
formats are specified in [docs/proof-format.md](docs/proof-format.md).

## Limits

- One proof covers about 1,490 committed 128-byte leaves, or about 35 P-256-signed
  policy entries. Longer histories are chains of proof files, which
  `arbor audit` verifies one file at a time.
- Proving 1 to 35 signed entries takes about 13 to 25 s, and proofs are about
  85 KiB. Verifying takes well under a second. See
  [docs/benchmarks.md](docs/benchmarks.md).
- Batch size and the timestamp window are public.
- The verifier key commits to the guest program. Auditors rebuild it from
  source and a public seed; `arbor setup` and every verifying command refuse
  a key that is not the one pinned in the release (see
  [docs/cli.md](docs/cli.md#auditor)).

## Repository layout

```
crates/
  cli/         arbor: keys, policy, sign, prove, verify, audit, receipt
  proof-file/  the versioned proof and receipt file formats (no Jolt dependency)
  core/        no_std Merkle tree, append statement and witness, receipts
  guest/       Jolt guest: proves an append and its policy check
  policy/      no_std policy engine (signers, schema, time, ledger)
  verify/      proof verification
  log/         LogBackend and LogWriter traits
  trillian/    Trillian backend
  tiles/       C2SP tlog-tiles backend: checkpoints, witnesses, tiles
  witness/     C2SP tlog-witness
  auth/        TLS, tokens, mTLS, and roles for the service and witness
  server/      gRPC service and engine; store/ and metrics/ support it
  bench/       benchmarks
bin/
  service/     arbor-service-bin (gRPC server)
  witness/     arbor-witness (witness server)
apps/explorer/ Arbor Explorer: browser-verified log, proofs, receipts (docs/explorer.md)
sdk/js/        @arbor/verify: verify checkpoints, receipts, and ZK proofs in Node or a browser
sdk/python/    arbor-client: Python client for the gRPC service
examples/      Rust examples (bank-ledger, audit-log, tessera-tiles, ...)
etc/docker/    Dockerfile and docker-compose
etc/deploy/    Kubernetes manifests (kustomize) and a kind demo
docs/          cli.md, proof-format.md, privacy.md, witness.md, explorer.md, security.md, benchmarks.md
```

## Development

```sh
just ci          # fmt, clippy, check, test
just dst         # deterministic simulation seed sweep
scripts/quickstart.sh   # the quickstart end to end (needs the tessera service)
```

Contributor rules (TigerStyle, DST, observability) are in
[AGENTS.md](AGENTS.md).
