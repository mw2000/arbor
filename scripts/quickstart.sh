#!/usr/bin/env bash
# The README quickstart, end to end, against the local Tessera tile log:
#   docker compose -f etc/docker/docker-compose.examples.yml up -d --wait tessera
#   scripts/quickstart.sh
# Needs the jolt CLI (see etc/docker/Dockerfile). Works in a scratch directory.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
arbor="${ARBOR:-$repo/target/release/arbor}"
[ -x "$arbor" ] || cargo build --release -p arbor-cli --manifest-path "$repo/Cargo.toml"
work="$(mktemp -d)"
cd "$work"
echo "# working in $work"

# Tessera's public demo key (etc/docker/docker-compose.examples.yml). Local testing only.
log="${TESSERA_URL:-http://localhost:2025/}"
log_key="example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx"
day=$(( $(date +%s) / 86400 * 86400 ))

run() { echo; echo "\$ $*"; "$@"; }

# 1. Keys: the payments HSM (P-256) and a teller (Ed25519).
run "$arbor" keys generate --scheme p256 --out hsm.key
run "$arbor" keys generate --scheme ed25519 --out teller.key

# 2. Policy: signed by one of them, well-formed, in order, balanced.
run "$arbor" policy create --out bank.policy --origin "${log_key%%+*}" \
  --signer hsm.key.pub --signer teller.key.pub \
  --field 1:ascii:1:64 --field 3:bytes:1:273 \
  --time strict --ledger-tag 3 --issuer 0
run "$arbor" policy show bank.policy

# 3. Sign a batch: two deposits and a payment. Account 0 is external cash.
run "$arbor" sign --key hsm.key --policy bank.policy --entries day1.entries --timestamp $((day + 32400)) \
  --field "1=Payroll deposit" --postings-tag 3 --posting 0:debit:500000 --posting 1001:credit:500000
run "$arbor" sign --key hsm.key --policy bank.policy --entries day1.entries --timestamp $((day + 32700)) \
  --field "1=Payroll deposit" --postings-tag 3 --posting 0:debit:320000 --posting 2044:credit:320000
run "$arbor" sign --key teller.key --policy bank.policy --entries day1.entries --timestamp $((day + 33000)) \
  --field "1=Invoice 1028" --postings-tag 3 --posting 1001:debit:150000 --posting 2044:credit:150000

# 4. Prove it against the log, and a second batch that spends batch 1's balance.
run "$arbor" prove --log "$log" --log-key "$log_key" --policy bank.policy \
  --entries day1.entries --out-dir proofs --receipts receipts
run "$arbor" sign --key hsm.key --policy bank.policy --entries day2.entries --timestamp $((day + 37800)) \
  --field "1=Vendor payment" --postings-tag 3 --posting 2044:debit:400000 --posting 5500:credit:400000
run "$arbor" prove --log "$log" --log-key "$log_key" --policy bank.policy \
  --entries day2.entries --out-dir proofs --receipts receipts

# 5. An overdraft cannot be proven.
run "$arbor" sign --key teller.key --policy bank.policy --entries bad.entries --timestamp $((day + 40000)) \
  --field "1=Overdraft" --postings-tag 3 --posting 1001:debit:9999999 --posting 5500:credit:9999999
echo; echo "\$ $arbor prove ... --entries bad.entries   (expected to fail)"
"$arbor" prove --log "$log" --log-key "$log_key" --policy bank.policy \
  --entries bad.entries --out-dir proofs && exit 1 || true

# 6. The auditor: verifier key, then the whole chain from genesis, anchored to the live log.
run "$arbor" setup --verifier-key-out arbor-verifier.key
policy_id=$("$arbor" policy show bank.policy --json | sed -n 's/.*"policy_id": "\(.*\)".*/\1/p')
run "$arbor" audit proofs --verifier-key arbor-verifier.key --genesis --policy-id "$policy_id" \
  --log "$log" --log-key "$log_key" --report audit.json

# 7. An entry owner checks their own entry.
receipt=$(ls receipts | head -n 1)
run "$arbor" receipt "receipts/$receipt" --proof "$(ls proofs/*.json | head -n 1)" \
  --verifier-key arbor-verifier.key --log-key "$log_key"

# 8. Tampering with the public statement breaks the zero-knowledge proof:
#    narrow batch 2's window by one second.
mkdir tampered
cp proofs/000000000000-000000000003.arbor-proof.json tampered/
sed 's/"window_not_after": \([0-9]*\)9,/"window_not_after": \18,/' \
  proofs/000000000003-000000000004.arbor-proof.json > tampered/z.arbor-proof.json
echo; echo "\$ $arbor audit tampered --verifier-key arbor-verifier.key --genesis --log-key ...   (expected to fail)"
"$arbor" audit tampered --verifier-key arbor-verifier.key --genesis --log-key "$log_key" && exit 1 || true

# 9. The log itself holds only commitments: 32 bytes per entry.
echo; echo "\$ curl -s ${log}tile/entries/000.p/4 | wc -c   # 4 entries x (2-byte length + 32-byte commitment)"
curl -s "${log}tile/entries/000.p/4" | wc -c
echo; echo "# quickstart passed"
