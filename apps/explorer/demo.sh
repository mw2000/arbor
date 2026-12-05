#!/usr/bin/env bash
# Explorer demo data: an operator proves two policy-checked batches of a bank
# ledger onto a tile log with the arbor CLI, then (with --attest) sends the
# proofs to an attesting witness. Run once against an empty log.
#
#   apps/explorer/demo.sh prove  OUT_DIR             # needs LOG_URL, LOG_VKEY
#   apps/explorer/demo.sh attest OUT_DIR WITNESS_URL
#
# Optional: ARBOR (arbor CLI), ARBOR_WITNESS, GUEST_ELF (pre-built guest directory).
# Writes OUT_DIR/{proofs,receipts,arbor-verifier.key,policy-id} and keeps the
# operator's private files in OUT_DIR/operator.
set -euo pipefail

step="$1"
out="$(mkdir -p "$2" && cd "$2" && pwd)"
arbor="${ARBOR:-arbor}"
witness_bin="${ARBOR_WITNESS:-arbor-witness}"
: "${LOG_URL:?}" "${LOG_VKEY:?}"
guest=()
[ -n "${GUEST_ELF:-}" ] && guest=(--guest-elf "$GUEST_ELF")

if [ "$step" = attest ]; then
  exec "$witness_bin" attest --log-url "$LOG_URL" --log-vkey "$LOG_VKEY" \
    --witness-url "$3" --proofs "$out/proofs"
fi

if [ -f "$out/policy-id" ]; then
  echo "demo data already in $out"
  exit 0
fi
mkdir -p "$out/operator" "$out/proofs" "$out/receipts"
cd "$out/operator"
now=$(date +%s)
# The attesting witness refuses windows that end more than an hour past its clock.
window="$((now - 7200)):$((now + 300))"

"$arbor" keys generate --scheme p256 --out hsm.key
"$arbor" keys generate --scheme ed25519 --out teller.key
"$arbor" policy create --out bank.policy --origin "${LOG_VKEY%%+*}" \
  --signer hsm.key.pub --signer teller.key.pub \
  --field 1:ascii:1:64 --field 3:bytes:1:273 \
  --time strict --ledger-tag 3 --issuer 0

sign() { "$arbor" sign --key "$1" --policy bank.policy --entries "$2" --timestamp "$3" --field "1=$4" --postings-tag 3 "${@:5}"; }
prove() {
  "$arbor" prove --log "$LOG_URL" --log-key "$LOG_VKEY" --policy bank.policy \
    --entries "$1" --window "$window" \
    --out-dir "$out/proofs" --receipts "$out/receipts" "${guest[@]}"
}
sign hsm.key day1.entries $((now - 5400)) "Payroll deposit" --posting 0:debit:500000 --posting 1001:credit:500000
sign hsm.key day1.entries $((now - 5100)) "Payroll deposit" --posting 0:debit:320000 --posting 2044:credit:320000
sign teller.key day1.entries $((now - 4800)) "Invoice 1028" --posting 1001:debit:150000 --posting 2044:credit:150000
prove day1.entries
# Sign day 2 only after day 1 is proven: a signer's next sequence number comes from the
# operator state that prove saves, so signing earlier would reuse a number day 1 took.
sign hsm.key day2.entries $((now - 1800)) "Vendor payment" --posting 2044:debit:400000 --posting 5500:credit:400000
prove day2.entries
"$arbor" setup --verifier-key-out "$out/arbor-verifier.key" "${guest[@]}"
"$arbor" policy show bank.policy --json | sed -n 's/.*"policy_id": "\(.*\)".*/\1/p' > "$out/policy-id.tmp"
mv "$out/policy-id.tmp" "$out/policy-id"
echo "demo data in $out (policy $(cat "$out/policy-id"))"
