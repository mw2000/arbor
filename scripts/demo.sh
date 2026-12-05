#!/usr/bin/env bash
# Arbor bank demo, end to end, with real zero-knowledge proofs.
#
# A bank's payments HSM (P-256) and a branch teller (Ed25519) sign transfers.
# Arbor proves each batch privately against a tile log, an attesting witness
# checks the proofs and attests, a second witness cosigns, an auditor audits
# with a 2-witness quorum, a customer checks their receipt, a regulator gets
# proven answers (payroll volume, no sanctioned payments, a balance bound)
# instead of data, and an overdraft, a forged transfer, a false claim, an
# edited answer, and a tampered proof are all caught. When the teller's key
# leaks, two of three board members revoke it at once inside the log, and a
# limit raise they announce takes effect only after its delay.
#
# Prerequisites (from the repository root):
#   docker compose -f etc/docker/docker-compose.examples.yml up -d --build --wait
#   cargo build --release -p arbor-cli
#   scripts/demo.sh
#
# The demo runs its own fresh Tessera log (port 2126) and two witnesses (7481,
# 7482) as containers from the compose images, and removes them when done.
# The customer scene uses the compose Arbor service (Trillian, port 50051);
# it is skipped if the service is not running.
set -euo pipefail
trap 'echo "demo.sh: failed at line $LINENO: $BASH_COMMAND" >&2' ERR

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PATH="$repo/target/release:$PATH"
command -v arbor >/dev/null || cargo build --release -p arbor-cli --manifest-path "$repo/Cargo.toml"
compose="docker compose -f $repo/etc/docker/docker-compose.examples.yml"
arbor_image="${ARBOR_IMAGE:-arbor:local}"
tessera_image="${TESSERA_IMAGE:-docker-tessera}"
pace="${DEMO_PACE:-1}"   # seconds to pause after each scene title

work="$(mktemp -d /tmp/arbor-demo.XXXX)"
chmod 755 "$work"   # the witness container reads the verifier key from here
cd "$work"
containers=(arbor-demo-tessera arbor-demo-witness-a arbor-demo-witness-b)
cleanup() { docker rm -f "${containers[@]}" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

bold=$'\e[1m'; dim=$'\e[2m'; green=$'\e[32m'; red=$'\e[31m'; cyan=$'\e[36m'; reset=$'\e[0m'
scene() { echo; echo "${bold}${cyan}== $* ==${reset}"; sleep "$pace"; }
say() { echo "${dim}# $*${reset}"; }
run() { echo "${bold}\$ $*${reset}"; "$@"; }
expect_fail() {
  echo "${bold}\$ $*${reset}"
  if "$@"; then echo "${red}expected a failure${reset}"; exit 1; fi
  echo "${green}(rejected, as it should be)${reset}"
}

# Tessera's public demo key (etc/docker/docker-compose.examples.yml). Local testing only.
log=http://localhost:2126/
log_key=example.com/log/testdata+33d7b496+AeHTu4Q3hEIMHNqc6fASMsq3rKNx280NI+oO5xCFkkSx
log_secret=PRIVATE+KEY+example.com/log/testdata+33d7b496+AeymY/SZAX0jZcJ8enZ5FY1Dz+wTML2yWSkK+9DSF3eg
origin=example.com/log/testdata
now=$(date +%s)
t0=$((now - 600))
window="$((now - 3600)):$((now + 600))"

scene "Setup: a fresh tile log, and the guest program every party agrees on"
docker run -d --name arbor-demo-tessera -p 2126:2025 -e LOG_PRIVATE_KEY="$log_secret" \
  "$tessera_image" --storage_dir=/data/log --listen=:2025 >/dev/null
# The image's pre-built guest: the same program the Arbor service proves with.
id=$(docker create "$arbor_image"); docker cp -q "$id:/opt/arbor/guest-elf" guest-elf; docker rm "$id" >/dev/null
say "Both programs, pre-built in the image. arbor setup rebuilds each verifier key from the"
say "public Dory seed and refuses unless the program and the key match the IDs pinned in this release."
run arbor setup --guest-elf guest-elf --verifier-key-out arbor-verifier.key \
  --disclosure-key-out disclosure.key --disclosure-elf guest-elf
for _ in $(seq 1 30); do curl -fs "$log/checkpoint" >/dev/null && break; sleep 1; done

scene "1. Two signers and the bank's policy"
say "The payments HSM signs with P-256; the branch teller with Ed25519."
run arbor keys generate --scheme p256 --out hsm.key
run arbor keys generate --scheme ed25519 --out teller.key
for member in 1 2 3; do arbor keys generate --scheme ed25519 --out "board$member.key" >/dev/null 2>&1; done
say "Every entry: signed by one of them, a memo and postings, timestamps in order,"
say "debits equal credits, only account 0 (external cash) may go negative, and at most"
say "6,000.00 per transaction. Two of three board members can change these rules (board*.key)."
# The policy every scene uses; scene 9 changes its signers and limit.
bank_policy() { # out limit signer-keys...
  local out=$1 limit=$2; shift 2
  local signers=(); for key in "$@"; do signers+=(--signer "$key"); done
  arbor policy create --out "$out" --origin "$origin" "${signers[@]}" \
    --field 1:ascii:1:64 --field 3:bytes:1:273 --time strict --ledger-tag 3 --issuer 0 \
    --limit-entry-max "$limit" --admin board1.key.pub --admin board2.key.pub --admin board3.key.pub \
    --quorum 2 --delay 300
}
policy_id=$(bank_policy bank.policy 600000 hsm.key.pub teller.key.pub)
echo "${bold}\$ arbor policy create --out bank.policy --origin $origin --signer hsm.key.pub --signer teller.key.pub --field 1:ascii:1:64 --field 3:bytes:1:273 --time strict --ledger-tag 3 --issuer 0 --limit-entry-max 600000 --admin board1.key.pub --admin board2.key.pub --admin board3.key.pub --quorum 2 --delay 300${reset}"
echo "$policy_id"
run arbor policy show bank.policy

scene "2. Two independent witnesses, one of which checks proofs before it attests"
witness() { # name port extra-args...
  local name=$1 port=$2; shift 2
  docker run -d --name "arbor-demo-$name" -p "$port:7380" -v "$work:/demo:ro" --entrypoint bash "$arbor_image" -c "
    arbor-witness keygen /tmp/key --name example.com/$name && \
    exec arbor-witness serve --name example.com/$name --key /tmp/key --store /tmp/state \
      --listen '[::]:7380' --log-vkey $log_key $*" >/dev/null
}
witness witness-a 7481 --verifier-key /demo/arbor-verifier.key --policy "$policy_id" --require-proof "$origin"
witness witness-b 7482
# Read whole logs, then grep: `docker logs | grep -m1` would SIGPIPE docker
# under pipefail and stop the script.
witness_logs() { docker logs "arbor-demo-$1" 2>&1 || true; }
for _ in $(seq 1 30); do
  logs_a=$(witness_logs witness-a); logs_b=$(witness_logs witness-b)
  grep -q '/arbor-attestation+' <<<"$logs_a" && grep -q '^example.com/witness-b+' <<<"$logs_b" && break
  sleep 1
done
witness_a=$(grep -m1 '^example.com/witness-a+' <<<"$logs_a")
witness_b=$(grep -m1 '^example.com/witness-b+' <<<"$logs_b")
attester=$(grep -m1 '^example.com/witness-a/arbor-attestation+' <<<"$logs_a")
for port in 7481 7482; do
  for _ in $(seq 1 30); do curl -s -o /dev/null "localhost:$port/" && break; sleep 1; done
done
echo "witness A (attesting): $witness_a"
echo "witness B:             $witness_b"
echo "attestation key:       $attester"

# Send the log's latest checkpoint, with proofs, to both witnesses.
witness_round() { # old-size proof-files...
  local old=$1; shift
  arbor log witness-request --log "$log" --log-key "$log_key" --old "$old" > request.txt
  jq -n --rawfile body request.txt --slurpfile proofs <(cat "$@") \
    '{add_checkpoint: $body, proofs: $proofs}' > attest.json
  echo "${bold}\$ curl -X POST localhost:7481/arbor/attest-checkpoint -d @attest.json   # proofs: $*${reset}"
  curl -fsS -X POST --data-binary @attest.json localhost:7481/arbor/attest-checkpoint |
    jq -r '.attestation' | sed -n '1,12p'
  echo "${bold}\$ curl -X POST localhost:7482/add-checkpoint --data-binary @request.txt${reset}"
  curl -fsS -X POST --data-binary @request.txt localhost:7482/add-checkpoint | cut -c1-60
}

transfer() { # key time memo from to cents file
  arbor sign --key "$1" --policy bank.policy --entries "$7" --timestamp "$2" --field "1=$3" \
    --postings-tag 3 --posting "$4:debit:$6" --posting "$5:credit:$6" 2>/dev/null
  echo "  signed with $1: $3, $4 -> $5, $(printf '%d.%02d' $(($6 / 100)) $(($6 % 100)))"
}
policy_now=bank.policy   # the policy in force; a signed transition in scene 9 switches it
prove() { # entries
  run arbor prove --log "$log" --log-key "$log_key" --policy "$policy_now" --entries "$1" \
    --window "$window" --guest-elf guest-elf --out-dir proofs --receipts receipts
}

scene "3. Monday's batch: payroll deposits and an invoice, proven privately"
transfer hsm.key $((t0 + 1)) "Payroll deposit" 0 1001 500000 monday.entries
transfer hsm.key $((t0 + 2)) "Payroll deposit" 0 2044 320000 monday.entries
transfer teller.key $((t0 + 3)) "Invoice 1028" 1001 2044 150000 monday.entries
say "The HSM signs on its own schedule: Tuesday's payment, before Monday is even proven"
say "(each key keeps its own sequence counter, hsm.key.seq, so numbers never repeat):"
transfer hsm.key $((t0 + 60)) "Vendor payment Q4" 2044 5500 400000 tuesday.entries
prove monday.entries
witness_round 0 proofs/000000000000-000000000003.arbor-proof.json

scene "4. Tuesday's batch, signed ahead, spends Monday's (hidden) balances"
prove tuesday.entries
witness_round 3 proofs/000000000003-000000000004.arbor-proof.json

scene "5. What the bank cannot prove"
transfer teller.key $((t0 + 120)) "Overdraft" 1001 5500 400000 overdraft.entries
expect_fail arbor prove --log "$log" --log-key "$log_key" --policy bank.policy \
  --entries overdraft.entries --window "$window" --guest-elf guest-elf
transfer teller.key $((t0 + 121)) "Small refund" 0 1001 9900 forged.entries
say "Someone raises the amount after the teller signed it:"
python3 -c 'import sys; p=sys.argv[1]; h=open(p).read().strip(); i=len(h)-128-16; open(p,"w").write(h[:i]+("1" if h[i]!="1" else "2")+h[i+1:]+"\n")' forged.entries
expect_fail arbor prove --log "$log" --log-key "$log_key" --policy bank.policy \
  --entries forged.entries --window "$window" --guest-elf guest-elf
say "Neither reached the log, so the chain stays clean. The log itself holds only commitments:"
echo "${bold}\$ curl -s ${log}tile/entries/000.p/4 | wc -c   # 4 x (2-byte length + 32-byte commitment)${reset}"
curl -s "${log}tile/entries/000.p/4" | wc -c

scene "6. The auditor: proofs, policy, log, a 2-witness quorum, and the attestation"
say "The auditor has the verifier key, the policy, the log key, and the witness keys. No entries."
run arbor audit proofs --verifier-key arbor-verifier.key --genesis --policy-id "$policy_id" \
  --log "$log" --log-key "$log_key" \
  --witness "$witness_a" --witness "$witness_b" --quorum 2 \
  --witness-url http://localhost:7481/ --witness-url http://localhost:7482/ \
  --require-attestation "$attester" --report audit.json

scene "7. A customer checks their own entry"
say "Account 1001's owner got a receipt for Monday's payroll deposit: entry, nonce, path."
run arbor receipt receipts/000000000000.arbor-receipt.json \
  --proof proofs/000000000000-000000000003.arbor-proof.json \
  --verifier-key arbor-verifier.key --log "$log" --log-key "$log_key"

if trillian_log=$($compose logs --no-color arbor 2>/dev/null | sed 's/\x1b\[[0-9;]*m//g' |
    grep -o 'Trillian log tree log_id=[0-9]*' | grep -o '[0-9]*$' | tail -n 1) &&
  [ -n "$trillian_log" ] && arbor submit --help >/dev/null && (exec 3<>/dev/tcp/localhost/50051) 2>/dev/null; then
  say "The bank's online service works the same way: it commits, appends, and proves for you."
  transfer teller.key "$((t0 + 200))" "Card payment" 1001 5500 4200 service.entries
  job=$(arbor submit --server http://localhost:50051 --entries service.entries)
  echo "${bold}\$ arbor submit --server http://localhost:50051 --entries service.entries${reset}"
  echo "$job"
  say "Waiting for the service to prove the batch..."
  for _ in $(seq 1 60); do
    arbor receipt --server http://localhost:50051 --job "$job" --index 0 --entry service.entries \
      --verifier-key arbor-verifier.key --log "trillian://localhost:8090/$trillian_log" \
      --out service.arbor-receipt.json >/dev/null 2>&1 && break
    sleep 5
  done
  run arbor receipt --server http://localhost:50051 --job "$job" --index 0 --entry service.entries \
    --verifier-key arbor-verifier.key --log "trillian://localhost:8090/$trillian_log"
else
  say "(Arbor service not running on localhost:50051: skipping the service receipt.)"
fi

scene "8. A regulator asks questions, and gets proofs instead of data"
say "The bank publishes which questions it answers: no exact balances, amounts only over 2+ entries,"
say "time windows in whole hours, two questions per account a day. The guest enforces the rules, the"
say "bank enforces the quota from its query log, and the policy's ID is in every answer."
run arbor query-policy create --out bank-queries.policy --deny-balance-exact \
  --amounts-matched-min 2 --time-bucket 3600 --requester-queries-max 10 --requester-window-ms 86400000 \
  --account-queries-max 2
answer() { arbor disclose "$@" --guest-elf guest-elf --query-policy bank-queries.policy \
  --requester regulator.example --query-log queries.jsonl; }
say "answer = arbor disclose ... --query-policy bank-queries.policy --requester regulator.example --query-log queries.jsonl"
say "Q1: how much payroll did the bank deposit in this chain? One proof over every entry."
run answer range --proof proofs/000000000000-000000000003.arbor-proof.json \
  --proof proofs/000000000003-000000000004.arbor-proof.json --batch monday.entries --batch tuesday.entries \
  --field "1=Payroll deposit" --ledger-tag 3 --out payroll.arbor-disclosure.json
say "Q2: did anyone pay account 666, a sanctioned counterparty?"
run answer range --proof proofs/000000000000-000000000003.arbor-proof.json \
  --proof proofs/000000000003-000000000004.arbor-proof.json --batch monday.entries --batch tuesday.entries \
  --ledger-tag 3 --account 666 --out sanctions.arbor-disclosure.json
say "Q3: is vendor 5500 owed at least 3,000.00? The bank proves the bound, not the balance."
run answer balance --proof proofs/000000000003-000000000004.arbor-proof.json \
  --account 5500 --at-least 300000 --out vendor.arbor-disclosure.json
say "The bank cannot claim account 2044 holds 1,000.00 (it holds 700.00):"
expect_fail answer balance --proof proofs/000000000003-000000000004.arbor-proof.json \
  --account 2044 --at-least 100000 --out false.arbor-disclosure.json
say "Asking for an exact balance is outside the published policy, so the bank cannot answer it:"
expect_fail answer balance --proof proofs/000000000003-000000000004.arbor-proof.json \
  --account 5500 --exact 400000 --out exact.arbor-disclosure.json
say "That refusal still counts: a third question about 5500 today is over the budget, even in a new run:"
expect_fail answer balance --proof proofs/000000000003-000000000004.arbor-proof.json \
  --account 5500 --at-least 200000 --out again.arbor-disclosure.json
echo "${bold}\$ wc -l queries.jsonl   # every decision, refusals included${reset}"
wc -l < queries.jsonl
say "The regulator audits the chain, then checks each answer and links it to that chain:"
for answer in payroll sanctions vendor; do
  run arbor verify-disclosure "$answer.arbor-disclosure.json" proofs --disclosure-key disclosure.key \
    --verifier-key arbor-verifier.key --genesis --policy-id "$policy_id" --log "$log" --log-key "$log_key" \
    --query-policy bank-queries.policy
done
say "An answer edited after proving (at least 4,000.00) does not verify:"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["statement"]["claim"]["balance"]["bound"]={"at_least":400000}; json.dump(d,open(sys.argv[2],"w"))' \
  vendor.arbor-disclosure.json edited.arbor-disclosure.json
expect_fail arbor verify-disclosure edited.arbor-disclosure.json proofs --disclosure-key disclosure.key \
  --verifier-key arbor-verifier.key --genesis --log-key "$log_key"

scene "9. The teller's key leaks: the board revokes it at once, and raises a limit only after a delay"
say "The same policy without the teller key only takes powers away, so a quorum may apply it immediately:"
bank_policy bank-revoked.policy 600000 hsm.key.pub >/dev/null 2>&1
run arbor policy transition revoke --policy bank.policy --to bank-revoked.policy --time $((t0 + 240)) --out revoke.transition
run arbor policy transition sign revoke.transition --key board1.key
run arbor policy transition sign revoke.transition --key board2.key
run arbor policy transition append revoke.transition --entries wednesday.entries
transfer hsm.key $((t0 + 241)) "Supplies" 1001 5500 10000 wednesday.entries
prove wednesday.entries
policy_now=bank-revoked.policy
say "Whoever stole the teller key can still sign with it, but the log refuses the entry:"
transfer teller.key $((t0 + 250)) "Stolen funds" 2044 666 100000 stolen.entries
expect_fail arbor prove --log "$log" --log-key "$log_key" --policy "$policy_now" \
  --entries stolen.entries --window "$window" --guest-elf guest-elf
say "Raising the limit to 10,000.00 loosens the policy: announced now, in force 300 s later."
bank_policy bank-raised.policy 1000000 hsm.key.pub >/dev/null 2>&1
run arbor policy transition announce --policy bank-revoked.policy --to bank-raised.policy \
  --time $((t0 + 260)) --out raise.transition
run arbor policy transition sign raise.transition --key board2.key
run arbor policy transition sign raise.transition --key board3.key
run arbor policy transition append raise.transition --entries thursday.entries
prove thursday.entries
say "Until then an 8,000.00 deposit is over the limit, and activating one second early is refused:"
transfer hsm.key $((t0 + 300)) "Wire deposit" 0 1001 800000 wire-early.entries
expect_fail arbor prove --log "$log" --log-key "$log_key" --policy "$policy_now" \
  --entries wire-early.entries --window "$window" --guest-elf guest-elf
run arbor policy transition activate --policy bank-revoked.policy --to bank-raised.policy \
  --time $((t0 + 559)) --out early.transition
arbor policy transition append early.transition --entries activate-early.entries 2>/dev/null
expect_fail arbor prove --log "$log" --log-key "$log_key" --policy "$policy_now" \
  --entries activate-early.entries --window "$window" --guest-elf guest-elf
say "At its effective time anyone may activate it (no signatures), and the deposit goes through:"
run arbor policy transition activate --policy bank-revoked.policy --to bank-raised.policy \
  --time $((t0 + 560)) --out activate.transition
arbor policy transition append activate.transition --entries friday.entries 2>/dev/null
transfer hsm.key $((t0 + 561)) "Wire deposit" 0 1001 800000 friday.entries
prove friday.entries
policy_now=bank-raised.policy
say "The auditor, who trusts only the starting policy, sees every change and that each was proven:"
run arbor audit proofs --verifier-key arbor-verifier.key --genesis --policy-id "$policy_id" \
  --log "$log" --log-key "$log_key"

scene "10. Someone tampers with a proof file"
mkdir tampered
cp proofs/000000000000-000000000003.arbor-proof.json tampered/
say "Tuesday's proof, with its public window narrowed by one second:"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["statement"]["policy"]["window_not_after"]-=1; print(json.dumps(d,indent=2))' \
  proofs/000000000003-000000000004.arbor-proof.json > tampered/000000000003-000000000004.arbor-proof.json
expect_fail arbor audit tampered --verifier-key arbor-verifier.key --genesis --log "$log" --log-key "$log_key"

echo; echo "${bold}${green}Demo complete.${reset} Files are in $work"
