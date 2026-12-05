#!/usr/bin/env bash
# Prover fleet throughput: a policed workload (Ed25519 signer allowlist, strict time, one
# bounded field) through arbor-service-bin and N arbor-prover workers over mTLS, each worker
# pinned to CORES_PER_WORKER cores (default 2) so the scaling is honest. Needs Trillian:
#
#   docker compose -f etc/docker/docker-compose.examples.yml up -d --wait \
#     mysql trillian-server trillian-signer
#   cargo build --release -p arbor-service -p arbor-prover-worker -p arbor-cli --bins
#   scripts/bench-fleet.sh <workers> <entries> <leaves_per_job> [kill]
#
# Times submit to the last proof (from the service's /metrics) and prints one JSON line. With
# "kill", worker 1 is killed (SIGKILL) 25 s after submit, mid-proof, and restarted 5 s
# later; every proof job must still complete exactly once. Results: docs/benchmarks.md.
set -euo pipefail
workers=$1 entries=$2 leaves=$3 kill=${4:-}
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin=$repo/target/release
dir=${FLEET_DIR:-/tmp/arbor-fleet}; secrets=$dir/secrets; run=$dir/run-$workers-$(date +%s)
cores_per_worker=${CORES_PER_WORKER:-2}
mkdir -p "$secrets" "$run"

# mTLS: one CA; workers present DNS:localhost (serverAuth), the service DNS:arbor-service.
cd "$secrets"
if [ ! -f ca.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj /CN=fleet-ca -keyout ca.key -out ca.crt 2>/dev/null
  issue() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
      -keyout "$1.key" -out "$1.csr" 2>/dev/null
    printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$2" "$3" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
      -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  }
  issue prover 'DNS:localhost' serverAuth
  issue prover-client 'DNS:arbor-service' clientAuth
fi

# Policy: Ed25519 signer allowlist, strict time, one bounded text field.
if [ ! -f signer.key ]; then
  "$bin/arbor" keys generate --scheme ed25519 --out signer.key > /dev/null
  "$bin/arbor" policy create --signer signer.key.pub --time strict --field 1:ascii:1:64 \
    --out fleet.policy > /dev/null
fi
cd "$run"
start=1700000000
for i in $(seq 1 "$entries"); do
  "$bin/arbor" sign --key "$secrets/signer.key" --entries batch.entries \
    --timestamp $((start + i)) --field "1=payment $i" > /dev/null
done

pids=()
cleanup() { kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT
# Workers listen on [::1]: RemoteProver connects to the first address a name resolves to,
# and localhost resolves to ::1 first.
start_worker() { # index
  local first=$(( ($1 - 1) * cores_per_worker ))
  (cd "$repo" && exec taskset -c "$first-$((first + cores_per_worker - 1))" "$bin/arbor-prover" \
    --listen "[::1]:$((7400 + $1))" --http-listen "[::1]:$((9100 + $1))" --tls-cert "$secrets/prover.crt" \
    --tls-key "$secrets/prover.key" --tls-client-ca "$secrets/ca.crt" \
    --tls-client-name arbor-service) >> "$run/worker-$1.log" 2>&1 &
  pids+=($!)
  eval "worker_pid_$1=$!"
}
worker_args=()
for w in $(seq 1 "$workers"); do
  start_worker "$w"
  worker_args+=(--prover-worker "localhost:$((7400 + w))")
done
for w in $(seq 1 "$workers"); do
  until grep -q "prover worker listening" "worker-$w.log"; do
    grep -q panicked "worker-$w.log" && { tail -5 "worker-$w.log"; exit 1; }
    sleep 1
  done
done

(cd "$repo" && exec "$bin/arbor-service-bin" --listen '[::1]:50051' --http-listen '[::1]:9090' \
  --trillian-endpoint http://localhost:8090 --create-tree --store-path "$run/arbor.db" \
  --policy "$secrets/fleet.policy" --proof-job-leaves-max "$leaves" "${worker_args[@]}" \
  --prover-tls-ca "$secrets/ca.crt" --prover-tls-cert "$secrets/prover-client.crt" \
  --prover-tls-key "$secrets/prover-client.key") > "$run/service.log" 2>&1 &
service_pid=$!
pids+=($service_pid)
until curl -sf -m 2 'http://[::1]:9090/healthz' > /dev/null; do
  kill -0 "$service_pid" || { tail -20 service.log; exit 1; }
  sleep 1
done

metric() { curl -s 'http://[::1]:9090/metrics' | awk -v m="$1" '$1 == m { print $2 }'; }
t0=$(date +%s.%N)
job=$("$bin/arbor" submit --server 'http://[::1]:50051' --entries batch.entries)
if [ -n "$kill" ]; then
  sleep 25
  kill -9 "$worker_pid_1"
  echo "killed worker 1 at $(date +%T)" >> events.log
  sleep 5
  start_worker 1
fi
proof_jobs=$(( (entries + leaves - 1) / leaves ))
while true; do
  done_jobs=$(metric 'arbor_proof_jobs_total{outcome="completed"}')
  depth=$(metric arbor_proof_queue_depth)
  [ "${done_jobs:-0}" -ge "$proof_jobs" ] && [ "${depth:-1}" = 0 ] && break
  kill -0 "$service_pid" || { tail -20 service.log; exit 1; }
  sleep 1
done
t1=$(date +%s.%N)
until curl -s 'http://[::1]:9090/metrics' | grep -q '^arbor_jobs_settled_total'; do sleep 1; done
completed=$(metric 'arbor_proof_jobs_total{outcome="completed"}')
failed=$(metric 'arbor_proof_jobs_total{outcome="failed"}')
settled=$(curl -s 'http://[::1]:9090/metrics' | grep '^arbor_jobs_settled_total' | tr '\n' ' ')
service_cpu=$(ps -o cputime= -p "$service_pid")
# The fleet's metrics, from the service and each worker, for inspection.
curl -s 'http://[::1]:9090/metrics' > service-metrics.txt
for w in $(seq 1 "$workers"); do curl -s "http://[::1]:$((9100 + w))/metrics" > "worker-$w-metrics.txt"; done
seconds=$(echo "$t1 - $t0" | bc)
printf '{"workers":%s,"entries":%s,"leaves_per_job":%s,"seconds":%.1f,"entries_per_second":%.3f,"proof_jobs_completed":%s,"proof_jobs_failed":%s,"service_cpu":"%s","job":"%s","settled":"%s","run":"%s"}\n' \
  "$workers" "$entries" "$leaves" "$seconds" "$(echo "$entries / $seconds" | bc -l)" \
  "${completed:-0}" "${failed:-0}" "$service_cpu" "$job" "$settled" "$run"
