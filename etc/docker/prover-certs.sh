#!/usr/bin/env bash
# Demo mTLS material for docker-compose.provers.yml, written to etc/docker/prover-tls/:
# a CA, the workers' certificate (DNS names prover-1 to prover-4), and the service's client
# certificate (DNS name arbor-service). Never use these keys outside local testing.
set -euo pipefail
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/prover-tls"
mkdir -p "$dir"
cd "$dir"
[ -f ca.crt ] && { echo "$dir already has certificates"; exit 0; }

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
  -subj /CN=arbor-prover-demo-ca -keyout ca.key -out ca.crt 2>/dev/null
issue() { # name subject-alt-names extended-key-usage
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
    -keyout "$1.key" -out "$1.csr" 2>/dev/null
  printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$2" "$3" > "$1.ext"
  openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
    -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  rm "$1.csr" "$1.ext"
}
issue prover 'DNS:prover-1,DNS:prover-2,DNS:prover-3,DNS:prover-4' serverAuth
issue service 'DNS:arbor-service' clientAuth
rm ca.key
# The containers run as a non-root user; these demo keys must be readable by it.
chmod 644 ./*.key
echo "wrote $dir"
