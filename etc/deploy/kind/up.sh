#!/usr/bin/env bash
# Runs the Arbor deployment on a local kind cluster with throwaway secrets.
#
#   docker build -f etc/docker/Dockerfile -t arbor:local .
#   docker build -f etc/docker/tessera.Dockerfile -t arbor-tessera:local etc/docker
#   etc/deploy/kind/up.sh            # from the repository root
#
# Needs docker, kind, kubectl, and openssl. CNI=calico enforces the NetworkPolicy. Secrets go to $SECRETS_DIR (default
# /tmp/arbor-kind-secrets), never into the repository.
set -euo pipefail

cluster="${KIND_CLUSTER:-arbor}"
here="$(cd "$(dirname "$0")" && pwd)"
secrets="${SECRETS_DIR:-/tmp/arbor-kind-secrets}"
kubectl=(kubectl --context "kind-$cluster" -n arbor)

# CNI=calico runs Calico instead of kindnet, which ignores NetworkPolicy.
cni="${CNI:-kindnet}"
calico_version=v3.29.3
if ! kind get clusters | grep -qx "$cluster"; then
  if [ "$cni" = calico ]; then
    printf '%s\n' 'kind: Cluster' 'apiVersion: kind.x-k8s.io/v1alpha4' 'networking:' \
      '  disableDefaultCNI: true' '  podSubnet: 192.168.0.0/16' \
      | kind create cluster --name "$cluster" --config -
    kubectl --context "kind-$cluster" apply -f \
      "https://raw.githubusercontent.com/projectcalico/calico/$calico_version/manifests/calico.yaml"
    kubectl --context "kind-$cluster" -n kube-system rollout status daemonset/calico-node --timeout=5m
  else
    kind create cluster --name "$cluster"
  fi
fi
kind load docker-image --name "$cluster" arbor:local arbor-tessera:local

mkdir -p "$secrets"
chmod 700 "$secrets"
cd "$secrets"

# A CA and the service's gRPC certificate, valid for its in-cluster names.
if [ ! -f ca.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj /CN=arbor-demo-ca -keyout ca.key -out ca.crt 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=arbor-service \
    -keyout tls.key -out tls.csr 2>/dev/null
  printf 'subjectAltName=DNS:arbor-service,DNS:arbor-service.arbor.svc,DNS:localhost,IP:127.0.0.1\n' > san.ext
  openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
    -extfile san.ext -out tls.crt 2>/dev/null
fi

# The prover protocol's mTLS: workers present a wildcard for their StatefulSet names; the
# service presents a client certificate for arbor-service. Both from the same demo CA.
issue() { # name subject-alt-names extended-key-usage
  if [ ! -f "$1.crt" ]; then
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" \
      -keyout "$1.key" -out "$1.csr" 2>/dev/null
    printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "$2" "$3" > "$1.ext"
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 30 \
      -extfile "$1.ext" -out "$1.crt" 2>/dev/null
  fi
}
# Fully qualified: TLS clients refuse a wildcard over a two-label name (*.arbor-prover).
issue prover 'DNS:*.arbor-prover.arbor.svc' serverAuth
issue prover-client 'DNS:arbor-service' clientAuth

# Bearer tokens: the explorer reads and audits (no receipts: it does not relay them), a
# client submits. auth.toml holds only their hashes.
for name in explorer submitter; do
  [ -f "$name.token" ] || openssl rand -hex 32 | tr -d '\n' > "$name.token"
done
sha() { sha256sum "$1" | cut -c1-64; }
cat > auth.toml <<EOF
anonymous = []
[[principal]]
name = "submitter"
roles = ["submit", "read"]
token_sha256 = ["$(sha submitter.token)"]
[[principal]]
name = "explorer"
roles = ["read", "audit"]
token_sha256 = ["$(sha explorer.token)"]
owners = ["submitter"]
EOF

# The witness key, made by the image's own arbor-witness.
if [ ! -f witness.key ]; then
  docker run --rm --user "$(id -u):$(id -g)" -v "$secrets:/keys" --entrypoint arbor-witness \
    arbor:local keygen /keys/witness.key --name example.com/witness > /dev/null
fi
vkey="$(docker run --rm --user "$(id -u):$(id -g)" -v "$secrets:/keys:ro" \
  --entrypoint arbor-witness arbor:local vkeys /keys/witness.key --name example.com/witness | head -1)"
printf 'WITNESS_COSIGN_VKEY=%s\n' "$vkey" > "$here/witness.env"

kubectl --context "kind-$cluster" apply -f "$here/../base/namespace.yaml"
apply_secret() { "${kubectl[@]}" create secret "$@" --dry-run=client -o yaml | "${kubectl[@]}" apply -f -; }
apply_secret tls arbor-service-tls --cert=tls.crt --key=tls.key
apply_secret generic arbor-service-auth --from-file=auth.toml
apply_secret generic arbor-service-ca --from-file=ca.crt
apply_secret generic arbor-explorer-token --from-file=token=explorer.token
apply_secret generic arbor-witness-key --from-file=witness.key
apply_secret generic arbor-prover-tls --from-file=tls.crt=prover.crt \
  --from-file=tls.key=prover.key --from-file=ca.crt
apply_secret generic arbor-service-prover-tls --from-file=tls.crt=prover-client.crt \
  --from-file=tls.key=prover-client.key --from-file=ca.crt

kubectl --context "kind-$cluster" kustomize --load-restrictor LoadRestrictionsNone "$here" \
  | kubectl --context "kind-$cluster" apply -f -

echo "Waiting for every pod (the service and prover preprocess Jolt first, a few minutes)..."
"${kubectl[@]}" rollout status statefulset --timeout=15m
"${kubectl[@]}" rollout status deployment --timeout=5m
"${kubectl[@]}" get pods
cat <<EOF

Try it:
  kubectl -n arbor port-forward svc/arbor-service 9090 50051 &
  curl localhost:9090/healthz
  kubectl -n arbor port-forward svc/arbor-explorer 8080 &   # http://localhost:8080
  kubectl -n arbor port-forward svc/grafana 3000 &          # http://localhost:3000
Submitter token (role submit): $secrets/submitter.token   CA: $secrets/ca.crt
Tear down: kind delete cluster --name $cluster
EOF
