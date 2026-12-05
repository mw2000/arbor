# Deploying Arbor on Kubernetes

Kustomize manifests for a production-shaped Arbor deployment on a C2SP tile log (Tessera,
Sunlight, Rekor v2):

| Component | Kind | Storage | Probes |
|---|---|---|---|
| `arbor-service`: syncs and verifies the log, submits with `/add`, proves appends; gRPC over TLS with auth | StatefulSet, 1 replica | 10 Gi PVC at `/data` (SQLite store) | startup and liveness on TCP :9090, readiness on `/healthz` |
| `arbor-prover`: stateless prover workers | StatefulSet behind a headless Service, 2 replicas; mTLS, NetworkPolicy | none | HTTP `/readyz` and `/healthz` on the plaintext monitoring port 9090 (the prove port needs a client certificate) |
| `arbor-witness`: tlog-witness following the log in pull mode | StatefulSet, 1 replica | 1 Gi PVC (witness state) | `/metrics` |
| `arbor-explorer`: Arbor Explorer | StatefulSet, 1 replica | 1 Gi PVC (checkpoint history) | `/api/config` |
| Prometheus, with `etc/observability/alerts.yml` | StatefulSet | 10 Gi PVC | `/-/ready` |
| Grafana, with the provisioned Arbor dashboard | Deployment | none (provisioned from ConfigMaps) | `/api/health` |

Every pod runs as a non-root user with a read-only root filesystem and no capabilities; the
namespace enforces the `restricted` Pod Security Standard.

`base/` is the deployment. `kind/` is a runnable demo of it on one machine.

## Try it on kind

```sh
docker build -f etc/docker/Dockerfile -t arbor:local .
docker build -f etc/docker/tessera.Dockerfile -t arbor-tessera:local etc/docker
etc/deploy/kind/up.sh
```

`up.sh` creates a kind cluster, loads both images, and generates throwaway secrets in
`/tmp/arbor-kind-secrets`: a CA and the service's certificate, a token for a `submitter`
(submit, read) and one for the explorer (read, audit), and a witness key. It then
applies `kind/`, which adds a Tessera POSIX log with Tessera's public demo key, and waits for
every pod. Submit over TLS with the submitter token:

```sh
kubectl -n arbor port-forward svc/arbor-service 50051 9090 &
grpcurl -cacert /tmp/arbor-kind-secrets/ca.crt -authority arbor-service \
  -import-path crates/server/proto -proto arbor.proto \
  -H "authorization: Bearer $(cat /tmp/arbor-kind-secrets/submitter.token)" \
  -d '{"leaves":["aGVsbG8="]}' localhost:50051 arbor.Arbor/SubmitAppend
curl localhost:9090/healthz
```

## Deploy for real

Write an overlay like `kind/` that:

1. Points the `arbor` image at your build of `etc/docker/Dockerfile`:
   `images: [{name: arbor, newName: registry.example.com/arbor, newTag: <tag>}]`.
2. Merges your log into the `arbor-config` ConfigMap: `LOG_URL`, `LOG_ADD_URL` (the
   service writes with Tessera's `POST /add`), `LOG_ORIGIN`, `LOG_VKEY`, `WITNESS_NAME`, and
   `WITNESS_COSIGN_VKEY` (the first line of `arbor-witness vkeys`).
3. Sets storage classes and sizes, and resource requests for your nodes. A proof of a full
   2^24-cycle chunk needs about 4.5 GB and every core of its machine.

Then create the secrets in the `arbor` namespace (cert-manager, External Secrets, or by
hand) and apply with
`kubectl kustomize --load-restrictor LoadRestrictionsNone <overlay> | kubectl apply -f -`
(the base reads `etc/observability`, outside its directory).

| Secret | Keys | Used by |
|---|---|---|
| `arbor-service-tls` (type `kubernetes.io/tls`) | `tls.crt`, `tls.key`; SANs must include `arbor-service` | service gRPC |
| `arbor-service-auth` | `auth.toml`: principals, roles, and token hashes ([docs/security.md](../../docs/security.md)) | service |
| `arbor-service-ca` | `ca.crt`, the CA that issued `arbor-service-tls` | explorer |
| `arbor-explorer-token` | `token`, whose SHA-256 is a principal in `auth.toml` with read and audit (disclose only with `--allow-receipt-lookup`) | explorer |
| `arbor-witness-key` | `witness.key` from `arbor-witness keygen` | witness |
| `arbor-prover-tls` | `tls.crt`, `tls.key` with DNS name `*.arbor-prover.<namespace>.svc`; `ca.crt`, the CA of the service's prover client certificate | prover workers |
| `arbor-service-prover-tls` | `tls.crt`, `tls.key` with DNS name `arbor-service` (the workers' `--tls-client-name`); `ca.crt`, the CA of the workers' certificates | service |

To keep the witness key in an HSM or Cloud KMS instead, replace `--key` with the
`--signer` flags in [docs/witness.md](../../docs/witness.md#keys-in-an-hsm-or-kms), and mount
the PKCS#11 module or KMS credentials in its place.

## Notes

- **One writer each.** The service store is SQLite and the witness must never run twice on
  one state (two copies could cosign different forks), so both stay at one replica. The
  StatefulSet guarantees at most one pod per PVC.
- **Startup.** The image ships the Dory setups `arbor setup` derived at build time, and an
  init container copies them into the pod's writable cache, so a new pod only checks their
  pinned hashes. `/healthz` answers from the first second, with 503 until the first sync
  succeeds, so the pod stays not ready during Jolt preprocessing instead of looking dead.
- **Log unreachable at startup.** The service retries the log with backoff from 1 s to 30 s
  for about 8 minutes (20 attempts), reporting not ready meanwhile, and exits only after
  that, so a wrong endpoint still surfaces as a crash loop.
- **Readiness, not liveness, on `/healthz`.** It reports 503 when the last sync failed or
  the log contradicted verified history. A restart fixes neither, so it gates traffic and
  fires the alerts in `etc/observability/alerts.yml` instead.
- **Prover workers.** A witness carries entries and their nonces, so workers serve mTLS and
  accept only a client certificate naming `arbor-service` from their CA, and
  `network-policy.yaml` admits only the service's pods to port 7400. Address workers by
  their fully qualified names, `arbor-prover-N.arbor-prover.arbor.svc:7400`: TLS clients
  refuse a wildcard over two labels, so `arbor-prover-N.arbor-prover` does not match. The
  service lists one `--prover-worker` per replica and runs one prove loop per worker, so
  scaling `arbor-prover` also means adding its address to `service.yaml`. Worker names are
  resolved on every lease, so a worker that is not ready yet, or restarts with a new IP, is
  skipped until it answers.
- **NetworkPolicy needs an enforcing CNI.** kind's default (kindnet) ignores it; run
  `CNI=calico etc/deploy/kind/up.sh` to enforce it.
- **Witness pushes.** The witness accepts no pushes (`witness-auth.toml` grants only
  anonymous reads). To accept pushes, add a principal with `submit` and serve TLS.
- **Grafana** allows anonymous viewers. Set `GF_SECURITY_ADMIN_PASSWORD` from a Secret
  before exposing it.
