# Security model

Arbor makes one promise to people who do not trust the operator: every entry the log
gained was checked by a public policy, and the log never rewrote its history. It also
promises entry owners that only they, and whoever they give a receipt to, can read their
entries. This page lists what each component holds, what it is trusted with, and what an
attacker gets by compromising it. It ties together [privacy.md](privacy.md) (what proofs
and receipts reveal), [witness.md](witness.md) (cosigning and attestations),
[explorer.md](explorer.md) (verification in the browser), and the access control in
`crates/auth`.

## Components

| Component | Holds | Trusted for | Not trusted for |
|---|---|---|---|
| **Log** (Tessera, Sunlight, Trillian) | Leaves (commitments), checkpoints, its signing key | Availability | Integrity: every checkpoint is verified against its key, and every sync against verified history |
| **Arbor service** (the operator) | Every entry, nonce, and policy state; the store; its TLS key and auth policy | Confidentiality of entries | Integrity: it cannot make a proof of a false claim |
| **Prover workers** | One private witness (entries and nonces) per request, while proving | Confidentiality, like the service | Integrity: a worker's proof must match the statement the service computes |
| **Witness** | Cosigning and attestation keys (file, HSM, or KMS), per-log state | Never cosigning two forks of one log | Anything else: a quorum of independent witnesses is required |
| **Explorer server** | A service token, the log's URL, proof files | Availability | Integrity: the browser verifies everything it shows against the reader's pinned keys |
| **Verifier key and guest** | The guest ELF and the Dory setup | Nothing: both are rebuilt from public source and the public seed `arbor/dory/v1`, and pinned by SHA-256 | |

## If one is compromised

### The log

A malicious log can sign two different trees (a split view), or sign a tree that drops or
rewrites entries.

- The service verifies every checkpoint's Ed25519 signature, rebuilds the tree from tiles,
  and checks that the new checkpoint is consistent with the last verified one. A
  contradiction stops syncing and turns `/healthz` 503 (alert `ArborLogContradictedHistory`).
- With `--witness-vkey` and `--witness-quorum`, the service accepts only checkpoints that
  the quorum cosigned. A split view then needs that many witnesses to collude.
- The log learns no entry content: leaves are salted commitments
  ([privacy.md](privacy.md#who-learns-what)).
- The log can refuse writes or reads. Arbor cannot prevent that; it shows up as sync lag.

### The Arbor service, or its operator

The operator sees everything, so a compromised service loses confidentiality for every
entry it handled. Integrity holds:

- It cannot produce a valid proof of a batch that breaks the policy, or of a history that
  does not extend the root an auditor trusts, unless SHA-256 or Jolt's soundness is broken
  ([privacy.md](privacy.md#what-the-proof-guarantees)).
- It can append leaves without proofs. Auditors see unproven growth. An attesting witness
  restarts its attested chain, and for logs it lists under `--require-proof` it refuses to
  cosign that growth at all.
- It can stop proving, or refuse to hand out receipts. That is a denial of service, not a
  forgery.
- Its TLS key lets an attacker impersonate the service to clients. The auth policy lets an
  attacker add principals. Rotate both, and every token, after a compromise.

### Prover workers

A worker receives the full private witness, so it is trusted for confidentiality exactly
like the service. The witness never crosses the network in plaintext: workers serve mTLS
(`--tls-cert`, `--tls-key`, `--tls-client-ca`) and, with `--tls-client-name`, accept only
the service's client certificate even from a shared CA; the service checks each worker's
certificate against its address. In Kubernetes, a NetworkPolicy also admits only the
service's pods to port 7400. A compromised worker cannot forge: `RemoteProver` accepts only
a proof whose statement equals the one the service computes natively, and with a proof
check, only a proof that verifies. Auditors verify every proof again. A stolen service
client certificate lets its holder send witnesses to workers (using their CPU), but not
read anyone else's.

Each worker also serves `/healthz`, `/readyz`, and `/metrics` in plaintext on its monitoring
port (`--http-listen`, 9090), so the kubelet and Prometheus need no client certificate. That
port never receives a witness, and its metrics hold only counts and timings (no entry,
nonce, or statement data); the NetworkPolicy admits only Prometheus to it.

### A witness's cosigning key

The attacker can cosign any checkpoint as that witness, including one branch of a split
view. One witness is not enough to fool a client that requires a quorum of independent
witnesses. Recovery: stop the witness, generate a new key under a new name, publish it,
and remove the old key from every `--witness-vkey` list ([witness.md](witness.md#key-custody)).

Restoring an old copy of the witness's state is as bad as a key compromise for the logs
involved: it lets a log roll back and get cosigned. See
[Backups and recovery](witness.md#backups-and-recovery).

### A witness's attestation key

An attestation says that the witness verified every proof since `attested-since`. A forged
attestation misleads only readers who trust attestations instead of checking proofs. The
explorer and `arbor audit` can verify the proofs themselves.

### The HSM or KMS

With `--signer pkcs11` or `gcp-kms`, the witness's private keys never leave the token or
the KMS, so a compromised host cannot copy them. But anyone who can use the token (its PIN
and module) or the KMS key (`cloudkms.signerVerifier` on it) can sign as the witness for as
long as they keep that access. Treat that access as the key itself: one service account
per witness, audit logs on every sign call, and the same rotation as a stolen key. The
witness checks every signature against the published public key, so a substituted or
misconfigured key fails at startup instead of publishing bad cosignatures. ML-DSA-44
cosigning is off with an HSM or KMS.

### The explorer server

The page trusts the server for nothing it displays as verified: checkpoints,
cosignatures, attestations, Merkle proofs, receipts, and ZK proofs are all checked in the
browser against the keys pinned under Trust. The ZK verifier key loads only if its hash is
compiled into `zk.wasm` or pinned by the reader ([explorer.md](explorer.md#trust-model)).
A compromised server can:

- hide data, serve stale checkpoints, or misreport the service's metrics (the page labels
  these as the operator's own numbers);
- serve a modified page. A reader who loads the page from a compromised server runs the
  attacker's code. Readers who need more should run the explorer, or `arbor audit`, themselves.
- use its service token. Give it `read` and `audit`. Add `disclose` only with
  `--allow-receipt-lookup`, and only for owners who agreed: a receipt carries the nonce that
  opens an entry.

### Bearer tokens and client certificates

The auth policy stores SHA-256 hashes of tokens and certificates, never the credentials
themselves. The service and witness refuse to serve tokens over plaintext unless the
operator explicitly says TLS ends at a proxy (`--auth-allow-plaintext`). A stolen
credential gives exactly its principal's roles:

| Role | What a thief gets |
|---|---|
| `submit` | Appends as that principal. With `--policy`, entries must still pass the policy (signed entries need the signers' keys). |
| `read` | Public log data only. |
| `audit` | Job status of the principals in `owners`: sizes, timing, and errors, but no entry content. |
| `disclose` | Receipts of those principals' jobs, including their nonces. This breaks the confidentiality of those entries. |

To revoke a credential, delete its hash from `auth.toml` and restart: the policy is loaded
once at startup and never changes while serving. Denials are counted in
`arbor_auth_denied_total` (alert `ArborAuthFailuresHigh`).

### The cluster

Whoever administers the namespace can read its Secrets (TLS keys, the auth policy, file
witness keys, tokens) and exec into the service, so they have the operator's power. The
deploy kit in `etc/deploy` runs every pod as non-root with a read-only root filesystem
under the `restricted` Pod Security Standard. That limits what a compromised process can
do; it does not protect against the cluster's own administrators. Keep witnesses on
different infrastructure, and under different administrators, than the logs they witness.

### The build

The verifier key commits to the guest ELF and the Dory setup. Both are rebuilt from source
and the public seed, and pinned by SHA-256 in `arbor-verify`: `arbor setup` refuses an ELF
or key that does not match, and the service refuses to start with one. The image ships the
derived Dory setups, and startup re-checks their hashes, deriving them again on any
mismatch. A tampered image can still run an arbitrary prover, which is equivalent to a
compromised service (above). Auditors check proofs against the pinned key, never against a
key the operator sends.

## What a relying party should check

1. Pin the log's key, the witnesses' keys, and a quorum. Never take keys from the server
   you are checking.
2. Verify each append proof under the pinned verifier key, and chain it: `root_old` must
   be a root you already trust, and `root_new` must reach a checkpoint cosigned by your
   quorum.
3. Pin the policy ID you expect and the proof's time window.
4. As an entry owner, keep your receipt private, and verify it against a checkpoint
   cosigned by your quorum.

## Out of scope

- Confidentiality against the operator and its prover workers
  ([privacy.md](privacy.md#limits-and-non-goals)).
- Hiding batch sizes and timing.
- Side channels in the prover (Jolt is not constant-time).
- Availability: any component can stop answering.
