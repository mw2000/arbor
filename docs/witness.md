# Arbor witness

`arbor-witness` is a [C2SP tlog-witness](https://c2sp.org/tlog-witness). It
cosigns checkpoints of transparency logs it is configured for, after checking
each new checkpoint is consistent with the last one it cosigned. Optionally it
is also an **attesting witness**: it cosigns a log's growth only after an Arbor
zero-knowledge append proof shows every new entry followed an allowed policy,
and it signs an attestation saying so.

- Code: `crates/witness` (library, no I/O), `bin/witness` (HTTP server).
- Spec followed: tlog-witness `add-checkpoint` and the monitor endpoint,
  tlog-cosignature (Ed25519 `cosignature/v1` and ML-DSA-44), signed-note.
- Not implemented: the optional `sign-subtree` API.

## HTTP API

| Method and path | What |
| --- | --- |
| `POST /add-checkpoint` | tlog-witness. Body: `old N`, proof lines, blank line, checkpoint. 200 with cosignature lines; 400, 403, 404, 409 (`text/x.tlog.size`), 422 per the spec. |
| `GET /<sha256(origin) hex>/checkpoint` | The latest cosigned checkpoint for a log (monitor retrieval). |
| `POST /arbor/attest-checkpoint` | Attesting. JSON `{"add_checkpoint": "<tlog body>", "proofs": [<arbor-proof files>]}`. 200 with `{"cosignatures": "...", "attestation": "<signed note>"}`. |
| `GET /<sha256(origin) hex>/attestation` | The latest attestation for a log. |

Proof files are the shared `arbor-proof` format (`crates/proof-file`,
`docs/proof-format.md`). Proofs are verified with `arbor-verify`.

## Attestations

An attestation is a signed note (Ed25519, signature type 0x01) by the key
`<witness name>/arbor-attestation`, derived from the witness's Ed25519 seed:

```
arbor-attestation/v1
witness witness.example/arbor
origin example.com/audit-log
time 1796169600
old 2 <base64 root>
new 3 <base64 root>
attested-since 0
policy <hex policy ID>
state <base64 state_before> <base64 state_after>
window <not_before> <not_after>
verifier <hex verifier key ID>
proofs 1

— witness.example/arbor/arbor-attestation <base64 signature>
```

It means: every leaf from `attested-since` to `new` was proven, under
verifier key `verifier`, to satisfy policy `policy`, with the private policy
state chaining from the genesis commitment (when `attested-since` is 0) or
from the previous attestation. Before attesting, the witness checks that the
proofs verify, link the stored `(size, root)` to the checkpoint's, use one
allowlisted policy, chain the policy state, and have a window that ends no
later than an hour past its clock.
It also refuses to attest while the last proof reports `entries_pending > 0`
(entries under a signed manifest that is still open, statement v4): those are
not yet proven signed. Send the proofs again with the one that closes the
manifest, and the witness attests them together.

Growth without a proof ends the attested chain (`attested-since` restarts).
For logs listed with `--require-proof`, the witness refuses to cosign such
growth at all (403), so its cosignature on that log implies an attestation.

## Running it

```sh
arbor-witness keygen /var/lib/arbor-witness/key --name witness.example.com/w1
arbor-witness serve --name witness.example.com/w1 \
  --key /var/lib/arbor-witness/key --store /var/lib/arbor-witness/state \
  --log-vkey 'example.com/log+33d7b496+Ae...' \
  --follow example.com/log=https://log.example.com/ \
  --verifier-key /etc/arbor/arbor-verifier.key --policy <hex policy ID> \
  --require-proof example.com/log
```

- `--log-vkey` adds an Ed25519 log; `--log-ct ORIGIN=BASE64_SPKI` adds a Static CT log.
- `--follow ORIGIN=URL` witnesses a tile log that does not call the witness
  (public CT, Rekor v2): the witness fetches its checkpoint and builds the
  consistency proof from tiles.
- `--verifier-key`, `--policy`, `--require-proof` enable attesting.
- `docker compose -f etc/docker/docker-compose.examples.yml up -d witness`
  runs one that follows the local Tessera log.

# Operator runbook

## Deploy

- One process per witness name and store directory. The store's
  compare-and-swap lock is in-process; two processes on one directory can roll
  back a log. Run a single replica (Kubernetes: `replicas: 1`, `Recreate`).
- Put TLS in front (a reverse proxy or load balancer). The witness speaks plain
  HTTP. Keep `/add-checkpoint` and `/arbor/attest-checkpoint` reachable by the
  logs you witness; monitoring paths may go behind a CDN (cache ≤ 1 hour).
- Pin the release: the attestation format and key derivation are versioned
  (`arbor-attestation/v1`, `arbor-witness/attestation-key/v1`).
- Clock: cosignatures carry the witness's time. Run NTP; clients may reject
  cosignatures from the future.

## Key custody

- The key file holds two 32-byte seeds: Ed25519, then ML-DSA-44. The
  attestation key derives from the Ed25519 seed. Mode `0400`, owned by the
  service user, on encrypted disk.
- Generate it on the host that runs the witness; never copy it over chat or
  tickets. Keep one offline backup (encrypted, two-person access).
- Publish the three vkeys `keygen` prints (cosigner Ed25519, cosigner
  ML-DSA-44, attestation) on the witness's about page.
- Compromise or loss: stop the witness, generate a new key under a **new
  name**, publish it, and tell log operators and the witness network. Never
  reuse a name with a new key: clients identify witnesses by name and key.

### Keys in an HSM or KMS

`--signer` chooses where the Ed25519 keys live. File keys (above) are for
development; in production the private keys should never be on the host.

| `--signer` | Keys | Flags |
| --- | --- | --- |
| `file` (default) | the key file | `--key` |
| `pkcs11` | an HSM: SoftHSM2, AWS CloudHSM, YubiHSM 2, Thales Luna, nShield | `--pkcs11-module`, `--pkcs11-token`, `--pkcs11-pin-file`, `--pkcs11-cosign-label`, `--pkcs11-attest-label` |
| `gcp-kms` | Google Cloud KMS, `EC_SIGN_ED25519` (HSM or software protection) | `--gcp-kms-cosign-key`, `--gcp-kms-attest-key` (key version names) |

- Two Ed25519 keys, which must differ: one cosigns checkpoints, one signs
  attestations. The token or KMS signs; the private keys never leave it. Each
  signature is verified against the public key before the witness uses it, so a
  misconfigured slot or substituted key fails loudly instead of publishing
  unverifiable cosignatures. The witness refuses to start until both keys sign.
- PKCS#11: generate the pairs inside the token (`CKK_EC_EDWARDS`, signs with
  `CKM_EDDSA`), for example
  `pkcs11-tool --module $MODULE --login --keypairgen --key-type EC:edwards25519 --label arbor-witness-cosign`.
  The PIN comes from a file (a mounted secret), never a flag.
- Cloud KMS: the pod's service account (Workload Identity) needs
  `roles/cloudkms.signerVerifier` on both key versions; tokens come from the
  metadata server.
- Future work: an AWS KMS signer. AWS KMS signs Ed25519 (`ECC_NIST_EDWARDS25519`,
  `ED25519_SHA_512` with `MessageType: RAW`), but Arbor has none yet; until then use AWS CloudHSM
  through `pkcs11`.
- ML-DSA-44 cosigning is off with an HSM or KMS: few offer it. The witness then
  publishes two vkeys (Ed25519 cosigner, attestation).
- Rotating a key is a new key under a new witness name, as above.
- Tested: SoftHSM2 end to end (`cargo test -p arbor-witness --features pkcs11
  --test pkcs11 -- --ignored`, also in CI), and Cloud KMS against a stand-in for
  its REST API. No real Cloud KMS key has been exercised.

## Backups and recovery

- State is one JSON file per log in `--store` (`<sha256(origin)>.json`),
  written by fsync and rename, so a crash leaves the old or the new record.
- Back up the store directory regularly, but **never restore an old copy into
  a running witness**: older state would let a log roll back and get cosigned.
  Restore only after confirming each log's current checkpoint is consistent
  with the restored one, or start from an empty store (the witness then
  accepts a log's next checkpoint as a fresh baseline, which weakens the
  guarantee for that one step).
- Losing the store is safer than restoring a stale one.

## Monitoring

- Liveness: `GET /<origin hash>/checkpoint` for each followed log should
  advance; alert if a log's size has not grown within its expected interval.
- Logs: `RUST_LOG=info` prints one line per cosigned, refused, or failed
  checkpoint. Alert on `follow failed` and on 422 responses: a 422 can be a
  log fork (consistency failure) and should be investigated and kept as
  evidence.
- Metrics: Prometheus counters are registered under `arbor_witness_*`
  (requests by outcome, attestations by outcome).
- Disk: the store grows by one small file per log.

# Witness network application (draft)

Not sent: whether Arbor joins the public witness network is undecided. Do not contact
witness-network.org until the owner decides.

To join [witness-network.org](https://witness-network.org/participate/), send
the maintainers the following once the hostname and operator are decided.
Fill in the bracketed fields.

> **Operator:** [organization], contact [email]
>
> **Witness name:** [witness.example.com/w1]
>
> **Submission prefix:** https://[witness.example.com]/  (tlog-witness `add-checkpoint`)
> **Monitoring prefix:** https://[witness.example.com]/
>
> **Keys:**
> - Ed25519 cosigner: `[name+id+key from keygen]`
> - ML-DSA-44 cosigner: `[name+id+key from keygen]`
>
> **Software:** arbor-witness ([repository URL], commit [sha]), a C2SP
> tlog-witness implementation with Ed25519 and ML-DSA-44 checkpoint
> cosignatures. Interoperability checked against filippo.io/torchwood.
>
> **Log list:** we will configure [testing/log-list.1 | staging/log-list-10qps-4klogs.1]
> and update it at least [daily].
>
> **Capacity:** [N] qps sustained; state is one small file per log.
>
> **Availability and support:** best effort during the staging period;
> [on-call or business hours]. Key rotation and incident policy as in our
> runbook: compromised keys are replaced under a new name and announced here.
>
> **About page:** https://[witness.example.com]/about (lists the keys above,
> operator, and contact).

Still needed before sending: the hostname and operator; consuming the
witness-network log-list format (`--log-vkey` entries can be generated from it
today, but there is no automatic list refresh yet); an `/about` page.
