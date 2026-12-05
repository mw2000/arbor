# Arbor Explorer

A web explorer for an Arbor-proven tile log. Every check runs in the reader's
browser, in WebAssembly, against keys the reader trusts. The explorer server
(`arbor-explorer`) only relays bytes: it cannot make a page show a check that
fails as passing.

```sh
docker compose -f etc/docker/docker-compose.examples.yml up -d --wait explorer
# http://localhost:8080 (the explorer-demo job proves its data first, ~2 min)
```

## Pages

| Page | What the browser checks |
| --- | --- |
| Overview | Log head (log signature), witnessed head (your quorum), proven and attested sizes; prover health, jobs, and queue from the service's metrics |
| Checkpoints | Each note seen from the log and each witness: the log's Ed25519 signature and C2SP cosignatures against your witness policy. A log-signed note not yet cosigned shows as pending, not failed |
| Attestations | `arbor-attestation/v1` notes: signature against your attestation keys, that a cosigned checkpoint has the same size and root, and that the verifier key is pinned |
| Proof chain | Each statement linked root to root from the empty log: version, growth, root links, policy state chaining, `entries_pending` (v4 "signed"), anchor; then the Jolt proof itself (**Verify ZK**) |
| Check my receipt | A pasted `arbor-receipt` or one fetched by job ID and index (`GetReceipt`, behind `--allow-receipt-lookup`): entry and nonce open the leaf, the path reaches `root_new`, `root_new` is a prefix of a cosigned checkpoint, and the batch's ZK proof verifies. The entry and nonce never leave the page |
| Trust | The log vkey, witness vkeys and quorum, attestation vkeys, and a verifier key ID pin, kept in `localStorage`. Defaults come from the server and are flagged as such |

## Layout

- `apps/explorer/wasm` (`explorer.wasm`, about 0.6 MB, no imports): checkpoint,
  attestation, chain, and receipt checks on `arbor-tiles` and `arbor-core`.
  JSON in, JSON out (`explorer_alloc`, `explorer_call`, `explorer_reply_ptr`).
- `apps/explorer/zk` (`zk.wasm`, about 5.7 MB): Jolt verification, run in a
  Web Worker (`web/zk-worker.js`). It makes the same `jolt_verifier::verify`
  call `arbor_verify::Verifier` makes; a native test checks they agree on
  accept and reject.
- `apps/explorer/server` (`arbor-explorer`): static files plus a relay for the
  log, witnesses, service (gRPC and metrics), proof files, and the verifier key.
  A poller records each new checkpoint and attestation note (at most 1,024),
  saved to `--history-path` so a restart keeps what the log and witnesses no
  longer serve. The saved file is replaced atomically and bounded on load; the
  page verifies every note in it like a freshly fetched one.
- `apps/explorer/web`: the page. `apps/explorer/build-wasm.sh` builds both
  modules (separately, so explorer.wasm does not pick up wasm-bindgen imports).
- `apps/explorer/demo.sh`: proves two policy-checked bank batches onto a tile
  log and sends them to an attesting witness; Docker runs it as `explorer-demo`.

## Trust model

- Checkpoints, cosignatures, and attestations verify against the keys under
  Trust, never against keys the server sends at check time.
- The verifier key comes from the server, but `zk.wasm` loads it only if its
  SHA-256 is compiled in or is the reader's own pin. The compiled pin is
  `arbor_verify::APPEND_VERIFIER_KEY_ID` (read by `zk/build.rs` from source,
  so it follows every repin in the same commit; a test checks they agree). That
  key derives from the guest ELF and the deterministic Dory setup (seed
  `arbor/dory/v1`), so a key from any other setup is refused before decoding.
- Proof file anchors are usually log-signed only (the prover saw the checkpoint
  before witnesses cosigned it). The chain page accepts an anchor when the
  explorer has since seen your witnesses cosign that same tree, and marks an
  earlier link as covered when a later link in the chain reaches one.

## Measurements (Chromium, this orb)

| Step | Time |
| --- | --- |
| Refuse an unpinned key | 32 ms |
| Load the pinned key (2.8 MB) | about 0.5 s, once |
| Verify one append proof | 620 to 780 ms |
| Three proofs, including key load | 2.6 s |

`zk.wasm` uses about 28 MiB of wasm memory. Jolt builds for wasm32 with no
upstream patches.

## Smoke test

`apps/explorer/smoke/smoke.mjs` drives the page in headless Chromium: one Jolt
proof and one receipt (with its ZK step) must verify under the pinned key, and a
tampered receipt must fail. The Docker workflow runs it against the stack:

```sh
npm ci --prefix apps/explorer/smoke
CHROME=$(command -v google-chrome) node apps/explorer/smoke/smoke.mjs http://localhost:8080/
```

## Limits

- ML-DSA-44 cosignatures are shown but not checked in the browser, and never
  count toward the quorum there: Arbor verifies ML-DSA only with aws-lc, which
  does not build for WebAssembly. The page says so where they appear.
- Receipt lookup by job ID trusts the service to return the receipt; the
  browser then checks it like a pasted one.
