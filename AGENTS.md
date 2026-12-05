# Arbor

Arbor syncs a transparency log (Trillian today, C2SP tlog-tiles next) and proves appends with the
Jolt zkVM. Goal: a private, provable audit log. Code follows TigerStyle
(https://github.com/tigerbeetle/tigerbeetle/blob/main/docs/TIGER_STYLE.md), adapted to Rust below.
Order of priorities: safety, performance, developer experience.

## Layout

| Path | What |
| --- | --- |
| `crates/core` | `no_std` Merkle tree, proofs, append types (shared with the guest) |
| `crates/guest` | Jolt guest program |
| `crates/verify` | Proof verification |
| `crates/disclosure` | Jolt guest for private disclosures (balances, range totals, membership) |
| `crates/log` | `LogBackend` (read) and `LogWriter` (submit) traits: what Arbor needs from any log |
| `crates/trillian` | Trillian `LogBackend` |
| `crates/tiles` | C2SP tlog-tiles `LogBackend` (Tessera, Sunlight, Static CT, Rekor v2): checkpoints, witnesses, tiles, proofs |
| `crates/store` | Durable engine state (`Store`: checkpoint, proof jobs, proofs, submissions) |
| `crates/prover` | Distributed proving: the stateless worker and `RemoteProver` (leases, deadlines, retries) |
| `crates/server` | Engine (`node`: sync, proof jobs, settle), gRPC service, server metrics |
| `crates/metrics` | The shared Prometheus registry and metric naming conventions |
| `crates/sim` | Deterministic simulation testing (DST) of the engine |
| `etc/observability` | Prometheus alert rules (with promtool tests), Grafana dashboard; compose profile `observability` |
| `etc/deploy` | Kubernetes (kustomize) deployment: service, prover workers, witness, explorer, Prometheus, Grafana; `kind/` demo |
| `crates/auth` | AuthN/AuthZ for the gRPC service and witness HTTP: TLS, bearer tokens, mTLS, roles, job ownership |
| `crates/witness` | C2SP tlog-witness: verify consistency, cosign (Ed25519 and ML-DSA-44), per-log state behind `WitnessStore` |
| `bin/witness` | The `arbor-witness` HTTP server (push `add-checkpoint`, pull `--follow`, monitoring) |
| `apps/explorer` | Arbor Explorer: server relay, `explorer.wasm` and `zk.wasm` browser checks, web page (docs/explorer.md) |
| `sdk/js` | `@arbor/verify`: npm package wrapping `explorer.wasm` and `zk.wasm` (checkpoints, chains, receipts, ZK proofs) |
| `sdk/python` | `arbor-client`: Python gRPC client (submit, jobs, receipts, proofs; TLS and bearer tokens) |
| `bin/service` | The `arbor-service-bin` binary |
| `bin/prover` | The `arbor-prover` worker binary |

## Checks

Run before every push (CI runs the same):

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
just dst                      # DST seed sweep
```

`just ci` runs all of these. `just example bank-ledger` builds the Docker image and runs the
full stack (MySQL, Trillian, Arbor); in an orb, start the daemon first with
`amp orb service start dockerd --command 'sudo dockerd --group user'`. Tests that need Docker (Trillian) or `--release` proving are
`#[ignore]`d; run them explicitly when you change that path.

## Deterministic simulation testing

`crates/sim` runs the real engine (`arbor_server::node`) against a simulated log, store, clock,
and prover, all driven by one seed. Faults: failed, dropped, delayed, and reordered writes; lost
acknowledgments; stale, forged, and forked (equivocating) roots; short and corrupted reads; storage
errors before or after a write; prover failures; and process crashes with restart from durable
state. Policed seeds also provoke foreign-leaf and out-of-order incidents. Invariants are checked
after every step, then a healing phase turns faults off and checks that everything settles.

```sh
just dst                              # sweep seeds 0..200 (just dst 1000 for more)
cargo run -p arbor-sim -- --seed 42   # replay one seed exactly, prints its summary
cargo run -p arbor-sim -- --seeds 1000 --start 5000
```

A failing seed prints its replay command. Every bug DST finds gets a fix plus a regression seed in
`crates/sim/tests/regressions.rs`. Simulated code must stay deterministic: no wall clock, no OS
randomness, no `HashMap` iteration in decisions, no threads or real I/O inside the engine. Time, nonces,
and salts are parameters of every engine step; the simulator draws them from the seeded PRNG.

## TigerStyle Rust rules

**Assertions.** Assert preconditions, postconditions, and invariants in every non-trivial
function, aiming for two or more per function. Assert both the positive space (what must hold)
and the negative space (what must not). Split compound assertions: `assert!(a); assert!(b);` over
`assert!(a && b)`. Use `assert!` for programmer errors (they stay on in release); return `Err` for
bad input from users, the network, or disk. Never `unwrap()` data from outside the process.

**Limits.** Everything has a bound, written as a named `const` with a unit suffix where useful
(`MAX_LEAVES_PER_JOB`, `SYNC_BATCH_LEAVES_MAX`, `JOB_DEADLINE_MS`). Every loop has a fixed upper
bound; a loop that waits (polling, retry) counts attempts against a constant and fails when it
runs out. Every queue and buffer has a capacity and rejects or applies backpressure when full.
Validate sizes from the network before allocating.

**Memory.** No unbounded allocation on hot paths (sync, prove, RPC). Pre-size with
`Vec::with_capacity` from a bounded count. Do not grow collections from untrusted lengths.

**Control flow.** Simple and explicit: no recursion, few levels of nesting, early returns. Keep
functions short (aim under 70 lines). Push `if`s up and `for`s down: callers decide, leaf
functions compute. Handle every error; do not discard `Result`s with `let _ =` unless a comment
says why it is safe.

**State.** Durable state changes before effects that depend on it (outbox). Every state machine
lists its states in one enum and every transition in one place. Crashes may happen between any
two writes; recovery must converge.

**Naming.** `snake_case` with units and qualifiers last, largest first: `latency_ms_max`,
`tree_size_old`. No abbreviations except well-known ones (`rpc`, `id`). Name things after what
they are in the domain (leaf, root, checkpoint, job), not after their type.

**Dependencies.** Few. Prefer `std`. Ask before adding a large dependency.

**Observability.** Every RPC, sync step, prove, and store call runs in a `tracing` span with its
sizes and IDs. Every new failure mode gets a Prometheus counter, registered in `arbor_metrics::REGISTRY`
(see that crate's docs for naming). The service serves `/metrics` and `/healthz`.

## Pinned guest builds

Auditors verify proofs against pinned values in `crates/verify/src/lib.rs`:
`APPEND_VERIFIER_KEY_ID`, `DISCLOSURE_VERIFIER_KEY_ID`, `APPEND_GUEST_ELF_SHA256`, and
`DISCLOSURE_GUEST_ELF_SHA256`. The service and `arbor-prover` refuse to start when their key is
not the pin. **Any commit that changes what a guest compiles (`crates/guest`, `crates/disclosure`,
`crates/core`, `crates/policy`, their dependencies, the toolchain, or the Jolt rev) must update
those pins in the same commit.** Regenerate them with the jolt CLI at the workspace's Jolt rev:

```sh
cargo install --locked --git https://github.com/a16z/jolt --rev <rev in Cargo.toml> --bin jolt jolt
rm -rf ~/.cache/dory          # keys must come from the public Dory seed alone
cargo test --release -p arbor-verify --test reproducible_keys -- --ignored --nocapture
```

The test prints the four values to paste and fails while any differs. CI's "Verifier keys
reproduce from public data" job runs it on a fresh machine; a red run there means a missing repin.

## Workflow

- Push to `main` directly. Rebase on `origin/main` first and run the checks above. Never
  force-push.
- Small, logical commits with conventional prefixes (`feat:`, `fix:`, `test:`, `chore:`).
- Orbs: `.agents/setup` installs the pinned toolchain (`rust-toolchain.toml`) and `protoc`.
