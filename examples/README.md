# Examples

Runnable Rust examples demonstrating different use cases for Arbor.

## Available examples

| Example | Run | Description |
|---------|-----|-------------|
| bank-ledger | `cargo run --release --example bank-ledger` | Policy proof: every transaction signed and balanced, none revealed |
| software-supply-chain | `cargo run --example software-supply-chain` | Binary transparency for release artifacts |
| audit-log | `cargo run --release --example audit-log` | Policy proof: every access event approved, well-formed, and in order, none revealed |
| certificate-transparency | `cargo run --example certificate-transparency` | Publicly auditable TLS certificate issuance |
| tessera-tiles | `cargo run --example tessera-tiles` | Write to a Tessera tile log, sync and verify from tiles, build proofs (needs only `docker compose ... up -d tessera`) |

## Policy proof examples

`bank-ledger` and `audit-log` run without a server. They sign entries (ECDSA
P-256 for an HSM or KMS key, Ed25519 for a service key), prove two batches with
the Jolt guest in process, and have an auditor verify both from the public
statements alone, chaining the root and the hidden policy-state commitment.
They need the `jolt` CLI (see `etc/docker/Dockerfile`) and take about a minute.
See `crates/policy/README.md` for the rules and their costs.

## Setup

The other examples connect to a running Arbor server as gRPC clients.

### Start the full stack with Docker

From the repository root:

```sh
docker compose -f etc/docker/docker-compose.examples.yml up -d
```

This builds and starts everything: MySQL, Trillian (log server + signer),
and the Arbor service. Arbor will be available on `localhost:50051`.

```sh
# Verify everything is healthy:
docker compose -f etc/docker/docker-compose.examples.yml ps
```

### Run any example

```sh
cargo run --example software-supply-chain
cargo run --example certificate-transparency
```

Each example connects to the Arbor server, appends realistic leaf data,
submits async proof generation jobs, and prints the results.

### Tear down

```sh
docker compose -f etc/docker/docker-compose.examples.yml down -v
```
