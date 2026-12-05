# Fuzzing

cargo-fuzz (libFuzzer) targets for every decoder that reads bytes a prover
supplies to a guest or a verifier reads from an untrusted source. What each
target checks, and why, is in [docs/soundness.md](../docs/soundness.md#decoders-under-fuzzing).

| Target | Input |
| --- | --- |
| `append_witness` | The append guest's private input (postcard `AppendWitness`, packed `EntriesNew`), run through the guest's computation natively |
| `policy_state` | State v3 (`State::decode`) and multiproofs (`PartialState::decode`) |
| `policy` | Policy encodings (`Policy::decode`) |
| `leaves` | Entry envelopes, signed manifests, policy transitions |
| `disclosure_input` | The disclosure guest's private input |
| `query_policy` | Query policy encodings |
| `files` | Proof, receipt, and disclosure files (JSON) |

## Run

This crate is its own workspace, outside `cargo test --workspace`. It builds
with the repository's pinned toolchain and `RUSTC_BOOTSTRAP=1` (libFuzzer
needs `-Zsanitizer`; a current nightly breaks one of Jolt's host
dependencies).

```sh
cargo install cargo-fuzz --locked --version 0.13.2
cd fuzz
RUSTC_BOOTSTRAP=1 cargo fuzz run -O policy_state -- -max_total_time=600 -max_len=65536
```

CI runs each target for 60 s over the committed corpus (`fuzz` job). A crash
writes its input to `artifacts/<target>/`; add it to `corpus/<target>/` with
the fix so the corpus replays it from then on.

`corpus/` is minimized (`cargo fuzz cmin`). The seeds it grew from are valid
witnesses, policies, states, leaves, and files written by
`cargo run --example seeds -- corpus`.

## Runs

8-vCPU Amp orb, all seven targets in parallel, Jolt rev `00df7b6`, on
envelope v2 and state v4 (signer records in the state tree):

| Target | Time | Executions | Crashes |
| --- | ---: | ---: | ---: |
| append_witness | 10 min | 2.4 M | 0 |
| policy_state | 10 min | 15.0 M | 0 (1 before the `PartialState::decode` fix, F6 in `docs/soundness.md`) |
| policy | 10 min | 98.8 M | 0 |
| leaves | 10 min | 120.5 M | 0 |
| disclosure_input | 10 min | 20.7 M | 0 |
| query_policy | 10 min | 254.0 M | 0 |
| files | 10 min | 13.1 M | 0 |
