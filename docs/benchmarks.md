# Append proof benchmarks (format v2, zero knowledge)

Real Jolt proofs with BlindFold (`jolt-sdk` feature `zk`), Jolt rev `00df7b6`,
measured on an 8-vCPU, 16 GB x86-64 Amp orb. Each row is a separate process
(`scripts/bench-prove.sh`), so peak RSS belongs to that batch alone. Leaves are
128 bytes, appended onto a log of 1,000,003 leaves (9 frontier subtrees). No
policy.

| Leaves | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 103,233 | 5.3 s | 0.31 s | 82.3 KB | 189 MiB |
| 16 | 293,959 | 8.4 s | 0.31 s | 85.7 KB | 241 MiB |
| 256 | 3,327,226 | 36.6 s | 0.32 s | 89.5 KB | 1,015 MiB |
| 1024 | 13,036,666 | 97.8 s | 0.34 s | 93.0 KB | 3,579 MiB |
| 1280 (largest that fits) | 16,273,140 | 116.7 s | 0.36 s | 93.0 KB | 4,369 MiB |
| 2048 (2^25 cap, not shipped) | 25,982,586 | 210 s | 0.35 s | 93.0 KB | 6,637 MiB |

One-time setup (guest preprocessing, cached guest build): 9.4 s. Verifying
needs only the verifier key; proof size grows with the log of the trace, so it
stays under 100 KB.

## Where the cycles go

Proving time and memory scale with the trace length, and the trace is
dominated by SHA-256. One SHA-256 compression (one 64-byte block) through
Jolt's inline costs about 2,200 cycles. RFC 6962 needs, per 128-byte leaf,
three compressions for the leaf hash (`0x00 || leaf` is 129 bytes) and on
average one internal node hash (`0x01 || left || right` is 65 bytes, two
compressions): five compressions, about 12,600 cycles per leaf. The fixed part
(computing `root_old` and `root_new` from the frontier, decoding the witness,
runtime start) is about 100,000 cycles.

Measured (trace-only, `ARBOR_BENCH_TRACE_ONLY=1`):

| Change | 256 leaves, trace |
| --- | ---: |
| First v2 guest | 3,976,313 |
| Decode leaves as byte strings (`serde_bytes`) instead of one `u8` at a time | 3,327,226 (-16%) |

Before the decoding change, each extra 64 bytes of leaf cost about 3,400
cycles: postcard was decoding leaves one byte per call, about 22 cycles a
byte. After it, an extra block costs about 2,200 cycles, which is the SHA-256
inline itself. The wire format did not change.

## Batch limit

`max_trace_length` is 2^24 cycles, so one proof covers about 1,280 leaves of
128 bytes (fewer for larger leaves; the bound is roughly
`(2^24 - 100,000) / (2,200 x (blocks per leaf + 2))`). The private input is
also capped at 1 MiB.

Raising the cap to 2^25 was measured (last row). It doubles the batch but not
the throughput: proving costs about 0.1 s per leaf from 1,024 leaves up either
way. It also raised one-time setup from 9.4 s to about 70 s and doubled peak
memory. So the cap stays at 2^24, and longer runs of entries are proven as a
chain of proofs, each one's `root_new` the next one's `root_old`. Aggregating a
chain into one proof (Jolt recursion) is future work.

## Reproduce

```sh
scripts/bench-prove.sh 128 1 16 256 1024        # prove + verify, one JSON line per batch
ARBOR_BENCH_TRACE_ONLY=1 ./target/release/prove_append 256 128   # trace length and instruction mix
```
