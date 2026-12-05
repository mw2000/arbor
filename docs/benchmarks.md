# Append proof benchmarks (zero knowledge)

Real Jolt proofs with BlindFold (`jolt-sdk` feature `zk`), Jolt rev `00df7b6`,
measured on an 8-vCPU, 16 GB x86-64 Amp orb. Each row is a separate process
(`scripts/bench-prove.sh`), so peak RSS belongs to that batch alone. Entries
are 128 bytes, appended onto a log of 1,000,003 leaves (9 frontier subtrees).
No policy.

## Committed leaves (default, statement v3)

The log stores `SHA-256("arbor/leaf/v1" || nonce || entry)`; the guest
recomputes each commitment from the private `(nonce, entry)`.

| Entries | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 105,653 | 5.4 s | 0.30 s | 82.3 KB | 205 MiB |
| 16 | 356,146 | 9.3 s | 0.32 s | 85.7 KB | 274 MiB |
| 256 | 4,375,805 | 42.7 s | 0.34 s | 92.6 KB | 1,286 MiB |
| 992 (largest that fits) | 16,699,389 | 120.4 s | 0.35 s | 93.0 KB | 4,488 MiB |

### Cost of commitments

Trace length, same inputs, plain against committed (`ARBOR_BENCH_TRACE_ONLY=1`,
fourth argument `plain` or `committed`):

| Entries | Plain | Committed | Extra per entry |
| ---: | ---: | ---: | ---: |
| 1 | 101,617 | 105,653 | 4,036 |
| 16 | 291,540 | 356,146 | 4,038 |
| 256 | 3,342,079 | 4,375,805 | 4,038 |
| 1024 | 13,100,287 | 17,235,197 (over the 2^24 cap) | 4,038 |

Committed mode adds 4,038 cycles per entry (+31% for 128-byte entries), so
one proof covers about 990 entries instead of about 1,280. Cycle markers in
the guest split it: the commitment hash over `domain || nonce || entry` costs
7,204 cycles (3 SHA-256 compressions) where plain mode hashed the 128-byte
entry in 6,771 (also 3), and the tree then hashes the 32-byte commitment as an
RFC 6962 leaf, 2,678 cycles (1 compression). That is the expected one extra
compression per entry plus about 430 cycles of longer preimage; the remaining
~930 cycles go to decoding the 32-byte nonce. Two alternatives were measured
and made it slightly worse: decoding the nonce as a byte string
(+57 cycles/entry) and hashing `domain || nonce` as one stack prefix
(+35 cycles/entry).

The extra compression is inherent: the tree must hash what the log stores
(RFC 6962), and the commitment must be computed in the guest to bind the
policed entry to the leaf. The commitment preimage is 44 bytes longer than a
plain leaf preimage (`13 + 32 + len` against `1 + len`); for 128-byte entries
both fit in 3 blocks, but for lengths where those 44 bytes cross a 64-byte
boundary (11 to 54, 75 to 118, 139 to 182 bytes, and so on every 64) the commitment costs one
more block, two extra compressions in all.

## Plain leaves (opt-in, measured as statement v2)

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

`max_trace_length` is 2^24 cycles, so one proof covers about 990 committed
entries of 128 bytes, or about 1,280 plain leaves (fewer for larger entries; for plain leaves the bound is roughly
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
scripts/bench-prove.sh 128 1 16 256 992         # prove + verify, one JSON line per batch
./target/release/prove_append 256 128 1000003 plain   # one batch, plain leaves
ARBOR_BENCH_TRACE_ONLY=1 ./target/release/prove_append 256 128   # trace length and instruction mix
```

# Disclosure proof benchmarks (zero knowledge)

The `arbor-disclosure` guest (`prove_disclosure`), with the same machine, Jolt
rev, and BlindFold as above, one process per row
(`./target/release/prove_disclosure <balance|range> <size>`). Setup (compile
plus preprocessing) is 9 to 12 s per process and not included in Prove.

## Balance: open a policy state, prove one account's balance is at least B

The state has `<size>` non-zero balances (16 bytes each in the encoding).

| Accounts in state | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 8,996 | 2.9 s | 0.26 s | 75.5 KB | 261 MiB |
| 1,024 | 668,689 | 13.7 s | 0.30 s | 85.8 KB | 400 MiB |
| 16,384 | 10,562,481 | 80.4 s | 0.33 s | 92.6 KB | 2,875 MiB |
| 26,000 (largest that fits) | 16,756,395 | 115.3 s | 0.34 s | 92.6 KB | 4,424 MiB |

About 645 cycles per account. Hashing the 16-byte record (a quarter of a
SHA-256 compression) is most of that; canonical decoding is the rest. The
first version also re-encoded the decoded state to commit to it. Hashing the
private bytes as given cut 16%, from 773 to 645 cycles per account.

These numbers are for state v1, which hashed the whole encoding. State v2
commits to accounts in a sparse Merkle tree; until the balance guest opens
one account with a multiproof (`PartialState`, next), it rebuilds the whole
tree, which costs more per account than v1. The table will be re-measured
when the guest switches to openings, whose cost is logarithmic in the number
of accounts.

## Range: open every entry between two checkpoints and total one account's flows

Committed two-posting ledger transfers (152-byte signed envelopes), appended
onto a log of 1,000,003 leaves. The filter selects one account's postings.

| Entries in range | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 117,358 | 6.3 s | 0.40 s | 82.0 KB | 287 MiB |
| 16 | 449,300 | 10.5 s | 0.34 s | 85.4 KB | 367 MiB |
| 256 | 5,740,687 | 51.8 s | 0.33 s | 92.2 KB | 1,572 MiB |
| 750 (largest that fits) | 16,634,236 | 119.2 s | 0.35 s | 92.6 KB | 4,400 MiB |

About 22,100 cycles per entry. The leaf work is the same as a committed
append: the commitment over `domain || nonce || entry` is 4 compressions for
a 152-byte entry, and the RFC 6962 leaf hash is 1. Parsing the envelope and
postings and applying the filter adds about 3,000 cycles. Larger windows split
into ranges of at most 750 entries, proved independently (in parallel if
there is memory) and summed with `RangeClaim::concat`.

```sh
cargo build --release -p arbor-bench --bin prove_disclosure
./target/release/prove_disclosure balance 16384
./target/release/prove_disclosure range 256
ARBOR_BENCH_TRACE_ONLY=1 ./target/release/prove_disclosure range 750   # trace length only
```
