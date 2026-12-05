# Append proof benchmarks (zero knowledge)

Real Jolt proofs with BlindFold (`jolt-sdk` feature `zk`), Jolt rev `00df7b6`,
measured on an 8-vCPU, 16 GB x86-64 Amp orb. Each row is a separate process
(`scripts/bench-prove.sh`), so peak RSS belongs to that batch alone. Entries
are 128 bytes, appended onto a log of 1,000,003 leaves (9 frontier subtrees).
No policy.

## Committed leaves (default)

The log stores the leaf v2 commitment
`BLAKE3-keyed_hash(BLAKE3("arbor/leaf/v2"), nonce || entry)`; the guest
recomputes each commitment from the private `(nonce, entry)`.

| Entries | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 90,408 | 5.3 s | 0.32 s | 82.4 KB | 290 MiB |
| 16 | 259,649 | 8.9 s | 0.32 s | 82.8 KB | 366 MiB |
| 256 | 2,935,965 | 34.7 s | 0.36 s | 89.7 KB | 925 MiB |
| 1,496 (largest that fits) | 16,772,591 | 121.5 s | 0.36 s | 93.1 KB | 4,546 MiB |

Measured with leaf v2 (statement v7, below). The largest batch was 950
entries at 71af93e, 1,123 after the append-path profile (5f3b650), and
1,496 with leaf v2.

## Append guest profile (statement v6)

Cycle markers (`jolt::start_cycle_tracking`) around each phase of
`append_checked`, 950 committed 128-byte entries, no policy. One SHA-256
compression through Jolt's inline costs 2,105 cycles; a committed entry
needs six (three for the commitment, one for its RFC 6962 leaf hash, and on
average two for one internal node), a floor of 12,630 cycles.

| Phase, cycles per entry | 71af93e | Now |
| --- | ---: | ---: |
| `commit_entry` (3 compressions) | 7,489 | 7,108 |
| RFC 6962 appends and both roots (about 3 compressions) | 8,167 | 6,961 |
| Witness decoding and the rest | 1,990 | about 900 |
| Whole trace at 950 entries | 16,804,678 | 14,200,405 |

This section was measured with leaf v1 (statement v6, 5f3b650); leaf v2
below replaced the commitment row.

Three changes, each checked against the `sha2` crate natively (every
length to 199 bytes, every source alignment, every block offset):

- **Word-wise SHA-256 buffer** (`crates/core/src/hash.rs`). The SDK hasher
  copies input into its block one byte at a time, and each byte load or
  store is several Jolt instructions. Arbor's hasher keeps the block as
  eight little-endian `u64` words, reads the aligned middle of each input
  as words, shifts them to the block's byte offset, and calls the
  compression inline directly.
- **Fixed-shape tree hashes.** An internal node (`0x01 || left || right`,
  65 bytes) and a committed leaf (`0x00 || commitment`, 33 bytes) are
  built word by word with their padding: a node hash went from 5,103 to
  4,456 cycles (floor 4,210), a 32-byte leaf hash from 2,522 to 2,358
  (floor 2,105). The commitment's 13-byte domain is two constant words.
- **Packed entries.** postcard plus serde cost about 1,400 cycles per
  element of the entry sequence, before copying any bytes. `EntriesNew`
  now encodes as one byte string (a `u32` count, then per entry the nonce,
  a `u32` length, and the bytes), which the guest copies once and splits by
  hand. The witness grows by about 3 bytes per entry.

What remained was the six compressions. The log tree must stay SHA-256
(RFC 6962); the commitment is Arbor's own format.

## Leaf v2: BLAKE3 keyed commitments (statement v7)

The commitment moved from `SHA-256("arbor/leaf/v1" || nonce || entry)` to
BLAKE3 `keyed_hash` of `nonce || entry` under the public key
BLAKE3("arbor/leaf/v2") (security argument in docs/privacy.md). Each
64-byte block is one Jolt `BLAKE3_INLINE` instruction, about 850 cycles
against 2,105 for a SHA-256 compression; the same word-wise block buffer
feeds both. Measured with cycle markers in the guest:

| `commit_entry` | Leaf v1 (SHA-256) | Leaf v2 (BLAKE3) |
| --- | ---: | ---: |
| 0-byte entry (1 block) | 2,358 | 1,381 |
| 128-byte entry (3 blocks) | 7,108 | 3,110 |

The first leaf v2 version kept BLAKE3's chaining-value stack (for entries
over one 1,024-byte chunk) as an inline array; initializing and moving it
cost about 570 cycles per commitment, so it is a `Vec` that allocates only
for multi-chunk entries.

| Batch limit (2^24 trace cap) | 71af93e | 5f3b650 (profile) | Leaf v2 |
| --- | ---: | ---: | ---: |
| Committed 128-byte entries, no policy | 950 | 1,123 | 1,496 |
| Plain 128-byte leaves, no policy | 1,293 | 1,437 | 1,438 |
| Range disclosure (152-byte ledger entries) | 750 | 846 | 1,177 |
| Ledger rule, 1,024 accounts | 380 | 409 | 504 |
| Ledger rule, 65,536 accounts | 195 | 200 | 217 |
| Full signed-manifest policy, 1,024 accounts | 295 | 312 | 369 |
| Full signed-manifest policy, 65,536 accounts | 175 | 180 | 193 |

Plain leaves do not use the commitment; their row checks that sharing the
block buffer with BLAKE3 left SHA-256 unchanged. Policed batches gain less
because the policy's account-tree walks (BLAKE3, about 28,000 cycles per
transfer at 1,024 accounts) dominate. `prove_append` in trace-only mode
also decodes the guest's statement and asserts it equals the native one,
which cross-checks the guest's inlines against the native code (run at
entry sizes of 9 to 3,000 bytes, up to three BLAKE3 chunks).

### Cost of commitments

Trace length, same inputs, plain against committed (`ARBOR_BENCH_TRACE_ONLY=1`,
fourth argument `plain` or `committed`):

| Entries | Plain | Committed | Extra per entry |
| ---: | ---: | ---: | ---: |
| 1 | 101,617 | 105,653 | 4,036 |
| 16 | 291,540 | 356,146 | 4,038 |
| 256 | 3,342,079 | 4,375,805 | 4,038 |
| 1024 | 13,100,287 | 17,235,197 (over the 2^24 cap) | 4,038 |

Measured at statement v3, before the append-path profile below.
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

`max_trace_length` is 2^24 cycles, so one proof covers about 1,490 committed
entries of 128 bytes, or about 1,430 plain leaves (fewer for larger entries; for plain leaves the bound is roughly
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
scripts/bench-prove.sh 128 1 16 256 1496        # prove + verify, one JSON line per batch
./target/release/prove_append 256 128 1000003 plain   # one batch, plain leaves
ARBOR_BENCH_TRACE_ONLY=1 ./target/release/prove_append 256 128   # trace length and instruction mix
```

# Disclosure proof benchmarks (zero knowledge)

The `arbor-disclosure` guest (`prove_disclosure`), with the same machine, Jolt
rev, and BlindFold as above, one process per row
(`./target/release/prove_disclosure <balance|range> <size>`). Setup (compile
plus preprocessing) is 9 to 12 s per process and not included in Prove.

## Balance: open a policy state, prove one account's balance is at least B

### State v3, one account opened (BLAKE3 tree, current)

The witness opens one account of a state of `<size>` accounts with a
multiproof against the sparse Merkle account tree
(`PartialState::open(&state, &[account])`); the guest walks the account's
path once and needs nothing else.

| Accounts in state | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 28,019 | 3.6 s | 0.29 s | 78.9 KB | 270 MiB |
| 1,024 | 48,797 | 4.5 s | 0.29 s | 79.3 KB | 287 MiB |
| 65,536 (`STATE_ACCOUNTS_MAX`) | 56,008 | 4.7 s | 0.29 s | 79.3 KB | 278 MiB |

### State v2, one account opened (SHA-256 tree, replaced)

| Accounts in state | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 32,191 | 3.7 s | 0.28 s | 78.9 KB | 280 MiB |
| 1,024 | 126,091 | 5.9 s | 0.30 s | 82.4 KB | 302 MiB |
| 65,536 (`STATE_ACCOUNTS_MAX`) | 131,988 | 6.8 s | 0.30 s | 82.8 KB | 307 MiB |

About 6,000 cycles a tree level: one SHA-256 compression plus walk
bookkeeping. State v3 cut it to about 1,300; see "State v3: the account
tree's hash" below.

### State v2, whole state (before `PartialState`, trace only)

A full-state witness still verifies, but the guest then rebuilds the whole
account tree: a key hash, a leaf hash, and a node per account, about 11,300
cycles per account.

| Accounts in state | Trace (cycles) |
| ---: | ---: |
| 1 | 29,797 |
| 1,024 | 11,593,974 |
| 4,096 | 47,442,748 (over the 2^24 cap) |
| 16,384 | 193,453,126 (over the 2^24 cap) |

About 1,400 accounts was the largest state that fit.

### State v1 (hash of the whole encoding, replaced)

The state had `<size>` non-zero balances (16 bytes each in the encoding).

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

v1 hashed the encoding linearly, so it was cheap per account but capped
the state at 26,000 accounts for a disclosure, and policed appends paid that
hash twice per batch (about 13,000 accounts at most).

## Range: open every entry between two checkpoints and total one account's flows

Committed two-posting ledger transfers (152-byte signed envelopes), appended
onto a log of 1,000,003 leaves. The filter selects one account's postings.

| Entries in range | Trace (cycles) | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 117,358 | 6.3 s | 0.40 s | 82.0 KB | 287 MiB |
| 16 | 449,300 | 10.5 s | 0.34 s | 85.4 KB | 367 MiB |
| 256 | 5,740,687 | 51.8 s | 0.33 s | 92.2 KB | 1,572 MiB |
| 750 (largest that fits) | 16,634,236 | 119.2 s | 0.35 s | 92.6 KB | 4,400 MiB |

About 22,100 cycles per entry at the time (about 19,800 after the
append-path profile and about 14,250 with leaf v2, which raised the
largest range to 846 and then 1,177 entries). The leaf work is the same as a committed
append: the commitment over `domain || nonce || entry` is 4 compressions for
a 152-byte entry, and the RFC 6962 leaf hash is 1. Parsing the envelope and
postings and applying the filter adds about 3,000 cycles. Larger windows split
into ranges of at most 1,177 entries, proved independently (in parallel if
there is memory) and summed with `RangeClaim::concat`.

```sh
cargo build --release -p arbor-bench --bin prove_disclosure
./target/release/prove_disclosure balance 16384
./target/release/prove_disclosure range 256
ARBOR_BENCH_TRACE_ONLY=1 ./target/release/prove_disclosure range 1177   # trace length only
```

# Policed append benchmarks (state v3)

State v4 moved signer records (sequence numbers and spend) from the meta
into the same tree as the accounts. The ledger-only rows below have no
signer and are unchanged; a signed batch now opens one tree path per
signer it touches instead of hashing every signer's record into both
commitments. At 1,024 signers that is 93k cycles above one signer, down
from 10.56M in state v3, and 180k at the 65,535 limit (`crates/policy/README.md`, "Signer records").

`prove_ledger <entries> <accounts> [partial|full] [manifest]`: committed
two-posting transfers between pseudo-random distinct accounts (the worst
case for sharing tree paths), over a state of `<accounts>` funded accounts,
appended onto a log of 1,000,003 leaves. Without `manifest` the policy is
the ledger rule alone. With `manifest` it is the full signed-manifest
policy: an Ed25519 signer allowlist, strictly increasing timestamps, signed
manifests covering up to 256 entries each (one manifest leaf ahead of its
entries), and the ledger rule. Same machine, Jolt rev, and BlindFold as
above; one process per row; setup (9 to 13 s) not included in Prove.

The prover runs the policy natively, records every account a rule reads or
writes (balances and onboarding flags), and hands the guest only those,
opened with one multiproof (`guest::open_policy_state`). The guest commits
to the state before the batch from the opening, applies the batch, and
rebuilds the root from the same proof with the new values: accounts that
appear or vanish split or collapse their subtree exactly as the full tree
does (property-tested against it in `crates/policy`).

## Batch limits (largest batch under the 2^24 trace cap)

| Policy | Accounts in state | State v2 (SHA-256) | State v3 (BLAKE3) |
| --- | ---: | ---: | ---: |
| Ledger rule | 1,024 | 112 | 380 (504 with leaf v2) |
| Ledger rule | 65,536 | 52 | 195 (217) |
| Full signed-manifest policy | 1,024 | 105 entries + 1 manifest | 295 entries + 2 manifests (369) |
| Full signed-manifest policy | 65,536 | 51 entries + 1 manifest | 175 entries + 1 manifest (193) |

Both columns were measured with the same benchmark (`prove_ledger`, trace
only, binary search on the entry count); v2 is commit 6deb127.

## State v3 (current)

| Entries | Policy | Accounts | Trace (cycles) | Per entry | Prove | Verify | Proof size | Peak RSS |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | ledger | 1,024 | 223,600 | 223,600 | 8.2 s | 0.33 s | 82.8 KB | 326 MiB |
| 16 | ledger | 1,024 | 1,247,349 | 77,959 | 18.0 s | 0.34 s | 89.2 KB | 555 MiB |
| 128 | ledger | 1,024 | 7,119,391 | 55,620 | 56.0 s | 0.37 s | 92.7 KB | 1,986 MiB |
| 16 | ledger | 65,536 | 1,760,943 | 110,059 | 21.5 s | 0.35 s | 89.2 KB | 684 MiB |
| 256 + 1 manifest | signed manifests | 1,024 | 14,487,170 | 56,590 | 105.1 s | 0.36 s | 93.1 KB | 4,005 MiB |
| 160 + 1 manifest | signed manifests | 65,536 | 15,571,939 | 97,325 | 108.4 s | 0.36 s | 93.1 KB | 4,291 MiB |

One manifest's Ed25519 check costs about 0.9M cycles once per batch; per
entry the signed-manifest policy costs little more than the ledger rule
alone, so the account tree dominates.

## State v2 (SHA-256 tree, replaced)

| Entries | Accounts in state | Trace (cycles) | Per entry | Prove | Verify | Proof size | Peak RSS |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 1,024 | 392,014 | 392,014 | 9.7 s | 0.34 s | 85.8 KB | 375 MiB |
| 16 | 1,024 | 3,270,580 | 204,411 | 36.1 s | 0.35 s | 89.7 KB | 1,031 MiB |
| 1 | 65,536 | 510,887 | 510,887 | 11.0 s | 0.37 s | 85.8 KB | 403 MiB |
| 16 | 65,536 | 5,591,045 | 349,440 | 47.9 s | 0.36 s | 92.7 KB | 1,591 MiB |
| 40 | 65,536 | 12,625,566 | 315,639 | 94.1 s | 0.36 s | 93.1 KB | 3,510 MiB |

## State v3: the account tree's hash

Every tree hash in state v2 already cost one SHA-256 compression: nodes
were the raw compression from a domain IV, and keys and leaves fit one
padded block. So the choice was between primitives, measured inside the
guest at the pinned Jolt rev (1,000 calls each, baseline subtracted):

| Primitive (one 64-byte block) | Cycles per call |
| --- | ---: |
| SHA-256 compression (`SHA256_INLINE`, v2 nodes) | 2,105 |
| SHA-256 of 8 or 32 bytes (v2 keys and leaves) | 2,400 to 2,550 |
| BLAKE3 `keyed_hash` of 64 bytes (`BLAKE3_KEYED64`) | 675 |
| Keccak-f[1600] absorb and permute | 3,058 |

State v3 hashes account keys, leaves, and nodes with BLAKE3 `keyed_hash`,
one call each, under three public keys (the BLAKE3 hashes of
"arbor/state-key/v3", "arbor/state-leaf/v3", "arbor/state-node/v3"). The
security argument is in `crates/policy/src/accounts_tree.rs`; known-answer
tests check the keys and roots against an independent Python model, and
the native `blake3` crate against Jolt's inline on random inputs.

The hash alone cut 30 to 35%. Profiling the walk with Jolt cycle markers
then showed that bookkeeping, not hashing, was most of the rest: 32-byte
digests have alignment 1, so every move compiled to byte loads and stores,
and each is several Jolt instructions. Three changes fixed that:

| Change | One opening, 65,536 accounts (walk only) | 16 transfers, 65,536 accounts |
| --- | ---: | ---: |
| v3 BLAKE3 tree | 44,712 | 3,050,848 |
| 8-byte-aligned digests in the walk (`Digest`) | 23,251 | 2,142,816 |
| Aligned hashes in the multiproof and neighbor cache | 20,718 | 1,958,142 |
| Policy witness bytes decoded with one copy (`serde_bytes`) | | 1,747,371 |

A terminal holding at most one account also skips the general subtree
builder. Hashing is now a little over half the walk.

## Whole state (before `PartialState`, trace only)

| Entries | Accounts in state | Trace (cycles) |
| ---: | ---: | ---: |
| 1 | 1,024 | 25,270,923 (over the 2^24 cap) |
| 16 | 1,024 | 25,674,716 (over the 2^24 cap) |
| 16 | 64 | 2,040,159 |

The guest rebuilt the whole tree twice per batch (before and after), so a
policed append over 1,024 accounts no longer fit at any batch size.

## Reproduce

```sh
cargo build --release -p arbor-bench --bin prove_ledger --bin prove_disclosure
./target/release/prove_ledger 16 65536 partial
./target/release/prove_ledger 256 1024 partial manifest   # full signed-manifest policy
ARBOR_BENCH_TRACE_ONLY=1 ./target/release/prove_ledger 16 1024 full
./target/release/prove_disclosure balance 65536        # one account opened
ARBOR_BENCH_TRACE_ONLY=1 ./target/release/prove_disclosure balance-full 1024
```

# Prover fleet throughput

A policed workload (Ed25519 signer allowlist, strict time, one bounded text field) submitted
to `arbor-service-bin`, which proves on N `arbor-prover` workers over mTLS (one prove loop per
worker, every proof checked against the pinned verifier key). Each worker is pinned to 2
cores (`taskset`), so adding a worker adds a fixed CPU share. Timed from `arbor submit` to the
last proof, on one 8-core orb with Trillian (MySQL, log server, signer) on the same machine,
statement v7 (`d2c3eb3`).

| Workers (2 cores each) | Entries | Proof jobs (4 entries) | Seconds | Entries/s | Speedup |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 12 | 3 | 386.3 | 0.031 | 1.00x |
| 2 | 24 | 6 | 385.5 | 0.062 | 2.00x |
| 4 | 48 | 12 | 402.9 | 0.119 | 3.84x |

One 4-entry proof takes 127 s on its worker alone and 132 to 134 s with all four running:
at 4 workers the pinned cores cover the whole machine and share it with the service, MySQL,
and Trillian, which costs the last 4%. Nothing in Arbor stopped scaling here: the proof jobs
of one submission proved in parallel (all four workers were busy at once), and the service's
CPU time rose only from 28 s to 32 s between 3 and 12 proofs (most of it is startup), about
0.5 s per proof for building witnesses and verifying returned proofs, so one service core
keeps up with a couple of hundred workers at this job size. The limits before that are the
hardware (2 or more cores per worker; a full 2^24 job needs about 4.5 GB) and
`WORKERS_MAX` = 256.

**Unmeasured: scaling across machines.** Every number here is from workers sharing one
machine. Workers on separate machines (the Kubernetes kit in `etc/deploy`) add network
transfer of each witness (up to 1 MiB) and proof (about 90 KiB) over mTLS and remove the
contention for shared cores, but no multi-machine fleet has been run, so treat the
"couple of hundred workers" figure above as an estimate from service CPU alone.

Bigger jobs prove faster per entry: one 16-entry job (a 2^24 trace) took 344 s on one
2-core worker, 0.046 entries/s against 0.031 for 4-entry jobs. Use the largest
`--proof-job-leaves-max` the policy allows when the queue is deep.

**Killing a worker mid-proof.** Two workers, 16 entries in four 4-entry jobs; worker 1 is
killed (SIGKILL) 25 s after submit and restarted 5 s later (it listens again 21 s after the
kill). Before `RemoteProver` paused between failed leases, the refused connections used up
all 6 leases in about 1 ms, the loop failed its job and the next two it leased, and the
client job settled failed (1 proof completed, 3 failed). With a 10 s pause between leases,
the killed job was re-leased on attempts 1 to 3 (refused), proven on attempt 4 by the
restarted worker, and every job completed exactly once: 4 proofs proven, 4 completed, none
superseded or duplicated, and the client job settled completed (311.5 s, 0.051 entries/s).

```sh
docker compose -f etc/docker/docker-compose.examples.yml up -d --wait \
  mysql trillian-server trillian-signer
cargo build --release -p arbor-service -p arbor-prover-worker -p arbor-cli --bins
for n in 1 2 4; do scripts/bench-fleet.sh $n $((12 * n)) 4; done
scripts/bench-fleet.sh 2 16 4 kill
```
