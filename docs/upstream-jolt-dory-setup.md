# Draft upstream issue for a16z/jolt (not filed)

Status: draft for the owner to decide on. Do not post without approval.

---

**Title:** Dory setup is sampled from OsRng per machine; verifier keys are not reproducible and the setup is not checkably transparent

**Summary.** At rev `00df7b6`, `jolt-dory`'s `DoryScheme::setup_prover`
calls `ArkworksProverSetup::new_from_urs`, which loads
`~/.cache/dory/dory_N.urs` or, if absent, runs `dory_pcs::ProverSetup::new`:

```rust
let g1_vec: Vec<E::G1> = (0..n).map(|_| E::G1::random()).collect();
let g2_vec: Vec<E::G2> = (0..n).map(|_| E::G2::random()).collect();
let h1 = E::G1::random();
let h2 = E::G2::random();
```

with `random()` = `G1Projective::rand(&mut rand_core::OsRng)` (dory-pcs
0.5.0, `backends/arkworks/ark_group.rs`). The BlindFold Pedersen generators
are derived from the same setup (`PedersenSetup::derive`).

**Consequences.**

1. Two machines preprocessing the same guest ELF get different verifier
   keys, so a verifier cannot regenerate the key and must obtain it (or the
   `.urs` file) from someone.
2. Dory is called a transparent setup, but nothing lets a verifier check
   that a given `.urs` file or verifier key came from honest sampling. A
   prover who supplies the setup can choose generators with known discrete
   logs (e.g. `g_i = a_i·G`), which breaks the binding of Dory and BlindFold
   commitments and so Jolt's soundness. In deployments where the prover
   distributes the verifier key, the system has a trusted setup in practice.

**Request.** Derive the setup deterministically from a public seed, e.g.
RFC 9380 hash-to-curve (or try-and-increment over a fixed hash) with a
versioned domain such as `jolt/dory/v1 || max_log_n || label || index`,
and make that the default. Optionally expose
`ProverSetup::from_seed(max_log_n, seed)` and refuse to load a cached file
whose hash does not match the seeded derivation. Known-answer tests would
catch dependency drift.

**Our workaround** (Arbor, `crates/verify/src/dory_setup.rs`): derive the
generators by try-and-increment over SHA-256 with domain `arbor/dory/v1`,
write `dory_N.urs` with `dory::setup::save_setup` before preprocessing, pin
the file hashes and verifier key IDs, and check reproduction in CI. Happy to
upstream it.
