//! Property tests: batches compose, and the incremental `Checker` reaches
//! exactly the verdicts and states `check_batch` does.
//!
//! The sequencer admits submissions with `Checker` against a speculative
//! state, and the prover later checks the same leaves with `check_batch`, cut
//! into jobs at arbitrary points. Any difference between the two is a log that
//! admitted an entry it cannot prove, or rejected one it could. So each random
//! leaf sequence is checked:
//!
//! - whole, and split at every point (including inside open manifests);
//! - one leaf at a time with `apply`, where a rejection must leave the state
//!   untouched;
//! - as all-or-nothing submissions with `apply_all`;
//! - and by admission: the leaves `apply` accepted, skipping the rejected ones,
//!   must form a batch `check_batch` accepts, ending in the same state.
//!
//! Sequences mix per-entry signatures, manifests (some tampered, some with a
//! wrong sequence number or count), strict timestamps that sometimes repeat
//! or leave the window, and ledger transactions that sometimes do not balance
//! or overdraw, so every rule both accepts and rejects.

use arbor_core::{commit_entry, CommittedEntry};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    build_manifest, check_batch, Checker, EntryBuilder, LedgerRule, ManifestRule, Policy,
    Rejection, SignerKey, SignerRule, State, TimeRule, Violation, Window,
};
use ed25519_dalek::{Signer, SigningKey};

/// Every leaf is opened with the same nonce.
const NONCE: [u8; 32] = [5; 32];

fn opened(entry: &[u8]) -> CommittedEntry {
    CommittedEntry {
        nonce: NONCE,
        entry: entry.to_vec(),
    }
}

fn committed(leaves: &[Vec<u8>]) -> Vec<CommittedEntry> {
    leaves.iter().map(|e| opened(e)).collect()
}

const TAG_POSTINGS: u16 = 2;
const ISSUER: u64 = 0;
const SEQUENCES: u64 = 256;
const LEAVES: usize = 20;
const WINDOW: Window = Window {
    not_before: 1,
    not_after: 400,
};

/// xorshift64*: deterministic, so a failure reproduces from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    /// True with probability 1/n.
    fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
}

struct World {
    keys: [SigningKey; 2],
    policy: Policy,
    bytes: Vec<u8>,
}

fn id(key: &SigningKey) -> [u8; 32] {
    key.verifying_key().to_bytes()
}

fn world() -> World {
    let keys = [
        SigningKey::from_bytes(&[1; 32]),
        SigningKey::from_bytes(&[2; 32]),
    ];
    let policy = Policy {
        signer: Some(SignerRule::new(
            keys.iter().map(|k| SignerKey::Ed25519(id(k))).collect(),
        )),
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![ISSUER],
        }),
        manifest: Some(ManifestRule { entries_max: 4 }),
        ..Policy::default()
    };
    let bytes = policy.encode();
    World {
        keys,
        policy,
        bytes,
    }
}

fn transaction(rng: &mut Rng, timestamp: u64) -> EntryBuilder {
    // Mostly issuance; sometimes a transfer, which may overdraw.
    let (from, amount) = if rng.one_in(8) {
        (1 + rng.below(4), 1 + rng.below(40))
    } else {
        (ISSUER, 1 + rng.below(30))
    };
    let to = 1 + rng.below(4);
    let credited = if rng.one_in(150) { amount + 1 } else { amount };
    let postings = [
        Posting {
            account: from,
            side: Side::Debit,
            amount,
        },
        Posting {
            account: to,
            side: Side::Credit,
            amount: credited,
        },
    ];
    EntryBuilder::new(timestamp).field(TAG_POSTINGS, encode_postings(&postings))
}

/// A random leaf sequence. Timestamps mostly increase; manifests use each
/// signer's next sequence number unless the generator chooses to break it.
fn sequence(world: &World, rng: &mut Rng) -> Vec<Vec<u8>> {
    let mut leaves = Vec::new();
    let mut time = 1u64;
    let mut seqs = [0u64; 2];
    while leaves.len() < LEAVES {
        // Repeating a timestamp breaks strict time.
        time += if rng.one_in(120) { 0 } else { 1 + rng.below(2) };
        if rng.one_in(250) {
            time = WINDOW.not_after + 1;
        }
        let signer = rng.below(2) as usize;
        let key = &world.keys[signer];
        if rng.one_in(4) {
            // 5 exceeds entries_max.
            let count = if rng.one_in(40) {
                5
            } else {
                1 + rng.below(4) as usize
            };
            let mut body: Vec<Vec<u8>> = (0..count)
                .map(|i| transaction(rng, time + i as u64 * 2).build(&id(key), |_| [0; 64]))
                .collect();
            let manifest_time = time + count as u64 * 2;
            seqs[signer] += 1;
            let seq = if rng.one_in(40) {
                seqs[signer] + 1
            } else {
                seqs[signer]
            };
            let manifest = build_manifest(
                &world.policy.id(),
                &id(key),
                seq,
                manifest_time,
                &body
                    .iter()
                    .map(|e| commit_entry(&NONCE, e))
                    .collect::<Vec<_>>(),
                |m| key.sign(m).to_bytes(),
            );
            if rng.one_in(40) {
                let victim = rng.below(count as u64) as usize;
                body[victim] = transaction(rng, time).build(&id(key), |_| [0; 64]);
            }
            leaves.push(manifest);
            leaves.extend(body);
            time = manifest_time;
        } else {
            let builder = transaction(rng, time);
            let bad_signature = rng.one_in(150);
            leaves.push(builder.build(&id(key), |m| {
                let mut signature = key.sign(m).to_bytes();
                signature[0] ^= u8::from(bad_signature);
                signature
            }));
        }
    }
    leaves
}

type Verdict = Result<State, (usize, Violation)>;

fn batch(world: &World, state: State, leaves: &[Vec<u8>]) -> Verdict {
    match check_batch(
        &world.bytes,
        state,
        &[3; 32],
        &[4; 32],
        WINDOW,
        &committed(leaves),
    ) {
        Ok((statement, state)) => {
            assert_eq!(statement.entries_pending, state.entries_pending());
            Ok(state)
        }
        Err(Rejection::Entry { index, violation }) => Err((index as usize, violation)),
        Err(other) => panic!("unexpected rejection {other:?}"),
    }
}

/// Checks `leaves` as consecutive batches cut at `cuts` (increasing), carrying
/// the state between them, and reports the first error at its global index.
fn chained(world: &World, leaves: &[Vec<u8>], cuts: &[usize], open: &mut usize) -> Verdict {
    let mut state = State::default();
    let mut start = 0;
    for &end in cuts.iter().chain([leaves.len()].iter()) {
        state = batch(world, state, &leaves[start..end])
            .map_err(|(index, violation)| (index + start, violation))?;
        *open += usize::from(state.open.is_some() && end < leaves.len());
        start = end;
    }
    Ok(state)
}

#[test]
fn batches_compose_at_every_split_point() {
    // Cutting into one-leaf batches puts a boundary at every split point at
    // once, including inside every manifest; other cuts vary batch sizes.
    let world = world();
    let (mut accepted, mut rejected, mut open_splits) = (0, 0, 0);
    for seed in 1..=SEQUENCES {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let leaves = sequence(&world, &mut rng);
        let whole = batch(&world, State::default(), &leaves);
        if whole.is_ok() {
            accepted += 1;
        } else {
            rejected += 1;
        }
        for size in [1, 2, 3, 5] {
            let cuts: Vec<usize> = (size..leaves.len()).step_by(size).collect();
            let composed = chained(&world, &leaves, &cuts, &mut open_splits);
            assert_eq!(composed, whole, "seed {seed} batch size {size}");
        }
        for _ in 0..3 {
            let mut cuts: Vec<usize> = (0..3)
                .map(|_| rng.below(leaves.len() as u64 + 1) as usize)
                .collect();
            cuts.sort_unstable();
            let composed = chained(&world, &leaves, &cuts, &mut open_splits);
            assert_eq!(composed, whole, "seed {seed} cuts {cuts:?}");
        }
    }
    // The generator must exercise both outcomes and splits inside manifests.
    assert!(
        accepted >= 8 && rejected >= 8,
        "{accepted} accepted, {rejected} rejected"
    );
    assert!(
        open_splits >= 30,
        "{open_splits} splits inside an open manifest"
    );
}

#[test]
fn incremental_apply_matches_check_batch_and_rolls_back() {
    let world = world();
    for seed in 1..=SEQUENCES {
        let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
        let leaves = sequence(&world, &mut rng);
        let whole = batch(&world, State::default(), &leaves);

        let mut checker = Checker::new(&world.bytes, WINDOW).unwrap();
        let mut state = State::default();
        let mut incremental: Verdict = Ok(State::default());
        for (index, leaf) in leaves.iter().enumerate() {
            let before = state.clone();
            if let Err(violation) = checker.apply(&mut state, &opened(leaf)) {
                assert_eq!(state, before, "seed {seed}: rejected leaf changed state");
                incremental = Err((index, violation));
                break;
            }
            incremental = Ok(state.clone());
        }
        assert_eq!(incremental, whole, "seed {seed}");

        let mut all = State::default();
        match checker.apply_all(&mut all, &committed(&leaves)) {
            Ok(()) => assert_eq!(Ok(all), whole, "seed {seed}"),
            Err(error) => {
                assert_eq!(whole.as_ref().err(), Some(&error), "seed {seed}");
                assert_eq!(all, State::default(), "seed {seed}: apply_all leaked");
            }
        }
    }
}

#[test]
fn admitted_leaves_always_prove() {
    // The sequencer skips rejected leaves (or whole submissions) and keeps
    // going. Whatever it admitted must be a batch the prover accepts, cut
    // anywhere, ending in the sequencer's speculative state.
    let world = world();
    for seed in 1..=SEQUENCES {
        let mut rng = Rng(seed.wrapping_mul(0xA076_1D64_78BD_642F));
        let leaves = sequence(&world, &mut rng);
        let mut checker = Checker::new(&world.bytes, WINDOW).unwrap();

        // One leaf at a time.
        let mut state = State::default();
        let admitted: Vec<Vec<u8>> = leaves
            .iter()
            .filter(|leaf| checker.apply(&mut state, &opened(leaf)).is_ok())
            .cloned()
            .collect();
        assert_eq!(
            batch(&world, State::default(), &admitted),
            Ok(state.clone())
        );
        let split = rng.below(admitted.len() as u64 + 1) as usize;
        let middle = batch(&world, State::default(), &admitted[..split]).unwrap();
        assert_eq!(batch(&world, middle, &admitted[split..]), Ok(state));

        // Whole submissions of 1 to 6 leaves, each all or nothing.
        let mut state = State::default();
        let mut admitted = Vec::new();
        let mut rest = &leaves[..];
        while !rest.is_empty() {
            let size = (1 + rng.below(6) as usize).min(rest.len());
            let (submission, tail) = rest.split_at(size);
            if checker
                .apply_all(&mut state, &committed(submission))
                .is_ok()
            {
                admitted.extend_from_slice(submission);
            }
            rest = tail;
        }
        assert_eq!(
            batch(&world, State::default(), &admitted),
            Ok(state),
            "seed {seed}"
        );
    }
}
