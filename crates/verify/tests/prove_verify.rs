//! End-to-end append proofs: prove with the real guest, verify from the
//! public statement only.
//!
//! Needs the `jolt` CLI and is slow in debug builds:
//! `cargo test --release -p arbor-verify -- --ignored`.

// Force linker to include jolt-inlines-sha2's inventory registrations.
extern crate jolt_inlines_sha2;

use std::sync::OnceLock;

use arbor_core::{
    apply_append, AppendProof, AppendStatement, AppendWitness, BatchTree, CommittedEntry,
    CompactRange, EntriesNew, EntryReceipt, LeafMode, PolicyStatement, PolicyWitness,
};
use arbor_policy::transition::build_transition;
use arbor_policy::{
    build_manifest, EntryBuilder, GovernanceRule, ManifestRule, Policy, SignerKey, SignerRule,
    State, TimeRule,
};
use arbor_verify::{Verifier, VerifyError};
use ed25519_dalek::Signer as _;
use jolt_sdk::PrivateInput;

const TARGET_DIR: &str = "/tmp/arbor-guest-targets";
const LEAF_BYTES: usize = 48;
const ORIGIN: &str = "example.com/prove-verify";

struct Fixture {
    verifier: Verifier,
    witness: AppendWitness,
    honest: AppendProof,
    /// Proof of a run whose frontier was altered; its statement claims the
    /// forged history.
    forged: AppendProof,
    /// Witness and proof of a batch checked against a time policy.
    policy_witness: AppendWitness,
    policy_proof: AppendProof,
    /// Witness and proof of a batch that revokes a signer at its second leaf.
    transition_witness: AppendWitness,
    transition_proof: AppendProof,
}

/// Leaves with high-entropy bytes, so a substring search for them in the
/// proof cannot match by accident.
fn leaf(index: u64) -> Vec<u8> {
    let mut seed = index.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..LEAF_BYTES)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect()
}

fn witness_with_history(tree_size_old: u64, leaves_new_count: u64) -> AppendWitness {
    let mut compact = CompactRange::new();
    for index in 0..tree_size_old {
        compact.append(&leaf(index));
    }
    AppendWitness {
        frontier_old: compact.frontier().to_vec(),
        tree_size_old,
        entries_new: committed(
            (tree_size_old..tree_size_old + leaves_new_count)
                .map(leaf)
                .collect(),
        ),
        policy: None,
    }
}

/// Each entry gets a distinct high-entropy nonce derived from its bytes, so
/// a leak search for nonces cannot match by accident either.
fn committed(entries: Vec<Vec<u8>>) -> EntriesNew {
    let entries = entries.into_iter().enumerate();
    EntriesNew::Committed(
        entries
            .map(|(i, entry)| {
                let mut nonce = [0u8; 32];
                nonce.copy_from_slice(&leaf(1_000_000 + i as u64)[..32]);
                CommittedEntry { nonce, entry }
            })
            .collect(),
    )
}

/// The private bytes of a committed witness: entries and nonces.
fn opened(witness: &AppendWitness) -> Vec<Vec<u8>> {
    let EntriesNew::Committed(entries) = &witness.entries_new else {
        panic!("committed witness expected")
    };
    let entries_bytes = entries.iter().map(|e| e.entry.clone());
    entries_bytes
        .chain(entries.iter().map(|e| e.nonce.to_vec()))
        .collect()
}

/// Three leaves onto a 2-leaf log, under a strictly increasing time policy
/// with signed manifests: one manifest, then the two entries it covers.
fn witness_with_policy() -> AppendWitness {
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    let signer = key.verifying_key().to_bytes();
    let policy = Policy {
        signer: Some(SignerRule::new(vec![SignerKey::Ed25519(signer)])),
        time: Some(TimeRule { strict: true }),
        manifest: Some(ManifestRule { entries_max: 2 }),
        ..Policy::new(ORIGIN)
    };
    let mut witness = witness_with_history(2, 0);
    let covered = [1_000u64, 1_001]
        .iter()
        .map(|t| EntryBuilder::new(policy.origin_id(), 0, *t).build(&signer, |_| [0; 64]));
    // Placeholder first, so the covered entries get their final nonces.
    let mut leaves = committed(core::iter::once(vec![]).chain(covered).collect());
    let EntriesNew::Committed(entries) = &mut leaves else {
        unreachable!()
    };
    let commitments: Vec<_> = entries[1..].iter().map(CommittedEntry::leaf).collect();
    entries[0].entry = build_manifest(
        &policy.origin_id(),
        &policy.id(),
        &signer,
        1,
        1_005,
        &commitments,
        |m| key.sign(m).to_bytes(),
    );
    // The state goes in as a partial opening, the way provers send it.
    let window = arbor_policy::Window {
        not_before: 1_000,
        not_after: 2_000,
    };
    let state_before =
        guest::open_policy_state(&policy.encode(), &State::default(), window, &leaves).unwrap();
    assert!(state_before.starts_with(&arbor_policy::PARTIAL_MAGIC));
    witness.entries_new = leaves;
    witness.policy = Some(PolicyWitness {
        policy_bytes: policy.encode(),
        state_before,
        salt_before: [0; 32],
        salt_after: [0x5a; 32],
        window_not_before: 1_000,
        window_not_after: 2_000,
    });
    witness
}

fn ed25519_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

/// Entry signers `signers`; governance admins 10 and 11, quorum 2.
fn governed_policy(signers: &[u8]) -> Policy {
    let keys = |seeds: &[u8]| -> Vec<SignerKey> {
        let mut keys: Vec<SignerKey> = seeds
            .iter()
            .map(|&s| SignerKey::Ed25519(ed25519_key(s).verifying_key().to_bytes()))
            .collect();
        keys.sort_by_key(SignerKey::id);
        keys
    };
    Policy {
        signer: Some(SignerRule::new(keys(signers))),
        time: Some(TimeRule { strict: true }),
        governance: Some(GovernanceRule {
            admins: keys(&[10, 11]),
            quorum: 2,
            delay: 3_600,
        }),
        ..Policy::new(ORIGIN)
    }
}

/// Three leaves onto a 2-leaf log: an entry from signer 8, a board-signed
/// transition revoking signer 8 (immediate, since it only restricts), then an
/// entry from signer 7 under the new policy.
fn witness_with_transition() -> (AppendWitness, Policy, Policy) {
    let old = governed_policy(&[7, 8]);
    let new = governed_policy(&[7]);
    // Each signer's first signed message.
    let entry = |seed: u8, time: u64| {
        let key = ed25519_key(seed);
        EntryBuilder::new(old.origin_id(), 1, time)
            .build(&key.verifying_key().to_bytes(), |m| key.sign(m).to_bytes())
    };
    let revoke = build_transition(
        &old.origin_id(),
        1_001,
        &old.id(),
        &new.encode(),
        1_001,
        |m| {
            [10, 11]
                .iter()
                .map(|&s| {
                    let key = ed25519_key(s);
                    (key.verifying_key().to_bytes(), key.sign(m).to_bytes())
                })
                .collect()
        },
    );
    let mut witness = witness_with_history(2, 0);
    let leaves = committed(vec![entry(8, 1_000), revoke, entry(7, 1_002)]);
    let window = arbor_policy::Window {
        not_before: 1_000,
        not_after: 2_000,
    };
    let state_before =
        guest::open_policy_state(&old.encode(), &State::default(), window, &leaves).unwrap();
    witness.entries_new = leaves;
    witness.policy = Some(PolicyWitness {
        policy_bytes: old.encode(),
        state_before,
        salt_before: [0; 32],
        salt_after: [0x3c; 32],
        window_not_before: 1_000,
        window_not_after: 2_000,
    });
    (witness, old, new)
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut program = guest::compile_prove_append(TARGET_DIR);
        arbor_verify::dory_setup::install_pinned().unwrap();
        let shared = guest::preprocess_shared_prove_append(&mut program).unwrap();
        let prover_preprocessing = guest::preprocess_prover_prove_append(shared);
        let verifier = Verifier::from_preprocessing(
            guest::verifier_preprocessing_from_prover_prove_append(&prover_preprocessing),
        );
        let prove = guest::build_prover_prove_append(program, prover_preprocessing);
        let prove_bundle = |witness: &AppendWitness| {
            let (statement, proof, device) = prove(PrivateInput::new(witness.clone()));
            assert!(!device.panic);
            let bytes = jolt_sdk::serialize_verifier_object(&proof).unwrap();
            AppendProof::new(statement, bytes)
        };

        // Five old leaves: frontier of two subtrees (4 + 1).
        let witness = witness_with_history(5, 3);
        let honest = prove_bundle(&witness);
        let mut forged_witness = witness.clone();
        forged_witness.frontier_old[0][7] ^= 0x40;
        let forged = prove_bundle(&forged_witness);
        let policy_witness = witness_with_policy();
        let policy_proof = prove_bundle(&policy_witness);
        let (transition_witness, _, _) = witness_with_transition();
        let transition_proof = prove_bundle(&transition_witness);
        Fixture {
            verifier,
            witness,
            honest,
            forged,
            policy_witness,
            policy_proof,
            transition_witness,
            transition_proof,
        }
    })
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn honest_proof_verifies_from_statement_alone() {
    let fixture = fixture();
    let expected = apply_append(&fixture.witness).unwrap();
    assert_eq!(fixture.honest.statement, expected);
    assert_eq!(fixture.honest.statement.tree_size_old, 5);
    assert_eq!(fixture.honest.statement.tree_size_new, 8);

    // The verifier gets the bundle as JSON, exactly what a server returns.
    let wire = serde_json::to_vec(&fixture.honest).unwrap();
    let received: AppendProof = serde_json::from_slice(&wire).unwrap();
    assert!(fixture.verifier.verify_append(&received).unwrap());
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn proof_bundle_carries_no_leaf_or_frontier_bytes() {
    let fixture = fixture();
    let bundle = &fixture.honest;
    let proof: jolt_sdk::RV64IMACProof =
        jolt_sdk::deserialize_verifier_object(&bundle.proof_bytes).unwrap();
    assert!(proof.claims.is_zk(), "prover must run with BlindFold");

    let secrets = opened(&fixture.witness)
        .into_iter()
        .chain(fixture.witness.frontier_old.iter().map(|h| h.to_vec()));
    for secret in secrets {
        // Any 16-byte window of a secret in the proof would be a leak.
        for window in secret.windows(16) {
            assert!(
                !contains(&bundle.proof_bytes, window),
                "proof leaks witness bytes"
            );
        }
    }

    let wire: serde_json::Value = serde_json::to_value(bundle).unwrap();
    let keys: Vec<&String> = wire.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["proof_bytes", "statement"]);
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn forged_frontier_does_not_verify_against_real_history() {
    let fixture = fixture();
    let real = fixture.honest.statement;
    let forged = &fixture.forged;
    // The forged run is internally consistent: it proves its own history.
    assert!(fixture.verifier.verify_append(forged).unwrap());
    assert_ne!(forged.statement.root_old, real.root_old);

    // Claiming the real old root with the forged run's proof fails, with
    // either new root.
    for root_new in [real.root_new, forged.statement.root_new] {
        let claim = AppendStatement { root_new, ..real };
        let bundle = AppendProof::new(claim, forged.proof_bytes.clone());
        assert!(!fixture.verifier.verify_append(&bundle).unwrap());
    }
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn tampered_statement_does_not_verify() {
    let fixture = fixture();
    let real = fixture.honest.statement;
    assert_eq!(real.leaf_mode, LeafMode::Committed);
    let tampered = [
        // The same proof read as if the log held plain entries.
        AppendStatement {
            leaf_mode: LeafMode::Plain,
            ..real
        },
        AppendStatement {
            tree_size_new: real.tree_size_new + 1,
            ..real
        },
        AppendStatement {
            tree_size_old: real.tree_size_old - 1,
            ..real
        },
        AppendStatement {
            root_new: real.root_old,
            ..real
        },
        AppendStatement {
            policy: Some(PolicyStatement {
                policy_id: [1u8; 32],
                state_before: [2u8; 32],
                state_after: [3u8; 32],
                window_not_before: 0,
                window_not_after: u64::MAX,
                entry_count: 3,
                manifest_count: 0,
                transition_count: 0,
                policy_id_after: [1u8; 32],
                transition_index: None,
                pending_policy_id: None,
                pending_effective_time: 0,
                entries_pending: 0,
            }),
            ..real
        },
    ];
    for statement in tampered {
        let bundle = AppendProof::new(statement, fixture.honest.proof_bytes.clone());
        assert!(
            !fixture.verifier.verify_append(&bundle).unwrap(),
            "{statement:?}"
        );
    }

    let wrong_version = AppendProof::new(
        AppendStatement { version: 1, ..real },
        fixture.honest.proof_bytes.clone(),
    );
    assert!(matches!(
        fixture.verifier.verify_append(&wrong_version),
        Err(VerifyError::UnsupportedVersion(1))
    ));
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn verifier_key_round_trips_and_receipts_check() {
    let fixture = fixture();
    let key = fixture.verifier.key_bytes().unwrap();
    let auditor = Verifier::from_key_bytes(&key).unwrap();
    assert_eq!(
        auditor.key_id().unwrap(),
        fixture.verifier.key_id().unwrap()
    );
    assert!(auditor.verify_append(&fixture.honest).unwrap());

    let tree = BatchTree::new(&fixture.witness);
    let receipt = tree.receipt(&fixture.honest.statement, 6).unwrap();
    assert!(receipt.nonce.is_some());
    assert!(Verifier::verify_receipt(&receipt, &leaf(6)));
    assert!(!Verifier::verify_receipt(&receipt, &leaf(5)));
    let without_opening = EntryReceipt {
        nonce: None,
        ..receipt
    };
    assert!(!Verifier::verify_receipt(&without_opening, &leaf(6)));
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn policy_proof_commits_policy_statement() {
    let fixture = fixture();
    let proof = &fixture.policy_proof;
    let expected = guest::append_checked(&fixture.policy_witness).unwrap();
    assert_eq!(proof.statement, expected);
    let policy = proof.statement.policy.unwrap();
    assert_eq!(policy.entry_count, 3);
    assert_eq!(policy.manifest_count, 1);
    assert_eq!(policy.transition_count, 0);
    assert_eq!(policy.entries_pending, 0);
    assert_eq!(policy.state_before, State::genesis_commitment().0);
    assert!(fixture.verifier.verify_append(proof).unwrap());

    // Dropping the policy, or claiming another policy or state, fails.
    let mut claims = [proof.statement; 3];
    claims[0].policy = None;
    claims[1].policy.as_mut().unwrap().policy_id[0] ^= 1;
    claims[2].policy.as_mut().unwrap().state_after = policy.state_before;
    for claim in claims {
        let bundle = AppendProof::new(claim, proof.proof_bytes.clone());
        assert!(
            !fixture.verifier.verify_append(&bundle).unwrap(),
            "{claim:?}"
        );
    }
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn transition_proof_commits_policy_switch() {
    let fixture = fixture();
    let proof = &fixture.transition_proof;
    let (_, old, new) = witness_with_transition();
    assert_eq!(
        proof.statement,
        guest::append_checked(&fixture.transition_witness).unwrap()
    );
    let policy = proof.statement.policy.unwrap();
    assert_eq!(policy.policy_id, old.id().0);
    assert_eq!(policy.policy_id_after, new.id().0);
    assert_ne!(policy.policy_id, policy.policy_id_after);
    assert_eq!(policy.transition_index, Some(1));
    assert_eq!(policy.pending_policy_id, None);
    assert_eq!(policy.entry_count, 3);
    assert_eq!(policy.transition_count, 1);
    assert!(fixture.verifier.verify_append(proof).unwrap());

    // Hiding the switch, moving it, claiming another target policy, or
    // miscounting the governance leaves fails.
    let mut claims = [proof.statement; 6];
    claims[0].policy.as_mut().unwrap().transition_index = None;
    claims[1].policy.as_mut().unwrap().transition_index = Some(2);
    claims[2].policy.as_mut().unwrap().policy_id_after = policy.policy_id;
    claims[3].policy.as_mut().unwrap().policy_id_after[0] ^= 1;
    claims[4].policy.as_mut().unwrap().transition_count = 0;
    claims[5].policy.as_mut().unwrap().transition_count = 2;
    for claim in claims {
        let bundle = AppendProof::new(claim, proof.proof_bytes.clone());
        assert!(
            !fixture.verifier.verify_append(&bundle).unwrap(),
            "{claim:?}"
        );
    }
}
