//! End-to-end disclosure proofs: prove a ledger batch, then prove a balance
//! and a range total about it, and verify each from its statement alone.
//!
//! `cargo test --release -p arbor-verify --test disclosure -- --ignored`.

// Force linker to include jolt-inlines-sha2's inventory registrations.
extern crate jolt_inlines_sha2;

use std::sync::OnceLock;

use arbor_core::{AppendStatement, AppendWitness, CommittedEntry, EntriesNew, PolicyWitness};
use arbor_disclosure::{
    BalanceBound, BalanceWitness, Claim, DisclosureInput, DisclosureProof, DisclosureStatement,
    DisclosureWitness, Filter, LedgerMatch, QueryPolicy, RangeWitness,
};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{EntryBuilder, LedgerRule, OriginId, Policy, State, Window};
use arbor_verify::{link_balance, link_range, DisclosureVerifier, LinkError, VerifyError};
use jolt_sdk::PrivateInput;

const TARGET_DIR: &str = "/tmp/arbor-guest-targets";
const POSTINGS_TAG: u16 = 7;
const ISSUER: u64 = 1;
const ORIGIN: &str = "example.com/disclosure";

struct Fixture {
    verifier: DisclosureVerifier,
    batch: AppendStatement,
    batch_witness: AppendWitness,
    state_after: Vec<u8>,
    balance: DisclosureProof,
    range: DisclosureProof,
}

fn transfer(timestamp: u64, from: u64, to: u64, amount: u64) -> Vec<u8> {
    let postings = encode_postings(&[
        Posting {
            account: from,
            side: Side::Debit,
            amount,
        },
        Posting {
            account: to,
            side: Side::Credit,
            amount,
        },
    ]);
    // No signer rule: unsigned, so no sequence number.
    EntryBuilder::new(OriginId::of(ORIGIN), 0, timestamp)
        .field(POSTINGS_TAG, postings)
        .build(&[0xC3; 32], |_| [0x3C; 64])
}

/// A ledger batch: mint 500 to account 10, then 10 pays 11 and 12.
fn batch_witness() -> AppendWitness {
    let policy = Policy {
        ledger: Some(LedgerRule {
            postings_tag: POSTINGS_TAG,
            issuers: vec![ISSUER],
        }),
        ..Policy::new(ORIGIN)
    };
    let entries = [
        transfer(1_000, ISSUER, 10, 500),
        transfer(1_001, 10, 11, 120),
        transfer(1_002, 10, 12, 30),
    ];
    AppendWitness {
        frontier_old: vec![],
        tree_size_old: 0,
        entries_new: EntriesNew::Committed(
            entries
                .into_iter()
                .enumerate()
                .map(|(i, entry)| CommittedEntry {
                    nonce: [0x91 ^ i as u8; 32],
                    entry,
                })
                .collect(),
        ),
        policy: Some(PolicyWitness {
            policy_bytes: policy.encode(),
            state_before: State::default().encode(),
            salt_before: [0; 32],
            salt_after: [0x77; 32],
            window_not_before: 0,
            window_not_after: u64::MAX,
        }),
    }
}

fn ledger_filter(account: Option<u64>) -> Filter {
    Filter {
        ledger: Some(LedgerMatch {
            postings_tag: POSTINGS_TAG,
            account,
        }),
        ..Filter::ANY
    }
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let batch_witness = batch_witness();
        let batch = guest::append_checked(&batch_witness).unwrap();
        let policy = batch_witness.policy.as_ref().unwrap();
        let EntriesNew::Committed(entries) = &batch_witness.entries_new else {
            unreachable!()
        };
        let (_, state) = arbor_policy::check_batch(
            &policy.policy_bytes,
            State::default(),
            &policy.salt_before,
            &policy.salt_after,
            Window::ANY,
            entries,
        )
        .unwrap();

        let mut program = arbor_disclosure::compile_prove_disclosure(TARGET_DIR);
        arbor_verify::dory_setup::install_pinned().unwrap();
        let shared = arbor_disclosure::preprocess_shared_prove_disclosure(&mut program).unwrap();
        let prover_preprocessing = arbor_disclosure::preprocess_prover_prove_disclosure(shared);
        let verifier = DisclosureVerifier::from_preprocessing(
            arbor_disclosure::verifier_preprocessing_from_prover_prove_disclosure(
                &prover_preprocessing,
            ),
        );
        let prove = arbor_disclosure::build_prover_prove_disclosure(program, prover_preprocessing);
        let prove_bundle = |witness: DisclosureWitness| {
            let input = DisclosureInput {
                query_policy: QueryPolicy::UNRESTRICTED.encode(),
                witness,
            };
            let (statement, proof, device) = prove(PrivateInput::new(input));
            assert!(!device.panic);
            let proof_bytes = jolt_sdk::serialize_verifier_object(&proof).unwrap();
            DisclosureProof {
                statement,
                proof_bytes,
            }
        };

        let balance = prove_bundle(DisclosureWitness::Balance(BalanceWitness {
            state: state.encode(),
            salt: policy.salt_after,
            account: 10,
            bound: BalanceBound::AtLeast(300),
        }));
        let mut range_witness = batch_witness.clone();
        range_witness.policy = None;
        let range = prove_bundle(DisclosureWitness::Range(RangeWitness {
            range: range_witness,
            filter: ledger_filter(Some(10)),
        }));
        Fixture {
            verifier,
            batch,
            batch_witness,
            state_after: state.encode(),
            balance,
            range,
        }
    })
}

fn verifies(proof: &DisclosureProof, statement: DisclosureStatement) -> bool {
    let bundle = DisclosureProof {
        statement,
        proof_bytes: proof.proof_bytes.clone(),
    };
    fixture().verifier.verify(&bundle).unwrap()
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn balance_disclosure_verifies_and_links_to_the_batch() {
    let fixture = fixture();
    let wire = serde_json::to_vec(&fixture.balance).unwrap();
    let received: DisclosureProof = serde_json::from_slice(&wire).unwrap();
    assert!(fixture.verifier.verify(&received).unwrap());

    let Claim::Balance(claim) = received.statement.claim else {
        panic!("balance claim expected")
    };
    assert_eq!(claim.bound, BalanceBound::AtLeast(300));
    assert_eq!(link_balance(&claim, &fixture.batch), Ok(()));
    let mut no_policy = fixture.batch;
    no_policy.policy = None;
    assert_eq!(link_balance(&claim, &no_policy), Err(LinkError::NoPolicy));
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn tampered_balance_claims_do_not_verify() {
    let fixture = fixture();
    let Claim::Balance(real) = fixture.balance.statement.claim.clone() else {
        unreachable!()
    };
    let tampered = [
        // A stronger bound, the exact value, another account, another state.
        BalanceBound::AtLeast(301),
        BalanceBound::Exact(350),
    ]
    .map(|bound| Claim::Balance(arbor_disclosure::BalanceClaim { bound, ..real }))
    .into_iter()
    .chain([
        Claim::Balance(arbor_disclosure::BalanceClaim {
            account: 11,
            ..real
        }),
        Claim::Balance(arbor_disclosure::BalanceClaim {
            state: fixture.batch.policy.unwrap().state_before,
            ..real
        }),
    ]);
    for claim in tampered {
        let statement = DisclosureStatement {
            claim,
            ..fixture.balance.statement.clone()
        };
        assert!(
            !verifies(&fixture.balance, statement.clone()),
            "{statement:?}"
        );
    }
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn range_disclosure_verifies_links_and_resists_tampering() {
    let fixture = fixture();
    assert!(fixture.verifier.verify(&fixture.range).unwrap());
    let Claim::Range(claim) = fixture.range.statement.claim.clone() else {
        panic!("range claim expected")
    };
    // Account 10: credited 500, debited 120 + 30.
    assert_eq!(claim.totals.entries_matched, 3);
    assert_eq!((claim.totals.debits, claim.totals.credits), (150, 500));
    assert_eq!(link_range(&claim, &fixture.batch, &fixture.batch), Ok(()));

    let mut tampered = [claim.clone(), claim.clone(), claim.clone(), claim.clone()];
    tampered[0].totals.debits -= 30;
    tampered[1].totals.entries_matched = 2;
    tampered[2].filter = ledger_filter(Some(11));
    tampered[3].root_new[0] ^= 1;
    for claim in tampered {
        let statement = DisclosureStatement {
            claim: Claim::Range(claim),
            ..fixture.range.statement.clone()
        };
        assert!(
            !verifies(&fixture.range, statement.clone()),
            "{statement:?}"
        );
    }

    let wrong_version = DisclosureProof {
        statement: DisclosureStatement {
            version: 9,
            ..fixture.range.statement.clone()
        },
        proof_bytes: fixture.range.proof_bytes.clone(),
    };
    assert!(matches!(
        fixture.verifier.verify(&wrong_version),
        Err(VerifyError::UnsupportedDisclosureVersion(9))
    ));
}

#[test]
#[ignore = "requires the jolt CLI and --release proving"]
fn disclosure_proofs_carry_no_private_bytes() {
    let fixture = fixture();
    let EntriesNew::Committed(entries) = &fixture.batch_witness.entries_new else {
        unreachable!()
    };
    let secrets = entries
        .iter()
        .flat_map(|e| [e.entry.clone(), e.nonce.to_vec()])
        .chain([fixture.state_after.clone(), [0x77u8; 32].to_vec()]);
    let secrets: Vec<Vec<u8>> = secrets.collect();
    for proof in [&fixture.balance, &fixture.range] {
        let parsed: jolt_sdk::RV64IMACProof =
            jolt_sdk::deserialize_verifier_object(&proof.proof_bytes).unwrap();
        assert!(parsed.claims.is_zk(), "prover must run with BlindFold");
        let wire = serde_json::to_vec(proof).unwrap();
        for secret in &secrets {
            // Mostly-zero windows are layout, not secrets (an absent pending
            // policy is 41 zero bytes of the state; a sequence number 1 and a
            // reserved zero are 01 and 15 zeros), and randomized proofs
            // contain them by chance. Nonces, keys, and memos are dense.
            let dense = |w: &&[u8]| w.iter().filter(|&&b| b != 0).count() >= 4;
            for (at, window) in secret.windows(16).enumerate().filter(|(_, w)| dense(w)) {
                assert!(
                    !contains(&proof.proof_bytes, window),
                    "proof leaks witness bytes {at}..{} of {}",
                    at + 16,
                    secret.len()
                );
                assert!(!contains(&wire, window), "bundle leaks witness");
            }
        }
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}
