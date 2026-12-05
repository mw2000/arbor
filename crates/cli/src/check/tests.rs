//! One test per verification failure mode, over real statements (the guest's
//! `append_checked`), real policies, and real signed checkpoints. The
//! zero-knowledge step is faked: `arbor-verify`'s own tests prove and verify
//! with Jolt, and the quickstart runs the real thing end to end.

use std::path::{Path, PathBuf};

use arbor_core::{
    AppendStatement, AppendWitness, BatchTree, CommittedEntry, CompactRange, EntriesNew, Hash,
    PolicyWitness,
};
use arbor_log::LogBackend as _;
use arbor_policy::{EntryBuilder, OriginId, Policy, SignerRule, State, TimeRule, Window};
use arbor_proof_file::{Anchor, ProofFile, ReceiptFile};
use arbor_tiles::testing::{cosign, sign_checkpoint, signing_key, MemoryLog};
use arbor_tiles::{CheckpointVerifier, EntryFormat, TileLog, VerifierKey, WitnessPolicy};

use super::*;
use crate::audit::{audit_chain, finish, AuditConfig, AuditReport, HeadEvidence, HeadPolicy};
use crate::keys::{EntrySigner, Scheme};

const KEY_ID: Hash = [7; 32];
const ORIGIN: &str = "example.com/arbor-test";
const WITNESS: &str = "witness.example/w1";
const WINDOW: Window = Window {
    not_before: 1000,
    not_after: 2000,
};

/// Accepts any proof except the marker bytes below.
struct FakeCheck;

impl ProofCheck for FakeCheck {
    fn key_id(&self) -> Hash {
        KEY_ID
    }
    fn verify(&self, proof: &arbor_core::AppendProof) -> Result<bool, String> {
        match proof.proof_bytes.as_slice() {
            b"bad" => Ok(false),
            b"malformed" => Err("cannot decode".into()),
            _ => Ok(true),
        }
    }
}

fn signer() -> EntrySigner {
    EntrySigner::from_secret(Scheme::Ed25519, &[3; 32]).unwrap()
}

fn policy() -> Policy {
    Policy {
        signer: Some(SignerRule::new(vec![signer().public_key()])),
        time: Some(TimeRule { strict: true }),
        ..Policy::new(ORIGIN)
    }
}

struct Chain {
    files: Vec<ProofFile>,
    witnesses: Vec<AppendWitness>,
    log: MemoryLog,
}

/// Batches of the given sizes, each anchored to a checkpoint of exactly its size.
fn chain(batch_sizes: &[u64]) -> Chain {
    let policy_bytes = policy().encode();
    let mut log = MemoryLog::new(ORIGIN);
    let mut tree = CompactRange::new();
    let mut state = State::default();
    let mut salt = [0u8; 32];
    let mut timestamp = WINDOW.not_before;
    let mut files = Vec::new();
    let mut witnesses = Vec::new();
    for (batch, size) in batch_sizes.iter().enumerate() {
        let entries: Vec<Vec<u8>> = (0..*size)
            .map(|i| {
                timestamp += 1;
                // One signer, one signed message per tick: its sequence number.
                let seq = timestamp - WINDOW.not_before;
                let builder = EntryBuilder::new(OriginId::of(ORIGIN), seq, timestamp);
                signer().sign(&builder.field(1, vec![batch as u8, i as u8]))
            })
            .collect();
        let salt_after = [batch as u8 + 1; 32];
        let committed: Vec<CommittedEntry> = entries
            .iter()
            .enumerate()
            .map(|(i, entry)| CommittedEntry {
                nonce: [(batch * 16 + i) as u8 ^ 0x5A; 32],
                entry: entry.clone(),
            })
            .collect();
        let entries_new = EntriesNew::Committed(committed);
        let leaves = entries_new.log_leaves();
        let witness = AppendWitness {
            frontier_old: tree.frontier().to_vec(),
            tree_size_old: tree.size(),
            entries_new,
            policy: Some(PolicyWitness {
                policy_bytes: policy_bytes.clone(),
                state_before: state.encode(),
                salt_before: salt,
                salt_after,
                window_not_before: WINDOW.not_before,
                window_not_after: WINDOW.not_after,
            }),
        };
        let statement = guest::append_checked(&witness).unwrap();
        let (_, state_after) =
            arbor_policy::check_batch(&policy_bytes, state, &salt, &salt_after, WINDOW, &entries)
                .unwrap();
        for leaf in &leaves {
            tree.append(leaf);
            log.append(leaf);
        }
        assert_eq!(tree.root(), statement.root_new);
        let note = log.publish();
        files.push(ProofFile {
            statement,
            verifier_key_id: KEY_ID,
            proof_bytes: b"proof".to_vec(),
            policy_bytes: Some(policy_bytes.clone()),
            anchor: Some(Anchor::Checkpoint {
                log: "memory".into(),
                note: String::from_utf8(note).unwrap(),
                consistency: vec![],
            }),
        });
        witnesses.push(witness);
        state = state_after;
        salt = salt_after;
    }
    Chain {
        files,
        witnesses,
        log,
    }
}

fn witness_key() -> VerifierKey {
    VerifierKey::cosignature_ed25519(WITNESS, signing_key(9).verifying_key().to_bytes()).unwrap()
}

fn config(log: &MemoryLog, quorum: usize) -> AuditConfig {
    let witnesses = if quorum == 0 {
        vec![]
    } else {
        vec![witness_key()]
    };
    // Per-note quorum 0: the audit enforces the quorum once, at the head.
    let policy = WitnessPolicy::new(witnesses, 0).unwrap();
    AuditConfig {
        start: TrustedStart::genesis(),
        expect: Expect::default(),
        checkpoint: Some(CheckpointVerifier::new(ORIGIN, vec![log.log.key()], policy).unwrap()),
        quorum,
    }
}

fn write_files(dir: &Path, files: &[ProofFile]) {
    for (index, file) in files.iter().enumerate() {
        // Reverse-numbered names: the audit must order by tree size, not by name.
        let name = format!("{:03}.arbor-proof.json", files.len() - index);
        std::fs::write(dir.join(name), file.to_json()).unwrap();
    }
}

fn run_audit(files: &[ProofFile], config: &AuditConfig) -> AuditReport {
    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), files);
    let mut report = audit_chain(&[dir.path().to_path_buf()], &FakeCheck, config);
    finish(
        &mut report,
        HeadEvidence::none(),
        HeadPolicy {
            quorum: config.quorum,
            allow_unanchored: false,
        },
    );
    report
}

fn failure(report: &AuditReport) -> &'static str {
    assert_eq!(report.verdict, "fail", "expected a failure");
    report.failure.as_ref().unwrap().check
}

#[test]
fn honest_chain_passes_in_any_file_order() {
    let chain = chain(&[3, 1, 2]);
    let report = run_audit(&chain.files, &config(&chain.log, 0));
    assert_eq!(report.verdict, "pass", "{:?}", report.failure);
    assert_eq!(report.batches.len(), 3);
    assert_eq!(report.leaves_total, 6);
    let sizes: Vec<u64> = report.batches.iter().map(|b| b.tree_size_new).collect();
    assert_eq!(sizes, vec![3, 4, 6]);
    let head = report.head.as_ref().unwrap();
    assert_eq!(head.anchored_by, vec!["anchor"]);
    assert_eq!(head.size, 6);
    assert!(crate::audit::render(&report).contains("PASS: 6 entries in 3 batches"));
}

#[test]
fn manifest_leaves_are_reported_apart_from_entries() {
    let mut chain = chain(&[3, 2]);
    // Statement v5 says how many of a batch's leaves are manifests; the fake
    // checker accepts the proof, so only the counts change.
    chain.files[0]
        .statement
        .policy
        .as_mut()
        .unwrap()
        .manifest_count = 1;
    let report = run_audit(&chain.files, &config(&chain.log, 0));
    assert_eq!(report.verdict, "pass", "{:?}", report.failure);
    assert_eq!(report.leaves_total, 5);
    assert_eq!(report.entries_total, 4);
    assert_eq!(report.manifests_total, 1);
    assert_eq!(
        (report.batches[0].entries, report.batches[0].manifests),
        (2, 1)
    );
    let text = crate::audit::render(&report);
    assert!(text.contains("0 -> 3 (+2 entries + 1 manifest)"), "{text}");
    assert!(text.contains("3 -> 5 (+2 entries)"), "{text}");
    assert!(
        text.contains("PASS: 4 entries + 1 manifest in 2 batches"),
        "{text}"
    );
}

#[test]
fn the_report_lists_proven_policy_changes_and_announcements() {
    let mut chain = chain(&[3, 2]);
    let report = run_audit(&chain.files, &config(&chain.log, 0));
    assert!(report.policy_changes.is_empty());
    assert!(report.policy_announced.is_none());
    let start = report.policy_id.clone().unwrap();
    // The guest sets these when a transition leaf switches the policy or an
    // announcement is pending; the fake checker accepts the proof.
    let policy = chain.files[1].statement.policy.as_mut().unwrap();
    policy.transition_index = Some(1);
    policy.policy_id_after = [7; 32];
    policy.pending_policy_id = Some([9; 32]);
    policy.pending_effective_time = 4_000;
    // Statement v8 counts the transition leaf apart from entries.
    policy.transition_count = 1;
    let report = run_audit(&chain.files, &config(&chain.log, 0));
    assert_eq!(report.verdict, "pass", "{:?}", report.failure);
    // The policy line stays the one the chain started under.
    assert_eq!(report.policy_id.as_deref(), Some(start.as_str()));
    assert_eq!(report.policy_changes.len(), 1);
    assert_eq!(report.policy_changes[0].leaf_index, 4);
    assert_eq!(report.policy_changes[0].from, start);
    assert_eq!(report.policy_changes[0].to, hex(&[7; 32]));
    let text = crate::audit::render(&report);
    assert!(
        text.contains(&format!("Policy changes leaf 4: {}", hex(&[7; 32]))),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "Announced      {} takes effect at 4000",
            hex(&[9; 32])
        )),
        "{text}"
    );
    assert_eq!(
        (
            report.entries_total,
            report.transitions_total,
            report.leaves_total
        ),
        (4, 1, 5)
    );
    assert!(text.contains("3 -> 5 (+1 entry + 1 transition)"), "{text}");
    assert!(
        text.contains("PASS: 4 entries + 1 transition in 2 batches"),
        "{text}"
    );
}

#[test]
fn a_head_under_an_open_manifest_is_reported_as_not_yet_signed() {
    let mut chain = chain(&[3, 2]);
    let report = run_audit(&chain.files, &config(&chain.log, 0));
    assert_eq!(report.head.as_ref().unwrap().entries_pending, 0);
    assert!(!crate::audit::render(&report).contains("not yet proven signed"));
    // The guest sets entries_pending when a manifest spans into the next
    // batch; the fake checker accepts the proof, so only the report changes.
    chain.files[1]
        .statement
        .policy
        .as_mut()
        .unwrap()
        .entries_pending = 2;
    let report = run_audit(&chain.files, &config(&chain.log, 0));
    assert_eq!(report.verdict, "pass", "{:?}", report.failure);
    assert_eq!(report.head.as_ref().unwrap().entries_pending, 2);
    let text = crate::audit::render(&report);
    assert!(text.contains("The last 2 entries are under"), "{text}");
    assert!(text.contains("not yet proven signed"), "{text}");
}

/// Each case breaks one thing in an honest two-batch chain and names the
/// check that must catch it.
#[test]
fn every_tampered_field_is_caught_by_its_check() {
    type Mutation = fn(&mut Vec<ProofFile>, &Chain);
    let cases: Vec<(&str, Mutation)> = vec![
        ("statement_version", |f, _| f[1].statement.version = 1),
        ("statement_shrinks", |f, _| f[1].statement.tree_size_new = 1),
        ("verifier_key_mismatch", |f, _| {
            f[1].verifier_key_id = [9; 32]
        }),
        ("leaf_mode_plain", |f, _| {
            f[1].statement.leaf_mode = arbor_core::LeafMode::Plain
        }),
        ("policy_missing", |f, _| f[1].statement.policy = None),
        ("policy_bytes_missing", |f, _| f[1].policy_bytes = None),
        ("policy_bytes_invalid", |f, _| {
            f[1].policy_bytes = Some(b"junk".to_vec())
        }),
        ("policy_bytes_mismatch", |f, _| {
            f[1].policy_bytes = Some(Policy::new(ORIGIN).encode())
        }),
        ("policy_unexpected", |f, _| {
            // Self-consistent, but not the policy the chain started under.
            let other = Policy::new(ORIGIN);
            f[1].policy_bytes = Some(other.encode());
            f[1].statement.policy.as_mut().unwrap().policy_id = other.id().0;
        }),
        ("entry_count_mismatch", |f, _| {
            f[1].statement.policy.as_mut().unwrap().entry_count += 1
        }),
        ("window_invalid", |f, _| {
            f[1].statement.policy.as_mut().unwrap().window_not_before = 3000
        }),
        ("zk_proof_invalid", |f, _| {
            f[1].proof_bytes = b"bad".to_vec()
        }),
        ("zk_proof_malformed", |f, _| {
            f[1].proof_bytes = b"malformed".to_vec()
        }),
        ("root_old_untrusted", |f, _| {
            f[0].statement.root_old = [1; 32]
        }),
        ("root_old_untrusted", |f, _| {
            // A gap: the first batch is missing.
            f.remove(0);
        }),
        ("root_old_untrusted", |f, _| {
            // A replay: the first batch twice.
            let first = f[0].clone();
            f.insert(1, first);
        }),
        ("state_not_chained", |f, _| {
            f[1].statement.policy.as_mut().unwrap().state_before = [1; 32]
        }),
        ("anchor_malformed", |f, _| {
            f[1].anchor = Some(Anchor::Checkpoint {
                log: "memory".into(),
                note: "not a note".into(),
                consistency: vec![],
            })
        }),
        ("anchor_signature", |f, chain| {
            // The right checkpoint, signed by a key the auditor does not trust.
            let note = sign_checkpoint(&chain.log.checkpoint(), ORIGIN, &signing_key(5));
            f[1].anchor = Some(Anchor::Checkpoint {
                log: "memory".into(),
                note: String::from_utf8(note).unwrap(),
                consistency: vec![],
            })
        }),
        ("anchor_too_small", |f, _| f[1].anchor = f[0].anchor.clone()),
        ("anchor_inconsistent", |f, _| {
            // Batch 0 anchored to the later checkpoint without a consistency path.
            f[0].anchor = f[1].anchor.clone();
        }),
        ("head_unanchored", |f, _| f[1].anchor = None),
    ];
    for (expected, mutate) in cases {
        let chain = chain(&[2, 2]);
        let mut files = chain.files.clone();
        mutate(&mut files, &chain);
        let report = run_audit(&files, &config(&chain.log, 0));
        assert_eq!(failure(&report), expected, "{:?}", report.failure);
    }
}

#[test]
fn a_policy_for_another_log_fails_the_audit() {
    // F3. Catches an auditor that accepts a chain whose policy names another
    // log than the one its checkpoints sign: the operator could then replay
    // that other log's signed entries here. Statements, policy bytes, and
    // anchors are all otherwise valid.
    let chain = chain(&[2, 2]);
    let report = run_audit(&chain.files, &config(&chain.log, 0));
    assert_eq!(report.origin.as_deref(), Some(ORIGIN));
    let foreign = Policy {
        origin: "example.com/other-log".into(),
        ..policy()
    };
    let mut files = chain.files.clone();
    for file in &mut files {
        let statement = file.statement.policy.as_mut().unwrap();
        statement.policy_id = foreign.id().0;
        statement.policy_id_after = foreign.id().0;
        file.policy_bytes = Some(foreign.encode());
    }
    let report = run_audit(&files, &config(&chain.log, 0));
    assert_eq!(failure(&report), "origin_mismatch", "{:?}", report.failure);
}

#[test]
fn auditor_expectations_are_enforced() {
    let chain = chain(&[2]);
    let mut wrong_policy = config(&chain.log, 0);
    wrong_policy.expect.policy_id = Some([1; 32]);
    assert_eq!(
        failure(&run_audit(&chain.files, &wrong_policy)),
        "policy_unexpected"
    );

    let mut narrow = config(&chain.log, 0);
    narrow.expect.window_bounds = Some((0, 1500));
    assert_eq!(
        failure(&run_audit(&chain.files, &narrow)),
        "window_outside_bounds"
    );

    // A trusted root other than the batch's start.
    let mut elsewhere = config(&chain.log, 0);
    elsewhere.start = TrustedStart::at(
        TreeHead {
            size: 5,
            root: [4; 32],
        },
        None,
        "test".into(),
    );
    assert_eq!(
        failure(&run_audit(&chain.files, &elsewhere)),
        "root_old_untrusted"
    );
}

#[test]
fn missing_or_unreadable_files_fail() {
    let chain = chain(&[1]);
    let config = config(&chain.log, 0);
    let empty = tempfile::tempdir().unwrap();
    let mut report = audit_chain(&[empty.path().to_path_buf()], &FakeCheck, &config);
    finish(
        &mut report,
        HeadEvidence::none(),
        HeadPolicy {
            quorum: config.quorum,
            allow_unanchored: false,
        },
    );
    assert_eq!(failure(&report), "chain_empty");

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.arbor-proof.json");
    std::fs::write(&path, b"{\"format\":\"arbor-proof\",\"version\":9}").unwrap();
    let mut report = audit_chain(&[path], &FakeCheck, &config);
    finish(
        &mut report,
        HeadEvidence::none(),
        HeadPolicy {
            quorum: config.quorum,
            allow_unanchored: false,
        },
    );
    assert_eq!(failure(&report), "format");

    let mut report = audit_chain(&[PathBuf::from("/nonexistent.json")], &FakeCheck, &config);
    finish(
        &mut report,
        HeadEvidence::none(),
        HeadPolicy {
            quorum: config.quorum,
            allow_unanchored: false,
        },
    );
    assert_eq!(failure(&report), "read");
}

#[test]
fn unsigned_anchor_does_not_count_unless_allowed() {
    let chain = chain(&[2]);
    let mut config = config(&chain.log, 0);
    config.checkpoint = None;
    let report = run_audit(&chain.files, &config);
    assert_eq!(failure(&report), "head_unanchored");
    let anchor = report.batches[0].anchor.as_ref().unwrap();
    assert!(!anchor.signature_verified);

    let dir = tempfile::tempdir().unwrap();
    write_files(dir.path(), &chain.files);
    let mut allowed = audit_chain(&[dir.path().to_path_buf()], &FakeCheck, &config);
    finish(
        &mut allowed,
        HeadEvidence::none(),
        HeadPolicy {
            quorum: 0,
            allow_unanchored: true,
        },
    );
    assert_eq!(allowed.verdict, "pass");
    assert!(allowed.head.as_ref().unwrap().anchored_by.is_empty());
    assert!(crate::audit::render(&allowed).contains("NOT anchored"));
}

#[test]
fn witness_quorum_is_required_and_reported() {
    let chain = chain(&[2]);
    let quorum = config(&chain.log, 1);
    assert_eq!(failure(&run_audit(&chain.files, &quorum)), "witness_quorum");

    let mut files = chain.files.clone();
    let Some(Anchor::Checkpoint { note, .. }) = &mut files[0].anchor else {
        unreachable!()
    };
    *note = String::from_utf8(cosign(note.as_bytes(), WITNESS, &signing_key(9), 1234)).unwrap();
    let report = run_audit(&files, &quorum);
    assert_eq!(report.verdict, "pass", "{:?}", report.failure);
    let anchor = report.batches[0].anchor.as_ref().unwrap();
    assert_eq!(anchor.cosigners.len(), 1);
    assert_eq!(anchor.cosigners[0].name, WITNESS);
    assert_eq!(anchor.cosigners[0].timestamp, 1234);
    assert!(crate::audit::render(&report).contains("witnesses: witness.example/w1 (t=1234)"));
}

#[test]
fn anchor_to_a_later_tree_head_needs_a_valid_consistency_path() {
    let mut chain = chain(&[3]);
    for i in 0..5u8 {
        chain.log.append(&[i]);
    }
    let note = chain.log.publish();
    let verifier =
        CheckpointVerifier::new(ORIGIN, vec![chain.log.log.key()], WitnessPolicy::none()).unwrap();
    let tiles = TileLog::new(chain.log.fetcher.clone(), verifier, EntryFormat::TlogTiles);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let proof = runtime.block_on(tiles.consistency_proof(3, 8)).unwrap();
    let mut files = chain.files.clone();
    files[0].anchor = Some(Anchor::Checkpoint {
        log: "memory".into(),
        note: String::from_utf8(note).unwrap(),
        consistency: proof.hashes.clone(),
    });
    let report = run_audit(&files, &config(&chain.log, 0));
    assert_eq!(report.verdict, "pass", "{:?}", report.failure);
    assert_eq!(report.batches[0].anchor.as_ref().unwrap().size, 8);

    let Some(Anchor::Checkpoint { consistency, .. }) = &mut files[0].anchor else {
        unreachable!()
    };
    consistency[0][0] ^= 1;
    assert_eq!(
        failure(&run_audit(&files, &config(&chain.log, 0))),
        "anchor_inconsistent"
    );
}

#[test]
fn live_log_must_extend_the_proven_head() {
    let mut log = MemoryLog::new(ORIGIN);
    for i in 0..4u8 {
        log.append(&[i]);
    }
    let root4 = log.checkpoint().root_hash;
    for i in 4..9u8 {
        log.append(&[i]);
    }
    log.publish();
    let root9 = log.checkpoint().root_hash;
    let verifier =
        CheckpointVerifier::new(ORIGIN, vec![log.log.key()], WitnessPolicy::none()).unwrap();
    let tiles = TileLog::new(log.fetcher.clone(), verifier, EntryFormat::TlogTiles);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let path = runtime
        .block_on(tiles.consistency_proof(4, 9))
        .unwrap()
        .hashes;

    let proven = TreeHead {
        size: 4,
        root: root4,
    };
    let live = TreeHead {
        size: 9,
        root: root9,
    };
    assert_eq!(check_live(&proven, &live, &path), Ok(()));
    assert_eq!(check_live(&live, &live, &[]), Ok(()));
    let rolled_back = check_live(&live, &proven, &[]).unwrap_err();
    assert_eq!(rolled_back.code(), "log_rolled_back");
    let forked = TreeHead {
        size: 4,
        root: [1; 32],
    };
    assert_eq!(
        check_live(&forked, &live, &path).unwrap_err().code(),
        "log_forked"
    );
    let same_size_fork = TreeHead {
        size: 9,
        root: [1; 32],
    };
    assert_eq!(
        check_live(&same_size_fork, &live, &[]).unwrap_err().code(),
        "log_forked"
    );
}

fn receipt_for(witness: &AppendWitness, statement: &AppendStatement, offset: u64) -> ReceiptFile {
    let leaf_index = statement.tree_size_old + offset;
    let opened = BatchTree::new(witness)
        .receipt(statement, leaf_index)
        .unwrap();
    let EntriesNew::Committed(entries) = &witness.entries_new else {
        unreachable!()
    };
    ReceiptFile {
        statement: *statement,
        leaf_index,
        inclusion: opened.inclusion.hashes,
        entry: entries[offset as usize].entry.clone(),
        nonce: opened.nonce,
    }
}

#[test]
fn receipts_open_only_the_owners_entry_in_the_trusted_batch() {
    let chain = chain(&[3, 4]);
    let (witness, statement) = (&chain.witnesses[1], &chain.files[1].statement);
    let receipt = receipt_for(witness, statement, 2);
    assert_eq!(check_receipt(&receipt, statement), Ok(()));
    // Round trip through the file format.
    let parsed = ReceiptFile::from_json(receipt.to_json().as_bytes()).unwrap();
    assert_eq!(check_receipt(&parsed, statement), Ok(()));

    let code = |receipt: &ReceiptFile, trusted: &AppendStatement| {
        check_receipt(receipt, trusted).unwrap_err().code()
    };
    assert_eq!(
        code(&receipt, &chain.files[0].statement),
        "receipt_statement_mismatch"
    );

    let mut tampered = receipt.clone();
    tampered.entry[20] ^= 1;
    assert_eq!(code(&tampered, statement), "receipt_inclusion_invalid");

    // Another entry's nonce, or none: the commitment does not open.
    let mut wrong_nonce = receipt.clone();
    wrong_nonce.nonce = Some([0; 32]);
    assert_eq!(code(&wrong_nonce, statement), "receipt_inclusion_invalid");
    let mut no_nonce = receipt.clone();
    no_nonce.nonce = None;
    assert_eq!(code(&no_nonce, statement), "receipt_inclusion_invalid");

    let mut moved = receipt.clone();
    moved.leaf_index += 1;
    assert_eq!(code(&moved, statement), "receipt_inclusion_invalid");

    let mut outside = receipt.clone();
    outside.leaf_index = 1; // In batch 0, not this batch.
    assert_eq!(code(&outside, statement), "receipt_index_outside_batch");

    // A leaf v1 receipt (statement version 6) is refused by version, even
    // against a matching trusted statement.
    let mut leaf_v1 = receipt.clone();
    leaf_v1.statement.version = 6;
    let trusted_v1 = leaf_v1.statement;
    assert_eq!(code(&leaf_v1, &trusted_v1), "statement_version");
}

#[test]
fn witness_quorum_counts_distinct_witnesses_across_sources() {
    use crate::witness::WitnessCheckpointReport;
    let chain = chain(&[2]);
    let config = config(&chain.log, 1);
    let witness_report = |counted: bool, name: &str| WitnessCheckpointReport {
        url: "http://w".into(),
        size: Some(2),
        cosigners: vec![CosignerReport {
            name: name.into(),
            key_id: "00000000".into(),
            timestamp: 1,
        }],
        counted,
        reason: (!counted).then(|| "behind".to_string()),
    };
    let run = |witnesses: Result<Vec<WitnessCheckpointReport>, CheckError>| {
        let dir = tempfile::tempdir().unwrap();
        write_files(dir.path(), &chain.files);
        let mut report = audit_chain(&[dir.path().to_path_buf()], &FakeCheck, &config);
        let evidence = HeadEvidence {
            witnesses,
            ..HeadEvidence::none()
        };
        finish(
            &mut report,
            evidence,
            HeadPolicy {
                quorum: 1,
                allow_unanchored: false,
            },
        );
        report
    };
    // A witness URL's checkpoint that contains the head meets the quorum.
    let report = run(Ok(vec![witness_report(true, WITNESS)]));
    assert_eq!(report.verdict, "pass", "{:?}", report.failure);
    assert_eq!(
        report.witness_quorum.as_ref().unwrap().witnesses,
        vec![WITNESS]
    );
    assert!(report
        .head
        .as_ref()
        .unwrap()
        .anchored_by
        .contains(&"witness"));
    // One that is behind the head does not.
    assert_eq!(
        failure(&run(Ok(vec![witness_report(false, WITNESS)]))),
        "witness_quorum"
    );
    // A witness that cosigned a fork fails the audit outright.
    assert_eq!(
        failure(&run(Err(CheckError::LogForked { size: 2 }))),
        "log_forked"
    );
}
