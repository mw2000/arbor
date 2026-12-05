//! Attesting witness: a tlog witness that cosigns a log's growth only after a
//! zero-knowledge proof shows every new entry followed an allowed policy.
//!
//! 1. The operator proves two audit-log batches under a policy, writes them
//!    as `arbor-proof` files, and signs a checkpoint after each batch.
//! 2. It sends each checkpoint, its consistency proof, and the proof files to
//!    an `arbor-witness` configured with the verifier key, the policy ID, and
//!    `require_proof` for this log.
//! 3. The witness verifies the proofs with arbor-verify, checks they link the
//!    two checkpoints and chain the policy state, and returns a cosignature
//!    and a signed attestation.
//! 4. Growth without a proof, or with a proof under another policy, is refused.
//!
//! # Run
//!
//! ```sh
//! cargo run --release --example attesting-witness
//! ```
//!
//! Needs the `jolt` CLI to compile the guest. No server is needed.

use arbor_core::{hash_rfc6962_leaf, Hash};
use arbor_examples::policy::{setup, EntrySigner, Operator};
use arbor_policy::{
    EntryBuilder, FieldKind, FieldRule, OriginId, Policy, SchemaRule, SignerRule, TimeRule, Window,
};
use arbor_proof_file::ProofFile;
use arbor_tiles::testing::{root, sign_checkpoint, TestLog};
use arbor_tiles::tree::consistency_ranges;
use arbor_tiles::{Checkpoint, CheckpointVerifier, WitnessPolicy};
use arbor_witness::attest::JoltVerifier;
use arbor_witness::{AddRequest, AppendVerifier, AttestConfig, MemoryStore, Witness, WitnessKeys};

/// 2026-12-01T00:00:00Z.
const DAY_START: u64 = 1_796_083_200;
const NOW_S: u64 = DAY_START + 86_400;
/// The log the policy governs.
const ORIGIN: &str = "example.com/attested-log";

fn policy(signer: &EntrySigner, max_entry_bytes: u32) -> Policy {
    Policy {
        signer: Some(SignerRule::new(vec![signer.public_key()])),
        schema: Some(SchemaRule {
            max_entry_bytes,
            allow_unknown: false,
            fields: vec![FieldRule {
                tag: 1,
                required: true,
                kind: FieldKind::Ascii,
                min_len: 1,
                max_len: 64,
            }],
        }),
        time: Some(TimeRule { strict: true }),
        ledger: None,
        manifest: None,
        ..Policy::new(ORIGIN)
    }
}

fn event(signer: &EntrySigner, seconds: u64, text: &str) -> Vec<u8> {
    let entry = EntryBuilder::new(OriginId::of(ORIGIN), 0, DAY_START + seconds);
    signer.sign(&entry.field(1, text.as_bytes().to_vec()))
}

/// The log operator's view: entries' leaf hashes, for checkpoints and proofs.
struct Log {
    identity: TestLog,
    leaves: Vec<Hash>,
}

impl Log {
    fn checkpoint(&self) -> Vec<u8> {
        let checkpoint = Checkpoint {
            origin: self.identity.origin.clone(),
            size: self.leaves.len() as u64,
            root_hash: root(&self.leaves),
            extensions: vec![],
        };
        sign_checkpoint(&checkpoint, &self.identity.name, &self.identity.signer)
    }

    fn request(&self, size_old: u64) -> AddRequest {
        let size_new = self.leaves.len() as u64;
        let proof = if size_old == 0 {
            vec![]
        } else {
            consistency_ranges(size_old, size_new)
                .iter()
                .map(|&(lo, hi)| root(&self.leaves[lo as usize..hi as usize]))
                .collect()
        };
        AddRequest {
            size_old,
            proof,
            checkpoint: self.checkpoint(),
        }
    }
}

fn main() {
    println!("=== Attesting witness: cosign only proven, policy-following growth ===\n");
    let gateway = EntrySigner::ed25519_from_seed(7);
    let policy = policy(&gateway, 256);
    let window = Window {
        not_before: DAY_START,
        not_after: DAY_START + 86_400 - 1,
    };

    let (prove, verifier) = setup();
    let verifier = JoltVerifier::new(verifier).expect("verifier key");
    let key_id: Hash = arbor_proof_file::unhex_hash(verifier.key_id()).expect("hex key id");

    let mut log = Log {
        identity: TestLog::new("example.com/audit-log"),
        leaves: Vec::new(),
    };
    let log_verifier = CheckpointVerifier::new(
        &log.identity.origin,
        vec![log.identity.key()],
        WitnessPolicy::none(),
    )
    .expect("log verifier");
    let keys = WitnessKeys::from_seeds("witness.example/arbor", [9; 32], None).expect("keys");
    let witness = Witness::new(keys, vec![log_verifier], MemoryStore::new())
        .expect("witness")
        .with_attestation(AttestConfig {
            verifier: Box::new(verifier),
            policies: vec![policy.id().0],
            require_proof: vec![log.identity.origin.clone()],
        })
        .expect("attest config");
    println!(
        "Witness attestation key: {}",
        witness.attestation_key().verifier_key().to_vkey().unwrap()
    );
    println!("Allowed policy: {}\n", arbor_examples::hex(&policy.id().0));

    let mut operator = Operator::new(&policy);
    let mut prove_file = |entries: Vec<Vec<u8>>, log: &mut Log| {
        log.leaves
            .extend(entries.iter().map(|e| hash_rfc6962_leaf(e)));
        let proof = operator.prove_batch(&prove, entries, window);
        let file = ProofFile {
            statement: proof.statement,
            verifier_key_id: key_id,
            proof_bytes: proof.proof_bytes,
            policy_bytes: Some(policy.encode()),
            anchor: None,
        };
        // Round-trip through the shared file format, as a real submission does.
        ProofFile::from_json(file.to_json().as_bytes()).expect("proof file parses")
    };

    for (batch, entries) in [
        vec![
            event(&gateway, 100, "read customers/4421"),
            event(&gateway, 200, "export report"),
        ],
        vec![event(&gateway, 300, "read customers/9001")],
    ]
    .into_iter()
    .enumerate()
    {
        let size_old = log.leaves.len() as u64;
        let file = prove_file(entries, &mut log);
        let request = log.request(size_old);
        let body = arbor_witness::attest_request_body(&request, &[file]);
        let response = witness
            .attest_checkpoint(&body, NOW_S)
            .expect("witness attests");
        let response: arbor_witness::AttestResponse =
            serde_json::from_slice(&response).expect("JSON response");
        println!(
            "Batch {}: {} -> {} leaves, witness cosigned and attested:",
            batch + 1,
            size_old,
            log.leaves.len()
        );
        for line in response.attestation.lines() {
            println!("    {line}");
        }
        println!();
    }

    println!("What the witness refuses:");
    let size_old = log.leaves.len() as u64;
    log.leaves.push(hash_rfc6962_leaf(b"unproven entry"));
    let error = witness.add(&log.request(size_old), NOW_S).unwrap_err();
    println!(
        "  growth without a proof: HTTP {} ({error})",
        error.http_status()
    );
    log.leaves.pop();

    let other = policy_with_other_limits(&gateway);
    let mut other_operator = Operator::new(&other);
    let entries = vec![event(&gateway, 400, "read customers/1")];
    // Prove from a fresh chain so the statement cannot link: a policy the
    // witness does not allow is refused before any linking check.
    let proof = other_operator.prove_batch(&prove, entries, window);
    let file = ProofFile {
        statement: proof.statement,
        verifier_key_id: key_id,
        proof_bytes: proof.proof_bytes,
        policy_bytes: Some(other.encode()),
        anchor: None,
    };
    log.leaves.push(hash_rfc6962_leaf(b"other"));
    let error = witness
        .attest(&log.request(size_old), &[file], NOW_S)
        .unwrap_err();
    println!(
        "  a proof under another policy: HTTP {} ({error})",
        error.http_status()
    );
    println!("\n=== Done ===");
}

fn policy_with_other_limits(signer: &EntrySigner) -> Policy {
    policy(signer, 4096)
}
