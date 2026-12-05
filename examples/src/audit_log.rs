//! Audit log: prove that every access event came from an approved service,
//! is well-formed, and is in order, without revealing any event.
//!
//! Access events (who read or exported which customer record) are sensitive:
//! the log is evidence for SOC 2, HIPAA, or GDPR audits, but the events
//! themselves are personal data. The company proves each batch under a policy:
//!
//! - signed by the auth gateway's KMS key (ECDSA P-256) or the admin console's
//!   Ed25519 key, and nothing else, so nobody can inject events. The gateway
//!   signs one manifest per batch (one KMS call, sequence-numbered, so a
//!   batch cannot be dropped or replayed); the console signs each event;
//! - each event has an actor, action, resource, and result within bounds;
//! - timestamps strictly increase, across batches too, so events cannot be
//!   backdated or reordered.
//!
//! The auditor verifies two batches, chaining the root and the hidden state
//! (the last timestamp) from one to the next.
//!
//! # Run
//!
//! ```sh
//! cargo run --release --example audit-log
//! ```
//!
//! Needs the `jolt` CLI to compile the guest. No server is needed.

use arbor_examples::policy::{open, print_statement, setup, Auditor, EntrySigner, Operator};
use arbor_policy::{
    EntryBuilder, FieldKind, FieldRule, ManifestRule, OriginId, Policy, SchemaRule, SignerRule,
    TimeRule, Window,
};

const TAG_ACTOR: u16 = 1;
const TAG_ACTION: u16 = 2;
const TAG_RESOURCE: u16 = 3;
const TAG_RESULT: u16 = 4;
const TAG_CLASSIFICATION: u16 = 5;

/// 2026-12-01T00:00:00Z.
const DAY_START: u64 = 1_796_083_200;
/// The log the policy governs: every signed event and manifest names it.
const ORIGIN: &str = "acme.example/audit-log";

fn policy(signers: &[&EntrySigner]) -> Policy {
    let field = |tag, required, max_len| FieldRule {
        tag,
        required,
        kind: FieldKind::Ascii,
        min_len: 1,
        max_len,
    };
    Policy {
        signer: Some(SignerRule::new(
            signers.iter().map(|s| s.public_key()).collect(),
        )),
        schema: Some(SchemaRule {
            max_entry_bytes: 512,
            allow_unknown: false,
            fields: vec![
                field(TAG_ACTOR, true, 64),
                field(TAG_ACTION, true, 16),
                field(TAG_RESOURCE, true, 128),
                field(TAG_RESULT, true, 8),
                field(TAG_CLASSIFICATION, false, 16),
            ],
        }),
        time: Some(TimeRule { strict: true }),
        ledger: None,
        manifest: Some(ManifestRule { entries_max: 1000 }),
        ..Policy::new(ORIGIN)
    }
}

fn event(
    seconds: u64,
    actor: &str,
    action: &str,
    resource: &str,
    result: &str,
    class: &str,
) -> EntryBuilder {
    // The signer sets the sequence number when it signs.
    EntryBuilder::new(OriginId::of(ORIGIN), 0, DAY_START + seconds)
        .field(TAG_ACTOR, actor.as_bytes().to_vec())
        .field(TAG_ACTION, action.as_bytes().to_vec())
        .field(TAG_RESOURCE, resource.as_bytes().to_vec())
        .field(TAG_RESULT, result.as_bytes().to_vec())
        .field(TAG_CLASSIFICATION, class.as_bytes().to_vec())
}

fn main() {
    println!("=== Audit Log: approved, well-formed, in order, proven privately ===\n");

    let gateway = EntrySigner::p256_from_seed(7);
    let console = EntrySigner::ed25519_from_seed(8);
    let policy = policy(&[&gateway, &console]);
    let window = Window {
        not_before: DAY_START,
        not_after: DAY_START + 86_400 - 1,
    };

    let (prove, verifier) = setup();
    let mut company = Operator::new(&policy);
    let mut auditor = Auditor::new(verifier, &policy, window);
    println!(
        "Policy ID (published to the auditor): {}\n",
        arbor_examples::hex(&policy.id().0)
    );

    println!("Batch 1: morning access events (one gateway manifest, one console event)");
    let mut batch_one = gateway.sign_manifest(
        &policy,
        DAY_START + 33_361,
        &[
            event(
                33_332,
                "user:jane.doe@acme.com",
                "read",
                "customers/CUST-4421/pii",
                "allowed",
                "PII",
            ),
            event(
                33_361,
                "user:bob@acme.com",
                "export",
                "reports/quarterly-revenue",
                "allowed",
                "confidential",
            ),
        ],
    );
    batch_one.extend(open(vec![console.sign(&event(
        33_465,
        "admin:ops@acme.com",
        "delete",
        "customers/CUST-1002",
        "denied",
        "PII",
    ))]));
    let proof_one = company.prove_leaves(&prove, batch_one.clone(), window);
    print_statement(&proof_one);
    auditor.accept(&proof_one).expect("auditor accepts batch 1");
    println!("  Auditor: accepted\n");

    println!("Batch 2: a PII update later that morning (gateway manifest 2)");
    let batch_two = gateway.sign_manifest(
        &policy,
        DAY_START + 36_000,
        &[event(
            36_000,
            "user:jane.doe@acme.com",
            "update",
            "customers/CUST-4421/address",
            "allowed",
            "PII",
        )],
    );
    let proof_two = company.prove_leaves(&prove, batch_two, window);
    print_statement(&proof_two);
    auditor.accept(&proof_two).expect("auditor accepts batch 2");
    println!("  Auditor: accepted; its state_before is batch 1's state_after\n");

    println!("What the company cannot prove:");
    let backdated = gateway.sign(&event(
        33_000,
        "admin:ops@acme.com",
        "read",
        "customers/CUST-1002",
        "allowed",
        "PII",
    ));
    println!(
        "  An event backdated before batch 2: {}",
        company.check(&[backdated], window).unwrap_err()
    );
    let rogue = EntrySigner::p256_from_seed(9);
    let injected = rogue.sign(&event(
        37_000,
        "user:mallory",
        "export",
        "customers/*",
        "allowed",
        "PII",
    ));
    println!(
        "  An event from an unapproved key:  {}",
        company.check(&[injected], window).unwrap_err()
    );
    // After each rejection the gateway asks the log for its last admitted
    // sequence number, so the next message reuses the rejected one.
    let missing_result = gateway.sync(company.state()).sign(
        &EntryBuilder::new(OriginId::of(ORIGIN), 0, DAY_START + 37_100)
            .field(TAG_ACTOR, b"svc".to_vec())
            .field(TAG_ACTION, b"read".to_vec())
            .field(TAG_RESOURCE, b"x".to_vec()),
    );
    println!(
        "  An event without a result:        {}",
        company.check(&[missing_result], window).unwrap_err()
    );
    // A manifest with its second event deleted: the next leaf fills the gap and is caught.
    let mut truncated = gateway.sync(company.state()).sign_manifest(
        &policy,
        DAY_START + 37_300,
        &[
            event(
                37_200,
                "user:bob@acme.com",
                "read",
                "customers/CUST-7001",
                "allowed",
                "PII",
            ),
            event(
                37_250,
                "user:bob@acme.com",
                "export",
                "customers/CUST-7001",
                "allowed",
                "PII",
            ),
            event(
                37_300,
                "user:bob@acme.com",
                "delete",
                "customers/CUST-7001",
                "allowed",
                "PII",
            ),
        ],
    );
    truncated.remove(2);
    truncated.extend(open(vec![console.sign(&event(
        37_400,
        "admin:ops@acme.com",
        "read",
        "customers/CUST-7001",
        "allowed",
        "PII",
    ))]));
    println!(
        "  A signed batch missing an event:   {}",
        company.check_leaves(&truncated, window).unwrap_err()
    );
    // F1 in docs/soundness.md: the console's signed event from batch 1 again.
    println!(
        "  Batch 1's console event, again:   {}",
        company.check_leaves(&batch_one[3..], window).unwrap_err()
    );
    // F3: the same event copied into another company's log, same keys.
    let elsewhere = Operator::new(&Policy {
        origin: "other.example/audit-log".into(),
        ..policy.clone()
    });
    println!(
        "  That event in another log:         {}",
        elsewhere.check_leaves(&batch_one[3..], window).unwrap_err()
    );
    println!();
    println!("The auditor now knows every event came from an approved service, was");
    println!("well-formed, and was logged in order, and has seen none of them.");
}
