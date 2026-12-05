//! Bank ledger: prove that every transaction was signed and balanced, without
//! revealing any transaction.
//!
//! The payments HSM (ECDSA P-256) signs one manifest per batch: a single
//! signature over the commitments of every transaction it covers, with a
//! sequence number so no batch can be replayed or dropped. A teller signs
//! each transaction with an Ed25519 key. The bank appends both to a private
//! log and proves each batch with the Jolt guest under a policy:
//!
//! - signed by an allowlisted key, directly or through a signed manifest,
//! - well-formed (memo, reference, and postings within bounds),
//! - timestamps strictly increasing inside the batch window,
//! - debits equal credits, and no customer account goes negative,
//! - controls: wires above $10,000 need a treasury approval from someone other
//!   than the initiator; each signer moves at most $20,000 per transaction and
//!   per day; and money moves only to accounts compliance has onboarded.
//!
//! The auditor receives only the proofs. It checks each one against the root
//! and policy-state commitment it already trusts, so the second batch must
//! continue from the first batch's (hidden) balances. Then the bank tries to
//! log an overdraft, a forged deposit, a transfer slipped into a signed
//! manifest, a replayed manifest, an unapproved or self-approved wire, a
//! breach of a teller's limits, and a payment to an account nobody onboarded;
//! none can be proven.
//!
//! # Run
//!
//! ```sh
//! cargo run --release --example bank-ledger
//! ```
//!
//! Needs the `jolt` CLI to compile the guest (see `etc/docker/Dockerfile`).
//! No Trillian or Arbor server is needed: proving runs in process.

use arbor_examples::policy::{open, print_statement, setup, Auditor, EntrySigner, Operator};
use arbor_policy::rules::controls::encode_onboarding;
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::{
    ApprovalRule, CounterpartyRule, EntryBuilder, FieldKind, FieldRule, LedgerRule, LimitRule,
    ManifestRule, Policy, SchemaRule, SignerRule, TimeRule, Window,
};

const TAG_MEMO: u16 = 1;
const TAG_REFERENCE: u16 = 2;
const TAG_POSTINGS: u16 = 3;
const TAG_ONBOARDING: u16 = 4;
/// The approval is always the last field, so its tag is the largest.
const TAG_APPROVAL: u16 = 9;

/// Wires above $10,000 need a second person.
const APPROVAL_THRESHOLD: u64 = 1_000_000;
/// Each signer moves at most $20,000 per transaction and per day.
const SIGNER_LIMIT: u64 = 2_000_000;

/// The bank's cash account: deposits from outside enter the ledger through
/// it, so it is the only account allowed to go negative.
const EXTERNAL: u64 = 0;
const ALICE: u64 = 1001;
const BOB: u64 = 2044;
const VENDOR: u64 = 5500;
/// Never onboarded by compliance.
const MALLORY: u64 = 6666;

/// 2026-12-01T00:00:00Z, the start of this demo's window.
const DAY_START: u64 = 1_796_083_200;

/// The treasury manager approves; compliance onboards accounts.
fn policy(signers: &[&EntrySigner], treasury: &EntrySigner, compliance: &EntrySigner) -> Policy {
    let ascii = |tag, max_len| FieldRule {
        tag,
        required: true,
        kind: FieldKind::Ascii,
        min_len: 1,
        max_len,
    };
    let bytes = |tag, min_len, max_len| FieldRule {
        tag,
        required: false,
        kind: FieldKind::Bytes,
        min_len,
        max_len,
    };
    Policy {
        signer: Some(SignerRule::new(
            signers
                .iter()
                .chain([&treasury, &compliance])
                .map(|s| s.public_key())
                .collect(),
        )),
        schema: Some(SchemaRule {
            max_entry_bytes: 1024,
            allow_unknown: false,
            fields: vec![
                ascii(TAG_MEMO, 64),
                ascii(TAG_REFERENCE, 32),
                // Optional only for onboarding entries: the ledger rule
                // still requires postings on every other entry.
                bytes(TAG_POSTINGS, 1, 1 + 16 * 17),
                bytes(TAG_ONBOARDING, 1 + 9, 1 + 16 * 9),
                bytes(TAG_APPROVAL, 96, 96),
            ],
        }),
        time: Some(TimeRule { strict: true }),
        ledger: Some(LedgerRule {
            postings_tag: TAG_POSTINGS,
            issuers: vec![EXTERNAL],
        }),
        manifest: Some(ManifestRule { entries_max: 1000 }),
        approval: Some(ApprovalRule {
            threshold: APPROVAL_THRESHOLD,
            approval_tag: TAG_APPROVAL,
            approvers: vec![treasury.public_key().id()],
        }),
        limit: Some(LimitRule {
            entry_max: SIGNER_LIMIT,
            period: 86_400,
            period_max: SIGNER_LIMIT,
        }),
        counterparty: Some(CounterpartyRule {
            onboarding_tag: TAG_ONBOARDING,
            admins: vec![compliance.public_key().id()],
        }),
    }
}

fn onboard(seconds: u64, reference: &str, accounts: &[u64]) -> EntryBuilder {
    let changes: Vec<(u64, bool)> = accounts.iter().map(|&a| (a, true)).collect();
    EntryBuilder::new(DAY_START + seconds)
        .field(TAG_MEMO, b"KYC complete".to_vec())
        .field(TAG_REFERENCE, reference.as_bytes().to_vec())
        .field(TAG_ONBOARDING, encode_onboarding(&changes))
}

fn transfer(
    seconds: u64,
    reference: &str,
    memo: &str,
    from: u64,
    to: u64,
    cents: u64,
) -> EntryBuilder {
    EntryBuilder::new(DAY_START + seconds)
        .field(TAG_MEMO, memo.as_bytes().to_vec())
        .field(TAG_REFERENCE, reference.as_bytes().to_vec())
        .field(
            TAG_POSTINGS,
            encode_postings(&[
                Posting {
                    account: from,
                    side: Side::Debit,
                    amount: cents,
                },
                Posting {
                    account: to,
                    side: Side::Credit,
                    amount: cents,
                },
            ]),
        )
}

fn main() {
    println!("=== Bank Ledger: signed and balanced, proven privately ===\n");

    let hsm = EntrySigner::p256_from_seed(1);
    let teller = EntrySigner::ed25519_from_seed(2);
    let treasury = EntrySigner::ed25519_from_seed(3);
    let compliance = EntrySigner::ed25519_from_seed(4);
    let policy = policy(&[&hsm, &teller], &treasury, &compliance);
    let window = Window {
        not_before: DAY_START,
        not_after: DAY_START + 86_400 - 1,
    };

    let (prove, verifier) = setup();
    let mut bank = Operator::new(&policy);
    let mut auditor = Auditor::new(verifier, &policy, window);
    println!(
        "Policy ID (published to the auditor): {}\n",
        arbor_examples::hex(&policy.id().0)
    );

    println!("Batch 1: compliance onboards three accounts; the HSM signs one manifest over two");
    println!("payroll deposits; a teller signs a wire");
    let mut batch_one = open(vec![compliance.sign(&onboard(
        32_000,
        "KYC-0001",
        &[ALICE, BOB, VENDOR],
    ))]);
    batch_one.extend(hsm.sign_manifest(
        &policy,
        1,
        DAY_START + 32_700,
        &[
            transfer(
                32_400,
                "TXN-00001",
                "Payroll deposit",
                EXTERNAL,
                ALICE,
                500_000,
            ),
            transfer(
                32_700,
                "TXN-00002",
                "Payroll deposit",
                EXTERNAL,
                BOB,
                320_000,
            ),
        ],
    ));
    batch_one.extend(open(vec![teller.sign(&transfer(
        33_000,
        "TXN-00003",
        "Invoice #1028 payment",
        ALICE,
        BOB,
        150_000,
    ))]));
    let proof_one = bank.prove_leaves(&prove, batch_one.clone(), window);
    print_statement(&proof_one);
    auditor.accept(&proof_one).expect("auditor accepts batch 1");
    println!("  Auditor: accepted\n");

    println!("Batch 2: Bob pays a vendor out of the balance batch 1 created (HSM manifest 2)");
    let batch_two = hsm.sign_manifest(
        &policy,
        2,
        DAY_START + 37_800,
        &[transfer(
            37_800,
            "TXN-00004",
            "Vendor payment - Q4 supplies",
            BOB,
            VENDOR,
            400_000,
        )],
    );
    let proof_two = bank.prove_leaves(&prove, batch_two, window);
    print_statement(&proof_two);
    auditor.accept(&proof_two).expect("auditor accepts batch 2");
    println!("  Auditor: accepted; its state_before is batch 1's state_after\n");

    println!("Batch 3: a $15,000 deposit, initiated by the teller, approved by treasury");
    let big_deposit = |seconds| {
        transfer(
            seconds,
            "TXN-00008",
            "Wire deposit",
            EXTERNAL,
            BOB,
            1_500_000,
        )
    };
    let approved = treasury.approve(big_deposit(38_400), TAG_APPROVAL, &teller);
    let proof_three = bank.prove_batch(&prove, vec![teller.sign(&approved)], window);
    print_statement(&proof_three);
    auditor
        .accept(&proof_three)
        .expect("auditor accepts batch 3");
    println!("  Auditor: accepted\n");

    println!("Private balances the bank holds (never sent to the auditor):");
    for (account, cents) in bank.state().balances() {
        println!("  account {account:>5}: {:>10.2}", *cents as f64 / 100.0);
    }
    println!();

    println!("What the bank cannot prove:");
    let overdraft = hsm.sign(&transfer(
        40_000,
        "TXN-00005",
        "Overdraft",
        ALICE,
        VENDOR,
        1_000_000,
    ));
    println!(
        "  Alice spends more than she has: {}",
        bank.check(&[overdraft], window).unwrap_err()
    );
    let mut forged = teller.sign(&transfer(
        40_100,
        "TXN-00006",
        "Payroll deposit",
        EXTERNAL,
        ALICE,
        9_900,
    ));
    let amount_at = forged.len() - 64 - 8;
    forged[amount_at] ^= 0x10; // Change the credited amount after signing.
    println!(
        "  A deposit altered after signing:  {}",
        bank.check(&[forged], window).unwrap_err()
    );
    let mut slipped = hsm.sign_manifest(
        &policy,
        3,
        DAY_START + 40_200,
        &[transfer(
            40_200,
            "TXN-00007",
            "Payroll deposit",
            EXTERNAL,
            ALICE,
            1_000,
        )],
    );
    // Swap the covered deposit for a larger one the HSM never saw.
    slipped[1] = open(vec![transfer(
        40_200,
        "TXN-00007",
        "Payroll deposit",
        EXTERNAL,
        ALICE,
        1_000_000,
    )
    .build(&hsm.public_key().id(), |_| [0; 64])])
    .remove(0);
    println!(
        "  A deposit swapped into a manifest: {}",
        bank.check_leaves(&slipped, window).unwrap_err()
    );
    println!(
        "  Re-appending HSM manifest 1:      {}",
        bank.check_leaves(&batch_one[1..4], window).unwrap_err()
    );
    println!(
        "  A $15,000 wire nobody approved:   {}",
        bank.check(&[teller.sign(&big_deposit(40_300))], window)
            .unwrap_err()
    );
    let self_approved = teller.approve(big_deposit(40_400), TAG_APPROVAL, &teller);
    println!(
        "  The teller approving its own:     {}",
        bank.check(&[teller.sign(&self_approved)], window)
            .unwrap_err()
    );
    // The teller moved $1,500 + $15,000 today; $4,000 more breaks its $20,000 day.
    let over_day = transfer(41_000, "TXN-00009", "Transfer", BOB, ALICE, 400_000);
    println!(
        "  The teller past its daily limit:  {}",
        bank.check(&[teller.sign(&over_day)], window).unwrap_err()
    );
    let to_mallory = transfer(41_100, "TXN-00010", "Consulting", BOB, MALLORY, 10_000);
    println!(
        "  Paying an account never onboarded: {}",
        bank.check(&[teller.sign(&to_mallory)], window).unwrap_err()
    );
    println!(
        "  The teller onboarding it itself:  {}",
        bank.check(
            &[teller.sign(&onboard(41_200, "KYC-0002", &[MALLORY]))],
            window
        )
        .unwrap_err()
    );
    println!(
        "  Replaying batch 1 to the auditor: {}",
        auditor.accept(&proof_one).unwrap_err()
    );
    println!();
    println!("The auditor now knows every transaction in all three batches was signed by");
    println!("an allowed key, balanced, left no customer account negative, had a second");
    println!("approver above $10,000, stayed within each signer's limits, and paid only");
    println!("onboarded accounts. It has seen no transaction, amount, or balance.");
}
