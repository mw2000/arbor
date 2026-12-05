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
//! Then the policy evolves without a new chain. The teller's key leaks, and
//! two of three board members revoke it at once, at a leaf of the log. They
//! announce a new teller key and a $30,000 limit, which can take effect only
//! an hour later, so the auditor sees it coming. After the hour the change is
//! activated and the new teller moves $25,000. The auditor follows every
//! switch and prints the policy history.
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
use arbor_policy::transition::build_transition;
use arbor_policy::{
    ApprovalRule, CounterpartyRule, EntryBuilder, FieldKind, FieldRule, GovernanceRule, LedgerRule,
    LimitRule, ManifestRule, OriginId, Policy, SchemaRule, SignerKey, SignerRule, TimeRule, Window,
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
/// The log the policy governs: every signed entry and manifest names it.
const ORIGIN: &str = "bank-a.example/ledger";

/// The treasury manager approves; compliance onboards accounts.
/// Least time between the board announcing a loosening and its taking effect.
const BOARD_DELAY: u64 = 3_600;

struct Roles<'a> {
    treasury: &'a EntrySigner,
    compliance: &'a EntrySigner,
    /// Two of three sign every policy change.
    board: [&'a EntrySigner; 3],
}

fn bank_policy(signers: &[&EntrySigner], roles: &Roles, signer_limit: u64) -> Policy {
    let (treasury, compliance) = (roles.treasury, roles.compliance);
    let mut board: Vec<SignerKey> = roles.board.iter().map(|b| b.public_key()).collect();
    board.sort_by_key(SignerKey::id);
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
        origin: ORIGIN.into(),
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
            entry_max: signer_limit,
            period: 86_400,
            period_max: signer_limit,
        }),
        counterparty: Some(CounterpartyRule {
            onboarding_tag: TAG_ONBOARDING,
            admins: vec![compliance.public_key().id()],
        }),
        governance: Some(GovernanceRule {
            admins: board,
            quorum: 2,
            delay: BOARD_DELAY,
        }),
    }
}

fn onboard(seconds: u64, reference: &str, accounts: &[u64]) -> EntryBuilder {
    let changes: Vec<(u64, bool)> = accounts.iter().map(|&a| (a, true)).collect();
    EntryBuilder::new(OriginId::of(ORIGIN), 0, DAY_START + seconds)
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
    // The signer sets the sequence number when it signs (0 under a manifest).
    EntryBuilder::new(OriginId::of(ORIGIN), 0, DAY_START + seconds)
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
    let board = [20, 21, 22].map(EntrySigner::ed25519_from_seed);
    let roles = Roles {
        treasury: &treasury,
        compliance: &compliance,
        board: [&board[0], &board[1], &board[2]],
    };
    let policy = bank_policy(&[&hsm, &teller], &roles, SIGNER_LIMIT);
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
    // After each rejection the signer asks the log for its last admitted
    // sequence number, so its next message reuses the rejected one.
    let mut slipped = hsm.sync(bank.state()).sign_manifest(
        &policy,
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
        bank.check(
            &[teller.sync(bank.state()).sign(&big_deposit(40_300))],
            window
        )
        .unwrap_err()
    );
    let self_approved =
        teller.approve(big_deposit(40_400), TAG_APPROVAL, teller.sync(bank.state()));
    println!(
        "  The teller approving its own:     {}",
        bank.check(&[teller.sign(&self_approved)], window)
            .unwrap_err()
    );
    // The teller moved $1,500 + $15,000 today; $4,000 more breaks its $20,000 day.
    let over_day = transfer(41_000, "TXN-00009", "Transfer", BOB, ALICE, 400_000);
    println!(
        "  The teller past its daily limit:  {}",
        bank.check(&[teller.sync(bank.state()).sign(&over_day)], window)
            .unwrap_err()
    );
    let to_mallory = transfer(41_100, "TXN-00010", "Consulting", BOB, MALLORY, 10_000);
    println!(
        "  Paying an account never onboarded: {}",
        bank.check(&[teller.sync(bank.state()).sign(&to_mallory)], window)
            .unwrap_err()
    );
    println!(
        "  The teller onboarding it itself:  {}",
        bank.check(
            &[teller
                .sync(bank.state())
                .sign(&onboard(41_200, "KYC-0002", &[MALLORY]))],
            window
        )
        .unwrap_err()
    );
    // F1 in docs/soundness.md: on a ledger, a replayed transfer is a double payment.
    println!(
        "  The teller's wire, appended again: {}",
        bank.check_leaves(&batch_one[4..], window).unwrap_err()
    );
    // F3: the same signed wire copied into another bank's log, same keys.
    let other_bank = Operator::new(&Policy {
        origin: "bank-b.example/ledger".into(),
        ..policy.clone()
    });
    println!(
        "  That wire sent to another bank:   {}",
        other_bank
            .check_leaves(&batch_one[4..], window)
            .unwrap_err()
    );
    println!(
        "  Replaying batch 1 to the auditor: {}",
        auditor.accept(&proof_one).unwrap_err()
    );
    for signer in [&hsm, &teller, &compliance] {
        signer.sync(bank.state());
    }
    println!();

    println!("Batch 4: the teller's key leaks; two board members revoke it at once");
    let revoked = bank_policy(&[&hsm], &roles, SIGNER_LIMIT);
    let transition =
        |seconds: u64, from: &Policy, to: &Policy, effective: u64, signers: &[&EntrySigner]| {
            build_transition(
                &from.origin_id(),
                DAY_START + seconds,
                &from.id(),
                &to.encode(),
                DAY_START + effective,
                |message| signers.iter().map(|s| s.sign_admin(message)).collect(),
            )
        };
    let revoke = transition(42_000, &policy, &revoked, 42_000, &[&board[0], &board[1]]);
    let after_revoke = hsm.sign(&transfer(
        42_100,
        "TXN-00011",
        "Supplies",
        BOB,
        VENDOR,
        10_000,
    ));
    let proof_four = bank.prove_batch(&prove, vec![revoke, after_revoke], window);
    print_statement(&proof_four);
    auditor
        .accept(&proof_four)
        .expect("auditor accepts batch 4");
    println!("  Auditor: accepted\n");

    println!("Batch 5: the board announces a new teller key and a $30,000 limit, in one hour");
    let teller_new = EntrySigner::ed25519_from_seed(5);
    let rotated = bank_policy(&[&hsm, &teller_new], &roles, 3_000_000);
    let announce = transition(
        42_600,
        &revoked,
        &rotated,
        42_600 + BOARD_DELAY,
        &[&board[1], &board[2]],
    );
    let proof_five = bank.prove_batch(&prove, vec![announce], window);
    print_statement(&proof_five);
    auditor
        .accept(&proof_five)
        .expect("auditor accepts batch 5");
    println!("  Auditor: accepted; the change is public before it takes effect\n");

    println!("What the board cannot do:");
    let wire = |seconds| {
        let deposit = transfer(
            seconds,
            "TXN-00012",
            "Wire deposit",
            EXTERNAL,
            ALICE,
            2_500_000,
        );
        teller.sign(&treasury.approve(deposit, TAG_APPROVAL, &teller))
    };
    println!(
        "  The leaked teller key, revoked:    {}",
        bank.check(&[wire(42_700)], window).unwrap_err()
    );
    let rushed = bank_policy(&[&hsm, &teller_new], &roles, 3_100_000);
    println!(
        "  Raise a limit without the delay:   {}",
        bank.check(
            &[transition(
                42_800,
                &revoked,
                &rushed,
                42_800,
                &[&board[0], &board[1]]
            )],
            window
        )
        .unwrap_err()
    );
    println!(
        "  Change policy with one signature:  {}",
        bank.check(
            &[transition(
                42_900,
                &revoked,
                &rushed,
                42_900 + BOARD_DELAY,
                &[&board[0]]
            )],
            window
        )
        .unwrap_err()
    );
    let activate = |seconds| transition(seconds, &revoked, &rotated, 42_600 + BOARD_DELAY, &[]);
    println!(
        "  Activate a second early:           {}",
        bank.check(&[activate(42_600 + BOARD_DELAY - 1)], window)
            .unwrap_err()
    );
    println!();

    println!(
        "Batch 6: the change takes effect; the new teller moves $25,000, approved by treasury"
    );
    let new_wire = {
        let deposit = transfer(
            46_300,
            "TXN-00013",
            "Wire deposit",
            EXTERNAL,
            ALICE,
            2_500_000,
        );
        teller_new.sign(&treasury.approve(deposit, TAG_APPROVAL, &teller_new))
    };
    let proof_six = bank.prove_batch(
        &prove,
        vec![activate(42_600 + BOARD_DELAY), new_wire],
        window,
    );
    print_statement(&proof_six);
    auditor.accept(&proof_six).expect("auditor accepts batch 6");
    println!("  Auditor: accepted\n");

    println!("Policy history the auditor proved:");
    println!("  leaf    0: {}", arbor_examples::hex(&policy.id().0));
    for change in auditor.history() {
        println!(
            "  leaf {:>4}: {}",
            change.leaf_index,
            arbor_examples::hex(&change.to)
        );
    }
    println!();
    println!("The auditor now knows every transaction in all six batches was signed by a");
    println!("key allowed at that leaf, balanced, left no customer account negative, had a");
    println!("second approver above $10,000, stayed within each signer's limits, and paid");
    println!("only onboarded accounts, and that every policy change was signed by the");
    println!("board. It has seen no transaction, amount, or balance.");
}
