//! Writes the seed corpus: valid inputs for every target, so fuzzing starts
//! from the decoders' accepting paths instead of random bytes.
//!
//! ```sh
//! cargo run --manifest-path fuzz/Cargo.toml --example seeds -- fuzz/corpus
//! ```

use std::path::Path;

use arbor_core::{
    AppendStatement, AppendWitness, BatchTree, CommittedEntry, CompactRange, EntriesNew,
    PolicyWitness,
};
use arbor_disclosure::{
    BalanceBound, BalanceWitness, DisclosureInput, DisclosureWitness, Filter, LedgerMatch,
    QueryPolicy, RangeWitness,
};
use arbor_policy::rules::ledger::{encode_postings, Posting, Side};
use arbor_policy::transition::build_transition;
use arbor_policy::{
    build_manifest, open_for_batch, EntryBuilder, LedgerRule, ManifestRule, OriginId, PartialState,
    Policy, SchemaRule, SignerKey, SignerRule, State, TimeRule, Window,
};
use arbor_proof_file::{DisclosureFile, ProofFile, ReceiptFile};
use ed25519_dalek::{Signer, SigningKey};

const POSTINGS_TAG: u16 = 3;
const ACCOUNTS: u64 = 12;
const ORIGIN: &str = "fuzz.arbor/log";

fn main() {
    let dir = std::env::args().nth(1).expect("corpus directory");
    let dir = Path::new(&dir);
    let key = SigningKey::from_bytes(&[7; 32]);
    let signer = key.verifying_key().to_bytes();
    let sign = |m: &[u8]| key.sign(m).to_bytes();

    let ledger = Policy {
        ledger: Some(LedgerRule {
            postings_tag: POSTINGS_TAG,
            issuers: vec![],
        }),
        ..Policy::new(ORIGIN)
    };
    let signed = Policy {
        signer: Some(SignerRule::new(vec![SignerKey::Ed25519(signer)])),
        time: Some(TimeRule { strict: true }),
        manifest: Some(ManifestRule { entries_max: 4 }),
        ..ledger.clone()
    };
    let schema = Policy {
        schema: Some(SchemaRule {
            max_entry_bytes: 4096,
            allow_unknown: true,
            fields: vec![],
        }),
        time: Some(TimeRule { strict: false }),
        ..Policy::new(ORIGIN)
    };
    let mut state = State::default();
    for account in 0..ACCOUNTS {
        state.set_balance(account, 100).unwrap();
    }
    // Transfer `t` is the signer's `t`th signed message; covered ones carry 0.
    let transfer_in = |origin: &str, t: u64, covered: bool| {
        let postings = encode_postings(&[
            Posting {
                account: t % ACCOUNTS,
                side: Side::Debit,
                amount: 1,
            },
            Posting {
                account: (t * 5 + 1) % ACCOUNTS,
                side: Side::Credit,
                amount: 1,
            },
        ]);
        let seq = if covered { 0 } else { t };
        let builder = EntryBuilder::new(OriginId::of(origin), seq, t).field(POSTINGS_TAG, postings);
        if covered {
            builder.build(&signer, |_| [0; 64])
        } else {
            builder.build(&signer, |m| sign(m))
        }
    };
    let transfer = |t: u64, covered: bool| transfer_in(ORIGIN, t, covered);
    let committed = |entries: Vec<Vec<u8>>| {
        entries
            .into_iter()
            .enumerate()
            .map(|(i, entry)| CommittedEntry {
                nonce: [i as u8 + 1; 32],
                entry,
            })
            .collect::<Vec<_>>()
    };

    // Ledger transfers, and signed manifests over transfers.
    let transfers = committed((1..=6).map(|t| transfer(t, false)).collect());
    let covered = committed((1..=3).map(|t| transfer(t, true)).collect());
    let digest: Vec<_> = covered.iter().map(CommittedEntry::leaf).collect();
    let manifest = build_manifest(
        &signed.origin_id(),
        &signed.id(),
        &signer,
        1,
        3,
        &digest,
        |m| sign(m),
    );
    let mut manifested = committed(vec![manifest.clone()]);
    manifested.extend(covered);
    let schema_entries = committed(
        (1..=3)
            .map(|t| EntryBuilder::new(OriginId::of(ORIGIN), t, t).build(&signer, |m| sign(m)))
            .collect(),
    );
    // Replays the policy must reject: a transfer appended twice (F1), and
    // transfers signed for another log (F3).
    let mut doubled = transfers.clone();
    doubled.push(doubled[2].clone());
    let foreign = committed(
        (1..=3)
            .map(|t| transfer_in("other.arbor/log", t, false))
            .collect(),
    );
    let transition = build_transition(
        &ledger.origin_id(),
        5,
        &ledger.id(),
        &schema.encode(),
        5,
        |_| vec![([1; 32], [2; 64])],
    );

    let mut tree = CompactRange::new();
    for i in 0..5u8 {
        tree.append(&[i]);
    }
    let witness = |entries_new: EntriesNew, policy: Option<(&Policy, Vec<u8>)>| AppendWitness {
        frontier_old: tree.frontier().to_vec(),
        tree_size_old: tree.size(),
        entries_new,
        policy: policy.map(|(policy, state_before)| PolicyWitness {
            policy_bytes: policy.encode(),
            state_before,
            salt_before: [1; 32],
            salt_after: [2; 32],
            window_not_before: 0,
            window_not_after: 1000,
        }),
    };
    let witnesses = [
        witness(
            EntriesNew::Plain(vec![b"a".to_vec(), vec![7; 70], vec![]]),
            None,
        ),
        witness(EntriesNew::Committed(transfers.clone()), None),
        witness(
            EntriesNew::Committed(transfers.clone()),
            Some((&ledger, state.encode())),
        ),
        witness(
            EntriesNew::Committed(manifested.clone()),
            Some((&signed, state.encode())),
        ),
        witness(
            EntriesNew::Committed(transfers.clone()),
            Some((&signed, state.encode())),
        ),
        witness(
            EntriesNew::Committed(doubled),
            Some((&signed, state.encode())),
        ),
        witness(
            EntriesNew::Committed(foreign),
            Some((&signed, state.encode())),
        ),
        witness(
            EntriesNew::Committed(schema_entries),
            Some((&schema, State::default().encode())),
        ),
    ];
    for (i, w) in witnesses.iter().enumerate() {
        write(dir, "append_witness", i, &postcard::to_allocvec(w).unwrap());
    }

    let partial = open_for_batch(&ledger.encode(), &state, Window::ANY, &transfers).unwrap();
    write(
        dir,
        "policy_state",
        0,
        &[[0].as_slice(), &state.encode()].concat(),
    );
    write(
        dir,
        "policy_state",
        1,
        &[[1].as_slice(), &partial.encode()].concat(),
    );
    write(
        dir,
        "policy_state",
        2,
        &[[2].as_slice(), &State::default().encode()].concat(),
    );
    write(
        dir,
        "policy_state",
        3,
        &[[3].as_slice(), &PartialState::open(&state, &[3]).encode()].concat(),
    );

    // F6 (docs/soundness.md), in the current partial-state encoding: one
    // account in the state, onboarded per the counts, while the opened
    // account is present but not onboarded. Decode must refuse it; before
    // the fix, flipping the opened account's flag broke
    // `counterparty_count <= account_count` and panicked. Its neighbor,
    // with room for the unopened onboarded account, decodes, so the fuzzer
    // reaches the flip from there.
    let mut one = State::default();
    one.set_balance(5, 10).unwrap();
    let f6 = |account_count: u32| {
        let mut bytes = PartialState::open(&one, &[5]).encode();
        // "arbor/p4", then the meta: magic, has_timestamp, last_timestamp,
        // account_count u32, counterparty_count u32.
        let at = 8 + 8 + 1 + 8;
        assert_eq!(bytes[at..at + 8], [1, 0, 0, 0, 0, 0, 0, 0]);
        bytes[at..at + 4].copy_from_slice(&account_count.to_le_bytes());
        bytes[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes());
        [[1].as_slice(), &bytes].concat()
    };
    assert!(PartialState::decode(&f6(1)[1..]).is_err());
    assert!(PartialState::decode(&f6(2)[1..]).is_ok());
    let regression = dir.join("policy_state");
    std::fs::write(regression.join("regression-partial-counts"), f6(1)).unwrap();
    std::fs::write(regression.join("regression-partial-counts-room"), f6(2)).unwrap();

    for (i, policy) in [&ledger, &signed, &schema, &Policy::new(ORIGIN)]
        .into_iter()
        .enumerate()
    {
        write(dir, "policy", i, &policy.encode());
    }
    write(dir, "leaves", 0, &transfer(9, false));
    write(dir, "leaves", 1, &manifest);
    write(dir, "leaves", 2, &transition);

    let unrestricted = QueryPolicy::UNRESTRICTED.encode();
    write(dir, "query_policy", 0, &unrestricted);
    let range = RangeWitness {
        range: witness(EntriesNew::Committed(transfers.clone()), None),
        filter: Filter {
            ledger: Some(LedgerMatch {
                postings_tag: POSTINGS_TAG,
                account: Some(2),
            }),
            ..Filter::ANY
        },
    };
    let inputs = [
        DisclosureWitness::Balance(BalanceWitness {
            state: state.encode(),
            salt: [3; 32],
            account: 4,
            bound: BalanceBound::AtLeast(50),
        }),
        DisclosureWitness::Balance(BalanceWitness {
            state: PartialState::open(&state, &[4]).encode(),
            salt: [3; 32],
            account: 4,
            bound: BalanceBound::Exact(100),
        }),
        DisclosureWitness::Range(range),
    ];
    for (i, witness) in inputs.into_iter().enumerate() {
        let input = DisclosureInput {
            query_policy: unrestricted.clone(),
            witness,
        };
        let statement = arbor_disclosure::disclose(&input).expect("seed discloses");
        write(
            dir,
            "disclosure_input",
            i,
            &postcard::to_allocvec(&input).unwrap(),
        );
        let file = DisclosureFile {
            statement,
            disclosure_key_id: [4; 32],
            append_key_id: [5; 32],
            proof_bytes: vec![1, 2, 3],
        };
        write(dir, "files", 10 + i, file.to_json().as_bytes());
    }

    let w = &witnesses[2];
    let statement: AppendStatement = arbor_core::apply_append(w).unwrap();
    let file = ProofFile {
        statement,
        verifier_key_id: [6; 32],
        proof_bytes: vec![9; 40],
        policy_bytes: Some(ledger.encode()),
        anchor: None,
    };
    write(dir, "files", 0, file.to_json().as_bytes());
    let receipt = BatchTree::new(w).receipt(&statement, 6).unwrap();
    let EntriesNew::Committed(entries) = &w.entries_new else {
        unreachable!()
    };
    let receipt = ReceiptFile {
        statement,
        leaf_index: 6,
        inclusion: receipt.inclusion.hashes,
        entry: entries[1].entry.clone(),
        nonce: receipt.nonce,
    };
    write(dir, "files", 1, receipt.to_json().as_bytes());
}

fn write(dir: &Path, target: &str, index: usize, bytes: &[u8]) {
    let dir = dir.join(target);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("seed-{index:02}")), bytes).unwrap();
}
