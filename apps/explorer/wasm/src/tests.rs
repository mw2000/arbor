//! Native tests of the browser checks. Each one names the wrong answer it guards against.

use arbor_core::{
    hash_rfc6962_leaf, AppendStatement, AppendWitness, BatchTree, CommittedEntry, EntriesNew,
    LeafMode, PolicyStatement, APPEND_STATEMENT_VERSION,
};
use arbor_tiles::testing::{cosign, root, sign_checkpoint, signing_key, TestLog};
use arbor_tiles::tree::consistency_ranges;
use arbor_tiles::{Checkpoint, VerifierKey};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ed25519_dalek::Signer as _;
use serde_json::{json, Value};

use crate::handle;

const ORIGIN: &str = "example.com/explorer-test";
const NOW_S: u64 = 1_796_169_600;

fn call(request: Value) -> Value {
    serde_json::from_str(&handle(request.to_string().as_bytes())).unwrap()
}

fn log() -> TestLog {
    TestLog::new(ORIGIN)
}

fn witness_vkey(seed: u8, name: &str) -> String {
    VerifierKey::cosignature_ed25519(name, signing_key(seed).verifying_key().to_bytes())
        .unwrap()
        .to_vkey()
        .unwrap()
}

fn note_for(leaves: &[Vec<u8>]) -> (Checkpoint, Vec<u8>) {
    let hashes: Vec<_> = leaves.iter().map(|l| hash_rfc6962_leaf(l)).collect();
    let checkpoint = Checkpoint {
        origin: ORIGIN.into(),
        size: leaves.len() as u64,
        root_hash: root(&hashes),
        extensions: vec![],
    };
    let log = log();
    let note = sign_checkpoint(&checkpoint, &log.name, &log.signer);
    (checkpoint, note)
}

fn trust(witnesses: &[String], quorum: usize) -> Value {
    json!({ "log_vkey": log().key().to_vkey().unwrap(), "witness_vkeys": witnesses, "quorum": quorum })
}

#[test]
fn checkpoint_quorum_counts_only_trusted_witnesses() {
    let leaves: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i]).collect();
    let (_, note) = note_for(&leaves);
    let one = cosign(&note, "w1", &signing_key(7), NOW_S - 10);
    // A cosignature by a key the reader does not trust must not count.
    let stranger = cosign(&one, "w2", &signing_key(9), NOW_S - 10);
    let witnesses = [witness_vkey(7, "w1"), witness_vkey(8, "w2")];
    let check = |note: &[u8], quorum: usize| {
        call(
            json!({ "op": "checkpoint", "trust": trust(&witnesses, quorum),
                     "note": String::from_utf8(note.to_vec()).unwrap(), "now_s": NOW_S }),
        )
    };

    let report = check(&stranger, 1);
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["cosigned"], 1);
    assert_eq!(report["size"], 5);
    let roles: Vec<&str> = report["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["log", "witness", "unknown"]);
    assert_eq!(check(&stranger, 2)["ok"], false);

    // A cosignature from the future is rejected.
    let future = cosign(&note, "w1", &signing_key(7), NOW_S + 10);
    assert_eq!(check(&future, 1)["ok"], false);
}

#[test]
fn checkpoint_from_another_log_key_fails() {
    let leaves = vec![b"a".to_vec()];
    let (checkpoint, _) = note_for(&leaves);
    let forged = sign_checkpoint(&checkpoint, ORIGIN, &signing_key(2));
    let report = call(json!({ "op": "checkpoint", "trust": trust(&[], 0),
                              "note": String::from_utf8(forged).unwrap() }));
    assert_eq!(report["ok"], false);
    assert_eq!(report["size"], 1, "the note is still described");
}

fn statement(old: u64, new: u64, mode: LeafMode, state: (u8, u8)) -> AppendStatement {
    let leaves = |n: u64| {
        (0..n)
            .map(|i| hash_rfc6962_leaf(&i.to_be_bytes()))
            .collect::<Vec<_>>()
    };
    let genesis = arbor_policy::State::genesis_commitment().0;
    let state_hash = |s: u8| if s == 0 { genesis } else { [s; 32] };
    AppendStatement {
        version: APPEND_STATEMENT_VERSION,
        root_old: root(&leaves(old)),
        root_new: root(&leaves(new)),
        tree_size_old: old,
        tree_size_new: new,
        leaf_mode: mode,
        policy: (mode == LeafMode::Committed).then_some(PolicyStatement {
            policy_id: [9; 32],
            state_before: state_hash(state.0),
            state_after: state_hash(state.1),
            window_not_before: 1,
            window_not_after: 2,
            entry_count: (new - old) as u32,
            manifest_count: 0,
            transition_count: 0,
            policy_id_after: [9; 32],
            transition_index: None,
            pending_policy_id: None,
            pending_effective_time: 0,
            entries_pending: 0,
        }),
    }
}

fn chain(links: &[AppendStatement]) -> Value {
    let links: Vec<Value> = links
        .iter()
        .enumerate()
        .map(|(i, s)| json!({ "label": format!("job {i}"), "statement": s }))
        .collect();
    call(json!({ "op": "chain", "start": "genesis", "links": links }))
}

#[test]
fn chain_links_roots_and_policy_state_across_plain_runs() {
    // Committed, then a plain run of other writers' leaves, then committed again:
    // the policy state must continue across the plain run.
    let good = [
        statement(0, 3, LeafMode::Committed, (0, 1)),
        statement(3, 5, LeafMode::Plain, (0, 0)),
        statement(5, 6, LeafMode::Committed, (1, 2)),
    ];
    let report = chain(&good);
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["links"][1]["leaf_mode"], "plain");

    // A gap in sizes fails the link.
    let gap = [good[0], statement(4, 5, LeafMode::Plain, (0, 0))];
    let report = chain(&gap);
    assert_eq!(report["links"][1]["ok"], false);
    assert_eq!(report["links"][0]["ok"], true);

    // Restarting the policy state mid-chain fails, even with roots linking.
    let restart = [
        good[0],
        good[1],
        statement(5, 6, LeafMode::Committed, (3, 4)),
    ];
    let report = chain(&restart);
    assert_eq!(report["ok"], false);
    let failed: Vec<&str> = report["links"][2]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "fail")
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(failed, ["policy_state"]);

    // Pending manifest entries are never shown as proven signed.
    let mut open = statement(0, 3, LeafMode::Committed, (0, 1));
    open.policy.as_mut().unwrap().entries_pending = 2;
    let report = chain(&[open]);
    let signed = report["links"][0]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "signed")
        .unwrap()
        .clone();
    assert_eq!(signed["status"], "skip");
    assert_eq!(report["links"][0]["entries_pending"], 2);

    // The first committed batch must start from the genesis state.
    let report = chain(&[statement(0, 3, LeafMode::Committed, (5, 1))]);
    assert_eq!(report["ok"], false);
}

#[test]
fn receipt_verifies_against_cosigned_larger_checkpoint() {
    // Two plain leaves already in the log, then a committed batch of three.
    let mut leaves: Vec<Vec<u8>> = vec![b"x".to_vec(), b"y".to_vec()];
    let frontier_old = vec![root(
        &leaves
            .iter()
            .map(|l| hash_rfc6962_leaf(l))
            .collect::<Vec<_>>(),
    )];
    let entries: Vec<CommittedEntry> = (0..3u8)
        .map(|i| CommittedEntry {
            nonce: [i + 1; 32],
            entry: vec![b'e', i],
        })
        .collect();
    leaves.extend(entries.iter().map(|e| e.leaf().to_vec()));
    let witness = AppendWitness {
        frontier_old,
        tree_size_old: 2,
        entries_new: EntriesNew::Committed(entries.clone()),
        policy: None,
    };
    let statement = arbor_core::apply_append(&witness).unwrap();
    let receipt = BatchTree::new(&witness).receipt(&statement, 3).unwrap();

    // The log grew by two more leaves; the checkpoint is at 7 and cosigned.
    leaves.extend([b"p".to_vec(), b"q".to_vec()]);
    let hashes: Vec<_> = leaves.iter().map(|l| hash_rfc6962_leaf(l)).collect();
    let (_, note) = note_for(&leaves);
    let note = cosign(&note, "w1", &signing_key(7), NOW_S - 1);
    let consistency: Vec<String> = consistency_ranges(5, 7)
        .iter()
        .map(|&(start, end)| crate::hex(&root(&hashes[start as usize..end as usize])))
        .collect();

    let request = |entry: &[u8], consistency: &[String]| {
        json!({
            "op": "receipt",
            "entry_receipt": receipt,
            "entry_hex": crate::hex(entry),
            "trust": trust(&[witness_vkey(7, "w1")], 1),
            "checkpoint_note": String::from_utf8(note.clone()).unwrap(),
            "consistency_hex": consistency,
            "now_s": NOW_S,
        })
    };
    let report = call(request(&entries[1].entry, &consistency));
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["leaf_index"], 3);

    // Someone else's entry with this nonce does not open the leaf.
    let report = call(request(b"forged", &consistency));
    assert_eq!(report["ok"], false);
    assert_eq!(report["checks"][0]["status"], "fail");

    // A consistency proof from an untrusted server that does not reach the
    // cosigned root fails.
    let mut wrong = consistency.clone();
    wrong[0] = crate::hex(&[0u8; 32]);
    let report = call(request(&entries[1].entry, &wrong));
    assert_eq!(report["checks"][2]["status"], "fail");

    // A receipt from before leaf v2 (statement version 6) is refused by
    // version, not reported as a failed path.
    let mut request_v6 = request(&entries[1].entry, &consistency);
    request_v6["entry_receipt"]["statement"]["version"] = json!(6);
    let report = call(request_v6);
    assert_eq!(report["ok"], false);
    let error = report["error"].as_str().unwrap();
    assert!(error.contains("version 6"), "{error}");
    assert!(error.contains("leaf v2"), "{error}");
}

#[test]
fn attestation_signature_and_witness_name_are_checked() {
    let key = signing_key(4);
    let name = "w1/arbor-attestation";
    let vkey = VerifierKey::ed25519(name, key.verifying_key().to_bytes()).unwrap();
    let b = |byte: u8| BASE64.encode([byte; 32]);
    let text = |witness: &str| {
        format!(
        "arbor-attestation/v1\nwitness {witness}\norigin {ORIGIN}\ntime {NOW_S}\nold 2 {}\nnew 3 {}\n\
         attested-since 0\npolicy {}\nstate {} {}\nwindow 1 2\nverifier {}\nproofs 1\n",
        b(1), b(2), "ab".repeat(32), b(3), b(4), "cd".repeat(32))
    };
    let sign = |text: String| {
        let mut body = vkey.key_id.to_be_bytes().to_vec();
        body.extend_from_slice(&key.sign(text.as_bytes()).to_bytes());
        format!("{text}\n\u{2014} {name} {}\n", BASE64.encode(body))
    };
    let check = |note: String, root: &str| {
        call(json!({ "op": "attestation",
        "attestation_vkey": vkey.to_vkey().unwrap(), "note": note,
        "expect_size": 3, "expect_root_hex": root }))
    };

    let root_new = crate::hex(&[2u8; 32]);
    let report = check(sign(text("w1")), &root_new);
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["attestation"]["size_new"], 3);
    // Attesting another root than the checkpoint's is not enough.
    assert_eq!(
        check(sign(text("w1")), &crate::hex(&[7u8; 32]))["ok"],
        false
    );
    // A key claiming to attest for another witness.
    assert_eq!(check(sign(text("w2")), &root_new)["ok"], false);
    // Tampering with the body after signing.
    let tampered = sign(text("w1")).replace("proofs 1", "proofs 2");
    assert_eq!(check(tampered, &root_new)["ok"], false);
}

#[test]
fn malformed_requests_return_errors() {
    assert!(call(json!({ "op": "nope" }))["error"].is_string());
    assert!(handle(b"\xff").contains("error"));
}
