//! End-to-end test: Trillian log → sync → Jolt ZK proof → verify.
//!
//! Prerequisites:
//!   cd docker && docker compose up -d
//!
//! Run (must be release mode for reasonable proving time):
//!   cargo nextest run --release -p arbor-server --test trillian_prove --run-ignored ignored-only --no-capture

extern crate arbor_verify;

use arbor_trillian::TrillianSyncer;

#[tokio::test]
#[ignore = "requires local Trillian (docker compose up) and --release"]
async fn trillian_prove_and_verify() {
    tracing_subscriber::fmt::init();

    // --- 1. Connect to Trillian and sync leaves ---
    let mut syncer = TrillianSyncer::connect_and_create_tree("http://localhost:8090")
        .await
        .expect("failed to connect to Trillian");

    println!("created Trillian log tree (id={})", syncer.log_id());

    let leaves: Vec<Vec<u8>> = (0..3u8)
        .map(|i| format!("trillian-leaf-{i}").into_bytes())
        .collect();

    let result = syncer
        .queue_and_sync(leaves)
        .await
        .expect("queue_and_sync failed");
    let witness = result.to_append_witness();

    println!(
        "synced {} leaves: old_root={}, new_root={}",
        result.new_size - result.old_size,
        hex(&result.old_root),
        hex(&result.new_root),
    );

    // --- 2. Compile guest, preprocess, prove ---
    println!("compiling guest program...");
    let target_dir = "/tmp/arbor-guest-targets";
    let mut program = guest::compile_prove_append(target_dir);

    println!("preprocessing...");
    arbor_verify::dory_setup::install_pinned().unwrap();
    let shared = guest::preprocess_shared_prove_append(&mut program).unwrap();
    let prover_pp = guest::preprocess_prover_prove_append(shared);
    let verifier = arbor_verify::Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover_pp),
    );
    let prove = guest::build_prover_prove_append(program, prover_pp);

    println!("proving...");
    let (statement, proof, _io_device) = prove(jolt_sdk::PrivateInput::new(witness));
    assert_eq!(statement.root_old, result.old_root);
    assert_eq!(statement.root_new, result.new_root);
    assert_eq!(statement.tree_size_old, result.old_size);
    assert_eq!(statement.tree_size_new, result.new_size);

    // --- 3. Verify from the public statement only ---
    println!("verifying...");
    let append_proof = arbor_server::create_append_proof(statement, &proof).unwrap();
    assert!(verifier.verify_append(&append_proof).unwrap());

    println!("ZK proof verified! Trillian log update is provably correct.");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
