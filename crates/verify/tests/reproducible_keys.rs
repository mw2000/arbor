//! Both guests' verifier keys are reproducible from public data: this source
//! tree, the pinned toolchain and jolt CLI, and the Dory seed
//! `arbor/dory/v1`. CI runs this on a fresh machine with an empty Dory cache.
//!
//! `cargo test --release -p arbor-verify --test reproducible_keys -- --ignored --nocapture`
//! prints the values to pin when guest code changes on purpose.

// Force linker to include jolt-inlines-sha2's inventory registrations.
extern crate jolt_inlines_sha2;

use arbor_verify::{
    dory_setup, DisclosureVerifier, Verifier, APPEND_GUEST_ELF_SHA256, APPEND_VERIFIER_KEY_ID,
    DISCLOSURE_GUEST_ELF_SHA256, DISCLOSURE_VERIFIER_KEY_ID,
};
use jolt_sdk::host::Program;
use sha2::{Digest, Sha256};

/// Where guests build; `ARBOR_GUEST_TARGET_DIR` overrides it, so a check
/// can start from an empty directory.
fn target_dir() -> String {
    std::env::var("ARBOR_GUEST_TARGET_DIR").unwrap_or_else(|_| "/tmp/arbor-guest-targets".into())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn elf_sha256(program: &Program) -> String {
    hex(&Sha256::digest(
        program.get_elf_contents().expect("guest built"),
    ))
}

#[test]
#[ignore = "requires the jolt CLI and builds both guests"]
fn verifier_keys_and_guest_elfs_match_the_pins() {
    dory_setup::install_pinned().expect("deterministic Dory setup");

    let mut program = guest::compile_prove_append(&target_dir());
    let append_elf = elf_sha256(&program);
    let shared = guest::preprocess_shared_prove_append(&mut program).unwrap();
    let prover = guest::preprocess_prover_prove_append(shared);
    let append = Verifier::from_preprocessing(
        guest::verifier_preprocessing_from_prover_prove_append(&prover),
    );

    let mut program = arbor_disclosure::compile_prove_disclosure(&target_dir());
    let disclosure_elf = elf_sha256(&program);
    let shared = arbor_disclosure::preprocess_shared_prove_disclosure(&mut program).unwrap();
    let prover = arbor_disclosure::preprocess_prover_prove_disclosure(shared);
    let disclosure = DisclosureVerifier::from_preprocessing(
        arbor_disclosure::verifier_preprocessing_from_prover_prove_disclosure(&prover),
    );

    let actual = [
        append_elf,
        append.key_id().unwrap(),
        disclosure_elf,
        disclosure.key_id().unwrap(),
    ];
    println!("APPEND_GUEST_ELF_SHA256 = {}", actual[0]);
    println!("APPEND_VERIFIER_KEY_ID = {}", actual[1]);
    println!("DISCLOSURE_GUEST_ELF_SHA256 = {}", actual[2]);
    println!("DISCLOSURE_VERIFIER_KEY_ID = {}", actual[3]);
    assert_eq!(
        actual,
        [
            APPEND_GUEST_ELF_SHA256,
            APPEND_VERIFIER_KEY_ID,
            DISCLOSURE_GUEST_ELF_SHA256,
            DISCLOSURE_VERIFIER_KEY_ID,
        ]
    );
    append.check_pinned().unwrap();
    disclosure.check_pinned().unwrap();

    // Preprocessing used only the pinned Dory sizes: any other size would
    // have made Dory write a random setup file next to ours.
    let cache = dory_setup::cache_directory().unwrap();
    let mut sizes: Vec<String> = std::fs::read_dir(cache)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".urs"))
        .collect();
    sizes.sort();
    let pinned: Vec<String> = dory_setup::DORY_URS_PINS
        .iter()
        .map(|(n, _)| format!("dory_{n}.urs"))
        .collect();
    assert_eq!(sizes, pinned);
}
