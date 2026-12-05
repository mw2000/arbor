//! The witness cosigning with keys held in a PKCS#11 token (SoftHSM2).
//!
//! Needs softhsm2 and opensc's pkcs11-tool:
//! `cargo test -p arbor-witness --features pkcs11 --test pkcs11 -- --ignored`
//! (set ARBOR_PKCS11_MODULE if libsofthsm2.so is not at the Debian path).
#![cfg(feature = "pkcs11")]

use std::path::{Path, PathBuf};
use std::process::Command;

use arbor_tiles::testing::MemoryLog;
use arbor_tiles::{CheckpointVerifier, EntryFormat, TileLog, WitnessPolicy};
use arbor_witness::feed::{feed_once, FeedOutcome};
use arbor_witness::pkcs11::Token;
use arbor_witness::{Checked, Ed25519Signer, MemoryStore, Witness, WitnessKeys};

const NOW_S: u64 = 1_800_000_000;
const PIN: &str = "1234";

fn run(command: &mut Command) {
    let output = command.output().expect("run tool");
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A fresh SoftHSM2 token holding two Ed25519 key pairs made inside it.
fn token(dir: &Path, module: &Path) {
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    let conf = dir.join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!("directories.tokendir = {}\n", dir.join("tokens").display()),
    )
    .unwrap();
    std::env::set_var("SOFTHSM2_CONF", &conf);
    run(Command::new("softhsm2-util").args([
        "--init-token",
        "--free",
        "--label",
        "arbor-witness",
        "--so-pin",
        "5678",
        "--pin",
        PIN,
    ]));
    for label in ["cosign", "attest"] {
        run(Command::new("pkcs11-tool")
            .arg("--module")
            .arg(module)
            .args([
                "--token-label",
                "arbor-witness",
                "--login",
                "--pin",
                PIN,
                "--keypairgen",
                "--key-type",
                "EC:edwards25519",
                "--label",
                label,
            ]));
    }
}

#[tokio::test]
#[ignore = "needs softhsm2 and pkcs11-tool"]
async fn cosigns_with_hsm_keys() {
    let module = PathBuf::from(
        std::env::var("ARBOR_PKCS11_MODULE").unwrap_or("/usr/lib/softhsm/libsofthsm2.so".into()),
    );
    let dir = std::env::temp_dir().join(format!("arbor-softhsm-{}", std::process::id()));
    token(&dir, &module);

    // A wrong PIN fails at login. (Checked first: dropping a Token finalizes the library.)
    let wrong = Token::open(&module, "arbor-witness", "0000").unwrap();
    assert!(wrong.signer("cosign").is_err());
    drop(wrong);
    let token = Token::open(&module, "arbor-witness", PIN).unwrap();
    let cosigner = Checked::new(token.signer("cosign").unwrap()).unwrap();
    let attestor = Checked::new(token.signer("attest").unwrap()).unwrap();
    let cosign_public = cosigner.public_key();
    assert!(token.signer("missing").is_err());

    let keys = WitnessKeys::from_signers(
        "witness.example/hsm",
        Box::new(cosigner),
        Box::new(attestor),
        None,
    )
    .unwrap();
    let witness_key = keys.verifier_keys()[0].clone();
    let expected =
        arbor_tiles::VerifierKey::cosignature_ed25519("witness.example/hsm", cosign_public)
            .unwrap();
    assert_eq!(witness_key.to_vkey().unwrap(), expected.to_vkey().unwrap());

    let mut log = MemoryLog::new("example.com/log");
    let verifier =
        CheckpointVerifier::new(&log.log.origin, vec![log.log.key()], WitnessPolicy::none())
            .unwrap();
    let client = TileLog::new(
        log.fetcher.clone(),
        verifier.clone(),
        EntryFormat::TlogTiles,
    );
    let witness = Witness::new(keys, vec![verifier], MemoryStore::new()).unwrap();
    for i in 0..5u64 {
        log.append(&i.to_be_bytes());
    }
    log.publish();
    let outcome = feed_once(&client, &witness, NOW_S).await.unwrap();
    assert_eq!(
        outcome,
        FeedOutcome::Cosigned {
            size_old: 0,
            size_new: 5
        }
    );

    // The cosigned note verifies under a policy that requires the HSM key.
    let note = witness.state(&log.log.origin).unwrap().unwrap().note;
    let strict = CheckpointVerifier::new(
        &log.log.origin,
        vec![log.log.key()],
        WitnessPolicy::new(vec![witness_key], 1).unwrap(),
    )
    .unwrap();
    let checked = strict.verify(&note, Some(NOW_S)).unwrap();
    assert_eq!(checked.checkpoint.size, 5);
    std::fs::remove_dir_all(&dir).unwrap();
}
