//! The portable JSON formats verifiers read from untrusted sources: proof,
//! receipt, and disclosure files. Parsing is total and an accepted file
//! survives a write and re-read unchanged.
#![no_main]

use arbor_proof_file::{DisclosureFile, ProofFile, ReceiptFile};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(file) = ProofFile::from_json(data) {
        let again = ProofFile::from_json(file.to_json().as_bytes()).expect("own output parses");
        assert_eq!(again, file);
    }
    if let Ok(file) = ReceiptFile::from_json(data) {
        let again = ReceiptFile::from_json(file.to_json().as_bytes()).expect("own output parses");
        assert_eq!(again, file);
    }
    if let Ok(file) = DisclosureFile::from_json(data) {
        let again =
            DisclosureFile::from_json(file.to_json().as_bytes()).expect("own output parses");
        assert_eq!(again, file);
    }
});
