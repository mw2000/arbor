//! Compiles `arbor_verify::APPEND_VERIFIER_KEY_ID` into zk.wasm as its pin.
//!
//! arbor-verify does not build for wasm32 (its guest host functions are
//! compiled out there), so this reads the constant from its source, the one
//! place it is defined. A native test checks the two agree.

use std::{env, fs, path::Path};

const SOURCE: &str = "../../../crates/verify/src/lib.rs";
const NAME: &str = "pub const APPEND_VERIFIER_KEY_ID: &str =";

fn main() {
    println!("cargo:rerun-if-changed={SOURCE}");
    let source = fs::read_to_string(SOURCE).expect("read crates/verify/src/lib.rs");
    let start = source
        .find(NAME)
        .expect("APPEND_VERIFIER_KEY_ID in arbor-verify")
        + NAME.len();
    let rest = &source[start..];
    let open = rest.find('"').expect("key ID string") + 1;
    let close = open + rest[open..].find('"').expect("key ID string end");
    let id = &rest[open..close];
    assert_eq!(id.len(), 64, "key ID is 32 bytes of hex");
    assert!(id
        .bytes()
        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    let out = Path::new(&env::var("OUT_DIR").expect("OUT_DIR")).join("pinned_key_id.rs");
    fs::write(out, format!("{id:?}\n")).expect("write pinned_key_id.rs");
}
