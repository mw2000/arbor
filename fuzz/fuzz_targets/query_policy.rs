//! Query policy encodings, whose ID goes in every disclosure statement.
#![no_main]

use arbor_disclosure::QueryPolicy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(policy) = QueryPolicy::decode(data) {
        assert!(policy.is_valid());
        assert_eq!(
            policy.encode(),
            data,
            "QueryPolicy decode accepted a non-canonical encoding"
        );
    }
});
