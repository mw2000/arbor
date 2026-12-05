//! Policed leaves: entry envelopes, signed manifests, and policy transitions.
//! Every parse is total (no panic), and an accepted leaf's signed message is a
//! prefix of its bytes.
#![no_main]

use arbor_policy::manifest::MANIFEST_BYTES;
use arbor_policy::transition::Transition;
use arbor_policy::{Entry, Manifest, Policy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(entry) = Entry::parse(data) {
        assert!(data.starts_with(entry.signed_message()));
        assert_eq!(entry.signed_message().len() + 64, data.len());
        assert!(entry
            .fields()
            .windows(2)
            .all(|pair| pair[0].tag < pair[1].tag));
        for field in entry.fields() {
            assert_eq!(entry.field(field.tag), Some(field.value));
        }
    }
    if let Ok(manifest) = Manifest::parse(data) {
        assert_eq!(data.len(), MANIFEST_BYTES);
        assert!(data.starts_with(manifest.signed_message()));
    }
    if let Ok(transition) = Transition::parse(data) {
        assert!(data.starts_with(transition.signed_message()));
        assert!(transition
            .signatures()
            .windows(2)
            .all(|pair| pair[0].0 < pair[1].0));
        if let Ok(policy) = Policy::decode(transition.policy) {
            assert_eq!(policy.encode(), transition.policy);
        }
    }
});
