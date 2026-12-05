//! The disclosure guest's private input (postcard), run through its
//! computation natively. The query policy's encoding must be canonical, and a
//! balance disclosure must claim the same thing from the full state and from
//! a partial state opening the account (differential).
#![no_main]

use arbor_disclosure::{disclose, DisclosureInput, DisclosureWitness, QueryPolicy};
use arbor_policy::{PartialState, State};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(input) = postcard::from_bytes::<DisclosureInput>(data) else {
        return;
    };
    if let Ok(policy) = QueryPolicy::decode(&input.query_policy) {
        assert_eq!(
            policy.encode(),
            input.query_policy,
            "non-canonical query policy"
        );
    }
    let Ok(statement) = disclose(&input) else {
        return;
    };
    let DisclosureWitness::Balance(witness) = &input.witness else {
        return;
    };
    let Ok(state) = State::decode(&witness.state) else {
        return;
    };
    let mut partial_input = input.clone();
    let DisclosureWitness::Balance(partial) = &mut partial_input.witness else {
        unreachable!()
    };
    partial.state = PartialState::open(&state, &[witness.account]).encode();
    assert_eq!(
        disclose(&partial_input),
        Ok(statement),
        "partial and full balance claims differ"
    );
});
