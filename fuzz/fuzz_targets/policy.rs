//! Policy encodings: the bytes behind `policy_id`, read by the guest for
//! every policed batch and inside every policy transition.
//!
//! Accepted bytes must be canonical, so one policy has one ID.
#![no_main]

use arbor_policy::{Checker, Policy, PolicyId, Window};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(policy) = Policy::decode(data) else {
        assert!(Checker::new(
            data,
            Window {
                not_before: 0,
                not_after: 1
            }
        )
        .is_err());
        return;
    };
    assert!(policy.validate().is_ok());
    assert_eq!(
        policy.encode(),
        data,
        "Policy decode accepted a non-canonical encoding"
    );
    assert_eq!(policy.id(), PolicyId::of_bytes(data));
    let checker = Checker::new(
        data,
        Window {
            not_before: 0,
            not_after: 1,
        },
    )
    .expect("valid policy");
    assert_eq!(checker.policy_id(), policy.id());
});
