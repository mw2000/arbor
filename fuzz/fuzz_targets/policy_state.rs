//! State v3 and its multiproofs (`PartialState`), the policy state bytes a
//! prover hands the guest.
//!
//! Input: one selector byte, then bytes the decoders read.
//! - `State::decode`: accepted bytes are canonical (encode gives them back),
//!   and a `PartialState` opening any accounts commits to the same value under
//!   the same salt (differential against the full tree).
//! - `PartialState::decode`: accepted bytes are canonical, and committing
//!   never panics: a malformed proof must fail at decode, not later in the
//!   guest, and every opened balance and flag is bound to the commitment.
#![no_main]

use arbor_policy::{PartialState, PolicyState, State};
use libfuzzer_sys::fuzz_target;

const SALT: [u8; 32] = [7; 32];
/// Accounts a selector opens.
const OPENED_MAX: usize = 16;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, bytes)) = data.split_first() else {
        return;
    };
    if selector & 1 == 0 {
        let Ok(state) = State::decode(bytes) else {
            return;
        };
        assert_eq!(
            state.encode(),
            bytes,
            "State decode accepted a non-canonical encoding"
        );
        let accounts: Vec<u64> = state
            .account_leaves()
            .iter()
            .map(|leaf| leaf.account)
            .enumerate()
            .filter(|(i, _)| (selector >> 1) as usize % 3 == i % 3)
            .map(|(_, account)| account)
            .chain([u64::from(selector), u64::MAX])
            .take(OPENED_MAX)
            .collect();
        let partial = PartialState::open(&state, &accounts);
        let decoded = PartialState::decode(&partial.encode()).expect("own encoding decodes");
        assert_eq!(PolicyState::commit(&decoded, &SALT), state.commit(&SALT));
        for &account in &accounts {
            assert_eq!(
                PolicyState::balance(&decoded, account),
                Ok(state.balance(account))
            );
        }
    } else {
        let Ok(partial) = PartialState::decode(bytes) else {
            return;
        };
        assert_eq!(
            partial.encode(),
            bytes,
            "PartialState decode accepted a non-canonical encoding"
        );
        let commitment = PolicyState::commit(&partial, &SALT);
        assert!(partial.root().is_ok());
        // Binding: every opened value is part of the root, so changing one
        // changes the commitment. Otherwise a crafted proof could open a
        // balance the committed state does not hold.
        // The policy checks STATE_ACCOUNTS_MAX before adding an account.
        let full = PolicyState::account_count(&partial) >= 65_536;
        for leaf in partial.opened().iter().take(OPENED_MAX) {
            let absent = leaf.balance == 0 && leaf.flags == 0;
            if full && absent {
                continue;
            }
            let mut changed = partial.clone();
            let balance = leaf.balance.wrapping_add(1);
            PolicyState::set_balance(&mut changed, leaf.account, balance).expect("opened");
            assert_ne!(
                PolicyState::commit(&changed, &SALT),
                commitment,
                "balance not bound"
            );
            let mut flipped = partial.clone();
            let onboarded = PolicyState::counterparty(&partial, leaf.account).expect("opened");
            PolicyState::set_counterparty(&mut flipped, leaf.account, !onboarded).expect("opened");
            assert_ne!(
                PolicyState::commit(&flipped, &SALT),
                commitment,
                "flag not bound"
            );
        }
    }
});
