//! State v4 and its multiproofs (`PartialState`), the policy state bytes a
//! prover hands the guest.
//!
//! Input: one selector byte, then bytes the decoders read.
//! - `State::decode`: accepted bytes are canonical (encode gives them back),
//!   and a `PartialState` opening any accounts and signers commits to the
//!   same value under the same salt (differential against the full tree).
//! - `PartialState::decode`: accepted bytes are canonical, and committing
//!   never panics: a malformed proof must fail at decode, not later in the
//!   guest, and every opened balance, flag, and signer record is bound to the
//!   commitment.
#![no_main]

use arbor_policy::{
    PartialState, PolicyState, SignerLeaf, State, TreeLeaf, STATE_ACCOUNTS_MAX, STATE_SIGNERS_MAX,
};
use libfuzzer_sys::fuzz_target;

const SALT: [u8; 32] = [7; 32];
/// Accounts, and signers, a selector opens.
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
        let signers: Vec<[u8; 32]> = state
            .signer_leaves()
            .iter()
            .map(|leaf| leaf.signer)
            .enumerate()
            .filter(|(i, _)| (selector >> 3) as usize % 2 == i % 2)
            .map(|(_, signer)| signer)
            .chain([[selector; 32]])
            .take(OPENED_MAX)
            .collect();
        let partial = PartialState::open_with(&state, &accounts, &signers);
        let decoded = PartialState::decode(&partial.encode()).expect("own encoding decodes");
        assert_eq!(PolicyState::commit(&decoded, &SALT), state.commit(&SALT));
        for &account in &accounts {
            assert_eq!(
                PolicyState::balance(&decoded, account),
                Ok(state.balance(account))
            );
        }
        for signer in &signers {
            assert_eq!(
                PolicyState::signer(&decoded, signer),
                Ok(state.signer(signer))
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
        // The policy checks STATE_ACCOUNTS_MAX and STATE_SIGNERS_MAX before
        // adding a leaf.
        let accounts_full = PolicyState::account_count(&partial) >= STATE_ACCOUNTS_MAX as usize;
        let signers_full = PolicyState::signer_count(&partial) >= STATE_SIGNERS_MAX as usize;
        for leaf in partial.opened().iter().take(2 * OPENED_MAX) {
            let leaf = match *leaf {
                TreeLeaf::Account(leaf) => leaf,
                TreeLeaf::Signer(leaf) => {
                    if signers_full && !leaf.present() || leaf.seq == u64::MAX {
                        continue;
                    }
                    let mut changed = partial.clone();
                    let bumped = SignerLeaf {
                        seq: leaf.seq + 1,
                        ..leaf
                    };
                    PolicyState::set_signer(&mut changed, bumped).expect("opened");
                    assert_ne!(
                        PolicyState::commit(&changed, &SALT),
                        commitment,
                        "signer record not bound"
                    );
                    continue;
                }
            };
            if accounts_full && !leaf.present() {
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
