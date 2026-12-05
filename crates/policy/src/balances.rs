//! The seam between the rules and how the policy state is stored.
//!
//! [`Checker`](crate::Checker) reads and writes the state only through
//! [`PolicyState`], so it runs unchanged on the full [`State`] and on a
//! partial state that opens only the accounts a batch touches (a sparse
//! Merkle multiproof in the guest). Both must reach the same verdicts and the
//! same commitment.

use crate::state::{Salt, State, StateCommitment};

/// The state does not hold what a rule needs. Not a policy violation: it
/// means whoever built the state (the operator's witness) left out an account
/// the batch touches, so the batch is rejected outright and no proof exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateError {
    /// The account is not opened in a partial state. Never read as zero.
    NotOpened { account: u64 },
}

/// The policy state as the rules see it.
pub trait PolicyState {
    /// Everything but balances: last timestamp, manifest sequence numbers, and
    /// the open manifest. The balances of the returned `State` are unused.
    fn meta(&self) -> &State;
    fn meta_mut(&mut self) -> &mut State;

    /// The account's balance, 0 when it has none. A partial state fails for
    /// an account it does not open, whatever its balance.
    fn balance(&self, account: u64) -> Result<i64, StateError>;

    /// Sets a balance; 0 removes the account. Callers check
    /// `STATE_ACCOUNTS_MAX` against [`PolicyState::account_count`] first.
    fn set_balance(&mut self, account: u64, balance: i64) -> Result<(), StateError>;

    /// Accounts with a non-zero balance in the whole state, opened or not.
    fn account_count(&self) -> usize;

    /// The salted commitment the public statement carries.
    fn commit(&self, salt: &Salt) -> StateCommitment;
}

impl PolicyState for State {
    fn meta(&self) -> &State {
        self
    }

    fn meta_mut(&mut self) -> &mut State {
        self
    }

    fn balance(&self, account: u64) -> Result<i64, StateError> {
        Ok(State::balance(self, account))
    }

    fn set_balance(&mut self, account: u64, balance: i64) -> Result<(), StateError> {
        State::set_balance(self, account, balance).expect("caller checked STATE_ACCOUNTS_MAX");
        assert_eq!(State::balance(self, account), balance);
        Ok(())
    }

    fn account_count(&self) -> usize {
        self.balances().len()
    }

    fn commit(&self, salt: &Salt) -> StateCommitment {
        State::commit(self, salt)
    }
}

/// Why [`Checker`](crate::Checker) refused a leaf: the leaf broke the policy,
/// or the state given to check it against is missing data (a bad witness).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    Violation(crate::Violation),
    State(StateError),
}

impl From<crate::Violation> for Halt {
    fn from(violation: crate::Violation) -> Self {
        Halt::Violation(violation)
    }
}

impl From<StateError> for Halt {
    fn from(error: StateError) -> Self {
        Halt::State(error)
    }
}
