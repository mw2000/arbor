//! Evaluating a policy over a batch of entries.

use serde::{Deserialize, Serialize};

use crate::codec::DecodeError;
use crate::entry::Entry;
use crate::policy::{Policy, PolicyId};
use crate::rules::{self, signer::SignerKeys, Violation};
use crate::state::{Salt, State, StateCommitment};
use crate::BATCH_ENTRIES_MAX;

/// The inclusive timestamp range a batch's entries must fall in. Public.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub not_before: u64,
    pub not_after: u64,
}

impl Window {
    /// A window that accepts every timestamp.
    pub const ANY: Window = Window {
        not_before: 0,
        not_after: u64::MAX,
    };
}

/// What a policy proof makes public. Nothing here reveals an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Statement {
    /// The rules every entry satisfied.
    pub policy_id: PolicyId,
    /// Commitment to the private state before the batch.
    pub state_before: StateCommitment,
    /// Commitment to the private state after the batch.
    pub state_after: StateCommitment,
    /// The window every timestamp fell in.
    pub window: Window,
    /// Number of entries checked.
    pub entry_count: u32,
}

/// Why a batch was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    /// The policy bytes are not a canonical policy.
    Policy(DecodeError),
    /// The window's start is after its end.
    WindowInvalid,
    /// The batch has more than `BATCH_ENTRIES_MAX` entries.
    BatchTooLarge,
    /// Entry `index` broke a rule.
    Entry { index: u32, violation: Violation },
}

/// Receives start and end marks around each step so the guest can count
/// cycles per rule. Labels are static and pair up exactly.
pub trait Meter {
    fn start(&mut self, label: &'static str);
    fn end(&mut self, label: &'static str);
}

/// A meter that records nothing.
pub struct NoMeter;

impl Meter for NoMeter {
    fn start(&mut self, _label: &'static str) {}
    fn end(&mut self, _label: &'static str) {}
}

/// Checks every entry in `entries` against the policy encoded in `policy_bytes`.
///
/// `state` is the private state before the batch, hidden in the statement
/// under `salt_before`; on success the returned state is the state after,
/// hidden under `salt_after`. The leaf bytes appended to the log must be
/// exactly `entries`, which is what binds this check to the append proof.
pub fn check_batch<E: AsRef<[u8]>>(
    policy_bytes: &[u8],
    state: State,
    salt_before: &Salt,
    salt_after: &Salt,
    window: Window,
    entries: &[E],
) -> Result<(Statement, State), Rejection> {
    check_batch_metered(
        policy_bytes,
        state,
        salt_before,
        salt_after,
        window,
        entries,
        &mut NoMeter,
    )
}

/// [`check_batch`] with cycle marks around policy decoding, each rule, and
/// state commitments.
pub fn check_batch_metered<E: AsRef<[u8]>>(
    policy_bytes: &[u8],
    mut state: State,
    salt_before: &Salt,
    salt_after: &Salt,
    window: Window,
    entries: &[E],
    meter: &mut impl Meter,
) -> Result<(Statement, State), Rejection> {
    if window.not_before > window.not_after {
        return Err(Rejection::WindowInvalid);
    }
    if entries.len() > BATCH_ENTRIES_MAX as usize {
        return Err(Rejection::BatchTooLarge);
    }

    meter.start("policy_decode");
    let policy = Policy::decode(policy_bytes).map_err(Rejection::Policy);
    let policy_id = PolicyId::of_bytes(policy_bytes);
    meter.end("policy_decode");
    let policy = policy?;

    meter.start("state_commit");
    let state_before = state.commit(salt_before);
    meter.end("state_commit");

    let mut signer_keys = policy.signer.as_ref().map(SignerKeys::new);
    for (index, entry_bytes) in entries.iter().enumerate() {
        let index = u32::try_from(index).expect("bounded by BATCH_ENTRIES_MAX");
        check_entry(
            &policy,
            &mut signer_keys,
            &mut state,
            &window,
            entry_bytes.as_ref(),
            meter,
        )
        .map_err(|violation| Rejection::Entry { index, violation })?;
    }

    meter.start("state_commit");
    let state_after = state.commit(salt_after);
    meter.end("state_commit");

    let statement = Statement {
        policy_id,
        state_before,
        state_after,
        window,
        entry_count: u32::try_from(entries.len()).expect("bounded by BATCH_ENTRIES_MAX"),
    };
    assert!(entries.is_empty() || state.last_timestamp.is_some());
    Ok((statement, state))
}

fn check_entry(
    policy: &Policy,
    signer_keys: &mut Option<SignerKeys<'_>>,
    state: &mut State,
    window: &Window,
    bytes: &[u8],
    meter: &mut impl Meter,
) -> Result<(), Violation> {
    meter.start("entry_parse");
    let entry = Entry::parse(bytes).map_err(Violation::EntryMalformed);
    meter.end("entry_parse");
    let entry = entry?;

    if let Some(keys) = signer_keys.as_mut() {
        meter.start("rule_signer");
        let result = rules::signer::check(keys, &entry);
        meter.end("rule_signer");
        result?;
    }
    if let Some(rule) = &policy.schema {
        meter.start("rule_schema");
        let result = rules::schema::check(rule, &entry);
        meter.end("rule_schema");
        result?;
    }
    if let Some(rule) = &policy.time {
        meter.start("rule_time");
        let result = rules::time::check(rule, window, state.last_timestamp, entry.timestamp);
        meter.end("rule_time");
        result?;
    }
    if let Some(rule) = &policy.ledger {
        meter.start("rule_ledger");
        let result = rules::ledger::check(rule, state, &entry);
        meter.end("rule_ledger");
        result?;
    }
    // Recorded whether or not a time rule is active, so adding one later
    // continues from the true last timestamp.
    state.last_timestamp = Some(entry.timestamp);
    Ok(())
}
