//! The controls pack: rules auditors ask for beyond "signed and balanced".
//!
//! - Two-person rule ([`ApprovalRule`]): a transaction whose debits sum above
//!   a threshold carries an approval, the last field of the entry:
//!   `approver key ID (32) || signature (64)` over
//!   `"arbor/a2" || every entry byte before the approval field`. The approver
//!   is on the rule's list and is not the initiator (the entry's signer, or
//!   its manifest's signer), so one person cannot both initiate and approve.
//!   The approved bytes include the log origin, the initiator and its
//!   sequence number, the timestamp, and every other field, so an approval is
//!   for one transaction, in one log, only.
//! - Per-signer limits ([`LimitRule`]): the initiator moves at most
//!   `entry_max` per transaction and `period_max` per period, where the
//!   period of a timestamp is `timestamp / period`. The committed state keeps
//!   each signer's spend in its current period.
//! - Counterparty allowlist ([`CounterpartyRule`]): every account a
//!   transaction posts to, other than issuers, is onboarded in the committed
//!   state. Onboarding entries, signed by an admin and carrying no postings,
//!   onboard and offboard accounts. Onboarding field layout:
//!
//! ```text
//! count     u8   1 through ONBOARDING_ACCOUNTS_MAX
//! changes   count x { account u64, onboarded u8 (0 or 1) }, accounts strictly increasing
//! ```
//!
//! Amounts are the transaction's debit total as `u128`, so neither a limit nor
//! the threshold can be dodged by wrapping.

use alloc::vec::Vec;

use super::signer::{self, SignerKeys};
use super::Violation;
use crate::balances::{Halt, PolicyState};
use crate::entry::{Entry, SIGNATURE_BYTES, SIGNER_BYTES};
use crate::policy::{ApprovalRule, CounterpartyRule, LedgerRule, LimitRule};
use crate::state::Spend;
use crate::{ONBOARDING_ACCOUNTS_MAX, STATE_ACCOUNTS_MAX, STATE_SIGNERS_MAX};

/// Domain separator of approval signatures.
pub const APPROVAL_DOMAIN: [u8; 8] = *b"arbor/a2";
/// Bytes of an approval field: approver key ID and signature.
pub const APPROVAL_BYTES: usize = SIGNER_BYTES + SIGNATURE_BYTES;
/// Bytes of a field header (tag u16, len u16).
const FIELD_HEADER_BYTES: usize = 4;
/// Bytes of one onboarding change.
const ONBOARDING_CHANGE_BYTES: usize = 8 + 1;

/// The message an approver signs, given every entry byte before the
/// approval field's header.
pub fn approval_message(prefix: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(APPROVAL_DOMAIN.len() + prefix.len());
    message.extend_from_slice(&APPROVAL_DOMAIN);
    message.extend_from_slice(prefix);
    message
}

/// Checks the entry's approval: required when `amount` exceeds the threshold,
/// and verified whenever present, so an entry never carries an unchecked one.
pub fn check_approval(
    rule: &ApprovalRule,
    keys: &mut SignerKeys,
    entry: &Entry<'_>,
    amount: u128,
) -> Result<(), Violation> {
    let Some(value) = entry.field(rule.approval_tag) else {
        if amount > u128::from(rule.threshold) {
            return Err(Violation::ApprovalMissing);
        }
        return Ok(());
    };
    let last = entry
        .fields()
        .last()
        .expect("the approval field is present");
    if last.tag != rule.approval_tag || value.len() != APPROVAL_BYTES {
        return Err(Violation::ApprovalMalformed);
    }
    let approver: [u8; SIGNER_BYTES] = value[..SIGNER_BYTES].try_into().expect("32 bytes");
    let signature: [u8; SIGNATURE_BYTES] = value[SIGNER_BYTES..].try_into().expect("64 bytes");
    if approver == entry.signer {
        return Err(Violation::ApprovalSelf);
    }
    if rule.approvers.binary_search(&approver).is_err() {
        return Err(Violation::ApprovalNotAllowed);
    }
    let signed = entry.signed_message();
    let prefix_len = signed.len() - APPROVAL_BYTES - FIELD_HEADER_BYTES;
    let message = approval_message(&signed[..prefix_len]);
    signer::verify(keys, &approver, &message, &signature).map_err(|violation| match violation {
        Violation::SignatureInvalid => Violation::ApprovalSignatureInvalid,
        other => other,
    })
}

/// The signer's spend after a transaction of `amount` at `timestamp`.
pub fn plan_limit<S: PolicyState>(
    rule: &LimitRule,
    state: &S,
    signer: &[u8; SIGNER_BYTES],
    timestamp: u64,
    amount: u128,
) -> Result<Spend, Halt> {
    assert!(rule.period > 0 && amount > 0);
    if amount > u128::from(rule.entry_max) {
        return Err(Violation::LimitPerEntry.into());
    }
    let record = state.signer(signer)?;
    let before = record.spend;
    let period = timestamp / rule.period;
    let carried = if before.spent == 0 {
        // A signer with a sequence number already has a record.
        if !record.present() && state.signer_count() >= STATE_SIGNERS_MAX as usize {
            return Err(Violation::SignersTooMany.into());
        }
        0
    } else if before.period == period {
        before.spent
    } else if before.period < period {
        0
    } else {
        // The time rule keeps timestamps monotonic, so this needs a state
        // carried over from a policy without one. Never restart a period.
        return Err(Violation::TimestampNotMonotonic.into());
    };
    let spent = u128::from(carried) + amount;
    if spent > u128::from(rule.period_max) {
        return Err(Violation::LimitPerPeriod.into());
    }
    Ok(Spend {
        period,
        spent: u64::try_from(spent).expect("at most period_max"),
    })
}

/// Checks that every account a transaction posts to is onboarded or an issuer.
pub fn check_counterparties<S: PolicyState>(
    ledger: &LedgerRule,
    state: &S,
    accounts: impl Iterator<Item = u64>,
) -> Result<(), Halt> {
    for account in accounts {
        if ledger.issuers.binary_search(&account).is_ok() {
            continue;
        }
        if !state.counterparty(account)? {
            return Err(Violation::CounterpartyNotOnboarded { account }.into());
        }
    }
    Ok(())
}

/// The flags one onboarding entry sets.
#[derive(Clone, Copy, Debug)]
pub struct Onboarding {
    changes: [(u64, bool); ONBOARDING_ACCOUNTS_MAX as usize],
    count: usize,
}

impl Onboarding {
    /// `(account, onboarded)` pairs, accounts strictly increasing.
    pub fn changes(&self) -> &[(u64, bool)] {
        &self.changes[..self.count]
    }

    /// Sets every planned flag. Cannot fail: [`plan_onboarding`] read every
    /// account and checked the limits.
    pub fn apply<S: PolicyState>(&self, state: &mut S) {
        // Offboarding first, so a removed leaf frees room before an added one needs it.
        for onboarded in [false, true] {
            for &(account, flag) in self.changes() {
                if flag == onboarded {
                    state
                        .set_counterparty(account, flag)
                        .expect("plan read, so opened, every account it changes");
                }
            }
        }
    }
}

/// Parses an onboarding field.
pub fn parse_onboarding(value: &[u8]) -> Result<Onboarding, Violation> {
    let (&count, body) = value.split_first().ok_or(Violation::OnboardingMalformed)?;
    let count = usize::from(count);
    if count == 0
        || count > ONBOARDING_ACCOUNTS_MAX as usize
        || body.len() != count * ONBOARDING_CHANGE_BYTES
    {
        return Err(Violation::OnboardingMalformed);
    }
    let mut onboarding = Onboarding {
        changes: [(0, false); ONBOARDING_ACCOUNTS_MAX as usize],
        count,
    };
    let chunks = body.as_chunks::<ONBOARDING_CHANGE_BYTES>().0;
    let mut previous: Option<u64> = None;
    for (slot, chunk) in onboarding.changes.iter_mut().zip(chunks) {
        let account = u64::from_le_bytes(chunk[..8].try_into().expect("8 bytes"));
        let flag = match chunk[8] {
            0 => false,
            1 => true,
            _ => return Err(Violation::OnboardingMalformed),
        };
        // Strictly increasing: each account once, one encoding per change set.
        if previous.is_some_and(|previous| account <= previous) {
            return Err(Violation::OnboardingMalformed);
        }
        previous = Some(account);
        *slot = (account, flag);
    }
    Ok(onboarding)
}

/// Encodes an onboarding field. Panics on an empty, oversized, or unsorted list.
pub fn encode_onboarding(changes: &[(u64, bool)]) -> Vec<u8> {
    assert!(!changes.is_empty() && changes.len() <= ONBOARDING_ACCOUNTS_MAX as usize);
    assert!(changes.windows(2).all(|pair| pair[0].0 < pair[1].0));
    let mut out = Vec::with_capacity(1 + changes.len() * ONBOARDING_CHANGE_BYTES);
    out.push(u8::try_from(changes.len()).expect("bounded above"));
    for &(account, flag) in changes {
        out.extend_from_slice(&account.to_le_bytes());
        out.push(u8::from(flag));
    }
    out
}

/// Checks an onboarding entry (`value` is its onboarding field) and returns
/// the flags it sets.
pub fn plan_onboarding<S: PolicyState>(
    rule: &CounterpartyRule,
    ledger: &LedgerRule,
    state: &S,
    entry: &Entry<'_>,
    value: &[u8],
) -> Result<Onboarding, Halt> {
    if rule.admins.binary_search(&entry.signer).is_err() {
        return Err(Violation::OnboardingNotAdmin.into());
    }
    if entry.field(ledger.postings_tag).is_some() {
        return Err(Violation::OnboardingWithPostings.into());
    }
    let onboarding = parse_onboarding(value)?;
    let (mut added, mut removed) = (0usize, 0usize);
    for &(account, flag) in onboarding.changes() {
        let before = state.counterparty(account)?;
        let funded = state.balance(account)? != 0;
        added += usize::from(!funded && !before && flag);
        removed += usize::from(!funded && before && !flag);
    }
    assert!(removed <= state.account_count());
    if state.account_count() - removed + added > STATE_ACCOUNTS_MAX as usize {
        return Err(Violation::AccountsTooMany.into());
    }
    Ok(onboarding)
}
