//! Ledger rule: every entry is a balanced transaction and no account overdraws.
//!
//! Postings field layout, all integers little-endian:
//!
//! ```text
//! posting_count  u8  1 through LEDGER_POSTINGS_MAX
//! postings       posting_count x { account u64, side u8 (0 = debit, 1 = credit), amount u64 }
//! ```
//!
//! A debit takes `amount` out of an account; a credit puts it in. A
//! transaction balances when its debits and credits sum to the same total.
//! Sums use `u128` and per-account nets use `i128`, which cannot overflow for
//! at most 16 postings of `u64` amounts, so no batch can balance by wrapping.
//! Postings are applied atomically: an account's net change is applied once,
//! then the result must fit `i64` and be non-negative unless the account is an
//! issuer. Because every transaction balances, the sum of all balances stays
//! zero; issuers hold the negative side of everything issued.

use alloc::vec::Vec;

use super::Violation;
use crate::entry::Entry;
use crate::policy::LedgerRule;
use crate::state::State;
use crate::LEDGER_POSTINGS_MAX;

/// Bytes of one encoded posting.
pub const POSTING_BYTES: usize = 8 + 1 + 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Side {
    /// Money leaves the account.
    #[default]
    Debit,
    /// Money enters the account.
    Credit,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Posting {
    pub account: u64,
    pub side: Side,
    pub amount: u64,
}

/// Encodes postings for the ledger field. Panics past `LEDGER_POSTINGS_MAX`.
pub fn encode_postings(postings: &[Posting]) -> Vec<u8> {
    assert!(!postings.is_empty());
    assert!(postings.len() <= LEDGER_POSTINGS_MAX as usize);
    let mut out = Vec::with_capacity(1 + postings.len() * POSTING_BYTES);
    out.push(u8::try_from(postings.len()).expect("bounded above"));
    for posting in postings {
        out.extend_from_slice(&posting.account.to_le_bytes());
        out.push(match posting.side {
            Side::Debit => 0,
            Side::Credit => 1,
        });
        out.extend_from_slice(&posting.amount.to_le_bytes());
    }
    out
}

/// Room for the most postings one transaction can hold; see [`parse_postings`].
pub type Postings = [Posting; LEDGER_POSTINGS_MAX as usize];

/// Parses a postings field into fixed storage and the count used. Shared with
/// `arbor-disclosure`, which must read transactions exactly as this rule does.
pub fn parse_postings(value: &[u8]) -> Result<(Postings, usize), Violation> {
    let (&count, body) = value.split_first().ok_or(Violation::PostingsMalformed)?;
    let count = usize::from(count);
    if count == 0 || count > LEDGER_POSTINGS_MAX as usize || body.len() != count * POSTING_BYTES {
        return Err(Violation::PostingsMalformed);
    }
    let mut postings = [Posting::default(); LEDGER_POSTINGS_MAX as usize];
    for (slot, chunk) in postings.iter_mut().zip(body.as_chunks::<POSTING_BYTES>().0) {
        let account = u64::from_le_bytes(chunk[0..8].try_into().expect("8 bytes"));
        let side = match chunk[8] {
            0 => Side::Debit,
            1 => Side::Credit,
            _ => return Err(Violation::PostingsMalformed),
        };
        let amount = u64::from_le_bytes(chunk[9..17].try_into().expect("8 bytes"));
        // A zero amount moves nothing and only pads a transaction.
        if amount == 0 {
            return Err(Violation::PostingsMalformed);
        }
        *slot = Posting {
            account,
            side,
            amount,
        };
    }
    Ok((postings, count))
}

/// Checks the entry's transaction and applies it to `state`.
pub fn check(rule: &LedgerRule, state: &mut State, entry: &Entry<'_>) -> Result<(), Violation> {
    let value = entry
        .field(rule.postings_tag)
        .ok_or(Violation::PostingsMalformed)?;
    let (postings, count) = parse_postings(value)?;
    let postings = &postings[..count];

    // Balance with wide sums: 16 x u64::MAX fits easily in u128.
    let mut debits: u128 = 0;
    let mut credits: u128 = 0;
    for posting in postings {
        match posting.side {
            Side::Debit => debits += u128::from(posting.amount),
            Side::Credit => credits += u128::from(posting.amount),
        }
    }
    if debits != credits {
        return Err(Violation::Unbalanced);
    }
    assert!(
        debits > 0,
        "non-zero amounts and equal sums imply both sides present"
    );

    let (nets, net_count) = net_by_account(postings);
    for &(account, net) in &nets[..net_count] {
        apply(rule, state, account, net)?;
    }
    Ok(())
}

/// Sums each account's postings into one signed change, in first-seen order.
fn net_by_account(postings: &[Posting]) -> ([(u64, i128); LEDGER_POSTINGS_MAX as usize], usize) {
    assert!(postings.len() <= LEDGER_POSTINGS_MAX as usize);
    let mut nets = [(0u64, 0i128); LEDGER_POSTINGS_MAX as usize];
    let mut count = 0usize;
    for posting in postings {
        let change = match posting.side {
            Side::Debit => -i128::from(posting.amount),
            Side::Credit => i128::from(posting.amount),
        };
        match nets[..count]
            .iter()
            .position(|(a, _)| *a == posting.account)
        {
            Some(index) => nets[index].1 += change,
            None => {
                nets[count] = (posting.account, change);
                count += 1;
            }
        }
    }
    assert!(count >= 1);
    (nets, count)
}

fn apply(rule: &LedgerRule, state: &mut State, account: u64, net: i128) -> Result<(), Violation> {
    let balance = i128::from(state.balance(account)) + net;
    let balance = i64::try_from(balance).map_err(|_| Violation::BalanceOverflow { account })?;
    if balance < 0 && rule.issuers.binary_search(&account).is_err() {
        return Err(Violation::Overdraft { account });
    }
    state
        .set_balance(account, balance)
        .map_err(|_| Violation::AccountsTooMany)?;
    assert_eq!(state.balance(account), balance);
    Ok(())
}
