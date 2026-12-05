//! Evaluating a [`Filter`] over the entries of a range.

use arbor_core::APPEND_BATCH_LEAVES_MAX;
use arbor_policy::rules::ledger::{parse_postings, Side};
use arbor_policy::{Entry, Manifest};

use crate::statement::{Filter, LedgerMatch, Totals};

/// Totals of the entries `filter` matches.
///
/// Sums cannot overflow: a range holds at most `APPEND_BATCH_LEAVES_MAX`
/// (2^16) entries of at most 16 postings of `u64` amounts, under 2^84.
pub(crate) fn tally<E: AsRef<[u8]>>(filter: &Filter, entries: &[E]) -> Totals {
    assert!(filter.is_valid());
    assert!(entries.len() as u64 <= APPEND_BATCH_LEAVES_MAX);
    let mut totals = Totals::default();
    for entry in entries {
        tally_entry(filter, entry.as_ref(), &mut totals);
    }
    assert!(
        totals.entries_matched + totals.entries_unreadable + totals.leaves_manifest
            <= entries.len() as u64
    );
    totals
}

fn tally_entry(filter: &Filter, bytes: &[u8], totals: &mut Totals) {
    // A signed batch manifest is a leaf but not an entry; its magic differs
    // from the entry envelope's, so it can never hide an entry.
    if Manifest::is_manifest(bytes) {
        totals.leaves_manifest += 1;
        return;
    }
    let Ok(entry) = Entry::parse(bytes) else {
        totals.entries_unreadable += 1;
        return;
    };
    if !envelope_matches(filter, &entry) {
        return;
    }
    let Some(ledger) = &filter.ledger else {
        totals.entries_matched += 1;
        return;
    };
    match ledger_sums(ledger, &entry) {
        None => totals.entries_unreadable += 1,
        Some(None) => {}
        Some(Some((debits, credits))) => {
            totals.entries_matched += 1;
            totals.debits += debits;
            totals.credits += credits;
        }
    }
}

fn envelope_matches(filter: &Filter, entry: &Entry<'_>) -> bool {
    if entry.timestamp < filter.time_not_before || entry.timestamp > filter.time_not_after {
        return false;
    }
    if filter.signer.is_some_and(|signer| signer != entry.signer) {
        return false;
    }
    match &filter.field {
        Some(field) => entry.field(field.tag) == Some(field.value.as_slice()),
        None => true,
    }
}

/// The debit and credit sums of the postings `ledger` selects. `None` when
/// the postings are missing or malformed, `Some(None)` when no posting is on
/// the selected account.
fn ledger_sums(ledger: &LedgerMatch, entry: &Entry<'_>) -> Option<Option<(u128, u128)>> {
    let value = entry.field(ledger.postings_tag)?;
    let (postings, count) = parse_postings(value).ok()?;
    let mut selected = false;
    let mut debits: u128 = 0;
    let mut credits: u128 = 0;
    for posting in &postings[..count] {
        if ledger
            .account
            .is_some_and(|account| account != posting.account)
        {
            continue;
        }
        selected = true;
        match posting.side {
            Side::Debit => debits += u128::from(posting.amount),
            Side::Credit => credits += u128::from(posting.amount),
        }
    }
    assert!(selected || (debits == 0 && credits == 0));
    Some(selected.then_some((debits, credits)))
}
