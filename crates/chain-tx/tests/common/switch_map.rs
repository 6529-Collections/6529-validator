//! Adapt the older schedule in the P61 vectors and the Lean model to
//! the current test table. The examples switch after their first six
//! rows. The crate has additional rows, listed by name in `EXTRA_ROWS`.
//! `check_extra_rows` checks the names and the resulting switch point.
//!
//! `to_crate` keeps entries before the switch. It inserts one entry
//! per additional row a day apart, starting at the switch, with each
//! row's parameters and the slot that follows from its activation time.
//! It advances later entries by the same number of days and rule versions.
//! It moves `minTxRuleVersion` at or beyond the switch and an
//! `issuanceStartDay` that names the entry's own day.
//!
//! An incorrect slot stays incorrect. A parameter hash changes only
//! when it matched the original parameters. `failures` moves expected
//! errors with their entries. The test leaves all vector bytes intact.

use chain_tx::hash::B32;
use chain_tx::params::{params_hash, Param};
use chain_tx::schedule::{Entry, Schedule};

/// The vectors' switch: the rule version after the rows they know.
pub const FILE_SWITCH: u32 = 7;

/// The rows the crate's table holds beyond the vectors', by name.
pub const EXTRA_ROWS: [&str; 15] = [
    "waves, groups and decisions",
    "handle claims limited by TDH",
    "shared accounts, passkeys and rules on any wallet",
    "proxy TDH, proposals, identity merges, statements and extras, and AI providers",
    "escrow, fee sponsors, held transfers, the identity control rule, one key a merge and failing closed",
    "created assets, the 6529 NFT, the identity's validator seat, the model list, pTDH classes, the wait cap, the vote take-back and strict wallet records",
    "the Ethereum input, the handle corrections, the bounded settle start and the marks' clean-up, the shared cancel rule and the helper rule",
    "the 6529 NFT market and heirs for merged identities, and the validator seat's reads in the exit's and the keyed merge's admission",
    "shared account rule changes by proposal and member approvals, and 6529 AI's paid channels",
    "no change of rules",
    "submission edits, delayed large payments, founder-run champions, and co-signing through a wallet's own rules with the take-back that sticks",
    "the 6529 NFT content changes, the listed contracts, the outbox and the bridge, decision export and delivery jobs, the strict Escrow read, batch payments, messaging devices, 6529 Approvals v2, curation and private groups",
    "wallet delegates, public posts, champion listings, network proposals, allowances, hashlocks, asset settings, stored orders, indexed blobs, edition rights, locks and attestor sets",
    "Ethereum dates, storage, AI, NFT instruments and NETWORK instructions",
    "Level for ordinary handles, test handles and a seven-day rename wait",
];

const MIN_TX_RULE_VERSION: u16 = 0x0601;
const ISSUANCE_START_DAY: u16 = 0x0902;
const DAY_MS: u64 = 86_400_000;

/// The crate's rule version for the vectors' `v`: the same below their
/// switch, moved past the crate's extra rows from it on.
pub fn crate_version(v: u32) -> u32 {
    if v >= FILE_SWITCH {
        v + EXTRA_ROWS.len() as u32
    } else {
        v
    }
}

/// The crate's rows beyond the vectors' are the ones named, between the
/// vectors' last row and the crate's switch.
pub fn check_extra_rows() {
    let rows = &chain_tx::versions::FIRST_CHAIN;
    let names: Vec<&str> = rows[FILE_SWITCH as usize - 1..].iter().map(|r| r.what).collect();
    assert_eq!(names, EXTRA_ROWS, "the crate's rows beyond the vectors'");
    assert_eq!(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, crate_version(FILE_SWITCH));
}

/// The index of the first entry at or past the vectors' switch, if one is
/// and an entry comes before it.
pub fn first_past(es: &[Entry]) -> Option<usize> {
    es.iter().position(|e| e.rule_version >= FILE_SWITCH).filter(|i| *i > 0)
}

fn u32_param(params: &[Param], key: u16) -> Option<u32> {
    let (_, v) = params.iter().find(|(k, _)| *k == key)?;
    Some(u32::from_be_bytes(<[u8; 4]>::try_from(v.as_slice()).ok()?))
}

/// `e` moved `days` days and `days * day_slots` slots later, past the
/// crate's extra rows (the module doc).
fn moved(e: &Entry, days: u64, day_slots: u64) -> Entry {
    let day = e.activation_time_ms / DAY_MS;
    let params: Vec<Param> = e
        .params
        .iter()
        .map(|(k, v)| {
            let new = match *k {
                MIN_TX_RULE_VERSION => u32_param(&e.params, *k).filter(|x| *x >= FILE_SWITCH).map(crate_version),
                ISSUANCE_START_DAY => {
                    u32_param(&e.params, *k).filter(|x| u64::from(*x) == day).map(|x| x + days as u32)
                }
                _ => None,
            };
            (*k, new.map_or_else(|| v.clone(), |x| x.to_be_bytes().to_vec()))
        })
        .collect();
    let own = e.params_hash == params_hash(&e.params);
    let mut out = e.clone();
    out.rule_version = crate_version(e.rule_version);
    out.activation_slot = e.activation_slot.saturating_add(days * day_slots);
    out.activation_time_ms = e.activation_time_ms.saturating_add(days * DAY_MS);
    if own {
        out.params_hash = params_hash(&params);
    }
    out.params = params;
    out
}

/// `es` on the crate's table (the module doc), the Ethereum input's row
/// with a test ethStart. Unchanged when they don't reach the vectors'
/// switch.
pub fn mapped_domain(es: &[Entry], original: B32) -> B32 {
    if es.iter().any(|e| e.rule_version == 19) {
        chain_tx::ids::NETWORK_ID_CHAIN_1
    } else {
        original
    }
}

pub fn to_crate(es: &[Entry], network_id: B32) -> Vec<Entry> {
    let Some(i) = first_past(es) else { return es.to_vec() };
    check_extra_rows();
    let days = EXTRA_ROWS.len() as u64;
    // The slot length in force before the vectors' switch, which the extra
    // rows keep.
    let before = Schedule::new(es[..i].to_vec(), network_id);
    let slot_ms = before.rules(i - 1).map(|r| u64::from(r.slot_ms)).filter(|ms| *ms > 0);
    let day_slots = slot_ms.map_or(0, |ms| DAY_MS / ms);
    let (prev, at) = (&es[i - 1], &es[i]);
    let first_slot = match (slot_ms, at.activation_time_ms.checked_sub(prev.activation_time_ms)) {
        (Some(ms), Some(dt)) if dt % ms == 0 => prev.activation_slot + dt / ms,
        _ => at.activation_slot,
    };
    let mut out = es[..i].to_vec();
    for k in 0..days {
        let v = FILE_SWITCH + k as u32;
        let params = chain_tx::versions::entry_params(v).expect("an extra row's entry");
        let e = Entry::new(v, params, first_slot + k * day_slots, at.activation_time_ms + k * DAY_MS);
        out.push(chain_tx::schedule::with_eth_start(e, &chain_tx::schedule::TEST_ETH_START));
    }
    out.extend(es[i..].iter().map(|e| moved(e, days, day_slots)));
    out
}

/// The vectors' failures for `es` as the crate's schedule names them: an
/// entry from their switch on is as many entries later as the crate has
/// extra rows.
pub fn failures(es: &[Entry], want: &[String]) -> Vec<String> {
    let Some(i) = first_past(es) else { return want.to_vec() };
    want.iter()
        .map(|f| {
            let Some(rest) = f.strip_prefix("entry ") else { return f.clone() };
            let digits = rest.chars().take_while(char::is_ascii_digit).count();
            match rest[..digits].parse::<usize>() {
                Ok(n) if n >= i => format!("entry {}{}", n + EXTRA_ROWS.len(), &rest[digits..]),
                _ => f.clone(),
            }
        })
        .collect()
}
