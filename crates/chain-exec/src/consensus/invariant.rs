//! 8.1's invariant (CHAIN-SPEC 8.1, "What the fix
//! reads, kept at each write"): it holds after every step of a block, at
//! its end, and so at every fix. The reference asserts it after every block
//! of every vector and before every fix; a node debug-asserts it after
//! every block (8.9's [FUZZ] note), through `check`. It reads whole
//! families, so it takes full state (`StateScan`), never a witness.
//! - for each i below `RosterScan.candidates`, CandidateAt[i] holds an
//!   account a with `ValidatorAuth[a].candidateAt` = i + 1, its other fields
//!   a's records' (`entries::entry_of`);
//! - no CandidateAt record has an i at or above `candidates`;
//! - for each account with a ValidatorAuth, AccountKeys holds its NAMED
//!   keys ascending by keyId, with [L] an identity's bound wallets, and is
//!   absent when it names no key (`entries::keys_of`); no other account
//!   has an AccountKeys record;
//! - the lists' own five rules: a listed account sits at its index,
//!   `keys` counts its list's NAMED keys, entry j of its list names a
//!   KeyAuth of the account at index j, each KeyAuth's keyId is its
//!   pubkey's key id, and each KeyAuth not BARRED sits in its account's
//!   list at its `index` (Placed: `index` below the account's `listed`,
//!   and KeyAuthAt there names the key), so a bar's or a take's swap
//!   moves the right entry;
//! - and the lapse sweep's marks: a LapseBits record exists
//!   only while LapseSweep does, holds a mark in its last byte, and marks
//!   no index at or above the sweep's `next`.
//!
//! `check_list_bound` is the list-bound check the reference runs beside
//! it, before every fix and after every block: the list is within
//! `maxCandidates`.

use std::collections::BTreeSet;

use chain_state::keys::{self, family};
use chain_state::records;
use chain_state::state::StateScan;
use chain_tx::consensus::validator_key_id;
use chain_tx::hash::B32;

use super::entries;
use crate::error::ExecError;
use crate::typed::{self, AccountKeys, CandidateAt, KeyAuth, KeyAuthAt, LapseBits, LapseSweep, ValidatorAuth};

/// A record's key past its two family bytes, and its value.
type Row = (Vec<u8>, Vec<u8>);

/// Every record of a family, ascending: each key past its family's two
/// bytes, and its value.
pub(crate) fn family_of<V: StateScan + ?Sized>(view: &V, id: u16) -> Result<Vec<Row>, ExecError> {
    let prefix = id.to_be_bytes();
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = view.range(&prefix, after.as_deref(), 4_096).map_err(chain_state::records::AccessError::from)?;
        let last = page.last().map(|x| x.0.clone());
        let n = page.len();
        out.extend(page.into_iter().map(|(k, v)| (k[2..].to_vec(), v)));
        match last {
            Some(k) if n == 4_096 => after = Some(k),
            _ => break,
        }
    }
    Ok(out)
}

fn word(k: &[u8]) -> Result<B32, ExecError> {
    k.try_into().map_err(|_| ExecError::Invariant("a 32-byte key of another length"))
}

fn broken(why: &'static str) -> ExecError {
    ExecError::Invariant(why)
}

/// 8.1's invariant on `view` (above): `Ok` when it holds, else the first
/// rule it breaks. An address account reads through its binding, as
/// rule set L's and rule versions 1 to 5's do; `check_in` names it.
pub fn check<V: StateScan + ?Sized>(view: &V) -> Result<(), ExecError> {
    check_in(view, true)
}

/// `check` with an address account read through its binding or not
/// (`entries::flags`): false under native membership (1.14).
pub fn check_in<V: StateScan + ?Sized>(view: &V, through_bindings: bool) -> Result<(), ExecError> {
    check_fenced(view, through_bindings, false)
}

/// `check_in`, and from rule version 12 (`fences`) each address account's
/// entry carrying its wallet's fence as the wallet's record holds it
/// (`entries::entry_in`).
pub fn check_fenced<V: StateScan + ?Sized>(view: &V, through_bindings: bool, fences: bool) -> Result<(), ExecError> {
    let n = super::roster::scan(view)?.candidates;
    // Below rule version 12's fence cursor an entry may not carry its fence
    // yet (`entries::fence_step`); at or above it, it does. A removal
    // leaves the cursor as it is, so it may stand past the list's end.
    let cursor = match fences {
        true => entries::fence_cursor(view)?.unwrap_or(0),
        false => 0,
    };
    let entries = family_of(view, family::CANDIDATE_AT)?;
    if entries.len() != n as usize {
        return Err(broken("8.1's invariant: CandidateAt holds the candidate list and nothing else"));
    }
    for i in 0..n {
        let e = typed::get_present::<CandidateAt, _>(
            view,
            &keys::candidate_at(i),
            "8.1's invariant: a gap in CandidateAt",
        )?;
        let va = typed::get_present::<ValidatorAuth, _>(
            view,
            &keys::validator_auth(&e.account),
            "8.1's invariant: an entry with no ValidatorAuth",
        )?;
        if va.candidate_at != i + 1 {
            return Err(broken("8.1's invariant: an entry off its account's candidateAt"));
        }
        let mut want = entries::entry_in(view, &e.account, through_bindings, fences && i >= cursor)?;
        let mut got = e.clone();
        if fences && i < cursor {
            let none = crate::wallet::Fence::default();
            want.set_fence(none);
            got.set_fence(none);
        }
        if got != want {
            return Err(broken("8.1's invariant: a stale CandidateAt entry"));
        }
    }
    let mut vas = BTreeSet::new();
    for (k, _) in family_of(view, family::VALIDATOR_AUTH)? {
        vas.insert(word(&k)?);
    }
    for (k, _) in family_of(view, family::ACCOUNT_KEYS)? {
        if !vas.contains(&word(&k)?) {
            return Err(broken("8.1's invariant: AccountKeys for an account with no ValidatorAuth"));
        }
    }
    for a in &vas {
        let va = typed::get::<ValidatorAuth, _>(view, &keys::validator_auth(a))?;
        if let Some(c) = va.candidate_at.checked_sub(1) {
            let at = (c < n).then(|| typed::get::<CandidateAt, _>(view, &keys::candidate_at(c))).transpose()?;
            if at.is_none_or(|e| e.account != *a) {
                return Err(broken("8.1's invariant: a listed account off its index"));
            }
        }
        if usize::from(va.keys) != entries::named_keys(view, a)?.len() {
            return Err(broken("8.1's invariant: keys does not count the list's NAMED keys"));
        }
        for j in 0..va.listed {
            let kid = typed::get_present::<KeyAuthAt, _>(
                view,
                &keys::key_auth_at(a, j),
                "8.1's invariant: a key list with a gap",
            )?
            .key_id;
            let rec = typed::get_present::<KeyAuth, _>(
                view,
                &keys::key_auth(&kid),
                "8.1's invariant: a listed key with no KeyAuth",
            )?;
            if (rec.account, rec.index) != (*a, j) {
                return Err(broken("8.1's invariant: a KeyAuthAt entry off its KeyAuth"));
            }
        }
        let k = keys::account_keys(a);
        let held =
            chain_state::records::exists(view, &k)?.then(|| typed::get::<AccountKeys, _>(view, &k)).transpose()?;
        if held != entries::keys_of(view, a)? {
            return Err(broken("8.1's invariant: a stale AccountKeys record"));
        }
    }
    for (k, v) in family_of(view, family::KEY_AUTH)? {
        let kid = word(&k)?;
        let _ = v;
        let rec = typed::get::<KeyAuth, _>(view, &keys::key_auth(&kid))?;
        if validator_key_id(&rec.pubkey.0) != kid {
            return Err(broken("8.1's invariant: a KeyAuth keyId not its pubkey's"));
        }
        // Placed: a KeyAuth not BARRED sits in its account's list at its
        // index, one KeyAuthAt read for each.
        if rec.status != KeyAuth::BARRED {
            let vk = keys::validator_auth(&rec.account);
            let listed = records::exists(view, &vk)?
                .then(|| typed::get::<ValidatorAuth, _>(view, &vk))
                .transpose()?
                .map_or(0, |va| va.listed);
            let at = keys::key_auth_at(&rec.account, rec.index);
            let placed = rec.index < listed
                && records::exists(view, &at)?
                && typed::get::<KeyAuthAt, _>(view, &at)?.key_id == kid;
            if !placed {
                return Err(broken("8.1's invariant: a KeyAuth off its account's list"));
            }
        }
    }
    let sk = keys::lapse_sweep();
    let sweep = chain_state::records::exists(view, &sk)?.then(|| typed::get::<LapseSweep, _>(view, &sk)).transpose()?;
    for (k, _) in family_of(view, family::LAPSE_BITS)? {
        let c = u32::from_be_bytes(k.as_slice().try_into().map_err(|_| broken("a LapseBits key of another length"))?);
        let bits = typed::get::<LapseBits, _>(view, &keys::lapse_bits(c))?.bits;
        let Some(sw) = &sweep else {
            return Err(broken("8.1's invariant: a lapse mark with no sweep under way"));
        };
        let Some(last) = bits.last().filter(|x| **x != 0) else {
            return Err(broken("8.1's invariant: a LapseBits record with no mark in its last byte"));
        };
        let top = 8 * (bits.len() as u64 - 1) + u64::from(7 - last.leading_zeros() as u8);
        if u64::from(c) * u64::from(super::lapse::CHUNK) + top >= u64::from(sw.next) {
            return Err(broken("8.1's invariant: a lapse mark at or above the sweep's cursor"));
        }
    }
    Ok(())
}

/// 8.1's invariant (`check`), then 7.4's under the rule set in force at
/// `slot` on `sched`, the schedule the block ran on
/// (`settle::linear_invariant`, D181): under vestRule 2 the VestEntries and
/// ForfeitEntries lists keep their rules and stay within their balances;
/// under vestRule 1 neither family holds a record. What a node checks
/// after each block, `slot` the block's. `Invariant` names the first rule
/// broken; a slot past `sched`, or section 7 values 3.2's rules refuse, is
/// one too, as no block runs there.
pub fn check_with<V: StateScan + ?Sized>(
    view: &V,
    sched: &chain_tx::schedule::Schedule,
    slot: u64,
) -> Result<(), ExecError> {
    let rules = sched.rules_at(slot).ok_or(broken("7.4's invariant: a slot past the schedule"))?;
    check_fenced(view, rules.reads_through_bindings(), rules.validator_seat())?;
    let settle = crate::Params::new(rules.clone())
        .settle_rules_in(sched)
        .ok_or(broken("section 7's rule values break 3.2's rules"))?;
    crate::settle::linear_invariant(view, &settle, &rules.currency_asset)
}

/// The list-bound check (8.1): the candidate list is within
/// `maxCandidates` under `rules`, the rule values in force.
pub fn check_list_bound<V: chain_state::state::StateView + ?Sized>(
    view: &V,
    rules: &chain_tx::rules::Rules,
) -> Result<(), ExecError> {
    if u64::from(super::roster::scan(view)?.candidates) > rules.max_candidates() {
        return Err(broken("the candidate list passes maxCandidates"));
    }
    Ok(())
}
