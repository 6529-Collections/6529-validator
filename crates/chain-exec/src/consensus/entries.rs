//! What the roster fix reads, kept at each write (CHAIN-SPEC 8.1 at
//! the reference). The fix reads one CandidateAt entry a candidate and
//! one AccountKeys record an admitted account, so every step that writes
//! one of their inputs writes the entry or record in the same step, 8.1's
//! hook table:
//! - an AUTH item's write steps 2 to 5: the entry whole when the account
//!   joins the list, its four fields when it is listed, and AccountKeys
//!   (`consensus::auth`);
//! - a NAMED key leaving another account's list, check 10's take and
//!   8.5's bar: that account's AccountKeys and its entry's `keys`
//!   (`auth::list_remove`);
//! - [L] 5.7's merge step 3: q's AccountKeys goes (`auth::end_authorization`);
//! - a roster scan step: the entry's `weight` (`roster::scan_step`);
//! - a vote raising its account's `lastVoteMs` (`votes`);
//! - the anchor: each entry's `lastVoteMs`, T0 (`auth::anchor`);
//! - [L] an unbinding's weight rewrite (`bindings::reweigh`);
//! - 8.5's incident, when it changes `excludedUntilDay` (`faults`);
//! - [L] 5.7's binding, unbinding and merge step 1, and a Principal under a
//!   12-zero-byte id: each account's `flags`, `excludedUntilDay` and
//!   AccountKeys wallets (`binding_moved`);
//! - the candidate list's add and remove: the entry moves whole
//!   (`roster::candidate_add`, `candidate_remove`);
//! - from rule version 12, every write of a wallet's record: the fence of
//!   its address account's entry (`wallet::put`), and the activation's
//!   cursor over the list, a chunk a block (`fence_start`, `fence_step`).
//!
//! `consensus::invariant::check` checks what these keep.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use super::roster::is_address_account;
use crate::error::ExecError;
use crate::typed::{self, AccountKeys, BlsKey, CandidateAt, FenceScan, KeyAuth, KeyAuthAt, NamedKey, ValidatorAuth};

fn address_of(account: &B32) -> [u8; 20] {
    account[12..].try_into().expect("20 bytes")
}

/// CandidateAt's `flags` of account `a`: ADDRESS for an address account,
/// with BOUND when its wallet has an AddressBinding, so it reads as its
/// principal and the fix leaves it off. Under native membership
/// (`through_bindings` false, `Rules::reads_through_bindings`) an address
/// account is its own whatever its wallet's binding, and BOUND is never
/// set (1.14, 8.1).
pub fn flags<V: StateView + ?Sized>(view: &V, a: &B32, through_bindings: bool) -> Result<u8, ExecError> {
    if !is_address_account(view, a)? {
        return Ok(0);
    }
    if !through_bindings {
        return Ok(CandidateAt::ADDRESS);
    }
    Ok(match crate::bindings::binding_of(view, &address_of(a))? {
        Some(_) => CandidateAt::ADDRESS | CandidateAt::BOUND,
        None => CandidateAt::ADDRESS,
    })
}

/// 8.1's invariant for a listed account: its CandidateAt value from its
/// inputs, ValidatorAuth's `weight`, `keys`, `authorizedMs` and
/// `lastVoteMs`, the flags (`flags`, by `through_bindings`), and its
/// Incident's `excludedUntilDay`.
pub fn entry_of<V: StateView + ?Sized>(view: &V, a: &B32, through_bindings: bool) -> Result<CandidateAt, ExecError> {
    entry_in(view, a, through_bindings, false)
}

/// `entry_of`, and from rule version 12 (`fences`,
/// `Rules::validator_seat`) an address account's fence, its wallet's
/// (`wallet::fence_of`): one more read, the wallet's record, decoded only
/// when present.
pub fn entry_in<V: StateView + ?Sized>(
    view: &V,
    a: &B32,
    through_bindings: bool,
    fences: bool,
) -> Result<CandidateAt, ExecError> {
    let va = typed::get_present::<ValidatorAuth, _>(view, &keys::validator_auth(a), "an entry with no ValidatorAuth")?;
    let flags = flags(view, a, through_bindings)?;
    let mut e = CandidateAt {
        account: *a,
        weight: va.weight,
        keys: va.keys,
        flags,
        authorized_ms: va.authorized_ms,
        last_vote_ms: va.last_vote_ms,
        excluded_until_day: crate::settle::incident(view, a)?.excluded_until_day,
        fence_flip_ms: 0,
    };
    if fences && flags & CandidateAt::ADDRESS != 0 {
        e.set_fence(crate::wallet::fence_of(view, &address_of(a))?);
    }
    Ok(e)
}

/// The fence's chunk a block, entries (`fence_step`): enough that at
/// `maxCandidates`, 308,484 at launch, the pass ends within about 57
/// blocks of rule version 12's activation.
pub const FENCE_CHUNK_ENTRIES: u32 = 5_500;

/// The fence's chunk a block, writes, and the rule set's floor: chain-tx's
/// one copy (`chain_tx::validator_seat`), which 3.2's rule-set check reads
/// (`Rules::fence_commit_writes`).
pub use chain_tx::validator_seat::{FENCE_CHUNK_WRITES, FENCE_WRITES_FLOOR};

/// Rule version 12's activation: the fence's cursor over the
/// candidate list (`FenceScan`), at its end. Entries at or above it carry
/// their wallet's fence; below it, none yet (`fence_step`). One write; none
/// for an empty list. Returns the records written.
pub fn fence_start(s: &mut dyn StateWrite) -> Result<u64, ExecError> {
    let n = super::roster::scan(&*s)?.candidates;
    if n == 0 {
        return Ok(0);
    }
    typed::put(s, &keys::fence_scan(), &FenceScan { next: n })?;
    Ok(1)
}

/// Where the fence's cursor stands: `None` before rule version 12's
/// activation and once the pass is done.
pub fn fence_cursor<V: StateView + ?Sized>(view: &V) -> Result<Option<u32>, ExecError> {
    let k = keys::fence_scan();
    records::exists(view, &k)?.then(|| typed::get::<FenceScan, _>(view, &k).map(|c| c.next)).transpose()
}

/// One block's chunk of the fence's pass: from the cursor, or the list's
/// length (RosterScan's `candidates`) when that is smaller, down, each
/// entry read and, for an address account, its wallet's record read,
/// decoded only when present, and the entry written when its fence isn't
/// what the record says. It stops after `entries` entries, or at the first
/// entry that needs a write once `writes` writes are spent, which it
/// leaves below the cursor for the next block: the cursor never passes an
/// entry it could not stamp. The cursor goes at 0.
/// Walking down keeps the pass whole across the list's swap: a removal
/// (`roster::candidate_remove`) moves the last entry into the hole, and
/// that entry is still below the cursor, or the pass has stamped it, or a
/// join wrote it with its fence. A removal leaves the cursor as it is, so
/// it reads nothing more under any rule set. Returns the records read and
/// written, the cursor's and RosterScan's included.
pub fn fence_step(s: &mut dyn StateWrite, entries: u32, writes: u32) -> Result<(u64, u64), ExecError> {
    let Some(cursor) = fence_cursor(&*s)? else { return Ok((0, 0)) };
    let next = cursor.min(super::roster::scan(&*s)?.candidates);
    let (mut read, mut written, mut stamped) = (2u64, 0u64, 0u32);
    let mut at = next;
    while at > 0 && next - at < entries {
        let i = at - 1;
        let k = keys::candidate_at(i);
        let mut e = typed::get_present::<CandidateAt, _>(&*s, &k, "a candidate list with a gap")?;
        read += 1;
        if e.flags & CandidateAt::ADDRESS != 0 {
            read += 1;
            let f = crate::wallet::fence_of(&*s, &address_of(&e.account))?;
            if e.fence() != f {
                if stamped == writes {
                    break;
                }
                e.set_fence(f);
                typed::put(s, &k, &e)?;
                written += 1;
                stamped += 1;
            }
        }
        at = i;
    }
    if at == 0 {
        records::remove(s, &keys::fence_scan())?;
    } else {
        typed::put(s, &keys::fence_scan(), &FenceScan { next: at })?;
    }
    Ok((read, written + 1))
}

/// The whole pass at once, for the tests: the cursor, then chunks until it
/// is done.
#[cfg(test)]
pub fn fence_pass(s: &mut dyn StateWrite) -> Result<(u64, u64), ExecError> {
    let mut out = (0, fence_start(s)?);
    while fence_cursor(&*s)?.is_some() {
        let (r, w) = fence_step(s, u32::MAX, u32::MAX)?;
        out = (out.0 + r, out.1 + w);
    }
    Ok(out)
}

/// The NAMED keys of `a`'s KeyAuthAt list, ascending by keyId.
pub fn named_keys<V: StateView + ?Sized>(view: &V, a: &B32) -> Result<Vec<(B32, KeyAuth)>, ExecError> {
    let k = keys::validator_auth(a);
    if !records::exists(view, &k)? {
        return Ok(Vec::new());
    }
    let va = typed::get::<ValidatorAuth, _>(view, &k)?;
    let mut out = Vec::new();
    for j in 0..va.listed {
        let kid = typed::get_present::<KeyAuthAt, _>(view, &keys::key_auth_at(a, j), "a key list with a gap")?.key_id;
        let rec = typed::get_present::<KeyAuth, _>(view, &keys::key_auth(&kid), "a listed key with no KeyAuth")?;
        if rec.status == KeyAuth::NAMED {
            out.push((kid, rec));
        }
    }
    out.sort_by_key(|x| x.0);
    Ok(out)
}

/// AccountKeys' `wallets` of `a`: [L] an identity's bound wallets,
/// ascending; none for an address account, its account word its wallet.
pub fn wallets_of<V: StateView + ?Sized>(view: &V, a: &B32) -> Result<Vec<[u8; 20]>, ExecError> {
    if is_address_account(view, a)? {
        return Ok(Vec::new());
    }
    let mut w = crate::bindings::bound_wallets(view, a)?;
    w.sort();
    Ok(w)
}

/// 8.1's invariant: AccountKeys[a] from its inputs, `None` when `a` names
/// no key.
pub fn keys_of<V: StateView + ?Sized>(view: &V, a: &B32) -> Result<Option<AccountKeys>, ExecError> {
    let named = named_keys(view, a)?;
    if named.is_empty() {
        return Ok(None);
    }
    let keys = named.iter().map(|(_, r)| NamedKey { pubkey: r.pubkey, share: r.share }).collect();
    Ok(Some(AccountKeys { keys, wallets: wallets_of(view, a)? }))
}

/// A hook's write: `a`'s CandidateAt entry with `set` applied, when `a` is
/// listed, written only when it changes. Reads ValidatorAuth for
/// `candidateAt`, and the entry. Returns whether `a` is listed.
pub fn set(s: &mut dyn StateWrite, a: &B32, f: impl FnOnce(&mut CandidateAt)) -> Result<bool, ExecError> {
    let vk = keys::validator_auth(a);
    if !records::exists(&*s, &vk)? {
        return Ok(false);
    }
    let at = typed::get::<ValidatorAuth, _>(&*s, &vk)?.candidate_at;
    let Some(i) = at.checked_sub(1) else { return Ok(false) };
    let k = keys::candidate_at(i);
    let cur = typed::get_present::<CandidateAt, _>(&*s, &k, "a listed account with no entry")?;
    let mut e = cur.clone();
    f(&mut e);
    if e != cur {
        typed::put(s, &k, &e)?;
    }
    Ok(true)
}

/// AccountKeys[a] becomes `rec`, or goes when `rec` names no key; written
/// only when it changes.
pub fn keys_put(s: &mut dyn StateWrite, a: &B32, rec: Option<AccountKeys>) -> Result<(), ExecError> {
    let k = keys::account_keys(a);
    let held = records::exists(&*s, &k)?;
    match rec.filter(|r| !r.keys.is_empty()) {
        None => {
            if held {
                records::remove(s, &k)?;
            }
        }
        Some(r) => {
            if !held || typed::get::<AccountKeys, _>(&*s, &k)? != r {
                typed::put(s, &k, &r)?;
            }
        }
    }
    Ok(())
}

/// A hook's write: a NAMED key, by its public key, leaves AccountKeys[a],
/// which goes with the last.
pub fn keys_drop(s: &mut dyn StateWrite, a: &B32, pubkey: &BlsKey) -> Result<(), ExecError> {
    let k = keys::account_keys(a);
    if !records::exists(&*s, &k)? {
        return Err(ExecError::Invariant("a NAMED key leaving an account with no AccountKeys"));
    }
    let mut r = typed::get::<AccountKeys, _>(&*s, &k)?;
    r.keys.retain(|n| n.pubkey != *pubkey);
    keys_put(s, a, Some(r))
}

/// [L] 8.1's binding hook, after a binding, an unbinding or a merge's step
/// 1 (5.7), and after a Principal is created under an id whose first 12
/// bytes are zero: for each of `accounts` with a ValidatorAuth, its
/// entry's `flags` and `excludedUntilDay` (the incident move) and its
/// AccountKeys `wallets`, from their inputs.
pub fn binding_moved(s: &mut dyn StateWrite, accounts: &[B32]) -> Result<(), ExecError> {
    for a in accounts {
        if !records::exists(&*s, &keys::validator_auth(a))? {
            continue;
        }
        // [L] only: under native membership no binding calls the hook.
        let (fl, ex) = (flags(&*s, a, true)?, crate::settle::incident(&*s, a)?.excluded_until_day);
        set(s, a, |e| {
            e.flags = fl;
            e.excluded_until_day = ex;
        })?;
        let k = keys::account_keys(a);
        if records::exists(&*s, &k)? {
            let r = typed::get::<AccountKeys, _>(&*s, &k)?;
            let wallets = wallets_of(&*s, a)?;
            keys_put(s, a, Some(AccountKeys { wallets, ..r }))?;
        }
    }
    Ok(())
}

/// A test's or vector's stand-in for the hooks when it writes their inputs
/// directly to set up a case: each account's entry and AccountKeys from
/// its inputs (the reference's `refresh`). No step of the chain calls it.
pub fn refresh(s: &mut dyn StateWrite, accounts: &[B32]) -> Result<(), ExecError> {
    refresh_in(s, accounts, true)
}

/// `refresh` with an address account read through its binding or not
/// (`flags`): a test's stand-in under native membership passes false.
pub fn refresh_in(s: &mut dyn StateWrite, accounts: &[B32], through_bindings: bool) -> Result<(), ExecError> {
    refresh_with(s, accounts, through_bindings, false)
}

/// `refresh_in`, and from rule version 12 (`fences`) each entry's fence
/// (`entry_in`).
pub fn refresh_with(
    s: &mut dyn StateWrite,
    accounts: &[B32],
    through_bindings: bool,
    fences: bool,
) -> Result<(), ExecError> {
    for a in accounts {
        let vk = keys::validator_auth(a);
        if !records::exists(&*s, &vk)? {
            continue;
        }
        let at = typed::get::<ValidatorAuth, _>(&*s, &vk)?.candidate_at;
        if let Some(i) = at.checked_sub(1) {
            let e = entry_in(&*s, a, through_bindings, fences)?;
            typed::put(s, &keys::candidate_at(i), &e)?;
        }
        let r = keys_of(&*s, a)?;
        keys_put(s, a, r)?;
    }
    Ok(())
}
