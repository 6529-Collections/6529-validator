//! `GET /v1/validators/days/{day}?after=&limit=`: the chain's list of
//! validators for UTC day `day`, as its Roster record (0x0C17) commits it
//! (CHAIN-SPEC 8.1): the record's counts, then the list's entries ascending
//! by keyId, each with its account's wallet and identity at the read. A
//! node keeps a day's list beside the state, not in it
//! (`consensus::RosterStore`), under the record's root. The read tap copies
//! each list the views' states name off the node's store once ([`copy`]),
//! so the route reads it off the driver as every other read does, and a
//! node serves the same answer at `/api/v1/chain/id/validators/days/{day}`.
//!
//! **Which days.** Exactly the days whose Roster record the read's state
//! holds: from `RosterScan.oldestRoster` to the newest day fixed. A day's
//! list is fixed during the day before, so tomorrow's is there once its fix
//! has run. Each fix drops the records up to `D - faultWindowDays - 2`
//! (`consensus::roster`'s retention, longer while a fault's class-S raise
//! runs): about a week back. Any other day, older, not fixed yet, or before
//! the chain began, is 404 `no_day`, whose message names the days the read
//! holds. It is never `not_found`, which a node without this route gives,
//! so a reader can tell the two apart. A day whose record the read holds
//! but whose list this node hasn't copied is 503: ask again.
//!
//! **The answer:** `day`; `rosterRoot`; `keys` and `accounts`, the record's
//! counts of the list's keys and of its distinct accounts; `weight`, the
//! list's total weight W; `flags`, the record's; `kept`, KEPT set: the fix
//! left no key, so the day carries the day before's list, each entry's
//! first-day and active flags with it; and `rows`, a page of the list.
//!
//! **Each row:** `keyId`; `code`, the key's code as the validator app
//! shows it; `account`, the 32-byte account the key validates for;
//! `wallet`, the wallet of an address account, null for any other account;
//! `principalId`, the identity the account is in at the read (a wallet's
//! AddressBinding, an identity's own account itself), null for a wallet
//! bound to no identity and for an account that is neither a wallet's nor
//! an identity's at the read (an identity gone since the list was fixed),
//! whose `wallet` is null too; `weight`, its counted weight on the day;
//! `first`, its account's first day on the list; `active`, counted in the
//! day's active weight X.
//!
//! Rows page by `after`, a keyId (the `next` of the page before), and
//! `limit`, at most [`MAX_KEYS`] a page.

use std::sync::Arc;

use chain_exec::consensus::roster;
use chain_exec::consensus::RosterEntry;
use chain_exec::typed::{self, Roster};
use chain_node::read::RosterRead;
use chain_state::keys::{self, family, KeyBuilder};
use chain_state::records;
use chain_state::state::StateScan;
use chain_state::State;
use chain_tx::hash::{word_address, B32};
use node_api::hex::{h, h32, key_code};
use serde_json::{json, Value as J};

use super::reads::{ApiError, Rows};
use super::Hub;

/// The most rows one page gives.
pub const MAX_KEYS: usize = 1_000;

/// A day's list, copied off the node's store once under its root,
/// ascending by keyId.
#[derive(Debug)]
pub struct RosterHeld {
    pub day: u32,
    pub root: B32,
    pub entries: Vec<RosterEntry>,
}

/// The Roster records `s` holds, ascending by day.
///
/// # Errors
///
/// The state can't be read.
pub fn held_days(s: &State) -> Result<Vec<(u32, Roster)>, ApiError> {
    let prefix = KeyBuilder::new(family::ROSTER).build();
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = s.range(&prefix, after.as_deref(), 64)?;
        let done = page.len() < 64;
        for (k, _) in &page {
            let Some(day) = k.get(2..6).and_then(|b| <[u8; 4]>::try_from(b).ok()).map(u32::from_be_bytes) else {
                continue;
            };
            out.push((day, typed::get::<Roster, _>(s, k)?));
        }
        after = page.last().map(|(k, _)| k.clone());
        if done {
            return Ok(out);
        }
    }
}

/// Copies to `hub`, off `rosters`, each list `state` names (its Roster
/// records, by day and root) that `hub` doesn't hold yet; true when it
/// copied one. A list the store doesn't hold is left, and the route
/// answers 503 for its day; a state that can't be read copies nothing.
pub fn copy(hub: &Hub, rosters: &dyn RosterRead, state: &State) -> bool {
    let Ok(days) = held_days(state) else { return false };
    let mut copied = false;
    for (day, rec) in days {
        if hub.roster_list(day, &rec.roster_root).is_some() {
            continue;
        }
        if let Some(list) = rosters.list(day, &rec.roster_root) {
            hub.add_roster_list(RosterHeld { day, root: rec.roster_root, entries: list.to_vec() });
            copied = true;
        }
    }
    copied
}

/// 404 `no_day`: the read's state holds no Roster record of `day`. The
/// message names the days it holds (`held`, ascending).
fn no_day(day: u32, held: &[(u32, Roster)]) -> ApiError {
    let span = match (held.first(), held.last()) {
        (Some((a, _)), Some((b, _))) => format!("it holds days {a} to {b}"),
        _ => "it holds none".to_string(),
    };
    ApiError::new(404, "no_day", format!("this read of the chain holds no list of validators for day {day}; {span}"))
}

/// Day `day`'s list at a read of `s`: the record's fields, then the rows
/// after `after` (a keyId), at most `limit` (1 to [`MAX_KEYS`]), each with
/// its cursor, and the cursor of the next page when rows are left.
///
/// # Errors
///
/// 404 `no_day` for a day `s` holds no record of; 503 while `hub` holds no
/// copy of its list; a state read that fails.
pub fn day(
    hub: &Hub,
    s: &State,
    day: u32,
    after: Option<&B32>,
    limit: usize,
) -> Result<(J, Rows, Option<String>), ApiError> {
    let held = held_days(s)?;
    let Some((_, rec)) = held.iter().find(|(d, _)| *d == day) else {
        return Err(no_day(day, &held));
    };
    let list: Arc<RosterHeld> = hub.roster_list(day, &rec.roster_root).ok_or_else(|| {
        ApiError::unavailable(format!("this node hasn't copied day {day}'s list of validators yet; try again"))
    })?;
    let entries = &list.entries;
    let limit = limit.clamp(1, MAX_KEYS);
    let start = after.map_or(0, |a| entries.partition_point(|e| e.key_id <= *a));
    let page = &entries[start..entries.len().min(start + limit)];
    let next = if start + page.len() < entries.len() { page.last().map(|e| h32(&e.key_id)) } else { None };
    let rows = page.iter().map(|e| Ok((row_json(s, e)?, h32(&e.key_id)))).collect::<Result<Rows, ApiError>>()?;
    let head = json!({
        "day": day,
        "rosterRoot": h32(&rec.roster_root),
        "keys": rec.keys,
        "accounts": rec.accounts,
        "weight": rec.w.to_string(),
        "flags": rec.flags,
        "kept": rec.flags & Roster::KEPT != 0,
    });
    Ok((head, rows, next))
}

/// One row: the entry, with its account's wallet and identity at the read.
fn row_json(s: &State, e: &RosterEntry) -> Result<J, ApiError> {
    let (wallet, principal) = if roster::is_address_account(s, &e.account)? {
        let w = word_address(&e.account);
        let p = match &w {
            Some(w) => chain_exec::bindings::binding_of(s, w)?.map(|b| b.principal_id),
            None => None,
        };
        (w, p)
    } else if records::exists(s, &keys::principal(&e.account))? {
        (None, Some(e.account))
    } else {
        (None, None)
    };
    Ok(json!({
        "keyId": h32(&e.key_id),
        "code": key_code(&e.pubkey),
        "account": h32(&e.account),
        "wallet": wallet.map(|w| h(&w)),
        "principalId": principal.map(|p| h32(&p)),
        "weight": e.weight.to_string(),
        "first": e.first,
        "active": e.active,
    }))
}
