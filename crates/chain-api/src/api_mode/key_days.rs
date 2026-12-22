//! `GET /v1/identities/{p}/validators/days` and
//! `GET /v1/wallets/{W}/validators/days`: for each of an identity's
//! validator keys, the days it signed and the days it missed, so both
//! identity pages say the same of any identity. The wallet route answers
//! for the identity the wallet is in.
//!
//! **Where it comes from.** A key signed award day d when the chain holds
//! its mark for d (`KeyAttest`, 0x0924): it attested a root of TDH day d
//! before d + 1 applied, which is what makes its award for the day count.
//! The chain deletes the marks once the day settles, so this node keeps a
//! copy of each day's marks over the day's list of validators (Roster(d))
//! from when d + 1 applies (`chain_node::read::days::KeyDaysRead`, the
//! newest 64 days). A key on Roster(d) signed d with the mark and missed it
//! without; an ABSTAIN leaves no mark, so it is a missed day. A key not on
//! Roster(d) neither signed nor missed d.
//!
//! **The answer.**
//! - `from`, `to`: UTC day numbers, the award days. Without `to`, the
//!   newest day this node holds (with none, the day before the finalized
//!   state's TDH day, the newest it could hold); without `from`, the
//!   [`DAYS_DEFAULT`] days ending at `to`, the record a validator page
//!   counts; with `from` alone, up to [`DAYS_MOST`] days from it, at most
//!   to the newest. At most [`DAYS_MOST`] days a read: more, or `from`
//!   after `to`, or a value that isn't a day number, is 400 `bad_request`.
//! - `held`: the first and last day in the range this node holds, null
//!   when none; `gaps`, the days between them it doesn't. A day not held is
//!   neither signed nor missed: a day before this node's record began, or
//!   one whose marks the chain had begun to delete when it looked.
//! - `keys`: the identity's keys as `/validators` lists them (each wallet's
//!   address account's, then the identity's own, NAMED and DROPPED), each
//!   with `wallet` (or `account` for the identity's own), `code`, `status`,
//!   `listed` (the held days it was on the day's list), and `signed` and
//!   `missed`, those days ascending. `signed` and `missed` together are
//!   `listed`.
//!
//! The keys come from the read's state (`at`); the days only from blocks
//! whose closing apply is final, the same at every `at` and on every node
//! that holds them. The days are this node's record as it stands, not a
//! state's, so they don't follow a pin: a read pinned to a height
//! (`?height=`) is 400 `bad_request`. 404 `no_identity` for no such
//! identity; 503 `unavailable` while the node's chain or its record isn't
//! read yet; a node built before these routes answers 404 `not_found`.

use chain_node::read::days::KeyDaysRead;
use chain_tx::hash::B32;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::{ApiError, Ctx};
use super::validators::IdKey;
use super::Hub;

/// The days a read gives without `from`: the 41 days a validator page
/// counts.
pub const DAYS_DEFAULT: u32 = 41;
/// The most days a read gives: all the node keeps.
pub const DAYS_MOST: u32 = 64;

/// Identity `p`'s keys' days at the read `c`, `from` and `to` as the query
/// gives them.
pub fn route(hub: &Hub, c: &Ctx<'_>, p: &B32, from: Option<&str>, to: Option<&str>) -> Result<J, ApiError> {
    let keys = super::validators::identity_keys(c.state, p)?;
    let driver = hub.driver().ok_or_else(|| ApiError::unavailable("the node's chain isn't running"))?;
    let read = (driver.read)().ok_or_else(|| ApiError::unavailable("the node's record of the days isn't read yet"))?;
    let record = &read.days.keys;
    if read.days.building && record.days.is_empty() {
        return Err(ApiError::unavailable("this node is still reading its record of the days; try again"));
    }
    let newest = record.newest().unwrap_or_else(|| read.finalized_tdh_day.saturating_sub(1));
    let (from, to) = range(from, to, newest)?;
    Ok(answer(p, &keys, record, from, to))
}

/// The read's days: `from` and `to` as asked, else the module doc's
/// defaults, `newest` the newest day the record holds or could hold.
pub fn range(from: Option<&str>, to: Option<&str>, newest: u32) -> Result<(u32, u32), ApiError> {
    let day =
        |s: &str, what: &str| s.parse::<u32>().map_err(|_| ApiError::bad(format!("{s}: {what} is a UTC day number")));
    let from = from.filter(|s| !s.is_empty()).map(|s| day(s, "from")).transpose()?;
    let to = to.filter(|s| !s.is_empty()).map(|s| day(s, "to")).transpose()?;
    let (from, to) = match (from, to) {
        (Some(f), Some(t)) => (f, t),
        (None, Some(t)) => (t.saturating_sub(DAYS_DEFAULT - 1), t),
        (Some(f), None) => (f, newest.min(f.saturating_add(DAYS_MOST - 1)).max(f)),
        (None, None) => (newest.saturating_sub(DAYS_DEFAULT - 1), newest),
    };
    if from > to {
        return Err(ApiError::bad(format!("from ({from}) is after to ({to})")));
    }
    if to - from >= DAYS_MOST {
        return Err(ApiError::bad(format!("at most {DAYS_MOST} days a read")));
    }
    Ok((from, to))
}

/// The answer for identity `p`, its keys `keys`, from `record` over the
/// days `from` to `to`.
pub fn answer(p: &B32, keys: &[IdKey], record: &KeyDaysRead, from: u32, to: u32) -> J {
    let held = record.held(from, to);
    let span = held.first().copied().zip(held.last().copied());
    let gaps: Vec<u32> = match span {
        Some((a, b)) => (a..=b).filter(|d| held.binary_search(d).is_err()).collect(),
        None => Vec::new(),
    };
    let rows: Vec<J> = keys
        .iter()
        .map(|k| {
            let r = record.of(&k.key_id, from, to);
            let mut j = json!({
                "keyId": h32(&k.key_id),
                "code": k.code.as_str(),
                "status": k.status,
                "listed": r.listed,
                "signed": r.signed,
                "missed": r.missed,
            });
            match k.wallet {
                Some(w) => j["wallet"] = json!(h(&w)),
                None => j["account"] = json!(h32(&k.account)),
            }
            j
        })
        .collect();
    json!({
        "principalId": h32(p),
        "from": from,
        "to": to,
        "held": span.map(|(a, b)| json!({ "from": a, "to": b })),
        "gaps": gaps,
        "keys": rows,
    })
}
