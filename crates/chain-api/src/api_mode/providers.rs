//! The AI row's reads (P61 1.17): a provider's record with its serving
//! keys, and a serving key's owner, at the read's state. The validator's
//! page reads them through the local API's identity routes (`providers`
//! among `node_api::chain::ID_ROUTES`) to check a provider's change before
//! any wallet signs it: the record's version and grant number, which keys
//! a grant keeps, adds or retires, and whether a key is another
//! provider's. Each answers what the chain's state holds, nothing more.
//!
//! - `GET /v1/providers/{address}`: [`provider`], 404 for an address with
//!   no record.
//! - `GET /v1/providers/keys/{publicKey}`: [`key_owner`], 404 for a key no
//!   provider ever listed.
//! - `GET /v1/anchor`: [`anchor`], the epoch and RANDAO mix a signed key
//!   list names (6529 AI's page), 404 while the read's state
//!   holds none; `GET /v1/anchor/{epoch}`, the same of that epoch, 404 for
//!   one that hasn't ended or whose mix the state no longer holds, so a
//!   poster checks a list's anchor before it pays.

use chain_exec::typed::{self, Provider, ServingKey, ServingKeyOwner};
use chain_state::state::StateView;
use chain_state::{keys, records};
use chain_tx::ai_ops::{status, MAX_GRANT_POST_MS};
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::schedule::Schedule;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::ApiError;

/// The retired keys [`provider`] lists at most, newest index first: as
/// many as a record lists, so a page sees every key the last grants left
/// out.
pub const RETIRED_MOST: usize = 60;

/// One serving key's life under one index.
fn key_json(i: u16, k: &ServingKey) -> J {
    json!({ "index": i, "publicKey": h32(&k.public_key), "activeFrom": k.active_from, "retiredAt": k.retired_at })
}

/// `address`'s Provider record, or `None` without one: its fields, its
/// status in words (`active` or `paused`), the keys its last grant lists
/// (`keys`, ascending index, each with its ServingKey record) and the
/// newest of the keys it no longer lists (`retired`, at most
/// [`RETIRED_MOST`], highest index first).
pub fn provider<S: StateView + ?Sized>(s: &S, address: &[u8; 20]) -> Result<Option<J>, ApiError> {
    let id = address_word(address);
    let k = keys::provider(&id);
    if !records::exists(s, &k)? {
        return Ok(None);
    }
    let p = typed::get::<Provider, _>(s, &k)?;
    let serving = |i: u16| -> Result<J, ApiError> {
        let r = typed::get_present::<ServingKey, _>(s, &keys::serving_key(&id, i), "a provider's ServingKey record")?;
        Ok(key_json(i, &r))
    };
    let listed = p.keys.iter().map(|i| serving(*i)).collect::<Result<Vec<_>, _>>()?;
    let mut retired = Vec::new();
    for i in (0..p.next_key_index).rev().filter(|i| !p.keys.contains(i)) {
        if retired.len() == RETIRED_MOST {
            break;
        }
        retired.push(serving(i)?);
    }
    let status = match p.status {
        status::ACTIVE => J::from("active"),
        status::PAUSED => J::from("paused"),
        other => J::from(other),
    };
    Ok(Some(json!({
        "provider": h(address),
        "providerId": h32(&id),
        "version": p.version,
        "status": status,
        "offers": p.offers,
        "classes": p.classes,
        "docCid": h(&p.doc_cid),
        "docHash": h32(&p.doc_hash),
        "contact": p.contact.iter().map(|c| h(c)).collect::<Vec<_>>(),
        "grantVersion": p.grant_version.to_string(),
        "registeredAt": p.registered_at,
        "nextKeyIndex": p.next_key_index,
        "keys": listed,
        "retired": retired,
    })))
}

/// A signed key list's anchor at the read's state: `epoch`, or the newest
/// epoch that had ended by the read's block, the one before RandaoState's
/// `lastEpoch`; its RANDAO mix; `endedAt`, when it ended on `schedule`'s
/// clock; and `until`, the first moment a grant naming it no longer lands
/// (SERVING_GRANT's check 1), the earlier of two:
/// - `maxGrantPostMs` after `endedAt`, the second test's bound;
/// - randaoKeepMs after the epoch began: the chain deletes
///   `RandaoMix[epoch]` at the end of the first block from then (4.5), and
///   the third test's read finds none after it. randaoKeepMs is the
///   smallest of the rule sets in force from the read's slot up to the
///   second test's bound (`least_keep`): an entry already in the schedule
///   that lowers it deletes the mix sooner. At 7 days this is the earlier,
///   by an epoch.
///
/// Read at the finalized block, the default, the epoch is final, as the
/// client names it. `None` for an epoch that hasn't ended by the read's
/// block, or whose mix the state no longer holds.
pub fn anchor<S: StateView + ?Sized>(
    s: &S,
    schedule: &Schedule,
    read_slot: u64,
    epoch: Option<u64>,
) -> Result<Option<J>, ApiError> {
    if !records::exists(s, &keys::randao_state())? {
        return Ok(None);
    }
    let last = chain_state::randao::state(s)?.last_epoch;
    let Some(epoch) = epoch.or(last.checked_sub(1)).filter(|e| *e < last) else { return Ok(None) };
    let Some(mix) = chain_state::randao::mix_of(s, epoch)? else { return Ok(None) };
    let start = |e: u64| schedule.epoch_first_slot(e).and_then(|slot| schedule.slot_start_ms(slot));
    let gap = || ApiError::new(500, "schedule", "an epoch the schedule has no time for");
    let (began, ended) = (start(epoch).ok_or_else(gap)?, start(epoch + 1).ok_or_else(gap)?);
    let bound = ended.saturating_add(MAX_GRANT_POST_MS);
    let keep = least_keep(schedule, read_slot, bound)
        .ok_or_else(|| ApiError::new(500, "schedule", "no rule set at the read's slot"))?;
    let until = bound.min(began.saturating_add(keep));
    Ok(Some(json!({ "epoch": epoch, "mix": h32(&mix), "endedAt": ended, "until": until })))
}

/// The smallest randaoKeepMs among the rule sets in force from slot `from`
/// until time `before`: the one in force at `from` and each later entry's
/// that activates before then. A mix's life is the keep in force when the
/// chain deletes it (4.5), so a later entry that lowers the keep ends it
/// sooner. `None` before entry 0.
fn least_keep(schedule: &Schedule, from: u64, before: u64) -> Option<u64> {
    let first = schedule.index_at(from)?;
    let later = schedule.entries().iter().enumerate().skip(first + 1);
    let later = later.take_while(|(_, e)| e.activation_time_ms < before).map(|(i, _)| i);
    std::iter::once(first).chain(later).filter_map(|i| schedule.rules(i)).map(|r| r.randao_keep_ms).min()
}

/// The provider a serving key belongs to for good, and its newest index:
/// `{ publicKey, provider (its address), keyIndex, listed (the provider's
/// last grant lists it), activeFrom, retiredAt }`, or `None` for a key no
/// provider ever listed.
pub fn key_owner<S: StateView + ?Sized>(s: &S, public_key: &B32) -> Result<Option<J>, ApiError> {
    let k = keys::serving_key_owner(public_key);
    if !records::exists(s, &k)? {
        return Ok(None);
    }
    let o = typed::get::<ServingKeyOwner, _>(s, &k)?;
    let address =
        word_address(&o.provider).ok_or_else(|| ApiError::new(500, "state", "a provider that isn't an address"))?;
    let p = typed::get_present::<Provider, _>(s, &keys::provider(&o.provider), "a key owner's Provider record")?;
    let r = typed::get_present::<ServingKey, _>(s, &keys::serving_key(&o.provider, o.key_index), "an owner's key")?;
    Ok(Some(json!({
        "publicKey": h32(public_key),
        "provider": h(&address),
        "keyIndex": o.key_index,
        "listed": p.keys.contains(&o.key_index),
        "activeFrom": r.active_from,
        "retiredAt": r.retired_at,
    })))
}
