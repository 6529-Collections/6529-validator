//! A daily profile is the binding and credit at the finalized block that
//! applied the day. Never substitute a later view, even for the same day.

use std::collections::BTreeSet;

use chain_exec::ratings::cap::{cap_wallets_with_parts, CapPart};
use chain_exec::typed::Principal;
use chain_node::engine::daily::cards::{self, Unavailable};
use chain_node::engine::daily::profiles::{Profile, Snapshot, Source};
use chain_tx::hash::{Abi, B32, ZERO32};
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::http::Request;
use super::reads::{self, ApiError};
use super::routes::{self, need_word, Answer};
use super::{Hub, Point, Views};

const MAX_FILTER: usize = 100;
const SPLIT: &str = "split_cluster";
const NO_DETAILS: &str = "missing_details";

fn unavailable() -> ApiError {
    ApiError::new(503, "snapshot_unavailable", "this node lacks a matching finalized profile snapshot for that day")
}

fn mismatch() -> ApiError {
    ApiError::new(409, "snapshot_mismatch", "the requested snapshot or page does not match this read")
}

fn source_json(s: &Source) -> J {
    json!({
        "day": s.day, "height": s.height, "root": h32(&s.root), "slot": s.slot, "time": s.time_ms,
        "network": h32(&s.network_id), "appStateRoot": h32(&s.app_state_root),
        "registrationRoot": h32(&s.registration_root), "walletRoot": h32(&s.roots.wallet_root),
        "walletCount": s.roots.wallet_count, "tokenRoot": h32(&s.token_root),
    })
}

/// A pagination key only. It is neither a new commitment nor a proof.
fn source_key(s: &Source) -> B32 {
    Abi::tagged("6529.Api.TdhProfileSource.v1")
        .bytes32(&s.network_id)
        .uint(s.day.into())
        .uint(s.height.into())
        .bytes32(&s.root)
        .bytes32(&s.app_state_root)
        .bytes32(&s.registration_root)
        .bytes32(&s.roots.wallet_root)
        .bytes32(&s.token_root)
        .hash()
}

fn snapshot_key(s: &Snapshot) -> B32 {
    Abi::tagged("6529.Api.TdhProfiles.v1")
        .bytes32(&source_key(&s.source))
        .bytes32(&s.previous.as_ref().map_or(ZERO32, source_key))
        .hash()
}

/// The engine has checked the finalized ancestry. Cross-check either
/// source against its finalized view while it is still in the hub.
fn valid_source(hub: &Hub, now: &Views, s: &Source) -> bool {
    let last = now.finalized.at;
    if s.roots.day != s.day
        || s.network_id != now.network_id
        || s.height > last.height
        || s.slot > last.slot
        || now.schedule.slot_start_ms(s.slot) != Some(s.time_ms)
    {
        return false;
    }
    let matches = |view: &Views| {
        let side = &view.finalized;
        side.at.root == s.root
            && side.at.slot == s.slot
            && side.state.roots() == (s.app_state_root, s.registration_root)
    };
    if s.height == last.height {
        return matches(now);
    }
    hub.views_at(s.height).is_none_or(|(v, finalized)| !finalized || matches(&v))
}

fn check(hub: &Hub, now: &Views, day: u32, snapshot: &Snapshot) -> Result<(), ApiError> {
    let s = &snapshot.source;
    if s.day != day || !valid_source(hub, now, s) || snapshot.lists.roots(day) != Some(s.roots) {
        return Err(unavailable());
    }
    if let Some(previous) = &snapshot.previous {
        if previous.day.checked_add(1) != Some(day)
            || previous.height >= s.height
            || previous.slot >= s.slot
            || !valid_source(hub, now, previous)
        {
            return Err(unavailable());
        }
    }
    Ok(())
}

fn query(req: &Request, paged: bool, cards: bool) -> Result<(), ApiError> {
    let mut seen = BTreeSet::new();
    for (key, value) in &req.query {
        let allowed = match key.as_str() {
            "at" => value == "finalized",
            "height" | "root" | "snapshot" => true,
            "limit" | "after" => paged,
            "cards" => cards,
            _ => false,
        };
        if !allowed || value.is_empty() || !seen.insert(key) {
            return Err(ApiError::bad("use one value per supported parameter and only finalized profile reads"));
        }
    }
    Ok(())
}

fn pin(req: &Request, source: &Source, snapshot: &B32) -> Result<(), ApiError> {
    if let Some(height) = req.query("height") {
        if height.parse::<u64>().map_err(|_| ApiError::bad("height is a block height"))? != source.height {
            return Err(mismatch());
        }
    }
    for (key, expected) in [("root", &source.root), ("snapshot", snapshot)] {
        if let Some(value) = req.query(key) {
            if need_word(value, key)? != *expected {
                return Err(mismatch());
            }
        }
    }
    Ok(())
}

pub(super) fn read(
    hub: &Hub,
    now: &Views,
    req: &Request,
    day: &str,
    tail: &[&str],
) -> Result<(Point, Answer), ApiError> {
    let day = routes::day_of(day)?;
    let profile = match tail {
        [] => None,
        [id] | [id, "cards"] => Some(need_word(id, "a principal id")?),
        _ => return Err(ApiError::not_found("no such profile route")),
    };
    let cards = tail.len() == 2;
    query(req, profile.is_none() || cards, cards)?;
    let snapshot = hub.profiles(day).ok_or_else(unavailable)?;
    check(hub, now, day, &snapshot)?;
    let source = &snapshot.source;
    let key = snapshot_key(&snapshot);
    pin(req, source, &key)?;
    let mut answer = if let Some(id) = profile {
        let row = snapshot.get(&id).ok_or_else(|| super::validators::no_identity("that principal id on this day"))?;
        if cards {
            card_page(hub, req, &snapshot, &key, row)?
        } else {
            explain(&snapshot, row)?
        }
    } else {
        profile_page(hub, req, &snapshot, &key)?
    };
    answer.data["day"] = json!(day);
    answer.data["snapshot"] = json!(h32(&key));
    answer.data["source"] = source_json(source);
    answer.data["previousSource"] = snapshot.previous.as_ref().map_or(J::Null, source_json);
    let point = Point { height: source.height, slot: source.slot, root: source.root, time_ms: source.time_ms };
    Ok((point, answer))
}

fn cursor<'a>(req: &'a Request, scope: &B32) -> Result<Option<&'a str>, ApiError> {
    let Some(value) = req.query("after") else { return Ok(None) };
    let (anchor, position) = value.split_once('_').ok_or_else(|| ApiError::bad("after must be a page cursor"))?;
    if need_word(anchor, "cursor key")? != *scope {
        return Err(mismatch());
    }
    Ok(Some(position))
}

fn profile_json(p: &Profile) -> J {
    let kind = match p.kind {
        Principal::PERSON => "person",
        Principal::SHARED => "shared",
        _ => "other",
    };
    let status = match p.status {
        Principal::ACTIVE => "active",
        Principal::HELD => "held",
        Principal::MERGING => "merging",
        Principal::MERGED => "merged",
        _ => "other",
    };
    json!({
        "principalId": h32(&p.id), "handle": (!p.handle.is_empty()).then_some(&p.handle),
        "kind": kind, "status": status, "tdh": p.tdh.to_string(),
    })
}

fn profile_page(hub: &Hub, req: &Request, s: &Snapshot, key: &B32) -> Result<Answer, ApiError> {
    let after = cursor(req, key)?.map(|id| need_word(id, "cursor principal")).transpose()?;
    if after.is_some_and(|id| s.get(&id).is_none()) {
        return Err(ApiError::bad("after is outside the snapshot"));
    }
    let limit = routes::limit_of(req, 500)?.clamp(1, reads::MAX_TDH_ROWS);
    let (page, more) = s.page(after.as_ref(), limit);
    let prefix = h32(key);
    let end = |id: &B32| format!("{prefix}_{}", h32(id));
    let rows = page.iter().map(|row| (profile_json(row), end(&row.id))).collect();
    let mut answer = routes::list(hub, rows, more.as_ref().map(end));
    answer.data = json!({ "count": s.rows.len(), "rows": answer.data });
    Ok(answer)
}

fn explain(snapshot: &Snapshot, p: &Profile) -> Result<Answer, ApiError> {
    let details = snapshot.checked_details();
    let mut parts = Vec::new();
    let mut reason = None;
    let mut base = 0u128;
    let mut before_rounding = 0u128;
    let mut rate = Some(0u128);
    let credit = cap_wallets_with_parts(&*snapshot.lists, &snapshot.source.roots, &p.wallets, |part, amount| {
        let figures = cards::part_figures(&part, details);
        match (&part, figures) {
            (CapPart::Missing(_), _) => {}
            (CapPart::Split { .. }, _) => reason = Some(SPLIT),
            (_, Some(f)) => {
                base += f.base;
                before_rounding += f.base * f.beta;
                rate = rate.and_then(|n| n.checked_add(f.rate_e4));
            }
            (_, None) => reason = reason.or(Some(NO_DETAILS)),
        }
        parts.push(reads::tdh_part(part, amount, &p.wallets, figures));
    })
    .map_err(|_| unavailable())?;
    if credit != p.tdh || rate.is_none() {
        return Err(unavailable());
    }
    let complete = reason.is_none();
    let mut data = profile_json(p);
    data["wallets"] = json!(p.wallets.iter().map(|w| h(w)).collect::<Vec<_>>());
    data["parts"] = J::Array(parts);
    data["figuresUnavailable"] = json!(reason);
    data["base"] = json!(complete.then(|| base.to_string()));
    data["bonusTdh"] = json!(complete.then(|| reads::difference(p.tdh, base)));
    data["roundingCents"] = json!(complete.then(|| reads::difference(p.tdh * 100, before_rounding)));
    data["rateE4"] = json!(rate.filter(|_| complete).map(|n| n.to_string()));
    data["previousDay"] = json!(snapshot.previous.as_ref().map(|source| source.day));
    data["previousTdh"] = json!(p.previous_tdh.map(|n| n.to_string()));
    data["change"] = json!(p.change.map(|n| n.to_string()));
    Ok(routes::data(data))
}

/// Canonical decimal uint256, or the full hex word from the token list.
/// No floating point or truncation of token IDs larger than 128 bits.
fn token_id(s: &str) -> Option<B32> {
    if s.starts_with("0x") {
        return super::json::word(s);
    }
    if s.is_empty() || s.len() > 78 || (s.len() > 1 && s.starts_with('0')) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut id = ZERO32;
    for digit in s.bytes() {
        let mut carry = u16::from(digit - b'0');
        for byte in id.iter_mut().rev() {
            let value = u16::from(*byte) * 10 + carry;
            *byte = value as u8;
            carry = value >> 8;
        }
        if carry != 0 {
            return None;
        }
    }
    Some(id)
}

type Selection = BTreeSet<([u8; 20], B32)>;

fn selection(req: &Request) -> Result<Selection, ApiError> {
    let mut selected = Selection::new();
    let Some(filter) = req.query("cards") else { return Ok(selected) };
    let bad = || ApiError::bad("cards takes up to 100 comma-separated contract:tokenId pairs");
    for (i, pair) in filter.split(',').enumerate() {
        if i >= MAX_FILTER {
            return Err(bad());
        }
        let (contract, token) = pair.split_once(':').ok_or_else(bad)?;
        let address = super::json::address(contract).filter(|a| *a != [0; 20]).ok_or_else(bad)?;
        selected.insert((address, token_id(token).ok_or_else(bad)?));
    }
    Ok(selected)
}

fn card_page(hub: &Hub, req: &Request, s: &Snapshot, key: &B32, p: &Profile) -> Result<Answer, ApiError> {
    let selected = selection(req)?;
    let mut scope = Abi::tagged("6529.Api.TdhProfileCards.v1").bytes32(key).bytes32(&p.id);
    for (address, id) in &selected {
        scope = scope.address(address).bytes32(id);
    }
    let scope = scope.hash();
    let start = match cursor(req, &scope)? {
        None => 0,
        Some(raw) => raw.parse::<usize>().map_err(|_| ApiError::bad("after must be a card cursor"))?,
    };
    let limit = routes::limit_of(req, 100)?.clamp(1, 100);
    let mut allocation =
        cards::allocate(&*s.lists, &s.source.roots, &p.wallets, s.checked_details()).map_err(|e| match e {
            Unavailable::Split => ApiError::new(422, SPLIT, "a split cluster has no exact per-card allocation"),
            Unavailable::Details => ApiError::new(503, NO_DETAILS, "this node lacks matching card calculations"),
            Unavailable::TooLarge => {
                ApiError::new(413, "too_many_cards", "the full calculation exceeds the card read limit")
            }
        })?;
    if allocation.tdh != p.tdh {
        return Err(unavailable());
    }
    if !selected.is_empty() {
        allocation.rows.retain(|row| selected.contains(&(row.contract, row.token_id)));
    }
    let cards = allocation.rows;
    if start > cards.len() {
        return Err(ApiError::bad("after exceeds the selected card count"));
    }
    let count = cards.len();
    let selected_tdh: u128 = cards.iter().map(|row| row.credited_tdh).sum();
    let selected_rate: u128 = cards.iter().map(|row| row.rate_e4).sum();
    let end = count.min(start + limit);
    let prefix = h32(&scope);
    let rows = cards[start..end]
        .iter()
        .enumerate()
        .map(|(i, card)| {
            let row = json!({
                "contract": h(&card.contract), "tokenId": crate::tx_ops::uint256(&card.token_id),
                "creditedTdh": card.credited_tdh.to_string(), "rateE4": card.rate_e4.to_string(),
            });
            (row, format!("{prefix}_{}", start + i + 1))
        })
        .collect();
    let mut answer = routes::list(hub, rows, (end < count).then(|| format!("{prefix}_{end}")));
    answer.data = json!({
        "principalId": h32(&p.id), "tdh": p.tdh.to_string(), "rateE4": allocation.rate_e4.to_string(),
        "selectedTdh": selected_tdh.to_string(), "selectedRateE4": selected_rate.to_string(),
        "count": count, "rows": answer.data,
    });
    Ok(answer)
}
