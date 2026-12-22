//! `GET /v1/held/{address}`: an address's held credits (P61 "Held
//! transfers from addresses: rule version 11"), for the Send and Claim
//! pages.
//!
//! ```text
//! { "address", "usedChain", "holdsNow",
//!   "waitingForYou":    [ { "pendingId", "sender", "amount", "expiresAt", "sentAt", "txId" } ],
//!   "yourWaitingSends": [ { "pendingId", "recipient", "amount", "expiresAt", "sentAt", "txId" } ],
//!   "counts": { "asSender", "asRecipient", "limit", "recipientLimit" }, "complete",
//!   "minPendingAmount", "pendingExpiryMs", "claimMaxItems" }
//! ```
//!
//! - `usedChain`: the address has a Receivable record, so a transfer to it
//!   lands at once. `holdsNow`: the rule set at the head's next slot holds
//!   transfers, so a send from an address to an unused address waits; a
//!   node that knows rule version 11 before its activation answers false
//!   until then.
//! - The two lists come from the node's index: the held credits the
//!   address's transactions made, as sender or recipient, newest first
//!   ([`Made`]). Each is confirmed open by a read of `Pending[pendingId]` in
//!   the read's state, and its amount is the item's balance in the currency.
//!   Nothing walks the Pending family. A list stops once it holds as many
//!   items as the address's PendingCount says are open, and at the first
//!   credit made longer ago than the longest `pendingExpiryMs` of any rule
//!   set in force so far, which has expired whatever the rule set made it
//!   under: an open item the index doesn't hold (one made in a rebuilt
//!   block) can't make it walk the address's whole history.
//! - An item past its `expiresAt` at the head's next slot is left out of
//!   both lists, though the counts hold it until the expiry queue returns
//!   it: a claim of it fails 0x2903.
//! - `complete`: every open item the counts hold was found, listed or left
//!   out as above. False where the index lacks one: a credit made in a
//!   block whose held rows the node doesn't know (a block an older release
//!   kept, or one whose writes didn't line up); the page says some held
//!   credits can't be shown here.
//! - Each list is sorted soonest expiry first, the order a claim of up to
//!   `claimMaxItems` (16) takes them.
//! - Amounts, times and other 64-bit values are decimal strings; IDs are
//!   `0x` and 64 hex digits, addresses `0x` and 40.

use chain_exec::money;
use chain_exec::typed::{self, Pending, PendingCount};
use chain_state::keys::{self, HolderKind};
use chain_state::records;
use chain_state::State;
use chain_tx::hash::{address_word, B32};
use chain_tx::rules::Rules;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::{ApiError, Ctx};
use super::{Hub, Views};

/// The most items one PENDING_CLAIM takes (P61 "PENDING_CLAIM", 1.10).
pub const CLAIM_MAX_ITEMS: u32 = 16;

/// 3.2's longest `pendingExpiryMs`, 365 days: the walk's bound when the
/// schedule gives none.
pub const LONGEST_EXPIRY_MS: u64 = 365 * chain_tx::rules::DAY_MS;

/// A held credit the index says a transaction made: its pendingId, the
/// transaction's ID and its block's time (Unix ms).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Made {
    pub pending_id: B32,
    pub tx_id: B32,
    pub sent_ms: u64,
}

/// `GET /v1/held/{address}` for address `a`: the read's state (`c`), the
/// rule set at the head's next slot, and the index's held credits of the
/// address's transactions on the node's chain.
pub fn route(hub: &Hub, v: &Views, c: &Ctx<'_>, a: &[u8; 20]) -> Result<J, ApiError> {
    let slot = v.head.at.slot.saturating_add(1);
    let rules = v.schedule.rules_at(slot).ok_or_else(|| ApiError::unavailable("no rule set at the next slot"))?;
    let now_ms = v.schedule.slot_start_ms(slot).ok_or_else(|| ApiError::unavailable("no time at the next slot"))?;
    // The longest expiry any rule set so far gave a credit.
    let longest = (0..v.schedule.activated(slot).len())
        .filter_map(|i| v.schedule.rules(i))
        .map(|r| r.pending_expiry_ms)
        .max()
        .unwrap_or(LONGEST_EXPIRY_MS);
    let driver = hub.driver().ok_or_else(|| ApiError::unavailable("the node's chain isn't running"))?;
    let read = (driver.read)().ok_or_else(|| ApiError::unavailable("the node's index isn't read yet"))?;
    let ix = crate::awards::lock(&read);
    let made = ix.held_of(&address_word(a), &*read).map(|(b, tx, m)| Made {
        pending_id: m.pending_id,
        tx_id: tx.tx_id,
        sent_ms: b.time_ms,
    });
    held_json(c.state, rules, a, now_ms, longest, made)
}

/// The read for address `a` in `state`, under `rules` (the rule set at the
/// head's next slot, which starts at `now_ms`), with `made` the index's
/// held credits of `a`'s transactions, newest first, and `longest` the
/// longest `pendingExpiryMs` any rule set so far gave.
pub fn held_json(
    state: &State,
    rules: &Rules,
    a: &[u8; 20],
    now_ms: u64,
    longest: u64,
    made: impl IntoIterator<Item = Made>,
) -> Result<J, ApiError> {
    let w = address_word(a);
    let count = |side: u8| -> Result<u32, ApiError> {
        Ok(typed::get::<PendingCount, _>(state, &keys::pending_count(side, &w))?.open)
    };
    let (as_sender, as_recipient) = (count(PendingCount::SENDER)?, count(PendingCount::RECIPIENT)?);
    let cur = &rules.currency_asset;
    let (mut waiting, mut sends) = (Vec::new(), Vec::new());
    // The open items found on each side, listed or not: the walk stops once
    // they reach the PendingCounts.
    let (mut seen, mut found_in, mut found_out) = (std::collections::BTreeSet::new(), 0u32, 0u32);
    for m in made {
        if found_in >= as_recipient && found_out >= as_sender {
            break;
        }
        // Newest first: every credit from here on has expired.
        if m.sent_ms.saturating_add(longest) <= now_ms {
            break;
        }
        let k = keys::pending(&m.pending_id);
        if !records::exists(state, &k)? || !seen.insert(m.pending_id) {
            continue;
        }
        let p = typed::get::<Pending, _>(state, &k)?;
        match (p.recipient == *a, p.sender == w) {
            (true, _) => found_in += 1,
            (false, true) => found_out += 1,
            (false, false) => continue,
        }
        // An item the switch's deletion burned holds none of the currency
        // until its expiry closes it: a claim of it fails 0x2903, so no
        // list shows it, though its slot still counts.
        let amount = money::balance(state, HolderKind::Pending, &m.pending_id, cur)?;
        if amount == 0 || p.expires_ms <= now_ms {
            continue;
        }
        let item = |other: (&str, String)| {
            let mut j = json!({
                "pendingId": h32(&m.pending_id),
                "amount": amount.to_string(),
                "expiresAt": p.expires_ms.to_string(),
                "sentAt": m.sent_ms.to_string(),
                "txId": h32(&m.tx_id),
            });
            j[other.0] = J::String(other.1);
            (p.expires_ms, m.pending_id, j)
        };
        if p.recipient == *a {
            let sender = chain_tx::hash::word_address(&p.sender).map_or_else(|| h32(&p.sender), |s| h(&s));
            waiting.push(item(("sender", sender)));
        } else {
            sends.push(item(("recipient", h(&p.recipient))));
        }
    }
    let sorted = |mut v: Vec<(u64, B32, J)>| -> Vec<J> {
        v.sort_by_key(|x| (x.0, x.1));
        v.into_iter().map(|(_, _, j)| j).collect()
    };
    Ok(json!({
        "address": h(a),
        "usedChain": records::exists(state, &keys::receivable(a))?,
        "holdsNow": rules.held_transfers,
        "waitingForYou": sorted(waiting),
        "yourWaitingSends": sorted(sends),
        "complete": found_in >= as_recipient && found_out >= as_sender,
        "counts": {
            "asSender": as_sender,
            "asRecipient": as_recipient,
            "limit": rules.max_pending_per_sender,
            "recipientLimit": rules.max_pending_per_recipient,
        },
        "minPendingAmount": rules.min_pending_amount.to_string(),
        "pendingExpiryMs": rules.pending_expiry_ms.to_string(),
        "claimMaxItems": CLAIM_MAX_ITEMS,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::money::Credited;
    use chain_exec::{Block, Params};
    use chain_state::Overlay;

    const ONE: u128 = 1_000_000_000_000_000_000;

    fn held() -> Params {
        Params::new(chain_tx::held_transfers::opened(Rules::row7_preview([0; 32]), 11))
    }

    /// `from` sends `amount` to `to` at `time_ms`; the pendingId when held.
    fn send(s: &mut State, p: &Params, from: [u8; 20], to: [u8; 20], amount: u128, time_ms: u64) -> Option<B32> {
        let block = Block { height: 10, time_ms };
        let mut o = Overlay::new(&*s);
        let meter = chain_exec::meter::Meter::unlimited();
        let got = money::credit_from_address(&mut o, &from, &to, amount, &block, p, &meter).unwrap();
        let d = o.into_diff();
        s.apply(&d).unwrap();
        match got {
            Credited::Pending(id) => Some(id),
            _ => None,
        }
    }

    #[test]
    fn it_lists_open_items_on_both_sides_soonest_first() {
        let p = held();
        let (a, b, c) = ([0xa1; 20], [0xb1; 20], [0xc1; 20]);
        let mut s = State::new();
        let t0 = 1_800_000_000_000;
        let ab = send(&mut s, &p, a, b, 2 * ONE, t0).unwrap();
        let cb = send(&mut s, &p, c, b, 3 * ONE, t0 + 5).unwrap();
        let ba = send(&mut s, &p, b, a, ONE, t0 + 9).unwrap();
        let made = |id: B32, t: u64| Made { pending_id: id, tx_id: [t as u8; 32], sent_ms: t };
        // b's index rows, newest first, one twice (a row on two branches).
        let rows = [made(ba, t0 + 9), made(cb, t0 + 5), made(ab, t0), made(ab, t0)];
        let j = held_json(&s, &p, &b, t0 + 10, LONGEST_EXPIRY_MS, rows).unwrap();
        assert_eq!(j["holdsNow"], true);
        assert_eq!(j["complete"], true);
        assert_eq!(j["usedChain"], false);
        assert_eq!(j["counts"]["asRecipient"], 2);
        assert_eq!(j["counts"]["asSender"], 1);
        let waiting = j["waitingForYou"].as_array().unwrap();
        assert_eq!(waiting.len(), 2);
        assert_eq!(waiting[0]["pendingId"], h32(&ab), "soonest expiry first");
        assert_eq!(waiting[0]["sender"], h(&a));
        assert_eq!(waiting[0]["amount"], (2 * ONE).to_string());
        assert_eq!(waiting[0]["sentAt"], t0.to_string());
        assert_eq!(waiting[0]["expiresAt"], (t0 + p.pending_expiry_ms).to_string());
        assert_eq!(waiting[1]["sender"], h(&c));
        let sends = j["yourWaitingSends"].as_array().unwrap();
        assert_eq!(sends.len(), 1);
        assert_eq!(sends[0]["recipient"], h(&a));
        assert_eq!(j["minPendingAmount"], ONE.to_string());
        assert_eq!(j["claimMaxItems"], 16);
    }

    #[test]
    fn a_closed_item_is_left_out_and_a_used_address_says_so() {
        let p = held();
        let (a, b) = ([0xa2; 20], [0xb2; 20]);
        let mut s = State::new();
        let t0 = 1_800_000_000_000;
        let id = send(&mut s, &p, a, b, 2 * ONE, t0).unwrap();
        let mut o = Overlay::new(&s);
        money::claim(&mut o, &b, &p.currency_asset, &[id], 11).unwrap();
        let d = o.into_diff();
        s.apply(&d).unwrap();
        let j =
            held_json(&s, &p, &b, t0 + 10, LONGEST_EXPIRY_MS, [Made { pending_id: id, tx_id: [1; 32], sent_ms: t0 }])
                .unwrap();
        assert_eq!(j["waitingForYou"], json!([]));
        assert_eq!(j["usedChain"], true, "the claim proved b");
        // An item the switch's deletion burned (its balance gone): left out.
        let (c, d) = ([0xc2; 20], [0xd2; 20]);
        let burned = send(&mut s, &p, c, d, 2 * ONE, t0).unwrap();
        let mut o = Overlay::new(&s);
        chain_state::records::remove(&mut o, &keys::balance(HolderKind::Pending, &burned, &p.currency_asset)).unwrap();
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
        let j = held_json(
            &s,
            &p,
            &d,
            t0 + 10,
            LONGEST_EXPIRY_MS,
            [Made { pending_id: burned, tx_id: [2; 32], sent_ms: t0 }],
        )
        .unwrap();
        assert_eq!((j["waitingForYou"].clone(), j["counts"]["asRecipient"].clone()), (json!([]), json!(1)));
        // Under a rule set that doesn't hold transfers.
        let r7 = Rules::row7_preview([0; 32]);
        assert_eq!(held_json(&s, &r7, &b, t0, LONGEST_EXPIRY_MS, []).unwrap()["holdsNow"], false);
    }

    #[test]
    fn an_expired_item_is_left_out_and_the_walk_stops_past_the_longest_expiry() {
        let p = held();
        let (a, b) = ([0xa3; 20], [0xb3; 20]);
        let mut s = State::new();
        let t0 = 1_800_000_000_000;
        let id = send(&mut s, &p, a, b, 2 * ONE, t0).unwrap();
        let row = Made { pending_id: id, tx_id: [3; 32], sent_ms: t0 };
        // Open but at its expiresAt by the next slot: left out, still counted.
        let due = t0 + p.pending_expiry_ms;
        let j = held_json(&s, &p, &b, due, LONGEST_EXPIRY_MS, [row]).unwrap();
        assert_eq!((j["waitingForYou"].clone(), j["counts"]["asRecipient"].clone()), (json!([]), json!(1)));
        assert_eq!(
            held_json(&s, &p, &b, due - 1, LONGEST_EXPIRY_MS, [row]).unwrap()["waitingForYou"].as_array().map(Vec::len),
            Some(1)
        );
        // An open item the index doesn't hold: the walk stops at the first
        // row made 365 days before the next slot, never reading past it.
        let read = std::cell::Cell::new(0);
        // The bound is the longest pendingExpiryMs so far: here 30 days.
        let longest = p.pending_expiry_ms;
        let far = t0 + longest;
        let other = Made { pending_id: [0xee; 32], ..row };
        let rows = [other, other, other].into_iter().inspect(|_| read.set(read.get() + 1));
        let j = held_json(&s, &p, &b, far, longest, rows).unwrap();
        assert_eq!(read.get(), 1);
        assert_eq!(j["complete"], false, "the open item wasn't found");
    }
}
