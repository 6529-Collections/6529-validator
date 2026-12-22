//! `GET /v1/sponsors/by-sponsor/{address}`, `GET /v1/sponsors/for/{address}`
//! and `GET /v1/sponsors/{allowanceId}`: fee allowances (P61 "Fee sponsors:
//! rule version 11"), for the sponsor's page and a beneficiary's.
//!
//! An allowance, as both answer it:
//!
//! ```text
//! { "allowanceId", "sponsor",
//!   "beneficiaries": [ { "kind": "identity" | "address", "value" } ],
//!   "ops": [ { "code": "0x0901", "name" } ],
//!   "perActionCap", "perBeneficiaryCap", "totalCap", "perBeneficiaryDayCap",
//!   "perBeneficiaryDayFailCap", "flags", "expiresAt", "left",
//!   "uses": [ { "slot", "spent", "daySpent", "dayFailures" } ] }
//! ```
//!
//! The by-sponsor answer, in API mode's list envelope (its `next` the
//! cursor for `after`):
//!
//! ```text
//! { "sponsor", "allowances": [ ... ], "complete", "asOf": { "height", "time", "final" } }
//! ```
//!
//! - The by-sponsor list comes from the node's index, a page at a time:
//!   the address's transactions on the node's chain, newest first, at most
//!   `limit` (100 at most) of them a page, from the one after `after`. Of
//!   those, each FEE_SPONSOR_SET the address signed whose recorded result
//!   did not fail names an allowance, `ObjectId(txId, 0, 0x0A01)`, read in
//!   the read's state. One the sponsor revoked, or whose SPONSOR_END ran,
//!   is gone and not listed, so a page may list fewer than it read;
//!   nothing walks the family. `next` is null on the last page.
//! - The for-a-beneficiary answer, in the same envelope:
//!   `{ "address", "identity", "allowances": [ ... ], "complete", "asOf" }`,
//!   `identity` the identity the address is bound to, or null. Each
//!   allowance as above, with `covers`, the operation codes it pays for
//!   (`ops`' codes), `addressSlot`, the first beneficiary that is the
//!   address, and `identitySlot`, the first that is its identity, each null
//!   when none is. Execution picks the slot by who signs: a transaction the
//!   wallet signs with no principal uses `addressSlot` only, one a session
//!   key signs for the identity `identitySlot` only, and one the wallet
//!   signs for its identity the lower of the two. Only those the read's
//!   state holds and that haven't reached `expiresAt` are listed.
//!   The index lists each FEE_SPONSOR_SET under every beneficiary it names
//!   (chain-node's `TxExtra::named`), so the page walks the address's
//!   transactions and its identity's, merged newest first.
//! - An `after` the index doesn't place (its block left the chain, or it
//!   was never one) reads as past the end: an empty last page, as the
//!   explorer's account lists answer it. One that isn't a txId is 400.
//! - `complete`: whether the index holds every transaction of the address
//!   since sponsorship opened, up to the read's block: false while the
//!   index counts from a later day than the one its rule version took
//!   effect (`counted_from_day`), or doesn't hold the read's block itself
//!   (it lags the read, or holds another branch). `asOf` is the index's
//!   place, as the explorer's lists give it.
//! - `/v1/sponsors/{allowanceId}` reads the one record, 404 when it is gone.
//! - `beneficiaries` in set order, each slot's index its position: an
//!   identity's value is its ID (`0x` and 64 hex digits), an address's the
//!   address (`0x` and 40). `left` is the allowance's balance now, in the
//!   currency it was set in. `uses` has a row for each slot with a
//!   SponsorUse record; `daySpent` and `dayFailures` are the read's cycle
//!   day's, 0 once the day has passed.
//! - Amounts and times are decimal strings; `flags` is 1 COVERS_FAILURES
//!   and 4 ALLOWS_TIPS. A state that can't be read is 500 "state".

use chain_exec::bindings;
use chain_exec::held_money;
use chain_exec::typed::{self, SponsorAllowance, SponsorUse};
use chain_node::store::index::{At, Index, IndexTx, OnChain};
use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::codes;
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::ids;
use chain_tx::ops::code;
use chain_tx::schema::devnet_registry as registry;
use chain_tx::sponsor::member;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::{ApiError, Ctx};
use super::{Hub, Views};

/// The most index rows one by-sponsor page reads.
pub const PAGE_MOST: usize = 100;

const DAY_MS: u64 = 86_400_000;

/// Allowance `id` in `state` as the answer writes it, at block time
/// `now_ms`; `None` once it is gone.
pub fn allowance_json<V: StateView + ?Sized>(state: &V, id: &B32, now_ms: u64) -> Result<Option<J>, ApiError> {
    let k = keys::sponsor_allowance(id);
    if !records::exists(state, &k)? {
        return Ok(None);
    }
    let al = typed::get::<SponsorAllowance, _>(state, &k)?;
    let left = held_money::held(state, id, &al.asset_id)?;
    let day = u32::try_from(now_ms / DAY_MS).unwrap_or(u32::MAX);
    let beneficiaries: Vec<J> = al
        .beneficiaries
        .iter()
        .map(|m| match (m.kind, word_address(&m.value)) {
            (member::ADDRESS, Some(a)) => json!({ "kind": "address", "value": h(&a) }),
            _ => json!({ "kind": "identity", "value": h32(&m.value) }),
        })
        .collect();
    let ops: Vec<J> = al
        .ops
        .iter()
        .map(|c| json!({ "code": format!("0x{c:04X}"), "name": registry().op(*c).map_or("", |d| d.name) }))
        .collect();
    let mut uses = Vec::new();
    for slot in 0..al.beneficiaries.len() as u8 {
        let uk = keys::sponsor_use(id, slot);
        if !records::exists(state, &uk)? {
            continue;
        }
        let u = typed::get::<SponsorUse, _>(state, &uk)?;
        let (day_spent, failures, _) = u.day_counts(day);
        uses.push(json!({
            "slot": slot,
            "spent": u.spent.to_string(),
            "daySpent": day_spent.to_string(),
            "dayFailures": failures,
        }));
    }
    Ok(Some(json!({
        "allowanceId": h32(id),
        "sponsor": h(&al.sponsor),
        "beneficiaries": beneficiaries,
        "ops": ops,
        "perActionCap": al.per_action_cap.to_string(),
        "perBeneficiaryCap": al.per_beneficiary_cap.to_string(),
        "totalCap": al.total_cap.to_string(),
        "perBeneficiaryDayCap": al.per_beneficiary_day_cap.to_string(),
        "perBeneficiaryDayFailCap": al.per_beneficiary_day_fail_cap.to_string(),
        "flags": al.flags,
        "expiresAt": al.expires_at.to_string(),
        "left": left.to_string(),
        "uses": uses,
    })))
}

/// The allowances `sponsor` set among the allowance IDs `ids` (its
/// FEE_SPONSOR_SET transactions', newest first) that `state` still holds,
/// with `sponsor` their sponsor.
pub fn by_sponsor_json<V: StateView + ?Sized>(
    state: &V,
    sponsor: &[u8; 20],
    ids: impl IntoIterator<Item = B32>,
    now_ms: u64,
) -> Result<Vec<J>, ApiError> {
    let mut out = Vec::new();
    for id in ids {
        if let Some(j) = allowance_json(state, &id, now_ms)? {
            if j["sponsor"] == h(sponsor) {
                out.push(j);
            }
        }
    }
    Ok(out)
}

/// `GET /v1/sponsors/{allowanceId}`.
pub fn route_one(c: &Ctx<'_>, id: &B32) -> Result<J, ApiError> {
    let gone = || ApiError::not_found("no such allowance: revoked, ended or never set");
    allowance_json(c.state, id, c.at.time_ms)?.ok_or_else(gone)
}

/// Whether an index that counts from cycle day `counted_from` (`None`:
/// from the chain's first) holds every transaction from cycle day `opened`,
/// the day the first rule set running the listed operation took effect
/// (`None`: not yet), up to the read's block, which it must hold itself
/// (`holds_read`), not merely a block at its height on another branch.
pub fn complete(counted_from: Option<u32>, opened: Option<u32>, holds_read: bool) -> bool {
    let from_start = match (counted_from, opened) {
        (None, _) | (_, None) => true,
        (Some(c), Some(o)) => c <= o,
    };
    from_start && holds_read
}

/// The cycle day the first rule set that runs operation `op` took effect,
/// by the schedule `v` holds; `None` when none does yet.
fn opened(v: &Views, op: u16) -> Option<u32> {
    v.schedule.entries().iter().enumerate().find_map(|(i, e)| {
        let opens = v.schedule.rules(i).is_some_and(|r| r.runs(op, 1));
        opens.then(|| u32::try_from(e.activation_time_ms / DAY_MS).unwrap_or(u32::MAX))
    })
}

/// Whether row `t`'s recorded result didn't fail: a row with none (a
/// rebuilt one) counts.
fn not_failed(t: &IndexTx) -> bool {
    t.result.is_none_or(|r| r.code == codes::OK)
}

/// One page of the index's transactions under the accounts `keys` on
/// `chain`, newest first, the accounts' lists merged by place, a
/// transaction under two of them once: those after `cursor`, at most
/// `limit`. Returns the allowance IDs of the FEE_SPONSOR_SETs among them
/// that `pick` keeps, each `ObjectId(txId, 0, 0x0A01)`, in the page's
/// order; the txId of the page's last row, the next page's `after`; and
/// whether more rows follow.
pub fn walk(
    ix: &Index,
    keys: &[B32],
    chain: &dyn OnChain,
    cursor: Option<(u64, u32)>,
    limit: usize,
    pick: impl Fn(&IndexTx) -> bool,
) -> (Vec<B32>, Option<B32>, bool) {
    let (txs, last, more) = walk_op(ix, keys, chain, cursor, limit, code::FEE_SPONSOR_SET, pick);
    (txs.iter().map(ids::allowance_id).collect(), last, more)
}

/// [`walk`] for operation `op`: the txIds of its transactions on the page
/// whose recorded result didn't fail and that `pick` keeps, in the page's
/// order (escrows.rs's ESCROW_CREATEs too).
pub fn walk_op(
    ix: &Index,
    keys: &[B32],
    chain: &dyn OnChain,
    cursor: Option<(u64, u32)>,
    limit: usize,
    op: u16,
    pick: impl Fn(&IndexTx) -> bool,
) -> (Vec<B32>, Option<B32>, bool) {
    let mut rows: Vec<(u64, u32, B32)> = Vec::new();
    let mut more = false;
    for k in keys {
        let (page, m) = ix.txs_page(k, chain, cursor, limit);
        more |= m;
        rows.extend(page.iter().filter_map(|at| Some((ix.block(&at.root)?.height, at.position, at.root))));
    }
    rows.sort_unstable_by(|a, b| b.cmp(a));
    rows.dedup();
    if rows.len() > limit {
        rows.truncate(limit);
        more = true;
    }
    let mut ids = Vec::new();
    let mut last = None;
    for (_, position, root) in rows {
        let Some((_, t)) = ix.tx_at(&At { root, position }) else { continue };
        last = Some(t.tx_id);
        if t.op_type == op && not_failed(t) && pick(t) {
            ids.push(t.tx_id);
        }
    }
    (ids, last, more)
}

/// A page of FEE_SPONSOR_SETs under `keys` in the node's index ([`walk`]),
/// from the one after `after`: their allowance IDs, the next cursor (none
/// on the last page), whether the index is complete for the read
/// ([`complete`]) and where it stands (`asOf`).
#[allow(clippy::type_complexity)]
fn page(
    hub: &Hub,
    v: &Views,
    c: &Ctx<'_>,
    keys: &[B32],
    after: Option<&str>,
    limit: usize,
    pick: impl Fn(&IndexTx) -> bool,
) -> Result<(Vec<B32>, Option<String>, bool, J), ApiError> {
    let (txs, next, whole, as_of) = page_op(hub, v, c, keys, after, limit, code::FEE_SPONSOR_SET, pick)?;
    Ok((txs.iter().map(ids::allowance_id).collect(), next, whole, as_of))
}

/// [`page`] for operation `op` ([`walk_op`]): the txIds, and `complete`
/// from the day the first rule set that runs `op` took effect.
#[allow(clippy::type_complexity, clippy::too_many_arguments)]
pub(super) fn page_op(
    hub: &Hub,
    v: &Views,
    c: &Ctx<'_>,
    keys: &[B32],
    after: Option<&str>,
    limit: usize,
    op: u16,
    pick: impl Fn(&IndexTx) -> bool,
) -> Result<(Vec<B32>, Option<String>, bool, J), ApiError> {
    let limit = limit.clamp(1, PAGE_MOST);
    let driver = hub.driver().ok_or_else(|| ApiError::unavailable("the node's chain isn't running"))?;
    let read = (driver.read)().ok_or_else(|| ApiError::unavailable("the node's index isn't read yet"))?;
    let ix = crate::awards::lock(&read);
    // A txId the index doesn't place: past the end.
    let cursor = match after {
        None | Some("") => Some(None),
        Some(id) => ix.place_of(&super::routes::need_word(id, "after")?).map(Some),
    };
    let (ids, last, more) = match cursor {
        Some(cur) => walk_op(&ix, keys, &*read, cur, limit, op, pick),
        None => (Vec::new(), None, false),
    };
    let whole = complete(ix.counted_from_day(), opened(v, op), ix.block(&c.at.root).is_some());
    let as_of = serde_json::to_value(crate::network::as_of(&read)).unwrap_or(J::Null);
    drop(ix);
    let next = if more { last.map(|id| h32(&id)) } else { None };
    Ok((ids, next, whole, as_of))
}

/// `GET /v1/sponsors/by-sponsor/{address}`, one page: the transactions of
/// `a` on the node's chain from the one after `after`, at most `limit`, the
/// FEE_SPONSOR_SETs `a` signed among them read in the read's state. Returns
/// the page and the cursor of the next, if any.
pub fn route_by_sponsor(
    hub: &Hub,
    v: &Views,
    c: &Ctx<'_>,
    a: &[u8; 20],
    after: Option<&str>,
    limit: usize,
) -> Result<(J, Option<String>), ApiError> {
    let word = address_word(a);
    let (ids, next, whole, as_of) = page(hub, v, c, &[word], after, limit, |t| t.key_id == word)?;
    let allowances = by_sponsor_json(c.state, a, ids, c.at.time_ms)?;
    Ok((json!({ "sponsor": h(a), "allowances": allowances, "complete": whole, "asOf": as_of }), next))
}

/// Of allowance IDs `ids`, those `state` holds that haven't reached their
/// `expiresAt` at `now_ms` and name wallet `word` or identity `identity` as
/// a beneficiary, each as [`allowance_json`] writes it with `covers`, the
/// operation codes it pays for, `addressSlot`, the first beneficiary that
/// is the wallet, and `identitySlot`, the first that is the identity, each
/// null when none is (the module's doc: execution's slot depends on who
/// signs). An ID twice is listed once.
pub fn for_json<V: StateView + ?Sized>(
    state: &V,
    word: &B32,
    identity: Option<&B32>,
    ids: impl IntoIterator<Item = B32>,
    now_ms: u64,
) -> Result<Vec<J>, ApiError> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for id in ids {
        let k = keys::sponsor_allowance(&id);
        if !seen.insert(id) || !records::exists(state, &k)? {
            continue;
        }
        let al = typed::get::<SponsorAllowance, _>(state, &k)?;
        if now_ms >= al.expires_at {
            continue;
        }
        let slot_of = |kind: u8, value: Option<&B32>| {
            al.beneficiaries.iter().position(|m| m.kind == kind && Some(&m.value) == value)
        };
        let (by_address, by_identity) = (slot_of(member::ADDRESS, Some(word)), slot_of(member::PRINCIPAL, identity));
        if by_address.is_none() && by_identity.is_none() {
            continue;
        }
        let Some(mut j) = allowance_json(state, &id, now_ms)? else { continue };
        j["covers"] = al.ops.iter().map(|c| J::from(format!("0x{c:04X}"))).collect();
        j["addressSlot"] = json!(by_address);
        j["identitySlot"] = json!(by_identity);
        out.push(j);
    }
    Ok(out)
}

/// `GET /v1/sponsors/for/{address}`, one page: the allowances that pay for
/// wallet `a`, or for the identity it is bound to in the read's state, from
/// the FEE_SPONSOR_SETs that name either (the index lists a set under each
/// beneficiary it names), at most `limit` index rows from the one after
/// `after`. Returns the page and the cursor of the next, if any.
pub fn route_for(
    hub: &Hub,
    v: &Views,
    c: &Ctx<'_>,
    a: &[u8; 20],
    after: Option<&str>,
    limit: usize,
) -> Result<(J, Option<String>), ApiError> {
    let word = address_word(a);
    let identity = bindings::binding_of(c.state, a)?.map(|b| b.principal_id);
    let keys: Vec<B32> = std::iter::once(word).chain(identity).collect();
    let (ids, next, whole, as_of) = page(hub, v, c, &keys, after, limit, |_| true)?;
    let allowances = for_json(c.state, &word, identity.as_ref(), ids, c.at.time_ms)?;
    let j = json!({
        "address": h(a),
        "identity": identity.map(|p| h32(&p)),
        "allowances": allowances,
        "complete": whole,
        "asOf": as_of,
    });
    Ok((j, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::money;
    use chain_state::keys::HolderKind;
    use chain_state::State;
    use chain_tx::hash::address_word;
    use chain_tx::wave_ops::Member;

    const SPONSOR: [u8; 20] = [0x5b; 20];
    const DAY: u64 = DAY_MS;
    const NOW: u64 = 1_800_000_000_000;

    fn cur() -> B32 {
        chain_tx::ids::asset_fake6529()
    }

    fn put(s: &mut State, id: &B32) {
        let al = SponsorAllowance {
            sponsor: SPONSOR,
            asset_id: cur(),
            beneficiaries: vec![
                Member { kind: member::PRINCIPAL, value: [0xa0; 32] },
                Member { kind: member::ADDRESS, value: address_word(&[0x01; 20]) },
            ],
            ops: vec![code::RATING_SET, code::BALANCE_TRANSFER],
            per_action_cap: 6,
            per_beneficiary_cap: 0,
            total_cap: 100,
            per_beneficiary_day_cap: 12,
            per_beneficiary_day_fail_cap: 12,
            flags: 5,
            expires_at: NOW + 30 * DAY,
        };
        typed::put(s, &keys::sponsor_allowance(id), &al).unwrap();
        money::credit(s, HolderKind::Escrow, id, &cur(), 93).unwrap();
        let day = (NOW / DAY) as u32;
        let u = SponsorUse { spent: 7, day, day_spent: 4, day_failures: 1, day_fail_spent: 3 };
        typed::put(s, &keys::sponsor_use(id, 1), &u).unwrap();
    }

    #[test]
    fn an_allowance_as_the_answer_writes_it() {
        let mut s = State::new();
        let id = [0x11; 32];
        put(&mut s, &id);
        let j = allowance_json(&s, &id, NOW).unwrap().unwrap();
        assert_eq!(j["allowanceId"], h32(&id));
        assert_eq!(j["sponsor"], h(&SPONSOR));
        assert_eq!(j["beneficiaries"][0], json!({ "kind": "identity", "value": h32(&[0xa0; 32]) }));
        assert_eq!(j["beneficiaries"][1], json!({ "kind": "address", "value": h(&[0x01; 20]) }));
        assert_eq!(j["ops"][1], json!({ "code": "0x0901", "name": "BALANCE_TRANSFER" }));
        assert_eq!((&j["perActionCap"], &j["totalCap"], &j["left"]), (&json!("6"), &json!("100"), &json!("93")));
        assert_eq!((&j["flags"], &j["expiresAt"]), (&json!(5), &json!((NOW + 30 * DAY).to_string())));
        assert_eq!(j["uses"], json!([{ "slot": 1, "spent": "7", "daySpent": "4", "dayFailures": 1 }]));
        // The next cycle day: the day's counts read 0.
        let next = allowance_json(&s, &id, NOW + DAY).unwrap().unwrap();
        assert_eq!(next["uses"], json!([{ "slot": 1, "spent": "7", "daySpent": "0", "dayFailures": 0 }]));
        // Gone: none.
        assert_eq!(allowance_json(&s, &[0x22; 32], NOW).unwrap(), None);
    }

    #[test]
    fn by_sponsor_lists_the_allowances_still_held_and_its_own() {
        let mut s = State::new();
        let (a, b, gone) = ([0x11; 32], [0x12; 32], [0x13; 32]);
        put(&mut s, &a);
        put(&mut s, &b);
        let mut other = typed::get::<SponsorAllowance, _>(&s, &keys::sponsor_allowance(&b)).unwrap();
        other.sponsor = [0x5c; 20];
        typed::put(&mut s, &keys::sponsor_allowance(&b), &other).unwrap();
        let list = by_sponsor_json(&s, &SPONSOR, [a, b, gone], NOW).unwrap();
        assert_eq!(list.len(), 1, "another sponsor's and a gone one are left out");
        assert_eq!(list[0]["allowanceId"], h32(&a));
    }

    #[test]
    fn one_allowance_or_404_once_it_is_gone() {
        let mut s = State::new();
        let id = [0x11; 32];
        put(&mut s, &id);
        let at = super::super::Point { time_ms: NOW, ..Default::default() };
        let c = Ctx { state: &s, at, tdh: None, legacy: None, imported: None, rules: None, seat: None, feed: None };
        assert_eq!(route_one(&c, &id).unwrap()["allowanceId"], h32(&id));
        assert_eq!(route_one(&c, &[0x22; 32]).unwrap_err().status, 404);
    }

    #[test]
    fn complete_only_from_sponsorships_day_and_holding_the_read() {
        assert!(complete(None, Some(20), true), "an index from the chain's first");
        assert!(complete(Some(20), Some(20), true) && complete(Some(5), Some(20), true));
        assert!(!complete(Some(21), Some(20), true), "it counts from after sponsorship opened");
        assert!(complete(Some(21), None, true), "nothing to miss before it opens");
        assert!(!complete(None, Some(20), false), "the index lags the read, or holds another branch");
    }

    // ------------------------------------------------------------ the walk

    use chain_node::store::index::{IndexBlock, TxOutcome};
    use std::collections::BTreeSet;

    fn b32(n: u8) -> B32 {
        [n; 32]
    }

    /// A row at `position`: txId `tx`, `op_type`, signed by wallet `by`.
    fn row(position: u32, tx: u8, op_type: u16, by: u8) -> IndexTx {
        IndexTx {
            position,
            tx_id: b32(tx),
            op_type,
            principal: [0; 32],
            key_id: address_word(&[by; 20]),
            nonce_lane: 0,
            nonce: u64::from(position),
            max_fee: 7,
            transfer: None,
            result: Some(TxOutcome { code: 0, detail: 0, fee_paid: 3, ru_used: 100 }),
        }
    }

    /// Block `root` at `height` with `txs`, each FEE_SPONSOR_SET naming the
    /// accounts `named` gives for its position.
    fn block(root: u8, parent: u8, height: u64, txs: Vec<IndexTx>, named: &[(u32, Vec<B32>)]) -> IndexBlock {
        let (root, parent, slot, day) = (b32(root), b32(parent), height * 2, 20769);
        let info = chain_node::store::BlockInfo { root, parent, slot, height, day };
        let mut b = IndexBlock::from_body(&info, &Default::default(), 1_000 * height);
        b.txs = txs;
        b.executed = true;
        for (p, n) in named {
            b.extra.txs.push(chain_node::store::index::extra::TxExtra {
                position: *p,
                named: n.clone(),
                ..Default::default()
            });
        }
        b
    }

    /// The walk over a sponsor's, a wallet's and an identity's rows: the
    /// sponsor's own sets only, a beneficiary's under its wallet and its
    /// identity merged newest first and each once, failed rows and other
    /// operations left out, pages that end where `limit` says with the next
    /// cursor, and a row off the reader's chain not read.
    #[test]
    fn the_walk_pages_each_accounts_sets_newest_first() {
        let set = code::FEE_SPONSOR_SET;
        let (sp, other, w) = (0x5b, 0x5c, 0x01);
        let (wallet, id) = (address_word(&[w; 20]), b32(0xa0));
        let mut failed = row(1, 0x13, set, sp);
        failed.result = Some(TxOutcome { code: 0x0307, detail: 0, fee_paid: 3, ru_used: 100 });
        let mut ix = Index::in_memory();
        // Height 1: the sponsor sets one for the wallet; a transfer by it.
        let first = vec![row(0, 0x11, set, sp), row(1, 0x12, code::BALANCE_TRANSFER, sp)];
        ix.kept(block(1, 0, 1, first, &[(0, vec![wallet])])).unwrap();
        // Height 2: a failed set for the identity, another sponsor's for
        // both (named twice), and the wallet's own transaction.
        ix.kept(block(
            2,
            1,
            2,
            vec![row(0, 0x14, set, other), failed, row(2, 0x15, code::RATING_SET, w)],
            &[(0, vec![wallet, id]), (1, vec![id])],
        ))
        .unwrap();
        // Height 3, off the reader's chain: a set for the wallet.
        ix.kept(block(9, 2, 3, vec![row(0, 0x16, set, sp)], &[(0, vec![wallet])])).unwrap();
        let chain: BTreeSet<B32> = [b32(1), b32(2)].into();
        let ids = |txs: &[u8]| txs.iter().map(|t| ids::allowance_id(&b32(*t))).collect::<Vec<_>>();
        // The sponsor's: its own sets alone, not another's it is named in.
        let sponsor = address_word(&[sp; 20]);
        let (got, last, more) = walk(&ix, &[sponsor], &chain, None, 10, |t| t.key_id == sponsor);
        assert_eq!((got, last, more), (ids(&[0x11]), Some(b32(0x11)), false));
        // The beneficiary's, wallet and identity merged: 0x14 once.
        let (got, last, more) = walk(&ix, &[wallet, id], &chain, None, 10, |_| true);
        assert_eq!((got, last, more), (ids(&[0x14, 0x11]), Some(b32(0x11)), false));
        // Two rows a page: the wallet's RATING_SET and the failed set, none
        // to list, then 0x14 and 0x11.
        let (got, last, more) = walk(&ix, &[wallet, id], &chain, None, 2, |_| true);
        assert_eq!((got, last, more), (vec![], Some(b32(0x13)), true));
        let cursor = ix.place_of(&b32(0x13));
        let (got, last, more) = walk(&ix, &[wallet, id], &chain, cursor, 2, |_| true);
        assert_eq!((got, last, more), (ids(&[0x14, 0x11]), Some(b32(0x11)), false));
        // On the reader's chain with the side block: its set first.
        let all: BTreeSet<B32> = [b32(1), b32(2), b32(9)].into();
        let (got, _, _) = walk(&ix, &[wallet], &all, None, 10, |_| true);
        assert_eq!(got, ids(&[0x16, 0x14, 0x11]));
    }

    /// A beneficiary's answer: the live allowances naming its wallet or its
    /// identity, with what each covers and the wallet's and the identity's
    /// slots apart.
    #[test]
    fn for_lists_the_live_allowances_naming_the_wallet_or_its_identity() {
        let mut s = State::new();
        let (a, b, ended, gone, others) = ([0x11; 32], [0x12; 32], [0x13; 32], [0x14; 32], [0x15; 32]);
        for id in [a, b, ended, others] {
            put(&mut s, &id);
        }
        // `b` names another identity first, which sorts before ours, so its
        // slots are 2 and 1; `ended` has passed its expiry; `others` names
        // neither.
        let mut al = typed::get::<SponsorAllowance, _>(&s, &keys::sponsor_allowance(&b)).unwrap();
        al.beneficiaries.insert(0, Member { kind: member::PRINCIPAL, value: [0x9f; 32] });
        typed::put(&mut s, &keys::sponsor_allowance(&b), &al).unwrap();
        let mut al = typed::get::<SponsorAllowance, _>(&s, &keys::sponsor_allowance(&ended)).unwrap();
        al.expires_at = NOW;
        typed::put(&mut s, &keys::sponsor_allowance(&ended), &al).unwrap();
        let mut al = typed::get::<SponsorAllowance, _>(&s, &keys::sponsor_allowance(&others)).unwrap();
        al.beneficiaries = vec![Member { kind: member::ADDRESS, value: address_word(&[0x02; 20]) }];
        typed::put(&mut s, &keys::sponsor_allowance(&others), &al).unwrap();
        let wallet = address_word(&[0x01; 20]);
        let identity = [0xa0; 32];
        let list = for_json(&s, &wallet, Some(&identity), [a, b, a, ended, gone, others], NOW).unwrap();
        let got: Vec<(J, J, J)> = list
            .iter()
            .map(|j| (j["allowanceId"].clone(), j["addressSlot"].clone(), j["identitySlot"].clone()))
            .collect();
        assert_eq!(got, vec![(json!(h32(&a)), json!(1), json!(0)), (json!(h32(&b)), json!(2), json!(1))]);
        assert_eq!(list[0]["covers"], json!(["0x0701", "0x0901"]));
        // The wallet alone, bound to no identity: its own slot only.
        let list = for_json(&s, &wallet, None, [a], NOW).unwrap();
        assert_eq!((&list[0]["addressSlot"], &list[0]["identitySlot"]), (&json!(1), &J::Null));
        // One naming only the identity: no address slot, and nothing for
        // the wallet alone.
        let mut al = typed::get::<SponsorAllowance, _>(&s, &keys::sponsor_allowance(&a)).unwrap();
        al.beneficiaries.retain(|m| m.kind == member::PRINCIPAL);
        typed::put(&mut s, &keys::sponsor_allowance(&a), &al).unwrap();
        let list = for_json(&s, &wallet, Some(&identity), [a], NOW).unwrap();
        assert_eq!((&list[0]["addressSlot"], &list[0]["identitySlot"]), (&J::Null, &json!(0)));
        assert!(for_json(&s, &wallet, None, [a], NOW).unwrap().is_empty());
    }
}
