//! `GET /v1/escrows/for/{address}`: the escrows a wallet, or the identity
//! it is bound to, is a party to (P61 "Escrow: rule version 11"). An
//! escrow's id is `ObjectId(txId, 0, 0x0B01)` of its ESCROW_CREATE, which
//! only its signer knows until something lists it; this is that list.
//!
//! ```text
//! { "address", "identity", "escrows": [ escrow ], "complete", "asOf" }
//! escrow = { "escrowId", "roles": [ "funder" | "controller" | "payee" | "refund" ],
//!            "template": "controlled" | "prize",
//!            "status": "funding" | "active" | "released" | "refunded" | "cancelled",
//!            "assetId", "funded", "target", "deadline", "resultTime", "decisionId" }
//! ```
//!
//! - The list comes from the node's index, as `/v1/sponsors/for`'s does: an
//!   ESCROW_CREATE is listed under its signer, the funder, and under each
//!   account its body names, its controller (an address, or an identity's
//!   ID), each payee and `refundTo` (chain-node's `TxExtra::named`). A
//!   page walks the address's transactions and its identity's, merged
//!   newest first, at most `limit` (100 at most) rows from the one after
//!   `after`; `next` is null on the last page. Each create whose recorded
//!   result did not fail names an escrow, read in the read's state.
//! - Only escrows the read's state holds are listed: each is deleted at its
//!   end, its last ESCROW_END, so a page may list fewer than it read. A
//!   RELEASED, REFUNDED or CANCELLED escrow stays listed until then, with
//!   its status. One whose record doesn't decode as an Escrow record is
//!   left out, as no role can be read from it, and the page lists the rest;
//!   `GET /v1/escrows/{escrowId}` answers 422 for it.
//! - `roles`, in that order, from the record: `funder` when the wallet
//!   signed the create; `controller` for an address controller that is the
//!   wallet, or an identity controller that is its identity; `payee` when
//!   a payout names it; `refund` when it is `refundTo` (the funder unless
//!   the create named another). An escrow found where the wallet holds no
//!   role is left out. A prize's winners are never listed: its create
//!   names no payee, and the decision's result pays them.
//! - `template` and `status` are `chain_tx::escrow`'s; `resultTime` and
//!   `decisionId` are a prize's, null for a controlled escrow. Amounts and
//!   times are decimal strings.
//! - `complete` and `asOf` as `/v1/sponsors/for` gives them, from the day
//!   the first rule set that runs ESCROW_CREATE took effect.
//!
//! And `GET /v1/escrows/{escrowId}`: an escrow's terms and state at the read's
//! point (P61 "Escrow: rule version 11"), for the node's escrow screens.
//!
//! ```text
//! { "escrowId", "template": "controlled" | "prize", "funder",
//!   "controller": { "kind": "identity" | "address", "account" } | null,
//!   "assetId", "target", "funded", "status", "decisionId", "resultTime",
//!   "deadline", "refundTo", "endRuns",
//!   "payouts": [ { "rank", "payee", "amount" } ],
//!   "result": { "state": "decided" | "not_decided" | "open" | "never",
//!               "decisionId", "time" } | null }
//! ```
//!
//! - The record's own fields, as `Escrow[escrowId]` holds them: `funded`
//!   is what it holds (`Balance[(5, escrowId, assetId)]`), `refundTo` the
//!   funder unless the create named another, `status` one of funding,
//!   active, released, refunded or cancelled.
//! - `controller` is null for a prize, which nobody controls; a payout's
//!   `payee` null for a prize's place, which its winner takes; `decisionId`
//!   and `resultTime` null for a controlled escrow.
//! - `result`, for a prize alone: its result time's state as
//!   ESCROW_RELEASE, ESCROW_REFUND and ESCROW_END read it
//!   (`handlers::escrow::time_state`): decided, not decided, still open,
//!   or never.
//! - Amounts and 64-bit times are decimal strings; IDs `0x` and 64 hex
//!   digits, addresses `0x` and 40. An escrow its ESCROW_END deleted, or
//!   none, is a 404. One whose record doesn't decode as an Escrow record
//!   (P61 1.29, "An Escrow that can't be read") is a 422,
//!   `escrow_unreadable`: from rule version 18 no operation reads it, and
//!   its money stays held.

use std::collections::BTreeSet;

use chain_exec::bindings;
use chain_exec::handlers::escrow::{time_state, TimeState};
use chain_exec::typed::{self, Escrow};
use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_state::State;
use chain_tx::escrow::{controller, status, template};
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::ids;
use chain_tx::ops::code;
use chain_tx::work::Prices;
use node_api::hex::{h, h32};
use serde_json::{json, Value as J};

use super::reads::{ApiError, Ctx};
use super::{Hub, Views};

/// The most index rows one page reads.
pub const PAGE_MOST: usize = super::sponsors::PAGE_MOST;

fn template_word(t: u16) -> &'static str {
    match t {
        template::CONTROLLED => "controlled",
        template::DECISION_PRIZE => "prize",
        _ => "unknown",
    }
}

/// The 422 for an escrow whose record doesn't decode as an Escrow record
/// (P61 1.29, "An Escrow that can't be read").
fn unreadable() -> ApiError {
    ApiError::new(
        422,
        "escrow_unreadable",
        "The escrow's record doesn't decode. From rule version 18 no operation reads it, and its money stays held.",
    )
}

/// The read for escrow `id` in `state`, its prize's result read at the
/// prices `prices` (the read charges nothing): a 404 for none, a 422 for
/// one whose record doesn't decode (`unreadable`).
pub fn escrow_json(state: &State, id: &B32, prices: &Prices) -> Result<J, ApiError> {
    let Some(v) = state.get(&keys::escrow(id)).map_err(records::AccessError::State)? else {
        return Err(ApiError::not_found("no escrow has that id"));
    };
    let e = typed::from_value::<Escrow>(&v).map_err(|_| unreadable())?;
    let prize = e.template == template::DECISION_PRIZE;
    let controller = match e.controller_kind {
        controller::PRINCIPAL => json!({ "kind": "identity", "account": h32(&e.controller) }),
        controller::ADDRESS => match word_address(&e.controller) {
            Some(a) => json!({ "kind": "address", "account": h(&a) }),
            None => J::Null,
        },
        _ => J::Null,
    };
    let payouts: Vec<J> = e
        .payouts
        .iter()
        .map(|p| {
            let payee = if p.payee == [0; 20] { J::Null } else { json!(h(&p.payee)) };
            json!({ "rank": p.rank, "payee": payee, "amount": p.amount.to_string() })
        })
        .collect();
    let result = if prize {
        let st = time_state(state, &e, prices, &mut |_| Ok(()))
            .map_err(|_| ApiError::new(500, "state", "the prize's result couldn't be read"))?;
        let word = match st {
            TimeState::Decided => "decided",
            TimeState::NotDecided => "not_decided",
            TimeState::Open => "open",
            TimeState::Never => "never",
        };
        json!({ "state": word, "decisionId": h32(&e.decision_id), "time": e.result_time.to_string() })
    } else {
        J::Null
    };
    Ok(json!({
        "escrowId": h32(id),
        "template": template_word(e.template),
        "funder": h(&e.funder),
        "controller": controller,
        "assetId": h32(&e.asset_id),
        "target": e.target.to_string(),
        "funded": e.funded.to_string(),
        "status": status_word(e.status),
        "decisionId": if prize { json!(h32(&e.decision_id)) } else { J::Null },
        "resultTime": if prize { json!(e.result_time.to_string()) } else { J::Null },
        "deadline": e.deadline.to_string(),
        "refundTo": h(&e.refund_to),
        "endRuns": e.end_runs,
        "payouts": payouts,
        "result": result,
    }))
}

/// `Escrow.status`'s word.
fn status_word(s: u8) -> &'static str {
    match s {
        status::FUNDING => "funding",
        status::ACTIVE => "active",
        status::RELEASED => "released",
        status::REFUNDED => "refunded",
        status::CANCELLED => "cancelled",
        _ => "unknown",
    }
}

/// Escrow `id` in `state` as the list writes it, with the roles wallet
/// `wallet`, bound to identity `identity`, holds in it; `None` once it is
/// gone, when the wallet holds none, or when its record doesn't decode, as
/// no role can be read from it (the page lists the rest).
pub fn escrow_for<V: StateView + ?Sized>(
    state: &V,
    id: &B32,
    wallet: &[u8; 20],
    identity: Option<&B32>,
) -> Result<Option<J>, ApiError> {
    let Some(v) = state.get(&keys::escrow(id)).map_err(records::AccessError::State)? else {
        return Ok(None);
    };
    let Ok(e) = typed::from_value::<Escrow>(&v) else { return Ok(None) };
    let controls = match e.controller_kind {
        controller::ADDRESS => e.controller == address_word(wallet),
        controller::PRINCIPAL => identity == Some(&e.controller),
        _ => false,
    };
    let roles: Vec<&str> = [
        ("funder", e.funder == *wallet),
        ("controller", controls),
        ("payee", e.payouts.iter().any(|p| p.payee == *wallet)),
        ("refund", e.refund_to == *wallet),
    ]
    .into_iter()
    .filter_map(|(r, holds)| holds.then_some(r))
    .collect();
    if roles.is_empty() {
        return Ok(None);
    }
    let prize = e.template == template::DECISION_PRIZE;
    Ok(Some(json!({
        "escrowId": h32(id),
        "roles": roles,
        "template": template_word(e.template),
        "status": status_word(e.status),
        "assetId": h32(&e.asset_id),
        "funded": e.funded.to_string(),
        "target": e.target.to_string(),
        "deadline": e.deadline.to_string(),
        "resultTime": prize.then(|| e.result_time.to_string()),
        "decisionId": prize.then(|| h32(&e.decision_id)),
    })))
}

/// Of escrow IDs `ids`, those `state` holds in which wallet `wallet` or its
/// identity `identity` holds a role, each as [`escrow_for`] writes it. An
/// ID twice is listed once.
pub fn for_json<V: StateView + ?Sized>(
    state: &V,
    wallet: &[u8; 20],
    identity: Option<&B32>,
    ids: impl IntoIterator<Item = B32>,
) -> Result<Vec<J>, ApiError> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for id in ids {
        if !seen.insert(id) {
            continue;
        }
        if let Some(j) = escrow_for(state, &id, wallet, identity)? {
            out.push(j);
        }
    }
    Ok(out)
}

/// `GET /v1/escrows/for/{address}`, one page: the escrows wallet `a`, or
/// the identity it is bound to in the read's state, is a party to, from
/// the ESCROW_CREATEs listed under either, at most `limit` index rows from
/// the one after `after`. Returns the page and the cursor of the next, if
/// any.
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
    let (txs, next, whole, as_of) =
        super::sponsors::page_op(hub, v, c, &keys, after, limit, code::ESCROW_CREATE, |_| true)?;
    let escrows = for_json(c.state, a, identity.as_ref(), txs.iter().map(ids::escrow_id))?;
    let j = json!({
        "address": h(a),
        "identity": identity.map(|p| h32(&p)),
        "escrows": escrows,
        "complete": whole,
        "asOf": as_of,
    });
    Ok((j, next))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_exec::money;
    use chain_node::store::index::{Index, IndexBlock, IndexTx, TxOutcome};
    use chain_state::keys::HolderKind;
    use chain_state::state::StateWrite;
    use chain_state::State;
    use chain_tx::escrow::EscrowPayout;
    use chain_tx::rules::Rules;

    const FUNDER: [u8; 20] = [0xf1; 20];
    const WALLET: [u8; 20] = [0x01; 20];
    const IDENTITY: B32 = [0xa0; 32];

    fn cur() -> B32 {
        chain_tx::ids::asset_fake6529()
    }

    /// A CONTROLLED escrow funded 2 of 5, its controller `controller` of
    /// kind `kind`, paying `payees`, refunding to `refund`.
    fn put(s: &mut State, id: &B32, kind: u8, controller: B32, payees: &[[u8; 20]], refund: [u8; 20]) {
        let e = Escrow {
            template: template::CONTROLLED,
            funder: FUNDER,
            controller_kind: kind,
            controller,
            asset_id: cur(),
            target: 5,
            funded: 2,
            status: status::FUNDING,
            refund_to: refund,
            deadline: 1_800_000_000_000,
            payouts: payees.iter().map(|p| EscrowPayout { rank: 0, payee: *p, amount: 1 }).collect(),
            ..Escrow::default()
        };
        typed::put(s, &keys::escrow(id), &e).unwrap();
        money::credit(s, HolderKind::Escrow, id, &cur(), 2).unwrap();
    }

    /// A wallet's escrows: as funder, controller (its address, or its
    /// identity), payee and refund, with the roles in order; one it holds
    /// no role in, a gone one and a repeat left out; a prize's terms.
    #[test]
    fn for_lists_the_escrows_the_wallet_or_its_identity_is_party_to() {
        let mut s = State::new();
        let (by_address, by_identity, paying, other, gone) =
            ([0x11; 32], [0x12; 32], [0x13; 32], [0x14; 32], [0x15; 32]);
        put(&mut s, &by_address, controller::ADDRESS, address_word(&WALLET), &[[0xb1; 20]], FUNDER);
        put(&mut s, &by_identity, controller::PRINCIPAL, IDENTITY, &[[0xb1; 20]], WALLET);
        put(&mut s, &paying, controller::ADDRESS, address_word(&[0xc1; 20]), &[WALLET, [0xb1; 20]], FUNDER);
        put(&mut s, &other, controller::ADDRESS, address_word(&[0xc1; 20]), &[[0xb1; 20]], FUNDER);
        let ids = [by_address, by_identity, paying, other, gone, by_address];
        let list = for_json(&s, &WALLET, Some(&IDENTITY), ids).unwrap();
        let got: Vec<(J, J)> = list.iter().map(|j| (j["escrowId"].clone(), j["roles"].clone())).collect();
        assert_eq!(
            got,
            vec![
                (json!(h32(&by_address)), json!(["controller"])),
                (json!(h32(&by_identity)), json!(["controller", "refund"])),
                (json!(h32(&paying)), json!(["payee"])),
            ]
        );
        let j = &list[0];
        assert_eq!((&j["template"], &j["status"]), (&json!("controlled"), &json!("funding")));
        assert_eq!((&j["funded"], &j["target"], &j["deadline"]), (&json!("2"), &json!("5"), &json!("1800000000000")));
        assert_eq!((&j["resultTime"], &j["decisionId"]), (&J::Null, &J::Null));
        // The wallet bound to no identity: the identity's control is not its.
        let alone = for_json(&s, &WALLET, None, [by_identity]).unwrap();
        assert_eq!(alone[0]["roles"], json!(["refund"]));
        // The funder, and a prize: its result time and decision.
        let mut e = typed::get::<Escrow, _>(&s, &keys::escrow(&other)).unwrap();
        e.template = template::DECISION_PRIZE;
        e.controller_kind = controller::NONE;
        e.controller = [0; 32];
        e.decision_id = [0xde; 32];
        e.result_time = 7;
        e.status = status::RELEASED;
        typed::put(&mut s, &keys::escrow(&other), &e).unwrap();
        let funded = for_json(&s, &FUNDER, None, [other]).unwrap();
        let j = &funded[0];
        assert_eq!(j["roles"], json!(["funder", "refund"]));
        assert_eq!((&j["template"], &j["status"]), (&json!("prize"), &json!("released")));
        assert_eq!((&j["resultTime"], &j["decisionId"]), (&json!("7"), &json!(h32(&[0xde; 32]))));
    }

    fn row(position: u32, tx: u8, op: u16, by: u8) -> IndexTx {
        IndexTx {
            position,
            tx_id: [tx; 32],
            op_type: op,
            principal: [0; 32],
            key_id: address_word(&[by; 20]),
            nonce_lane: 0,
            nonce: u64::from(position),
            max_fee: 7,
            transfer: None,
            result: Some(TxOutcome { code: 0, detail: 0, fee_paid: 3, ru_used: 100 }),
        }
    }

    /// The walk for ESCROW_CREATE: a create the wallet signed and one that
    /// names it are the wallet's, another operation naming it is not, and
    /// each is its escrow's txId.
    #[test]
    fn the_walk_takes_escrow_creates_alone() {
        let w = address_word(&WALLET);
        let info = chain_node::store::BlockInfo { root: [1; 32], parent: [0; 32], slot: 2, height: 1, day: 20_769 };
        let mut b = IndexBlock::from_body(&info, &Default::default(), 1_000);
        b.txs = vec![
            row(0, 0x21, code::ESCROW_CREATE, 0x01),
            row(1, 0x22, code::ESCROW_CREATE, 0xf1),
            row(2, 0x23, code::FEE_SPONSOR_SET, 0xf1),
        ];
        b.executed = true;
        for p in [1, 2] {
            b.extra.txs.push(chain_node::store::index::extra::TxExtra {
                position: p,
                named: vec![w],
                ..Default::default()
            });
        }
        let mut ix = Index::in_memory();
        ix.kept(b).unwrap();
        let chain: BTreeSet<B32> = [[1; 32]].into();
        let (got, last, more) =
            super::super::sponsors::walk_op(&ix, &[w], &chain, None, 10, code::ESCROW_CREATE, |_| true);
        assert_eq!((got, last, more), (vec![[0x22; 32], [0x21; 32]], Some([0x21; 32]), false));
        assert_ne!(ids::escrow_id(&[0x21; 32]), [0x21; 32]);
    }

    // ---- GET /v1/escrows/{escrowId}

    const E: u128 = 1_000_000_000_000_000_000;

    fn held() -> Escrow {
        Escrow {
            template: template::CONTROLLED,
            funder: [0xf1; 20],
            controller_kind: controller::ADDRESS,
            controller: chain_tx::hash::address_word(&[0xc1; 20]),
            asset_id: [0xa5; 32],
            target: 3 * E,
            funded: E,
            status: status::FUNDING,
            decision_id: [0; 32],
            result_time: 0,
            deadline: 1_800_000_000_000,
            refund_to: [0xf1; 20],
            end_runs: 0,
            payouts: vec![
                EscrowPayout { rank: 0, payee: [0xb1; 20], amount: E },
                EscrowPayout { rank: 0, payee: [0xb2; 20], amount: 2 * E },
            ],
        }
    }

    fn put_one(e: &Escrow, id: &B32) -> State {
        let mut s = State::new();
        typed::put(&mut s, &keys::escrow(id), e).unwrap();
        s
    }

    fn prices() -> &'static Prices {
        Rules::row7_preview([0; 32]).prices()
    }

    /// A held payment: its terms and state in the API's words, amounts as
    /// decimal strings, no result; an id with no escrow is a 404.
    #[test]
    fn a_held_payment_reads_as_its_record() {
        let id = [0xe5; 32];
        let s = put_one(&held(), &id);
        let j = escrow_json(&s, &id, prices()).unwrap();
        assert_eq!(
            j,
            json!({
                "escrowId": h32(&id), "template": "controlled", "funder": h(&[0xf1; 20]),
                "controller": { "kind": "address", "account": h(&[0xc1; 20]) },
                "assetId": h32(&[0xa5; 32]), "target": (3 * E).to_string(), "funded": E.to_string(),
                "status": "funding", "decisionId": null, "resultTime": null, "deadline": "1800000000000",
                "refundTo": h(&[0xf1; 20]), "endRuns": 0,
                "payouts": [ { "rank": 0, "payee": h(&[0xb1; 20]), "amount": E.to_string() },
                             { "rank": 0, "payee": h(&[0xb2; 20]), "amount": (2 * E).to_string() } ],
                "result": null,
            })
        );
        assert_eq!(escrow_json(&s, &[0xe6; 32], prices()).unwrap_err().status, 404);
    }

    /// An escrow whose record doesn't decode as an Escrow record (P61 1.29,
    /// "An Escrow that can't be read"), here cut short: its read is a 422,
    /// `escrow_unreadable`, not a 500, and a party's list over it and a
    /// readable one lists the readable one alone.
    #[test]
    fn an_escrow_that_does_not_decode_is_a_422_and_the_list_goes_on() {
        let (cut, whole) = ([0xe9; 32], [0xea; 32]);
        let mut s = State::new();
        put(&mut s, &cut, controller::ADDRESS, address_word(&WALLET), &[], FUNDER);
        put(&mut s, &whole, controller::ADDRESS, address_word(&WALLET), &[], FUNDER);
        let k = keys::escrow(&cut);
        let v = s.get(&k).unwrap().expect("an Escrow");
        s.set(&k, v[..v.len() - 5].to_vec()).unwrap();
        let err = escrow_json(&s, &cut, prices()).unwrap_err();
        assert_eq!((err.status, err.code), (422, "escrow_unreadable"), "{err:?}");
        assert_eq!(escrow_json(&s, &whole, prices()).unwrap()["escrowId"], json!(h32(&whole)));
        let list = for_json(&s, &WALLET, None, [cut, whole]);
        assert!(list.is_ok(), "one record that doesn't decode fails no page: {list:?}");
        let listed: Vec<J> = list.unwrap().iter().map(|j| j["escrowId"].clone()).collect();
        assert_eq!(listed, vec![json!(h32(&whole))]);
    }

    /// An identity controls it: the controller is the identity's id.
    #[test]
    fn an_identity_controller_is_its_id() {
        let id = [0xe7; 32];
        let e = Escrow { controller_kind: controller::PRINCIPAL, controller: [0x1d; 32], ..held() };
        let j = escrow_json(&put_one(&e, &id), &id, prices()).unwrap();
        assert_eq!(j["controller"], json!({ "kind": "identity", "account": h32(&[0x1d; 32]) }));
    }

    /// A prize whose decision isn't on the chain: no controller, places
    /// with no payee, and its result time never comes.
    #[test]
    fn a_prize_names_its_decision_and_its_result_times_state() {
        let id = [0xe8; 32];
        let e = Escrow {
            template: template::DECISION_PRIZE,
            controller_kind: controller::NONE,
            controller: [0; 32],
            decision_id: [0xde; 32],
            result_time: 1_790_000_000_000,
            status: status::ACTIVE,
            funded: 3 * E,
            payouts: vec![EscrowPayout { rank: 1, payee: [0; 20], amount: 3 * E }],
            ..held()
        };
        let j = escrow_json(&put_one(&e, &id), &id, prices()).unwrap();
        assert_eq!(j["template"], "prize");
        assert_eq!(j["controller"], J::Null);
        assert_eq!(j["status"], "active");
        assert_eq!(j["payouts"], json!([ { "rank": 1, "payee": null, "amount": (3 * E).to_string() } ]));
        assert_eq!(
            (j["decisionId"].clone(), j["resultTime"].clone()),
            (json!(h32(&[0xde; 32])), json!("1790000000000"))
        );
        assert_eq!(j["result"], json!({ "state": "never", "decisionId": h32(&[0xde; 32]), "time": "1790000000000" }));
    }
}
