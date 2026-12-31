//! Numbered fixed caps on returned mints. The seller, bidders and
//! closing accounts act through their ordinary signed operations.
use super::*;
use crate::{high::clear, nft_compat::returned_cap};
use chain_tx::market_ops::{side, OrderCreate, OrderFill};

pub(super) fn bind(x: &Run, w: B32) -> B32 {
    let work = typed::get::<Work, _>(&x.s, &keys::work(&w)).unwrap();
    market::unit_bind(&market::work_bind(&w, &work), 1, 1, &x.unit(w, 1))
}
pub(super) fn charge(n: u128) -> Value {
    S(vec![b(person(8)), N(0), N(n)])
}
pub(super) fn ask(x: &Run, w: B32, n: u128) -> Value {
    S(OrderCreate {
        side: side::SELL,
        work_id: w,
        class_index: 1,
        serial: 1,
        quantity: 1,
        unit_price: n,
        end_unit_price: n,
        pay_asset: x.cur(),
        expires_ms: x.now + DAY,
        bind: bind(x, w),
        ..Default::default()
    }
    .to_fields())
}
pub(super) fn auction(x: &Run, w: B32, kind: u128, n: u128) -> Value {
    S(vec![
        N(kind),
        b(w),
        N(1),
        N(1),
        N(1),
        N(n),
        b(x.cur()),
        N(0),
        N((x.now + DAY).into()),
        fee(),
        b(bind(x, w)),
        N(0),
    ])
}
pub(super) fn landed(x: &Run, w: B32, i: u8) {
    let unit = x.unit(w, 1);
    assert_eq!(unit.holder, addr(i));
    assert_eq!(unit.flags & (Unit::UNPLACED | market::LOCKED), 0);
    assert_eq!(unit.lock_ref, ZERO32);
}
#[test]
fn a_returned_mint_is_marked_until_the_capped_order_clears() {
    let (mut x, i, w) = returned_cap(100, None);
    let before = x.unit(w, 1);
    assert_ne!(before.flags & Unit::UNPLACED, 0);
    x.request(i, ZERO32, (0x140c, 1), ask(&x, w, 101), 0x347a);
    assert_eq!(x.unit(w, 1), before);
    let offer = x.request(i, ZERO32, (0x140c, 1), ask(&x, w, 100), 0);
    let id = ids::object_id(&offer, 0, keys::family::ORDER);
    let locked = x.unit(w, 1);
    assert_ne!(locked.flags & Unit::UNPLACED, 0);
    assert_eq!(locked.lock_ref, id);
    let fill = |limit| S(OrderFill { order_ref: id, quantity: 1, limit, ..Default::default() }.to_fields());
    x.request(4, ZERO32, (0x140e, 1), fill(101), 0x347a);
    assert_eq!(x.cash(4), BAL);
    assert_eq!(x.unit(w, 1), locked);
    x.request(4, ZERO32, (0x140e, 1), fill(100), 0);
    assert_eq!(x.unit(w, 1), locked);
    let result = clear(&mut x);
    assert_eq!((result[0].price, result[0].units), (100, 1));
    landed(&x, w, 4);
    assert_eq!(x.cash(4), BAL - 100);
}

#[test]
fn an_open_auction_checks_the_reserve_then_the_bid_and_its_fee() {
    let (mut x, i, w) = returned_cap(100, Some(2));
    x.attempt(i, 0x1422, auction(&x, w, 1, 101), 0x347a);
    let end = x.now + DAY;
    let id = ids::object_id(&x.pay(i, 0x1422, auction(&x, w, 1, 80)), 0, 0x1721);
    let bid = |price, fee| S(vec![b(id), N(price), fee]);
    x.attempt(4, 0x1423, bid(101, fee()), 0x347a);
    x.attempt(4, 0x1423, bid(100, charge(3)), 0x347a);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    x.pay(4, 0x1423, bid(100, charge(2)));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 104);
    x.now = end;
    x.pay(6, 0x1424, S(vec![b(id)]));
    landed(&x, w, 4);
    assert_eq!(x.cash(4), BAL - 102);
    assert_eq!(x.principal_cash(8), BAL + 2);
}

#[test]
fn a_sealed_commit_can_hide_a_bid_that_cannot_open() {
    let (mut x, i, w) = returned_cap(100, Some(0));
    let end = x.now + DAY;
    let id = ids::object_id(&x.pay(i, 0x1422, auction(&x, w, 3, 70)), 0, 0x1725);
    let mut rows = vec![];
    for (buyer, price, flat, code) in [(4, 101, 1, 0x347a), (5, 100, 1, 0x347a), (6, 99, 1, 0)] {
        let salt = [buyer; 32];
        let digest = Abi::tagged("6529.NftSealedBid.v1")
            .bytes32(&id)
            .bytes32(&addr(buyer))
            .uint(price)
            .bytes32(&person(8))
            .uint(0)
            .uint(flat)
            .bytes32(&salt)
            .hash();
        x.pay(buyer, 0x1428, S(vec![b(id), b(digest), N(500)]));
        rows.push((buyer, S(vec![b(id), b(addr(buyer)), N(price), charge(flat), b(salt)]), code));
    }
    x.now = end;
    for (buyer, body, code) in rows {
        x.request(buyer, ZERO32, (0x1429, 1), body, code);
    }
    assert_eq!(x.unit(w, 1).holder, addr(i));
    x.now = end + DAY;
    x.pay(7, 0x142a, S(vec![b(id), L(vec![])]));
    landed(&x, w, 6);
    assert_eq!(x.cash(6), BAL - 100);
}

#[test]
fn a_matching_offer_counts_the_buyers_fee_and_refunds_unused_margin() {
    let (mut x, i, w) = returned_cap(100, Some(1));
    let tag = market::work_bind(&w, &typed::get(&x.s, &keys::work(&w)).unwrap());
    let end = x.now + DAY;
    let asset = x.cur();
    let request = |n, fee| {
        S(vec![
            b(w),
            N(1),
            N(1),
            N(n),
            b(asset),
            N(end.into()),
            z(),
            fee,
            b(tag),
            L(vec![S(vec![N(1), N(0), N(1), N(1)])]),
        ])
    };
    x.attempt(4, 0x142d, request(101, fee()), 0x347a);
    x.attempt(4, 0x142d, request(100, charge(2)), 0x347a);
    let id = ids::object_id(&x.pay(4, 0x142d, request(100, charge(1))), 0, 0x1728);
    assert_eq!(held_money::held(&x.s, &id, &asset).unwrap(), 102);
    x.pay(i, 0x142e, S(vec![b(id), N(1), N(0), fee()]));
    landed(&x, w, 4);
    assert_eq!(x.cash(4), BAL - 101);
    assert_eq!(held_money::held(&x.s, &id, &asset).unwrap(), 0);
}

#[test]
fn a_cap_keeps_the_unit_out_of_baskets_and_other_currencies() {
    let (mut x, i, w) = returned_cap(100, None);
    let mut foreign = ask(&x, w, 50);
    let S(ref mut fields) = foreign else { unreachable!() };
    fields[7] = b([11; 32]);
    x.request(i, ZERO32, (0x140c, 1), foreign, chain_tx::codes::ORDER_CURRENCY);
    let tag = Abi::tagged("6529.NftLotBind.v1").bytes32(&bind(&x, w)).hash();
    let lot = S(vec![
        N(1),
        b(w),
        N(1),
        L(vec![N(1)]),
        N(1),
        N(50),
        b(x.cur()),
        L(vec![]),
        N((x.now + DAY).into()),
        z(),
        fee(),
        b(tag),
        N(0),
    ]);
    x.attempt(i, 0x142b, lot, 0x3418);
    let unit = x.unit(w, 1);
    assert_eq!((unit.holder, unit.lock_ref), (addr(i), ZERO32));
    assert_ne!(unit.flags & Unit::UNPLACED, 0);
}

#[test]
fn cancelling_a_listing_keeps_the_returned_mint_available_for_placement() {
    use chain_tx::{market_ops as mo, ops::Op};
    let (mut x, i, w) = returned_cap(100, None);
    let offer = x.request(i, ZERO32, (0x140c, 1), ask(&x, w, 80), 0);
    let id = ids::object_id(&offer, 0, keys::family::ORDER);
    let cancel = Op::OrderCancel(mo::OrderCancel {
        orders: vec![mo::OrderCancelEntry { form: mo::form::STORED, reference: id, ..Default::default() }],
    });
    x.request(i, ZERO32, (cancel.code(), 1), cancel.to_value(), 0);
    let u = x.unit(w, 1);
    assert_eq!((u.holder, u.lock_ref), (addr(i), ZERO32));
    assert_ne!(u.flags & Unit::UNPLACED, 0);
    assert_eq!(u.flags & market::LOCKED, 0);
}

#[test]
fn a_paid_window_rounds_the_resale_cap_down_before_a_batch_purchase() {
    let (mut x, i, w) = crate::nft_compat::purchased_window(10_001);
    x.request(i, ZERO32, (0x140c, 1), ask(&x, w, 7_501), 0x347a);
    let offer = x.request(i, ZERO32, (0x140c, 1), ask(&x, w, 7_500), 0);
    let id = ids::object_id(&offer, 0, keys::family::ORDER);
    let batch = |limit| {
        let row = OrderFill { order_ref: id, quantity: 1, limit, ..Default::default() };
        S(vec![N(1), L(vec![S(row.to_fields())]), N(limit)])
    };
    x.request(4, person(4), (0x1421, 1), batch(7_501), 0x347a);
    assert_eq!(x.cash(4), BAL);
    x.request(4, person(4), (0x1421, 1), batch(7_500), 0);
    assert_eq!(clear(&mut x)[0].price, 7_500);
    landed(&x, w, 4);
    assert_eq!(x.cash(4), BAL - 7_500);
}
