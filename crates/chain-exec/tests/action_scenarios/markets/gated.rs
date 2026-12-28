//! The recipient taking at each entry may differ from the submitting wallet.
use super::{
    capped::{ask, auction, bind, charge, landed},
    *,
};
use crate::{
    classes::gated::{change_wallet, returned, DENIED},
    high::clear,
};
use chain_tx::market_ops::OrderFill;

#[test]
fn a_rejected_order_and_batch_leave_the_unit_locked_for_an_eligible_fill() {
    for batch in [false, true] {
        let (mut x, w) = returned();
        let offer = x.request(1, ZERO32, (0x140c, 1), ask(&x, w, 100), 0);
        let id = ids::object_id(&offer, 0, keys::family::ORDER);
        let row = OrderFill { order_ref: id, quantity: 1, limit: 100, ..Default::default() };
        let fill = |x: &mut Run, who, want| {
            if batch {
                x.request(who, person(who), (0x1421, 1), S(vec![N(1), L(vec![S(row.to_fields())]), N(100)]), want);
            } else {
                x.request(who, ZERO32, (0x140e, 1), S(row.to_fields()), want);
            }
        };
        fill(&mut x, 6, DENIED);
        assert_eq!(x.cash(6), BAL);
        assert_eq!(x.unit(w, 1).lock_ref, id);
        fill(&mut x, 3, 0);
        assert_eq!(clear(&mut x)[0].price, 100);
        landed(&x, w, 3);
        assert_eq!((x.cash(1), x.cash(3)), (BAL + 100, BAL - 100));
    }
}

#[test]
fn accepted_bid_remains_payable_after_the_buyer_changes_wallets() {
    let (mut x, w) = returned();
    change_wallet(&mut x, true);
    let end = x.now + DAY;
    let id = ids::object_id(&x.pay(1, 0x1422, auction(&x, w, 1, 80)), 0, 0x1721);
    let bid = |n| S(vec![b(id), N(n), fee()]);
    x.attempt(2, 0x1423, bid(110), DENIED);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    x.pay(4, 0x1423, bid(100));
    change_wallet(&mut x, false);
    x.attempt(6, 0x1423, bid(120), DENIED);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 100);
    x.now = end;
    x.pay(6, 0x1424, S(vec![b(id)]));
    landed(&x, w, 4);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(1), x.cash(4), x.cash(6)), (BAL + 100, BAL - 100, BAL));
}

#[test]
fn only_the_bidder_is_checked_on_a_sealed_opening() {
    let (mut x, w) = returned();
    let end = x.now + DAY;
    let id = ids::object_id(&x.pay(1, 0x1422, auction(&x, w, 3, 80)), 0, 0x1725);
    let mut openings = vec![];
    for (buyer, n, want) in [(6, 110, DENIED), (3, 100, 0)] {
        let salt = [buyer; 32];
        let digest = Abi::tagged("6529.NftSealedBid.v1")
            .bytes32(&id)
            .bytes32(&addr(buyer))
            .uint(n)
            .bytes32(&person(8))
            .uint(0)
            .uint(1)
            .bytes32(&salt)
            .hash();
        x.pay(buyer, 0x1428, S(vec![b(id), b(digest), N(500)]));
        openings.push((S(vec![b(id), b(addr(buyer)), N(n), charge(1), b(salt)]), want));
    }
    x.now = end;
    for (body, want) in openings {
        x.request(2, ZERO32, (0x1429, 1), body, want);
    }
    x.now = end + DAY;
    x.pay(7, 0x142a, S(vec![b(id), L(vec![])]));
    landed(&x, w, 3);
    assert_eq!(x.cash(3), BAL - 101);
}

#[test]
fn a_maker_who_loses_eligibility_can_cancel_or_expire_but_cannot_receive_the_unit() {
    let (mut x, w) = returned();
    let tag = market::work_bind(&w, &typed::get(&x.s, &keys::work(&w)).unwrap());
    let asset = x.cur();
    let offer = S(vec![
        b(w),
        N(1),
        N(1),
        N(100),
        b(asset),
        N((x.now + DAY).into()),
        z(),
        fee(),
        b(tag),
        L(vec![S(vec![N(1), N(0), N(1), N(1)])]),
    ]);
    x.attempt(4, 0x142d, offer.clone(), DENIED);
    assert_eq!(x.cash(4), BAL);
    change_wallet(&mut x, true);
    let id = ids::object_id(&x.pay(4, 0x142d, offer.clone()), 0, 0x1728);
    change_wallet(&mut x, false);
    let fill = |id| S(vec![b(id), N(1), N(0), fee()]);
    x.attempt(1, 0x142e, fill(id), DENIED);
    assert_eq!(x.unit(w, 1).holder, addr(1));
    assert_eq!(held_money::held(&x.s, &id, &asset).unwrap(), 100);
    let expired = x.expiry_branch(0x0f8e);
    assert_eq!(expired.cash(4), BAL);
    assert_eq!(held_money::held(&expired.s, &id, &asset).unwrap(), 0);
    x.pay(4, 0x142f, S(vec![L(vec![S(vec![N(2), b(id)])])]));
    assert_eq!(x.cash(4), BAL);
    assert_eq!(held_money::held(&x.s, &id, &asset).unwrap(), 0);
    let id = ids::object_id(&x.pay(5, 0x142d, offer), 0, 0x1728);
    x.pay(1, 0x142e, fill(id));
    landed(&x, w, 5);
    assert_eq!((x.cash(1), x.cash(5)), (BAL + 100, BAL - 100));
}

fn borrowed() -> (Run, B32, B32) {
    let (mut x, w) = returned();
    let offer = x.request(1, ZERO32, (0x140c, 1), ask(&x, w, 100), 0);
    let row = OrderFill {
        order_ref: ids::object_id(&offer, 0, keys::family::ORDER),
        quantity: 1,
        limit: 100,
        ..Default::default()
    };
    x.request(3, ZERO32, (0x140e, 1), S(row.to_fields()), 0);
    assert_eq!(clear(&mut x)[0].price, 100);
    landed(&x, w, 3);
    let tag = bind(&x, w);
    let terms = S(vec![
        b(w),
        N(1),
        N(1),
        b(x.cur()),
        N(1000),
        N(1100),
        N(1500),
        N((30 * DAY).into()),
        N((T + DAY).into()),
        N((10 * DAY).into()),
        N(2000),
        N(0),
        z(),
        b(tag),
        z(),
        N(0),
    ]);
    let id = ids::object_id(&x.request(3, person(3), (0x1452, 2), terms, 0), 0, 0x1740);
    let offer = S(vec![b(id), N(1), N(1000), N(0), N(0), b(tag), N(100)]);
    x.attempt(4, 0x1453, offer.clone(), DENIED);
    assert_eq!(x.principal_cash(4), BAL);
    change_wallet(&mut x, true);
    x.pay(4, 0x1453, offer);
    assert_eq!(x.principal_cash(4), BAL - 1000);
    change_wallet(&mut x, false);
    (x, w, id)
}

#[test]
fn a_lender_who_cannot_take_can_still_be_paid_through_an_eligible_sale() {
    let (mut x, w, lien) = borrowed();
    x.now = T + 30 * DAY;
    x.request(4, person(4), (0x1454, 2), S(vec![b(lien), N(3), N(0), N(0)]), 0);
    x.now += 10 * DAY;
    x.request(4, person(4), (0x1454, 2), S(vec![b(lien), N(4), N(0), N(100)]), DENIED);
    assert_eq!(x.unit(w, 1).holder, addr(3));
    let sale = S(vec![b(w), N(1), N(1), b(lien), N(1), N(1100), N(0), N(1)]);
    let id = ids::object_id(&x.pay(4, 0x188e, sale), 0, 0x1721);
    let bid = S(vec![b(id), N(1300), fee()]);
    x.attempt(6, 0x1423, bid.clone(), DENIED);
    x.pay(5, 0x1423, bid);
    x.now += 10 * DAY;
    x.pay(7, 0x1424, S(vec![b(id)]));
    landed(&x, w, 5);
    assert_eq!(x.principal_cash(4), BAL + 100);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}
