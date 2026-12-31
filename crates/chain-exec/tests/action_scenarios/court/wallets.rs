//! A pooled order names an identity. Check which wallet supplies the units.
use super::cross::{accept, at_work, trial};
use super::*;
use chain_tx::{
    header::ROLE_JOINER,
    ops::{IdentityJoin, Op},
};

fn move_to_anchor(x: &mut Run, w: B32, quantity: u64) {
    let transfer = no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 0,
        quantity,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(3),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    };
    x.request(11, ZERO32, (0x1409, 1), S(transfer.to_fields()), 0);
}

fn check_refusals(x: &mut Run, w: B32, quantity: u128) {
    let state = |x: &Run| {
        [
            keys::work(&w),
            keys::nft_class(&w, 1),
            keys::holding(&w, 1, &addr(3)),
            keys::holding(&w, 1, &addr(11)),
            keys::holding(&w, 1, &addr(4)),
            rr::key(rr::HOLDING_STOP, &w).u8(1).b32(&person(3)).build(),
        ]
        .map(|k| x.s.get(&k).unwrap())
    };
    let before = state(x);
    let balances = |x: &Run| ([1, 2, 3, 4].map(|i| (x.cash(i), x.principal_cash(i))), x.cash(11));
    let funds = balances(x);
    let secondary = x.holding(w, 11);
    let anchor = x.holding(w, 3);
    assert!(u128::from(anchor.quantity) < quantity);
    assert!(u128::from(anchor.quantity + secondary.quantity) >= quantity);
    assert_eq!((anchor.locked, secondary.locked, anchor.granted, secondary.granted), (0, 0, 0, 0));
    for (who, code, body) in
        [(2, 0x1844, recover(pooled(quantity), 4)), (1, 0x1849, revoke(vec![pooled(quantity)], vec![]))]
    {
        let fee = x.person_paid[usize::from(who)];
        x.attempt(who, code, at_work(w, body), 0x3405);
        assert!(x.person_paid[usize::from(who)] > fee);
        assert_eq!(state(x), before);
        assert_eq!(balances(x), funds);
    }
}

#[test]
fn a_pooled_taking_checks_only_the_anchor_wallet() {
    let mut x = Run::new();
    x.funded_day();
    money::credit(&mut x.s, HolderKind::Address, &addr(11), &x.p.currency_asset, BAL).unwrap();
    let join = Op::IdentityJoin(IdentityJoin { wallet: wallet(11).address() });
    x.with_second_wallet(3, &join, ROLE_JOINER, 11, 0);
    let owner = typed::get::<typed::Principal, _>(&x.s, &keys::principal(&person(3))).unwrap();
    assert_eq!((owner.anchor, owner.wallets), (wallet(3).address(), 2));
    for i in [3, 11] {
        assert_eq!(money::bound_to(&x.s, &wallet(i).address()).unwrap(), Some(person(3)));
    }
    let w = trial(&mut x, false, ZERO32, ZERO32);
    x.pay(1, 0x1840, at_work(w, declare(0, 0)));
    let draft = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, draft), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, 3)), 0);
    let mint = S(vec![b(w), N(1), L(vec![S(vec![N(2), b(addr(11)), N(7)])]), N(0), N(0), N(0), empty()]);
    x.request(1, person(1), (0x1408, 2), mint, 0);
    let held = |x: &Run| [3, 11, 4].map(|i| x.holding(w, i).quantity);
    assert_eq!(held(&x), [3, 7, 0]);
    check_refusals(&mut x, w, 10);
    check_refusals(&mut x, w, 7);

    // The second wallet signs a transfer. The same recovery order can
    // now draw seven units from the anchor and leaves the other three.
    move_to_anchor(&mut x, w, 4);
    assert_eq!(held(&x), [7, 3, 0]);
    x.pay(2, 0x1844, at_work(w, recover(pooled(7), 4)));
    x.now += 100;
    x.pay(4, 0x1845, at_work(w, take(0, 7, vec![])));
    assert_eq!(held(&x), [0, 3, 7]);
    check_refusals(&mut x, w, 3);
    move_to_anchor(&mut x, w, 3);
    assert_eq!(held(&x), [3, 0, 7]);
    x.pay(1, 0x1849, at_work(w, revoke(vec![pooled(3)], vec![])));
    assert_eq!(held(&x), [0, 0, 7]);
    let c = typed::get::<NftClass, _>(&x.s, &keys::nft_class(&w, 1)).unwrap();
    assert_eq!((c.minted, c.burned, c.pending_qty), (10, 3, 0));
}
