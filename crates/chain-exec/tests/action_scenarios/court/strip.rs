//! Custody can move only after the holds that cover the target are
//! released. Every lock, grant, offer and bid here is signed.
use super::*;
use chain_exec::handlers::market;

fn removing(row: Value, kind: u128, id: B32) -> Value {
    S(vec![b(W), b(REASON), L(vec![row]), L(vec![]), L(vec![]), L(vec![S(vec![N(0), N(kind), b(id)])]), N(0), empty()])
}
fn lock(n: u128) -> Value {
    S(vec![b(W), N(2), N(n), N(1), N(1), b(person(4)), N((T + DAY).into()), N(0), z()])
}
fn held(n: u128) -> Value {
    S(vec![b(W), N(2), N(n), N(1), N(2), N(0), N(1), b(person(4)), N((T + DAY).into()), N(3), N(0)])
}

#[test]
fn revoke_releases_one_lock_or_grant() {
    let mut x = opened();
    x.request(3, person(3), (0x1442, 1), lock(1), 0);
    x.request(3, person(3), (0x1440, 1), held(2), 0);
    let id = unit(&x, 1).lock_ref;
    assert_ne!(id, ZERO32);
    assert_ne!(unit(&x, 2).flags & (1 << 8), 0);
    x.attempt(1, 0x1849, revoke(vec![numbered(1)], vec![]), 0x341a);
    x.attempt(1, 0x1849, removing(numbered(2), 3, person(6)), 0x1002);
    x.pay(1, 0x1849, removing(numbered(1), 2, id));
    assert_eq!(unit(&x, 1).status, Unit::BURNED);
    assert_eq!(unit(&x, 1).lock_ref, ZERO32);
    assert_eq!(unit(&x, 2).holder, addr(3));
    x.pay(1, 0x1849, removing(numbered(2), 3, person(4)));
    assert_eq!(unit(&x, 2).status, Unit::BURNED);
    assert_eq!(unit(&x, 2).flags, 0);
}

#[test]
fn strip_auction_only_when_the_bid_covers_required_units() {
    let mut x = opened();
    let tag = market::work_bind(&W, &typed::get(&x.s, &keys::work(&W)).unwrap());
    let body =
        S(vec![N(1), b(W), N(1), N(0), N(3), N(100), b(x.cur()), N(0), N((T + DAY).into()), fee(), b(tag), N(0)]);
    let id = ids::object_id(&x.pay(3, 0x1422, body), 0, 0x1721);
    x.pay(4, 0x1423, S(vec![b(id), N(100), fee()]));
    assert_eq!(x.holding(W, 3).locked, 3);
    let cash = x.cash(4);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 300);
    x.attempt(1, 0x1849, removing(pooled(7), 1, id), 0x1002);
    assert_eq!(x.cash(4), cash);
    x.attempt(1, 0x1849, revoke(vec![pooled(8)], vec![]), 0x3405);
    assert_eq!(x.holding(W, 3).locked, 3);
    x.pay(1, 0x1849, removing(pooled(8), 1, id));
    let h = x.holding(W, 3);
    assert_eq!((h.quantity, h.locked), (2, 0));
    assert_eq!(x.cash(4), cash + 300);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}

#[test]
fn the_order_carries_holds_until_the_named_grantee_is_removed() {
    let mut x = opened();
    for n in [1, 2] {
        x.request(3, person(3), (0x1440, 1), held(n), 0);
        x.pay(2, 0x1844, recover(numbered(n), 5));
    }
    x.now += 100;
    x.pay(5, 0x1845, take(1, 1, vec![]));
    let mut second = take(2, 1, vec![]);
    let S(fields) = &mut second else { unreachable!() };
    fields[7] = L(vec![S(vec![N(3), b(person(4))])]);
    x.pay(5, 0x1845, second);
    for n in [1, 2] {
        assert_eq!(unit(&x, n).holder, addr(5));
    }
    assert_ne!(unit(&x, 1).flags & (1 << 8), 0);
    assert_eq!(unit(&x, 2).flags & (1 << 8), 0);
}

// Cut applies to the individually named lien or every lien opened at or
// after the signed instant. A different list on RECOVER_TAKE is refused.
#[test]
fn ranked_liens_do_not_share_the_first_rank_clock() {
    use crate::fund::carry::{lend, offer};
    use chain_exec::handlers::beyond::fund::lien_ranks;
    for mode in 0..3 {
        let mut x = opened();
        let a = offer(&mut x, ZERO32);
        lend(&mut x, a, 5);
        x.now += 1;
        let b_id = offer(&mut x, a);
        lend(&mut x, b_id, 6);
        assert_eq!(lien_ranks(&x.s, &unit(&x, 1)).unwrap(), [a, b_id]);
        let (list, after, remaining) = match mode {
            0 => (vec![b(a)], 0, vec![b_id]),
            1 => (vec![], x.now, vec![a]),
            _ => (vec![], x.now - 1, vec![]),
        };
        let S(mut order) = recover(numbered(1), 4) else { unreachable!() };
        order[4] = L(list.clone());
        order[8] = N(after.into());
        x.pay(2, 0x1844, S(order));
        x.now += 100;
        x.attempt(4, 0x1845, take(1, 1, vec![]), 0x3853);
        assert_eq!(lien_ranks(&x.s, &unit(&x, 1)).unwrap(), [a, b_id]);
        let S(mut taking) = take(1, 1, list) else { unreachable!() };
        taking[9] = N(after.into());
        x.pay(4, 0x1845, S(taking));
        let u = unit(&x, 1);
        assert_eq!(u.holder, addr(4));
        assert_eq!(lien_ranks(&x.s, &u).unwrap(), remaining);
        for i in [5, 6] {
            assert_eq!(x.principal_cash(i), BAL - 1000);
        }
    }
}

#[test]
fn revoke_pays_ranked_lenders_before_the_former_holder() {
    use crate::fund::carry::{lend, offer};
    use chain_exec::handlers::beyond::fund::lien_ranks;
    for amount in [0, 1500, 2400] {
        let mut x = if amount == 0 { opened() } else { funded_with(amount) };
        let a = offer(&mut x, ZERO32);
        lend(&mut x, a, 5);
        let b_id = offer(&mut x, a);
        lend(&mut x, b_id, 6);
        let owner = x.cash(3);
        let senior = x.principal_cash(5);
        let junior = x.principal_cash(6);
        assert_eq!(lien_ranks(&x.s, &unit(&x, 1)).unwrap(), [a, b_id]);
        x.pay(1, 0x1849, revoke(vec![numbered(1)], vec![]));
        let u = unit(&x, 1);
        assert_eq!(u.status, Unit::BURNED);
        assert!(lien_ranks(&x.s, &u).unwrap().is_empty());
        assert_eq!(x.principal_cash(5) - senior, amount.min(1100));
        assert_eq!(x.principal_cash(6) - junior, amount.saturating_sub(1100).min(1100));
        assert_eq!(x.cash(3) - owner, amount.saturating_sub(2200));
    }
}
