//! Signed borrower, lender and auction transitions on an existing,
//! unencumbered numbered edition. Only the edition itself is seeded.
use super::*;
#[path = "rank/expiry.rs"]
mod expiry;

fn terms(x: &Run, prior: B32, last: bool) -> Value {
    let work: typed::Work = typed::get(&x.s, &keys::work(&W)).unwrap();
    let bind = market::unit_bind(&market::work_bind(&W, &work), 1, 1, &x.unit(W, 1));
    S(vec![
        b(W),
        N(1),
        N(1),
        b(x.cur()),
        N(1000),
        N(1100),
        N(1500),
        N((30 * DAY).into()),
        N((x.now + DAY).into()),
        N((10 * DAY).into()),
        N(2000),
        N(0),
        z(),
        b(bind),
        b(prior),
        N(last.into()),
    ])
}

fn add(x: &mut Run, prior: B32, last: bool, want: u16) -> B32 {
    let offer = x.request(1, person(1), (0x1452, 2), terms(x, prior, last), want);
    ids::object_id(&offer, 0, 0x1740)
}

fn lend(x: &mut Run, who: u8, id: B32, max: u128, want: u16) {
    let work: typed::Work = typed::get(&x.s, &keys::work(&W)).unwrap();
    let bind = market::unit_bind(&market::work_bind(&W, &work), 1, 1, &x.unit(W, 1));
    x.attempt(who, 0x1453, S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind), N(max)]), want);
}

fn settle(x: &mut Run, who: u8, id: B32, mode: u128, pay: u128, right: u128, want: u16) {
    x.request(who, person(who), (0x1454, 2), S(vec![b(id), N(mode), N(pay), N(right)]), want);
}

fn senior_and_junior(x: &mut Run) -> (B32, B32) {
    x.units(W, 1, 1, true);
    let a = add(x, ZERO32, false, 0);
    lend(x, 2, a, 100, 0);
    let b = add(x, a, false, 0);
    lend(x, 3, b, 249, 0x349a);
    lend(x, 3, b, 250, 0);
    assert_eq!(x.unit(W, 1).lock_ref, a);
    assert_eq!(x.principal_cash(2), BAL - 1000);
    assert_eq!(x.principal_cash(3), BAL - 1000);
    (a, b)
}

fn bidless(x: &mut Run, who: u8, hold: B32, floor: u128) {
    let id = ids::object_id(&x.pay(who, 0x188e, sale(hold, floor)), 0, 0x1721);
    x.now += 10 * DAY;
    x.pay(7, 0x1424, S(vec![b(id)]));
    assert!(!fund::sale_exists(&x.s, &id).unwrap());
}

#[test]
fn only_the_signed_rank_can_be_occupied_and_a_release_preserves_the_other_liens() {
    let mut x = Run::new();
    x.units(W, 1, 1, true);
    let a = add(&mut x, ZERO32, false, 0);
    add(&mut x, ZERO32, false, 0x1001);
    let second = add(&mut x, a, true, 0);
    add(&mut x, second, false, 0x3897);
    x.pay(1, 0x1455, S(vec![b(second), N(1)]));
    assert_eq!(x.unit(W, 1).lock_ref, a);
    let b = add(&mut x, a, false, 0);
    let c = add(&mut x, b, false, 0);
    let d = add(&mut x, c, false, 0);
    add(&mut x, d, false, 0x3897);
    for (id, head) in [(a, b), (c, b), (b, d), (d, ZERO32)] {
        x.pay(1, 0x1455, S(vec![super::b(id), N(1)]));
        let u = x.unit(W, 1);
        assert_eq!(u.lock_ref, head);
        assert_eq!(u.flags & 8 != 0, head != ZERO32);
    }
}

#[test]
fn junior_take_requires_a_fresh_bidless_sale_and_pays_only_the_signed_senior_total() {
    let mut x = Run::new();
    let (a, b) = senior_and_junior(&mut x);
    x.now = T + 30 * DAY;
    settle(&mut x, 3, b, 3, 0, 0, 0);
    x.now += 10 * DAY;
    add(&mut x, b, false, 0x389a);
    settle(&mut x, 3, b, 4, 1100, 200, 0x389a);
    bidless(&mut x, 3, b, 2444);
    settle(&mut x, 3, b, 4, 1099, 200, 0x34a1);
    settle(&mut x, 3, b, 4, 1100, 199, 0x349a);
    assert_eq!(x.principal_cash(2), BAL - 1000);
    assert_eq!(x.principal_cash(3), BAL - 1000);
    assert_eq!(x.cash(5), BAL);
    assert_eq!(x.unit(W, 1).lock_ref, a);
    settle(&mut x, 3, b, 4, 1100, 200, 0);
    let u = x.unit(W, 1);
    assert_eq!((u.holder, u.basis, u.flags & 8, u.lock_ref), (addr(3), 2000, 0, ZERO32));
    assert_eq!(x.principal_cash(2), BAL + 100);
    assert_eq!(x.principal_cash(3), BAL - 2300);
    assert_eq!(x.cash(5), BAL + 200);
    assert_eq!(x.principal_cash(1), BAL);
    settle(&mut x, 3, b, 4, 1100, 200, 0x1002);
    settle(&mut x, 2, a, 2, 1100, 0, 0x1002);
}

#[test]
fn retiring_one_funded_rank_keeps_the_other_clock_and_lock() {
    let mut x = Run::new();
    let (a, b) = senior_and_junior(&mut x);
    settle(&mut x, 4, a, 2, 1100, 0, 0);
    assert_eq!(x.principal_cash(4), BAL - 1100);
    assert_eq!(x.unit(W, 1).lock_ref, b);
    x.now = T + 30 * DAY;
    settle(&mut x, 3, b, 3, 0, 0, 0);
    x.now += 10 * DAY;
    settle(&mut x, 3, b, 4, 0, 100, 0);
    assert_eq!(x.unit(W, 1).holder, addr(3));
    assert_eq!(x.cash(5), BAL + 100);
    assert_eq!(x.principal_cash(3), BAL - 1100);
}

#[test]
fn an_old_no_bid_cannot_clear_a_live_junior() {
    let mut x = Run::new();
    let (a, b) = senior_and_junior(&mut x);
    x.now = T + 30 * DAY;
    settle(&mut x, 2, a, 3, 0, 0, 0);
    x.now += 10 * DAY;
    bidless(&mut x, 2, a, 1222);
    x.now += 10 * DAY;
    settle(&mut x, 2, a, 4, 0, 100, 0x389a);
    assert_ne!(fund::lien_opened(&x.s, &b).unwrap(), 0);
    bidless(&mut x, 2, a, 1222);
    settle(&mut x, 2, a, 4, 0, 100, 0);
    assert_eq!(x.unit(W, 1).holder, addr(2));
    assert_eq!(fund::lien_opened(&x.s, &b).unwrap(), 0);
    assert_eq!(x.principal_cash(3), BAL - 1000);
}
