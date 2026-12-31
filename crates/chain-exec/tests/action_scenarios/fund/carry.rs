//! A court order can change the borrower of a live loan. It cannot
//! redirect money earned by an earlier holder or lender.
use super::*;
use chain_exec::typed::Unit;
#[path = "carry/rounds.rs"]
mod rounds;
fn unit(x: &Run) -> Unit {
    typed::get(&x.s, &keys::unit(&W, 2, 1)).unwrap()
}
fn bind(x: &Run) -> B32 {
    let w: typed::Work = typed::get(&x.s, &keys::work(&W)).unwrap();
    market::unit_bind(&market::work_bind(&W, &w), 2, 1, &unit(x))
}
pub(in super::super) fn offer(x: &mut Run, prior: B32) -> B32 {
    let terms = S(vec![
        b(W),
        N(2),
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
        b(bind(x)),
        b(prior),
        N(0),
    ]);
    let tx = x.request(3, person(3), (0x1452, 2), terms, 0);
    ids::object_id(&tx, 0, 0x1740)
}
pub(in super::super) fn lend(x: &mut Run, id: B32, who: u8) {
    x.pay(who, 0x1453, S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind(x)), N(0)]));
}
#[test]
fn loans_on_a_class_under_reach_have_separately_signed_ranks() {
    let mut x = crate::court::opened();
    let a = offer(&mut x, ZERO32);
    lend(&mut x, a, 5);
    let b = offer(&mut x, a);
    lend(&mut x, b, 6);
    assert_eq!(fund::lien_ranks(&x.s, &unit(&x)).unwrap(), [a, b]);
    for i in [5, 6] {
        assert_eq!(x.principal_cash(i), BAL - 1000);
    }
}
fn recover(x: &mut Run, from: u8, to: u8) {
    let target = S(vec![N(2), N(1), b(person(from)), N(1)]);
    x.pay(2, 0x1844, crate::court::recover(target, to));
    x.now += 100;
    x.pay(to, 0x1845, crate::court::take(1, 1, vec![]));
    assert_eq!(unit(x).holder, addr(to));
    x.now += 20_000;
}

fn claim(x: &Run, id: B32, role: u8, round: u32, who: u8) -> (B32, Value) {
    use chain_tx::hash::keccak256;
    let pid =
        keccak256(&[b"6529.Loan.Pending".as_slice(), &x.p.network_id, &id, &round.to_be_bytes(), &[role]].concat());
    let k = keys::KeyBuilder::new(0x1756).b32(&pid).u8(role).build();
    let raw = x.s.get(&k).unwrap().unwrap();
    assert_eq!(raw.len(), 668);
    let witness = keccak256(&[b"6529.Loan.Witness".as_slice(), &raw].concat());
    let msg = S(vec![
        b(id),
        N(role.into()),
        N(round.into()),
        b(witness),
        z(),
        b(person(who)),
        b(addr(who)),
        b(addr(who)),
        N(0),
    ]);
    (pid, msg)
}
pub(super) fn payment(x: &mut Run, id: B32, role: u8, round: u32, who: u8) {
    let (_, msg) = claim(x, id, role, round, who);
    x.pay(who, 0x145b, msg.clone());
    x.attempt(who, 0x145b, msg, 0x100c);
}
#[test]
fn an_unfunded_offer_pays_the_recovered_holder_when_funding_finally_arrives() {
    let mut x = crate::court::opened();
    let a = offer(&mut x, ZERO32);
    recover(&mut x, 3, 4);
    lend(&mut x, a, 5);
    payment(&mut x, a, 3, 0, 4);
    assert_eq!(x.cash(4), BAL + 1000);
    assert_eq!(x.cash(3), BAL);
}
#[test]
fn each_round_keeps_its_payee_after_multiple_changes_of_borrower() {
    let mut x = crate::court::opened();
    let a = offer(&mut x, ZERO32);
    lend(&mut x, a, 5);
    recover(&mut x, 3, 4);
    recover(&mut x, 4, 7);
    x.now += 30 * DAY;
    x.pay(5, 0x1454, S(vec![b(a), N(3), N(0), N(0)]));
    x.pay(6, 0x1453, S(vec![b(a), N(2), N(1100), N(0), N(1), b(bind(&x)), N(0)]));
    recover(&mut x, 7, 8);
    recover(&mut x, 8, 9);
    x.pay(9, 0x1454, S(vec![b(a), N(2), N(1100), N(0)]));
    assert_eq!(unit(&x).flags & 8, 0);
    payment(&mut x, a, 5, 2, 6);
    payment(&mut x, a, 4, 1, 5);
    payment(&mut x, a, 3, 0, 3);
    assert_eq!(x.cash(3), BAL + 1000);
    assert_eq!(x.cash(5), BAL + 1100);
    assert_eq!(x.cash(6), BAL + 1100);
    assert_eq!(x.principal_cash(9), BAL - 1100);
    assert_eq!(x.cash(4), BAL);
    assert_eq!(x.cash(7), BAL);
    assert_eq!(x.cash(8), BAL);
}
fn live_sale(x: &mut Run) -> (B32, B32) {
    let a = offer(x, ZERO32);
    lend(x, a, 5);
    x.now += 30 * DAY;
    x.pay(5, 0x1454, S(vec![b(a), N(3), N(0), N(0)]));
    x.now += 10 * DAY;
    let tx = x.pay(5, 0x188e, S(vec![b(W), N(2), N(1), b(a), N(1), N(1100), N(0), N(1)]));
    let auction = ids::object_id(&tx, 0, 0x1721);
    x.pay(6, 0x1423, S(vec![b(auction), N(1200), fee()]));
    (a, auction)
}
#[test]
fn recovery_during_a_lender_sale_redirects_only_the_surplus() {
    let mut x = crate::court::opened();
    let (lien, id) = live_sale(&mut x);
    recover(&mut x, 3, 4);
    let bid = || S(vec![b(id), N(1300), fee()]);
    x.attempt(4, 0x1423, bid(), 0x3407);
    x.pay(3, 0x1423, bid());
    assert_eq!(x.cash(6), BAL);
    x.now += 10 * DAY;
    x.pay(8, 0x1424, S(vec![b(id)]));
    assert_eq!(x.principal_cash(4), BAL + 200);
    assert_eq!(x.principal_cash(3), BAL);
    assert_eq!(x.principal_cash(5), BAL + 100);
    assert_eq!(x.cash(3), BAL - 1300);
    assert_eq!(unit(&x).holder, addr(3));
    payment(&mut x, lien, 3, 0, 3);
    assert_eq!(x.cash(3), BAL - 300);
}
#[test]
fn the_winning_bidder_cannot_buy_a_unit_it_has_since_recovered() {
    let mut x = crate::court::opened();
    let (lien, id) = live_sale(&mut x);
    recover(&mut x, 3, 6);
    x.now += 10 * DAY;
    x.attempt(8, 0x1424, S(vec![b(id)]), 0x3407);
    assert_eq!(x.cash(6), BAL - 1200);
    assert_eq!(unit(&x).holder, addr(6));
    x.now += 7 * DAY;
    x.pay(8, 0x1424, S(vec![b(id)]));
    assert_eq!(x.cash(6), BAL);
    assert_eq!(x.principal_cash(5), BAL - 1000);
    assert_eq!(unit(&x).lock_ref, lien);
    let h: typed::Holding = typed::get(&x.s, &keys::holding(&W, 2, &addr(6))).unwrap();
    assert_eq!(h.quantity, 1);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
}
