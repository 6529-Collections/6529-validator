use super::{cash::*, *};
#[path = "subscriptions/cleanup.rs"]
pub(super) mod cleanup;
#[path = "subscriptions/signers.rs"]
mod signers;

fn terms(w: B32, asset: B32) -> Value {
    // The attestor authorizes settlement. A posted bond backs drawdown
    // up to the bond plus half the subscriptions. Without that approval
    // the pool becomes refundable at the fixed deadline.
    S(vec![
        b(w),
        N(1),
        N(2),
        b(asset),
        N((T + 2 * DAY).into()),
        L(vec![S(vec![N(1), N(1), N(1), z()])]),
        N(1),
        b(person(4)),
        b(person(5)),
        N(5000),
        b(person(5)),
        N(0),
        N(20 * COIN),
        N((T + DAY).into()),
        L(vec![S(vec![N(1), N(2 * COIN)])]),
        N(0),
        N(0),
        N(255),
        N(255),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        b([57; 32]),
        empty(),
    ])
}
fn offered(x: &mut Run) -> B32 {
    let w = declaration(x);
    let cur = x.cur();
    x.pay(1, 0x1884, terms(w, cur));
    x.attempt(1, 0x1884, terms(w, cur), 0x3880);
    x.pay(1, 0x1880, vault(w, cur, 2, 6));
    edition(x, w, 1);
    w
}
fn buy(w: B32, asset: B32, q: u128, total: u128) -> Value {
    S(vec![b(w), N(1), N(1), N(q), b(asset), N(total)])
}
fn settle(w: B32, status: u128) -> Value {
    S(vec![b(w), N(1), N(status)])
}
fn claim(w: B32, who: u8, q: u128, min: u128) -> Value {
    S(vec![b(w), N(1), N(1), N(if q == 0 { 2 } else { 3 }), N(q), L(vec![]), b(person(who)), N(min)])
}
fn ok(w: B32) -> Value {
    S(vec![b(w), N(1), N(0), b([99; 32]), empty()])
}

#[test]
fn gated_subscriptions_test_the_payer_once_and_keep_the_claim_or_refund_available() {
    use crate::classes::gated::{self, change_wallet, DENIED};
    for success in [true, false] {
        let mut x = Run::new();
        x.funded_day();
        let g = gated::list(&mut x);
        let w = declaration(&mut x);
        let asset = x.cur();
        x.pay(1, 0x1884, terms(w, asset));
        let mut f = gated::declaration(w, g);
        f[71] = N(1);
        x.request(1, person(1), (0x1411, 3), S(f), 0);
        accept(&mut x, w);
        let request = buy(w, asset, 1, 2 * COIN);
        x.attempt(4, 0x1885, request.clone(), DENIED);
        assert_eq!(x.principal_cash(4), BAL);
        assert_eq!(custody(&x, w, 1), 0);
        change_wallet(&mut x, true);
        x.pay(4, 0x1885, request);
        assert_eq!(x.principal_cash(4), BAL - 2 * COIN);
        assert_eq!(custody(&x, w, 1), 2 * COIN);
        change_wallet(&mut x, false);
        if success {
            x.pay(2, 0x1886, ok(w));
            x.pay(7, 0x1889, settle(w, 2));
            x.pay(7, 0x188a, claim(w, 4, 1, 0));
            assert_eq!(x.unit(w, 1).holder, addr(4));
        } else {
            x.now = T + 2 * DAY;
            x.pay(7, 0x1889, settle(w, 3));
            x.pay(4, 0x188a, claim(w, 4, 0, 2 * COIN));
            assert_eq!(x.holding(w, 4).quantity, 0);
        }
        assert_eq!(x.principal_cash(4), BAL);
        assert_eq!(custody(&x, w, 1), 0);
    }
}

#[test]
fn only_the_signed_attestor_can_release_and_only_a_paid_stake_can_be_taken() {
    let mut x = Run::new();
    let w = offered(&mut x);
    let cur = x.cur();
    x.attempt(6, 0x1885, buy(w, cur, 2, 3 * COIN), 0x389d);
    x.pay(6, 0x1885, buy(w, cur, 2, 4 * COIN));
    let grant = || S(vec![b(w), N(1), N(1), N(1), b(person(6)), N(5), N(0), N((T + DAY).into()), N(0)]);
    x.attempt(6, 0x1885, buy(w, cur, 3, 6 * COIN), 0x3896);
    x.attempt(2, 0x188d, grant(), 0x1004);
    x.pay(3, 0x188d, grant());
    x.pay(6, 0x1885, buy(w, cur, 3, 6 * COIN));
    assert_eq!(x.principal_cash(6), BAL - 10 * COIN);
    assert_eq!(custody(&x, w, 1), 10 * COIN);
    x.attempt(6, 0x1887, amount(w, 1, cur, COIN), 0x1004);
    x.pay(5, 0x1887, amount(w, 1, cur, COIN));
    x.attempt(5, 0x1888, amount(w, 1, cur, 6 * COIN + 1), 0x3889);
    x.pay(5, 0x1888, amount(w, 1, cur, 2 * COIN));
    assert_eq!(custody(&x, w, 1), 9 * COIN);
    x.attempt(6, 0x188a, claim(w, 6, 1, 0), 0x388b);
    x.attempt(3, 0x1889, settle(w, 2), 0x388c);
    x.attempt(3, 0x1886, ok(w), 0x1004);
    x.pay(2, 0x1886, ok(w));
    x.attempt(2, 0x1886, ok(w), 0x100c);
    x.pay(7, 0x1889, settle(w, 2));
    assert_eq!(custody(&x, w, 1), 0);
    assert_eq!(x.principal_cash(5), BAL + 2 * COIN);
    assert_eq!(x.principal_cash(4), BAL + 8 * COIN);
    assert_eq!(fund::sold_not_taken(&x.s, &w, 1).unwrap(), 5);
    x.pay(7, 0x188a, claim(w, 6, 2, 0));
    assert_eq!(x.holding(w, 6).quantity, 2);
    assert_eq!(fund::sold_not_taken(&x.s, &w, 1).unwrap(), 3);
    x.pay(6, 0x188a, claim(w, 6, 3, 0));
    x.attempt(6, 0x188a, claim(w, 6, 1, 0), 0x1002);
    assert_eq!(x.holding(w, 6).quantity, 5);
    x.pay(4, 0x1881, amount(w, 2, cur, 10 * COIN));
    let exit = |mode, n| S(vec![b(w), N(1), N(mode), N(1), L(vec![]), L(vec![S(vec![N(2), N(n)])])]);
    x.attempt(6, 0x1883, exit(2, COIN + 1), 0x3884);
    x.pay(6, 0x1883, exit(2, COIN));
    assert_eq!(x.holding(w, 6).quantity, 4);
    assert_eq!(custody(&x, w, 2), 9 * COIN);
    x.pay(6, 0x1883, exit(1, 9 * COIN / 4));
    assert_eq!(x.holding(w, 6).quantity, 3);
    assert_eq!(x.principal_cash(6), BAL - 10 * COIN + COIN + 9 * COIN / 4);
    assert_eq!(custody(&x, w, 2), 9 * COIN - 9 * COIN / 4);
}

#[test]
fn loss_and_top_up_use_the_outstanding_face_and_cannot_be_claimed_twice() {
    let mut x = Run::new();
    let w = offered(&mut x);
    let cur = x.cur();
    x.pay(6, 0x1885, buy(w, cur, 3, 6 * COIN));
    x.pay(7, 0x1885, buy(w, cur, 2, 4 * COIN));
    x.pay(5, 0x1888, amount(w, 1, cur, 5 * COIN));
    x.attempt(7, 0x1889, settle(w, 3), 0x388e);
    x.now = T + 2 * DAY;
    x.attempt(2, 0x1889, settle(w, 2), 0x388e);
    x.pay(9, 0x1889, settle(w, 3));
    x.attempt(8, 0x188a, claim(w, 6, 0, 0), 0x1004);
    x.attempt(6, 0x188a, claim(w, 6, 0, 3 * COIN + 1), 0x3884);
    assert_eq!(custody(&x, w, 1), 5 * COIN);
    x.pay(6, 0x188a, claim(w, 6, 0, 3 * COIN));
    assert_eq!(x.principal_cash(6), BAL - 3 * COIN);
    x.attempt(6, 0x188a, claim(w, 6, 0, 0), 0x1002);
    assert_eq!(custody(&x, w, 1), 2 * COIN);
    x.attempt(3, 0x1881, amount(w, 1, cur, 2 * COIN + 1), 0x3884);
    x.pay(3, 0x1881, amount(w, 1, cur, 2 * COIN));
    x.pay(8, 0x188a, claim(w, 7, 0, 4 * COIN));
    assert_eq!(x.principal_cash(7), BAL);
    assert_eq!(x.principal_cash(5), BAL + 5 * COIN);
    assert_eq!(x.principal_cash(3), BAL - 2 * COIN);
    assert_eq!(custody(&x, w, 1), 0);
    assert_eq!(fund::sold_not_taken(&x.s, &w, 1).unwrap(), 0);
}

// The fixture supplies the court. The signed opening sets the court's
// payment limit before the poster deposits the first coin.
fn bond(deadline: u64) -> Run {
    let mut x = crate::court::opened();
    let conditions = if deadline == 0 { L(vec![S(vec![N(3), N(1), N((T + DAY).into()), z()])]) } else { L(vec![]) };
    let open = S(vec![
        b(W),
        N(1),
        N(3),
        b(x.cur()),
        N(deadline.into()),
        conditions,
        N(0),
        z(),
        z(),
        N(0),
        b(person(5)),
        N(0),
        N(0),
        N(0),
        L(vec![]),
        N(0),
        N(0),
        N(255),
        N(255),
        N(16),
        N(0),
        N(0),
        N(0),
        N(1),
        N(10 * COIN),
        b([71; 32]),
        empty(),
    ]);
    x.attempt(6, 0x1884, open.clone(), 0x3412);
    x.pay(1, 0x1884, open);
    let post = amount(W, 1, x.cur(), 7 * COIN);
    x.attempt(6, 0x1887, post.clone(), 0x1004);
    x.pay(5, 0x1887, post);
    assert_eq!((custody(&x, W, 1), x.principal_cash(5)), (7 * COIN, BAL - 7 * COIN));
    x
}

#[test]
fn a_court_can_pay_only_the_posted_bond_and_the_poster_gets_back_the_remainder() {
    let mut x = bond(0);
    let pay = |n| S(vec![b(W), b([74; 32]), N(1), N(1), b(person(4)), N(n), empty()]);
    x.attempt(2, 0x1847, pay(7 * COIN + 1), 0x3886);
    x.pay(2, 0x1847, pay(2 * COIN));
    x.attempt(2, 0x1847, pay(5 * COIN + 1), 0x3886);
    assert_eq!((custody(&x, W, 1), x.principal_cash(4)), (5 * COIN, BAL + 2 * COIN));
    x.now = T + DAY - 1;
    x.attempt(3, 0x1889, settle(W, 2), 0x388c);
    x.now += 1;
    x.pay(3, 0x1889, settle(W, 2));
    assert_eq!((custody(&x, W, 1), x.principal_cash(5)), (0, BAL - 2 * COIN));
    x.attempt(2, 0x1847, pay(COIN), 0x3886);
    x.attempt(5, 0x1887, amount(W, 1, x.cur(), COIN), 0x388b);
    x.attempt(3, 0x1889, settle(W, 3), 0x388b);
}

#[test]
fn a_timed_bond_accepts_no_subscriptions_and_returns_at_the_deadline() {
    let mut x = bond(T + DAY);
    x.attempt(3, 0x1885, buy(W, x.cur(), 1, COIN), 0x3881);
    x.attempt(3, 0x188a, claim(W, 3, 0, 0), 0x3881);
    x.now = T + DAY - 1;
    x.attempt(3, 0x1889, settle(W, 3), 0x388e);
    x.now += 1;
    x.attempt(5, 0x1887, amount(W, 1, x.cur(), COIN), 0x388b);
    x.attempt(3, 0x1889, settle(W, 2), 0x388e);
    x.pay(3, 0x1889, settle(W, 3));
    assert_eq!((custody(&x, W, 1), x.principal_cash(5)), (0, BAL));
    x.attempt(4, 0x1889, settle(W, 3), 0x100c);
}

fn directed_release(account: bool) -> (Run, B32) {
    let mut x = Run::new();
    let w = declaration(&mut x);
    let asset = x.cur();
    let S(mut fields) = terms(w, asset) else { unreachable!() };
    if account {
        x.pay(1, 0x1880, vault(w, asset, 2, 1));
        fields[6] = N(2);
        fields[7] = b(chain_tx::hash::uint_word(2));
    } else {
        fields[6] = N(3);
        fields[7] = z();
    }
    x.pay(1, 0x1884, S(fields));
    edition(&mut x, w, 1);
    x.pay(6, 0x1885, buy(w, asset, 2, 4 * COIN));
    x.pay(2, 0x1886, ok(w));
    (x, w)
}

#[test]
fn a_split_credits_the_original_address_and_a_stake_still_delivers_once() {
    let (mut x, w) = directed_release(false);
    assert_eq!(x.cash(1), BAL);
    x.pay(3, 0x1889, settle(w, 2));
    assert_eq!((custody(&x, w, 1), x.cash(1)), (0, BAL + 4 * COIN));
    assert_eq!((x.principal_cash(1), x.principal_cash(6)), (BAL, BAL - 4 * COIN));
    x.attempt(6, 0x1889, settle(w, 2), 0x388b);
    x.pay(6, 0x188a, claim(w, 6, 2, 0));
    x.attempt(6, 0x188a, claim(w, 6, 1, 0), 0x1002);
    assert_eq!((x.cash(1), x.holding(w, 6).quantity), (BAL + 4 * COIN, 2));
}

fn pay_to_eight(x: &mut Run, w: B32) {
    let rest = S(vec![N(4), N(0), N(0), N(1), b(person(8)), N(0), N(0), N(0), N(0), N(0), N(0)]);
    let plan = S(vec![b(w), N(2), N(0), N(255), N(255), N(255), L(vec![rest]), empty()]);
    x.pay(1, 0x188b, plan);
}

#[test]
fn the_account_must_have_its_order_before_it_can_receive_a_settlement() {
    let (mut x, w) = directed_release(true);
    x.attempt(3, 0x1889, settle(w, 2), 0x3885);
    assert_eq!((custody(&x, w, 1), custody(&x, w, 2)), (4 * COIN, 0));
    pay_to_eight(&mut x, w);
    x.pay(3, 0x1889, settle(w, 2));
    assert_eq!((custody(&x, w, 1), custody(&x, w, 2)), (0, 4 * COIN));
    x.pay(4, 0x188c, S(vec![b(w), N(2), N(1), N(1)]));
    assert_eq!((custody(&x, w, 2), x.principal_cash(8)), (0, BAL + 4 * COIN));
    x.attempt(6, 0x1889, settle(w, 2), 0x388b);
}
