//! The covered sale creates both units and all balances through signed
//! actions. The current holder, not the original payer, owns the refund.
use super::*;
use crate::public_mint::{covered, covered_window};
use chain_exec::typed::Unit;

fn refund(w: B32, price: u128, serial: u128) -> Value {
    S(vec![b(w), N(1), N(1), N(1), N(0), L(vec![N(serial)]), z(), N(price)])
}

#[test]
fn a_paid_unit_moves_its_refund_to_the_new_holder_only() {
    let (mut x, w, deadline, price) = covered();
    let send = no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(3),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    };
    x.request(2, ZERO32, (0x1409, 1), S(send.to_fields()), 0);
    assert_eq!(x.unit(w, 1).holder, addr(3));
    x.attempt(3, 0x188a, refund(w, price, 1), 0x388b);
    x.now = deadline;
    x.attempt(2, 0x188a, refund(w, price, 1), 0x341a);
    assert_eq!((custody(&x, w, 1), x.principal_cash(2)), (2 * price, BAL - 2 * price));
    x.pay(3, 0x188a, refund(w, price, 1));
    assert_eq!((custody(&x, w, 1), x.principal_cash(3)), (price, BAL + price));
    assert_eq!(x.unit(w, 1).status, Unit::BURNED);
    x.request(2, ZERO32, (0x140a, 1), S(vec![b(w), N(1), N(2), N(1)]), 0x388d);
    x.attempt(3, 0x188a, refund(w, price, 1), 0x341a);
    x.pay(2, 0x188a, refund(w, price, 2));
    assert_eq!((custody(&x, w, 1), x.principal_cash(2)), (0, BAL - price));
    assert_eq!(x.unit(w, 2).status, Unit::BURNED);
}

fn bind(x: &Run, w: B32) -> B32 {
    let work: typed::Work = typed::get(&x.s, &keys::work(&w)).unwrap();
    market::unit_bind(&market::work_bind(&w, &work), 1, 1, &x.unit(w, 1))
}
fn pledge(x: &mut Run, w: B32, want: u16) -> B32 {
    ranked(x, w, ZERO32, want)
}

fn ranked(x: &mut Run, w: B32, prior: B32, want: u16) -> B32 {
    let terms = S(vec![
        b(w),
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
        b(bind(x, w)),
        b(prior),
        N(0),
    ]);
    let offer = x.request(2, person(2), (0x1452, 2), terms, want);
    ids::object_id(&offer, 0, 0x1740)
}

#[test]
fn an_explicit_payment_asset_still_fails_the_test_currency_loan_rule() {
    let (mut x, w, _, price) = covered();
    pledge(&mut x, w, 0x34a0);
    assert_eq!((custody(&x, w, 1), x.unit(w, 1).lock_ref), (2 * price, ZERO32));
}

#[test]
fn a_burning_refund_waits_for_the_loan_to_end() {
    let (mut x, w, deadline, price) = covered_window(true);
    let id = pledge(&mut x, w, 0);
    x.pay(4, 0x1453, S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind(&x, w)), N(0)]));
    x.now = deadline;
    x.attempt(2, 0x188a, refund(w, price, 1), 0x341a);
    assert_eq!((custody(&x, w, 1), x.unit(w, 1).lock_ref), (2 * price, id));
    assert_eq!(x.principal_cash(4), BAL - 1000);
    x.pay(2, 0x1454, S(vec![b(id), N(2), N(1100), N(0)]));
    x.pay(2, 0x188a, refund(w, price, 1));
    assert_eq!((custody(&x, w, 1), x.unit(w, 1).status), (price, Unit::BURNED));
    carry::payment(&mut x, id, 5, 1, 4);
    carry::payment(&mut x, id, 3, 0, 2);
    assert_eq!((x.principal_cash(4), x.cash(4)), (BAL - 1000, BAL + 1100));
    assert_eq!((x.principal_cash(2), x.cash(2)), (BAL - price - 1100, BAL + 1000));
}
fn capped(cap: u128) -> (Run, B32) {
    let mut x = Run::new();
    let w = cash::declaration(&mut x);
    x.request(1, person(1), (0x1411, 3), S(classes::fixed_cap(w, cap, Some(0))), 0);
    crate::authority::accept(&mut x, w);
    let S(mut fields) = crate::nft_builders::mint(w, 1, addr(2), 1).to_value() else { unreachable!() };
    fields.push(empty());
    let tx = x.request(1, person(1), (0x1408, 2), S(fields), 0);
    let rid = ids::receipt_id(&tx, 1);
    x.request(2, ZERO32, (0x1413, 1), S(vec![b(rid), N(0)]), 0);
    assert_eq!(x.unit(w, 1).holder, addr(2));
    (x, w)
}

fn lend(x: &mut Run, w: B32, i: u8, id: B32, want: u16) {
    let body = S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind(x, w)), N(0)]);
    x.attempt(i, 0x1453, body, want);
}

fn sell(x: &mut Run, w: B32, who: u8, hold: B32, own: u128, floor: u128, want: u16) -> B32 {
    let end = if hold == ZERO32 { x.now + DAY } else { 0 };
    let body = S(vec![b(w), N(1), N(1), b(hold), N(own), N(floor), N(end.into()), N(u128::from(hold != ZERO32))]);
    let tx = x.request(who, person(who), (0x188e, 1), body, want);
    ids::object_id(&tx, 0, 0x1721)
}

#[test]
fn a_cap_on_the_unit_applies_to_the_loan_principal_and_the_winning_bid_including_its_fee() {
    let (mut x, w) = capped(999);
    let first = pledge(&mut x, w, 0);
    lend(&mut x, w, 4, first, 0x347a);
    assert_eq!((x.principal_cash(4), x.unit(w, 1).lock_ref), (BAL, first));
    x.pay(2, 0x1455, S(vec![b(first), N(1)]));

    let (mut x, w) = capped(1500);
    let first = pledge(&mut x, w, 0);
    lend(&mut x, w, 4, first, 0);
    let id = sell(&mut x, w, 2, ZERO32, 0, 1100, 0);
    let bid = |n, fee| S(vec![b(id), N(n), S(vec![b(person(7)), N(0), N(fee)])]);
    x.attempt(5, 0x1423, bid(1501, 0), 0x347a);
    x.attempt(5, 0x1423, bid(1500, 1), 0x347a);
    assert_eq!(x.cash(5), BAL);
    x.pay(5, 0x1423, bid(1499, 1));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 1501);
    x.now += DAY;
    x.pay(3, 0x1424, S(vec![b(id)]));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert_eq!((x.cash(5), x.principal_cash(7)), (BAL - 1500, BAL + 1));
    assert_eq!((x.principal_cash(2), x.principal_cash(4)), (BAL + 399, BAL + 100));
    let u = x.unit(w, 1);
    assert_eq!((u.holder, u.lock_ref, u.basis), (addr(5), ZERO32, 1499));
    carry::payment(&mut x, first, 3, 0, 2);
    assert_eq!(x.cash(2), BAL + 1000);
}

#[test]
fn a_capped_taking_counts_senior_capital_and_allows_a_second_sale_after_a_bidless_first() {
    let (mut x, w) = capped(1500);
    let a = pledge(&mut x, w, 0);
    lend(&mut x, w, 4, a, 0);
    let junior = ranked(&mut x, w, a, 0);
    lend(&mut x, w, 5, junior, 0);
    x.now += 30 * DAY;
    x.pay(5, 0x1454, S(vec![b(junior), N(3), N(0), N(0)]));
    x.now += 10 * DAY;
    sell(&mut x, w, 5, junior, 0, 1100, 0x389b);
    let id = sell(&mut x, w, 5, junior, 1, 2200, 0);
    x.attempt(3, 0x1423, S(vec![b(id), N(2200), fee()]), 0x347a);
    x.now += 10 * DAY;
    x.pay(7, 0x1424, S(vec![b(id)]));
    x.request(5, person(5), (0x1454, 2), S(vec![b(junior), N(4), N(1100), N(0)]), 0x347a);
    assert_eq!(x.unit(w, 1).lock_ref, a);
    assert_eq!((x.principal_cash(4), x.principal_cash(5)), (BAL - 1000, BAL - 1000));
    let id = sell(&mut x, w, 5, junior, 0, 1100, 0);
    x.pay(3, 0x1423, S(vec![b(id), N(1500), fee()]));
    x.now += 10 * DAY;
    x.pay(7, 0x1424, S(vec![b(id)]));
    assert_eq!((x.unit(w, 1).holder, x.unit(w, 1).lock_ref), (addr(3), ZERO32));
    assert_eq!((x.principal_cash(4), x.principal_cash(5)), (BAL + 100, BAL - 600));
    assert_eq!((x.principal_cash(2), x.cash(3)), (BAL, BAL - 1500));
}
fn engine_draft() -> (Run, B32) {
    use chain_tx::{beyond::authority::PartyIn, ops::Op};
    let mut x = Run::new();
    let Op::WorkCreate(mut work) = crate::nft_builders::work(addr(1)) else { unreachable!() };
    work.no_export = 1;
    work.mutability = no::mutability::FROZEN;
    let mut f = work.to_fields();
    f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    let engine = PartyIn { kind: 7, reference: chain_tx::hash::uint_word(1), ..Default::default() };
    f.extend([N(8), N(0x07ff), L(vec![S(engine.to_fields())])]);
    let tx = x.request(1, person(1), (0x1407, 2), S(f), 0);
    (x, ids::object_id(&tx, 0, ids::kind::WORK))
}

// The holder can opt out of the refund stub by moving the unit to
// state one. Only the escrow engine can put a unit into state two.
fn with_stubs(units: u8) -> (Run, B32, u64, u128) {
    let (mut x, w) = engine_draft();
    let states = L(vec![S(vec![z(), z(), N(0)]); 3]);
    let edges = L(vec![S(vec![N(0), N(1), N(3), N(0), z()]), S(vec![N(0), N(2), N(7), N(1), z()])]);
    let masks = L(vec![N(1), N(1)]);
    let zeroes = L(vec![N(0), N(0)]);
    let body = S(vec![b(w), N(2), states, edges, N(0), masks, zeroes.clone(), L(vec![]), zeroes]);
    x.request(1, person(1), (0x1432, 2), body, 0);
    crate::public_mint::cover(x, w, true, Some(1), units)
}

#[test]
fn a_kept_refund_closes_the_auction_returns_the_bid_and_pays_the_lender_first() {
    let (mut x, w, deadline, price) = with_stubs(2);
    let first = pledge(&mut x, w, 0);
    lend(&mut x, w, 4, first, 0);
    let auction = sell(&mut x, w, 2, ZERO32, 0, 1100, 0);
    x.pay(3, 0x1423, S(vec![b(auction), N(1500), fee()]));
    assert_eq!(x.cash(3), BAL - 1500);
    x.now = deadline;
    x.pay(2, 0x188a, refund(w, price, 1));
    let u = x.unit(w, 1);
    assert_eq!((u.holder, u.status, u.flags & 8, u.lock_ref, u.state_index), (addr(2), Unit::HELD, 0, ZERO32, 2));
    assert_eq!(x.cash(3), BAL);
    assert_eq!((x.principal_cash(4), x.principal_cash(2)), (BAL + 100, BAL - price - 1100));
    assert!(!fund::sale_exists(&x.s, &auction).unwrap());
    assert_eq!(held_money::held(&x.s, &auction, &x.cur()).unwrap(), 0);
    x.attempt(2, 0x188a, refund(w, price, 1), 0x389c);
    x.pay(2, 0x188a, refund(w, price, 2));
    assert_eq!((custody(&x, w, 1), x.holding(w, 2).quantity), (0, 2));
    carry::payment(&mut x, first, 3, 0, 2);
}

#[test]
fn a_refund_without_a_stub_cannot_discharge_a_live_lien() {
    let (mut x, w, deadline, price) = with_stubs(2);
    let body = S(vec![b(w), N(1), N(0), N(0), N(0), N(255), L(vec![]), L(vec![N(1)]), empty()]);
    x.request(2, person(2), (0x1431, 2), body, 0);
    assert_eq!(x.unit(w, 1).state_index, 1);
    let first = pledge(&mut x, w, 0);
    lend(&mut x, w, 4, first, 0);
    let before = x.unit(w, 1);
    x.now = deadline;
    x.attempt(2, 0x188a, refund(w, price, 1), 0x341a);
    assert_eq!(x.unit(w, 1), before);
    assert_eq!((custody(&x, w, 1), x.principal_cash(4)), (2 * price, BAL - 1000));
    x.pay(2, 0x1454, S(vec![b(first), N(2), N(1100), N(0)]));
    x.pay(2, 0x188a, refund(w, price, 1));
    assert_eq!((x.unit(w, 1).status, custody(&x, w, 1)), (Unit::BURNED, price));
}
#[test]
fn a_full_refund_batch_either_keeps_all_sixteen_stubs_or_none() {
    let (mut x, w, deadline, price) = with_stubs(16);
    x.now = deadline;
    let batch = |minimum| S(vec![b(w), N(1), N(1), N(1), N(0), L((1..=16).map(N).collect()), z(), N(minimum)]);
    x.attempt(2, 0x188a, batch(price * 16 + 1), 0x3884);
    assert_eq!((custody(&x, w, 1), x.principal_cash(2)), (price * 16, BAL - price * 16));
    for n in 1..=16 {
        assert_eq!(x.unit(w, n).state_index, 0);
    }
    x.pay(2, 0x188a, batch(price * 16));
    for n in 1..=16 {
        assert_eq!(x.unit(w, n).state_index, 2);
    }
    assert_eq!((custody(&x, w, 1), x.principal_cash(2), x.holding(w, 2).quantity), (0, BAL, 16));
    x.attempt(2, 0x188a, batch(price * 16), 0x389c);
}

// The account transitions take the work through late, default and cure.
// The creator can also change the state independently.
fn installments(mask: u128) -> (Run, B32) {
    let (mut x, w) = engine_draft();
    let states = L(vec![S(vec![z(), z(), N(0)]); 4]);
    let edge = |a, b| S(vec![N(a), N(b), N(7), N(1), z()]);
    let creator = |a, b| S(vec![N(a), N(b), N(8), N(0), z()]);
    let edges = L(vec![edge(0, 1), creator(0, 3), edge(1, 2), creator(1, 2), edge(2, 0), creator(2, 1), creator(3, 0)]);
    let masks = L(vec![N(1), N(1), N(2), N(2), N(4), N(4), N(8)]);
    let zeroes = L(vec![N(0); 7]);
    let body = S(vec![b(w), N(1), states, edges, N(4), masks, zeroes.clone(), L(vec![]), zeroes]);
    x.request(1, person(1), (0x1432, 2), body, 0);
    x.pay(1, 0x1880, cash::vault(w, x.cur(), 1, 1));
    let body = S(classes::extended(crate::nft_builders::terms(w, false, false)));
    x.request(1, person(1), (0x1411, 3), body, 0);
    let due = |p, n| S(vec![N(1), N(1), N(mask), N(1), b(person(p)), N(n), N(0), N(T.into()), N(0), N(0), N(0)]);
    let rest = S(vec![N(4), N(0), N(0), N(1), b(person(5)), N(0), N(0), N(0), N(0), N(0), N(0)]);
    let steps = L(vec![due(3, 3 * COIN), due(4, 2 * COIN), rest]);
    x.pay(1, 0x188b, S(vec![b(w), N(1), N(1_000), N(0), N(2), N(4), steps, empty()]));
    crate::authority::accept(&mut x, w);
    (x, w)
}
fn stage(x: &Run, w: B32) -> u8 {
    chain_exec::handlers::beyond::roles::work_state_at(&x.s, &w, x.now).unwrap().0
}
fn call(w: B32, n: u128) -> Value {
    S(vec![b(w), N(1), N(n), N(16)])
}

#[test]
fn only_payment_in_full_cures_default_and_the_last_payee_gets_the_rounding_unit() {
    let (mut x, w) = installments(0);
    assert_eq!(stage(&x, w), 0);
    x.pay(6, 0x188c, call(w, 1));
    assert_eq!(stage(&x, w), 1);
    x.now = T + 999;
    x.attempt(7, 0x188c, call(w, 1), 0x3892);
    assert_eq!(stage(&x, w), 1);
    x.now += 1;
    x.pay(7, 0x188c, call(w, 1));
    assert_eq!(stage(&x, w), 2);
    // The group is short. Only the one atom left by flooring goes to the last step.
    x.pay(2, 0x1881, cash::amount(w, 1, x.cur(), COIN + 1));
    x.pay(6, 0x188c, call(w, 1));
    assert_eq!(stage(&x, w), 2);
    assert_eq!((x.principal_cash(3), x.principal_cash(4)), (BAL + 3 * COIN / 5, BAL + 2 * COIN / 5));
    assert_eq!((x.principal_cash(5), custody(&x, w, 1)), (BAL + 1, 0));
    x.pay(2, 0x1881, cash::amount(w, 1, x.cur(), 5 * COIN));
    x.attempt(7, 0x188c, call(w, 1), 0x1001);
    assert_eq!((custody(&x, w, 1), stage(&x, w)), (5 * COIN, 2));
    x.pay(7, 0x188c, call(w, 2));
    assert_eq!((stage(&x, w), custody(&x, w, 1)), (0, 0));
    assert_eq!((x.principal_cash(3), x.principal_cash(4)), (BAL + 3 * COIN, BAL + 2 * COIN));
    assert_eq!((x.principal_cash(2), x.principal_cash(5)), (BAL - 6 * COIN - 1, BAL + COIN + 1));
    x.attempt(6, 0x188c, call(w, 2), 0x1001);
    x.attempt(6, 0x188c, call(w, 3), 0x3892);
}

#[test]
fn the_first_report_after_grace_fires_both_edges_but_does_not_consume_a_run() {
    let (mut x, w) = installments(0);
    x.now = T + 1_000;
    x.pay(6, 0x188c, call(w, 1));
    assert_eq!(stage(&x, w), 2);
    x.attempt(7, 0x188c, call(w, 1), 0x3892);
    x.pay(2, 0x1881, cash::amount(w, 1, x.cur(), 5 * COIN));
    x.pay(7, 0x188c, call(w, 1));
    assert_eq!((stage(&x, w), custody(&x, w, 1)), (0, 0));
    assert_eq!(x.principal_cash(5), BAL);
}

fn creator_edge(x: &mut Run, w: B32, edge: u128) {
    let body = S(vec![b(w), N(0), N(0), N(edge), N(0), N(255), L(vec![]), L(vec![]), empty()]);
    x.request(1, person(1), (0x1431, 2), body, 0);
}

#[test]
fn a_busy_machine_does_not_stop_payment_and_any_caller_can_retry_the_hook() {
    let (mut x, w) = installments(0);
    creator_edge(&mut x, w, 1);
    assert_eq!(stage(&x, w), 3);
    x.pay(2, 0x1881, cash::amount(w, 1, x.cur(), COIN));
    x.pay(6, 0x188c, call(w, 1));
    assert_eq!((stage(&x, w), custody(&x, w, 1)), (3, 0));
    x.pay(7, 0x188c, call(w, 2));
    assert_eq!(stage(&x, w), 3);
    creator_edge(&mut x, w, 6);
    x.pay(8, 0x188c, call(w, 2));
    assert_eq!(stage(&x, w), 1);
    x.attempt(6, 0x188c, call(w, 2), 0x3892);
    assert_eq!((x.principal_cash(3), x.principal_cash(4)), (BAL + 3 * COIN / 5, BAL + 2 * COIN / 5));
}

#[test]
fn a_default_that_hides_the_due_steps_cannot_cure_its_own_arrears() {
    let (mut x, w) = installments(3);
    x.now = T + 1_000;
    x.pay(6, 0x188c, call(w, 1));
    assert_eq!(stage(&x, w), 2);
    x.pay(2, 0x1881, cash::amount(w, 1, x.cur(), COIN));
    x.pay(7, 0x188c, call(w, 1));
    assert_eq!((stage(&x, w), x.principal_cash(5)), (2, BAL + COIN));
    x.attempt(8, 0x188c, call(w, 2), 0x3892);
    creator_edge(&mut x, w, 5);
    x.pay(2, 0x1881, cash::amount(w, 1, x.cur(), 5 * COIN));
    x.pay(6, 0x188c, call(w, 2));
    assert_eq!((stage(&x, w), custody(&x, w, 1)), (1, 0));
    assert_eq!((x.principal_cash(3), x.principal_cash(4)), (BAL + 3 * COIN, BAL + 2 * COIN));
    creator_edge(&mut x, w, 3);
    x.pay(8, 0x188c, call(w, 3));
    assert_eq!(stage(&x, w), 0);
    x.attempt(7, 0x188c, call(w, 3), 0x3892);
}
