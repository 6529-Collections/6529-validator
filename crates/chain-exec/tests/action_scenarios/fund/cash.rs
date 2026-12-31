use super::*;
use chain_tx::{beyond::authority::PartyIn, ops::Op};

use crate::nft_builders as builder;

pub(super) fn declaration(x: &mut Run) -> B32 {
    let mut op = builder::work(addr(1));
    let Op::WorkCreate(work) = &mut op else { unreachable!() };
    work.no_export = 1;
    work.mutability = no::mutability::FROZEN;
    let mut f = work.to_fields();
    f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    let signer = PartyIn { kind: 1, reference: person(2), ..Default::default() };
    f.extend([N(8), N(0x03ff), L(vec![S(signer.to_fields())])]);
    let id = x.request(1, person(1), (0x1407, 2), S(f), 0);
    ids::object_id(&id, 0, ids::kind::WORK)
}
pub(super) fn edition(x: &mut Run, w: B32, escrow: u8) {
    add_class(x, w, escrow);
    accept(x, w);
}
fn add_class(x: &mut Run, w: B32, escrow: u8) {
    let mut fields = classes::extended(builder::terms(w, false, false));
    fields[9] = N(no::numbering::NONE.into());
    if escrow != 0 {
        fields[63] = N(3);
        fields[64] = N(7);
        fields[68] = L(vec![N(5000)]);
        fields[70] = b(person(3));
        fields[71] = N(escrow.into());
    }
    x.request(1, person(1), (0x1411, 3), S(fields), 0);
}
pub(super) fn accept(x: &mut Run, w: B32) {
    let open = no::CreatorAccept {
        work_id: w,
        manifest_hash: builder::MANIFEST,
        class_count: 1,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    };
    let mut signed = open.to_fields();
    signed.push(b(chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap()));
    x.request(1, person(1), (0x1410, 2), S(signed), 0);
}
pub(in super::super) fn vault(w: B32, asset: B32, index: u128, out: u128) -> Value {
    let c = if out & 6 == 0 { 0 } else { CLASS };
    let drawer = if out & 8 == 0 { z() } else { b(person(3)) };
    let delay = if out & 8 == 0 { 0 } else { 1_000 };
    let face = if out & 4 == 0 { 0 } else { COIN };
    S(vec![
        b(w),
        N(index),
        N(c),
        N(1),
        b(asset),
        N(out),
        N(0),
        N(0),
        drawer,
        N(0),
        N(0),
        N(delay),
        N(0),
        N(face),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        b([33; 32]),
        empty(),
    ])
}
pub(in super::super) fn amount(w: B32, i: u128, asset: B32, n: u128) -> Value {
    S(vec![b(w), N(i), b(asset), N(n)])
}

#[test]
fn an_announcement_guarantees_no_more_than_the_unreserved_balance() {
    let mut x = Run::new();
    let w = declaration(&mut x);
    let cur = x.cur();
    let body = vault(w, cur, 1, 8);
    x.pay(1, 0x1880, body.clone());
    x.attempt(1, 0x1880, body, 0x3880);
    edition(&mut x, w, 0);
    x.attempt(2, 0x1881, amount(w, 1, cur, COIN - 1), 0x3492);
    x.pay(2, 0x1881, amount(w, 1, cur, 5 * COIN));
    assert_eq!(x.principal_cash(2), BAL - 5 * COIN);
    assert_eq!(custody(&x, w, 1), 5 * COIN);
    let draw = |m, n| S(vec![b(w), N(1), N(m), N(n)]);
    x.attempt(2, 0x1882, draw(1, 7 * COIN), 0x1004);
    x.pay(3, 0x1882, draw(1, 7 * COIN));
    x.attempt(3, 0x1882, draw(2, 0), 0x3888);
    x.now += 1_000;
    x.pay(3, 0x1882, draw(2, 0));
    assert_eq!(x.principal_cash(3), BAL + 5 * COIN);
    assert_eq!(custody(&x, w, 1), 0);
    x.attempt(3, 0x1882, draw(2, 0), 0x3888);
}

fn step(kind: u128, who: u8, n: u128) -> Value {
    S(vec![N(kind), N(0), N(0), N(1), b(person(who)), N(n), N(0), N(0), N(0), N(0), N(0)])
}
#[test]
fn partial_execution_keeps_the_original_order_even_if_the_balance_changes() {
    let mut x = Run::new();
    let w = declaration(&mut x);
    let cur = x.cur();
    x.pay(1, 0x1880, vault(w, cur, 1, 1));
    add_class(&mut x, w, 0);
    let plan =
        S(vec![b(w), N(1), N(1_000), N(255), N(255), N(255), L(vec![step(1, 3, 2 * COIN), step(4, 4, 0)]), empty()]);
    x.pay(1, 0x188b, plan.clone());
    x.attempt(1, 0x188b, plan, 0x3887);
    accept(&mut x, w);
    x.pay(2, 0x1881, amount(w, 1, cur, 7 * COIN));
    let run = |n| S(vec![b(w), N(1), N(n), N(1)]);
    x.attempt(6, 0x188c, run(2), 0x1001);
    x.pay(6, 0x188c, run(1));
    assert_eq!(x.principal_cash(3), BAL + 2 * COIN);
    assert_eq!(x.principal_cash(4), BAL);
    assert_eq!(custody(&x, w, 1), 5 * COIN);
    x.pay(5, 0x1881, amount(w, 1, cur, 4 * COIN));
    x.attempt(6, 0x188c, run(2), 0x1001);
    x.pay(7, 0x188c, run(1));
    assert_eq!(x.principal_cash(4), BAL + 5 * COIN);
    assert_eq!(custody(&x, w, 1), 4 * COIN);
    x.pay(6, 0x188c, run(2));
    x.pay(7, 0x188c, run(2));
    assert_eq!(x.principal_cash(4), BAL + 9 * COIN);
    assert_eq!(custody(&x, w, 1), 0);
    x.attempt(7, 0x188c, run(3), 0x3892);
}
#[test]
fn a_missing_party_keeps_its_share_while_the_next_step_pays() {
    let mut x = Run::new();
    let w = declaration(&mut x);
    let cur = x.cur();
    x.pay(1, 0x1880, vault(w, cur, 1, 1));
    add_class(&mut x, w, 0);
    let mut absent = ZERO32;
    absent[31] = 2;
    let due = S(vec![N(1), N(0), N(0), N(5), b(absent), N(2 * COIN), N(0), N(0), N(0), N(0), N(0)]);
    let plan = S(vec![b(w), N(1), N(1000), N(255), N(255), N(255), L(vec![due, step(4, 4, 0)]), empty()]);
    x.pay(1, 0x188b, plan);
    accept(&mut x, w);
    x.pay(2, 0x1881, amount(w, 1, cur, 7 * COIN));
    let run = |n| S(vec![b(w), N(1), N(n), N(2)]);
    x.pay(6, 0x188c, run(1));
    assert_eq!(custody(&x, w, 1), 2 * COIN);
    assert_eq!(x.principal_cash(4), BAL + 5 * COIN);
    x.attempt(7, 0x188c, run(2), 0x3892);
    x.pay(2, 0x1881, amount(w, 1, cur, 3 * COIN));
    x.pay(6, 0x188c, run(2));
    assert_eq!(custody(&x, w, 1), 2 * COIN);
    assert_eq!(x.principal_cash(4), BAL + 8 * COIN);
}
