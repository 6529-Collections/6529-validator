//! A pending receipt keeps the sender's capacity. Only an issue can
//! move the original purchaser count to the accepting recipient.
use super::*;
use crate::nft_builders;

fn open(x: &mut Run, binding: u8) -> B32 {
    let w = cash::declaration(x);
    let mut f = classes::extended(nft_builders::terms(w, false, false));
    f[10] = N(binding.into());
    f[63] = N(1);
    f[64] = N(1);
    f[67] = N(2);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    crate::authority::accept(x, w);
    w
}
fn mint(x: &mut Run, w: B32, to: u8, want: u16) -> B32 {
    let S(mut fields) = nft_builders::mint(w, 1, addr(to), 1).to_value() else { unreachable!() };
    fields.push(empty());
    x.request(1, person(1), (0x1408, 2), S(fields), want)
}
fn mint_counts(x: &Run, w: B32, who: u8) -> (u64, u64) {
    let k = keys::KeyBuilder::new(0x1b45).b32(&w).u8(1).b32(&person(who)).build();
    let row = x.s.get(&k).unwrap().unwrap();
    assert_eq!(row.len(), 20);
    assert_eq!(&row[..4], &[0x1b, 0x45, 0, 1]);
    (u64::from_be_bytes(row[4..12].try_into().unwrap()), u64::from_be_bytes(row[12..].try_into().unwrap()))
}
fn send(x: &mut Run, w: B32, to: u8) -> B32 {
    let op = no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(to),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    };
    let tx = x.request(1, ZERO32, (0x1409, 1), S(op.to_fields()), 0);
    ids::receipt_id(&tx, 1)
}
fn refuse(x: &mut Run, i: u8, r: B32) {
    x.request(i, ZERO32, (0x1414, 1), S(vec![L(vec![b(r)])]), 0);
}
fn accept(x: &mut Run, i: u8, r: B32, want: u16) {
    x.request(i, ZERO32, (0x1413, 1), S(vec![b(r), N(0)]), want);
}

#[test]
fn returning_then_placing_the_same_unit_moves_one_issue_and_preserves_purchaser_history() {
    let mut x = Run::new();
    let w = open(&mut x, no::binding::IDENTITY);
    let first = ids::receipt_id(&mint(&mut x, w, 2, 0), 1);
    assert_eq!(mint_counts(&x, w, 1), (1, 1));
    mint(&mut x, w, 3, 0x3894);
    refuse(&mut x, 2, first);
    assert_eq!(mint_counts(&x, w, 1), (1, 0));
    assert_eq!(x.holding(w, 1).quantity, 1);
    let again = send(&mut x, w, 2);
    assert_eq!(mint_counts(&x, w, 1), (1, 1));
    mint(&mut x, w, 3, 0x3894);
    accept(&mut x, 2, again, 0);
    assert_eq!(x.holding(w, 2).quantity, 1);
    assert_eq!(mint_counts(&x, w, 1), (0, 0));
    assert_eq!(mint_counts(&x, w, 2), (1, 0));
    mint(&mut x, w, 3, 0x3893);
    x.request(2, ZERO32, (0x140a, 1), S(vec![b(w), N(1), N(1), N(1)]), 0);
    let third = ids::receipt_id(&mint(&mut x, w, 3, 0), 1);
    accept(&mut x, 3, third, 0x3895);
    assert_eq!(mint_counts(&x, w, 1), (1, 1));
    refuse(&mut x, 3, third);
    assert_eq!(x.holding(w, 1).quantity, 1);
    assert_eq!(mint_counts(&x, w, 1), (1, 0));
}

#[test]
fn a_pending_gift_reserves_capacity_but_is_never_a_new_issue() {
    let mut x = Run::new();
    let cur = x.cur();
    let unseen = wallet(11).address();
    money::credit_unbound(&mut x.s, &unseen, &cur, BAL, x.height - 1).unwrap();
    assert!(!money::proven(&x.s, &unseen).unwrap());
    let w = open(&mut x, no::binding::FREE);
    mint(&mut x, w, 1, 0);
    let r = send(&mut x, w, 11);
    let k = keys::KeyBuilder::new(0x1b4e).b32(&w).u8(1).b32(&person(1)).build();
    assert_eq!(x.s.get(&k).unwrap().unwrap()[4..], 1u64.to_be_bytes());
    assert_eq!(mint_counts(&x, w, 1), (1, 0));
    assert_eq!(x.holding(w, 1).quantity, 0);
    mint(&mut x, w, 1, 0x3894);
    mint(&mut x, w, 2, 0x3893);
    refuse(&mut x, 11, r);
    assert!(x.s.get(&k).unwrap().is_none());
    assert_eq!(x.holding(w, 1).quantity, 1);
    assert_eq!(mint_counts(&x, w, 1), (1, 0));
    send(&mut x, w, 2);
    assert_eq!(x.holding(w, 2).quantity, 1);
    assert_eq!(mint_counts(&x, w, 1), (1, 0));
    mint(&mut x, w, 1, 0x3893);
}

fn with_categories() -> (Run, B32) {
    let mut x = Run::new();
    let w = cash::declaration(&mut x);
    let mut f = classes::extended(nft_builders::terms(w, false, false));
    f[69] = N(1);
    f[70] = b(person(8));
    f[74] = L(vec![S(vec![N(7), N(1)]), S(vec![N(8), N(1)])]);
    x.request(1, person(1), (0x1411, 3), S(f), 0);
    crate::authority::accept(&mut x, w);
    mint(&mut x, w, 2, 0);
    mint(&mut x, w, 3, 0);
    (x, w)
}

fn deliver(x: &mut Run, w: B32, from: u8, to: u8, want: u16) {
    let item = no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(to),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    };
    x.request(from, ZERO32, (0x1409, 1), S(item.to_fields()), want);
    assert_eq!(x.unit(w, 1).holder, addr(if want == 0 { to } else { from }));
}

#[test]
fn a_tag_change_counts_the_recipient_only_while_they_hold_units() {
    let (mut x, w) = with_categories();
    let tag = |i, t| S(vec![b(w), N(1), N(3), N(2), b(addr(i)), N(0), N(0), N(0), N(t)]);
    x.attempt(7, 0x188d, tag(2, 7), 0x1004);
    x.pay(8, 0x188d, tag(2, 7));
    x.pay(8, 0x188d, tag(3, 8));
    x.attempt(8, 0x188d, tag(3, 7), 0x3899);
    x.pay(8, 0x188d, tag(4, 8));
    deliver(&mut x, w, 2, 4, 0x3899);
    x.pay(8, 0x188d, tag(4, 7));
    deliver(&mut x, w, 2, 4, 0);
    x.attempt(8, 0x188d, tag(3, 7), 0x3899);
    x.pay(8, 0x188d, tag(4, 0));
    x.pay(8, 0x188d, tag(3, 7));
    x.pay(8, 0x188d, tag(4, 8));
    let k = keys::KeyBuilder::new(0x1b46).b32(&w).u8(1).b32(&person(4)).build();
    assert!(x.s.get(&k).unwrap().is_some());
    x.pay(8, 0x188d, tag(4, 0));
    assert!(x.s.get(&k).unwrap().is_none());
}

#[test]
fn consent_expires_at_the_exact_time_and_the_baseline_resets_only_the_transfer_count() {
    let (mut x, w) = with_categories();
    let permit = |until: u64| S(vec![b(w), N(1), N(1), N(1), b(person(5)), N(0), N(1), N(until.into()), N(0)]);
    let reset = S(vec![b(w), N(1), N(2), N(0), z(), N(0), N(0), N(0), N(0)]);
    deliver(&mut x, w, 2, 4, 0);
    deliver(&mut x, w, 4, 5, 0x3896);
    x.pay(8, 0x188d, permit(T + 1));
    x.now += 1;
    deliver(&mut x, w, 4, 5, 0x3896);
    x.attempt(8, 0x188d, permit(T + 1), 0x100e);
    x.pay(8, 0x188d, permit(T + 2));
    deliver(&mut x, w, 4, 5, 0);
    x.attempt(5, 0x188d, reset.clone(), 0x1004);
    deliver(&mut x, w, 5, 6, 0x3896);
    x.pay(8, 0x188d, reset);
    deliver(&mut x, w, 5, 6, 0);
    deliver(&mut x, w, 6, 7, 0x3896);
    assert_eq!(mint_counts(&x, w, 2), (1, 0));
    assert_eq!(mint_counts(&x, w, 3), (1, 0));
}
