//! The market's bodies and step 6: each rule in field order with its code
//! and detail, what rule version 14 opens and what it refuses, the
//! catalogue's rules for the shut values through `Open::TIER_1`, the
//! bodies' CE both ways, and a fee's arithmetic.

use super::*;
use crate::ops::Op;
use crate::schema::{registry, Reader, Ty};

fn rules() -> Rules {
    Rules::market_preview([3; 32])
}

fn word(i: u8) -> B32 {
    crate::hash::address_word(&[i; 20])
}

fn create() -> OrderCreate {
    OrderCreate {
        side: side::SELL,
        work_id: [9; 32],
        class_index: 1,
        quantity: 5,
        unit_price: 100,
        end_unit_price: 100,
        pay_asset: [4; 32],
        expires_ms: 10_000,
        bind: [1; 32],
        ..OrderCreate::default()
    }
}

fn fill() -> OrderFill {
    OrderFill { order_ref: [5; 32], quantity: 2, limit: 250, ..OrderFill::default() }
}

fn f(code: u16, field: u32, item: u32) -> Result<(), Reject> {
    Err(Reject::field(code, field, item))
}

#[test]
fn order_create_in_field_order() {
    let r = rules();
    let max = r.max_amount;
    let fee = |recipient, bps, flat| Fee { recipient, bps, flat };
    let cases: Vec<(OrderCreate, Result<(), Reject>)> = vec![
        (create(), Ok(())),
        (OrderCreate { end_unit_price: 40, ..create() }, Ok(())),
        (OrderCreate { taker: word(7), ..create() }, Ok(())),
        (OrderCreate { side: side::BUY, ..create() }, f(codes::BAD_ENUM, 1, 0)),
        (OrderCreate { side: side::SWAP, ..create() }, f(codes::BAD_ENUM, 1, 0)),
        (OrderCreate { side: 0, ..create() }, f(codes::BAD_ENUM, 1, 0)),
        (OrderCreate { work_id: ZERO32, ..create() }, f(codes::FIELD_RULE, 2, 0)),
        (OrderCreate { class_index: 0, ..create() }, f(codes::FIELD_BOUND, 3, 0)),
        (OrderCreate { quantity: 0, ..create() }, f(codes::FIELD_BOUND, 5, 0)),
        (OrderCreate { quantity: MAX_QUANTITY + 1, ..create() }, f(codes::FIELD_BOUND, 5, 0)),
        (OrderCreate { serial: 3, quantity: 2, ..create() }, f(codes::FIELD_RULE, 5, 0)),
        (OrderCreate { unit_price: 0, end_unit_price: 0, ..create() }, f(codes::FIELD_BOUND, 6, 0)),
        (OrderCreate { unit_price: max + 1, end_unit_price: 1, ..create() }, f(codes::FIELD_BOUND, 6, 0)),
        (OrderCreate { end_unit_price: 0, ..create() }, f(codes::FIELD_BOUND, 7, 0)),
        (OrderCreate { end_unit_price: 101, ..create() }, f(codes::FIELD_RULE, 7, 0)),
        (
            OrderCreate { quantity: 2, unit_price: max / 2 + 1, end_unit_price: 1, ..create() },
            f(codes::FIELD_BOUND, 6, 0),
        ),
        (OrderCreate { pay_asset: ZERO32, ..create() }, f(codes::FIELD_RULE, 8, 0)),
        (OrderCreate { start_ms: 10_000, ..create() }, f(codes::FIELD_RULE, 9, 0)),
        (OrderCreate { taker: [7; 32], ..create() }, f(codes::FIELD_RULE, 11, 0)),
        (OrderCreate { maker_fee: fee(ZERO32, 1, 0), ..create() }, f(codes::FIELD_RULE, 12, 0)),
        (OrderCreate { maker_fee: fee(word(2), 10_001, 0), ..create() }, f(codes::FIELD_BOUND, 12, 0)),
        (OrderCreate { maker_fee: fee(word(2), 100, 0), ..create() }, f(codes::BAD_ENUM, 12, 0)),
        (OrderCreate { bind: ZERO32, ..create() }, f(codes::FIELD_RULE, 13, 0)),
        (OrderCreate { min_keep: 101, ..create() }, f(codes::FIELD_BOUND, 14, 0)),
        (OrderCreate { min_keep: 10, ..create() }, f(codes::BAD_ENUM, 14, 0)),
    ];
    for (i, (o, want)) in cases.iter().enumerate() {
        assert_eq!(check_create(o, &r), *want, "case {i}");
        assert_eq!(Op::OrderCreate(Box::new(o.clone())).check(&crate::TxHeader::default(), &r), *want, "case {i}");
    }
    // The catalogue's rules for what rule version 14 shuts.
    let t1 = |o: &OrderCreate| check_create_open(o, &r, &Open::TIER_1);
    let buy = OrderCreate { side: side::BUY, ..create() };
    assert_eq!(t1(&buy), Ok(()));
    assert_eq!(t1(&OrderCreate { end_unit_price: 90, ..buy.clone() }), f(codes::FIELD_RULE, 7, 0));
    assert_eq!(t1(&OrderCreate { min_keep: 1, ..buy.clone() }), f(codes::FIELD_RULE, 14, 0));
    // A BUY holds its price and twice its fee, all within 2.1e28.
    let big = OrderCreate { quantity: 1, unit_price: max - 10, end_unit_price: max - 10, ..buy.clone() };
    assert_eq!(t1(&OrderCreate { maker_fee: fee(word(2), 0, 5), ..big.clone() }), Ok(()));
    assert_eq!(t1(&OrderCreate { maker_fee: fee(word(2), 0, 6), ..big }), f(codes::FIELD_BOUND, 6, 0));
    assert_eq!(t1(&OrderCreate { maker_fee: fee(word(2), 250, 0), ..create() }), Ok(()));
    assert_eq!(t1(&OrderCreate { min_keep: 10, ..create() }), Ok(()));
}

#[test]
fn order_cancel_entries() {
    let r = rules();
    let e = |form, reference, start_ms, expires_ms| OrderCancelEntry { form, reference, start_ms, expires_ms };
    let ok = OrderCancel { orders: vec![e(form::STORED, [1; 32], 0, 0), e(form::STORED, [2; 32], 0, 0)] };
    assert_eq!(check_cancel(&ok, &r), Ok(()));
    assert_eq!(check_cancel(&OrderCancel { orders: vec![] }, &r), f(codes::FIELD_BOUND, 1, 0));
    let signed = OrderCancel { orders: vec![e(form::STORED, [1; 32], 0, 0), e(form::SIGNED, [2; 32], 1, 2)] };
    assert_eq!(check_cancel(&signed, &r), f(codes::BAD_ENUM, 1, 2));
    assert_eq!(check_cancel_open(&signed, &Open::TIER_1), Ok(()));
    let bad = OrderCancel { orders: vec![e(form::SIGNED, [2; 32], 2, 2)] };
    assert_eq!(check_cancel_open(&bad, &Open::TIER_1), f(codes::FIELD_RULE, 1, 1));
    assert_eq!(
        check_cancel(&OrderCancel { orders: vec![e(form::STORED, ZERO32, 0, 0)] }, &r),
        f(codes::FIELD_RULE, 1, 1)
    );
    assert_eq!(
        check_cancel(&OrderCancel { orders: vec![e(form::STORED, [1; 32], 0, 5)] }, &r),
        f(codes::FIELD_RULE, 1, 1)
    );
    assert_eq!(check_cancel(&OrderCancel { orders: vec![e(3, [1; 32], 0, 0)] }, &r), f(codes::BAD_ENUM, 1, 1));
}

#[test]
fn order_fill_in_field_order() {
    let r = rules();
    let sig = vec![0x22; SIG_BYTES];
    let cases: Vec<(OrderFill, Result<(), Reject>)> = vec![
        (fill(), Ok(())),
        (OrderFill { order_ref: ZERO32, ..fill() }, f(codes::FIELD_RULE, 1, 0)),
        (OrderFill { quantity: 0, ..fill() }, f(codes::FIELD_BOUND, 2, 0)),
        (OrderFill { serial: 3, ..fill() }, f(codes::BAD_ENUM, 3, 0)),
        (OrderFill { limit: r.max_amount + 1, ..fill() }, f(codes::FIELD_BOUND, 4, 0)),
        (OrderFill { taker_fee: Fee { recipient: word(2), bps: 1, flat: 0 }, ..fill() }, f(codes::BAD_ENUM, 5, 0)),
        (OrderFill { signed: vec![1; 40], ..fill() }, f(codes::BAD_ENUM, 6, 0)),
        (OrderFill { co_sigs: vec![sig.clone()], ..fill() }, f(codes::BAD_ENUM, 7, 0)),
    ];
    for (i, (o, want)) in cases.iter().enumerate() {
        assert_eq!(check_fill(o, &r), *want, "case {i}");
    }
    let t1 = |o: &OrderFill| check_fill_open(o, &r, &Open::TIER_1);
    assert_eq!(t1(&OrderFill { co_sigs: vec![sig.clone()], ..fill() }), f(codes::FIELD_RULE, 7, 0));
    assert_eq!(
        t1(&OrderFill { signed: vec![1; 40], co_sigs: vec![vec![0; 64]], ..fill() }),
        f(codes::FIELD_RULE, 7, 0)
    );
    assert_eq!(t1(&OrderFill { signed: vec![1; 40], co_sigs: vec![sig], ..fill() }), Ok(()));
    assert_eq!(t1(&OrderFill { serial: 3, ..fill() }), Ok(()));
}

#[test]
fn the_bodies_both_ways() {
    let reg = registry();
    let bodies = [
        Op::OrderCreate(Box::new(OrderCreate { taker: word(7), ..create() })),
        Op::OrderCancel(OrderCancel {
            orders: vec![OrderCancelEntry { form: form::STORED, reference: [1; 32], start_ms: 0, expires_ms: 0 }],
        }),
        Op::OrderFill(Box::new(fill())),
        Op::OrderFill(Box::new(OrderFill { signed: vec![7; 386], co_sigs: vec![vec![8; 65]; 15], ..fill() })),
    ];
    for op in bodies {
        let c = op.code();
        let name: &'static str = Box::leak(format!("{}Body", reg.primary_type(c, 1).unwrap()).into_boxed_str());
        let mut out = Vec::new();
        reg.encode(&Ty::Struct(name), &op.to_value(), &mut out).unwrap();
        let back = reg.decode_body(name, &mut Reader::new(&out)).unwrap();
        assert_eq!(Op::from_value(c, &back), Some(op.clone()), "0x{c:04X}");
    }
    // The body types: ORDER_FILL's signed order is bytes, so no body nests
    // a struct in a struct (P28 7.6).
    assert_eq!(
        reg.encode_type("OrderFillBody"),
        "OrderFillBody(bytes32 orderRef,uint64 quantity,uint64 serial,uint128 limit,Fee takerFee,bytes signed,\
         bytes[] coSigs)Fee(bytes32 recipient,uint16 bps,uint128 flat)"
    );
}

#[test]
fn a_fee() {
    let x = Fee { recipient: word(2), bps: 250, flat: 3 };
    assert_eq!(fee(&x, 1_000, 4), Some(25 + 12));
    assert_eq!(fee(&Fee::default(), 1_000, 4), Some(0));
    assert_eq!(fee(&Fee { flat: u128::MAX, ..x }, 1, 2), None);
}
