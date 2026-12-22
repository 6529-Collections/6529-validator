//! The 6529 NFT market for a wallet with a policy (rule version 14, P61
//! 1.23): a SELL listing locks W's units and is MONEY, so the phone alone
//! is refused; a fill of a SELL is a payment of its `limit`, the most it
//! pays in all, within the bucket for the phone alone and held by a lock;
//! a cancel is a revoke, any one member that is not a helper, locked or
//! not. A BUY, which no row opens yet, is a payment of what it holds.

use super::*;
use crate::market_ops::{form, side, Fee, OrderCancel, OrderCancelEntry, OrderCreate, OrderFill};

/// A currency other than the chain's.
const OTHER: B32 = [0x5a; 32];

/// A marketplace fee of `bps` and `flat` a unit.
fn fee(bps: u16, flat: u128) -> Fee {
    Fee { recipient: [0x44; 32], bps, flat }
}

/// A listing on `side` of `quantity` units at `unit_price` each in `pay`.
fn listing(on: u8, pay: B32, quantity: u64, unit_price: u128, maker_fee: Fee) -> Op {
    Op::OrderCreate(Box::new(OrderCreate {
        side: on,
        work_id: [0x31; 32],
        class_index: 1,
        quantity,
        unit_price,
        end_unit_price: unit_price,
        pay_asset: pay,
        expires_ms: 2_000,
        maker_fee,
        bind: [0x32; 32],
        ..OrderCreate::default()
    }))
}

/// A fill of a stored order: `quantity` units for at most `limit` in all.
fn fill(quantity: u64, limit: u128, taker_fee: Fee) -> OrderFill {
    OrderFill { order_ref: [0x33; 32], quantity, limit, taker_fee, ..OrderFill::default() }
}

fn filled(f: OrderFill) -> Op {
    Op::OrderFill(Box::new(f))
}

/// A payment naming `limit`, field 4, a fill's amount.
fn fill_pays(amount: u128) -> Option<WalletOp> {
    Some(WalletOp::Payment { amount, field: 4 })
}

/// A payment naming `unitPrice`, field 6, the BUY's escrow bound's field.
fn buy_pays(amount: u128) -> Option<WalletOp> {
    Some(WalletOp::Payment { amount, field: 6 })
}

/// A cancel of one stored order.
fn cancel_order() -> Op {
    let entry = OrderCancelEntry { form: form::STORED, reference: [0x33; 32], ..OrderCancelEntry::default() };
    Op::OrderCancel(OrderCancel { orders: vec![entry] })
}

/// Each operation's class from its body: a SELL listing MONEY in any
/// currency; a fill of a SELL a payment of its `limit`, the most it pays
/// in all, its taker fee included, naming `limit`, field 4; a fill
/// delivering a unit or naming a signed order MONEY; a cancel a revoke.
#[test]
fn the_markets_classes() {
    let cur = rules().currency_asset;
    let class = |op: &Op| wallet_op(op, 1_000, &cur);
    for pay in [cur, OTHER] {
        assert_eq!(class(&listing(side::SELL, pay, 1, ONE, Fee::default())), Some(WalletOp::Money));
    }
    assert_eq!(class(&filled(fill(1, 3 * ONE, Fee::default()))), fill_pays(3 * ONE));
    // A taker fee is paid out of `limit`, so it adds nothing.
    for taker_fee in [fee(250, 2), fee(10_000, u128::MAX)] {
        assert_eq!(class(&filled(fill(3, 1_000, taker_fee))), fill_pays(1_000), "{taker_fee:?}");
    }
    assert_eq!(class(&filled(fill(1, u128::MAX, Fee::default()))), fill_pays(u128::MAX));
    let delivers = OrderFill { serial: 7, ..fill(1, ONE, Fee::default()) };
    let signed = OrderFill { signed: vec![1, 2, 3], ..fill(1, ONE, Fee::default()) };
    for f in [delivers, signed] {
        assert_eq!(class(&filled(f.clone())), Some(WalletOp::Money), "{f:?}");
    }
    assert_eq!(class(&cancel_order()), Some(WalletOp::Revoke));
    // ORDER_END (0x0F87) is a queue item no one signs.
    assert_eq!(fixed_class(0x0F87), None);
}

/// A BUY holds its total and twice its maker fee (rule M-P), a payment of
/// that sum in the currency naming `unitPrice`, field 6, and refused over
/// the bucket naming it; in another asset, or past the bound of an amount,
/// it is MONEY. No row opens BUY yet: step 6 refuses it first.
#[test]
fn a_buy_is_a_payment_of_what_it_holds() {
    let cur = rules().currency_asset;
    let class = |op: &Op| wallet_op(op, 1_000, &cur);
    // 2 x 3 ONE = 6 ONE, the fee 1% of it, held twice: 6.12 ONE.
    let buy = listing(side::BUY, cur, 2, 3 * ONE, fee(100, 0));
    assert_eq!(class(&buy), buy_pays(6 * ONE + 12 * ONE / 100));
    // A flat fee a unit: 4 x 10 + 2 x (4 x 1) = 48.
    assert_eq!(class(&listing(side::BUY, cur, 4, 10, fee(0, 1))), buy_pays(48));
    assert_eq!(class(&listing(side::BUY, OTHER, 2, 3 * ONE, fee(100, 0))), Some(WalletOp::Money));
    for op in [
        listing(side::BUY, cur, 2, u128::MAX, Fee::default()),
        listing(side::BUY, cur, 1, u128::MAX / 2, fee(0, u128::MAX / 2)),
        listing(side::BUY, cur, 1, 1, fee(0, u128::MAX / 2 + 1)),
    ] {
        assert_eq!(class(&op), Some(WalletOp::Money), "{op:?}");
    }
    let pol = default_wallet();
    let v = judged(&state(&pol), buy, &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, Some(6 * ONE + 12 * ONE / 100)));
    let over = listing(side::BUY, cur, 1, 101 * ONE, Fee::default());
    assert_eq!(judged(&state(&pol), over, &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 6, 0)));
}

/// Step 9 under the default wallet's policy: P alone is refused a SELL
/// listing (0x0212) and MONEY's signers list, locked or not. P alone fills
/// within the bucket, charging it the fill's amount, and not while the
/// wallet is locked (0x0216) or above the bucket or the reserve (0x0217
/// naming `limit`, field 4); MONEY's signers fill either way. P alone
/// cancels, locked or not; a helper never does.
#[test]
fn a_wallet_with_a_policy_lists_fills_and_cancels() {
    let pol = default_wallet();
    let st = state(&pol);
    let locked = WalletState { locked: true, ..state(&pol) };
    let threshold = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    let sell = listing(side::SELL, rules().currency_asset, 1, ONE, Fee::default());
    assert_eq!(judged(&st, sell.clone(), &[P]), threshold, "P alone");
    assert_eq!(judged(&st, sell.clone(), &[B]), threshold, "B alone");
    for s in [&st, &locked] {
        let v = judged(s, sell.clone(), &[P, B]).unwrap();
        assert_eq!((v.path, v.everyday_spend), (Path::Money, None));
    }
    let within = filled(fill(1, 3 * ONE, Fee::default()));
    let v = judged(&st, within.clone(), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, Some(3 * ONE)));
    assert_eq!(judged(&locked, within.clone(), &[P]), Err(Reject::new(WALLET_LOCKED)));
    assert_eq!(judged(&locked, within, &[P, B]).unwrap().path, Path::Money);
    let above = filled(fill(1, 101 * ONE, Fee::default()));
    assert_eq!(judged(&st, above.clone(), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 4, 0)));
    assert_eq!(judged(&st, above, &[P, B]).unwrap().path, Path::Money);
    // A taker fee is inside `limit`: a limit within the bucket stays within.
    let v = judged(&st, filled(fill(1, 99 * ONE, fee(250, 0))), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, Some(99 * ONE)));
    let poor = WalletState { spendable: 2 * ONE, ..state(&pol) };
    let short = filled(fill(1, 3 * ONE, Fee::default()));
    assert_eq!(judged(&poor, short, &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 4, 0)));
    let delivers = filled(OrderFill { serial: 7, ..fill(1, ONE, Fee::default()) });
    assert_eq!(judged(&st, delivers, &[P]), threshold, "a delivery is MONEY");
    for s in [&st, &locked] {
        assert_eq!(judged(s, cancel_order(), &[P]).unwrap().path, Path::Revoke);
        assert_eq!(judged(s, cancel_order(), &[B]).unwrap().path, Path::Revoke);
    }
    assert_eq!(judged(&st, cancel_order(), &[R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 1)));
    assert_eq!(judged(&st, cancel_order(), &[P, B]).unwrap().path, Path::Revoke, "MONEY cancels too");
}
