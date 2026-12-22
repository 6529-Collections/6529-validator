//! The spec's class vectors for the 6529 NFT market
//! (`vectors-classes-market.json`, P61 1.23, written by the reference's
//! `vectors_classes_f11.py` through its step 9 judgement), replayed
//! through `judge` over the default wallet. Each case is step 9's class
//! judgement alone: its operation and body, its signers in list order, the
//! lock, the bucket used and W's balance, with the file's `context` for
//! what every case reads. The file's keys, the context's, each case's and
//! each body's are checked whole, so a key this replay does not read fails
//! it. The context's policy is checked against the default wallet in full,
//! and its `currencyAsset` stands for the chain's. Each case's class is
//! checked against `wallet_op`, a payment with the amount its body takes
//! from W and its amount's field: for a BUY the hold this replay computes
//! from the body, which `buy_holds` must give too, and for a fill its
//! `limit`. A refusal gives its code and detail exactly; `passesClassStep`
//! gives the path its class and signers take, the charge and whether the
//! fee allowance counts it, with MONEY's signers read from the policy. A
//! payment that passes on EVERYDAY's path is also tried at its edges: W
//! holding exactly its amount above the reserve, or a bucket with exactly
//! its amount left, passes, and one base unit less is refused 0x0217
//! naming its field.

use super::*;
use crate::hash::{unhex, unhex32};
use crate::market_ops::{side, Fee, OrderCancel, OrderCancelEntry, OrderCreate, OrderFill};
use serde_json::Value as J;
use std::collections::BTreeSet;

fn vectors() -> J {
    serde_json::from_str(include_str!("../../../vectors/spec/vectors-classes-market.json"))
        .expect("vectors-classes-market.json")
}

/// A number the file writes as a decimal string.
fn num<T: std::str::FromStr>(j: &J) -> T
where
    T::Err: std::fmt::Debug,
{
    j.as_str().expect("a number as a decimal string").parse().expect("a number")
}

fn bytes(j: &J) -> Vec<u8> {
    unhex(j.as_str().expect("bytes as hex")).expect("hex")
}

fn b32_of(j: &J) -> B32 {
    unhex32(j.as_str().expect("a word as hex")).expect("32 bytes")
}

fn keys(j: &J) -> BTreeSet<String> {
    j.as_object().expect("an object").keys().cloned().collect()
}

fn set_of(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// A body's keys are its type's fields, every one of them.
fn fields(j: &J, names: &[&str], id: &str) {
    assert_eq!(keys(j), set_of(names), "{id}: a body's keys");
}

/// The context's policy, as the file writes it: vectors-passkeys.json's
/// `policy.default`.
const POLICY_TEXT: &str = "vectors-passkeys.json policy.default: P (WALLET) the everyday key, B (WALLET), R \
     (HELPER); EVERYDAY P alone, MONEY ALL [P, B], POLICY ANY [ALL [P, B], ALL [P, R]], RECOVERY ANY [B, R], \
     STOP ANY [B, ALL [P, R]]; dailyLimit 100, recoveryDelayDays 7";

/// The default wallet is the context's policy in full: P, B and R with
/// their kinds, each class's rule over every set of the three, the limit
/// and the recovery delay.
fn check_policy(ctx: &J, pol: &WalletPolicy) {
    assert_eq!(ctx["policy"], POLICY_TEXT, "the context's policy");
    assert_eq!(
        pol.policy.members,
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER)],
        "P and B wallets, R a helper"
    );
    for set in 0u16..8 {
        let (p, b, r) = (set & 1 != 0, set & 2 != 0, set & 4 != 0);
        let want = [
            (class::EVERYDAY, p),
            (class::MONEY, p && b),
            // ANY [ALL [P, B], ALL [P, R]]
            (class::POLICY, p && (b || r)),
            (class::RECOVERY, b || r),
            (class::STOP, b || (p && r)),
        ];
        for (cls, met) in want {
            assert_eq!(pol.meets(cls, set), met, "class {cls}, members {set:03b}");
        }
    }
    assert_eq!(
        (pol.daily_limit, pol.recovery_delay_days),
        (num::<u128>(&ctx["dailyLimit"]), 7),
        "dailyLimit 100, recoveryDelayDays 7"
    );
}

/// The context's currency stands for the chain's (`currencyAsset`); any
/// other asset is itself.
fn asset(j: &J, cur: &B32) -> B32 {
    let a = b32_of(j);
    if a == *cur {
        rules().currency_asset
    } else {
        a
    }
}

fn fee_of(j: &J, id: &str) -> Fee {
    fields(j, Fee::FIELDS, id);
    Fee { recipient: b32_of(&j["recipient"]), bps: num(&j["bps"]), flat: num(&j["flat"]) }
}

/// The vector's operation from its body, every field of its type read.
fn op_of(c: &J, cur: &B32, id: &str) -> Op {
    let b = &c["body"];
    match c["opType"].as_str().unwrap() {
        "0x140C" => {
            fields(b, OrderCreate::FIELDS, id);
            Op::OrderCreate(Box::new(OrderCreate {
                side: num(&b["side"]),
                work_id: b32_of(&b["workId"]),
                class_index: num(&b["classIndex"]),
                serial: num(&b["serial"]),
                quantity: num(&b["quantity"]),
                unit_price: num(&b["unitPrice"]),
                end_unit_price: num(&b["endUnitPrice"]),
                pay_asset: asset(&b["payAsset"], cur),
                start_ms: num(&b["startMs"]),
                expires_ms: num(&b["expiresMs"]),
                taker: b32_of(&b["taker"]),
                maker_fee: fee_of(&b["makerFee"], id),
                bind: b32_of(&b["bind"]),
                min_keep: num(&b["minKeep"]),
            }))
        }
        "0x140D" => {
            fields(b, OrderCancel::FIELDS, id);
            let entry = |e: &J| {
                fields(e, OrderCancelEntry::FIELDS, id);
                OrderCancelEntry {
                    form: num(&e["form"]),
                    reference: b32_of(&e["ref"]),
                    start_ms: num(&e["startMs"]),
                    expires_ms: num(&e["expiresMs"]),
                }
            };
            Op::OrderCancel(OrderCancel { orders: b["orders"].as_array().unwrap().iter().map(entry).collect() })
        }
        "0x140E" => {
            fields(b, OrderFill::FIELDS, id);
            Op::OrderFill(Box::new(OrderFill {
                order_ref: b32_of(&b["orderRef"]),
                quantity: num(&b["quantity"]),
                serial: num(&b["serial"]),
                limit: num(&b["limit"]),
                taker_fee: fee_of(&b["takerFee"], id),
                signed: bytes(&b["signed"]),
                co_sigs: b["coSigs"].as_array().unwrap().iter().map(bytes).collect(),
            }))
        }
        o => panic!("{id}: opType {o}"),
    }
}

/// What a BUY holds from W, computed here from its body as rule M-P
/// gives it, not through the code under test: its total, `quantity` x
/// `unitPrice`, and twice its maker fee, the fee being `bps` of the total
/// over 10,000, floored, and `flat` a unit. `None` past an amount's bound,
/// 2^128 - 1, with each step checked.
fn hold(o: &OrderCreate) -> Option<u128> {
    let q = u128::from(o.quantity);
    let total = o.unit_price.checked_mul(q)?;
    let rate = total.checked_mul(u128::from(o.maker_fee.bps))? / 10_000;
    let fee = rate.checked_add(o.maker_fee.flat.checked_mul(q)?)?;
    total.checked_add(fee.checked_mul(2)?)
}

/// The case's class as `wallet_op` gives it: MONEY; a revoke; or EVERYDAY,
/// a payment of what the body takes from W, naming its amount's field: a
/// BUY's hold (field 6, `unitPrice`), which `buy_holds` must give as
/// `hold` does, or a fill's `limit` (field 4). A BUY in the currency that
/// is MONEY has no hold within an amount's bound, by either.
fn class_of(c: &J, op: &Op, id: &str) -> WalletOp {
    match (c["class"].as_str().unwrap(), op) {
        ("MONEY", Op::OrderCreate(o)) if o.side == side::BUY && o.pay_asset == rules().currency_asset => {
            assert_eq!((hold(o), buy_holds(o)), (None, None), "{id}: a sum past an amount's bound");
            WalletOp::Money
        }
        ("MONEY", _) => WalletOp::Money,
        ("revoke", _) => WalletOp::Revoke,
        ("EVERYDAY", Op::OrderCreate(o)) => {
            let amount = hold(o).unwrap_or_else(|| panic!("{id}: a hold within an amount's bound"));
            assert_eq!(buy_holds(o), Some(amount), "{id}: buy_holds against the hold computed here");
            WalletOp::Payment { amount, field: 6 }
        }
        ("EVERYDAY", Op::OrderFill(f)) => WalletOp::Payment { amount: f.limit, field: 4 },
        (o, _) => panic!("{id}: class {o}"),
    }
}

/// What the file's rounding BUY locks: 3 units at 10.00000000000000002
/// with a maker fee of 250 bps and 0.1 a unit. The total is
/// 30.00000000000000006; its bps part, floored over the whole total, is
/// 0.750000000000000001, so the fee is 1.050000000000000001 and the lock
/// 32.100000000000000062. A fee taken a unit at a time would lock 2 base
/// units less, and one rounded up 2 more.
const ROUNDED_LOCK: u128 = 32_100_000_000_000_000_062;

#[test]
fn the_spec_class_vectors_for_the_market() {
    let v = vectors();
    assert_eq!(keys(&v), set_of(&["about", "context", "marketClasses"]), "the file's keys");
    let ctx = &v["context"];
    assert_eq!(
        keys(ctx),
        set_of(&[
            "policy",
            "dailyLimit",
            "everydayReserve",
            "walletBalance",
            "headerFee",
            "maxFee",
            "timeMs",
            "bucketAtMs",
            "currencyAsset"
        ]),
        "the context's keys"
    );
    let pol = default_wallet();
    check_policy(ctx, &pol);
    let (reserve, max_fee) = (num::<u128>(&ctx["everydayReserve"]), num::<u128>(&ctx["maxFee"]));
    assert!(num::<u128>(&ctx["headerFee"]) <= max_fee, "the header's fee within its maxFee");
    let cur = b32_of(&ctx["currencyAsset"]);
    let t_ms = ctx["timeMs"].as_u64().unwrap();
    let at_ms = ctx["bucketAtMs"].as_u64().unwrap();
    let case_keys = set_of(&["id", "ruleVersion", "opType", "policy", "signers", "locked", "body", "class", "expect"]);
    let optional = set_of(&["bucketUsed", "walletBalance", "detail"]);
    let mut seen = 0;
    let mut edges = 0;
    let mut holds = BTreeSet::new();
    for c in v["marketClasses"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let k = keys(c);
        assert!(case_keys.is_subset(&k), "{id}: a key missing");
        assert!(k.iter().all(|x| case_keys.contains(x) || optional.contains(x)), "{id}: an unread key");
        let refused = c["expect"] != "passesClassStep";
        assert_eq!(k.contains("detail"), refused, "{id}: a detail with a refusal alone");
        assert_eq!((c["ruleVersion"].as_u64(), c["policy"].as_bool()), (Some(14), Some(true)), "{id}");
        let signers: Vec<[u8; 20]> = c["signers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| match s.as_str().unwrap() {
                "P" => P,
                "B" => B,
                "R" => R,
                o => panic!("{id}: {o}"),
            })
            .collect();
        // The members that signed, bit i for member i of the policy.
        let set = signers.iter().fold(0u16, |s, a| s | 1 << [P, B, R].iter().position(|x| x == a).unwrap());
        // The bucket through the code's own refill, and what W may spend
        // above everydayReserve after the header's maxFee.
        let bucket = Bucket { used: c.get("bucketUsed").map_or(0, num::<u128>), at_ms };
        let spendable_of = |balance: u128| balance.saturating_sub(max_fee).saturating_sub(reserve);
        let locked = c["locked"].as_bool().unwrap();
        let bucket_left = bucket.left(pol.daily_limit, t_ms);
        let spendable = spendable_of(num(c.get("walletBalance").unwrap_or(&ctx["walletBalance"])));
        let st = WalletState { locked, bucket_left, spendable, ..state(&pol) };
        let op = op_of(c, &cur, id);
        let class = class_of(c, &op, id);
        if let (WalletOp::Payment { amount, field: 6 }, false) = (class, refused) {
            holds.insert(amount);
        }
        // The BUY whose maker fee rounds, at the bucket's edge: it locks
        // exactly ROUNDED_LOCK, so P alone passes with exactly that left
        // and is refused with one base unit less.
        if let (Op::OrderCreate(_), Some(_)) = (&op, c.get("bucketUsed")) {
            assert_eq!(class, WalletOp::Payment { amount: ROUNDED_LOCK, field: 6 }, "{id}: the lock");
            assert_eq!(bucket_left, ROUNDED_LOCK - u128::from(refused), "{id}: the bucket's edge");
            edges += 1;
        }
        assert_eq!(wallet_op(&op, t_ms, &rules().currency_asset), Some(class), "{id}: the class against wallet_op");
        let got = judged(&st, op.clone(), &signers);
        if refused {
            let r = got.expect_err(id);
            assert_eq!(format!("0x{:04X}", r.code), c["expect"].as_str().unwrap(), "{id}");
            assert_eq!(u64::from(r.detail), c["detail"].as_u64().unwrap(), "{id}: the detail");
        } else {
            let verdict = got.unwrap_or_else(|r| panic!("{id}: {r:?}"));
            // Signers meeting MONEY, by the policy, take a revoke's path
            // for a revoke and MONEY's for the rest, charge no bucket and
            // are outside the fee allowance. Else a revoke takes its own
            // path and a payment EVERYDAY's, charging its amount, and the
            // allowance counts the transaction.
            let money = pol.meets(class::MONEY, set);
            let want = match class {
                WalletOp::Revoke => (Path::Revoke, None, !money),
                _ if money => (Path::Money, None, false),
                WalletOp::Payment { amount, .. } => (Path::Everyday, Some(amount), true),
                other => panic!("{id}: {other:?} passes for MONEY's signers alone"),
            };
            assert_eq!((verdict.path, verdict.everyday_spend, verdict.counts), want, "{id}");
            assert_eq!((verdict.set, verdict.helpers), (set, false), "{id}: the members that signed");
            // A payment on EVERYDAY's path at its edges: W holding exactly
            // its amount above the reserve after maxFee, or a bucket with
            // exactly its amount left, passes; one base unit less of
            // either is refused 0x0217 naming the amount's field.
            if let (WalletOp::Payment { amount, field }, false) = (class, money) {
                let edge = |spendable: u128, bucket_left: u128| {
                    let st = WalletState { locked, bucket_left, spendable, ..state(&pol) };
                    judged(&st, op.clone(), &signers).map(|v| v.everyday_spend)
                };
                let over: Result<Option<u128>, Reject> = Err(Reject::field(OVER_DAILY_LIMIT, field, 0));
                let exact = spendable_of(reserve + max_fee + amount);
                assert_eq!(exact, amount, "{id}: the balance that leaves exactly the amount");
                assert_eq!(edge(exact, bucket_left), Ok(Some(amount)), "{id}: exactly the amount above the reserve");
                assert_eq!(edge(exact - 1, bucket_left), over, "{id}: one unit less above the reserve");
                assert_eq!(edge(spendable, amount), Ok(Some(amount)), "{id}: exactly the amount left in the bucket");
                assert_eq!(edge(spendable, amount - 1), over, "{id}: one unit less in the bucket");
            }
        }
        seen += 1;
    }
    assert_eq!(seen, 37, "every case");
    assert_eq!(edges, 2, "the rounding pair");
    // The three BUYs the file names, locking 22.4, 104 and ROUNDED_LOCK.
    let want = [22_400_000_000_000_000_000, 104_000_000_000_000_000_000, ROUNDED_LOCK];
    assert_eq!(holds, BTreeSet::from(want), "the holds");
}
