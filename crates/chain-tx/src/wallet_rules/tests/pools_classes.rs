//! The spec's class vectors for the pools (`vectors-classes-pools.json`,
//! P61 "Pools", written by the reference's `vectors_classes_f11.py` through
//! its step 9 judgement), replayed through `judge` over the default wallet,
//! as the created assets' replay does (`assets_classes`, whose helpers this
//! uses). The file's currency, the context's `currencyAsset`, stands for
//! the rule set's. Each body is read whole, by its type's fields. Each
//! case's class is checked against `wallet_op`: MONEY,
//! POOL_REMOVE_LIQUIDITY's EVERYDAY, or a currency swap's payment of
//! `amountIn`, field 3. A refusal gives its code and detail exactly;
//! `passesClassStep` gives the path, the charge, whether the fee allowance
//! counts it and the members that signed, with MONEY's signers read from
//! the policy.

use super::assets_classes::{check_policy, keys, set_of, signers_of, u128_of, CASE_KEYS, CONTEXT_KEYS};
use super::*;
use crate::pool_ops::{PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap};
use serde_json::Value as J;

fn vectors() -> J {
    serde_json::from_str(include_str!("../../../vectors/spec/vectors-classes-pools.json"))
        .expect("vectors-classes-pools.json")
}

/// A body's 32-byte field, the file's currency read as the rule set's. Any
/// other id (a pool, another asset) must differ from the rule set's
/// currency, so the mapping cannot make a non-currency field the currency.
fn b32_of(j: &J, file_currency: &B32) -> B32 {
    let v = crate::hash::unhex32(j.as_str().expect("a 32-byte hex field")).expect("32 bytes");
    if v == *file_currency {
        rules().currency_asset
    } else {
        assert_ne!(v, rules().currency_asset, "an id other than the file's currency is the rule set's currency");
        v
    }
}

/// The case's operation from its body, whose keys are its type's fields.
fn op_of(c: &J, id: &str, cur: &B32) -> Op {
    let code = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let b = &c["body"];
    let fields = |names: &[&str]| assert_eq!(keys(b), set_of(names), "{id}: the body's keys");
    match code {
        code::POOL_CREATE => {
            fields(&["assetA", "assetB", "amountA", "amountB", "feeBps"]);
            Op::PoolCreate(PoolCreate {
                asset_a: b32_of(&b["assetA"], cur),
                asset_b: b32_of(&b["assetB"], cur),
                amount_a: u128_of(&b["amountA"]),
                amount_b: u128_of(&b["amountB"]),
                fee_bps: b["feeBps"].as_str().unwrap().parse().unwrap(),
            })
        }
        code::POOL_ADD_LIQUIDITY => {
            fields(&["poolId", "maxA", "maxB", "minShares"]);
            Op::PoolAddLiquidity(PoolAddLiquidity {
                pool_id: b32_of(&b["poolId"], cur),
                max_a: u128_of(&b["maxA"]),
                max_b: u128_of(&b["maxB"]),
                min_shares: u128_of(&b["minShares"]),
            })
        }
        code::POOL_REMOVE_LIQUIDITY => {
            fields(&["poolId", "shares", "minA", "minB"]);
            Op::PoolRemoveLiquidity(PoolRemoveLiquidity {
                pool_id: b32_of(&b["poolId"], cur),
                shares: u128_of(&b["shares"]),
                min_a: u128_of(&b["minA"]),
                min_b: u128_of(&b["minB"]),
            })
        }
        code::POOL_SWAP => {
            fields(&["poolId", "assetIn", "amountIn", "minOut"]);
            Op::PoolSwap(PoolSwap {
                pool_id: b32_of(&b["poolId"], cur),
                asset_in: b32_of(&b["assetIn"], cur),
                amount_in: u128_of(&b["amountIn"]),
                min_out: u128_of(&b["minOut"]),
            })
        }
        o => panic!("{id}: 0x{o:04X} is no pool operation"),
    }
}

#[test]
fn the_spec_class_vectors_for_the_pools() {
    let v = vectors();
    assert_eq!(keys(&v), set_of(&["about", "context", "poolClasses"]), "the file's keys");
    let ctx = &v["context"];
    let mut context_keys = set_of(&CONTEXT_KEYS);
    context_keys.insert("currencyAsset".into());
    assert_eq!(keys(ctx), context_keys, "the context's keys");
    let pol = default_wallet();
    check_policy(ctx, &pol);
    let cur_file = crate::hash::unhex32(ctx["currencyAsset"].as_str().unwrap()).unwrap();
    let cur = rules().currency_asset;
    let (reserve, max_fee) = (u128_of(&ctx["everydayReserve"]), u128_of(&ctx["maxFee"]));
    assert!(u128_of(&ctx["headerFee"]) <= max_fee, "the header's fee within its maxFee");
    let (t_ms, at_ms) = (ctx["timeMs"].as_u64().unwrap(), ctx["bucketAtMs"].as_u64().unwrap());
    let case_keys = set_of(&CASE_KEYS);
    let optional = set_of(&["bucketUsed", "walletBalance", "detail"]);
    let mut seen = 0;
    for c in v["poolClasses"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let k = keys(c);
        assert!(case_keys.is_subset(&k), "{id}: a key missing");
        assert!(k.iter().all(|x| case_keys.contains(x) || optional.contains(x)), "{id}: an unread key");
        let refused = c["expect"] != "passesClassStep";
        assert_eq!(k.contains("detail"), refused, "{id}: a detail with a refusal alone");
        let rule_version = u64::from(crate::pools::RULE_VERSION);
        assert_eq!((c["ruleVersion"].as_u64(), c["policy"].as_bool()), (Some(rule_version), Some(true)), "{id}");
        let op = op_of(c, id, &cur_file);
        // The case's class is the table's: MONEY; EVERYDAY, a withdrawal;
        // or EVERYDAY, a currency swap's payment of amountIn, field 3.
        let class = match (c["class"].as_str().unwrap(), &op) {
            ("MONEY", _) => WalletOp::Money,
            ("EVERYDAY", Op::PoolRemoveLiquidity(_)) => WalletOp::Everyday,
            ("EVERYDAY", Op::PoolSwap(s)) if s.asset_in == cur => WalletOp::Payment { amount: s.amount_in, field: 3 },
            (o, _) => panic!("{id}: class {o} for {op:?}"),
        };
        assert_eq!(wallet_op(&op, t_ms, &cur), Some(class), "{id}: the class against wallet_op");
        let (signers, set) = signers_of(c, id);
        // The bucket through the code's own refill, and what W may spend
        // above everydayReserve after the header's maxFee.
        let bucket = Bucket { used: c.get("bucketUsed").map_or(0, u128_of), at_ms };
        let balance = u128_of(c.get("walletBalance").unwrap_or(&ctx["walletBalance"]));
        let st = WalletState {
            locked: c["locked"].as_bool().unwrap(),
            bucket_left: bucket.left(pol.daily_limit, t_ms),
            spendable: balance.saturating_sub(max_fee).saturating_sub(reserve),
            ..state(&pol)
        };
        let got = judged(&st, op, &signers);
        if refused {
            let r = got.expect_err(id);
            assert_eq!(format!("0x{:04X}", r.code), c["expect"].as_str().unwrap(), "{id}");
            assert_eq!(u64::from(r.detail), c["detail"].as_u64().unwrap(), "{id}: the detail");
        } else {
            // Signers meeting MONEY, by the policy, take MONEY's path for
            // any class, charge no bucket and are outside the fee
            // allowance; else EVERYDAY's, charging a swap's amountIn and
            // nothing for a withdrawal, and the allowance counts it.
            let verdict = got.unwrap_or_else(|r| panic!("{id}: {r:?}"));
            let want = if pol.meets(class::MONEY, set) {
                (Path::Money, None, false)
            } else {
                match class {
                    WalletOp::Payment { amount, .. } => (Path::Everyday, Some(amount), true),
                    WalletOp::Everyday => (Path::Everyday, None, true),
                    o => panic!("{id}: {o:?} passes only for MONEY's signers"),
                }
            };
            assert_eq!((verdict.path, verdict.everyday_spend, verdict.counts), want, "{id}");
            assert_eq!((verdict.set, verdict.helpers), (set, false), "{id}: the members that signed");
        }
        seen += 1;
    }
    assert_eq!(seen, 29, "every case");
}
