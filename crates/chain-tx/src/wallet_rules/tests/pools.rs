//! Rule version 19's pools for a wallet with a policy (P61 "Pools"):
//! POOL_CREATE and POOL_ADD_LIQUIDITY are MONEY; POOL_REMOVE_LIQUIDITY is
//! EVERYDAY, held by a lock; POOL_SWAP is a payment of `amountIn` when the
//! currency goes in, else MONEY.

use super::*;
use crate::pool_ops::{PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap};

/// A created asset's id, not the currency's, and a pool's.
const ASSET: [u8; 32] = [0x5a; 32];
const POOL: [u8; 32] = [0x6b; 32];

fn create() -> Op {
    let cur = rules().currency_asset;
    let (asset_a, asset_b) = if cur < ASSET { (cur, ASSET) } else { (ASSET, cur) };
    Op::PoolCreate(PoolCreate { asset_a, asset_b, amount_a: ONE, amount_b: ONE, fee_bps: 30 })
}

fn add() -> Op {
    Op::PoolAddLiquidity(PoolAddLiquidity { pool_id: POOL, max_a: ONE, max_b: ONE, min_shares: 1 })
}

fn remove() -> Op {
    Op::PoolRemoveLiquidity(PoolRemoveLiquidity { pool_id: POOL, shares: ONE, min_a: 1, min_b: 1 })
}

/// A swap of `amount_in` of `asset_in`.
fn swap(asset_in: [u8; 32], amount_in: u128) -> Op {
    Op::PoolSwap(PoolSwap { pool_id: POOL, asset_in, amount_in, min_out: 1 })
}

/// Rule version 19's row names a class for each of its operations, and the
/// swap's reads its body: the currency in is a payment of `amountIn`, at
/// any amount, with no arithmetic to overflow.
#[test]
fn the_pools_classes() {
    let cur = rules().currency_asset;
    assert_eq!(fixed_class(code::POOL_CREATE), Some(WalletOp::Money));
    assert_eq!(fixed_class(code::POOL_ADD_LIQUIDITY), Some(WalletOp::Money));
    assert_eq!(fixed_class(code::POOL_REMOVE_LIQUIDITY), Some(WalletOp::Everyday));
    assert_eq!(fixed_class(code::POOL_SWAP), None, "the swap's class reads its body");
    assert_eq!(wallet_op(&create(), 1_000, &cur), Some(WalletOp::Money));
    assert_eq!(wallet_op(&add(), 1_000, &cur), Some(WalletOp::Money));
    assert_eq!(wallet_op(&remove(), 1_000, &cur), Some(WalletOp::Everyday));
    for amount in [1, 40 * ONE, u128::MAX] {
        assert_eq!(wallet_op(&swap(cur, amount), 1_000, &cur), Some(WalletOp::Payment { amount, field: 3 }));
        assert_eq!(wallet_op(&swap(ASSET, amount), 1_000, &cur), Some(WalletOp::Money));
    }
}

/// Step 9 holds the default wallet to MONEY for a create, a deposit and a
/// swap of another asset: P alone or B alone is refused (0x0212); P and B
/// sign under MONEY, locked or not, with the bucket and the fee allowance
/// untouched; a helper never signs one (0x0205).
#[test]
fn a_wallet_with_a_policy_creates_deposits_and_swaps_other_assets_under_money() {
    let pol = default_wallet();
    let st = state(&pol);
    let locked = WalletState { locked: true, ..st };
    let threshold = Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0));
    for op in [create(), add(), swap(ASSET, ONE)] {
        assert_eq!(judged(&st, op.clone(), &[P]), threshold, "{op:?}: P alone");
        assert_eq!(judged(&st, op.clone(), &[B]), threshold, "{op:?}: B alone");
        for s in [&st, &locked] {
            let v = judged(s, op.clone(), &[P, B]).unwrap();
            assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Money, None, false), "{op:?}");
        }
        assert_eq!(judged(&st, op.clone(), &[P, B, R]), Err(Reject::signatures(codes::KEY_NOT_BOUND, 3)), "{op:?}");
    }
}

/// A withdrawal is EVERYDAY: P alone, the bucket untouched; while locked P
/// alone is refused (0x0216) and P and B withdraw under MONEY.
#[test]
fn a_withdrawal_is_everyday_and_held_by_the_lock() {
    let pol = default_wallet();
    let st = state(&pol);
    let v = judged(&st, remove(), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend), (Path::Everyday, None));
    let locked = WalletState { locked: true, ..st };
    assert_eq!(judged(&locked, remove(), &[P]), Err(Reject::new(WALLET_LOCKED)));
    assert_eq!(judged(&locked, remove(), &[P, B]).unwrap().path, Path::Money);
    assert_eq!(judged(&st, remove(), &[B]), Err(Reject::signatures(codes::SIGNER_THRESHOLD, 0)));
}

/// A swap of the currency is a payment of `amountIn`: P alone within the
/// bucket and the reserve, the bucket charged `amountIn`; past either
/// 0x0217 naming field 3, `amountIn`; while locked P alone 0x0216; P and B
/// under MONEY at any amount.
#[test]
fn a_currency_swap_is_a_payment_of_amount_in() {
    let cur = rules().currency_asset;
    let pol = default_wallet();
    let st = state(&pol);
    let v = judged(&st, swap(cur, 40 * ONE), &[P]).unwrap();
    assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Everyday, Some(40 * ONE), true));
    // Past the bucket or the reserve: 0x0217 naming field 3, `amountIn`.
    assert_eq!(judged(&st, swap(cur, 100 * ONE + 1), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 3, 0)));
    let poor = WalletState { spendable: 5 * ONE, ..st };
    assert_eq!(judged(&poor, swap(cur, 6 * ONE), &[P]), Err(Reject::field(OVER_DAILY_LIMIT, 3, 0)));
    assert!(judged(&poor, swap(cur, 5 * ONE), &[P]).is_ok());
    let locked = WalletState { locked: true, ..st };
    assert_eq!(judged(&locked, swap(cur, ONE), &[P]), Err(Reject::new(WALLET_LOCKED)));
    for s in [&st, &locked] {
        let v = judged(s, swap(cur, u128::MAX), &[P, B]).unwrap();
        assert_eq!((v.path, v.everyday_spend, v.counts), (Path::Money, None, false));
    }
}
