//! Pools' operation bodies (P61 "Pools", rule version 19, with the money
//! model of rule version 7): POOL_CREATE, POOL_ADD_LIQUIDITY,
//! POOL_REMOVE_LIQUIDITY and POOL_SWAP, and their step-6 rules.
//!
//! A pool's reserves are balances of the pool (holder kind 23), its locked
//! shares holder kind 24, and its shares sit at addresses. Each type is
//! signed by the wallet whose balance moves, with principal zero: no role
//! of a pool stays with an identity.
//!
//! Step 6 reads the body and the rules only. Details follow P40 2.6: a body
//! field's 1-based number.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::ids;
use crate::rules::Rules;
use crate::schema::Value;
use crate::wave_ops::{body, BodyField};

/// The object kind of a pool (its family's ID, P40 3.5): POOL, 0x1801.
pub const KIND_POOL: u16 = 0x1801;

/// A pool's highest fee, in basis points. At 10,000 every output is 0.
pub const MAX_FEE_BPS: u16 = 9_999;

/// Basis points in one.
pub const BPS: u128 = 10_000;

/// The client's default fee: 30 basis points.
pub const DEFAULT_FEE_BPS: u16 = 30;

/// A swap's side: which of the pool's assets goes in.
pub mod side {
    pub const A: u8 = 1;
    pub const B: u8 = 2;
}

/// A Swap record's state.
pub mod state {
    pub const HELD: u8 = 1;
    pub const CLEARED: u8 = 2;
    pub const RETURNED: u8 = 3;
}

body! {
    /// POOL_CREATE (0x1501): the signing wallet opens the pool of an asset
    /// pair at a fee it chooses and deposits its first liquidity.
    PoolCreate {
        /// Below `asset_b` as 32-byte big-endian values.
        asset_a: B32 = "assetA",
        asset_b: B32 = "assetB",
        amount_a: u128 = "amountA",
        amount_b: u128 = "amountB",
        /// 0 to 9,999, the pool's swap fee for good.
        fee_bps: u16 = "feeBps",
    }
}

body! {
    /// POOL_ADD_LIQUIDITY (0x1502): the signing wallet deposits both assets
    /// at the pool's ratio, at most the two maxima, for at least
    /// `min_shares`.
    PoolAddLiquidity {
        pool_id: B32 = "poolId",
        max_a: u128 = "maxA",
        max_b: u128 = "maxB",
        min_shares: u128 = "minShares",
    }
}

body! {
    /// POOL_REMOVE_LIQUIDITY (0x1503): the signing wallet redeems `shares`
    /// for its part of both reserves, each at least its minimum.
    PoolRemoveLiquidity {
        pool_id: B32 = "poolId",
        shares: u128 = "shares",
        min_a: u128 = "minA",
        min_b: u128 = "minB",
    }
}

body! {
    /// POOL_SWAP (0x1504): the signing wallet sells `amount_in` of one of
    /// the pool's assets for at least `min_out` of the other, at the one
    /// price the pool's swaps of the block clear at.
    PoolSwap {
        pool_id: B32 = "poolId",
        asset_in: B32 = "assetIn",
        amount_in: u128 = "amountIn",
        min_out: u128 = "minOut",
    }
}

/// `poolId = ObjectId(txId, 0, 0x1801)`.
pub fn pool_id(tx_id: &B32) -> B32 {
    ids::object_id(tx_id, 0, KIND_POOL)
}

/// A pool's share: `DerivedId(poolId, 0, 0x0902)`.
pub fn lp_asset(pool_id: &B32) -> B32 {
    ids::derived_id(pool_id, 0, ids::kind::ASSET)
}

/// An amount's bound (P40 10.1's `amount`): `least` to `maxAmount`, else
/// 0x0109.
fn check_amount(amount: u128, least: u128, field: u32, rules: &Rules) -> Result<(), Reject> {
    if amount < least || amount > rules.max_amount {
        return Err(Reject::field(codes::FIELD_BOUND, field, 0));
    }
    Ok(())
}

fn non_zero(id: &B32, field: u32) -> Result<(), Reject> {
    if *id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, field, 0));
    }
    Ok(())
}

/// POOL_CREATE's step 6: assetA non-zero 0x010D (1); assetB non-zero and
/// above assetA 0x010D (2); the amounts 0x0109 (3, 4); feeBps at most
/// 9,999 0x0109 (5).
pub fn check_create(o: &PoolCreate, rules: &Rules) -> Result<(), Reject> {
    non_zero(&o.asset_a, 1)?;
    if o.asset_b == ZERO32 || o.asset_b <= o.asset_a {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    check_amount(o.amount_a, 1, 3, rules)?;
    check_amount(o.amount_b, 1, 4, rules)?;
    if o.fee_bps > MAX_FEE_BPS {
        return Err(Reject::field(codes::FIELD_BOUND, 5, 0));
    }
    Ok(())
}

/// POOL_ADD_LIQUIDITY's step 6: poolId 0x010D (1); maxA, maxB and
/// minShares from 1, 0x0109 (2, 3, 4).
pub fn check_add(o: &PoolAddLiquidity, rules: &Rules) -> Result<(), Reject> {
    non_zero(&o.pool_id, 1)?;
    check_amount(o.max_a, 1, 2, rules)?;
    check_amount(o.max_b, 1, 3, rules)?;
    check_amount(o.min_shares, 1, 4, rules)
}

/// POOL_REMOVE_LIQUIDITY's step 6: poolId 0x010D (1); shares from 1,
/// 0x0109 (2); minA and minB from 0, 0x0109 (3, 4).
pub fn check_remove(o: &PoolRemoveLiquidity, rules: &Rules) -> Result<(), Reject> {
    non_zero(&o.pool_id, 1)?;
    check_amount(o.shares, 1, 2, rules)?;
    check_amount(o.min_a, 0, 3, rules)?;
    check_amount(o.min_b, 0, 4, rules)
}

/// POOL_SWAP's step 6: poolId and assetIn 0x010D (1, 2); amountIn and
/// minOut from 1, 0x0109 (3, 4).
pub fn check_swap(o: &PoolSwap, rules: &Rules) -> Result<(), Reject> {
    non_zero(&o.pool_id, 1)?;
    non_zero(&o.asset_in, 2)?;
    check_amount(o.amount_in, 1, 3, rules)?;
    check_amount(o.min_out, 1, 4, rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::registry;

    const ONE: u128 = 1_000_000_000_000_000_000;

    fn rules() -> Rules {
        Rules::pools_preview([3; 32])
    }

    fn create() -> PoolCreate {
        PoolCreate { asset_a: [1; 32], asset_b: [2; 32], amount_a: 100 * ONE, amount_b: 100 * ONE, fee_bps: 30 }
    }

    #[test]
    fn create_checks_each_field_in_order() {
        let r = rules();
        let err = |o: PoolCreate| check_create(&o, &r);
        assert_eq!(err(create()), Ok(()));
        assert_eq!(err(PoolCreate { asset_a: ZERO32, ..create() }), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        assert_eq!(err(PoolCreate { asset_b: ZERO32, ..create() }), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
        assert_eq!(err(PoolCreate { asset_b: [1; 32], ..create() }), Err(Reject::field(codes::FIELD_RULE, 2, 0)));
        assert_eq!(
            err(PoolCreate { asset_a: [2; 32], asset_b: [1; 32], ..create() }),
            Err(Reject::field(codes::FIELD_RULE, 2, 0))
        );
        assert_eq!(err(PoolCreate { amount_a: 0, ..create() }), Err(Reject::field(codes::FIELD_BOUND, 3, 0)));
        let max = r.max_amount;
        assert_eq!(err(PoolCreate { amount_a: max, amount_b: max, ..create() }), Ok(()));
        assert_eq!(err(PoolCreate { amount_b: max + 1, ..create() }), Err(Reject::field(codes::FIELD_BOUND, 4, 0)));
        assert_eq!(err(PoolCreate { fee_bps: 0, ..create() }), Ok(()));
        assert_eq!(err(PoolCreate { fee_bps: 9_999, ..create() }), Ok(()));
        assert_eq!(err(PoolCreate { fee_bps: 10_000, ..create() }), Err(Reject::field(codes::FIELD_BOUND, 5, 0)));
    }

    #[test]
    fn the_other_bodies_check_their_fields() {
        let r = rules();
        let add = PoolAddLiquidity { pool_id: [9; 32], max_a: ONE, max_b: ONE, min_shares: 1 };
        assert_eq!(check_add(&add, &r), Ok(()));
        assert_eq!(
            check_add(&PoolAddLiquidity { pool_id: ZERO32, ..add.clone() }, &r),
            Err(Reject::field(codes::FIELD_RULE, 1, 0))
        );
        assert_eq!(
            check_add(&PoolAddLiquidity { min_shares: 0, ..add.clone() }, &r),
            Err(Reject::field(codes::FIELD_BOUND, 4, 0))
        );
        let remove = PoolRemoveLiquidity { pool_id: [9; 32], shares: ONE, min_a: 0, min_b: 0 };
        assert_eq!(check_remove(&remove, &r), Ok(()));
        assert_eq!(
            check_remove(&PoolRemoveLiquidity { shares: 0, ..remove.clone() }, &r),
            Err(Reject::field(codes::FIELD_BOUND, 2, 0))
        );
        assert_eq!(
            check_remove(&PoolRemoveLiquidity { min_b: r.max_amount + 1, ..remove.clone() }, &r),
            Err(Reject::field(codes::FIELD_BOUND, 4, 0))
        );
        let swap = PoolSwap { pool_id: [9; 32], asset_in: [1; 32], amount_in: ONE, min_out: 1 };
        assert_eq!(check_swap(&swap, &r), Ok(()));
        assert_eq!(
            check_swap(&PoolSwap { asset_in: ZERO32, ..swap.clone() }, &r),
            Err(Reject::field(codes::FIELD_RULE, 2, 0))
        );
        assert_eq!(
            check_swap(&PoolSwap { min_out: 0, ..swap.clone() }, &r),
            Err(Reject::field(codes::FIELD_BOUND, 4, 0))
        );
    }

    #[test]
    fn the_bodies_round_trip_and_their_types() {
        let reg = registry();
        let want = [
            (
                crate::ops::code::POOL_CREATE,
                "PoolCreateBody(bytes32 assetA,bytes32 assetB,uint128 amountA,uint128 amountB,uint16 feeBps)",
            ),
            (
                crate::ops::code::POOL_ADD_LIQUIDITY,
                "PoolAddLiquidityBody(bytes32 poolId,uint128 maxA,uint128 maxB,uint128 minShares)",
            ),
            (
                crate::ops::code::POOL_REMOVE_LIQUIDITY,
                "PoolRemoveLiquidityBody(bytes32 poolId,uint128 shares,uint128 minA,uint128 minB)",
            ),
            (
                crate::ops::code::POOL_SWAP,
                "PoolSwapBody(bytes32 poolId,bytes32 assetIn,uint128 amountIn,uint128 minOut)",
            ),
        ];
        for (c, body) in want {
            let primary = reg.primary_type(c, 1).expect("a primary type");
            let name = format!("{primary}Body");
            assert_eq!(reg.encode_type(&name), body, "0x{c:04X}");
        }
        let c = create();
        assert_eq!(PoolCreate::from_fields(&c.to_fields()), Some(c.clone()));
        assert_eq!(PoolCreate::FIELDS.len(), c.to_fields().len());
        let s = PoolSwap { pool_id: [9; 32], asset_in: [1; 32], amount_in: ONE, min_out: 1 };
        assert_eq!(PoolSwap::from_fields(&s.to_fields()), Some(s));
    }
}
