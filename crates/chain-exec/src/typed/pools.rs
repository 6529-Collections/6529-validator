//! Rule version 19's pools' records (P61 "Pools"): Pool, PoolPair, Swap,
//! SwapList and SwapListAt.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;

use super::record;

record! {
    /// `Pool[poolId]` (0x1801): the pair, its share, its fee for good, and
    /// the inputs of the block's held swaps on each side, 0 at every
    /// block's end. Nothing deletes it.
    Pool = fam::POOL;
    asset_a: B32 = "assetA",
    asset_b: B32 = "assetB",
    lp_asset: B32 = "lpAsset",
    fee_bps: u16 = "feeBps",
    pool_version: u8 = "poolVersion",
    held_a: u128 = "heldA",
    held_b: u128 = "heldB",
}

record! {
    /// `PoolPair[assetA, assetB, feeBps]` (0x1802): the one pool of a pair at
    /// a fee, for good.
    PoolPair = fam::POOL_PAIR;
    pool_id: B32 = "poolId",
}

record! {
    /// `Swap[poolId, trader]` (0x1803): a wallet's last swap in a pool,
    /// held by its transaction and settled by the block's clearing step.
    Swap = fam::SWAP;
    height: u64 = "height",
    side: u8 = "side",
    amount_in: u128 = "amountIn",
    min_out: u128 = "minOut",
    out: u128 = "out",
    state: u8 = "state",
}

record! {
    /// `SwapList` (0x1804): the height of the last block that held a swap
    /// and how many it held.
    SwapList = fam::SWAP_LIST;
    height: u64 = "height",
    count: u32 = "count",
}

record! {
    /// `SwapListAt[index]` (0x1805): one held swap of the block, by position.
    SwapListAt = fam::SWAP_LIST_AT;
    pool_id: B32 = "poolId",
    trader: B32 = "trader",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn the_pools_records_are_their_familys() {
        check(Pool {
            asset_a: [1; 32],
            asset_b: [2; 32],
            lp_asset: [3; 32],
            fee_bps: 30,
            pool_version: 1,
            held_a: 5,
            held_b: 0,
        });
        check(PoolPair { pool_id: [4; 32] });
        check(Swap { height: 9, side: 1, amount_in: 10, min_out: 9, out: 0, state: 1 });
        check(SwapList { height: 9, count: 2 });
        check(SwapListAt { pool_id: [4; 32], trader: [5; 32] });
    }
}
