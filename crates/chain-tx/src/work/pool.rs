//! Pools' prices (P61 "Pools", rule version 19, its Prices and Admission;
//! the catalogue's F.4 Cost lines), by rule version 7's method as rule
//! version 12's (`work::asset`): the envelope's worst reads at 3,700 RU
//! present and 2,400 absent, the operation's own reads at the same prices,
//! and its compute, the catalogue's Cost-line figure until a calibrated run
//! measures it. The same in every rule set that runs them. Each opWork
//! holds every read its handler makes, and POOL_SWAP's the clearing step's
//! reads for its swap as well, so neither adds to the meter as it goes.
//!
//! All four take principal zero, so the envelope is an address account's,
//! 12,200 (`asset::ZERO_ENVELOPE`).
//!
//! Each counts the wallet's ADDRESS IdToNumber, which a credit to it reads
//! (`money::credit_unbound`).
//!
//! - **POOL_CREATE**: both Assets, the three IdToNumber records of the
//!   test-asset rule (each asset's and $6529's), the wallet's Balances in
//!   both assets and in the currency, its ADDRESS IdToNumber, the ASSET
//!   NumberCounter, FEE_POOL's Balance and FeeShares present; PoolPair,
//!   Pool, the share's Asset and IdToNumber, the two reserves, the locked
//!   and the wallet's share Balance absent; compute 20,300, an asset
//!   creation's. 96,100.
//! - **POOL_ADD_LIQUIDITY**: Pool, the two reserves, the share's Asset, the
//!   test's two IdToNumber records, the wallet's two Balances and its
//!   ADDRESS IdToNumber present; its share Balance absent; compute 10,300.
//!   58,200.
//! - **POOL_REMOVE_LIQUIDITY**: Pool, the wallet's share Balance and
//!   ADDRESS IdToNumber, the share's Asset and the two reserves present, a
//!   retired side's counted though its handler leaves it unread; the
//!   wallet's two Balances absent; compute 10,300. 49,500.
//! - **POOL_SWAP**: at the transaction Pool, the share's Asset and the
//!   test's two IdToNumber records (the test-pool check), the two
//!   reserves, SwapList and the wallet's Balance present, Swap absent; at
//!   the clearing step SwapListAt, Swap, Pool, the two reserves and the
//!   wallet's ADDRESS IdToNumber present, the wallet's Balance in the other
//!   asset absent; compute 12,000 for both. 80,800.
//!
//! New state follows 5.4's rule: Pool 233, PoolPair 168, Swap 192,
//! SwapList 82, SwapListAt 138, the share's Asset with "LP" 190, a Balance
//! 151, a number 302. POOL_SWAP's counts the one Balance its clearing step
//! may make new, which it pays for at the transaction (the handler's
//! prepay, vector poolsSwapPrepay).
//!
//! Admission adds each type's new state at most as handler state
//! (`handler_bound_bytes_under`): with one signature and the envelope's 236
//! bytes at stateRuPerByte 50 the least maxWork is 272,750 RU for
//! POOL_CREATE, 167,550 for POOL_ADD_LIQUIDITY, 166,400 for
//! POOL_REMOVE_LIQUIDITY and 210,750 for POOL_SWAP (vector poolsPrices).

use super::asset::{BALANCE_BYTES, NUMBER_BYTES};
use crate::ops::code;

/// Each type's present and absent reads, and its compute.
pub const CREATE_READS: (u64, u64) = (12, 8);
pub const ADD_READS: (u64, u64) = (9, 1);
pub const REMOVE_READS: (u64, u64) = (6, 2);
pub const SWAP_READS: (u64, u64) = (14, 2);
pub const CREATE_COMPUTE: u64 = super::asset::CREATE_COMPUTE;
pub const LIQUIDITY_COMPUTE: u64 = 10_300;
pub const SWAP_COMPUTE: u64 = 12_000;

/// The four opWorks at 3,700 a present read and 2,400 an absent one.
pub const CREATE: u64 = 96_100;
pub const ADD: u64 = 58_200;
pub const REMOVE: u64 = 49_500;
pub const SWAP: u64 = 80_800;

/// Records' sizes by 5.4's rule.
pub const POOL_BYTES: u64 = 233;
pub const POOL_PAIR_BYTES: u64 = 168;
pub const SWAP_BYTES: u64 = 192;
pub const SWAP_LIST_BYTES: u64 = 82;
pub const SWAP_LIST_AT_BYTES: u64 = 138;
pub const SHARE_ASSET_BYTES: u64 = 190;

/// POOL_CREATE's new state at most: Pool, PoolPair, the share's Asset and
/// its number, the two reserves, the locked and the wallet's share
/// Balances.
pub const CREATE_STATE_BYTES: u64 = POOL_BYTES + POOL_PAIR_BYTES + SHARE_ASSET_BYTES + NUMBER_BYTES + 4 * BALANCE_BYTES;
/// POOL_ADD_LIQUIDITY's: the wallet's share Balance.
pub const ADD_STATE_BYTES: u64 = BALANCE_BYTES;
/// POOL_REMOVE_LIQUIDITY's: the wallet's two Balances.
pub const REMOVE_STATE_BYTES: u64 = 2 * BALANCE_BYTES;
/// POOL_SWAP's: Swap, SwapListAt, SwapList, and the Balance the step may
/// make new.
pub const SWAP_STATE_BYTES: u64 = SWAP_BYTES + SWAP_LIST_AT_BYTES + SWAP_LIST_BYTES + BALANCE_BYTES;

/// The opWork of a pools' operation, or `None` for another.
pub fn op_work(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::POOL_CREATE => CREATE,
        code::POOL_ADD_LIQUIDITY => ADD,
        code::POOL_REMOVE_LIQUIDITY => REMOVE,
        code::POOL_SWAP => SWAP,
        _ => return None,
    })
}

/// The new state at most of a pools' operation, which step 9's work bound
/// adds as handler state, or `None` for another.
pub fn state_bytes(op_type: u16) -> Option<u64> {
    Some(match op_type {
        code::POOL_CREATE => CREATE_STATE_BYTES,
        code::POOL_ADD_LIQUIDITY => ADD_STATE_BYTES,
        code::POOL_REMOVE_LIQUIDITY => REMOVE_STATE_BYTES,
        code::POOL_SWAP => SWAP_STATE_BYTES,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::asset::ZERO_ENVELOPE;
    use super::*;
    use crate::rules::Rules;

    #[test]
    fn the_figures_are_the_reads_and_the_compute() {
        let (read, absent) = (super::super::READ_RU, super::super::ABSENT_RU);
        let at = |(p, a): (u64, u64), compute| ZERO_ENVELOPE + p * read + a * absent + compute;
        assert_eq!(CREATE, at(CREATE_READS, CREATE_COMPUTE));
        assert_eq!(ADD, at(ADD_READS, LIQUIDITY_COMPUTE));
        assert_eq!(REMOVE, at(REMOVE_READS, LIQUIDITY_COMPUTE));
        assert_eq!(SWAP, at(SWAP_READS, SWAP_COMPUTE));
        assert_eq!((CREATE_STATE_BYTES, ADD_STATE_BYTES, REMOVE_STATE_BYTES, SWAP_STATE_BYTES), (1_497, 151, 302, 563));
        assert_eq!((op_work(0x1505), state_bytes(0x1505)), (None, None));
    }

    /// The pools' preview prices them so, in each price table the same,
    /// and admits them at the opWork with their new state as handler state:
    /// at one signature, the envelope's 236 bytes and stateRuPerByte 50,
    /// the least maxWork of "Pools"'s Admission.
    #[test]
    fn the_rule_set_prices_them_and_admits_them() {
        use crate::ops::Op;
        use crate::pool_ops::{PoolAddLiquidity, PoolCreate, PoolRemoveLiquidity, PoolSwap};
        let r = Rules::pools_preview([1; 32]);
        let ops = [
            (Op::PoolCreate(PoolCreate::default()), CREATE, CREATE_STATE_BYTES, 272_750),
            (Op::PoolAddLiquidity(PoolAddLiquidity::default()), ADD, ADD_STATE_BYTES, 167_550),
            (Op::PoolRemoveLiquidity(PoolRemoveLiquidity::default()), REMOVE, REMOVE_STATE_BYTES, 166_400),
            (Op::PoolSwap(PoolSwap::default()), SWAP, SWAP_STATE_BYTES, 210_750),
        ];
        for (op, w, b, least) in ops {
            let c = op.code();
            assert_eq!(super::super::base_op_work_in(c, &r), Some(w), "0x{c:04X}");
            assert_eq!(super::super::base_op_work_in(c, &Rules::with_later_ops([1; 32])), Some(w), "0x{c:04X}");
            assert_eq!(state_bytes(c), Some(b));
            assert_eq!(super::super::admission_op_work(&op, &r), Some(w), "0x{c:04X}");
            assert_eq!(super::super::handler_bound_bytes_under(&op, &r), b, "0x{c:04X}");
            assert_eq!(w + 90_000 + (236 + b) * 50, least, "0x{c:04X}");
        }
    }

    /// 3.2 [11]'s one-signer basis ("Pools"'s Admission): one passkey
    /// signer and the wallet's own record over each least maxWork's flat
    /// part, and for a swap of the currency its EverydaySpend, 3,700:
    /// 279,340 + 1,733 x s for POOL_CREATE, 241,440 + 387 x s, 232,740 +
    /// 538 x s and 267,740 + 799 x s. POOL_CREATE alone grows faster than
    /// the floor's 1,509 x s, so it joins [11]'s list; it passes the floor
    /// only from s = 25,019, and at [11]'s most, 51, each is under it.
    #[test]
    fn the_one_signer_basis_and_the_floor() {
        use crate::rules::{PASSKEY_POLICY_WALLET_WORK as PASSKEY, ROW7_MIN_TX_WORK_PER_STATE_RU as FLOOR_PER};
        use crate::rules::{ROW11_MAX_STATE_RU_PER_BYTE, ROW11_MIN_TX_WORK_BASE as FLOOR_BASE};
        let flat = |w: u64| w + 90_000 + PASSKEY;
        let basis = [
            (flat(CREATE), 236 + CREATE_STATE_BYTES, (279_340, 1_733)),
            (flat(ADD), 236 + ADD_STATE_BYTES, (241_440, 387)),
            (flat(REMOVE), 236 + REMOVE_STATE_BYTES, (232_740, 538)),
            (flat(SWAP) + super::super::COLD_PRESENT_READ, 236 + SWAP_STATE_BYTES, (267_740, 799)),
        ];
        let s = u64::from(ROW11_MAX_STATE_RU_PER_BYTE);
        for (base, per, want) in basis {
            assert_eq!((base, per), want);
            assert!(base + per * s < FLOOR_BASE + FLOOR_PER * s, "{want:?} at s = {s}");
            assert_eq!(per > FLOOR_PER, want == (279_340, 1_733), "{want:?}");
        }
        assert_eq!((FLOOR_BASE - 279_340) / (1_733 - FLOOR_PER) + 1, 25_019);
    }
}
