//! Glamsterdam, the Ethereum fork after Fusaka, on the first chain (P27
//! 2.5): its activation on Ethereum mainnet, and the horizon row's entry
//! that moves ethKnownUntil (0x1203) and approvalFactsUntil (0x063B) to it.
//! Both are rules, so the entry raises the rule version (P61 3.3).

use crate::params::{Param, APPROVAL_FACTS_UNTIL, ETH_KNOWN_UNTIL};

/// Glamsterdam's activation on Ethereum mainnet: 26 Jan 2027 14:40:23 UTC,
/// the start of epoch 505,600, in seconds.
pub const FORK_TIME: u64 = 1_800_974_423;

/// The horizon row's entry, keys ascending: ethKnownUntil and
/// approvalFactsUntil at the fork time. A node without Glamsterdam's
/// header rule then reads every Ethereum slot before the fork and stops
/// exactly at it, and the TDH day that ends 26 Jan 00:00 can still settle.
pub fn horizon_params() -> Vec<Param> {
    vec![(APPROVAL_FACTS_UNTIL, FORK_TIME.to_be_bytes().to_vec()), (ETH_KNOWN_UNTIL, FORK_TIME.to_be_bytes().to_vec())]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fork_time_is_epoch_505600() {
        const MAINNET_GENESIS: u64 = 1_606_824_023;
        assert_eq!(FORK_TIME, MAINNET_GENESIS + 505_600 * 32 * 12);
        let p = horizon_params();
        assert!(p.windows(2).all(|w| w[0].0 < w[1].0), "keys ascending");
        assert!(p.iter().all(|(_, v)| v.as_slice() == FORK_TIME.to_be_bytes()));
    }
}
