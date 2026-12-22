//! Section 6's records: the base fee of each resource and the fee shares
//! (CHAIN-SPEC 6.2, 6.4).

use chain_state::keys::family as fam;

use super::record;

record! {
    /// `FeeMarket[resourceId]` (0x0A05): the resource's base fee for the
    /// next block (6.2).
    FeeMarket = fam::FEE_MARKET;
    base_fee: u128 = "baseFee",
}

record! {
    /// `FeeShares` (0x0A07), the singleton over the live fee shares: the
    /// oldest and newest slot with a FeeShare, and the part of FEE_POOL no
    /// share holds yet, which each transaction's base fee joins (6.4).
    FeeShares = fam::FEE_SHARES;
    oldest_slot: u64 = "oldestSlot",
    newest_slot: u64 = "newestSlot",
    unassigned: u128 = "unassigned",
}

record! {
    /// `FeeShare[slot]` (0x0A06): a block's base fees for the voters of its
    /// slot (6.4, section 7).
    FeeShare = fam::FEE_SHARE;
    amount: u128 = "amount",
    total_weight: u128 = "totalWeight",
    paid: u128 = "paid",
    next_slot: u64 = "nextSlot",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn section_6_records_round_trip() {
        check(FeeMarket { base_fee: 10_000_000_000_000 });
        check(FeeShares { oldest_slot: 1, newest_slot: 2, unassigned: 3 });
        check(FeeShare { amount: 4, total_weight: 5, paid: 6, next_slot: 7 });
    }
}
