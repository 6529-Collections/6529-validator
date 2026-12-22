//! The switch slot, rc.21's "X" (6529validator TDH-DAYS.md): the first slot
//! at which this release takes a block that applies a TDH day, on each
//! chain it knows. Below it a block that carries a TDH_DAILY_APPLY item
//! waits, unrun, under its own wait ([`crate::engine::Wait::BeforeX`]), and
//! this node's own blocks carry none, so every rc.21 node takes TDH days
//! from one slot on, whoever computed them; the days this node works out
//! again stay where no older release looks until then
//! (`OwnDays::set_switch`).
//!
//! A transitional rule of the chain's first TDH days, not a rule of the
//! final chain (the network D184). X is the first epoch start at least 6 h
//! after the release that carries it is published, set at its cut
//! (`keys::provisional::TDH_DAYS_FROM_MS`); it never moves earlier, a
//! release that moves it later ships before the old X, and [`NEVER`] is the
//! call-off.

use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

/// A switch time that never comes: the no-go.
pub const NEVER: u64 = u64::MAX;

/// 6529-chain-1's network ID, $6529's chain.
pub const MAINNET: B32 = [
    0xf2, 0xda, 0x16, 0x73, 0x2d, 0x8b, 0x18, 0x07, 0xcf, 0x34, 0x15, 0x22, 0x82, 0x4d, 0x99, 0x42, 0xbe, 0x9c, 0x3d,
    0x21, 0xde, 0xf6, 0x6a, 0xc1, 0xee, 0x79, 0x61, 0x01, 0x91, 0xc7, 0xde, 0xdf,
];

/// The switch time on 6529-chain-1, Unix ms: the release's constant, an
/// epoch start (`keys::provisional::TDH_DAYS_FROM_MS`).
pub const MAINNET_FROM_MS: u64 = keys::provisional::TDH_DAYS_FROM_MS;

/// The switch time of each chain this release knows, by network ID; a
/// chain not listed takes TDH days at once.
pub const TDH_DAYS_FROM: &[(B32, u64)] = &[(MAINNET, MAINNET_FROM_MS)];

/// The switch time of the chain `network_id`, Unix ms, as releases name it
/// (`validator --version --json`'s `tdh_days_from_ms`): `None` for a chain
/// not listed, which takes TDH days at once, and for [`NEVER`].
pub fn switch_ms(network_id: &B32) -> Option<u64> {
    TDH_DAYS_FROM.iter().find(|(n, _)| n == network_id).map(|(_, ms)| *ms).filter(|ms| *ms != NEVER)
}

/// The switch slot of the chain `network_id` runs `sched`: the first slot
/// of the epoch that holds its switch time (the epoch start at or before
/// it); 0 for a chain not listed, and [`NEVER`] for a switch time that
/// never comes or that the schedule can't place.
pub fn switch_slot(network_id: &B32, sched: &Schedule) -> u64 {
    let Some((_, ms)) = TDH_DAYS_FROM.iter().find(|(n, _)| n == network_id) else { return 0 };
    if *ms == NEVER {
        return NEVER;
    }
    sched.slot_at_ms(*ms).and_then(|s| sched.epoch(s)).and_then(|e| sched.epoch_first_slot(e)).unwrap_or(NEVER)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carried() -> Schedule {
        let entries = chain_tx::schedule::decode_schedule_file(crate::release_schedule::CARRIED).unwrap();
        Schedule::new(entries, MAINNET)
    }

    /// On the release's own schedule, computed from the genesis time (slot
    /// 0 at Fri 13 Nov 2026 12:00 UTC, 30 s slots, 8 an epoch): X is the
    /// slot whose start is the switch time exactly, an epoch's first.
    #[test]
    fn x_on_the_live_chain_is_an_epoch_start_at_the_switch_time() {
        let sched = carried();
        assert_eq!(sched.slot_start_ms(0), Some(1_794_571_200_000), "slot 0: Fri 13 Nov 2026 12:00 UTC");
        let x = switch_slot(&MAINNET, &sched);
        assert_eq!(sched.slot_start_ms(x), Some(MAINNET_FROM_MS), "the switch time exactly");
        assert_eq!(sched.epoch_first_slot(sched.epoch(x).unwrap()), Some(x), "an epoch's first slot");
        assert_eq!(x, (MAINNET_FROM_MS - 1_794_571_200_000) / 30_000);
        // The swaps the cut may take land on the slots named beside them.
        for (ms, slot) in [
            (1_794_945_600_000, 12_480),
            (1_794_949_200_000, 12_600),
            (1_794_952_800_000, 12_720),
            (1_795_035_600_000, 15_480),
            (1_795_122_000_000, 18_360),
        ] {
            assert_eq!(sched.slot_at_ms(ms), Some(slot));
            assert_eq!((sched.slot_start_ms(slot), slot % 8), (Some(ms), 0), "{ms}: an epoch start");
        }
        assert_eq!(switch_slot(&[7; 32], &sched), 0, "a chain not listed takes days at once");
        assert_eq!((switch_ms(&MAINNET), switch_ms(&[7; 32])), (Some(MAINNET_FROM_MS), None));
    }

    /// D184's rules on the switch time: not before rc.21 could be out (Tue
    /// 17 Nov 12:00 UTC), outside 23:00-01:30 UTC, and at least 2 h clear
    /// of every rule-version switch the release carries.
    #[test]
    fn the_switch_time_keeps_d184s_rules() {
        let ms = MAINNET_FROM_MS;
        if ms == NEVER {
            return;
        }
        assert!(ms >= 1_794_916_800_000, "never before Tue 17 Nov 12:00 UTC");
        let of_day = ms % 86_400_000;
        assert!((5_400_000..82_800_000).contains(&of_day), "outside 23:00-01:30 UTC");
        for e in carried().entries().iter().skip(1) {
            let t = e.activation_time_ms;
            assert!(ms.abs_diff(t) >= 7_200_000, "2 h clear of rule version {}'s switch", e.rule_version);
        }
    }
}
