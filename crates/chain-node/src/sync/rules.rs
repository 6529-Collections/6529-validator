//! The release list's rule starts (`rule_starts`, `docs/releases-feed.md`
//! 2.1 and 2.5): a release stops following the chain at the first slot of
//! a rule version it can't run, whatever 8.7's count says
//! (`sm::follow`'s rule stop, [`crate::sync::SyncShell::with_rule_starts`]).
//!
//! 8.7 stops a node only when votes it can check against its own state
//! pass two thirds, and it checks a vote one epoch ahead of its head at
//! most. When rule version 6 started on 30 Nov, its first slot (47520) was
//! empty: epoch 5940's checkpoint was the last rule-5 block, which the old
//! releases held, every later vote was past their lookahead, and from the
//! epoch after that the committees differ. They never stopped. A node
//! offline across a switch never stops by 8.7 either. This stop reads no
//! block and no vote: the clock and the list.
//!
//! **The list.** 6529's signed release list names, chain by chain, each
//! rule version and the UTC day it starts. The node reads the newest list
//! it verified and holds (never one it fetched unchecked, never an older
//! one: the list's sequence only grows), with its sequence, and whether it
//! names a release newer than this one ([`Listed`]).
//!
//! **Which start stops this release** ([`judge`]). A start counts only
//! when all of these hold, so a list can't stop a release on rules it runs:
//! 1. its rule version is greater than every rule version this release's
//!    schedule holds. A rule version the schedule holds runs from the
//!    schedule's own entry, whatever day a list gives it ([`Ignored::Runs`]);
//! 2. its day starts after this release's last entry activates: a later
//!    rule version can't start before an earlier one ([`Ignored::Early`]);
//! 3. the day's start is a slot's start on this release's clock. That
//!    slot is the one the core gives an entry of that day
//!    (`chain_tx::schedule::rule_entry`, 3.4 rule 4: the last entry's slot
//!    plus the slots since its time), worked out from entries this release
//!    holds alone ([`Ignored::OffClock`]).
//!
//! The earliest start that counts is the stop's ([`first_unrun`]): from its
//! slot on this node's clock the node follows no more. The clock is the
//! one the duties sign by, so whatever its skew, no duty signs for a slot
//! at or past the stop's.

use std::sync::Arc;

use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;

/// What the newest verified release list the node holds says of this
/// chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    /// The list's sequence.
    pub sequence: u64,
    /// Each rule version the list starts on this chain, with its UTC day
    /// (days since 1970-01-01), in the list's order.
    pub starts: Vec<(u32, u32)>,
    /// The list names a release newer than this one: a stop says the
    /// update is coming.
    pub newer: bool,
}

/// Where the shell reads the list: given the chain's networkId, the
/// newest verified list held, or `None` while no list is held or the one
/// held names no rule start for this chain. It reads what is held and
/// fetches nothing.
pub type RuleStarts = Arc<dyn Fn(&B32) -> Option<Listed> + Send + Sync>;

/// A start this release can't run: its rule version, its UTC day, and
/// the slot it starts at on this release's clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Start {
    pub rule_version: u32,
    pub day: u32,
    pub slot: u64,
}

/// Why a start the list gives stops nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ignored {
    /// This release's schedule holds the rule version: it runs it.
    Runs,
    /// The day doesn't start after this release's last entry activates.
    Early,
    /// The day's start is no slot's start on this release's clock.
    OffClock,
}

/// The module doc's three conditions for one start, `rule_version` from
/// UTC day `day`, against this release's schedule `sched`.
pub fn judge(sched: &Schedule, rule_version: u32, day: u32) -> Result<Start, Ignored> {
    let entries = sched.entries();
    let (Some(max), Some(last)) = (entries.iter().map(|e| e.rule_version).max(), entries.last()) else {
        return Err(Ignored::OffClock);
    };
    if rule_version <= max {
        return Err(Ignored::Runs);
    }
    // A u32 day's start fits u64 milliseconds.
    let ms = u64::from(day) * DAY_MS;
    if ms <= last.activation_time_ms {
        return Err(Ignored::Early);
    }
    let slot = sched.slot_at_ms(ms).ok_or(Ignored::OffClock)?;
    if sched.slot_start_ms(slot) != Some(ms) {
        return Err(Ignored::OffClock);
    }
    Ok(Start { rule_version, day, slot })
}

/// The earliest of `starts` (rule version, UTC day) this release can't
/// run, by [`judge`]; `None` when it runs them all, or none counts.
pub fn first_unrun(sched: &Schedule, starts: &[(u32, u32)]) -> Option<Start> {
    starts.iter().filter_map(|&(v, d)| judge(sched, v, d).ok()).min_by_key(|s| (s.slot, s.rule_version))
}

#[cfg(test)]
mod tests {
    use chain_tx::rules::Rules;
    use chain_tx::schedule::{Entry, Schedule};

    use super::*;

    const NID: B32 = [5; 32];
    /// Entry 0's day: rule version 1's issuance start day.
    const D0: u32 = 20_769;

    fn slot_ms() -> u64 {
        u64::from(Rules::v1(NID).slot_ms)
    }

    fn day_slots() -> u64 {
        DAY_MS / slot_ms()
    }

    /// Entry 0 at the start of day D0, slot 0, and each of `later` (a rule
    /// version and its day) as the core builds its entry: a release's
    /// schedule.
    fn release(later: &[(u32, u32)]) -> Schedule {
        let e0 = Entry::new(1, Rules::v1(NID).params(), 0, u64::from(D0) * DAY_MS);
        let mut s = Schedule::new(vec![e0], NID);
        for &(v, d) in later {
            let e = chain_tx::schedule::rule_entry(&s, v, Some(d)).expect("the core's entry");
            let mut all = s.entries().to_vec();
            all.push(e);
            s = Schedule::new(all, NID);
        }
        assert!(s.check().is_empty(), "{:?}", s.check());
        s
    }

    /// A release with rule version 2 from D0 + 3: the list's start of
    /// rule version 3 on D0 + 5 stops it at that day's first slot, the
    /// slot the core gives rule version 3's entry of that day, though
    /// this release can't build that entry.
    #[test]
    fn a_later_rule_version_stops_at_its_days_first_slot() {
        let s = release(&[(2, D0 + 3)]);
        let start = judge(&s, 3, D0 + 5).expect("rule version 3 counts");
        assert_eq!(start, Start { rule_version: 3, day: D0 + 5, slot: 5 * day_slots() });
        let with3 = release(&[(2, D0 + 3), (3, D0 + 5)]);
        assert_eq!(with3.entries()[2].activation_slot, start.slot, "the core's slot for the entry");
        assert_eq!(s.slot_start_ms(start.slot), Some(u64::from(D0 + 5) * DAY_MS));
        assert_eq!(first_unrun(&s, &[(2, D0 + 3), (3, D0 + 5)]), Some(start));
    }

    /// Never a stop on rules this release runs (must fail: a judge that
    /// takes a rule version of the schedule, or one at any day):
    /// - a rule version its schedule holds, whatever the day, its own
    ///   entry's or an earlier or later one;
    /// - entry 0's rule version 1;
    /// - a later rule version on or before the last entry's day.
    #[test]
    fn a_list_never_stops_a_release_on_rules_it_runs() {
        let s = release(&[(2, D0 + 3)]);
        for day in [D0 + 1, D0 + 3, D0 + 4, D0 + 90] {
            assert_eq!(judge(&s, 2, day), Err(Ignored::Runs), "rule version 2 from day {day}");
        }
        assert_eq!(judge(&s, 1, D0 + 9), Err(Ignored::Runs));
        assert_eq!(judge(&s, 3, D0 + 3), Err(Ignored::Early), "the day of the last entry");
        assert_eq!(judge(&s, 3, D0 + 2), Err(Ignored::Early), "before it");
        assert_eq!(first_unrun(&s, &[(1, D0), (2, D0 + 1), (2, D0 + 3), (3, D0 + 3)]), None);
        assert_eq!(first_unrun(&s, &[]), None);
    }

    /// A day whose start is no slot's start on this release's clock counts
    /// for nothing. No schedule that checks has such a clock (each entry
    /// starts a UTC day on a slot); this one, entry 0 half a slot into its
    /// day, is built to reach the guard: no day starts on one of its slots.
    #[test]
    fn a_day_off_this_releases_clock_stops_nothing() {
        let half = slot_ms() / 2;
        let e0 = Entry::new(1, Rules::v1(NID).params(), 0, u64::from(D0) * DAY_MS + half);
        let s = Schedule::new(vec![e0], NID);
        assert_eq!(judge(&s, 2, D0 + 1), Err(Ignored::OffClock));
        assert_eq!(first_unrun(&s, &[(2, D0 + 1)]), None);
    }

    /// Of several starts this release can't run, the earliest stops it,
    /// whatever the list's order, and a start it runs or one before its
    /// last entry never hides a later one.
    #[test]
    fn the_earliest_unrun_start_is_the_stops() {
        let s = release(&[(2, D0 + 3)]);
        let starts = [(4, D0 + 9), (2, D0 + 3), (3, D0 + 2), (3, D0 + 6), (5, D0 + 12)];
        let first = first_unrun(&s, &starts).expect("a start counts");
        assert_eq!((first.rule_version, first.day), (3, D0 + 6));
        assert_eq!(first.slot, 6 * day_slots());
    }

    /// The schedule 0.31.13 runs on 6529-chain-1: this release's carried
    /// file up to its last rule version 16 entry. Releases only append
    /// (3.3), so a later cut keeps those entries byte for byte.
    fn chain_1_through_rule_16() -> Schedule {
        let file = crate::release_schedule::CARRIED;
        let all = chain_tx::schedule::decode_schedule_file(file).expect("the carried file reads");
        let kept: Vec<Entry> = all.into_iter().take_while(|e| e.rule_version <= 16).collect();
        Schedule::new(kept, chain_tx::ids::NETWORK_ID_CHAIN_1)
    }

    /// 6529-chain-1's own start (P61 3.3; `docs/releases-feed.md` 2.5):
    /// 0.31.13 holds rule versions 1 to 16, rule version 16 from Fri 11 Dec
    /// 2026 (day 20798, slot 79200: 30 s slots from slot 0 at Fri 13 Nov
    /// 12:00 UTC), and the list starts rule version 17 on Mon 14 Dec (day
    /// 20801). That start stops 0.31.13 at the day's first slot, 87840,
    /// whatever else the list names. Must fail: a rule version the schedule
    /// holds taken as unrun (rule version 16 on 14 Dec), and a later one on
    /// the last entry's own day taken as a start (rule version 17 on 11
    /// Dec).
    #[test]
    fn chain_1s_rule_version_17_start_stops_the_rule_16_release() {
        let s = chain_1_through_rule_16();
        let last = s.entries().last().expect("entry 0 at least");
        assert_eq!(
            (s.entries().len(), last.rule_version, last.activation_slot, last.activation_time_ms),
            (16, 16, 79_200, 20_798 * DAY_MS),
            "rule version 16 last, from Fri 11 Dec"
        );
        let start = Start { rule_version: 17, day: 20_801, slot: 87_840 };
        assert_eq!(first_unrun(&s, &[(17, 20_801)]), Some(start));
        assert_eq!(s.slot_start_ms(start.slot), Some(20_801 * DAY_MS), "Mon 14 Dec 00:00 UTC");
        assert_eq!(s.slot_at_ms(20_801 * DAY_MS - 1), Some(start.slot - 1), "rule version 16's last slot");
        let mut list = Vec::new();
        for e in s.entries() {
            let (v, day) = (e.rule_version, u32::try_from(e.activation_time_ms / DAY_MS).expect("a u32 day"));
            for d in [day, 20_801] {
                assert_eq!(first_unrun(&s, &[(v, d)]), None, "rule version {v} from day {d}: the release runs it");
            }
            list.push((v, day));
        }
        list.push((17, 20_801));
        assert_eq!(first_unrun(&s, &list), Some(start), "every start the release holds, then rule version 17's");
        for day in [20_797, 20_798] {
            assert_eq!(first_unrun(&s, &[(17, day)]), None, "rule version 17 from day {day}, not after 16's");
        }
        let next = Start { rule_version: 17, day: 20_799, slot: 82_080 };
        assert_eq!(first_unrun(&s, &[(17, 20_801), (17, 20_799)]), Some(next), "the first day after counts");
    }
}
