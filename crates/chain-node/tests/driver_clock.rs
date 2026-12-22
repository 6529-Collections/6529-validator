//! The driver's slot clock over chain-tx's schedule (3.4): slot boundaries,
//! epochs and first slots on both sides of a later entry that changes
//! slotMs, the values fork choice reads at each, and the fault window's
//! first day.
//!
//! The later entry keeps rule version 1: chain-tx registers parameter keys
//! for version 1 alone (`registered_keys`), so an entry of version 2
//! carries no params yet and keeps version 1's values. slotMs is a value
//! key (3.3), which a release list changes within a rule version.

use std::sync::Arc;

use chain_node::driver::clock::ScheduleClock;
use chain_node::sm::forkchoice::{SlotClock, Values};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};

const NID: [u8; 32] = [7; 32];

/// Entry 0's day: version 1's issuanceStartDay.
const DAY0: u64 = 20_769;
const T0: u64 = DAY0 * DAY_MS;
/// Entry 1's activation: two days on, 20 s slots.
const T1: u64 = T0 + 2 * DAY_MS;

fn v1() -> Rules {
    Rules::v1(NID)
}

/// Entry 1's rules: 20 s slots, the vote deadline still within them, and a
/// smaller proposer boost. 3.2's budgets bound a change of slotMs: longer
/// slots lower the day's system budget and the candidates, and a vote
/// deadline cut with shorter ones fails the system commit's 2% of it.
fn v2() -> Rules {
    Rules { slot_ms: 20_000, proposer_boost_pct: 30, ..v1() }
}

/// Entry 1's slot: entry 0's slots in two days.
fn s1() -> u64 {
    2 * DAY_MS / u64::from(v1().slot_ms)
}

fn clock() -> ScheduleClock {
    let entries = vec![Entry::new(1, v1().params(), 0, T0), Entry::new(1, v2().params(), s1(), T1)];
    let sched = Schedule::new(entries, NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    ScheduleClock::new(Arc::new(sched)).expect("a checked schedule")
}

#[test]
fn slot_boundaries_on_both_sides_of_a_slot_ms_change() {
    let c = clock();
    let (ms1, ms2) = (u64::from(v1().slot_ms), u64::from(v2().slot_ms));
    assert_eq!((ms1, ms2), (30_000, 20_000));
    let s1 = s1();
    assert_eq!(s1, 5_760);

    // Before entry 0's time, slot 0, as fork choice's SlotClock asks.
    assert_eq!(c.slot_at(0), 0);
    assert_eq!(c.slot_at(T0 - 1), 0);
    assert_eq!(c.slot_at(T0), 0);
    assert_eq!(c.slot_at(T0 + ms1 - 1), 0);
    assert_eq!(c.slot_at(T0 + ms1), 1);

    // The last slot of entry 0 and the first of entry 1.
    assert_eq!(c.slot_start(s1 - 1), T1 - ms1);
    assert_eq!(c.slot_start(s1), T1);
    assert_eq!(c.slot_start(s1 + 1), T1 + ms2);
    assert_eq!(c.slot_at(T1 - 1), s1 - 1);
    assert_eq!(c.slot_at(T1), s1);
    assert_eq!(c.slot_at(T1 + ms2 - 1), s1);
    assert_eq!(c.slot_at(T1 + ms2), s1 + 1);

    // Every slot near the change starts where the one before ends.
    for s in s1 - 5..s1 + 5 {
        let (start, next) = (c.slot_start(s), c.slot_start(s + 1));
        let len = if s < s1 { ms1 } else { ms2 };
        assert_eq!(next - start, len, "slot {s}");
        assert_eq!(c.slot_at(start), s, "slot {s}'s start");
        assert_eq!(c.slot_at(next - 1), s, "slot {s}'s last ms");
    }

    // Past u64, the clock saturates.
    assert_eq!(c.slot_start(u64::MAX), u64::MAX);
    assert!(c.slot_at(u64::MAX) > s1);
}

#[test]
fn epochs_and_first_slots_on_both_sides_of_the_change() {
    let c = clock();
    let (spe1, spe2) = (u64::from(v1().slots_per_epoch), u64::from(v2().slots_per_epoch));
    let s1 = s1();
    // Entry 1 begins an epoch: an epoch divides a day.
    let e1 = s1 / spe1;
    assert_eq!(s1 % spe1, 0);
    assert_eq!(c.epoch(s1 - 1), e1 - 1);
    assert_eq!(c.epoch(s1), e1);
    assert_eq!(c.first_slot(e1), s1);
    assert_eq!(c.first_slot(e1 - 1), s1 - spe1);
    assert_eq!(c.first_slot(e1 + 1), s1 + spe2);
    assert_eq!(c.first_slot(0), 0);
    for e in e1 - 3..e1 + 3 {
        let first = c.first_slot(e);
        assert_eq!(c.epoch(first), e, "epoch {e}'s first slot");
        assert_eq!(c.epoch(first - 1), e - 1, "the slot before epoch {e}'s first");
    }
    // Entry 1's epochs are 20 s slots: as many slots, a shorter epoch.
    let len = |e: u64| c.slot_start(c.first_slot(e + 1)) - c.slot_start(c.first_slot(e));
    assert_eq!(len(e1 - 1), spe1 * 30_000);
    assert_eq!(len(e1), spe2 * 20_000);
}

#[test]
fn the_values_in_force_change_with_the_entry() {
    let c = clock();
    let s1 = s1();
    assert_eq!(c.values(0), Values::from(&v1()));
    assert_eq!(c.values(s1 - 1), Values::from(&v1()));
    assert_eq!(c.values(s1), Values::from(&v2()));
    assert_eq!(c.values(s1).proposer_boost_pct, 30);
    assert_eq!(c.values(s1 - 1).proposer_boost_pct, 40);
}

#[test]
fn the_fault_window_first_day_moves_at_a_day_first_slot() {
    let c = clock();
    let days = u64::from(v1().fault_window_days);
    assert_eq!(days, 5);
    // Day DAY0 + 1's last slot, under 30 s slots, and day DAY0 + 2's first,
    // entry 1's.
    let s1 = s1();
    assert_eq!(c.cycle_day(s1 - 1), DAY0 + 1);
    assert_eq!(c.cycle_day(s1), DAY0 + 2);
    assert_eq!(c.window_first_day(s1 - 1), (DAY0 + 1) - days);
    assert_eq!(c.window_first_day(s1), (DAY0 + 2) - days);
    // Day d leaves the window at the first slot of day d + faultWindowDays
    // + 1, under entry 1's 20 s slots.
    let d = DAY0;
    let leaves = c.slot_at((d + days + 1) * DAY_MS);
    assert_eq!(c.slot_start(leaves), (d + days + 1) * DAY_MS);
    assert_eq!(c.window_first_day(leaves - 1), d);
    assert_eq!(c.window_first_day(leaves), d + 1);
    // Before day faultWindowDays, the window starts at day 0.
    assert_eq!(c.window_first_day(0), DAY0 - days);
}

#[test]
fn a_schedule_check_refuses_is_no_clock() {
    let empty = Schedule::new(Vec::new(), NID);
    assert!(ScheduleClock::new(Arc::new(empty)).is_err());
    // Entry 0 starts at an epoch boundary of its day (3.3 in
    // draft A); a millisecond past T0 is none.
    let off_epoch = Schedule::new(vec![Entry::new(1, v1().params(), 0, T0 + 1)], NID);
    let faults = ScheduleClock::new(Arc::new(off_epoch)).expect_err("not at an epoch boundary");
    assert!(faults.iter().any(|f| f.contains("at an epoch boundary of its day")), "{faults:?}");
}

#[test]
fn entry_0_at_an_epoch_boundary_inside_its_day_runs_from_its_time() {
    // 3.3: entry 0 may start at an epoch boundary of
    // its day, an epoch or more before rosterFixMs. Ten epochs into the day
    // (40 minutes at 30 s slots, 8 an epoch): slot 0 starts there, epochs
    // count from it, and the day's slots run from it to the day's end,
    // where the next day's first slot begins.
    let r = v1();
    let epoch_ms = u64::from(r.slot_ms) * u64::from(r.slots_per_epoch);
    let t0 = T0 + 10 * epoch_ms;
    assert!(t0 - T0 + epoch_ms <= u64::from(r.roster_fix_ms), "an epoch or more before the fix");
    let sched = Schedule::new(vec![Entry::new(1, r.params(), 0, t0)], NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    let c = ScheduleClock::new(Arc::new(sched)).expect("an entry 0 inside its day");
    let slot_ms = u64::from(r.slot_ms);
    assert_eq!((c.slot_at(t0), c.slot_start(0), c.slot_start(1)), (0, t0, t0 + slot_ms));
    assert_eq!(c.slot_at(t0 - 1), 0, "before activation, slot 0");
    let per_epoch = u64::from(r.slots_per_epoch);
    assert_eq!((c.epoch(per_epoch - 1), c.epoch(per_epoch), c.first_slot(1)), (0, 1, per_epoch));
    let left = (DAY_MS - 10 * epoch_ms) / slot_ms;
    assert_eq!(c.slot_at(T0 + DAY_MS), left, "the first day holds the slots from T0 to its end");
    assert_eq!(c.slot_start(left), T0 + DAY_MS);
    assert_eq!((c.cycle_day(0), c.cycle_day(left - 1), c.cycle_day(left)), (DAY0, DAY0, DAY0 + 1));
    assert_eq!(left % per_epoch, 0, "the next day begins an epoch");
}
