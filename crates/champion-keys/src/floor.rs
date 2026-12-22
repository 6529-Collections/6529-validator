//! The floor of key creation: the fewest seats that must finish an attempt
//! for its key to count.
//!
//! Every attempt runs on the seats drawn for the term, and a seat that is
//! silent sits out that attempt only. A high floor gives a key whose seats
//! mostly hold pieces, which is what signing needs; a floor that never came
//! down would let a group that holds back keep key creation from ending.
//! So the floor steps down with the time since key creation began, and it
//! never comes down to the threshold alone. Past the cap, with no key, the
//! champion counts as frozen and the seats are drawn again, and again at
//! each redraw interval while no key lands.
//!
//! The schedule is the design's, in [`SCHEDULE`], and only there: the
//! service and the tests read it from here, so a change is one edit.

/// One step of a schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Hours after key creation began (the switch window's opening).
    pub from_hours: u32,
    /// The floor, in seats of a committee of [`Schedule::seats`].
    pub floor: u16,
}

/// The floor's schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Schedule {
    /// The committee size the floors are written for. A committee of
    /// another size takes them in proportion ([`Schedule::scaled`]).
    pub seats: u16,
    /// The wait, in milliseconds, the hours are written for: the design's
    /// 30 minutes. Key creation reads the schedule at this wait on every
    /// network, so its hours are hours of the chain's time
    /// ([`crate::lists::floor_at_start`]).
    pub wait_ms: u64,
    /// The steps, hours ascending and floors descending, the first from
    /// hour 0.
    pub steps: &'static [Step],
    /// Hours after key creation began from which, with no key, the
    /// champion counts as frozen and the seats are drawn again.
    pub cap_hours: u32,
    /// Hours between new draws past the cap while no key lands.
    pub redraw_hours: u32,
}

/// The design's schedule.
pub const SCHEDULE: Schedule = Schedule {
    seats: 128,
    wait_ms: 30 * 60 * 1000,
    steps: &[
        Step { from_hours: 0, floor: 124 },
        Step { from_hours: 24, floor: 116 },
        Step { from_hours: 48, floor: 108 },
        Step { from_hours: 72, floor: 100 },
        Step { from_hours: 120, floor: 94 },
        Step { from_hours: 168, floor: 90 },
    ],
    cap_hours: 240,
    redraw_hours: 24,
};

const HOUR_MS: u128 = 3_600_000;

impl Schedule {
    /// The milliseconds, on a committee's clock with waits of `wait_ms`, at
    /// which `hours` of the schedule fall.
    pub fn ms(&self, hours: u32, wait_ms: u64) -> u64 {
        let ms = u128::from(hours) * HOUR_MS * u128::from(wait_ms) / u128::from(self.wait_ms.max(1));
        u64::try_from(ms).unwrap_or(u64::MAX)
    }

    /// A floor of the schedule for a committee of `seats` with `threshold`:
    /// in proportion to the schedule's committee, rounded up, at least one
    /// seat above the threshold and at most the seats. A committee needs
    /// more seats than its threshold; where it has none, this is the seats.
    pub fn scaled(&self, floor: u16, seats: u16, threshold: u16) -> u16 {
        let f = (u32::from(floor) * u32::from(seats)).div_ceil(u32::from(self.seats.max(1)));
        let f = f.max(u32::from(threshold) + 1).min(u32::from(seats));
        u16::try_from(f).unwrap_or(seats)
    }

    /// The step in force `elapsed_ms` after key creation began, on a clock
    /// with waits of `wait_ms`.
    pub fn step_at(&self, elapsed_ms: u64, wait_ms: u64) -> Option<Step> {
        self.steps.iter().rev().find(|s| elapsed_ms >= self.ms(s.from_hours, wait_ms)).copied()
    }

    /// The floor in force `elapsed_ms` after key creation began, for a
    /// committee of `seats` with `threshold` and waits of `wait_ms`.
    pub fn floor_at(&self, elapsed_ms: u64, seats: u16, threshold: u16, wait_ms: u64) -> u16 {
        let floor = self.step_at(elapsed_ms, wait_ms).map_or(self.seats, |s| s.floor);
        self.scaled(floor, seats, threshold)
    }

    /// The new draws due `elapsed_ms` after key creation began: none before
    /// the cap, one from it, and one more at each redraw interval after.
    pub fn draws_due(&self, elapsed_ms: u64, wait_ms: u64) -> u32 {
        let cap = self.ms(self.cap_hours, wait_ms);
        if elapsed_ms < cap {
            return 0;
        }
        let every = self.ms(self.redraw_hours, wait_ms).max(1);
        u32::try_from((elapsed_ms - cap) / every).unwrap_or(u32::MAX).saturating_add(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seats::threshold_for;

    #[test]
    fn the_schedule_is_well_formed() {
        let s = &SCHEDULE;
        assert_eq!(s.steps.first().map(|f| f.from_hours), Some(0), "a floor from the start");
        for w in s.steps.windows(2) {
            assert!(w[0].from_hours < w[1].from_hours && w[0].floor > w[1].floor, "{w:?}");
        }
        assert!(s.steps.iter().all(|st| st.floor <= s.seats && st.from_hours < s.cap_hours));
        assert!(s.redraw_hours > 0);
    }

    /// At the size it is written for, each floor stands as written, above
    /// the threshold.
    #[test]
    fn the_design_committee_takes_each_floor_as_written() {
        let s = &SCHEDULE;
        let t = threshold_for(s.seats);
        for st in s.steps {
            assert_eq!(s.scaled(st.floor, s.seats, t), st.floor);
            assert!(st.floor > t, "{st:?}: at or below the threshold {t}");
        }
    }

    #[test]
    fn each_step_takes_over_at_its_hour() {
        let s = &SCHEDULE;
        let t = threshold_for(s.seats);
        assert_eq!(s.ms(1, s.wait_ms), 3_600_000);
        for (i, st) in s.steps.iter().enumerate() {
            let at = s.ms(st.from_hours, s.wait_ms);
            assert_eq!(s.floor_at(at, s.seats, t, s.wait_ms), st.floor);
            if let Some(before) = i.checked_sub(1).map(|j| s.steps[j]) {
                assert_eq!(s.floor_at(at - 1, s.seats, t, s.wait_ms), before.floor);
            }
        }
        let last = s.steps[s.steps.len() - 1];
        assert_eq!(s.floor_at(u64::MAX, s.seats, t, s.wait_ms), last.floor);
    }

    /// A devnet's waits of 2 minutes for the design's 30 run every hour of
    /// the schedule 15 times faster.
    #[test]
    fn shorter_waits_run_the_schedule_faster_in_proportion() {
        let s = &SCHEDULE;
        let fast = s.wait_ms / 15;
        for st in s.steps {
            assert_eq!(s.ms(st.from_hours, fast) * 15, s.ms(st.from_hours, s.wait_ms));
        }
        assert_eq!(s.ms(s.cap_hours, fast) * 15, s.ms(s.cap_hours, s.wait_ms));
    }

    /// Smaller and larger committees take each floor in proportion, and
    /// never at the threshold alone.
    #[test]
    fn every_committee_keeps_a_seat_above_the_threshold() {
        let s = &SCHEDULE;
        for seats in 4..=s.seats * 2 {
            let t = threshold_for(seats);
            for st in s.steps {
                let f = s.scaled(st.floor, seats, t);
                assert!(f > t && f <= seats, "{seats} seats, threshold {t}, {st:?}: floor {f}");
            }
        }
    }

    #[test]
    fn new_draws_come_at_the_cap_and_each_interval_after() {
        let s = &SCHEDULE;
        let cap = s.ms(s.cap_hours, s.wait_ms);
        let every = s.ms(s.redraw_hours, s.wait_ms);
        assert_eq!(s.draws_due(cap - 1, s.wait_ms), 0);
        assert_eq!(s.draws_due(cap, s.wait_ms), 1);
        assert_eq!(s.draws_due(cap + every - 1, s.wait_ms), 1);
        assert_eq!(s.draws_due(cap + every, s.wait_ms), 2);
    }
}
