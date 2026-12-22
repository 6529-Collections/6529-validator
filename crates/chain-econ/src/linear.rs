//! Linear vesting, 7.4 under `vestRule` 2 (D181, rule version 3): each
//! amount that enters an unvested balance, or FORFEIT_POOL, releases
//! `floor(x / d)` on each of the `d - 1` days after the day it entered and
//! everything it has left on day `N + d`, the rounding remainder with it
//! (the draft rules; the reference's
//! `settle.entry_of` to `settle.schedule`). `d` is `vestDivisor`, 90 in
//! rule version 3's entry.
//!
//! A bucket keeps its amounts as VestEntries, one entry a day it took
//! something, and FORFEIT_POOL keeps ForfeitEntries of the same shape
//! (the draft rules):
//!
//! ```text
//! VestEntry = (uint32 day, uint128 part, uint128 left)
//! an amount x that enters on day N:  the entry (N, floor(x / d), x), or added
//!                                    to day N's entry, part to part, left to left
//! entry (N, p, l) releases on day t: p when N < t < N + d; l when t = N + d
//! ```
//!
//! These are pure functions over a list of entries; the caller reads and
//! writes the records. Nothing here knows the day A that rule version 3
//! activates or rule version 1's release before it: the settle's segments
//! and the pool's start are `daily`'s.
//!
//! Assumptions, held by the callers and checked by `Linear::check`:
//! - a list is strictly ascending by day, every entry's `left` above 0 and
//!   its `part` at most its `left`;
//! - after a settle through day `t`, a bucket's entries are of the days
//!   `t - d + 1` to `t`, so at most `d`, never more than 90 (the draft rules
//!   lines 46998-47002); ForfeitEntries the same after a
//!   walk's start through its last day;
//! - every amount is below the supply cap, 2.1e28 base units, under 2^95,
//!   so no sum here passes u128. A sum that would is refused (`Overflow`)
//!   rather than wrapped, and a list past 90 entries or out of order is
//!   refused (`InvalidRecord`): no state the rules make reaches either, so
//!   a node that finds one has a fault of its own and halts, as chain-exec's
//!   `econ` maps `InvalidRecord` to its invariant error.

use crate::Error;

/// The most entries a VestEntries or ForfeitEntries list holds: its CE
/// maximum, `list<VestEntry> (<= 90)` (the draft rules in
/// draft A).
pub const MAX_VEST_ENTRIES: usize = 90;

/// The largest `vestDivisor` under `vestRule` 2 (3.2): 90, the most entries
/// a list holds, since a bucket's live entries are of its last `d` days.
pub const MAX_LINEAR_DIVISOR: u16 = 90;

/// A full list's value size: 90 entries of 36 bytes with the list's
/// header, 3,248 bytes, within 4.1's 4,096 (vector `linearVesting`,
/// `recordShape`). The settle prices a VestEntries read at this size
/// (`daily::work`).
pub const VEST_RECORD_BYTES: u32 = 3_248;

/// One amount's schedule: the day it entered, its part a day,
/// `floor(x / d)`, and what it has left to release.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VestEntry {
    pub day: u32,
    pub part: u128,
    pub left: u128,
}

/// `vestDivisor` under `vestRule` 2: from 1 to 90 (3.2), fixed once
/// `vestRule` is 2, since live entries were cut into parts of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Linear {
    divisor: u32,
}

impl Linear {
    /// Rule version 3's entry's divisor: 90.
    pub const V3: Linear = Linear { divisor: 90 };

    /// A rule set's `vestDivisor` under `vestRule` 2: refused outside 1 to
    /// 90, as 3.2 refuses it.
    pub fn new(divisor: u16) -> Result<Linear, Error> {
        if divisor == 0 || divisor > MAX_LINEAR_DIVISOR {
            return Err(Error::InvalidRules("vestDivisor from 1 to 90 under vestRule 2"));
        }
        Ok(Linear { divisor: divisor.into() })
    }

    pub fn divisor(&self) -> u32 {
        self.divisor
    }

    /// An amount that entered on `day` (`settle.entry_of`): its part a day,
    /// `floor(amount / d)`, and all of it left. An amount below `d` base
    /// units has a part of 0 and releases whole on its last day.
    pub fn entry_of(&self, day: u32, amount: u128) -> VestEntry {
        VestEntry { day, part: amount / u128::from(self.divisor), left: amount }
    }

    /// What entry `e` releases over the days `lo` to `hi`
    /// (`settle.entry_release`): its part on each day from `e.day + 1` to
    /// `e.day + d - 1` in the range, and everything it has left once its
    /// last day, `e.day + d`, is in the range or behind it. A lone day is
    /// `lo == hi`; an empty range releases nothing.
    ///
    /// Days are taken in u64, so a day near `u32::MAX` plus `d` does not
    /// wrap. A `part x days` past u128 is above any `left`, so it releases
    /// `left`, as the unbounded product would.
    pub fn entry_release(&self, e: &VestEntry, lo: u32, hi: u32) -> u128 {
        if hi < lo {
            return 0;
        }
        let (lo, hi) = (u64::from(lo), u64::from(hi));
        let last = u64::from(e.day) + u64::from(self.divisor);
        if last <= hi {
            return e.left;
        }
        let (from, to) = (lo.max(u64::from(e.day) + 1), hi.min(last - 1));
        if to < from {
            return 0;
        }
        e.part.checked_mul(u128::from(to - from + 1)).map_or(e.left, |p| e.left.min(p))
    }

    /// 7.4's linear release over the days `lo` to `hi`
    /// (`settle.vest_range`): what the entries release, and the entries
    /// with something left, in their order. One step over a run of days
    /// releases exactly what the days one at a time release (7.4, "Days in
    /// one step"), so it has no closed form's bound. `Overflow` only for
    /// entries whose `left` sums past u128, which no list within the supply
    /// cap holds.
    pub fn vest_range(&self, entries: &[VestEntry], lo: u32, hi: u32) -> Result<(u128, Vec<VestEntry>), Error> {
        let mut released = 0u128;
        let mut out = Vec::with_capacity(entries.len());
        for e in entries {
            let x = self.entry_release(e, lo, hi);
            released = released.checked_add(x).ok_or(Error::Overflow)?;
            if x < e.left {
                out.push(VestEntry { left: e.left - x, ..*e });
            }
        }
        Ok((released, out))
    }

    /// An amount entering on `day` (`settle.add_entry`): a new entry, or
    /// added to that day's, part to part and left to left; the list stays
    /// ascending by day. An amount of 0 changes nothing. Refused
    /// (`InvalidRecord`) when `entries` is not strictly ascending or the
    /// result would hold more than 90 entries.
    pub fn add_entry(&self, entries: &[VestEntry], day: u32, amount: u128) -> Result<Vec<VestEntry>, Error> {
        ascending(entries)?;
        let mut out = entries.to_vec();
        if amount == 0 {
            return Ok(out);
        }
        let new = self.entry_of(day, amount);
        match out.binary_search_by_key(&day, |e| e.day) {
            Ok(i) => {
                let e = &mut out[i];
                e.part = e.part.checked_add(new.part).ok_or(Error::Overflow)?;
                e.left = e.left.checked_add(new.left).ok_or(Error::Overflow)?;
            }
            Err(i) => out.insert(i, new),
        }
        within_max(out)
    }

    /// An unvested balance's amounts (`settle.schedule`): its entries, and
    /// what `unvested` holds beyond their `left`, unscheduled, as one more
    /// amount entering on `day`. Unscheduled is the balance rule version 1
    /// left when rule version 3 activated, entered on the day before the
    /// bucket's first linear day (the transition), or what a fold moved from
    /// a bucket that had not yet settled under it; for FORFEIT_POOL, the
    /// forfeits and the returns no key took since the last walk began,
    /// entered on the day before the walk's first day, or on A - 1 for a
    /// walk that starts before A (`daily::start_walk`). Refused
    /// (`InvalidRecord`) when `unvested` is below the entries' `left`, which
    /// no settle leaves.
    pub fn schedule(&self, entries: &[VestEntry], unvested: u128, day: u32) -> Result<Vec<VestEntry>, Error> {
        let held = entries_left(entries)?;
        let extra = unvested.checked_sub(held).ok_or(Error::InvalidRecord)?;
        self.add_entry(entries, day, extra)
    }

    /// The invariant of a list settled through day `through` (7.4), which
    /// chain-exec's consensus invariant check holds: at most 90 entries,
    /// strictly ascending by day, each of the days `through - d + 1` to
    /// `through`, its `left` above 0 and its `part` at most its `left`. A
    /// bucket's list is settled through its Bucket's `cycle`, ForfeitEntries
    /// through the last day of the walk whose start wrote it.
    /// `InvalidRecord` when it fails.
    ///
    /// `part <= left` holds for every live entry: an amount `x` has `left =
    /// x - k x part` after `k` of its at most `d - 1` part days, and `x >=
    /// d x part`, so `left >= (d - k) x part`; sums of such entries, by a
    /// merge or an add on the same day, keep it.
    pub fn check(&self, entries: &[VestEntry], through: u32) -> Result<(), Error> {
        if entries.len() > MAX_VEST_ENTRIES {
            return Err(Error::InvalidRecord);
        }
        ascending(entries)?;
        let through = u64::from(through);
        for e in entries {
            let day = u64::from(e.day);
            if day > through || day + u64::from(self.divisor) <= through || e.left == 0 || e.part > e.left {
                return Err(Error::InvalidRecord);
            }
        }
        Ok(())
    }
}

/// A fold's entries into its destination's (`settle.merge_entries`, 7.4's
/// "Folds"): day by day, part to part and left to left, ascending by day.
/// Both lists are settled through the same day, so the merged list holds
/// the same days and releases exactly what the two would apart. Refused
/// (`InvalidRecord`) when either list is not strictly ascending or the
/// result would hold more than 90 entries.
pub fn merge_entries(dst: &[VestEntry], src: &[VestEntry]) -> Result<Vec<VestEntry>, Error> {
    ascending(dst)?;
    ascending(src)?;
    let mut out = Vec::with_capacity(dst.len() + src.len());
    let (mut i, mut j) = (0, 0);
    loop {
        let next = match (dst.get(i), src.get(j)) {
            (None, None) => break,
            (Some(a), Some(b)) if a.day == b.day => {
                i += 1;
                j += 1;
                VestEntry {
                    day: a.day,
                    part: a.part.checked_add(b.part).ok_or(Error::Overflow)?,
                    left: a.left.checked_add(b.left).ok_or(Error::Overflow)?,
                }
            }
            (Some(a), Some(b)) if a.day < b.day => {
                i += 1;
                *a
            }
            (Some(a), None) => {
                i += 1;
                *a
            }
            (_, Some(b)) => {
                j += 1;
                *b
            }
        };
        out.push(next);
    }
    within_max(out)
}

/// What the entries have left to release (`settle.entries_left`): after a
/// settle, the bucket's UNVESTED balance (7.4: "after each settle a
/// bucket's `U` equals its entries' `left`").
pub fn entries_left(entries: &[VestEntry]) -> Result<u128, Error> {
    entries.iter().try_fold(0u128, |t, e| t.checked_add(e.left).ok_or(Error::Overflow))
}

/// Strictly ascending by day, so no day has two entries.
fn ascending(entries: &[VestEntry]) -> Result<(), Error> {
    if entries.windows(2).all(|w| w[0].day < w[1].day) {
        Ok(())
    } else {
        Err(Error::InvalidRecord)
    }
}

fn within_max(entries: Vec<VestEntry>) -> Result<Vec<VestEntry>, Error> {
    if entries.len() > MAX_VEST_ENTRIES {
        return Err(Error::InvalidRecord);
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    const E18: u128 = 1_000_000_000_000_000_000;
    const D: Linear = Linear::V3;

    /// Each day's release from `lo` to `hi`, one day at a time.
    fn days(l: &Linear, entries: &[VestEntry], lo: u32, hi: u32) -> (Vec<u128>, Vec<VestEntry>) {
        let mut e = entries.to_vec();
        let mut out = Vec::new();
        for t in lo..=hi {
            let (r, rest) = l.vest_range(&e, t, t).unwrap();
            out.push(r);
            e = rest;
        }
        (out, e)
    }

    #[test]
    fn the_divisor_is_one_to_ninety() {
        assert_eq!(Linear::new(0), Err(Error::InvalidRules("vestDivisor from 1 to 90 under vestRule 2")));
        assert_eq!(Linear::new(91), Err(Error::InvalidRules("vestDivisor from 1 to 90 under vestRule 2")));
        assert_eq!(Linear::new(1).map(|l| l.divisor()), Ok(1));
        assert_eq!(Linear::new(90), Ok(Linear::V3));
        assert_eq!(MAX_LINEAR_DIVISOR as usize, MAX_VEST_ENTRIES);
    }

    #[test]
    fn one_amount_over_ninety_days() {
        // 1,000 coins and 89 base units on day 0: nothing on day 0, the part
        // on days 1 to 89, the part and the remainder on day 90, nothing on
        // day 91 (vector oneAward).
        let a = 1_000 * E18 + 89;
        let (r, left) = days(&D, &[D.entry_of(0, a)], 0, 91);
        let part = a / 90;
        assert_eq!(r[0], 0);
        assert!(r[1..90].iter().all(|x| *x == part));
        assert_eq!((r[90], r[91]), (a - 89 * part, 0));
        assert_eq!(r.iter().sum::<u128>(), a);
        assert!(left.is_empty());
    }

    #[test]
    fn a_range_is_its_days() {
        let e = [D.entry_of(10, 7 * E18 + 45), D.entry_of(40, 89), D.entry_of(41, 3 * E18)];
        for (lo, hi) in [(10, 10), (11, 99), (11, 100), (11, 101), (50, 129), (90, 200), (131, 131), (0, 5)] {
            let (r, left) = days(&D, &e, lo, hi);
            assert_eq!(D.vest_range(&e, lo, hi).unwrap(), (r.iter().sum(), left), "{lo} to {hi}");
        }
        // An empty range releases nothing; past an entry's last day it
        // releases all it has left. An empty range past it too releases
        // nothing.
        assert_eq!(D.vest_range(&e, 20, 19).unwrap(), (0, e.to_vec()));
        let past = D.entry_of(0, 900);
        assert_eq!(D.vest_range(&[past], 200, 199), Ok((0, vec![past])));
        assert_eq!(D.entry_release(&e[0], 105, 120), e[0].left);
    }

    #[test]
    fn small_divisors() {
        // d = 1: everything on the next day. d = 3: two parts, then the rest.
        let one = Linear::new(1).unwrap();
        assert_eq!(days(&one, &[one.entry_of(5, 7)], 5, 7).0, vec![0, 7, 0]);
        let three = Linear::new(3).unwrap();
        assert_eq!(days(&three, &[three.entry_of(5, 11)], 5, 9).0, vec![0, 3, 3, 5, 0]);
    }

    #[test]
    fn far_days_do_not_wrap() {
        let e = D.entry_of(u32::MAX - 10, 900);
        assert_eq!(D.entry_release(&e, u32::MAX - 9, u32::MAX), 100);
        assert_eq!(D.vest_range(&[e], u32::MAX, u32::MAX).unwrap().0, 10);
        // A part past u128 against any day count still gives `left`.
        let big = VestEntry { day: 0, part: u128::MAX, left: u128::MAX };
        assert_eq!(D.entry_release(&big, 1, 89), u128::MAX);
    }

    #[test]
    fn adding_and_scheduling() {
        let e = D.add_entry(&[], 7, 900).unwrap();
        assert_eq!(e, vec![VestEntry { day: 7, part: 10, left: 900 }]);
        assert_eq!(D.add_entry(&e, 7, 0).unwrap(), e);
        // An amount of 0 on a day with no entry adds none either: an entry
        // with a left of 0 is one `check` refuses, and a settle's last award
        // day of 0 would otherwise leave it in the bucket's list.
        assert_eq!(D.add_entry(&e, 8, 0).unwrap(), e);
        assert_eq!(D.add_entry(&[], 8, 0).unwrap(), vec![]);
        // The same day adds part to part and left to left; another day
        // goes in its place.
        let e = D.add_entry(&e, 7, 95).unwrap();
        assert_eq!(e, vec![VestEntry { day: 7, part: 11, left: 995 }]);
        // Each amount keeps its own part: two of 89 on one day have a part
        // of 0 and release whole on their last day, not 1 a day.
        let small = D.add_entry(&D.add_entry(&[], 3, 89).unwrap(), 3, 89).unwrap();
        assert_eq!(small, vec![VestEntry { day: 3, part: 0, left: 178 }]);
        let e = D.add_entry(&e, 5, 180).unwrap();
        let e = D.add_entry(&e, 9, 1).unwrap();
        assert_eq!(e.iter().map(|x| x.day).collect::<Vec<_>>(), vec![5, 7, 9]);
        // schedule enters what the balance holds beyond the entries.
        assert_eq!(D.schedule(&e, 1_176, 9).unwrap(), e);
        assert_eq!(D.schedule(&e, 1_266, 9).unwrap()[2], VestEntry { day: 9, part: 1, left: 91 });
        assert_eq!(D.schedule(&e, 1_175, 9), Err(Error::InvalidRecord));
        // Out of order is refused, and so is a 91st entry.
        let back = [e[1], e[0]];
        assert_eq!(D.add_entry(&back, 1, 1), Err(Error::InvalidRecord));
        let full: Vec<VestEntry> = (0..90).map(|t| D.entry_of(t, 1_000)).collect();
        assert_eq!(D.add_entry(&full, 90, 1), Err(Error::InvalidRecord));
        assert_eq!(D.add_entry(&full, 89, 1).map(|x| x.len()), Ok(90));
        let top = [VestEntry { day: 0, part: 0, left: u128::MAX }];
        assert_eq!(D.add_entry(&top, 0, 1), Err(Error::Overflow));
    }

    #[test]
    fn merging() {
        let a = [D.entry_of(10, 900), D.entry_of(12, 450)];
        let b = [D.entry_of(10, 30), D.entry_of(11, 3), D.entry_of(13, 270)];
        let m = merge_entries(&a, &b).unwrap();
        assert_eq!(
            m.iter().map(|x| (x.day, x.part, x.left)).collect::<Vec<_>>(),
            vec![(10, 10, 930), (11, 0, 3), (12, 5, 450), (13, 3, 270)]
        );
        assert_eq!(merge_entries(&[], &b).unwrap(), b.to_vec());
        assert_eq!(merge_entries(&a, &[]).unwrap(), a.to_vec());
        // Released apart and together alike, day by day.
        let (mr, ml) = days(&D, &m, 11, 110);
        let (ar, _) = days(&D, &a, 11, 110);
        let (br, _) = days(&D, &b, 11, 110);
        assert_eq!(mr, ar.iter().zip(&br).map(|(x, y)| x + y).collect::<Vec<_>>());
        assert!(ml.is_empty());
        assert_eq!(merge_entries(&[a[1], a[0]], &b), Err(Error::InvalidRecord));
        assert_eq!(merge_entries(&a, &[b[1], b[0]]), Err(Error::InvalidRecord));
        // A same-day merge past u128, left or part, is refused, never wrapped
        // or saturated.
        let top = |part: u128, left: u128| [VestEntry { day: 10, part, left }];
        assert_eq!(merge_entries(&top(0, u128::MAX), &top(0, 1)), Err(Error::Overflow));
        assert_eq!(merge_entries(&top(u128::MAX, u128::MAX), &top(1, 0)), Err(Error::Overflow));
        let evens: Vec<VestEntry> = (0..46).map(|t| D.entry_of(2 * t, 9)).collect();
        let odds: Vec<VestEntry> = (0..45).map(|t| D.entry_of(2 * t + 1, 9)).collect();
        assert_eq!(merge_entries(&evens, &odds), Err(Error::InvalidRecord));
        assert_eq!(merge_entries(&evens[1..], &odds).map(|x| x.len()), Ok(90));
    }

    #[test]
    fn the_invariant() {
        let e: Vec<VestEntry> = (11..=100).map(|t| D.entry_of(t, 1_000 + u128::from(t))).collect();
        assert_eq!(D.check(&e, 100), Ok(()));
        // Day 10's entry would have released everything by day 100; day
        // 101's is not yet in a list settled through 100.
        assert_eq!(D.check(&e, 101), Err(Error::InvalidRecord));
        assert_eq!(D.check(&e, 99), Err(Error::InvalidRecord));
        assert_eq!(D.check(&[], 0), Ok(()));
        let zero = [VestEntry { day: 5, part: 0, left: 0 }];
        assert_eq!(D.check(&zero, 5), Err(Error::InvalidRecord));
        let over = [VestEntry { day: 5, part: 3, left: 2 }];
        assert_eq!(D.check(&over, 5), Err(Error::InvalidRecord));
        let twice = [D.entry_of(5, 9), D.entry_of(5, 9)];
        assert_eq!(D.check(&twice, 5), Err(Error::InvalidRecord));
        assert_eq!(entries_left(&e), Ok((11..=100u32).map(|t| 1_000 + u128::from(t)).sum()));
        let top = [VestEntry { day: 0, part: 0, left: u128::MAX }, VestEntry { day: 1, part: 0, left: 1 }];
        assert_eq!(entries_left(&top), Err(Error::Overflow));
        assert_eq!(D.vest_range(&top, 0, 0).map(|x| x.0), Ok(0));
        assert_eq!(D.vest_range(&top, 200, 200), Err(Error::Overflow));
    }
}
