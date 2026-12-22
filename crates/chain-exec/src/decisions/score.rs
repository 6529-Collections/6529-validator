//! An entry's score at a result time, and the rank order (P61 1.16, "The
//! score"; main-stage-voting.md 6 and 8).
//!
//! ```text
//! A(x)      = r.integralAt + r.totalAfter x (x - r.t), r the newest EntryHistory record with r.t <= x; 0 if none
//! L > 0:    score = divFloor(A(D) - A(D - L), L)
//! L = 0:    score = totalAfter of the newest record with t < D; 0 if none
//! ```
//!
//! `A(D)`, `A(D - L)` and the L = 0 case are each found by binary search
//! over seq in `[historyFirst, historyNext)`, each record read by its exact
//! key. The answer is the last probe that held, so a search reads no record
//! twice: at most 24 reads below 2^24 records, two searches a scored entry
//! (1.16 prices 25 a search, the probes and the record found again). `A(D)` is read from the history, never from the
//! Entry: the vote scan cuts the votes of a due decision too, appending
//! records at or after D, and a search for `t <= D` never reads them. A
//! record at D holds A(D) as its `integralAt`, so it scores the same.
//!
//! **Rank order:** score descending; then the last increase's time, height
//! and ordinal descending, compared in that order; then entryId ascending
//! as 32 bytes. An entry never raised, (0, 0, 0), loses every tie to one
//! raised. An entry never voted on scores 0 and is a candidate.
//!
//! Every value is an exact integer: A is int128 (an entry needs more than
//! 2^29 votes at `maxVoteAbs` before a total or an integral leaves int128,
//! 1.16 finding 8). A product or difference past int128 is a broken
//! invariant here, never a wrapped value.

use core::cmp::Ordering;

use chain_tx::hash::B32;

use crate::error::ExecError;

/// One EntryHistory record: the entry's total from `t` on, and its
/// integral A(t).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    pub t: u64,
    pub total_after: i128,
    pub integral_at: i128,
}

/// What the score reads of an Entry: its retained history
/// `[history_first, history_next)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct History {
    pub history_first: u32,
    pub history_next: u32,
}

fn overflow() -> ExecError {
    ExecError::Invariant("an entry's score past int128")
}

/// A(x) from record `r` (r.t <= x), 0 with no record.
pub fn a_of(r: Option<&Point>, x: u64) -> Result<i128, ExecError> {
    let Some(r) = r else { return Ok(0) };
    let dt = i128::from(x.checked_sub(r.t).ok_or(ExecError::Invariant("A(x) from a record after x"))?);
    r.total_after.checked_mul(dt).and_then(|v| v.checked_add(r.integral_at)).ok_or_else(overflow)
}

/// The newest record with `t <= x` (`t < x` when `strict`), by binary search
/// over `[first, next)`, reading each probe through `read(seq)`. Returns
/// the record, or `None`, and the reads made. `x` may be below 0 (D - L
/// before the epoch): no record is then at or before it.
pub fn search<F>(first: u32, next: u32, x: i128, strict: bool, mut read: F) -> Result<(Option<Point>, u32), ExecError>
where
    F: FnMut(u32) -> Result<Point, ExecError>,
{
    let (mut lo, mut hi, mut reads) = (first, next, 0u32);
    let mut found = None;
    while lo < hi {
        // No overflow: lo < hi <= 2^32 - 1.
        let mid = lo + (hi - lo) / 2;
        let r = read(mid)?;
        reads += 1;
        let t = i128::from(r.t);
        let holds = if strict { t < x } else { t <= x };
        // The answer is the last probe that held: lo - 1 after it.
        if holds {
            found = Some(r);
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    Ok((found, reads))
}

/// The score of an entry at `d` with time lock `lock`, and the history
/// records read. Records after D, and with L = 0 at D, are never read.
pub fn score<F>(h: &History, d: u64, lock: u64, mut read: F) -> Result<(i128, u32), ExecError>
where
    F: FnMut(u32) -> Result<Point, ExecError>,
{
    let (first, next) = (h.history_first, h.history_next);
    if lock == 0 {
        let (r, reads) = search(first, next, i128::from(d), true, read)?;
        return Ok((r.map_or(0, |r| r.total_after), reads));
    }
    let (at_d, reads_d) = search(first, next, i128::from(d), false, &mut read)?;
    let a_d = a_of(at_d.as_ref(), d)?;
    let from = i128::from(d) - i128::from(lock);
    let (at_from, reads_from) = search(first, next, from, false, &mut read)?;
    // A record found is at or before D - L, so D - L is at least 0.
    let a_from = match at_from {
        Some(r) => a_of(Some(&r), u64::try_from(from).map_err(|_| overflow())?)?,
        None => 0,
    };
    let diff = a_d.checked_sub(a_from).ok_or_else(overflow)?;
    Ok((diff.div_euclid(i128::from(lock)), reads_d + reads_from))
}

/// A candidate of a count, as a Result's winner list holds it (1.16's
/// `Winner`): the entry, its rank (0 until the closing unit), its score and
/// its last increase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Winner {
    pub entry_id: B32,
    pub rank: u8,
    pub score: i128,
    pub last_increase_time: u64,
    pub last_increase_height: u64,
    pub last_increase_index: u32,
}

/// The rank order: `Less` when `a` ranks above `b`.
pub fn rank_order(a: &Winner, b: &Winner) -> Ordering {
    b.score
        .cmp(&a.score)
        .then(b.last_increase_time.cmp(&a.last_increase_time))
        .then(b.last_increase_height.cmp(&a.last_increase_height))
        .then(b.last_increase_index.cmp(&a.last_increase_index))
        .then(a.entry_id.cmp(&b.entry_id))
}

/// Scoring's step: `c` joins the kept list if fewer than `w` are kept or it
/// ranks above the last kept, and the last drops when `w` are kept. The
/// list stays in rank order.
pub fn keep(kept: &mut Vec<Winner>, c: Winner, w: usize) {
    let at = kept.partition_point(|k| rank_order(k, &c) == Ordering::Less);
    if at >= w {
        return;
    }
    kept.insert(at, c);
    kept.truncate(w);
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600_000;

    /// A history as `entry_change` writes it: each change at `t` to
    /// `total`, the integral accumulated from 0.
    fn history(changes: &[(u64, i128)]) -> (Vec<Point>, History) {
        let mut pts: Vec<Point> = Vec::new();
        for &(t, total) in changes {
            let integral_at = pts.last().map_or(0, |p| p.integral_at + p.total_after * i128::from(t - p.t));
            pts.push(Point { t, total_after: total, integral_at });
        }
        let h = History { history_first: 0, history_next: pts.len() as u32 };
        (pts, h)
    }

    fn score_of(changes: &[(u64, i128)], d: u64, lock: u64) -> (i128, u32) {
        let (pts, e) = history(changes);
        score(&e, d, lock, |seq| Ok(pts[seq as usize])).unwrap()
    }

    /// The Main Stage reference's score (main-stage-voting.md 6): the
    /// time-weighted average over [D - L, D], floored, by summing pieces.
    fn by_pieces(changes: &[(u64, i128)], d: u64, lock: u64) -> i128 {
        let from = d - lock;
        let mut sum = 0i128;
        for (i, &(t, total)) in changes.iter().enumerate() {
            let end = changes.get(i + 1).map_or(d, |c| c.0).min(d);
            let start = t.max(from);
            if end > start {
                sum += total * i128::from(end - start);
            }
        }
        sum.div_euclid(i128::from(lock))
    }

    #[test]
    fn the_reference_score_window() {
        // vectors-decisions.json `scoreWindow`: T0 = 1,795,000,000,000,
        // D = T0 + 10 h, L = 4 h. The reads are both searches', A(D)'s and
        // A(D - L)'s.
        let t0 = 1_795_000_000_000u64;
        let (d, l) = (t0 + 10 * HOUR, 4 * HOUR);
        // (changes, score, history reads, score at L = 0)
        type Case<'a> = (&'a [(u64, i128)], i128, u32, i128);
        let cases: [Case<'_>; 5] = [
            (&[(t0 + HOUR, 1_163), (t0 + 8 * HOUR, 572)], 867, 1 + 2, 572),
            (&[(d - l, 700)], 700, 1 + 1, 700),
            (&[(t0 + 2 * HOUR, 300), (d, 900)], 300, 1 + 2, 300),
            (&[(t0 + 7 * HOUR, -50), (t0 + 9 * HOUR, 25)], -19, 1 + 2, 25),
            (&[], 0, 0, 0),
        ];
        for (changes, want, reads, want_l0) in cases {
            assert_eq!(score_of(changes, d, l), (want, reads), "{changes:?}");
            assert_eq!(by_pieces(changes, d, l), want);
            assert_eq!(score_of(changes, d, 0).0, want_l0, "L = 0 {changes:?}");
        }
    }

    #[test]
    fn the_search_finds_the_newest_record_at_or_before() {
        let (pts, e) = history(&[(10, 1), (20, 2), (30, 3), (40, 4)]);
        let find =
            |x: i128, strict| search(e.history_first, e.history_next, x, strict, |s| Ok(pts[s as usize])).unwrap();
        assert_eq!(find(9, false).0, None);
        assert_eq!(find(10, false).0.map(|p| p.t), Some(10));
        assert_eq!(find(10, true).0, None);
        assert_eq!(find(35, false).0.map(|p| p.t), Some(30));
        assert_eq!(find(40, true).0.map(|p| p.t), Some(30));
        assert_eq!(find(99, false).0.map(|p| p.t), Some(40));
        assert_eq!(find(99, false).1, 2, "two probes over four records");
    }

    #[test]
    fn a_pruned_history_scores_the_same() {
        // Records before the window's start but its newest one are never
        // read: dropping them changes nothing.
        let changes: Vec<(u64, i128)> = (0..40).map(|i| (1_000 + 30_000 * i, (i as i128 * 37) % 23 - 7)).collect();
        let (pts, e) = history(&changes);
        let d = 1_000 + 30_000 * 40;
        for lock in [30_000u64, 90_000, 300_000] {
            let full = score(&e, d, lock, |s| Ok(pts[s as usize])).unwrap().0;
            assert_eq!(full, by_pieces(&changes, d, lock));
            let first = pts.iter().rposition(|p| p.t <= d - lock).unwrap() as u32;
            let pruned = History { history_first: first, ..e };
            assert_eq!(score(&pruned, d, lock, |s| Ok(pts[s as usize])).unwrap().0, full);
        }
    }

    #[test]
    fn records_cut_at_d_and_after_score_as_without_them() {
        // The vote scan cuts a due decision's entries too: each cut appends
        // a record at its time, at or after D. A(D) is the newest record
        // with t <= D, so a record at D gives A(D) as its integralAt and
        // records after D are never read; with L = 0 the search is t < D.
        let t0 = 1_795_000_000_000u64;
        let d = t0 + 10 * HOUR;
        let bases: [&[(u64, i128)]; 6] = [
            &[(t0 + HOUR, 1_163), (t0 + 8 * HOUR, 572)],
            &[(d - 4 * HOUR, 700)],
            &[(t0 + 2 * HOUR, 300), (d, 900)],
            &[(t0 + 7 * HOUR, -50), (t0 + 9 * HOUR, 25)],
            &[(d - 1, 40)],
            &[],
        ];
        let cuts: [&[(u64, i128)]; 4] =
            [&[(d, 0)], &[(d + 1, 10)], &[(d, 300), (d + HOUR, 0)], &[(d, -5), (d, 0), (d + 1, 0), (d + 30 * HOUR, 0)]];
        for base in bases {
            for cut in cuts {
                let with: Vec<(u64, i128)> = base.iter().chain(cut.iter()).copied().collect();
                for lock in [0, 1, HOUR, 4 * HOUR, 10 * HOUR, 20 * HOUR] {
                    let (want, got) = (score_of(base, d, lock).0, score_of(&with, d, lock).0);
                    assert_eq!(got, want, "{base:?} cut {cut:?} L {lock}");
                    if lock > 0 && lock <= d {
                        assert_eq!(by_pieces(&with, d, lock), want, "{base:?} cut {cut:?} L {lock}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_search_below_2_24_records_reads_within_its_price() {
        // 1.16's bound: fewer than 2^24 records, so a search probes at most
        // 24 times, within the 25 a search is priced at, and a scored
        // entry within 50.
        let next = (1u32 << 24) - 1;
        let at = |s: u32| -> Result<Point, ExecError> { Ok(Point { t: u64::from(s) * 10, ..Point::default() }) };
        for x in [-1i128, 0, 5, 10, 83_886_075, 167_772_139, 167_772_140, 1 << 40] {
            for strict in [false, true] {
                assert!(search(0, next, x, strict, at).unwrap().1 <= 24, "x {x}");
                assert!(search(1_000, 1_000 + next, x, strict, at).unwrap().1 <= 24, "x {x}");
            }
        }
        let h = History { history_first: 0, history_next: next };
        assert!(score(&h, 167_772_140, 1 << 20, at).unwrap().1 <= 48);
    }

    fn cand(id: u8, score: i128, t: u64, h: u64, i: u32) -> Winner {
        Winner {
            entry_id: [id; 32],
            score,
            last_increase_time: t,
            last_increase_height: h,
            last_increase_index: i,
            ..Winner::default()
        }
    }

    #[test]
    fn ties_break_by_each_part_of_the_last_increase_then_the_id() {
        let order = [
            cand(9, 10, 0, 0, 0),
            cand(5, 5, 7, 3, 2),
            cand(4, 5, 7, 3, 1),
            cand(3, 5, 7, 2, 9),
            cand(2, 5, 6, 9, 9),
            cand(1, 0, 1, 1, 0),
            cand(6, 0, 0, 0, 0),
            cand(8, 0, 0, 0, 0),
        ];
        for w in 1..=order.len() {
            let mut kept = Vec::new();
            // Any arrival order keeps the same list.
            for c in order.iter().rev() {
                keep(&mut kept, *c, w);
            }
            assert_eq!(kept, order[..w].to_vec(), "w {w}");
            let mut kept = Vec::new();
            for c in order.iter() {
                keep(&mut kept, *c, w);
            }
            assert_eq!(kept, order[..w].to_vec(), "w {w}");
        }
    }
}
