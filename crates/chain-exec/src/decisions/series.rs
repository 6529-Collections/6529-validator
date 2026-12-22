//! A decision's result times (P61 1.16, "The series"):
//!
//! ```text
//! D_0 = firstResult,  D_(j+1) = D_j + gaps[j mod m],  m = len(gaps)
//! ```
//!
//! Without `rolling` the series is `D_0` to `D_m`; with it, endless. A
//! non-zero `scheduleEnd` ends it after the last `D_j <= scheduleEnd`.
//!
//! `next_time` is the schedule step's search (RESULT_OPEN_SCHEDULED): the
//! first time of the series after tau, from the occurrence (k, D) just
//! counted. Times not after tau are passed over: no Result, no winners,
//! never counted (C.7, "The count"). A rolling series skips whole cycles
//! by one division, so the loop runs at most m steps whatever the gap
//! between D and tau.
//!
//! The arithmetic is in u128, so no intermediate sum wraps: D is at most
//! tau when the count runs, a gap at most 2^53 - 1 (3.2's bound on
//! `maxGapMs`), and every time the search returns is at most tau plus one
//! gap.

use crate::error::ExecError;

/// The schedule fields of a DecisionConfig the series reads.
#[derive(Clone, Copy, Debug)]
pub struct Schedule<'a> {
    pub first_result: u64,
    pub gaps: &'a [u64],
    pub rolling: bool,
    pub schedule_end: u64,
}

/// The first time of the series after `tau`, from occurrence `k` at time
/// `d`: `(index, time)`, or `None` when the series has none (P61 1.16).
/// An index or time past its record's width (uint32, uint64) is a broken
/// invariant: with gaps of at least `minGapMs` (one hour) it needs
/// hundreds of thousands of years.
pub fn next_time(s: &Schedule<'_>, k: u32, d: u64, tau: u64) -> Result<Option<(u32, u64)>, ExecError> {
    let m = s.gaps.len() as u128;
    if m == 0 {
        return Ok(None);
    }
    let gap = |j: u128| u128::from(s.gaps[(j % m) as usize]);
    let tau = u128::from(tau);
    let mut j = u128::from(k) + 1;
    let mut t = u128::from(d) + gap(u128::from(k));
    if s.rolling && t <= tau {
        let sum: u128 = s.gaps.iter().map(|g| u128::from(*g)).sum();
        if sum == 0 {
            return Err(ExecError::Invariant("a rolling series whose gaps sum to 0"));
        }
        let c = (tau - t) / sum;
        j += c * m;
        t += c * sum;
    }
    let mut steps = 0u128;
    while t <= tau && (s.rolling || j <= m) {
        t += gap(j);
        j += 1;
        steps += 1;
    }
    debug_assert!(steps <= m, "the cycle skip leaves at most m steps");
    if (!s.rolling && j > m) || (s.schedule_end != 0 && t > u128::from(s.schedule_end)) {
        return Ok(None);
    }
    let j = u32::try_from(j).map_err(|_| ExecError::Invariant("an occurrence index past 2^32 - 1"))?;
    let t = u64::try_from(t).map_err(|_| ExecError::Invariant("a result time past 2^64 - 1"))?;
    Ok(Some((j, t)))
}

/// Every time of the series up to `until`, as `(index, time)` pairs: the
/// series written out, for tests and readers (no rule reads it).
pub fn series(s: &Schedule<'_>, until: u64) -> Vec<(u32, u64)> {
    let m = s.gaps.len();
    let mut out = Vec::new();
    let (mut j, mut t) = (0u32, u128::from(s.first_result));
    while t <= u128::from(until) {
        if s.schedule_end != 0 && t > u128::from(s.schedule_end) {
            break;
        }
        out.push((j, t as u64));
        if m == 0 || (!s.rolling && j as usize >= m) {
            break;
        }
        t += u128::from(s.gaps[j as usize % m]);
        j += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: u64 = 3_600_000;
    const DAY: u64 = 86_400_000;
    const T0: u64 = 1_795_000_000_000;
    /// The Main Stage's live schedule (main-stage-voting.md 1): first
    /// result Mon 31 Mar 2025 16:00 UTC, gaps 48 h, 48 h, 72 h, rolling.
    const MS_FIRST: u64 = 1_743_436_800_000;
    const MS_GAPS: [u64; 3] = [172_800_000, 172_800_000, 259_200_000];

    fn sched(first: u64, gaps: &[u64], rolling: bool, end: u64) -> Schedule<'_> {
        Schedule { first_result: first, gaps, rolling, schedule_end: end }
    }

    /// The first time after tau, by walking the whole series.
    fn by_walking(s: &Schedule<'_>, tau: u64) -> Option<(u32, u64)> {
        series(s, tau + 400 * DAY).into_iter().find(|&(_, t)| t > tau)
    }

    /// The reference's settleSchedule cases (vectors-decisions.json, P61
    /// 1.16), each through the search and the walk: the Main Stage's live
    /// series from D_0 straight to a 2026 time (Wed 25 Nov 16:00 passed
    /// over at 16:00:00.001), three gaps rolling, a count closed after two
    /// later times, thirty idle days, a series that ends, and one time.
    #[test]
    fn the_reference_settle_schedule_cases() {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-decisions.json", env!("CARGO_MANIFEST_DIR"));
        let all: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let n = |v: &serde_json::Value| v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"));
        let cases = all["settleSchedule"].as_array().unwrap();
        for c in cases {
            let name = c["name"].as_str().unwrap();
            let gaps: Vec<u64> = c["gaps"].as_array().unwrap().iter().map(n).collect();
            let s = sched(n(&c["firstResult"]), &gaps, c["rolling"].as_bool().unwrap(), n(&c["scheduleEnd"]));
            let (k, d, tau) = (u32::try_from(n(&c["k"])).unwrap(), n(&c["D"]), n(&c["tau"]));
            let want = c["next"].as_array().map(|x| (u32::try_from(n(&x[0])).unwrap(), n(&x[1])));
            assert_eq!(next_time(&s, k, d, tau), Ok(want), "{name}, tau {tau}");
            // The walk from D_0 finds the same time where the series goes on.
            if want.is_some() {
                assert_eq!(by_walking(&s, tau), want, "{name}: the walk");
            }
        }
        assert_eq!(cases.len(), 11);
        // The Main Stage's live series is the vector's first.
        let ms: Vec<u64> = cases[0]["gaps"].as_array().unwrap().iter().map(n).collect();
        assert_eq!((n(&cases[0]["firstResult"]), ms), (MS_FIRST, MS_GAPS.to_vec()));
    }

    #[test]
    fn three_gaps_rolling() {
        let s = sched(T0, &[HOUR, 2 * HOUR, 3 * HOUR], true, 0);
        assert_eq!(next_time(&s, 0, T0, T0 + 1), Ok(Some((1, T0 + HOUR))));
        // A count closed after two later times passes them over.
        assert_eq!(next_time(&s, 0, T0, T0 + 4 * HOUR), Ok(Some((3, T0 + 6 * HOUR))));
        // Thirty idle days: whole cycles skipped by one division.
        let tau = T0 + 7 * HOUR + 30 * DAY;
        let got = next_time(&s, 4, T0 + 7 * HOUR, tau).unwrap();
        assert_eq!(got, by_walking(&s, tau));
        assert_eq!(got, Some((365, T0 + 30 * DAY + 9 * HOUR)));
    }

    #[test]
    fn a_series_that_ends() {
        let fixed = sched(T0, &[HOUR, HOUR], false, 0);
        assert_eq!(next_time(&fixed, 0, T0, T0 + 1), Ok(Some((1, T0 + HOUR))));
        assert_eq!(next_time(&fixed, 0, T0, T0 + 3 * HOUR), Ok(None), "past D_2");
        assert_eq!(next_time(&fixed, 2, T0 + 2 * HOUR, T0 + 2 * HOUR + 1), Ok(None), "after its last");
        let ended = sched(T0, &[HOUR], true, T0 + 2 * HOUR);
        assert_eq!(next_time(&ended, 2, T0 + 2 * HOUR, T0 + 2 * HOUR + 1), Ok(None));
        assert_eq!(next_time(&ended, 1, T0 + HOUR, T0 + HOUR + 1), Ok(Some((2, T0 + 2 * HOUR))), "D_2 is the end");
        let single = sched(T0, &[], false, 0);
        assert_eq!(next_time(&single, 0, T0, T0 + 1), Ok(None));
        assert_eq!(series(&single, T0 + DAY), vec![(0, T0)]);
    }

    #[test]
    fn the_search_agrees_with_the_walk() {
        let gaps = [HOUR, 5 * HOUR, 2 * DAY, 3 * HOUR];
        for rolling in [false, true] {
            for end in [0, T0 + 3 * DAY] {
                let s = sched(T0, &gaps, rolling, end);
                let all = series(&s, T0 + 20 * DAY);
                for (i, &(k, d)) in all.iter().enumerate() {
                    for dt in [0, 1, HOUR - 1, HOUR, 6 * HOUR, 3 * DAY + 7, 11 * DAY] {
                        let tau = d + dt;
                        let want = all[i + 1..].iter().copied().find(|&(_, t)| t > tau);
                        let want = if want.is_none() && rolling && end == 0 { by_walking(&s, tau) } else { want };
                        assert_eq!(next_time(&s, k, d, tau), Ok(want), "rolling {rolling} end {end} k {k} dt {dt}");
                    }
                }
            }
        }
    }
}
