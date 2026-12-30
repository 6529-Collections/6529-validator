//! Cycle identity, cutoff block and whole days (P26 §4).

use std::collections::BTreeMap;

/// Days from 1970-01-01 to the proleptic Gregorian date `y-m-d`
/// (H. Hinnant's `days_from_civil`).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

/// The cycle day number `N` of a legacy upload date `YYYYMMDD` (§4.1): the
/// calendar date of day `N`, whose 00:00 UTC is the boundary `t_N`. The date
/// is exactly eight ASCII digits naming a calendar date on or after
/// 1970-01-01, since P28's `cycleDay` is a `uint32`; anything else has no
/// cycle day, and none is read as another date.
pub fn day_number(yyyymmdd: &str) -> Result<i64, String> {
    if yyyymmdd.len() != 8 || !yyyymmdd.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!("{:?} is not YYYYMMDD", yyyymmdd));
    }
    let y: i64 = yyyymmdd[0..4].parse().unwrap();
    let m: i64 = yyyymmdd[4..6].parse().unwrap();
    let d: i64 = yyyymmdd[6..8].parse().unwrap();
    let month_len = [31, if is_leap(y) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1..=12).contains(&m) || d < 1 || d > month_len[(m - 1) as usize] {
        return Err(format!("{:?} is not a calendar date", yyyymmdd));
    }
    let n = days_from_civil(y, m, d);
    if n < 0 {
        return Err(format!("{:?} is before 1970-01-01: it has no cycle day (P28 cycleDay)", yyyymmdd));
    }
    Ok(n)
}

/// `t_N = N * 86400` (§4.1).
pub fn boundary(n: i64) -> i64 {
    n * 86_400
}

/// The cutoff block (§4.2): the block `b` with `ts(b) < M <= ts(b + 1)`,
/// where `b + 1` (and so `b`) is finalized. `headers` maps block number to
/// header timestamp: every header read for the cycle, along one canonical
/// chain. It need not be contiguous, but it must hold `b` and `b + 1`, and
/// its timestamps must strictly increase with the block number between
/// every two headers, adjacent or not; otherwise there is no cutoff. A
/// header at block `2^64 - 1` has no next block (P28 numbers blocks with
/// `uint64`), so it is never `b`. Returns `(B, T)`.
pub fn cutoff(headers: &BTreeMap<u64, u64>, finalized: u64, m: i64) -> Result<(u64, u64), String> {
    let pairs: Vec<(u64, u64)> = headers.iter().map(|(&b, &t)| (b, t)).collect();
    if let Some(w) = pairs.windows(2).find(|w| w[1].1 <= w[0].1) {
        return Err(format!("header timestamps do not increase from block {} to block {}", w[0].0, w[1].0));
    }
    for (&b, &ts) in headers {
        let next = match b.checked_add(1).and_then(|n| headers.get(&n)) {
            Some(&t) => t,
            None => continue,
        };
        if i128::from(ts) < i128::from(m) && i128::from(m) <= i128::from(next) {
            if b + 1 > finalized {
                return Err(format!("block {} (after the boundary) is not finalized yet", b + 1));
            }
            return Ok((b, ts));
        }
    }
    Err("no header pair straddles the boundary".into())
}

/// `days(a) = (T - a) div DAY` for `a <= T` (§4.3).
pub fn whole_days(t: u64, a: u64, day_s: u64) -> Result<u64, String> {
    if a > t {
        return Err(format!("acquisition time {} is after T = {}", a, t));
    }
    Ok((t - a) / day_s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_number_examples() {
        assert_eq!(day_number("19700101").unwrap(), 0);
        assert_eq!(day_number("20261011").unwrap(), 20_737);
        assert_eq!(boundary(20_737), 1_791_676_800);
        assert_eq!(day_number("20240229").unwrap() + 1, day_number("20240301").unwrap());
        assert!(day_number("20230229").is_err());
        assert!(day_number("2026101").is_err());
        for bad in ["20261032", "20261100", "202610111", "2026-10-11", "2026101a", "19691231", "00000101"] {
            assert!(day_number(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn cutoff_at_the_top_block() {
        let m = boundary(day_number("20261011").unwrap());
        let top = u64::MAX;
        // a straddling pair below the top block
        let ok: BTreeMap<u64, u64> = [(top - 1, m as u64 - 5), (top, m as u64 + 7)].into_iter().collect();
        assert_eq!(cutoff(&ok, top, m), Ok((top - 1, m as u64 - 5)));
        // no pair straddles, and the search reaches block 2^64 - 1: no cutoff, no overflow
        let none: BTreeMap<u64, u64> = [(top - 1, m as u64 - 20), (top, m as u64 - 8)].into_iter().collect();
        assert!(cutoff(&none, top, m).is_err());
    }

    /// Header timestamps are unsigned 64-bit: one of `2^63` or more is after
    /// the boundary, not before it.
    #[test]
    fn cutoff_reads_timestamps_as_unsigned() {
        let m = boundary(1);
        for next in [i64::MAX as u64, 1 << 63, u64::MAX] {
            let headers: BTreeMap<u64, u64> = [(0, 0), (1, next)].into_iter().collect();
            assert_eq!(cutoff(&headers, 1, m), Ok((0, 0)), "{}", next);
        }
        // both headers are after the boundary: no cutoff
        let after: BTreeMap<u64, u64> = [(0, 1 << 63), (1, u64::MAX)].into_iter().collect();
        assert!(cutoff(&after, 1, m).is_err());
    }

    #[test]
    fn whole_day_boundaries() {
        assert_eq!(whole_days(1_791_676_787, 1_791_590_387, 86_400).unwrap(), 1);
        assert_eq!(whole_days(1_791_676_787, 1_791_590_388, 86_400).unwrap(), 0);
        assert!(whole_days(10, 11, 86_400).is_err());
    }
}
