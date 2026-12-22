//! P26 §4: cycle identity, the cutoff block and whole days.

use core::fmt;

/// Seconds per day; also P26 §10's `day_s` in `tdh-v1.4`.
pub const DAY: u64 = 86_400;

/// Days from 1970-01-01 to a proleptic Gregorian date (Howard Hinnant's
/// `days_from_civil`).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The cycle day `N` of a legacy upload date `YYYYMMDD` (P26 §4.1).
pub fn cycle_day_from_yyyymmdd(date: &str) -> Option<u32> {
    if date.len() != 8 || !date.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let year: i64 = date[0..4].parse().ok()?;
    let month: u32 = date[4..6].parse().ok()?;
    let day: u32 = date[6..8].parse().ok()?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > days_in_month {
        return None;
    }
    u32::try_from(days_from_civil(year, month, day)).ok()
}

/// The boundary `t_N = N * 86400` that closes cycle `N`.
pub fn boundary(cycle_day: u32) -> u64 {
    u64::from(cycle_day) * DAY
}

/// Why a header set yields no cutoff yet, or none at all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CutoffError {
    /// Header timestamps do not strictly increase with the block number.
    NonIncreasingTimestamps { block: u64 },
    /// No pair `b, b + 1` straddles the boundary in the headers given.
    NoStraddle,
    /// `b + 1` is not finalized yet.
    NotFinal { next: u64, finalized: u64 },
}

impl fmt::Display for CutoffError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CutoffError::NonIncreasingTimestamps { block } => {
                write!(f, "header timestamps do not increase at block {block}")
            }
            CutoffError::NoStraddle => write!(f, "no block b with ts(b) < t_N <= ts(b + 1) in the headers"),
            CutoffError::NotFinal { next, finalized } => {
                write!(f, "block {next} is not finalized (finalized head {finalized})")
            }
        }
    }
}

/// P26 §4.2: `B` is the block `b` with `ts(b) < M <= ts(b + 1)`, both on the
/// finalized chain. `headers` maps block numbers of one chain to their
/// timestamps; `finalized` is the highest finalized block number.
/// Returns `(B, T)`.
pub fn find_cutoff(headers: &[(u64, u64)], finalized: u64, boundary: u64) -> Result<(u64, u64), CutoffError> {
    let mut h = headers.to_vec();
    h.sort();
    for w in h.windows(2) {
        if w[0].0 == w[1].0 || w[1].1 <= w[0].1 {
            return Err(CutoffError::NonIncreasingTimestamps { block: w[1].0 });
        }
    }
    for w in h.windows(2) {
        let ((b, tb), (next, tn)) = (w[0], w[1]);
        if next == b + 1 && tb < boundary && boundary <= tn {
            if next > finalized {
                return Err(CutoffError::NotFinal { next, finalized });
            }
            return Ok((b, tb));
        }
    }
    Err(CutoffError::NoStraddle)
}

/// `days(a) = (T - a) div day_s` for an acquisition timestamp `a <= T` (P26 §4.3).
pub fn whole_days(t: u64, acquired: u64, day_s: u64) -> u64 {
    assert!(acquired <= t, "acquisition after the cutoff");
    (t - acquired) / day_s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_numbers() {
        assert_eq!(cycle_day_from_yyyymmdd("19700101"), Some(0));
        assert_eq!(cycle_day_from_yyyymmdd("20261011"), Some(20_737));
        assert_eq!(boundary(20_737), 1_791_676_800);
        assert_eq!(cycle_day_from_yyyymmdd("20240229"), Some(19_782));
        assert_eq!(cycle_day_from_yyyymmdd("20230229"), None);
    }
}
