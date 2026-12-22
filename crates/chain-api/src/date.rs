//! A cycle day as the API writes it: `2026-11-22`. A cycle day is the UTC
//! day, counted from 1 January 1970 (P53 §2).

/// Day `day`'s date, proleptic Gregorian, `YYYY-MM-DD`.
pub fn date_of(day: u32) -> String {
    let (y, m, d) = civil(i64::from(day));
    format!("{y:04}-{m:02}-{d:02}")
}

/// The civil date of the day `z` days after 1970-01-01 (Howard Hinnant's
/// `civil_from_days`, exact for every day this API can name).
fn civil(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    // d and m are 1..=31 and 1..=12 by construction.
    (y, u32::try_from(m).unwrap_or(1), u32::try_from(d).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::date_of;

    /// The days the API's samples and P61's examples name.
    #[test]
    fn days_are_written_as_their_utc_dates() {
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(20769), "2026-11-12");
        assert_eq!(date_of(20774), "2026-11-17");
        assert_eq!(date_of(11016), "2000-02-29");
        assert_eq!(date_of(11017), "2000-03-01");
    }
}
