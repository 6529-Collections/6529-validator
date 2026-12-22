//! UTC calendar arithmetic for signed text (no clock, no locale): the dates
//! in grant statements and the ISO 8601 times of sign-in messages.

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// A UTC calendar date and time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Utc {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
    pub millis: u32,
}

/// Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

impl Utc {
    /// From Unix milliseconds.
    pub fn from_unix_ms(ms: i64) -> Utc {
        let days = ms.div_euclid(86_400_000);
        let rem = ms.rem_euclid(86_400_000);
        let (year, month, day) = civil_from_days(days);
        Utc {
            year,
            month,
            day,
            hour: (rem / 3_600_000) as u32,
            minute: (rem / 60_000 % 60) as u32,
            second: (rem / 1000 % 60) as u32,
            millis: (rem % 1000) as u32,
        }
    }

    /// To Unix milliseconds.
    pub fn unix_ms(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * 86_400_000
            + i64::from(self.hour) * 3_600_000
            + i64::from(self.minute) * 60_000
            + i64::from(self.second) * 1000
            + i64::from(self.millis)
    }

    /// ECMAScript `Date.prototype.toISOString()`: `2026-11-06T23:20:00.000Z`.
    pub fn iso(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second, self.millis
        )
    }

    /// The calendar date: `2026-11-06`.
    pub fn date(&self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.fff]Z` (UTC only) to Unix milliseconds.
pub fn parse_iso_utc_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || *b.last()? != b'Z' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<u32> {
        let t = s.get(r)?;
        if !t.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        t.parse().ok()
    };
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (year, month, day) = (i64::from(num(0..4)?), num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let millis = match &s[19..s.len() - 1] {
        "" => 0,
        frac if frac.len() == 4 && frac.starts_with('.') => num(20..23)?,
        _ => return None,
    };
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    Some(Utc { year, month, day, hour, minute, second, millis }.unix_ms())
}

/// Whether `s` is a valid `YYYY-MM-DD` calendar date.
pub fn is_calendar_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let digits = |t: &str| t.bytes().all(|c| c.is_ascii_digit());
    let (y, m, d) = (&s[0..4], &s[5..7], &s[8..10]);
    if !digits(y) || !digits(m) || !digits(d) {
        return false;
    }
    let (y, m, d): (i64, u32, u32) = (y.parse().unwrap_or(0), m.parse().unwrap_or(0), d.parse().unwrap_or(0));
    (1..=12).contains(&m) && d >= 1 && d <= days_in_month(y, m)
}

/// The latest time the web can represent (ECMAScript `Date`: 8.64e15 ms
/// after the epoch), in seconds. A grant expiring later cannot be rendered
/// the way the web renders it, so parsers reject it.
pub const MAX_DATE_SECONDS: i64 = 8_640_000_000_000;

/// Seconds to milliseconds without overflow: out-of-range input is clamped
/// to the web's range. Parsers reject such input before rendering; the clamp
/// only guarantees that no input panics here.
fn clamped_ms(seconds: i64) -> i64 {
    seconds.clamp(-MAX_DATE_SECONDS, MAX_DATE_SECONDS) * 1000
}

/// A grant's expiry as the web writes it in statements: `29 Apr 2027`.
pub fn grant_expiry_date(expires_at_seconds: i64) -> String {
    let t = Utc::from_unix_ms(clamped_ms(expires_at_seconds));
    format!("{} {} {}", t.day, MONTHS[(t.month - 1) as usize], t.year)
}

/// The legacy statement's minute: `2027-04-29 13:05`.
pub fn utc_minute(expires_at_seconds: i64) -> String {
    let t = Utc::from_unix_ms(clamped_ms(expires_at_seconds));
    format!("{:04}-{:02}-{:02} {:02}:{:02}", t.year, t.month, t.day, t.hour, t.minute)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for ms in [0i64, 1_762_471_200_000, 951_782_400_000, -86_400_000, 4_102_444_799_999] {
            let t = Utc::from_unix_ms(ms);
            assert_eq!(t.unix_ms(), ms);
            assert_eq!(parse_iso_utc_ms(&t.iso()), Some(ms));
        }
        assert_eq!(Utc::from_unix_ms(951_782_400_000).date(), "2000-02-29");
    }

    #[test]
    fn statement_dates() {
        // The DN1 vector grant expiry, 2027-04-16T12:00:00Z.
        assert_eq!(grant_expiry_date(1_807_876_800), "16 Apr 2027");
        assert_eq!(grant_expiry_date(1_762_300_800), "5 Nov 2025");
        assert_eq!(utc_minute(1_807_876_800), "2027-04-16 12:00");
    }

    #[test]
    fn rejects_bad_times() {
        assert_eq!(parse_iso_utc_ms("2026-02-30T00:00:00.000Z"), None);
        assert_eq!(parse_iso_utc_ms("2026-11-06T23:20:00+01:00"), None);
        assert_eq!(parse_iso_utc_ms("2026-11-06T23:20:00.00Z"), None);
        assert!(parse_iso_utc_ms("2026-11-06T23:20:00Z").is_some());
        assert!(is_calendar_date("2024-02-29"));
        assert!(!is_calendar_date("2023-02-29"));
        assert!(!is_calendar_date("2023-2-28"));
    }

    #[test]
    fn out_of_range_seconds_never_panic() {
        for s in [i64::MAX, i64::MIN, MAX_DATE_SECONDS + 1, -MAX_DATE_SECONDS - 1] {
            let _ = grant_expiry_date(s);
            let _ = utc_minute(s);
        }
        assert_eq!(grant_expiry_date(MAX_DATE_SECONDS), "13 Sep 275760");
    }
}
