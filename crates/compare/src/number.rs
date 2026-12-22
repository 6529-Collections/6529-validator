//! Number text as the uploads write it.
//!
//! The backend builds each upload with `json-2-csv` from JavaScript numbers,
//! so every number, in a CSV column or inside a JSON column, is the
//! shortest round-trip text of a binary64 value: an integer is plain digits
//! with no sign, exponent or leading zero, and a fraction has no trailing
//! zero (`1.2`, `2.04`, never `1.20`). Integers above `2^53 - 1` cannot be
//! represented exactly in JavaScript and are refused.

use std::fmt;

/// `2^53 - 1`, the largest integer a JavaScript number holds exactly.
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// `10^17`: a decimal's `units` stay below it (17 significant digits).
pub const MAX_DECIMAL_UNITS: u64 = 100_000_000_000_000_000;

/// An exact non-negative decimal: `units / 10^scale`, in canonical form
/// (`scale` is 0, or the last fractional digit is not zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Decimal {
    pub units: u64,
    pub scale: u8,
}

impl Decimal {
    /// The value in hundredths, when it has at most two decimals.
    pub fn hundredths(&self) -> Option<u64> {
        match self.scale {
            0 => self.units.checked_mul(100),
            1 => self.units.checked_mul(10),
            2 => Some(self.units),
            _ => None,
        }
    }

    /// The canonical decimal of `h` hundredths.
    pub fn from_hundredths(h: u64) -> Decimal {
        let mut d = Decimal { units: h, scale: 2 };
        while d.scale > 0 && d.units % 10 == 0 {
            d.units /= 10;
            d.scale -= 1;
        }
        d
    }
}

impl fmt::Display for Decimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.scale == 0 {
            return write!(f, "{}", self.units);
        }
        let p = 10u64.pow(self.scale as u32);
        write!(f, "{}.{:0width$}", self.units / p, self.units % p, width = self.scale as usize)
    }
}

/// Parse an unsigned integer: `0` or a digit 1-9 followed by digits, at
/// most [`MAX_SAFE_INTEGER`].
pub fn parse_uint(s: &str) -> Result<u64, String> {
    let b = s.as_bytes();
    if b.is_empty() {
        return Err("empty integer".into());
    }
    if !b.iter().all(|c| c.is_ascii_digit()) {
        return Err(format!("{:?} is not an unsigned integer", s));
    }
    if b.len() > 1 && b[0] == b'0' {
        return Err(format!("{:?} has a leading zero", s));
    }
    if b.len() > 16 {
        return Err(format!("{:?} is above 2^53 - 1", s));
    }
    let v: u64 = s.parse().map_err(|_| format!("{:?} is not an integer", s))?;
    if v > MAX_SAFE_INTEGER {
        return Err(format!("{:?} is above 2^53 - 1", s));
    }
    Ok(v)
}

/// Parse a signed integer (ranks use `-1` for "not ranked"); `-0` is
/// refused because JavaScript prints it as `0`.
pub fn parse_int(s: &str) -> Result<i64, String> {
    match s.strip_prefix('-') {
        Some(rest) => {
            let v = parse_uint(rest)?;
            if v == 0 {
                return Err("\"-0\" is not canonical".into());
            }
            Ok(-(v as i64))
        }
        None => Ok(parse_uint(s)? as i64),
    }
}

/// Parse a non-negative decimal in JavaScript's shortest form: an integer
/// part as [`parse_uint`], then optionally `.` and 1-15 digits whose last
/// digit is not zero, with at most 17 significant digits in all (the most
/// JavaScript prints). No sign, no exponent. So `units` is below `10^17`,
/// which an `int64` holds exactly.
pub fn parse_decimal(s: &str) -> Result<Decimal, String> {
    let (int_part, frac) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    let int_v = parse_uint(int_part).map_err(|e| format!("decimal {:?}: {}", s, e))?;
    let Some(frac) = frac else {
        return Ok(Decimal { units: int_v, scale: 0 });
    };
    let fb = frac.as_bytes();
    if fb.is_empty() || fb.len() > 15 || !fb.iter().all(|c| c.is_ascii_digit()) {
        return Err(format!("{:?} is not a decimal in shortest form", s));
    }
    if fb[fb.len() - 1] == b'0' {
        return Err(format!("{:?} has a trailing zero, which JavaScript never prints", s));
    }
    let scale = fb.len() as u8;
    let frac_v: u64 = frac.parse().map_err(|_| format!("{:?} is not a decimal", s))?;
    let units = int_v
        .checked_mul(10u64.pow(scale as u32))
        .and_then(|x| x.checked_add(frac_v))
        .ok_or_else(|| format!("{:?} is too large", s))?;
    if units >= MAX_DECIMAL_UNITS {
        return Err(format!("{:?} has more than 17 significant digits, which JavaScript never prints", s));
    }
    Ok(Decimal { units, scale })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers() {
        assert_eq!(parse_uint("0"), Ok(0));
        assert_eq!(parse_uint("346326188"), Ok(346_326_188));
        assert_eq!(parse_uint("9007199254740991"), Ok(MAX_SAFE_INTEGER));
        for bad in ["", "01", "+1", "-1", "1.0", "1e3", " 1", "9007199254740992", "12345678901234567"] {
            assert!(parse_uint(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(parse_int("-1"), Ok(-1));
        assert_eq!(parse_int("7"), Ok(7));
        assert!(parse_int("-0").is_err());
        assert!(parse_int("--1").is_err());
    }

    #[test]
    fn decimals() {
        assert_eq!(parse_decimal("1"), Ok(Decimal { units: 1, scale: 0 }));
        assert_eq!(parse_decimal("2.04"), Ok(Decimal { units: 204, scale: 2 }));
        assert_eq!(parse_decimal("1.2"), Ok(Decimal { units: 12, scale: 1 }));
        assert_eq!(parse_decimal("0.944051"), Ok(Decimal { units: 944_051, scale: 6 }));
        // 17 significant digits at most.
        assert!(parse_decimal("1.2345678901234567").is_err()); // 16 decimals
        assert!(parse_decimal("12345678901234.5678").is_err());
        assert_eq!(parse_decimal("1234567890123.4567").unwrap().units, 12_345_678_901_234_567);
        for bad in ["1.", ".5", "1.20", "1.0", "01.5", "-1.5", "1e2", "1.5e1", "+1", "1,5", "NaN", "Infinity"] {
            assert!(parse_decimal(bad).is_err(), "{:?}", bad);
        }
        assert_eq!(parse_decimal("2.04").unwrap().hundredths(), Some(204));
        assert_eq!(parse_decimal("1.2").unwrap().hundredths(), Some(120));
        assert_eq!(parse_decimal("3").unwrap().hundredths(), Some(300));
        assert_eq!(parse_decimal("3.945").unwrap().hundredths(), None);
        assert_eq!(Decimal::from_hundredths(120), Decimal { units: 12, scale: 1 });
        assert_eq!(Decimal::from_hundredths(300), Decimal { units: 3, scale: 0 });
        assert_eq!(Decimal::from_hundredths(204).to_string(), "2.04");
        assert_eq!(Decimal { units: 5, scale: 3 }.to_string(), "0.005");
    }
}
