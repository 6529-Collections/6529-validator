//! Hex strings as JSON-RPC writes them: `0x`-prefixed data and quantities.
//!
//! These are conveniences for callers that hold JSON-RPC values. Nothing here
//! is evidence: every value parsed is then checked against a hash.

use crate::types::U256;

/// Why a hex string was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HexError {
    /// The string does not start with `0x`.
    MissingPrefix,
    /// Data hex has an odd number of digits.
    OddLength,
    /// A character that is not a hex digit.
    BadDigit,
    /// The decoded value has the wrong length.
    WrongLength {
        /// Bytes the caller asked for.
        expected: usize,
        /// Bytes found.
        actual: usize,
    },
    /// A quantity with a leading zero digit, or `0x` with no digits.
    NonCanonicalQuantity,
    /// A quantity too large for the target type.
    Overflow,
}

impl std::fmt::Display for HexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HexError {}

fn digit(c: u8) -> Result<u8, HexError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(HexError::BadDigit),
    }
}

/// `0x` followed by lowercase hex digits.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 + 2 * bytes.len());
    s.push_str("0x");
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Decodes `0x`-prefixed data with an even number of digits.
pub fn decode(s: &str) -> Result<Vec<u8>, HexError> {
    let digits = s.strip_prefix("0x").ok_or(HexError::MissingPrefix)?.as_bytes();
    if digits.len() % 2 != 0 {
        return Err(HexError::OddLength);
    }
    digits.chunks(2).map(|p| Ok((digit(p[0])? << 4) | digit(p[1])?)).collect()
}

/// Decodes `0x`-prefixed data of exactly `N` bytes.
pub fn decode_fixed<const N: usize>(s: &str) -> Result<[u8; N], HexError> {
    let v = decode(s)?;
    v.as_slice().try_into().map_err(|_| HexError::WrongLength { expected: N, actual: v.len() })
}

fn quantity_digits(s: &str) -> Result<&[u8], HexError> {
    let digits = s.strip_prefix("0x").ok_or(HexError::MissingPrefix)?.as_bytes();
    if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') {
        return Err(HexError::NonCanonicalQuantity);
    }
    Ok(digits)
}

/// Decodes a JSON-RPC quantity (`0x0`, `0x1f`; no leading zeros) as `u64`.
pub fn quantity_u64(s: &str) -> Result<u64, HexError> {
    let mut v: u64 = 0;
    for &c in quantity_digits(s)? {
        v = v.checked_mul(16).ok_or(HexError::Overflow)? | u64::from(digit(c)?);
    }
    Ok(v)
}

/// Decodes a JSON-RPC quantity as a 256-bit integer.
pub fn quantity_u256(s: &str) -> Result<U256, HexError> {
    let digits = quantity_digits(s)?;
    if digits.len() > 64 {
        return Err(HexError::Overflow);
    }
    let mut out = [0u8; 32];
    // Fill from the least significant digit.
    for (i, &c) in digits.iter().rev().enumerate() {
        let d = digit(c)?;
        out[31 - i / 2] |= if i % 2 == 0 { d } else { d << 4 };
    }
    Ok(U256::from_be_bytes(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_strictness() {
        assert_eq!(decode("0x00ff10").unwrap(), vec![0, 255, 16]);
        assert_eq!(encode(&[0, 255, 16]), "0x00ff10");
        assert_eq!(decode("0x").unwrap(), Vec::<u8>::new());
        assert_eq!(decode("00"), Err(HexError::MissingPrefix));
        assert_eq!(decode("0x0"), Err(HexError::OddLength));
        assert_eq!(decode("0xzz"), Err(HexError::BadDigit));
        assert_eq!(decode_fixed::<2>("0x0102"), Ok([1, 2]));
        assert_eq!(decode_fixed::<2>("0x01"), Err(HexError::WrongLength { expected: 2, actual: 1 }));
    }

    #[test]
    fn quantities() {
        assert_eq!(quantity_u64("0x0"), Ok(0));
        assert_eq!(quantity_u64("0x18f3fe9"), Ok(26_165_225));
        assert_eq!(quantity_u64("0xffffffffffffffff"), Ok(u64::MAX));
        assert_eq!(quantity_u64("0x10000000000000000"), Err(HexError::Overflow));
        assert_eq!(quantity_u64("0x"), Err(HexError::NonCanonicalQuantity));
        assert_eq!(quantity_u64("0x01"), Err(HexError::NonCanonicalQuantity));
        assert_eq!(quantity_u256("0x1f").unwrap(), U256::from_u64(31));
        assert_eq!(quantity_u256("0xabc").unwrap(), U256::from_u64(0xabc));
        let max = format!("0x{}", "f".repeat(64));
        assert_eq!(quantity_u256(&max).unwrap().to_be_bytes(), [0xff; 32]);
        assert_eq!(quantity_u256(&format!("0x1{}", "0".repeat(64))), Err(HexError::Overflow));
    }
}
