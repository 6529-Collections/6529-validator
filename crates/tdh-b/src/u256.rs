//! Unsigned 256-bit integers: token ids and ABI `uint256` words.

use core::fmt;

use crate::primitives::B256;

/// An unsigned 256-bit integer. Limbs are most significant first, so the
/// derived ordering is numeric ordering.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct U256([u64; 4]);

impl U256 {
    /// Zero.
    pub const ZERO: U256 = U256([0; 4]);
    /// One.
    pub const ONE: U256 = U256([0, 0, 0, 1]);

    /// From a `u64`.
    pub const fn from_u64(v: u64) -> U256 {
        U256([0, 0, 0, v])
    }

    /// From a `u128`.
    pub const fn from_u128(v: u128) -> U256 {
        U256([0, 0, (v >> 64) as u64, v as u64])
    }

    /// From 32 big-endian bytes.
    pub fn from_be_bytes(b: &B256) -> U256 {
        let mut limbs = [0u64; 4];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let mut w = [0u8; 8];
            w.copy_from_slice(&b[8 * i..8 * i + 8]);
            *limb = u64::from_be_bytes(w);
        }
        U256(limbs)
    }

    /// To 32 big-endian bytes (the ABI word).
    pub fn to_be_bytes(&self) -> B256 {
        let mut out = [0u8; 32];
        for (i, limb) in self.0.iter().enumerate() {
            out[8 * i..8 * i + 8].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    /// Whether the value is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 4]
    }

    /// The value as a `u64`, if it fits.
    pub fn to_u64(&self) -> Option<u64> {
        if self.0[0] == 0 && self.0[1] == 0 && self.0[2] == 0 {
            Some(self.0[3])
        } else {
            None
        }
    }

    /// The value as a `u128`, if it fits.
    pub fn to_u128(&self) -> Option<u128> {
        if self.0[0] == 0 && self.0[1] == 0 {
            Some((u128::from(self.0[2]) << 64) | u128::from(self.0[3]))
        } else {
            None
        }
    }

    /// `self * m + a`, or `None` on overflow.
    pub fn checked_mul_add_small(&self, m: u64, a: u64) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut carry = u128::from(a);
        for i in (0..4).rev() {
            let p = u128::from(self.0[i]) * u128::from(m) + carry;
            out[i] = p as u64;
            carry = p >> 64;
        }
        if carry != 0 {
            None
        } else {
            Some(U256(out))
        }
    }

    /// `self + other`, or `None` on overflow.
    pub fn checked_add(&self, other: &U256) -> Option<U256> {
        let mut out = [0u64; 4];
        let mut carry = 0u64;
        for i in (0..4).rev() {
            let (s1, c1) = self.0[i].overflowing_add(other.0[i]);
            let (s2, c2) = s1.overflowing_add(carry);
            out[i] = s2;
            carry = u64::from(c1) + u64::from(c2);
        }
        if carry != 0 {
            None
        } else {
            Some(U256(out))
        }
    }

    /// `self - other`, or `None` if `other > self`.
    pub fn checked_sub(&self, other: &U256) -> Option<U256> {
        if other > self {
            return None;
        }
        let mut out = [0u64; 4];
        let mut borrow = 0u64;
        for i in (0..4).rev() {
            let (d1, b1) = self.0[i].overflowing_sub(other.0[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            out[i] = d2;
            borrow = u64::from(b1) + u64::from(b2);
        }
        Some(U256(out))
    }

    /// Quotient and remainder by a non-zero `u64`.
    pub fn div_rem_u64(&self, d: u64) -> (U256, u64) {
        assert!(d != 0, "division by zero");
        let mut q = [0u64; 4];
        let mut rem = 0u128;
        for (i, limb) in self.0.iter().enumerate() {
            let cur = (rem << 64) | u128::from(*limb);
            q[i] = (cur / u128::from(d)) as u64;
            rem = cur % u128::from(d);
        }
        (U256(q), rem as u64)
    }

    /// Parses a decimal string of digits only.
    pub fn from_dec_str(s: &str) -> Option<U256> {
        if s.is_empty() {
            return None;
        }
        let mut v = U256::ZERO;
        for c in s.bytes() {
            if !c.is_ascii_digit() {
                return None;
            }
            v = v.checked_mul_add_small(10, u64::from(c - b'0'))?;
        }
        Some(v)
    }

    /// Parses `0x` and 1 to 64 hex digits.
    pub fn from_hex_str(s: &str) -> Option<U256> {
        let digits = s.strip_prefix("0x")?;
        if digits.is_empty() || digits.len() > 64 {
            return None;
        }
        let mut v = U256::ZERO;
        for c in digits.bytes() {
            let d = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                b'A'..=b'F' => c - b'A' + 10,
                _ => return None,
            };
            v = v.checked_mul_add_small(16, u64::from(d))?;
        }
        Some(v)
    }

    /// Decimal digits, without leading zeros.
    pub fn to_dec_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut digits = Vec::new();
        let mut v = *self;
        while !v.is_zero() {
            let (q, r) = v.div_rem_u64(10);
            digits.push(b'0' + r as u8);
            v = q;
        }
        digits.reverse();
        String::from_utf8(digits).expect("ascii digits")
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dec_string())
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_dec_string())
    }
}

impl From<u64> for U256 {
    fn from(v: u64) -> U256 {
        U256::from_u64(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_round_trip() {
        let s = "1606938044258990275541962092341162602522202993782792835301376";
        let v = U256::from_dec_str(s).unwrap();
        assert_eq!(v.to_dec_string(), s);
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        assert_eq!(U256::from_dec_str(max).unwrap().to_be_bytes(), [0xff; 32]);
        assert!(U256::from_dec_str("115792089237316195423570985008687907853269984665640564039457584007913129639936")
            .is_none());
    }

    #[test]
    fn division_and_order() {
        let v = U256::from_dec_str("1180591620717411303424").unwrap();
        let (q, r) = v.div_rem_u64(10_000_000_000);
        assert_eq!((q.to_u64(), r), (Some(118_059_162_071), 7_411_303_424));
        assert!(U256::from_u64(2) < U256::from_u128(1 << 64));
        assert_eq!(U256::from_hex_str("0x2a"), Some(U256::from_u64(42)));
    }
}
