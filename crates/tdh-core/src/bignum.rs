//! Small arbitrary-precision unsigned integers, standard library only.
//!
//! P26 §1 requires exact integers and exact rationals. Nearly every TDH v1.4
//! quantity fits in `u128` (see `arith`). These do not:
//!
//! * the extra-set series `ADD(sets)` of P26 §8.3, an exact rational whose
//!   denominator is `10^(4 (sets - 1))`;
//! * token ids, which are `uint256` in the event ABI (P26 §3.2), and the
//!   NextGen collection index `t div 10^10` (P26 §5.3);
//! * a delegation event's `useCase` (P26 §6.1) and the registry's `uint256`
//!   fields: `firstgm_id`, `consolidation_use_case`, `genesis_ids`,
//!   `nakamoto_ids` and `season_starts` (P26 §10).
//!
//! `BigUint` covers the series and the division; `U256` is a fixed-width
//! `uint256`, held in full.

use std::cmp::Ordering;
use std::fmt;

/// Unsigned integer of any size: little-endian 32-bit limbs, no high zeros.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct BigUint {
    limbs: Vec<u32>,
}

impl BigUint {
    pub fn zero() -> Self {
        BigUint { limbs: Vec::new() }
    }

    pub fn from_u128(mut v: u128) -> Self {
        let mut limbs = Vec::new();
        while v > 0 {
            limbs.push(v as u32);
            v >>= 32;
        }
        BigUint { limbs }
    }

    fn trimmed(mut limbs: Vec<u32>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        BigUint { limbs }
    }

    pub fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    /// Number of significant bits.
    pub fn bits(&self) -> u32 {
        match self.limbs.last() {
            None => 0,
            Some(&top) => (self.limbs.len() as u32 - 1) * 32 + (32 - top.leading_zeros()),
        }
    }

    fn bit(&self, i: u32) -> bool {
        let limb = (i / 32) as usize;
        limb < self.limbs.len() && (self.limbs[limb] >> (i % 32)) & 1 == 1
    }

    pub fn to_u128(&self) -> Option<u128> {
        if self.limbs.len() > 4 {
            return None;
        }
        let mut v: u128 = 0;
        for &l in self.limbs.iter().rev() {
            v = (v << 32) | l as u128;
        }
        Some(v)
    }

    pub fn add(&self, o: &Self) -> Self {
        let n = self.limbs.len().max(o.limbs.len());
        let mut out = Vec::with_capacity(n + 1);
        let mut carry = 0u64;
        for i in 0..n {
            let a = *self.limbs.get(i).unwrap_or(&0) as u64;
            let b = *o.limbs.get(i).unwrap_or(&0) as u64;
            let s = a + b + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        if carry > 0 {
            out.push(carry as u32);
        }
        Self::trimmed(out)
    }

    /// `self - o`. Panics if `o > self`.
    pub fn sub(&self, o: &Self) -> Self {
        assert!(*self >= *o, "BigUint subtraction underflow");
        let mut out = Vec::with_capacity(self.limbs.len());
        let mut borrow = 0i64;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = *o.limbs.get(i).unwrap_or(&0) as i64;
            let mut d = a - b - borrow;
            if d < 0 {
                d += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(d as u32);
        }
        Self::trimmed(out)
    }

    pub fn mul(&self, o: &Self) -> Self {
        if self.is_zero() || o.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u32; self.limbs.len() + o.limbs.len() + 1];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &b) in o.limbs.iter().enumerate() {
                let cur = out[i + j] as u64 + a as u64 * b as u64 + carry;
                out[i + j] = cur as u32;
                carry = cur >> 32;
            }
            let mut k = i + o.limbs.len();
            while carry > 0 {
                let cur = out[k] as u64 + carry;
                out[k] = cur as u32;
                carry = cur >> 32;
                k += 1;
            }
        }
        Self::trimmed(out)
    }

    pub fn shl(&self, n: u32) -> Self {
        if self.is_zero() {
            return Self::zero();
        }
        let limb_shift = (n / 32) as usize;
        let bit_shift = n % 32;
        let mut out = vec![0u32; limb_shift];
        if bit_shift == 0 {
            out.extend_from_slice(&self.limbs);
        } else {
            let mut carry = 0u32;
            for &l in &self.limbs {
                out.push((l << bit_shift) | carry);
                carry = l >> (32 - bit_shift);
            }
            if carry > 0 {
                out.push(carry);
            }
        }
        Self::trimmed(out)
    }

    /// `base^exp` (tests; `arith::additional_sets_with` builds its powers
    /// step by step).
    #[cfg(test)]
    pub fn pow(base: u128, exp: u32) -> Self {
        let b = Self::from_u128(base);
        let mut r = Self::from_u128(1);
        for _ in 0..exp {
            r = r.mul(&b);
        }
        r
    }

    /// Quotient and remainder (binary long division). Panics on zero divisor.
    pub fn divmod(&self, d: &Self) -> (Self, Self) {
        assert!(!d.is_zero(), "BigUint division by zero");
        if self < d {
            return (Self::zero(), self.clone());
        }
        let mut q = vec![0u32; self.limbs.len()];
        let mut r = Self::zero();
        for i in (0..self.bits()).rev() {
            r = r.shl(1);
            if self.bit(i) {
                if r.limbs.is_empty() {
                    r.limbs.push(1);
                } else {
                    r.limbs[0] |= 1;
                }
            }
            if r >= *d {
                r = r.sub(d);
                q[(i / 32) as usize] |= 1 << (i % 32);
            }
        }
        (Self::trimmed(q), r)
    }

    fn divmod_u32(&self, k: u32) -> (Self, u32) {
        let mut out = vec![0u32; self.limbs.len()];
        let mut rem = 0u64;
        for i in (0..self.limbs.len()).rev() {
            let cur = (rem << 32) | self.limbs[i] as u64;
            out[i] = (cur / k as u64) as u32;
            rem = cur % k as u64;
        }
        (Self::trimmed(out), rem as u32)
    }

    /// Parse decimal digits (no sign, no separators).
    pub fn from_dec_str(s: &str) -> Option<Self> {
        if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let ten = Self::from_u128(10);
        let mut r = Self::zero();
        for c in s.bytes() {
            r = r.mul(&ten).add(&Self::from_u128((c - b'0') as u128));
        }
        Some(r)
    }

    pub fn to_dec_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut digits = Vec::new();
        let mut cur = self.clone();
        while !cur.is_zero() {
            let (q, r) = cur.divmod_u32(10);
            digits.push(b'0' + r as u8);
            cur = q;
        }
        digits.reverse();
        String::from_utf8(digits).expect("ASCII digits")
    }
}

impl Ord for BigUint {
    fn cmp(&self, o: &Self) -> Ordering {
        self.limbs
            .len()
            .cmp(&o.limbs.len())
            .then_with(|| self.limbs.iter().rev().cmp(o.limbs.iter().rev()))
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// A `uint256` token id, big-endian, ordered numerically.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct U256(pub [u8; 32]);

impl U256 {
    pub fn from_u128(v: u128) -> Self {
        let mut b = [0u8; 32];
        b[16..].copy_from_slice(&v.to_be_bytes());
        U256(b)
    }

    pub fn to_u128(&self) -> Option<u128> {
        if self.0[..16].iter().any(|&x| x != 0) {
            return None;
        }
        let mut lo = [0u8; 16];
        lo.copy_from_slice(&self.0[16..]);
        Some(u128::from_be_bytes(lo))
    }

    pub fn to_big(&self) -> BigUint {
        let mut r = BigUint::zero();
        for &byte in &self.0 {
            r = r.shl(8).add(&BigUint::from_u128(byte as u128));
        }
        r
    }

    pub fn from_big(b: &BigUint) -> Option<Self> {
        if b.bits() > 256 {
            return None;
        }
        let mut out = [0u8; 32];
        let mut cur = b.clone();
        for i in (0..32).rev() {
            let (q, r) = cur.divmod_u32(256);
            out[i] = r as u8;
            cur = q;
        }
        Some(U256(out))
    }

    pub fn from_dec_str(s: &str) -> Option<Self> {
        Self::from_big(&BigUint::from_dec_str(s)?)
    }
}

impl fmt::Display for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.to_u128() {
            Some(v) => write!(f, "{}", v),
            None => write!(f, "{}", self.to_big().to_dec_string()),
        }
    }
}

impl fmt::Debug for U256 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_round_trips() {
        let a = BigUint::from_u128(u128::MAX);
        let b = BigUint::from_u128(12345678901234567890);
        let p = a.mul(&b);
        let (q, r) = p.add(&BigUint::from_u128(77)).divmod(&b);
        assert_eq!(q, a);
        assert_eq!(r.to_u128(), Some(77));
        assert_eq!(p.sub(&p), BigUint::zero());
        assert_eq!(BigUint::pow(10, 40).to_dec_string(), format!("1{}", "0".repeat(40)));
        assert_eq!(BigUint::from_dec_str("98765432109876543210987654321").unwrap().to_dec_string(), "98765432109876543210987654321");
    }

    #[test]
    fn u256_conversions() {
        let max = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
        let v = U256::from_dec_str(max).unwrap();
        assert_eq!(v.0, [0xff; 32]);
        assert_eq!(v.to_string(), max);
        assert!(U256::from_dec_str("115792089237316195423570985008687907853269984665640564039457584007913129639936").is_none());
        assert_eq!(U256::from_u128(10000000049).to_string(), "10000000049");
        assert!(U256::from_u128(5) < U256::from_u128(256));
    }
}
