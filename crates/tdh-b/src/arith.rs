//! P26 §1 and §8: exact integer arithmetic, with `B64` emulated exactly.
//!
//! `B64(x)` is the IEEE-754 binary64 value nearest to the rational `x`, ties
//! to even. It is represented here as `m * 2^e` with `2^52 <= m < 2^53`, or
//! zero, and computed with integer operations only: no floating point is
//! used, so the result does not depend on the host's FPU or soft-float.

use core::cmp::Ordering;

const M_MIN: u64 = 1 << 52;
const M_LIMIT: u128 = 1 << 53;

/// A non-negative binary64 value `m * 2^e`, `m` normalized, or zero (`m = 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binary64 {
    m: u64,
    e: i32,
}

fn bitlen(x: u128) -> u32 {
    128 - x.leading_zeros()
}

impl Binary64 {
    /// `B64(0) = 0`.
    pub const ZERO: Binary64 = Binary64 { m: 0, e: 0 };
    /// Exactly 1.
    pub const ONE: Binary64 = Binary64 { m: M_MIN, e: -52 };

    /// The significand and exponent, `value = m * 2^e`.
    pub fn parts(&self) -> (u64, i32) {
        (self.m, self.e)
    }

    /// Rounds `p * 2^s` (p < 2^120) to the nearest binary64, ties to even.
    fn round(p: u128, s: i32) -> Binary64 {
        if p == 0 {
            return Binary64::ZERO;
        }
        let bl = bitlen(p) as i32;
        if bl <= 53 {
            let shift = 53 - bl;
            return Binary64 { m: (p << shift) as u64, e: s - shift };
        }
        let drop = (bl - 53) as u32;
        let mut q = p >> drop;
        let rem = p & ((1u128 << drop) - 1);
        let half = 1u128 << (drop - 1);
        if rem > half || (rem == half && q & 1 == 1) {
            q += 1;
        }
        let mut e = s + drop as i32;
        if q == M_LIMIT {
            q >>= 1;
            e += 1;
        }
        Binary64 { m: q as u64, e }
    }

    /// `B64(n / d)` for `d > 0`.
    pub fn ratio(n: u64, d: u64) -> Binary64 {
        assert!(d != 0, "B64 of a division by zero");
        if n == 0 {
            return Binary64::ZERO;
        }
        let bn = bitlen(u128::from(n)) as i32;
        let bd = bitlen(u128::from(d)) as i32;
        // n * 2^k / d lies in [2^51, 2^53) for k = 52 + bd - bn.
        let mut k = 52 + bd - bn;
        loop {
            let (num, den) =
                if k >= 0 { (u128::from(n) << k, u128::from(d)) } else { (u128::from(n), u128::from(d) << (-k)) };
            let mut q = num / den;
            if q < u128::from(M_MIN) {
                k += 1;
                continue;
            }
            let r = num % den;
            if 2 * r > den || (2 * r == den && q & 1 == 1) {
                q += 1;
            }
            let mut e = -k;
            if q == M_LIMIT {
                q >>= 1;
                e += 1;
            }
            return Binary64 { m: q as u64, e };
        }
    }

    /// `B64(self * c)` for an integer `c`.
    pub fn mul_int(&self, c: u64) -> Binary64 {
        Binary64::round(u128::from(self.m) * u128::from(c), self.e)
    }

    /// `HALFUP(self) = floor(self + 1/2)`, exactly. `None` if the result
    /// does not fit in a u128 (far outside P26 §8.7's range).
    pub fn halfup(&self) -> Option<u128> {
        if self.m == 0 {
            return Some(0);
        }
        if self.e >= 0 {
            let e = self.e as u32;
            if e > 74 {
                return None;
            }
            return Some(u128::from(self.m) << e);
        }
        let s = (-self.e) as u32;
        if s >= 54 {
            // m * 2^-s < 2^53 * 2^-54 = 1/2
            return Some(0);
        }
        Some((u128::from(self.m) + (1u128 << (s - 1))) >> s)
    }

    /// The exact binary64 value of an `f64`'s bits (finite, non-negative).
    /// Used to compare the emulation with hardware.
    pub fn from_f64_bits(bits: u64) -> Option<Binary64> {
        if bits >> 63 != 0 {
            return None;
        }
        let exp = ((bits >> 52) & 0x7ff) as i32;
        let frac = bits & ((1u64 << 52) - 1);
        if exp == 0x7ff {
            return None;
        }
        if exp == 0 {
            return Some(Binary64::round(u128::from(frac), -1074));
        }
        Some(Binary64 { m: frac | M_MIN, e: exp - 1075 })
    }
}

impl PartialOrd for Binary64 {
    fn partial_cmp(&self, other: &Binary64) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Binary64 {
    fn cmp(&self, other: &Binary64) -> Ordering {
        match (self.m == 0, other.m == 0) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
            (false, false) => self.e.cmp(&other.e).then(self.m.cmp(&other.m)),
        }
    }
}

/// `RATE(n, d) = HALFUP(B64(B64(n / d) * 100))` in cents (P26 §8.1). With
/// `minimum`, `B64(n / d)` is replaced by `B64(minimum / 100)` when below it
/// (the Gradient minimum; `tdh-v1.4` has 100 cents, so 1).
pub fn rate(n: u64, d: u64, minimum_cents: Option<u64>) -> Option<u128> {
    let mut x = Binary64::ratio(n, d);
    if let Some(min) = minimum_cents {
        let floor = Binary64::ratio(min, 100);
        if x < floor {
            x = floor;
        }
    }
    x.mul_int(100).halfup()
}

/// `BASE(r, raw) = (r * raw + 50) div 100` (P26 §8.2), or `None` on overflow.
pub fn base(rate_cents: u128, raw: u128) -> Option<u128> {
    Some(rate_cents.checked_mul(raw)?.checked_add(50)? / 100)
}

/// `FINAL(base, beta) = HALFUP(B64(base * B64(beta / 100)))` (P26 §8.4).
/// The caller keeps `base * beta < 2^53` (P26 §8.7).
pub fn final_tdh(base: u64, beta_cents: u64) -> u128 {
    if base == 0 {
        return 0;
    }
    Binary64::ratio(beta_cents, 100).mul_int(base).halfup().expect("inside the P26 §8.7 range")
}

/// Minimal unsigned big integer for the exact `ADD` rational.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn from_u64(v: u64) -> Big {
        let mut b = Big(vec![v as u32, (v >> 32) as u32]);
        b.trim();
        b
    }

    fn trim(&mut self) {
        while self.0.last() == Some(&0) {
            self.0.pop();
        }
    }

    fn mul_small(&self, m: u64) -> Big {
        let mut out = Vec::with_capacity(self.0.len() + 3);
        let mut carry: u128 = 0;
        for &limb in &self.0 {
            let p = u128::from(limb) * u128::from(m) + carry;
            out.push(p as u32);
            carry = p >> 32;
        }
        while carry != 0 {
            out.push(carry as u32);
            carry >>= 32;
        }
        let mut b = Big(out);
        b.trim();
        b
    }

    /// `self - other`; requires `self >= other`.
    fn sub(&self, other: &Big) -> Big {
        let mut out = Vec::with_capacity(self.0.len());
        let mut borrow = 0i64;
        for i in 0..self.0.len() {
            let a = i64::from(self.0[i]);
            let b = i64::from(other.0.get(i).copied().unwrap_or(0));
            let mut d = a - b - borrow;
            if d < 0 {
                d += 1 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            out.push(d as u32);
        }
        assert!(borrow == 0 && other.0.len() <= self.0.len(), "Big::sub underflow");
        let mut b = Big(out);
        b.trim();
        b
    }

    fn cmp(&self, other: &Big) -> Ordering {
        self.0.len().cmp(&other.0.len()).then_with(|| {
            for i in (0..self.0.len()).rev() {
                match self.0[i].cmp(&other.0[i]) {
                    Ordering::Equal => continue,
                    o => return o,
                }
            }
            Ordering::Equal
        })
    }
}

/// `ADD(sets)` in micro-units (P26 §8.3): 0 for `sets <= 1`, else
/// `HALFUP(first * (1 - q^(sets-1)) / (1 - q))` with `q = ratio / 10^4`,
/// evaluated as an exact rational. `first` is in micro-units.
///
/// The value increases with `sets` towards `L = first / (1 - q)`, so once it
/// reaches `R - 1/2`, where `R = ceil(L - 1/2)` is the limit of the rounded
/// values, every larger count rounds to `R`; the loop stops there.
pub fn additional_sets_u(sets: u128, first_u: u64, ratio_e4: u64) -> u64 {
    assert!(ratio_e4 < 10_000, "additional_set_ratio must be below 1");
    if sets <= 1 || first_u == 0 {
        return 0;
    }
    let scale: u64 = 10_000;
    let one_minus = scale - ratio_e4;
    // L = first * scale / one_minus; R = ceil(L - 1/2) = ceil((2 first scale - one_minus) / (2 one_minus))
    let num_l = 2 * u128::from(first_u) * u128::from(scale) - u128::from(one_minus);
    let r_lim = num_l.div_ceil(2 * u128::from(one_minus)) as u64;
    let k_target = sets - 1;
    let factor = 2 * first_u * scale;
    let mut p = Big::from_u64(1); // scale^k
    let mut q = Big::from_u64(1); // ratio^k
    let mut k: u128 = 0;
    loop {
        k += 1;
        p = p.mul_small(scale);
        q = q.mul_small(ratio_e4);
        // value = first * scale * (p - q) / (p * one_minus) = num2 / (2 den)
        let num2 = p.sub(&q).mul_small(factor);
        let den = p.mul_small(one_minus);
        // HALFUP(value) >= R  <=>  (2R - 1) * den <= num2
        let at_least = |r: u64| r == 0 || den.mul_small(2 * r - 1).cmp(&num2) != Ordering::Greater;
        if k == k_target {
            let (mut lo, mut hi) = (0u64, r_lim);
            while lo < hi {
                let mid = lo + (hi - lo).div_ceil(2);
                if at_least(mid) {
                    lo = mid;
                } else {
                    hi = mid - 1;
                }
            }
            return lo;
        }
        if at_least(r_lim) {
            return r_lim;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hw_rate(n: u64, d: u64) -> u128 {
        let x = (n as f64 / d as f64) * 100.0;
        Binary64::from_f64_bits(x.to_bits()).unwrap().halfup().unwrap()
    }

    fn hw_final(base: u64, beta: u64) -> u128 {
        let x = base as f64 * (beta as f64 / 100.0);
        Binary64::from_f64_bits(x.to_bits()).unwrap().halfup().unwrap()
    }

    /// xorshift64*, deterministic.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, bits: u32) -> u64 {
            self.next() >> (64 - bits)
        }
    }

    #[test]
    fn ratio_matches_hardware_division() {
        let mut rng = Rng(0x6529_6529_6529_6529);
        for _ in 0..200_000 {
            let bits_n = 1 + (rng.next() % 53) as u32;
            let bits_d = 1 + (rng.next() % 53) as u32;
            let n = rng.below(bits_n).max(1);
            let d = rng.below(bits_d).max(1);
            let hw = Binary64::from_f64_bits((n as f64 / d as f64).to_bits()).unwrap();
            assert_eq!(Binary64::ratio(n, d), hw, "{n} / {d}");
            assert_eq!(rate(n, d, None).unwrap(), hw_rate(n, d), "RATE({n}, {d})");
        }
    }

    #[test]
    fn final_matches_hardware_in_range() {
        let mut rng = Rng(0x1234_5678_9abc_def1);
        for _ in 0..200_000 {
            let beta = 100 + rng.next() % 200;
            let max_base = (1u64 << 53) / beta;
            let base = 1 + rng.next() % max_base.min(1 << (1 + rng.next() % 52));
            assert_eq!(final_tdh(base, beta), hw_final(base, beta), "FINAL({base}, {beta})");
        }
        for beta in 100..=300 {
            for base in 0..2000 {
                assert_eq!(final_tdh(base, beta), hw_final(base, beta), "FINAL({base}, {beta})");
            }
        }
    }

    #[test]
    fn halfup_is_exact() {
        // 0.49999999999999994 + 0.5 rounds to 1.0 in binary64, but HALFUP is 0.
        let x = Binary64::from_f64_bits(0.499_999_999_999_999_94_f64.to_bits()).unwrap();
        assert_eq!(x.halfup(), Some(0));
        assert_eq!(Binary64::ratio(5, 2).halfup(), Some(3));
        assert_eq!(Binary64::ratio(1, 2).halfup(), Some(1));
        assert_eq!(Binary64::ONE, Binary64::ratio(7, 7));
    }

    #[test]
    fn additional_sets_known_values() {
        let add = |s| additional_sets_u(s, 50_000, 6529);
        assert_eq!(add(0), 0);
        assert_eq!(add(1), 0);
        assert_eq!(add(2), 50_000);
        assert_eq!(add(3), 82_645);
        assert_eq!(add(4), 103_959);
        assert_eq!(add(12), 142_727);
        assert_eq!(add(31), 144_050);
        assert_eq!(add(33), 144_051);
        assert_eq!(add(1_000_000_000_000), 144_051);
        assert_eq!(additional_sets_u(5, 50_000, 0), 50_000);
    }
}
