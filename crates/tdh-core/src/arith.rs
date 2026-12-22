//! Exact arithmetic of P26 §1 and §8.1-§8.4.
//!
//! Integer widths. `B64` values are held exactly as `m * 2^e` with
//! `2^52 <= m < 2^53` and are computed by exact integer emulation, never by
//! hardware floating point (P26 §1 permits either; the unit tests check that
//! the emulation equals hardware binary64 bit for bit). The inputs are typed
//! so that `u128` intermediates cannot overflow:
//!
//! * `RATE(n, d)`: `n, d < 2^64`. The scaled dividend is below `2^(53 + 64)`.
//! * `FINAL(base, beta)`: `base, beta < 2^64`. The product `base * m` is below
//!   `2^117`.
//! * `BASE(r, raw)`: checked `u128` products.
//! * `ADD(sets)`: exact rational with `BigUint` (denominator `10^(4k)`),
//!   from the registry's `additional_set_first` and `additional_set_ratio`.
//!
//! `B64(0) = 0` (P26 §1). The callers keep every input inside the range of
//! P26 §8.7 (`RATE` inputs and `base * beta` below `2^53`), where exact
//! emulation and hardware binary64 agree.

use crate::bignum::BigUint;

const P: u32 = 53;
const TWO52: u128 = 1 << 52;
const TWO53: u128 = 1 << 53;

/// An IEEE-754 binary64 value held exactly as `m * 2^e` (P26 §1 `B64`).
/// Either `m == 0` (zero) or `2^52 <= m < 2^53`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct B64 {
    pub m: u64,
    pub e: i32,
}

impl B64 {
    pub const ZERO: B64 = B64 { m: 0, e: 0 };

    /// `self < other` for values `>= 0`; both are normalized (`m = 0`, or
    /// `2^52 <= m < 2^53`), so a larger exponent is a larger value.
    pub fn lt(&self, other: &B64) -> bool {
        if self.m == 0 || other.m == 0 {
            return self.m == 0 && other.m != 0;
        }
        (self.e, self.m) < (other.e, other.m)
    }
}

/// Round the exact dyadic rational `n * 2^e` to the nearest binary64, ties
/// to even (P26 §1). Normal range only, which every use satisfies.
pub fn round_dyadic(n: u128, e: i32) -> B64 {
    if n == 0 {
        return B64::ZERO;
    }
    let bits = 128 - n.leading_zeros();
    let out = if bits <= P {
        let s = P - bits;
        B64 { m: (n << s) as u64, e: e - s as i32 }
    } else {
        let s = bits - P;
        let mut q = n >> s;
        let rem = n & ((1u128 << s) - 1);
        let half = 1u128 << (s - 1);
        if rem > half || (rem == half && q & 1 == 1) {
            q += 1;
        }
        let mut e2 = e + s as i32;
        if q == TWO53 {
            q >>= 1;
            e2 += 1;
        }
        B64 { m: q as u64, e: e2 }
    };
    assert!((-1074..=970).contains(&out.e), "B64 outside the binary64 normal range");
    out
}

/// `B64(n / d)`: the binary64 value nearest to the rational `n / d`, ties to
/// even (P26 §1). Panics if `d = 0`.
pub fn b64_div(n: u64, d: u64) -> B64 {
    assert!(d != 0, "B64 division by zero");
    if n == 0 {
        return B64::ZERO;
    }
    let (n, d) = (n as u128, d as u128);
    let ln = (128 - n.leading_zeros()) as i32;
    let ld = (128 - d.leading_zeros()) as i32;
    // n / d lies in [2^(ln-ld-1), 2^(ln-ld+1)), so with this k the scaled
    // quotient lies in [2^51, 2^53) and the loop adjusts k at most once.
    let mut k: i32 = 52 - (ln - ld);
    loop {
        let (num, den) = if k >= 0 { (n << k, d) } else { (n, d << (-k)) };
        let q = num / den;
        if q >= TWO53 {
            k -= 1;
            continue;
        }
        if q < TWO52 {
            k += 1;
            continue;
        }
        let r = num - q * den;
        let mut m = q;
        if 2 * r > den || (2 * r == den && m & 1 == 1) {
            m += 1;
        }
        let mut e = -k;
        if m == TWO53 {
            m >>= 1;
            e += 1;
        }
        return B64 { m: m as u64, e };
    }
}

/// `HALFUP(x) = floor(x + 1/2)` for a binary64 `x >= 0` (P26 §1).
pub fn halfup(x: B64) -> u128 {
    if x.m == 0 {
        return 0;
    }
    let m = x.m as u128;
    if x.e >= 0 {
        assert!(x.e <= 74, "HALFUP result exceeds u128");
        return m << x.e;
    }
    let s = (-x.e) as u32;
    if s >= 64 {
        return 0; // x < 2^53 / 2^64 < 1/2
    }
    (m + (1u128 << (s - 1))) >> s
}

/// `HALFUP(a / b)` for integers `a >= 0`, `b > 0`: `floor((2a + b) / 2b)`.
pub fn halfup_ratio(a: u128, b: u128) -> u128 {
    assert!(b != 0);
    let num = a.checked_mul(2).and_then(|x| x.checked_add(b)).expect("HALFUP overflow");
    num / (2 * b)
}

/// `RATE(n, d) = HALFUP(B64(B64(n / d) * 100))` in cents (P26 §8.1).
/// With a minimum in cents (the Gradient rule of §5.3 and §8.1, registry
/// `gradient_rate_minimum`), `B64(n / d)` is replaced by `B64(minimum / 100)`
/// when it is below it.
pub fn rate_cents_min(n: u64, d: u64, minimum_c: Option<u64>) -> u128 {
    let mut x = b64_div(n, d);
    if let Some(m) = minimum_c {
        let floor = b64_div(m, 100);
        if x.lt(&floor) {
            x = floor;
        }
    }
    halfup(round_dyadic(x.m as u128 * 100, x.e))
}

/// `RATE(n, d)`; `minimum_one` is the `tdh-v1.4` Gradient minimum, 100 cents.
pub fn rate_cents(n: u64, d: u64, minimum_one: bool) -> u128 {
    rate_cents_min(n, d, if minimum_one { Some(100) } else { None })
}

/// `BASE(r, raw) = (r * raw + 50) div 100` (P26 §8.2).
pub fn base(rate_c: u128, raw: u128) -> u128 {
    rate_c
        .checked_mul(raw)
        .and_then(|x| x.checked_add(50))
        .expect("BASE overflow")
        / 100
}

/// `FINAL(base, beta) = HALFUP(B64(base * B64(beta / 100)))` (P26 §8.4).
pub fn final_tdh(base: u64, beta_c: u64) -> u128 {
    let f = b64_div(beta_c, 100);
    halfup(round_dyadic(base as u128 * f.m as u128, f.e))
}

/// `ADD(sets)` in micro-units (P26 §8.3) under the registry values
/// `additional_set_first` (`first_u`, micro-units) and
/// `additional_set_ratio` (`ratio_e4`, in `10^-4`, below `10^4`): 0 when
/// `sets <= 1`, else `HALFUP(first * (1 - q^k) / (1 - q))` with
/// `k = sets - 1` and `q = ratio / 10^4`, the exact rational
/// `first * 10^4 * (10^(4k) - ratio^k) / ((10^4 - ratio) * 10^(4k))`.
///
/// The value grows with `k` towards `L = first * 10^4 / (10^4 - ratio)`, so
/// once it reaches `R = ceil(L - 1/2)`, the limit of the rounded values,
/// every larger `k` gives `R`; the loop stops there. For `tdh-v1.4` that is
/// 144,051 from `k = 32` (P26 §8.3: "for every sets >= 33").
pub fn additional_sets_with(sets: u128, first_u: u128, ratio_e4: u128) -> u128 {
    assert!(ratio_e4 < 10_000, "additional_set_ratio must be below 10^4");
    if sets <= 1 {
        return 0;
    }
    let k_target = sets - 1;
    let one_minus = 10_000 - ratio_e4;
    // R = ceil((2 first 10^4 - one_minus) / (2 one_minus)), 0 if that is <= 0.
    let x = 2 * first_u as i128 * 10_000 - one_minus as i128;
    let r_lim = if x <= 0 { 0 } else { ((x + 2 * one_minus as i128 - 1) / (2 * one_minus as i128)) as u128 };
    let ten4 = BigUint::from_u128(10_000);
    let ratio = BigUint::from_u128(ratio_e4);
    let num_f = BigUint::from_u128(first_u * 10_000);
    let den_f = BigUint::from_u128(one_minus);
    let two = BigUint::from_u128(2);
    let mut p = BigUint::from_u128(1); // 10^(4k)
    let mut q = BigUint::from_u128(1); // ratio^k
    let mut k: u128 = 0;
    loop {
        k += 1;
        p = p.mul(&ten4);
        q = q.mul(&ratio);
        let num = num_f.mul(&p.sub(&q));
        let den = den_f.mul(&p);
        // HALFUP(num / den) = floor((2 num + den) / (2 den))
        let (v, _) = num.mul(&two).add(&den).divmod(&den.mul(&two));
        let v = v.to_u128().expect("ADD fits in u128");
        if k == k_target || v >= r_lim {
            return v;
        }
    }
}

/// `ADD(sets)` under the `tdh-v1.4` values (0.05 and 0.6529).
#[cfg(test)]
pub fn additional_sets_u(sets: u128) -> u128 {
    additional_sets_with(sets, 50_000, 6_529)
}

/// Exact `ADD` for `k = sets - 1` under `tdh-v1.4`, without the early stop.
#[cfg(test)]
pub fn additional_sets_exact(k: u32) -> u128 {
    let pow10 = BigUint::pow(10_000, k);
    let qk = BigUint::pow(6_529, k);
    let num = BigUint::from_u128(500_000_000).mul(&pow10.sub(&qk));
    let den = BigUint::from_u128(3_471).mul(&pow10);
    let two = BigUint::from_u128(2);
    let (q, _) = num.mul(&two).add(&den).divmod(&den.mul(&two));
    q.to_u128().expect("ADD fits in u128")
}

/// `beta = HALFUP((10^6 + meme_u + grad_u) / 10^4)` in cents (P26 §8.3).
pub fn beta_cents(meme_u: u128, grad_u: u128) -> u128 {
    halfup_ratio(1_000_000 + meme_u + grad_u, 10_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exact value of a finite, non-negative hardware f64.
    fn from_f64(x: f64) -> B64 {
        assert!(x >= 0.0 && x.is_finite());
        let bits = x.to_bits();
        let exp = ((bits >> 52) & 0x7ff) as i32;
        let frac = (bits & ((1u64 << 52) - 1)) as u128;
        if exp == 0 {
            return if frac == 0 { B64::ZERO } else { round_dyadic(frac, -1074) };
        }
        B64 { m: (frac | (1u128 << 52)) as u64, e: exp - 1075 }
    }

    /// HALFUP of a hardware double, computed exactly from its bits.
    fn halfup_f64(x: f64) -> u128 {
        halfup(from_f64(x))
    }

    struct XorShift(u64);
    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    #[test]
    fn halfup_basics() {
        assert_eq!(halfup(round_dyadic(5, -1)), 3); // 2.5 -> 3
        assert_eq!(halfup(round_dyadic(3, -1)), 2); // 1.5 -> 2
        assert_eq!(halfup(round_dyadic(1, -1)), 1); // 0.5 -> 1
        assert_eq!(halfup(round_dyadic(1, -2)), 0); // 0.25 -> 0
        assert_eq!(halfup(B64::ZERO), 0);
        assert_eq!(halfup_ratio(5, 2), 3);
        assert_eq!(halfup_ratio(7, 3), 2);
        assert_eq!(halfup_ratio(0, 9), 0);
    }

    #[test]
    fn b64_div_matches_hardware_small_grid() {
        for n in 1..400u64 {
            for d in 1..400u64 {
                assert_eq!(b64_div(n, d), from_f64(n as f64 / d as f64), "{}/{}", n, d);
            }
        }
    }

    #[test]
    fn b64_div_matches_hardware_random() {
        let mut rng = XorShift(0x9e3779b97f4a7c15);
        for _ in 0..200_000 {
            let n = rng.next() >> (rng.next() % 64) as u32 >> 11; // < 2^53
            let d = (rng.next() >> (rng.next() % 64) as u32 >> 11) | 1;
            let n = n.max(1);
            assert_eq!(b64_div(n, d), from_f64(n as f64 / d as f64), "{}/{}", n, d);
        }
    }

    #[test]
    fn rate_matches_hardware() {
        let mut rng = XorShift(12345);
        let check = |n: u64, d: u64, min1: bool| {
            let mut x = n as f64 / d as f64;
            if min1 && x < 1.0 {
                x = 1.0;
            }
            let y = x * 100.0;
            assert_eq!(round_dyadic(b64_div(n, d).m as u128 * 100, b64_div(n, d).e), from_f64((n as f64 / d as f64) * 100.0));
            assert_eq!(rate_cents(n, d, min1), halfup_f64(y), "RATE({}, {})", n, d);
        };
        for n in [1u64, 2, 3, 4, 100, 3941, 6529, 10_000] {
            for d in 1..5000u64 {
                check(n, d, false);
                check(n, d, true);
            }
        }
        for _ in 0..100_000 {
            let n = 1 + rng.next() % 1_000_000;
            let d = 1 + rng.next() % 1_000_000;
            check(n, d, rng.next() & 1 == 1);
        }
    }

    #[test]
    fn rate_ties_named_in_spec() {
        // P26 §8.1: with H = 3941 exact half-cent ties occur only for these E.
        let mut ties = Vec::new();
        for e in 1..=3941u64 {
            if (200 * 3941) % e == 0 && (200 * 3941 / e) % 2 == 1 {
                ties.push(e);
            }
        }
        assert_eq!(ties, vec![8, 40, 56, 200, 280, 1400]);
        assert_eq!(rate_cents(3941, 200, false), 1970);
        assert_eq!(rate_cents(3941, 8, false), 49263);
        assert_eq!(rate_cents(3941, 280, false), 1408);
        assert_eq!(rate_cents(4, 8, true), 100);
        assert_eq!(rate_cents(4, 8, false), 50);
    }

    #[test]
    fn base_examples() {
        assert_eq!(base(125, 2), 3);
        assert_eq!(base(394, 1), 4);
        assert_eq!(base(1271, 0), 0);
        assert_eq!(base(3902, 1171), 45692);
        assert_eq!(base(1314, 60), 788);
    }

    #[test]
    fn final_matches_hardware() {
        for beta in 100..=230u64 {
            for b in 0..20_000u64 {
                let hw = halfup_f64(b as f64 * (beta as f64 / 100.0));
                assert_eq!(final_tdh(b, beta), hw, "FINAL({}, {})", b, beta);
            }
        }
        let mut rng = XorShift(777);
        for _ in 0..200_000 {
            let b = rng.next() % (1u64 << 44);
            let beta = 100 + rng.next() % 125;
            let hw = halfup_f64(b as f64 * (beta as f64 / 100.0));
            assert_eq!(final_tdh(b, beta), hw, "FINAL({}, {})", b, beta);
        }
    }

    #[test]
    fn final_examples() {
        assert_eq!(final_tdh(10, 105), 11);
        assert_eq!(final_tdh(50, 113), 56); // tie rounds down: binary64 1.13 < 1.13
        assert_eq!(final_tdh(788, 103), 812);
        assert_eq!(final_tdh(0, 224), 0);
    }

    #[test]
    fn additional_sets_values() {
        assert_eq!(additional_sets_u(0), 0);
        assert_eq!(additional_sets_u(1), 0);
        assert_eq!(additional_sets_u(2), 50000);
        assert_eq!(additional_sets_u(3), 82645);
        assert_eq!(additional_sets_u(4), 103959);
        assert_eq!(additional_sets_u(12), 142727);
        assert_eq!(additional_sets_u(31), 144050);
        assert_eq!(additional_sets_exact(31), 144050); // sets = 32
        assert_eq!(additional_sets_exact(32), 144051); // sets = 33
        assert_eq!(additional_sets_u(1000), 144051);
        assert_eq!(additional_sets_u(u128::MAX), 144051);
    }

    #[test]
    fn additional_sets_other_registries() {
        // The early stop agrees with the exact series for other values.
        for (first, ratio) in [(50_000u128, 0u128), (50_000, 5_000), (30_000, 9_000), (1, 6_529), (0, 6_529)] {
            let exact = |k: u32| {
                let pow10 = BigUint::pow(10_000, k);
                let qk = BigUint::pow(ratio, k);
                let num = BigUint::from_u128(first * 10_000).mul(&pow10.sub(&qk));
                let den = BigUint::from_u128(10_000 - ratio).mul(&pow10);
                let two = BigUint::from_u128(2);
                num.mul(&two).add(&den).divmod(&den.mul(&two)).0.to_u128().unwrap()
            };
            for sets in 2..200u128 {
                assert_eq!(additional_sets_with(sets, first, ratio), exact((sets - 1) as u32), "{} {} {}", first, ratio, sets);
            }
        }
        assert_eq!(rate_cents_min(4, 8, Some(150)), 150);
        assert_eq!(rate_cents_min(4, 2, Some(150)), 200);
        assert_eq!(rate_cents_min(4, 8, Some(0)), 50);
    }

    #[test]
    fn additional_sets_constant_tail_is_exact() {
        // The limit 5*10^8/3471 is below 144051.5 ...
        assert!(2 * 500_000_000u128 < 2 * 144_051 * 3471 + 3471);
        // ... and the exact series is already 144051 from k = 32 onwards.
        for k in 32..160u32 {
            assert_eq!(additional_sets_exact(k), 144051, "k = {}", k);
        }
        for k in 1..32u32 {
            assert!(additional_sets_exact(k) < 144051);
            assert!(additional_sets_exact(k) >= additional_sets_exact(k - 1));
        }
    }

    #[test]
    fn additional_sets_match_hardware_pow() {
        // The legacy Math.pow evaluation, emulated with hardware doubles; P26
        // §8.3 says it equals the exact rational for every set count.
        for sets in 2..=2000u32 {
            let q: f64 = 0.6529;
            let v = 0.05 * (1.0 - q.powf((sets - 1) as f64)) / (1.0 - q);
            let micro = halfup_f64(v * 1e6);
            assert_eq!(additional_sets_u(sets as u128), micro, "sets = {}", sets);
        }
    }

    #[test]
    fn rate_equals_decimal_half_up_except_exact_ties() {
        // P26 §8.1: RATE(n, d) = HALFUP(100n/d) unless 200n/d is an odd integer.
        for n in [1u64, 4, 13, 400, 3941, 6529, 9999] {
            for d in 1..20_000u64 {
                let tie = (200 * n as u128) % d as u128 == 0 && ((200 * n as u128) / d as u128) % 2 == 1;
                if !tie {
                    assert_eq!(rate_cents(n, d, false), halfup_ratio(100 * n as u128, d as u128), "RATE({}, {})", n, d);
                }
            }
        }
    }

    #[test]
    fn base_equals_legacy_double_rounding() {
        // P26 §8.2: BASE equals round(round(r/100 * raw, 3)) evaluated with
        // doubles, as Math.round(Math.round(x * 1000) / 1000).
        let legacy = |r: u64, raw: u64| -> u128 {
            let x = (r as f64 / 100.0) * raw as f64;
            let y = halfup_f64(x * 1000.0) as f64 / 1000.0;
            halfup_f64(y)
        };
        for r in 1..2_000u64 {
            for raw in 0..400u64 {
                assert_eq!(base(r as u128, raw as u128), legacy(r, raw), "BASE({}, {})", r, raw);
            }
        }
        let mut rng = XorShift(4242);
        for _ in 0..200_000 {
            let r = 1 + rng.next() % 1_000_000;
            let raw = rng.next() % 10_000_000;
            assert_eq!(base(r as u128, raw as u128), legacy(r, raw), "BASE({}, {})", r, raw);
        }
    }

    /// Multipliers for which a final tie can round down: a tie exists
    /// (`base*beta = 50 mod 100` is solvable) and the relative error `delta`
    /// of `B64(beta/100)` exceeds `2^-54`. When `delta <= 2^-54` the exact
    /// product `v(1 - delta)` of a tie value `v < 2^(e+1)` is within
    /// `2^(e-53)`, half an ulp, of `v`, so it rounds back to `v`.
    const TIE_ROUNDS_DOWN: [u64; 14] = [113, 114, 115, 117, 138, 139, 141, 163, 201, 203, 205, 207, 209, 211];

    #[test]
    fn final_equals_decimal_except_ties() {
        // P26 §8.4: FINAL = (base*beta + 50) div 100 unless base*beta = 50
        // mod 100.
        let mut rounds_down = std::collections::BTreeSet::new();
        for beta in 100..=224u64 {
            for b in 0..10_000u64 {
                let prod = b as u128 * beta as u128;
                let dec = (prod + 50) / 100;
                if prod % 100 != 50 {
                    assert_eq!(final_tdh(b, beta), dec, "FINAL({}, {})", b, beta);
                } else if final_tdh(b, beta) < dec {
                    rounds_down.insert(beta);
                }
            }
        }
        assert_eq!(rounds_down.into_iter().collect::<Vec<_>>(), TIE_ROUNDS_DOWN.to_vec());
    }

    #[test]
    fn final_tie_multipliers_versus_spec_list() {
        let gcd = |mut a: u64, mut b: u64| {
            while b != 0 {
                (a, b) = (b, a % b);
            }
            a
        };
        let mut below = Vec::new();
        let mut can_round_down = Vec::new();
        for beta in 100..=224u64 {
            let f = b64_div(beta, 100);
            let s = (-f.e) as u32;
            let scaled = (beta as u128) << s; // beta * 2^s, compared with 100 m
            let hundred_m = 100 * f.m as u128;
            if hundred_m < scaled {
                below.push(beta);
                let ties_exist = 50 % gcd(beta, 100) == 0;
                if ties_exist && ((scaled - hundred_m) << 54) > scaled {
                    can_round_down.push(beta);
                }
            }
        }
        // The multipliers whose B64(beta/100) is below beta/100 (P26 §8.4) ...
        let mut listed: Vec<u64> = (113..=124).chain(138..=149).chain(163..=174).chain(188..=199).collect();
        listed.extend((201..=223).step_by(2));
        assert_eq!(below, listed);
        // ... of which only the 14 that P26 §8.4 lists can round a tie down.
        assert_eq!(can_round_down, TIE_ROUNDS_DOWN.to_vec());
    }

    #[test]
    fn beta_has_no_ties() {
        // meme_u + grad_u is never 5000 mod 10^4 (P26 §8.3); check the sums
        // that the season and Gradient terms can produce.
        for seasons in 0..=20u128 {
            for sets in 0..=40u128 {
                for g in 0..=5u128 {
                    let meme = if sets >= 1 { 50_000 * seasons + additional_sets_u(sets) } else { 0 };
                    assert_ne!((meme + 20_000 * g) % 10_000, 5_000);
                }
            }
        }
        assert_eq!(beta_cents(103_959, 0), 110);
        assert_eq!(beta_cents(150_000, 40_000), 119);
    }
}
