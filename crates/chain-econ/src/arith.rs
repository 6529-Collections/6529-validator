//! Exact integer arithmetic: `mul_div` with a 256-bit intermediate (P31
//! §6.1), so `a * b / c` never overflows before the division.

/// `floor(a * b / c)`, or `None` when `c` is zero or the result needs more
/// than 128 bits.
pub fn mul_div(a: u128, b: u128, c: u128) -> Option<u128> {
    mul_div_rem(a, b, c).map(|(q, _)| q)
}

/// `(floor(a * b / c), (a * b) mod c)`, or `None` as for `mul_div`.
pub fn mul_div_rem(a: u128, b: u128, c: u128) -> Option<(u128, u128)> {
    if c == 0 {
        return None;
    }
    let (hi, lo) = mul_wide(a, b);
    if hi == 0 {
        return Some((lo / c, lo % c));
    }
    if hi >= c {
        return None;
    }
    // Long division of the 256-bit (hi, lo) by c, one bit at a time: the
    // remainder stays below c, so it fits in 129 bits, tracked as a flag.
    let mut rem = hi;
    let mut q: u128 = 0;
    for i in (0..128).rev() {
        let carry = rem >> 127;
        rem = (rem << 1) | ((lo >> i) & 1);
        q <<= 1;
        if carry == 1 || rem >= c {
            rem = rem.wrapping_sub(c);
            q |= 1;
        }
    }
    Some((q, rem))
}

/// `floor(a * b / 2^128)`, the high half of the 256-bit product: exact for
/// every pair of u128 (7.4's closed form, `vesting::closed_ratio`).
pub fn mul_hi(a: u128, b: u128) -> u128 {
    mul_wide(a, b).0
}

/// The full 256-bit product, as (high, low) halves.
fn mul_wide(a: u128, b: u128) -> (u128, u128) {
    const M: u128 = u64::MAX as u128;
    let (a1, a0) = (a >> 64, a & M);
    let (b1, b0) = (b >> 64, b & M);
    let p00 = a0 * b0;
    let p01 = a0 * b1;
    let p10 = a1 * b0;
    let p11 = a1 * b1;
    let mid = (p00 >> 64) + (p01 & M) + (p10 & M);
    let lo = (p00 & M) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    (hi, lo)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_and_exact() {
        assert_eq!(mul_div(10, 20, 7), Some(28));
        assert_eq!(mul_div(5, 5, 0), None);
        assert_eq!(mul_div(0, u128::MAX, 1), Some(0));
    }

    #[test]
    fn wide_intermediate() {
        // (2^128 - 1)^2 / (2^128 - 1) = 2^128 - 1.
        assert_eq!(mul_div(u128::MAX, u128::MAX, u128::MAX), Some(u128::MAX));
        assert_eq!(mul_div(u128::MAX, 3, 4), Some(u128::MAX / 4 * 3 + 2));
        assert_eq!(mul_div(u128::MAX, 2, 1), None);
        // 2^127 * 2^10 / 2^20 = 2^117.
        assert_eq!(mul_div(1 << 127, 1 << 10, 1 << 20), Some(1 << 117));
        // The high half: 2^127 * 2^127 / 2^128 = 2^126; (2^128 - 1)^2 / 2^128
        // = 2^128 - 2; below 2^128 the product's high half is 0.
        assert_eq!(mul_hi(1 << 127, 1 << 127), 1 << 126);
        assert_eq!(mul_hi(u128::MAX, u128::MAX), u128::MAX - 1);
        assert_eq!((mul_hi(1 << 64, 1 << 63), mul_hi(1 << 64, 1 << 64)), (0, 1));
        assert_eq!(mul_hi(u128::MAX, 3), 2);
    }

    #[test]
    fn against_a_slow_reference() {
        // Products under 2^128 checked against plain arithmetic; wide ones
        // by multiplying back.
        let xs = [0u128, 1, 2, 3, 7, 91, 1 << 63, (1 << 64) - 1, 1 << 64, 10u128.pow(18), 21 * 10u128.pow(27)];
        for &a in &xs {
            for &b in &xs {
                for &c in &[1u128, 2, 3, 91, 1 << 64, 10u128.pow(18) + 7] {
                    match a.checked_mul(b) {
                        Some(p) => assert_eq!(mul_div(a, b, c), Some(p / c), "{a} {b} {c}"),
                        None => {
                            if let Some((q, r)) = mul_div_rem(a, b, c) {
                                assert!(r < c);
                                // q*c <= a*b < (q+1)*c, in 256 bits.
                                let (h1, l1) = mul_wide(q, c);
                                let (h2, l2) = mul_wide(a, b);
                                assert!((h1, l1) <= (h2, l2));
                                let (h3, l3) = mul_wide(q + 1, c);
                                assert!((h3, l3) > (h2, l2));
                            }
                        }
                    }
                }
            }
        }
    }
}
