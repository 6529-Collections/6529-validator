//! The random mix of servers (D154): which server of a role gets the next
//! request, so that the traffic, and what each provider learns about the
//! validator, is spread across all of them rather than sent to the first.
//!
//! Randomness only spreads load; it decides nothing a check depends on,
//! since every answer is checked whichever server gave it. Each client is
//! seeded from the operating system's randomness (std's `RandomState`), so
//! two validators do not ask their servers in the same order.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};

/// A small thread-safe generator (SplitMix64).
pub(crate) struct Rng(AtomicU64);

impl Rng {
    /// Seeded from the operating system's randomness.
    pub(crate) fn new() -> Self {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(0x6529);
        Rng(AtomicU64::new(h.finish()))
    }

    /// The next 64 random bits.
    pub(crate) fn next_u64(&self) -> u64 {
        let mut z = self.0.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed).wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number in `[0, 1)`.
    pub(crate) fn unit(&self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// `items` (index, weight) in a random order: each place goes to one of
/// those left with a chance proportional to its weight. A weight that is
/// not positive counts as the smallest positive one.
pub(crate) fn weighted_order(rng: &Rng, items: &[(usize, f64)]) -> Vec<usize> {
    let mut left: Vec<(usize, f64)> =
        items.iter().map(|&(i, w)| (i, if w.is_finite() && w > 0.0 { w } else { f64::MIN_POSITIVE })).collect();
    let mut out = Vec::with_capacity(left.len());
    while !left.is_empty() {
        let total: f64 = left.iter().map(|&(_, w)| w).sum();
        let mut x = rng.unit() * total;
        let mut k = left.len() - 1;
        for (j, &(_, w)) in left.iter().enumerate() {
            if x < w {
                k = j;
                break;
            }
            x -= w;
        }
        out.push(left.remove(k).0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orders_are_permutations_weighted_by_rate() {
        let rng = Rng::new();
        let mut first = [0u32; 3];
        for _ in 0..30_000 {
            let o = weighted_order(&rng, &[(0, 1.0), (1, 1.0), (2, 2.0)]);
            let mut sorted = o.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, [0, 1, 2]);
            first[o[0]] += 1;
        }
        // Expected 7,500, 7,500 and 15,000; ten standard deviations apart.
        assert!((6_700..8_300).contains(&first[0]) && (6_700..8_300).contains(&first[1]), "{first:?}");
        assert!((14_000..16_000).contains(&first[2]), "{first:?}");
        assert_eq!(weighted_order(&rng, &[]), Vec::<usize>::new());
        assert_eq!(weighted_order(&rng, &[(7, 0.0)]), [7]);
    }

    #[test]
    fn two_generators_start_apart() {
        assert_ne!(Rng::new().next_u64(), Rng::new().next_u64());
        let r = Rng::new();
        assert!((0..1_000).all(|_| (0.0..1.0).contains(&r.unit())));
    }
}
