//! Python's `random.Random` for the tests that replay the reference's
//! seeded draws (`gapShortcut`'s random worlds, `fixEntries`' sequences).

#![allow(dead_code)]

/// Python's `random.Random` (MT19937, seeded by `init_by_array` with an
/// int's 32-bit words) and the draws the reference's vectors make with it:
/// `choice`, `randint` and `sample`, by `_randbelow`'s rejection over
/// `getrandbits`, as CPython 3.12 makes them.
pub struct PyRandom {
    mt: [u32; 624],
    i: usize,
}

impl PyRandom {
    pub fn new(seed: u32) -> PyRandom {
        let mut mt = [0u32; 624];
        mt[0] = 19_650_218;
        for i in 1..624 {
            mt[i] = 1_812_433_253u32.wrapping_mul(mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_add(i as u32);
        }
        // init_by_array([seed])
        let (mut i, mut j) = (1usize, 0u32);
        for _ in 0..624 {
            mt[i] =
                (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_664_525)).wrapping_add(seed).wrapping_add(j);
            i += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
            j = 0;
        }
        for _ in 0..623 {
            mt[i] = (mt[i] ^ (mt[i - 1] ^ (mt[i - 1] >> 30)).wrapping_mul(1_566_083_941)).wrapping_sub(i as u32);
            i += 1;
            if i >= 624 {
                mt[0] = mt[623];
                i = 1;
            }
        }
        mt[0] = 0x8000_0000;
        PyRandom { mt, i: 624 }
    }

    pub fn next_u32(&mut self) -> u32 {
        if self.i >= 624 {
            for k in 0..624 {
                let y = (self.mt[k] & 0x8000_0000) | (self.mt[(k + 1) % 624] & 0x7fff_ffff);
                let mut v = self.mt[(k + 397) % 624] ^ (y >> 1);
                if y & 1 != 0 {
                    v ^= 0x9908_b0df;
                }
                self.mt[k] = v;
            }
            self.i = 0;
        }
        let mut y = self.mt[self.i];
        self.i += 1;
        y ^= y >> 11;
        y ^= (y << 7) & 0x9d2c_5680;
        y ^= (y << 15) & 0xefc6_0000;
        y ^ (y >> 18)
    }

    /// `_randbelow(n)`, n from 1 to 2^32 - 1.
    pub fn below(&mut self, n: u64) -> u64 {
        let k = 64 - n.leading_zeros();
        loop {
            let r = u64::from(self.next_u32() >> (32 - k));
            if r < n {
                return r;
            }
        }
    }

    pub fn choice<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }

    pub fn randint(&mut self, a: u64, b: u64) -> u64 {
        a + self.below(b - a + 1)
    }

    /// `random()`: 53 bits from two words, `(a * 2^26 + b) / 2^53` with
    /// `a` the first word's top 27 bits and `b` the second's top 26.
    pub fn random(&mut self) -> f64 {
        let a = u64::from(self.next_u32() >> 5);
        let b = u64::from(self.next_u32() >> 6);
        (a * 67_108_864 + b) as f64 / 9_007_199_254_740_992.0
    }

    /// `sample(xs, k)` for a population at most 21 long: the pool draw.
    pub fn sample<T: Copy>(&mut self, xs: &[T], k: usize) -> Vec<T> {
        assert!(xs.len() <= 21 && k <= 5, "sample's set draw is not ported");
        let mut pool = xs.to_vec();
        let n = pool.len();
        let mut out = Vec::with_capacity(k);
        for i in 0..k {
            let j = self.below((n - i) as u64) as usize;
            out.push(pool[j]);
            pool[j] = pool[n - i - 1];
        }
        out
    }
}
