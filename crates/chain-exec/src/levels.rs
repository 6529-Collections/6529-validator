//! An identity's level (P61 1.14, rule version 6): REP and TDH, on
//! 6529.io's table to level 100, then 4% a level with no top (D191).
//!
//! ```text
//! level(p, N) = LEVEL(REP(p) + TDH(p, N))     exact integers
//! REP(p)      = RatingTotal[(1 PRINCIPAL, p, 1 REP, ALL)].sum, 0 when absent
//! TDH(p, N)   = cap(p) of 5.5 on TDH day N
//! LEVEL(x)    = the largest L with x at least minTdh(L); 0 when x is negative
//! minTdh(L)   = MIN_SCORE[L] for L up to 100;
//!               minTdh(L - 1) + floor(minTdh(L - 1) / 25) for L above 100
//! ```
//!
//! Levels 0 to 100 are 6529.io's (6529seize-backend):
//! `src/profiles/profile-level.ts`'s `getLevelFromScore` over its table,
//! which `MIN_SCORE` copies. Above 100 the owner's ruling of 22 Nov
//! (D191) removes the cap: level 101 needs 26,000,000, 102 needs
//! 27,040,000, and each level 4% more than the one before, rounded down;
//! D191 has 6529.io change `getLevelFromScore` the same way. No level is
//! lower than under the table alone, and a level fits in a u16: the
//! largest i128 is at level 1,910. The chain's score is
//! `rep + boosted_tdh`: `rep` the sum of every REP rating the profile received, all categories, the
//! chain's ALL total; `boosted_tdh` the identity's consolidated TDH with
//! its boost (`tdh_consolidation.boosted_tdh`), which on the chain is its
//! cluster's `identityTDH` in the day's wallet list (P26's final TDH of the
//! identity record; `commit::tdh`), and `cap(p)` is that `identityTDH` for
//! an identity whose wallets are its whole cluster. 6529.io's own score,
//! `level_raw` (`src/identity-metrics-sync.ts`), adds a third term the
//! chain doesn't count, so an identity can sit lower on the chain than on
//! 6529.io.
//!
//! No rule of rule version 6 reads a level: the node serves it, and a
//! later rule version that lets groups or policies read it brings it into
//! consensus.

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::ops::{MATTER_REP, TARGET_PRINCIPAL};

use crate::bindings::bound_wallets;
use crate::error::ExecError;
use crate::ratings::{cap, lists};
use crate::tdh::{self, DayLists, TdhInputs};
use crate::typed::{self, RatingTotal};

/// The last level of 6529.io's table; above it each level is a 4% step.
pub const TABLE_TOP: u16 = 100;

/// Above level 100, `minTdh(L) = minTdh(L - 1) + minTdh(L - 1) / STEP_DIV`.
pub const STEP_DIV: i128 = 25;

/// The level of the largest i128 score, 1,910: `minTdh` of the next
/// level is past what an i128 holds.
pub const LEVEL_OF_I128_MAX: u16 = (LEVELS - 1) as u16;

/// Levels 0 to `LEVEL_OF_I128_MAX`.
const LEVELS: usize = level_count();

/// `minTdh(L)` of every level an i128 reaches: `MIN_SCORE`, then the 4%
/// steps, strictly increasing. `level_of` searches it, so a level costs
/// about 11 comparisons, the same for every score.
static THRESHOLDS: [i128; LEVELS] = thresholds();

/// The least score of each level, 0 to 100: 6529.io's table
/// (`src/profiles/profile-level.ts`, `LEVELS`), as P61 1.14 writes it:
/// eleven scores, then runs at a fixed step. `tests::the_table_is_6529ios`
/// holds it to 6529.io's list, entry by entry.
pub const MIN_SCORE: [u64; TABLE_TOP as usize + 1] = min_scores();

/// Levels 0 to 10.
const HEAD: [u64; 11] = [0, 25, 50, 100, 250, 500, 1_000, 1_500, 3_000, 5_000, 7_500];

/// Levels 11 to 100: runs of (first, last, step).
const RUNS: [(u64, u64, u64); 7] = [
    (10_000, 50_000, 5_000),
    (60_000, 200_000, 10_000),
    (220_000, 500_000, 20_000),
    (550_000, 1_000_000, 50_000),
    (1_250_000, 5_000_000, 250_000),
    (5_500_000, 10_000_000, 500_000),
    (11_000_000, 25_000_000, 1_000_000),
];

const fn min_scores() -> [u64; TABLE_TOP as usize + 1] {
    let mut t = [0u64; TABLE_TOP as usize + 1];
    let mut i = 0;
    while i < HEAD.len() {
        t[i] = HEAD[i];
        i += 1;
    }
    let mut r = 0;
    while r < RUNS.len() {
        let (first, last, step) = RUNS[r];
        let mut x = first;
        while x <= last {
            t[i] = x;
            i += 1;
            x += step;
        }
        r += 1;
    }
    assert!(i == t.len(), "the runs fill levels 11 to 100");
    t
}

/// How many levels an i128 reaches: the table's 101, then one for each
/// 4% step until the next threshold is past `i128::MAX`.
const fn level_count() -> usize {
    let mut n = TABLE_TOP as usize + 1;
    let mut t = MIN_SCORE[TABLE_TOP as usize] as i128;
    while let Some(next) = t.checked_add(t / STEP_DIV) {
        t = next;
        n += 1;
    }
    n
}

const fn thresholds() -> [i128; LEVELS] {
    let mut out = [0i128; LEVELS];
    let mut i = 0;
    while i <= TABLE_TOP as usize {
        out[i] = MIN_SCORE[i] as i128;
        i += 1;
    }
    while i < LEVELS {
        out[i] = out[i - 1] + out[i - 1] / STEP_DIV;
        i += 1;
    }
    out
}

/// `LEVEL(x)`: the largest level whose least score `x` reaches; 0 for a
/// negative `x`. Below level 100's 25,000,000 it is the table's level,
/// and from there one more for each 4% step `x` reaches.
pub fn level_of(x: i128) -> u16 {
    // THRESHOLDS[0] is 0, so a non-negative x reaches at least one level.
    let reached = THRESHOLDS.partition_point(|&m| m <= x);
    reached.saturating_sub(1) as u16
}

/// `minTdh(level)`: the least score of `level`, `None` past
/// `LEVEL_OF_I128_MAX`, whose threshold no i128 holds.
pub fn min_score(level: u16) -> Option<i128> {
    THRESHOLDS.get(usize::from(level)).copied()
}

/// What a level sums, read from state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LevelInputs {
    /// REP received, every category: `RatingTotal[(1, p, REP, ALL)].sum`.
    pub rep: i128,
    /// TDH on the day: `cap(p)`, 0 before the first day.
    pub tdh: u128,
}

impl LevelInputs {
    /// `REP + TDH`; it saturates, which no chain's sums reach.
    pub fn raw(&self) -> i128 {
        let tdh = i128::try_from(self.tdh).unwrap_or(i128::MAX);
        self.rep.saturating_add(tdh)
    }

    /// The level of the sum.
    pub fn level(&self) -> u16 {
        level_of(self.raw())
    }
}

/// p's REP received, every category: 0 when it has none.
pub fn rep<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<i128, ExecError> {
    let k = keys::rating_total(TARGET_PRINCIPAL, p, MATTER_REP, &lists::ALL);
    Ok(typed::get::<RatingTotal, _>(view, &k)?.sum)
}

/// p's level inputs on the applied day `day`, or with no TDH when `day` is
/// `None` (no day applied yet).
pub fn inputs_on<V: StateView + ?Sized>(
    view: &V,
    inputs: &dyn TdhInputs,
    day: Option<&DayLists>,
    p: &B32,
) -> Result<LevelInputs, ExecError> {
    let tdh = match day {
        Some(d) => cap::cap_wallets_on(inputs, d, &bound_wallets(view, p)?)?,
        None => 0,
    };
    Ok(LevelInputs { rep: rep(view, p)?, tdh })
}

/// p's level inputs on the day execution reads now (`Meta.tdhCycleCurrent`).
pub fn inputs_now<V: StateView + ?Sized>(view: &V, inputs: &dyn TdhInputs, p: &B32) -> Result<LevelInputs, ExecError> {
    inputs_on(view, inputs, tdh::current_day(view)?.as_ref(), p)
}

/// p's level inputs on TDH day `day`, `None` when state no longer (or not
/// yet) holds that day. REP is as state holds it now.
pub fn inputs_on_day<V: StateView + ?Sized>(
    view: &V,
    inputs: &dyn TdhInputs,
    day: u32,
    p: &B32,
) -> Result<Option<LevelInputs>, ExecError> {
    match tdh::day_lists(view, day)? {
        Some(d) => Ok(Some(inputs_on(view, inputs, Some(&d), p)?)),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tdh::{HeldLists, TdhLeaf};
    use crate::typed::{put, AddressBinding, BoundAt, Meta, Principal};
    use chain_state::State;

    /// 6529.io's `LEVELS` (src/profiles/profile-level.ts),
    /// minTdh of levels 0 to 100 as the file lists them.
    const IO_LEVELS: [u64; 101] = [
        0, 25, 50, 100, 250, 500, 1000, 1500, 3000, 5000, 7500, 10000, 15000, 20000, 25000, 30000, 35000, 40000, 45000,
        50000, 60000, 70000, 80000, 90000, 100000, 110000, 120000, 130000, 140000, 150000, 160000, 170000, 180000,
        190000, 200000, 220000, 240000, 260000, 280000, 300000, 320000, 340000, 360000, 380000, 400000, 420000, 440000,
        460000, 480000, 500000, 550000, 600000, 650000, 700000, 750000, 800000, 850000, 900000, 950000, 1000000,
        1250000, 1500000, 1750000, 2000000, 2250000, 2500000, 2750000, 3000000, 3250000, 3500000, 3750000, 4000000,
        4250000, 4500000, 4750000, 5000000, 5500000, 6000000, 6500000, 7000000, 7500000, 8000000, 8500000, 9000000,
        9500000, 10000000, 11000000, 12000000, 13000000, 14000000, 15000000, 16000000, 17000000, 18000000, 19000000,
        20000000, 21000000, 22000000, 23000000, 24000000, 25000000,
    ];

    #[test]
    fn the_table_is_6529ios() {
        assert_eq!(MIN_SCORE, IO_LEVELS);
        assert!(MIN_SCORE.windows(2).all(|w| w[0] < w[1]));
        // Levels 20, 34, 35, 49, 50, 59, 60, 75, 76, 85, 86: where a step
        // changes (P61 1.14).
        for (l, m) in [
            (20, 60_000),
            (34, 200_000),
            (35, 220_000),
            (49, 500_000),
            (50, 550_000),
            (59, 1_000_000),
            (60, 1_250_000),
            (75, 5_000_000),
            (76, 5_500_000),
            (85, 10_000_000),
            (86, 11_000_000),
            (100, 25_000_000),
        ] {
            assert_eq!(MIN_SCORE[l], m, "level {l}");
        }
    }

    #[test]
    fn every_threshold_and_one_below() {
        // getLevelFromScore: the first level, from the top, whose minTdh the
        // score reaches; 0 when none does.
        for (l, &m) in MIN_SCORE.iter().enumerate() {
            let l = l as u16;
            assert_eq!(min_score(l), Some(i128::from(m)));
            assert_eq!(level_of(i128::from(m)), l, "at level {l}'s threshold");
            if m > 0 {
                assert_eq!(level_of(i128::from(m) - 1), l - 1, "one below level {l}'s threshold");
            }
            assert_eq!(level_of(i128::from(m) + 1), l, "one above level {l}'s threshold");
        }
        // Above 100, every level's threshold to the last an i128 holds.
        for l in TABLE_TOP..=LEVEL_OF_I128_MAX {
            let m = min_score(l).unwrap();
            assert_eq!(level_of(m), l, "at level {l}'s threshold");
            assert_eq!(level_of(m - 1), l - 1, "one below level {l}'s threshold");
            if l < LEVEL_OF_I128_MAX {
                assert_eq!(min_score(l + 1), Some(m + m / 25), "level {}", l + 1);
            }
        }
        assert_eq!(min_score(LEVEL_OF_I128_MAX + 1), None);
        assert_eq!(min_score(u16::MAX), None);
        assert_eq!(level_of(-1), 0);
        assert_eq!(level_of(i128::MIN), 0);
    }

    /// LEVEL as P61 1.14 writes it: the table below 25,000,000, then from
    /// L = 100 and t = 25,000,000, while x - t >= floor(t / 25), one more
    /// level.
    fn level_by_loop(x: i128) -> u16 {
        let top = i128::from(MIN_SCORE[TABLE_TOP as usize]);
        if x < top {
            let reached = MIN_SCORE.partition_point(|&m| i128::from(m) <= x);
            return reached.saturating_sub(1) as u16;
        }
        let (mut level, mut t) = (TABLE_TOP, top);
        while x - t >= t / STEP_DIV {
            (level, t) = (level + 1, t + t / STEP_DIV);
        }
        level
    }

    #[test]
    fn the_search_is_the_loop() {
        assert_eq!(LEVEL_OF_I128_MAX, 1_910);
        assert_eq!(THRESHOLDS.len(), 1_911);
        assert!(THRESHOLDS.windows(2).all(|w| w[0] < w[1]));
        // Every threshold, one below and one above, then scores spread over
        // the whole i128 range.
        for &m in &THRESHOLDS {
            for x in [m - 1, m, m.saturating_add(1)] {
                assert_eq!(level_of(x), level_by_loop(x), "score {x}");
            }
        }
        let mut x: i128 = 1;
        while x < i128::MAX / 4 {
            for y in [-x, x - 1, x, x + 1, x + x / 3] {
                assert_eq!(level_of(y), level_by_loop(y), "score {y}");
            }
            x = x * 3 + 1;
        }
        for y in [i128::MIN, -1, 0, i128::MAX - 1, i128::MAX] {
            assert_eq!(level_of(y), level_by_loop(y), "score {y}");
        }
    }

    #[test]
    fn the_borders_above_100() {
        // (score, level): the first steps, a level's threshold and one
        // below, large scores and the integer ends (P61 1.14's figures and
        // the levels vectors').
        for (x, l) in [
            (24_999_999i128, 99u16),
            (25_000_000, 100),
            (25_999_999, 100),
            (26_000_000, 101),
            (27_039_999, 101),
            (27_040_000, 102),
            (30_416_321, 104),
            (30_416_322, 105),
            (37_006_101, 109),
            (37_006_102, 110),
            (50_645_402, 118),
            (177_667_015, 150),
            (250_000_000, 158),
            (1_000_000_000, 194),
            (1_262_623_143, 199),
            (1_262_623_144, 200),
            (63_768_715_854, 300),
            (1_000_000_000_000, 370),
            ((1 << 53) - 1, 602),
            (8_885_382_734_061_690, 602),
            (i128::from(i64::MAX), 779),
            (i128::from(u64::MAX), 796),
            (169_154_650_588_945_468_339_160_831_043_053_298_197, 1_909),
            (169_154_650_588_945_468_339_160_831_043_053_298_198, LEVEL_OF_I128_MAX),
            (i128::MAX, LEVEL_OF_I128_MAX),
        ] {
            assert_eq!(level_of(x), l, "score {x}");
        }
        assert_eq!(min_score(101), Some(26_000_000));
        assert_eq!(min_score(102), Some(27_040_000));
        assert_eq!(min_score(200), Some(1_262_623_144));
        assert_eq!(min_score(LEVEL_OF_I128_MAX), Some(169_154_650_588_945_468_339_160_831_043_053_298_198));
    }

    #[test]
    fn nobody_moves_down() {
        // The table alone, capped at 100, against the new rule: equal below
        // 25,000,000, never lower above it.
        let capped = |x: i128| {
            let reached = MIN_SCORE.partition_point(|&m| i128::from(m) <= x);
            reached.saturating_sub(1) as u16
        };
        let mut x: i128 = 1;
        while x < i128::MAX / 4 {
            for y in [x - 1, x, x + 1] {
                let (old, new) = (capped(y), level_of(y));
                assert!(new >= old, "score {y}");
                if y < 25_000_000 {
                    assert_eq!(new, old, "score {y}");
                }
            }
            x = x * 3 + 1;
        }
        // A higher score never gives a lower level.
        let mut last = 0;
        for x in (-1_000i128..400_000_000).step_by(99_991) {
            let l = level_of(x);
            assert!(l >= last, "score {x}");
            last = l;
        }
    }

    #[test]
    fn the_sum_is_rep_and_tdh() {
        // (rep, tdh, level): REP + TDH, then 6529.io's table.
        for (rep, tdh, level) in [
            (0i128, 0u128, 0u16),
            (24, 0, 0),
            (25, 0, 1),
            (0, 25, 1),
            (10, 15, 1),
            (10, 14, 0),
            (-100, 50, 0),
            (-100, 200, 3),
            (0, 5_000, 9),
            (1_000, 3_999, 8),
            (1_000, 4_000, 9),
            (100_000, 449_999, 49),
            (100_000, 450_000, 50),
            (-1_000_000, 26_000_000, 100),
            (0, 26_000_000, 101),
            (-30_000_000, 29_000_000, 0),
            (0, u128::MAX, LEVEL_OF_I128_MAX),
        ] {
            let x = LevelInputs { rep, tdh };
            assert_eq!(x.level(), level, "rep {rep}, tdh {tdh}");
        }
        assert_eq!(LevelInputs { rep: -5, tdh: 3 }.raw(), -2);
        assert_eq!(LevelInputs { rep: i128::MAX, tdh: 1 }.raw(), i128::MAX);
    }

    #[test]
    fn inputs_from_state() {
        let p: B32 = [0x51; 32];
        let (w1, w2) = ([0x61; 20], [0x62; 20]);
        let mut s = State::new();
        let pr = Principal { kind: 1, status: 1, wallets: 2, ..Principal::default() };
        put(&mut s, &keys::principal(&p), &pr).unwrap();
        for (i, w) in [w1, w2].iter().enumerate() {
            put(&mut s, &keys::bound_at(&p, i as u8), &BoundAt { address: *w }).unwrap();
            put(&mut s, &keys::address_binding(w), &AddressBinding { principal_id: p, via: 7, ..Default::default() })
                .unwrap();
        }
        let mut held = HeldLists::new();
        // Nothing yet: no ratings, no day.
        assert_eq!(inputs_now(&s, &held, &p), Ok(LevelInputs::default()));
        let k = keys::rating_total(TARGET_PRINCIPAL, &p, MATTER_REP, &lists::ALL);
        put(&mut s, &k, &RatingTotal { sum: 1_200, raters: 3 }).unwrap();
        // A category's total is not ALL's.
        let cat = keys::rating_total(TARGET_PRINCIPAL, &p, MATTER_REP, &[0x0c; 32]);
        put(&mut s, &cat, &RatingTotal { sum: 900, raters: 2 }).unwrap();
        // Day 3: the identity's two wallets are one cluster of 2,000 TDH,
        // with a third wallet of another cluster that p doesn't hold.
        let cid = [0xc1; 32];
        let leaves = vec![
            TdhLeaf { wallet: w1, cid, identity_tdh: 2_000, wallet_tdh: 1_500, wallet_count: 2 },
            TdhLeaf { wallet: w2, cid, identity_tdh: 2_000, wallet_tdh: 600, wallet_count: 2 },
            TdhLeaf { wallet: [0x63; 20], cid: [0xc2; 32], identity_tdh: 9_000, wallet_tdh: 9_000, wallet_count: 1 },
        ];
        let d = held.insert_lists(3, crate::tdh::Lists { leaves, ..Default::default() }).unwrap();
        put(&mut s, &keys::tdh_day(3), &d.tdh_day()).unwrap();
        put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 3 }).unwrap();
        let x = inputs_now(&s, &held, &p).unwrap();
        assert_eq!(x, LevelInputs { rep: 1_200, tdh: 2_000 });
        assert_eq!((x.raw(), x.level()), (3_200, 8));
        assert_eq!(inputs_on_day(&s, &held, 3, &p), Ok(Some(x)));
        assert_eq!(inputs_on_day(&s, &held, 2, &p), Ok(None), "a day state doesn't hold");
        // Another identity with nothing: level 0.
        assert_eq!(inputs_now(&s, &held, &[0x52; 32]).map(|x| x.level()), Ok(0));
        // One of the cluster's two wallets alone: the lesser of its
        // walletTDH and its share of the cluster's TDH (5.5),
        // floor(2,000 x 1,500 / 2,100) = 1,428.
        let mut one = s.fork();
        put(&mut one, &keys::principal(&p), &Principal { wallets: 1, ..pr }).unwrap();
        assert_eq!(inputs_now(&one, &held, &p).map(|x| x.tdh), Ok(1_428));
    }
}
