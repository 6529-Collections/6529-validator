//! Random runs of the rating lists (CHAIN-SPEC §5.5, §5.6): ratings set,
//! changed and deleted through `lists::set`, mixed with blocks' shares of
//! the daily scan (`scan::step`), whose reductions lower ratings and delete
//! those that reach 0. Caps change each day, budgets each block, so scans
//! and reductions stop part way. A rating is never set for the rater and
//! matter under reduction: RATING_SET refuses that (0x2705).
//!
//! After every step, read back from the records alone:
//! - each rater's `spent` is the sum of its ratings' absolute values, and
//!   its `count` their number;
//! - each total's `sum` and `raters` match the ratings it counts (ALL's
//!   every REP category of its target), and RatingByTarget lists exactly
//!   the ratings;
//! - each Rating's index round-trips through RatingAt, each RaterBudget's
//!   `raterIndex` through RaterAt, and neither list holds an entry past its
//!   length;
//! - `scanNext` never passes its list's length, nor a reduction's `next`
//!   its rater's count.
//!
//! The runs come from a fixed-seed generator, so a failure repeats.

use std::collections::BTreeMap;

use chain_exec::ratings::{lists, scan, RatingKey, ALL, NIC, REP};
use chain_exec::typed::{self, RaterAt, RaterBudget, Rating, RatingAt, RatingReduce, RatingScan, RatingTotal};
use chain_exec::ExecError;
use chain_state::keys::{self, family};
use chain_state::records;
use chain_state::state::{StateScan, StateView};
use chain_state::State;
use chain_tx::hash::{B32, ZERO32};

/// SplitMix64: small, and enough to pick steps.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

const RATERS: u8 = 8;
const CATEGORIES: [B32; 3] = [[0xc0; 32], [0xc1; 32], [0xc2; 32]];
const VALUES: [i64; 10] = [0, 0, 0, 1, -1, 7, -250, 1_000, -40_000, 1_000_000_000];
const CAPS: [u128; 6] = [0, 1, 100, 5_000, 1_000_000, u64::MAX as u128];
const BUDGETS: [u64; 8] = [0, 0, 3_000, 3_000, 22_000, 25_000, 60_000, 1_000_000];

fn family_of<V: StateScan>(s: &V, id: u16) -> Vec<Vec<u8>> {
    s.range(&id.to_be_bytes(), None, usize::MAX).unwrap().into_iter().map(|(k, _)| k).collect()
}

fn b32(x: &[u8]) -> B32 {
    x.try_into().unwrap()
}

fn u32_at(x: &[u8]) -> u32 {
    u32::from_be_bytes(x.try_into().unwrap())
}

/// The lists' invariants, read from the records alone.
fn check(s: &State, step: usize) {
    let ctx = |what: &str| format!("step {step}: {what}");
    // The ratings, by rater and matter.
    let mut by_rater: BTreeMap<(B32, u8), Vec<(RatingKey, Rating)>> = BTreeMap::new();
    let mut totals: BTreeMap<(u8, B32, u8, B32), (i128, u64)> = BTreeMap::new();
    for k in family_of(s, family::RATING) {
        let key = RatingKey {
            rater: b32(&k[2..34]),
            matter: k[34],
            target_kind: k[35],
            target: b32(&k[36..68]),
            category: b32(&k[68..100]),
        };
        let r = typed::get::<Rating, _>(s, &k).unwrap();
        assert_ne!(r.value, 0, "{}", ctx("a rating of 0 is deleted"));
        let by = keys::rating_by_target(key.target_kind, &key.target, key.matter, &key.category, &key.rater);
        assert!(records::exists(s, &by).unwrap(), "{}", ctx("a rating without RatingByTarget"));
        let mut count_in = vec![key.category];
        if key.matter == REP {
            count_in.push(ALL);
        }
        for c in count_in {
            let t = totals.entry((key.target_kind, key.target, key.matter, c)).or_default();
            t.0 += i128::from(r.value);
            t.1 += 1;
        }
        by_rater.entry((key.rater, key.matter)).or_default().push((key, r));
    }
    assert_eq!(
        family_of(s, family::RATING_BY_TARGET).len(),
        by_rater.values().map(Vec::len).sum::<usize>(),
        "{}",
        ctx("RatingByTarget")
    );
    // Totals: exactly the ones the ratings make.
    let mut stored = BTreeMap::new();
    for k in family_of(s, family::RATING_TOTAL) {
        let t = typed::get::<RatingTotal, _>(s, &k).unwrap();
        stored.insert((k[2], b32(&k[3..35]), k[35], b32(&k[36..68])), (t.sum, t.raters));
    }
    assert_eq!(stored, totals, "{}", ctx("totals"));
    // Each rater: spent, count, and both index lists.
    let mut raters_of: BTreeMap<u8, u32> = BTreeMap::new();
    for k in family_of(s, family::RATER_BUDGET) {
        let (rater, matter) = (b32(&k[2..34]), k[34]);
        let rb = typed::get::<RaterBudget, _>(s, &k).unwrap();
        let mine = by_rater.remove(&(rater, matter)).unwrap_or_default();
        assert!(!mine.is_empty(), "{}", ctx("a RaterBudget with no ratings"));
        let spent: u64 = mine.iter().map(|(_, r)| r.value.unsigned_abs()).sum();
        assert_eq!(rb.spent, spent, "{}", ctx("spent is the sum of absolute values"));
        assert_eq!(rb.count as usize, mine.len(), "{}", ctx("count"));
        for (key, r) in &mine {
            let at = typed::get::<RatingAt, _>(s, &keys::rating_at(&rater, matter, r.index)).unwrap();
            assert!(r.index < rb.count, "{}", ctx("an index past the count"));
            assert_eq!(
                (at.target_kind, at.target, at.category),
                (key.target_kind, key.target, key.category),
                "{}",
                ctx("RatingAt round trip")
            );
        }
        let at = typed::get::<RaterAt, _>(s, &keys::rater_at(matter, rb.rater_index)).unwrap();
        assert_eq!(at.rater, rater, "{}", ctx("RaterAt round trip"));
        *raters_of.entry(matter).or_default() += 1;
    }
    assert!(by_rater.is_empty(), "{}", ctx("ratings with no RaterBudget"));
    // No list entry past its length.
    for k in family_of(s, family::RATING_AT) {
        let rb = typed::get::<RaterBudget, _>(s, &keys::rater_budget(&b32(&k[2..34]), k[34])).unwrap();
        assert!(u32_at(&k[35..39]) < rb.count, "{}", ctx("a RatingAt past the count"));
    }
    let sc = typed::get::<RatingScan, _>(s, &keys::rating_scan()).unwrap();
    for m in [REP, NIC] {
        assert_eq!(sc.raters(m), raters_of.get(&m).copied().unwrap_or(0), "{}", ctx("the rater list's length"));
    }
    for k in family_of(s, family::RATER_AT) {
        assert!(u32_at(&k[3..7]) < sc.raters(k[2]), "{}", ctx("a RaterAt past the length"));
    }
    if sc.scan_matter != 0 {
        assert!(sc.scan_next <= sc.raters(sc.scan_matter), "{}", ctx("scanNext past the list"));
    }
    if records::exists(s, &keys::rating_reduce()).unwrap() {
        let red = typed::get::<RatingReduce, _>(s, &keys::rating_reduce()).unwrap();
        let rb = typed::get::<RaterBudget, _>(s, &keys::rater_budget(&red.rater, red.matter)).unwrap();
        assert!(red.next <= rb.count, "{}", ctx("a reduction's next past the count"));
        assert!(u128::from(red.num) < u128::from(red.den), "{}", ctx("a reduction that doesn't reduce"));
    }
}

/// One run of `steps` steps from `seed`. Returns how many ratings the
/// reductions changed or deleted, and how many scans finished.
fn run(seed: u64, steps: usize) -> (usize, u32) {
    let mut rng = Rng(seed);
    let mut s = State::new();
    let mut day: u32 = 1;
    // The binding step keeps up: each day's scan may start (CHAIN-SPEC 5.6).
    let bound = |s: &mut State, day: u32| {
        typed::put(s, &keys::binding_scan(), &typed::BindingScan { finished_day: day, ..Default::default() }).unwrap()
    };
    bound(&mut s, day);
    let mut caps: Vec<u128> = (0..RATERS).map(|_| rng.pick(&CAPS)).collect();
    let (mut reduced, mut height) = (0usize, 1u64);
    for i in 0..steps {
        if rng.below(10) < 6 {
            // Raters 1 to RATERS: no principal's id is zero, and a RaterAt
            // naming zero would be all zero, which state never stores.
            let rater = [1 + rng.below(u64::from(RATERS)) as u8; 32];
            let matter = if rng.below(3) == 0 { NIC } else { REP };
            if scan::reducing(&s, &rater, matter).unwrap() {
                continue;
            }
            let category = if matter == REP { rng.pick(&CATEGORIES) } else { ZERO32 };
            let target = [0x70 + rng.below(4) as u8; 32];
            let k = RatingKey { rater, matter, target_kind: 1, target, category };
            height += 1;
            lists::set(&mut s, &k, rng.pick(&VALUES), height, &ZERO32).unwrap();
        } else {
            if rng.below(4) == 0 {
                day += 1;
                bound(&mut s, day);
                caps = (0..RATERS).map(|_| rng.pick(&CAPS)).collect();
            }
            let before = family_of(&s, family::RATING).len();
            let values: Vec<i64> =
                family_of(&s, family::RATING).iter().map(|k| typed::get::<Rating, _>(&s, k).unwrap().value).collect();
            let budget = rng.pick(&BUDGETS);
            let mut cap_of =
                |_: &dyn StateView, r: &B32| -> Result<u128, ExecError> { Ok(caps[usize::from(r[0]) - 1]) };
            scan::step(&mut s, day, budget, &mut cap_of).unwrap();
            let after: Vec<i64> =
                family_of(&s, family::RATING).iter().map(|k| typed::get::<Rating, _>(&s, k).unwrap().value).collect();
            if family_of(&s, family::RATING).len() != before || after != values {
                reduced += 1;
            }
        }
        check(&s, i);
    }
    let finished = typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().finished_day;
    (reduced, finished)
}

#[test]
fn the_lists_hold_through_random_ratings_and_scans() {
    let (mut reduced, mut finished) = (0, 0);
    for seed in 0..16u64 {
        let (r, f) = run(0x6529_0000 + seed, 300);
        reduced += r;
        finished += u64::from(f);
    }
    // The runs reach what they test: reductions and finished scans.
    assert!(reduced > 400, "reductions: {reduced}");
    assert!(finished > 100, "scans finished: {finished}");
}
