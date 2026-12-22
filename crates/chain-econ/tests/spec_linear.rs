//! 7.4 under `vestRule` 2, rule version 3's linear vesting (D181,
//! the draft rules), held two ways:
//! - to the spec's vectors: `"7".linearVesting`'s pure cases, `oneAward`,
//!   `boundary`, `overlapping`, `merged`, `forfeitMidSchedule` and
//!   `transition`, through `chain_econ::linear` (the reference's
//!   `vectors_linear.py`), with `recordShape`'s size, `budget`'s prices and
//!   the mutations' cases;
//! - to an independent sum, by property tests: each amount `(n, x)`
//!   releases `floor(x / d)` on days `n + 1` to `n + d - 1` and
//!   `x - (d - 1) x floor(x / d)` on day `n + d` (the reference's
//!   `_by_awards`), summed over the amounts with no VestEntries at all.
//!
//! The checks of the core plan's section 5 that need no settle are here: one step over
//! a run of days releases what the days one at a time release, for every
//! split of the run; an entry releases exactly its amount; a merged list
//! releases what the two lists release apart; a list never holds more than
//! `d` entries and keeps its invariant (`Linear::check`) after each day.
//! The settle's own checks, the transition across A in a walk and the
//! conservation of issued against every balance, are spec_settle_logs'
//! replays of `linearVesting.log` and `switchLog` on the section 7 model,
//! and conservation's `linear` property test.

mod common;

use chain_econ::daily::{off_unit_estimate_linear, work};
use chain_econ::linear::{entries_left, merge_entries, Linear, VestEntry, MAX_VEST_ENTRIES, VEST_RECORD_BYTES};
use chain_econ::vesting::Vesting;
use common::{exact, int};
use proptest::prelude::*;
use serde_json::Value;

const E18: u128 = 1_000_000_000_000_000_000;
const D: Linear = Linear::V3;

/// The spec's vectors, chain-tx's pinned copy (the release).
fn vectors() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn linear() -> Value {
    vectors()["7"]["linearVesting"].clone()
}

fn entry(v: &Value) -> VestEntry {
    VestEntry { day: int(&v["day"]) as u32, part: int(&v["part"]), left: int(&v["left"]) }
}

fn entries(v: &Value) -> Vec<VestEntry> {
    v.as_array().unwrap().iter().map(entry).collect()
}

/// Each day's release from `lo` to `hi`, one day at a time, and the
/// entries left (the reference's `_run_days`).
fn run_days(l: &Linear, e: &[VestEntry], lo: u32, hi: u32) -> (Vec<u128>, Vec<VestEntry>) {
    let mut e = e.to_vec();
    let mut out = Vec::new();
    for t in lo..=hi {
        let (r, rest) = l.vest_range(&e, t, t).unwrap();
        out.push(r);
        e = rest;
    }
    (out, e)
}

/// 7.4's range rule (`_check_range_is_days`): one step over `lo` to `hi`
/// releases what the days one at a time release and leaves the same
/// entries.
fn range_is_days(l: &Linear, e: &[VestEntry], lo: u32, hi: u32) -> (u128, Vec<VestEntry>) {
    let (days, left) = run_days(l, e, lo, hi);
    let got = l.vest_range(e, lo, hi).unwrap();
    assert_eq!(got, (days.iter().sum(), left), "one step over days {lo} to {hi}");
    got
}

/// The independent sum: day `t`'s release over `(day, amount)` amounts
/// (`vectors_linear._by_awards`).
fn by_amounts(d: u32, amounts: &[(u32, u128)], t: u32) -> u128 {
    let d64 = u64::from(d);
    amounts
        .iter()
        .map(|&(n, x)| {
            let (n, t) = (u64::from(n), u64::from(t));
            let part = x / u128::from(d);
            if n < t && t < n + d64 {
                part
            } else if t == n + d64 {
                x - u128::from(d - 1) * part
            } else {
                0
            }
        })
        .sum()
}

// ---------------------------------------------------------- the vectors

#[test]
fn one_award() {
    let x = linear()["oneAward"].clone();
    let a = int(&x["amount"]);
    assert_eq!(a, 1_000 * E18 + 89);
    let n = int(&x["enteredDay"]) as u32;
    let e = D.entry_of(n, a);
    assert_eq!((e.part, e.left), (int(&x["part"]), a));
    let (days, left) = run_days(&D, &[e], n, n + 91);
    assert!(left.is_empty());
    assert_eq!(days[90], int(&x["lastDayRelease"]));
    assert_eq!(a - 90 * e.part, int(&x["remainder"]));
    for row in x["rows"].as_array().unwrap() {
        let t = int(&row["day"]) as usize;
        assert_eq!(days[t], int(&row["released"]), "day {t}");
        assert_eq!(days[..=t].iter().sum::<u128>(), int(&row["releasedTotal"]), "day {t}");
    }
    // Days 1 to 89 each release floor(a / 90), day 90 the rest, and day
    // 91 nothing: the award is all out on day 90.
    assert!(days[0] == 0 && days[1..90].iter().all(|r| *r == e.part));
    assert_eq!((days[90], days[91]), (a - 89 * e.part, 0));
    assert_eq!(days.iter().sum::<u128>(), a);
}

#[test]
fn boundary() {
    let x = linear()["boundary"].clone();
    let a = int(&x["amount"]);
    let e = [D.entry_of(0, a)];
    let (r89, left89) = range_is_days(&D, &e, 1, 89);
    assert_eq!((r89, left89[0].left), (int(&x["days1to89"]["released"]), int(&x["days1to89"]["left"])));
    assert_eq!(r89, 89 * (a / 90));
    let (r90, left90) = range_is_days(&D, &e, 1, 90);
    assert_eq!((r90, left90.len()), (int(&x["days1to90"]["released"]), 0));
    assert_eq!(r90, a);
    // 89 base units: a part of 0, released whole on day 90.
    let s = &x["eightyNine"];
    let small = D.entry_of(0, int(&s["amount"]));
    assert_eq!(small.part, int(&s["part"]));
    let (sd, sl) = run_days(&D, &[small], 1, 90);
    assert!(sd[..89].iter().all(|r| *r == 0) && sl.is_empty());
    assert_eq!(sd[89], int(&s["releasedOnDay90"]));
    // An entry past its last day releases everything it has left.
    let p = &x["pastItsLastDay"];
    let (lo, hi) = (int(&p["days"][0]) as u32, int(&p["days"][1]) as u32);
    assert_eq!(D.vest_range(&e, lo, hi).unwrap(), (int(&p["released"]), vec![]));
}

#[test]
fn overlapping() {
    let x = linear()["overlapping"].clone();
    // Day t's award is floor((7,919 t + 13) x 1e18 / 7) + t, t from 0 to
    // 129, as `awardsFormula` says; its first three and last two rows.
    let award = |t: u32| (u128::from(t) * 7_919 + 13) * E18 / 7 + u128::from(t);
    let awards: Vec<(u32, u128)> = (0..130).map(|t| (t, award(t))).collect();
    let rows = x["awards"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for r in rows {
        let t = int(&r["day"]) as u32;
        assert_eq!(int(&r["amount"]), award(t), "day {t}");
    }
    let (mut ents, mut rel, mut most) = (Vec::new(), Vec::new(), 0);
    for t in 0..=130u32 {
        let (r, rest) = D.vest_range(&ents, t, t).unwrap();
        rel.push(r);
        ents = rest;
        if t < 130 {
            ents = D.add_entry(&ents, t, awards[t as usize].1).unwrap();
        }
        D.check(&ents, t).unwrap();
        most = most.max(ents.len());
    }
    assert_eq!(most as u128, int(&x["mostEntries"]));
    assert_eq!(most, MAX_VEST_ENTRIES);
    for (t, r) in rel.iter().enumerate() {
        assert_eq!(*r, by_amounts(90, &awards, t as u32), "day {t}: the sum over the awards");
    }
    for r in x["releases"].as_array().unwrap() {
        let t = int(&r["day"]) as usize;
        assert_eq!(rel[t], int(&r["released"]), "day {t}");
    }
    let runs = x["runsChecked"].as_array().unwrap();
    assert_eq!(runs.len(), 5);
    for run in runs {
        range_is_days(&D, &ents, int(&run[0]) as u32, int(&run[1]) as u32);
    }
    let left = entries_left(&ents).unwrap();
    assert_eq!(left, int(&x["leftAfterDay130"]));
    assert_eq!(left, awards.iter().map(|a| a.1).sum::<u128>() - rel.iter().sum::<u128>());
    assert_eq!(ents.len() as u128, int(&x["entriesAfterDay130"]));
    // All out on day 129 + 90, and not before.
    let out = int(&x["fullyOutOnDay"]) as u32;
    assert_eq!(out, 129 + 90);
    assert!(D.vest_range(&ents, 131, out).unwrap().1.is_empty());
    assert_eq!(D.vest_range(&ents, 131, out - 1).unwrap().1.len(), 1);
}

#[test]
fn merged() {
    let x = linear()["merged"].clone();
    let a = [D.entry_of(10, 900 * E18 + 1), D.entry_of(12, 45 * E18)];
    let b = [D.entry_of(10, 30 * E18 + 7), D.entry_of(11, 3 * E18)];
    let (_, aa) = run_days(&D, &a, 11, 40);
    let (_, bb) = run_days(&D, &b, 11, 40);
    assert_eq!(aa, entries(&x["destination"]));
    assert_eq!(bb, entries(&x["folded"]));
    let m = merge_entries(&aa, &bb).unwrap();
    assert_eq!(m, entries(&x["merged"]));
    let (mr, ml) = run_days(&D, &m, 41, 110);
    let (ar, al) = run_days(&D, &aa, 41, 110);
    let (br, bl) = run_days(&D, &bb, 41, 110);
    assert_eq!(
        mr,
        ar.iter().zip(&br).map(|(p, q)| p + q).collect::<Vec<_>>(),
        "merged entries release what the two did"
    );
    assert!(ml.is_empty() && al.is_empty() && bl.is_empty());
    assert_eq!(mr.iter().sum::<u128>(), int(&x["releasedDays41to110"]));
    let d100 = &x["day100"];
    assert_eq!((mr[59], ar[59], br[59]), (int(&d100["merged"]), int(&d100["apart"][0]), int(&d100["apart"][1])));
}

#[test]
fn forfeit_mid_schedule() {
    let x = linear()["forfeitMidSchedule"].clone();
    let (mut ents, mut rel) = (Vec::new(), 0u128);
    for t in 0..40u32 {
        let (r, rest) = D.vest_range(&ents, t, t).unwrap();
        rel += r;
        ents = D.add_entry(&rest, t, u128::from(t + 1) * 11 * E18 + u128::from(t)).unwrap();
    }
    assert_eq!(rel, int(&x["releasedBeforeDay40"]));
    // The forfeit on day 40 takes every entry: F is all of their left, and
    // F enters FORFEIT_POOL on day 40, the day before the next walk's.
    let f = entries_left(&ents).unwrap();
    assert_eq!(f, int(&x["forfeited"]));
    let pool = D.schedule(&[], f, 40).unwrap();
    assert_eq!(pool, vec![entry(&x["poolEntry"])]);
    let (q, pl) = run_days(&D, &pool, 41, 131);
    assert!(pl.is_empty() && q.iter().sum::<u128>() == f, "the pool returns all of F");
    assert!(q[..89].iter().all(|r| *r == f / 90) && q[90] == 0, "in equal parts from day 41, the rest on day 130");
    for r in x["returns"].as_array().unwrap() {
        let t = int(&r["day"]) as usize;
        assert_eq!(q[t - 41], int(&r["Q"]), "day {t}");
    }
}

#[test]
fn transition() {
    let x = linear()["transition"].clone();
    // Forty days of rule version 1's release, vestDivisor 91 and vestDust
    // one coin, from 1,000 coins.
    let mut u = 1_000 * E18;
    for _ in 0..40 {
        u -= Vesting::V1.release(u);
    }
    assert_eq!(u, int(&x["unvestedAfter40DaysOfRuleVersion1"]));
    let f = int(&x["firstLinearDay"]) as u32;
    // The balance enters as one amount on the day before the first linear
    // day, and is out on its 90th day.
    let ents = D.schedule(&[], u, f - 1).unwrap();
    assert_eq!(ents, vec![entry(&x["entry"])]);
    let (days, left) = run_days(&D, &ents, f, f + 90);
    assert!(left.is_empty() && days.iter().sum::<u128>() == u && days[90] == 0);
    assert_eq!(days[89], u - 89 * (u / 90), "the remainder on the last day");
    for r in x["day"].as_array().unwrap() {
        let t = int(&r["day"]) as u32;
        assert_eq!(days[(t - f) as usize], int(&r["released"]), "day {t}");
    }
    // A balance with entries that a fold added unscheduled balance to keeps
    // its entries and adds the difference as one more.
    let w = &x["withEntries"];
    let held = entries(&w["entries"]);
    assert_eq!(held, vec![D.entry_of(f - 3, 9 * E18)]);
    let after = D.schedule(&held, int(&w["unvested"]), f - 1).unwrap();
    assert_eq!(after, entries(&w["after"]));
    assert_eq!(after, vec![held[0], D.entry_of(f - 1, 5 * E18 + 3)]);
}

/// `recordShape`: a full list's 3,248 bytes, 90 entries of (uint32 day,
/// uint128 part, uint128 left). chain-state's records test checks the
/// encoding itself.
#[test]
fn the_record_shape() {
    let x = linear()["recordShape"].clone();
    assert_eq!(int(&x["fullRecordBytes"]), u128::from(VEST_RECORD_BYTES));
    assert_eq!(x["VestEntry"], "(uint32 day, uint128 part, uint128 left)");
    for k in ["VestEntries", "ForfeitEntries"] {
        assert!(x[k].as_str().unwrap().ends_with("list<VestEntry> (<= 90)"), "{k}");
    }
    assert_eq!(MAX_VEST_ENTRIES, 90);
}

/// `budget`'s prices (7.4's "Prices", the draft rules lines 47068-47086 at
/// the reference) against chain-econ's rule version 1 tables, and the
/// best-effort walk's unit and rates. The rest of `budget`, 3.2's worst day
/// at rule version 3, is chain-tx's spec_system_budget.
#[test]
fn the_budgets_prices() {
    let b = linear()["budget"].clone();
    let x = &b["prices"];
    let p = work::Prices::V1;
    assert_eq!(int(&x["vestRecordBytes"]), u128::from(VEST_RECORD_BYTES));
    for (k, mine) in [
        // The VestEntries read alone: the switch's, which reads the lists
        // and computes nothing more.
        ("vestRead", chain_econ::switch::work::Prices::V1.vest_entries()),
        ("unitVestEntries", p.vest_entries()),
        ("linearDay", p.linear_day()),
        ("linearRange", p.linear_range()),
        ("poolEntries", p.pool_entries()),
        ("nextPayoutUnit", off_unit_estimate_linear(&p)),
    ] {
        assert_eq!(int(&x[k]) as u64, mine, "budget.prices.{k}");
    }
    assert_eq!(int(&b["offRosterUnit"]) as u64, off_unit_estimate_linear(&p));
    assert_eq!(p.vest_entries() - p.pool_entries(), 500, "the linear step's compute on a unit's first day");
    assert_eq!(chain_econ::switch::work::Prices::V1.vest_entries(), p.pool_entries(), "the switch's read");
}

/// `budget`'s switch at rule version 4 (3.6 under `vestRule` 2,
/// the draft rules): the step reads
/// ForfeitEntries and each bucket's unit its VestEntries, at rule version
/// 1's prices. The deletion's size over the launch mix and the step with
/// 16 open FeeShares.
#[test]
fn the_switch_at_rule_version_4() {
    use chain_econ::switch::{size_at, step_work_at, work::Prices as Switch};
    let b = linear()["budget"].clone();
    let p = Switch::V1.with_vest_entries();
    assert_eq!(step_work_at(16, &p) as u128, int(&b["switchStepRuleVersion4"]));
    let x = &b["switchDeletionRuleVersion4"];
    let m = &x["mix"];
    let n = |k: &str| int(&m[k]) as u64;
    let s = size_at(
        n("keys"),
        n("accounts"),
        n("key_buckets"),
        n("principals"),
        n("addresses"),
        n("empty_buckets"),
        n("item_buckets"),
        n("items"),
        n("budget"),
        &p,
    )
    .unwrap();
    assert_eq!(
        (u128::from(s.units), u128::from(s.ru), u128::from(s.blocks), u128::from(s.units_per_day_budget)),
        (int(&x["units"]), int(&x["ru"]), int(&x["blocks"]), int(&x["unitsPerDayBudget"]))
    );
}

/// The mutations the vector names, each with the case it fails: the three
/// of the pure rule fail `oneAward`, which `one_award` replays; the
/// transition's and the pool's fail the log, spec_settle_logs'
/// `the_linear_log`. Each is planted in `chain_econ::linear` or `daily`
/// alone and fails the test named here.
#[test]
fn the_mutations_cases() {
    let ms = linear()["mutations"].clone();
    let got: Vec<(&str, &str)> = ms
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["mutation"].as_str().unwrap(), m["failsCase"].as_str().unwrap()))
        .collect();
    assert_eq!(
        got,
        vec![
            ("LINEAR_DAY_LATE", "oneAward"),
            ("LINEAR_NO_REMAINDER", "oneAward"),
            ("LINEAR_PART_CEIL", "oneAward"),
            ("TRANSITION_DAY_LATE", "log"),
            ("POOL_DAY_LATE", "log"),
        ]
    );
}

/// Every case of `linearVesting` is read here, or by the test that owns
/// it: `schedules` and `budget`'s worst day by chain-tx's (3.2's rules at
/// rule version 3), `log` and `switchLog` by spec_settle_logs.
#[test]
fn every_case_is_read_or_owned() {
    let x = linear();
    let mut names: Vec<&str> = x.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        vec![
            "boundary",
            "budget",
            "forfeitMidSchedule",
            "log",
            "merged",
            "mutations",
            "oneAward",
            "overlapping",
            "recordShape",
            "schedules",
            "switchLog",
            "transition",
        ]
    );
}

// ------------------------------------------------- the independent sum

/// A random list of amounts: up to 140 awards on days from 0, a day at
/// most once, each up to the supply cap's order, some below `d`.
fn amounts() -> impl Strategy<Value = Vec<(u32, u128)>> {
    prop::collection::btree_map(0u32..140, prop_oneof![1u128..200, 1u128..=21 * 10u128.pow(27)], 0..60)
        .prop_map(|m| m.into_iter().collect())
}

/// The amounts as a bucket's settles make them: each day `t`, the day's
/// release, then its award entered on `t`. Checks the list's invariant and
/// the release against the independent sum each day; returns the list and
/// what it released, through `last`.
fn walk(l: &Linear, amounts: &[(u32, u128)], last: u32) -> (Vec<VestEntry>, u128) {
    let (mut e, mut released) = (Vec::new(), 0u128);
    for t in 0..=last {
        let (r, rest) = l.vest_range(&e, t, t).unwrap();
        assert_eq!(r, by_amounts(l.divisor(), amounts, t), "day {t}");
        released += r;
        let x = amounts.iter().find(|a| a.0 == t).map_or(0, |a| a.1);
        e = l.add_entry(&rest, t, x).unwrap();
        l.check(&e, t).unwrap();
        assert!(e.len() <= l.divisor() as usize);
    }
    (e, released)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Each day's release is the independent sum, the list keeps its
    /// invariant and at most `d` entries, and what it has left is what
    /// was not released: nothing made or lost.
    #[test]
    fn the_days_are_the_independent_sum(d in 1u16..=90, a in amounts()) {
        let l = Linear::new(d).unwrap();
        let (e, released) = walk(&l, &a, 140 + u32::from(d));
        let total: u128 = a.iter().map(|x| x.1).sum();
        prop_assert_eq!(released, total);
        prop_assert!(e.is_empty());
        let (e, released) = walk(&l, &a, 100);
        let by_100: u128 = a.iter().filter(|x| x.0 <= 100).map(|x| x.1).sum();
        prop_assert_eq!(entries_left(&e).unwrap() + released, by_100);
    }

    /// One step over a run of days after the list's last settle equals the
    /// days one at a time, and so does every split of the run into two
    /// steps.
    #[test]
    fn a_run_is_its_days_for_every_split(
        d in 1u16..=90, a in amounts(), at in 0u32..140, gap in 0u32..20, len in 0u32..200, cut in 0u32..200,
    ) {
        let l = Linear::new(d).unwrap();
        let (e, _) = walk(&l, &a, at);
        let (lo, hi) = (at + 1 + gap, at + 1 + gap + len);
        let (days, left) = run_days(&l, &e, lo, hi);
        let whole = l.vest_range(&e, lo, hi).unwrap();
        prop_assert_eq!(&whole, &(days.iter().sum::<u128>(), left));
        let mid = lo + cut.min(len);
        let (r1, e1) = l.vest_range(&e, lo, mid).unwrap();
        let (r2, e2) = l.vest_range(&e1, mid + 1, hi).unwrap();
        prop_assert_eq!((r1 + r2, e2), whole);
    }

    /// An entry releases exactly its amount: `d - 1` parts and, on its last
    /// day, what it has left, the remainder with it.
    #[test]
    fn an_entry_releases_its_amount(d in 1u16..=90, n in 0u32..=u32::MAX - 200, x in 1u128..=21 * 10u128.pow(27)) {
        let l = Linear::new(d).unwrap();
        let d32 = u32::from(d);
        let e = l.entry_of(n, x);
        prop_assert_eq!(e.part, x / u128::from(d32));
        let (days, left) = run_days(&l, &[e], n, n + d32 + 2);
        prop_assert!(left.is_empty());
        prop_assert_eq!(days.iter().sum::<u128>(), x);
        prop_assert_eq!(days[0], 0);
        prop_assert!(days[1..d32 as usize].iter().all(|r| *r == e.part));
        prop_assert_eq!(days[d32 as usize], x - u128::from(d32 - 1) * e.part);
        prop_assert_eq!(l.entry_release(&e, n, n + d32), x);
    }

    /// A fold's merge: both lists settled through one day, the merged list
    /// releases each day what the two release apart, holds what both hold,
    /// and keeps the invariant.
    #[test]
    fn a_merge_releases_what_the_two_did(d in 1u16..=90, a in amounts(), b in amounts(), at in 0u32..140) {
        let l = Linear::new(d).unwrap();
        let (ea, _) = walk(&l, &a, at);
        let (eb, _) = walk(&l, &b, at);
        let m = merge_entries(&ea, &eb).unwrap();
        l.check(&m, at).unwrap();
        prop_assert_eq!(entries_left(&m).unwrap(), entries_left(&ea).unwrap() + entries_left(&eb).unwrap());
        let hi = at + u32::from(d) + 1;
        let (mr, ml) = run_days(&l, &m, at + 1, hi);
        let (ar, _) = run_days(&l, &ea, at + 1, hi);
        let (br, _) = run_days(&l, &eb, at + 1, hi);
        prop_assert!(ml.is_empty());
        prop_assert_eq!(mr, ar.iter().zip(&br).map(|(p, q)| p + q).collect::<Vec<_>>());
    }

    /// Amounts that enter on one day, as a day's award and a fold's or a
    /// transition's amount can, each vest on their own: the day's entry
    /// holds their parts summed, not the part of their sum, and releases
    /// what each would apart.
    #[test]
    fn amounts_on_one_day_vest_on_their_own(
        d in 1u16..=90, a in prop::collection::vec((0u32..20, prop_oneof![1u128..200, 1u128..=10u128.pow(27)]), 1..40),
    ) {
        let l = Linear::new(d).unwrap();
        let mut a = a;
        a.sort_by_key(|x| x.0);
        let mut e = Vec::new();
        for &(n, x) in &a {
            e = l.add_entry(&e, n, x).unwrap();
        }
        let parts: u128 = a.iter().map(|x| x.1 / u128::from(d)).sum();
        prop_assert_eq!(e.iter().map(|x| x.part).sum::<u128>(), parts);
        let (days, left) = run_days(&l, &e, 0, 20 + u32::from(d));
        prop_assert!(left.is_empty());
        for (t, r) in days.iter().enumerate() {
            prop_assert_eq!(*r, by_amounts(l.divisor(), &a, t as u32), "day {}", t);
        }
    }

    /// `schedule` enters what a balance holds beyond its entries, so the
    /// list holds the balance whole; a balance below the entries is refused.
    #[test]
    fn schedule_holds_the_balance(d in 1u16..=90, a in amounts(), at in 1u32..140, extra in 0u128..=10u128.pow(28)) {
        let l = Linear::new(d).unwrap();
        let (e, _) = walk(&l, &a, at - 1);
        let held = entries_left(&e).unwrap();
        let s = l.schedule(&e, held + extra, at - 1).unwrap();
        prop_assert_eq!(entries_left(&s).unwrap(), held + extra);
        l.check(&s, at - 1).unwrap();
        prop_assert_eq!(s.len(), e.len() + usize::from(extra > 0 && e.last().is_none_or(|x| x.day != at - 1)));
        if held > 0 {
            prop_assert!(l.schedule(&e, held - 1, at - 1).is_err());
        }
    }
}
