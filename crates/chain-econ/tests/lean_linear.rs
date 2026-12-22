//! The Lean lane's edges of 7.4 under vestRule 2 (P61 7.4, D181; rule
//! ledger-linear-vesting, whose row pins the reference), its
//! `vectors/sm/linear_vesting/edges.json`, written by
//! `lean/validator/Validator/Ledger/LinearVesting.lean` and read in place
//! from the repository's `vectors/sm`, which CI checks is what the Lean
//! models write; its SHA-256 is pinned here (`EDGES`), the bytes of
//! the reference. Its README gives the replay, which this
//! file follows.
//!
//! The cases are pure arithmetic over balances and lists: each bucket's
//! UNVESTED balance and VestEntries, ForfeitEntries and FORFEIT_POOL, and
//! the ops `settle`, `poolStart` and `fold`. No record, roster or slot is
//! read, so the file is chain-econ's, replayed through its real functions:
//! a settle through `daily::settle_days_at` under a rule set with
//! `vestRule` 2 from A (`LinearRule`, the release before A from
//! `preVestDivisor` and `preVestDust`), a walk's start through
//! `daily::start_walk`, and a fold through `daily::fold_entries`. A settle's
//! award days are `DayAward`s whose one split pays the day's award whole to
//! the bucket's key; its forfeit days, every one a step 2 day, are one
//! Incident period, from the first to the last (each case's are one run,
//! checked here). A walk's start has no keys, so no day pays back, as the
//! file's start has none.
//!
//! Before it runs a case, the replay checks what the README says a replay
//! can (`inputs`): a forfeit day takes no award; an own bucket's settle has
//! no award day; `preForfeit` and `linForfeit` lie in their runs; a fold goes
//! from a key bucket into its account's own; each list in `pre` ascends by
//! day with at most `vestDivisor` entries, holding no more than its balance;
//! each op's balance is the one the replay carries; and a start's pool holds
//! at least ForfeitEntries' left. Then every unit's balance, release,
//! forfeit and entries, every start's Q each day and entries, and every
//! fold's entries must be the file's, word for word: no case is skipped.
//!
//! A settle whose one forfeit day is the walk's first day runs a second
//! time on the walk's own path: `held_step` Some(2), the step the account's
//! first unit held that day, and no Incident. It must settle the same.
//! Three settles do: fold/forfeit, edge/forfeit-first-day and
//! edge/forfeit-of-nothing.
//!
//! **The logs** (`the_linear_vesting_logs`) come from the Lean lane's
//! `vectors/p61/linvest.json` and `linvest_e2.json` at the reference
//! draft A. They are read in place from the repository's `vectors/p61`,
//! which CI runs through the Lean models, and their SHA-256s are pinned
//! here (`LINVEST`, `LINVEST_E2`, `LOGS_SOURCE`).
//! Both belong to the same row, ledger-linear-vesting, and the steps are in
//! that commit's `vectors/p61/README.md`, "Rule version 3's linear vesting
//! logs".
//! - `linvest.json` is P61 7.7's `linearVesting` log,
//!   unit by unit, from the reference's own run: 902 settles, 126 walk
//!   starts and 2 folds, at `vestDivisor` 90 across A = 20779.
//! - `linvest_e2.json` is the same log on inputs the spec does not carry:
//!   `vestDivisor` 30, the gap on days 45 and 46, and four step 2 or 3
//!   forfeits inside runs with no award. It has 834 settles, 124 starts
//!   and 2 folds.
//!
//! Each log is one run from vestRule 2's first block, with no `pre`, and
//! its ops go through the same functions as the edges. VestEntries and
//! ForfeitEntries are never read from the file; they are the replay's own,
//! carried from op to op. A settle's balance before is the run's. Where the
//! bucket settled from A before, and no fold since moved in a bucket that
//! had not, that balance must equal the entries' left the replay carries.
//! That is checked at 887 of linvest.json's settles and 811 of
//! linvest_e2.json's, the README's counts.
//!
//! A fold's two buckets, when both settled in the run, settled through the
//! same day; a key bucket with no settle holds no entries. Every unit,
//! start and fold must equal the run's. The asserted counts:
//! - linvest.json: 2 settles also run held, and 2 folds of settled buckets;
//! - linvest_e2.json: 4 settles held, and 2 folds of settled buckets.
//!
//! A key bucket's `awardTo` can lie before the day before its first: the
//! settle then has no award day. That is 119 settles in linvest.json and
//! 117 in linvest_e2.json, also asserted. The edges have none.
//!
//! The edges' mutants below were run against the logs too.
//! - Both logs fail: mergeAppend, transitionLate, preNewDivisor,
//!   noPreSegment, poolLate, noUnscheduled, dayLate, noRemainder, partCeil,
//!   foldIntoEmpty, oneDayRun, and add_entry without its 0 return. That
//!   last one fails at one unit in each log, a 0 on the last award day.
//! - linvest_e2.json alone fails preExtraDay (at D2's unit) and
//!   forfeitDayReleases (at four units). These are its forfeits inside runs,
//!   as its README says.
//! - Neither log fails scheduleNewDay, mergeNoInsert, or vestDivisor 1
//!   refused.
//!
//! **The mutants**, the model's switches' (`Oracle.LinearVesting.Mut`)
//! twins, each planted alone in chain-econ (`linear.rs`, `daily.rs`) and
//! each failing `the_linear_vesting_edges`: the cases named are those of the
//! class the switch guards that it fails, and the count is all it fails of
//! the 29 the file had before edge/award-of-zero-last (a refusal fails its
//! case too):
//! - mergeAppend, a fold's same-day entry beside, not into
//!   (`merge_entries`): bound/fold-of-full-lists; 2;
//! - scheduleNewDay, the unscheduled amount beside its day's entry
//!   (`add_entry`): bound/transition-at-90; 2;
//! - transitionLate, the transition's entry dated A (`settle_days_at`):
//!   gap/across-A-with-awards, gap/first-is-A, gap/award-on-A,
//!   gap/forfeit-from-A; 7;
//! - preNewDivisor, the days before A at the new vestDivisor
//!   (`settle_days_at`): gap/across-A-with-awards, gap/award-on-A,
//!   gap/forfeit-before-A, gap/forfeit-from-A, gap/award-day-forfeits,
//!   gap/before-A-only; 6;
//! - noPreSegment, no days before A, all linear (`settle_days_at`): the
//!   same six; 6;
//! - poolLate, the pool's entry dated the walk's first day (`start_walk`):
//!   gap/pool-from-A; 4;
//! - preExtraDay, a closed-form day more before a forfeit before A
//!   (`settle_days_at`): gap/forfeit-before-A; 1;
//! - noUnscheduled, the unscheduled amount dropped at a linear segment's
//!   start (`run_days`): fold/unconverted-into-converted,
//!   fold/neither-settled; 7;
//! - dayLate, an entry's last day a day late (`entry_release`):
//!   edge/below-divisor, edge/largest-remainder, edge/supply-cap,
//!   edge/pool-entry-ends-in-walk; 5;
//! - noRemainder, the last day without the remainder (`entry_release`):
//!   the same four; 5;
//! - partCeil, the part rounded up (`entry_of`): edge/below-divisor,
//!   edge/largest-remainder, edge/supply-cap, edge/pool-entry-ends-in-walk,
//!   edge/forfeit-of-nothing, edge/award-of-zero, edge/pool-supply-cap; 18;
//! - mergeNoInsert, a fold's entry never put ahead of a later one
//!   (`merge_entries`): fold/insert-and-merge; 1;
//! - forfeitDayReleases, a run that releases through its forfeit day
//!   (`settle_days_at`): edge/forfeit-first-day, edge/forfeit-last-day; 4.
//!
//! Four more mutants cover edges that have a case but no switch:
//! - fold_entries returning its destination's entries when those are empty
//!   (`fold_entries`): fold/converted-into-empty; 1;
//! - the run with no award releasing through `lo + j`, a day past its end
//!   (`settle_days_at`): edge/one-day-run; 13;
//! - vestDivisor 1 refused (`Linear::new`): edge/divisor-1; 1;
//! - add_entry without its early return for an amount of 0: of the 29,
//!   no case failed. The zero entry it adds has a left of 0, and the next
//!   day's `vest_range` drops it. In edge/award-of-zero the next day is day
//!   16's award, and in edge/pool-nothing-new it is the walk's first day.
//!   Only a 0 added on the last day a settle reaches leaves the entry in a
//!   list the file gives: the 30th case, edge/award-of-zero-last (the Lean
//!   lane's addZero), is that, and the twin fails it. chain-econ's own
//!   `adding_and_scheduling` fails it too (a 0 on a day with no entry adds
//!   none), and so do both logs.
//!
//! An entry's last day pushed to `e.day + max(d, 2)` changes nothing at
//! vestDivisor 1 either. With d = 1 the part is the whole amount, so day 11
//! releases it all whichever bound applies.

use chain_econ::daily::{
    fold_entries, make_split, settle_days_at, start_walk, AwardSplit, BucketDays, DayAward, DayIn, Incident,
    LinearRule, SettlePrices, SettleRules, SettleValues, Splits,
};
use chain_econ::linear::{entries_left, Linear, VestEntry};
use chain_econ::vesting::Vesting;
use serde_json::Value;
use std::collections::BTreeMap;

type B32 = [u8; 32];

/// The SHA-256 of the repository's `vectors/sm/linear_vesting/edges.json`
/// this replay was checked against: the reference's, 30 cases
/// (draft B's 29 and edge/award-of-zero-last). When the
/// Lean model writes the file anew, check the replay and update this,
/// `SOURCE` and the counts.
const EDGES: &str = "afa5ed113ba15269c73f58838a31467e78771d9bf1f9f5066d46af0b2986769d";
/// The Lean lane's commit whose file this replay was checked against.
const SOURCE: &str = "8a902fb5121398fc89ee479aeadfbca8c6a8f9c8";

/// The SHA-256s of the repository's `vectors/p61/linvest.json` and
/// `vectors/p61/linvest_e2.json` this replay was checked against:
/// the reference's. When they are written anew, check the
/// replay and update these, `LOGS_SOURCE` and the counts.
const LINVEST: &str = "2feeb8faebaed23c74edd9ff2c0ca85fdf67c489684a2816a843b9598d164f3b";
const LINVEST_E2: &str = "4b080b312ca893636d244dcebf2720aca69f8c26b3466e375fbdff9fd8614ea3";
/// The Lean lane's commit whose logs this replay was checked against.
const LOGS_SOURCE: &str = "231f324fde1fe9a25132b12b4535e346552bc581";

/// The repository's file at `path`, which must be the Lean lane's file at
/// `source`, its SHA-256 `sha`, byte for byte.
fn in_tree(path: &str, sha: &str, source: &str) -> Value {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let got: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(got, sha, "{path} is the Lean lane's file at {source}, byte for byte");
    serde_json::from_slice(&bytes).unwrap()
}

fn file() -> Value {
    in_tree("vectors/sm/linear_vesting/edges.json", EDGES, SOURCE)
}

/// A log of the repository's `vectors/p61`.
fn log(name: &str, sha: &str) -> Value {
    in_tree(&format!("vectors/p61/{name}"), sha, LOGS_SOURCE)
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn day(v: &Value) -> u32 {
    u32::try_from(v.as_u64().unwrap_or_else(|| panic!("not a day: {v}"))).unwrap()
}

/// An amount: a decimal string, since it passes 2^64.
fn amount(v: &Value) -> u128 {
    s(v).parse().unwrap_or_else(|_| panic!("not an amount: {v}"))
}

fn word(v: &Value) -> B32 {
    let h = s(v).strip_prefix("0x").unwrap();
    assert!(h.len() == 64 && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "{h}");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// An entry `[day, part, left]`.
fn entry(v: &Value) -> VestEntry {
    let a = v.as_array().unwrap();
    assert_eq!(a.len(), 3, "an entry is [day, part, left]");
    VestEntry { day: day(&a[0]), part: amount(&a[1]), left: amount(&a[2]) }
}

fn entries(v: &Value) -> Vec<VestEntry> {
    v.as_array().unwrap().iter().map(entry).collect()
}

/// The case's rule set: rule version 1's values with `vestRule` 2 from A,
/// the release in force on day A - 1 (`preVestDivisor`, `preVestDust`) and
/// `vestDivisor`.
fn rules(r: &Value) -> (SettleRules, u32, u32) {
    let a = day(&r["activationDay"]);
    let d = day(&r["vestDivisor"]);
    let before = Vesting::new(u16::try_from(day(&r["preVestDivisor"])).unwrap(), amount(&r["preVestDust"])).unwrap();
    let linear = Linear::new(u16::try_from(d).unwrap()).unwrap();
    let v = SettleValues {
        issuance_start_day: 0,
        vesting: before,
        linear: Some(LinearRule { linear, from_day: a, before }),
        ..SettleValues::V1
    };
    (SettleRules::new(v, SettlePrices::V1).unwrap(), a, d)
}

/// A bucket the replay carries: its UNVESTED balance and VestEntries; the
/// last day it settled through in the replay; and whether its balance is
/// its entries' left: it settled from A, and no fold moved in a bucket that
/// had not.
#[derive(Clone, Debug, Default)]
struct Bucket {
    unvested: u128,
    entries: Vec<VestEntry>,
    cycle: Option<u32>,
    from_a: bool,
}

/// A list as `pre` must hold it: ascending by day, no two on one day, at
/// most `d` entries.
fn well_formed(es: &[VestEntry], d: u32, at: &str) {
    assert!(es.windows(2).all(|w| w[0].day < w[1].day), "{at}: ascending by day");
    assert!(es.len() <= d as usize, "{at}: at most vestDivisor entries");
}

/// The README's checks of a settle's inputs, and its award days and
/// Incident: (awards, incident).
fn settle_inputs(op: &Value, a: u32, own: bool, at: &str) -> (Vec<(u32, bool, u128)>, Incident) {
    let (first, last, award_to) = (day(&op["first"]), day(&op["last"]), day(&op["awardTo"]));
    let days: Vec<&Value> = op["days"].as_array().unwrap().iter().collect();
    if own {
        assert!(days.is_empty() && award_to + 1 == first, "{at}: an own bucket's settle has no award day");
    } else {
        // A key bucket's award days run to `awardTo`, which in a log can lie
        // before its first day: then it has none.
        let n = (award_to.min(last) + 1).saturating_sub(first);
        assert_eq!(days.len() as u32, n, "{at}: one entry for each award day");
    }
    let awards: Vec<(u32, bool, u128)> =
        days.iter().enumerate().map(|(i, x)| (first + i as u32, x["forfeit"] == true, amount(&x["award"]))).collect();
    for (d, forfeit, x) in &awards {
        assert!(!forfeit || *x == 0, "{at}: day {d} forfeits and takes no award");
    }
    let pre = op["preForfeit"].as_u64().map(|x| x as u32);
    let lin = op["linForfeit"].as_u64().map(|x| x as u32);
    if let Some(f) = pre {
        assert!(first.max(award_to + 1) <= f && f <= last.min(a - 1), "{at}: preForfeit in the run before A");
    }
    if let Some(f) = lin {
        assert!(first.max(a).max(award_to + 1) <= f && f <= last, "{at}: linForfeit in the run from A");
    }
    // The forfeit days, one step 2 period: the award days that forfeit,
    // then each run's first forfeit day.
    let gone: Vec<u32> = awards.iter().filter(|x| x.1).map(|x| x.0).chain(pre).chain(lin).collect();
    let incident = match (gone.iter().min(), gone.iter().max()) {
        (Some(&f), Some(&t)) => {
            for (d, forfeit, _) in &awards {
                assert_eq!(*forfeit, (f..=t).contains(d), "{at}: the forfeit days are one run");
            }
            Incident { from_day: f, to_day: t, step: 2, ..Incident::default() }
        }
        _ => Incident::default(),
    };
    (awards, incident)
}

/// What the case's ops gave: each unit's (unvested, released, forfeited,
/// entries), each start's (Q by day, entries), each fold's entries.
type Ran = (Vec<(u128, u128, u128, Vec<VestEntry>)>, Vec<(Vec<u128>, Vec<VestEntry>)>, Vec<Vec<VestEntry>>);

/// Where a settle's balance before comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Balance {
    /// The edges: the replay's own, which each op's `unvested` must equal.
    Carried,
    /// A log: the run's, each op's `unvested`. It must equal the entries'
    /// left the replay carries for a bucket whose balance is that
    /// (`Bucket::from_a`).
    Run,
}

/// A replay's outputs and its counts: the settles also run with the walk's
/// first day held, the balances checked against the carried entries, the
/// folds of two buckets that had both settled in the replay, and the
/// settles whose `awardTo` lies before the day before their first.
struct Replay {
    ran: Ran,
    held: usize,
    balances: usize,
    folds_settled: usize,
    award_to_early: usize,
}

/// A case's ops through chain-econ, from `pre` (`None`: no bucket, no
/// ForfeitEntries), each op's inputs checked first.
fn replay(at: &str, rules_v: &Value, pre: Option<&Value>, ops: &[Value], balance: Balance) -> Replay {
    let (rules, a, d) = rules(rules_v);
    let mut buckets: BTreeMap<(B32, B32), Bucket> = BTreeMap::new();
    let mut pool = Vec::new();
    let logged = pre.is_none();
    if let Some(pre) = pre {
        for b in pre["buckets"].as_array().unwrap() {
            let es = entries(&b["entries"]);
            well_formed(&es, d, at);
            let u = amount(&b["unvested"]);
            assert!(entries_left(&es).unwrap() <= u, "{at}: a bucket's entries hold no more than its balance");
            let key = (word(&b["account"]), word(&b["keyId"]));
            buckets.insert(key, Bucket { unvested: u, entries: es, ..Bucket::default() });
        }
        pool = entries(&pre["pool"]);
        well_formed(&pool, d, at);
    }
    let (mut units, mut pools, mut folds) = (Vec::new(), Vec::new(), Vec::new());
    let (mut held, mut balances, mut folds_settled, mut award_to_early) = (0, 0, 0, 0);
    for (i, op) in ops.iter().enumerate() {
        let at = &format!("{at} op {i}");
        match s(&op["op"]) {
            "settle" => {
                let key = (word(&op["account"]), word(&op["keyId"]));
                let own = key.1 == [0; 32];
                let (awards, incident) = settle_inputs(op, a, own, at);
                let b = buckets.get(&key).cloned().unwrap_or_default();
                let u = amount(&op["unvested"]);
                match balance {
                    Balance::Carried => assert_eq!(u, b.unvested, "{at}: the settle's balance is the carried one"),
                    Balance::Run if b.from_a => {
                        let left = entries_left(&b.entries).unwrap();
                        assert_eq!(u, left, "{at}: a bucket settled from A holds its entries' left");
                        balances += 1;
                    }
                    Balance::Run => {}
                }
                let splits: Vec<Splits> = awards
                    .iter()
                    .map(|(_, _, x)| Splits {
                        proposer_issue: make_split(*x, &[(key.1, 1)], 1).unwrap(),
                        voter_issue: AwardSplit::default(),
                        proposer_return: AwardSplit::default(),
                        voter_return: AwardSplit::default(),
                    })
                    .collect();
                let days: Vec<DayAward<'_>> = awards
                    .iter()
                    .zip(&splits)
                    .map(|((d, _, _), sp)| DayAward { day: *d, key_day: Some((1, 0)), splits: sp, has_keys: true })
                    .collect();
                let (first, last) = (day(&op["first"]), day(&op["last"]));
                if day(&op["awardTo"]) + 1 < first {
                    award_to_early += 1;
                }
                if let Some(c) = b.cycle {
                    assert_eq!(first, c + 1, "{at}: a settle from the day after the bucket's last");
                }
                let x = BucketDays {
                    key: (!own).then_some(key.1),
                    first,
                    last,
                    last_day: day(&op["awardTo"]),
                    walk_first: first,
                    held_step: None,
                    incident,
                    unvested: u,
                    fees: 0,
                    forfeit_pool: 0,
                    awards: &days,
                };
                let out = settle_days_at(&rules, &x, &b.entries).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                // A forfeit on the walk's first day alone settles the same
                // when the account's first unit held that day's step
                // (`held_step`, the walk's own path, 7.2) and no Incident
                // covers it. Every forfeit that starts on a settle's first day
                // in the three files is a single day, so this is the only
                // shape there is to run.
                if incident.step == 2 && incident.from_day == first && incident.to_day == first {
                    let y = BucketDays { held_step: Some(2), incident: Incident::default(), ..x };
                    let again = settle_days_at(&rules, &y, &b.entries).unwrap_or_else(|e| panic!("{at}: held: {e:?}"));
                    assert_eq!(again, out, "{at}: the first day held at step 2 settles the same");
                    held += 1;
                }
                let es = out.entries.clone().unwrap_or(b.entries);
                units.push((out.unvested, out.released, out.forfeited, es.clone()));
                let from_a = b.from_a || last >= a;
                buckets.insert(key, Bucket { unvested: out.unvested, entries: es, cycle: Some(last), from_a });
            }
            "poolStart" => {
                let (first, n) = (day(&op["firstDay"]), day(&op["days"]));
                let p = amount(&op["pool"]);
                assert!(first >= a, "{at}: a walk's days from A");
                assert!(p >= entries_left(&pool).unwrap(), "{at}: the pool holds at least its entries' left");
                let ds: Vec<DayIn<'_>> =
                    (first..first + n).map(|day| DayIn { day, slots: 4, vote_total: 0, keys: &[] }).collect();
                let w = start_walk(&rules, 0, p, &pool, &ds).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                pool = w.pool_entries.expect("a walk from A writes ForfeitEntries");
                pools.push((w.days.iter().map(|x| x.returned).collect(), pool.clone()));
            }
            "fold" => {
                let from = (word(&op["account"]), word(&op["keyId"]));
                let to = (word(&op["to"]), word(&op["toKeyId"]));
                assert!(from.1 != [0; 32] && to == (from.0, [0; 32]), "{at}: a key bucket into its own");
                let forfeit = op["forfeit"] == true;
                let src = buckets.remove(&from).unwrap_or_default();
                let dst = buckets.get(&to).cloned().unwrap_or_default();
                // Two buckets that both settled in the replay settled through
                // the same day, as a fold takes as given; a key bucket with
                // no settle in a log holds no entries.
                match (src.cycle, dst.cycle) {
                    (Some(x), Some(y)) => {
                        assert_eq!(x, y, "{at}: the fold's buckets settled through the same day");
                        folds_settled += 1;
                    }
                    (None, _) if logged => {
                        assert!(src.entries.is_empty(), "{at}: a key bucket with no settle holds no entries")
                    }
                    _ => {}
                }
                let es = fold_entries(&dst.entries, &src.entries, forfeit).unwrap_or_else(|e| panic!("{at}: {e:?}"));
                let unvested = dst.unvested + if forfeit { 0 } else { src.unvested };
                let from_a = dst.from_a && (forfeit || src.from_a);
                folds.push(es.clone());
                buckets.insert(to, Bucket { unvested, entries: es, cycle: dst.cycle.or(src.cycle), from_a });
            }
            o => panic!("{at}: op {o}"),
        }
    }
    Replay { ran: (units, pools, folds), held, balances, folds_settled, award_to_early }
}

/// One edges case, from its `pre`, each balance the replay's own.
fn run(c: &Value) -> (Ran, usize) {
    let r = replay(s(&c["id"]), &c["rules"], Some(&c["pre"]), c["ops"].as_array().unwrap(), Balance::Carried);
    (r.ran, r.held)
}

/// The file's `expect`, as `run` gives it.
fn expected(c: &Value) -> Ran {
    let e = &c["expect"];
    let units = e["units"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| (amount(&u["unvested"]), amount(&u["released"]), amount(&u["forfeited"]), entries(&u["entries"])))
        .collect();
    let pools = e["pools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (p["returned"].as_array().unwrap().iter().map(amount).collect(), entries(&p["entries"])))
        .collect();
    let folds = e["folds"].as_array().unwrap().iter().map(|f| entries(&f["entries"])).collect();
    (units, pools, folds)
}

#[test]
fn the_linear_vesting_edges() {
    let f = file();
    assert_eq!(
        (s(&f["format"]), s(&f["machine"]), f["version"].as_u64()),
        ("6529-sm-vectors/1", "linear_vesting", Some(1))
    );
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 30);
    let mut classes: BTreeMap<&str, usize> = BTreeMap::new();
    let mut ops: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut differ, mut ids, mut held) = (Vec::new(), Vec::new(), 0);
    for c in cases {
        let id = s(&c["id"]);
        ids.push(id);
        *classes.entry(id.split('/').next().unwrap()).or_default() += 1;
        for op in c["ops"].as_array().unwrap() {
            *ops.entry(s(&op["op"])).or_default() += 1;
        }
        // A refusal or a failed check fails its case, and the rest still run.
        let want = expected(c);
        match std::panic::catch_unwind(|| run(c)) {
            Ok((got, h)) if got == want => held += h,
            Ok((got, _)) => differ.push(format!("{id}: chain-econ {got:?}, the model {want:?}")),
            Err(e) => {
                let why = e.downcast_ref::<String>().map(String::as_str).or(e.downcast_ref::<&str>().copied());
                differ.push(format!("{id}: chain-econ panicked: {}", why.unwrap_or("?")));
            }
        }
    }
    assert!(differ.is_empty(), "{} of 30 differ:\n{}", differ.len(), differ.join("\n"));
    let classes: Vec<(&str, usize)> = classes.into_iter().collect();
    assert_eq!(classes, [("bound", 4), ("edge", 13), ("fold", 5), ("gap", 8)]);
    let ops: Vec<(&str, usize)> = ops.into_iter().collect();
    assert_eq!(ops, [("fold", 6), ("poolStart", 5), ("settle", 29)]);
    assert_eq!(
        ids,
        [
            "bound/award-at-90",
            "bound/transition-at-90",
            "bound/fold-of-full-lists",
            "bound/pool-at-most",
            "gap/across-A-with-awards",
            "gap/first-is-A",
            "gap/award-on-A",
            "gap/forfeit-before-A",
            "gap/forfeit-from-A",
            "gap/award-day-forfeits",
            "gap/before-A-only",
            "gap/pool-from-A",
            "fold/unconverted-into-converted",
            "fold/converted-into-empty",
            "fold/neither-settled",
            "fold/forfeit",
            "fold/insert-and-merge",
            "edge/divisor-1",
            "edge/below-divisor",
            "edge/largest-remainder",
            "edge/supply-cap",
            "edge/pool-entry-ends-in-walk",
            "edge/pool-nothing-new",
            "edge/forfeit-first-day",
            "edge/forfeit-last-day",
            "edge/forfeit-of-nothing",
            "edge/award-of-zero",
            "edge/award-of-zero-last",
            "edge/one-day-run",
            "edge/pool-supply-cap"
        ]
    );
    // The settles held on the walk's first day: fold/forfeit,
    // edge/forfeit-first-day and edge/forfeit-of-nothing.
    assert_eq!(held, 3);
}

/// The counts a log asserts: its ops by kind, then the balances checked
/// against the carried entries, the settles also run held, the folds of two
/// settled buckets, and the settles with `awardTo` before their first day
/// less one.
type LogCounts = ([(&'static str, usize); 3], [usize; 4]);

/// One log, `vectors/p61/<name>`, of one case `id` at `vestDivisor`
/// `d`, replayed from vestRule 2's first block, every op compared.
fn check_log(name: &str, sha: &str, id: &str, d: u32, (counts, checks): LogCounts) {
    let f = log(name, sha);
    assert_eq!((s(&f["format"]), f["ruleVersion"].as_u64()), ("6529-ledger-vectors/1", Some(3)), "{name}");
    let cases = f["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1, "{name}: one case");
    let c = &cases[0];
    assert_eq!((s(&c["id"]), s(&c["kind"])), (id, "linVest"), "{name}");
    assert!(c.get("pre").is_none(), "{id}: the run starts from vestRule 2's first block");
    let r = &c["rules"];
    assert_eq!((day(&r["activationDay"]), day(&r["vestDivisor"])), (20_779, d), "{id}");
    let ops = c["ops"].as_array().unwrap();
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for op in ops {
        *kinds.entry(s(&op["op"])).or_default() += 1;
    }
    assert_eq!(kinds.into_iter().collect::<Vec<_>>(), counts, "{id}: the ops");
    let got = replay(id, r, None, ops, Balance::Run);
    let want = expected(c);
    let (g, w) = (&got.ran, &want);
    assert_eq!((g.0.len(), g.1.len(), g.2.len()), (w.0.len(), w.1.len(), w.2.len()), "{id}: one record an op");
    let mut differ = Vec::new();
    for (i, (x, y)) in g.0.iter().zip(&w.0).enumerate() {
        if x != y {
            differ.push(format!("unit {i}: chain-econ {x:?}, the run {y:?}"));
        }
    }
    for (i, (x, y)) in g.1.iter().zip(&w.1).enumerate() {
        if x != y {
            differ.push(format!("start {i}: chain-econ {x:?}, the run {y:?}"));
        }
    }
    for (i, (x, y)) in g.2.iter().zip(&w.2).enumerate() {
        if x != y {
            differ.push(format!("fold {i}: chain-econ {x:?}, the run {y:?}"));
        }
    }
    assert!(differ.is_empty(), "{} differ, the first:\n{}", differ.len(), differ[..differ.len().min(5)].join("\n"));
    let counted = [got.balances, got.held, got.folds_settled, got.award_to_early];
    assert_eq!(counted, checks, "{id}: balances checked, settles held, folds of settled buckets, awardTo early");
}

#[test]
fn the_linear_vesting_logs() {
    let logs: [(&str, &str, &str, u32, LogCounts); 2] = [
        (
            "linvest.json",
            LINVEST,
            "linearVesting/log",
            90,
            ([("fold", 2), ("poolStart", 126), ("settle", 902)], [887, 2, 2, 119]),
        ),
        (
            "linvest_e2.json",
            LINVEST_E2,
            "linearVesting/e2",
            30,
            ([("fold", 2), ("poolStart", 124), ("settle", 834)], [811, 4, 2, 117]),
        ),
    ];
    // Each log runs whole, so one that fails does not hide the other.
    let mut failed = Vec::new();
    for (name, sha, id, d, counts) in logs {
        if let Err(e) = std::panic::catch_unwind(|| check_log(name, sha, id, d, counts)) {
            let why = e.downcast_ref::<String>().map(String::as_str).or(e.downcast_ref::<&str>().copied());
            failed.push(format!("{id} failed: {}", why.unwrap_or("?")));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
