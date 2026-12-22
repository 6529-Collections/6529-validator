//! Section 7's settle-list vectors through chain-exec's own list functions
//! (CHAIN-SPEC 7.5), from inside
//! `awards` so the private and crate-wide ones are the ones under test:
//! `list_account_in`, `into_walk`, `into_range`, `earlier_day` and `unlist`
//! here, chain-econ's `SettleCursor` (`day_boundary`, `begin`, `finish`,
//! the walk's `next`), and `off_roster`'s `push`, `remove`, `top_up` and
//! `put_walk`.
//!
//! - `intoWalkTie` (`vectors_settle.into_walk_tie_vectors`): the core
//!   lane's tie sequence and the removals' sequence, then 300 random
//!   sequences of Python's `random.Random(6529)`, each through the ops of
//!   `_tie_run`, with the four properties after each, the tally of every
//!   op against the vector's, and the two walk joins that fail the fourth.
//! - `settleListRuns` (`_sl_replay`): Lean's five refRuns op by op, the
//!   state after each the vector's, a finish and the best-effort walk's
//!   new pass one step, as a block writes them. Each run's block states
//!   (`_SlBlocks`) are the block driver's, a later part.

use std::collections::{BTreeMap, BTreeSet};

use chain_state::State;
use serde_json::Value as Json;

use super::*;

#[path = "../../tests/common/py_random.rs"]
mod py_random;

const N0: u32 = 20_769;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// The account at place `i` of the settle's list.
fn settle_at(s: &State, i: u32) -> B32 {
    typed::get_present::<SettleAccountAt, _>(s, &keys::settle_account_at(i), "a settle place below the length")
        .unwrap()
        .account
}

// ------------------------------------------------------------ intoWalkTie

/// `_tie_run`'s ops.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Op {
    /// A fold's destination joins the walk's range (`_into_walk`).
    Walk(String),
    /// A late vote's account joins dayEnd's range (`_into_range`).
    Late(String),
    /// The walk takes its account at `next`.
    Visit,
    /// A day's first block: prevDayEnd takes dayEnd, dayEnd the length.
    Day,
    /// An account leaves (`_unlist`): at `next`, at walkEnd, at the last
    /// place, or at walkEnd + k modulo the places outside the walk's range.
    Leave(Where),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Where {
    Next,
    End,
    Last,
    At(u64),
}

fn op_of(x: &Json) -> Op {
    let a = x.as_array().unwrap();
    let word = |i: usize| a[i].as_str().unwrap().to_string();
    match a[0].as_str().unwrap() {
        "walk" => Op::Walk(word(1)),
        "late" => Op::Late(word(1)),
        "visit" => Op::Visit,
        "day" => Op::Day,
        "leave" => Op::Leave(match a[1].as_str().unwrap() {
            "next" => Where::Next,
            "end" => Where::End,
            "last" => Where::Last,
            _ => Where::At(n(&a[2])),
        }),
        other => panic!("an op {other}"),
    }
}

/// The reference's `_id`.
fn id(label: &str) -> B32 {
    chain_tx::hash::keccak256(format!("P61 settle {label}").as_bytes())
}

/// `_tie_world`: a walk under way over `e` listed accounts, its last day
/// the day before the block's: walkEnd = prevDayEnd = dayEnd = e, next 0.
fn tie_world(e: u32) -> (State, daily::SettleCursor) {
    let mut s = State::new();
    let mut c = settle_cursor(&s).unwrap();
    for i in 0..e {
        list_account_in(&mut s, &mut c, &id(&format!("tie account {i}"))).unwrap();
    }
    (c.day, c.next, c.walk_end, c.prev_day_end, c.day_end) = (N0, 0, e, e, e);
    (s, c)
}

/// The ops and the leaves at `next` and at a tie, as `_tie_run` tallies.
type Tally = BTreeMap<String, u64>;

/// What a run gives `_tie_check`: the accounts the walk reached in order,
/// the late joiners, the walk's joiners, and whether the ranges nested
/// after every op.
struct Ran {
    reached: Vec<B32>,
    late: BTreeSet<B32>,
    walkers: BTreeSet<B32>,
    nested: bool,
}

/// A fold destination's join to the walk's range: `into_walk`, or a
/// stand-in that fails the fourth property.
type Join<'a> = &'a dyn Fn(&mut State, &mut daily::SettleCursor, &B32);

fn into_walk_join(s: &mut State, c: &mut daily::SettleCursor, a: &B32) {
    into_walk(s, c, a).unwrap();
}

fn nested(c: &daily::SettleCursor) -> bool {
    c.walk_end <= c.prev_day_end && c.prev_day_end <= c.day_end && c.day_end <= c.accounts
}

/// `_tie_run` through chain-exec's list functions.
fn tie_run(
    s: &mut State,
    c: &mut daily::SettleCursor,
    ops: &[Op],
    mut tally: Option<&mut Tally>,
    join: Join<'_>,
) -> Ran {
    let mut r = Ran { reached: vec![], late: BTreeSet::new(), walkers: BTreeSet::new(), nested: true };
    for op in ops {
        if let Some(t) = tally.as_deref_mut() {
            let k = match op {
                Op::Walk(_) => "walk",
                Op::Late(_) => "late",
                Op::Visit => "visit",
                Op::Day => "day",
                Op::Leave(_) => "leave",
            };
            *t.entry(k.into()).or_default() += 1;
        }
        match op {
            Op::Walk(l) | Op::Late(l) => {
                let a = id(&format!("tie joiner {l}"));
                list_account_in(s, c, &a).unwrap();
                if matches!(op, Op::Walk(_)) {
                    join(s, c, &a);
                    r.walkers.insert(a);
                } else {
                    into_range(s, c, &a, daily::Range::Day).unwrap();
                    r.late.insert(a);
                }
            }
            Op::Visit => {
                if c.next < c.walk_end {
                    r.reached.push(settle_at(s, c.next));
                    c.next += 1;
                }
            }
            Op::Day => (c.prev_day_end, c.day_end) = (c.day_end, c.accounts),
            Op::Leave(w) => {
                let outside = c.accounts - c.walk_end;
                let i = match w {
                    Where::Next => (c.next < c.walk_end).then_some(c.next),
                    Where::End => (outside > 0).then_some(c.walk_end),
                    Where::Last => (outside > 0).then(|| c.accounts - 1),
                    Where::At(k) => (outside > 0).then(|| c.walk_end + (*k % u64::from(outside)) as u32),
                };
                if let Some(i) = i {
                    let a = settle_at(s, i);
                    if i < c.walk_end {
                        r.reached.push(a);
                    }
                    if let Some(t) = tally.as_deref_mut() {
                        let ends = [c.walk_end, c.prev_day_end, c.day_end];
                        let tie = (0..3).any(|x| (x + 1..3).any(|y| ends[x] == ends[y] && ends[x] > i));
                        *t.entry("leaveAtNext".into()).or_default() += u64::from(i < c.walk_end);
                        *t.entry("leaveAtTie".into()).or_default() += u64::from(tie);
                    }
                    unlist(s, c, &a).unwrap();
                }
            }
        }
        r.nested &= nested(c);
    }
    r
}

/// `TIE_PROPERTIES`, in `_tie_check`'s order.
const PROPERTIES: [&str; 4] = [
    "the ranges nest after every op",
    "each account is reached once",
    "a late joiner is not taken by the walk under way",
    "every walk joiner is reached by the walk under way",
];

/// `_tie_check`: the first property a run fails, or `None`.
fn tie_check(r: &Ran) -> Option<&'static str> {
    let reached: BTreeSet<B32> = r.reached.iter().copied().collect();
    if !r.nested {
        Some(PROPERTIES[0])
    } else if reached.len() != r.reached.len() {
        Some(PROPERTIES[1])
    } else if !r.late.is_disjoint(&reached) {
        Some(PROPERTIES[2])
    } else if !r.walkers.is_subset(&reached) {
        Some(PROPERTIES[3])
    } else {
        None
    }
}

/// `into_walk_tie_vectors`' 300 random sequences, `random.Random(6529)`'s
/// draws in its order: each sequence's length, its kinds, then each
/// leave's place and an `at`'s offset.
fn random_sequences(seed: u32, count: usize) -> Vec<Vec<Op>> {
    let mut rng = py_random::PyRandom::new(seed);
    let kinds = ["walk", "late", "visit", "visit", "day", "leave"];
    let wheres = ["next", "end", "last", "at"];
    (0..count)
        .map(|seq| {
            let len = rng.randint(4, 24);
            let ks: Vec<&str> = (0..len).map(|_| rng.choice(&kinds)).collect();
            ks.iter()
                .enumerate()
                .map(|(j, k)| match *k {
                    "walk" => Op::Walk(format!("r{seq}.{j}")),
                    "late" => Op::Late(format!("r{seq}.{j}")),
                    "visit" => Op::Visit,
                    "day" => Op::Day,
                    _ => Op::Leave(match rng.choice(&wheres) {
                        "next" => Where::Next,
                        "end" => Where::End,
                        "last" => Where::Last,
                        _ => Where::At(rng.randint(0, 99)),
                    }),
                })
                .collect()
        })
        .collect()
}

#[test]
fn the_into_walk_tie_vector() {
    let v = vectors();
    let x = &v["7"]["intoWalkTie"];
    let props: Vec<&str> = x["properties"].as_array().unwrap().iter().map(|p| p.as_str().unwrap()).collect();
    assert_eq!(props, PROPERTIES);
    // The core lane's sequence and the removals' sequence.
    for name in ["sequence", "leaveSequence"] {
        let c0 = &x[name];
        let e = n(&c0["listed"]) as u32;
        let ops: Vec<Op> = c0["ops"].as_array().unwrap().iter().map(op_of).collect();
        let (mut s, mut c) = tie_world(e);
        let mut tally = Tally::new();
        let r = tie_run(&mut s, &mut c, &ops, Some(&mut tally), &into_walk_join);
        assert_eq!(tie_check(&r), None, "{name}");
        let got = |k: &str| tally.get(k).copied().unwrap_or(0);
        assert_eq!(
            (r.reached.len() as u64, got("leaveAtNext"), got("leaveAtTie")),
            (n(&c0["reached"]), n(&c0["leavesAtNext"]), n(&c0["leavesAtTie"])),
            "{name}"
        );
        let cur = &c0["cursor"];
        assert_eq!(
            (c.accounts, c.walk_end, c.prev_day_end, c.day_end, c.next),
            (
                n(&cur["accounts"]) as u32,
                n(&cur["walkEnd"]) as u32,
                n(&cur["prevDayEnd"]) as u32,
                n(&cur["dayEnd"]) as u32,
                n(&cur["next"]) as u32
            ),
            "{name}: the cursor"
        );
    }
    // 300 random sequences, each with 40 visits after it: the four
    // properties each, and the tally of every op.
    let count = n(&x["randomSequences"]) as usize;
    let seqs = random_sequences(n(&x["randomSeed"]) as u32, count);
    let mut tally = Tally::new();
    for (i, sq) in seqs.iter().enumerate() {
        let (mut s, mut c) = tie_world(1 + (i % 4) as u32);
        let ops: Vec<Op> = sq.iter().cloned().chain(std::iter::repeat_n(Op::Visit, 40)).collect();
        let r = tie_run(&mut s, &mut c, &ops, Some(&mut tally), &into_walk_join);
        assert_eq!(tie_check(&r), None, "random sequence {i}");
    }
    let want: Tally = x["randomOps"].as_object().unwrap().iter().map(|(k, c)| (k.clone(), n(c))).collect();
    assert_eq!(tally, want, "every op of the random sequences");
    // The fourth property's purpose: a walk join that does nothing, or
    // joins dayEnd's range alone, passes the other three and fails it.
    let seq: Vec<Op> = x["sequence"]["ops"].as_array().unwrap().iter().map(op_of).collect();
    let nothing = |_: &mut State, _: &mut daily::SettleCursor, _: &B32| {};
    let day_alone = |s: &mut State, c: &mut daily::SettleCursor, a: &B32| {
        into_range(s, c, a, daily::Range::Day).unwrap();
    };
    for (label, join) in [("does nothing", &nothing as Join<'_>), ("joins dayEnd alone", &day_alone)] {
        let (mut s, mut c) = tie_world(n(&x["sequence"]["listed"]) as u32);
        let r = tie_run(&mut s, &mut c, &seq, None, join);
        assert_eq!(tie_check(&r), x["walkJoinsThatFail"][label].as_str(), "{label}");
        assert_eq!(tie_check(&r), Some(PROPERTIES[3]), "{label}");
    }
    // The mutation, the tie raising the joined range alone, is chain-econ's
    // `into_range` planted; the vector names what catches it.
    let m = &x["mutation"];
    assert_eq!((m["switch"].as_str(), m["caughtBy"].as_str()), (Some("INTO_RANGE_CHAIN"), Some(PROPERTIES[0])));
}

// --------------------------------------------------------- settleListRuns

/// `SL_FIELDS`' state: the settle's list, walkEnd, prevDayEnd, dayEnd,
/// next, whether a walk is under way, finishedDay, the off-roster list,
/// its next and its left, each account as its run number.
type SlState = (Vec<u64>, u32, u32, u32, u32, bool, u32, Vec<u64>, u32, u32);

/// Account `k` of a run: the word `k`.
fn word(k: u64) -> B32 {
    let mut a = [0u8; 32];
    a[24..].copy_from_slice(&k.to_be_bytes());
    a
}

fn num(a: &B32) -> u64 {
    u64::from_be_bytes(a[24..].try_into().unwrap())
}

fn sl_state(s: &State, c: &daily::SettleCursor) -> SlState {
    let list = (0..c.accounts).map(|i| num(&settle_at(s, i))).collect();
    let w = crate::off_roster::walk_state(s).unwrap();
    let off = (0..w.count)
        .map(|i| {
            let r =
                typed::get_present::<typed::OffRosterAt, _>(s, &keys::off_roster_at(i), "an off-roster place").unwrap();
            num(&r.account)
        })
        .collect();
    (list, c.walk_end, c.prev_day_end, c.day_end, c.next, c.under_way(), c.finished_day, off, w.next, w.left)
}

fn sl_want(st: &Json) -> SlState {
    let a = st.as_array().unwrap();
    let list = |x: &Json| x.as_array().unwrap().iter().map(n).collect::<Vec<u64>>();
    let u = |i: usize| n(&a[i]) as u32;
    (list(&a[0]), u(1), u(2), u(3), u(4), a[5].as_bool().unwrap(), u(6), list(&a[7]), u(8), u(9))
}

/// `_sl_replay`'s rules: rule set L's settle values, issuance from day
/// N0, `offRosterSettleDays` the finish's.
fn sl_rules(off_days: u16) -> daily::SettleRules {
    let mut r = crate::params::Params::new(chain_tx::rules::Rules::with_later_ops([0; 32])).settle_rules().unwrap();
    (r.issuance_start_day, r.off_roster_settle_days) = (N0, off_days);
    r
}

/// One run's ops through chain-exec's list functions (`_sl_replay`):
/// returns, for each step, the state after it, or `None` for a
/// `.offFinish`, which the finish before it writes (a block writes the
/// finish and the best-effort walk's new pass together).
fn sl_replay(steps: &[Json]) -> Vec<Option<SlState>> {
    let mut s = State::new();
    let mut c = settle_cursor(&s).unwrap();
    let (mut parent, mut today): (Option<u32>, u32) = (None, 0);
    let mut out = Vec::with_capacity(steps.len());
    for (i, step) in steps.iter().enumerate() {
        let op: Vec<&str> = step["op"].as_str().unwrap().split(' ').collect();
        let arg = |k: usize| op[k].parse::<u64>().unwrap();
        match op[0] {
            ".boundary" => {
                let d = arg(1) as u32;
                c.day_boundary(parent, d);
                (parent, today) = (Some(d), d);
            }
            ".list" => {
                list_account_in(&mut s, &mut c, &word(arg(1))).unwrap();
            }
            ".late" => {
                let a = settle_at(&s, arg(1) as u32);
                earlier_day(&mut s, &mut c, &a, arg(2) as u32, today).unwrap();
            }
            ".start" => {
                let rules = sl_rules(1);
                let first = c.next_day(rules.issuance_start_day);
                let start = daily::DayStart { day: first, ..daily::DayStart::default() };
                c.begin(first, arg(1) as u32, &start, &rules, today).unwrap();
            }
            ".advance" => c.next += 1,
            ".finish" => {
                // The finish and the best-effort walk's new pass, at the
                // next step's offRosterSettleDays.
                let next: Vec<&str> = steps[i + 1]["op"].as_str().unwrap().split(' ').collect();
                assert_eq!(next[0], ".offFinish");
                c.finish().unwrap();
                crate::off_roster::top_up(&mut s, &sl_rules(next[1].parse().unwrap())).unwrap();
            }
            ".offFinish" => {
                out.push(None);
                continue;
            }
            ".toOff" => {
                let a = settle_at(&s, arg(1) as u32);
                unlist(&mut s, &mut c, &a).unwrap();
                crate::off_roster::push(&mut s, &a).unwrap();
            }
            ".offTake" => {
                let mut w = crate::off_roster::walk_state(&s).unwrap();
                (w.next, w.left) = (w.next + 1, w.left - 1);
                crate::off_roster::put_walk(&mut s, &w).unwrap();
            }
            ".offDrop" => {
                assert_eq!(op[1], "false");
                let w = crate::off_roster::walk_state(&s).unwrap();
                let a =
                    typed::get_present::<typed::OffRosterAt, _>(&s, &keys::off_roster_at(w.next), "the pass's next")
                        .unwrap()
                        .account;
                crate::off_roster::remove(&mut s, &a).unwrap();
            }
            other => panic!("an op {other}"),
        }
        out.push(Some(sl_state(&s, &c)));
    }
    out
}

#[test]
fn the_settle_list_runs_op_by_op() {
    // 7.7's settleListRuns: Lean's refRuns (validator draft A), each op
    // through chain-exec's own list functions, the state after it the
    // vector's. A `.finish` and the `.offFinish` after it are one step: the
    // state after both is `.offFinish`'s, and `.finish`'s is that state
    // with the best-effort walk's next and left from before the pass.
    let v = vectors();
    let x = &v["7"]["settleListRuns"];
    let fields: Vec<&str> = x["fields"].as_array().unwrap().iter().map(|f| f.as_str().unwrap()).collect();
    assert_eq!(
        fields,
        ["list", "walkEnd", "prevDayEnd", "dayEnd", "next", "walking", "finishedDay", "offList", "offNext", "offLeft"]
    );
    let runs = x["runs"].as_object().unwrap();
    let names: Vec<&str> = runs.keys().map(|k| k.as_str()).collect();
    // serde_json's map, by name.
    assert_eq!(names, ["gapBoundary", "lateSwap", "offRosterDrop", "offRosterPass", "twoWalks"]);
    let mut steps_all = 0;
    for (name, run) in runs {
        let steps = run["steps"].as_array().unwrap();
        let got = sl_replay(steps);
        let mut before: Option<SlState> = None;
        for (i, (step, st)) in steps.iter().zip(&got).enumerate() {
            let want = sl_want(&step["state"]);
            let op = step["op"].as_str().unwrap();
            match st {
                Some(st) if op == ".finish" => {
                    // One step with the pass: `.offFinish`'s state after it,
                    // and `.finish`'s own the same but for the pass's next and
                    // left, still those before it.
                    let after = sl_want(&steps[i + 1]["state"]);
                    assert_eq!(st, &after, "{name} step {i} ({op} and .offFinish)");
                    let b = before.as_ref().unwrap();
                    let pending = (st.0.clone(), st.1, st.2, st.3, st.4, st.5, st.6, st.7.clone(), b.8, b.9);
                    assert_eq!(pending, want, "{name} step {i} ({op})");
                }
                Some(st) => assert_eq!(st, &want, "{name} step {i} ({op})"),
                None => assert!(steps[i - 1]["op"].as_str() == Some(".finish"), "{name} step {i}"),
            }
            if st.is_some() {
                before = st.clone();
            }
            steps_all += 1;
        }
    }
    assert_eq!(steps_all, 10 + 7 + 12 + 22 + 14);
}
