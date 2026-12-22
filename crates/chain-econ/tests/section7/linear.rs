//! 7.4 under vestRule 2's log (D181, the draft rules lines 47016-47067 at
//! the reference; the reference's `vectors_linear.linear_log`), made up
//! block by block on the section 7 model as the reference makes it, and its
//! independent model (`vectors_linear.Model`).
//!
//! Rule version 3 activates on day A = N0 + 10 of the logs' clock, four
//! 6-hour slots a day, with a block in every slot but on days N0 + 9 and
//! N0 + 10 and the first two slots of N0 + 11, so one walk takes days 8 to
//! 10 across A. Keys earn from day N0: kA (account A) to day 49 and kA3 (A)
//! to day 59, each then dropped and folded into A's own bucket, the second
//! fold into a bucket that already holds entries; kA2 (A) from day 50; kB to
//! day 15; kC every day, C taking a step 2 incident for day 40; kD1 to kD7
//! (accounts D1 to D7) days 0 to 2, dropped on day 3, their accounts going
//! to the off-roster list, where the best-effort walk settles each across
//! A. Every start from A, every settle and every fold is checked against
//! the independent model, which keeps each bucket's amounts apart from
//! VestEntries and reads what each unit and start did from the section 7
//! model's trace (settle.py's TRACE). The reference's
//! three variants of the log (`MODEL_VARIANTS`) run under the same model:
//! an award from A with later days in a settle, a walk's pool start across
//! A with a pool to enter, checked from its first day before A, and a
//! forfeit inside a run.

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::linear::{Linear, VestEntry};
use chain_tx::hash::keccak256;
use serde_json::{json, Value};

use super::chain::{Chain, N0};
use super::model::{hex, holder, Principal, ACTIVE, FEE_ACCRUAL, UNVESTED, ZERO};
use super::replay::{int, log_rules, Piece, DAY_MS};
use super::{port, Money, SettleTrace, Trace, Vest, B32};

/// vestDivisor in rule version 3 (D181).
pub const D: u32 = 90;
/// The log's activation, day N0 + 10, and its gap's days.
pub const A_OFF: u32 = 10;
pub const GAP: [u32; 2] = [9, 10];

/// 7.4's shapes the log does not hold, each run as a variant of it and
/// checked by the same model (`vectors_linear.MODEL_VARIANTS` in
/// draft A; the reference's self-test runs them, the vectors carry none):
/// (shape, a_off, gap, cross). An award from A with later days in the same
/// settle, a gap over days 44 and 45; a walk's pool start across A with a
/// pool to enter, A on day 45 and the walk taking days 43 to 45; and a
/// forfeit after a settle's first day, C's step 2 day, 40, inside a gap.
pub const MODEL_VARIANTS: [(&str, u32, [u32; 2], bool); 3] = [
    ("awardInside", A_OFF, [44, 45], false),
    ("crossStart", 45, [44, 45], true),
    ("forfeitInRun", A_OFF, [39, 40], true),
];
/// The days whose starts the vector keeps (`settleStarts`).
pub const PICKED: [u32; 13] = [0, 7, 8, 11, 40, 41, 50, 60, 61, 105, 106, 131, 134];

/// vectors_linear's `_id`.
pub fn id(label: &str) -> B32 {
    keccak256(format!("P61 linear {label}").as_bytes())
}

/// The independent model (vectors_linear.Model): each
/// bucket's balance under rule version 1's release before A, by the port's
/// release and closed form, and from A its amounts (day, x), each releasing
/// floor(x / 90) a day for 89 days and the rest on the 90th, summed with no
/// VestEntries. The pool's amounts the same way. It reads what each unit
/// and start did from settle.py's trace (`Trace`), as the reference's reads
/// settle.py's, and computes every release and Q itself.
pub struct Model {
    a: u32,
    pre: Vest,
    exp: BTreeMap<(B32, B32), u128>,
    amounts: BTreeMap<(B32, B32), Vec<(u32, u128)>>,
    done: BTreeMap<(B32, B32), u32>,
    pool: Vec<(u32, u128)>,
    /// The shapes met that a one-day settle never shows: an award from A
    /// with later days in the same settle, a forfeit after a settle's
    /// first day, and a walk's pool start across A with something to enter.
    pub shapes: BTreeMap<&'static str, usize>,
}

impl Model {
    pub fn new(a: u32, pre: Vest) -> Model {
        let shapes = ["awardInside", "forfeitInRun", "crossStart"].into_iter().map(|k| (k, 0)).collect();
        Model {
            a,
            pre,
            exp: BTreeMap::new(),
            amounts: BTreeMap::new(),
            done: BTreeMap::new(),
            pool: Vec::new(),
            shapes,
        }
    }

    /// What amount (n, x) has released by the end of day t.
    fn through(n: u32, x: u128, t: u32) -> u128 {
        if t <= n {
            0
        } else if t >= n + D {
            x
        } else {
            u128::from(t - n) * (x / u128::from(D))
        }
    }

    fn left(&self, key: &(B32, B32)) -> u128 {
        let ams = self.amounts.get(key).cloned().unwrap_or_default();
        let t = self.done.get(key).copied();
        self.exp.get(key).copied().unwrap_or(0)
            + ams.iter().map(|&(n, x)| x - Model::through(n, x, t.expect("amounts after a settle"))).sum::<u128>()
    }

    /// A settle of days first to last, as settle.py's trace gives its
    /// awards by day, the days a step 2 or 3 forfeits, the last day that
    /// takes an award and each run's first forfeit day. Before A, rule
    /// version 1's steps as 7.4 runs them: the days to awardTo one at a
    /// time, the run after it by the closed form up to its forfeit day.
    /// From A, each day from this model's own amounts: a forfeit empties
    /// them, then the day releases, then its award enters. (released,
    /// left).
    pub fn settle<M: Money + ?Sized>(
        &mut self,
        m: &M,
        key: (B32, B32),
        first: u32,
        last: u32,
        tr: &SettleTrace,
    ) -> (u128, u128) {
        let mut u = self.exp.get(&key).copied().unwrap_or(0);
        let mut ams = self.amounts.remove(&key).unwrap_or_default();
        let mut released = 0;
        let gone: BTreeSet<u32> = tr.forfeits.iter().copied().collect();
        if tr.awards.iter().any(|(&d, &x)| x > 0 && self.a <= d && d < last) {
            *self.shapes.get_mut("awardInside").unwrap() += 1;
        }
        if gone.iter().any(|&d| d > first) || tr.runs.iter().any(|(&lo, ff)| ff.is_some_and(|f| f > lo.max(first))) {
            *self.shapes.get_mut("forfeitInRun").unwrap() += 1;
        }
        let hi = last.min(self.a - 1);
        if first <= hi {
            for d in first..=hi.min(tr.award_to) {
                if gone.contains(&d) {
                    u = 0;
                }
                let r = m.release(self.pre, u);
                u = u - r + tr.awards.get(&d).copied().unwrap_or(0);
                released += r;
            }
            let lo = first.max(tr.award_to + 1);
            if lo <= hi {
                let ff = tr.runs.get(&lo).copied().flatten();
                let (r, left) = m.vest_days(self.pre, u, ff.unwrap_or(hi + 1) - lo);
                u = left;
                released += r;
                if ff.is_some() {
                    u = 0;
                }
            }
        }
        let lo = first.max(self.a);
        if last >= lo {
            if u > 0 {
                ams.push((lo - 1, u));
                u = 0;
            }
            let ff = tr.runs.get(&lo.max(tr.award_to + 1)).copied().flatten();
            for d in lo..=last {
                if gone.contains(&d) || ff == Some(d) {
                    ams.clear();
                }
                released +=
                    ams.iter().map(|&(n, x)| Model::through(n, x, d) - Model::through(n, x, d - 1)).sum::<u128>();
                if let Some(&x) = tr.awards.get(&d).filter(|x| **x > 0) {
                    ams.push((d, x));
                }
            }
            ams.retain(|&(n, _)| last < n + D);
            self.done.insert(key, last);
        }
        self.exp.insert(key, u);
        self.amounts.insert(key, ams);
        (released, self.left(&key))
    }

    /// A fold's move: what src held, to dst.
    pub fn fold(&mut self, src: (B32, B32), dst: (B32, B32)) -> u128 {
        let moved = self.left(&src);
        let e = self.exp.remove(&src).unwrap_or(0);
        *self.exp.entry(dst).or_insert(0) += e;
        if let Some(t) = self.done.remove(&src) {
            assert_eq!(*self.done.get(&dst).unwrap_or(&t), t, "a fold between misaligned buckets");
            self.done.insert(dst, t);
        }
        let ams = self.amounts.remove(&src).unwrap_or_default();
        self.amounts.entry(dst).or_default().extend(ams);
        moved
    }

    /// A walk's start from day n to m with FORFEIT_POOL holding p, and
    /// paid[i] what day n + i paid back of its Q, from settle.py's trace.
    /// Days before A return rule version 1's release of the pool as the
    /// days before left it; at the first day L from A, what the pool holds
    /// beyond its amounts enters on L - 1 (A - 1 for a walk that starts
    /// before A), and each day from L takes its amounts' release.
    pub fn pool_start<M: Money + ?Sized>(&mut self, mo: &M, n: u32, m: u32, p: u128, paid: &[u128]) -> Vec<u128> {
        assert_eq!(paid.len() as u32, m - n + 1, "a paid share each day");
        let (mut p, mut qs, mut started) = (p, Vec::new(), false);
        for (i, d) in (n..=m).enumerate() {
            if d < self.a {
                qs.push(mo.release(self.pre, p));
            } else {
                if !started {
                    let held: u128 = self.pool.iter().map(|&(k, x)| x - Model::through(k, x, d - 1)).sum();
                    assert!(p >= held, "the pool below its amounts");
                    if p > held {
                        self.pool.push((d - 1, p - held));
                        if n < self.a {
                            *self.shapes.get_mut("crossStart").unwrap() += 1;
                        }
                    }
                    started = true;
                }
                qs.push(self.pool.iter().map(|&(k, x)| Model::through(k, x, d) - Model::through(k, x, d - 1)).sum());
            }
            p -= paid[i];
        }
        self.pool.retain(|&(k, _)| m < k + D);
        qs
    }
}

/// What a block gave the model: settle.py's trace of it, its start, its
/// units and FORFEIT_POOL before it.
pub struct Block<'a> {
    pub trace: &'a Trace,
    pub start: Option<&'a Value>,
    pub units: &'a [Value],
    pub prev_pool: u128,
}

/// One block's checks against the model (vectors_linear._replay), each by
/// settle.py's trace (`Block::trace`): its start, each settle's record and
/// each fold. A start that begins before A is checked only with `cross`: the
/// log's one such walk holds an empty pool, and its count stays as the
/// vectors give it; the variants check those starts. The model's rule
/// version 1 release and closed form are the port's (`Port`), whichever
/// money made the log, so in chain-econ's run neither side is
/// chain-econ's. Returns the checks.
pub fn replay_block(model: &mut Model, b: &Block<'_>, a_day: u32, cross: bool) -> usize {
    let m = &super::Port;
    let (trace, start, units, prev_pool) = (b.trace, b.start, b.units, b.prev_pool);
    let mut n = 0;
    let last_of = |st: &Value| st.get("lastDay").map_or(int(&st["day"]) as u32, |x| int(x) as u32);
    if let Some(st) = start.filter(|st| int(&st["day"]) as u32 >= a_day || (cross && last_of(st) >= a_day)) {
        let day = int(&st["day"]) as u32;
        let days: Vec<Value> = st.get("days").and_then(Value::as_array).cloned().unwrap_or_else(|| vec![st.clone()]);
        let qs = model.pool_start(m, day, last_of(st), prev_pool, &trace.starts[&day]);
        let got: Vec<u128> = days.iter().map(|x| int(&x["returned"])).collect();
        assert_eq!(qs, got, "the pool's Q from day {}", day - N0);
        n += 1;
    }
    for u in units {
        let key = (super::replay::b32(&u["account"]), super::replay::b32(&u["keyId"]));
        if let Some(r) = u.get("record") {
            let cycle = int(&r["cycle"]) as u32;
            let first = r.get("firstDay").map_or(cycle, |x| int(x) as u32);
            let got = model.settle(m, key, first, cycle, &trace.settles[&(key.0, key.1, cycle)]);
            assert_eq!(
                got,
                (int(&r["released"]), int(&r["unvested"])),
                "the settle of days {} to {}",
                first - N0,
                cycle - N0
            );
            n += 1;
        }
        if let Some(f) = u.get("fold") {
            let moved = model.fold(key, (super::replay::b32(&f["to"]), super::replay::b32(&f["keyId"])));
            assert!(int(&f["forfeited"]) > 0 || moved == int(&f["unvested"]), "a fold moves {}", f["unvested"]);
            n += 1;
        }
    }
    n
}

/// A unit as the vector's summaries keep it: its account, key, record and
/// fold.
pub fn summary(u: &Value) -> Value {
    let mut o = serde_json::Map::new();
    for k in ["account", "keyId", "record", "fold"] {
        if let Some(x) = u.get(k) {
            o.insert(k.to_string(), x.clone());
        }
    }
    Value::Object(o)
}

pub fn entries_json(e: &[VestEntry]) -> Value {
    Value::Array(
        e.iter().map(|x| json!({ "day": x.day, "part": x.part.to_string(), "left": x.left.to_string() })).collect(),
    )
}

/// The core plan's conservation checks (section 5) after each block of a
/// log under vestRule 2 (D181):
/// - nothing is made or lost: `issued` equals every balance the model
///   keeps, the two pools and what the payouts credited;
/// - each bucket settled in the block through a day from A holds its
///   balance in its entries whole, and FORFEIT_POOL holds at least its
///   entries' `left`;
/// - every list keeps its invariant (`Linear::check`): at most 90 entries,
///   ascending, of the 90 days to its bucket's cycle.
///
/// Returns the checks made.
pub fn conserved(s: &super::model::State, paid: &BTreeMap<B32, u128>, units: &[Value], a_day: u32) -> usize {
    let held: u128 = s.balance.values().sum::<u128>() + s.fee_pool + s.forfeit_pool + paid.values().sum::<u128>();
    assert_eq!(held, s.issued, "issued against every balance, the pools and the payouts");
    let lin = Linear::new(D as u16).unwrap();
    let mut n = 1;
    for u in units {
        let Some(r) = u.get("record") else { continue };
        let (a, k) = (super::replay::b32(&u["account"]), super::replay::b32(&u["keyId"]));
        if int(&r["cycle"]) as u32 >= a_day {
            let left: u128 = s.entries(&a, &k).iter().map(|e| e.left).sum();
            assert_eq!(left, s.bal(UNVESTED, &holder(&a, &k)), "a bucket's entries hold its balance");
            n += 1;
        }
    }
    for ((a, k), e) in &s.vest {
        let cycle = s.bucket.get(&(*a, *k)).map(|b| b.cycle).expect("entries of a bucket with a record");
        lin.check(e, cycle).unwrap_or_else(|_| panic!("the entries of {}/{}", hex(a), hex(k)));
        n += 1;
    }
    let pool_left: u128 = s.pool_entries.iter().map(|e| e.left).sum();
    assert!(pool_left <= s.forfeit_pool, "FORFEIT_POOL below its entries");
    // ForfeitEntries are settled through the last day of the walk whose
    // start wrote them: at most 90 entries, ascending, each of the last d
    // days, live (7.4).
    lin.check(&s.pool_entries, s.pool_through).unwrap_or_else(|_| panic!("ForfeitEntries through {}", s.pool_through));
    n + 1
}

/// What the log made: its blocks, the model's checks, and what the vector
/// keeps of it.
pub struct LinearRun {
    pub blocks: usize,
    pub checks: usize,
    /// The conservation checks made after each block (`conserved`).
    pub conserved: usize,
    pub walk_across_a: Value,
    pub fold_into_entries: Value,
    pub folds: Vec<Value>,
    pub off_roster_d1: Vec<Value>,
    pub most: BTreeMap<String, usize>,
    pub settle_starts: BTreeMap<String, Value>,
    pub final_entries: Value,
    /// The model's shapes met (`Model::shapes`).
    pub shapes: BTreeMap<&'static str, usize>,
}

/// vectors_linear.linear_log on the section 7 model, money `m`.
pub fn linear_log<M: Money>(m: &M, seven: &Value) -> LinearRun {
    linear_log_at(m, seven, A_OFF, GAP, false)
}

/// vectors_linear.linear_log(a_off, gap, cross): the
/// log with rule version 3 from day N0 + `a_off` and no block on the days
/// of `gap` or the first two slots after it, checked against the model
/// as it runs; with `cross`, a start that begins before A and reaches it
/// too (`replay_block`).
pub fn linear_log_at<M: Money>(m: &M, seven: &Value, a_off: u32, gap: [u32; 2], cross: bool) -> LinearRun {
    let (rules, off) = log_rules(seven);
    let spd = DAY_MS / u64::from(rules.slot_ms);
    let t0 = u64::from(N0) * DAY_MS;
    let mut ch = Chain::new(m, rules.clone(), off, false);
    ch.slot_w = 200;
    // vectors_settle's Chain: the rule set's own system budget (5.1).
    ch.budget = ch.r7(1).system_budget();
    // _log_sched(a_off): rule version 2 from N0 + 1, rule version 3 from
    // N0 + a_off setting vestRule 2 and vestDivisor 90 (vectors_linear's
    // registry adds vestRule to rule set L's rule version 3).
    let mut r2 = rules.clone();
    r2.version = 2;
    let mut r3 = r2.clone();
    r3.version = 3;
    r3.vest_rule = 2;
    r3.vest_divisor = D as u16;
    for (slot, r) in [(spd, r2), (u64::from(a_off) * spd, r3)] {
        let epoch = ch.clock.epoch(slot);
        ch.clock.pieces.push(Piece { slot, time_ms: t0 + slot / spd * DAY_MS, epoch, rules: r, off });
    }
    let a_day = N0 + a_off;
    let lf = ch.clock.linear_from().unwrap();
    assert_eq!((lf.a_day, lf.divisor), (a_day, D));
    let mut model = Model::new(a_day, lf.before);
    let (a_, b_, c_) = (id("account A"), id("account B"), id("account C"));
    let ds: Vec<B32> = (1..=7).map(|i| id(&format!("account D{i}"))).collect();
    let (ka, ka2, ka3, kb, kc) = (id("key A"), id("key A2"), id("key A3"), id("key B"), id("key C"));
    let kds: Vec<B32> = (1..=7).map(|i| id(&format!("key D{i}"))).collect();
    for p in [a_, b_, c_].iter().chain(&ds) {
        ch.s.principal.insert(*p, Principal { status: ACTIVE, merged_into: ZERO });
    }
    let voters = |day: u32| -> Vec<(B32, B32, u128)> {
        let mut out = vec![(if day < N0 + 50 { ka } else { ka2 }, a_, 40), (kc, c_, 20)];
        if day < N0 + 60 {
            out.push((ka3, a_, 5));
        }
        if day <= N0 + 15 {
            out.push((kb, b_, 30));
        }
        if day <= N0 + 2 {
            out.extend(ds.iter().zip(&kds).map(|(d, k)| (*k, *d, 5)));
        }
        out.sort_by_key(|x| x.0);
        out
    };
    let tracked: Vec<(B32, B32)> = [(a_, ka), (a_, ZERO), (a_, ka2), (a_, ka3), (b_, kb), (c_, kc)]
        .into_iter()
        .chain(ds.iter().map(|d| (*d, ZERO)))
        .chain(ds.iter().zip(&kds).map(|(d, k)| (*d, *k)))
        .collect();
    let watch: [(&str, B32); 5] =
        [("A own", a_), ("A3", holder(&a_, &ka3)), ("B", holder(&b_, &kb)), ("C", holder(&c_, &kc)), ("D1 own", ds[0])];
    let mut run = LinearRun {
        blocks: 0,
        checks: 0,
        conserved: 0,
        walk_across_a: Value::Null,
        fold_into_entries: Value::Null,
        folds: Vec::new(),
        off_roster_d1: Vec::new(),
        most: BTreeMap::new(),
        settle_starts: BTreeMap::new(),
        final_entries: Value::Null,
        shapes: BTreeMap::new(),
    };
    // settle.py's trace, which the model reads.
    ch.s.trace = Some(Trace::default());
    let mut most: BTreeMap<(B32, B32), usize> = BTreeMap::new();
    let mut prev: Option<u64> = None;
    let gap_end = (u64::from(gap[1]) + 1) * spd;
    for s in 1..=137 * spd {
        let day = ch.clock.day(s);
        // C's step 2 incident for day 40, written at that day's first
        // slot, a gap's or not, so a gap over it puts the forfeit inside a
        // run.
        if s == 40 * spd {
            ch.s.write_period(c_, N0 + 40, N0 + 40, 2);
        }
        if gap.contains(&(day - N0)) || (gap_end..gap_end + 2).contains(&s) {
            continue;
        }
        let names: Vec<(B32, Option<B32>)> = if s == 3 * spd {
            kds.iter().map(|k| (*k, None)).collect()
        } else if s == 50 * spd {
            vec![(ka, None), (ka2, Some(a_))]
        } else if s == 60 * spd {
            vec![(ka3, None)]
        } else {
            Vec::new()
        };
        let votes: Vec<(u64, B32, B32, u128)> = match prev {
            Some(q) if q == s - 1 && !gap.contains(&(ch.clock.day(q) - N0)) => {
                voters(ch.clock.day(q)).into_iter().map(|(k, a, w)| (q, k, a, w)).collect()
            }
            _ => Vec::new(),
        };
        let pool = ch.s.forfeit_pool;
        let before = (ch.s.entries(&a_, &ZERO), ch.s.entries(&a_, &ka3));
        let starts0 = ch.starts.len();
        ch.block(s, (a_, if day < N0 + 50 { ka } else { ka2 }), &votes, &names);
        run.blocks += 1;
        let start = ch.starts.get(starts0).map(|x| x.2.clone());
        let (_, _, units, off_units) = ch.blocks.last().cloned().unwrap();
        let all: Vec<Value> = units.iter().chain(&off_units).cloned().collect();
        let trace = ch.s.trace.replace(Trace::default()).expect("the trace");
        let b = Block { trace: &trace, start: start.as_ref(), units: &all, prev_pool: pool };
        run.checks += replay_block(&mut model, &b, a_day, cross);
        run.conserved += conserved(&ch.s, &ch.paid, &all, a_day);
        for u in &units {
            if u.get("fold").is_some() {
                run.folds.push(json!({ "slot": s, "day": day - N0, "unit": summary(u) }));
                if super::replay::b32(&u["keyId"]) == ka3 {
                    // the second fold, into A's own bucket holding kA's
                    // entries, in day 60's walk: the merged lists, settled a
                    // day
                    run.fold_into_entries = json!({ "slot": s, "day": day - N0,
                        "ownBefore": entries_json(&before.0), "foldedBefore": entries_json(&before.1),
                        "ownAfter": entries_json(&ch.s.entries(&a_, &ZERO)) });
                    let merged = port::merge_entries(&before.0, &before.1);
                    let want = port::vest_range(&merged, N0 + 60, N0 + 60, D).1;
                    assert_eq!(ch.s.entries(&a_, &ZERO), want, "A's own bucket after the fold");
                }
            }
        }
        for u in &off_units {
            if u.get("record").is_some() && super::replay::b32(&u["account"]) == ds[0] {
                run.off_roster_d1.push(json!({ "slot": s, "day": day - N0, "record": u["record"] }));
            }
        }
        for ak in &tracked {
            let n = ch.s.entries(&ak.0, &ak.1).len();
            assert!(n <= D as usize, "{n} entries");
            let e = most.entry(*ak).or_insert(0);
            *e = (*e).max(n);
        }
        if let Some(st) = &start {
            let sd = int(&st["day"]) as u32 - N0;
            if sd == 8 {
                run.walk_across_a = json!({ "slot": s, "start": st,
                    "units": units.iter().map(summary).collect::<Vec<_>>() });
            }
            if PICKED.contains(&sd) {
                let mut bal = serde_json::Map::new();
                for (label, h) in &watch {
                    bal.insert(format!("{label} unvested"), json!(ch.s.bal(UNVESTED, h).to_string()));
                    bal.insert(format!("{label} fees"), json!(ch.s.bal(FEE_ACCRUAL, h).to_string()));
                }
                bal.insert("FEE_POOL".into(), json!(ch.s.fee_pool.to_string()));
                bal.insert("FORFEIT_POOL".into(), json!(ch.s.forfeit_pool.to_string()));
                run.settle_starts.insert(
                    format!("day {sd}"),
                    json!({ "slot": s, "start": st, "units": units.iter().map(summary).collect::<Vec<_>>(),
                        "balances": Value::Object(bal), "issued": ch.s.issued.to_string() }),
                );
            }
        }
        prev = Some(s);
    }
    run.most = most.iter().map(|((a, k), n)| (format!("{}/{}", &hex(a)[2..10], &hex(k)[2..10]), *n)).collect();
    run.final_entries = json!({ "A own": entries_json(&ch.s.entries(&a_, &ZERO)),
        "pool": entries_json(&ch.s.pool_entries) });
    run.shapes = model.shapes.clone();
    run
}

/// The switch log's switch, day N0 + 8 (`vectors_linear.SWITCH_OFF`).
pub const SWITCH_OFF: u32 = 8;

/// What the switch log made: its blocks, the entries before the switch's
/// block, its step's slot, value and deletion cursor, the pool's entries
/// right after the step, the deletion's blocks, and the entries at the end.
pub struct SwitchRun {
    pub blocks: usize,
    pub before: Value,
    pub step: Option<(u64, Value, chain_econ::switch::Cursor)>,
    pub pool_after_step: Value,
    pub deletion_blocks: usize,
    pub after: Value,
}

/// vectors_linear.switch_log on the section 7 model, money `m`: rule
/// version 3 from N0 + 2, the switch to $6529 at rule version 4 on S = N0 +
/// 8. P's key and Q's earn every day, Q takes a step 2 incident for day 4,
/// so the pool holds entries at the switch. The switch step deletes
/// FORFEIT_POOL and ForfeitEntries, the deletion each bucket's UNVESTED
/// balance and VestEntries, and $6529's awards from day S enter new
/// entries.
pub fn switch_log<M: Money>(m: &M, seven: &Value) -> SwitchRun {
    let (rules, off) = log_rules(seven);
    let spd = DAY_MS / u64::from(rules.slot_ms);
    let t0 = u64::from(N0) * DAY_MS;
    let mut ch = Chain::new(m, rules.clone(), off, false);
    ch.budget = ch.r7(1).system_budget();
    // _log_sched(2, SWITCH_OFF): rule version 2 from N0 + 1, 3 from N0 + 2
    // with vestRule 2 and vestDivisor 90, 4 from S changing the currency.
    let s_day = N0 + SWITCH_OFF;
    let mut r2 = rules.clone();
    r2.version = 2;
    let mut r3 = r2.clone();
    r3.version = 3;
    r3.vest_rule = 2;
    r3.vest_divisor = D as u16;
    let mut r4 = r3.clone();
    r4.version = 4;
    r4.min_tx_rule_version = 4;
    r4.issuance_start_day = s_day;
    r4.currency_asset = chain_tx::ids::asset_6529();
    for (slot, r) in [(spd, r2), (2 * spd, r3), (u64::from(SWITCH_OFF) * spd, r4)] {
        let epoch = ch.clock.epoch(slot);
        ch.clock.pieces.push(Piece { slot, time_ms: t0 + slot / spd * DAY_MS, epoch, rules: r, off });
    }
    let (p_, q_) = (id("switch account P"), id("switch account Q"));
    let (kp, kq) = (id("switch key P"), id("switch key Q"));
    for p in [p_, q_] {
        ch.s.principal.insert(p, Principal { status: ACTIVE, merged_into: ZERO });
        // a PRINCIPAL number, as every identity has, so the deletion's
        // phase 3 finds its balance (3.6)
        ch.numbered.push(p);
    }
    let mut run = SwitchRun {
        blocks: 0,
        before: Value::Null,
        step: None,
        pool_after_step: Value::Null,
        deletion_blocks: 0,
        after: Value::Null,
    };
    for s in 1..=u64::from(SWITCH_OFF + 4) * spd {
        if s == 4 * spd {
            ch.s.write_period(q_, N0 + 4, N0 + 4, 2);
        }
        if s == u64::from(SWITCH_OFF) * spd {
            run.before = json!({ "pool": entries_json(&ch.s.pool_entries),
                "P": entries_json(&ch.s.entries(&p_, &kp)), "Q": entries_json(&ch.s.entries(&q_, &kq)) });
        }
        let mut votes = if s > 1 { vec![(s - 1, kp, p_, 50), (s - 1, kq, q_, 30)] } else { Vec::new() };
        votes.sort_by_key(|v| v.1);
        let switched = ch.switched.len();
        ch.block(s, (p_, kp), &votes, &[]);
        run.blocks += 1;
        if ch.switched.len() > switched {
            run.step = ch.switched.last().cloned();
            run.pool_after_step = entries_json(&ch.s.pool_entries);
        }
    }
    run.deletion_blocks = ch.deletion_blocks;
    run.after = json!({ "P": entries_json(&ch.s.entries(&p_, &kp)), "Q": entries_json(&ch.s.entries(&q_, &kq)),
        "pool": entries_json(&ch.s.pool_entries) });
    run
}
