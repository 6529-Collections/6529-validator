//! The worst block: TXS filled to its `maxBytes` and `maxRu` (`caps`)
//! with the cases that cost the most time per byte and per RU, after the
//! block's system work, then the commit. On full state and on a witness
//! of the whole block.
//!
//! The mix is chosen from the measured cases: every pair of kinds with
//! counts, the rest filled with the kind of most time per share of the
//! two limits. A transaction counts its `maxWork` against the RU limit
//! (admission, 6.3); `maxWork` is the most of its admission bound and its
//! `ruUsed`. Then one fresh state holds the instances every block needs,
//! and each block runs on it with the system scenario of most time per
//! RU.
//!
//! A block runs one rule set, so the blocks are planned for each: rule
//! version 1's from its cases (BALANCE_TRANSFER alone), rule set L's from
//! the later operations' cases, each block's transactions and system work
//! under its rule set, at its prices. Every system scenario runs under
//! rule set L (system.rs), so rule set L's block runs after its worst one,
//! and rule version 1's block is TXS alone: its system work runs on the
//! base state, where none is due. Rule version 1's own system work, the
//! settle and the roster's, is timed apart (settle.rs, roster.rs), and its
//! row says so.

use std::collections::BTreeSet;
use std::time::Instant;

use chain_exec::{system as exec_system, tx, Env, TxOutcome};
use chain_state::state::{Diff, StateView};
use chain_state::{Overlay, Recorder, State};
use chain_tx::rules::RuleSetKind;
use chain_tx::sig::Native;
use serde_json::{json, Value as Json};

use crate::harness::{ms, per_ru, Stats};
use crate::ops::{self, Case, TxResult};
use crate::system::{self, SysResult};
use crate::world::*;

pub const SLOT_MS: f64 = 30_000.0;

/// The system column of a block no system scenario runs under: rule
/// version 1's.
const NO_SYSTEM: &str = "none, TXS alone (rule version 1's settle and roster work: settle.rs, roster.rs)";

/// TXS's `maxBytes` and `maxRu` under a rule set (2.4), read from its
/// rules: 15,760 bytes and 20,000,000 RU in both.
#[derive(Clone, Copy)]
struct Caps {
    bytes: u64,
    ru: u64,
}

fn caps(rs: RuleSetKind) -> Caps {
    let r = match rs {
        RuleSetKind::V1 => chain_tx::rules::Rules::v1(NET),
        RuleSetKind::L => chain_tx::rules::Rules::with_later_ops(NET),
    };
    let c = r.section_cap(chain_tx::rules::SECTION_TXS);
    Caps { bytes: u64::from(c.max_bytes), ru: c.max_ru }
}

pub struct BlockResult {
    pub name: String,
    /// The rule set its transactions and system work ran under.
    pub rule_set: RuleSetKind,
    pub plan: Vec<(String, u64)>,
    pub system: String,
    pub txs: usize,
    pub tx_bytes: u64,
    pub tx_ru: u64,
    pub max_work: u64,
    pub sys_ru: u64,
    pub failed: Vec<(String, u16)>,
    pub predicted_tx_ns: u64,
    pub system_time: Stats,
    pub tx_time: Stats,
    pub commit: Stats,
    pub total: Stats,
    pub witness_bytes: usize,
    pub witness_decode: Stats,
    pub witness_run: Stats,
}

impl BlockResult {
    pub fn json(&self) -> Json {
        json!({
            "name": self.name,
            "ruleSet": ops::rule_set_name(self.rule_set),
            "plan": self.plan.iter().map(|(k, n)| json!({"kind": k, "count": n})).collect::<Vec<_>>(),
            "systemScenario": self.system,
            "transactions": self.txs,
            "txsBytes": self.tx_bytes,
            "txsRuUsed": self.tx_ru,
            "txsMaxWork": self.max_work,
            "systemRu": self.sys_ru,
            "failed": self.failed.iter().map(|(n, c)| json!({"case": n, "code": format!("0x{c:04X}")})).collect::<Vec<_>>(),
            "predictedTxNs": self.predicted_tx_ns,
            "system": self.system_time.json(),
            "txs": self.tx_time.json(),
            "commit": self.commit.json(),
            "total": self.total.json(),
            "shareOfSlotMedian": ms(self.total.median()) / SLOT_MS,
            "shareOfSlotWorst": ms(self.total.worst()) / SLOT_MS,
            "witness": {
                "bytes": self.witness_bytes,
                "decode": self.witness_decode.json(),
                "run": self.witness_run.json(),
                "totalMedianNs": self.witness_decode.median() + self.witness_run.median(),
            },
        })
    }

    pub fn print(&self) {
        println!(
            "block: {:<26} {} txs, {} B, {} RU (+{} system) | system {:>7.2} txs {:>7.2} commit {:>6.2} = {:>7.2} ms \
             (worst {:>7.2}) of a 30 s slot | witness {} B {:>7.2} ms",
            self.name,
            self.txs,
            self.tx_bytes,
            self.tx_ru,
            self.sys_ru,
            ms(self.system_time.median()),
            ms(self.tx_time.median()),
            ms(self.commit.median()),
            ms(self.total.median()),
            ms(self.total.worst()),
            self.witness_bytes,
            ms(self.witness_decode.median() + self.witness_run.median()),
        );
        println!("       plan: {:?}; system: {}", self.plan, self.system);
        for (n, c) in &self.failed {
            println!("       failed: {n} 0x{c:04X}");
        }
    }
}

/// A kind's cost in the mix: its median time, bytes and `maxWork`.
#[derive(Clone, Copy)]
struct Item {
    kind: usize,
    t: u64,
    b: u64,
    m: u64,
}

fn total(items: &[Item], mix: &[(usize, u64)]) -> (u64, u64, u64) {
    let mut out = (0, 0, 0);
    for &(i, n) in mix {
        out.0 += items[i].t * n;
        out.1 += items[i].b * n;
        out.2 += items[i].m * n;
    }
    out
}

/// The mix of most predicted time within both limits.
fn best_mix(items: &[Item], cap: Caps) -> Vec<(usize, u64)> {
    let fits = |b: u64, m: u64| b <= cap.bytes && m <= cap.ru;
    let share = |it: &Item| (it.b as f64 / cap.bytes as f64).max(it.m as f64 / cap.ru as f64);
    let mut by_ratio: Vec<usize> = (0..items.len()).collect();
    by_ratio
        .sort_by(|&a, &b| (items[b].t as f64 / share(&items[b])).total_cmp(&(items[a].t as f64 / share(&items[a]))));
    let fill = |mix: &mut Vec<(usize, u64)>| {
        let (_, mut b, mut m) = total(items, mix);
        for &i in &by_ratio {
            let it = items[i];
            let n = ((cap.bytes - b) / it.b).min((cap.ru - m) / it.m);
            if n > 0 {
                mix.push((i, n));
                b += n * it.b;
                m += n * it.m;
            }
        }
    };
    let mut best: (u64, Vec<(usize, u64)>) = (0, vec![]);
    for i in 0..items.len() {
        let max_i = (cap.bytes / items[i].b).min(cap.ru / items[i].m);
        for j in i..items.len() {
            let max_j = (cap.bytes / items[j].b).min(cap.ru / items[j].m);
            for ni in 0..=max_i {
                for nj in 0..=max_j {
                    let mut mix = vec![(i, ni), (j, nj)];
                    let (_, b, m) = total(items, &mix);
                    if !fits(b, m) {
                        break;
                    }
                    fill(&mut mix);
                    let t = total(items, &mix).0;
                    if t > best.0 {
                        best = (t, mix);
                    }
                }
            }
        }
    }
    merge(best.1)
}

/// One entry per kind.
fn merge(mix: Vec<(usize, u64)>) -> Vec<(usize, u64)> {
    let mut out: Vec<(usize, u64)> = Vec::new();
    for (i, n) in mix.into_iter().filter(|&(_, n)| n > 0) {
        match out.iter_mut().find(|(k, _)| *k == i) {
            Some((_, m)) => *m += n,
            None => out.push((i, n)),
        }
    }
    out
}

/// The kind alone, as many as fit.
fn only(items: &[Item], i: usize, cap: Caps) -> Vec<(usize, u64)> {
    let it = items[i];
    vec![(i, (cap.bytes / it.b).min(cap.ru / it.m))]
}

/// A block's plan: its name, its rule set and its mix, (kind, count).
type Plan = (String, RuleSetKind, Vec<(usize, u64)>);

pub fn run_all(records: u64, txs: &[TxResult], sys: &[SysResult], reps: usize) -> Vec<BlockResult> {
    let kinds = ops::kinds();
    // A rule set's worst system scenario by time per RU, of those that
    // run under it, and whether it leaves REP unsettled (a binding pass or
    // a rating scan under way), which would fail PROPOSAL_EXECUTE at its
    // check 3.
    let worst_sys = |rs: RuleSetKind| {
        sys.iter()
            .filter(|s| s.rule_set == rs)
            .max_by(|a, b| per_ru(a.full.median(), a.ru).total_cmp(&per_ru(b.full.median(), b.ru)))
    };
    // Each rule set's plans, in kinds' indexes.
    let mut plans: Vec<Plan> = Vec::new();
    for rs in [RuleSetKind::V1, RuleSetKind::L] {
        let unsettles =
            worst_sys(rs).is_some_and(|s| s.name.starts_with("binding") || s.name.starts_with("rating scan"));
        let items: Vec<Item> = txs
            .iter()
            .filter(|r| r.rule_set == rs && r.code == r.expect && !r.name.contains("cluster of 255"))
            .filter(|r| !(unsettles && r.name.starts_with("PROPOSAL_EXECUTE")))
            .map(|r| Item { kind: r.kind, t: r.total_median(), b: r.tx_bytes as u64, m: r.ru_used.max(r.bound) })
            .collect();
        if items.is_empty() {
            continue;
        }
        let pick = |f: &dyn Fn(&Item) -> f64| {
            (0..items.len()).max_by(|&a, &b| f(&items[a]).total_cmp(&f(&items[b]))).expect("an item")
        };
        let per_ru_i = pick(&|it: &Item| it.t as f64 / it.m as f64);
        let per_byte_i = pick(&|it: &Item| it.t as f64 / it.b as f64);
        let cap = caps(rs);
        let mut local: Vec<(&str, Vec<(usize, u64)>)> = vec![("worst mix", best_mix(&items, cap))];
        for (name, mix) in [("by RU", only(&items, per_ru_i, cap)), ("by bytes", only(&items, per_byte_i, cap))] {
            if !local.iter().any(|(_, m)| *m == mix) {
                local.push((name, mix));
            }
        }
        plans.extend(local.into_iter().map(|(n, mix)| {
            (format!("{n}, {}", ops::rule_set_name(rs)), rs, mix.into_iter().map(|(i, c)| (items[i].kind, c)).collect())
        }));
    }
    if plans.is_empty() {
        return vec![];
    }
    // The instances each kind needs.
    let mut need: Vec<(usize, u64)> = Vec::new();
    for (_, _, mix) in &plans {
        for &(k, n) in mix {
            match need.iter_mut().find(|(x, _)| *x == k) {
                Some((_, m)) => *m = (*m).max(n),
                None => need.push((k, n)),
            }
        }
    }
    eprintln!("cost_bench: building a fresh state of {records} records for the blocks");
    let mut w = World::new(records);
    let tight = |k: usize| txs.iter().find(|r| r.kind == k).map_or(1_000_000, |r| r.ru_used.max(r.bound));
    let cases = ops::build_mix(&mut w, &need, &tight);
    let predicted = |mix: &[(usize, u64)]| -> u64 {
        mix.iter().map(|&(k, n)| n * txs.iter().find(|r| r.kind == k).map_or(0, TxResult::total_median)).sum()
    };
    // Each rule set's system scenario state, built once.
    let mut states: Vec<(RuleSetKind, (String, State, chain_exec::tdh::HeldLists))> = Vec::new();
    let mut out = Vec::new();
    for (name, rs, mix) in &plans {
        if !states.iter().any(|(k, _)| k == rs) {
            let built = match worst_sys(*rs) {
                Some(s) => system::rebuild(&w, s.index),
                // Rule version 1: no system scenario runs under it.
                None => (NO_SYSTEM.to_string(), w.s.copy_full(), w.held.clone()),
            };
            states.push((*rs, built));
        }
        let (sys_name, state, held) = &mut states.iter_mut().find(|(k, _)| k == rs).expect("built").1;
        let mut chosen: Vec<&Case> = Vec::new();
        for &(k, n) in mix {
            chosen.extend(cases.iter().filter(|c| c.kind == k).take(n as usize));
        }
        let plan: Vec<(String, u64)> = mix.iter().map(|&(k, n)| (kinds[k].name.to_string(), n)).collect();
        let r = run_block(&w, state, held, (name, *rs), plan, sys_name, &chosen, predicted(mix), reps);
        r.print();
        out.push(r);
    }
    out
}

struct Ran {
    sys_ru: u64,
    sys_ns: u64,
    tx_ns: u64,
    tx_ru: u64,
    max_work: u64,
    failed: Vec<(String, u16)>,
    diff: Diff,
}

/// The block on `view`: system work, then each transaction in order.
fn once<V: StateView + ?Sized>(view: &V, w: &World, env: &Env<'_>, txs: &[&Case]) -> Ran {
    let mut o = Overlay::new(view);
    let sched = env.params.lone_schedule();
    let cx = chain_exec::consensus::Cx8::bare(&sched, sched.slot_at_ms(env.block.time_ms).expect("a slot"));
    let t = Instant::now();
    let sys = exec_system::run(&mut o, env, &cx).expect("system work");
    let sys_ns = t.elapsed().as_nanos() as u64;
    let t = Instant::now();
    let (mut tx_ru, mut max_work, mut failed) = (0, 0, Vec::new());
    for c in txs {
        let (a, signers) = tx::admit_signed_at(&o, &c.bytes, w.rules_of(c.rule_set).0, &env.block, &Native)
            .unwrap_or_else(|e| panic!("{}: refused in the block: {e:?}", c.name));
        // Admission's block budget: what came before, plus this maxWork.
        let txs_ru = env.params.rules.section_cap(chain_tx::rules::SECTION_TXS).max_ru;
        assert!(tx_ru + a.tx.header.max_work <= txs_ru, "{}: past the block's RU", c.name);
        match tx::execute_signed(&o, env, &a, &signers.cosigners).expect("the block runs") {
            TxOutcome::Executed(e) => {
                tx_ru += e.ru_used;
                max_work += a.tx.header.max_work;
                if e.code != c.expect {
                    failed.push((c.name.clone(), e.code));
                }
                o.absorb(e.diff);
            }
            TxOutcome::Inadmissible(r) => panic!("{}: inadmissible in the block: {r:?}", c.name),
        }
    }
    let tx_ns = t.elapsed().as_nanos() as u64;
    Ran { sys_ru: sys.used(), sys_ns, tx_ns, tx_ru, max_work, failed, diff: o.into_diff() }
}

#[allow(clippy::too_many_arguments)]
fn run_block(
    w: &World,
    state: &mut State,
    held: &chain_exec::tdh::HeldLists,
    (name, rule_set): (&str, RuleSetKind),
    plan: Vec<(String, u64)>,
    sys_name: &str,
    txs: &[&Case],
    predicted_tx_ns: u64,
    reps: usize,
) -> BlockResult {
    assert!(txs.iter().all(|c| c.rule_set == rule_set), "{name}: one rule set a block");
    let env = Env {
        block: block(),
        params: w.rules_of(rule_set).1,
        tdh: held,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let mut system_time = Stats::default();
    let mut tx_time = Stats::default();
    let mut commit = Stats::default();
    let mut total = Stats::default();
    let mut last = None;
    for i in 0..=reps {
        let r = once(&*state, w, &env, txs);
        let undo: Diff = r.diff.keys().map(|k| (k.clone(), state.get(k).unwrap())).collect();
        // The commit through a block overlay over the state, which is not
        // copied: the block's roots from the trees alone, then the commit
        // in place.
        let diff = r.diff.clone();
        let t = Instant::now();
        let p = state.prepare(diff).unwrap();
        std::hint::black_box(p.roots());
        state.commit(p).unwrap();
        let c_ns = t.elapsed().as_nanos() as u64;
        state.apply(&undo).unwrap();
        if i > 0 {
            system_time.ns.push(r.sys_ns);
            tx_time.ns.push(r.tx_ns);
            commit.ns.push(c_ns);
            total.ns.push(r.sys_ns + r.tx_ns + c_ns);
        }
        last = Some(r);
    }
    let r = last.expect("a run");
    // On a witness of the whole block.
    let rec = Recorder::new(&*state);
    let again = once(&rec, w, &env, txs);
    assert_eq!(again.diff, r.diff, "{name}: the same writes through a recorder");
    let mut touched: BTreeSet<Vec<u8>> = rec.keys();
    touched.extend(r.diff.keys().cloned());
    let wire = state.witness(&touched).encode_witness();
    let (app, reg) = state.roots();
    let mut witness_decode = Stats::default();
    let mut witness_run = Stats::default();
    for i in 0..=reps {
        let t = Instant::now();
        let wit = State::decode_witness(&wire, &app, &reg).unwrap();
        let d_ns = t.elapsed().as_nanos() as u64;
        let t = Instant::now();
        let x = once(&wit, w, &env, txs);
        let r_ns = t.elapsed().as_nanos() as u64;
        assert_eq!(x.diff, r.diff, "{name}: the witness gives the same writes");
        if i > 0 {
            witness_decode.ns.push(d_ns);
            witness_run.ns.push(r_ns);
        }
    }
    BlockResult {
        name: name.to_string(),
        rule_set,
        plan,
        system: sys_name.to_string(),
        txs: txs.len(),
        tx_bytes: txs.iter().map(|c| c.bytes.len() as u64).sum(),
        tx_ru: r.tx_ru,
        max_work: r.max_work,
        sys_ru: r.sys_ru,
        failed: r.failed,
        predicted_tx_ns,
        system_time,
        tx_time,
        commit,
        total,
        witness_bytes: wire.len(),
        witness_decode,
        witness_run,
    }
}
