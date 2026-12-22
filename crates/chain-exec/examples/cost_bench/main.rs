//! Worst-case execution costs per RU (CHAIN-SPEC 5.4, section 6): the data
//! section 6's prices and 3.2's fee-resource values are set from.
//!
//! For every operation, rule version 1's and rule set L's, and for the
//! envelope it builds the worst case the spec and the schemas allow, on a
//! state of `--records` records, and times steps 1-8
//! (`tx::admit_signed_at`) and 9-10 (`tx::execute_signed`) on full state
//! and on a witness of what the transaction touched, and the commit of its
//! writes. Then the system scenarios at the block's budget (the queue by
//! item kind, the binding step, MERGE_WORK, the rating scan), chain-econ's
//! settle, the roster's cases, and each rule set's worst block: TXS full by
//! bytes and by RU, after its system work, against the 30 s slot.
//!
//! Each transaction case runs under the rule set that runs its operation,
//! at that rule set's prices, and its row names it: rule version 1 runs
//! BALANCE_TRANSFER alone, rule set L (`Rules::with_later_ops`) the later
//! rule versions' operations. The system scenarios (system.rs) run under
//! rule set L, since only its operations make that work; the settle
//! (settle.rs) and the roster's cases (roster.rs) under rule version 1.
//! So rule set L's block runs after its worst system scenario, and rule
//! version 1's block is TXS alone: its system work runs on the base
//! state, where none is due, and rule version 1's own, the settle and the
//! roster's, is timed apart (block.rs).
//!
//! It prints a table and writes a JSON summary. Its smoke test, which
//! `cargo test -p chain-exec` runs, builds every transaction case on a
//! small state and runs it once, untimed; the bench itself is run so:
//!
//! ```text
//! cargo run -p chain-exec --release --example cost_bench -- --records 1000000 --reps 9 --affinity 3 --json costs.json
//! ```
//!
//! `--affinity MASK` (hex) pins the process to those logical CPUs on
//! Windows, as the home-machine profile asks: 3 is two CPUs. Timing is
//! std's `Instant`; peak heap is a counting allocator's, per run, above
//! what was held when the run started.

mod alloc;
mod block;
mod harness;
mod ops;
mod prims;
mod ptdh;
mod readcost;
mod roster;
mod settle;
mod system;
mod world;

use std::time::Instant;

use serde_json::json;

use harness::Args;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

fn main() {
    let args = Args::parse();
    let started = Instant::now();
    let mut machine = harness::machine();
    if let Some(mask) = args.affinity {
        machine["affinityMask"] = json!(format!("0x{mask:x}"));
        machine["affinitySet"] = json!(harness::set_affinity(mask));
        machine["logicalCpusAfterAffinity"] = json!(std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0));
    }
    eprintln!("cost_bench: {} records, {} runs per case", args.records, args.reps);
    let t = Instant::now();
    let mut w = world::World::new(args.records);
    let cases = ops::build(&mut w);
    let state_s = t.elapsed().as_secs_f64();
    let (app_n, _) = w.s.len();
    eprintln!("cost_bench: a state of {app_n} records built in {state_s:.1} s, {} transaction cases", cases.len());

    let prims = if args.wants("primitive") { prims::run_all(&mut w, args.reps) } else { Vec::new() };
    for p in &prims {
        p.print();
    }

    // pTDH's compute (P65 section 12), its warm reads taken out at this
    // run's own read rates, which the primitives give.
    let ptdh = if args.wants("ptdh") { ptdh::run_all(&mut w, args.reps) } else { Vec::new() };
    let read_ns = |name: &str| prims.iter().find(|p| p.name == name).map_or(0.0, prims::Prim::each_ns);
    let (present_ns, absent_ns) =
        (read_ns("state read of a present record"), read_ns("state read of an absent record"));
    for c in &ptdh {
        c.print(present_ns, absent_ns);
    }

    let mut txs = Vec::new();
    for c in cases.iter().filter(|c| args.wants(&c.name)) {
        let r = ops::measure(&mut w, c, args.reps);
        r.print();
        txs.push(r);
    }
    let sys = if args.wants("system") || args.only.iter().any(|o| o.starts_with("system:")) {
        let pick = |name: &str| {
            args.only.is_empty()
                || args
                    .only
                    .iter()
                    .any(|o| o == "system" || o.strip_prefix("system:").is_some_and(|x| name.contains(x)))
        };
        system::run_all(&w, args.reps, &pick)
    } else {
        Vec::new()
    };
    let settle = if args.wants("settle") { settle::run_all(args.reps) } else { Vec::new() };
    for r in &settle {
        r.print();
    }
    let mut readcost = if args.wants("readcost") { readcost::run_all(args.reps, &args.read_sizes) } else { Vec::new() };
    if args.only.iter().any(|o| o == "readcold") {
        readcost.extend(readcost::cold_all(args.reps, &args.read_sizes));
    }
    for r in &readcost {
        r.print();
    }
    let (rosters, roster_state) =
        if args.wants("roster") { roster::run_all(args.reps) } else { (Vec::new(), serde_json::Value::Null) };
    for r in &rosters {
        r.print();
    }
    let depth = w.depth_stats();
    drop(w);
    // This run's own ns per present read, absent read and write (with its
    // roots), from the primitives, and each row's reads and writes at them:
    // whether the reads explain a row.
    let rate = |name: &str| prims.iter().find(|p| p.name == name).map(prims::Prim::each_ns);
    let rates = (
        rate("state read of a present record"),
        rate("state read of an absent record"),
        rate("state write of a new record, with the root"),
    );
    let blocks = if args.wants("block") { block::run_all(args.records, &txs, &sys, args.reps) } else { Vec::new() };

    let summary = json!({
        "bench": "chain-exec cost_bench",
        "machine": machine,
        "records": app_n,
        "requestedRecords": args.records,
        "reps": args.reps,
        "stateBuildSeconds": state_s,
        "treeDepth": depth,
        "systemBudgetRu": chain_exec::Params::v1().system_work_ru(),
        "primitives": prims.iter().map(prims::Prim::json).collect::<Vec<_>>(),
        "ptdh": ptdh.iter().map(|c| c.json(present_ns, absent_ns)).collect::<Vec<_>>(),
        "measuredRates": json!({
            "nsPresentRead": rates.0,
            "nsAbsentRead": rates.1,
            "nsWriteWithRoot": rates.2,
        }),
        "transactions": txs.iter().map(|r| explained(r.json(), rates)).collect::<Vec<_>>(),
        "system": sys.iter().map(|r| explained(r.json(), rates)).collect::<Vec<_>>(),
        "settle": settle.iter().map(settle::SettleResult::json).collect::<Vec<_>>(),
        "roster": rosters.iter().map(roster::RosterResult::json).collect::<Vec<_>>(),
        "rosterState": roster_state,
        "readCost": readcost.iter().map(readcost::ReadCase::json).collect::<Vec<_>>(),
        "blocks": blocks.iter().map(block::BlockResult::json).collect::<Vec<_>>(),
        "seconds": started.elapsed().as_secs_f64(),
        "peakResidentBytes": harness::peak_resident_bytes(),
    });
    let text = serde_json::to_string_pretty(&summary).expect("a JSON summary");
    match &args.json {
        Some(p) if p == "-" => println!("{text}"),
        Some(p) => {
            std::fs::write(p, &text).expect("writing the JSON summary");
            eprintln!("cost_bench: summary written to {p}");
        }
        None => {}
    }
    eprintln!("cost_bench: done in {:.1} s", started.elapsed().as_secs_f64());
}

/// A row's JSON with its reads and writes at this run's own rates:
/// `readsNsAtRates`, `writesNsAtRates`, and their share of the row's median.
fn explained(mut row: serde_json::Value, rates: (Option<f64>, Option<f64>, Option<f64>)) -> serde_json::Value {
    let num = |k: &str| row.get(k).and_then(serde_json::Value::as_f64).unwrap_or(0.0);
    let (present, absent, writes) = (num("presentReads"), num("absentReads"), num("keysWritten"));
    let median = row
        .get("totalMedianNs")
        .or_else(|| row.get("full").and_then(|f| f.get("medianNs")))
        .and_then(serde_json::Value::as_f64)
        .unwrap_or(0.0);
    if let (Some(p), Some(a), Some(wr)) = rates {
        let reads = present * p + absent * a;
        row["readsNsAtRates"] = json!(reads);
        row["writesNsAtRates"] = json!(writes * wr);
        row["readsShareOfMedian"] = json!(if median > 0.0 { reads / median } else { 0.0 });
    }
    row
}

#[cfg(test)]
mod smoke {
    use chain_tx::rules::RuleSetKind;

    /// Every transaction case once, untimed, on a small state, under the
    /// rule set that runs it, ending with the code it must: so a case the
    /// chain refuses fails `cargo test -p chain-exec`, where before it sat
    /// unseen in a bench CI only compiled. BALANCE_TRANSFER runs under rule
    /// version 1, every other operation under rule set L.
    #[test]
    fn every_case_runs_once_under_its_rule_set() {
        let mut w = crate::world::World::new(2_000);
        let cases = crate::ops::build(&mut w);
        assert_eq!(cases.len(), crate::ops::kinds().len(), "a case a kind");
        for c in &cases {
            let v1 = c.name == "BALANCE_TRANSFER";
            assert_eq!(c.rule_set, if v1 { RuleSetKind::V1 } else { RuleSetKind::L }, "{}: its rule set", c.name);
            assert_eq!(crate::ops::run_once(&w, c), c.expect, "{}: its code", c.name);
        }
    }

    /// Every system scenario once, on the same small state, under rule set
    /// L, which alone makes its work: each runs to its end on full state
    /// and on its witness, as the bench measures it. The chain's queue of
    /// merges and the scan's hook run under native membership instead (P61,
    /// rule version 10): rule version 7's rule set with the merges opened,
    /// of rule version 1's kind (system.rs, `rv10_params`).
    #[test]
    fn every_system_scenario_runs_once_under_rule_set_l() {
        let mut w = crate::world::World::new(2_000);
        crate::ops::build(&mut w);
        let ran = crate::system::run_all(&w, 1, &|_| true);
        assert!(!ran.is_empty());
        for r in &ran {
            let native = r.name.starts_with("MERGE_WORK queue (rv10)") || r.name.starts_with("rating scan (rv10)");
            let want = if native { RuleSetKind::V1 } else { RuleSetKind::L };
            assert_eq!(r.rule_set, want, "{}: its rule set", r.name);
            assert!(r.ru > 0, "{}: it ran", r.name);
        }
    }
}
