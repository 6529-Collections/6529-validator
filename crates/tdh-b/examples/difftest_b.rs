//! The differential-testing runner of `tools/difftest` for program B.
//!
//! ```text
//! cargo run --release -p tdh-b --example difftest_b -- <cases.jsonl> <out.txt>
//! ```
//!
//! A thin wrapper only: it reads each line of `cases.jsonl` (one cycle's
//! inputs in the conformance-vector format) with this crate's own vector
//! reader, `tests/common`, calls [`tdh_b::compute_cycle`], and prints every
//! output value as the canonical lines of `tools/difftest/README.md`, framed
//! by `#case <line number>` and `#end`. A cutoff case (`cutoff`, `days`)
//! calls `tdh_b::cutoff`, and a registry case (`registry_hash`)
//! [`Registry::validate`] and [`Registry::hash`]. It computes nothing itself, so it
//! does not touch the clean room: no logic of program A is used or copied.
//! The reader checks each case's format first: a case that is no vector
//! (`common::NoVector`: bytes that are not UTF-8, a byte order mark, not
//! JSON, a lone or reversed surrogate escape, a member named twice, a
//! missing field, a container of the wrong kind, an unknown key) is `status
//! error`, whatever else it holds. A panic is caught and reported as `status
//! error` too.

#[path = "../tests/common/mod.rs"]
mod common;

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::panic::{self, AssertUnwindSafe};
use std::process::ExitCode;

use serde_json::Value;
use tdh_b::cutoff::{boundary, cycle_day_from_yyyymmdd, find_cutoff, whole_days};
use tdh_b::primitives::to_hex;
use tdh_b::tdh::{Record, TokenKey};
use tdh_b::{compute_cycle, CycleResult, Registry};

fn label(k: &TokenKey, reg: &Registry) -> String {
    let c = if k.0 == reg.memes {
        "memes".to_string()
    } else if k.0 == reg.gradients {
        "gradients".to_string()
    } else if k.0 == reg.nextgen {
        "nextgen".to_string()
    } else {
        k.0.to_hex()
    };
    format!("{}#{}", c, k.1)
}

fn record_lines(kind: &str, id: &str, r: &Record, reg: &Registry, out: &mut Vec<String>) {
    out.push(format!("{} {} {} {} {} {} {} {}", kind, id, r.balance, r.raw, r.base, r.beta, r.final_tdh, r.rate_e4));
    for (k, v) in &r.tokens {
        out.push(format!("{}-token {} {} {} {} {} {}", kind, id, label(k, reg), v.balance, v.raw, v.base, v.final_tdh));
    }
}

fn output_lines(o: &CycleResult, reg: &Registry) -> Vec<String> {
    let mut v = vec![format!("H {}", o.h)];
    for (i, x) in &o.editions {
        v.push(format!("edition {} {}", i, x));
    }
    for (k, r) in &o.rates {
        let r = r.map(|r| r.to_string()).unwrap_or_else(|| "none".into());
        v.push(format!("rate {} {}", label(k, reg), r));
    }
    for c in &o.clusters {
        v.push(format!("cluster {}", CycleResult::key_of(c)));
    }
    for (a, r) in &o.wallets {
        record_lines("wallet", &a.to_hex(), r, reg, &mut v);
    }
    for (ws, r) in &o.identities {
        let key = CycleResult::key_of(ws);
        let list = r.wallets.iter().map(|a| a.to_hex()).collect::<Vec<_>>().join(",");
        v.push(format!("identity-wallets {} {}", key, list));
        record_lines("identity", &key, r, reg, &mut v);
    }
    let t = &o.totals;
    v.push(format!("totals {} {} {} {}", t.final_tdh, t.final_excluding_sinks, t.base, t.raw));
    v
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

/// A cutoff case: P26 §4.1's cycle day ([`cycle_day_from_yyyymmdd`]), §4.2's
/// cutoff ([`find_cutoff`], with the headers read as `tests/vectors.rs` reads
/// vectors 15, 34, 55, 74 and 88: every key the canonical decimal of a
/// `uint64`, every value and `finalized` a `uint64`) and §4.3's whole days
/// ([`whole_days`]) under the registry's `day_s`. The days lines come with
/// either status; a header set with a value outside its type, or a date that
/// is not a string, has no cutoff.
fn cutoff_lines(v: &Value, c: &Value, reg: &Registry) -> Result<Vec<String>, common::OutOfType> {
    let u64s = common::UINT64_SECTIONS;
    let mut days = Vec::new();
    for d in v.get("days").and_then(Value::as_array).into_iter().flatten() {
        let (t, a) =
            (common::read_u64(&d["T"], "days.T", u64s)?, common::read_u64(&d["acquired"], "days.acquired", u64s)?);
        days.push(format!("days {} {} {}", t, a, whole_days(t, a, u64::from(reg.day_s))));
    }
    let invalid = |why: &dyn std::fmt::Display| {
        vec!["status invalid".to_string(), format!("reason {}", one_line(&why.to_string()))]
    };
    let typed = common::headers_of(c).and_then(|h| Ok((h, common::finalized_of(c)?)));
    let mut lines = match (typed, c["date"].as_str().and_then(cycle_day_from_yyyymmdd)) {
        (Err(e), _) => invalid(&e),
        (_, None) => invalid(&"not a cycle day"),
        (Ok((headers, finalized)), Some(n)) => match find_cutoff(&headers, finalized, boundary(n)) {
            Err(why) => invalid(&why),
            Ok((b, t)) => vec!["status ok".to_string(), format!("cycle-day {}", n), format!("cutoff {} {}", b, t)],
        },
    };
    lines.extend(days);
    Ok(lines)
}

/// A registry case: P26 §10's constraints ([`Registry::validate`]) and hash
/// ([`Registry::hash`]) of `tdh-v1.4` with the case's `params`.
fn registry_lines(reg: &Registry) -> Vec<String> {
    match reg.validate() {
        Err(why) => vec!["status invalid".into(), format!("reason {}", one_line(&why.to_string()))],
        Ok(()) => vec!["status ok".into(), format!("registry-hash {}", to_hex(&reg.hash()))],
    }
}

fn run_case(line: &[u8]) -> Vec<String> {
    // the whole case's format first, its bytes UTF-8 included: the difftest
    // adds `difftest` and `registry_hash` to the format's top-level keys
    let v: Value = match common::parse_bytes(line, &["difftest", "registry_hash"]) {
        Ok(v) => v,
        Err(e) => return vec![format!("status error {}", one_line(&e.to_string()))],
    };
    // a value outside its type is a malformed input, with no result
    let malformed =
        |e: &dyn std::fmt::Display| vec!["status invalid".to_string(), format!("reason {}", one_line(&e.to_string()))];
    let reg = match common::registry_with(v.get("params")) {
        Ok(reg) => reg,
        Err(e) => return malformed(&e),
    };
    if let Some(c) = v.get("cutoff") {
        return cutoff_lines(&v, c, &reg).unwrap_or_else(|e| malformed(&e));
    }
    if v.get("registry_hash").is_some() {
        return registry_lines(&reg);
    }
    let result = common::cycle_input_of(&v, &reg).and_then(|input| Ok(compute_cycle(&input, &reg)?));
    match result {
        Ok(o) => {
            let mut lines = vec!["status ok".to_string()];
            lines.extend(output_lines(&o, &reg));
            lines
        }
        Err(why) => vec!["status invalid".into(), format!("reason {}", one_line(&why.to_string()))],
    }
}

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".into()
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: difftest <cases.jsonl> <out.txt>");
        return ExitCode::from(2);
    }
    let input = match std::fs::File::open(&args[0]) {
        Ok(f) => BufReader::new(f),
        Err(e) => {
            eprintln!("cannot open {}: {}", args[0], e);
            return ExitCode::from(2);
        }
    };
    let mut out = BufWriter::new(std::fs::File::create(&args[1]).expect("create output"));
    panic::set_hook(Box::new(|_| {}));
    // Each line as bytes: a case that is not UTF-8 is no vector, not the
    // end of the batch.
    for (i, line) in input.split(b'\n').enumerate() {
        let mut line = line.expect("read line");
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let lines = panic::catch_unwind(AssertUnwindSafe(|| run_case(&line)))
            .unwrap_or_else(|p| vec![format!("status error panic: {}", one_line(&panic_text(&*p)))]);
        writeln!(out, "#case {}\n{}\n#end", i, lines.join("\n")).expect("write output");
    }
    out.flush().expect("flush output");
    ExitCode::SUCCESS
}
