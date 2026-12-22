//! The differential-testing runner of `tools/difftest` for this crate.
//!
//! ```text
//! cargo run --release -p tdh-core --example difftest_core -- <cases.jsonl> <out.txt>
//! ```
//!
//! Each line of `cases.jsonl` is one cycle's inputs in the conformance-vector
//! format (the network `vectors/tdh/README.md`, "Vector format"). The
//! line is read with this crate's own vector reader, as
//! [`vectors::load_cycle`] reads a file ([`vectors::load_cycle_root`] once the
//! line is parsed), and computed with [`snapshot::compute`]. Every output
//! value is written as the canonical lines of `tools/difftest/README.md`,
//! framed by `#case <line number>` and `#end`. A cutoff case (`cutoff`,
//! `days`) calls [`cycle::day_number`], [`cycle::cutoff`] and
//! [`cycle::whole_days`], and a registry case (`registry_hash`)
//! [`Registry::validate`] and [`Registry::registry_hash`], with the registry
//! read by [`Registry::apply_params`]. As in the vector format of the network
//! draft A, a value outside its type (a registry field, a block number,
//! index or timestamp, a token id or amount, `use_case`, a `totalMax`,
//! `removed`, `-0`, a decimal string, a map key that is not the canonical
//! decimal of its integer) makes the input malformed: `status invalid`, no
//! result. `status error` is left for a case that is no input document (bytes
//! that are not UTF-8, a byte order mark, not JSON, a lone or reversed
//! surrogate escape, a member named twice, a missing field, a container of
//! the wrong kind, an unknown top-level key, registry name or event kind, a
//! member the format does not name in the cycle, a transfer or an event),
//! and that is decided over the whole case before any of its values is read
//! ([`vectors::check_vector_format`], the crate's own format check since
//! draft B), so it takes precedence over every case with no
//! result. The difftest's own top-level keys, `difftest` and `registry_hash`,
//! are taken out first. A panic is caught and reported as `status error`, so
//! one case cannot stop the batch.
//!
//! Nothing here computes TDH: it only reads, calls and prints.

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::panic::{self, AssertUnwindSafe};
use std::process::ExitCode;

use tdh_core::json::{self, Value};
use tdh_core::registry::{ParamError, Registry};
use tdh_core::scores::Record;
use tdh_core::snapshot::{self, CycleOutput};
use tdh_core::types::{hex, token_label};
use tdh_core::{cycle, vectors};

fn record_lines(kind: &str, id: &str, r: &Record, out: &mut Vec<String>) {
    out.push(format!("{} {} {} {} {} {} {} {}", kind, id, r.balance, r.raw, r.base, r.beta, r.final_tdh, r.rate_e4));
    for (k, v) in &r.tokens {
        let fin = r.token_finals.get(k).copied().unwrap_or(0);
        out.push(format!("{}-token {} {} {} {} {} {}", kind, id, token_label(k), v.balance, v.raw, v.base, fin));
    }
}

fn output_lines(o: &CycleOutput) -> Vec<String> {
    let e = &o.eligibility;
    let mut v = vec![format!("H {}", e.h)];
    for (i, x) in &e.editions {
        v.push(format!("edition {} {}", i, x));
    }
    for k in &e.eligible {
        let r = e.rates.get(k).map(|r| r.to_string()).unwrap_or_else(|| "none".into());
        v.push(format!("rate {} {}", token_label(k), r));
    }
    for c in &o.clusters.clusters {
        let mut c = c.clone();
        c.sort();
        v.push(format!("cluster {}", c.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("-")));
    }
    for (a, r) in &o.wallets {
        record_lines("wallet", &a.to_string(), r, &mut v);
    }
    for (key, r) in &o.identities {
        let ws = r.wallets.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(",");
        v.push(format!("identity-wallets {} {}", key, ws));
        record_lines("identity", key, r, &mut v);
    }
    let t = &o.totals;
    v.push(format!("totals {} {} {} {}", t.final_tdh, t.final_excluding_sinks, t.base, t.raw));
    v
}

fn one_line(s: &str) -> String {
    s.replace(['\n', '\r'], " ")
}

fn u64_of(v: &Value, what: &str) -> Result<u64, String> {
    v.as_u64().ok_or_else(|| format!("{} is not a u64", what))
}

/// A cutoff case: §4.1's cycle day ([`cycle::day_number`]), §4.2's cutoff
/// ([`cycle::cutoff`]), with the date, headers and finalized number read as
/// the crate's vector runner reads `cutoff` and `cutoff_invalid`
/// ([`vectors::load_cutoff`]: a value outside its type is no cutoff), and
/// §4.3's whole days ([`cycle::whole_days`]) under the registry's `day_s`.
fn cutoff_lines(root: &Value, c: &Value, reg: &Registry) -> Result<Vec<String>, String> {
    let mut days = Vec::new();
    if let Some(ds) = root.get("days") {
        for d in ds.as_array().ok_or("days is not an array")? {
            let t = u64_of(d.get("T").ok_or("days entry without T")?, "T")?;
            let a = u64_of(d.get("acquired").ok_or("days entry without acquired")?, "acquired")?;
            days.push(format!("days {} {} {}", t, a, cycle::whole_days(t, a, reg.day_s.into())?));
        }
    }
    let mut v = match vectors::load_cutoff(c)? {
        Err(why) => vec!["status invalid".to_string(), format!("reason {}", one_line(&why))],
        Ok((b, t)) => {
            // load_cutoff has read the date as a cycle date
            let date = c.get("date").and_then(Value::as_str).ok_or("cutoff without a date")?;
            let n = cycle::day_number(date)?;
            vec!["status ok".to_string(), format!("cycle-day {}", n), format!("cutoff {} {}", b, t)]
        }
    };
    v.extend(days);
    Ok(v)
}

/// A registry case: §10's constraints ([`Registry::validate`]) and hash
/// ([`Registry::registry_hash`]) of `tdh-v1.4` with the case's `params`.
fn registry_lines(reg: &Registry) -> Vec<String> {
    match reg.validate() {
        Err(why) => vec!["status invalid".into(), format!("reason {}", one_line(&why))],
        Ok(()) => vec!["status ok".into(), format!("registry-hash 0x{}", hex(&reg.registry_hash()))],
    }
}

/// The difftest's own top-level keys: `difftest` (metadata no implementation
/// reads) and `registry_hash` (marks a registry case). They are taken out
/// before the format check, which since draft B refuses every
/// top-level key the vector format does not name, as the Lean and Python
/// runners take them out.
const DIFFTEST_KEYS: [&str; 2] = ["difftest", "registry_hash"];

/// One case, given as the bytes of its line.
fn run_case(bytes: &[u8]) -> Vec<String> {
    // A case is UTF-8, as a vector file is (P26 §3.2, E14): bytes that are
    // not make it no vector, before anything else is read.
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) => return vec![format!("status error input: the case is not UTF-8: {}", e)],
    };
    let root = match json::parse(text) {
        Ok(r) => r,
        Err(e) => return vec![format!("status error JSON: {}", one_line(&e))],
    };
    let registry_case = root.get("registry_hash").is_some();
    let root = match root {
        Value::Object(m) => {
            Value::Object(m.into_iter().filter(|(k, _)| !DIFFTEST_KEYS.contains(&k.as_str())).collect())
        }
        other => other,
    };
    // A case that is no input document is an error before any value is read.
    if let Err(e) = vectors::check_vector_format(&root) {
        return vec![format!("status error input: {}", one_line(&e))];
    }
    match run_unit_case(&root, registry_case) {
        Some(lines) => lines,
        None => run_cycle_case(&root),
    }
}

/// A cutoff or registry case, which has no cycle input; None for a cycle case.
fn run_unit_case(root: &Value, registry_case: bool) -> Option<Vec<String>> {
    let cutoff = root.get("cutoff");
    if cutoff.is_none() && !registry_case {
        return None;
    }
    let mut reg = Registry::v1_0();
    if let Some(p) = root.get("params") {
        match reg.apply_params(p) {
            Ok(()) => {}
            // an unknown name: an error of the case
            Err(ParamError::Unknown(e)) => return Some(vec![format!("status error params: {}", one_line(&e))]),
            // a value outside its §10 type: no registry, so no result (P26 §10)
            Err(ParamError::Malformed(e)) => {
                return Some(vec!["status invalid".into(), format!("reason malformed input: {}", one_line(&e))])
            }
        }
    }
    Some(match cutoff {
        Some(c) => {
            cutoff_lines(root, c, &reg).unwrap_or_else(|e| vec![format!("status error input: {}", one_line(&e))])
        }
        None => registry_lines(&reg),
    })
}

/// A cycle case, read by [`vectors::load_cycle_root`] as the crate reads a
/// vector file.
fn run_cycle_case(root: &Value) -> Vec<String> {
    let loaded = match vectors::load_cycle_root(root) {
        Ok(x) => x,
        Err(e) => return vec![format!("status error input: {}", one_line(&e))],
    };
    // a value outside its type, or a log P26 refuses, has no result
    match loaded.and_then(|(reg, input)| snapshot::compute(&input, &reg)) {
        Ok(o) => {
            let mut v = vec!["status ok".to_string()];
            v.extend(output_lines(&o));
            v
        }
        Err(why) => vec!["status invalid".into(), format!("reason {}", one_line(&why))],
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
    // Lines are read as bytes: a case that is not UTF-8 is that case's
    // error, not the batch's.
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
