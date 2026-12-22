//! `waves-import`: what the waves import (P61 1.15 and 1.16, rule version 7)
//! writes from a Waves v1 file, block by block, and the root of those
//! records, so the release tooling and the chain watcher can check a
//! chain's import at switch-on.
//!
//! ```text
//! waves-import plan --file FILE --identities FILE [--start-height H] [--start-ms MS] [--tdh-day D]
//!                   [--records-per-block N] [--budget RU] [--blocks H:UNITS,...]
//!                   [--max-vote-abs N] [--max-entries-per-author N] [--max-gap-ms N] [--list]
//! ```
//!
//! It reads both files as a node's start check does: the Identities v1
//! file (whose hash the schedule's `importFileHash` must be) and the Waves
//! v1 file through 4.7's rules 1 to 9 against it, under rule version 7's
//! keys (P61 3.2's values unless a flag gives one). Then it runs
//! chain-exec's own import on an empty state: WavesImport at `--start-ms`
//! (the activating entry's activationTimeMs) and each block's share, the
//! first at `--start-height`. Each block runs the units `--blocks` gives,
//! `height:units`, as a chain's blocks did (read each block's
//! WavesImport.next), or else as many as `--records-per-block` (7,600, row
//! 7's entry) and `--budget` (the system budget left, 2,000,000 RU) allow.
//! The vote scan's start takes `--tdh-day`, the chain's
//! `Meta.tdhCycleCurrent` then. A category the chain created during the
//! import is not modelled: run it on the chain's own state for that.
//!
//! It prints JSON: both files' hashes, the file's exporterRevision (the
//! snapshot tooling's commit, which `scripts/check_waves_revision.py` holds
//! to the provenance pin where the repository's history is), the plan's
//! units by section, each block's units and records, and `recordsRoot`, the
//! app-tree root of a state that holds only the records the import wrote
//! (WavesImport as it ends among them), with `--list` each record's family,
//! key and value in hex. The import writes only keys absent before it (but
//! Category's), so a node's records at those keys after the import are
//! exactly these. Exit 0, or 2 on a usage or input error (a file a node
//! refuses among them).

use std::process::ExitCode;
use std::sync::Arc;

use chain_exec::import::identities::verify_bytes;
use chain_exec::import::waves::{self, WavesPlan, SECTIONS};
use chain_exec::import::{self, Kind, Plan};
use chain_exec::typed::{self, IdentityImport, Meta};
use chain_state::keys;
use chain_state::State;
use chain_tx::hash::{hex, keccak256};
use chain_tx::waves_file::Limits;
use serde_json::{json, Value};

const USAGE: &str = "usage: waves-import plan --file FILE --identities FILE [--start-height H] [--start-ms MS] \
                     [--tdh-day D] [--records-per-block N] [--budget RU] [--blocks H:UNITS,...] [--max-vote-abs N] \
                     [--max-entries-per-author N] [--max-gap-ms N] [--list]";

struct Args {
    file: String,
    identities: String,
    start_height: u64,
    start_ms: u64,
    tdh_day: u32,
    records_per_block: u64,
    budget: u64,
    blocks: Option<Vec<(u64, u64)>>,
    limits: Limits,
    list: bool,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args {
        file: String::new(),
        identities: String::new(),
        start_height: 1,
        start_ms: 0,
        tdh_day: 0,
        records_per_block: 7_600,
        budget: 2_000_000,
        blocks: None,
        limits: Limits::ROW7,
        list: false,
    };
    if args.first().map(String::as_str) != Some("plan") {
        return Err(USAGE.into());
    }
    let mut it = args[1..].iter();
    while let Some(flag) = it.next() {
        if flag == "--list" {
            a.list = true;
            continue;
        }
        let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let n = || v.parse::<u64>().map_err(|_| format!("{flag}: {v:?} isn't a number"));
        match flag.as_str() {
            "--file" => a.file = v.clone(),
            "--identities" => a.identities = v.clone(),
            "--start-height" => a.start_height = n()?,
            "--start-ms" => a.start_ms = n()?,
            "--tdh-day" => a.tdh_day = u32::try_from(n()?).map_err(|_| "--tdh-day past uint32".to_string())?,
            "--records-per-block" => a.records_per_block = n()?,
            "--budget" => a.budget = n()?,
            "--max-vote-abs" => a.limits.max_vote_abs = n()?,
            "--max-entries-per-author" => {
                a.limits.max_entries_per_author =
                    u8::try_from(n()?).map_err(|_| "--max-entries-per-author past uint8".to_string())?
            }
            "--max-gap-ms" => a.limits.max_gap_ms = n()?,
            "--blocks" => {
                let mut out = Vec::new();
                for p in v.split(',').filter(|p| !p.is_empty()) {
                    let (h, u) = p.split_once(':').ok_or_else(|| format!("--blocks: {p:?} isn't height:units"))?;
                    let h = h.parse().map_err(|_| format!("--blocks: {h:?} isn't a height"))?;
                    let u = u.parse().map_err(|_| format!("--blocks: {u:?} isn't a unit count"))?;
                    out.push((h, u));
                }
                a.blocks = Some(out);
            }
            _ => return Err(format!("{flag} is no flag of plan\n{USAGE}")),
        }
    }
    if a.file.is_empty() || a.identities.is_empty() {
        return Err(USAGE.into());
    }
    Ok(a)
}

/// The import's run over an empty state, as `a` says the blocks went. The
/// waves kind alone: the identity import completed before it.
fn run(a: &Args, plan: &WavesPlan) -> Result<(State, Vec<Value>), String> {
    let mut s = State::new();
    let stop = |e: chain_exec::error::ExecError| format!("the import stopped: {e:?}");
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: a.tdh_day }).map_err(stop)?;
    let rec = IdentityImport {
        file_hash: Plan::file_hash(plan),
        count: Plan::count(plan),
        next: 0,
        start_ms: a.start_ms,
        done_height: 0,
    };
    waves::Waves.put_cursor(&mut s, &rec).map_err(stop)?;
    let kinds: [&dyn Kind; 1] = [&waves::Waves];
    let imports = import::Imports::of(Arc::new(plan.clone()));
    let mut blocks = Vec::new();
    let mut h = a.start_height;
    let mut given = a.blocks.as_ref().map(|b| b.iter());
    loop {
        let (height, rpb, left) = match given.as_mut() {
            // Exactly `units` units: the budget lets the first and
            // `units - 1` more run, and no record bound stops them.
            Some(it) => match it.next() {
                Some(&(height, units)) if units > 0 => (height, u64::MAX, units.saturating_mul(import::IMPORT_UNIT_RU)),
                Some(&(height, _)) => return Err(format!("--blocks: block {height} with no unit")),
                None => return Err("--blocks ends before the import does".into()),
            },
            None => (h, a.records_per_block, a.budget),
        };
        let r = import::run_block_in(&kinds, &mut s, &imports, rpb, left, height).map_err(stop)?;
        let k = r.of(waves::KIND).copied().unwrap_or_default();
        blocks.push(json!({ "height": height, "from": k.from, "units": k.units, "records": r.records }));
        h = height + 1;
        if k.done {
            break;
        }
        if blocks.len() > 10_000_000 {
            return Err("the import doesn't end".into());
        }
    }
    if given.is_some_and(|mut it| it.next().is_some()) {
        return Err("--blocks goes on after the import ends".into());
    }
    Ok((s, blocks))
}

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path} doesn't read: {e}"))
}

fn plan_of(a: &Args) -> Result<(WavesPlan, [u8; 32]), String> {
    let ib = read(&a.identities)?;
    let ids = verify_bytes(&keccak256(&ib), Some(&ib), a.limits.max_vote_abs, 16)
        .map_err(|e| format!("a node refuses the identities file: {e}"))?;
    let wb = read(&a.file)?;
    let plan = waves::verify(keccak256(&wb), &wb, &a.limits, Some(&ids))
        .map_err(|e| format!("a node refuses this file: {e}"))?;
    Ok((plan, ids.file_hash()))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = parse(&args).and_then(|a| {
        let (plan, ids_hash) = plan_of(&a)?;
        let (s, blocks) = run(&a, &plan)?;
        report(&a, &plan, &ids_hash, &s, blocks)
    });
    match out {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

fn report(a: &Args, plan: &WavesPlan, ids_hash: &[u8; 32], s: &State, blocks: Vec<Value>) -> Result<Value, String> {
    // The import's records alone: Meta was the chain's.
    let entries: Vec<(Vec<u8>, Vec<u8>)> = s
        .entries()
        .map_err(|e| format!("the state doesn't read: {e:?}"))?
        .into_iter()
        .filter(|(k, _)| keys::family_of(k) != Some(keys::family::META))
        .collect();
    let mut only = State::new();
    for (k, v) in &entries {
        chain_state::state::StateWrite::set(&mut only, k, v.clone())
            .map_err(|e| format!("a record doesn't write: {e:?}"))?;
    }
    let sections: serde_json::Map<String, Value> =
        SECTIONS.iter().zip(plan.sections()).map(|(n, c)| (n.to_string(), json!(c))).collect();
    let mut out = json!({
        "fileHash": hex(&Plan::file_hash(plan)),
        // The snapshot tooling's commit the file names (P61 1.15), which
        // scripts/check_waves_revision.py holds to 7e6cfcbda or later.
        "exporterRevision": hex(&plan.file().header.exporter_revision),
        "identitiesFileHash": hex(ids_hash),
        "count": Plan::count(plan),
        "sections": sections,
        "blocks": blocks,
        "records": entries.len(),
        "recordsRoot": hex(&only.roots().0),
    });
    if a.list {
        let list: Vec<Value> = entries
            .iter()
            .map(|(k, v)| {
                let family =
                    keys::family_of(k).and_then(|f| chain_state::records::family(f).ok()).map_or("?", |d| d.name);
                json!({ "family": family, "key": hex(k), "value": hex(v) })
            })
            .collect();
        out["list"] = Value::Array(list);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage() {
        assert!(parse(&["plan".into(), "--file".into(), "f".into()]).is_err(), "the identities file is needed");
        let a = parse(&[
            "plan".into(),
            "--file".into(),
            "w".into(),
            "--identities".into(),
            "i".into(),
            "--blocks".into(),
            "5:2,6:1".into(),
            "--max-entries-per-author".into(),
            "255".into(),
        ])
        .unwrap();
        assert_eq!(a.blocks, Some(vec![(5, 2), (6, 1)]));
        assert_eq!((a.limits.max_entries_per_author, a.records_per_block), (255, 7_600));
    }
}
