//! `identity-import`: what the identity import (P61 1.14) writes from an
//! Identities v1 file, block by block, and the root of those records, so
//! the release tooling and the chain watcher can check a chain's import.
//!
//! ```text
//! identity-import plan --file FILE [--start-height H] [--start-ms MS] [--tdh-day D]
//!                      [--records-per-block N] [--budget RU] [--blocks H:UNITS,...]
//!                      [--max-vote-abs N] [--max-wallets N] [--list]
//! ```
//!
//! It reads the file as a node's start check does (4.7's rules, the hash
//! the schedule's `importFileHash` must be), then runs chain-exec's own
//! import on an empty state: the activation's IdentityImport at
//! `--start-ms` (the activating slot's start, which handles' `since` takes)
//! and each block's share, the first at `--start-height`. Each block runs
//! the units `--blocks` gives, `height:units`, as a chain's blocks did
//! (read each block's IdentityImport.next), or else as many as
//! `--records-per-block` (8,192) and `--budget` (the system budget left,
//! 2,000,000 RU) allow, one block after another. Unit E's `finishedDay` is
//! `--tdh-day`, the chain's `Meta.tdhCycleCurrent` then.
//!
//! It prints JSON: the file's hash, the plan's units by section, each
//! block's units and records, and `recordsRoot`, the app-tree root of a
//! state that holds only the records the import wrote (IdentityImport as it
//! ends among them), with `--list` each record's family, key and value in
//! hex. The import writes only keys absent before it, so a node's records
//! at those keys after the import are exactly these, which a watcher reads
//! back (with proofs) and compares. Exit 0, or 2 on a usage or input error
//! (a file a node refuses among them).

use std::process::ExitCode;

use chain_exec::import::{self, ImportPlan};
use chain_exec::typed::{self, IdentityImport, Meta};
use chain_state::keys;
use chain_state::State;
use chain_tx::hash::{hex, keccak256};
use serde_json::{json, Value};

const USAGE: &str = "usage: identity-import plan --file FILE [--start-height H] [--start-ms MS] [--tdh-day D] \
                     [--records-per-block N] [--budget RU] [--blocks H:UNITS,...] [--max-vote-abs N] [--max-wallets N] [--list]";

struct Args {
    file: String,
    start_height: u64,
    start_ms: u64,
    tdh_day: u32,
    records_per_block: u64,
    budget: u64,
    blocks: Option<Vec<(u64, u64)>>,
    max_vote_abs: u64,
    max_wallets: u8,
    list: bool,
}

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args {
        file: String::new(),
        start_height: 1,
        start_ms: 0,
        tdh_day: 0,
        records_per_block: 8_192,
        budget: 2_000_000,
        blocks: None,
        max_vote_abs: (1 << 53) - 1,
        max_wallets: 16,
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
            "--start-height" => a.start_height = n()?,
            "--start-ms" => a.start_ms = n()?,
            "--tdh-day" => a.tdh_day = u32::try_from(n()?).map_err(|_| "--tdh-day past uint32".to_string())?,
            "--records-per-block" => a.records_per_block = n()?,
            "--budget" => a.budget = n()?,
            "--max-vote-abs" => a.max_vote_abs = n()?,
            "--max-wallets" => {
                a.max_wallets = u8::try_from(n()?).map_err(|_| "--max-wallets past uint8".to_string())?
            }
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
    if a.file.is_empty() {
        return Err(USAGE.into());
    }
    Ok(a)
}

/// The import's run over an empty state, as `a` says the blocks went.
fn run(a: &Args, plan: &ImportPlan) -> Result<(State, Vec<Value>), String> {
    let mut s = State::new();
    let stop = |e: chain_exec::error::ExecError| format!("the import stopped: {e:?}");
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: a.tdh_day }).map_err(stop)?;
    let rec = IdentityImport {
        file_hash: plan.file_hash(),
        count: plan.count(),
        next: 0,
        start_ms: a.start_ms,
        done_height: 0,
    };
    typed::put(&mut s, &keys::identity_import(), &rec).map_err(stop)?;
    let mut blocks = Vec::new();
    let mut h = a.start_height;
    let mut given = a.blocks.as_ref().map(|b| b.iter());
    let imports = import::Imports::of(std::sync::Arc::new(plan.clone()));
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
        let r = import::run_block(&mut s, &imports, rpb, left, height).map_err(stop)?;
        let k = r.of(import::identities::KIND).copied().unwrap_or_default();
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = match parse(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let bytes = match std::fs::read(&a.file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{} doesn't read: {e}", a.file);
            return ExitCode::from(2);
        }
    };
    let hash = keccak256(&bytes);
    let plan = match import::verify_bytes(&hash, Some(&bytes), a.max_vote_abs, a.max_wallets) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("a node refuses this file: {e}");
            return ExitCode::from(2);
        }
    };
    let (s, blocks) = match run(&a, &plan) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    // The import's records alone: Meta was the chain's.
    let entries: Vec<(Vec<u8>, Vec<u8>)> = match s.entries() {
        Ok(e) => e.into_iter().filter(|(k, _)| keys::family_of(k) != Some(keys::family::META)).collect(),
        Err(e) => {
            eprintln!("the state doesn't read: {e:?}");
            return ExitCode::from(2);
        }
    };
    let mut only = State::new();
    for (k, v) in &entries {
        if let Err(e) = chain_state::state::StateWrite::set(&mut only, k, v.clone()) {
            eprintln!("a record doesn't write: {e:?}");
            return ExitCode::from(2);
        }
    }
    let [a_, b, c, d1, d2, d3, d4, e] = plan.sections();
    let mut out = json!({
        "fileHash": hex(&hash),
        "count": plan.count(),
        "sections": {
            "identities": a_, "reserved": b, "delegations": c, "categories": d1,
            "ratings": d2, "raters": d3, "totals": d4, "end": e,
        },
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
    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::identities::{IdentitiesFile, IdentityEntry};

    fn plan() -> ImportPlan {
        let ids = (1..=40u8)
            .map(|i| {
                let w = [
                    [0x10, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                    [0x10, i, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                ];
                IdentityEntry { wallets: w.to_vec(), primary: w[0], ..IdentityEntry::default() }
            })
            .collect();
        let b = IdentitiesFile { identities: ids, ..IdentitiesFile::default() }.with_counts().encode();
        import::verify_bytes(&keccak256(&b), Some(&b), 1, 16).unwrap()
    }

    fn args(blocks: Option<Vec<(u64, u64)>>) -> Args {
        let a = parse(&["plan".into(), "--file".into(), "f".into(), "--records-per-block".into(), "128".into()]);
        Args { blocks, start_height: 100, ..a.unwrap() }
    }

    #[test]
    fn the_blocks_a_chain_ran_give_the_same_records() {
        let p = plan();
        let (s, blocks) = run(&args(None), &p).unwrap();
        assert!(blocks.len() > 1, "128 records a block: several blocks");
        let given: Vec<(u64, u64)> =
            blocks.iter().map(|b| (b["height"].as_u64().unwrap(), b["units"].as_u64().unwrap())).collect();
        let (t, again) = run(&args(Some(given.clone())), &p).unwrap();
        assert_eq!((s.roots(), blocks), (t.roots(), again));
        // Other blocks, other heights in the records: another root.
        let mut other = given;
        other[0].0 += 1;
        let (u, _) = run(&args(Some(other)), &p).unwrap();
        assert_ne!(u.roots(), s.roots());
    }

    #[test]
    fn usage() {
        assert!(parse(&["plan".into()]).is_err());
        assert!(parse(&["check".into(), "--file".into(), "f".into()]).is_err());
        let a = parse(&["plan".into(), "--file".into(), "f".into(), "--blocks".into(), "5:2,6:1".into()]).unwrap();
        assert_eq!(a.blocks, Some(vec![(5, 2), (6, 1)]));
    }
}
