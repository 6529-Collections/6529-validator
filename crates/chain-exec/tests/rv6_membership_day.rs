//! Rule 6's daily membership record (P61 1.14, INTERFACES 9.3).
//! Replay `rv6.membershipDay` in `vectors/spec/rv6-vectors.json`. Each
//! step's first block of a day runs `membership_day::at_day_start` for every
//! day it crosses, and the records it writes and deletes are the
//! reference's, byte for byte:
//! - day C + 1 after the import completed: the record at the parent's
//!   height, the log as the parent left it;
//! - a bind during a day, in the next day's record;
//! - a block after a gap writes each crossed day the same;
//! - day C + 8 deletes day C + 1's record;
//! - day C + 9 while a later import runs (IdentityImport rewritten with
//!   `next` 0): the record is still written, carried from day C + 8's, and
//!   day C + 2's goes;
//! - before the import completes: no record.
//!
//! The steps run on the records slot processing reads (IdentityImport,
//! MembershipLog and the days' records) and on each step's own writes,
//! not on the import's whole state, whose root the import lane's replay
//! checks.

use chain_exec::membership_day;
use chain_exec::typed::{self, IdentityImport, MembershipDay, MembershipLog};
use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_state::State;
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(v: &Json) -> [u8; N] {
    bytes(v).try_into().unwrap_or_else(|_| panic!("{v} is not {N} bytes"))
}

fn n(v: &Json) -> u64 {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or_else(|| panic!("not a number: {v}"))
}

/// The import plan's schedule: rule version 6's entry among them, so the
/// steps' slots have native membership.
fn schedule_of(v: &Json) -> Schedule {
    let entries = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let params =
                e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect();
            Entry::new(n(&e["ruleVersion"]) as u32, params, n(&e["activationSlot"]), n(&e["activationTimeMs"]))
        })
        .collect();
    Schedule::new(entries, [0x5e; 32])
}

/// Writes `records` (stateKey, valueBytes; a null value deletes).
fn put_records(st: &mut State, records: &Json) {
    for r in records.as_array().unwrap() {
        let k = bytes(&r["stateKey"]);
        match &r["valueBytes"] {
            Json::Null => st.delete(&k).unwrap(),
            v => st.set(&k, bytes(v)).unwrap(),
        }
    }
}

fn log_of(v: &Json) -> MembershipLog {
    MembershipLog { head: fixed(&v["head"]), changes: n(&v["changes"]), wallets: n(&v["wallets"]) as u32 }
}

fn cursor_of(v: &Json) -> IdentityImport {
    IdentityImport {
        file_hash: fixed(&v["fileHash"]),
        count: n(&v["count"]),
        next: n(&v["next"]),
        start_ms: n(&v["startMs"]),
        done_height: n(&v["doneHeight"]),
    }
}

/// Runs a step's crossed days; returns the days written.
fn run_days(st: &mut State, sched: &Schedule, step: &Json) -> Vec<Option<u32>> {
    let (slot, height) = (n(&step["slot"]), n(&step["parentHeight"]) + 1);
    step["days"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            let day = n(&d["day"]) as u32;
            membership_day::at_day_start(st, sched, slot, day, height).unwrap().map(|_| day)
        })
        .collect()
}

#[test]
fn every_membership_day_step() {
    let v = vectors();
    let rv6 = &v["rv6"];
    let sched = schedule_of(&rv6["importPlan"]["schedule"]);
    let m = &rv6["membershipDay"];

    // Before the import completes: no record.
    let b = &m["beforeCompletion"];
    let mut st = State::new();
    typed::put(&mut st, &keys::identity_import(), &cursor_of(&b["startsFrom"]["identityImport"])).unwrap();
    let wrote = run_days(&mut st, &sched, b);
    assert!(wrote.iter().all(Option::is_none), "{}: no record before completion", b["name"]);
    for d in b["days"].as_array().unwrap() {
        assert!(d["wrote"].is_null());
        assert!(membership_day::record(&st, n(&d["day"]) as u32).unwrap().is_none());
    }

    // From the import completed, step by step.
    let mut st = State::new();
    let done = IdentityImport { file_hash: [0x51; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
    typed::put(&mut st, &keys::identity_import(), &done).unwrap();
    let mut steps = 0;
    for step in m["steps"].as_array().unwrap() {
        let name = step["name"].as_str().unwrap();
        if let Some(r) = step.get("setRecords") {
            put_records(&mut st, r);
        }
        // The log as the step's parent left it.
        typed::put(&mut st, &keys::membership_log(), &log_of(&step["membershipLog"])).unwrap();
        let wrote = run_days(&mut st, &sched, step);
        for (d, w) in step["days"].as_array().unwrap().iter().zip(&wrote) {
            let want = &d["wrote"];
            assert_eq!(w.map(u64::from), want.get("wrote").map(n), "{name}: day {} written", d["day"]);
            if let Some(gone) = want.get("deleted").filter(|g| !g.is_null()) {
                assert!(membership_day::record(&st, n(gone) as u32).unwrap().is_none(), "{name}: {gone} deleted");
            }
        }
        for c in step["changed"].as_array().unwrap() {
            let k = bytes(&c["stateKey"]);
            let want = match &c["valueBytes"] {
                Json::Null => None,
                x => Some(bytes(x)),
            };
            assert_eq!(st.get(&k).unwrap(), want, "{name}: record {}", c["stateKey"]);
        }
        for d in step["membershipDays"].as_array().unwrap() {
            let r = &d["record"];
            let want = MembershipDay {
                height: n(&r["height"]),
                head: fixed(&r["head"]),
                changes: n(&r["changes"]),
                wallets: n(&r["wallets"]) as u32,
            };
            assert_eq!(
                membership_day::record(&st, n(&d["day"]) as u32).unwrap(),
                Some(want),
                "{name}: day {}",
                d["day"]
            );
        }
        steps += 1;
    }
    assert!(steps >= 8, "the vector's steps, C + 9's later import among them");
}
