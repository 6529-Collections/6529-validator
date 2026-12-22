//! The machines of `node::sm` against their Lean models (`lean/validator`).
//!
//! The models write `vectors/sm/<machine>/*.json` (`lake exe sm-vectors`).
//! These unit tests replay every case on the Rust machine and fail on any
//! difference: the case's state and event are read with the machine's own
//! serde types, the machine runs, and its result, written back with serde,
//! must equal the case's `expect`. They live inside the crate because the
//! machines are crate-private.

use super::{elsewhere, evidence, timeline};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

const FORMAT: &str = "6529-sm-vectors/1";

/// Every case of every file of one machine's folder, with its file name.
fn cases(machine: &str) -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(machine);
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "{}: no vector files", dir.display());
    let mut out = Vec::new();
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let file: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(file["format"], FORMAT, "{name}: format");
        assert_eq!(file["machine"], machine, "{name}: machine");
        let cs = file["cases"].as_array().unwrap_or_else(|| panic!("{name}: no cases"));
        assert!(!cs.is_empty(), "{name}: no cases");
        out.extend(cs.iter().map(|c| (name.clone(), c.clone())));
    }
    out
}

fn read<T: DeserializeOwned>(v: &Value, what: &str, id: &Value) -> T {
    serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{id}: {what} does not read: {e}\n{v}"))
}

fn value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).expect("serializes")
}

#[test]
fn timeline_vectors() {
    let cases = cases(timeline::MACHINE);
    let mut failures = Vec::new();
    for (file, case) in &cases {
        let id = &case["id"];
        let state: timeline::State = read(&case["state"], "state", id);
        let got = match case["kind"].as_str() {
            Some("step") => {
                let event: timeline::Event = read(&case["event"], "event", id);
                let now = case["now"].as_u64().unwrap_or_else(|| panic!("{id}: now"));
                let (s, fx) = timeline::step(state, event, now);
                json!({"state": value(&s), "effects": value(&fx)})
            }
            Some("restart") => json!({"state": value(&timeline::restore(state.owed))}),
            other => panic!("{file} {id}: unknown kind {other:?}"),
        };
        if got != case["expect"] {
            failures.push(format!("{file} {id}:\n  expected {}\n  got      {}", case["expect"], got));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ; the first:\n{}",
        failures.len(),
        cases.len(),
        failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn evidence_vectors() {
    let cases = cases(evidence::MACHINE);
    let mut failures = Vec::new();
    for (file, case) in &cases {
        let id = &case["id"];
        let got = match case["kind"].as_str() {
            Some("step") => {
                let state: evidence::State = read(&case["state"], "state", id);
                let event: evidence::Event = read(&case["event"], "event", id);
                let now = case["now"].as_u64().unwrap_or_else(|| panic!("{id}: now"));
                let (s, fx) = evidence::step(state, event, now);
                json!({"state": value(&s), "effects": value(&fx)})
            }
            Some("restore") => {
                let i = &case["input"];
                let known: BTreeMap<String, u32> = read(&i["known"], "known", id);
                let unknown: BTreeSet<String> = read(&i["unknown"], "unknown", id);
                let stored: BTreeMap<String, u32> = read(&i["stored"], "stored", id);
                let today: u32 = read(&i["today"], "today", id);
                let r = evidence::restore(&known, &unknown, &stored, today);
                json!({"state": value(&r.state), "unstored": r.unstored, "orphans": r.orphans})
            }
            Some("persist") => {
                let state: evidence::State = read(&case["state"], "state", id);
                let (known, unknown) = evidence::persist(&state);
                json!({"known": known, "unknown": unknown})
            }
            Some("due") => {
                let state: evidence::State = read(&case["state"], "state", id);
                let through: u32 = read(&case["input"]["closed_through"], "closed_through", id);
                let owed: bool = read(&case["input"]["timeline_owed"], "timeline_owed", id);
                let due: Vec<String> = evidence::due(&state, |d| d <= through, owed).map(|(k, _)| k.clone()).collect();
                json!({"due": due})
            }
            other => panic!("{file} {id}: unknown kind {other:?}"),
        };
        if got != case["expect"] {
            failures.push(format!("{file} {id}:\n  expected {}\n  got      {}", case["expect"], got));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ; the first:\n{}",
        failures.len(),
        cases.len(),
        failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn elsewhere_vectors() {
    let cases = cases("elsewhere");
    let mut failures = Vec::new();
    for (file, c) in &cases {
        let id = &c["id"];
        assert_eq!(c["kind"], "fn", "{file} {id}: kind");
        assert_eq!(c["fn"], "reconcile", "{file} {id}: fn");
        let stop_file: Option<u32> = read(&c["input"]["stop_file"], "stop_file", id);
        let entry: Option<u32> = read(&c["input"]["entry"], "entry", id);
        let got = value(&elsewhere::reconcile(stop_file, entry));
        if got != c["expect"] {
            failures.push(format!("{file} {id}: expected {}, got {got}", c["expect"]));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// The days' time and the LATE rule's finality time on a clock that can't
/// be trusted (`node::sm::shell`), against Lean's Validator/DaysTime.lean:
/// its four functions, and the clock read round by round with the inputs
/// it would take. A reading is trusted when its health is Synchronized, as
/// the clock-trust machine holds it.
#[test]
fn days_time_vectors() {
    use super::shell;
    use node_api::ClockHealth;
    let cases = cases("days_time");
    let mut failures = Vec::new();
    for (file, c) in &cases {
        let id = &c["id"];
        let got = match c["kind"].as_str() {
            Some("day_offset") => {
                let health: ClockHealth = read(&c["health"], "health", id);
                json!({"offset": shell::day_offset(
                    read(&c["now"], "now", id),
                    health,
                    read(&c["vouched"], "vouched", id),
                    read(&c["unknown_for"], "unknown_for", id),
                )})
            }
            Some("hold_for") => json!({"hold_for": shell::hold_for(
                read(&c["unknown_for"], "unknown_for", id),
                read(&c["asked_for"], "asked_for", id),
            )}),
            Some("carried") => json!({"carried": shell::carried(
                read(&c["anchor"], "anchor", id),
                read(&c["mono"], "mono", id),
                read(&c["wall"], "wall", id),
            )}),
            Some("finality_offset") => json!({"offset": shell::finality_offset(
                read(&c["now"], "now", id),
                read(&c["vouched"], "vouched", id),
                read(&c["carried"], "carried", id),
                read(&c["day_offset"], "day_offset", id),
            )}),
            Some("read") => {
                let state: shell::Keep = read(&c["state"], "state", id);
                let reading: shell::ClockRead = read(&c["reading"], "reading", id);
                let next = shell::read(&state, &reading);
                let trusted = matches!(reading.health, ClockHealth::Synchronized { .. });
                let stamps = c["expect"]["inputs"].as_array().unwrap_or_else(|| panic!("{id}: no inputs"));
                let inputs: Vec<Value> = stamps
                    .iter()
                    .map(|i| {
                        let stamp: u64 = read(&i["stamp"], "stamp", id);
                        json!({"stamp": stamp, "input": shell::input_time(next.day_offset, next.finality_offset, trusted, stamp)})
                    })
                    .collect();
                json!({"state": value(&next), "inputs": inputs})
            }
            other => panic!("{file} {id}: unknown kind {other:?}"),
        };
        if got != c["expect"] {
            failures.push(format!("{file} {id}:\n  expected {}\n  got      {}", c["expect"], got));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ; the first:\n{}",
        failures.len(),
        cases.len(),
        failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
    );
}
