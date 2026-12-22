//! The vectors of `NO_PEERS` (`node::sm::no_peers`, the common format
//! `6529-sm-vectors/1`): every file under `vectors/sm/no_peers` runs, and
//! `step` of each case must give exactly what it expects. A file names the
//! machine's version, and one for another version, or with none, is
//! refused. The folder must hold at least one case: a missing or empty one
//! fails, as the join and connect runners do. `write_samples` (by hand)
//! writes samples taken from the machine for the vectors' authors.

use std::path::{Path, PathBuf};

use node::sm::no_peers::{step, Cfg, Event, NoPeers, VERSION};
use node_api::ports::AloneCause;
use serde_json::{json, Value};

fn samples() -> Vec<Value> {
    let cfg = Cfg { after: 600 };
    let causes = [
        None,
        Some(AloneCause::TorNotReady),
        Some(AloneCause::Asleep { minutes: 1 }),
        Some(AloneCause::Asleep { minutes: 42 }),
        Some(AloneCause::NotFound),
        Some(AloneCause::Refused),
        Some(AloneCause::OtherNetwork),
        Some(AloneCause::Timeout),
        Some(AloneCause::OnionsOnly),
    ];
    let mut out = Vec::new();
    let mut s = NoPeers::default();
    for i in 0..120u64 {
        let peers = usize::from(i % 40 >= 35);
        let tor_stuck = (20..28).contains(&(i % 40));
        let e = Event::Tick { peers, cause: causes[(i / 5) as usize % causes.len()], tor_stuck };
        let now = i * 60;
        let (after, fx) = step(&cfg, s, e, now);
        out.push(json!({ "id": format!("no_peers/{i}"), "kind": "step", "cfg": { "after": cfg.after }, "state": s,
                         "event": e, "now": now, "expect": { "state": after, "effects": fx } }));
        s = after;
    }
    out
}

fn run_file(path: &Path) -> usize {
    let text = std::fs::read_to_string(path).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(file["format"], "6529-sm-vectors/1");
    assert_eq!(file["machine"], "no_peers");
    let v =
        file["version"].as_u64().unwrap_or_else(|| panic!("{}: no version (the machine is {VERSION})", path.display()));
    assert_eq!(v, u64::from(VERSION), "{}: vectors of version {v}; the machine is version {VERSION}", path.display());
    let cases = file["cases"].as_array().expect("cases");
    for case in cases {
        let id = case["id"].as_str().unwrap_or("?");
        let cfg = Cfg { after: case["cfg"]["after"].as_u64().unwrap_or_else(|| panic!("{id}: cfg")) };
        let s: NoPeers = serde_json::from_value(case["state"].clone()).unwrap_or_else(|e| panic!("{id}: state: {e}"));
        let e: Event = serde_json::from_value(case["event"].clone()).unwrap_or_else(|e| panic!("{id}: event: {e}"));
        let now = case["now"].as_u64().unwrap_or_else(|| panic!("{id}: now"));
        let (to, fx) = step(&cfg, s, e, now);
        assert_eq!(json!({ "state": to, "effects": fx }), case["expect"], "{}: {id}", path.display());
    }
    cases.len()
}

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm/no_peers")
}

#[test]
fn the_vector_files_run() {
    let mut n = 0;
    if let Ok(rd) = std::fs::read_dir(dir()) {
        for f in rd.flatten() {
            if f.path().extension().is_some_and(|x| x == "json") {
                n += run_file(&f.path());
            }
        }
    }
    assert!(n > 0, "{}: no case", dir().display());
}

/// Writes the machine's samples to `<NO_PEERS_SAMPLES>/no_peers.json`, for
/// the vectors' authors to read: every variant's encoding as the Rust gives
/// it. Run by hand.
#[test]
#[ignore = "writes a file; run by hand with NO_PEERS_SAMPLES=<folder>"]
fn write_samples() {
    let Ok(folder) = std::env::var("NO_PEERS_SAMPLES") else { return };
    let path = Path::new(&folder).join("no_peers.json");
    let file = json!({ "format": "6529-sm-vectors/1", "machine": "no_peers", "version": VERSION, "cases": samples() });
    std::fs::write(&path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
    assert!(run_file(&path) > 0);
}

/// A file that names no version is refused: the machine's forms change
/// with its version, and a file written for another would be read wrong.
#[test]
#[should_panic(expected = "no version")]
fn a_file_with_no_version_is_refused() {
    let path = std::env::temp_dir().join(format!("no_peers-noversion-{}.json", std::process::id()));
    std::fs::write(&path, r#"{"format":"6529-sm-vectors/1","machine":"no_peers","cases":[]}"#).unwrap();
    let r = std::panic::catch_unwind(|| run_file(&path));
    let _ = std::fs::remove_file(&path);
    std::panic::resume_unwind(r.unwrap_err());
}
