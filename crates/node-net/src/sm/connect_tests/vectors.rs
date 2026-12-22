//! The vectors' encoding (the transition vectors' common format,
//! `6529-sm-vectors/1`): every state, event and effect keeps its JSON
//! through a round trip, and every file under `vectors/sm/connect` runs:
//! `step` (or `view`) of each case must give exactly what it expects.

use std::path::PathBuf;

use serde_json::{json, Value};

use super::sim::*;
use crate::sm::connect::{step, Cfg, Connect, Event};
use crate::sm::view::view;

/// States (with their configuration and time), events and effects.
type Samples = (Vec<(Cfg, Connect, u64)>, Vec<Event>, Vec<crate::sm::connect::Effect>);

/// The states, events and effects a few played runs go through.
fn samples() -> Samples {
    let mut states = Vec::new();
    let mut events = Vec::new();
    let mut effects = Vec::new();
    let mut nets = vec![];
    // Blocked, falling to a bridge, remembered; a loss; without Tor.
    let mut n = Net { relays: Some(Boots::StallsAt(0)), ..Net::default() };
    n.lines.insert(SNOW.into(), (Answers::After(3), Boots::In(30)));
    n.lines.insert(OBFS4_A.into(), (Answers::Fails("REFUSED", "refused"), Boots::In(30)));
    n.moat = Some(Ok(vec![WT.into()]));
    nets.push((home(), n.clone(), vec![]));
    nets.push((plain(), Net { relays: Some(Boots::In(20)), ..Net::default() }, vec![]));
    nets.push((home(), n, vec![CHOICE_A.to_string()]));
    for (cfg, net, book) in nets {
        let mut s = Sim::with_book(cfg.clone(), net, book);
        s.record = true;
        s.feed(Event::FallbackAsked { within: 400 });
        s.run(200);
        s.choose(true);
        s.run(5);
        s.net.reading = net_b();
        s.run(40);
        s.net.down = true;
        s.run(100);
        // A stale Tor (rc.15): ready on Arti's word, nothing through it.
        s.net.down = false;
        s.run(60);
        s.net.carries_not = true;
        s.run(40);
        s.net.carries_not = false;
        s.feed(Event::Wake { gap: 300 });
        s.feed(Event::TorSuspect);
        s.run(30);
        for r in s.trail {
            states.push((cfg.clone(), r.before, r.now));
            events.push(r.event);
            effects.extend(r.fx);
        }
    }
    (states, events, effects)
}

fn round_trip<T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(x: &T) {
    let v = serde_json::to_value(x).unwrap();
    let back: T = serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{e}: {v}"));
    assert_eq!(&back, x, "{v}");
}

#[test]
fn every_state_event_effect_and_view_keeps_its_json() {
    let (states, events, effects) = samples();
    assert!(states.len() > 500, "{}", states.len());
    for (cfg, c, now) in &states {
        round_trip(cfg);
        round_trip(c);
        round_trip(&view(cfg, c, *now));
    }
    for e in &events {
        round_trip(e);
    }
    for f in &effects {
        round_trip(f);
    }
}

/// Where the vectors are: `vectors/sm/connect` at the repository's root.
fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm/connect")
}

/// How a vector file is held to the machine.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hold {
    /// Exactly: the state, the effects, the view.
    Exact,
    /// rc.11's vectors on rc.13's machine: the effects and the view
    /// exactly; the state but for what rc.13 adds to it (Arti's reading
    /// kept while Direct, `was_ready` on a boot or round), and on leaving
    /// Direct the new Tor state, which rc.13 seeds from Direct's.
    Rc11,
}

/// `v` without what rc.13 adds to the state.
fn without_rc13(mut v: Value) -> Value {
    fn strip(v: &mut Value) {
        match v {
            Value::Object(m) => {
                m.remove("was_ready");
                m.values_mut().for_each(strip);
            }
            Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    if let Some(m) = v.as_object_mut() {
        m.remove("arti");
    }
    strip(&mut v);
    v
}

/// Runs one vector file exactly; returns the cases run.
fn run_file(path: &std::path::Path) -> usize {
    run_file_held(path, Hold::Exact)
}

/// Runs one vector file, held as `hold` says; returns the cases run.
fn run_file_held(path: &std::path::Path, hold: Hold) -> usize {
    let text = std::fs::read_to_string(path).unwrap();
    let file: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(file["format"], "6529-sm-vectors/1", "{}", path.display());
    assert_eq!(file["machine"], "connect", "{}", path.display());
    let cases = file["cases"].as_array().expect("cases");
    for case in cases {
        let id = case["id"].as_str().unwrap_or("?");
        let cfg: Cfg = serde_json::from_value(case["cfg"].clone()).unwrap_or_else(|e| panic!("{id}: cfg: {e}"));
        let state: Connect =
            serde_json::from_value(case["state"].clone()).unwrap_or_else(|e| panic!("{id}: state: {e}"));
        let now = case["now"].as_u64().unwrap_or_else(|| panic!("{id}: now"));
        match case["kind"].as_str() {
            Some("step") => {
                let event: Event =
                    serde_json::from_value(case["event"].clone()).unwrap_or_else(|e| panic!("{id}: event: {e}"));
                let leaves_direct = matches!(state.mode, crate::sm::connect::Mode::Direct { .. });
                let (to, fx) = step(&cfg, state, event, now);
                let got = json!({ "state": to, "effects": fx });
                if hold == Hold::Exact {
                    assert_eq!(got, case["expect"], "{}: {id}", path.display());
                } else {
                    assert_eq!(got["effects"], case["expect"]["effects"], "{}: {id}: effects", path.display());
                    let left = leaves_direct && got["state"]["mode"].get("Direct").is_none();
                    if !left {
                        assert_eq!(
                            without_rc13(got["state"].clone()),
                            without_rc13(case["expect"]["state"].clone()),
                            "{}: {id}: state",
                            path.display()
                        );
                    }
                }
            }
            Some("view") => {
                let got = json!({ "view": view(&cfg, &state, now) });
                assert_eq!(got, case["expect"], "{}: {id}", path.display());
            }
            k => panic!("{id}: kind {k:?}"),
        }
    }
    cases.len()
}

/// Runs every file under `vectors/sm/connect` as `hold` says; a missing
/// folder, or too few cases, fails (as the join lane's runner does).
fn run_dir(hold: Hold) {
    let rd = std::fs::read_dir(dir()).unwrap_or_else(|e| panic!("{}: {e}", dir().display()));
    let mut n = 0;
    let mut by_file = std::collections::BTreeMap::new();
    for f in rd.flatten() {
        if f.path().extension().is_some_and(|x| x == "json") {
            let k = run_file_held(&f.path(), hold);
            n += k;
            by_file.insert(f.file_name().to_string_lossy().into_owned(), k);
        }
    }
    // Each file the Lean model writes, there and about as full as it was
    // (half its count on 8 November): a missing or cut file fails, whatever
    // the others carry.
    for (file, floor) in FLOORS {
        let k = by_file.get(file).copied().unwrap_or_else(|| panic!("{file} is missing from {}", dir().display()));
        assert!(k >= floor, "{file}: {k} cases, fewer than {floor}");
    }
    assert!(n > 1000, "{} cases in {}", n, dir().display());
}

/// Runs every file under `vectors/sm/connect`, which the Lean model of
/// rc.13's connect machine writes (the reference: the proxy,
/// Arti's reading kept while Direct, `was_ready`), exactly. The Lean rows
/// are tied to this test.
#[test]
fn the_vector_files_run() {
    run_dir(Hold::Exact);
}

/// The vectors with the state compared but for what rc.13 adds to rc.11's,
/// as rc.11's vectors were held on rc.13's machine before the Lean lane
/// modelled rc.13.
#[test]
fn the_rc11_vectors_keep_every_effect() {
    run_dir(Hold::Rc11);
}

/// The vector files, and the fewest cases each may hold (wake.json: the
/// Lean lane's model of rc.15's wake rule, draft A, 215 cases;
/// stale.json: its model of the stale rule, draft B, 524 cases).
const FLOORS: [(&str, usize); 7] = [
    ("book.json", 46),
    ("edges.json", 84),
    ("flows.json", 273),
    ("proxy.json", 975),
    ("runs.json", 655),
    ("stale.json", 262),
    ("wake.json", 107),
];

/// The runner on the Rust's own samples (every variant), so the runner
/// itself is tested whatever the vector files hold.
#[test]
fn the_runner_runs_the_samples() {
    let path = std::env::temp_dir().join(format!("connect-samples-{}.json", std::process::id()));
    write_samples_to(&path);
    let n = run_file(&path);
    let _ = std::fs::remove_file(&path);
    assert!(n >= 40, "{n}");
}

/// Writes the samples as one vector file (step and view cases) to the
/// path in `CONNECT_SAMPLES`, for the vectors' authors to read: the
/// encoding of every variant as the Rust gives it. Run by hand.
#[test]
#[ignore = "writes a file; run by hand with CONNECT_SAMPLES=<path>"]
fn write_samples() {
    let Ok(path) = std::env::var("CONNECT_SAMPLES") else { return };
    write_samples_to(std::path::Path::new(&path));
    assert!(run_file(std::path::Path::new(&path)) > 0);
}

fn write_samples_to(path: &std::path::Path) {
    let (states, events, _) = samples();
    let mut cases = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (i, ((cfg, c, now), e)) in states.iter().zip(&events).enumerate() {
        let (to, fx) = step(cfg, c.clone(), e.clone(), *now);
        let key = format!("{}+{}", crate::sm::connect::mode_name(&c.mode), crate::sm::connect::event_name(e));
        if !seen.insert(format!("{key}/{}", fx.len().min(3))) {
            continue;
        }
        cases.push(json!({ "id": format!("{key}#{i}"), "kind": "step", "cfg": cfg, "state": c, "event": e, "now": now,
            "expect": { "state": to, "effects": fx } }));
        cases.push(json!({ "id": format!("view/{key}#{i}"), "kind": "view", "cfg": cfg, "state": c, "now": now,
            "expect": { "view": view(cfg, c, *now) } }));
    }
    let file = json!({ "format": "6529-sm-vectors/1", "machine": "connect", "cases": cases });
    std::fs::write(path, serde_json::to_string_pretty(&file).unwrap()).unwrap();
}

/// The relays connected below 100%, not yet in ways.json
/// (`unrecorded: Some(None)`): its JSON is `null`, which reads back as the
/// relays to record, not as nothing (the Lean lane's finding: the state's
/// JSON and a replay of the transition log lost it). Absent is nothing to
/// record; a line is that line.
#[test]
fn the_relays_not_yet_recorded_keep_their_json() {
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(100)), ready_at: 90, ..Net::default() });
    assert!(s.until(200, |s| s.tor().is_some_and(|t| t.unrecorded == Some(None))), "connected at 90%");
    round_trip(&s.c);
    let t = s.tor().unwrap().clone();
    let v = serde_json::to_value(&t).unwrap();
    assert_eq!(v["unrecorded"], serde_json::Value::Null);
    assert!(v.as_object().unwrap().contains_key("unrecorded"));
    for u in [None, Some(None), Some(Some(OBFS4_A.to_string()))] {
        round_trip(&crate::sm::ladder::TorS { unrecorded: u, ..t.clone() });
    }
    let none = serde_json::to_value(crate::sm::ladder::TorS { unrecorded: None, ..t }).unwrap();
    assert!(!none.as_object().unwrap().contains_key("unrecorded"));
}
