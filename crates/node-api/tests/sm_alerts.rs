//! The alerts machine against its vectors (`vectors/sm/alerts/*.json`, the
//! format of the rc.11 state machines: `{"format": "6529-sm-vectors/1",
//! "machine": "alerts", "cases": [..]}`). Each case runs `step` (or `view`,
//! or a restart through the saved book) and must give exactly the expected
//! state, effects or view. With no vector files yet, nothing is checked.

use node_api::sm::alerts::{self, Book, Cfg, Event};
use serde_json::Value;
use std::path::Path;

fn check(case: &Value, file: &str) {
    let id = case["id"].as_str().unwrap_or("?");
    let cfg: Cfg = serde_json::from_value(case["cfg"].clone()).unwrap_or_default();
    let state: Book = serde_json::from_value(case["state"].clone()).unwrap_or_else(|e| panic!("{file} {id}: {e}"));
    let now = case["now"].as_u64().unwrap_or(0);
    let expect = &case["expect"];
    match case["kind"].as_str() {
        Some("step") => {
            let event: Event =
                serde_json::from_value(case["event"].clone()).unwrap_or_else(|e| panic!("{file} {id}: {e}"));
            let (s, fx) = alerts::step(&cfg, state, event, now);
            assert_eq!(serde_json::to_value(&s).unwrap(), expect["state"], "{file} {id}: state");
            assert_eq!(serde_json::to_value(&fx).unwrap(), expect["effects"], "{file} {id}: effects");
        }
        Some("view") => {
            let v = alerts::view(&cfg, &state, now);
            assert_eq!(serde_json::to_value(&v).unwrap(), expect["view"], "{file} {id}: view");
        }
        Some("restart") => {
            let saved: Book = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
            let (s, _) = alerts::step(&cfg, Book::default(), Event::Start { reloaded: saved, notes: vec![] }, now);
            assert_eq!(serde_json::to_value(&s).unwrap(), expect["state"], "{file} {id}: restart");
        }
        other => panic!("{file} {id}: no case kind {other:?}"),
    }
}

#[test]
fn the_alerts_machine_gives_every_vector() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm/alerts");
    let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut cases = 0;
    for e in entries {
        let path = e.unwrap().path();
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let name = path.display().to_string();
        let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["format"], "6529-sm-vectors/1", "{name}");
        assert_eq!(v["machine"], "alerts", "{name}");
        for case in v["cases"].as_array().into_iter().flatten() {
            check(case, &name);
            cases += 1;
        }
    }
    assert!(cases > 0, "vectors/sm/alerts holds no cases");
}
