//! The app's saves machine (`validator_app::sm::saves`) against its Lean
//! model (`lean/validator`, `vectors/sm/saves`).
//!
//! Every case is a `step`: the case's `state` and `event`, read with the
//! machine's own serde types, go through `saves::step`; the state and the
//! effects it gives, written back with serde, must equal the case's
//! `expect.state` and `expect.effects` exactly, log lines included. A
//! missing or empty folder fails, as does a file of another format or
//! machine.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use validator_app::sm::saves;

const FORMAT: &str = "6529-sm-vectors/1";

#[test]
fn saves_vectors() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(saves::MACHINE);
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "{}: no vector files", dir.display());
    let (mut count, mut failures) = (0usize, Vec::new());
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let file: Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(file["format"], FORMAT, "{name}: format");
        assert_eq!(file["machine"], saves::MACHINE, "{name}: machine");
        let cases = file["cases"].as_array().unwrap_or_else(|| panic!("{name}: no cases"));
        assert!(!cases.is_empty(), "{name}: no cases");
        for case in cases {
            let id = &case["id"];
            assert_eq!(case["kind"], "step", "{name} {id}: kind");
            let state: saves::Saves =
                serde_json::from_value(case["state"].clone()).unwrap_or_else(|e| panic!("{name} {id}: state: {e}"));
            let event: saves::Event =
                serde_json::from_value(case["event"].clone()).unwrap_or_else(|e| panic!("{name} {id}: event: {e}"));
            let (next, effects) = saves::step(state, event);
            let got = serde_json::json!({ "state": next, "effects": effects });
            if got != case["expect"] {
                failures.push(format!("{name} {id}:\n  expected {}\n  got      {got}", case["expect"]));
            }
            count += 1;
        }
    }
    assert!(failures.is_empty(), "{} of {count} cases differ:\n{}", failures.len(), failures.join("\n"));
}
