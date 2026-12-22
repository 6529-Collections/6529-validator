//! rc.26: the fake node's two data-center-mode scenarios as the page reads
//! them, the machines shots.mjs draws them on (welcome-dcauto on the Mac,
//! which runs as a Linux server there; welcome-dcoffer on the PC), and
//! rc.27's tight server (welcome-tightmem, on the Mac as welcome-dcauto)
//! with This computer's busiest views on the PC (paused, checking blocks,
//! getting ready): of the status, setup, network and keys, the fields
//! Welcome and This computer read, kept in tools/fakedc26.json. This test
//! checks every value that file holds is what the fake answers now, so
//! tools/dcauto26.test.mjs and tools/mem27.test.mjs count the words of
//! their views on exactly these answers (docs/ui-words.md's budgets,
//! without a browser). A field the fake adds
//! later is not in the file and changes nothing here. A view the file
//! doesn't hold yet is written whole, to be cut to the fields its views
//! read (as each here is), so another lane's change to a field they don't
//! read never turns this test red. The release this build is
//! (node_api::RELEASE, which every release commit changes) is kept as
//! [`PINNED`].
//!
//! After a change to the fake that the views read, write the file's values
//! again (the same fields):
//!
//! ```text
//! FAKEDC26_WRITE=1 cargo test -p node-ui --test fake_dcmode
//! ```

use node_api::ports::StatusApi;
use node_api::status::ControlCommand;
use node_ui::fake::{FakeNode, Machine, Scenario};
use serde_json::{json, Map, Value};
use std::path::Path;

/// The release the file names in place of this build's.
const PINNED: &str = "0.1.0-rc.25";

/// `v` with this build's release named as [`PINNED`]: a string that is the
/// release, or a link that ends with it (the release's notes).
fn pinned(v: Value) -> Value {
    let release = node_api::RELEASE;
    match v {
        Value::String(s) if s == release => Value::String(PINNED.into()),
        Value::String(s) if s.ends_with(&format!("/{release}")) => {
            Value::String(format!("{}/{PINNED}", &s[..s.len() - release.len() - 1]))
        }
        Value::Array(a) => Value::Array(a.into_iter().map(pinned).collect()),
        Value::Object(o) => Value::Object(o.into_iter().map(|(k, x)| (k, pinned(x))).collect()),
        x => x,
    }
}

/// `fresh` cut to `shape`'s fields, at every depth: each key `shape` has,
/// with `fresh`'s value (none where `fresh` lacks it); an array element by
/// element, each cut to `shape`'s element of that place or its first.
fn cut(fresh: &Value, shape: &Value) -> Value {
    match (fresh, shape) {
        (Value::Object(f), Value::Object(s)) => {
            Value::Object(s.iter().filter_map(|(k, sv)| f.get(k).map(|fv| (k.clone(), cut(fv, sv)))).collect())
        }
        (Value::Array(f), Value::Array(s)) if !s.is_empty() => {
            Value::Array(f.iter().enumerate().map(|(i, fv)| cut(fv, s.get(i).unwrap_or(&s[0]))).collect())
        }
        _ => fresh.clone(),
    }
}

#[test]
fn the_page_reads_what_the_fake_answers_in_data_center_mode() {
    let mut fresh = Map::new();
    for (name, scenario, machine, paused) in [
        ("welcome-dcauto", "welcome-dcauto", Machine::Mac, false),
        ("welcome-dcoffer:win", "welcome-dcoffer", Machine::Pc, false),
        ("welcome-tightmem", "welcome-tightmem", Machine::Mac, false),
        // shots.mjs this-paused: launch:win, paused through the control.
        ("launch:win+paused", "launch", Machine::Pc, true),
        ("join-blocks:win", "join-blocks", Machine::Pc, false),
        ("syncing:win", "syncing", Machine::Pc, false),
    ] {
        let f = FakeNode::on(Scenario::parse(scenario).expect("a scenario"), machine);
        if paused {
            f.control(ControlCommand::PauseSigning).expect("the fake pauses signing");
        }
        fresh.insert(
            name.into(),
            json!({ "status": f.status(), "setup": f.setup(), "network": f.network(), "keys": f.keys() }),
        );
    }
    let fresh = pinned(Value::Object(fresh));
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("fakedc26.json");
    let kept: Value = serde_json::from_str(&std::fs::read_to_string(&file).expect("tools/fakedc26.json"))
        .expect("tools/fakedc26.json is JSON");
    let now = Value::Object(
        fresh
            .as_object()
            .expect("an object")
            .iter()
            .map(|(k, v)| (k.clone(), kept.get(k).map_or_else(|| v.clone(), |shape| cut(v, shape))))
            .collect(),
    );
    if std::env::var_os("FAKEDC26_WRITE").is_some() {
        std::fs::write(&file, serde_json::to_string_pretty(&now).expect("JSON") + "\n")
            .expect("writes tools/fakedc26.json");
        return;
    }
    assert!(now == kept, "tools/fakedc26.json isn't what the fake answers now; write it again with FAKEDC26_WRITE=1");
}

/// The release a release commit sets never reaches the file, and a field
/// the file doesn't hold is left out.
#[test]
fn the_file_names_a_fixed_release_and_only_its_own_fields() {
    let release = node_api::RELEASE;
    let v = json!({ "release": release, "notes_url": format!("https://6529.io/validator/releases/{release}"),
        "files": [format!("6529-Validator-{release}.dmg")], "other": "0.1.0" });
    let p = pinned(v);
    assert_eq!(p["release"], PINNED);
    assert_eq!(p["notes_url"], format!("https://6529.io/validator/releases/{PINNED}"));
    assert_eq!(p["files"][0], format!("6529-Validator-{release}.dmg"), "a name with the release in it stays");
    let shape = json!({ "release": "", "tor": { "enabled": true }, "keys": [{ "key": { "label": "" } }] });
    let fresh = json!({ "release": "x", "new": 1, "tor": { "enabled": false, "added": 2 },
        "keys": [{ "key": { "label": "a", "pubkey": "p" }, "share": 1 }, { "key": { "label": "b" } }] });
    assert_eq!(
        cut(&fresh, &shape),
        json!({ "release": "x", "tor": { "enabled": false }, "keys": [{ "key": { "label": "a" } }, { "key": { "label": "b" } }] })
    );
}
