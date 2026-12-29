//! The state machines of `node_api::sm` against their Lean models
//! (`lean/validator`).
//!
//! The models write `vectors/sm/<machine>/*.json` (`lake exe sm-vectors`).
//! This test replays every case on the Rust machine and fails on any
//! difference: a case's `cfg`, `state` and `event` are read with the
//! machine's own serde types, the machine runs, and its result, written back
//! with serde, must equal the case's `expect`.
//!
//! Kinds: `step` (`step(cfg, state, event, now)` gives `expect.state` and
//! `expect.effects`), `view` (`view(cfg, state, now)` gives `expect.view`),
//! `restart` (`restore(persist(state))` gives `expect.state`) and `fn`
//! (`default_cfg`: the node's configuration, `Cfg::default()`).
//!
//! The cap (`vectors/sm/cap`, `lean/validator/Validator/Cap.lean`) is here
//! too: [`protocol::cap::water_fill`] on every case's parties must give the
//! model's level, number capped, counted weights and inactive flag. Party
//! `i` has weight `weights[i]` and the `i`-th id, and is outside the cap
//! when the case's `exempt[i]` says so.
//!
//! And the agreement levels (`vectors/sm/level`,
//! `lean/validator/Validator/Level.lean`): [`protocol::certificate::level`]
//! on every case's signed weight and `W`.

use node_api::sm::cycle;
use protocol::cap::{water_fill, Party};
use protocol::certificate::{level, Level};
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;

const FORMAT: &str = "6529-sm-vectors/1";

/// Every case of every file of one machine's folder, by file name.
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
fn cycle_vectors() {
    let cases = cases(cycle::MACHINE);
    let mut failures = Vec::new();
    let mut kinds = std::collections::BTreeMap::<String, usize>::new();
    for (file, case) in &cases {
        let id = &case["id"];
        let kind = case["kind"].as_str().unwrap_or_else(|| panic!("{file} {id}: no kind"));
        *kinds.entry(kind.to_string()).or_default() += 1;
        if kind == "fn" {
            assert_eq!(case["fn"], "default_cfg", "{file} {id}: unknown fn");
            let got = value(&cycle::Cfg::default());
            if got != case["expect"] {
                failures.push(format!("{file} {id}:\n  expected {}\n  got      {}", case["expect"], got));
            }
            continue;
        }
        if kind == "legacy" {
            // A record written before the cycle machine, read back.
            let input = &case["input"];
            let window: node_api::status::WindowView = read(&input["window"], "window", id);
            let not_signed: Option<String> = read(&input["not_signed"], "not_signed", id);
            let cycle_root: Option<String> = read(&input["cycle_root"], "cycle_root", id);
            let legacy = cycle::Legacy {
                day: read(&input["day"], "day", id),
                state: read(&input["state"], "state", id),
                waiting: read(&input["waiting"], "waiting", id),
                not_signed: not_signed.as_deref(),
                window: &window,
                cycle_root: cycle_root.as_deref(),
                updated_unix: read(&input["updated_unix"], "updated_unix", id),
            };
            let (s, unknown) = cycle::from_legacy(&legacy);
            let got = json!({"state": value(&s), "unknown": unknown});
            if got != case["expect"] {
                failures.push(format!("{file} {id}:\n  expected {}\n  got      {}", case["expect"], got));
            }
            continue;
        }
        let cfg: cycle::Cfg = read(&case["cfg"], "cfg", id);
        let state: cycle::Cycle = read(&case["state"], "state", id);
        let got = match kind {
            "step" => {
                let event: cycle::Event = read(&case["event"], "event", id);
                let now = case["now"].as_u64().unwrap_or_else(|| panic!("{id}: now"));
                let (s, fx) = cycle::step(&cfg, state, event, now);
                json!({"state": value(&s), "effects": value(&fx)})
            }
            "view" => {
                let now = case["now"].as_u64().unwrap_or_else(|| panic!("{id}: now"));
                json!({"view": value(&cycle::view(&cfg, &state, now))})
            }
            "restart" => json!({"state": value(&cycle::restore(cycle::persist(&state)))}),
            other => panic!("{file} {id}: unknown kind {other}"),
        };
        if got != case["expect"] {
            failures.push(format!("{file} {id}:\n  expected {}\n  got      {}", case["expect"], got));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ ({kinds:?}); the first:\n{}",
        failures.len(),
        cases.len(),
        failures.iter().take(10).cloned().collect::<Vec<_>>().join("\n")
    );
}

fn parties(weights: &[u64]) -> Vec<Party> {
    weights
        .iter()
        .enumerate()
        .map(|(i, &w)| {
            let mut id = [0u8; 32];
            id[24..].copy_from_slice(&(i as u64).to_be_bytes());
            Party::new(id, w)
        })
        .collect()
}

#[test]
fn cap_vectors() {
    let cases = cases("cap");
    let mut failures = Vec::new();
    for (file, case) in &cases {
        let id = &case["id"];
        assert_eq!(case["kind"], "fn", "{file} {id}: kind");
        assert_eq!(case["fn"], "water_fill", "{file} {id}: fn");
        let w: Vec<u64> = read(&case["input"]["weights"], "weights", id);
        let mut ps = parties(&w);
        if !case["input"]["exempt"].is_null() {
            let ex: Vec<bool> = read(&case["input"]["exempt"], "exempt", id);
            assert_eq!(ex.len(), ps.len(), "{file} {id}: exempt");
            for (p, e) in ps.iter_mut().zip(ex) {
                p.exempt = e;
            }
        }
        let wf = water_fill(&ps);
        let got = json!({
            "level": wf.level,
            "capped": wf.capped,
            "counted": wf.counted,
            "cap_inactive": wf.cap_inactive,
        });
        if got != case["expect"] {
            failures.push(format!("{file} {id} {w:?}:\n  expected {}\n  got      {}", case["expect"], got));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

#[test]
fn level_vectors() {
    let cases = cases("level");
    let mut failures = Vec::new();
    for (file, case) in &cases {
        let id = &case["id"];
        assert_eq!(case["kind"], "fn", "{file} {id}: kind");
        assert_eq!(case["fn"], "level", "{file} {id}: fn");
        let s: u64 = read(&case["input"]["signed_weight"], "signed_weight", id);
        let w: u64 = read(&case["input"]["w"], "w", id);
        let got = json!(match level(s, w) {
            Level::Weak => "Weak",
            Level::Majority => "Majority",
            Level::Strong => "Strong",
        });
        if got != case["expect"] {
            failures.push(format!("{file} {id}: level({s}, {w}) expected {}, got {}", case["expect"], got));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// The alerts book (`vectors/sm/alerts`, `lean/validator/Validator/Alerts.lean`):
/// `step` cases give the book and the effects, `view` cases what the status
/// and `GET /api/v1/alerts` serve.
#[test]
fn alerts_vectors() {
    use node_api::sm::alerts;
    let cases = cases(alerts::MACHINE);
    let mut failures = Vec::new();
    for (file, case) in &cases {
        let id = &case["id"];
        let cfg: alerts::Cfg = read(&case["cfg"], "cfg", id);
        let s: alerts::Book = read(&case["state"], "state", id);
        let now: u64 = read(&case["now"], "now", id);
        let got = match case["kind"].as_str() {
            Some("step") => {
                let e: alerts::Event = read(&case["event"], "event", id);
                let (s, fx) = alerts::step(&cfg, s, e, now);
                json!({"state": value(&s), "effects": value(&fx)})
            }
            Some("view") => {
                json!({"view": value(&alerts::view(&cfg, &s, now)), "all": value(&alerts::all(&cfg, &s, now))})
            }
            k => panic!("{file} {id}: kind {k:?}"),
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
        failures.iter().take(5).cloned().collect::<Vec<_>>().join("\n")
    );
}

/// `vectors/sm/chain_off`'s cases of one function, each with its id, input
/// and expect.
fn fn_cases(name: &str) -> Vec<(String, Value, Value)> {
    cases("chain_off")
        .into_iter()
        .filter(|(_, c)| c["kind"] == "fn" && c["fn"] == name)
        .map(|(file, c)| (format!("{file} {}", c["id"]), c["input"].clone(), c["expect"].clone()))
        .collect()
}

/// CHAIN_OFF's level and words (`vectors/sm/chain_off`, the Lean row
/// alerts-book): `chain_off::alert` on every stop's fixer and every
/// state automatic updates can be in, the level and the message exactly.
#[test]
fn chain_off_alert_vectors() {
    use node_api::chain_off::{alert, ChainStop, Fix};
    use node_api::status::Automatic;
    let cases = fn_cases("chain_off::alert");
    assert_eq!(cases.len(), 18, "every Fix with every Automatic");
    let mut failures = Vec::new();
    for (id, input, expect) in &cases {
        let fix = match input["fix"].as_str() {
            Some("Release") => Fix::Release,
            Some("Disk") => Fix::Disk,
            Some("Locked") => Fix::Locked,
            f => panic!("{id}: fix {f:?}"),
        };
        let automatic = match input["automatic"].as_str() {
            Some("On") => Automatic::On,
            Some("Off") => Automatic::Off,
            Some("CheckOff") => Automatic::CheckOff,
            Some("BothOff") => Automatic::BothOff,
            Some("CantInstall") => Automatic::CantInstall,
            Some("ByHand") => Automatic::ByHand,
            a => panic!("{id}: automatic {a:?}"),
        };
        // The words never read the code or the detail.
        let stop = ChainStop { code: Some(0xF001), fix, detail: "a test".into() };
        let (level, message) = alert(&stop, automatic);
        let got = json!({"level": value(&level), "message": message});
        if &got != expect {
            failures.push(format!("{id}:\n  expected {expect}\n  got      {got}"));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// How the update view reads for CHAIN_OFF (`vectors/sm/chain_off`):
/// `UpdateView::automatic` on the switch, Check for new releases and the
/// updater's state, the variant by its name.
#[test]
fn chain_off_automatic_vectors() {
    use node_api::status::{AutoView, UpdateView};
    let cases = fn_cases("UpdateView::automatic");
    assert_eq!(cases.len(), 13, "the 13 view inputs");
    let mut failures = Vec::new();
    for (id, input, expect) in &cases {
        let auto = match &input["auto"] {
            Value::Null => None,
            a => Some(AutoView {
                on: read(&a["on"], "on", &json!(id)),
                state: read(&a["state"], "state", &json!(id)),
                waiting_for: read(&a["waiting_for"], "waiting_for", &json!(id)),
                ..AutoView::default()
            }),
        };
        let view = UpdateView { check: read(&input["check"], "check", &json!(id)), auto, ..UpdateView::default() };
        let got = json!(format!("{:?}", view.automatic()));
        if &got != expect {
            failures.push(format!("{id}:\n  expected {expect}\n  got      {got}"));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// What Tor is doing for this computer (`vectors/sm/tor_use`,
/// `lean/validator/Validator/TorUse.lean`): `tor_use(tor, mode)` on every
/// case's Tor view and mode.
#[test]
fn tor_use_vectors() {
    use node_api::display::{tor_use, TorUse};
    use node_api::status::TorView;
    let cases = cases("tor_use");
    let mut failures = Vec::new();
    for (file, case) in &cases {
        let id = &case["id"];
        assert_eq!(case["fn"], "tor_use", "{file} {id}: fn");
        let t: TorView = read(&case["input"]["tor"], "tor", id);
        let mode: String = read(&case["input"]["mode"], "mode", id);
        let want: TorUse = read(&case["expect"], "expect", id);
        let got = tor_use(&t, &mode);
        if got != want {
            failures.push(format!("{file} {id}: expected {want:?}, got {got:?}"));
        }
    }
    assert!(failures.is_empty(), "{} of {} cases differ:\n{}", failures.len(), cases.len(), failures.join("\n"));
}

/// The day's state (`vectors/sm/day`, `lean/validator/Validator/Day.lean`):
/// `day` on every case's status, network view and keys view, read as the
/// node reads them ([`node_api::display::DayIn::from_json`]), plus any
/// records the reader holds beside the status.
#[test]
fn day_vectors() {
    use node_api::display::{day, DayIn};
    let cases = cases("day");
    let mut failures = Vec::new();
    for (file, case) in &cases {
        let id = &case["id"];
        assert_eq!(case["fn"], "day", "{file} {id}: fn");
        let input = &case["input"];
        let mut i = DayIn::from_json(
            input["status"].clone(),
            Some(input["network"].clone()).filter(|x| !x.is_null()),
            Some(input["keys"].clone()).filter(|x| !x.is_null()),
        )
        .unwrap_or_else(|e| panic!("{file} {id}: the input does not read: {e}"));
        if let Some(cycles) = input.get("cycles") {
            i.cycles = serde_json::from_value(cycles.clone())
                .unwrap_or_else(|e| panic!("{file} {id}: the extra records do not read: {e}"));
        }
        let got = value(&day(&i));
        if got != case["expect"] {
            failures.push(format!("{file} {id}:\n  expected {}\n  got      {}", case["expect"], got));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cases differ; the first:\n{}",
        failures.len(),
        cases.len(),
        failures.iter().take(5).cloned().collect::<Vec<_>>().join("\n")
    );
}
