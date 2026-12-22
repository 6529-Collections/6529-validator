//! The join lane's machines against the shared vectors (`vectors/sm/`,
//! format `6529-sm-vectors/1`, written by the Lean model): each case's
//! result, as JSON, must equal its `expect`. Each machine's folder must be
//! there and hold at least one case: a replay that checked nothing fails.
//! The cases below check the runner itself with cases made from the Rust
//! table.

use node::sm::{grant_reask, join, lease_catchup};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const FORMAT: &str = "6529-sm-vectors/1";

fn dir(machine: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm").join(machine)
}

/// One case's result as JSON, or why it could not run.
fn run_case(machine: &str, c: &Value) -> Result<Value, String> {
    let kind = c["kind"].as_str().ok_or("no kind")?;
    let de =
        |v: &Value, what: &str| -> Result<Value, String> { v.get(what).cloned().ok_or_else(|| format!("no {what}")) };
    let now = c.get("now").and_then(Value::as_u64).unwrap_or(0);
    let to = |v: Result<Value, serde_json::Error>| v.map_err(|e| e.to_string());
    match (machine, kind) {
        ("join", "step") => {
            let cfg: join::Cfg = serde_json::from_value(de(c, "cfg")?).map_err(|e| e.to_string())?;
            let s: join::Join = serde_json::from_value(de(c, "state")?).map_err(|e| e.to_string())?;
            let e: join::Event = serde_json::from_value(de(c, "event")?).map_err(|e| e.to_string())?;
            let (s, fx) = join::step(&cfg, s, e, now);
            to(serde_json::to_value((&s, &fx)).map(|v| json!({"state": v[0], "effects": v[1]})))
        }
        ("join", "view") => {
            let cfg: join::Cfg = serde_json::from_value(de(c, "cfg")?).map_err(|e| e.to_string())?;
            let s: join::Join = serde_json::from_value(de(c, "state")?).map_err(|e| e.to_string())?;
            let seen: join::Seen = serde_json::from_value(de(c, "seen")?).map_err(|e| e.to_string())?;
            to(serde_json::to_value(join::view(&cfg, &s, &seen)).map(|v| json!({ "view": v })))
        }
        ("join", "restart") => {
            let cfg: join::Cfg = serde_json::from_value(de(c, "cfg")?).map_err(|e| e.to_string())?;
            to(serde_json::to_value(join::Join::new(&cfg)).map(|v| json!({ "state": v })))
        }
        ("lease_catchup", "step") => {
            let cfg: lease_catchup::LeaseCfg = serde_json::from_value(de(c, "cfg")?).map_err(|e| e.to_string())?;
            let s: lease_catchup::LeaseCatchUp = serde_json::from_value(de(c, "state")?).map_err(|e| e.to_string())?;
            let e: lease_catchup::LeaseEvent = serde_json::from_value(de(c, "event")?).map_err(|e| e.to_string())?;
            let (s, fx) = lease_catchup::step(&cfg, s, e, now);
            to(serde_json::to_value((&s, &fx)).map(|v| json!({"state": v[0], "effects": v[1]})))
        }
        ("lease_catchup", "fn") if c["fn"] == "seed_before_chain" => {
            let input = de(c, "in")?;
            let cids: Vec<String> = serde_json::from_value(input["roster"].clone()).map_err(|e| e.to_string())?;
            let cids: Vec<node_api::B32> = cids.iter().map(|t| node_api::hex::parse32(t)).collect::<Result<_, _>>()?;
            let first = input["first_day"].as_u64().ok_or("no first_day")? as u32;
            let out: Vec<(String, u32)> = lease_catchup::seed_before_chain(&cids, first)
                .into_iter()
                .map(|(c, d)| (node_api::hex::h32(&c), d))
                .collect();
            to(serde_json::to_value(out))
        }
        ("grant_reask", "step") => {
            let s: grant_reask::Reask = serde_json::from_value(de(c, "state")?).map_err(|e| e.to_string())?;
            let e: grant_reask::Event = serde_json::from_value(de(c, "event")?).map_err(|e| e.to_string())?;
            let (s, fx) = grant_reask::step(s, e, now);
            to(serde_json::to_value((&s, &fx)).map(|v| json!({"state": v[0], "effects": v[1]})))
        }
        ("grant_reask", "restart") => {
            to(serde_json::to_value(grant_reask::Reask::start()).map(|v| json!({ "state": v })))
        }
        _ => Err(format!("no runner for {machine} {kind}")),
    }
}

/// Every case of one file: (id, why it failed) for each that did not match.
fn run_file(machine: &str, file: &Value) -> Vec<(String, String)> {
    let mut failed = vec![];
    if file["format"] != FORMAT || file["machine"] != machine {
        return vec![("(file)".into(), format!("format {} machine {}", file["format"], file["machine"]))];
    }
    for c in file["cases"].as_array().into_iter().flatten() {
        let id = c["id"].as_str().unwrap_or("?").to_string();
        match run_case(machine, c) {
            Ok(got) if got == c["expect"] => {}
            Ok(got) => failed.push((id, format!("got {got}, expected {}", c["expect"]))),
            Err(e) => failed.push((id, e)),
        }
    }
    failed
}

#[test]
fn every_vector_file_passes() {
    let mut checked = 0;
    for machine in ["join", "lease_catchup", "grant_reask"] {
        let entries = std::fs::read_dir(dir(machine))
            .unwrap_or_else(|e| panic!("{}: {e}; the Lean model writes it", dir(machine).display()));
        let mut cases = 0;
        for entry in entries {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let file: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let failed = run_file(machine, &file);
            assert!(failed.is_empty(), "{}: {failed:#?}", path.display());
            cases += file["cases"].as_array().map_or(0, Vec::len);
        }
        assert!(cases > 0, "{}: no case", dir(machine).display());
        checked += cases;
    }
    eprintln!("{checked} vector cases checked");
}

/// The runner itself, on cases made from the Rust table: a step, an
/// illegal pair, a view, a restart, the seed, and a case that must fail.
#[test]
fn the_runner_reads_the_shared_format() {
    let cfg = join::Cfg { network_mode: true, log_gap: 3600 };
    let s = join::Join::new(&cfg);
    let pass = join::Event::Pass {
        peers: 1,
        need: 1,
        hist: join::Hist::Awaiting,
        newest_checkpoint: Some(20_765),
        source_ready: true,
    };
    let now = 20_765 * 86_400 + 3_600;
    let (to, fx) = join::step(&cfg, s.clone(), pass.clone(), now);
    let (illegal_to, illegal_fx) = join::step(&cfg, s.clone(), join::Event::Reproduced { day: 1, root: [1; 32] }, now);
    let seen = join::Seen { state: join::SeenHist::Awaiting, bundle: Some((5, 10)), blocks: None };
    let file = json!({
        "format": FORMAT,
        "machine": "join",
        "cases": [
            {"id": "seeking+pass", "kind": "step", "cfg": cfg, "state": s, "event": pass, "now": now,
             "expect": {"state": to, "effects": fx}},
            {"id": "seeking+reproduced", "kind": "step", "cfg": cfg, "state": s,
             "event": join::Event::Reproduced { day: 1, root: [1; 32] }, "now": now,
             "expect": {"state": illegal_to, "effects": illegal_fx}},
            {"id": "view/downloading", "kind": "view", "cfg": cfg, "state": to, "seen": seen,
             "expect": {"view": join::view(&cfg, &to, &seen)}},
            {"id": "restart", "kind": "restart", "cfg": cfg, "state": to, "expect": {"state": s}},
        ]
    });
    assert_eq!(run_file("join", &file), vec![]);
    assert!(json!(illegal_fx)[0].get("Illegal").is_some(), "an illegal pair has its own effect");

    let seed = json!({
        "format": FORMAT,
        "machine": "lease_catchup",
        "cases": [{"id": "seed/two-accounts", "kind": "fn", "fn": "seed_before_chain",
            "in": {"roster": [node_api::hex::h32(&[0xbb; 32]), node_api::hex::h32(&[0xaa; 32]), node_api::hex::h32(&[0xbb; 32])], "first_day": 20765},
            "expect": [[node_api::hex::h32(&[0xaa; 32]), 20764], [node_api::hex::h32(&[0xbb; 32]), 20764]]}]
    });
    assert_eq!(run_file("lease_catchup", &seed), vec![]);

    let wrong = json!({
        "format": FORMAT,
        "machine": "grant_reask",
        "cases": [{"id": "left+pass", "kind": "step", "state": {"left": "Gossip", "asked_at": null},
            "event": {"Pass": {"weights": true, "peers": true, "catch_up_asks": false}}, "now": 100,
            "expect": {"state": {"left": "Gossip", "asked_at": null}, "effects": []}}]
    });
    let failed = run_file("grant_reask", &wrong);
    assert_eq!(failed.len(), 1, "a wrong expectation fails");
    assert!(failed[0].1.starts_with("got "), "it ran, and its result differs: {failed:?}");
}
