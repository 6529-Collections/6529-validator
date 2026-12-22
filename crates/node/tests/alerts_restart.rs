//! The alerts book across a restart (inventory L1(ii), L1(vi), and the
//! rc.10 books): a node that starts again shows its saved Records and
//! Holder alerts, holds back what their owners must say again, dates this
//! start's notes, and takes rc.10's report-only SIGNER_STATE as
//! REPORT_UNSIGNED.

mod common;

use common::*;
use node_api::ports::BookKind;
use node_api::{Clock, Store};

fn entry(code: &str, level: &str, day: Option<u32>, message: &str, raised: u64) -> serde_json::Value {
    let id = match day {
        Some(d) => format!("{code}:{d}"),
        None => code.to_string(),
    };
    serde_json::json!({"id": id, "level": level, "code": code, "cycle_day": day, "message": message,
                       "raised_unix": raised, "acknowledged": false})
}

#[test]
fn a_restart_shows_what_still_holds() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("alerts-restart", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    sim.kill(3);
    let t = sim.clock.now();
    {
        // As an rc.10 node saved them: a watcher's NO_MESH and a retry's
        // HISTORY_IMPORT from before the restart, a SPLIT and the holder's
        // KEY_ELSEWHERE, the report-only SIGNER_STATE, and an earlier
        // start's STORE note dated 1970.
        let store = node::FileStore::open_existing(&sim.dirs[3].store()).unwrap();
        let mut by_id = serde_json::Map::new();
        for e in [
            entry("NO_MESH", "AL3", None, "Restart the validator.", t - 600),
            // A retry nothing in this node raises or ends: only the stale
            // rule holds it back.
            entry("HISTORY_IMPORT", "AL2", None, "couldn't store the history, and tries again", t - 600),
            entry("SPLIT", "AL1", Some(D0), "two roots", t - 600),
            entry("KEY_ELSEWHERE", "AL1", None, "seen on another computer", t - 600),
            entry(
                "SIGNER_STATE",
                "AL2",
                Some(D0),
                "This validator couldn't sign its daily report, so the report wasn't sent. (locked)",
                t - 600,
            ),
            entry("STORE", "AL2", None, "an earlier start's repair", 0),
        ] {
            by_id.insert(e["id"].as_str().unwrap().to_string(), e);
        }
        let book = serde_json::json!({ "by_id": by_id });
        store.put_book(BookKind::Alerts, &serde_json::to_vec(&book).unwrap()).unwrap();
    }
    sim.start(3);
    sim.run_until(sim.clock.now() + 120, 30);
    let status = sim.node(3).status_api().status();
    let shown: Vec<(&str, Option<bool>)> = status.alerts.iter().map(|a| (a.id.as_str(), a.needs_you)).collect();
    assert!(!shown.iter().any(|(id, _)| *id == "NO_MESH"), "a watcher's alert waits for its watcher: {shown:?}");
    assert!(!shown.iter().any(|(id, _)| *id == "HISTORY_IMPORT"), "a retry waits for its owner: {shown:?}");
    assert!(!shown.iter().any(|(id, _)| *id == "STORE"), "the earlier start's note went: {shown:?}");
    assert!(shown.contains(&("KEY_ELSEWHERE", Some(true))), "{shown:?}");
    assert!(shown.iter().any(|(id, n)| id.starts_with("SPLIT") && *n == Some(false)), "{shown:?}");
    let report = format!("REPORT_UNSIGNED:{D0}");
    assert!(shown.contains(&(report.as_str(), Some(false))), "rc.10's report-only SIGNER_STATE: {shown:?}");
    assert!(!shown.iter().any(|(id, _)| id.starts_with("SIGNER_STATE")), "{shown:?}");
    // Every alert this node raised on the way has a row in the table.
    assert!(!shown.iter().any(|(id, _)| id.starts_with("ILLEGAL_TRANSITION")), "{shown:?}");
    // `GET /api/v1/alerts` hides the held-back ones too.
    assert!(sim.node(3).status_api().alerts().iter().all(|a| a.code != "NO_MESH" && a.code != "HISTORY_IMPORT"));
}
