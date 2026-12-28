//! The first proof gate for working a past TDH day out again (rc.21's
//! backfill of the TDH days the chain lacks), through the backfill's own
//! path: on a copy
//! of a real node's data, `source::past_input_from` builds each day's input
//! from the eth store alone, as the kind the node's cycle record names, and
//! `recompute` runs both programs on it; the cycle root, history root and
//! history count equal those the node wrote that day in
//! `node/cycles/N.json`, and the day's delegation events are kept.
//!
//! Ignored by default. `TDH_PROOF_DIR` names the copy (its `eth/store/`
//! and `node/cycles/`); `TDH_PROOF_DAYS` the days, comma separated
//! (20770-20773 when unset). Never point it at a live node's data folder:
//! opening the store takes its lock and may cut a torn tail.

use std::path::PathBuf;
use std::time::Instant;

use eth::Store;
use node_api::types::HistoryKind;
use node_api::NetworkParams;
use node_compute::recompute;
use node_compute::source::past_input_from;

fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

#[test]
#[ignore = "needs TDH_PROOF_DIR, a copy of a node's eth/ and node/cycles/"]
fn a_past_day_from_the_store_gives_the_roots_the_node_signed() {
    let dir = PathBuf::from(std::env::var("TDH_PROOF_DIR").expect("TDH_PROOF_DIR"));
    let days: Vec<u32> = std::env::var("TDH_PROOF_DAYS").map_or_else(
        |_| vec![20_770, 20_771, 20_772, 20_773],
        |v| v.split(',').map(|d| d.trim().parse().expect("a day number")).collect(),
    );
    let store = Store::open(&dir.join("eth").join("store")).expect("the store copy opens");
    for day in days {
        let net = if NetworkParams::mainnet().counts_day(day) {
            NetworkParams::mainnet()
        } else {
            NetworkParams::mainnet_2()
        };
        let path = dir.join("node").join("cycles").join(format!("{day}.json"));
        let rec: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).expect("the cycle file")).unwrap();
        let kind = match rec["history_kind"].as_str() {
            Some("FULL_CHECK") => HistoryKind::FullCheck,
            Some("NETWORK_AGREED") => HistoryKind::NetworkAgreed,
            other => panic!("day {day}: history kind {other:?} is never worked out again"),
        };
        let started = Instant::now();
        let prepared = past_input_from(&store, day, kind, node_api::UPDATE_BY_UNIX)
            .unwrap_or_else(|e| panic!("day {day}: the input: {e:?}"));
        let read = started.elapsed();
        let cycle = recompute(&prepared, &net).unwrap_or_else(|e| panic!("day {day}: {e}"));
        let (root, history_root, history_count) =
            (hex(&cycle.cycle_root), hex(&cycle.history.root), cycle.history.count);
        let events = cycle.records.delegation_events.as_ref().map(|e| e.len());
        println!(
            "day {day} ({kind:?}, chain {}): cycle root {root}, history {history_root} / {history_count}, \
             delegation events {events:?}, input read in {read:?}, all in {:?}",
            net.chain,
            started.elapsed()
        );
        assert_eq!(Some(root.as_str()), rec["cycle_root"].as_str(), "day {day}: the cycle root");
        assert_eq!(Some(history_root.as_str()), rec["history_root"].as_str(), "day {day}: the history root");
        assert_eq!(Some(history_count), rec["history_count"].as_u64(), "day {day}: the history count");
        assert!(events.is_some(), "day {day}: the chain's delegation events are kept");
        // B_(N-1) and the history through it, against the node's own record
        // of the day before (the cycle root doesn't commit them, the
        // chain's actor window reads B_(N-1)).
        let prev_path = dir.join("node").join("cycles").join(format!("{}.json", day - 1));
        let prev: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&prev_path).expect("the day before's cycle file")).unwrap();
        let b = prepared.previous_cutoff.as_ref().expect("B_(N-1)");
        assert_eq!(Some(b.number), prev["header"]["cutoff_number"].as_u64(), "day {day}: B_(N-1)'s number");
        assert_eq!(Some(hex(&b.hash).as_str()), prev["header"]["cutoff_hash"].as_str(), "day {day}: B_(N-1)'s hash");
        assert_eq!(cycle.diagnostics.prev_cutoff_number, b.number, "day {day}: the actor window's start");
        let ph = cycle.prev_history.as_ref().expect("the history through B_(N-1)");
        assert_eq!(Some(hex(&ph.root).as_str()), prev["history_root"].as_str(), "day {day}: the history before");
        assert_eq!(Some(ph.count), prev["history_count"].as_u64(), "day {day}: its count");
    }
}
