//! Gate 2 for working past TDH days out again (rc.21's backfill): each
//! day's change, pair and actor lists, as the backfill derives them from a
//! copy of a node's data. A separate Python implementation can replay
//! these inputs against the same delegation logs. This test
//! writes what both sides need; `compare.py` beside the output runs the
//! reference and compares byte for byte.
//!
//! Ignored by default. `TDH_PROOF_DIR` names the copy (its `eth/store/` and
//! `node/cycles/`, opened as gate 1 opens them), `TDH_PROOF_DAYS` the days,
//! in order from the chain's first (20770-20773 when unset), and
//! `GATE2_OUT` a folder that doesn't exist yet. Never point it at a live
//! node's data folder: opening the store takes its lock.

use std::path::PathBuf;
use std::sync::Arc;

use chain_node::engine::daily::days::OwnDays;
use chain_node::engine::daily::Daily as _;
use eth::Store;
use node_api::ports::ChainDays as _;
use node_api::types::HistoryKind;
use node_api::NetworkParams;
use node_compute::recompute;
use node_compute::source::past_input_from;
use serde_json::{json, Value};

fn hex(b: &[u8]) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

#[test]
#[ignore = "needs TDH_PROOF_DIR and GATE2_OUT"]
fn dump_the_backfills_lists_and_their_input() {
    let dir = PathBuf::from(std::env::var("TDH_PROOF_DIR").expect("TDH_PROOF_DIR"));
    let out = PathBuf::from(std::env::var("GATE2_OUT").expect("GATE2_OUT"));
    assert!(!out.exists(), "GATE2_OUT must name a folder that doesn't exist yet");
    std::fs::create_dir_all(&out).unwrap();
    let days: Vec<u32> = std::env::var("TDH_PROOF_DAYS").map_or_else(
        |_| vec![20_770, 20_771, 20_772, 20_773],
        |v| v.split(',').map(|d| d.trim().parse().expect("a day number")).collect(),
    );
    let store = Store::open(&dir.join("eth").join("store")).expect("the store copy opens");
    // The backfill's own write, into a folder of its own whose first day is
    // the chain's: the first day's change list is empty, as on the chain.
    let own = Arc::new(OwnDays::open(out.join("own-days"), days[0]).unwrap());
    let feed = node::chain_days::Feed::to_own_days(own.clone(), || None).unwrap();
    let mut delegation = None;
    let mut last_cutoff = 0;
    for &day in &days {
        let net = if NetworkParams::mainnet().counts_day(day) {
            NetworkParams::mainnet()
        } else {
            NetworkParams::mainnet_2()
        };
        let path = dir.join("node").join("cycles").join(format!("{day}.json"));
        let rec: Value = serde_json::from_slice(&std::fs::read(&path).expect("the cycle file")).unwrap();
        let kind = match rec["history_kind"].as_str() {
            Some("FULL_CHECK") => HistoryKind::FullCheck,
            Some("NETWORK_AGREED") => HistoryKind::NetworkAgreed,
            other => panic!("day {day}: history kind {other:?} is never worked out again"),
        };
        let prepared = past_input_from(&store, day, kind, node_api::UPDATE_BY_UNIX)
            .unwrap_or_else(|e| panic!("day {day}: the input: {e:?}"));
        let cycle = recompute(&prepared, &net).unwrap_or_else(|e| panic!("day {day}: {e}"));
        drop(prepared);
        assert_eq!(rec["cycle_root"].as_str(), Some(hex(&cycle.cycle_root).as_str()), "day {day}: gate 1's root");
        assert!(matches!(feed.computed_again(&cycle, net.sinks()), Ok(true)), "day {day}: written");
        let d = own.day(day).expect("the day written");
        let reg = &cycle.records.registry;
        let addr = |a: &tdh_core::types::Address| hex(&a.0);
        assert!(delegation.is_none_or(|x| x == reg.delegation), "one delegation contract");
        delegation = Some(reg.delegation);
        last_cutoff = last_cutoff.max(cycle.header.cutoff_number);
        let l = &d.lists;
        let item = &d.item;
        let dump = json!({
            "day": day,
            "prevCutoff": cycle.diagnostics.prev_cutoff_number,
            "cutoff": cycle.header.cutoff_number,
            "cutoffTimestamp": cycle.header.cutoff_timestamp,
            "registry": {
                "delegation": addr(&reg.delegation),
                "consolidation_use_case": reg.consolidation_use_case.to_string(),
                "consolidation_collections": reg.consolidation_collections.iter().map(addr).collect::<Vec<_>>(),
                "sinks": reg.sinks.iter().map(addr).collect::<Vec<_>>(),
            },
            "item": {
                "walletRoot": hex(&item.wallet_root), "walletCount": item.wallet_count,
                "changesRoot": hex(&item.changes_root), "changesCount": item.changes_count,
                "pairsRoot": hex(&item.pairs_root), "pairsCount": item.pairs_count,
                "actorsRoot": hex(&item.actors_root), "actorsCount": item.actors_count,
            },
            "leaves": l.leaves.iter().map(|x| json!([hex(&x.wallet), hex(&x.cid), x.wallet_count])).collect::<Vec<_>>(),
            "changes": l.changes.iter().map(|a| hex(a)).collect::<Vec<_>>(),
            "pairs": l.pairs.iter().map(|(a, b)| json!([hex(a), hex(b)])).collect::<Vec<_>>(),
            "actors": l.actors.iter().map(|a| json!({
                "wallet": hex(&a.wallet),
                "registrations": a.registrations,
                "registeredTo": a.registered_to.iter().map(|x| hex(x)).collect::<Vec<_>>(),
                "revokedFrom": a.revoked_from.iter().map(|x| hex(x)).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        std::fs::write(out.join(format!("{day}.json")), serde_json::to_vec(&dump).unwrap()).unwrap();
        eprintln!(
            "day {day}: written, {} actors, {} pairs, {} changes",
            l.actors.len(),
            l.pairs.len(),
            l.changes.len()
        );
    }
    // Every delegation-contract log through the last day's cutoff, in the
    // shape of an Ethereum JSON-RPC log, with its block's header timestamp.
    let delegation = delegation.expect("a day");
    let first = store.first_block().expect("a store with blocks");
    let mut logs = Vec::new();
    let mut stamps = serde_json::Map::new();
    for l in store.logs(first, last_cutoff).expect("the store's logs") {
        if l.address.as_slice() != delegation.0.as_slice() {
            continue;
        }
        stamps.insert(l.block_number.to_string(), json!(l.block_timestamp));
        logs.push(json!({
            "address": hex(l.address.as_slice()),
            "topics": l.topics.iter().map(|t| hex(t.as_slice())).collect::<Vec<_>>(),
            "data": hex(&l.data),
            "blockNumber": format!("{:#x}", l.block_number),
            "transactionIndex": format!("{:#x}", l.tx_index),
            "logIndex": format!("{:#x}", l.log_index),
            "blockHash": hex(l.block_hash.as_slice()),
            "transactionHash": hex(l.tx_hash.as_slice()),
        }));
    }
    eprintln!("{} delegation logs through block {last_cutoff}", logs.len());
    std::fs::write(out.join("logs.json"), serde_json::to_vec(&json!({ "logs": logs, "timestamps": stamps })).unwrap())
        .unwrap();
}
