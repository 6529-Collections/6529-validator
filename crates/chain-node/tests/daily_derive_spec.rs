//! P61's own vector for a TDH day's pair and actor lists, 5.tdhDayLists
//! (the network -v1 draft A, tdh_lists.day_lists; vectors/spec/
//! p61-5.7-tdh-day-lists.json): its 11 cases replayed through the bridge,
//! every list, leaf, root and count compared. The sub-delegation case
//! decodes its raw logs with tdh-core first. Each invalid day, the timestamp
//! rule over unkept events among them (5.7), gives no day.

use chain_exec::tdh;
use chain_node::engine::daily::derive::{own_day, Computed, DeriveError, Prev};
use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
use serde_json::Value;
use std::collections::BTreeMap;
use tdh_core::bignum::U256;
use tdh_core::consolidation::{DelegationEvent, EventKind};
use tdh_core::decode::{decode_logs, Log};
use tdh_core::registry::Registry;
use tdh_core::snapshot::{compute, CycleInput};
use tdh_core::types::Address;

fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("hex").strip_prefix("0x").expect("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn addr(v: &Value) -> [u8; 20] {
    bytes(v).try_into().expect("20 bytes")
}

fn b32(v: &Value) -> [u8; 32] {
    bytes(v).try_into().expect("32 bytes")
}

fn hex_u64(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().expect("hex").strip_prefix("0x").expect("0x"), 16).expect("u64")
}

/// A uint256: a JSON number, or the digits [`spec`] quoted for one too
/// large for serde_json's numbers (the vector's 2^255 + 999).
fn u256(v: &Value) -> U256 {
    match v {
        Value::String(s) => U256::from_dec_str(s).expect("uint256"),
        _ => U256::from_u128(v.as_u64().expect("a small uint").into()),
    }
}

/// The file's text with each integer of more than 19 digits quoted, so it
/// reaches the test whole rather than as a float.
fn quote_long_integers(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        let after_colon = i > 0 && (b[i - 1] == b' ' || b[i - 1] == b':');
        if b[i].is_ascii_digit() && after_colon {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            let digits = &text[start..i];
            if digits.len() > 19 {
                out.push('"');
                out.push_str(digits);
                out.push('"');
            } else {
                out.push_str(digits);
            }
            continue;
        }
        out.push(b[i] as char);
        i += 1;
    }
    out
}

fn event(e: &Value) -> DelegationEvent {
    let n = |k: &str| e[k].as_u64().unwrap();
    DelegationEvent {
        position: (n("block"), n("txIndex"), n("logIndex")),
        kind: if e["kind"] == "REGISTER" { EventKind::Register } else { EventKind::Revoke },
        w1: Address(addr(&e["w1"])),
        w2: Address(addr(&e["w2"])),
        collection: Address(addr(&e["collection"])),
        use_case: u256(&e["useCase"]),
        timestamp: e["timestamp"].as_u64(),
    }
}

fn spec() -> Value {
    let path = format!("{}/vectors/spec/p61-5.7-tdh-day-lists.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).expect("vector file");
    let v: Value = serde_json::from_str(&quote_long_integers(&text)).expect("json");
    v["tdhDayLists"].clone()
}

/// A day the daily path computed with no transfers, under the case's
/// cutoff: the derivation reads the header's cutoff and nothing of its TDH.
fn day(
    reg: &Registry,
    d: &Value,
    events: &[DelegationEvent],
    prev: Prev<'_>,
) -> Result<chain_node::engine::daily::OwnDay, DeriveError> {
    let n = |k: &str| d[k].as_u64().unwrap();
    let input =
        CycleInput { cutoff_block: n("cutoff"), cutoff_timestamp: n("cutoffTimestamp"), ..CycleInput::default() };
    let out = compute(&input, reg).expect("tdh-core");
    let export = build_export(&out, reg, Sinks::Kept).expect("export");
    let rule = rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
    let header = CycleHeader::new(20_771, rule, (n("cutoff"), [1; 32], n("cutoffTimestamp")), &export).expect("header");
    own_day(&Computed { header: &header, export: &export, events, registry: reg, prev_cutoff: n("prevCutoff") }, prev)
}

#[test]
fn p61_5_tdh_day_lists_vector() {
    let v = spec();
    let reg = Registry::v1_0();
    let r = &v["registry"];
    assert_eq!(u256(&r["consolidation_use_case"]), reg.consolidation_use_case);
    let collections: Vec<[u8; 20]> = r["consolidation_collections"].as_array().unwrap().iter().map(addr).collect();
    assert_eq!(collections, reg.consolidation_collections.iter().map(|a| a.0).collect::<Vec<_>>());
    let sinks: Vec<[u8; 20]> = r["sinks"].as_array().unwrap().iter().map(addr).collect();
    assert_eq!(sinks, reg.sinks.iter().map(|a| a.0).collect::<Vec<_>>());
    assert_eq!(v["maxActorList"].as_u64(), Some(tdh::MAX_ACTOR_LIST as u64));
    let mut seen = Vec::new();
    for case in v["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        seen.push(id.to_string());
        for (i, d) in case["days"].as_array().unwrap().iter().enumerate() {
            let events: Vec<DelegationEvent> = d["events"].as_array().unwrap().iter().map(event).collect();
            if let Some(logs) = case.get("logs") {
                // 6.1's decoding of the raw logs gives the case's events.
                let stamps: BTreeMap<u64, u64> = case["timestamps"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|t| (t["block"].as_u64().unwrap(), t["timestamp"].as_u64().unwrap()))
                    .collect();
                let logs: Vec<Log> = logs
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|l| Log {
                        address: Address(addr(&l["address"])),
                        topics: l["topics"].as_array().unwrap().iter().map(b32).collect(),
                        data: bytes(&l["data"]),
                        block: hex_u64(&l["blockNumber"]),
                        tx_index: hex_u64(&l["transactionIndex"]),
                        log_index: hex_u64(&l["logIndex"]),
                        tx_hash: [0; 32],
                        removed: false,
                    })
                    .collect();
                let n = |k: &str| d[k].as_u64().unwrap();
                let decoded = decode_logs(&logs, &stamps, n("cutoff"), n("cutoffTimestamp"), &reg).expect("decoded");
                let pos =
                    |e: &DelegationEvent| (e.position, e.w1.0, e.w2.0, e.kind == EventKind::Register, e.timestamp);
                assert_eq!(
                    decoded.events.iter().map(pos).collect::<Vec<_>>(),
                    events.iter().map(pos).collect::<Vec<_>>(),
                    "{id}: the raw logs decode to the case's events, w1 the delegator"
                );
            }
            let prev_leaves: Option<Vec<tdh::TdhLeaf>> = d.get("prevLeaves").and_then(|p| p.as_array()).map(|p| {
                p.iter()
                    .map(|l| tdh::TdhLeaf {
                        wallet: addr(&l["wallet"]),
                        cid: b32(&l["cid"]),
                        wallet_count: l["walletCount"].as_u64().unwrap() as u8,
                        ..tdh::TdhLeaf::default()
                    })
                    .collect()
            });
            let prev = prev_leaves.as_deref().map_or(Prev::FirstDay, Prev::Day);
            let got = day(&reg, d, &events, prev);
            if let Some(why) = d.get("invalid") {
                assert!(matches!(got, Err(DeriveError::Input(_))), "{id} day {i} ({why}): {got:?}");
                continue;
            }
            let got = got.unwrap_or_else(|e| panic!("{id} day {i}: {e}"));
            let l = &got.lists;
            let want_pairs: Vec<([u8; 20], [u8; 20])> =
                d["pairs"].as_array().unwrap().iter().map(|p| (addr(&p["lo"]), addr(&p["hi"]))).collect();
            assert_eq!(l.pairs, want_pairs, "{id} day {i}: pairs");
            for (p, want) in l.pairs.iter().zip(d["pairs"].as_array().unwrap()) {
                assert_eq!(tdh::pair_leaf(&p.0, &p.1), b32(&want["leaf"]), "{id}: pair leaf");
            }
            assert_eq!(got.item.pairs_root, b32(&d["pairsRoot"]), "{id} day {i}: pairsRoot");
            assert_eq!(u64::from(got.item.pairs_count), d["pairsCount"].as_u64().unwrap(), "{id}: pairsCount");
            let want_actors = d["actors"].as_array().unwrap();
            assert_eq!(l.actors.len(), want_actors.len(), "{id} day {i}: actors");
            for (a, want) in l.actors.iter().zip(want_actors) {
                assert_eq!(a.wallet, addr(&want["wallet"]), "{id}: actor");
                assert_eq!(u64::from(a.registrations), want["registrations"].as_u64().unwrap(), "{id}: registrations");
                let list = |k: &str| want[k].as_array().unwrap().iter().map(addr).collect::<Vec<_>>();
                assert_eq!(a.registered_to, list("registeredTo"), "{id}: registeredTo");
                assert_eq!(a.revoked_from, list("revokedFrom"), "{id}: revokedFrom");
                assert_eq!(tdh::address_list_ce(&a.registered_to), bytes(&want["registeredToCe"]), "{id}: CE");
                assert_eq!(tdh::address_list_ce(&a.revoked_from), bytes(&want["revokedFromCe"]), "{id}: CE");
                assert_eq!(a.hash(), b32(&want["leaf"]), "{id}: actor leaf");
            }
            assert_eq!(got.item.actors_root, b32(&d["actorsRoot"]), "{id} day {i}: actorsRoot");
            assert_eq!(u64::from(got.item.actors_count), d["actorsCount"].as_u64().unwrap(), "{id}: actorsCount");
            if let Some(changes) = d.get("changesRoot") {
                assert_eq!(got.item.changes_root, b32(changes), "{id}: changesRoot");
                assert_eq!(
                    u64::from(got.item.changes_count),
                    d["changesCount"].as_u64().unwrap(),
                    "{id}: changesCount"
                );
            }
        }
    }
    assert_eq!(seen.len(), 11, "the vector's 11 cases: {seen:?}");
}
