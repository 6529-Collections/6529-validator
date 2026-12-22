//! Check the bridge's pair and actor lists against TDH v1.4.
//! `vectors/tdh-day/make_pairs_actors.py` used an external `tdh_v1.py`
//! (`kept_events` and `consolidation_pairs`) and P61 section 5.3 to create
//! `vectors/tdh-day/pairs-actors.json`. The file covers 200 random days,
//! including refusals. This test needs only the file and compares every
//! entry in order.

use chain_node::engine::daily::derive::{actor_list, pair_list};
use serde_json::Value;
use tdh_core::bignum::U256;
use tdh_core::consolidation::{kept_events, DelegationEvent, EventKind};
use tdh_core::registry::Registry;
use tdh_core::types::Address;

fn addr(v: &Value) -> [u8; 20] {
    let s = v.as_str().expect("address").strip_prefix("0x").expect("0x");
    let b: Vec<u8> = (0..40).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect();
    b.try_into().expect("20 bytes")
}

fn addrs(v: &Value) -> Vec<[u8; 20]> {
    v.as_array().expect("list").iter().map(addr).collect()
}

#[test]
fn pairs_and_actors_match_tdh_v1_4s_python_reference() {
    let path = format!("{}/vectors/tdh-day/pairs-actors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json");
    let reg = Registry::v1_0();
    let p = &v["params"];
    assert_eq!(U256::from_u128(p["consolidationUseCase"].as_u64().unwrap().into()), reg.consolidation_use_case);
    assert_eq!(
        addrs(&p["consolidationCollections"]),
        reg.consolidation_collections.iter().map(|a| a.0).collect::<Vec<_>>()
    );
    assert_eq!(addrs(&p["sinks"]), reg.sinks.iter().map(|a| a.0).collect::<Vec<_>>());
    let (mut valid, mut refused, mut pairs_seen, mut actors_seen, mut cut) = (0, 0, 0, 0, 0);
    for (n, day) in v["days"].as_array().unwrap().iter().enumerate() {
        let num = |k: &str| day[k].as_u64().unwrap();
        let (prev, cutoff, ts) = (num("prevCutoff"), num("cutoff"), num("cutoffTimestamp"));
        let events: Vec<DelegationEvent> = day["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| DelegationEvent {
                position: (e["block"].as_u64().unwrap(), e["tx"].as_u64().unwrap(), e["log"].as_u64().unwrap()),
                kind: if e["kind"] == "REGISTER" { EventKind::Register } else { EventKind::Revoke },
                w1: Address(addr(&e["w1"])),
                w2: Address(addr(&e["w2"])),
                collection: Address(addr(&e["collection"])),
                use_case: U256::from_u128(e["useCase"].as_u64().unwrap().into()),
                timestamp: Some(e["timestamp"].as_u64().unwrap()),
            })
            .collect();
        let kept = kept_events(&events, &reg, cutoff, ts);
        if day.get("invalid").is_some() {
            assert!(kept.is_err(), "day {n}: the reference refuses it ({}), so must the bridge", day["invalid"]);
            refused += 1;
            continue;
        }
        let kept = kept.unwrap_or_else(|e| panic!("day {n}: {e}"));
        valid += 1;
        let pairs = pair_list(&kept);
        let want: Vec<([u8; 20], [u8; 20])> =
            day["pairs"].as_array().unwrap().iter().map(|p| (addr(&p[0]), addr(&p[1]))).collect();
        assert_eq!(pairs, want, "day {n}: pairs");
        let actors = actor_list(&kept, prev, cutoff).unwrap();
        let want = day["actors"].as_array().unwrap();
        assert_eq!(actors.len(), want.len(), "day {n}: actors");
        for (ours, theirs) in actors.iter().zip(want) {
            assert_eq!(ours.wallet, addr(&theirs["address"]), "day {n}");
            assert_eq!(u64::from(ours.registrations), theirs["registrations"].as_u64().unwrap(), "day {n}");
            assert_eq!(ours.registered_to, addrs(&theirs["registeredTo"]), "day {n}");
            assert_eq!(ours.revoked_from, addrs(&theirs["revokedFrom"]), "day {n}");
            cut += usize::from(ours.registrations > 16);
        }
        pairs_seen += pairs.len();
        actors_seen += actors.len();
    }
    assert!(valid > 150 && refused > 5, "{valid} valid days, {refused} refused");
    assert!(
        pairs_seen > 100 && actors_seen > 300 && cut > 3,
        "{pairs_seen} pairs, {actors_seen} actors, {cut} cut to 16"
    );
}
