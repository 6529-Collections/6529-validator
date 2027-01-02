//! Compare synthetic schedule and transaction encodings with a second implementation.
//! Set RULE19_WIRE_OUT to a new file to save a reference input for replay_wire.py.
//! These fields exercise the encoders. They do not authorize any transactions.
#![cfg(feature = "test-clock")]

use chain_tx::{
    devnet::ROWS,
    hash::{hex, keccak256},
    rules::{Rules, DAY_MS},
    schedule::{
        decode_schedule_file, encode_schedule_file, rule_entry, schedule_root, with_eth_start, Entry, Schedule,
        TEST_ETH_START,
    },
    schema::{devnet_registry, Reader, Registry, Ty, Value},
    versions::{self, Definition},
};
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

const NET: [u8; 32] = [7; 32];

fn descriptor(t: &Ty) -> Json {
    match t {
        Ty::Uint(n) => json!(["uint", n]),
        Ty::Int(n) => json!(["int", n]),
        Ty::Bool => json!(["bool"]),
        Ty::Address => json!(["address"]),
        Ty::BytesN(n) => json!(["bytesN", n]),
        Ty::Bytes(n) => json!(["bytes", n]),
        Ty::Str(n) => json!(["string", n]),
        Ty::List(e, n) => json!(["list", descriptor(e), n]),
        Ty::Set(e, n) => json!(["set", descriptor(e), n]),
        Ty::Opt(e) => json!(["optional", descriptor(e)]),
        Ty::Struct(s) => json!(["struct", s]),
    }
}

fn sample(r: &Registry, t: &Ty, seed: u8) -> Value {
    match t {
        Ty::Uint(_) => Value::Uint(u128::from(seed)),
        Ty::Int(_) => Value::Int(-i128::from(seed)),
        Ty::Bool => Value::Bool(seed != 0),
        Ty::Address => Value::Bytes(vec![seed; 20]),
        Ty::BytesN(n) => Value::Bytes(vec![seed; usize::from(*n)]),
        Ty::Bytes(n) => Value::Bytes(vec![seed; usize::from(seed).min(*n as usize)]),
        Ty::Str(n) => Value::Str("A".repeat(usize::from(seed).min(*n as usize))),
        Ty::List(e, n) | Ty::Set(e, n) => {
            Value::List(if seed > 0 && *n > 0 { vec![sample(r, e, seed)] } else { vec![] })
        }
        Ty::Opt(e) => sample(r, e, seed),
        Ty::Struct(s) => Value::Struct(r.fields(s).unwrap().iter().map(|(_, e)| sample(r, e, seed)).collect()),
    }
}

fn messages(r: &Registry, name: &'static str) -> Json {
    let t = Ty::Struct(name);
    let examples = [0, 1, 3].map(|seed| {
        let v = sample(r, &t, seed);
        let bytes = r.encode_vec(&t, &v).unwrap();
        let mut reader = Reader::new(&bytes);
        assert_eq!(r.decode(&t, &mut reader).unwrap(), v);
        reader.finish().unwrap();
        json!({"seed": seed, "bytes": hex(&bytes), "hash": hex(&r.hash_struct(name, &v).unwrap())})
    });
    json!({"type": r.encode_type(name), "typeHash": hex(&r.type_hash(name)), "examples": examples})
}

fn operations(before: &Rules, active: &Rules, switched: &Rules) -> Json {
    let r = devnet_registry();
    let mut pending = BTreeSet::new();
    let mut types = BTreeMap::new();
    let mut samples = BTreeMap::new();
    let mut ops = BTreeMap::new();
    for row in ROWS {
        assert!(!before.runs(row.code, 1));
        assert!(active.runs(row.code, 1) && switched.runs(row.code, 1));
        let primary = row.primary;
        assert_eq!(r.primary_type(row.code, 1), Some(primary));
        let body = r.fields(primary).unwrap()[1].1.struct_name().unwrap();
        assert_eq!(body, format!("{primary}Body"));
        assert!(ops.insert(format!("{:04x}", row.code), primary).is_none());
        for name in [primary, body] {
            pending.insert(name);
            assert!(samples.insert(name, messages(r, name)).is_none());
        }
    }
    while let Some(name) = pending.pop_first() {
        if types.contains_key(name) {
            continue;
        }
        let mut fields = Vec::new();
        for (key, t) in r.fields(name).unwrap() {
            if let Some(child) = t.struct_name() {
                pending.insert(child);
            }
            fields.push(json!([key, descriptor(t)]));
        }
        types.insert(name, fields);
    }
    assert!(!ops.is_empty());
    json!({"types": types, "ops": ops, "samples": samples})
}

fn schedule() -> Schedule {
    let day = 20_769;
    let mut rows = vec![Entry::new(1, Rules::v1(NET).params(), 0, u64::from(day) * DAY_MS)];
    for version in 2..=18 {
        let next = rule_entry(&Schedule::new(rows.clone(), NET), version, Some(day + version - 1)).unwrap();
        rows.push(with_eth_start(next, &TEST_ETH_START));
    }
    let old = encode_schedule_file(&rows).unwrap();
    assert_eq!(hex(&keccak256(&old)), "0xeedf119d047c92523c434e90e6faa229f8229071f95cfd75cebed747c9355c4d");
    let prior = Schedule::new(rows.clone(), NET);
    assert!(prior.check().is_empty());
    let slot = rows[17].activation_slot + DAY_MS / u64::from(prior.rules(17).unwrap().slot_ms);
    let time = rows[17].activation_time_ms + DAY_MS;
    rows.push(Entry::new(19, Rules::draft_entry(), slot, time));
    assert!(!versions::dormant(19));
    let normal = Schedule::new(rows.clone(), NET);
    // The old rehearsal omits 46 registered joint-rule keys. Only the
    // explicit rehearsal reader can interpret this private file.
    assert_eq!(normal.check(), ["entry 18: 46 registered keys without a value"]);
    let preview = Schedule::rule19_devnet(rows.clone(), NET);
    assert!(preview.check().is_empty());
    let active = preview.rules_at(slot).unwrap();
    let (next_slot, next_time) = chain_tx::schedule::rows_to_switch(&mut rows, DAY_MS / u64::from(active.slot_ms));
    let held = chain_tx::schedule::rules_before_switch(active);
    let mut switched = held.clone();
    switched.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    switched.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    switched.issuance_start_day = (next_time / DAY_MS) as u32;
    switched.currency_asset = chain_tx::ids::asset_6529();
    let before = held.params();
    let delta: Vec<_> = switched.params().into_iter().filter(|p| !before.contains(p)).collect();
    assert_eq!(delta.len(), 3);
    rows.push(Entry::new(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, delta, next_slot, next_time));
    let bytes = encode_schedule_file(&rows).unwrap();
    let carried = Schedule::new(decode_schedule_file(&bytes).unwrap(), NET);
    // Rule 20 adds the storage cap, panel limit, five agreement times and
    // six bridge settings. Rule 21 adds handleMinLevel. The switch keeps it.
    let row20 = 46 + 2 + 5 + 6;
    let missing = [46, row20, row20 + 1, row20 + 1].into_iter().enumerate().map(|(offset, count)| {
        let i = 18 + offset;
        format!("entry {i}: {count} registered keys without a value")
    });
    assert_eq!(carried.check(), missing.collect::<Vec<_>>());
    let next = Schedule::rule19_devnet(decode_schedule_file(&bytes).unwrap(), NET);
    assert!(next.check().is_empty());
    for (schedule, at, expect) in [(&preview, slot, active), (&next, next_slot, &switched)] {
        let actual = schedule.rules_at(at).unwrap();
        assert_eq!(actual.version, expect.version);
        assert_eq!(actual.params(), expect.params());
        assert_eq!(Definition::of(actual), Definition::of(expect));
    }
    assert_eq!(next.rules_at(next_slot), Some(&switched));
    for i in 0..18 {
        assert_eq!(next.rules(i), prior.rules(i));
    }
    next
}

#[test]
fn independent_encoding_inputs() {
    let loaded = schedule();
    let entries = loaded.entries();
    let mut rows = Vec::new();
    for e in entries {
        let slot = e.activation_slot;
        let rules = loaded.rules_at(slot).unwrap();
        assert_eq!(rules.version, e.rule_version);
        if slot > 0 {
            assert_eq!(loaded.rules_at(slot - 1).unwrap().version, rules.version - 1);
        }
        assert_eq!(loaded.rules_at(slot + 1).unwrap().version, rules.version);
        let values: Vec<_> = rules.params().iter().map(|(k, v)| (*k, hex(v))).collect();
        assert!(values.len() <= 256);
        let definition = Definition::of(rules);
        rows.push(json!({
            "digest":hex(&definition.digest()), "keys":values, "ops":definition.ops,
            "root":hex(&schedule_root(loaded.activated(slot))),"leaf":hex(&e.leaf())
        }));
    }
    let shapes = operations(loaded.rules(17).unwrap(), loaded.rules(18).unwrap(), loaded.rules(19).unwrap());
    if let Some(path) = std::env::var_os("RULE19_WIRE_OUT") {
        let out = json!({"wire":hex(&encode_schedule_file(entries).unwrap()),"rows":rows,"shapes":shapes});
        let mut file = std::fs::File::create_new(path).unwrap();
        serde_json::to_writer(&mut file, &out).unwrap();
        writeln!(file).unwrap();
    }
}
