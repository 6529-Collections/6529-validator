//! CHAIN-SPEC 3.6, the switch to $6529, chain-tx's parts, against the
//! spec's vectors: the switch entry (rule version 2,
//! three keys) and its leaf, root, file and clock, and a value entry before
//! it; transactions across the switch (steps 1-8 under the rule set before
//! and after it: 0x0108 for a rule version not in force, 0x010D for an
//! asset or FEE budget other than the currency); and section 8's limited
//! key, whose FEE budget must name the currency in force at its slot.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, check_window, verify_signature};
use chain_tx::hash::{hex, unhex, unhex32, B32};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::ops::Op;
use chain_tx::params::Param;
use chain_tx::schedule::{encode_schedule_file, schedule_root, Entry, Schedule};
use chain_tx::sig::Native;
use chain_tx::{consensus, Rules, TxHeader};
use serde_json::Value;

const NID: B32 = NETWORK_ID_VALIDATOR_2;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn b32(v: &Value) -> B32 {
    unhex32(s(v)).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn code(v: &Value) -> u16 {
    u16::from_str_radix(s(v).trim_start_matches("0x"), 16).unwrap()
}

fn entry(e: &Value) -> Entry {
    let params: Vec<Param> =
        e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect();
    Entry {
        rule_version: n(&e["ruleVersion"]) as u32,
        params,
        params_hash: b32(&e["paramsHash"]),
        activation_slot: n(&e["activationSlot"]),
        activation_time_ms: n(&e["activationTimeMs"]),
        program_ids_root: b32(&e["programIdsRoot"]),
    }
}

fn entries(v: &Value) -> Vec<Entry> {
    v.as_array().unwrap().iter().map(entry).collect()
}

/// Rule set L's entry 0 (appendix A), as the [L] invalid schedules carry
/// it: 103 keys, move 4's 0x090A and 0x090B among them.
fn entry_0_l(v: &Value) -> Entry {
    let c = v["3"]["invalidSchedules"].as_array().unwrap().iter().find(|c| s(&c["name"]).starts_with("[L] ")).unwrap();
    let e = entry(&c["entries"][0]);
    assert_eq!(e.params.len(), 103);
    e
}

#[test]
fn the_switch_entry() {
    let v = vectors();
    let x = &v["3"]["switchEntry"];
    let e0 = entry(&v["3"]["entry0"]["entry"]);
    let sw = entry(&x["entry"]);
    // Rule version 2 and its three keys (3.6).
    assert_eq!(sw.rule_version, 2);
    assert_eq!(sw.params.iter().map(|p| p.0).collect::<Vec<_>>(), [0x0601, 0x0902, 0x0909]);
    assert_eq!(hex(&chain_tx::params::encode_params(&sw.params)), s(&x["paramsCe"]));
    assert_eq!(hex(&sw.leaf()), s(&x["leaf"]));
    let both = vec![e0.clone(), sw.clone()];
    assert_eq!(hex(&schedule_root(&both)), s(&x["rootAfter"]));
    assert_eq!(hex(&encode_schedule_file(&both).unwrap()), s(&x["scheduleFile"]));
    let sched = Schedule::new(both, NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    // What it changes, and nothing else.
    let (before, after) = (sched.rules(0).unwrap(), sched.rules(1).unwrap());
    let ch = &x["changed"];
    assert_eq!(
        (before.currency_asset, after.currency_asset),
        (b32(&ch["currencyAsset"]["before"]), b32(&ch["currencyAsset"]["after"]))
    );
    assert_eq!(after.currency_asset, ids::asset_6529());
    assert_eq!(
        (u64::from(before.issuance_start_day), u64::from(after.issuance_start_day)),
        (n(&ch["issuanceStartDay"]["before"]), n(&ch["issuanceStartDay"]["after"]))
    );
    assert_eq!(
        (u64::from(before.min_tx_rule_version), u64::from(after.min_tx_rule_version)),
        (n(&ch["minTxRuleVersion"]["before"]), n(&ch["minTxRuleVersion"]["after"]))
    );
    let same = Rules {
        version: 1,
        currency_asset: before.currency_asset,
        issuance_start_day: before.issuance_start_day,
        min_tx_rule_version: 1,
        ..after.clone()
    };
    assert_eq!(&same, before, "no other value changes");
    // The clock across it.
    for c in x["clock"].as_array().unwrap() {
        let slot = n(&c["slot"]);
        let i = sched.index_at(slot).unwrap();
        assert_eq!(sched.slot_start_ms(slot), Some(n(&c["startMs"])), "slot {slot}");
        assert_eq!(sched.cycle_day(slot), Some(n(&c["cycleDay"])), "slot {slot}");
        assert_eq!(u64::from(sched.entries()[i].rule_version), n(&c["ruleVersion"]), "slot {slot}");
        assert_eq!(sched.rules_at(slot).unwrap().currency_asset, b32(&c["currencyAsset"]), "slot {slot}");
    }
    // A value entry before the switch: the switch keeps every value, so
    // the entry's change carries over, and issuanceStartDay moves with the
    // switch alone.
    let a = &x["afterValueEntry"];
    let es = entries(&a["entries"]);
    assert_eq!(hex(&encode_schedule_file(&es).unwrap()), s(&a["scheduleFile"]));
    for (i, root) in a["roots"].as_array().unwrap().iter().enumerate() {
        assert_eq!(hex(&schedule_root(&es[..i + 2])), s(root), "root {i}");
    }
    assert_eq!(es[2].activation_slot, n(&a["switchSlot"]));
    let sched = Schedule::new(es.clone(), NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    let days: Vec<u64> = (0..3).map(|i| u64::from(sched.rules(i).unwrap().issuance_start_day)).collect();
    assert_eq!(days, a["issuanceStartDay"].as_array().unwrap().iter().map(n).collect::<Vec<_>>());
    let changed: Vec<u16> = es[1].params.iter().map(|p| p.0).collect();
    for k in changed {
        assert_eq!(sched.rules(2).unwrap().param(k), sched.rules(1).unwrap().param(k), "key 0x{k:04X} carries over");
    }
}

/// The rule sets 3.6's admission vectors judge under: rule set L's entry 0
/// and the switch entry, before it and from it.
fn before_and_after(v: &Value) -> (Rules, Rules) {
    let sw = entry(&v["3"]["switchEntry"]["entry"]);
    let sched = Schedule::new_l(vec![entry_0_l(v), sw], NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    (sched.rules(0).unwrap().clone(), sched.rules(1).unwrap().clone())
}

#[test]
fn transactions_across_the_switch() {
    let v = vectors();
    let (before, after) = before_and_after(&v);
    assert_eq!((before.version, after.version), (1, 2));
    assert_eq!((after.min_tx_rule_version, after.currency_asset), (2, ids::asset_6529()));
    let cases = v["3"]["switchAdmission"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let mut wrong = Vec::new();
    for c in cases {
        let name = s(&c["name"]);
        let rules = match s(&c["ruleSet"]) {
            "before" => &before,
            "after" => &after,
            other => panic!("{name}: rule set {other}"),
        };
        let raw = bytes(&c["signedTx"]);
        let judged = admit(&raw, rules).and_then(|a| {
            check_window(&a.tx.header, n(&c["tauMs"]))?;
            verify_signature(&a, None, &Native)?;
            Ok(a)
        });
        let got = match &judged {
            Ok(a) => {
                assert_eq!(a.tx_id, b32(&c["txId"]), "{name}");
                (codes::OK, 0)
            }
            Err(e) => (e.code, e.detail),
        };
        if got != (code(&c["expect"]), n(&c["detail"]) as u32) {
            wrong.push(format!("{name}: got {:04X}/{:08X}", got.0, got.1));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn a_limited_key_names_the_currency_at_its_slot() {
    // Section 8's authorization (8.1, check 3): its limited key is a grant
    // whose FEE budget must name the currency in force at the item's slot.
    // At the switch's slot, one in $fake6529 fails 0x010D naming field 8
    // and the grant's own field 8; one in $6529 passes. A slot earlier,
    // the other way round. chain-tx's part is the grant's own check
    // (`Op::check` under the slot's rule set); the item's detail, the
    // grant's field placed under the item's field 8, is chain-exec's
    // (consensus::auth's check 3), and its test is the authority for it.
    // `check` below builds that detail the same way only to compare with
    // the vector.
    let v = vectors();
    let x = &v["3"]["switchAuthorizations"];
    let sched = Schedule::new_l(entries(&x["entries"]), NID);
    assert_eq!(sched.check(), Vec::<String>::new());
    let slot = n(&x["slot"]);
    let check = |item: &Value, s: u64| -> Result<(), Reject> {
        let a = consensus::decode_auth_item(&bytes(item)).unwrap();
        let g = a.limited_key.expect("a limited key");
        let header = TxHeader { not_before: sched.slot_start_ms(s).unwrap(), ..TxHeader::default() };
        Op::CapabilityGrant(g)
            .check(&header, sched.rules_at(s).unwrap())
            .map_err(|r| Reject::field(r.code, 8, r.detail >> 16))
    };
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    let (fake, real) = (&cases[0], &cases[1]);
    let want = (n(&fake["refusal"]["code"]) as u16, n(&fake["refusal"]["detail"]) as u32);
    assert_eq!(check(&fake["item"], slot).map_err(|r| (r.code, r.detail)), Err(want));
    assert_eq!(want.0, codes::FIELD_RULE);
    assert!(real["refusal"].is_null());
    assert_eq!(check(&real["item"], slot), Ok(()));
    assert_eq!(check(&fake["item"], slot - 1), Ok(()), "before the switch, $fake6529");
    assert_eq!(check(&real["item"], slot - 1).map(|_| ()).map_err(|r| r.code), Err(codes::FIELD_RULE));
}
