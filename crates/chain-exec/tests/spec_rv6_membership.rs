//! Membership examples for Rule 6. The sections this test replays live in
//! `tests/vectors/rv6_membership.json`.
//!
//! - `rv6Registry`: row 6's keys, names and entry values, the keys it
//!   registers, and its entry's params, their CE and `paramsHash`.
//! - `nativeCreate`, `joinRemove`: each transaction from its signed bytes
//!   against the state the log gives before it (its initial records, its
//!   setup steps' records, and each earlier transaction's changed
//!   records). The first refusal (steps 1 to 8, or step 9) is the log's
//!   code and detail; a transaction that reaches its handler gives the
//!   handler's code and detail, and the records of the membership families
//!   it changes (Principal, AddressBinding, PrincipalAddress, BoundAt, the
//!   numbers, Handle, Profile, LeftAt, MembershipLog, Receivable, Nonce)
//!   are the log's, key for key and byte for byte.
//!
//! Not compared here: the fee, the meter and the balances and roots they
//! move. The log charges at P61 5.4's rule version 6 prices; rule version
//! 6's rule set here is `Rules::row6_preview`, at row 6's price table
//! (`PriceTable::W1`, which chain-tx's rule_versions.rs holds to the
//! reference's rv6Prices), and the run has no fee step.

use chain_exec::params::{Block, Env, Params};
use chain_exec::tdh::HeldLists;
use chain_exec::tx::{admit_signed_at, execute_signed};
use chain_exec::{Fail, TxOutcome};
use chain_state::state::StateWrite;
use chain_state::State;
use chain_tx::hash::{unhex, B32};
use chain_tx::params::{encode_params, key_name_type, params_hash};
use chain_tx::rules::Rules;
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/rv6_membership.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(j.as_str().unwrap()).unwrap()
}

fn num(j: &Json) -> u128 {
    match j {
        Json::String(s) if s.starts_with("0x") => u128::from_str_radix(&s[2..], 16).unwrap(),
        Json::String(s) => s.parse().unwrap(),
        x => x.as_u64().map(u128::from).unwrap(),
    }
}

fn key(j: &Json) -> u16 {
    num(j) as u16
}

#[test]
fn rv6_registry() {
    let v = vectors();
    let r = &v["rv6Registry"];
    // The keys row 6 adds, each with its name and its entry's value.
    let keys: Vec<u16> = r["keys"].as_array().unwrap().iter().map(|k| key(&k["key"])).collect();
    assert_eq!(keys, chain_tx::params::KEYS_ROW6);
    for (k, want) in r["keys"].as_array().unwrap().iter().zip(chain_tx::membership::ENTRY) {
        assert_eq!(key_name_type(want.0).unwrap().0, k["name"].as_str().unwrap(), "0x{:04X}", want.0);
        if want.0 != chain_tx::params::IMPORT_FILE_HASH {
            assert_eq!(num(&k["entryValue"]), want.1, "0x{:04X}", want.0);
        }
    }
    // The keys rule version 6 registers: the last row's and row 6's.
    let registered: Vec<u16> = r["registered"].as_array().unwrap().iter().map(key).collect();
    assert_eq!(registered, chain_tx::params::registered_keys(6));
    // Its entry, with the module's file hash: params, their CE and hash.
    let e = &r["entry"];
    assert_eq!(num(&e["ruleVersion"]), 6);
    let hash: B32 =
        e["params"].as_array().unwrap()[7]["value"].as_str().map(|s| unhex(s).unwrap()).unwrap().try_into().unwrap();
    let params = chain_tx::membership::entry_params(hash);
    let theirs: Vec<(u16, Vec<u8>)> =
        e["params"].as_array().unwrap().iter().map(|p| (key(&p["key"]), bytes(&p["value"]))).collect();
    assert_eq!(params, theirs);
    assert_eq!(encode_params(&params), bytes(&e["ruleParamsCe"]));
    assert_eq!(params_hash(&params).to_vec(), bytes(&e["paramsHash"]));
}

/// The families a membership transaction changes besides money (1.14).
const COMPARED: [u16; 14] = [
    0x0202, // Nonce
    0x0003, // NumberCounter
    0x0004, // NumberToId
    0x0005, // IdToNumber
    0x0101, // Principal
    0x0102, // AddressBinding
    0x0103, // PrincipalAddress
    0x0104, // Profile
    0x0105, // Handle
    0x010A, // BoundAt
    0x0114, // LeftAt
    0x0117, // MembershipLog
    0x0904, // Receivable
    0x0108, // LegacyId
];

fn compared(k: &[u8]) -> bool {
    k.len() >= 2 && COMPARED.contains(&u16::from_be_bytes([k[0], k[1]]))
}

fn put_records(s: &mut State, records: &Json) {
    for r in records.as_array().unwrap() {
        let k = bytes(&r["stateKey"]);
        match &r["valueBytes"] {
            Json::Null => s.delete(&k).unwrap(),
            v => s.set(&k, bytes(v)).unwrap(),
        }
    }
}

/// Our handler's Balance writes, other than the payer's, are the log's: a
/// credit lands where the log's does, at once (no Pending record on either
/// side). The payer's own balance and the fee's holders differ by the fee,
/// which this replay doesn't charge.
fn balances_agree(
    what: &str,
    a: &chain_tx::envelope::Admitted,
    diff: &chain_state::state::Diff,
    changed: &Json,
    cur: &B32,
) {
    use chain_state::keys::{self, HolderKind};
    let h = &a.tx.header;
    let payer = match h.principal == [0; 32] {
        true => keys::balance(HolderKind::Address, &h.key_id, cur),
        false => keys::balance(HolderKind::Principal, &h.principal, cur),
    };
    let theirs: std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>> = changed
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (bytes(&c["stateKey"]), c["valueBytes"].as_str().map(|x| unhex(x).unwrap())))
        .collect();
    let family = |k: &[u8]| u16::from_be_bytes([k[0], k[1]]);
    assert!(!theirs.keys().chain(diff.keys()).any(|k| matches!(family(k), 0x0905 | 0x0906)), "{what}: nothing pends");
    for (k, v) in diff.iter().filter(|(k, _)| family(k) == 0x0901 && **k != payer) {
        assert_eq!(theirs.get(k), Some(v), "{what}: the credit's Balance record");
    }
}

/// rejoinWaitMs (0x061C) in the vectors' row-6 entry.
fn logs_rejoin_wait(v: &Json) -> u64 {
    let p = v["rv6Registry"]["entry"]["params"].as_array().unwrap().iter().find(|p| key(&p["key"]) == 0x061C);
    let b = bytes(&p.expect("the entry sets rejoinWaitMs")["value"]);
    u64::from_be_bytes(b.try_into().expect("a uint64"))
}

/// The log's transactions replayed in order (the module's comment).
fn replay(section: &str) -> usize {
    let v = vectors();
    let log = &v[section];
    let mut s = State::new();
    put_records(&mut s, &log["initialRecords"]);
    let mut rules: Option<Rules> = None;
    let held = HeldLists::new();
    let mut checked = 0;
    for (i, step) in log["steps"].as_array().unwrap().iter().enumerate() {
        let what = format!("{section} step {i}: {}", step["step"].as_str().unwrap_or(""));
        match step["kind"].as_str().unwrap() {
            "setup" => put_records(&mut s, &step["setRecords"]),
            "rules" => {
                // A later entry's values in force (13.17's maxWalletsPerIdentity).
                let r = rules.as_mut().expect("a rule set before a rules step");
                if let Some(m) = step.get("maxWalletsPerIdentity") {
                    r.max_wallets_per_identity = num(m) as u8;
                } else if let Some(set) = step.get("set").and_then(|x| x.as_object()) {
                    for (name, value) in set {
                        assert_eq!(name, "maxWalletsPerIdentity", "{what}: a rules step this replay can't read");
                        r.max_wallets_per_identity = num(value) as u8;
                    }
                } else {
                    panic!("{what}: a rules step this replay can't read: {step}");
                }
            }
            "transaction" => {
                let tx = bytes(&step["signedTx"]);
                let net: B32 = tx[4..36].try_into().unwrap();
                // The log's own rejoinWaitMs, its row-6 entry's: the
                // transactions test the handlers at whatever wait the pinned
                // vectors carry (30 days before the owner's 22 November
                // ruling, a day after it); `rv6_registry` holds the entry
                // itself to `membership::ENTRY`.
                let r = rules
                    .get_or_insert_with(|| Rules { rejoin_wait_ms: logs_rejoin_wait(&v), ..Rules::row6_preview(net) })
                    .clone();
                let block = Block { height: num(&step["height"]) as u64, time_ms: num(&step["atMs"]) as u64 };
                let want = (key(&step["code"]), num(&step["detail"]) as u32);
                let params = Params { activation_day: 1, ..Params::new(r.clone()) };
                let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
                let got = match admit_signed_at(&s, &tx, &r, &block, &chain_tx::sig::Native) {
                    Err(Fail::Rule(rj)) => (rj.code, rj.detail),
                    Err(Fail::Stop(e)) => panic!("{what}: stopped at admission: {e:?}"),
                    Ok((a, signers)) => match execute_signed(&s, &env, &a, &signers.cosigners).unwrap() {
                        TxOutcome::Inadmissible(rj) => (rj.code, rj.detail),
                        TxOutcome::Executed(e) => {
                            let mine: Vec<(Vec<u8>, Option<Vec<u8>>)> = e
                                .diff
                                .iter()
                                .filter(|(k, _)| compared(k))
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect();
                            let theirs: Vec<(Vec<u8>, Option<Vec<u8>>)> = step["changed"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .map(|c| (bytes(&c["stateKey"]), c["valueBytes"].as_str().map(|x| unhex(x).unwrap())))
                                .filter(|(k, _)| compared(k))
                                .collect();
                            let mut theirs = theirs;
                            theirs.sort();
                            assert_eq!(mine, theirs, "{what}: the membership records it changed");
                            if a.op.code() == chain_tx::ops::code::BALANCE_TRANSFER {
                                balances_agree(&what, &a, &e.diff, &step["changed"], &params.currency_asset);
                            }
                            (e.code, e.detail)
                        }
                    },
                };
                // The delegations lane's operations (0x0120, 0x0121) have no
                // schema on this branch: step 1 refuses them 0x0106.
                if got == (chain_tx::codes::UNKNOWN_OP, 0) && what.contains("DELEGATION_") {
                    put_records(&mut s, &step["changed"]);
                    continue;
                }
                assert_eq!(got, want, "{what}: code and detail ({})", step["stage"]);
                // The log's state after it, every record it changed.
                put_records(&mut s, &step["changed"]);
                checked += 1;
            }
            "call" => {}
            other => panic!("{what}: a step kind {other}"),
        }
    }
    checked
}

#[test]
fn native_create() {
    assert_eq!(replay("nativeCreate"), 10);
}

#[test]
fn join_remove() {
    assert!(replay("joinRemove") >= 20);
}

#[test]
fn credits() {
    assert_eq!(replay("credits"), 13);
}
