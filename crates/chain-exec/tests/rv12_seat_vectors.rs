//! P61's identity validator seat vectors (the network `vectors-seat.json`,
//! copied to chain-tx's `vectors/spec/vectors-seat.json`), replayed where
//! the rule is a function of the validator's own:
//!
//! - `seatRule`: which rule sets run the seat (`Rules::validator_seat`),
//!   with native membership and rule set L as the reference reads them.
//! - `seatFix`: each cid's verdict at the roster fix
//!   (`consensus::roster::cid_verdict`, the rule's one copy), from each
//!   admitted account's identity as the fix reads it and its fence: the
//!   seat when a policy decides the cid, else the accounts left for rule
//!   version 2's order. And each case's counted weights and W under rule
//!   versions 11 and 12 (`cid_seats_by`, `cid_seats_named`), the leaf above
//!   16 wallets included.
//! - `fence`: a wallet's fence from its own record (`wallet::fence`) and
//!   when it holds (`Fence::at`).
//! - The numbers: the cursor's chunk, its part in 3.2's commit rule, its
//!   floor and cap, the FENCED flag, VALIDATOR_SEAT_SET's opWork and its
//!   record's bytes.
//!
//! Not replayed yet: `seatOp`, `seatUnbind`, `fenceCursor` and
//! `fixFences`, which run through state. `rv12_validator_seat.rs` and
//! `rv12_fence_paths.rs` test the same rules on worlds of their own and do
//! not read the file.

use chain_exec::consensus::entries::FENCE_CHUNK_ENTRIES;
use chain_exec::consensus::roster::{cid_seats_by, cid_seats_named, cid_verdict, Place, SeatIdentity, SeatIn};
use chain_exec::typed::{CandidateAt, PendingPolicy};
use chain_exec::wallet::{fence, Fence, WalletPending, WalletRecord};
use chain_exec::ExecError;
use chain_tx::hash::{unhex, B32};
use chain_tx::ops::code;
use chain_tx::rules::Rules;
use chain_tx::shared::PolicyMember;
use chain_tx::validator_seat::{FENCE_CHUNK_WRITES, FENCE_COMMIT_CAP, FENCE_WRITES_FLOOR};
use chain_tx::wallet_rules::WalletPolicy;
use chain_tx::work;
use serde_json::Value as Json;
use std::collections::BTreeMap;

fn vectors() -> Json {
    let f = format!("{}/../chain-tx/vectors/spec/vectors-seat.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(f).unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex(v.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn opt32(v: &Json) -> Option<B32> {
    (!v.is_null()).then(|| b32(v))
}

fn flag(v: &Json) -> bool {
    v.as_bool().unwrap()
}

/// An account's identity as the fix reads it, and its fence.
fn identity(a: &Json) -> SeatIdentity {
    let i = &a["identity"];
    SeatIdentity {
        bound: opt32(&i["principalId"]),
        policy: flag(&i["policy"]),
        named: opt32(&i["named"]),
        fresh: flag(&i["fresh"]),
        fenced: flag(&a["fenced"]),
        single: flag(&i["single"]),
    }
}

#[test]
fn p61_seat_rule_sets() {
    use chain_tx::rules::RuleSetKind;
    let all = vectors();
    let cases = all["seatRule"].as_array().unwrap();
    let net = [1; 32];
    let rules =
        [Rules::seat_preview(net, 0), Rules::control_preview(net, 0), Rules::with_later_ops(net), Rules::v1(net)];
    assert_eq!(cases.len(), rules.len());
    for (c, r) in cases.iter().zip(&rules) {
        let name = c["name"].as_str().unwrap();
        assert_eq!(r.validator_seat(), flag(&c["runsSeat"]), "{name}: runs the seat");
        assert_eq!(r.native_membership(), flag(&c["nativeMembership"]), "{name}: native membership");
        assert_eq!(r.rule_set.kind() == RuleSetKind::L, flag(&c["ruleSetL"]), "{name}: rule set L");
    }
}

#[test]
fn p61_seat_fix_weights() {
    let all = vectors();
    let n = |v: &Json| v.as_u64().unwrap();
    let cases = all["seatFix"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let accounts = case["accounts"].as_array().unwrap();
        let admitted: Vec<SeatIn> = accounts
            .iter()
            .map(|a| {
                let leaf = &a["leaf"];
                let place = if n(&leaf["walletCount"]) > 16 {
                    Place::Alone(n(&leaf["walletTDH"]))
                } else {
                    Place::Cluster(b32(&leaf["cid"]), n(&leaf["identityTDH"]))
                };
                SeatIn {
                    account: b32(&a["account"]),
                    weight: n(&a["weight"]),
                    authorized_ms: n(&a["authorizedMs"]),
                    place,
                }
            })
            .collect();
        let sources: BTreeMap<B32, (u64, u64)> =
            accounts.iter().map(|a| (b32(&a["account"]), (n(&a["authSource"][0]), n(&a["authSource"][1])))).collect();
        let ids: BTreeMap<B32, SeatIdentity> = accounts.iter().map(|a| (b32(&a["account"]), identity(a))).collect();
        let want = |v: &Json| -> BTreeMap<B32, u64> {
            v.as_object()
                .unwrap()
                .iter()
                .filter(|(_, w)| w.as_u64().unwrap() > 0)
                .map(|(a, w)| (b32(&Json::String(a.clone())), w.as_u64().unwrap()))
                .collect()
        };
        let mut source_of = |a: &B32| -> Result<(u64, u64), ExecError> { Ok(sources[a]) };
        let rv11 = cid_seats_by(&admitted, Some(&mut source_of)).unwrap();
        assert_eq!(rv11, want(&case["rv11"]), "{name}: rule version 11's counts");
        assert_eq!(rv11.values().sum::<u64>(), n(&case["W11"]), "{name}: W under rule version 11");
        let mut source_of = |a: &B32| -> Result<(u64, u64), ExecError> { Ok(sources[a]) };
        let mut identity_of = |a: &B32| -> Result<SeatIdentity, ExecError> { Ok(ids[a]) };
        let fenced = |a: &B32| ids[a].fenced;
        let rv12 = cid_seats_named(&admitted, &mut source_of, &mut identity_of, &fenced).unwrap();
        assert_eq!(rv12, want(&case["rv12"]), "{name}: rule version 12's counts");
        assert_eq!(rv12.values().sum::<u64>(), n(&case["W12"]), "{name}: W under rule version 12");
    }
    assert_eq!(cases.len(), 31, "the leaf above 16 wallets included");
}

#[test]
fn p61_seat_fix_verdicts() {
    let all = vectors();
    let mut n = 0;
    for case in all["seatFix"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        for v in case["verdicts"].as_array().unwrap() {
            let cid = b32(&v["cid"]);
            let xs: Vec<(B32, SeatIdentity)> = case["accounts"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|a| b32(&a["leaf"]["cid"]) == cid)
                .map(|a| (b32(&a["account"]), identity(a)))
                .collect();
            let got = cid_verdict(&cid, &xs);
            assert_eq!(got.named.flatten(), opt32(&v["seat"]), "{name}: the seat");
            let order = if got.named.is_some() { Vec::new() } else { got.order };
            let want: Vec<B32> = v["order"].as_array().unwrap().iter().map(b32).collect();
            assert_eq!(order, want, "{name}: rule version 2's order");
            n += 1;
        }
    }
    assert_eq!(n, 30, "every cid of every case but the leaf above 16 wallets");
}

#[test]
fn p61_seat_fences() {
    let all = vectors();
    let w = [0xa0; 20];
    let policy = |ms: &Json| {
        let members = ms
            .as_array()
            .unwrap()
            .iter()
            .map(|m| PolicyMember { kind: m[0].as_u64().unwrap() as u8, id: b32(&m[1]) })
            .collect();
        WalletPolicy::from_rules(members, Vec::new(), 0, 7)
    };
    let cases = all["fence"].as_array().unwrap();
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let r = &c["record"];
        let got = if r.is_null() {
            Fence::default()
        } else {
            let mut rec = WalletRecord::first(policy(&r["members"]));
            if !r["pending"].is_null() {
                rec.pending = Some(WalletPending {
                    kind: PendingPolicy::WEAKENING,
                    policy: policy(&r["pending"]["members"]),
                    applies_at_ms: r["pending"]["appliesAtMs"].as_u64().unwrap(),
                });
            }
            fence(&rec, &w)
        };
        assert_eq!((got.fenced, got.flip_ms), (flag(&c["fenced"]), c["fenceFlipMs"].as_u64().unwrap()), "{name}");
        for (t, want) in c["fencedAt"].as_object().unwrap() {
            assert_eq!(got.at(t.parse().unwrap()), flag(want), "{name} at {t}");
        }
    }
    assert_eq!(cases.len(), 7);
}

#[test]
fn p61_seat_numbers() {
    let all = vectors();
    let c = &all["fenceCommit"];
    let n = |v: &Json| v.as_u64().unwrap();
    assert_eq!(n(&c["chunkEntries"]), u64::from(FENCE_CHUNK_ENTRIES));
    assert_eq!(n(&c["chunkWrites"]), u64::from(FENCE_CHUNK_WRITES));
    assert_eq!(n(&c["part"]), u64::from(FENCE_CHUNK_WRITES) + 1);
    assert_eq!(n(&c["floor"]), u64::from(FENCE_WRITES_FLOOR));
    assert_eq!(n(&c["cap"]), u64::from(FENCE_COMMIT_CAP));
    // the cursor's runs stamp FENCED beside ADDRESS: flags 5
    let stamped = &all["fenceCursor"][0]["blocks"][0]["entries"][0];
    assert_eq!(n(&stamped["flags"]), u64::from(CandidateAt::ADDRESS | CandidateAt::FENCED));
    let rules = Rules::seat_preview([1; 32], 0);
    let op = &all["seatOp"];
    assert_eq!(work::base_op_work_in(code::VALIDATOR_SEAT_SET, &rules), Some(n(&op["opWork"])));
    assert_eq!(work::SEAT_STATE_BYTES, n(&op["stateBytes"]));
}
