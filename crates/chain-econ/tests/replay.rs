//! Every pinned ledger vector file, replayed from its JSON alone: each
//! case's ops on its `pre` give exactly its `post`, every holder kind adds
//! up to the issued total before and after, and a case that expects a
//! refusal gets that refusal from exactly one op, which changes nothing.
//! The Lean lane's runner and the Python reference replay the same files.

mod common;

use common::{canonical, econ_ops_only, exact, in_any_order, int, Ledger, FORMAT};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

#[test]
fn every_ledger_file_replays() {
    let dir = format!("{}/vectors/ledger", env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).collect();
    files.sort();
    let names: Vec<String> = files.iter().map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
    assert_eq!(names, ["block-end.json", "conservation.json", "vesting.json"]);
    let (mut cases, mut refusals) = (0, 0);
    for path in &files {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(v["format"], FORMAT);
        assert_eq!(v["ruleVersion"], 1);
        for c in v["cases"].as_array().unwrap() {
            let id = c["id"].as_str().unwrap();
            assert!(id.contains('/'), "{id}: ids are group/name");
            assert!(!c["note"].as_str().unwrap().is_empty());
            let pre = Ledger::from_json(&c["pre"]);
            assert!(pre.conserved(), "{id}: pre");
            let mut l = pre.clone();
            let mut why = Vec::new();
            for op in c["ops"].as_array().unwrap() {
                let before = l.clone();
                if let Err(e) = l.apply(op) {
                    assert_eq!(l, before, "{id}: a refusal changes nothing");
                    why.push(e);
                }
                assert!(l.conserved(), "{id}");
            }
            let want: Vec<String> = c["expect"]["refused"].as_str().map(str::to_string).into_iter().collect();
            assert_eq!(why, want, "{id}");
            refusals += why.len();
            assert_eq!(in_any_order(&l.to_json()), in_any_order(&c["post"]), "{id}");
            // A settle still under way holds shares no record shows, so only
            // a post with none under way reads back whole; the next cycle
            // is no record either, after a settle with no bucket.
            if l.settling.is_none() {
                let mut back = Ledger::from_json(&c["post"]);
                back.next_cycle = l.next_cycle;
                assert_eq!(back, l, "{id}: post reads back");
            }
            cases += 1;
        }
    }
    assert!(cases >= 40 && refusals >= 10, "{cases} cases, {refusals} refusals");
}

/// The Lean lane's ledger files, copied byte for byte into `vectors/lean/`:
/// `vectors/sm/ledger/conservation.json` from the reference
/// (the pinned fixture, 330 cases, last changed
/// in draft C: section 7's walk and folds, award delivery, votes in
/// block order, an own bucket in AUTO adding its account's claimable, a
/// vote of holder 0 paid nothing, an all-zero FeeShare with no record, a
/// key with buckets under two accounts and a key bucket's lastDay above
/// the cycle; and since draft D the chain's form of 1.13, the claimable a
/// Balance of holder kind 27 and no CLAIM_POOL), and `vesting.json` from
/// draft E (the pinned fixture), which
/// draft A leaves as it was. The file folds as CHAIN-SPEC 7.5 does at
/// draft G, each fold naming the bucket it goes to (`foldTo`, which
/// `settle.rs` runs); it keeps draft H's prices and block end, so a
/// draft I rule of those is no case here. Not under the repository's
/// `vectors/sm`, which CI rewrites from the Lean models. To move to a
/// newer commit, copy both files again and update the hashes and counts.
/// The count is every case whose ops are all settles, chunks and block
/// ends; the cases that mix them with transactions or the binding step's
/// system work are chain-exec's.
const LEAN: [(&str, &str, usize); 2] = [
    ("conservation.json", "46355d1c318f5b4f9129f95f2eca82e2d0001886f4a010687ecf2f8d540a3011", 154),
    ("vesting.json", "ef76fd3ff4e4016040dd5da6e8d8201638ca6119714afc11bc617b8e989f482e", 28),
];

/// Whether every op of a case is a settle, a chunk or a block's end,
/// whatever the case's kind.
fn settle_chunk_or_block_end_only(c: &Value) -> bool {
    c["ops"].as_array().unwrap().iter().all(|o| {
        o["op"] == "blockEnd"
            || (o["op"] == "system"
                && matches!(o["body"]["type"].as_str(), Some("REWARD_AND_FEE_SETTLE" | "SETTLE_CHUNK")))
    })
}

/// The Lean lane's conservation.json cases that differ on the spec's
/// side, each required to still differ:
/// - `settle/fold-to-other-account` folds account 1's bucket of key 21
///   into account 2's bucket of it, with no binding or merge linking the
///   two: draft J's fold to the namer, changed; the
///   conservation row's settle walk is allow-listed. At
///   the reference, 7.5 (the draft rules) sent a dropped
///   key's bucket to the bucket of the account naming the key, as
///   settle.py's fold_bucket did (lines 505-524). Since draft K (move 4,
///   round 4), 7.5 (lines 47426-47435 and 47444-47446) keeps what
///   the key earned under account 1 in account 1's own bucket (vector
///   `foldTheft`), so the settle refuses the fold (`check_folds`:
///   FoldTarget). At draft M the reference's FOLD_TO_NAMER mutation
///   (settle.py line 38) is the same behaviour.
const LEAN_DIFFERS: [&str; 1] = ["settle/fold-to-other-account"];

/// Every case of the Lean lane's files whose ops are only settles, chunks
/// and block ends, replayed here: its `post` and its one refusal, if any,
/// exactly, but for `LEAN_DIFFERS`. Their `Meta`, which no settle or
/// block's end reads, passes through. The cases with transactions are
/// chain-exec's to replay.
#[test]
fn the_lean_lanes_settle_and_block_end_cases() {
    let (mut cases, mut chunked, mut refusals, mut listed_differ) = (0, 0, 0, 0);
    // Every case that disagrees, so one run lists them all.
    let mut bad: Vec<String> = Vec::new();
    for (name, sha, count) in LEAN {
        let bytes = std::fs::read(format!("{}/vectors/lean/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let hex: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, sha, "vectors/lean/{name} is not the pinned copy");
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["format"], FORMAT);
        // The kinds the filter takes hold every such case.
        let all = v["cases"].as_array().unwrap().iter().filter(|c| settle_chunk_or_block_end_only(c)).count();
        assert_eq!(all, count, "{name}: every settle, chunk and block-end case");
        let mut n = 0;
        for c in v["cases"].as_array().unwrap().iter().filter(|c| econ_ops_only(c)) {
            let id = c["id"].as_str().unwrap();
            let mut l = Ledger::from_json(&c["pre"]);
            let mut why = Vec::new();
            for op in c["ops"].as_array().unwrap() {
                let before = l.clone();
                if let Err(e) = l.apply(op) {
                    assert_eq!(l, before, "{name} {id}: a refusal changes nothing");
                    why.push(e);
                }
                assert!(l.conserved(), "{name} {id}");
            }
            let want: Vec<String> = c["expect"]["refused"].as_str().map(str::to_string).into_iter().collect();
            let differs = if why != want {
                Some(format!("{name} {id}: refused {why:?}, the file {want:?}"))
            } else if in_any_order(&l.to_json()) != in_any_order(&c["post"]) {
                Some(format!("{name} {id}: post differs"))
            } else {
                None
            };
            let listed = name == "conservation.json" && LEAN_DIFFERS.contains(&id);
            match (differs, listed) {
                (Some(why), false) => bad.push(why),
                (None, true) => bad.push(format!("{name} {id}: agrees, though LEAN_DIFFERS lists it")),
                (Some(_), true) => listed_differ += 1,
                (None, false) => {}
            }
            refusals += why.len();
            chunked += usize::from(
                c["ops"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|o| o["body"]["type"] == "SETTLE_CHUNK" || o["body"].get("chunk").is_some()),
            );
            n += 1;
        }
        assert_eq!(n, count, "{name}");
        cases += n;
    }
    assert!(bad.is_empty(), "{} cases disagree:\n{}", bad.len(), bad.join("\n"));
    assert_eq!(listed_differ, LEAN_DIFFERS.len(), "each listed case is replayed");
    assert_eq!((cases, chunked, refusals), (182, 14, 62));
}

/// A settle's bucket whose `validatorKeyId` disagrees with its holder is
/// no vector, as the Lean lane's runner refuses it: the own
/// bucket, key zero or absent, is held by its account, and a key's bucket
/// by another. In the walk, each account's key buckets come first and its
/// own last.
#[test]
fn a_bucket_whose_key_and_holder_disagree_is_no_vector() {
    let w = |n: &str| format!("0x{}{n}", "0".repeat(64 - n.len()));
    let pre = json!({
        "Balance": [ { "holderKind": 3, "holder": w("a001"), "asset": common::ASSET, "amount": "91" },
                     { "holderKind": 3, "holder": w("bb01"), "asset": common::ASSET, "amount": "91" } ],
        "IssuedTotal": [ { "asset": common::ASSET, "total": "182" } ], "DailyRecord": [], "FeeShare": [],
    });
    let settle = |buckets: Value| {
        json!({ "op": "system", "body": { "type": "REWARD_AND_FEE_SETTLE", "cycle": 1, "issuance": "0",
            "proposerShareBps": 5000, "proposerTotal": "0", "voterTotal": "0", "buckets": buckets, "keys": [] } })
    };
    let bucket = |holder: &str, key: Option<&str>| {
        let mut b = json!({ "holder": w(holder), "account": w("a001"),
            "rewardTo": { "holderKind": 1, "holder": w("5101") }, "incident": 0 });
        if let Some(k) = key {
            b["validatorKeyId"] = json!(w(k));
        }
        b
    };
    let run = |buckets: Value| {
        let mut l = Ledger::from_json(&pre);
        std::panic::catch_unwind(move || l.apply(&settle(buckets)).map(|_| ()))
    };
    assert!(matches!(run(json!([bucket("bb01", Some("6b01")), bucket("a001", None)])), Ok(Ok(()))));
    assert!(matches!(run(json!([bucket("bb01", Some("6b01")), bucket("a001", Some("0"),)])), Ok(Ok(()))));
    assert!(run(json!([bucket("bb01", Some("6b01")), bucket("a001", Some("6b02"))])).is_err(), "own with a key");
    assert!(run(json!([bucket("bb01", None), bucket("a001", None)])).is_err(), "a key bucket with no key");
    // Account 1's buckets apart, account 2's own between them: WalkOrder.
    let mut two = bucket("a002", None);
    two["account"] = json!(w("a002"));
    assert_eq!(
        run(json!([bucket("bb01", Some("6b01")), two.clone(), bucket("a001", None)])).unwrap(),
        Err("WalkOrder".to_string())
    );
}

/// The starting states the Lean lane's runner refuses, this replayer
/// refuses too: a principal listed twice, a mergedInto that names a
/// principal with no record, and one that names a merged principal. A
/// bound address with no Receivable is a starting state like any other:
/// binding proves no address (P61 draft O).
#[test]
fn bad_starting_states() {
    let p = |n: u8| format!("0x{}{n:02x}", "0".repeat(62));
    let empty = json!({
        "Balance": [], "IssuedTotal": [ { "asset": common::ASSET, "total": "0" } ], "DailyRecord": [], "FeeShare": [],
    });
    let with = |extra: Value| {
        let mut s = empty.clone();
        for (k, v) in extra.as_object().unwrap() {
            s[k] = v.clone();
        }
        std::panic::catch_unwind(|| Ledger::from_json(&s)).map(|_| ())
    };
    let bound = json!({ "address": format!("0x{}", "a1".repeat(20)), "principalId": p(1) });
    assert!(with(json!({ "AddressBinding": [bound], "Receivable": [], "Pending": [] })).is_ok());
    let merged = |q: u8, into: u8| json!({ "principal": p(q), "mergedInto": p(into) });
    let active = |q: u8| json!({ "principal": p(q), "mergedInto": null });
    assert!(with(json!({ "Principal": [active(1), active(1)] })).is_err());
    assert!(with(json!({ "Principal": [merged(2, 1)] })).is_err(), "1 has no record");
    assert!(with(json!({ "Principal": [active(1), merged(2, 1), merged(3, 2)] })).is_err());
    assert!(with(json!({ "Principal": [active(1), merged(3, 1), merged(2, 1)] })).is_ok());
}

/// The claimable is the account's Balance of holder kind 27 (P61 1.13 at
/// the draft rules), a balance like any
/// other: a state conserves when every balance, the claimables among them,
/// adds up to the issued total, and not otherwise. An AwardDelivery record
/// is `{account, mode}`, CLAIM's (lines 3032 and 3038-3040): one of AUTO
/// is no state.
#[test]
fn the_claimable_is_a_kind_27_balance() {
    let p = format!("0x{}01", "0".repeat(62));
    let state = |claimable: u128, issued: u128, mode: u8| {
        json!({
            "Balance": [ { "holderKind": 27, "holder": p, "asset": common::ASSET, "amount": claimable.to_string() } ],
            "IssuedTotal": [ { "asset": common::ASSET, "total": issued.to_string() } ],
            "DailyRecord": [], "FeeShare": [],
            "AwardDelivery": [ { "account": p, "mode": mode } ],
        })
    };
    let l = Ledger::from_json(&state(40, 40, 2));
    assert!(l.conserved());
    assert_eq!(l.get(common::CLAIMABLE, &p), 40);
    assert_eq!(in_any_order(&l.to_json()), in_any_order(&state(40, 40, 2)), "it reads back");
    assert!(!Ledger::from_json(&state(40, 39, 2)).conserved());
    assert!(std::panic::catch_unwind(|| Ledger::from_json(&state(40, 40, 1))).is_err(), "AUTO keeps no record");
}

/// A state in the old form, the Lean lane's before draft D (the network
/// draft P moved the claimable to holder kind 27), is refused loudly, not
/// read: a CLAIM_POOL balance, or an AwardDelivery that carries a
/// `claimable`.
#[test]
fn an_old_form_state_is_refused() {
    let p = format!("0x{}01", "0".repeat(62));
    let refused = |state: Value| -> String {
        let e = std::panic::catch_unwind(|| Ledger::from_json(&state)).expect_err("an old-form state was read");
        e.downcast_ref::<String>().cloned().or_else(|| e.downcast_ref::<&str>().map(|m| m.to_string())).unwrap()
    };
    let pool = json!({
        "Balance": [ { "holderKind": 11, "holder": common::OLD_CLAIM_POOL, "asset": common::ASSET, "amount": "40" } ],
        "IssuedTotal": [ { "asset": common::ASSET, "total": "40" } ], "DailyRecord": [], "FeeShare": [],
        "AwardDelivery": [ { "account": p, "mode": 2 } ],
    });
    assert!(refused(pool).contains("a CLAIM_POOL balance, the old form"));
    let field = json!({
        "Balance": [ { "holderKind": 27, "holder": p, "asset": common::ASSET, "amount": "40" } ],
        "IssuedTotal": [ { "asset": common::ASSET, "total": "40" } ], "DailyRecord": [], "FeeShare": [],
        "AwardDelivery": [ { "account": p, "mode": 2, "claimable": "40" } ],
    });
    assert!(refused(field).contains("an AwardDelivery with a claimable, the old form"));
}

/// What ledger.py's replay of a fee-market case must give: a market case's
/// base fees, field 13 bytes and FeeMarket a block, or format 6's refusal
/// of its rule set or of a block; a charge's, due's, work's or claim's
/// expected figures; a resource's validity.
fn fee_market_want(c: &Value) -> Value {
    match c["kind"].as_str().unwrap() {
        "market" if c.get("refused").is_some() => json!({ "refused": c["refused"] }),
        "market" => Value::Array(
            c["blocks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|b| {
                    let pairs = |x: &Value| -> Vec<Value> {
                        x.as_array().unwrap().iter().map(|f| json!([f["resource"], f["baseFee"]])).collect()
                    };
                    match b.get("refused") {
                        Some(why) => json!({ "baseFees": pairs(&b["baseFees"]), "refused": why }),
                        None => json!({
                            "baseFees": pairs(&b["baseFees"]),
                            "resourcesCe": b["resourcesCe"],
                            "feeMarket": pairs(&b["feeMarket"]),
                        }),
                    }
                })
                .collect(),
        ),
        "charge" | "due" | "work" | "claim" => c["expect"].clone(),
        _ => json!({ "valid": c["valid"] }),
    }
}

fn sha(v: &Value) -> String {
    Sha256::digest(canonical(v).as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A case's result as this replayer gives it, in ledger.py's `replay`
/// shape: its post, and its refusals when it has any.
fn ours(c: &Value) -> Value {
    let mut l = Ledger::from_json(&c["pre"]);
    let mut why = Vec::new();
    for op in c["ops"].as_array().unwrap() {
        if let Err(e) = l.apply(op) {
            why.push(e);
        }
    }
    let mut r = json!({ "post": in_any_order(&l.to_json()) });
    match why.len() {
        0 => {}
        1 => r["refused"] = json!(why[0]),
        _ => r["refused"] = json!(why),
    }
    r
}

/// `reference/ledger.py`, a second implementation in Python, replayed every
/// pinned case on its own and pinned the hash of each result in
/// `reference/replayed.json`; each must be the hash of what the file
/// expects, and every case must be there. After changing the vectors, run
/// `python3 crates/chain-econ/reference/ledger.py`.
#[test]
fn python_reference_agrees() {
    let root = env!("CARGO_MANIFEST_DIR");
    let read =
        |p: &str| -> Value { serde_json::from_str(&std::fs::read_to_string(format!("{root}/{p}")).unwrap()).unwrap() };
    let py = read("reference/replayed.json");
    // ledger.py's self tests of the rules section 7's vectors do not reach:
    // the VOTES checks' order, a listed key bucket with nothing to do, the
    // incident period's reads, writes and move, fix7d's move during a
    // running settle, the start's exclusion, the fold's forfeit, and a day
    // before issuanceStartDay never closing.
    let tests = [
        "claimable/the-currency-alone",
        "fold/forfeits-at-steps-2-and-3",
        "idle/a-key-bucket-keeps-its-record",
        "idle/an-own-bucket-with-nothing",
        "incident/a-move-carries-the-state",
        "incident/a-move-during-a-running-settle",
        "incident/a-period-covers-its-days",
        "incident/a-step-above-3-is-refused",
        "incident/a-write-joins-or-replaces",
        "start/an-incident-excludes-its-keys",
        "votes/a-day-before-issuance-never-closes",
        "votes/open-days",
        "votes/slot-0-before-a-closed-day",
        "votes/vote-by-vote",
    ];
    assert_eq!(py["selfTests"], Value::Object(tests.iter().map(|t| (t.to_string(), json!(true))).collect()));
    let script = std::fs::read(format!("{root}/reference/ledger.py")).unwrap();
    let script = String::from_utf8(script).unwrap().replace("\r\n", "\n");
    let script: String = Sha256::digest(script.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(py["script"], json!(script), "reference/ledger.py changed since it last ran: run it");
    let mut want = serde_json::Map::new();
    for name in ["block-end.json", "conservation.json", "vesting.json"] {
        for c in read(&format!("vectors/ledger/{name}"))["cases"].as_array().unwrap() {
            let mut r = json!({ "post": in_any_order(&c["post"]) });
            if let Some(why) = c["expect"]["refused"].as_str() {
                r["refused"] = json!(why);
            }
            want.insert(format!("{name}/{}", c["id"].as_str().unwrap()), json!(sha(&r)));
        }
    }
    assert_eq!(
        py["ledger"],
        Value::Object(want),
        "reference/replayed.json is stale or disagrees: run reference/ledger.py"
    );
    // The Lean lane's cases this replayer runs, which Python replays too.
    let mut want = serde_json::Map::new();
    for (name, _, _) in LEAN {
        for c in read(&format!("vectors/lean/{name}"))["cases"].as_array().unwrap().iter().filter(|c| econ_ops_only(c))
        {
            let id = c["id"].as_str().unwrap();
            // A case listed in LEAN_DIFFERS: Python's result must be this
            // replayer's.
            let r = if name == "conservation.json" && LEAN_DIFFERS.contains(&id) {
                ours(c)
            } else {
                let mut r = json!({ "post": in_any_order(&c["post"]) });
                if let Some(why) = c["expect"]["refused"].as_str() {
                    r["refused"] = json!(why);
                }
                r
            };
            want.insert(format!("{name}/{id}"), json!(sha(&r)));
        }
    }
    assert_eq!(
        py["lean"],
        Value::Object(want),
        "reference/replayed.json is stale or disagrees: run reference/ledger.py"
    );
    // Our fee-market file and the Lean lane's own (its model's, format 6):
    // each case's expected result.
    for (key, file) in [("feeMarket", "vectors/fee-market.json"), ("leanFeeMarket", "vectors/lean/fee-market.json")] {
        let want: serde_json::Map<String, Value> = read(file)["cases"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| (c["id"].as_str().unwrap().to_string(), json!(sha(&fee_market_want(c)))))
            .collect();
        assert_eq!(
            py[key],
            Value::Object(want),
            "reference/replayed.json is stale or disagrees on {file}: run reference/ledger.py"
        );
    }
    assert_eq!(
        py["spec6"],
        Value::Object(spec6_wants().into_iter().map(|(k, v)| (k, json!(sha(&v)))).collect()),
        "reference/replayed.json is stale or disagrees with CHAIN-SPEC section 6: run reference/ledger.py"
    );
    assert_eq!(
        py["spec7"],
        Value::Object(spec7_wants().into_iter().map(|(k, v)| (k, json!(sha(&v)))).collect()),
        "reference/replayed.json is stale or disagrees with CHAIN-SPEC section 7: run reference/ledger.py"
    );
}

/// What the Python reference must compute for each pure item of CHAIN-SPEC
/// section 7's vectors and each step of its logs, as the vectors give it:
/// the numbers `tests/spec_settle.rs` replays here too.
fn spec7_wants() -> Vec<(String, Value)> {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Value = serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    let seven = &all["7"];
    let st = |v: &Value| json!(int(v).to_string());
    let split = |s: &Value| json!({ "amount": st(&s["amount"]), "total": st(&s["total"]), "cutRemainder": st(&s["cutRemainder"]), "cutKey": s["cutKey"] });
    let mut out = Vec::new();
    let x = &seven["issuance"];
    for (i, d) in x["days"].as_array().unwrap().iter().enumerate() {
        out.push((format!("issuance/days/{i}"), st(&d["issuance"])));
    }
    out.push((
        "issuance/totals".into(),
        json!([st(&x["firstYear"]), st(&x["first73048Days"]), st(&x["first73048DaysOneCoinMore"])]),
    ));
    for (i, c) in x["capCases"].as_array().unwrap().iter().enumerate() {
        out.push((format!("issuance/cap/{i}"), st(&c["issuance"])));
    }
    let at = &x["startAtCap"];
    out.push((
        "issuance/startAtCap".into(),
        json!([
            st(&at["start"]["issuance"]),
            split(&at["cursor"]["proposerIssue"]),
            split(&at["cursor"]["voterIssue"])
        ]),
    ));
    for (i, c) in seven["split"]["cases"].as_array().unwrap().iter().enumerate() {
        let shares: Vec<Value> = c["shares"].as_array().unwrap().iter().map(|s| st(&s["share"])).collect();
        out.push((
            format!("split/{i}"),
            json!({ "split": split(&c["split"]), "shares": shares, "absent": st(&c["absent"]) }),
        ));
    }
    for (i, h) in seven["split"]["halves"].as_array().unwrap().iter().enumerate() {
        out.push((format!("halves/{i}"), json!([st(&h["halves"][0]), st(&h["halves"][1])])));
    }
    let v = &seven["vesting"];
    let rows: Vec<Value> = v["v1"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| int(&r["cycle"]) > 0)
        .map(|r| json!([int(&r["cycle"]) as u64, st(&r["released"]), st(&r["unvested"])]))
        .collect();
    out.push(("vesting/v1".into(), json!([rows, int(&v["v1"]["zeroAtCycle"]) as u64])));
    out.push(("vesting/v2".into(), json!([st(&v["v2"]["released"]), st(&v["v2"]["unvested"])])));
    let returns: Vec<Value> = v["v3"]["poolReturns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| json!([st(&r["returned"]), st(&r["pool"])]))
        .collect();
    out.push(("vesting/v3".into(), json!([st(&v["v3"]["releasedBefore"]), st(&v["v3"]["forfeited"]), returns])));
    out.push((
        "vesting/dust".into(),
        json!(v["dust"].as_array().unwrap().iter().map(|d| st(&d["released"])).collect::<Vec<_>>()),
    ));
    for (i, c) in seven["creditFee"]["cases"].as_array().unwrap().iter().enumerate() {
        let own: u128 =
            c["credits"].as_array().unwrap().iter().filter(|x| x.get("fee").is_none()).map(|x| int(&x["amount"])).sum();
        let left: Vec<u64> = c["creditsLeft"].as_array().unwrap().iter().map(|n| int(n) as u64).collect();
        out.push((format!("creditFee/{i}"), json!([st(&c["charged"]), own.to_string(), left])));
    }
    let bound: Vec<Value> = seven["creditBound"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let left: Vec<u64> = c["creditsLeft"].as_array().unwrap().iter().map(|n| int(n) as u64).collect();
            json!([int(&c["counted"]) as u64, left])
        })
        .collect();
    out.push(("creditBound".into(), json!(bound)));
    let drain = seven["creditDrain"]["cases"].as_array().unwrap();
    let counts: Vec<Value> = drain
        .iter()
        .map(|c| {
            let left: Vec<u64> = c["creditsLeft"].as_array().unwrap().iter().map(|n| int(n) as u64).collect();
            json!([int(&c["counted"]) as u64, left])
        })
        .collect();
    let sums: Vec<Value> = drain
        .iter()
        .map(|c| {
            json!([st(&c["charged"]), (int(&c["toAccount"]) + int(&c["paidOthers"]) + int(&c["charged"])).to_string()])
        })
        .collect();
    out.push(("creditDrain".into(), json!([counts, sums])));
    // The merged recipient's credits, sorted, its fees, the credits left,
    // the work and the count; the incident's second write.
    let mr = &seven["mergedRecipient"];
    let mut credits: Vec<Value> = mr["credits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| json!([c["to"], c["id"], st(&c["amount"]), st(&c["fee"])]))
        .collect();
    credits.sort_by_key(|c| c.to_string());
    let left: Vec<u64> = mr["creditsLeft"].as_array().unwrap().iter().map(|n| int(n) as u64).collect();
    let counted = 1_024 - left[0];
    out.push(("mergedRecipient".into(), json!([credits, st(&mr["charged"]), left, int(&mr["work"]) as u64, counted])));
    // The second write's record, joined at the higher step (7.2).
    let kept = &seven["incidentLog"]["secondWrite"]["kept"];
    let fields = ["fromDay", "toDay", "step", "excludedUntilDay", "lastIncidentDay", "prevIncidentDay"];
    out.push(("incidentLog/secondWrite".into(), json!(fields.map(|f| int(&kept[f]) as u64))));
    // 7.2's period writes: the write and move cases' records.
    for (i, c) in seven["periodWrites"]["cases"].as_array().unwrap().iter().enumerate() {
        if matches!(c["caller"].as_str(), Some("write" | "move")) {
            out.push((format!("periodWrites/{i}"), json!(fields.map(|f| int(&c["after"][f]) as u64))));
        }
    }
    // 7.5's start with an excluded key and without: D, Q and the proposer
    // return's cut.
    for (i, c) in seven["startExclusion"]["cases"].as_array().unwrap().iter().enumerate() {
        let (s, r) = (&c["start"], &c["proposerReturn"]);
        let cut = json!({
            "amount": st(&r["amount"]), "total": st(&r["total"]),
            "cutRemainder": st(&r["cutRemainder"]), "cutKey": r["cutKey"],
        });
        out.push((format!("startExclusion/{i}"), json!([st(&s["issuance"]), st(&s["returned"]), cut])));
    }
    let award = &all["1"]["awardDelivery"];
    // The logs reference/ledger.py replays (its LOGS7): those move 4
    // left as they were. Its MOVED7, statusLog,
    // emptyStartLog, foldLog, creditDayLog, keyFollowLog, bindingLog,
    // mergeLog, walkLog, v1SettleLog, relistLog and settleWriteLog, and
    // move 4's own offRosterLog and dustCloseLog, are move 4's walk: several
    // days and a range, the enrolment-day start, the own-bucket fold, the
    // leaver and the closed form, which ledger.py's one-day model does not
    // run. tests/spec_settle.rs replays them, bit-exact against the
    // vectors, with move 4's models (E10); ledger.py's port is NEXT-TRAIN's.
    let logs = [
        "feeShareLog",
        "settleLog",
        "incidentLog",
        "accountChangeLog",
        "keyMoveLog",
        "foldReceiverLog",
        "zeroWeightLog",
        "voteDayLog",
        "ruleChangeLog",
        "unnamedKeyLog",
        "slotLengthLog",
    ]
    .map(|n| (n.to_string(), &seven[n]["log"]))
    .into_iter()
    // Of section 1's award delivery logs, ledger.py's MOVED1, log (its
    // block 15 settles at move 4's prices) and edgeLog (its block 6 lists
    // E2 off the roster), are move 4's too; spec_settle.rs replays them.
    .chain([
        ("awardDelivery.switchLog".to_string(), &award["switchLog"]),
        ("awardDelivery.capLog".to_string(), &award["capLog"]["log"]),
    ]);
    // Their claimables are CLAIMABLE balances, holder kind 27, with no
    // pool (1.13).
    assert!(award.get("claimPool").is_none() && award["claimableHolderKind"] == 27);
    for (name, log) in logs {
        for (i, step) in log.as_array().unwrap().iter().enumerate().skip(1) {
            if let Some(code) = step.get("invalid") {
                out.push((format!("{name}/{i}"), json!({ "invalid": code })));
                continue;
            }
            let start = step.get("start").map_or(Value::Null, |s| {
                Value::Object(
                    ["day", "issuance", "forfeitPool", "returned", "slots", "voteTotal", "keys", "work"]
                        .iter()
                        .map(|k| (k.to_string(), st(&s[*k])))
                        .collect(),
                )
            });
            let units: Vec<Value> = step["settle"]["units"]
                .as_array()
                .unwrap()
                .iter()
                .map(|u| {
                    let mut m = serde_json::Map::new();
                    m.insert("keyId".into(), u["keyId"].clone());
                    m.insert("index".into(), st(&u["index"]));
                    m.insert("accountDone".into(), json!(u.get("accountDone").is_some_and(|d| d == true)));
                    m.insert("accountRemoved".into(), json!(u.get("accountRemoved").is_some_and(|d| d == true)));
                    match u.get("fold") {
                        // Where the fold went, what it forfeited first, and
                        // what it moved.
                        Some(f) => {
                            m.insert(
                                "fold".into(),
                                json!({
                                    "to": f["to"], "keyId": f["keyId"], "forfeited": st(&f["forfeited"]),
                                    "unvested": st(&f["unvested"]), "fees": st(&f["fees"]),
                                }),
                            );
                        }
                        None => {
                            let r = &u["record"];
                            for k in
                                ["award", "released", "fees", "forfeited", "charged", "unvested", "issued", "returned"]
                            {
                                m.insert(k.to_string(), st(&r[k]));
                            }
                            m.insert("removed".into(), r["removed"].clone());
                            if let Some(paid) = r.get("claimablePaid") {
                                m.insert("claimablePaid".into(), st(paid));
                            }
                        }
                    }
                    Value::Object(m)
                })
                .collect();
            let c = &step["settleCursor"];
            let mut cursor: serde_json::Map<String, Value> =
                ["finishedDay", "day", "accounts", "next", "bucketsLeft", "creditsLeft", "dayCreditsLeft", "step"]
                    .iter()
                    .map(|k| (k.to_string(), st(&c[*k])))
                    .collect();
            cursor.insert(
                "splits".into(),
                json!(["proposerIssue", "voterIssue", "proposerReturn", "voterReturn"]
                    .iter()
                    .map(|k| split(&c[*k]))
                    .collect::<Vec<_>>()),
            );
            let credits: Vec<Value> = step["feeCredits"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| json!({ "slot": st(&f["slot"]), "keyId": f["keyId"], "amount": st(&f["amount"]) }))
                .collect();
            let live: Vec<Value> = step["liveFeeShares"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    Value::Object(
                        ["slot", "amount", "totalWeight", "paid", "nextSlot"]
                            .iter()
                            .map(|k| (k.to_string(), st(&f[*k])))
                            .collect(),
                    )
                })
                .collect();
            let b = &step["balances"];
            let mut want = json!({
                "start": start, "units": units, "cursor": cursor, "feeCredits": credits, "liveFeeShares": live,
                "pools": { "FEE_POOL": st(&b["FEE_POOL"]), "FORFEIT_POOL": st(&b["FORFEIT_POOL"]), "issued": st(&step["issued"]) },
            });
            // An award log's deliveries, each account's mode and claimable
            // (1.13).
            if let Some(d) = step.get("awardDelivery") {
                assert!(b.get("CLAIM_POOL").is_none());
                want["delivery"] = Value::Object(
                    d.as_object()
                        .unwrap()
                        .iter()
                        .map(|(n, r)| {
                            let r = match r {
                                Value::Null => Value::Null,
                                r => json!([st(&r["mode"]), st(&r["claimable"])]),
                            };
                            (n.clone(), r)
                        })
                        .collect(),
                );
            }
            out.push((format!("{name}/{i}"), want));
        }
    }
    // The 32 pure items and incidentLog's second write and the nineteen
    // logs' 157 steps. At draft S foldReceiverLog's four steps replace
    // lateIncidentLog's five, and voteDayLog has two more invalid blocks.
    // At draft T v1SettleLog adds its ten blocks; periodWrites'
    // eight writes and moves, relistLog's three blocks and settleWriteLog's
    // fourteen; periodWrites' two moves during a running settle;
    // at draft V startExclusion's two starts. At draft P the award logs'
    // 15, 7, 9 and 1, held for the switch round, came back. At draft W the
    // eleven section 7 logs move 4 moved and the award logs' 15 and 7
    // leave this replay (above): 127 of section 7 and the award logs' 9
    // and 1.
    assert_eq!(out.len(), 137);
    out
}

/// What the Python reference must compute for each item of CHAIN-SPEC
/// section 6's vectors, as the vectors give it, amounts as decimal
/// strings: the numbers `tests/spec_fees.rs` replays here too.
fn spec6_wants() -> Vec<(String, Value)> {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Value = serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    let six = &all["6"];
    let st = |v: &Value| json!(int(v).to_string());
    // `{"id": n}` as `[[id, "n"], ...]` ascending by id.
    let pairs = |m: &Value| -> Value {
        let mut out: Vec<(u64, String)> =
            m.as_object().unwrap().iter().map(|(k, n)| (k.parse().unwrap(), int(n).to_string())).collect();
        out.sort();
        json!(out.into_iter().map(|(k, n)| json!([k, n])).collect::<Vec<_>>())
    };
    // FeeMarket records as `[[id, "baseFee"], ...]`.
    let market = |records: &Value| -> Value {
        json!(records
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let k = r["stateKey"].as_str().unwrap();
                let v = r["valueBytes"].as_str().unwrap();
                json!([
                    u64::from_str_radix(&k[6..], 16).unwrap(),
                    u128::from_str_radix(&v[10..], 16).unwrap().to_string()
                ])
            })
            .collect::<Vec<_>>())
    };
    let mut out = Vec::new();
    for (i, s) in six["baseFeeSteps"].as_array().unwrap().iter().enumerate() {
        out.push((format!("baseFeeSteps/{i}"), json!({ "target": st(&s["target"]), "next": st(&s["next"]) })));
    }
    for (i, c) in six["ruleChanges"].as_array().unwrap().iter().enumerate() {
        out.push((
            format!("ruleChanges/{i}"),
            json!({
                "baseFees": pairs(&c["baseFees"]), "targets": pairs(&c["targets"]), "field13Ce": c["field13Ce"],
                "feeMarketAfter": market(&c["feeMarketAfter"]), "nextBaseFees": pairs(&c["nextBaseFees"]),
            }),
        ));
    }
    let block = |x: &Value| json!({ "used": pairs(&x["used"]), "field13Ce": x["field13Ce"], "feeMarketAfter": market(&x["feeMarketAfter"]) });
    out.push(("field13".into(), block(&six["field13"])));
    for (i, c) in six["charges"].as_array().unwrap().iter().enumerate() {
        let parts = ["worst", "reserve", "base", "tipRoom", "tip", "charge", "refund"];
        out.push((format!("charges/{i}"), Value::Object(parts.iter().map(|k| (k.to_string(), st(&c[*k]))).collect())));
    }
    let step = |s: &Value| {
        let mut w = json!({
            "worst": st(&s["worst"]), "reserve": st(&s["reserve"]), "feeDue": s["feeDue"], "code": s["code"],
            "detail": s["detail"],
        });
        if s["code"] == "0x0000" {
            for k in ["base", "tipRoom", "tip", "feePaid", "refund"] {
                w[k] = st(&s[k]);
            }
        }
        w
    };
    for name in ["feeLog", "mixedBlock"] {
        for (i, s) in six[name]["steps"].as_array().unwrap().iter().enumerate() {
            out.push((format!("{name}/{i}"), step(s)));
        }
    }
    out.push(("mixedBlock/field13".into(), block(&six["mixedBlock"])));
    for (i, s) in six["keepLeaveDue"].as_array().unwrap().iter().enumerate() {
        let mut w = step(s);
        w["dueAt"] = st(&s["dueAt"]);
        out.push((format!("keepLeaveDue/{i}"), w));
    }
    for (i, c) in six["coverageOrder"].as_array().unwrap().iter().enumerate() {
        let failing: Vec<Value> = c["failingChecks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| json!([f["check"], f["code"], f["detail"]]))
            .collect();
        out.push((
            format!("coverageOrder/{i}"),
            json!({
                "worst": st(&c["worst"]), "reserve": st(&c["reserve"]), "feeDue": c["feeDue"],
                "failingChecks": failing, "code": c["code"], "detail": c["detail"],
            }),
        ));
    }
    let mw = &six["mempoolWindow"];
    for (i, w) in mw["window"].as_array().unwrap().iter().enumerate() {
        out.push((format!("mempoolWindow/window/{i}"), json!({ "code": w["code"] })));
    }
    for (i, w) in mw["leaving"].as_array().unwrap().iter().enumerate() {
        out.push((format!("mempoolWindow/leaving/{i}"), json!({ "leaves": w["leaves"] })));
    }
    for (i, c) in six["versions"].as_array().unwrap().iter().enumerate() {
        let steps: Vec<Value> = c["steps"]
            .as_array()
            .unwrap()
            .iter()
            .map(|st| {
                Value::Object(
                    ["result", "held", "accepted", "contested"]
                        .iter()
                        .filter(|k| st.get(**k).is_some())
                        .map(|k| (k.to_string(), st[*k].clone()))
                        .collect(),
                )
            })
            .collect();
        out.push((format!("versions/{i}"), json!(steps)));
    }
    for (i, c) in six["commonFees"]["cases"].as_array().unwrap().iter().enumerate() {
        out.push((format!("commonFees/{i}"), json!({ "fee": st(&c["fee"]), "before": st(&c["before"]["fee"]) })));
    }
    let f = &six["fivePlusOne"];
    out.push((
        "fivePlusOne".into(),
        json!({ "heldSet": f["heldSet"], "orders": f["ordersChecked"], "sameInEveryOrder": true }),
    ));
    assert_eq!(out.len(), 81);
    out
}
