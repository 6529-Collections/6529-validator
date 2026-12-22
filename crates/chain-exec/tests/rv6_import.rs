//! Rule version 6's import vectors (P61 1.14, 4.7), from the spec
//! reference (the reference, `rv6`), copied to
//! `tests/vectors/rv6-import.json` until the identity integration re-pins
//! the spec's vectors:
//! - `identitiesFile`: the small file's bytes, hash, ids and categories;
//!   each refused file's rule; the start check's 0x2C27 field per case; the
//!   widened category alphabet (13.14);
//! - `importPlan`: the plan's units and their record counts, the activation
//!   from the schedule, and two runs block by block (importRecordsPerBlock
//!   64, and 8,192 under budgets of 3,500 RU, 0 and the whole), each block's
//!   units, records, once-written records, cursor, log and app root;
//! - `importGate`: the import's blocks between the transactions, each
//!   transaction's step-9 gate (0x210D or not), and the roots as the
//!   vectors' writes leave them; the same under a zero hash.
//!
//! A transaction's handler is not run here: its writes are the vector's,
//! applied so that the next block starts from the reference's state.

use std::sync::Arc;

use chain_exec::error::Fail;
use chain_exec::import::identities::Identities;
use chain_exec::import::{self, ImportPlan, Imports, Kind};
use chain_exec::typed::{self, IdentityImport, MembershipLog};
use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_state::State;
use chain_tx::codes;
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{keccak256, B32};
use chain_tx::identities::{DelegationEntry, FileError, Header, IdentitiesFile, IdentityEntry, RatingEntry};
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/tests/vectors/rv6-import.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(v: &Json) -> [u8; N] {
    bytes(v).try_into().unwrap_or_else(|_| panic!("{v} is not {N} bytes"))
}

fn n(v: &Json) -> u64 {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or_else(|| panic!("not a number: {v}"))
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap()
}

/// The file the vector's JSON describes.
fn file_of(f: &Json) -> IdentitiesFile {
    let h = &f["header"];
    let header = Header {
        tdh_day: n(&h["tdhDay"]) as u32,
        freeze_block: n(&h["freezeBlock"]),
        freeze_block_hash: fixed(&h["freezeBlockHash"]),
        freeze_ms: n(&h["freezeMs"]),
        exporter_revision: fixed(&h["exporterRevision"]),
        profile_docs_root: fixed(&h["profileDocsRoot"]),
        identity_count: n(&h["identityCount"]) as u32,
        reserved_count: n(&h["reservedCount"]) as u32,
        delegation_count: n(&h["delegationCount"]) as u32,
        rating_count: n(&h["ratingCount"]) as u32,
    };
    let identities = f["identities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| IdentityEntry {
            legacy_id: fixed(&e["legacyId"]),
            handle: s(&e["handle"]).to_string(),
            wallets: e["wallets"].as_array().unwrap().iter().map(fixed).collect(),
            primary: fixed(&e["primary"]),
            profile_doc_cid: bytes(&e["profileDocCid"]),
            xtdh: n(&e["xtdh"]),
        })
        .collect();
    let reserved = f["reserved"].as_array().unwrap().iter().map(|r| s(r).to_string()).collect();
    let delegations = f["delegations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| DelegationEntry {
            delegator: fixed(&d["delegator"]),
            collection: fixed(&d["collection"]),
            delegate: fixed(&d["delegate"]),
            use_case: n(&d["useCase"]) as u16,
            expiry: n(&d["expiry"]),
            all_tokens: n(&d["allTokens"]) as u8,
            token_id: fixed(&d["tokenId"]),
            eth_block: n(&d["ethBlock"]),
            log_index: n(&d["logIndex"]) as u32,
        })
        .collect();
    let ratings = f["ratings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| RatingEntry {
            rater: fixed(&r["rater"]),
            matter: n(&r["matter"]) as u8,
            target: fixed(&r["target"]),
            category: s(&r["category"]).to_string(),
            value: r["value"].as_i64().unwrap(),
        })
        .collect();
    IdentitiesFile { header, identities, reserved, delegations, ratings }
}

#[test]
fn identities_file_bytes_ids_and_categories() {
    let v = &vectors()["identitiesFile"];
    let b = bytes(&v["bytes"]);
    assert_eq!(b.len() as u64, n(&v["length"]));
    assert_eq!(keccak256(&b), fixed::<32>(&v["keccak256"]));
    let (max_vote, max_wallets) = (n(&v["maxVoteAbs"]), n(&v["maxWalletsPerIdentity"]) as u8);
    let f = IdentitiesFile::read_with(&b, max_vote, max_wallets).unwrap();
    assert_eq!(f, file_of(&v["file"]));
    assert_eq!(f.encode(), b, "the encoder writes the same bytes");
    for p in v["principalIds"].as_array().unwrap() {
        let id = import::principal_id(&fixed(&p["legacyId"]), &fixed(&p["firstWallet"]));
        assert_eq!(id, fixed::<32>(&p["principalId"]), "{p}");
    }
    for c in v["categoryIds"].as_array().unwrap() {
        assert_eq!(chain_tx::ids::category_id(s(&c["name"])), fixed::<32>(&c["categoryId"]), "{c}");
    }
    // 13.14's alphabet takes this category, and a node reads the file.
    let w = &v["widenedCategory"];
    let wf = IdentitiesFile::read_with(&bytes(&w["bytes"]), max_vote, max_wallets).unwrap();
    let cat = wf.ratings.iter().find(|r| r.category == s(&w["category"])).expect("the widened category's rating");
    assert_eq!(cat.category_id(), fixed::<32>(&w["categoryId"]));
}

#[test]
fn every_refused_file_breaks_its_rule() {
    let v = &vectors()["identitiesFile"];
    let (max_vote, max_wallets) = (n(&v["maxVoteAbs"]), n(&v["maxWalletsPerIdentity"]) as u8);
    let refused = v["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 43, "40, rule 7's two and rule 2's non-zero xtdh");
    for r in refused {
        let b = bytes(&r["bytes"]);
        assert_eq!(b.len() as u64, n(&r["length"]), "{}", r["name"]);
        let e: FileError =
            IdentitiesFile::read_with(&b, max_vote, max_wallets).expect_err(&format!("{} is refused", r["name"]));
        assert_eq!(u64::from(e.rule()), n(&r["rule"]), "{}: {e}", r["name"]);
        // The start check's verdict: 0x2C27, field 5.
        let got = import::verify_bytes(&keccak256(&b), Some(&b), max_vote, max_wallets).unwrap_err();
        assert_eq!((s(&r["code"]), u64::from(got.field() << 16)), ("0x2C27", n(&r["detail"])), "{}", r["name"]);
        assert_eq!(got.reject().code, codes::GENESIS_FILES);
    }
}

#[test]
fn the_start_check_cases() {
    let v = &vectors()["identitiesFile"];
    let max_vote = n(&v["maxVoteAbs"]);
    // Every file the vectors hold, by its keccak256.
    let mut files: Vec<Vec<u8>> = vec![bytes(&v["bytes"]), bytes(&v["widenedCategory"]["bytes"])];
    files.extend(v["refused"].as_array().unwrap().iter().map(|r| bytes(&r["bytes"])));
    let by_hash = |h: &B32| files.iter().find(|f| keccak256(f) == *h).cloned();
    let cases = v["startCheck"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for c in cases {
        let want: B32 = fixed(&c["importFileHash"]);
        if want == [0; 32] {
            // No hash: the start check reads no file.
            assert_eq!(s(&c["code"]), "0x0000", "{}", c["name"]);
            continue;
        }
        let file = match s(&c["identitiesFile"]) {
            "none" => None,
            h => Some(by_hash(&fixed(&Json::String(h.to_string()))).unwrap_or_else(|| panic!("no file {h}"))),
        };
        let max_wallets = n(&c["maxWalletsPerIdentity"]) as u8;
        let got =
            match file.as_deref() {
                // The release carries the file: its rules, under the entry's
                // values, and rule 7 against the entry's activation time when
                // the case gives one.
                Some(b) if keccak256(b) == want => import::verify_bytes(&want, Some(b), max_vote, max_wallets)
                    .and_then(|plan| match c["activationTimeMs"].as_u64() {
                        Some(at) => Identities.check_activation(&plan, at),
                        None => Ok(()),
                    }),
                // No file, or another: the node's starting state decides
                // (`check_started`), completed there or not.
                other => {
                    let imports = import::verify_files(
                        &schedule_setting(&want),
                        &other.map(|b| ("identities", b)).into_iter().collect::<Vec<_>>(),
                    )
                    .unwrap();
                    let mut st = State::new();
                    if c["startingStateImportCompleted"].as_bool() == Some(true) {
                        let rec = IdentityImport { file_hash: want, count: 33, next: 33, start_ms: 1, done_height: 9 };
                        typed::put(&mut st, &keys::identity_import(), &rec).unwrap();
                    }
                    match import::check_started(&st, &imports).unwrap() {
                        None => Ok(()),
                        Some(e) => Err(e),
                    }
                }
            };
        match s(&c["code"]) {
            "0x0000" => assert!(got.is_ok(), "{}: {got:?}", c["name"]),
            "0x2C27" => {
                let e = got.expect_err(s(&c["name"]));
                assert_eq!(u64::from(e.field() << 16), n(&c["detail"]), "{}: {e}", c["name"]);
            }
            other => panic!("{}: code {other}", c["name"]),
        }
    }
}

/// Entry 0 of rule version 1 and an entry at epoch 10 setting
/// `importFileHash` to `hash`: a release schedule naming the file.
fn schedule_setting(hash: &B32) -> Schedule {
    let p0 = chain_exec::params::Params::v1();
    let r = &p0.rules;
    let x = 10 * u64::from(r.slots_per_epoch);
    let e0 = p0.lone_schedule().entries()[0].clone();
    let e1 = Entry::new(r.version, vec![(import::IMPORT_FILE_HASH, hash.to_vec())], x, x * u64::from(r.slot_ms));
    Schedule::new(vec![e0, e1], p0.network_id)
}

/// The vector schedule's entries, as they are, under a stand-in network:
/// the activation reads entries and their params only.
fn schedule_of(v: &Json) -> Schedule {
    let entries = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let params =
                e["params"].as_array().unwrap().iter().map(|p| (n(&p["key"]) as u16, bytes(&p["value"]))).collect();
            let entry =
                Entry::new(n(&e["ruleVersion"]) as u32, params, n(&e["activationSlot"]), n(&e["activationTimeMs"]));
            assert_eq!(entry.params_hash, fixed::<32>(&e["paramsHash"]), "entry {}'s paramsHash", e["ruleVersion"]);
            entry
        })
        .collect();
    Schedule::new(entries, [0x5e; 32])
}

fn state_of(records: &Json) -> State {
    let mut st = State::new();
    put_records(&mut st, records);
    st
}

/// Writes `records` (stateKey, valueBytes; a null value deletes).
fn put_records(st: &mut State, records: &Json) {
    for r in records.as_array().unwrap() {
        let k = bytes(&r["stateKey"]);
        match &r["valueBytes"] {
            Json::Null => st.delete(&k).unwrap(),
            v => st.set(&k, bytes(v)).unwrap(),
        }
    }
}

/// Every record of `records` holds its value in `st` (null: absent).
fn holds(st: &State, records: &Json, what: &str) {
    for r in records.as_array().unwrap() {
        let k = bytes(&r["stateKey"]);
        let want = match &r["valueBytes"] {
            Json::Null => None,
            v => Some(bytes(v)),
        };
        assert_eq!(st.get(&k).unwrap(), want, "{what}: record {}", s(&r["stateKey"]));
    }
}

fn cursor_json(c: &IdentityImport) -> (B32, u64, u64, u64, u64) {
    (c.file_hash, c.count, c.next, c.start_ms, c.done_height)
}

fn cursor_of(v: &Json) -> (B32, u64, u64, u64, u64) {
    (fixed(&v["fileHash"]), n(&v["count"]), n(&v["next"]), n(&v["startMs"]), n(&v["doneHeight"]))
}

fn imports_of(plan: ImportPlan) -> Imports {
    Imports::of(Arc::new(plan))
}

/// A run of `run` (run64 or budgetRun) from the activation, block by block.
fn replay_run(v: &Json, plan: &ImportPlan, run: &Json) -> State {
    let mut st = state_of(&v["initialRecords"]);
    let sched = schedule_of(&v["schedule"]);
    let row6 = &sched.entries()[n(&v["schedule"]["rowSixEntry"]) as usize];
    let imports = imports_of(plan.clone());
    let act = import::activate_at(&mut st, &sched, row6.activation_slot, &imports).unwrap();
    assert_eq!(act.len(), 1);
    assert_eq!(act[0].start_ms, row6.activation_time_ms, "startMs is the entry's activationTimeMs");
    let a = &run["activation"];
    assert_eq!(cursor_json(&import::cursor(&st).unwrap().unwrap()), cursor_of(&a["identityImport"]));
    let rpb = n(&run["importRecordsPerBlock"]);
    for (i, b) in run["blocks"].as_array().unwrap().iter().enumerate() {
        let r = import::run_block(&mut st, &imports, rpb, n(&b["budgetRu"]), n(&b["height"])).unwrap();
        let k = r.of(1).copied().unwrap_or_default();
        let at = format!("{} block {i}", s(&run["label"]));
        assert_eq!(
            (k.from, k.units, k.from + k.units, r.records, r.work, k.done),
            (n(&b["from"]), n(&b["units"]), n(&b["next"]), n(&b["records"]), n(&b["ru"]), b["done"].as_bool().unwrap()),
            "{at}"
        );
        holds(&st, &b["onceRecords"], &at);
        assert_eq!(cursor_json(&import::cursor(&st).unwrap().unwrap()), cursor_of(&b["identityImport"]), "{at}");
        let log = typed::get::<MembershipLog, _>(&st, &keys::membership_log()).unwrap();
        let ml = &b["membershipLog"];
        assert_eq!(
            (log.head, log.changes, u64::from(log.wallets)),
            (fixed(&ml["head"]), n(&ml["changes"]), n(&ml["wallets"])),
            "{at}"
        );
        assert_eq!((st.roots().0, st.len().0), (fixed::<32>(&b["appStateRoot"]), n(&b["n"])), "{at}");
    }
    st
}

#[test]
fn the_import_plan_and_its_runs() {
    let all = vectors();
    let v = &all["importPlan"];
    let fb = bytes(&all["identitiesFile"]["bytes"]);
    let hash = keccak256(&fb);
    assert_eq!(hash, fixed::<32>(&v["fileHash"]));
    let plan = import::verify_bytes(&hash, Some(&fb), n(&all["identitiesFile"]["maxVoteAbs"]), 16).unwrap();
    assert_eq!(plan.count(), n(&v["count"]));
    let sec = &v["sections"];
    let want: Vec<u64> = ["A", "B", "C", "D1", "D2", "D3", "D4", "E"].iter().map(|k| n(&sec[*k])).collect();
    assert_eq!(plan.sections().to_vec(), want);
    let units = v["units"].as_array().unwrap();
    assert_eq!(units.len() as u64, plan.count());
    for u in units {
        let i = n(&u["unit"]);
        let unit = plan.unit(i).unwrap();
        assert_eq!(plan.unit_records_at(i), n(&u["recordCount"]), "unit {i}: {}", u["what"]);
        let _ = unit;
        assert_eq!(u["records"].as_array().unwrap().len() as u64, n(&u["recordCount"]), "unit {i}");
    }
    assert_eq!(n(&v["maxUnitRecords"]), import::MAX_UNIT_RECORDS);
    // run64: every unit's records as written, the final state.
    let st = replay_run(v, &plan, &v["run64"]);
    for u in units {
        holds(&st, &u["records"], &format!("unit {}", u["unit"]));
    }
    let rs = typed::get::<typed::RatingScan, _>(&st, &keys::rating_scan()).unwrap();
    let r = &v["ratingScan"];
    assert_eq!(
        (rs.raters1, rs.raters2, rs.scan_day, rs.scan_matter, rs.scan_next, rs.finished_day),
        (
            n(&r["raters1"]) as u32,
            n(&r["raters2"]) as u32,
            n(&r["scanDay"]) as u32,
            n(&r["scanMatter"]) as u8,
            n(&r["scanNext"]) as u32,
            n(&r["finishedDay"]) as u32
        )
    );
    let f = &v["final"];
    assert_eq!((st.roots().0, st.len().0), (fixed::<32>(&f["appStateRoot"]), n(&f["n"])));
    assert_eq!(cursor_json(&import::cursor(&st).unwrap().unwrap()), cursor_of(&f["identityImport"]));
    // The budget run.
    replay_run(v, &plan, &v["budgetRun"]);
}

/// The gate's verdict for a vector transaction: 0x210D or none.
fn gate_code(st: &State, tx: &Json) -> &'static str {
    let t = SignedTx::decode(&bytes(tx)).unwrap();
    match import::gate_when(st, true, &t.header.principal, t.op_type) {
        Ok(()) => "0x0000",
        Err(Fail::Rule(r)) if r.code == codes::IMPORT_RUNNING && r.detail == 0 => "0x210D",
        Err(e) => panic!("another refusal: {e:?}"),
    }
}

fn replay_gate_steps(steps: &Json, st: &mut State, imports: &Imports, blocks: &mut std::slice::Iter<'_, Json>) {
    for (i, step) in steps.as_array().unwrap().iter().enumerate() {
        let at = format!("step {i}: {}", s(&step["step"]));
        match s(&step["kind"]) {
            "setup" => put_records(st, &step["setRecords"]),
            "call" if step["result"].get("fileHash").is_some() => {
                // Day C's first slot: the activation's cursor.
                let c = &step["result"];
                let rec = IdentityImport {
                    file_hash: fixed(&c["fileHash"]),
                    count: n(&c["count"]),
                    next: 0,
                    start_ms: n(&c["startMs"]),
                    done_height: 0,
                };
                assert_eq!(rec.count, imports.identities().unwrap().count(), "{at}");
                typed::put(st, &keys::identity_import(), &rec).unwrap();
            }
            "call" => {
                let b = blocks.next().expect("an import block per call");
                // Each block at the budget and bound the vector ran it with.
                let want = &step["result"];
                let (rpb, budget) = (n(&b["importRecordsPerBlock"]), n(&b["budgetRu"]));
                let r = import::run_block(st, imports, rpb, budget, n(&b["height"])).unwrap();
                let k = r.of(1).copied().unwrap_or_default();
                assert_eq!(
                    (k.from, k.units, k.from + k.units, r.records, r.work, k.done),
                    (
                        n(&want["from"]),
                        n(&want["units"]),
                        n(&want["next"]),
                        n(&want["records"]),
                        n(&want["ru"]),
                        want["done"].as_bool().unwrap()
                    ),
                    "{at}"
                );
                holds(st, &step["changed"], &at);
            }
            "transaction" => {
                // The gate is step 9's first check: a transaction refused
                // before step 9 (a header rule at step 5, say) never reaches
                // it, and changes nothing.
                match s(&step["stage"]) {
                    "step 9" | "handler" => {
                        let want = if s(&step["code"]) == "0x210D" { "0x210D" } else { "0x0000" };
                        assert_eq!(gate_code(st, &step["signedTx"]), want, "{at}");
                    }
                    _ => assert!(step["changed"].as_array().unwrap().is_empty(), "{at}: refused before step 9"),
                }
                // A refused transaction changes nothing; a passing one's
                // writes are the vector's, its handler not run here.
                if s(&step["code"]) != "0x210D" {
                    put_records(st, &step["changed"]);
                }
            }
            other => panic!("{at}: kind {other}"),
        }
        assert_eq!((st.roots().0, st.len().0), (fixed::<32>(&step["appStateRoot"]), n(&step["n"])), "{at}");
    }
}

#[test]
fn the_gate_during_and_after_the_import() {
    let all = vectors();
    let v = &all["importGate"];
    let fb = bytes(&all["file"]["bytes"]);
    let hash = keccak256(&fb);
    assert_eq!(hash, fixed::<32>(&all["file"]["keccak256"]));
    let plan = import::verify_bytes(&hash, Some(&fb), (1 << 53) - 1, 16).unwrap();
    assert_eq!(plan.count(), n(&all["file"]["count"]));
    let imports = imports_of(plan);
    let mut st = state_of(&v["initialRecords"]);
    assert_eq!(st.roots().0, fixed::<32>(&v["initialAppStateRoot"]));
    let blocks = v["importBlocks"].as_array().unwrap();
    replay_gate_steps(&v["steps"], &mut st, &imports, &mut blocks.iter());
    assert_eq!((st.roots().0, st.len().0), (fixed::<32>(&v["finalAppStateRoot"]), n(&v["finalN"])));
    assert!(import::completed(&st).unwrap());
    // A zero hash: no cursor, gated for good.
    let z = &v["zeroHash"];
    let mut st = state_of(&z["initialRecords"]);
    replay_gate_steps(&z["steps"], &mut st, &imports, &mut [].iter());
    assert!(import::cursor(&st).unwrap().is_none());
}
