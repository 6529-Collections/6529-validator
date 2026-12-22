//! Rule version 6's delegation, level and rating vectors (P61 1.14, 5.5,
//! 5.6; INTERFACES 12 items 7 and 13), from `vectors/spec/rv6-vectors.json`,
//! an extract of the network's vectors.json at the release, the commit its
//! source object names.
//!
//! `rv6.delegations` is a log over the module's imported world: each
//! transaction step's signed bytes go through admission (steps 1 to 8)
//! and `tx::execute` (step 9, the envelope and the handler) under rule
//! version 6's rule set (`Rules::row6_preview` on the log's network). A
//! step stopped at admission must give the step's code and detail and
//! change nothing. A step that runs must give its code, detail, opWork,
//! state bytes and ruUsed, and every record execution writes must be the
//! log's, value for value; the log's other records are the fee step's
//! (the payer's and the pool's balances and FeeShares), which this replay
//! does not run, so they are applied from the log, and the state's root
//! and size must then be the log's after every step. The log's expiry
//! reads and the delegations left at its end follow.
//!
//! `rv6.levels`: 6529.io's table to level 100, the 4% step above it,
//! LEVEL at each threshold to level 300, one below, negative, large
//! scores and the int128 ends, and the level's inputs (REP ALL and the
//! cap on a TDH day's list; no xTDH counts in the level) on the same
//! imported world.
//!
//! `rv6.ratingCap`: the same kind of log, its RATING_SETs capped at tdhCap
//! (5.5, TDH alone), then the rating scan of day C and the level.
//! `rv6.ratingScanImport`: the import's blocks (`import::step` under rule
//! version 6) and the rating scan between them (`scan::run_priced`, as
//! system work runs it): under the import's gate no scan starts while
//! RatingScan is absent (5.6), and the scan without the gate, rule version
//! 5's, does; then the same under a row-6 entry with a zero importFileHash.
//! Each scan runs at its step's budget: the scans of days C + 1 and C + 2
//! show 5.6's free steps, the move to the next matter and the finish,
//! waiting with 3,000 or 14,099 RU left and running with 14,100, a rater
//! check's price under rule version 6, or before the block's first unit.
//! The module holds its TDH list out of state, as the reference's model
//! does, so each step runs over the log's state with the day's TdhDay
//! record beside it in an overlay (`with_day`), which no step writes: the
//! roots compared are the log's.

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_exec::delegations::{self, query};
use chain_exec::import::{self, Imports};
use chain_exec::levels::{self, LevelInputs};
use chain_exec::ratings::{cap, scan};
use chain_exec::tdh::{DayLists, HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{self, Delegation, IdentityImport, Meta, Principal, RaterBudget, RatingScan};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::keys::{self, family, family_of};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{unhex, unhex32, B32};
use chain_tx::rules::Rules;
use chain_tx::sig::Native;
use serde_json::Value as Json;

fn rv6() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    all["rv6"].clone()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn u(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// A code as the log writes it, `0x2120`.
fn code(v: &Json) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Writes records as the log lists them: a value, or null to delete.
fn put_records(s: &mut State, records: &Json) {
    for r in records.as_array().unwrap() {
        let k = bytes(&r["stateKey"]);
        match r["valueBytes"].as_str() {
            Some(_) => s.set(&k, bytes(&r["valueBytes"])).unwrap(),
            None => s.delete(&k).unwrap(),
        }
    }
}

/// The number of records state holds, both trees.
fn size(s: &State) -> u64 {
    let (a, r) = s.len();
    a + r
}

/// The imported world the log starts from: its records, at its root.
fn world(v: &Json) -> State {
    let mut s = State::new();
    put_records(&mut s, &v["initialRecords"]);
    assert_eq!(s.roots().0, b32(&v["initialAppStateRoot"]), "the initial records' root");
    s
}

/// The families a transaction's fee step writes, which this replay takes
/// from the log: Balance (the payer, FEE_POOL and the refund) and FeeShares.
fn fee_family(k: &[u8]) -> bool {
    matches!(family_of(k), Some(family::BALANCE | family::FEE_SHARES))
}

/// `s` with the TdhDay record of the day Meta names beside it, when `days`
/// holds that day: the module keeps its TDH list out of state.
fn with_day<'a>(s: &'a State, days: &[DayLists]) -> Overlay<'a, State> {
    let mut o = Overlay::new(s);
    let n = typed::get::<Meta, _>(s, &keys::meta()).unwrap().tdh_cycle_current;
    if let Some(d) = days.iter().find(|d| d.day == n) {
        typed::put(&mut o, &keys::tdh_day(n), &d.tdh_day()).unwrap();
    }
    o
}

/// A step's `changed` records by key: a value, or `None` for a deletion.
fn changed(e: &Json) -> BTreeMap<Vec<u8>, Option<Vec<u8>>> {
    e["changed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (bytes(&c["stateKey"]), c["valueBytes"].as_str().map(|h| unhex(h).unwrap())))
        .collect()
}

/// One transaction step of a log over `s`, with `days`' TdhDay record for
/// the day Meta names beside it: admission and execution checked against
/// the step, then its records applied. True when it ran, false when
/// admission stopped it.
fn transaction(s: &mut State, e: &Json, tdh: &HeldLists, days: &[DayLists]) -> bool {
    let name = e["step"].as_str().unwrap();
    let raw = bytes(&e["signedTx"]);
    assert_eq!(raw.len() as u64, u(&e["txBytes"]), "{name}");
    let network = SignedTx::decode(&raw).unwrap().network_id;
    let rules = Rules::row6_preview(network);
    let block = Block { height: u(&e["height"]), time_ms: u(&e["atMs"]) };
    let (want_code, want_detail) = (code(&e["code"]), u(&e["detail"]) as u32);
    let view = with_day(s, days);
    let a = match tx::admit_at(&view, &raw, &rules, &block, &Native) {
        Ok(a) => a,
        Err(Fail::Rule(r)) => {
            assert_eq!(e["stage"], "steps 1 to 8", "{name}: refused at admission with {r}");
            assert_eq!((r.code, r.detail), (want_code, want_detail), "{name}");
            assert_eq!(e["changed"].as_array().map(Vec::len), Some(0), "{name}");
            return false;
        }
        Err(Fail::Stop(x)) => panic!("{name}: {x}"),
    };
    assert_eq!(a.tx_id, b32(&e["txId"]), "{name}");
    assert_eq!(e["stage"], "handler", "{name}: admitted");
    assert_eq!(e["step9Faults"].as_array().map(Vec::len), Some(0), "{name}");
    let params = Params::new(rules);
    let x = match tx::execute(
        &view,
        &Env { block, params: &params, tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() },
        &a,
    )
    .unwrap()
    {
        TxOutcome::Executed(x) => x,
        TxOutcome::Inadmissible(r) => panic!("{name}: inadmissible at step 9: {r}"),
    };
    assert_eq!((x.code, x.detail), (want_code, want_detail), "{name}");
    assert_eq!(x.op_work, u(&e["opWork"]), "{name}: opWork");
    assert_eq!(x.envelope_bytes, u(&e["envelopeStateBytes"]), "{name}: the envelope's bytes");
    assert_eq!(x.handler_bytes, u(&e["stateBytes"]), "{name}: the handler's bytes");
    assert_eq!(x.ru_used, u(&e["ruUsed"]), "{name}: ruUsed");
    // Every record execution writes is the log's; the log's others are the
    // fee step's.
    let logged = changed(e);
    for (k, val) in &x.diff {
        assert_eq!(logged.get(k), Some(val), "{name}: record {}", chain_tx::hash::hex(k));
    }
    for k in logged.keys().filter(|k| !x.diff.contains_key(*k)) {
        assert!(fee_family(k), "{name}: the log changes {} and execution doesn't", chain_tx::hash::hex(k));
    }
    drop(view);
    put_records(s, &e["changed"]);
    true
}

#[test]
fn the_delegations_log() {
    let v = rv6()["delegations"].clone();
    let mut s = world(&v);
    let steps = v["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 38);
    let (mut ran, mut stopped) = (0, 0);
    let tdh = HeldLists::new();
    for e in steps {
        let name = e["step"].as_str().unwrap();
        match e["kind"].as_str().unwrap() {
            "setup" => put_records(&mut s, &e["setRecords"]),
            "transaction" if transaction(&mut s, e, &tdh, &[]) => ran += 1,
            "transaction" => stopped += 1,
            other => panic!("{name}: a step of kind {other}"),
        }
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{name}: the root");
        assert_eq!(size(&s), u(&e["n"]), "{name}: the records");
        assert_eq!(query::check_indexes(&s).map(|_| ()), Ok(()), "{name}: the three families agree");
    }
    assert_eq!((ran, stopped), (15, 22));
    assert_eq!(s.roots().0, b32(&v["finalAppStateRoot"]));
    assert_eq!(size(&s), u(&v["finalN"]));
    assert_eq!(query::check_indexes(&s), Ok(u(&v["delegationsLeft"])), "the delegations left");
}

/// The module's TDH list (rv6.levels' leaves), held for each of `days`.
fn module_lists(all: &Json, days: &[u32]) -> (HeldLists, Vec<DayLists>) {
    let mut leaves: Vec<TdhLeaf> = all["levels"]["leaves"].as_array().unwrap().iter().map(leaf).collect();
    leaves.sort_by_key(|l| l.wallet);
    let mut held = HeldLists::new();
    let held_days = days
        .iter()
        .map(|d| held.insert_lists(*d, Lists { leaves: leaves.clone(), ..Lists::default() }).unwrap())
        .collect();
    (held, held_days)
}

/// The day Meta names.
fn meta_day(s: &State) -> u32 {
    typed::get::<Meta, _>(s, &keys::meta()).unwrap().tdh_cycle_current
}

/// The rating scan's result as a log gives it: its RU, RatingScan (absent
/// for null) and, where the log gives them, the named raters' REP `spent`.
fn scan_result(view: &dyn StateView, ru: u64, raters: &[(&str, B32)], want: &Json, name: &str) {
    assert_eq!(ru, u(&want["ru"]), "{name}: RU");
    let w = &want["ratingScan"];
    if w.is_null() {
        assert!(!records::exists(view, &keys::rating_scan()).unwrap(), "{name}: RatingScan absent");
    } else {
        let sc: RatingScan = typed::get(view, &keys::rating_scan()).unwrap();
        assert_eq!(
            (sc.raters1, sc.raters2, sc.scan_day, sc.scan_matter, sc.scan_next, sc.finished_day),
            (
                u(&w["raters1"]) as u32,
                u(&w["raters2"]) as u32,
                u(&w["scanDay"]) as u32,
                u(&w["scanMatter"]) as u8,
                u(&w["scanNext"]) as u32,
                u(&w["finishedDay"]) as u32
            ),
            "{name}: RatingScan"
        );
    }
    if let Some(spent) = want.get("spent") {
        for (who, p) in raters {
            let rb: RaterBudget = typed::get(view, &keys::rater_budget(p, chain_tx::ops::MATTER_REP)).unwrap();
            assert_eq!(rb.spent, u(&spent[*who]), "{name}: {who}'s spent");
        }
    }
}

/// A scan step of a log: the block's scan on the day Meta names under
/// `rules`, at their prices, as system work runs it (`scan::run_priced`);
/// its result and records the log's, which are then applied.
fn scan_call(s: &mut State, e: &Json, held: &HeldLists, days: &[DayLists], rules: &Rules, raters: &[(&str, B32)]) {
    let name = e["step"].as_str().unwrap();
    assert_eq!((code(&e["code"]), u(&e["detail"])), (0, 0), "{name}");
    let view = with_day(s, days);
    let mut run = Overlay::new(&view);
    let prices = chain_exec::prices::Prices::of(rules).scan();
    // The step's budget where the log gives one, else no limit.
    let budget = e["result"].get("budget").map_or(u64::MAX, u);
    let ru = scan::run_priced(&mut run, held, rules, budget, &prices).unwrap();
    scan_result(&run, ru, raters, &e["result"], name);
    assert_eq!(run.diff(), &changed(e), "{name}: the scan's records");
    drop(run);
    drop(view);
    put_records(s, &e["changed"]);
}

#[test]
fn the_rating_cap_log() {
    let all = rv6();
    let v = all["ratingCap"].clone();
    let mut s = world(&v);
    // Day C - 1's list, which the cap reads on day C - 1 and, after day C's
    // apply, on day C ("its list day C - 1's").
    let c_minus_1 = meta_day(&s);
    let (held, days) = module_lists(&all, &[c_minus_1, c_minus_1 + 1]);
    // The two raters, by the levels vector's inputs (the same module).
    let (ann, ben) = (b32(&all["levels"]["inputs"][0]["principal"]), b32(&all["levels"]["inputs"][1]["principal"]));
    let raters = [("ann", ann), ("ben", ben)];
    let row6 = Rules::row6_preview([0; 32]);
    // 5.5: each one's cap is its tdhCap, TDH alone.
    let view = with_day(&s, &days);
    for (who, p) in raters {
        assert_eq!(cap::cap(&view, &held, &p).unwrap(), u128::from(u(&v["caps"][who])), "{who}'s cap");
    }
    drop(view);
    let steps = v["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 8);
    let mut ran = 0;
    for e in steps {
        let name = e["step"].as_str().unwrap();
        match e["kind"].as_str().unwrap() {
            "setup" => put_records(&mut s, &e["setRecords"]),
            "transaction" => {
                assert!(transaction(&mut s, e, &held, &days), "{name}: it runs");
                ran += 1;
                // The rater's budget after the step, where the log gives it.
                for r in e["records"].as_array().into_iter().flatten() {
                    assert_eq!(r["family"], "RaterBudget", "{name}");
                    let k = keys::rater_budget(&b32(&r["key"]["rater"]), u(&r["key"]["matter"]) as u8);
                    let rb: RaterBudget = typed::get(&s, &k).unwrap();
                    let w = &r["value"];
                    assert_eq!(
                        (rb.spent, u64::from(rb.count), u64::from(rb.rater_index)),
                        (u(&w["spent"]), u(&w["count"]), u(&w["raterIndex"])),
                        "{name}: the rater's budget"
                    );
                }
            }
            "call" if name.starts_with("the rating scan") => {
                assert_eq!(meta_day(&s), c_minus_1 + 1, "{name}: on day C");
                scan_call(&mut s, e, &held, &days, &row6, &raters);
            }
            "call" if name.starts_with("the level") => {
                assert_eq!((code(&e["code"]), u(&e["detail"])), (0, 0), "{name}");
                let day = days.iter().find(|d| d.day == meta_day(&s)).unwrap();
                let x = levels::inputs_on(&s, &held, Some(day), &ann).unwrap();
                let r = &e["result"];
                assert_eq!(x, LevelInputs { rep: i128::from(u(&r["rep"])), tdh: u128::from(u(&r["tdh"])) }, "{name}");
                assert_eq!((x.raw(), u64::from(x.level())), (i128::from(u(&r["raw"])), u(&r["level"])), "{name}");
                assert_eq!(e["changed"].as_array().map(Vec::len), Some(0), "{name}");
            }
            other => panic!("{name}: a step of kind {other}"),
        }
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{name}: the root");
        assert_eq!(size(&s), u(&e["n"]), "{name}: the records");
    }
    assert_eq!(ran, 4);
    assert_eq!(s.roots().0, b32(&v["finalAppStateRoot"]));
    assert_eq!(size(&s), u(&v["finalN"]));
}

/// The module's identities file and the import plan it makes.
fn module_imports(all: &Json) -> (B32, Imports) {
    let fb = bytes(&all["file"]["bytes"]);
    let hash = chain_tx::hash::keccak256(&fb);
    assert_eq!(hash, b32(&all["file"]["keccak256"]));
    let plan = import::verify_bytes(&hash, Some(&fb), (1 << 53) - 1, 16).unwrap();
    assert_eq!(plan.count(), u(&all["file"]["count"]));
    (hash, Imports::of(Arc::new(plan)))
}

/// An import step of a log: the block's import under rule version 6
/// (`import::step`, as system work runs it, its budget the RU the block's
/// units took). When no cursor is there the entry that sets importFileHash
/// activates in this block, so its cursor comes first (the log's, from the
/// first unit). The block's height is the step's `height`, and its records
/// carry it: the cursor's doneHeight once done, else its identities'
/// createdHeight.
fn import_call(s: &mut State, e: &Json, imports: &Imports, file_hash: &B32) {
    let name = e["step"].as_str().unwrap();
    assert_eq!((code(&e["code"]), u(&e["detail"])), (0, 0), "{name}");
    let want = &e["result"];
    let logged = changed(e);
    let mut after = State::new();
    for (k, v) in &logged {
        if let Some(v) = v {
            after.set(k, v.clone()).unwrap();
        }
    }
    let c: IdentityImport = typed::get(&after, &keys::identity_import()).unwrap();
    assert_eq!(c.file_hash, *file_hash, "{name}: the module's file");
    let carried = match c.done_height {
        0 => {
            let made: Vec<u64> = logged
                .keys()
                .filter(|k| family_of(k) == Some(family::PRINCIPAL))
                .map(|k| typed::get::<Principal, _>(&after, k).unwrap().created_height)
                .collect();
            assert!(!made.is_empty() && made.iter().all(|h| *h == made[0]), "{name}: one height");
            made[0]
        }
        h => h,
    };
    let height = u(&e["height"]);
    assert_eq!(carried, height, "{name}: the height the block's records carry");
    if import::cursor(&*s).unwrap().is_none() {
        typed::put(s, &keys::identity_import(), &IdentityImport { next: 0, done_height: 0, ..c }).unwrap();
    }
    let rules = Rules::row6_preview([0; 32]);
    // The block's time, which kind 3 alone reads, is no part of this log.
    let r = import::step(s, imports, &rules, u(&want["ru"]), height, 0).unwrap();
    let k = r.of(1).copied().unwrap_or_default();
    assert_eq!(
        (k.from, k.units, k.from + k.units, r.records, r.work, k.done),
        (
            u(&want["from"]),
            u(&want["units"]),
            u(&want["next"]),
            u(&want["records"]),
            u(&want["ru"]),
            want["done"] == true
        ),
        "{name}"
    );
    for (key, v) in &logged {
        assert_eq!(s.get(key).unwrap().as_ref(), v.as_ref(), "{name}: record {}", chain_tx::hash::hex(key));
    }
}

/// Rule version 5's rule set: it registers no importFileHash.
fn rule_version_5() -> Rules {
    let mut r = Rules { version: 5, ..Rules::v1([0; 32]) };
    r.define(chain_tx::versions::definition(5).unwrap());
    r
}

/// One of rv6.ratingScanImport's logs: setups, the import's blocks and the
/// scans between them.
fn rating_scan_import_log(all: &Json, v: &Json, without_guard: Option<&Json>) {
    let (file_hash, imports) = module_imports(all);
    let mut s = world(v);
    let c_minus_1 = meta_day(&s);
    let (held, days) = module_lists(all, &[c_minus_1, c_minus_1 + 1, c_minus_1 + 2, c_minus_1 + 3]);
    let row6 = Rules::row6_preview([0; 32]);
    let (ann, ben) = (b32(&all["levels"]["inputs"][0]["principal"]), b32(&all["levels"]["inputs"][1]["principal"]));
    let raters = [("ann", ann), ("ben", ben)];
    let mut held_back = 0;
    for e in v["steps"].as_array().unwrap() {
        let name = e["step"].as_str().unwrap();
        match e["kind"].as_str().unwrap() {
            "setup" => put_records(&mut s, &e["setRecords"]),
            "call" if e["result"].get("units").is_some() => import_call(&mut s, e, &imports, &file_hash),
            "call" => {
                let first_held_back = e["result"]["ratingScan"].is_null() && held_back == 0;
                if e["result"]["ratingScan"].is_null() {
                    held_back += 1;
                }
                // The scan without the guard, rule version 5's, on the same
                // state: it starts on the import's partial lists.
                if let (true, Some(w)) = (first_held_back, without_guard) {
                    let v5 = rule_version_5();
                    assert!(!v5.import_gate() && row6.import_gate());
                    let view = with_day(&s, &days);
                    let mut run = Overlay::new(&view);
                    let prices = chain_exec::prices::Prices::of(&v5).scan();
                    let ru = scan::run_priced(&mut run, &held, &v5, u(&w["result"]["budget"]), &prices).unwrap();
                    scan_result(&run, ru, &raters, &w["result"], w["name"].as_str().unwrap());
                }
                assert!(e["result"].get("budget").is_some(), "{name}: the scan's budget");
                scan_call(&mut s, e, &held, &days, &row6, &raters);
            }
            other => panic!("{name}: a step of kind {other}"),
        }
        assert_eq!(s.roots().0, b32(&e["appStateRoot"]), "{name}: the root");
        assert_eq!(size(&s), u(&e["n"]), "{name}: the records");
    }
    assert!(held_back > 0, "a scan the guard holds back");
    assert!(import::completed(&s).unwrap(), "the import completed");
    assert_eq!(s.roots().0, b32(&v["finalAppStateRoot"]));
    assert_eq!(size(&s), u(&v["finalN"]));
}

#[test]
fn the_rating_scan_during_the_import() {
    let all = rv6();
    let v = all["ratingScanImport"].clone();
    assert_eq!(v["steps"].as_array().map(Vec::len), Some(14));
    rating_scan_import_log(&all, &v, Some(&v["withoutGuard"]));
    // A row-6 entry with a zero importFileHash, then one that sets it.
    let z = v["zeroHash"].clone();
    assert_eq!(z["steps"].as_array().map(Vec::len), Some(6));
    rating_scan_import_log(&all, &z, None);
}

#[test]
fn the_expiry_reads() {
    // 13.13: 0 never expires; any other expiry is expired at or before the
    // block's second.
    let v = rv6()["delegations"].clone();
    let reads = v["expiryReads"].as_array().unwrap();
    assert_eq!(reads.len(), 7);
    for r in reads {
        let d = Delegation { expiry: u(&r["expiry"]), source: Delegation::SET, ..Delegation::default() };
        assert_eq!(d.expired_at(u(&r["atMs"])), r["expired"].as_bool().unwrap(), "{}", r["name"]);
    }
    assert_eq!(delegations::NO_EXPIRY, 0);
}

/// A case's raw score. Two reach the int128 ends, past what a JSON number
/// holds exactly here (serde_json reads them as floats): those are read
/// by their `why`, and the float must round to the same value.
fn raw_of(c: &Json) -> i128 {
    if let Some(x) = c["raw"].as_i64() {
        return i128::from(x);
    }
    if let Some(x) = c["raw"].as_u64() {
        return i128::from(x);
    }
    let end = match c["why"].as_str() {
        Some("the least int128") => i128::MIN,
        Some("the largest int128") => i128::MAX,
        other => panic!("a raw past 64 bits that is no int128 end: {other:?}"),
    };
    assert_eq!(c["raw"].as_f64(), Some(end as f64), "{:?}", c["why"]);
    end
}

#[test]
fn the_level_table_and_cases() {
    let v = rv6()["levels"].clone();
    let table = v["table"].as_array().unwrap();
    assert_eq!(table.len(), levels::MIN_SCORE.len());
    for (i, t) in table.iter().enumerate() {
        assert_eq!(u(&t["level"]), i as u64);
        assert_eq!(u(&t["minTdh"]), levels::MIN_SCORE[i], "level {i}");
    }
    // Above level 100 each threshold adds a 25th of the one before (D191).
    assert_eq!(v["stepDiv"].as_i64().map(i128::from), Some(levels::STEP_DIV));
    let cases = v["cases"].as_array().unwrap();
    // Every threshold to level 300 and one below each, then -1, the ends
    // and large scores.
    assert_eq!(cases.len(), 610);
    let mut borders = std::collections::BTreeSet::new();
    for c in cases {
        let raw = raw_of(c);
        assert_eq!(u64::from(levels::level_of(raw)), u(&c["level"]), "raw {raw}");
        if c.get("why").is_none() {
            assert!(borders.insert(raw), "raw {raw} twice");
        }
    }
    // The cases without a why are exactly each threshold of levels 0 to
    // 300 and one below each.
    let want: std::collections::BTreeSet<i128> = (0..=300u16)
        .map(|l| levels::min_score(l).unwrap())
        .flat_map(|m| if m > 0 { vec![m, m - 1] } else { vec![m] })
        .collect();
    assert_eq!(borders, want);
}

/// A day's wallet list as the vector gives it, ascending by wallet.
fn leaf(l: &Json) -> TdhLeaf {
    TdhLeaf {
        wallet: bytes(&l["wallet"]).try_into().unwrap(),
        cid: b32(&l["cid"]),
        identity_tdh: u(&l["identityTDH"]),
        wallet_tdh: u(&l["walletTDH"]),
        wallet_count: u(&l["walletCount"]) as u8,
    }
}

#[test]
fn the_level_inputs() {
    let all = rv6();
    let v = all["levels"].clone();
    // The module's imported world, the delegations log's start.
    let mut s = world(&all["delegations"]);
    let mut leaves: Vec<TdhLeaf> = v["leaves"].as_array().unwrap().iter().map(leaf).collect();
    leaves.sort_by_key(|l| l.wallet);
    let mut held = HeldLists::new();
    let day = held.insert_lists(1, Lists { leaves: leaves.clone(), ..Lists::default() }).unwrap();
    // The day the fourth input reads: ann's two wallets in a cluster of
    // three with a wallet bound to no one, 900 between them.
    let mut split = leaves.clone();
    let ann: Vec<[u8; 20]> = split.iter().filter(|l| l.wallet_count == 2).map(|l| l.wallet).collect();
    assert_eq!(ann.len(), 2);
    let cid = split.iter().find(|l| l.wallet == ann[0]).unwrap().cid;
    for l in split.iter_mut().filter(|l| ann.contains(&l.wallet)) {
        (l.wallet_count, l.identity_tdh) = (3, 900);
    }
    let ext = [0xee; 20];
    assert!(split.iter().all(|l| l.wallet != ext));
    split.push(TdhLeaf { wallet: ext, cid, identity_tdh: 900, wallet_tdh: 100, wallet_count: 3 });
    split.sort_by_key(|l| l.wallet);
    let split_day = held.insert_lists(2, Lists { leaves: split, ..Lists::default() }).unwrap();
    let inputs = v["inputs"].as_array().unwrap();
    assert_eq!(inputs.len(), 5);
    for (i, x) in inputs.iter().enumerate() {
        let name = x["name"].as_str().unwrap();
        if i == 4 {
            // The last input after its setup: REP ALL -5,000 for cyd.
            put_records(&mut s, &v["setRecords"]);
        }
        let d = if i == 3 { &split_day } else { &day };
        let p = b32(&x["principal"]);
        let got = levels::inputs_on(&s, &held, Some(d), &p).unwrap();
        let want = LevelInputs { rep: x["rep"].to_string().parse().unwrap(), tdh: u128::from(u(&x["tdh"])) };
        assert_eq!(got, want, "{name}");
        assert!(x.get("xtdh").is_none(), "{name}: the level has no xTDH");
        assert_eq!(got.raw().to_string(), x["raw"].to_string(), "{name}");
        assert_eq!(u64::from(got.level()), u(&x["level"]), "{name}");
    }
}
