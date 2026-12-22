//! Rule version 6's native membership where 5.7, 7 and 8 read it (P61
//! 1.14, points 4 to 6), from `vectors/spec/rv6-vectors.json`, key `rv6`:
//! `nativeBindingStep` and `nativeConsensus`. Both run on section 8's log
//! world (`common::world`, the reference's `vectors_consensus.World`): the
//! anchor's seven accounts, TDH day N0 applied with p1 and n1 at 50 each,
//! and 7 of the currency at g2's address account. The reference turns on
//! its app view's native membership; here the world's schedule maps each
//! rule set to rule version 6's (`Rules::into_row6_preview`), the one
//! source of native membership in this crate, at rule version 6's prices
//! (the roster scan's 12,600 an account and 7,400 a wallet, as the
//! reference prices it). The import then binds g2 and p1 to P and n1 to
//! Q, via 7 IMPORTED.
//!
//! - `nativeBindingStep`: each TDH day applied through TDH_DAILY_APPLY
//!   (`daily::apply`), each block's binding step (`bindings::step::step`)
//!   with its budget, notes and BindingScan before and after, the roster
//!   scan and the rating scan after it, and a pass under way when native
//!   membership starts. Every step's changed app records, key for key and
//!   byte for byte, the TDH days held and the app root are the vector's.
//!   The reference's world keeps one set of TDH leaves, day N0's, whatever
//!   day it applies, and its headers carry no wallet list; the scans read
//!   day N0's lists here too (`LeavesOfN0`). Each day is applied under rule
//!   version 1's rule set (`apply_day`), not the world's: under rule
//!   version 6 TDH_DAILY_APPLY needs a root the attestations passed and
//!   writes TdhHistory, which the reference doesn't model. Its writes are
//!   TdhDay, Meta and the deletion of TdhDay[N - 2] either way.
//! - `nativeConsensus`, its nine cases in order on one world, each rule
//!   set L contrast on the same world without native membership: the
//!   import's block and records, roots, and g2's ValidatorAuth and
//!   candidate entry; the roster fix of N0 + 1 (`roster::fix`), its
//!   record and entries; a vote applied by VOTES (`votes::apply`), its
//!   first-included votes and registration records; AUTH's check 6 for
//!   four items in a row (`auth::apply_items`) on the `authRules` world,
//!   each item against its authorization, each refusal's code, name and
//!   detail or the applied account, keys, Receivable, listedBefore, taken,
//!   AuthSource's source and the work, reads, writes and RU, within 8.1's
//!   bound, and the app and registration records; a fault of g2's key
//!   through FAULTS (`faults::apply`, a double vote the world signs), the
//!   accounts it names and their incidents, then the incident alone
//!   (`faults::open_incident`), its record, the app records and roots; and
//!   the payout's credit to g2's address (`money::credit_address`, which
//!   `settle::pay_out` makes for an address account in AUTO), its records
//!   and balance, and under rule set L the same credit's to P.
//!
//!   The AUTH cases run under rule version 2's AUTH rules, which rule
//!   version 6 keeps (`world.authRules`): the schedule takes the vector's
//!   rule version 2 entry at slot 4, rule version 2's activation writes the
//!   anchor's accounts' AuthSource GRANT (`slot::activate_seat_refs`), and
//!   TdhDay[N0] holds the cutoff block check 7's bound reads, its lists
//!   empty as the reference's header has them. AUTH's cap then reads day
//!   N0's leaves through `LeavesOfN0`, as the scans do. n1's rule set L
//!   contrast runs under the same schedule and steps with native
//!   membership off. The roster fix and the vote's rule set L contrast, on
//!   worlds with no TdhDay[N0], read day N0's lists through the record
//!   they make (`with_n0`).
//!
//!   Not compared: the fault's `reads` and each incident's `hookReads` and
//!   `hookWrites`, which only the private `faults::accounts` and
//!   `faults::incident_for` return (FAULTS sums them into its work); and
//!   the payout's `auto.receiver`, `auto.work`, the whole `claim` case and
//!   rule set L's `receiver`, which only the private `settle::pay_out` and
//!   `settle::receiver` give. The vote's `rosterRoot` is Roster[N0]'s here
//!   and zero in the vector (`vote_is`).

mod common;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;

use chain_exec::bindings::{self, Note};
use chain_exec::consensus::{auth, faults, votes, RosterEntry};
use chain_exec::daily::{self, ApplyContext, TdhDailyApply};
use chain_exec::import::{self, Imports};
use chain_exec::params::{Block, Env, Params};
use chain_exec::ratings::scan;
use chain_exec::settle::EveryHolder;
use chain_exec::tdh::{Actor, DayLists, HeldLists, TdhInputs, TdhLeaf};
use chain_exec::typed::{
    self, Balance, BindingScan, CandidateAt, IdentityImport, RatingScan, RosterScan, TdhDay, ValidatorAuth,
};
use chain_exec::ExecError;
use chain_state::keys::{self, HolderKind};
use chain_state::state::StateView;
use chain_state::{records, State};
use chain_tx::codes::Reject;
use chain_tx::consensus::{
    decode_auth_item, encode_auth_item, validator_key_id, AuthItem, Authorization, ChainVote, Evidence,
};
use chain_tx::hash::{keccak256, unhex, unhex32, B32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2 as NET;
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value as Json;
use world::*;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/rv6-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap_or_else(|| panic!("not hex: {v}"))).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap_or_else(|| panic!("not hex: {v}"))).unwrap()
}

fn n(v: &Json) -> u64 {
    v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or_else(|| panic!("not a number: {v}"))
}

/// The validator whose wallet the import binds: an anchor account, keys 3
/// and 4, 200 TDH.
const VALIDATOR: &str = "g2";
/// A block's system budget at systemWorkBps 1,000.
const BUDGET: u64 = 2_000_000;
const X18: u128 = 1_000_000_000_000_000_000;

/// The anchor's accounts: (wallet label, keys, weight), the reference's
/// GENESIS.
type Accounts = Vec<(String, Vec<(usize, u16)>, u64)>;

fn genesis() -> Accounts {
    vec![
        ("g1".into(), vec![(0, 1), (1, 1), (2, 2)], 1_000),
        ("g2".into(), vec![(3, 1), (4, 1)], 200),
        ("g3".into(), vec![(5, 1), (6, 3)], 150),
        ("g4".into(), vec![(7, 1)], 150),
        ("g5".into(), vec![(8, 1), (9, 1)], 100),
        ("g6".into(), vec![(10, 1)], 100),
        ("g7".into(), vec![(11, 1)], 100),
    ]
}

/// The reference's `_base`: genesis, TDH day N0 applied with p1 and n1 at
/// 50 each, and 7 of the currency at g2's address account. Its world
/// writes no TdhDay header for day N0, so neither does this one; the
/// record day N0's lists make is returned for `LeavesOfN0` and `with_n0`.
fn base() -> (World, TdhDay) {
    let g = genesis();
    let at: Vec<GenesisAt<'_>> = g.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(NET), test_keys(), &at);
    let mut weights: Vec<([u8; 20], u64)> = g.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    weights.extend([(wallet("p1"), 50), (wallet("n1"), 50)]);
    w.tdh_day(N0, &weights);
    let n0 = typed::get::<TdhDay, _>(&w.s, &keys::tdh_day(N0)).unwrap();
    records::remove(&mut w.s, &keys::tdh_day(N0)).unwrap();
    let k = keys::balance(HolderKind::Address, &account(VALIDATOR), &chain_tx::ids::asset_fake6529());
    typed::put(&mut w.s, &k, &Balance { amount: 7 * X18 }).unwrap();
    (w, n0)
}

/// `f` on `w` with TdhDay[N0] in state: the reference's world reads day
/// N0's leaves beside its state, with no TdhDay header, and the roster fix
/// and the vote's rule set L contrast here reach them through the record.
/// `f`'s writes stay; the record goes again, so the roots are the
/// reference's.
fn with_n0<T>(w: &mut World, day: &TdhDay, f: impl FnOnce(&mut World) -> T) -> T {
    typed::put(&mut w.s, &keys::tdh_day(N0), day).unwrap();
    let out = f(w);
    records::remove(&mut w.s, &keys::tdh_day(N0)).unwrap();
    out
}

/// Day N0's lists for any day, as the reference's world reads its one set
/// of leaves; the change, pair and actor lists are the day's own.
struct LeavesOfN0<'a> {
    held: &'a HeldLists,
    n0: DayLists,
}

impl TdhInputs for LeavesOfN0<'_> {
    fn leaf(&self, _: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        self.held.leaf(&self.n0, a)
    }
    fn cluster(&self, _: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        self.held.cluster(&self.n0, cid)
    }
    fn change(&self, day: &DayLists, i: u32) -> Result<[u8; 20], ExecError> {
        self.held.change(day, i)
    }
    fn paired(&self, day: &DayLists, x: &[u8; 20], y: &[u8; 20]) -> Result<bool, ExecError> {
        self.held.paired(day, x, y)
    }
    fn actor(&self, day: &DayLists, w: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        self.held.actor(day, w)
    }
    fn leaf_under(&self, day: u32, wallet_root: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        self.held.leaf_under(day, wallet_root, a)
    }
}

/// Rule version 6's rule set over `r`'s clock and roster values: native
/// membership on (`Rules::native_membership`), at rule version 6's prices.
fn native_rules(r: &Rules) -> Rules {
    r.clone().into_row6_preview()
}

/// A copy of `w` under native membership, the reference's `_nat`.
fn native(w: &World) -> World {
    let mut c = w.clone();
    let sched = (*c.sched).clone().map_rule_sets(native_rules);
    c.sched = Rc::new(sched);
    c
}

fn native_params(w: &World) -> Params {
    Params { activation_day: N0, ..Params::new(w.rules_at(w.head.0)) }
}

/// The app records of `s`: every key outside the registration families.
fn app(s: &State) -> BTreeMap<Vec<u8>, Vec<u8>> {
    s.entries().unwrap().into_iter().filter(|(k, _)| k[0] != 0x0C).collect()
}

/// The records `before` and `after` differ in, ascending by key, a deleted
/// one as `None`: the reference's `_records`.
fn changed(before: &BTreeMap<Vec<u8>, Vec<u8>>, after: &BTreeMap<Vec<u8>, Vec<u8>>) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    let mut keys: Vec<&Vec<u8>> = before.keys().chain(after.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter().filter(|k| before.get(*k) != after.get(*k)).map(|k| (k.clone(), after.get(k).cloned())).collect()
}

fn want_changed(v: &Json) -> Vec<(Vec<u8>, Option<Vec<u8>>)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| (bytes(&r["stateKey"]), (!r["valueBytes"].is_null()).then(|| bytes(&r["valueBytes"]))))
        .collect()
}

/// The app root is the vector's; on a difference, every app record, to
/// set beside the reference's.
fn app_root_is(s: &State, want: &Json, at: &str) {
    if s.roots().0 != b32(want) {
        let dump: Vec<String> =
            app(s).iter().map(|(k, v)| format!("{} {}", chain_tx::hash::hex(k), chain_tx::hash::hex(v))).collect();
        panic!("{at}: the app root differs; the app records:\n{}", dump.join("\n"));
    }
}

/// The identities file's principals by its entries' legacy ids: the
/// reference's `_legacy`.
fn legacy(label: &str) -> [u8; 16] {
    keccak256(format!("P61 native consensus profile {label}").as_bytes())[..16].try_into().unwrap()
}

/// What the import did: (P, Q, the block's run, the app records changed).
struct Imported {
    p: B32,
    q: B32,
    run: import::ImportRun,
    changed: Vec<(Vec<u8>, Option<Vec<u8>>)>,
}

/// The reference's `_import`: the file's import whole in one block at
/// height 1, IdentityImport as its activation writes it (startMs slot 1's
/// start), then the block's run.
fn import_file(w: &mut World, file: &[u8]) -> Imported {
    let hash = keccak256(file);
    let plan = import::verify_bytes(&hash, Some(file), (1 << 53) - 1, 16).unwrap();
    let before = app(&w.s);
    let rec = IdentityImport {
        file_hash: hash,
        count: plan.count(),
        next: 0,
        start_ms: w.sched.slot_start_ms(1).unwrap(),
        done_height: 0,
    };
    typed::put(&mut w.s, &keys::identity_import(), &rec).unwrap();
    let run = import::run_block(&mut w.s, &Imports::of(Arc::new(plan.clone())), 8_192, BUDGET, 1).unwrap();
    assert!(import::completed(&w.s).unwrap(), "the import completes in its block");
    let by = |label: &str| {
        let i = plan.file().identities.iter().position(|e| e.legacy_id == legacy(label)).unwrap();
        plan.principal(i)
    };
    Imported { p: by("validator"), q: by("node"), run, changed: changed(&before, &app(&w.s)) }
}

/// The import as the vector's first nativeConsensus case gives it: P and
/// Q, the block's run, and the app records it changed.
fn import_is(i: &Imported, c: &Json) {
    assert_eq!((i.p, i.q), (b32(&c["principals"]["P"]), b32(&c["principals"]["Q"])), "P and Q");
    let k = i.run.of(1).copied().unwrap_or_default();
    let x = &c["import"];
    assert_eq!(
        (k.from, k.units, k.from + k.units, i.run.records, i.run.work, k.done),
        (n(&x["from"]), n(&x["units"]), n(&x["next"]), n(&x["records"]), n(&x["ru"]), x["done"].as_bool().unwrap()),
        "the import's block"
    );
    assert_eq!(i.changed, want_changed(&c["appRecordsChanged"]), "the import's records");
}

/// The days of N0 - 2 to N0 + 7 whose TdhDay record the world holds.
fn tdh_days(s: &State) -> Vec<u64> {
    (N0 - 2..N0 + 8).filter(|d| records::exists(s, &keys::tdh_day(*d)).unwrap()).map(u64::from).collect()
}

fn binding_scan(s: &State) -> BindingScan {
    typed::get::<BindingScan, _>(s, &keys::binding_scan()).unwrap()
}

fn binding_scan_is(b: &BindingScan, v: &Json, at: &str) {
    let got = (
        (u64::from(b.scan_day), u64::from(b.phase), b.next, u64::from(b.finished_day)),
        (b.wallet_root, u64::from(b.wallet_count), b.changes_root, u64::from(b.changes_count)),
        (b.pairs_root, u64::from(b.pairs_count), b.actors_root, u64::from(b.actors_count)),
    );
    let want = (
        (n(&v["scanDay"]), n(&v["phase"]), n(&v["next"]), n(&v["finishedDay"])),
        (b32(&v["walletRoot"]), n(&v["walletCount"]), b32(&v["changesRoot"]), n(&v["changesCount"])),
        (b32(&v["pairsRoot"]), n(&v["pairsCount"]), b32(&v["actorsRoot"]), n(&v["actorsCount"])),
    );
    assert_eq!(got, want, "{at}: BindingScan");
}

fn notes_json(notes: &[Note]) -> Vec<Json> {
    notes
        .iter()
        .map(|x| match x {
            Note::PassStart(d) => serde_json::json!({ "pass": d, "start": true }),
            Note::PassEnd(d) => serde_json::json!({ "pass": d, "end": true }),
            other => panic!("a note the step should not give under native membership: {other:?}"),
        })
        .collect()
}

/// TDH day `day` applied by TDH_DAILY_APPLY, its change list `changes`:
/// the reference's `_header`, every other field zero, and its cutoff block
/// a day of Ethereum's blocks after the last. Applied at the day's
/// tdhApplyFromMs under rule version 1's rule set, the logs' (`log_rules`),
/// not the world's rule version 6: rule version 6 applies a day only once
/// the attestations passed its root, and writes TdhHistory, neither of
/// which the reference models.
fn apply_day(w: &mut World, day: u32, changes: &[[u8; 20]]) {
    let item = TdhDailyApply {
        cycle_day: day,
        cutoff_number: 24_000_000 + u64::from(day - N0) * 7_200,
        changes_root: chain_exec::tdh::changes_root(changes),
        changes_count: changes.len() as u32,
        ..TdhDailyApply::default()
    };
    let params = Params { activation_day: N0, ..Params::new(log_rules(NET)) };
    let time_ms = u64::from(day) * DAY + u64::from(params.tdh_apply_from_ms);
    daily::apply(&mut w.s, &item.system_item(), &ApplyContext { params: &params, time_ms }).unwrap();
}

/// One block's binding step at `budget` under the world's native rules.
fn binding_step(w: &mut World, budget: u64) -> (u64, Vec<Note>) {
    let params = native_params(w);
    let mut notes = Vec::new();
    let block = Block { height: 2, time_ms: w.sched.slot_start_ms(4).unwrap() };
    let held = w.held.clone();
    let used =
        bindings::step::step(&mut w.s, &held, &params, budget, block, &mut notes, bindings::Detail::Spec).unwrap();
    (used, notes)
}

fn roster_scan_of(s: &State) -> (u64, u64, u64, u64, u64) {
    let r = typed::get::<RosterScan, _>(s, &keys::roster_scan()).unwrap();
    (r.scan_day.into(), r.next.into(), r.finished_day.into(), r.candidates.into(), r.oldest_roster.into())
}

fn roster_scan_want(v: &Json) -> (u64, u64, u64, u64, u64) {
    (n(&v["scanDay"]), n(&v["next"]), n(&v["finishedDay"]), n(&v["candidates"]), n(&v["oldestRoster"]))
}

fn rating_scan_of(s: &State) -> (u64, u64, u64, u64, u64, u64) {
    let r = typed::get::<RatingScan, _>(s, &keys::rating_scan()).unwrap();
    (
        r.raters1.into(),
        r.raters2.into(),
        r.scan_day.into(),
        r.scan_matter.into(),
        r.scan_next.into(),
        r.finished_day.into(),
    )
}

fn rating_scan_want(v: &Json) -> (u64, u64, u64, u64, u64, u64) {
    (n(&v["raters1"]), n(&v["raters2"]), n(&v["scanDay"]), n(&v["scanMatter"]), n(&v["scanNext"]), n(&v["finishedDay"]))
}

/// The roster scan and then the rating scan, each at a block's budget, as
/// the reference's `scans` runs them, at the prices of the rule set in
/// force; the rating scan's changed records are its own.
fn scans(w: &mut World, n0: &DayLists, e: &Json, at: &str) {
    assert_eq!(roster_scan_of(&w.s), roster_scan_want(&e["rosterScanBefore"]), "{at}: RosterScan before");
    let held = w.held.clone();
    let inputs = LeavesOfN0 { held: &held, n0: *n0 };
    let prices = chain_exec::prices::Prices::of(&w.rules_at(w.head.0));
    let r = chain_exec::consensus::roster::scan_step(&mut w.s, &inputs, &prices, BUDGET).unwrap();
    let rs = &e["rosterScan"];
    assert_eq!(r.work, n(&rs["work"]), "{at}: the roster scan's work");
    let want: Vec<(B32, u64, u64)> = rs["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (b32(&a["account"]), n(&a["weight"]), n(&a["work"])))
        .collect();
    assert_eq!(r.accounts, want, "{at}: the roster scan's accounts");
    assert_eq!(roster_scan_of(&w.s), roster_scan_want(&rs["after"]), "{at}: RosterScan after");
    let before = app(&w.s);
    let day = typed::get::<typed::Meta, _>(&w.s, &keys::meta()).unwrap().tdh_cycle_current;
    let mut cap_of = |v: &dyn StateView, p: &B32| chain_exec::ratings::cap::cap(v, &inputs, p);
    let used = scan::step(&mut w.s, day, BUDGET, &mut cap_of).unwrap();
    let x = &e["ratingScan"];
    assert_eq!(used, n(&x["work"]), "{at}: the rating scan's work");
    assert_eq!(rating_scan_of(&w.s), rating_scan_want(&x["after"]), "{at}: RatingScan after");
    assert_eq!(changed(&before, &app(&w.s)), want_changed(&x["appRecordsChanged"]), "{at}: the rating scan's records");
}

/// A binding step entry: its budget, the RU it used, its notes, BindingScan
/// before and after, the TDH days held, the changed records and the root.
fn step_is(w: &mut World, e: &Json, at: &str) {
    binding_scan_is(&binding_scan(&w.s), &e["bindingScanBefore"], &format!("{at}, before"));
    let before = app(&w.s);
    let (used, notes) = binding_step(w, n(&e["budget"]));
    assert_eq!(used, n(&e["used"]), "{at}: RU used");
    assert_eq!(notes_json(&notes), e["notes"].as_array().unwrap().clone(), "{at}: notes");
    binding_scan_is(&binding_scan(&w.s), &e["bindingScanAfter"], &format!("{at}, after"));
    assert_eq!(tdh_days(&w.s), e["tdhDays"].as_array().unwrap().iter().map(n).collect::<Vec<_>>(), "{at}: TDH days");
    assert_eq!(changed(&before, &app(&w.s)), want_changed(&e["appRecordsChanged"]), "{at}: records");
    app_root_is(&w.s, &e["appStateRoot"], at);
}

#[test]
fn native_binding_step() {
    let all = vectors();
    let v = &all["rv6"]["nativeBindingStep"];
    let file = bytes(&all["rv6"]["nativeConsensus"]["world"]["file"]);
    let (w0, day0) = base();
    let n0 = DayLists::of(N0, &day0);
    let mut w = native(&w0);
    let imported = import_file(&mut w, &file);
    assert_eq!(imported.p, b32(&v["principal"]), "P");
    import_is(&imported, &all["rv6"]["nativeConsensus"]["cases"][0]);
    let changes = [wallet(VALIDATOR), wallet("p1")];
    let mut steps = 0;
    for e in v["steps"].as_array().unwrap() {
        let at = e["name"].as_str().unwrap();
        if e.get("rosterScanBefore").is_some() {
            scans(&mut w, &n0, e, at);
        } else if e.get("bindingScanBefore").is_some() {
            step_is(&mut w, e, at);
            // No step marks P: its reconcileDay stays 0.
            let pr = typed::get::<typed::Principal, _>(&w.s, &keys::principal(&imported.p)).unwrap();
            assert_eq!(pr.reconcile_day, 0, "{at}: P's reconcileDay");
        } else {
            let day = e["tdhDays"].as_array().unwrap().iter().map(n).max().unwrap() as u32;
            let before = app(&w.s);
            apply_day(&mut w, day, &changes);
            let days: Vec<u64> = e["tdhDays"].as_array().unwrap().iter().map(n).collect();
            assert_eq!(tdh_days(&w.s), days, "{at}: TDH days");
            assert_eq!(changed(&before, &app(&w.s)), want_changed(&e["appRecordsChanged"]), "{at}: records");
            app_root_is(&w.s, &e["appStateRoot"], at);
        }
        steps += 1;
    }
    assert_eq!(steps, 11, "the vector's steps");

    // A pass under way (phase 1, MARK, none of its one changed address
    // run) when native membership starts: the world before the import,
    // day N0 + 1 applied with g2 alone changed.
    let u = &v["underWay"];
    let mut wu = w0.clone();
    apply_day(&mut wu, N0 + 1, &[wallet(VALIDATOR)]);
    let td = typed::get::<typed::TdhDay, _>(&wu.s, &keys::tdh_day(N0 + 1)).unwrap();
    let mid = BindingScan {
        scan_day: N0 + 1,
        phase: 1,
        next: 0,
        wallet_root: td.wallet_root,
        wallet_count: td.wallet_count,
        changes_root: td.changes_root,
        changes_count: td.changes_count,
        pairs_root: td.pairs_root,
        pairs_count: td.pairs_count,
        actors_root: td.actors_root,
        actors_count: td.actors_count,
        ..binding_scan(&wu.s)
    };
    typed::put(&mut wu.s, &keys::binding_scan(), &mid).unwrap();
    let mut wu = native(&wu);
    let at = u["name"].as_str().unwrap();
    binding_scan_is(&binding_scan(&wu.s), &u["bindingScanBefore"], &format!("{at}, before"));
    let before = app(&wu.s);
    let (used, notes) = binding_step(&mut wu, BUDGET);
    assert_eq!(used, n(&u["used"]), "{at}: RU used");
    assert_eq!(notes_json(&notes), u["notes"].as_array().unwrap().clone(), "{at}: notes");
    binding_scan_is(&binding_scan(&wu.s), &u["bindingScanAfter"], &format!("{at}, after"));
    assert_eq!(changed(&before, &app(&wu.s)), want_changed(&u["appRecordsChanged"]), "{at}: records");
    app_root_is(&wu.s, &u["appStateRoot"], at);
}

// ------------------------------------------------------- nativeConsensus

/// The registration records of `s`.
fn reg(s: &State) -> BTreeMap<Vec<u8>, Vec<u8>> {
    s.entries().unwrap().into_iter().filter(|(k, _)| k[0] == 0x0C).collect()
}

fn roots_are(s: &State, c: &Json, at: &str) {
    app_root_is(s, &c["appStateRoot"], at);
    assert_eq!(s.roots().1, b32(&c["registrationRoot"]), "{at}: the registration root");
}

/// An account's ValidatorAuth and its candidate entry: the reference's
/// `_entry`.
fn entry_of(s: &State, a: &B32) -> (ValidatorAuth, CandidateAt) {
    let va = typed::get::<ValidatorAuth, _>(s, &keys::validator_auth(a)).unwrap();
    assert!(va.candidate_at > 0, "on the candidate list");
    let e = typed::get::<CandidateAt, _>(s, &keys::candidate_at(va.candidate_at - 1)).unwrap();
    (va, e)
}

fn candidate_is(e: &CandidateAt, v: &Json, at: &str) {
    let got = (e.account, e.weight, u64::from(e.keys), u64::from(e.flags));
    let want = (b32(&v["account"]), n(&v["weight"]), n(&v["keys"]), n(&v["flags"]));
    assert_eq!(got, want, "{at}: the candidate entry");
    let got = (e.authorized_ms, e.last_vote_ms, u64::from(e.excluded_until_day));
    let want = (n(&v["authorizedMs"]), n(&v["lastVoteMs"]), n(&v["excludedUntilDay"]));
    assert_eq!(got, want, "{at}: the candidate entry's times");
}

fn validator_auth_is(a: &ValidatorAuth, v: &Json, at: &str) {
    let got = (a.auth_version, u64::from(a.auth_day), a.wallet.to_vec(), a.machine_group);
    let want = (n(&v["authVersion"]), n(&v["authDay"]), bytes(&v["wallet"]), b32(&v["machineGroup"]));
    assert_eq!(got, want, "{at}: ValidatorAuth");
    let got = (u64::from(a.keys), u64::from(a.listed), u64::from(a.candidate_at), a.weight, u64::from(a.weight_day));
    let want = (n(&v["keys"]), n(&v["listed"]), n(&v["candidateAt"]), n(&v["weight"]), n(&v["weightDay"]));
    assert_eq!(got, want, "{at}: ValidatorAuth's keys and weight");
    assert_eq!((a.authorized_ms, a.last_vote_ms), (n(&v["authorizedMs"]), n(&v["lastVoteMs"])), "{at}: times");
}

fn roster_is(f: &chain_exec::consensus::roster::Fixed, v: &Json, at: &str) {
    let r = &f.record;
    let x = &v["record"];
    let got = (r.roster_root, r.top, u64::from(r.keys), u64::from(r.accounts), r.w, r.x, r.f, u64::from(r.flags));
    let want = (
        b32(&x["rosterRoot"]),
        b32(&x["top"]),
        n(&x["keys"]),
        n(&x["accounts"]),
        n(&x["W"]),
        n(&x["X"]),
        n(&x["F"]),
        n(&x["flags"]),
    );
    assert_eq!(got, want, "{at}: the Roster record");
    let entry =
        |e: &RosterEntry| (e.key_id, e.pubkey.to_vec(), e.account, e.weight, u64::from(e.first), u64::from(e.active));
    let got: Vec<_> = f.entries.iter().map(entry).collect();
    let want: Vec<_> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                b32(&e["keyId"]),
                bytes(&e["pubkey"]),
                b32(&e["account"]),
                n(&e["weight"]),
                n(&e["first"]),
                n(&e["active"]),
            )
        })
        .collect();
    assert_eq!(got, want, "{at}: the roster's entries");
}

/// The records a step changed, as `changed` gives them.
type Changed = Vec<(Vec<u8>, Option<Vec<u8>>)>;

/// What a vote did: the vote, its roster index, the first-included
/// (slot, keyId, w), and the registration records it changed.
type Voted = (ChainVote, u32, Vec<(u64, B32, u64)>, Changed);

/// The reference's `vote`: Checkpoint[1] written, then a vote of slot 2 by
/// test key 3, with the justified source and target (1, that checkpoint),
/// applied by VOTES at slot 3.
fn vote_case(w: &mut World, at: &str) -> Voted {
    let cp = keccak256(b"P61 native checkpoint 1");
    typed::put(&mut w.s, &keys::checkpoint(1), &typed::Checkpoint { root: cp }).unwrap();
    let v = w.vote(2, root("native head"), w.finality().curr_justified, cp);
    let kid = w.keys[3].key_id;
    let r = w.rosters.0[&N0].iter().position(|e| e.key_id == kid).unwrap() as u32;
    let item = w.item(v, &BTreeMap::from([(r, 1)]), None);
    let before = reg(&w.s);
    let (sched, lists) = (w.sched.clone(), w.rosters.clone());
    let cx = ctx(3, w.head, &sched, &lists, &EveryHolder);
    let ran = votes::apply(&mut w.s, &cx, &[item], &mut Default::default())
        .unwrap()
        .unwrap_or_else(|r| panic!("{at}: VOTES refused {r:?}"));
    let firsts = ran.first.iter().map(|f| (f.slot, f.key_id, f.w)).collect();
    (v, r, firsts, changed(&before, &reg(&w.s)))
}

/// The vote as the vector gives it. Its rosterRoot is Roster[N0]'s, which
/// check 4 holds a vote to; the reference's names zero, which only an item
/// that skips VOTES' checks carries (its `apply_checked_votes`). No record
/// holds a vote's rosterRoot.
fn vote_is(v: &ChainVote, x: &Json, roster_n0: &B32, at: &str) {
    assert_eq!(v.roster_root, *roster_n0, "{at}: the vote names Roster[N0]'s root");
    assert_eq!(b32(&x["rosterRoot"]), [0; 32], "{at}: the vector's vote names zero");
    let got = (v.slot, v.head, v.source.epoch, v.source.root, v.target.epoch, v.target.root);
    let want = (
        n(&x["slot"]),
        b32(&x["head"]),
        n(&x["source"]["epoch"]),
        b32(&x["source"]["root"]),
        n(&x["target"]["epoch"]),
        b32(&x["target"]["root"]),
    );
    assert_eq!(got, want, "{at}: the vote");
}

/// An authorization the world signs: wallet label, test keys and shares,
/// principal and authVersion (`World::auth`).
type AuthArgs<'a> = (&'a str, &'a [(usize, u16)], B32, u64);

/// A refusal as the vectors give it: code, name and detail.
fn refusal(r: &Reject) -> (u64, String, u64) {
    (u64::from(r.code), chain_tx::codes::name(r.code).to_string(), u64::from(r.detail))
}

fn refusal_want(v: &Json) -> (u64, String, u64) {
    (n(&v["code"]), v["name"].as_str().unwrap().to_string(), n(&v["detail"]))
}

/// The item the vector's `itemBytes` decode to is its `authorization`,
/// field for field, with no limited key.
fn authorization_is(it: &Authorization, x: &Json, at: &str) {
    let got =
        (it.wallet.to_vec(), it.principal, it.auth_version, it.ref_block_number, it.ref_block_hash, it.machine_group);
    let want = (
        bytes(&x["wallet"]),
        b32(&x["principal"]),
        n(&x["authVersion"]),
        n(&x["refBlockNumber"]),
        b32(&x["refBlockHash"]),
        b32(&x["machineGroup"]),
    );
    assert_eq!(got, want, "{at}: the authorization");
    let keys: Vec<(Vec<u8>, u64, Vec<u8>)> =
        it.keys.iter().map(|k| (k.pubkey.to_vec(), u64::from(k.share), k.pop.to_vec())).collect();
    let want: Vec<(Vec<u8>, u64, Vec<u8>)> =
        x["keys"].as_array().unwrap().iter().map(|k| (bytes(&k["pubkey"]), n(&k["share"]), bytes(&k["pop"]))).collect();
    assert_eq!(keys, want, "{at}: the authorization's keys");
    assert_eq!(it.wallet_signature.to_vec(), bytes(&x["walletSignature"]), "{at}: the wallet's signature");
    let l = &x["limitedKey"];
    let empty = |k: &str| l[k].as_array().unwrap().is_empty();
    assert!(it.limited().is_none(), "{at}: no limited key");
    assert!(
        n(&l["granteeKind"]) == 0
            && b32(&l["grantee"]) == [0; 32]
            && n(&l["granteeKeyType"]) == 0
            && bytes(&l["granteePublicKey"]).is_empty()
            && empty("ops")
            && n(&l["flags"]) == 0
            && empty("scopes")
            && empty("budgets")
            && n(&l["notBefore"]) == 0
            && n(&l["expiresAt"]) == 0
            && n(&l["acceptMode"]) == 0,
        "{at}: the vector's limitedKey is the zero grant, no limited key"
    );
}

/// An applied AUTH item as the vector gives it: the account, its weight,
/// the keys, its Receivable, `listedBefore` (the account's `listed` before
/// the item, from `before`), `taken` (the item's keys whose KeyAuth names
/// another account before it, from `before`), the keys it moved with the
/// account each came from, AuthSource's source, CHAIN, and its work:
/// reads, writes, the
/// cap's wallets and RU, within 8.1's bound for a kind 1 item from rule
/// version 2 on, AuthSource's read and write in it
/// (`auth_work_bound_joined_at`).
fn applied_is(got: &auth::Applied, it: &Authorization, want: &Json, before: &State, rules: &Rules, at: &str) {
    let list = |k: &str| want[k].as_array().unwrap().iter().map(b32).collect::<Vec<_>>();
    assert_eq!((got.account, got.weight), (b32(&want["account"]), n(&want["weight"])), "{at}");
    let moved: Vec<(B32, B32)> =
        want["moved"].as_array().unwrap().iter().map(|m| (b32(&m["keyId"]), b32(&m["from"]))).collect();
    assert_eq!(got.moved, moved, "{at}: the keys moved and the accounts they came from");
    assert_eq!(
        (got.named.clone(), got.dropped.clone(), got.deleted.clone()),
        (list("named"), list("dropped"), list("deleted")),
        "{at}"
    );
    let receivable = want.get("receivable").filter(|r| !r.is_null()).map(bytes);
    assert_eq!(got.receivable.map(|w| w.to_vec()), receivable, "{at}: the Receivable");
    let listed = typed::get::<ValidatorAuth, _>(before, &keys::validator_auth(&got.account)).unwrap().listed;
    let taken = it
        .keys
        .iter()
        .filter(|k| {
            let key = keys::key_auth(&validator_key_id(&k.pubkey));
            records::exists(before, &key).unwrap()
                && typed::get::<typed::KeyAuth, _>(before, &key).unwrap().account != got.account
        })
        .count() as u64;
    let listed = u64::from(listed);
    assert_eq!((listed, taken), (n(&want["listedBefore"]), n(&want["taken"])), "{at}: listedBefore and taken");
    assert_eq!(got.source, Some(typed::AuthSource::CHAIN), "{at}: AuthSource CHAIN");
    assert_eq!(got.source.map(u64::from), Some(n(&want["source"])), "{at}: the vector's source");
    let w = &want["work"];
    assert_eq!(
        (got.work.reads, got.work.writes, got.work.cap_wallets, got.work.ru),
        (n(&w["reads"]), n(&w["writes"]), n(&w["capWallets"]), n(&w["ru"])),
        "{at}: work"
    );
    assert!(it.limited().is_none(), "{at}: no limited key");
    let bound = chain_tx::work::auth_work_bound_joined_at(
        rules.prices().auth(),
        got.work.cap_wallets,
        it.keys.len() as u64,
        taken,
        listed,
    );
    assert_eq!(bound, n(&w["bound"]), "{at}: the bound");
    assert!(got.work.ru <= bound, "{at}: within the bound");
}

/// The vector's rule version 2 entry (`authRules.entry`), built here and
/// held to it: rule version 2, no params, slot 4 at T0 + 1 day.
fn auth_rules_entry(e: &Json) -> Entry {
    let entry = Entry::new(2, vec![], 4, T0 + DAY);
    let got = (
        u64::from(entry.rule_version),
        entry.params.len(),
        entry.params_hash,
        entry.activation_slot,
        entry.activation_time_ms,
        entry.program_ids_root,
    );
    let want = (
        n(&e["ruleVersion"]),
        e["params"].as_array().unwrap().len(),
        b32(&e["paramsHash"]),
        n(&e["activationSlot"]),
        n(&e["activationTimeMs"]),
        b32(&e["programIdsRoot"]),
    );
    assert_eq!(got, want, "authRules: the rule version 2 entry");
    entry
}

/// What `auth_rules` did: rule version 2's activation, and the records it
/// and the TdhDay[N0] header changed.
struct AuthRules {
    seat: chain_exec::consensus::slot::SeatRefs,
    seats_changed: Changed,
    header_changed: Changed,
}

/// The `authRules` world: `w` with `entry` in its schedule, each rule set
/// rule version 6's under native membership (`native`'s mapping) or else
/// rule set L's, rule version 2's activation at the entry's slot, which
/// writes the anchor's accounts' AuthSource GRANT, and TdhDay[N0] with the
/// cutoff block check 7's bound reads.
fn auth_rules(w: &mut World, entry: Entry, native_membership: bool) -> AuthRules {
    let slot = entry.activation_slot;
    let rules = log_rules(NET);
    let sched = Schedule::new_l(vec![Entry::new(1, rules.params(), 0, T0), entry], NET);
    assert_eq!(sched.check(), Vec::<String>::new(), "authRules: the schedule");
    w.sched = Rc::new(if native_membership { sched.map_rule_sets(native_rules) } else { sched });
    let before = reg(&w.s);
    let (sched, lists) = (w.sched.clone(), w.rosters.clone());
    let cx = ctx(slot, w.head, &sched, &lists, &EveryHolder);
    let seat = chain_exec::consensus::slot::activate_seat_refs(&mut w.s, &cx, &w.seats, slot).unwrap();
    let seats_changed = changed(&before, &reg(&w.s));
    let before = app(&w.s);
    typed::put(&mut w.s, &keys::tdh_day(N0), &TdhDay { cutoff_number: 24_000_000, ..TdhDay::default() }).unwrap();
    AuthRules { seat, seats_changed, header_changed: changed(&before, &app(&w.s)) }
}

/// The native world's `authRules` steps as the vector gives them: the
/// activation's slot, work and AuthSource records, the header's record,
/// and both roots.
fn auth_rules_is(w: &World, r: &AuthRules, x: &Json) {
    let sr = &x["seatRefs"];
    let slot = n(&x["entry"]["activationSlot"]);
    assert_eq!((r.seat.slot, r.seat.work, r.seat.written), (slot, n(&sr["work"]), n(&sr["written"])), "authRules");
    assert_eq!(r.seats_changed, want_changed(&sr["registrationRecordsChanged"]), "authRules: AuthSource");
    assert_eq!(r.header_changed, want_changed(&x["tdhDay"]["appRecordsChanged"]), "authRules: TdhDay");
    roots_are(&w.s, x, "authRules");
}

/// One AUTH item at `slot` after the head, as `World::apply_item` runs
/// it, its TDH inputs day N0's lists (`LeavesOfN0`): the header
/// `auth_rules` writes holds no wallet list.
fn apply_auth_n0(w: &mut World, n0: &DayLists, slot: u64, it: &Authorization) -> Result<auth::Applied, Reject> {
    let (sched, held, lists, bls) = (w.sched.clone(), w.held.clone(), w.rosters.clone(), w.bls.clone());
    let inputs = LeavesOfN0 { held: &held, n0: *n0 };
    let params = w.params(slot);
    let block = Block { height: w.height + 1, time_ms: sched.slot_start_ms(slot).unwrap() };
    let env = Env { block, params: &params, tdh: &inputs, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let cx = ctx_with(slot, w.head, &sched, &lists, &EveryHolder, &*bls);
    let item = AuthItem::Authorization(Box::new(it.clone()));
    let domain = w.domain;
    auth::apply_items(&mut w.s, &cx, &env, &domain, &[item], &mut Default::default())
        .unwrap()
        .map(|mut a| a.remove(0))
        .map_err(|r| r.reject)
}

/// An incident as the vectors give it: (account, step, excludes, fromDay,
/// toDay).
type Done = (B32, u64, bool, u64, u64);

fn done(d: &faults::IncidentDone) -> Done {
    (d.account, u64::from(d.step), d.excludes, u64::from(d.from_day), u64::from(d.to_day))
}

fn done_want(v: &Json) -> Done {
    (b32(&v["account"]), n(&v["step"]), v["excludes"].as_bool().unwrap(), n(&v["fromDay"]), n(&v["toDay"]))
}

/// The accounts a double vote of test key 3 at slot 2 names in a FAULTS
/// block at slot 3, each with its incident, on a copy of `w`.
fn fault_named(w: &World, at: &str) -> Vec<Done> {
    let mut c = w.clone();
    let kid = c.keys[3].key_id;
    let mut d = c.double_votes(2, 3, &["native fault a", "native fault b"], None, None);
    let ev = Evidence::Votes { key_id: kid, a: Box::new(d.remove(0)), b: Box::new(d.remove(0)) };
    let (sched, lists) = (c.sched.clone(), c.rosters.clone());
    let cx = ctx(3, c.head, &sched, &lists, &EveryHolder);
    let section = faults::apply(&mut c.s, &cx, &[ev]).unwrap().unwrap_or_else(|r| panic!("{at}: FAULTS refused {r:?}"));
    let f = section.faults();
    assert_eq!(f.len(), 1, "{at}: one fault");
    f[0].incidents.iter().map(done).collect()
}

#[test]
fn native_consensus() {
    let all = vectors();
    let v = &all["rv6"]["nativeConsensus"];
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 9, "the vector's cases");
    let g2 = account(VALIDATOR);
    assert_eq!(g2, b32(&v["world"]["validatorAccount"]));
    let (w0, day0) = base();
    let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    tdh.extend([(wallet("p1"), 50), (wallet("n1"), 50)]);
    tdh.sort();
    let want_tdh: Vec<([u8; 20], u64)> = v["world"]["tdhDayN0"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (bytes(&x["wallet"]).try_into().unwrap(), n(&x["tdh"])))
        .collect();
    assert_eq!(tdh, want_tdh, "TDH day N0's weights");
    let cur = chain_tx::ids::asset_fake6529();
    let bal =
        |s: &State, k: HolderKind, h: &B32| typed::get::<Balance, _>(s, &keys::balance(k, h, &cur)).unwrap().amount;

    // 1. The import binds g2, with p1, to P and n1 to Q: no registration
    // record changes, g2's candidate entry keeps flags 1 (ADDRESS), its
    // ValidatorAuth stays, its 7 of the currency stay and P starts at 0.
    let c = &cases[0];
    let at = "case 1, the import";
    let mut wn = native(&w0);
    let (va0, e0) = entry_of(&wn.s, &g2);
    let reg0 = reg(&wn.s);
    let imported = import_file(&mut wn, &bytes(&v["world"]["file"]));
    import_is(&imported, c);
    assert_eq!(reg(&wn.s), reg0, "{at}: the import writes no registration record");
    assert_eq!(entry_of(&wn.s, &g2), (va0.clone(), e0.clone()), "{at}: g2's records stay");
    candidate_is(&e0, &c["candidateEntry"], at);
    validator_auth_is(&va0, &c["validatorAuth"], at);
    assert_eq!(bal(&wn.s, HolderKind::Address, &g2), 7 * X18, "{at}: g2's balance stays");
    assert_eq!(bal(&wn.s, HolderKind::Principal, &imported.p), 0, "{at}: P starts at 0");
    roots_are(&wn.s, c, at);
    // Rule set L: the binding hook sets BOUND, and the address account
    // reads as its principal.
    let mut wl = w0.clone();
    let mut pw = [wallet(VALIDATOR), wallet("p1")];
    pw.sort();
    let pl = wl.principal("validator", &pw, 1, [0; 32]);
    assert_eq!(pl, b32(&c["ruleSetL"]["principal"]), "{at}: rule set L's principal");
    candidate_is(&entry_of(&wl.s, &g2).1, &c["ruleSetL"]["candidateEntry"], &format!("{at}, rule set L"));

    // 2. The fix of N0 + 1 at slot 2: g2 stays with the anchor's keys and
    // weights, and the roster is the anchor's again; under rule set L the
    // binding leaves g2 off.
    let c = &cases[1];
    let at = "case 2, the fix";
    let anchor: Vec<(B32, u64)> =
        wn.rosters.0[&N0].iter().filter(|e| e.account == g2).map(|e| (e.key_id, e.weight)).collect();
    let want: Vec<(B32, u64)> =
        c["anchorEntries"].as_array().unwrap().iter().map(|e| (b32(&e["keyId"]), n(&e["weight"]))).collect();
    assert_eq!(anchor, want, "{at}: g2's anchor entries");
    assert_eq!(n(&c["slot"]), 2);
    let f = with_n0(&mut wn, &day0, |w| w.fix_roster(2, N0 + 1));
    roster_is(&f, &c["fix"], at);
    roots_are(&wn.s, c, at);
    let fl = with_n0(&mut wl, &day0, |w| w.fix_roster(2, N0 + 1));
    roster_is(&fl, &c["ruleSetL"], &format!("{at}, rule set L"));

    // 3. A vote by g2's key 3 raises g2's own lastVoteMs; under rule set
    // L, once P has authorized, the same vote raises P's.
    let c = &cases[2];
    let at = "case 3, the vote";
    let (vote, r, firsts, regs) = vote_case(&mut wn, at);
    let roster_n0 = typed::get::<typed::Roster, _>(&wn.s, &keys::roster(N0)).unwrap().roster_root;
    vote_is(&vote, &c["vote"], &roster_n0, at);
    assert_eq!((u64::from(r), wn.keys[3].key_id), (n(&c["rosterIndex"]), b32(&c["keyId"])), "{at}");
    let want: Vec<(u64, B32, u64)> =
        c["firstIncluded"].as_array().unwrap().iter().map(|f| (n(&f[0]), b32(&f[1]), n(&f[2]))).collect();
    assert_eq!(firsts, want, "{at}: first included");
    assert_eq!(regs, want_changed(&c["registrationRecordsChanged"]), "{at}: registration records");
    validator_auth_is(&entry_of(&wn.s, &g2).0, &c["validatorAuth"], at);
    roots_are(&wn.s, c, at);
    let mut wl2 = wl.clone();
    let it = wl2.auth("p1", &[(14, 1)], pl, 1);
    with_n0(&mut wl2, &day0, |w| w.apply_auth(1, &it))
        .unwrap_or_else(|r| panic!("{at}: rule set L's AUTH refused {r:?}"));
    let (_, _, _, regs) = vote_case(&mut wl2, at);
    let want = want_changed(&c["ruleSetL"]["registrationRecordsChanged"]);
    assert_eq!(regs, want, "{at}, rule set L: registration records");

    // 4 to 7. AUTH's check 6 under native membership, under rule version
    // 2's AUTH rules (`authRules`), one item after another in one world: a
    // non-zero principal is refused 0x2C13, field 2; principal zero from a
    // bound wallet is its address account's, its AuthSource CHAIN.
    let mut wa = wn.clone();
    let ar = &v["world"]["authRules"];
    let steps = auth_rules(&mut wa, auth_rules_entry(&ar["entry"]), true);
    auth_rules_is(&wa, &steps, ar);
    let n0 = DayLists::of(N0, &day0);
    let items: [AuthArgs<'_>; 4] = [
        ("p1", &[(14, 1)], imported.p, 1),
        ("p1", &[], imported.p, 1),
        ("n1", &[(17, 1)], [0; 32], 1),
        (VALIDATOR, &[(3, 1), (4, 1)], [0; 32], 2),
    ];
    for (i, (label, ks, principal, version)) in items.into_iter().enumerate() {
        let c = &cases[3 + i];
        let at = format!("case {}, AUTH from {label}", 4 + i);
        let item = bytes(&c["itemBytes"]);
        let it = decode_auth_item(&item).unwrap();
        authorization_is(&it, &c["authorization"], &at);
        assert_eq!(encode_auth_item(&wa.auth(label, ks, principal, version)).unwrap(), item, "{at}: the item");
        let slot = n(&c["slot"]);
        let (regs0, apps0, state_before) = (reg(&wa.s), app(&wa.s), wa.s.copy_full());
        match apply_auth_n0(&mut wa, &n0, slot, &it) {
            Err(r) => {
                assert!(c["applied"].is_null(), "{at}: refused {r:?}");
                assert_eq!(refusal(&r), refusal_want(&c["refused"]), "{at}: the refusal");
            }
            Ok(a) => {
                assert!(c["refused"].is_null(), "{at}: applied");
                applied_is(&a, &it, &c["applied"], &state_before, &wa.rules_at(slot), &at);
            }
        }
        let want = want_changed(&c["registrationRecordsChanged"]);
        assert_eq!(changed(&regs0, &reg(&wa.s)), want, "{at}: registration records");
        assert_eq!(changed(&apps0, &app(&wa.s)), want_changed(&c["appRecordsChanged"]), "{at}: app records");
        if let Some(l) = c.get("ruleSetL") {
            // Rule set L: the same schedule and authRules steps with
            // native membership off, n1 bound to its principal; the same
            // item refused.
            let mut wq = w0.clone();
            auth_rules(&mut wq, auth_rules_entry(&ar["entry"]), false);
            wq.principal("node", &[wallet("n1")], 1, [0; 32]);
            let it = wq.auth(label, ks, principal, version);
            let r = apply_auth_n0(&mut wq, &n0, slot, &it).unwrap_err();
            assert_eq!(refusal(&r), refusal_want(&l["refused"]), "{at}, rule set L");
        }
    }

    // 8. A fault of g2's key 3 on day N0 names g2's address account alone,
    // which takes the incident and its exclusion; under rule set L it
    // names g2 and P.
    let c = &cases[7];
    let at = "case 8, the fault";
    let kid = wn.keys[3].key_id;
    assert_eq!((kid, n(&c["faultDay"])), (b32(&c["keyId"]), u64::from(N0)), "{at}");
    let named = fault_named(&wn, at);
    let accounts: Vec<B32> = named.iter().map(|x| x.0).collect();
    assert_eq!(accounts, c["accounts"].as_array().unwrap().iter().map(b32).collect::<Vec<_>>(), "{at}: accounts");
    assert_eq!(named, c["incidents"].as_array().unwrap().iter().map(done_want).collect::<Vec<_>>(), "{at}");
    let mut wf = wn.clone();
    let rules = wf.rules_at(3);
    let before = app(&wf.s);
    for (a, want) in accounts.iter().zip(c["incidents"].as_array().unwrap()) {
        let d = faults::open_incident(&mut wf.s, &rules, N0, a, N0, false).unwrap().unwrap();
        assert_eq!(done(&d), done_want(want), "{at}: the incident");
    }
    assert_eq!(changed(&before, &app(&wf.s)), want_changed(&c["appRecordsChanged"]), "{at}: records");
    let records = c["incidentRecords"].as_array().unwrap();
    assert_eq!(records.len(), accounts.len(), "{at}: an Incident record for each account");
    for x in records {
        let i = chain_exec::settle::incident(&wf.s, &b32(&x["account"])).unwrap();
        let r = &x["record"];
        let got = (i.from_day, i.to_day, i.step, i.excluded_until_day, i.last_incident_day, i.prev_incident_day);
        let want = (
            n(&r["fromDay"]) as u32,
            n(&r["toDay"]) as u32,
            n(&r["step"]) as u8,
            n(&r["excludedUntilDay"]) as u32,
            n(&r["lastIncidentDay"]) as u32,
            n(&r["prevIncidentDay"]) as u32,
        );
        assert_eq!(got, want, "{at}: the Incident record");
    }
    roots_are(&wf.s, c, at);
    let named_l = fault_named(&wl, &format!("{at}, rule set L"));
    let want: Vec<Done> = c["ruleSetL"]["incidents"].as_array().unwrap().iter().map(done_want).collect();
    assert_eq!(named_l, want, "{at}, rule set L");
    let accounts_l: Vec<B32> = c["ruleSetL"]["accounts"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(named_l.iter().map(|x| x.0).collect::<Vec<_>>(), accounts_l, "{at}, rule set L: accounts");

    // 9. The settle's payout to g2's address account in AUTO: 1.14's
    // credit rule credits g2's address at once, bound or not, as
    // `settle::pay_out` credits an address account (`money::credit_address`
    // at the payout's height, 3). Under rule set L the same credit reads
    // through g2's binding and reaches P.
    let c = &cases[8];
    let at = "case 9, the payout";
    let x = c["auto"]["credits"][0]["amount"].as_u64().map(u128::from).unwrap();
    let credit = |w: &mut World| {
        let params = w.params(3);
        let block = Block { height: 3, time_ms: w.sched.slot_start_ms(3).unwrap() };
        let got = chain_exec::money::credit_address(&mut w.s, &wallet(VALIDATOR), x, &[0; 32], &block, &params);
        (params.reads_through_bindings(), got.unwrap())
    };
    let credits = |got: chain_exec::money::Credited| match got {
        chain_exec::money::Credited::Address => vec![("address".to_string(), wallet(VALIDATOR).to_vec(), x)],
        chain_exec::money::Credited::Principal(p) => vec![("principal".to_string(), p.to_vec(), x)],
        chain_exec::money::Credited::Pending(id) => vec![("pending".to_string(), id.to_vec(), x)],
    };
    let want_credits = |v: &Json| -> Vec<(String, Vec<u8>, u128)> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|c| (c["to"].as_str().unwrap().to_string(), bytes(&c["id"]), u128::from(n(&c["amount"]))))
            .collect()
    };
    let mut wp = wn.clone();
    let before = app(&wp.s);
    let (through, got) = credit(&mut wp);
    assert!(!through, "{at}: native membership reads no binding");
    assert_eq!(credits(got), want_credits(&c["auto"]["credits"]), "{at}: the credits");
    assert_eq!(changed(&before, &app(&wp.s)), want_changed(&c["auto"]["appRecordsChanged"]), "{at}: records");
    assert_eq!(bal(&wp.s, HolderKind::Address, &g2), 10 * X18, "{at}: g2's balance");
    let mut wlp = wl.clone();
    let (through, got) = credit(&mut wlp);
    assert!(through, "{at}, rule set L: the credit reads through the binding");
    assert_eq!(credits(got), want_credits(&c["ruleSetL"]["credits"]), "{at}, rule set L: the credits");
}
