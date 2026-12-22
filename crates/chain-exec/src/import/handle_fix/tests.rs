//! Kind 3, the handle corrections (P61 "Handle corrections: rule version
//! 13"): each unit's gates and writes, a block's
//! share, the activation, a restart mid-run, the start check and the files
//! a starting node needs; and the stateful groups of
//! vectors-handle-fix.json (`units`, `run`, `handleFixImport`,
//! `startCheck`, `filesNeeded`). Every principal and handle is made up.

use std::sync::Mutex;

use chain_state::State;
use chain_tx::codes;
use chain_tx::handle_fix as hf;
use chain_tx::hash::{keccak256, unhex, unhex32, ZERO32};
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value as Json;

use super::*;
use crate::import::{activate_in, check_started_at_in, files_needed, run_block_at_in, verify_files_in, Imports};
use crate::typed::{IdentityImport, Record};

const TAU: u64 = 1_796_947_200_000;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-handle-fix.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

fn h32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not a bytes32: {j}"))
}

fn person(st: &mut State, p: &B32, status: u8, handle: &str) {
    let pr = Principal { kind: Principal::PERSON, status, handle: handle.into(), ..Principal::default() };
    typed::put(st, &keys::principal(p), &pr).unwrap();
}

fn handle_rec(st: &mut State, h: &str, holder: B32, status: u8, since: u64, until: u64) {
    let r = Handle { principal_id: holder, status, since, reserved_until: until };
    typed::put(st, &keys::handle(h), &r).unwrap();
}

fn principal_of(st: &State, p: &B32) -> Option<Principal> {
    let k = keys::principal(p);
    records::exists(st, &k).unwrap().then(|| typed::get::<Principal, _>(st, &k).unwrap())
}

fn handle_of(st: &State, h: &str) -> Option<Handle> {
    let k = keys::handle(h);
    records::exists(st, &k).unwrap().then(|| typed::get::<Handle, _>(st, &k).unwrap())
}

fn pid(n: u8) -> B32 {
    keccak256(&[b'p', n])
}

/// A unit writes no HandleClaimAt and no HandleTakeBack.
fn nothing_else(st: &State, p: &B32) {
    assert!(!records::exists(st, &keys::handle_claim_at(p)).unwrap(), "no HandleClaimAt");
    assert!(!records::exists(st, &keys::handle_take_back(p)).unwrap(), "no HandleTakeBack");
}

#[test]
fn the_constants_are_the_vectors() {
    let v = vectors();
    assert_eq!(u(&v["unitRu"]), UNIT_RU);
    assert_eq!(UNIT_RU, 8_400);
    assert_eq!(u(&v["unitRecords"]), UNIT_RECORDS);
    assert_eq!(u(&v["onceRecords"]), 1, "the cursor alone");
    assert_eq!(s(&v["family"]), format!("0x{:04X}", keys::HANDLE_FIX_IMPORT_FAMILY));
    assert_eq!(s(&v["key"]), format!("0x{HANDLE_FIX_FILE_HASH:04X}"));
}

/// The `units` group: a free handle and an expired reservation are
/// written; a CLAIMED handle, a live reservation, the identity's own live
/// take-back reservation, a handle already, no identity, and a MERGED and
/// a MERGING identity are skipped, each with its reason.
#[test]
fn each_unit_writes_or_skips_as_the_vectors_say() {
    let v = vectors();
    let cases = v["units"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for c in cases {
        let name = s(&c["case"]);
        let (p, h, tau) = (h32(&c["principal"]), s(&c["handleText"]), u(&c["tau"]));
        let mut st = State::new();
        if let Some(pb) = c["principalBefore"].as_object() {
            person(&mut st, &p, u(&pb["status"]) as u8, s(&pb["handle"]));
        }
        if let Some(hb) = c["handleBefore"].as_object() {
            let (holder, status) = (h32(&hb["holder"]), u(&hb["status"]) as u8);
            handle_rec(&mut st, h, holder, status, u(&hb["since"]), u(&hb["reservedUntil"]));
        }
        let got = unit(&mut st, &p, h, tau).unwrap();
        assert_eq!(got, c["skipped"].as_str(), "{name}");
        let written: Vec<&str> = c["written"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(written.is_empty(), got.is_some(), "{name}");
        match c["principalAfter"].as_object() {
            None => assert_eq!(principal_of(&st, &p), None, "{name}"),
            Some(pa) => {
                let pr = principal_of(&st, &p).unwrap();
                assert_eq!((u64::from(pr.status), pr.handle.as_str()), (u(&pa["status"]), s(&pa["handle"])), "{name}");
            }
        }
        match c["handleAfter"].as_object() {
            None => assert_eq!(handle_of(&st, h), None, "{name}"),
            Some(ha) => {
                let r = handle_of(&st, h).unwrap();
                let want = (h32(&ha["holder"]), u(&ha["status"]), u(&ha["since"]), u(&ha["reservedUntil"]));
                assert_eq!((r.principal_id, u64::from(r.status), r.since, r.reserved_until), want, "{name}");
            }
        }
        nothing_else(&st, &p);
    }
}

/// Gate 1 asks for ACTIVE itself: a HELD identity, which counts as ACTIVE
/// for a recipient or a signer, is skipped as not ACTIVE.
#[test]
fn a_held_identity_is_skipped_as_not_active() {
    let (p, mut st) = (pid(1), State::new());
    person(&mut st, &p, Principal::HELD, "");
    assert_eq!(unit(&mut st, &p, "fix_one", TAU).unwrap(), Some(SKIP_NOT_ACTIVE));
    assert_eq!(handle_of(&st, "fix_one"), None);
    assert_eq!(principal_of(&st, &p).unwrap().handle, "");
}

#[test]
fn a_claimed_handle_is_never_written_over() {
    let (p, q, mut st) = (pid(1), pid(2), State::new());
    person(&mut st, &p, Principal::ACTIVE, "");
    handle_rec(&mut st, "fix_one", q, Handle::CLAIMED, 5, 0);
    assert_eq!(unit(&mut st, &p, "fix_one", TAU).unwrap(), Some(SKIP_CLAIMED));
    assert_eq!(handle_of(&st, "fix_one").unwrap().principal_id, q, "still the other holder's");
    assert_eq!(principal_of(&st, &p).unwrap().handle, "");
}

#[test]
fn a_live_reservation_is_never_written_over_the_identitys_own_take_back_included() {
    for holder in [ZERO32, pid(1)] {
        let (p, mut st) = (pid(1), State::new());
        person(&mut st, &p, Principal::ACTIVE, "");
        handle_rec(&mut st, "fix_one", holder, Handle::RESERVED, 5, TAU + 1);
        assert_eq!(unit(&mut st, &p, "fix_one", TAU).unwrap(), Some(SKIP_RESERVED));
        let r = handle_of(&st, "fix_one").unwrap();
        assert_eq!((r.status, r.reserved_until, r.principal_id), (Handle::RESERVED, TAU + 1, holder));
        assert_eq!(principal_of(&st, &p).unwrap().handle, "");
        // At reservedUntil it has expired, and the unit writes it.
        assert_eq!(unit(&mut st, &p, "fix_one", TAU + 1).unwrap(), None);
        assert_eq!(handle_of(&st, "fix_one").unwrap().status, Handle::CLAIMED);
    }
}

/// A Handle record of a status neither CLAIMED nor RESERVED, 0 or 3, which
/// no code writes, is not written over and does not stop the block: gate 2
/// does not pass, and the unit skips it with its own reason.
#[test]
fn a_handle_of_no_known_status_is_skipped_and_never_written_over() {
    for status in [0, 3] {
        let (p, q, mut st) = (pid(1), pid(2), State::new());
        person(&mut st, &p, Principal::ACTIVE, "");
        handle_rec(&mut st, "fix_one", q, status, 5, 0);
        assert_eq!(unit(&mut st, &p, "fix_one", TAU).unwrap(), Some(SKIP_UNKNOWN), "status {status}");
        let r = handle_of(&st, "fix_one").unwrap();
        assert_eq!((r.principal_id, r.status, r.since), (q, status, 5), "status {status}");
        assert_eq!(principal_of(&st, &p).unwrap().handle, "", "status {status}");
        nothing_else(&st, &p);
    }
    // In a block's share: the skip is reported, the cursor moves on, and the
    // run completes.
    let fixes = vec![HandleFix { principal: pid(1), handle: "fix_one".into() }];
    let hash = hf::file_hash(&hf::encode(&fixes));
    let mut st = State::new();
    person(&mut st, &pid(1), Principal::ACTIVE, "");
    handle_rec(&mut st, "fix_one", pid(2), 3, 5, 0);
    let rec = IdentityImport { file_hash: hash, count: 1, next: 0, start_ms: TAU, done_height: 0 };
    HandleFixes.put_cursor(&mut st, &rec).unwrap();
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    let imports = Imports::of(Arc::new(FixPlan::new(hash, fixes)));
    let r = run_block_at_in(&kinds, &mut st, &imports, 6_400, 2_000_000, 9, Some(TAU)).unwrap();
    let skipped = crate::import::Skipped { kind: KIND, unit: 0, reason: SKIP_UNKNOWN };
    assert_eq!(r.skipped, vec![skipped]);
    assert_eq!(r.of(KIND).map(|k| k.done), Some(true));
    assert_eq!((cursor_of(&st).next, cursor_of(&st).done_height), (1, 9));
}

#[test]
fn an_identity_with_a_handle_gets_no_second_one() {
    let (p, mut st) = (pid(1), State::new());
    person(&mut st, &p, Principal::ACTIVE, "fix_kept");
    assert_eq!(unit(&mut st, &p, "fix_one", TAU).unwrap(), Some(SKIP_HAS_HANDLE));
    assert_eq!(handle_of(&st, "fix_one"), None);
    assert_eq!(principal_of(&st, &p).unwrap().handle, "fix_kept");
}

#[test]
fn a_merged_or_merging_identity_gets_no_handle() {
    for status in [Principal::MERGED, Principal::MERGING] {
        let (p, mut st) = (pid(1), State::new());
        person(&mut st, &p, status, "");
        assert_eq!(unit(&mut st, &p, "fix_one", TAU).unwrap(), Some(SKIP_NOT_ACTIVE), "status {status}");
        assert_eq!(handle_of(&st, "fix_one"), None, "status {status}");
        assert_eq!(principal_of(&st, &p).unwrap().handle, "", "status {status}");
    }
}

#[test]
fn a_free_handle_is_written_as_a_first_claim_and_nothing_else() {
    let (p, mut st) = (pid(1), State::new());
    person(&mut st, &p, Principal::ACTIVE, "");
    assert_eq!(unit(&mut st, &p, "fix_one", TAU).unwrap(), None);
    let r = handle_of(&st, "fix_one").unwrap();
    assert_eq!((r.principal_id, r.status, r.since, r.reserved_until), (p, Handle::CLAIMED, TAU, 0));
    let pr = principal_of(&st, &p).unwrap();
    assert_eq!((pr.status, pr.handle.as_str(), pr.kind), (Principal::ACTIVE, "fix_one", Principal::PERSON));
    nothing_else(&st, &p);
    // No identity: skipped, nothing written.
    let mut empty = State::new();
    assert_eq!(unit(&mut empty, &p, "fix_one", TAU).unwrap(), Some(SKIP_NO_IDENTITY));
    assert_eq!(handle_of(&empty, "fix_one"), None);
}

/// A kind before kind 3 for the runner alone: one unit of one record, its
/// cursor kept in memory.
struct Earlier(Mutex<Option<IdentityImport>>);

#[derive(Debug)]
struct EarlierPlan(B32);

struct Nothing;

impl Kind for Earlier {
    fn id(&self) -> u8 {
        2
    }
    fn name(&self) -> &'static str {
        "earlier"
    }
    fn file_name(&self) -> &'static str {
        "earlier"
    }
    fn hash_key(&self) -> u16 {
        0x0698
    }
    fn hash_key_name(&self) -> &'static str {
        "earlierFileHash"
    }
    fn refusal_fields(&self) -> (u32, u32) {
        (6, 7)
    }
    fn cursor_key(&self) -> Vec<u8> {
        keys::identity_import()
    }
    fn cursor(&self, _: &dyn StateView) -> Result<Option<IdentityImport>, ExecError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn put_cursor(&self, _: &mut dyn StateWrite, c: &IdentityImport) -> Result<(), ExecError> {
        *self.0.lock().unwrap() = Some(c.clone());
        Ok(())
    }
    fn plan(&self, hash: B32, _: &[u8], _: &Rules) -> Result<Arc<dyn Plan>, FileRefused> {
        Ok(Arc::new(EarlierPlan(hash)))
    }
}

impl Plan for EarlierPlan {
    fn kind(&self) -> u8 {
        2
    }
    fn file_hash(&self) -> B32 {
        self.0
    }
    fn count(&self) -> u64 {
        1
    }
    fn unit_records(&self, _: u64) -> u64 {
        1
    }
    fn once_records(&self) -> u64 {
        0
    }
    fn block<'a>(&'a self, _: &dyn StateWrite, _: u64, _: u64) -> Result<Box<dyn Units + 'a>, ExecError> {
        Ok(Box::new(Nothing))
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl Units for Nothing {
    fn write(&mut self, _: &mut dyn StateWrite, _: u64) -> Result<(), ExecError> {
        Ok(())
    }
    fn finish(self: Box<Self>, _: &mut dyn StateWrite) -> Result<(), ExecError> {
        Ok(())
    }
}

fn two_entry_file(v: &Json) -> (Vec<HandleFix>, Vec<u8>) {
    let fixes: Vec<HandleFix> = v["file"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| HandleFix { principal: h32(&e[0]), handle: s(&e[1]).to_string() })
        .collect();
    let raw = hf::encode(&fixes);
    assert_eq!(Some(raw.clone()), unhex(s(&v["file"]["bytes"])));
    (fixes, raw)
}

/// The two-entry file's state before its block, as the vectors set it: both
/// identities ACTIVE with no handle, the second handle RESERVED until a ms
/// before the block, the run started a minute before.
fn run_state(fixes: &[HandleFix], hash: B32) -> State {
    let mut st = State::new();
    for f in fixes {
        person(&mut st, &f.principal, Principal::ACTIVE, "");
    }
    handle_rec(&mut st, &fixes[1].handle, ZERO32, Handle::RESERVED, 1, TAU - 1);
    let rec = IdentityImport { file_hash: hash, count: 2, next: 0, start_ms: TAU - 60_000, done_height: 0 };
    HandleFixes.put_cursor(&mut st, &rec).unwrap();
    st
}

fn cursor_of(st: &State) -> IdentityImport {
    HandleFixes.cursor(st).unwrap().unwrap()
}

/// The `run` group: both units in one block; under a cap of 3 records and
/// of 2, where the first unit always runs; after an earlier import ran a
/// unit in the block with 3 records left (one unit) and 2 (none); and
/// under a 10,000 RU budget (one unit).
#[test]
fn a_block_runs_the_units_its_records_and_budget_hold() {
    let v = vectors();
    let (fixes, raw) = two_entry_file(&v);
    let hash = hf::file_hash(&raw);
    let plan: Arc<dyn Plan> = Arc::new(FixPlan::new(hash, fixes.clone()));
    let eh = [0xEE; 32];
    let earlier_plan: Arc<dyn Plan> = Arc::new(EarlierPlan(eh));
    let imports = Imports::new(vec![plan, earlier_plan]);
    let cases = v["run"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let name = s(&c["case"]);
        let mut st = run_state(&fixes, hash);
        let (budget, left) = (u(&c["budgetRu"]), u(&c["recordsLeft"]));
        let earlier = Earlier(Mutex::new(None));
        let run = if c["earlierImportRanAUnit"].as_bool().unwrap() {
            *earlier.0.lock().unwrap() = Some(IdentityImport { file_hash: eh, count: 1, ..IdentityImport::default() });
            // Its unit and cursor take 2 records and 1,000 RU first.
            let kinds: [&dyn Kind; 2] = [&earlier, &HandleFixes];
            let (cap, ru) = (left + 2, budget + IMPORT_UNIT_RU);
            let r = run_block_at_in(&kinds, &mut st, &imports, cap, ru, 100, Some(TAU)).unwrap();
            assert_eq!(r.of(2).map(|k| (k.units, k.records)), Some((1, 2)), "{name}");
            r
        } else {
            let kinds: [&dyn Kind; 1] = [&HandleFixes];
            run_block_at_in(&kinds, &mut st, &imports, left, budget, 100, Some(TAU)).unwrap()
        };
        let got = run.of(KIND).map_or((0, 0, 0), |k| (k.units, k.units * UNIT_RU, k.records));
        assert_eq!(got, (u(&c["unitsRun"]), u(&c["ru"]), u(&c["recordsCounted"])), "{name}");
        assert_eq!(run.skipped.len() as u64, u(&c["skipped"]), "{name}");
        let want = &c["handleFixImport"];
        let cur = cursor_of(&st);
        let got = (cur.file_hash, cur.count, cur.next, cur.start_ms, cur.done_height);
        let fields = ["count", "next", "startMs", "doneHeight"].map(|f| u(&want[f]));
        assert_eq!(got, (h32(&want["fileHash"]), fields[0], fields[1], fields[2], fields[3]), "{name}");
        // Each written pair is the entry's: the handle CLAIMED at the block's
        // time, and the principal's handle.
        for w in c["written"].as_array().unwrap() {
            match s(&w[0]) {
                "Handle" => {
                    let r = handle_of(&st, s(&w[1])).unwrap();
                    assert_eq!((r.status, r.since, r.reserved_until), (Handle::CLAIMED, TAU, 0), "{name}");
                }
                "Principal" => assert!(!principal_of(&st, &h32(&w[1])).unwrap().handle.is_empty(), "{name}"),
                other => panic!("{name}: a write to {other}"),
            }
        }
        let units_run = cur.next;
        for (i, f) in fixes.iter().enumerate() {
            let written = (i as u64) < units_run;
            assert_eq!(principal_of(&st, &f.principal).unwrap().handle == f.handle, written, "{name}, entry {i}");
        }
    }
}

/// HandleFixImport's state key and value after the two-entry run, and its
/// 134 bytes.
#[test]
fn the_run_record_is_the_vectors() {
    let v = vectors();
    let (fixes, raw) = two_entry_file(&v);
    let hash = hf::file_hash(&raw);
    let imports = Imports::of(Arc::new(FixPlan::new(hash, fixes.clone())));
    let mut st = run_state(&fixes, hash);
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    let r = run_block_at_in(&kinds, &mut st, &imports, 6_400, 2_000_000, 100, Some(TAU)).unwrap();
    assert!(r.of(KIND).unwrap().done);
    let want = &v["handleFixImport"];
    let key = keys::handle_fix_import();
    assert_eq!(Some(key.clone()), unhex(s(&want["stateKey"])));
    let value = records::encode_value(keys::HANDLE_FIX_IMPORT_FAMILY, records::read(&st, &key).unwrap()).unwrap();
    assert_eq!(Some(value.clone()), unhex(s(&want["value"])));
    assert_eq!(key.len() as u64 + value.len() as u64 + 64, u(&want["sizeBytes"]));
    assert_eq!(u(&v["handleFixImportBytes"]), 134);
    // A block after the run completed runs no unit and writes nothing.
    let again = run_block_at_in(&kinds, &mut st, &imports, 6_400, 2_000_000, 101, Some(TAU + 1)).unwrap();
    assert_eq!(again, crate::import::ImportRun::default());
    assert_eq!(cursor_of(&st).done_height, 100);
}

/// A node that stops mid-run builds its plan again from the file and goes
/// on from the cursor: one unit a block, as the whole run in one block.
#[test]
fn a_restart_mid_run_resumes_from_the_cursor() {
    let fixes = vec![
        HandleFix { principal: [1; 32], handle: "fix_one".into() },
        HandleFix { principal: [2; 32], handle: "fix_two".into() },
        HandleFix { principal: [3; 32], handle: "fix_three".into() },
    ];
    let raw = hf::encode(&fixes);
    let hash = hf::file_hash(&raw);
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    let fresh = |st: &mut State| {
        for f in &fixes {
            person(st, &f.principal, Principal::ACTIVE, "");
        }
        let rec = IdentityImport { file_hash: hash, count: 3, next: 0, start_ms: TAU, done_height: 0 };
        HandleFixes.put_cursor(st, &rec).unwrap();
    };
    let plan_of = || Imports::new(vec![HandleFixes.plan(hash, &raw, &Rules::with_later_ops([1; 32])).unwrap()]);
    let mut whole = State::new();
    fresh(&mut whole);
    run_block_at_in(&kinds, &mut whole, &plan_of(), 6_400, 2_000_000, 7, Some(TAU)).unwrap();
    let mut st = State::new();
    fresh(&mut st);
    // One unit a block: a cap of 3 records holds the first unit only.
    for (height, next) in [(5, 1), (6, 2)] {
        let r = run_block_at_in(&kinds, &mut st, &plan_of(), 3, 2_000_000, height, Some(TAU)).unwrap();
        assert_eq!((r.units(), cursor_of(&st).next), (1, next));
    }
    // The node restarts: a new plan from the file, and the cursor's place.
    let restarted = plan_of();
    assert_eq!(cursor_of(&st).next, 2);
    let r = run_block_at_in(&kinds, &mut st, &restarted, 3, 2_000_000, 7, Some(TAU)).unwrap();
    assert_eq!(r.of(KIND).map(|k| (k.from, k.units, k.done)), Some((2, 1, true)));
    assert_eq!(cursor_of(&st), cursor_of(&whole), "the same run's record, doneHeight 7");
    for f in &fixes {
        assert_eq!(principal_of(&st, &f.principal), principal_of(&whole, &f.principal));
        assert_eq!(handle_of(&st, &f.handle), handle_of(&whole, &f.handle));
    }
}

/// Kind 3 waits until IdentityImport has completed and, where WavesImport
/// exists, until that has; with no WavesImport it waits on the identity
/// import alone.
#[test]
fn the_run_waits_for_the_identity_import_and_for_the_waves_import_where_it_exists() {
    let fixes = vec![HandleFix { principal: [1; 32], handle: "fix_one".into() }];
    let raw = hf::encode(&fixes);
    let hash = hf::file_hash(&raw);
    let imports = Imports::of(Arc::new(FixPlan::new(hash, fixes.clone())));
    let setup = || {
        let mut st = State::new();
        person(&mut st, &[1; 32], Principal::ACTIVE, "");
        let rec = IdentityImport { file_hash: hash, count: 1, next: 0, start_ms: TAU, done_height: 0 };
        HandleFixes.put_cursor(&mut st, &rec).unwrap();
        st
    };
    let ks = crate::import::kinds();
    // No IdentityImport: it waits.
    let mut st = setup();
    let r = run_block_at_in(ks, &mut st, &imports, 6_400, 2_000_000, 1, Some(TAU)).unwrap();
    assert_eq!(r, crate::import::ImportRun::default());
    // IdentityImport completed, no WavesImport: it runs.
    let done = IdentityImport { file_hash: [9; 32], count: 4, next: 4, start_ms: 0, done_height: 1 };
    records::write(&mut st, &keys::identity_import(), done.to_fields()).unwrap();
    let r = run_block_at_in(ks, &mut st, &imports, 6_400, 2_000_000, 2, Some(TAU)).unwrap();
    assert_eq!(r.of(KIND).map(|k| k.units), Some(1));
    // IdentityImport and WavesImport completed: it runs.
    let mut st = setup();
    records::write(&mut st, &keys::identity_import(), done.to_fields()).unwrap();
    records::write(&mut st, &keys::waves_import(), done.to_fields()).unwrap();
    let r = run_block_at_in(ks, &mut st, &imports, 6_400, 2_000_000, 2, Some(TAU)).unwrap();
    assert_eq!(r.of(KIND).map(|k| k.units), Some(1));
    // WavesImport under way: kind 3 waits behind it (its file is not this
    // node's here, so the block stops before kind 3 is reached).
    let mut st = setup();
    records::write(&mut st, &keys::identity_import(), done.to_fields()).unwrap();
    let open = IdentityImport { next: 1, done_height: 0, ..done };
    records::write(&mut st, &keys::waves_import(), open.to_fields()).unwrap();
    assert!(run_block_at_in(ks, &mut st, &imports, 6_400, 2_000_000, 2, Some(TAU)).is_err());
    assert_eq!(cursor_of(&st).next, 0, "kind 3 ran no unit");
    // Without the block's time the units do not run.
    let mut st = setup();
    let alone: [&dyn Kind; 1] = [&HandleFixes];
    assert!(run_block_at_in(&alone, &mut st, &imports, 6_400, 2_000_000, 2, None).is_err());
}

/// Entry 0 of rule version 1, then entries at epochs 10, 20, ... setting
/// handleFixFileHash to each of `hashes` in turn (a stand-in for row 13's
/// entries, which no row registers yet); and each entry's activation slot.
fn sched_of(hashes: &[B32]) -> (Schedule, Vec<u64>) {
    let p0 = crate::params::Params::v1();
    let r = &p0.rules;
    let mut entries = vec![p0.lone_schedule().entries()[0].clone()];
    let mut slots = Vec::new();
    for (i, h) in hashes.iter().enumerate() {
        let x = 10 * (i as u64 + 1) * u64::from(r.slots_per_epoch);
        entries.push(Entry::new(r.version, vec![(HANDLE_FIX_FILE_HASH, h.to_vec())], x, x * u64::from(r.slot_ms)));
        slots.push(x);
    }
    (Schedule::new(entries, p0.network_id), slots)
}

fn detail(r: &Option<FileRefused>) -> (u64, u64) {
    match r {
        None => (0, 0),
        Some(r) => (u64::from(codes::GENESIS_FILES), u64::from(r.field()) << 16),
    }
}

fn code_of(j: &Json) -> u64 {
    u64::from_str_radix(s(j).trim_start_matches("0x"), 16).unwrap()
}

/// The `startCheck` group: a node starting from the anchor before an entry
/// that names the file needs it. The file as named passes; no file, or one
/// of another hash, is refused with field 8; each broken file, an empty
/// one among them, with field 9.
#[test]
fn the_start_check_refuses_each_missing_or_broken_file() {
    let v = vectors();
    let cases = v["startCheck"].as_array().unwrap();
    let good = unhex(s(&v["file"]["bytes"])).unwrap();
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    for c in cases {
        let name = s(&c["case"]);
        let bytes = c["bytes"].as_str().map(|b| unhex(b).unwrap());
        // The hash the schedule names: the carried file's, but for the
        // case of a file with another hash.
        let want = match name {
            "a file with another hash" => keccak256(b"another file"),
            _ => hf::file_hash(bytes.as_deref().unwrap_or(&good)),
        };
        let (sched, _) = sched_of(&[want]);
        let carried: Vec<(String, Vec<u8>)> = bytes.into_iter().map(|b| (hf::file_name(&want), b)).collect();
        let files: Vec<(&str, &[u8])> = carried.iter().map(|(n, b)| (n.as_str(), &b[..])).collect();
        let imports = verify_files_in(&kinds, &sched, &files).unwrap();
        let r = check_started_at_in(&kinds, &State::new(), &imports, 0).unwrap();
        assert_eq!(detail(&r), (code_of(&c["code"]), u(&c["detail"])), "{name}");
    }
    // An empty file, a broken one, by name.
    let empty = hf::encode(&[]);
    let (sched, _) = sched_of(&[hf::file_hash(&empty)]);
    let name = hf::file_name(&hf::file_hash(&empty));
    let imports = verify_files_in(&kinds, &sched, &[(name.as_str(), &empty[..])]).unwrap();
    let r = check_started_at_in(&kinds, &State::new(), &imports, 0).unwrap();
    assert!(matches!(r, Some(FileRefused::Broken { field: FIELD_BROKEN, rule: 1, .. })), "{r:?}");
}

/// The hash first (4.7): a file longer than any Handle fixes v1 file under
/// a needed hash's name whose keccak256 is another is field 8, whatever its
/// length; one whose keccak256 is the needed hash does not decode, field 9.
/// Either is refused only when needed.
#[test]
fn a_file_over_the_cap_is_held_to_its_hash_first() {
    let over = vec![0u8; hf::MAX_FILE_BYTES as usize + 1];
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    let want = [0x77; 32];
    let (sched, slots) = sched_of(&[want]);
    let name = hf::file_name(&want);
    let imports = verify_files_in(&kinds, &sched, &[(name.as_str(), &over[..])]).unwrap();
    let r = check_started_at_in(&kinds, &State::new(), &imports, 0).unwrap();
    let got = Some(keccak256(&over));
    assert!(matches!(&r, Some(FileRefused::Missing { field: FIELD_MISSING, got: g, .. }) if *g == got), "{r:?}");
    assert_eq!(check_started_at_in(&kinds, &State::new(), &imports, slots[0]).unwrap(), None, "not needed");
    let own = keccak256(&over);
    let (sched, _) = sched_of(&[own]);
    let name = hf::file_name(&own);
    let imports = verify_files_in(&kinds, &sched, &[(name.as_str(), &over[..])]).unwrap();
    let r = check_started_at_in(&kinds, &State::new(), &imports, 0).unwrap();
    assert!(matches!(r, Some(FileRefused::Broken { field: FIELD_BROKEN, .. })), "{r:?}");
}

/// A needed file missing stops the node with field 8; one that is not
/// needed is never read.
#[test]
fn a_needed_file_missing_stops_the_node_and_an_unneeded_one_is_not_read() {
    let fixes = vec![HandleFix { principal: [1; 32], handle: "fix_one".into() }];
    let raw = hf::encode(&fixes);
    let h = hf::file_hash(&raw);
    let (sched, slots) = sched_of(&[h]);
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    let none = verify_files_in(&kinds, &sched, &[]).unwrap();
    let r = check_started_at_in(&kinds, &State::new(), &none, 0).unwrap();
    assert!(matches!(r, Some(FileRefused::Missing { field: FIELD_MISSING, got: None, .. })), "{r:?}");
    // Started after the entry with the run completed: nothing needed.
    let mut st = State::new();
    let done = IdentityImport { file_hash: h, count: 1, next: 1, start_ms: TAU, done_height: 3 };
    HandleFixes.put_cursor(&mut st, &done).unwrap();
    assert_eq!(check_started_at_in(&kinds, &st, &none, slots[0]).unwrap(), None);
    // The same with the run open: needed.
    let open = IdentityImport { next: 0, done_height: 0, ..done };
    HandleFixes.put_cursor(&mut st, &open).unwrap();
    let r = check_started_at_in(&kinds, &st, &none, slots[0]).unwrap();
    assert!(matches!(r, Some(FileRefused::Missing { field: FIELD_MISSING, .. })), "{r:?}");
}

/// The `filesNeeded` group: H1's run open with H2 later; the same with H1's
/// file missing; H1's run completed with H2 later; H1 completed, then 0 and
/// H1 again, with and without its file; and a start from the anchor before
/// H1 and H2.
#[test]
fn a_starting_node_needs_the_open_run_and_each_later_run() {
    let v = vectors();
    let (fixes, raw) = two_entry_file(&v);
    let h1 = hf::file_hash(&raw);
    // The reference's made-up principals: the file's two are the lower of
    // three, and the second file's the highest.
    let mut pids: Vec<B32> =
        [b"A", b"B", b"C"].iter().map(|l| keccak256(&[&b"P61 handle fix principal "[..], &l[..]].concat())).collect();
    pids.sort();
    assert_eq!(fixes.iter().map(|f| f.principal).collect::<Vec<_>>(), pids[..2].to_vec());
    let raw2 = hf::encode(&[HandleFix { principal: pids[2], handle: "fix_three".into() }]);
    let h2 = hf::file_hash(&raw2);
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    let open = IdentityImport { file_hash: h1, count: 2, next: 1, start_ms: TAU, done_height: 0 };
    let done = IdentityImport { next: 2, done_height: 7, ..open.clone() };
    let cases = v["filesNeeded"].as_array().unwrap();
    assert_eq!(cases.len(), 6);
    for c in cases {
        let name = s(&c["case"]);
        // The schedule: H1 at the first entry, which the starting state
        // has passed unless it starts from the anchor, then the later ones.
        let (rec, later): (Option<&IdentityImport>, Vec<B32>) = match name {
            "H1's run open, H2 later: both files" | "H1's run open, H2 later, H1's file missing" => {
                (Some(&open), vec![h2])
            }
            "H1's run completed, H2 later: H2's file alone" => (Some(&done), vec![h2]),
            "H1's run completed, then 0 and H1 again: H1's file"
            | "H1's run completed, then 0 and H1 again, no file" => (Some(&done), vec![ZERO32, h1]),
            "starting from the anchor, H1 then H2: both files" => (None, vec![h1, h2]),
            other => panic!("a case this test does not know: {other}"),
        };
        let mut hashes = Vec::new();
        if rec.is_some() {
            hashes.push(h1);
        }
        hashes.extend(&later);
        let (sched, slots) = sched_of(&hashes);
        let start = if rec.is_some() { slots[0] } else { 0 };
        let mut st = State::new();
        if let Some(r) = rec {
            HandleFixes.put_cursor(&mut st, r).unwrap();
        }
        let carried: Vec<String> = c["carried"].as_array().unwrap().iter().map(|x| s(x).to_string()).collect();
        let mut files: Vec<(&str, &[u8])> = Vec::new();
        for n in &carried {
            let b = match hf::hash_of_name(n) {
                Some(h) if h == h1 => &raw[..],
                Some(h) if h == h2 => &raw2[..],
                _ => panic!("{name}: a file this test does not make: {n}"),
            };
            files.push((n.as_str(), b));
        }
        let imports = verify_files_in(&kinds, &sched, &files).unwrap();
        let needed = files_needed(&HandleFixes, &st, &imports, start).unwrap();
        let want: Vec<B32> = c["needed"].as_array().unwrap().iter().map(h32).collect();
        assert_eq!(needed, want, "{name}");
        let r = check_started_at_in(&kinds, &st, &imports, start).unwrap();
        assert_eq!(detail(&r), (code_of(&c["code"]), u(&c["detail"])), "{name}");
    }
}

/// The activation: at the entry's slot, HandleFixImport = (the hash, the
/// count, 0, the slot's start, 0) and nothing else, replacing an earlier
/// run even an unfinished one; a hash kept, or 0, starts none.
#[test]
fn the_activation_writes_the_run_and_replaces_an_unfinished_one() {
    let a = hf::encode(&[HandleFix { principal: [1; 32], handle: "fix_one".into() }]);
    let b = hf::encode(&[
        HandleFix { principal: [1; 32], handle: "fix_one".into() },
        HandleFix { principal: [2; 32], handle: "fix_two".into() },
    ]);
    let (ha, hb) = (hf::file_hash(&a), hf::file_hash(&b));
    let (sched, slots) = sched_of(&[ha, ha, ZERO32, hb]);
    let kinds: [&dyn Kind; 1] = [&HandleFixes];
    let (na, nb) = (hf::file_name(&ha), hf::file_name(&hb));
    let imports = verify_files_in(&kinds, &sched, &[(na.as_str(), &a[..]), (nb.as_str(), &b[..])]).unwrap();
    assert_eq!(imports.starts().iter().map(|s| (s.entry, s.file_hash)).collect::<Vec<_>>(), vec![(1, ha), (4, hb)]);
    let mut st = State::new();
    let x = activate_in(&kinds, &mut st, &sched, slots[0], &imports).unwrap();
    assert_eq!(x.len(), 1);
    let ms = sched.entries()[1].activation_time_ms;
    assert_eq!(cursor_of(&st), IdentityImport { file_hash: ha, count: 1, next: 0, start_ms: ms, done_height: 0 });
    // The same hash kept, then 0: no new run.
    assert!(activate_in(&kinds, &mut st, &sched, slots[1], &imports).unwrap().is_empty());
    assert!(activate_in(&kinds, &mut st, &sched, slots[2], &imports).unwrap().is_empty());
    assert_eq!(cursor_of(&st).file_hash, ha, "the run unfinished");
    // A new hash replaces the unfinished run.
    assert_eq!(activate_in(&kinds, &mut st, &sched, slots[3], &imports).unwrap().len(), 1);
    let ms = sched.entries()[4].activation_time_ms;
    assert_eq!(cursor_of(&st), IdentityImport { file_hash: hb, count: 2, next: 0, start_ms: ms, done_height: 0 });
}
