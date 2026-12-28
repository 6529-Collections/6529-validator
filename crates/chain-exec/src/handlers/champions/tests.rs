//! The champions' handlers, CHAMPION_RELEASE's and CHAMPION_LIST's among
//! them, each check at its edge and in order, and what each writes.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_state::{Overlay, State};
use chain_tx::champions::{self as ch, ChampionCreate, ChampionUpdate, StoreRootSet};
use chain_tx::codes;
use chain_tx::hash::{address_word, B32};
use chain_tx::header::TxHeader;
use chain_tx::rules::Rules;
use chain_tx::testing::Wallet;

use super::*;
use crate::consensus::{NoRosters, RosterEntry, RosterLists};
use crate::handlers::testkit::{code_of, cx};
use crate::params::Params;
use crate::signer::Signer;
use crate::tdh::{HeldLists, TdhInputs};
use crate::typed::{put, AddressBinding, BoundAt, Capability, ChampionListLast, SessionKey};

const NET: B32 = [0x53; 32];
const FOUNDER: B32 = [0xd0; 32];
const C: B32 = [0x4e; 32];
const D: B32 = [0x6d; 32];
const CHARTER: B32 = [0xdc; 32];
const CAP: u128 = 50_000_000_000_000_000_000;

fn params() -> Params {
    Params::new(Rules::with_later_ops(NET))
}

fn k_wallet() -> Wallet {
    Wallet::from_seed(b"the champion's wallet")
}

fn founder_wallet() -> Wallet {
    Wallet::from_seed(b"the founder's wallet")
}

fn d_wallet() -> Wallet {
    Wallet::from_seed(b"a second champion's wallet")
}

/// `p`, an ACTIVE identity with one bound wallet `w` that has signed.
fn add_identity(s: &mut dyn StateWrite, p: &B32, w: &[u8; 20]) {
    let pr = Principal { kind: 1, status: 1, wallets: 1, anchor: *w, ..Principal::default() };
    put(s, &keys::principal(p), &pr).unwrap();
    put(s, &keys::bound_at(p, 0), &BoundAt { address: *w }).unwrap();
    put(s, &keys::address_binding(w), &AddressBinding { principal_id: *p, via: 1, ..Default::default() }).unwrap();
    crate::champions::prove(s, w).unwrap();
}

/// The founder and C, each an ACTIVE identity with one bound wallet that
/// has signed.
fn state() -> State {
    let mut s = State::new();
    add_identity(&mut s, &FOUNDER, &founder_wallet().address());
    add_identity(&mut s, &C, &k_wallet().address());
    s
}

/// A record at `k` with no fields: its presence, all checks 4 and 5 read.
fn present(s: &mut dyn StateWrite, k: &[u8]) {
    chain_state::state::StateWrite::set(s, k, vec![k[0], k[1], 0x00, 0x01]).unwrap();
}

fn founder_header() -> TxHeader {
    TxHeader { principal: FOUNDER, key_type: 1, key_id: founder_wallet().key_id(), ..TxHeader::default() }
}

fn consent(by: &Wallet, champion: &B32) -> Vec<u8> {
    let d = ch::consent_digest(&NET, champion, &FOUNDER, &CHARTER, CAP).unwrap();
    by.sign(&d).to_vec()
}

fn create_body() -> ChampionCreate {
    ChampionCreate { champion: C, charter_hash: CHARTER, daily_out_cap: CAP, consent: consent(&k_wallet(), &C) }
}

fn run_create(s: &mut dyn StateWrite, o: &ChampionCreate) -> Result<(), Fail> {
    run_create_on(s, o, &crate::handlers::testkit::NO_TDH)
}

/// CHAMPION_CREATE with the TDH lists `tdh` held, for a state past its
/// first TDH day.
fn run_create_on(s: &mut dyn StateWrite, o: &ChampionCreate, tdh: &dyn TdhInputs) -> Result<(), Fail> {
    let (h, p) = (founder_header(), params());
    let w = Signer::Wallet { address: founder_wallet().address() };
    create(s, &Cx { tdh, ..cx(&h, &w, &p) }, o)
}

#[test]
fn create_marks_the_champion_and_its_wallet() {
    let s = state();
    let mut o = Overlay::new(&s);
    run_create(&mut o, &create_body()).unwrap();
    let rec = typed::get::<Champion, _>(&o, &keys::champion(&C)).unwrap();
    let want = Champion { founder: FOUNDER, charter_hash: CHARTER, daily_out_cap: CAP, ..Champion::default() };
    assert_eq!(rec, want, "the rest 0, unfrozen at a score of 0");
    let pr = typed::get::<Principal, _>(&o, &keys::principal(&C)).unwrap();
    assert!(pr.is_champion());
    assert_eq!(records::schema_version_of(&o.get(&keys::principal(&C)).unwrap().unwrap()), Some(2));
    assert_eq!(crate::champions::wallet_champion(&o, &k_wallet().address()), Ok(Some(C)));
    assert!(!crate::champions::is_champion_wallet(&o, &founder_wallet().address()).unwrap());
    assert_eq!(typed::get::<ChampionAt, _>(&o, &keys::champion_at(0)).unwrap(), ChampionAt { champion: C });
    let first = ChampionScan { count: 1, scan_day: 0, next: 0, finished_day: 0 };
    assert_eq!(typed::get::<ChampionScan, _>(&o, &keys::champion_scan()).unwrap(), first);
    assert_eq!(pr.flags, ch::PRINCIPAL_CHAMPION, "the champion is no founder");
    // The founder's Principal is version 2 with FOUNDER alone.
    assert_eq!(records::schema_version_of(&o.get(&keys::principal(&FOUNDER)).unwrap().unwrap()), Some(2));
    let fpr = typed::get::<Principal, _>(&o, &keys::principal(&FOUNDER)).unwrap();
    assert_eq!(fpr.flags, ch::PRINCIPAL_FOUNDER);
    assert!(fpr.is_founder() && !fpr.is_champion() && !pr.is_founder());
    // Again: its flag is set.
    assert_eq!(run_create(&mut o, &create_body()), Err(Fail::field(codes::ALREADY_EXISTS, 1)));
}

#[test]
fn create_checks_in_order() {
    let s = state();
    let mut o = Overlay::new(&s);
    // 1: no Principal, or not an ACTIVE identity.
    let none = ChampionCreate { champion: [9; 32], ..create_body() };
    assert_eq!(run_create(&mut o, &none), Err(Fail::field(codes::TARGET_INACTIVE, 1)));
    let pr = typed::get::<Principal, _>(&o, &keys::principal(&C)).unwrap();
    for bad in
        [Principal { status: Principal::HELD, ..pr.clone() }, Principal { kind: Principal::SHARED, ..pr.clone() }]
    {
        let mut t = Overlay::new(&s);
        put(&mut t, &keys::principal(&C), &bad).unwrap();
        assert_eq!(run_create(&mut t, &create_body()), Err(Fail::field(codes::TARGET_INACTIVE, 1)));
    }
    // 2: a champion already.
    let mut again = Overlay::new(&s);
    put(&mut again, &keys::principal(&C), &Principal { flags: ch::PRINCIPAL_CHAMPION, ..pr.clone() }).unwrap();
    assert_eq!(run_create(&mut again, &create_body()), Err(Fail::field(codes::ALREADY_EXISTS, 1)));
    // 3: two wallets, or none.
    for wallets in [2, 0] {
        let mut t = Overlay::new(&s);
        put(&mut t, &keys::principal(&C), &Principal { wallets, ..pr.clone() }).unwrap();
        assert_eq!(run_create(&mut t, &create_body()), Err(Fail::field(codes::CHAMPION_WALLET, 1)));
    }
    // 4: consent by another wallet, of another champion, or not 65 bytes.
    let other = ChampionCreate { consent: consent(&founder_wallet(), &C), ..create_body() };
    assert_eq!(run_create(&mut o, &other), Err(Fail::field(codes::CONSENT, 4)));
    let elsewhere = ChampionCreate { consent: consent(&k_wallet(), &[7; 32]), ..create_body() };
    assert_eq!(run_create(&mut o, &elsewhere), Err(Fail::field(codes::CONSENT, 4)));
    let short = ChampionCreate { consent: create_body().consent[..64].to_vec(), ..create_body() };
    assert_eq!(run_create(&mut o, &short), Err(Fail::field(codes::CONSENT, 4)));
    let another_cap = ChampionCreate { daily_out_cap: CAP + 1, ..create_body() };
    assert_eq!(run_create(&mut o, &another_cap), Err(Fail::field(codes::CONSENT, 4)), "the cap is signed");
    // 4, first: a policy at the wallet or at the identity, its presence
    // alone, before the recovery, so a bad consent fails field 1 too.
    for k in [crate::wallet::key(&k_wallet().address()), keys::account_policy(&C)] {
        let mut t = Overlay::new(&s);
        present(&mut t, &k);
        assert_eq!(run_create(&mut t, &create_body()), Err(Fail::field(codes::CONSENT, 1)));
        assert_eq!(run_create(&mut t, &other), Err(Fail::field(codes::CONSENT, 1)), "before the recovery");
    }
    // 5: it took another identity in, or a merge runs into it; after the
    // consent, so a bad one fails field 4 first.
    let mut t = Overlay::new(&s);
    put(&mut t, &keys::principal(&C), &Principal { merged_from: vec![[6; 32]], ..pr.clone() }).unwrap();
    assert_eq!(run_create(&mut t, &create_body()), Err(Fail::field(codes::CHAMPION_MERGED, 1)));
    assert_eq!(run_create(&mut t, &other), Err(Fail::field(codes::CONSENT, 4)), "the consent first");
    let mut t = Overlay::new(&s);
    present(&mut t, &keys::merge_work_of(&C));
    assert_eq!(run_create(&mut t, &create_body()), Err(Fail::field(codes::CHAMPION_MERGED, 1)));
    // None of these wrote anything.
    assert!(!records::exists(&o, &keys::champion(&C)).unwrap());
}

/// The founder gains FOUNDER with its first champion only: the second it
/// founds leaves its Principal unwritten.
#[test]
fn create_marks_the_founder_once() {
    let mut s = state();
    add_identity(&mut s, &D, &d_wallet().address());
    let mut o = Overlay::new(&s);
    run_create(&mut o, &create_body()).unwrap();
    let flagged = o.get(&keys::principal(&FOUNDER)).unwrap();
    let mut again = Overlay::new(&o);
    let second = ChampionCreate { champion: D, consent: consent(&d_wallet(), &D), ..create_body() };
    run_create(&mut again, &second).unwrap();
    assert!(again.diff().contains_key(&keys::principal(&D)));
    assert!(!again.diff().contains_key(&keys::principal(&FOUNDER)), "no write of the founder's Principal");
    assert_eq!(again.get(&keys::principal(&FOUNDER)).unwrap(), flagged);
}

/// A wallet imported that never signed has no Receivable: CHAMPION_CREATE
/// writes its version 2 all the same. The first champion makes ChampionScan
/// with `finishedDay` the current TDH day, so no pass runs for that day;
/// the second adds to it.
#[test]
fn create_marks_a_wallet_that_never_signed_and_starts_the_scan_at_the_day() {
    let mut s = state();
    let w = k_wallet().address();
    records::remove(&mut s, &keys::receivable(&w)).unwrap();
    // TDH day 20,800 applied, its lists held, empty.
    let mut held = HeldLists::new();
    let lists = held.insert_lists(20_800, crate::tdh::Lists::default()).unwrap();
    put(&mut s, &keys::tdh_day(20_800), &lists.tdh_day()).unwrap();
    put(&mut s, &keys::meta(), &crate::typed::Meta { tdh_cycle_current: 20_800 }).unwrap();
    let mut o = Overlay::new(&s);
    run_create_on(&mut o, &create_body(), &held).unwrap();
    let v = o.get(&keys::receivable(&w)).unwrap().unwrap();
    assert_eq!((records::schema_version_of(&v), &v[4..]), (Some(2), &[ch::RECEIVABLE_CHAMPION_WALLET][..]));
    let sc = typed::get::<ChampionScan, _>(&o, &keys::champion_scan()).unwrap();
    assert_eq!(sc, ChampionScan { count: 1, scan_day: 0, next: 0, finished_day: 20_800 });
    let mid = ChampionScan { scan_day: 20_801, next: 1, ..sc };
    put(&mut o, &keys::champion_scan(), &mid).unwrap();
    let d: B32 = [0x6d; 32];
    let dw = Wallet::from_seed(b"a second champion's wallet");
    let dpr = Principal { kind: 1, status: 1, wallets: 1, anchor: dw.address(), ..Principal::default() };
    put(&mut o, &keys::principal(&d), &dpr).unwrap();
    put(&mut o, &keys::bound_at(&d, 0), &BoundAt { address: dw.address() }).unwrap();
    let second = ChampionCreate { champion: d, consent: consent(&dw, &d), ..create_body() };
    run_create_on(&mut o, &second, &held).unwrap();
    assert_eq!(typed::get::<ChampionAt, _>(&o, &keys::champion_at(1)).unwrap(), ChampionAt { champion: d });
    assert_eq!(typed::get::<ChampionScan, _>(&o, &keys::champion_scan()).unwrap(), ChampionScan { count: 2, ..mid });
}

fn run_update(s: &mut dyn StateWrite, principal: B32, o: &ChampionUpdate) -> Result<(), Fail> {
    let h = TxHeader { principal, ..founder_header() };
    let (w, p) = (Signer::Wallet { address: founder_wallet().address() }, params());
    update(s, &cx(&h, &w, &p), o)
}

#[test]
fn update_by_the_founder_alone() {
    let s = state();
    let mut o = Overlay::new(&s);
    let pause = ChampionUpdate { champion: C, fields: ch::UPDATE_PAUSED, paused: 1, ..ChampionUpdate::default() };
    assert_eq!(run_update(&mut o, FOUNDER, &pause), Err(Fail::field(codes::TARGET_INACTIVE, 1)), "no Champion");
    run_create(&mut o, &create_body()).unwrap();
    assert_eq!(code_of(run_update(&mut o, [5; 32], &pause)), codes::NOT_FOUNDER);
    assert_eq!(run_update(&mut o, [5; 32], &pause), Err(Fail::field(codes::NOT_FOUNDER, 1)));
    run_update(&mut o, FOUNDER, &pause).unwrap();
    assert_eq!(typed::get::<Champion, _>(&o, &keys::champion(&C)).unwrap().paused, 1);
    let all = ChampionUpdate { champion: C, fields: 7, charter_hash: [1; 32], daily_out_cap: 40, paused: 0 };
    run_update(&mut o, FOUNDER, &all).unwrap();
    let rec = typed::get::<Champion, _>(&o, &keys::champion(&C)).unwrap();
    assert_eq!((rec.charter_hash, rec.daily_out_cap, rec.paused), ([1; 32], 40, 0));
    let cap_only =
        ChampionUpdate { champion: C, fields: ch::UPDATE_CAP, daily_out_cap: 9, ..ChampionUpdate::default() };
    run_update(&mut o, FOUNDER, &cap_only).unwrap();
    let rec = typed::get::<Champion, _>(&o, &keys::champion(&C)).unwrap();
    assert_eq!((rec.charter_hash, rec.daily_out_cap, rec.paused), ([1; 32], 9, 0), "only the named field");
}

/// CHAMPION_RELEASE of C by `principal` at block time `t_ms` under `p`,
/// through the handlers' dispatch.
fn run_release_on(s: &mut dyn StateWrite, principal: B32, t_ms: u64, p: &Params) -> Result<(), Fail> {
    let h = TxHeader { principal, ..founder_header() };
    let w = Signer::Wallet { address: founder_wallet().address() };
    let block = crate::params::Block { height: 10, time_ms: t_ms };
    let op = chain_tx::ops::Op::ChampionRelease(ck::ChampionRelease { champion: C });
    assert!(crate::handlers::supports(&op));
    crate::handlers::run(s, &Cx { block: &block, ..cx(&h, &w, p) }, &op)
}

/// `run_release_on` on rule set L's own clock from time 0, 30-second
/// slots (`Params::lone`).
fn run_release(s: &mut dyn StateWrite, principal: B32, t_ms: u64) -> Result<(), Fail> {
    run_release_on(s, principal, t_ms, &Params::lone(Rules::with_later_ops(NET)))
}

/// CHAMPION_RELEASE's checks in order, each naming field 1, then its
/// record, the block's slot and time, once; with no slot at the block's
/// time, or a record of zeros, the block stops and nothing is written.
#[test]
fn release_by_the_founder_once() {
    let s = state();
    let mut o = Overlay::new(&s);
    let t = 1_800_000_000_000;
    let rk = keys::champion_release(&C);
    // 1.
    assert_eq!(run_release(&mut o, FOUNDER, t), Err(Fail::field(codes::TARGET_INACTIVE, 1)), "no Champion");
    run_create(&mut o, &create_body()).unwrap();
    // 2. The champion is not its own founder.
    assert_eq!(run_release(&mut o, [5; 32], t), Err(Fail::field(codes::NOT_FOUNDER, 1)));
    assert_eq!(run_release(&mut o, C, t), Err(Fail::field(codes::NOT_FOUNDER, 1)));
    // No clock, and time 0 on the clock from time 0: no record.
    let no_clock = Err(Fail::Stop(ExecError::Invariant("no slot on the clock at the block's time")));
    assert_eq!(run_release_on(&mut o, FOUNDER, t, &params()), no_clock);
    let zeros = Err(Fail::Stop(ExecError::Invariant("a release at slot 0 and time 0")));
    assert_eq!(run_release(&mut o, FOUNDER, 0), zeros);
    assert!(!records::exists(&o, &rk).unwrap());
    // The record: slot 60,000,000, 30-second slots from time 0, and the
    // block's time. It is the release's one write: no other key changes.
    let before = o.diff().clone();
    run_release(&mut o, FOUNDER, t).unwrap();
    let rec = ChampionRelease { slot: 60_000_000, time_ms: t };
    assert_eq!(typed::get::<ChampionRelease, _>(&o, &rk).unwrap(), rec);
    let changed: Vec<&Vec<u8>> = o.diff().iter().filter(|(k, v)| before.get(*k) != Some(*v)).map(|(k, _)| k).collect();
    assert_eq!(changed, [&rk], "the one key");
    // 3. Once: a later release fails and the record stays.
    assert_eq!(run_release(&mut o, FOUNDER, t + 30_000), Err(Fail::field(codes::CHAMPION_RELEASED, 1)));
    // 2 before 3: after the release, any other signer still fails check 2.
    assert_eq!(run_release(&mut o, [5; 32], t + 30_000), Err(Fail::field(codes::NOT_FOUNDER, 1)));
    assert_eq!(typed::get::<ChampionRelease, _>(&o, &rk).unwrap(), rec);
}

fn cid(b: u8) -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend([b; 32]);
    c
}

fn run_store(s: &mut dyn StateWrite, principal: B32, t_ms: u64, o: &StoreRootSet) -> Result<(), Fail> {
    let h = TxHeader { principal, key_type: 1, key_id: address_word(&k_wallet().address()), ..TxHeader::default() };
    let (w, p) = (Signer::Wallet { address: k_wallet().address() }, params());
    let block = crate::params::Block { height: 10, time_ms: t_ms };
    let c = Cx { block: &block, ..cx(&h, &w, &p) };
    store_root_set(s, &c, o)
}

/// The page's store vectors: a first root, a second 30 minutes later and
/// at exactly an hour, a flag change, and the version rule.
#[test]
fn store_roots_in_order() {
    let s = state();
    let mut o = Overlay::new(&s);
    let t = 1_800_578_700_000;
    let first = StoreRootSet { store: 0, flags: 0, version: 1, cid: cid(1), size_bytes: 1 };
    let no_champion = Err(Fail::Rule(chain_tx::codes::Reject::header(codes::TARGET_INACTIVE, 2)));
    assert_eq!(run_store(&mut o, C, t, &first), no_champion, "not a champion yet: the header's principal");
    run_create(&mut o, &create_body()).unwrap();
    assert_eq!(
        run_store(&mut o, C, t, &StoreRootSet { version: 2, ..first.clone() }),
        Err(Fail::field(codes::STORE_VERSION, 3))
    );
    run_store(&mut o, C, t, &first).unwrap();
    let rec = typed::get::<ChampionStore, _>(&o, &keys::champion_store(&C, 0)).unwrap();
    assert_eq!((rec.flags, rec.version, rec.updated_ms, rec.cid.clone()), (0, 1, t, cid(1)));
    let second = StoreRootSet { version: 2, cid: cid(2), size_bytes: 4_096, ..first.clone() };
    assert_eq!(run_store(&mut o, C, t + 1_800_000, &second), Err(Fail::field(codes::STORE_GAP, 1)), "30 minutes");
    assert_eq!(run_store(&mut o, C, t + 3_599_999, &second), Err(Fail::field(codes::STORE_GAP, 1)));
    let encrypted = StoreRootSet { flags: 1, ..second.clone() };
    assert_eq!(run_store(&mut o, C, t + 3_600_000, &encrypted), Err(Fail::field(codes::STORE_FLAG, 2)), "flags first");
    let skip = StoreRootSet { version: 3, ..second.clone() };
    assert_eq!(run_store(&mut o, C, t + 3_600_000, &skip), Err(Fail::field(codes::STORE_VERSION, 3)));
    run_store(&mut o, C, t + 3_600_000, &second).unwrap();
    assert_eq!(typed::get::<ChampionStore, _>(&o, &keys::champion_store(&C, 0)).unwrap().version, 2);
    // Another store keeps its own first root, encrypted from it on.
    run_store(&mut o, C, t + 3_600_000, &StoreRootSet { store: 1, flags: 1, ..first.clone() }).unwrap();
    assert_eq!(typed::get::<ChampionStore, _>(&o, &keys::champion_store(&C, 1)).unwrap().flags, 1);
    // The founder is no champion.
    assert_eq!(run_store(&mut o, FOUNDER, t, &first), no_champion);
}

// ------------------------------------ joins, lapses and merges of a champion

/// The founder's and C's rule sets: the champions' preview, and rule set L,
/// which runs none of them, as no row before 17 does.
fn on() -> Params {
    Params::new(Rules::champions_preview(NET))
}

fn marked() -> State {
    let mut s = state();
    let diff = {
        let mut o = Overlay::new(&s);
        run_create(&mut o, &create_body()).unwrap();
        o.into_diff()
    };
    s.apply(&diff).unwrap();
    s
}

fn champion_header() -> TxHeader {
    TxHeader { principal: C, key_type: 1, key_id: k_wallet().key_id(), ..TxHeader::default() }
}

/// IDENTITY_JOIN into a champion fails 0x3153 as its check 4, from the
/// champions' rule version; without them the same state passes check 4.
#[test]
fn a_champion_takes_no_join() {
    let s = marked();
    let h = champion_header();
    let w = Signer::Wallet { address: k_wallet().address() };
    let join = chain_tx::ops::IdentityJoin { wallet: [0x31; 20] };
    let refused = Err(Fail::field(codes::CHAMPION_WALLET, 0));
    let mut o = Overlay::new(&s);
    let p = on();
    assert_eq!(crate::handlers::membership::join(&mut o, &cx(&h, &w, &p), &join), refused);
    let mut o = Overlay::new(&s);
    let off = params();
    assert!(!off.rules.champions());
    assert_ne!(crate::handlers::membership::join(&mut o, &cx(&h, &w, &off), &join), refused);
    // The founder, no champion, is not refused for it under either.
    let fh = founder_header();
    let fw = Signer::Wallet { address: founder_wallet().address() };
    let mut o = Overlay::new(&s);
    assert_ne!(crate::handlers::membership::join(&mut o, &cx(&fh, &fw, &p), &join), refused);
}

/// A join that comes due for a champion lapses with reason 11, from the
/// champions' rule version only.
#[test]
fn a_join_that_comes_due_for_a_champion_lapses() {
    let s = marked();
    let c = crate::typed::ControlChange {
        principal_id: C,
        kind: chain_tx::envelope::CHANGE_JOIN,
        proposer: k_wallet().address(),
        wallet: [0x31; 20],
        due_ms: 0,
        policy: None,
        cosigners: vec![],
        status: crate::typed::ControlChange::PENDING,
        reason: 0,
        lapsed_ms: 0,
        signer_key: k_wallet().address(),
        path: crate::typed::ControlChange::PATH_IDENTITY,
        flags: 0,
        delegate_seqs: Vec::new(),
    };
    let t = 1_800_600_000_000;
    let lapse = |r: &Rules| crate::control::lapse_reason(&s, &c, t, r).unwrap();
    assert_eq!(lapse(&on().rules), Some(crate::control::lapse::CHAMPION));
    assert_eq!(crate::control::lapse::word(crate::control::lapse::CHAMPION), "identity is a champion");
    assert_eq!(lapse(&params().rules), None, "without the champions");
    let founders = crate::typed::ControlChange {
        principal_id: FOUNDER,
        proposer: founder_wallet().address(),
        signer_key: founder_wallet().address(),
        ..c.clone()
    };
    assert_eq!(crate::control::lapse_reason(&s, &founders, t, &on().rules).unwrap(), None);
    // Right after reason 1: before a proposer no longer bound (reason 3).
    let gone = crate::typed::ControlChange { proposer: [0x77; 20], ..c.clone() };
    let lapse = |r: &Rules| crate::control::lapse_reason(&s, &gone, t, r).unwrap();
    assert_eq!(lapse(&on().rules), Some(crate::control::lapse::CHAMPION));
    assert_eq!(lapse(&params().rules), Some(crate::control::lapse::PROPOSER));
}

/// `marked`, with D, an identity neither champion nor founder, and each
/// wallet's address funded for a merge's reserve, so a merge's checks 1
/// to 8 pass.
fn merging() -> State {
    let mut s = marked();
    add_identity(&mut s, &D, &d_wallet().address());
    for cur in [on().currency_asset, params().currency_asset] {
        for w in [founder_wallet(), k_wallet(), d_wallet()] {
            let k = keys::balance(keys::HolderKind::Address, &address_word(&w.address()), &cur);
            put(&mut s, &k, &crate::typed::Balance { amount: 10u128.pow(30) }).unwrap();
        }
    }
    s
}

/// Whether a merge passed every check: none failed it by a rule, whatever
/// its effects make of this small state.
fn admitted(r: &Result<(), Fail>) -> bool {
    !matches!(r, Err(Fail::Rule(_)))
}

/// IDENTITY_MERGE of `from` into `by`, signed by `w`, its wallet, on `s`.
fn run_merge(s: &State, p: &Params, by: B32, w: &Wallet, from: B32) -> Result<(), Fail> {
    let h = TxHeader { principal: by, key_type: 1, key_id: w.key_id(), ..TxHeader::default() };
    let signer = Signer::Wallet { address: w.address() };
    let merge = chain_tx::merges::IdentityMerge { from, keep_handle: 0, max_units: 0 };
    let mut o = Overlay::new(s);
    crate::handlers::merges::merge(&mut o, &cx(&h, &signer, p), &merge)
}

/// IDENTITY_MERGE's check 9 from the champions' rule version: neither side
/// a champion, 0x3153, detail 0 for p and field 1 for q; then q no founder,
/// 0x3154, field 1. A founder may be p.
#[test]
fn no_merge_takes_a_champion_or_a_founder_away() {
    let s = merging();
    let run = |p: &Params, by: B32, w: &Wallet, from: B32| run_merge(&s, p, by, w, from);
    let p = on();
    // The founder merging its champion in: q a champion.
    assert_eq!(run(&p, FOUNDER, &founder_wallet(), C), Err(Fail::field(codes::CHAMPION_WALLET, 1)));
    // The champion merging its founder in: p a champion, before q's flag.
    assert_eq!(run(&p, C, &k_wallet(), FOUNDER), Err(Fail::field(codes::CHAMPION_WALLET, 0)));
    // Another identity merging the founder in: q a founder.
    assert_eq!(run(&p, D, &d_wallet(), FOUNDER), Err(Fail::field(codes::FOUNDER_MERGE, 1)));
    // The founder merging another in: a founder may be p.
    assert!(admitted(&run(&p, FOUNDER, &founder_wallet(), D)));
    // Without the champions none of them is refused for it.
    let off = params();
    assert!(!off.rules.champions());
    for (by, w, from) in [(FOUNDER, founder_wallet(), C), (C, k_wallet(), FOUNDER), (D, d_wallet(), FOUNDER)] {
        let r = run(&off, by, &w, from);
        assert!(admitted(&r), "without the champions: {r:?}");
    }
}

/// Check 9 comes after checks 1 to 8: the founder's merge of its champion
/// fails check 7 with nothing at r to reserve, and check 3 over the
/// wallets' limit, before either Principal's flags are looked at.
#[test]
fn a_merges_champion_check_comes_ninth() {
    let p = on();
    let short = run_merge(&marked(), &p, FOUNDER, &founder_wallet(), C);
    assert_eq!(short, Err(Fail::field(codes::INSUFFICIENT_BALANCE, 0)));
    let mut full = merging();
    let fk = keys::principal(&FOUNDER);
    let fpr = typed::get::<Principal, _>(&full, &fk).unwrap();
    put(&mut full, &fk, &Principal { wallets: p.max_wallets_per_identity, ..fpr }).unwrap();
    assert_eq!(run_merge(&full, &p, FOUNDER, &founder_wallet(), C), Err(Fail::field(codes::IDENTITY_FULL, 0)));
}

/// The one way to sign (rule version 18, whatever the gate): the consent
/// is a key's signature, so a champion wallet that signs by approval fails
/// check 4, 0x3143 field 4, its value unchanged. Below rule version 18 no
/// mark is read and the same create passes. The champion's mark writes
/// the same bytes as before over no value and over a version 1 value.
#[test]
fn create_refuses_an_approval_signers_consent_where_the_approvals_run() {
    let k = k_wallet().address();
    let mut s = state();
    records::remove(&mut s, &keys::receivable(&k)).unwrap();
    crate::approvals::prove_signer(&mut s, &k).unwrap();
    let was = s.get(&keys::receivable(&k)).unwrap();
    let (h, w) = (founder_header(), Signer::Wallet { address: founder_wallet().address() });
    let on = Rules { version: chain_tx::approvals::RULE_VERSION, eth_approvals: true, ..Rules::with_later_ops(NET) };
    let on = Params::new(on);
    let mut o = Overlay::new(&s);
    assert_eq!(create(&mut o, &cx(&h, &w, &on), &create_body()), Err(Fail::field(codes::CONSENT, 4)));
    assert_eq!(o.get(&keys::receivable(&k)).unwrap(), was);
    assert_eq!(run_create(&mut Overlay::new(&s), &create_body()), Ok(()), "below rule version 18");
    for v1 in [false, true] {
        let mut t = State::new();
        if v1 {
            records::write(&mut t, &keys::receivable(&k), vec![]).unwrap();
        }
        crate::champions::mark_wallet(&mut t, &k).unwrap();
        assert_eq!(t.get(&keys::receivable(&k)).unwrap(), Some(vec![0x09, 0x04, 0x00, 0x02, 0x01]), "{v1}");
    }
}

// ------------------------------------------------- the term key's grant

/// Rule version 17's rule set as a test composes it: the champions'
/// preview, co-signing opened at 17.
fn rv17() -> Params {
    let champs = Rules::champions_preview(NET);
    Params::new(chain_tx::cosign::opened(Rules { version: chain_tx::cosign::FROM_RULE_VERSION, ..champs }, 17))
}

/// Rule version 18's: `rv17`, then champion key creation opened at 18
/// (chain-tx's `champion_keys::opened`).
fn rv18() -> Params {
    let r17 = rv17().rules;
    Params::new(ck::opened(Rules { version: ck::RULE_VERSION, ..r17 }))
}

/// C's release's time, which its terms count from.
const T0: u64 = 1_800_000_000_000;
const DAY: u64 = 86_400_000;
const TERM: u64 = ck::CHAMPION_TERM_MS;
/// When term 0's switch window opens.
const OPEN: u64 = T0 + ck::CHAMPION_TERM_MS - ck::CHAMPION_SWITCH_MS;

/// `marked`, C released at `T0`.
fn released() -> State {
    let mut s = marked();
    put(&mut s, &keys::champion_release(&C), &ChampionRelease { slot: 60_000_000, time_ms: T0 }).unwrap();
    s
}

/// A grant to key `[n; 32]` of key type `key_type`, from `not_before`,
/// ending 90 days after `T0`.
fn key_grant(n: u8, key_type: u8, not_before: u64) -> CapabilityGrant {
    CapabilityGrant {
        grantee_kind: chain_tx::ops::GRANTEE_KEY,
        grantee: [n; 32],
        grantee_key_type: key_type,
        grantee_public_key: vec![n; 32],
        ops: vec![chain_tx::ops::code::PROFILE_REPLACE],
        flags: 0,
        scopes: vec![],
        budgets: vec![],
        not_before,
        expires_at: T0 + 90 * DAY,
        accept_mode: chain_tx::ops::ACCEPT_NONE,
    }
}

/// `key_grant` of key type 2: a term key's grant at a champion.
fn term_grant(n: u8, not_before: u64) -> CapabilityGrant {
    key_grant(n, 2, not_before)
}

/// The grant id of a grant to key `[n; 32]` as `run_grant_by` runs it.
fn grant_id(n: u8) -> B32 {
    chain_tx::ids::object_id(&[n; 32], 0, chain_tx::ids::kind::CAPABILITY)
}

/// CAPABILITY_GRANT `g` at `principal`, signed by C's wallet, at block time
/// `tau` with the header's `notBefore` `header_nb`, under `p`, its
/// transaction id the grantee's bytes, through the handlers' dispatch as
/// step 10 runs it: in an overlay of its own, kept only when it succeeds.
fn run_grant_by(
    s: &mut State,
    principal: B32,
    g: &CapabilityGrant,
    tau: u64,
    header_nb: u64,
    p: &Params,
) -> Result<(), Fail> {
    let h = TxHeader { principal, not_before: header_nb, ..champion_header() };
    let w = Signer::Wallet { address: k_wallet().address() };
    let block = crate::params::Block { height: 10, time_ms: tau };
    let tx_id = g.grantee;
    let op = chain_tx::ops::Op::CapabilityGrant(g.clone());
    let mut o = Overlay::new(&*s);
    let r = crate::handlers::run(&mut o, &Cx { block: &block, tx_id: &tx_id, ..cx(&h, &w, p) }, &op);
    let diff = o.into_diff();
    if r.is_ok() {
        s.apply(&diff).unwrap();
    }
    r
}

/// `run_grant_by` at C, the header's `notBefore` the block's time.
fn run_grant(s: &mut State, g: &CapabilityGrant, tau: u64, p: &Params) -> Result<(), Fail> {
    run_grant_by(s, C, g, tau, tau, p)
}

/// `ChampionTermKey[(C, term)]`, if stored.
fn term_key_of(s: &State, term: u32) -> Option<ChampionTermKey> {
    let k = keys::champion_term_key(&C, term);
    records::exists(s, &k).unwrap().then(|| typed::get::<ChampionTermKey, _>(s, &k).unwrap())
}

/// Check 2's refusal, naming field 9, the body's `notBefore`, whether that
/// is set or 0.
fn closed() -> Result<(), Fail> {
    Err(Fail::field(codes::TERM_CLOSED, 9))
}

/// The term key's grant's checks in order, from rule version 18, at C, a
/// champion, with key type 2: not released, 0x3157 naming header field 2;
/// a start before the release, 0x3158 naming field 9; then the current
/// term's key stored with the block's time, and the same term again
/// refused, 0x3158 naming field 9 with the body's `notBefore` set or 0.
#[test]
fn term_key_grant_checks_in_order() {
    let p = rv18();
    assert!(p.rules.champion_keys());
    assert_eq!(Reject::header(codes::NOT_RELEASED, 2).detail, 0x0102_0000);
    assert_eq!(Reject::field(codes::TERM_CLOSED, 9, 0).detail, 0x0009_0000);
    let tau = T0 + 5 * DAY;
    // 1.
    let mut s = marked();
    let not_released = Err(Fail::Rule(Reject::header(codes::NOT_RELEASED, 2)));
    assert_eq!(run_grant(&mut s, &term_grant(1, 0), tau, &p), not_released);
    assert_eq!(run_grant(&mut s, &term_grant(1, T0 + DAY), tau, &p), not_released);
    // 2: a start before the release.
    let mut s = released();
    assert_eq!(run_grant(&mut s, &term_grant(2, T0 - 1), tau, &p), closed());
    // The current term's key, from a start that is not the block's time:
    // its keyId, its grant and the block's time.
    run_grant(&mut s, &term_grant(3, T0 + DAY), tau, &p).unwrap();
    let stored = ChampionTermKey { key_id: [3; 32], grant_id: grant_id(3), time_ms: tau };
    assert_eq!(term_key_of(&s, 0), Some(stored.clone()));
    assert!(records::exists(&s, &keys::capability(&grant_id(3))).unwrap(), "the grant's own records too");
    // The same term again, with the body's notBefore set and with it 0.
    assert_eq!(run_grant(&mut s, &term_grant(4, T0 + 2 * DAY), tau, &p), closed());
    assert_eq!(run_grant(&mut s, &term_grant(5, 0), tau + 1, &p), closed());
    assert_eq!(term_key_of(&s, 0), Some(stored));
    assert!(!records::exists(&s, &keys::capability(&grant_id(5))).unwrap(), "a refusal keeps none of the grant's");
}

/// One time source: the term counts from the grant's start as the stored
/// Capability keeps it, the block's time when the body's `notBefore` is 0,
/// never the header's `notBefore`. A header `notBefore` in term 0 with the
/// block in term 1 stores term 1's key; a second such grant in term 1 is
/// refused, naming field 9.
#[test]
fn term_key_from_the_block_time_when_not_before_is_0() {
    let p = rv18();
    let mut s = released();
    let tau = T0 + TERM + DAY;
    let header_nb = T0 + TERM - 1;
    assert_eq!(ck::term_of(T0, header_nb), Some(0));
    run_grant_by(&mut s, C, &term_grant(1, 0), tau, header_nb, &p).unwrap();
    assert_eq!(term_key_of(&s, 1), Some(ChampionTermKey { key_id: [1; 32], grant_id: grant_id(1), time_ms: tau }));
    assert_eq!(term_key_of(&s, 0), None);
    let g = typed::get::<Capability, _>(&s, &keys::capability(&grant_id(1))).unwrap();
    assert_eq!(g.not_before, tau, "the Capability's start, the same one");
    assert_eq!(run_grant_by(&mut s, C, &term_grant(2, 0), tau + 1, header_nb, &p), closed());
}

/// The term checks come after CAPABILITY_GRANT's own: with the start two
/// terms ahead, each of these fails its own check first, 0x100E (field
/// 10), 0x2204 (field 2), 0x2301 and 0x2302; with no other fault the term
/// fails 0x3158. Every refusal leaves the state as it was.
#[test]
fn term_checks_come_after_the_grant_checks() {
    let p = rv18();
    let tau = T0 + 5 * DAY;
    let far = T0 + 2 * TERM;
    let refused = |mut s: State, g: CapabilityGrant, want: Result<(), Fail>, what: &str| {
        let before = s.roots();
        assert_eq!(run_grant(&mut s, &g, tau, &p), want, "{what}");
        assert_eq!(s.roots(), before, "{what}: nothing written");
    };
    let ended = CapabilityGrant { expires_at: tau, ..term_grant(1, far) };
    refused(released(), ended, Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 10)), "ended");
    let mut s = released();
    let active = SessionKey { key_type: 2, status: SessionKey::ACTIVE, ..SessionKey::default() };
    put(&mut s, &keys::session_key(&C, &[1; 32]), &active).unwrap();
    refused(s, term_grant(1, far), Err(Fail::field(codes::KEY_ALREADY_ENROLLED, 2)), "the key ACTIVE");
    let pk = keys::principal(&C);
    let pr = typed::get::<Principal, _>(&released(), &pk).unwrap();
    let mut s = released();
    put(&mut s, &pk, &Principal { session_keys: p.max_session_keys, ..pr.clone() }).unwrap();
    refused(s, term_grant(1, far), Err(Fail::field(codes::SESSION_KEY_LIMIT, 0)), "maxSessionKeys");
    let mut s = released();
    put(&mut s, &pk, &Principal { grants: p.max_grants, ..pr }).unwrap();
    refused(s, term_grant(1, far), Err(Fail::field(codes::GRANT_LIMIT, 0)), "maxGrants");
    refused(released(), term_grant(1, far), closed(), "the term alone");
}

/// The grant that stores a term's key deletes `ChampionListLast[C]`; with
/// none, none is written; a refused grant leaves it.
#[test]
fn term_key_grant_deletes_list_last() {
    let p = rv18();
    let mut s = released();
    let lk = keys::champion_list_last(&C);
    let last = ChampionListLast { window: 1, day: 20_838, sent: vec![0x05] };
    put(&mut s, &lk, &last).unwrap();
    // A start before the release: refused, the record stays.
    assert_eq!(run_grant(&mut s, &term_grant(1, T0 - 1), T0 + DAY, &p), closed());
    assert_eq!(typed::get::<ChampionListLast, _>(&s, &lk).unwrap(), last);
    run_grant(&mut s, &term_grant(2, 0), T0 + DAY, &p).unwrap();
    assert!(!records::exists(&s, &lk).unwrap(), "deleted");
    // The next term's key, from inside its window, with none present.
    run_grant(&mut s, &term_grant(3, T0 + TERM), OPEN + DAY, &p).unwrap();
    assert!(term_key_of(&s, 1).is_some());
    assert!(!records::exists(&s, &lk).unwrap(), "still none");
}

/// The next term's key from its switch window: one ms before the window
/// opens refused, at its opening stored; two terms ahead refused; the next
/// term's key stored already refused; and the current term's key, none
/// stored, still passes inside the window.
#[test]
fn next_terms_key_from_its_window() {
    let p = rv18();
    let mut s = released();
    assert_eq!(ck::switch_opens(T0, 0), Some(OPEN));
    assert_eq!(run_grant(&mut s, &term_grant(1, T0 + TERM), OPEN - 1, &p), closed());
    run_grant(&mut s, &term_grant(2, T0 + TERM), OPEN, &p).unwrap();
    let k1 = term_key_of(&s, 1).unwrap();
    assert_eq!((k1.key_id, k1.grant_id), ([2; 32], grant_id(2)));
    assert_eq!(run_grant(&mut s, &term_grant(3, T0 + 2 * TERM), OPEN, &p), closed(), "two terms ahead");
    assert_eq!(run_grant(&mut s, &term_grant(4, T0 + TERM + 5), OPEN + 1, &p), closed(), "term 1's taken");
    run_grant(&mut s, &term_grant(5, 0), OPEN + 2, &p).unwrap();
    let k0 = term_key_of(&s, 0).unwrap();
    assert_eq!((k0.key_id, k0.grant_id), ([5; 32], grant_id(5)));
}

/// A start in an earlier term is closed: with the block in term 1 and
/// term 0 keyless, a grant whose body's `notBefore` falls in term 0 is
/// refused, 0x3158 naming field 9, and nothing is written.
#[test]
fn a_start_in_an_earlier_term_is_closed() {
    let p = rv18();
    let mut s = released();
    let tau = T0 + TERM + DAY;
    assert_eq!((ck::term_of(T0, tau), ck::term_of(T0, T0 + DAY)), (Some(1), Some(0)));
    assert_eq!(run_grant(&mut s, &term_grant(1, T0 + DAY), tau, &p), closed());
    assert_eq!((term_key_of(&s, 0), term_key_of(&s, 1)), (None, None));
    assert!(!records::exists(&s, &keys::capability(&grant_id(1))).unwrap(), "none of the grant's");
}

/// A revoked key keeps its term: after CAPABILITY_REVOKE of the term's
/// grant, a second grant for the same term is refused and the record
/// stays; the next term's key still comes from its window.
#[test]
fn a_revoked_term_key_keeps_its_term() {
    let p = rv18();
    let mut s = released();
    run_grant(&mut s, &term_grant(1, 0), T0 + DAY, &p).unwrap();
    let stored = term_key_of(&s, 0).unwrap();
    let h = champion_header();
    let w = Signer::Wallet { address: k_wallet().address() };
    let revoke = chain_tx::ops::CapabilityRevoke { grant_id: grant_id(1), expected_version: 1, p2p_seq_cutoff: 0 };
    let block = crate::params::Block { height: 11, time_ms: T0 + 2 * DAY };
    let op = chain_tx::ops::Op::CapabilityRevoke(revoke);
    crate::handlers::run(&mut s, &Cx { block: &block, ..cx(&h, &w, &p) }, &op).unwrap();
    let g = typed::get::<Capability, _>(&s, &keys::capability(&grant_id(1))).unwrap();
    assert_ne!(g.status, Capability::ACTIVE, "revoked");
    assert_eq!(run_grant(&mut s, &term_grant(2, 0), T0 + 3 * DAY, &p), closed());
    assert_eq!(term_key_of(&s, 0), Some(stored));
    run_grant(&mut s, &term_grant(3, T0 + TERM), OPEN + DAY, &p).unwrap();
    assert_eq!(term_key_of(&s, 1).map(|k| k.key_id), Some([3; 32]));
}

/// The term key's rule only at a champion's key-type-2 grant from rule
/// version 18: under rule version 17's rule set, at key type 1, and at the
/// founder, who is no champion and has no release, the grant passes with
/// no term key written, no `ChampionListLast` deleted and no refusal.
#[test]
fn term_key_rule_only_at_a_champion_key_type_2_from_18() {
    let lk = keys::champion_list_last(&C);
    let last = ChampionListLast { window: 1, day: 20_838, sent: vec![0x01] };
    let (p17, p18) = (rv17(), rv18());
    assert!(p17.rules.champions() && !p17.rules.champion_keys());
    let tau = T0 + DAY;
    let cases = [
        ("rule version 17", C, term_grant(1, 0), &p17),
        ("key type 1", C, key_grant(1, 1, 0), &p18),
        ("the founder", FOUNDER, term_grant(1, 0), &p18),
    ];
    for (what, principal, g, p) in cases {
        let mut s = released();
        put(&mut s, &lk, &last).unwrap();
        assert_eq!(run_grant_by(&mut s, principal, &g, tau, tau, p), Ok(()), "{what}");
        assert!(records::exists(&s, &keys::capability(&grant_id(1))).unwrap(), "{what}: granted");
        assert_eq!(term_key_of(&s, 0), None, "{what}");
        assert_eq!(typed::get::<ChampionListLast, _>(&s, &lk).unwrap(), last, "{what}");
    }
}

// ------------------------------------------------------------ CHAMPION_LIST

/// The block time the list tests run at: in term 0 of C's release at
/// `T0`, before its switch window.
const LIST_TAU: u64 = T0 + 5 * DAY;
/// Its day, 20,838.
const LIST_DAY: u32 = (LIST_TAU / DAY) as u32;

/// A roster key's wallet, bound to no identity.
fn lister() -> Wallet {
    Wallet::from_seed(b"a roster key's wallet")
}

/// Day `day`'s roster list (`Cx::rosters`), entries ascending by keyId.
struct RosterOf {
    day: u32,
    entries: Vec<RosterEntry>,
}

impl RosterLists for RosterOf {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        if day != self.day {
            return Err(ExecError::Invariant("no roster list of the day"));
        }
        Ok(self.entries.len() as u32)
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        let e = self.entries.get(i as usize).filter(|_| day == self.day);
        e.copied().ok_or(ExecError::Invariant("no roster entry of the day there"))
    }
}

/// Day `day`'s list of ten keys, each active but index 4: index 2 the
/// lister's wallet, 3 the founder's, 4 the lister's again, 9 D's, and the
/// rest accounts no wallet here signs for.
fn roster_of(day: u32) -> RosterOf {
    let entries = (0..10u8)
        .map(|i| {
            let account = match i {
                2 | 4 => address_word(&lister().address()),
                3 => address_word(&founder_wallet().address()),
                9 => address_word(&d_wallet().address()),
                _ => [0x70 + i; 32],
            };
            RosterEntry { key_id: [i + 1; 32], pubkey: [i; 48], account, weight: 10, first: false, active: i != 4 }
        })
        .collect();
    RosterOf { day, entries }
}

/// `s` with day `day`'s Roster record, of ten keys.
fn with_roster(mut s: State, day: u32) -> State {
    let rec = Roster { roster_root: [8; 32], keys: 10, ..Roster::default() };
    put(&mut s, &keys::roster(day), &rec).unwrap();
    s
}

/// `released`, with `LIST_DAY`'s Roster record.
fn rostered() -> State {
    with_roster(released(), LIST_DAY)
}

/// A header at `principal` signed by wallet `w`'s key.
fn header_at(principal: B32, w: &Wallet) -> TxHeader {
    TxHeader { principal, key_type: 1, key_id: w.key_id(), ..TxHeader::default() }
}

/// A list of C's term `term` by roster index `index` of day `day`: the
/// fields the handler reads, the rest step 6's to check.
fn list_body(term: u32, day: u32, index: u32) -> ck::ChampionList {
    ck::ChampionList { champion: C, term, sender_day: day, sender_index: index, ..ck::ChampionList::default() }
}

/// Rule version 18's rule set on its own clock from time 0
/// (`Params::lone`): a list reads the block's slot for its window.
fn rv18_clock() -> Params {
    Params::lone(rv18().rules)
}

/// The list window holding block time `tau` on `p`'s clock.
fn window(p: &Params, tau: u64) -> u64 {
    ck::list_window(p.epochs.slot_at(tau).unwrap())
}

/// CHAMPION_LIST `o` with header `h` at block time `tau` under `p`, the
/// roster lists `lists`, through the handlers' dispatch as step 10 runs
/// it: in an overlay of its own, kept only when it succeeds. A list that
/// succeeds writes `ChampionListLast[c]` alone; one refused or stopped
/// writes nothing.
fn run_list_on(
    s: &mut State,
    h: &TxHeader,
    o: &ck::ChampionList,
    tau: u64,
    p: &Params,
    lists: &dyn RosterLists,
) -> Result<(), Fail> {
    let w = Signer::Wallet { address: lister().address() };
    let block = crate::params::Block { height: 10, time_ms: tau };
    let op = chain_tx::ops::Op::ChampionList(Box::new(o.clone()));
    assert!(crate::handlers::supports(&op));
    let mut ov = Overlay::new(&*s);
    let r = crate::handlers::run(&mut ov, &Cx { block: &block, rosters: lists, ..cx(h, &w, p) }, &op);
    let diff = ov.into_diff();
    if r.is_ok() {
        assert_eq!(diff.keys().collect::<Vec<_>>(), [&keys::champion_list_last(&o.champion)], "the one key");
        s.apply(&diff).unwrap();
    } else {
        assert!(diff.is_empty(), "a refusal or a stop writes nothing");
    }
    r
}

/// `run_list_on` of C's term 0 by index `index` of `LIST_DAY`'s roster,
/// on rule version 18's own clock.
fn run_list(s: &mut State, h: &TxHeader, index: u32, tau: u64) -> Result<(), Fail> {
    run_list_on(s, h, &list_body(0, LIST_DAY, index), tau, &rv18_clock(), &roster_of(LIST_DAY))
}

/// CHAMPION_LIST's checks in order, each refusal naming its field: 1, no
/// Champion, then no release; 2, a term out of reach, or one with its key
/// stored; 3, a day not the block's, or one with no Roster record; 4, an
/// index at or past `keys`, an entry not active, or one not the signer's;
/// 5, the index sent already in the window and day. A list that passes
/// them all writes its bit.
#[test]
fn list_checks_in_order() {
    let p = rv18_clock();
    let (tau, day) = (LIST_TAU, LIST_DAY);
    assert_eq!(day, 20_838);
    let lists = roster_of(day);
    let h = header_at(ZERO32, &lister());
    let run = |s: &mut State, h: &TxHeader, o: ck::ChampionList| run_list_on(s, h, &o, tau, &p, &lists);
    let sender = Err(Fail::field(codes::LIST_SENDER, 10));
    // 1: another champion, then C unreleased, before every later check.
    let mut s = rostered();
    let other = ck::ChampionList { champion: D, ..list_body(0, day, 2) };
    assert_eq!(run(&mut s, &h, other), Err(Fail::field(codes::TARGET_INACTIVE, 1)));
    let mut unreleased = with_roster(marked(), day);
    assert_eq!(run(&mut unreleased, &h, list_body(1, day + 1, 10)), Err(Fail::field(codes::NOT_RELEASED, 1)));
    // 2: the next term before its window, a block before the release, and
    // a term with its key stored; each before check 3.
    let closed = Err(Fail::field(codes::TERM_CLOSED, 2));
    assert_eq!(run(&mut s, &h, list_body(1, day + 1, 2)), closed);
    let before = run_list_on(&mut s, &h, &list_body(0, day, 2), T0 - DAY, &p, &lists);
    assert_eq!(before, closed, "before the release");
    let mut keyed = rostered();
    let term_key = ChampionTermKey { key_id: [1; 32], grant_id: [2; 32], time_ms: T0 + DAY };
    put(&mut keyed, &keys::champion_term_key(&C, 0), &term_key).unwrap();
    assert_eq!(run(&mut keyed, &h, list_body(0, day, 2)), closed);
    // 3: the day before, its Roster record present, and the day after,
    // with none; each before check 4. No Roster record for the block's day.
    let mut s = with_roster(s, day - 1);
    let not_the_day = Err(Fail::field(codes::LIST_SENDER, 9));
    assert_eq!(run(&mut s, &h, list_body(0, day - 1, 10)), not_the_day);
    assert_eq!(run(&mut s, &h, list_body(0, day + 1, 2)), not_the_day);
    assert_eq!(run(&mut released(), &h, list_body(0, day, 2)), not_the_day, "no Roster record");
    // 4: an index at `keys`, an entry not active, and entries not the
    // signer's.
    for index in [10, 4, 3, 0] {
        assert_eq!(run(&mut s, &h, list_body(0, day, index)), sender, "index {index}");
    }
    // Every check passes: the bit of index 2 in two bytes.
    run(&mut s, &h, list_body(0, day, 2)).unwrap();
    let rec = ChampionListLast { window: window(&p, tau), day, sent: vec![0x04, 0x00] };
    let lk = keys::champion_list_last(&C);
    assert_eq!(typed::get::<ChampionListLast, _>(&s, &lk).unwrap(), rec);
    // 5: index 2 again; check 4 first, for another signer.
    assert_eq!(run(&mut s, &h, list_body(0, day, 2)), Err(Fail::field(codes::LIST_SENT, 10)));
    assert_eq!(run(&mut s, &header_at(ZERO32, &founder_wallet()), list_body(0, day, 2)), sender);
    assert_eq!(typed::get::<ChampionListLast, _>(&s, &lk).unwrap(), rec);
}

/// What a list writes, `ChampionListLast[c]` alone: the window, the day
/// and a bitmap of `ceil(keys / 8)` bytes with the sender's bit. Another
/// index of the same window and day joins it, at principal zero or at the
/// identity its wallet is bound to. In the next window a list starts a
/// bitmap of its bit alone, an index sent in the last window included,
/// and so does a list over a value of another day.
#[test]
fn list_writes_its_bit_in_the_window_and_day() {
    let p = rv18_clock();
    let (tau, day) = (LIST_TAU, LIST_DAY);
    let w = window(&p, tau);
    let lk = keys::champion_list_last(&C);
    let last = |s: &State| typed::get::<ChampionListLast, _>(s, &lk).unwrap();
    let (zero, founder) = (header_at(ZERO32, &lister()), header_at(FOUNDER, &founder_wallet()));
    let mut s = rostered();
    run_list(&mut s, &zero, 2, tau).unwrap();
    assert_eq!(last(&s), ChampionListLast { window: w, day, sent: vec![0x04, 0x00] });
    run_list(&mut s, &founder, 3, tau + 1).unwrap();
    run_list(&mut s, &header_at(ZERO32, &d_wallet()), 9, tau + 2).unwrap();
    assert_eq!(last(&s), ChampionListLast { window: w, day, sent: vec![0x0c, 0x02] });
    // The next window, the same day: index 3 again, its bit alone.
    let next = tau + ck::LIST_WINDOW_SLOTS * u64::from(p.rules.slot_ms);
    assert_eq!((window(&p, next), (next / DAY) as u32), (w + 1, day));
    run_list(&mut s, &founder, 3, next).unwrap();
    assert_eq!(last(&s), ChampionListLast { window: w + 1, day, sent: vec![0x08, 0x00] });
    // A value of another day, of any length: replaced by the bit alone.
    put(&mut s, &lk, &ChampionListLast { window: w + 1, day: day - 1, sent: vec![0xff] }).unwrap();
    run_list(&mut s, &zero, 2, next).unwrap();
    assert_eq!(last(&s), ChampionListLast { window: w + 1, day, sent: vec![0x04, 0x00] });
}

/// A held bitmap of the block's window and day whose length isn't
/// `ceil(keys / 8)`, which no list writes, stops the block before check
/// 5, whether or not it holds the sender's bit, and stays as it was.
#[test]
fn a_held_bitmap_of_another_length_stops_before_check_5() {
    let p = rv18_clock();
    let lk = keys::champion_list_last(&C);
    let why = "a held list bitmap of the window and day not ceil(keys / 8) bytes";
    let bad = Err(Fail::Stop(ExecError::Invariant(why)));
    for sent in [vec![0x08], vec![0x08, 0x00, 0x00]] {
        let mut s = rostered();
        let held = ChampionListLast { window: window(&p, LIST_TAU), day: LIST_DAY, sent };
        put(&mut s, &lk, &held).unwrap();
        assert_eq!(run_list(&mut s, &header_at(FOUNDER, &founder_wallet()), 3, LIST_TAU), bad, "its bit set");
        assert_eq!(run_list(&mut s, &header_at(ZERO32, &lister()), 2, LIST_TAU), bad, "its bit clear");
        assert_eq!(typed::get::<ChampionListLast, _>(&s, &lk).unwrap(), held);
    }
}

/// Check 4 reads the day's roster list only after its index check: with
/// no lists (`NoRosters`) checks 2 and 3 and an index at `keys` still
/// refuse, and an index below it stops the block. A list whose length
/// isn't the Roster record's `keys` stops it too.
#[test]
fn a_list_with_no_roster_list_or_another_length_stops() {
    let p = rv18_clock();
    let mut s = rostered();
    let h = header_at(ZERO32, &lister());
    let no_lists = |s: &mut State, o: ck::ChampionList| run_list_on(s, &h, &o, LIST_TAU, &p, &NoRosters);
    assert_eq!(no_lists(&mut s, list_body(1, LIST_DAY, 2)), Err(Fail::field(codes::TERM_CLOSED, 2)));
    assert_eq!(no_lists(&mut s, list_body(0, LIST_DAY - 1, 2)), Err(Fail::field(codes::LIST_SENDER, 9)));
    assert_eq!(no_lists(&mut s, list_body(0, LIST_DAY, 10)), Err(Fail::field(codes::LIST_SENDER, 10)));
    let no_read = Err(Fail::Stop(ExecError::Invariant("a roster read with no roster lists")));
    assert_eq!(no_lists(&mut s, list_body(0, LIST_DAY, 2)), no_read);
    let mut nine = roster_of(LIST_DAY);
    nine.entries.truncate(9);
    let length = Err(Fail::Stop(ExecError::Invariant("a roster list whose length is not its Roster record's keys")));
    assert_eq!(run_list_on(&mut s, &h, &list_body(0, LIST_DAY, 2), LIST_TAU, &p, &nine), length);
    assert!(!records::exists(&s, &keys::champion_list_last(&C)).unwrap());
}

/// A block time with no slot on the clock stops the block at the window,
/// after check 4.
#[test]
fn a_list_with_no_slot_on_the_clock_stops() {
    let mut s = rostered();
    let (h, p, lists) = (header_at(ZERO32, &lister()), rv18(), roster_of(LIST_DAY));
    let no_clock = Err(Fail::Stop(ExecError::Invariant("no slot on the clock at the block's time")));
    assert_eq!(run_list_on(&mut s, &h, &list_body(0, LIST_DAY, 2), LIST_TAU, &p, &lists), no_clock);
    let not_the_signer = run_list_on(&mut s, &h, &list_body(0, LIST_DAY, 3), LIST_TAU, &p, &lists);
    assert_eq!(not_the_signer, Err(Fail::field(codes::LIST_SENDER, 10)), "check 4 first");
}

/// Check 4 ties the entry to the signer. At principal zero the entry's
/// account is the header's keyId, the signing wallet's address word,
/// bound or not; at an identity p it is an address p binds, whatever key
/// signs for p. An entry not active refuses its own wallet. Each case
/// runs on a state of its own.
#[test]
fn check_4_ties_the_entry_to_the_signer() {
    let session = TxHeader { principal: FOUNDER, key_type: 2, key_id: [0x5a; 32], ..TxHeader::default() };
    let cases = [
        ("the lister's wallet at zero", header_at(ZERO32, &lister()), 2, true),
        ("another entry at zero", header_at(ZERO32, &lister()), 3, false),
        ("the founder's bound wallet at zero", header_at(ZERO32, &founder_wallet()), 3, true),
        ("D's wallet at zero", header_at(ZERO32, &d_wallet()), 9, true),
        ("the founder's wallet at the founder", header_at(FOUNDER, &founder_wallet()), 3, true),
        ("a session key at the founder", session, 3, true),
        ("an account no identity binds, at the founder", header_at(FOUNDER, &founder_wallet()), 2, false),
        ("the founder's entry at C", header_at(C, &k_wallet()), 3, false),
        ("an entry not active, its own wallet at zero", header_at(ZERO32, &lister()), 4, false),
    ];
    for (what, h, index, passes) in cases {
        let mut s = rostered();
        let want = if passes { Ok(()) } else { Err(Fail::field(codes::LIST_SENDER, 10)) };
        assert_eq!(run_list(&mut s, &h, index, LIST_TAU), want, "{what}");
    }
}

/// Check 2 at the switch window: before it opens only the current term;
/// from its opening the next term too, never two ahead, and the current
/// term still; a term with its key stored is closed.
#[test]
fn a_list_names_the_next_term_from_its_window() {
    let p = rv18_clock();
    let day = (OPEN / DAY) as u32;
    assert_eq!(((OPEN - 1) / DAY) as u32, day);
    let lists = roster_of(day);
    let run = |s: &mut State, h: &TxHeader, o: ck::ChampionList, tau: u64| run_list_on(s, h, &o, tau, &p, &lists);
    let (zero, d) = (header_at(ZERO32, &lister()), header_at(ZERO32, &d_wallet()));
    let closed = Err(Fail::field(codes::TERM_CLOSED, 2));
    let mut s = with_roster(released(), day);
    assert_eq!(run(&mut s, &zero, list_body(1, day, 2), OPEN - 1), closed);
    run(&mut s, &zero, list_body(1, day, 2), OPEN).unwrap();
    assert_eq!(run(&mut s, &d, list_body(2, day, 9), OPEN), closed, "two terms ahead");
    run(&mut s, &d, list_body(0, day, 9), OPEN).unwrap();
    let term_key = ChampionTermKey { key_id: [1; 32], grant_id: [2; 32], time_ms: OPEN };
    put(&mut s, &keys::champion_term_key(&C, 1), &term_key).unwrap();
    let founder = header_at(FOUNDER, &founder_wallet());
    assert_eq!(run(&mut s, &founder, list_body(1, day, 3), OPEN), closed, "term 1's key stored");
    run(&mut s, &founder, list_body(0, day, 3), OPEN).unwrap();
}

// These tests call private handlers. They do not admit a transaction or
// establish whether an amendment has enough founders or backers.
mod settled_changes {
    use super::*;
    use crate::handlers::{champion_governance as gov, champion_lifecycle as life, testkit::BLOCK};
    use chain_tx::{champion_governance::VOTE, champion_lifecycle as wire, champions::DAY_MS, schema::Value};
    use Value::{Bool, Struct, Uint};

    const T: u64 = BLOCK.time_ms;
    const ROUND: u64 = T / DAY_MS;
    const EDIT: B32 = [9; 32];

    fn reveal() -> Value {
        Struct(vec![
            Value::b32(&C),
            Uint(0),
            Value::b32(&[3; 32]),
            Value::b32(&[4; 32]),
            Uint(4),
            Bool(true),
            Uint(10),
            Uint(10),
            Uint(20),
            Value::b32(&[5; 32]),
            Uint((T + 9 * DAY_MS).into()),
            Value::b32(&[6; 32]),
            Value::b32(&D),
        ])
    }

    #[test]
    fn creation_requires_a_new_anchor_and_no_old_record_is_backfilled() {
        use crate::handlers::champion_lifecycle::amendments as mark;
        use chain_tx::versions;
        let original = fresh();
        let old = typed::get::<Champion, _>(&original, &keys::champion(&C)).unwrap();
        let birth = [&0xe159u16.to_be_bytes()[..], &C].concat();
        assert!(original.get(&birth).unwrap().is_none());
        assert!(mark::creation_commitment(&original, &C).is_err());
        let change = wire::parse(wire::CHARTER, &reveal()).unwrap();
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
            for v in 1..=version {
                r.version = v;
                r.define(versions::definition(v).unwrap());
                if let Some(e) = versions::entry_params(v) {
                    r.apply_params(&e).unwrap();
                }
            }
            if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                r.currency_asset = chain_tx::ids::asset_6529();
                r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
                r.issuance_start_day = 20810;
            }
            assert!(r.joint_19() && r.runs(wire::CHARTER, 1));
            let h = TxHeader { rule_version: version, fee_mode: 3, ..founder_header() };
            let p = Params::new(r);
            let signer = Signer::Wallet { address: founder_wallet().address() };
            let context = cx(&h, &signer, &p);
            wire::check(wire::CHARTER, &reveal(), &h, &p.rules).unwrap();
            let disclose = |s: &mut State| mark::apply(s, &context, C, 0, change.change.clone());
            let mut s = original.copy_full();
            let roots = s.roots();
            assert_eq!(code_of(disclose(&mut s)), codes::TARGET_INACTIVE);
            assert_eq!(s.roots(), roots);
            let reads = mark::Reads(&s, Default::default());
            let mut captured = Overlay::new(&reads);
            mark::capture(&mut captured, &C, &old).unwrap();
            assert_eq!(reads.1.get(), 4);
            let diff = captured.into_diff();
            assert_eq!(diff.len(), 1);
            s.apply(&diff).unwrap();
            let saved = s.get(&birth).unwrap().unwrap();
            assert_eq!(64 + birth.len() + saved.len(), 182);
            let roots = s.roots();
            assert!(mark::creation_commitment(&s, &C).is_err());
            assert!(mark::capture(&mut s, &C, &old).is_err());
            assert_eq!(code_of(mark::refuse_replacement(&s, &C)), 0x3105);
            assert_eq!(s.roots(), roots);
            let mut changed = s.copy_full();
            let mut rec = typed::get::<Champion, _>(&changed, &keys::champion(&C)).unwrap();
            rec.charter_hash = [8; 32];
            put(&mut changed, &keys::champion(&C), &rec).unwrap();
            let roots = changed.roots();
            assert!(disclose(&mut changed).is_err());
            assert_eq!(changed.roots(), roots);
            disclose(&mut s).unwrap();
            assert_eq!(mark::creation_commitment(&s, &C).unwrap(), old.charter_hash);
            assert_eq!(s.get(&birth).unwrap(), Some(saved));
        }
    }

    #[test]
    fn selected_founder_needs_every_direct_approval_and_observes_the_full_read_bound() {
        founder_route(false)
    }

    #[test]
    fn original_consent_and_sixteen_current_wallets_reach_only_the_amendable_text() {
        founder_route(true)
    }

    fn founder_route(with_text: bool) {
        use crate::handlers::champion_lifecycle::amendments as mark;
        use crate::typed::AccountPolicy;
        use chain_tx::{
            ops::Op,
            shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
            versions,
        };
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
            for v in 1..=version {
                r.version = v;
                r.define(versions::definition(v).unwrap());
                if let Some(e) = versions::entry_params(v) {
                    r.apply_params(&e).unwrap();
                }
            }
            if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                r.currency_asset = chain_tx::ids::asset_6529();
                r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
                r.issuance_start_day = 20810;
            }
            assert!(
                r.joint_19() && wire::registration(&r) && r.runs(wire::CHARTER, 1) && r.accepts_op(wire::CHARTER, 1)
            );
            assert_eq!((r.max_wallets_per_identity, r.max_shared_members, r.max_cosigners), (16, 16, 15));
            let p = Params::new(r);
            let h = TxHeader { rule_version: version, fee_mode: 3, ..founder_header() };
            let mut s = state();
            add_identity(&mut s, &D, &d_wallet().address());
            use chain_tx::schema::Value as WireValue;
            let Struct(mut original_fields) = reveal() else { unreachable!() };
            let id = |i: u8| WireValue::b32(&[i; 32]);
            let mut text_fields = vec![
                WireValue::b32(&C),
                Uint(2),
                Uint(0),
                WireValue::Bool(true),
                id(61),
                id(62),
                original_fields[11].clone(),
                original_fields[10].clone(),
                id(63),
                id(64),
                id(65),
                id(65),
                id(66),
                id(67),
            ];
            if with_text {
                original_fields[3] = WireValue::b32(&mark::text::original(&Struct(text_fields.clone())));
            }
            let initial = Struct(original_fields);
            let wire::Change::Charter(c) = wire::parse(wire::CHARTER, &initial).unwrap().change else { unreachable!() };
            let hash = c.commitment();
            let digest = ch::consent_digest(&p.rules.network_id, &C, &FOUNDER, &hash, CAP).unwrap();
            if with_text {
                let opening = wire::TextOpening {
                    founder_edits: true,
                    donation_sale: [61; 32],
                    dissolution_rule: [62; 32],
                    sealed_opening: [63; 32],
                    fixed_terms: [64; 32],
                    original_text: [65; 32],
                };
                assert!(opening.clone().prepare(p.rules.network_id, FOUNDER, C, CAP, (*c).clone()).is_none());
                let mut terms = (*c).clone();
                terms.constitution = [0; 32];
                assert!(opening.clone().prepare(p.rules.network_id, FOUNDER, C, 0, terms.clone()).is_none());
                let prepared = opening.prepare(p.rules.network_id, FOUNDER, C, CAP, terms).unwrap();
                assert!(prepared.text_edit(2, u32::MAX, [65; 32], [66; 32]).is_none());
                assert!(prepared.text_edit(2, 0, [66; 32], [65; 32]).is_none());
                assert!(prepared.text_edit(2, 0, [65; 32], [0; 32]).is_none());
                assert_eq!(prepared.creation_hash(), hash);
                assert_eq!(prepared.consent_digest(), digest);
                assert_eq!(prepared.reveal(), initial);
                let mut first = text_fields.clone();
                first[13] = WireValue::b32(&hash);
                assert_eq!(prepared.text_edit(2, 0, [65; 32], [66; 32]), Some(Struct(first)));
            }
            let create = ChampionCreate {
                champion: C,
                charter_hash: hash,
                daily_out_cap: CAP,
                consent: k_wallet().sign(&digest).to_vec(),
            };
            let admitted = |op: &Op| {
                op.check(&h, &p.rules).unwrap();
                let mut a = crate::handlers::testkit::admitted(&h, op);
                a.tx.network_id = p.rules.network_id;
                a
            };
            let create = admitted(&Op::ChampionCreate(create));
            let founder = crate::signer::resolve_signed_in(&s, &p.rules, &create, T, &[]).unwrap();
            let mut w = Overlay::new(&s);
            crate::handlers::run(&mut w, &cx(&h, &founder, &p), &create.op).unwrap();
            let birth = [&0xe159u16.to_be_bytes()[..], &C].concat();
            assert_eq!(w.get(&birth).unwrap().unwrap().len(), 84);
            let created = w.into_diff();
            s.apply(&created).unwrap();

            let mut owner = typed::get::<Principal, _>(&s, &keys::principal(&FOUNDER)).unwrap();
            let others: Vec<_> = (32u8..47).map(|n| [n; 20]).collect();
            for (i, wallet) in others.iter().enumerate() {
                assert_ne!(wallet, &owner.anchor);
                put(&mut s, &keys::bound_at(&FOUNDER, (i + 1) as u8), &BoundAt { address: *wallet }).unwrap();
                put(
                    &mut s,
                    &keys::address_binding(wallet),
                    &AddressBinding { principal_id: FOUNDER, via: 1, ..Default::default() },
                )
                .unwrap();
                crate::champions::prove(&mut s, wallet).unwrap();
            }
            owner.wallets = 16;
            put(&mut s, &keys::principal(&FOUNDER), &owner).unwrap();
            let members = std::iter::once(&owner.anchor)
                .chain(others.iter())
                .map(|w| PolicyMember { kind: MEMBER_WALLET, id: address_word(w) })
                .collect();
            let mut all: Vec<_> = (0..16).map(|n| PolicyNode::new(node::MEMBER, vec![], vec![n])).collect();
            all.push(PolicyNode::new(node::AT_LEAST, (0..16).collect(), vec![16]));
            let policy = Policy::from_rules(
                members,
                vec![(class::MONEY, vec![PolicyNode::new(node::MEMBER, vec![], vec![0])]), (class::POLICY, all)],
            );
            policy.check(&p.rules).unwrap();
            crate::policy::put(&mut s, &FOUNDER, &AccountPolicy { policy, pending: None, seq: 1 }).unwrap();

            for (prior, limit) in [(0, 10), (1, 200)] {
                let Struct(mut fields) = initial.clone() else { unreachable!() };
                fields[1] = Uint(prior);
                fields[6] = Uint(limit);
                let a = admitted(&Op::from_value(wire::CHARTER, &Struct(fields)).unwrap());
                assert_eq!(a.policy_class(), Some(class::POLICY));
                let roots = s.roots();
                let missing = crate::signer::resolve_signed_in(&s, &p.rules, &a, T, &others[..14]);
                assert_eq!(code_of(missing.map(|_| ())), codes::SIGNER_THRESHOLD);
                assert_eq!(s.roots(), roots);
                let signer = crate::signer::resolve_signed_in(&s, &p.rules, &a, T, &others).unwrap();
                let context = Cx { cosigners: &others, ..cx(&h, &signer, &p) };
                let reads = mark::Reads(&s, Default::default());
                let mut w = Overlay::new(&reads);
                crate::handlers::run(&mut w, &context, &a.op).unwrap();
                let diff = w.into_diff();
                assert_eq!(diff.len(), 4);
                let n = if prior == 0 { 12 } else { 17 };
                let bound = n + 16 * (2 + usize::from(p.rules.eth_approvals()));
                assert_eq!(reads.1.get(), bound);
                assert!(bound <= 65);
                let mut growth = 0;
                for (k, v) in &diff {
                    if s.get(k).unwrap().is_none() {
                        growth += 64 + k.len() + v.as_ref().unwrap().len();
                    }
                }
                assert_eq!(growth, if prior == 0 { 802 } else { 316 });
                s.apply(&diff).unwrap();
                if with_text && prior == 1 {
                    text_fields[13] = WireValue::b32(&hash);
                    assert!(wire::text_enabled(&p.rules));
                    let snapshot = typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap();
                    for (rev, from, to) in [(0, 65, 66), (1, 66, 67)] {
                        text_fields[2] = Uint(rev);
                        text_fields[11] = id(from);
                        text_fields[12] = id(to);
                        let value = Struct(text_fields.clone());
                        let mut text = admitted(&Op::from_value(wire::CONSTITUTION, &value).unwrap());
                        text.tx.op_version = text.op.version();
                        assert_eq!(text.tx.op_version, 2);
                        assert_eq!(text.policy_class(), Some(class::POLICY));
                        let roots = s.roots();
                        let missing = crate::signer::resolve_signed_in(&s, &p.rules, &text, T, &others[..14]);
                        assert_eq!(code_of(missing.map(|_| ())), codes::SIGNER_THRESHOLD);
                        assert_eq!(s.roots(), roots);
                        let signed = crate::signer::resolve_signed_in(&s, &p.rules, &text, T, &others).unwrap();
                        let mut excess = others.clone();
                        excess.push([77; 20]);
                        let reads = mark::Reads(&s, Default::default());
                        let mut w = Overlay::new(&reads);
                        let bad = Cx { cosigners: &excess, ..cx(&h, &signed, &p) };
                        assert!(crate::handlers::run(&mut w, &bad, &text.op).is_err());
                        assert!(w.into_diff().is_empty());
                        assert_eq!(reads.1.get(), 0);
                        let mut w = Overlay::new(&reads);
                        let context = Cx { cosigners: &others, ..cx(&h, &signed, &p) };
                        crate::handlers::run(&mut w, &context, &text.op).unwrap();
                        let changes = w.into_diff();
                        assert_eq!(changes.len(), 2);
                        let fixed = if rev == 0 { 14 } else { 15 };
                        assert_eq!(reads.1.get(), fixed + 16 * (2 + usize::from(p.rules.eth_approvals())));
                        assert!(reads.1.get() <= 63);
                        let mut growth = 0;
                        for (k, v) in &changes {
                            assert!(k.starts_with(&0xe15au16.to_be_bytes()));
                            let value = v.as_ref().unwrap();
                            assert_eq!(value.len(), 104);
                            if s.get(k).unwrap().is_none() {
                                growth += 64 + k.len() + value.len();
                            }
                        }
                        assert_eq!(growth, if rev == 0 { 408 } else { 206 });
                        s.apply(&changes).unwrap();
                        assert_eq!(typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap(), snapshot);
                    }
                }
                assert_eq!(mark::creation_commitment(&s, &C).unwrap(), hash);
                assert_eq!(mark::mandate_version(&s, &C).unwrap(), 1);
                assert_eq!(u128::from(mark::post_limit(&s, &C).unwrap()), limit);
            }
            // Synthetic follow-through on the very same state. Only a matured
            // notice can record this original destination. No signature, key
            // appointment or transfer is performed by the notice.
            assert!(p.rules.runs(wire::DISSOLVE, 1) && p.rules.accepts_op(wire::DISSOLVE, 1));
            let due = c.dissolve_at;
            assert_eq!(due, T + 9 * DAY_MS);
            assert_eq!(c.destination, [6; 32]);
            assert_ne!(c.destination, D);
            let notifier = d_wallet().address();
            let nh = TxHeader {
                rule_version: version,
                principal: D,
                key_id: chain_tx::hash::address_word(&notifier),
                fee_mode: 3,
                ..founder_header()
            };
            let op = Op::from_value(wire::DISSOLVE, &Struct(vec![Value::b32(&C), Uint(2)])).unwrap();
            op.check(&nh, &p.rules).unwrap();
            assert_eq!(chain_tx::work::operation_base(&op, &p.rules), Some(290_700));
            // This also uses the founder's threshold when the founder pays.
            // An ordinary independent payer neither needs nor inherits it.
            let request = admitted(&op);
            assert_eq!(request.policy_class(), Some(class::POLICY));
            let missing = crate::signer::resolve_signed_in(&s, &p.rules, &request, due, &others[..14]);
            assert_eq!(code_of(missing.map(|_| ())), codes::SIGNER_THRESHOLD);
            crate::signer::resolve_signed_in(&s, &p.rules, &request, due, &others).unwrap();
            let mut public = crate::handlers::testkit::admitted(&nh, &op);
            public.tx.network_id = p.rules.network_id;
            let observer = crate::signer::resolve_signed_in(&s, &p.rules, &public, due, &[]).unwrap();
            let head = [&0xe158u16.to_be_bytes()[..], &C].concat();
            let receipt = [&0xe15cu16.to_be_bytes()[..], &C].concat();
            let key = |rev: u32| [&0xe152u16.to_be_bytes()[..], &C, &rev.to_be_bytes()].concat();
            let saved = |s: &State, k: &[u8]| s.get(k).unwrap().unwrap();
            let editorial = [&0xe15au16.to_be_bytes()[..], &C].concat();
            let text = s.get(&editorial).unwrap();
            assert_eq!(text.is_some(), with_text);
            let initial_head = saved(&s, &head);
            assert_eq!(&initial_head[4..8], &1u32.to_be_bytes());
            assert_eq!(&initial_head[8..12], &2u32.to_be_bytes());
            let consent = saved(&s, &birth);
            assert_eq!(consent.len(), 84);
            assert_eq!(&consent[4..36], &FOUNDER);
            assert_eq!(&consent[36..68], &hash);
            assert_eq!(&consent[68..], &CAP.to_be_bytes());
            let actor = saved(&s, &keys::principal(&D));
            let founder = saved(&s, &keys::principal(&FOUNDER));
            let subject = saved(&s, &keys::principal(&C));
            let first = saved(&s, &key(1));
            let second = saved(&s, &key(2));
            assert_ne!(first, second);
            let champion = typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap();
            assert_ne!(champion.charter_hash, hash);
            assert!(s.get(&receipt).unwrap().is_none());
            let run = |s: &mut dyn chain_state::state::StateWrite, at| {
                let block = crate::params::Block { height: 88_801, time_ms: at };
                let context = Cx { block: &block, ..cx(&nh, &observer, &p) };
                crate::handlers::run(s, &context, &op)
            };
            let roots = s.roots();
            let mut premature = Overlay::new(&s);
            assert_eq!(code_of(run(&mut premature, due - 1)), 0x3105);
            assert!(premature.diff().is_empty());
            assert_eq!(s.roots(), roots);
            let mut mature = Overlay::new(&s);
            run(&mut mature, due).unwrap();
            let changes = mature.into_diff();
            assert_eq!(changes.len(), 5);
            let mut expected = initial_head;
            expected[8..12].copy_from_slice(&3u32.to_be_bytes());
            s.apply(&changes).unwrap();
            assert_eq!(saved(&s, &head), expected);
            assert_eq!(s.get(&editorial).unwrap(), text);
            assert_eq!(saved(&s, &birth), consent);
            assert_eq!(saved(&s, &keys::principal(&D)), actor);
            assert_eq!(saved(&s, &keys::principal(&FOUNDER)), founder);
            assert_eq!(saved(&s, &keys::principal(&C)), subject);
            assert_eq!(saved(&s, &key(1)), first);
            assert_eq!(saved(&s, &key(2)), second);
            let now = saved(&s, &[&0xe150u16.to_be_bytes()[..], &C].concat());
            let latest = saved(&s, &key(3));
            assert_eq!(&latest[4..], &now[4..]);
            assert_eq!(&now[4..8], &3u32.to_be_bytes());
            assert_eq!(&now[8..10], &[0, 1]);
            let marker = saved(&s, &receipt);
            assert_eq!(marker.len(), 128);
            assert_eq!(&marker[4..8], &2u32.to_be_bytes());
            assert_eq!(&marker[8..40], &hash);
            assert_eq!(&marker[40..72], &c.destination);
            assert_eq!(&marker[72..80], &due.to_be_bytes());
            assert_eq!(&marker[80..88], &due.to_be_bytes());
            let closed = typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap();
            assert_eq!(
                (closed.paused, closed.charter_hash, closed.founder, closed.daily_out_cap),
                (1, champion.charter_hash, champion.founder, champion.daily_out_cap)
            );
            let roots = s.roots();
            let mut repeat = Overlay::new(&s);
            assert_eq!(code_of(run(&mut repeat, due + 1)), codes::TARGET_INACTIVE);
            assert!(repeat.diff().is_empty());
            assert_eq!(s.roots(), roots);
            if with_text {
                // The existing amendment policy is fully satisfied. An edit
                // cannot resume activity on an already closed mandate.
                text_fields[1] = Uint(3);
                text_fields[2] = Uint(2);
                text_fields[11] = id(67);
                text_fields[12] = id(68);
                let value = Struct(text_fields.clone());
                let mut attempt = admitted(&Op::from_value(wire::CONSTITUTION, &value).unwrap());
                attempt.tx.op_version = attempt.op.version();
                let signed = crate::signer::resolve_signed_in(&s, &p.rules, &attempt, due + 1, &others).unwrap();
                let block = crate::params::Block { height: 88_802, time_ms: due + 1 };
                let context = Cx { block: &block, cosigners: &others, ..cx(&h, &signed, &p) };
                let mut after = Overlay::new(&s);
                assert_eq!(code_of(crate::handlers::run(&mut after, &context, &attempt.op)), codes::TARGET_INACTIVE);
                assert!(after.diff().is_empty());
                assert_eq!(s.get(&editorial).unwrap(), text);
                assert_eq!(s.roots(), roots);
            }
        }
    }

    fn fresh() -> State {
        let mut s = state();
        add_identity(&mut s, &D, &d_wallet().address());
        let wire::Change::Charter(c) = wire::parse(wire::CHARTER, &reveal()).unwrap().change else { unreachable!() };
        let hash = c.commitment();
        let digest = ch::consent_digest(&NET, &C, &FOUNDER, &hash, CAP).unwrap();
        let mut create = ChampionCreate {
            champion: C,
            charter_hash: hash,
            daily_out_cap: CAP,
            consent: k_wallet().sign(&digest).to_vec(),
        };
        ch::check_create(&create, &founder_header()).unwrap();
        let before = s.roots();
        create.daily_out_cap -= 1;
        assert_eq!(code_of(run_create(&mut s, &create)), codes::CONSENT);
        assert_eq!(s.roots(), before);
        create.daily_out_cap = CAP;
        run_create(&mut s, &create).unwrap();
        assert_ne!(s.roots(), before);
        assert_eq!(crate::champions::wallet_champion(&s, &k_wallet().address()), Ok(Some(C)));
        let rec = typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap();
        assert_eq!((rec.founder, rec.charter_hash, rec.daily_out_cap), (FOUNDER, hash, CAP));
        assert!(typed::get::<Principal, _>(&s, &keys::principal(&FOUNDER)).unwrap().is_founder());
        assert_eq!(life::current(&s, &C).unwrap().version, 0);
        s
    }

    fn apply(s: &mut State, who: B32, code: u16, body: &Value, dt: u64) -> Result<(), Fail> {
        let w = match who {
            FOUNDER => founder_wallet(),
            D => d_wallet(),
            _ => unreachable!(),
        };
        let address = w.address();
        let pr = typed::get::<Principal, _>(s, &keys::principal(&who)).unwrap();
        assert_eq!((pr.status, pr.kind, pr.anchor), (Principal::ACTIVE, Principal::PERSON, address));
        assert_eq!(typed::get::<AddressBinding, _>(s, &keys::address_binding(&address)).unwrap().principal_id, who);
        assert_eq!(typed::get::<BoundAt, _>(s, &keys::bound_at(&who, 0)).unwrap().address, address);
        let h = TxHeader { rule_version: 19, fee_mode: 3, ..header_at(who, &w) };
        let p = Params::new(Rules::rule19_preview(NET));
        let signer = Signer::Wallet { address };
        let block = crate::params::Block { height: 11 + dt / 30_000, time_ms: T + dt };
        let context = Cx { block: &block, ..cx(&h, &signer, &p) };
        if code == VOTE {
            gov::run(s, &context, code, body)
        } else {
            life::run(s, &context, code, body)
        }
    }

    fn limits() -> wire::Mandate {
        wire::Mandate { sequence: 1, recipient: [5; 32], per_act: 5, per_day: 10, expires: T + 4 * DAY_MS }
    }
    fn proposal(code: u16, settle: bool) -> Value {
        let mut parts = vec![Value::b32(&C), Uint(1), Bool(settle), Uint(ROUND.into())];
        if code == wire::MANDATE {
            let m = limits();
            parts.extend([Uint(1), Value::b32(&m.recipient), Uint(m.per_act), Uint(m.per_day), Uint(m.expires.into())]);
        } else {
            assert_eq!(code, wire::CONSTITUTION);
            parts.push(Value::b32(&EDIT));
        }
        Struct(parts)
    }

    fn history(s: &State, n: u32) -> Option<Vec<u8>> {
        s.get(&[&0xe152u16.to_be_bytes()[..], &C, &n.to_be_bytes()].concat()).unwrap()
    }

    fn rejected(s: &mut State, who: B32, code: u16, body: &Value, dt: u64, reason: u16) {
        let before = s.roots();
        assert_eq!(code_of(apply(s, who, code, body, dt)), reason);
        assert_eq!(s.roots(), before);
    }

    type Step = (usize, B32, u16, u64, (B32, B32), (B32, B32));
    fn advance(s: &mut State, steps: &mut Vec<Step>, who: B32, code: u16, body: &Value, dt: u64) {
        let pre = s.roots();
        apply(s, who, code, body, dt).unwrap();
        assert_ne!(pre, s.roots());
        steps.push((steps.len(), who, code, T + dt, pre, s.roots()));
    }

    fn trace(mandate_first: bool) -> Vec<Step> {
        let mut s = fresh();
        let mut steps = Vec::new();
        rejected(&mut s, D, wire::CHARTER, &reveal(), 0, codes::NOT_FOUNDER);
        advance(&mut s, &mut steps, FOUNDER, wire::CHARTER, &reveal(), 0);
        let first = history(&s, 1).unwrap();
        let a = wire::Proposal::Constitution(EDIT).digest(&NET, &C, 1, ROUND);
        let b = wire::Proposal::Mandate(limits()).digest(&NET, &C, 1, ROUND);
        for (op, digest) in [(wire::CONSTITUTION, a), (wire::MANDATE, b)] {
            advance(&mut s, &mut steps, FOUNDER, op, &proposal(op, false), 0);
            let yes = Struct(vec![Value::b32(&digest), Uint(1)]);
            rejected(&mut s, FOUNDER, VOTE, &yes, 0, 0x311f);
            let cast = keys::KeyBuilder::new(0xe162).b32(&digest).b32(&D).build();
            assert!(s.get(&cast).unwrap().is_none());
            advance(&mut s, &mut steps, D, VOTE, &yes, 0);
            assert_eq!(s.get(&cast).unwrap(), Some(vec![0xe1, 0x62, 0, 1, 1]));
            rejected(&mut s, D, VOTE, &yes, 0, codes::ALREADY_EXISTS);
            assert!(!gov::approved(&s, &C, &digest, T + DAY_MS - 1).unwrap());
            assert!(gov::approved(&s, &C, &digest, T + DAY_MS).unwrap());
            assert!(!gov::approved(&s, &D, &digest, T + DAY_MS).unwrap());
            assert_eq!(history(&s, 2), None);
            assert_eq!(life::active_mandate(&s, &C, T + DAY_MS).unwrap(), None);
        }
        let amend = proposal(wire::CONSTITUTION, true);
        let appoint = proposal(wire::MANDATE, true);
        rejected(&mut s, D, wire::CONSTITUTION, &amend, DAY_MS, codes::NOT_FOUNDER);
        if mandate_first {
            advance(&mut s, &mut steps, FOUNDER, wire::MANDATE, &appoint, DAY_MS);
            assert_eq!(life::active_mandate(&s, &C, T + DAY_MS).unwrap(), Some(limits()));
            rejected(&mut s, FOUNDER, wire::MANDATE, &appoint, DAY_MS, 0x311d);
        }
        advance(&mut s, &mut steps, FOUNDER, wire::CONSTITUTION, &amend, DAY_MS);
        assert!(gov::approved(&s, &C, &b, T + DAY_MS).unwrap());
        rejected(&mut s, FOUNDER, wire::MANDATE, &appoint, DAY_MS, codes::STALE_VERSION);
        assert_eq!(life::active_mandate(&s, &C, T + DAY_MS).unwrap(), None);
        let mandate = [&0xe153u16.to_be_bytes()[..], &C].concat();
        let expected = mandate_first.then(|| [vec![0xe1, 0x53, 0, 1, 0, 0, 0, 1], limits().bytes()].concat());
        assert_eq!(s.get(&mandate).unwrap(), expected);
        let amended = life::current(&s, &C).unwrap();
        assert_eq!((amended.version, amended.constitution), (2, EDIT));
        assert_eq!(amended.charter, typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap().charter_hash);
        assert_eq!(history(&s, 1), Some(first));
        assert_eq!(
            &history(&s, 2).unwrap()[4..],
            &s.get(&[&0xe150u16.to_be_bytes()[..], &C].concat()).unwrap().unwrap()[4..]
        );
        steps
    }

    #[test]
    fn settlement_order_distinguishes_a_suspended_grant_from_one_never_made() {
        let before = trace(true);
        let after = trace(false);
        assert_eq!(before, trace(true));
        assert_eq!(after, trace(false));
        assert_eq!(&before[..5], &after[..5]);
        assert_eq!(before[5].3, after[5].3);
        assert_eq!(before[5].4, after[5].4);
        assert_ne!(before[5].2, after[5].2);
        assert_ne!(before.last().unwrap().5, after.last().unwrap().5);
    }

    #[test]
    fn consent_at_creation_and_a_closed_ballot_do_not_override_a_resignation() {
        let mut s = fresh();
        apply(&mut s, FOUNDER, wire::CHARTER, &reveal(), 0).unwrap();
        apply(&mut s, FOUNDER, wire::CONSTITUTION, &proposal(wire::CONSTITUTION, false), 0).unwrap();
        let digest = wire::Proposal::Constitution(EDIT).digest(&NET, &C, 1, ROUND);
        apply(&mut s, D, VOTE, &Struct(vec![Value::b32(&digest), Uint(1)]), 0).unwrap();
        apply(&mut s, FOUNDER, wire::RESIGN, &Struct(vec![Value::b32(&C), Uint(1)]), 30_000).unwrap();
        assert!(gov::approved(&s, &C, &digest, T + DAY_MS).unwrap());
        let resigned = life::current(&s, &C).unwrap();
        assert!(resigned.resigned);
        assert_eq!(resigned.version, 2);
        assert_eq!(typed::get::<Champion, _>(&s, &keys::champion(&C)).unwrap().founder, FOUNDER);
        rejected(
            &mut s,
            FOUNDER,
            wire::CONSTITUTION,
            &proposal(wire::CONSTITUTION, true),
            DAY_MS,
            codes::STALE_VERSION,
        );
        let edited = Struct(vec![Value::b32(&C), Uint(2), Bool(true), Uint(ROUND.into()), Value::b32(&EDIT)]);
        rejected(&mut s, FOUNDER, wire::CONSTITUTION, &edited, DAY_MS, codes::NOT_FOUNDER);
        assert!(history(&s, 3).is_none());
    }
}
