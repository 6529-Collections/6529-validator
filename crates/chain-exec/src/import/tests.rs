//! The identity import over a small synthetic file: the plan, a run to
//! completion, chunking across blocks, a restart mid-import, the start
//! check's file refusals, the activation and the gate.

use super::*;
use chain_state::keys::{self, DelegationKey};
use chain_state::State;
use chain_tx::hash::address_word;
use chain_tx::identities::{
    self as file, DelegationEntry, Header, IdentitiesFile, IdentityEntry, RatingEntry, ALL_COLLECTIONS, NIC, REP,
};
use chain_tx::ids;
use chain_tx::schedule::Entry;
use std::sync::Arc;

use crate::error::Fail;
use crate::numbers::kind;
use crate::ratings::lists::ALL;
use crate::typed::{
    self, AddressBinding, Category, Delegation, Handle, LegacyId, MembershipLog, Meta, Principal, Profile, RaterAt,
    RaterBudget, Rating, RatingScan, RatingTotal,
};

const MAX_VOTE: u64 = (1 << 53) - 1;
const DAY: u32 = 20_781;
const START_MS: u64 = 20_782 * 86_400_000;

fn w(n: u8) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[0] = 0x10;
    a[19] = n;
    a
}

fn lid(n: u8) -> [u8; 16] {
    let mut l = [0u8; 16];
    l[0] = 0x40;
    l[15] = n;
    l
}

fn cid(n: u8) -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend_from_slice(&[n; 32]);
    c
}

fn rating(rater: u8, matter: u8, target: u8, category: &str, value: i64) -> RatingEntry {
    RatingEntry { rater: lid(rater), matter, target: lid(target), category: category.into(), value }
}

/// Four identities (one with no profile, one of 16 wallets and every
/// optional record, 88 records), two reserved handles, two delegations
/// and six ratings: two REP categories, one of them in two letter cases,
/// NIC, and a rater with ratings of both matters.
fn file() -> IdentitiesFile {
    let sixteen: Vec<[u8; 20]> = (0x20..0x30).map(w).collect();
    let mut f = IdentitiesFile {
        header: Header {
            tdh_day: DAY,
            freeze_block: 23_000_000,
            freeze_ms: START_MS - 86_400_000,
            ..Header::default()
        },
        identities: vec![
            IdentityEntry { wallets: vec![w(1), w(2)], primary: w(2), ..IdentityEntry::default() },
            IdentityEntry {
                legacy_id: lid(1),
                handle: "alpha_1".into(),
                wallets: vec![w(3)],
                primary: w(3),
                profile_doc_cid: cid(7),
                xtdh: 0,
            },
            IdentityEntry {
                legacy_id: lid(2),
                wallets: vec![w(4), w(5), w(6)],
                primary: w(5),
                ..IdentityEntry::default()
            },
            IdentityEntry {
                legacy_id: lid(3),
                handle: "bravo".into(),
                primary: sixteen[3],
                wallets: sixteen,
                profile_doc_cid: cid(8),
                xtdh: 0,
            },
        ],
        reserved: vec!["admin".into(), "zeta".into()],
        delegations: vec![
            DelegationEntry {
                delegator: w(3),
                collection: w(0x33),
                delegate: w(9),
                use_case: 2,
                expiry: 1_900_000_000,
                all_tokens: 0,
                token_id: [7; 32],
                eth_block: 17_000_001,
                log_index: 0,
            },
            DelegationEntry {
                delegator: w(3),
                collection: ALL_COLLECTIONS,
                delegate: w(9),
                use_case: 1,
                expiry: u64::MAX,
                all_tokens: 1,
                token_id: ZERO32,
                eth_block: 17_000_000,
                log_index: 4,
            },
        ],
        ratings: vec![
            rating(1, REP, 2, "Art", 50),
            rating(1, REP, 3, "Music", 5),
            rating(1, NIC, 2, "", -20),
            rating(2, REP, 1, "art", 7),
            rating(2, REP, 3, "ART", 4),
            rating(3, NIC, 1, "", 3),
        ],
    };
    // File order: (rater, matter, target, categoryId).
    f.ratings.sort_by_key(|r| (r.rater, r.matter, r.target, r.category_id()));
    f.with_counts()
}

fn bytes() -> Vec<u8> {
    file().encode()
}

fn plan() -> ImportPlan {
    let b = bytes();
    verify_bytes(&file::file_hash(&b), Some(&b), MAX_VOTE, 16).unwrap()
}

/// A state the activation has started the import in, on TDH day `DAY`.
fn started(plan: &ImportPlan) -> State {
    let mut s = State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
    let rec = IdentityImport {
        file_hash: plan.file_hash(),
        count: plan.count(),
        next: 0,
        start_ms: START_MS,
        done_height: 0,
    };
    typed::put(&mut s, &keys::identity_import(), &rec).unwrap();
    s
}

/// The node's imports holding `pl` alone.
fn imp(pl: &ImportPlan) -> Imports {
    Imports::of(Arc::new(pl.clone()))
}

fn p(i: usize) -> B32 {
    plan().principal(i)
}

#[test]
fn the_plan_has_its_units_in_order() {
    let pl = plan();
    // 4 identities, 2 reserved, 2 delegations, 2 categories (art in three
    // cases, music), 6 ratings, 4 (rater, matter) pairs, 9 totals, the end.
    assert_eq!(pl.sections(), [4, 2, 2, 2, 6, 4, 9, 1]);
    assert_eq!(pl.count(), 30);
    assert_eq!(pl.unit(0), Some(Unit::Identity(0)));
    assert_eq!(pl.unit(4), Some(Unit::Reserved(0)));
    assert_eq!(pl.unit(6), Some(Unit::Delegation(0)));
    assert_eq!(pl.unit(8), Some(Unit::Category(0)));
    assert_eq!(pl.unit(10), Some(Unit::Rating(0)));
    assert_eq!(pl.unit(16), Some(Unit::Rater(0)));
    assert_eq!(pl.unit(20), Some(Unit::Total(0)));
    assert_eq!(pl.unit(29), Some(Unit::End));
    assert_eq!(pl.unit(30), None);
    // The 16-wallet identity with a handle, a profile and a CID: 87.
    assert_eq!(pl.records(Unit::Identity(3)), 87);
    // No profile: Principal and its numbers, two wallets, the counter.
    assert_eq!(pl.records(Unit::Identity(0)), 3 + 10 + 1);
    assert_eq!(pl.unit_records_at(0), 3 + 10 + 1 + 1, "unit 0 and IdentitySwitch");
    assert_eq!(pl.unit_records_at(1), pl.records(Unit::Identity(1)));
    // Ids: a profile's from its UUID, the other from its first wallet.
    assert_eq!(pl.principal(1), ids::holder_id(&lid(1)));
    assert_eq!(pl.principal(0), ids::derived_id(&address_word(&w(1)), 1, ids::kind::PRINCIPAL));
}

/// The identity lead's ruling of 22 Nov: unit 0 writes IdentitySwitch,
/// day C (the cycleDay of the import's startMs), the file's tdhDay and B_T,
/// and its hash, blind; nothing else writes it.
#[test]
fn unit_0_writes_the_identity_switch() {
    let pl = plan();
    let mut s = started(&pl);
    assert!(!records::exists(&s, &keys::identity_switch()).unwrap());
    let r = run_block(&mut s, &imp(&pl), 8_192, 0, 10).unwrap();
    assert_eq!(r.units(), 1);
    let sw = typed::get::<typed::IdentitySwitch, _>(&s, &keys::identity_switch()).unwrap();
    let want = typed::IdentitySwitch {
        day_c: (START_MS / 86_400_000) as u32,
        tdh_day: DAY,
        freeze_block: 23_000_000,
        file_hash: pl.file_hash(),
    };
    assert_eq!(sw, want);
    // No later unit writes it; it stays when the import completes.
    run_all(&mut s, &pl, 8_192, 2_000_000);
    assert_eq!(typed::get::<typed::IdentitySwitch, _>(&s, &keys::identity_switch()).unwrap(), want);
}

#[test]
fn an_import_runs_to_completion_and_the_gate_opens() {
    use chain_tx::ops::code::{BALANCE_TRANSFER, IDENTITY_CREATE, RATING_SET};
    let pl = plan();
    let mut s = started(&pl);
    let running = Err(Fail::Rule(Reject::new(codes::IMPORT_RUNNING)));
    // While it runs: a principal's transaction, and CREATE and the
    // delegation operations at principal zero, are refused; a transfer at
    // principal zero is not. A rule set without the key reads nothing.
    let zero_gated = chain_tx::identity_extras::PRINCIPAL_ZERO_OPS.map(|c| (ZERO32, c));
    for (principal, op) in
        [(p(1), RATING_SET), (ZERO32, IDENTITY_CREATE), (ZERO32, DELEGATION_SET), (ZERO32, DELEGATION_REVOKE)]
            .into_iter()
            .chain(zero_gated)
    {
        assert_eq!(gate_when(&s, true, &principal, op), running, "0x{op:04X}");
        assert_eq!(gate_when(&s, false, &principal, op), Ok(()));
    }
    assert_eq!(gate_when(&s, true, &ZERO32, BALANCE_TRANSFER), Ok(()));
    // No record at all: refused too, the fail-safe.
    assert_eq!(gate_when(&State::new(), true, &p(1), RATING_SET), running);

    let r = run_block(&mut s, &imp(&pl), 8_192, 2_000_000, 10).unwrap();
    let units: u64 = (0..pl.count()).map(|u| pl.unit_records_at(u)).sum();
    assert_eq!(
        r,
        ImportRun {
            work: 30 * IMPORT_UNIT_RU,
            records: units + BLOCK_RECORDS,
            kinds: vec![KindRun { kind: 1, from: 0, units: 30, records: units + BLOCK_RECORDS, done: true }],
            skipped: vec![],
        }
    );
    // Every record the plan counts, and nothing else: Meta and the four
    // once-a-block records beside the units'.
    assert_eq!(s.entries().unwrap().len() as u64, 1 + units + BLOCK_RECORDS);
    let c = cursor(&s).unwrap().unwrap();
    assert_eq!((c.next, c.count, c.done_height), (30, 30, 10));
    assert_eq!(gate_when(&s, true, &p(1), RATING_SET), Ok(()));
    assert_eq!(run_block(&mut s, &imp(&pl), 8_192, 2_000_000, 11).unwrap(), ImportRun::default(), "done");

    // A: the principal, its number, its bindings in ascending order.
    let pr = typed::get::<Principal, _>(&s, &keys::principal(&p(2))).unwrap();
    assert_eq!((pr.kind, pr.status, pr.created_height, pr.anchor, pr.wallets), (1, 1, 10, w(5), 3));
    assert_eq!(crate::numbers::number_of(&s, kind::PRINCIPAL, &ZERO32, &p(0)), Ok(Some(1)));
    assert_eq!(crate::numbers::number_of(&s, kind::PRINCIPAL, &ZERO32, &p(3)), Ok(Some(4)));
    assert_eq!(crate::numbers::next(&s, kind::PRINCIPAL, &ZERO32), Ok(5));
    let b = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&w(5))).unwrap();
    assert_eq!(b, AddressBinding { principal_id: p(2), via: 7, cid: ZERO32, bound_cycle: 0, index: 1 });
    assert_eq!(crate::bindings::bound_wallets(&s, &p(2)).unwrap(), vec![w(4), w(5), w(6)]);
    assert_eq!(crate::numbers::number_of(&s, kind::BOUND_ADDRESS, &p(2), &address_word(&w(6))), Ok(Some(3)));
    assert_eq!(crate::numbers::next(&s, kind::BOUND_ADDRESS, &p(3)), Ok(17));
    let h = typed::get::<Handle, _>(&s, &keys::handle("alpha_1")).unwrap();
    assert_eq!(h, Handle { principal_id: p(1), status: Handle::CLAIMED, since: START_MS, reserved_until: 0 });
    assert_eq!(typed::get::<LegacyId, _>(&s, &keys::legacy_id(1, &lid(1))).unwrap().object_id, p(1));
    assert!(!records::exists(&s, &keys::principal_address(&p(0), &w(3))).unwrap());
    assert!(records::exists(&s, &keys::principal_address(&p(0), &w(1))).unwrap());
    assert_eq!(typed::get::<Profile, _>(&s, &keys::profile(&p(1))).unwrap().doc_cid, cid(7));
    // No xTDH is imported (ruling of 22 Nov): no XtdhStanding at all.
    for i in 0..4 {
        assert!(!records::exists(&s, &keys::xtdh_standing(&p(i))).unwrap(), "xTDH 0 writes none");
    }
    // No money anywhere: an imported identity starts at balance 0.
    assert!(s.entries().unwrap().iter().all(|(k, _)| chain_state::keys::family_of(k) != Some(keys::family::BALANCE)));
    // B: reserved for good.
    let r = typed::get::<Handle, _>(&s, &keys::handle("zeta")).unwrap();
    assert_eq!(r, Handle { principal_id: ZERO32, status: Handle::RESERVED, since: START_MS, reserved_until: u64::MAX });
    // C: the delegator's wallet scope, and the two indexes.
    let k = DelegationKey {
        scope: 2,
        holder: address_word(&w(3)),
        collection: ALL_COLLECTIONS,
        delegate: w(9),
        use_case: 1,
        all_tokens: 1,
        token_id: ZERO32,
    };
    let d = typed::get::<Delegation, _>(&s, &k.record()).unwrap();
    assert_eq!(
        d,
        Delegation { expiry: u64::MAX, source: 1, set_height: 10, eth_block: 17_000_000, log_index: 4, set_by: w(3) }
    );
    assert!(records::exists(&s, &k.by_delegate()).unwrap() && records::exists(&s, &k.by_collection()).unwrap());
    // D1: art under its first rating's name, numbered in id order.
    let art = ids::category_id("art");
    assert_eq!(typed::get::<Category, _>(&s, &keys::category(&art)).unwrap().name, "Art");
    let music = ids::category_id("music");
    let first = if art < music { art } else { music };
    assert_eq!(crate::numbers::number_of(&s, kind::REP_CATEGORY, &ZERO32, &first), Ok(Some(1)));
    // D2, D3: the rater with both matters, and its places.
    let rb = typed::get::<RaterBudget, _>(&s, &keys::rater_budget(&p(1), REP)).unwrap();
    assert_eq!((rb.spent, rb.count, rb.rater_index), (55, 2, 0));
    let rb = typed::get::<RaterBudget, _>(&s, &keys::rater_budget(&p(1), NIC)).unwrap();
    assert_eq!((rb.spent, rb.count, rb.rater_index), (20, 1, 0));
    assert_eq!(typed::get::<RaterAt, _>(&s, &keys::rater_at(NIC, 1)).unwrap().rater, p(3));
    let rt = typed::get::<Rating, _>(&s, &keys::rating(&p(1), NIC, 1, &p(2), &ZERO32)).unwrap();
    assert_eq!((rt.value, rt.updated_height, rt.index), (-20, 10, 0));
    // D4: REP by category and ALL, NIC under zero.
    let t = |target: B32, matter, cat: B32| {
        typed::get::<RatingTotal, _>(&s, &keys::rating_total(1, &target, matter, &cat)).unwrap()
    };
    assert_eq!(t(p(3), REP, art), RatingTotal { sum: 4, raters: 1 });
    assert_eq!(t(p(3), REP, ALL), RatingTotal { sum: 9, raters: 2 });
    assert_eq!(t(p(2), NIC, ZERO32), RatingTotal { sum: -20, raters: 1 });
    // E: the rating scan's lists and its day.
    let sc = typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap();
    assert_eq!(sc, RatingScan { raters1: 2, raters2: 2, finished_day: DAY, ..RatingScan::default() });
    // The membership log: a BIND per wallet, in file order.
    let mut log = MembershipLog::default();
    for (i, e) in file().identities.iter().enumerate() {
        for x in &e.wallets {
            log = log.append(MembershipLog::BIND, &p(i), x).unwrap();
        }
    }
    assert_eq!(typed::get::<MembershipLog, _>(&s, &keys::membership_log()).unwrap(), log);
    assert_eq!((log.changes, log.wallets), (22, 22));
}

/// Runs blocks from height 10 until the import is done, each with `left`
/// RU and `rpb` records; each block's identity part.
fn run_all(s: &mut State, pl: &ImportPlan, rpb: u64, left: u64) -> Vec<KindRun> {
    let mut out = Vec::new();
    for h in 10.. {
        let run = run_block(s, &imp(pl), rpb, left, h).unwrap();
        assert_eq!(run.kinds.len(), 1, "the identities alone");
        let r = run.kinds[0];
        assert_eq!(run.records, r.records);
        out.push(r);
        if r.done {
            return out;
        }
        assert!(out.len() < 100, "the import ends");
    }
    unreachable!()
}

#[test]
fn the_import_runs_in_chunks_within_the_record_bound() {
    let pl = plan();
    let mut s = started(&pl);
    let runs = run_all(&mut s, &pl, 64, 2_000_000);
    assert!(runs.len() > 2, "{runs:?}");
    let mut next = 0;
    for r in &runs {
        assert_eq!(r.from, next);
        assert!(r.records <= 64 || r.units == 1, "{r:?}");
        // The next unit would have passed the bound.
        if let Some(u) = pl.unit(r.from + r.units) {
            assert!(r.records + pl.unit_records_at(r.from + r.units) > 64, "{u:?} {r:?}");
        }
        next += r.units;
    }
    assert_eq!(next, 30);
    // The 88-record identity takes a block with no room for anything else
    // at 64: its first unit always runs.
    assert!(runs.iter().any(|r| r.units == 1 && r.records == 87 + BLOCK_RECORDS));
    let c = cursor(&s).unwrap().unwrap();
    assert_eq!(c.done_height, 10 + runs.len() as u64 - 1);
    // With no budget left, one unit a block.
    let mut t = started(&pl);
    assert_eq!(run_all(&mut t, &pl, 8_192, 0).len(), 30);
    // 2,500 RU: the first unit and one more.
    let mut t = started(&pl);
    let r = run_block(&mut t, &imp(&pl), 8_192, 2_500, 10).unwrap();
    assert_eq!((r.units(), r.work), (2, 2_000));
}

#[test]
fn a_restart_mid_import_goes_on_from_the_cursor() {
    // One node runs the import straight through; another stops after two
    // blocks and builds its plan again from the file's bytes. Same blocks,
    // same state.
    let pl = plan();
    let mut a = started(&pl);
    let runs = run_all(&mut a, &pl, 64, 2_000_000);
    let mut b = started(&pl);
    run_block(&mut b, &imp(&pl), 64, 2_000_000, 10).unwrap();
    run_block(&mut b, &imp(&pl), 64, 2_000_000, 11).unwrap();
    drop(pl);
    let restarted = plan();
    let mut h = 12;
    loop {
        let r = run_block(&mut b, &imp(&restarted), 64, 2_000_000, h).unwrap();
        if r.of(1).is_some_and(|k| k.done) {
            break;
        }
        h += 1;
    }
    assert_eq!(h, 10 + runs.len() as u64 - 1);
    assert_eq!(a.roots(), b.roots());
    // A node without the plan, or with another file's, stops the block.
    let mut c = started(&restarted);
    let why = Err(ExecError::Invariant("an import whose file this node does not hold"));
    assert_eq!(run_block(&mut c, &Imports::default(), 64, 0, 10), why);
    let mut other = file();
    other.reserved.push("zulu".into());
    let ob = other.with_counts().encode();
    let op = verify_bytes(&file::file_hash(&ob), Some(&ob), MAX_VOTE, 16).unwrap();
    assert_eq!(run_block(&mut c, &imp(&op), 64, 0, 10), why);
}

#[test]
fn the_start_check_refuses_a_missing_or_broken_file() {
    let b = bytes();
    let want = file::file_hash(&b);
    assert_eq!(verify_bytes(&want, None, MAX_VOTE, 16).unwrap_err().field(), 4);
    let mut other = b.clone();
    *other.last_mut().unwrap() ^= 1;
    let e = verify_bytes(&want, Some(&other), MAX_VOTE, 16).unwrap_err();
    assert_eq!(e, FileRefused::Missing { file: "identities", field: 4, want, got: Some(file::file_hash(&other)) });
    assert_eq!(e.reject(), Reject::field(codes::GENESIS_FILES, 4, 0));
    // The hash matches, and the file breaks rule 4 (reserved order).
    let mut f = file();
    f.reserved.reverse();
    let fb = f.encode();
    let e = verify_bytes(&file::file_hash(&fb), Some(&fb), MAX_VOTE, 16).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { rule: 4, .. }), "{e}");
    assert_eq!(e.field(), 5);
}

/// 4.7 rule 1: a file one byte over 268,435,456 bytes is broken, 0x2C27
/// field 5, before its hash is read, so a wrong hash doesn't make it field
/// 4; one of exactly that length passes the length check and is held to
/// its hash. The start check over a schedule leaves such a file to the
/// node's starting state, as it does a missing one (1.14): field 5 where
/// the import has not completed, nothing where it has.
#[test]
fn a_file_over_256_mib_is_broken_whatever_its_hash() {
    assert_eq!(identities::MAX_FILE_BYTES, 256 * 1024 * 1024);
    let at = identities::MAX_FILE_BYTES as usize;
    let over = vec![0u8; at + 1];
    let e = verify_bytes(&[7; 32], Some(&over), MAX_VOTE, 16).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { field: 5, rule: 1, .. }), "{e}");
    assert_eq!(e.reject(), Reject::field(codes::GENESIS_FILES, 5, 0));
    assert_eq!(e.to_string(), "the identities file breaks its rule 1: more than 268435456 bytes");
    let (sched, _) = schedule(vec![(IMPORT_FILE_HASH, vec![7; 32])], None);
    let imports = verify_files(&sched, &[("identities", &over)]).unwrap();
    drop(over);
    assert_eq!(imports.unfiled(), &[Unfiled { kind: 1, want: [7; 32], got: None, too_long: true }]);
    assert_eq!(check_started(&State::new(), &imports), Ok(Some(e)), "no import yet: the file is needed");
    let mut s = State::new();
    let running = IdentityImport { file_hash: [7; 32], count: 3, next: 2, start_ms: 0, done_height: 0 };
    typed::put(&mut s, &keys::identity_import(), &running).unwrap();
    assert!(check_started(&s, &imports).unwrap().is_some(), "an import under way needs it too");
    let done = IdentityImport { next: 3, done_height: 9, ..running };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    assert_eq!(check_started(&s, &imports), Ok(None), "a completed import needs no file");
    let exactly = vec![0u8; at];
    assert_eq!(too_long(&identities::Identities, &exactly), None);
    let e = verify_bytes(&[7; 32], Some(&exactly), MAX_VOTE, 16).unwrap_err();
    assert!(matches!(&e, FileRefused::Missing { field: 4, got: Some(_), .. }), "{e}");
}

/// An identity's `xtdh` is neither counted nor
/// written, as in the reference's `_unit_records`. 4.7 rule 2 refuses a
/// file with a non-zero one, so only a plan made without the start check
/// can hold it; it imports the same records as with 0.
#[test]
fn an_identity_s_xtdh_is_neither_counted_nor_written() {
    let mut f = file();
    f.identities[3].xtdh = 1_000;
    let fb = f.encode();
    let e = verify_bytes(&file::file_hash(&fb), Some(&fb), MAX_VOTE, 16).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { rule: 2, .. }), "{e}");
    let pl = ImportPlan::new(file::file_hash(&fb), f);
    assert_eq!(pl.records(Unit::Identity(3)), plan().records(Unit::Identity(3)));
    let mut s = started(&pl);
    run_all(&mut s, &pl, 8_192, 2_000_000);
    let units: u64 = (0..pl.count()).map(|u| pl.unit_records_at(u)).sum();
    assert_eq!(s.entries().unwrap().len() as u64, 1 + units + BLOCK_RECORDS, "the records the plan counts");
    assert!(!records::exists(&s, &keys::xtdh_standing(&pl.principal(3))).unwrap());
}

/// Entry 0 of rule version 1, and entry 1 at epoch 10's first slot, which
/// sets `params`.
fn schedule(params: Vec<chain_tx::params::Param>, more: Option<Vec<chain_tx::params::Param>>) -> (Schedule, u64) {
    let p0 = crate::params::Params::v1();
    let base = p0.lone_schedule();
    let r = &p0.rules;
    let x = 10 * u64::from(r.slots_per_epoch);
    let e0 = base.entries()[0].clone();
    // Entry 1 activates at day C's start (START_MS), a day after the file's
    // freezeMs (4.7 rule 7); entry 2 a day later.
    let mut entries = vec![e0, Entry::new(r.version, params, x, START_MS)];
    if let Some(m) = more {
        let y = 2 * x;
        entries.push(Entry::new(r.version, m, y, START_MS + 86_400_000));
    }
    (Schedule::new(entries, p0.network_id), x)
}

#[test]
fn the_entry_that_sets_the_hash_starts_the_import() {
    let pl = plan();
    let hash = pl.file_hash();
    let rpb = (IMPORT_RECORDS_PER_BLOCK, 64u32.to_be_bytes().to_vec());
    let (sched, x) = schedule(vec![(IMPORT_FILE_HASH, hash.to_vec()), rpb.clone()], None);
    assert_eq!(scheduled_hash(&sched), Some((1, hash)));
    assert_eq!((records_per_block_at(&sched, x - 1), records_per_block_at(&sched, x)), (None, Some(64)));
    let mut s = State::new();
    assert_eq!(activate_at(&mut s, &sched, x - 1, &imp(&pl)), Ok(vec![]));
    assert!(cursor(&s).unwrap().is_none());
    let start_ms = sched.slot_start_ms(x).unwrap();
    let a = activate_at(&mut s, &sched, x, &imp(&pl)).unwrap();
    // startMs is the entry's activationTimeMs (INTERFACES 7.1, 22 Nov).
    assert_eq!(start_ms, sched.entries()[1].activation_time_ms);
    assert_eq!(a, vec![Activated { kind: 1, slot: x, file_hash: hash, count: 30, start_ms }]);
    let c = cursor(&s).unwrap().unwrap();
    assert_eq!(c, IdentityImport { file_hash: hash, count: 30, next: 0, start_ms, done_height: 0 });
    assert_eq!(s.entries().unwrap().len(), 1, "nothing else");
    // Without the plan, or with another file's, the block stops.
    let why = Err(ExecError::Invariant("an import whose file the start check did not hold"));
    assert_eq!(activate_at(&mut State::new(), &sched, x, &Imports::default()), why);
    // The system step reads the key in force at its slot.
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
    let r = step_at(&mut s, &imp(&pl), &sched, x, 2_000_000, 5).unwrap();
    assert!(r.units() > 0 && r.records <= 64 || r.units() == 1);
    // A later entry that keeps the hash starts nothing; a zero hash none.
    let (sched, _) = schedule(vec![(IMPORT_FILE_HASH, hash.to_vec()), rpb.clone()], Some(vec![rpb.clone()]));
    assert_eq!(activate_at(&mut State::new(), &sched, 2 * x, &imp(&pl)), Ok(vec![]));
    let (sched, _) = schedule(vec![(IMPORT_FILE_HASH, ZERO32.to_vec()), rpb], None);
    assert_eq!(activate_at(&mut State::new(), &sched, x, &imp(&pl)), Ok(vec![]));
    assert_eq!(scheduled_hash(&sched), None);
    assert_eq!(verify_file(&sched, None), Ok(None), "no hash, no file needed");
    // The start check: the schedule's hash and its file.
    let (sched, _) = schedule(vec![(IMPORT_FILE_HASH, hash.to_vec())], None);
    let b = bytes();
    assert_eq!(verify_file(&sched, Some(&b)).unwrap().map(|p| p.count()), Some(30));
    // 4.7 rule 7: an entry that activates before the day after freezeMs.
    let p0 = crate::params::Params::v1();
    let e0 = p0.lone_schedule().entries()[0].clone();
    let early = Entry::new(p0.rules.version, vec![(IMPORT_FILE_HASH, hash.to_vec())], 80, START_MS - 1);
    let sched_early = Schedule::new(vec![e0, early], p0.network_id);
    let e = verify_file(&sched_early, Some(&b)).unwrap_err();
    assert!(matches!(e, FileRefused::Broken { field: 5, rule: 7, .. }), "{e}");
    assert!(matches!(verify_files(&sched_early, &[("identities", &b[..])]), Err(FileRefused::Broken { rule: 7, .. })));
    assert_eq!(verify_file(&sched, None).unwrap_err().field(), 4);
}

#[test]
fn the_rating_scan_starts_none_while_the_import_runs() {
    // P61 1.14, 5.6: under the import's gate a scan starts only while
    // RatingScan exists, and the import's last unit is its only writer.
    use crate::typed::BindingScan;
    let pl = plan();
    let mut s = started(&pl);
    typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: DAY, ..BindingScan::default() }).unwrap();
    let before = s.roots();
    let mut cap = |_: &dyn StateView, _: &B32| Ok(0u128);
    let prices = crate::prices::ScanPrices::NOVEMBER_9;
    let mut gated =
        |s: &mut State, day| crate::ratings::scan::step_priced(s, day, 1_000_000, &prices, true, false, &mut cap);
    assert!(!records::exists(&s, &keys::rating_scan()).unwrap(), "RatingScan absent while the import runs");
    assert_eq!(gated(&mut s, DAY), Ok(0));
    assert_eq!(s.roots(), before, "no scan started");
    run_all(&mut s, &pl, 8_192, 2_000_000);
    // Unit E finished the day: the first scan waits for the next one.
    assert!(records::exists(&s, &keys::rating_scan()).unwrap(), "the last unit wrote RatingScan");
    assert_eq!(gated(&mut s, DAY), Ok(0));
    typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: DAY + 1, ..BindingScan::default() })
        .unwrap();
    assert!(gated(&mut s, DAY + 1).unwrap() > 0);
}
