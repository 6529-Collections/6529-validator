//! The waves import (kind 2): the reference's plan and its records
//! (`wavesPlan`), the decisions half's units and records (the reference's
//! `wavesImportDecisions`), a synthetic file through the start check, the
//! activation and the runner beside the identity import, the gate
//! (`wavesGate`), and the rehearsal file when the environment names it.

use super::*;
use crate::import::identities::{self as ids, IMPORT_FILE_HASH};
use crate::import::{activate_in, kinds, run_block_in, verify_files_in, KindRun};
use crate::typed::IdentityImport;
use chain_state::State;
use chain_tx::hash::{hex, unhex, unhex32};
use chain_tx::identities::{Header as IdHeader, IdentitiesFile, IdentityEntry};
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::waves_file::{
    DecisionRow, EntryRow, GroupRow, Header, HistoryRow, MemberRow, PauseRow, PollRow, ResultRow, RowClause, VoteRow,
    WaveRepRow, WaveRow, WinnerRow, ALL_CLAUSES, APPROVE, ARCHIVED, ENTRY_WINNER, LIST_INCLUDE, LIST_ONLY, MAIN_LIVE,
    METRIC_REP, METRIC_TDH, PAUSE_REMOVED, PUBLISHED, RANK, RESULT_DECIDED, WAVE_CLOSED, WAVE_OPEN,
};
use serde_json::Value as Json;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const T_W: u64 = 1_795_000_000_000;
const META_DAY: u32 = 20_775;
const MAX_VOTE: u64 = (1 << 53) - 1;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/waves-import.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(j.as_str().unwrap()).unwrap()
}

fn num(j: &Json) -> u64 {
    j.as_u64().unwrap()
}

/// Made-up UUIDs: profiles 1-6, groups 0x21-, waves 0x31-, decisions 0x41-,
/// entries 0x51-, polls 0x61.
fn uid(n: u8) -> Uuid {
    let mut u = [0u8; 16];
    u[0] = 0x70;
    u[15] = n;
    u
}

fn wallet(n: u8) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[0] = 0x20;
    a[19] = n;
    a
}

/// An identities file of profiles 1 to 6, one wallet each.
fn identities() -> IdentitiesFile {
    let mut f = IdentitiesFile {
        // 4.7 rule 7 (identities, id-row6): freezeMs is tdhDay's start.
        header: IdHeader { tdh_day: META_DAY, freeze_ms: u64::from(META_DAY) * DAY, ..IdHeader::default() },
        identities: (1..=6u8)
            .map(|i| IdentityEntry {
                legacy_id: uid(i),
                wallets: vec![wallet(i)],
                primary: wallet(i),
                ..Default::default()
            })
            .collect(),
        ..IdentitiesFile::default()
    };
    f.identities.sort_by_key(|e| (e.legacy_id, e.wallets[0]));
    f.with_counts()
}

fn identities_plan() -> IdentitiesPlan {
    let b = identities().encode();
    ids::verify_bytes(&keccak256(&b), Some(&b), MAX_VOTE, 16).unwrap()
}

fn cid(n: u8) -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend_from_slice(&[n; 32]);
    c
}

/// A small synthetic Waves v1 file over profiles 1 to 6 (made-up values):
/// three groups (a TDH clause with an inline profile, a stored list of 17
/// addresses, a REP clause with a rater and an exclusion), three waves (one
/// CLOSED), a counted RANK decision with REP credit, a live and a removed
/// pause, two ACTIVE entries with history and a winner; an APPROVE decision
/// with an approval made and an ACTIVE entry below its threshold; an
/// ARCHIVED decision of the CLOSED wave; four votes, two results, a closed
/// poll, and three wave REP rows (two names of one category).
fn synthetic(identities_hash: B32) -> WavesFile {
    let p = uid;
    let (g1, g2, g3) = (uid(0x21), uid(0x22), uid(0x23));
    let (w1, w2, w3) = (uid(0x31), uid(0x32), uid(0x33));
    let (d1, d2, d3) = (uid(0x41), uid(0x42), uid(0x43));
    let e = |i: u8| uid(0x50 + i);
    let r0 = T_W - 2 * DAY + 16 * HOUR; // D1's first result, made before T_w
    let rank = DecisionConfig {
        kind: RANK,
        credit_source: CREDIT_REP,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000_000,
        max_vote: 1_000_000,
        first_result: r0,
        gaps: vec![2 * DAY],
        rolling: true,
        time_lock: DAY,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [7; 32],
        ballots: 1,
        ..DecisionConfig::default()
    };
    let approve = DecisionConfig {
        kind: APPROVE,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000,
        max_vote: 1_000,
        winners_per_result: 1,
        max_entries_per_author: 2,
        ballots: 1,
        threshold: 100,
        max_winners: 2,
        ..DecisionConfig::default()
    };
    // REP credit, as the running decision's: an ARCHIVED decision's credit
    // category is no category unit (P61 draft A).
    let archived = DecisionConfig { first_result: T_W + 5 * DAY, gaps: vec![DAY], ..rank.clone() };
    let decision = |legacy_id, wave, config: DecisionConfig, status| DecisionRow {
        legacy_id,
        wave,
        submit_group: ZERO16,
        vote_group: ZERO16,
        metadata_cid: vec![],
        config,
        credit_category: String::new(),
        creditor: ZERO16,
        status,
        phase: 1,
        config_version: 1,
        next_occurrence: 0,
        next_result_time: 0,
        pause_seq: 0,
        created_ms: T_W - 10 * DAY,
    };
    let entry = |i: u8, decision, author, status, history: Vec<(u64, i128)>| EntryRow {
        legacy_id: e(i),
        decision,
        author,
        manifest_hash: [0x50 + i; 32],
        content_cid: vec![],
        status,
        created_ms: T_W - 3 * DAY,
        last_increase_ms: 0,
        result_time: 0,
        rank: 0,
        history: history.into_iter().map(|(t, total_after)| HistoryRow { t, total_after }).collect(),
    };
    let mut stored: Vec<MemberRow> = (20..37u8)
        .map(|i| MemberRow { group: g2, list: LIST_INCLUDE, member: RowMember::address(&wallet(i)) })
        .collect();
    stored.sort_by_key(|m| m.member.ce());
    WavesFile {
        header: Header {
            freeze_ms: T_W,
            identities_file_hash: identities_hash,
            docs_root: [0xD0; 32],
            drop_archive_root: [0xDA; 32],
            main_stage: MAIN_LIVE,
            main_stage_decision: d1,
            ..Header::default()
        },
        groups: vec![
            GroupRow {
                legacy_id: g1,
                controller: p(1),
                predicate_mode: ALL_CLAUSES,
                clauses: vec![RowClause { metric: METRIC_TDH, min: 100, max: 1_000_000, ..RowClause::default() }],
                includes: vec![RowMember::profile(&p(5))],
                created_ms: T_W - 20 * DAY,
                ..GroupRow::default()
            },
            GroupRow {
                legacy_id: g2,
                controller: p(2),
                def_hash: keccak256(b"group two"),
                predicate_mode: LIST_ONLY,
                stored_includes: 17,
                created_ms: T_W - 19 * DAY,
                ..GroupRow::default()
            },
            GroupRow {
                legacy_id: g3,
                controller: p(2),
                predicate_mode: ALL_CLAUSES,
                clauses: vec![RowClause {
                    metric: METRIC_REP,
                    category: category_id("Art"),
                    rater: p(6),
                    min: 1,
                    max: 50,
                }],
                excludes: vec![RowMember::profile(&p(3))],
                created_ms: T_W - 18 * DAY,
                ..GroupRow::default()
            },
        ],
        members: stored,
        waves: vec![
            WaveRow {
                legacy_id: w1,
                controller: p(1),
                post_group: g1,
                admin_group: g2,
                status: WAVE_OPEN,
                created_ms: T_W - 17 * DAY,
                ..WaveRow::default()
            },
            WaveRow {
                legacy_id: w2,
                controller: p(2),
                metadata_cid: cid(3),
                status: WAVE_OPEN,
                created_ms: T_W - 16 * DAY,
                ..WaveRow::default()
            },
            WaveRow { legacy_id: w3, controller: p(3), status: WAVE_CLOSED, ..WaveRow::default() },
        ],
        decisions: vec![
            DecisionRow {
                credit_category: "Music".into(),
                creditor: p(4),
                config_version: 2,
                next_occurrence: 1,
                next_result_time: r0 + 2 * DAY,
                pause_seq: 2,
                ..decision(d1, w1, rank, PUBLISHED)
            },
            DecisionRow {
                next_occurrence: 1,
                next_result_time: T_W - 5 * HOUR,
                ..decision(d2, w1, approve, PUBLISHED)
            },
            DecisionRow {
                next_result_time: T_W + 5 * DAY,
                credit_category: "Old".into(),
                ..decision(d3, w3, archived, ARCHIVED)
            },
        ],
        pauses: vec![
            PauseRow {
                decision: d1,
                pause_id: 1,
                start: T_W - 9 * DAY,
                end: T_W - 8 * DAY,
                reason: 1,
                version: 2,
                status: PAUSE_REMOVED,
            },
            PauseRow {
                decision: d1,
                pause_id: 2,
                start: T_W + DAY,
                end: 0,
                reason: 2,
                version: 1,
                status: PAUSE_ACTIVE,
            },
        ],
        entries: vec![
            EntryRow {
                last_increase_ms: T_W - 6 * HOUR,
                ..entry(1, d1, p(2), ENTRY_ACTIVE, vec![(T_W - 10 * HOUR, 40), (T_W - 6 * HOUR, 80)])
            },
            EntryRow {
                last_increase_ms: T_W - 4 * HOUR,
                ..entry(2, d1, p(3), ENTRY_ACTIVE, vec![(T_W - 4 * HOUR, 50)])
            },
            EntryRow {
                result_time: r0,
                rank: 1,
                created_ms: T_W - 5 * DAY,
                ..entry(3, d1, p(2), ENTRY_WINNER, vec![])
            },
            EntryRow {
                last_increase_ms: T_W - 2 * HOUR,
                ..entry(4, d2, p(2), ENTRY_ACTIVE, vec![(T_W - 2 * HOUR, 10)])
            },
            EntryRow { result_time: T_W - 5 * HOUR, rank: 1, ..entry(5, d2, p(3), ENTRY_WINNER, vec![]) },
            entry(6, d3, p(3), 3, vec![]),
        ],
        votes: vec![
            VoteRow { decision: d1, voter: p(4), entry: e(1), value: 100 },
            VoteRow { decision: d1, voter: p(4), entry: e(2), value: 50 },
            VoteRow { decision: d1, voter: p(5), entry: e(1), value: -20 },
            VoteRow { decision: d2, voter: p(5), entry: e(4), value: 10 },
        ],
        results: vec![
            ResultRow {
                decision: d1,
                d: r0,
                occurrence: 0,
                status: RESULT_DECIDED,
                pause_id: 0,
                winners: vec![WinnerRow { entry: e(3), rank: 1, score: 777 }],
            },
            ResultRow {
                decision: d2,
                d: T_W - 5 * HOUR,
                occurrence: 0,
                status: RESULT_DECIDED,
                pause_id: 0,
                winners: vec![WinnerRow { entry: e(5), rank: 1, score: 100 }],
            },
        ],
        polls: vec![PollRow {
            legacy_id: uid(0x61),
            wave: w2,
            options_hash: [9; 32],
            option_count: 3,
            max_choices: 2,
            close_time: T_W - DAY,
            min_tdh: 1,
            only_posters: false,
            ballots: 5,
            tallies: vec![3, 2, 1],
        }],
        wave_rep: vec![
            WaveRepRow { rater: p(2), wave: w1, category: "Art".into(), value: 30 },
            WaveRepRow { rater: p(3), wave: w2, category: String::new(), value: -5 },
            WaveRepRow { rater: p(4), wave: w1, category: "art".into(), value: 7 },
        ],
    }
    .with_counts()
}

fn synthetic_plan() -> (IdentitiesPlan, WavesPlan) {
    let idp = identities_plan();
    let b = synthetic(idp.file_hash()).encode();
    let pl = verify(keccak256(&b), &b, &Limits::ROW7, Some(&idp)).unwrap();
    (idp, pl)
}

fn present(s: &State, key: &[u8]) -> bool {
    records::exists(s, key).unwrap()
}

fn fields(s: &State, key: &[u8]) -> Vec<Value> {
    assert!(present(s, key), "{}", hex(key));
    records::read(s, key).unwrap()
}

/// The synthetic file passes the start check's rules, and its plan has
/// 1.15's units in order with their records.
#[test]
fn the_synthetic_plan_has_its_units_in_order() {
    let (_, pl) = synthetic_plan();
    assert_eq!(pl.sections(), [3, 17, 3, 2, 3, 2, 6, 3, 3, 4, 3, 2, 1, 1, 3, 3, 4, 1]);
    assert_eq!(Plan::count(&pl), 64);
    let first: Vec<Unit> = [0, 3, 20, 23, 25, 28, 30, 36, 39, 42, 46, 49, 51, 52, 53, 56, 59, 63]
        .iter()
        .map(|u| pl.unit(*u).unwrap())
        .collect();
    let want = [
        Unit::Group(0),
        Unit::Member(0),
        Unit::Wave(0),
        Unit::Category(0),
        Unit::Decision(0),
        Unit::Pause(0),
        Unit::Entry(0),
        Unit::History(0),
        Unit::Author(0),
        Unit::Vote(0),
        Unit::Budget(0),
        Unit::Result(0),
        Unit::Poll(0),
        Unit::DecisionsEnd,
        Unit::Rating(0),
        Unit::Rater(0),
        Unit::Total(0),
        Unit::End,
    ];
    assert_eq!(first, want);
    assert_eq!(pl.unit(64), None);
    // Records: a removed pause 1, a live one 2; an ACTIVE entry 5, the others
    // 4; a category 3 whatever the chain holds; the end 1 with raters.
    let recs: Vec<u64> = (0..64).map(|u| Plan::unit_records(&pl, u)).collect();
    assert_eq!(&recs[..3], &[3, 3, 3]);
    assert_eq!(&recs[23..30], &[3, 3, 5, 5, 5, 1, 2]);
    assert_eq!(&recs[30..36], &[5, 5, 4, 5, 4, 4]);
    assert_eq!(recs[63], 1);
    assert!(recs.iter().all(|r| *r <= MAX_UNIT_RECORDS));
    // The categories: Music from the PUBLISHED decision, Art from the first
    // row naming it; none from the ARCHIVED decision's Old.
    let mut want_cats = vec![(category_id("Music"), "Music".to_string()), (category_id("Art"), "Art".to_string())];
    want_cats.sort();
    assert_eq!(pl.categories, want_cats);
    // History rows: the counted decision's entries only (E4's one row is its
    // newest change, which sets its total and writes no record).
    assert_eq!(pl.history, vec![(0, 0), (0, 1), (1, 0)]);
    let e1 = &pl.entries[0];
    assert_eq!((e1.total, e1.integral, e1.t_last, e1.history_next), (80, 40 * 4 * HOUR as i128, T_W - 6 * HOUR, 2));
    assert_eq!(e1.integrals, vec![0, 40 * 4 * HOUR as i128]);
    let e4 = &pl.entries[3];
    assert_eq!((e4.total, e4.history_next, e4.list_index), (10, 0, Some(0)));
    assert_eq!(pl.entries[2].list_index, None);
    // D1's mapped config: REP's category id and the creditor's principal.
    let d = &pl.decisions[0];
    assert_eq!((d.config.credit_param, d.config.creditor), (category_id("Music"), principal(&uid(4))));
    assert_eq!((d.active_entries, d.live_pauses), (2, 1));
    assert_eq!(pl.wave_decisions, vec![2, 0, 0]);
}

/// Every unit in one block: what each family holds after the import.
#[test]
fn the_synthetic_import_writes_its_records() {
    let (_, pl) = synthetic_plan();
    let h = 500;
    let s = records_alone(&pl, h, META_DAY).unwrap();
    let id = |u: u8, k: u16| legacy_object_id(&uid(u), k);
    // Groups and waves.
    let g1 = id(0x21, OBJ_GROUP);
    let gd = fields(&s, &keys::group_def(&g1, 1));
    assert_eq!(gd[3], Value::List(vec![member_value(&RowMember { kind: MEMBER_PROFILE, value: principal(&uid(5)) })]));
    assert_eq!(gd[7], u(h));
    let g3 = fields(&s, &keys::group_def(&id(0x23, OBJ_GROUP), 1));
    let clause = Value::Struct(vec![u(METRIC_REP), b(&category_id("Art")), b(&principal(&uid(6))), int(1), int(50)]);
    assert_eq!(g3[2], Value::List(vec![clause]));
    let g2 = id(0x22, OBJ_GROUP);
    let m = RowMember::address(&wallet(20));
    assert!(present(&s, &keys::group_member(&g2, 1, LIST_INCLUDE, m.kind, &m.value)));
    let w1 = id(0x31, OBJ_WAVE);
    let wave = fields(&s, &keys::wave(&w1));
    let refs = [(ZERO32, 0), (g1, 0), (g2, 0)];
    assert_eq!(wave[8], b(&wave_policy_hash(&refs, h)));
    assert_eq!((wave[10].clone(), wave[11].clone()), (u(2u32), u(LEGACY)));
    assert_eq!(fields(&s, &keys::wave(&id(0x33, OBJ_WAVE)))[3], u(WAVE_CLOSED));
    assert_eq!(typed::get::<LegacyId, _>(&s, &keys::legacy_id(LEGACY_WAVE, &uid(0x31))).unwrap().object_id, w1);
    // Decisions, pauses, entries and history.
    let d1 = id(0x41, OBJ_DECISION);
    let dec = fields(&s, &keys::decision(&d1));
    assert_eq!(
        (dec[0].clone(), dec[3].clone(), dec[11].clone(), dec[15].clone()),
        (b(&w1), Value::Bool(true), u(2u32), u(1u8))
    );
    assert!(present(&s, &keys::decision_policy(&d1, 2)));
    assert_eq!(fields(&s, &keys::pause_at(&d1, 0)), vec![u(2u32), u(T_W + DAY), u(0u64)]);
    assert!(!present(&s, &keys::pause_at(&d1, 1)));
    let e1 = id(0x51, OBJ_ENTRY);
    let entry = fields(&s, &keys::entry(&e1));
    assert_eq!((entry[7].clone(), entry[8].clone(), entry[14].clone()), (int(80), int(40 * 4 * HOUR as i128), u(2u32)));
    assert_eq!(fields(&s, &keys::entry_history(&e1, 1)), vec![u(T_W - 6 * HOUR), int(80), int(40 * 4 * HOUR as i128)]);
    assert!(!present(&s, &keys::entry_history(&id(0x54, OBJ_ENTRY), 0)), "no history for a decision with no counts");
    assert_eq!(fields(&s, &keys::decision_entry_at(&d1, 1)), vec![b(&id(0x52, OBJ_ENTRY))]);
    assert_eq!(fields(&s, &keys::author_entries(&d1, &principal(&uid(2)))), vec![u(1u8)]);
    // Votes and budgets.
    let (p4, p5) = (principal(&uid(4)), principal(&uid(5)));
    assert_eq!(fields(&s, &keys::vote(&p4, &d1, &id(0x52, OBJ_ENTRY))), vec![int(50), u(h), u(1u32)]);
    assert_eq!(fields(&s, &keys::voter_budget(&p4, &d1)), vec![u(150u64), u(2u32), u(h), u(0u32), u(100u64)]);
    assert_eq!(fields(&s, &keys::voter_at(2)), vec![b(&p5), b(&id(0x42, OBJ_DECISION))]);
    assert_eq!(fields(&s, &keys::vote_scan()), vec![u(3u32), u(0u32), u(0u8), u(0u32), u(META_DAY)]);
    // Results and the poll.
    let r = fields(&s, &keys::result(&d1, T_W - 2 * DAY + 16 * HOUR));
    assert_eq!((r[1].clone(), r[5].clone(), r[6].clone(), r[8].clone()), (u(DECIDED), u(h), u(STAGE_FINAL), u(LEGACY)));
    let q = id(0x61, OBJ_POLL);
    let poll = fields(&s, &keys::poll(&q));
    assert_eq!((poll[0].clone(), poll[9].clone()), (b(&id(0x32, OBJ_WAVE)), u(POLL_CLOSED)));
    let outcome = poll_outcome(&q, &[9; 32], 5, &[3, 2, 1]);
    assert_eq!(fields(&s, &keys::result(&q, T_W - DAY))[4], b(&outcome));
    // Wave REP under matter 3.
    let p2 = principal(&uid(2));
    let art = category_id("Art");
    let rk = keys::rating(&p2, MATTER_WAVE_REP, TARGET_WAVE, &w1, &art);
    assert_eq!(
        typed::get::<Rating, _>(&s, &rk).unwrap(),
        Rating { value: 30, updated_height: h, via_grant: ZERO32, index: 0 }
    );
    let t =
        typed::get::<RatingTotal, _>(&s, &keys::rating_total(TARGET_WAVE, &w1, MATTER_WAVE_REP, &file::ALL)).unwrap();
    assert_eq!((t.sum, t.raters), (37, 2));
    assert_eq!(fields(&s, &keys::rater_count(MATTER_WAVE_REP)), vec![u(3u32)]);
    assert_eq!(typed::get::<Category, _>(&s, &keys::category(&art)).unwrap().name, "Art");
    // Numbers: three waves, three decisions, six entries, two categories.
    for (k, next) in [(NUMBER_WAVE, 4u64), (NUMBER_DECISION, 4), (NUMBER_ENTRY, 7), (number::REP_CATEGORY, 3)] {
        assert_eq!(read_counter(&s, k).unwrap(), next, "counter {k}");
    }
    assert!(!present(&s, &keys::meta()), "the tool's state holds the import's records alone");
}

/// A category the chain already holds: unit C reads it and writes nothing,
/// and no REP_CATEGORY number moves; the unit still counts three records
/// for the bound (1.15: fixed by the file alone).
#[test]
fn a_category_the_chain_holds_is_read_not_written() {
    let (_, pl) = synthetic_plan();
    let mut s = State::new();
    let art = category_id("Art");
    typed::put(&mut s, &keys::category(&art), &Category { name: "ART".into(), created_height: 7 }).unwrap();
    let c = (0..Plan::count(&pl))
        .find(|u| pl.unit(*u) == Some(Unit::Category(0)) || pl.unit(*u) == Some(Unit::Category(1)));
    let mut w = pl.writer(&s, 9).unwrap();
    for u in c.unwrap()..c.unwrap() + 2 {
        w.write_unit(&mut s, pl.unit(u).unwrap()).unwrap();
        assert_eq!(Plan::unit_records(&pl, u), 3);
    }
    w.finish_block(&mut s).unwrap();
    assert_eq!(typed::get::<Category, _>(&s, &keys::category(&art)).unwrap().name, "ART");
    assert_eq!(read_counter(&s, number::REP_CATEGORY).unwrap(), 2, "Music took number 1, Art none");
}

/// The start check through the runner's kinds: no file, a file whose
/// identities hash is another's, a profile the identities file lacks, and
/// the plans of both kinds; the activation writes both cursors.
#[test]
fn the_start_check_and_the_activation() {
    let idp = identities_plan();
    let id_bytes = identities().encode();
    let waves = synthetic(idp.file_hash()).encode();
    let wh = keccak256(&waves);
    let p0 = crate::params::Params::v1();
    let r = &p0.rules;
    let x = 10 * u64::from(r.slots_per_epoch);
    // The entry activates the day after the identities file's tdhDay (4.7
    // rule 7, id-row6's `check_activation`).
    let entry = |params| Entry::new(r.version, params, x, (u64::from(META_DAY) + 1) * DAY);
    let sched = Schedule::new(
        vec![
            p0.lone_schedule().entries()[0].clone(),
            entry(vec![(IMPORT_FILE_HASH, idp.file_hash().to_vec()), (WAVES_IMPORT_FILE_HASH, wh.to_vec())]),
        ],
        p0.network_id,
    );
    let ks = kinds();
    assert_eq!(
        ks.iter().map(|k| (k.id(), k.file_name(), k.hash_key())).collect::<Vec<_>>(),
        vec![
            (1, "identities", IMPORT_FILE_HASH),
            (2, "waves", WAVES_IMPORT_FILE_HASH),
            (3, "handleFixes", chain_tx::params::HANDLE_FIX_FILE_HASH),
        ]
    );
    assert_eq!(Waves.cursor_key(), keys::waves_import());
    assert_eq!((Waves.refusal_fields(), Waves.hash_key_name()), ((6, 7), "wavesImportFileHash"));
    // No waves file: the start check leaves it unfiled, and a state whose
    // waves import has not completed refuses to start (0x2C27 field 6).
    let none = verify_files_in(ks, &sched, &[("identities", &id_bytes[..])]).unwrap();
    assert!(none.waves().is_none() && none.identities().is_some());
    let refused = crate::import::check_started_in(ks, &State::new(), &none).unwrap();
    assert_eq!(refused.map(|r| r.field()), Some(6));
    // Another identities file's hash in the header: rule 2.
    let other = synthetic([1; 32]).encode();
    let sched2 = Schedule::new(
        vec![
            p0.lone_schedule().entries()[0].clone(),
            entry(vec![
                (IMPORT_FILE_HASH, idp.file_hash().to_vec()),
                (WAVES_IMPORT_FILE_HASH, keccak256(&other).to_vec()),
            ]),
        ],
        p0.network_id,
    );
    let e = verify_files_in(ks, &sched2, &[("identities", &id_bytes[..]), ("waves", &other[..])]).unwrap_err();
    assert!(matches!(e, FileRefused::Broken { field: 7, rule: 2, .. }), "{e}");
    // The waves file without the identities file the schedule names, or
    // with another: rule 2, naming the hash the schedule wants and what
    // the release holds (the coordinator's carry ruling, rc29 GATES). The
    // check reads no state, so a node whose identity import completed
    // needs the file too.
    let want = chain_tx::hash::hex(&idp.file_hash());
    let e = verify_files_in(ks, &sched, &[("waves", &waves[..])]).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { field: 7, rule: 2, .. }), "{e}");
    assert!(
        e.to_string().ends_with(&format!(
            "importFileHash is {want}, which the start check holds this file to, and the release carries none"
        )),
        "{e}"
    );
    let mut longer = id_bytes.clone();
    longer.push(0);
    let e = verify_files_in(ks, &sched, &[("identities", &longer[..]), ("waves", &waves[..])]).unwrap_err();
    assert!(
        e.to_string()
            .ends_with(&format!("carries one whose keccak256 is {}", chain_tx::hash::hex(&keccak256(&longer)))),
        "{e}"
    );
    // A waves file with no identities file in the schedule: rule 2 too.
    let only = Schedule::new(
        vec![p0.lone_schedule().entries()[0].clone(), entry(vec![(WAVES_IMPORT_FILE_HASH, wh.to_vec())])],
        p0.network_id,
    );
    let e = verify_files_in(ks, &only, &[("waves", &waves[..])]).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { field: 7, rule: 2, .. }), "{e}");
    assert!(e.to_string().ends_with("the schedule sets no importFileHash"), "{e}");
    // Both files: both plans.
    let files = [("identities", &id_bytes[..]), ("waves", &waves[..])];
    let imports = verify_files_in(ks, &sched, &files).unwrap();
    // 4.7's rule 11, which the start check runs after rules 1 to 10: an
    // entry that activates before the file's freezeMs refuses it, 0x2C27
    // field 7; at freezeMs itself it passes.
    let plan = imports.waves().unwrap();
    let e = Waves.check_activation(plan, T_W - 1).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { field: 7, rule: 11, .. }), "{e}");
    assert_eq!(Waves.check_activation(plan, T_W), Ok(()));
    // And a genesis time T0 after freezeMs refuses it too, after the upper
    // bound; at T0 = freezeMs it passes.
    assert_eq!(Waves.check_activation_at(plan, T_W, T_W), Ok(()));
    let e = Waves.check_activation_at(plan, T_W, T_W + 1).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { field: 7, rule: 11, .. }), "{e}");
    assert!(e.to_string().contains("before the genesis time"), "{e}");
    let e = Waves.check_activation_at(plan, T_W - 1, T_W + 1).unwrap_err();
    assert!(e.to_string().contains("after the entry's activation"), "{e}");
    // The start check takes T0 from entry 0: a schedule whose entry 0
    // activates after freezeMs refuses the file at rule 11.
    let mut late = sched.entries().to_vec();
    late[0].activation_time_ms = T_W + 1;
    let late = Schedule::new(late, p0.network_id);
    let e = verify_files_in(ks, &late, &files).unwrap_err();
    assert!(matches!(&e, FileRefused::Broken { field: 7, rule: 11, .. }), "{e}");
    assert_eq!(imports.waves().map(|p| (Plan::count(p), Plan::file_hash(p))), Some((64, wh)));
    assert!(imports.identities().is_some());
    // The activation: both cursors at the entry's activationTimeMs.
    let mut s = State::new();
    let a = activate_in(ks, &mut s, &sched, x, &imports).unwrap();
    let ms = sched.entries()[1].activation_time_ms;
    assert_eq!(a.iter().map(|a| (a.kind, a.count, a.start_ms)).collect::<Vec<_>>(), vec![(1, 7, ms), (2, 64, ms)]);
    let c = cursor(&s).unwrap().unwrap();
    assert_eq!(c, IdentityImport { file_hash: wh, count: 64, next: 0, start_ms: ms, done_height: 0 });
    assert!(running(&s).unwrap() && !completed(&s).unwrap());
}

/// The runner with both kinds: the waves import waits for the identity
/// import, starts in the block that completes it, keeps every block within
/// one bound for both, and completes; a restart from the files goes on.
#[test]
fn the_import_runs_after_the_identities_and_shares_their_last_block() {
    let (idp, pl) = synthetic_plan();
    let imports = Imports::new(vec![Arc::new(idp.clone()), Arc::new(pl.clone())]);
    let mut s = State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    // Kinds 1 and 2: no handle corrections run here.
    for k in kinds().iter().filter(|k| !k.per_hash_files()) {
        let p = imports.get(k.id()).unwrap();
        let c = IdentityImport { file_hash: p.file_hash(), count: p.count(), next: 0, start_ms: T_W, done_height: 0 };
        k.put_cursor(&mut s, &c).unwrap();
    }
    // The gate (the groups lane's, over this kind's cursor) holds a row-7
    // operation back while the imports run.
    let rules = chain_tx::rules::Rules::row7_preview([0; 32]);
    let close = chain_tx::ops::Op::WaveClose(chain_tx::wave_ops::WaveClose::default());
    let held = Err(crate::error::Fail::Rule(chain_tx::codes::Reject::new(chain_tx::codes::WAVES_IMPORT_RUNNING)));
    assert_eq!(crate::waves::gate(&s, &rules, &close), held);
    let bound = 48;
    let mut blocks: Vec<Vec<KindRun>> = Vec::new();
    for h in 100.. {
        let run = run_block_in(kinds(), &mut s, &imports, bound, 2_000_000, h).unwrap();
        assert!(run.records <= bound || run.units() == 1, "{run:?}");
        blocks.push(run.kinds.clone());
        if completed(&s).unwrap() {
            break;
        }
        assert!(blocks.len() < 100);
    }
    // Before the identities complete, no waves unit; the block that
    // completes them starts the waves import.
    let shared = blocks.iter().position(|b| b.iter().any(|k| k.kind == 2)).unwrap();
    assert_eq!(blocks[shared].len(), 2, "{:?}", blocks[shared]);
    assert!(blocks[shared][0].done && blocks[shared][0].kind == 1);
    assert!(blocks[..shared].iter().all(|b| b.len() == 1 && b[0].kind == 1));
    let units: u64 = blocks.iter().flatten().filter(|k| k.kind == 2).map(|k| k.units).sum();
    assert_eq!(units, 64);
    let c = cursor(&s).unwrap().unwrap();
    assert_eq!((c.next, c.done_height), (64, 100 + blocks.len() as u64 - 1));
    // The waves records equal the plan's, at the heights the blocks gave.
    assert_eq!(fields(&s, &keys::rater_count(MATTER_WAVE_REP)), vec![u(3u32)]);
    assert_eq!(fields(&s, &keys::vote_scan())[4], u(META_DAY));
    // A gated operation passes now; the rating scan may start again.
    assert!(crate::waves::import_completed(&s).unwrap());
    assert_eq!(crate::waves::gate(&s, &rules, &close), Ok(()));
    assert!(!crate::import::any_running(&s).unwrap());
}

/// A node that restarts mid-import builds its plan again from the files and
/// goes on from the cursor: the same records as one run.
#[test]
fn a_restart_mid_import_goes_on_from_the_cursor() {
    let (_, pl) = synthetic_plan();
    let kinds_w: [&dyn Kind; 1] = [&Waves];
    let start = |pl: &WavesPlan| {
        let mut s = State::new();
        let c =
            IdentityImport { file_hash: pl.file_hash, count: Plan::count(pl), next: 0, start_ms: T_W, done_height: 0 };
        Waves.put_cursor(&mut s, &c).unwrap();
        s
    };
    let run = |s: &mut State, pl: &WavesPlan, from: u64| {
        let imports = Imports::of(Arc::new(pl.clone()));
        for h in from.. {
            run_block_in(&kinds_w, s, &imports, 30, 2_000_000, h).unwrap();
            if completed(&*s).unwrap() || h == from + 2 {
                return h;
            }
        }
        unreachable!()
    };
    let mut once = start(&pl);
    let mut h = 1;
    while !completed(&once).unwrap() {
        h = run(&mut once, &pl, h) + 1;
    }
    let mut twice = start(&pl);
    let h1 = run(&mut twice, &pl, 1);
    assert!(!completed(&twice).unwrap());
    let (_, again) = synthetic_plan();
    let mut h2 = h1 + 1;
    while !completed(&twice).unwrap() {
        h2 = run(&mut twice, &again, h2) + 1;
    }
    assert_eq!(once.roots(), twice.roots());
}

/// The reference's plan (`wavesPlan`, waves.py) over the
/// reference's file: the units, 1.16's one unit 5j for a file with no
/// decision row among them (the vote scan's start, which writes nothing at
/// day 0 with no voter), each unit's records for the bound (a category
/// unit three, held or not), the blocks, and every record, the cursor
/// among them, byte for byte, with the app tree's top hash.
#[test]
fn the_reference_plan_and_its_records() {
    let all = vectors();
    let v = &all["wavesPlan"];
    let raw = bytes(&all["wavesFile"]["file"]);
    let f = WavesFile::decode(&raw).unwrap();
    let pl = WavesPlan::new(keccak256(&raw), f).unwrap();
    let units: Vec<(String, Json)> =
        v["units"].as_array().unwrap().iter().map(|x| (x[0].as_str().unwrap().to_string(), x[1].clone())).collect();
    let count = num(&v["count"]);
    assert_eq!(Plan::count(&pl), count);
    // The same units in the same order; the reference's decision unit
    // carries its records (1).
    let kinds_here: Vec<&str> = (0..count)
        .map(|u| match pl.unit(u).unwrap() {
            Unit::Group(_) => "group",
            Unit::Member(_) => "member",
            Unit::Wave(_) => "wave",
            Unit::Category(_) => "category",
            Unit::DecisionsEnd => "decision",
            Unit::Rating(_) => "rating",
            Unit::Rater(_) => "rater",
            Unit::Total(_) => "total",
            Unit::End => "end",
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(kinds_here, units.iter().map(|x| x.0.as_str()).collect::<Vec<_>>());
    let five_j = (0..count).find(|u| pl.unit(*u) == Some(Unit::DecisionsEnd)).unwrap();
    assert_eq!(units[five_j as usize].1, Json::from(Plan::unit_records(&pl, five_j)));
    // The run: the category the chain holds, then three blocks.
    let mut s = State::new();
    let art = category_id("art");
    typed::put(&mut s, &keys::category(&art), &Category { name: "art".into(), created_height: 900 }).unwrap();
    let c = IdentityImport { file_hash: keccak256(&raw), count, next: 0, start_ms: 1_764_115_200_000, done_height: 0 };
    Waves.put_cursor(&mut s, &c).unwrap();
    let kinds_w: [&dyn Kind; 1] = [&Waves];
    let imports = Imports::of(Arc::new(pl.clone()));
    let mut split = Vec::new();
    for (h, left) in [(1_000, 24), (1_001, 40), (1_002, 40)] {
        let r = run_block_in(&kinds_w, &mut s, &imports, left, u64::MAX, h).unwrap();
        split.push(r.units());
    }
    let refs: Vec<u64> = v["blocks"].as_array().unwrap().iter().map(|b| num(&b["units"])).collect();
    assert_eq!(split, refs);
    assert!(completed(&s).unwrap());
    // Every record the reference holds, byte for byte.
    let got: Vec<(String, String)> = s.entries().unwrap().into_iter().map(|(k, v)| (hex(&k), hex(&v))).collect();
    let want: Vec<(String, String)> = v["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r[1].as_str().unwrap().to_string(), r[2].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(got, want);
    // The vector's appRoot is the app tree's top hash (the reference's
    // `Tree.top`); appStateRoot wraps it with the record count (P31 4.1).
    let top = unhex32(v["appRoot"].as_str().unwrap()).unwrap();
    let n = s.len().0;
    assert_eq!(n, want.len() as u64);
    assert_eq!(s.roots().0, chain_state::RootClass::App.root(n, &top));
    // Unit 5j at a TDH day: VoteScan with no voter, the day its last
    // finished one (1.16).
    let mut t = State::new();
    typed::put(&mut t, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    let mut w = pl.writer(&t, 1_000).unwrap();
    w.write_unit(&mut t, Unit::DecisionsEnd).unwrap();
    assert_eq!(fields(&t, &keys::vote_scan()), vec![u(0u32), u(0u32), u(0u8), u(0u32), u(META_DAY)]);
}

/// 1.15's plan with 1.16's units from a file's decision rows
/// (`wavesPlanDecisions`, judges 6 to 8): the reference's file (a
/// PUBLISHED decision with a pause, an ACTIVE entry, its history and vote,
/// a WINNER and its made result, a WITHDRAWN winner of a result 6529.io
/// cancelled; a DRAFT; an ENDED REP decision named
/// "\u{C4}rt", whose creditParam stays zero; an ARCHIVED one; a closed
/// poll) through the plan, each unit written in its own block's turn at
/// that block's height: the reference's blocks (24 records left, then 30),
/// from Meta at its day, a TDH day applied after the block that writes
/// unit 5a so unit 5j reads the new one; each block's units and the app
/// tree's root after it, and every record of the decision families and
/// LegacyId at the end, byte for byte.
#[test]
fn the_reference_plan_with_decisions_and_its_records() {
    let all = vectors();
    let v = &all["wavesPlanDecisions"];
    let raw = bytes(&v["file"]);
    let h = keccak256(&raw);
    assert_eq!(h, unhex32(v["wavesImportFileHash"].as_str().unwrap()).unwrap());
    let pl = WavesPlan::new(h, WavesFile::decode(&raw).unwrap()).unwrap();
    let count = Plan::count(&pl);
    assert_eq!(count, num(&v["units"]));
    let mut s = State::new();
    let day = u32::try_from(num(&v["tdhCycleCurrentAtStart"])).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    let c = IdentityImport { file_hash: h, count, next: 0, start_ms: 1_764_115_200_000, done_height: 0 };
    Waves.put_cursor(&mut s, &c).unwrap();
    let kinds_w: [&dyn Kind; 1] = [&Waves];
    let imports = Imports::of(Arc::new(pl));
    let mut ran = 0;
    for blk in v["blocks"].as_array().unwrap() {
        let height = num(&blk["height"]);
        let r = run_block_in(&kinds_w, &mut s, &imports, num(&blk["recordsLeft"]), 1 << 40, height).unwrap();
        assert_eq!(r.units(), num(&blk["units"]), "block {height}: units");
        let top = unhex32(blk["appRoot"].as_str().unwrap()).unwrap();
        assert_eq!(s.roots().0, chain_state::RootClass::App.root(s.len().0, &top), "block {height}: the root");
        if let Some(d) = blk.get("tdhDayAppliedAfter") {
            typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: u32::try_from(num(d)).unwrap() }).unwrap();
        }
        ran += r.units();
    }
    assert_eq!(ran, num(&v["unitsRun"]));
    assert!(completed(&s).unwrap());
    let names = [
        "Decision",
        "DecisionPolicy",
        "Pause",
        "PauseAt",
        "Entry",
        "EntryHistory",
        "AuthorEntries",
        "Vote",
        "VoteAt",
        "VoterBudget",
        "VoterAt",
        "DecisionEntryAt",
        "Result",
        "Poll",
        "VoteScan",
        "LegacyId",
    ];
    let fams: std::collections::BTreeSet<u16> = names
        .iter()
        .map(|n| {
            let d = chain_state::records::families().iter().find(|d| d.name == *n);
            d.unwrap_or_else(|| panic!("no family {n}")).id
        })
        .collect();
    let got: Vec<(String, String)> = s
        .entries()
        .unwrap()
        .into_iter()
        .filter(|(k, _)| keys::family_of(k).is_some_and(|f| fams.contains(&f)))
        .map(|(k, v)| (hex(&k), hex(&v)))
        .collect();
    let want: Vec<(String, String)> = v["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r[1].as_str().unwrap().to_string(), r[2].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(got, want);
}

/// Unit 1 writes a group's clauses and inline lists as GROUP_CREATE's
/// sets (`canonicalGroup`, judges 7 and 8): the sample's first group, its
/// two REP clauses and two profile includes ascending in the file, sort
/// the other way as principals; its GroupDef key and bytes at height
/// 1,000. With the vector's test mapping, which gives two profiles one
/// principal (1.14's ids never do), the member is written once.
#[test]
fn a_groups_lists_are_written_as_sets() {
    let all = vectors();
    let v = &all["canonicalGroup"];
    let raw = bytes(&all["wavesFile"]["file"]);
    let f = WavesFile::decode(&raw).unwrap();
    let g = &f.groups[0];
    let row = bytes(&v["row"]);
    assert!(raw.windows(row.len()).any(|w| w == row.as_slice()), "the vector's row is the file's first group");
    let id = legacy_object_id(&g.legacy_id, OBJ_GROUP);
    assert_eq!(hex(&keys::group_def(&id, 1)), v["groupDefKey"].as_str().unwrap());
    let def = |map: &dyn Fn(&Uuid) -> B32| {
        hex(&records::encode_value(keys::family::GROUP_DEF, group_def_fields(g, 1_000, map)).unwrap())
    };
    assert_eq!(def(&principal), v["groupDef"].as_str().unwrap());
    let pairs: Vec<(Uuid, B32)> = v["twoProfilesOnePrincipal"]["mapping"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (b16(&m[0]), unhex32(m[1].as_str().unwrap()).unwrap()))
        .collect();
    let test_map = |x: &Uuid| pairs.iter().find(|(from, _)| from == x).map_or_else(|| principal(x), |(_, to)| *to);
    assert_eq!(def(&test_map), v["twoProfilesOnePrincipal"]["groupDef"].as_str().unwrap());
    // As written by unit 1 itself, at the vector's height.
    let pl = WavesPlan::new(keccak256(&raw), f.clone()).unwrap();
    let mut s = State::new();
    let mut w = pl.writer(&s, 1_000).unwrap();
    w.write_unit(&mut s, Unit::Group(0)).unwrap();
    assert_eq!(hex(&s.get(&keys::group_def(&id, 1)).unwrap().unwrap()), v["groupDef"].as_str().unwrap());
}

/// The decisions half's units and records (`wavesImportDecisions`,
/// decisions.py): each unit's records, and the state after them, root for
/// root. The vector names its wave by a chain id; the plan's mapped wave is
/// set to it.
#[test]
fn the_reference_decisions_units_and_records() {
    let all = vectors();
    let v = &all["wavesImportDecisions"];
    let rows = &v["rows"];
    let wave = unhex32(rows["decisions"][0]["wave"].as_str().unwrap()).unwrap();
    let f = WavesFile {
        header: Header { freeze_ms: num(&v["freezeMs"]), ..Header::default() },
        decisions: decision_rows(rows),
        entries: entry_rows(rows),
        votes: rows["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| VoteRow {
                decision: b16(&x["decision"]),
                voter: b16(&x["voter"]),
                entry: b16(&x["entry"]),
                value: x["value"].as_i64().unwrap(),
            })
            .collect(),
        results: rows["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| ResultRow {
                decision: b16(&x["decision"]),
                d: num(&x["D"]),
                occurrence: num(&x["occurrence"]) as u32,
                status: num(&x["status"]) as u8,
                pause_id: num(&x["pauseId"]) as u32,
                winners: x["winners"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|w| WinnerRow {
                        entry: b16(&w["entry"]),
                        rank: num(&w["rank"]) as u8,
                        score: w["score"].as_i64().unwrap().into(),
                    })
                    .collect(),
            })
            .collect(),
        polls: rows["polls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| PollRow {
                legacy_id: b16(&q["legacyId"]),
                wave: ZERO16,
                options_hash: unhex32(q["optionsHash"].as_str().unwrap()).unwrap(),
                option_count: num(&q["optionCount"]) as u8,
                max_choices: num(&q["maxChoices"]) as u8,
                close_time: num(&q["closeTime"]),
                min_tdh: num(&q["minTdh"]),
                only_posters: q["onlyPosters"].as_bool().unwrap(),
                ballots: num(&q["ballots"]) as u32,
                tallies: q["tallies"].as_array().unwrap().iter().map(|t| num(t) as u32).collect(),
            })
            .collect(),
        ..WavesFile::default()
    }
    .with_counts();
    let mut pl = WavesPlan::new([0; 32], f).unwrap();
    for d in &mut pl.decisions {
        d.wave = wave;
    }
    for q in &mut pl.polls {
        q.1 = wave;
    }
    // The units' records: 5a to 5j.
    let from = pl.ends[3];
    let to = pl.ends[13];
    let recs: Vec<u64> = (from..to).map(|u| Plan::unit_records(&pl, u)).collect();
    let want: Vec<u64> = v["unitRecords"].as_array().unwrap().iter().map(num).collect();
    assert_eq!(recs, want);
    // The records: every unit at height 101, the day the vector names.
    let tw = num(&v["freezeMs"]);
    let day = u32::try_from((tw + DAY) / DAY).unwrap();
    let mut s = State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    let mut w = pl.writer(&s, 101).unwrap();
    for u in 0..Plan::count(&pl) {
        w.write_unit(&mut s, pl.unit(u).unwrap()).unwrap();
    }
    w.finish_block(&mut s).unwrap();
    records::remove(&mut s, &keys::meta()).unwrap();
    assert_eq!(hex(&s.roots().0), v["afterImport"].as_str().unwrap());
}

fn b16(j: &Json) -> Uuid {
    unhex(j.as_str().unwrap()).unwrap().try_into().unwrap()
}

fn config_of(j: &Json) -> DecisionConfig {
    DecisionConfig {
        kind: num(&j["kind"]) as u8,
        credit_source: num(&j["creditSource"]) as u8,
        credit_param: unhex32(j["creditParam"].as_str().unwrap()).unwrap(),
        creditor: unhex32(j["creditor"].as_str().unwrap()).unwrap(),
        credit_scope: num(&j["creditScope"]) as u8,
        credit_mode: num(&j["creditMode"]) as u8,
        min_vote: j["minVote"].as_i64().unwrap(),
        max_vote: j["maxVote"].as_i64().unwrap(),
        per_entry_cap: num(&j["perEntryCap"]),
        participation_start: num(&j["participationStart"]),
        participation_end: num(&j["participationEnd"]),
        voting_start: num(&j["votingStart"]),
        voting_end: num(&j["votingEnd"]),
        first_result: num(&j["firstResult"]),
        gaps: j["gaps"].as_array().unwrap().iter().map(num).collect(),
        rolling: j["rolling"].as_bool().unwrap(),
        schedule_end: num(&j["scheduleEnd"]),
        time_lock: num(&j["timeLock"]),
        winners_per_result: num(&j["winnersPerResult"]) as u8,
        max_entries_per_author: num(&j["maxEntriesPerAuthor"]) as u8,
        outcome_template_hash: unhex32(j["outcomeTemplateHash"].as_str().unwrap()).unwrap(),
        ballots: num(&j["ballots"]) as u8,
        threshold: j["threshold"].as_i64().unwrap(),
        hold_ms: num(&j["holdMs"]),
        max_winners: num(&j["maxWinners"]) as u32,
    }
}

fn decision_rows(rows: &Json) -> Vec<DecisionRow> {
    rows["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| {
            // The vector's groups are the zero GroupRef: no group.
            assert_eq!(d["submitGroup"]["groupId"].as_str().unwrap(), hex(&ZERO32));
            DecisionRow {
                legacy_id: b16(&d["legacyId"]),
                wave: ZERO16,
                submit_group: ZERO16,
                vote_group: ZERO16,
                metadata_cid: unhex(d["metadataCid"].as_str().unwrap()).unwrap(),
                config: config_of(&d["config"]),
                credit_category: d["creditCategory"].as_str().unwrap().to_string(),
                creditor: b16(&d["creditor"]),
                status: num(&d["status"]) as u8,
                phase: num(&d["phase"]) as u8,
                config_version: num(&d["configVersion"]) as u32,
                next_occurrence: num(&d["nextOccurrence"]) as u32,
                next_result_time: num(&d["nextResultTime"]),
                pause_seq: num(&d["pauseSeq"]) as u32,
                created_ms: num(&d["createdMs"]),
            }
        })
        .collect()
}

fn entry_rows(rows: &Json) -> Vec<EntryRow> {
    rows["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| EntryRow {
            legacy_id: b16(&e["legacyId"]),
            decision: b16(&e["decision"]),
            author: b16(&e["author"]),
            manifest_hash: unhex32(e["manifestHash"].as_str().unwrap()).unwrap(),
            content_cid: unhex(e["contentCid"].as_str().unwrap()).unwrap(),
            status: num(&e["status"]) as u8,
            created_ms: num(&e["createdMs"]),
            last_increase_ms: num(&e["lastIncreaseMs"]),
            result_time: num(&e["resultTime"]),
            rank: num(&e["rank"]) as u8,
            history: e["history"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| HistoryRow { t: num(&h["t"]), total_after: h["totalAfter"].as_i64().unwrap().into() })
                .collect(),
        })
        .collect()
}

/// The gate reads the cursor through `completed` (the groups lane's
/// `crate::waves::gate` holds every row-7 operation and RATING_SET of a
/// wave until it, and replays `wavesGate`): no cursor, one under way, one
/// at its count.
#[test]
fn completed_and_running_at_each_stage() {
    let mut s = State::new();
    assert_eq!((completed(&s).unwrap(), running(&s).unwrap()), (false, false));
    let at = |next| IdentityImport { file_hash: [3; 32], count: 10, next, start_ms: 0, done_height: 0 };
    Waves.put_cursor(&mut s, &at(4)).unwrap();
    assert_eq!((completed(&s).unwrap(), running(&s).unwrap()), (false, true));
    assert!(!crate::waves::import_completed(&s).unwrap());
    Waves.put_cursor(&mut s, &at(10)).unwrap();
    assert_eq!((completed(&s).unwrap(), running(&s).unwrap()), (true, false));
    assert!(crate::waves::import_completed(&s).unwrap());
    assert!(chain_tx::codes::is_inadmissible(chain_tx::codes::WAVES_IMPORT_RUNNING));
}

/// The rehearsal file, when `WAVES_REHEARSAL_FILE` and
/// `WAVES_REHEARSAL_IDENTITIES` name it and its identities file (it stays
/// outside git): the start check under row 7's entry, and the plan, its units,
/// records and blocks at 7,600 records a block. Prints what it finds.
#[test]
fn the_rehearsal_file_when_named() {
    let (Ok(wpath), Ok(ipath)) = (std::env::var("WAVES_REHEARSAL_FILE"), std::env::var("WAVES_REHEARSAL_IDENTITIES"))
    else {
        return;
    };
    let t0 = std::time::Instant::now();
    let ib = std::fs::read(&ipath).unwrap();
    let wb = std::fs::read(&wpath).unwrap();
    // The identities file through its own start check; where this branch's
    // category alphabet (narrower than the identity lanes' later one)
    // refuses it, its plan from the decoded file, for the profiles and hash.
    let idp = match ids::verify_bytes(&keccak256(&ib), Some(&ib), MAX_VOTE, 16) {
        Ok(p) => p,
        Err(e) => {
            println!("identities: this branch's start check refuses it ({e}); its plan from the decoded file");
            IdentitiesPlan::new(keccak256(&ib), IdentitiesFile::decode(&ib).unwrap())
        }
    };
    println!("identities: {} bytes, {} identities, {:?}", ib.len(), idp.file().identities.len(), t0.elapsed());
    let wh = keccak256(&wb);
    println!("waves: {} bytes, keccak256 {}", wb.len(), hex(&wh));
    let t1 = std::time::Instant::now();
    let pl = match verify(wh, &wb, &Limits::ROW7, Some(&idp)) {
        Ok(pl) => {
            println!("start check under row 7's entry (255, 200 years): accepted ({:?})", t1.elapsed());
            pl
        }
        Err(e) => {
            // The plan from the decoded file, to measure it.
            println!("start check under row 7's entry (255, 200 years): refused: {e}");
            let f = WavesFile::decode(&wb).unwrap();
            WavesPlan::new(wh, f).unwrap()
        }
    };
    let sections = pl.sections();
    for (n, c) in SECTIONS.iter().zip(sections) {
        println!("  {n}: {c}");
    }
    let count = Plan::count(&pl);
    let records: u64 = (0..count).map(|u| Plan::unit_records(&pl, u)).sum();
    println!("units {count}, unit records {records} (the four counters and the cursor apart)");
    // Blocks at 7,600 records, the identity import completed before.
    let mut s = State::new();
    let done = IdentityImport { file_hash: idp.file_hash(), count: 1, next: 1, start_ms: 0, done_height: 1 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    Waves.put_cursor(&mut s, &IdentityImport { file_hash: wh, count, next: 0, start_ms: 0, done_height: 0 }).unwrap();
    let imports = Imports::new(vec![Arc::new(idp.clone()), Arc::new(pl.clone())]);
    let t2 = std::time::Instant::now();
    let mut blocks = 0;
    let mut most = 0;
    for h in 1.. {
        let r = run_block_in(kinds(), &mut s, &imports, 7_600, u64::MAX, h).unwrap();
        assert!(r.records <= 7_600);
        most = most.max(r.units());
        blocks += 1;
        if completed(&s).unwrap() {
            break;
        }
    }
    println!("blocks at 7,600 records: {blocks}, most units in a block {most}, run {:?}", t2.elapsed());
    // The same at 2,000,000 RU of system budget left a block: 2,000 units.
    let mut s2 = State::new();
    typed::put(&mut s2, &keys::identity_import(), &done).unwrap();
    typed::put(&mut s2, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    Waves.put_cursor(&mut s2, &IdentityImport { file_hash: wh, count, next: 0, start_ms: 0, done_height: 0 }).unwrap();
    let mut ru_blocks = 0;
    for h in 1.. {
        run_block_in(kinds(), &mut s2, &imports, 7_600, 2_000_000, h).unwrap();
        ru_blocks += 1;
        if completed(&s2).unwrap() {
            break;
        }
    }
    println!("blocks at 7,600 records and 2,000,000 RU a block: {ru_blocks}");
    let (n_app, _) = s.len();
    println!("records in state after the run: {n_app}");
    let alone = records_alone(&pl, 1, META_DAY).unwrap();
    println!("records alone: {}, root {}", alone.len().0, hex(&alone.roots().0));
}

/// 3.2's commit rule counts one part for both imports: importRecordsPerBlock
/// once (1.15), 7,600 from row 7's entry.
#[test]
fn one_commit_part_for_both_imports() {
    for r in [chain_tx::rules::Rules::row6_preview([0; 32]), chain_tx::rules::Rules::row7_preview([0; 32])] {
        assert_eq!(crate::import::commit_records(&r), u64::from(r.import_records_per_block));
    }
    let r7 = chain_tx::rules::Rules::row7_preview([0; 32]);
    assert!(r7.waves() && !chain_tx::rules::Rules::row6_preview([0; 32]).waves());
    assert_eq!(r7.import_records_per_block, 7_600, "row 7's entry");
    // The start check reads row 7's keys from the rule set.
    let l = limits(&r7);
    assert_eq!(
        (l.max_entries_per_author, l.max_decisions_per_wave, l.max_gap_ms),
        (r7.max_entries_per_author, r7.max_decisions_per_wave, r7.max_gap_ms)
    );
}

/// 3.2 (P61 1.15): once an entry sets wavesImportFileHash non-zero, every
/// later entry keeps it, so the import runs once; zero then a hash is no
/// fault (the reference's `rv7Entry` key rules hashChanged, hashKept and
/// zeroThenSet). `Schedule::check` applies it to each entry after the
/// first once a rule version registers the key (row 7 is not yet in the
/// first chain's table, so a test schedule cannot set it).
#[test]
fn the_hash_stays_once_set() {
    use chain_tx::schedule::waves_hash_kept;
    assert!(!waves_hash_kept(&[1; 32], &[2; 32]), "hashChanged");
    assert!(!waves_hash_kept(&[1; 32], &ZERO32), "set, then zero");
    assert!(waves_hash_kept(&[1; 32], &[1; 32]), "hashKept");
    assert!(waves_hash_kept(&ZERO32, &[1; 32]), "zeroThenSet");
    assert!(waves_hash_kept(&ZERO32, &ZERO32));
}

/// The Main Stage through the import's units, then its count (integration
/// of the import, decisions and results lanes). main_stage.rs writes the
/// imported Main Stage by hand; here the same decision, entries, history
/// and votes come from a Waves v1 file through the plan's units, and two
/// SETTLEMENT_REQUESTs count the Wednesday 16:00 result that fell inside
/// the freeze: the time-weighted leader wins over the larger total, and
/// the next time is Friday's, index 260 of the series from 31 March 2025.
#[test]
fn the_main_stage_through_the_imports_units_and_its_count() {
    use crate::decisions::{count, phase, status};
    use crate::handlers::settlement;
    use crate::meter::Meter;
    use crate::typed::{AuthorEntries, Decision, Entry, ResultRecord, Vote, VoterBudget};
    use crate::Fail;
    use chain_state::Overlay;
    use chain_tx::codes;
    use chain_tx::wave_ops::SettlementRequest;

    // Monday 31 March 2025 16:00, the series' first; Monday 23, Wednesday
    // 25 and Friday 27 November 2026 16:00; the freeze, Wednesday 00:00;
    // the switch-on, Thursday 00:00.
    const FIRST: u64 = 1_743_436_800_000;
    const MON_23: u64 = 1_795_449_600_000;
    const WED_25: u64 = 1_795_622_400_000;
    const FRI_27: u64 = 1_795_795_200_000;
    const FREEZE: u64 = 1_795_564_800_000;
    const SWITCH_ON: u64 = 1_795_651_200_000;
    let idp = identities_plan();
    let (w, d) = (uid(0x31), uid(0x41));
    let e = |i: u8| uid(0x50 + i);
    let cfg = DecisionConfig {
        kind: RANK,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -(MAX_VOTE as i64),
        max_vote: MAX_VOTE as i64,
        participation_start: 1_743_089_898_665,
        participation_end: 1_797_692_800_000,
        voting_start: 1_743_089_898_665,
        voting_end: 1_797_692_800_000,
        first_result: FIRST,
        gaps: vec![2 * DAY, 2 * DAY, 3 * DAY],
        rolling: true,
        time_lock: DAY,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [7; 32],
        ballots: 1,
        ..DecisionConfig::default()
    };
    let entry = |i: u8, author: Uuid, last_increase_ms: u64, history: Vec<(u64, i128)>| EntryRow {
        legacy_id: e(i),
        decision: d,
        author,
        manifest_hash: [0x50 + i; 32],
        content_cid: vec![],
        status: ENTRY_ACTIVE,
        created_ms: MON_23 - 30 * DAY,
        last_increase_ms,
        result_time: 0,
        rank: 0,
        history: history.into_iter().map(|(t, total_after)| HistoryRow { t, total_after }).collect(),
    };
    // e1 held 2,000 through the whole window; e2 rose to 2,600 at Tuesday
    // 23:00, seven hours into it; e3 was never voted on.
    let file = WavesFile {
        header: Header {
            freeze_ms: FREEZE,
            identities_file_hash: idp.file_hash(),
            docs_root: [0xD0; 32],
            drop_archive_root: [0xDA; 32],
            main_stage: MAIN_LIVE,
            main_stage_decision: d,
            ..Header::default()
        },
        waves: vec![WaveRow {
            legacy_id: w,
            controller: uid(1),
            status: WAVE_OPEN,
            created_ms: FIRST - 30 * DAY,
            ..WaveRow::default()
        }],
        decisions: vec![DecisionRow {
            legacy_id: d,
            wave: w,
            submit_group: ZERO16,
            vote_group: ZERO16,
            metadata_cid: vec![],
            config: cfg.clone(),
            credit_category: String::new(),
            creditor: ZERO16,
            status: PUBLISHED,
            phase: 1,
            config_version: 1,
            next_occurrence: 259,
            next_result_time: WED_25,
            pause_seq: 0,
            created_ms: FIRST - 5 * DAY,
        }],
        entries: vec![
            entry(1, uid(2), MON_23 - 4 * HOUR, vec![(MON_23 - 4 * HOUR, 2_000)]),
            entry(2, uid(3), WED_25 - 17 * HOUR, vec![(WED_25 - 17 * HOUR, 2_600)]),
            entry(3, uid(2), 0, vec![]),
        ],
        votes: vec![
            VoteRow { decision: d, voter: uid(4), entry: e(1), value: 2_000 },
            VoteRow { decision: d, voter: uid(5), entry: e(2), value: 2_600 },
        ],
        ..WavesFile::default()
    }
    .with_counts();
    let b = file.encode();
    let pl = verify(keccak256(&b), &b, &Limits::ROW7, Some(&idp)).unwrap();

    // Every unit of the plan, in one block at the import's height.
    let mut s = State::new();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    let mut wr = pl.writer(&s, 900).unwrap();
    for i in 0..Plan::count(&pl) {
        wr.write_unit(&mut s, pl.unit(i).unwrap()).unwrap();
    }
    wr.finish_block(&mut s).unwrap();
    let d_id = pl.decisions[0].id;
    let [e1, e2, e3] = [pl.entries[0].id, pl.entries[1].id, pl.entries[2].id];
    let imported: Decision = typed::get(&s, &keys::decision(&d_id)).unwrap();
    assert_eq!(
        (
            imported.status,
            imported.frozen,
            imported.next_occurrence,
            imported.next_result_time,
            imported.active_entries
        ),
        (status::PUBLISHED, true, 259, WED_25, 3)
    );

    let rules = Rules::row7_preview(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let prices = count::CountPrices::of(rules.prices());
    let settle = |s: &mut State, occurrence: u32, n: u16, h: u64, tau: u64| -> Result<count::Step, Fail> {
        let o = SettlementRequest { decision_id: d_id, occurrence, max_entries: n };
        let mut ov = Overlay::new(&*s);
        let r = settlement::count_request(&mut ov, &Meter::unlimited(), &prices, h, tau, &o);
        let diff = ov.into_diff();
        if r.is_ok() {
            s.apply(&diff).unwrap();
        }
        r
    };
    // From the switch-on it is due; another occurrence is refused.
    let h0 = 1_000;
    let other = settle(&mut s, 258, 2, h0, SWITCH_ON + HOUR);
    assert_eq!(other.err(), Some(Fail::field(codes::RESULT_NOT_DUE, 2)));
    let first = settle(&mut s, 259, 2, h0 + 1, SWITCH_ON + HOUR).unwrap();
    assert!(!first.closed, "two of three entries scored");
    let last = settle(&mut s, 259, 2, h0 + 2, SWITCH_ON + HOUR + 30_000).unwrap();
    assert!(last.closed);

    // e1 by its time-weighted score, 2,000 against e2's 2,600 x 17 / 24 =
    // 1,841, though e2 holds the larger total.
    let r: ResultRecord = typed::get(&s, &keys::result(&d_id, WED_25)).unwrap();
    assert_eq!((r.occurrence, r.status, r.stage, r.settled_height), (259, 2, 3, h0 + 2));
    assert_eq!(r.outcome_hash, cfg.outcome_template_hash);
    assert_eq!(r.winners.len(), 1);
    assert_eq!((r.winners[0].entry_id, r.winners[0].rank, r.winners[0].score), (e1, 1, 2_000));
    let won: Entry = typed::get(&s, &keys::entry(&e1)).unwrap();
    assert_eq!((won.status, won.result_time, won.rank), (2, WED_25, 1));
    for (id, want) in [(e2, 1_841), (e3, 0)] {
        let en: Entry = typed::get(&s, &keys::entry(&id)).unwrap();
        assert_eq!(count::entry_score(&s, &id, &en, WED_25, DAY).unwrap().0, want);
    }
    let after: Decision = typed::get(&s, &keys::decision(&d_id)).unwrap();
    assert_eq!((after.next_occurrence, after.next_result_time, after.active_entries), (260, FRI_27, 2));
    assert_eq!((after.status, after.phase, after.left_height), (status::PUBLISHED, phase::OPEN, h0 + 2));
    let ae: AuthorEntries = typed::get(&s, &keys::author_entries(&d_id, &principal(&uid(2)))).unwrap();
    assert_eq!(ae.active, 1, "e1 left ACTIVE; e3 stays");
    // The votes stay as imported.
    for (voter, en, value) in [(uid(4), e1, 2_000i64), (uid(5), e2, 2_600)] {
        let v: Vote = typed::get(&s, &keys::vote(&principal(&voter), &d_id, &en)).unwrap();
        assert_eq!(v.value, value);
        let bu: VoterBudget = typed::get(&s, &keys::voter_budget(&principal(&voter), &d_id)).unwrap();
        assert_eq!((bu.spent, bu.active_votes), (value.unsigned_abs(), 1));
    }
    let friday = settle(&mut s, 260, 5, h0 + 3, SWITCH_ON + 2 * HOUR);
    assert_eq!(friday.err(), Some(Fail::field(codes::RESULT_NOT_DUE, 0)), "Friday's not yet");
}

/// The import's WavePolicy hash (`wave_policy_hash`, the value's CE bytes
/// written out: three GroupRefs, each bytes32 and uint32, then uint64) is
/// the handlers' (`handlers::waves::policy_hash`, keccak256 of the
/// WavePolicy record's CE body) on the same policy, for zero, mixed and
/// extreme refs and heights (the row-7 groups review).
#[test]
fn the_imports_wave_policy_hash_is_the_handlers() {
    use chain_tx::wave_ops::GroupRef as Ref;
    let cases: [([GroupRef; 3], u64); 4] = [
        ([(ZERO32, 0); 3], 0),
        ([([1; 32], 0), ([2; 32], 3), (ZERO32, 0)], 101),
        ([(ZERO32, 0), (ZERO32, 0), ([9; 32], 7)], 1 << 40),
        ([([0xff; 32], u32::MAX), ([0x10; 32], 1), ([0x20; 32], 2)], u64::MAX),
    ];
    for (refs, h) in cases {
        let r = |g: &GroupRef| Ref { group_id: g.0, version: g.1 };
        let p = typed::WavePolicy {
            read_group: r(&refs[0]),
            post_group: r(&refs[1]),
            admin_group: r(&refs[2]),
            activation_height: h,
        };
        assert_eq!(wave_policy_hash(&refs, h), crate::handlers::waves::policy_hash(&p).unwrap(), "{refs:?} at {h}");
    }
}

/// 4.7's waves rule 1 (the reference): a waves file one byte
/// past 64 MiB is never hashed. The start check leaves it unfiled as too
/// long, and a state whose waves import has not completed refuses it as
/// broken, 0x2C27 field 7 at rule 1, whatever its hash; one of exactly 64
/// MiB is hashed and held to its hash (field 6 for another file).
#[test]
fn a_waves_file_past_64_mib_is_broken_whatever_its_hash() {
    use crate::import::{check_started_in, too_long, Unfiled};
    let idp = identities_plan();
    let id_bytes = identities().encode();
    let wh = keccak256(&synthetic(idp.file_hash()).encode());
    let p0 = crate::params::Params::v1();
    let r = &p0.rules;
    let x = 10 * u64::from(r.slots_per_epoch);
    let entry = Entry::new(
        r.version,
        vec![(IMPORT_FILE_HASH, idp.file_hash().to_vec()), (WAVES_IMPORT_FILE_HASH, wh.to_vec())],
        x,
        (u64::from(META_DAY) + 1) * DAY,
    );
    let sched = Schedule::new(vec![p0.lone_schedule().entries()[0].clone(), entry], p0.network_id);
    let ks = kinds();
    assert_eq!(Waves.max_file_bytes(), Some(file::WAVES_FILE_MAX_BYTES));
    let at = file::WAVES_FILE_MAX_BYTES as usize;
    let over = vec![0u8; at + 1];
    assert!(too_long(&Waves, &over).is_some());
    let imports = verify_files_in(ks, &sched, &[("identities", &id_bytes[..]), ("waves", &over[..])]).unwrap();
    drop(over);
    assert_eq!(imports.unfiled(), &[Unfiled { kind: KIND, want: wh, got: None, too_long: true }]);
    let e = check_started_in(ks, &State::new(), &imports).unwrap().unwrap();
    assert!(matches!(&e, FileRefused::Broken { field: 7, rule: 1, .. }), "{e}");
    assert_eq!(e.to_string(), "the waves file breaks its rule 1: more than 67108864 bytes");
    let exactly = vec![0u8; at];
    assert_eq!(too_long(&Waves, &exactly), None);
    let imports = verify_files_in(ks, &sched, &[("identities", &id_bytes[..]), ("waves", &exactly[..])]).unwrap();
    drop(exactly);
    assert!(matches!(imports.unfiled(), [Unfiled { kind: KIND, got: Some(_), too_long: false, .. }]));
    let e = check_started_in(ks, &State::new(), &imports).unwrap().unwrap();
    assert_eq!(e.field(), 6, "{e}");
}

/// The synthetic plan for the over-credit gate: D1 (RANK, REP credit in
/// "Music") in `scope` with no creditor, so its credit is the voter's
/// RatingTotal; D2's one vote taken out, with its entry's history and last
/// increase (an entry with no history has none), so the scan's budgets are
/// D1's two: p4's (100 and 50, spent 150, peak 100) at VoterAt 0 and p5's
/// (-20) at 1.
fn over_credit_plan(scope: u8) -> WavesPlan {
    over_credit_plan_from(scope, false)
}

/// [`over_credit_plan`], or with `tdh` D1 crediting by TDH (source 1, no
/// category), as the Main Stage does.
fn over_credit_plan_from(scope: u8, tdh: bool) -> WavesPlan {
    let idp = identities_plan();
    let mut f = synthetic(idp.file_hash());
    assert_eq!(f.decisions[0].legacy_id, uid(0x41));
    (f.decisions[0].config.credit_scope, f.decisions[0].creditor) = (scope, ZERO16);
    if tdh {
        (f.decisions[0].config.credit_source, f.decisions[0].credit_category) = (1, String::new());
    }
    f.votes.retain(|v| v.decision != uid(0x42));
    let e4 = f.entries.iter_mut().find(|e| e.legacy_id == uid(0x54)).unwrap();
    (e4.history, e4.last_increase_ms) = (vec![], 0);
    let b = f.with_counts().encode();
    verify(keccak256(&b), &b, &Limits::ROW7, Some(&idp)).unwrap()
}

/// The import's records at height 500 with Meta at the import's day, and
/// each voter's REP in "Music", the credit D1 reads.
fn over_credit_state(pl: &WavesPlan, credits: &[(u8, i128)]) -> State {
    let mut s = records_alone(pl, 500, META_DAY).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    for (who, sum) in credits {
        let k = keys::rating_total(1, &principal(&uid(*who)), 1, &category_id("Music"));
        typed::put(&mut s, &k, &RatingTotal { sum: *sum, raters: 1 }).unwrap();
    }
    s
}

/// VOTE_SET's other inputs: the vote group admits, and the credit is the
/// one the scan reads, from state and the TDH lists held.
struct FromState<'a>(B32, &'a crate::tdh::HeldLists);

impl crate::decisions::vote::VoteInputs for FromState<'_> {
    fn member(&mut self, _: &dyn StateView, _: &chain_tx::wave_ops::GroupRef) -> Result<bool, crate::error::Fail> {
        Ok(true)
    }
    fn credit(
        &mut self,
        s: &dyn StateView,
        d_id: &B32,
        d: &crate::typed::Decision,
        need: u128,
    ) -> Result<u128, crate::error::Fail> {
        crate::decisions::credit::credit(s, self.1, &self.0, d_id, d, need, Default::default())
            .map_err(crate::error::Fail::Stop)
    }
    fn tdh_stale(&mut self, _: &dyn StateView) -> Result<bool, crate::error::Fail> {
        Ok(false)
    }
}

/// The scan's block at `tau`, with the scan's own credit reader over state
/// and the TDH lists held.
fn scan_at(s: &mut State, tau: u64, tdh: &crate::tdh::HeldLists) -> Vec<&'static str> {
    use crate::decisions::entry::{At, EntryOrdinal};
    let ord = EntryOrdinal::new();
    let at = At { height: 900, tau, ordinal: &ord };
    let mut credit = crate::decisions::credit::OfState { tdh, rows: Default::default() };
    let work = crate::decisions::Work::at(3_700, 2_400);
    let sc = crate::decisions::scan::step(s, &at, 2_000_000, 256, &work, &mut credit).unwrap();
    sc.units.iter().map(|u| u.name()).collect()
}

/// The coordinator's gate for Friday's real import (25 Nov): votes cast on
/// 6529.io when the voter's credit was higher come in above it. The import
/// writes them as exported (P61 1.16 "Votes": never reduced at import);
/// until the first vote scan the voter only lowers them (check 15: a raise
/// is 0x2603, the walk's guard included); a count at D reads the history as
/// imported; and the scan, which starts on the next TDH day and not before,
/// cuts them: DECISION scope to its share of the credit, ENTRY scope each
/// to the credit, sign kept. The scan reads the credit from state as a node
/// does (REP, no creditor: the voter's RatingTotal). Here no count runs
/// before the scan; `an_imported_voter_over_credit_after_the_count_is_released_first`
/// is the order Friday's Main Stage takes.
#[test]
fn imported_votes_above_the_credit_are_cut_by_the_next_days_scan() {
    use crate::decisions::{count, SCOPE_DECISION, SCOPE_ENTRY};
    let d1 = legacy_object_id(&uid(0x41), OBJ_DECISION);
    let (e1, e2) = (legacy_object_id(&uid(0x51), OBJ_ENTRY), legacy_object_id(&uid(0x52), OBJ_ENTRY));
    let (p4, p5) = (principal(&uid(4)), principal(&uid(5)));
    let vote =
        |s: &State, p: &B32, e: &B32| typed::get::<crate::typed::Vote, _>(s, &keys::vote(p, &d1, e)).unwrap().value;
    let budget =
        |s: &State, p: &B32| typed::get::<crate::typed::VoterBudget, _>(s, &keys::voter_budget(p, &d1)).unwrap();
    let total = |s: &State, e: &B32| typed::get::<crate::typed::Entry, _>(s, &keys::entry(e)).unwrap().total;
    let finished = |s: &State| {
        let sc = typed::get::<crate::typed::VoteScan, _>(s, &keys::vote_scan()).unwrap();
        (sc.scanning, sc.finished_day)
    };
    let scan_tau = T_W + DAY + 30_000;
    // REP credit reads no TDH list.
    let none = crate::tdh::HeldLists::default();

    // DECISION scope: p4's 150 against a credit of 75, p5's 20 within 1,000.
    let pl = over_credit_plan(SCOPE_DECISION);
    let mut s = over_credit_state(&pl, &[(4, 75), (5, 1_000)]);
    assert_eq!((vote(&s, &p4, &e1), vote(&s, &p4, &e2), vote(&s, &p5, &e1)), (100, 50, -20), "as exported");
    assert_eq!((budget(&s, &p4).spent, budget(&s, &p4).peak), (150, 100));
    assert_eq!((total(&s, &e1), total(&s, &e2)), (80, 50));
    // D1's count at its D (T_w + 16 h) over its one-day lock, as the count
    // reads it: e1 40 from T_w - 10 h and 80 from T_w - 6 h, e2 50 from
    // T_w - 4 h, the window the imported history gives.
    let rec = typed::get::<crate::typed::Decision, _>(&s, &keys::decision(&d1)).unwrap();
    let (d, lock) = (rec.next_result_time, rec.config.time_lock);
    assert_eq!((d, lock), (T_W + 16 * HOUR, DAY));
    let score = |s: &State, e: &B32| {
        let en = typed::get::<crate::typed::Entry, _>(s, &keys::entry(e)).unwrap();
        count::entry_score(s, e, &en, d, lock).unwrap().0
    };
    let before = [score(&s, &e1), score(&s, &e2)];
    assert_eq!(before, [76, 41]);
    // Before the scan p4 may lower a vote, not raise one. At T_w + 1 h,
    // picked so D1 is not yet due; no chain runs then, as rule version 7
    // switches on later, but check 15 reads the same.
    {
        use crate::decisions::entry::{At, EntryOrdinal};
        use crate::decisions::vote::{set, Limits};
        use crate::error::Fail;
        let mut t = over_credit_state(&pl, &[(4, 75), (5, 1_000)]);
        let ord = EntryOrdinal::new();
        let at = At { height: 600, tau: T_W + HOUR, ordinal: &ord };
        let work = crate::decisions::Work::at(3_700, 2_400);
        let meter = crate::meter::Meter::unlimited();
        let o = |entry_id, amount| chain_tx::wave_ops::VoteSet {
            decision_id: d1,
            expected_config_version: 2,
            entry_id,
            amount,
            prior_vote_version: 500,
            budget_scope: SCOPE_DECISION,
        };
        let lim = Limits { max_votes: 256 };
        let over = Some(Fail::field(chain_tx::codes::OVER_CREDIT, 4));
        // Past the credit by itself: 151 against 75.
        let raise = set(&mut t, &at, &p4, &o(e1, 101), lim, &work, &meter, &mut FromState(p4, &none));
        assert_eq!(raise.err(), over, "0x2603");
        // Within the credit by itself (60 <= 75), so the walk would run if
        // it could free anything; the import's walkedHeight (500) is above
        // D1's leftHeight (0), so it doesn't, and 160 against 75 fails.
        let raise = set(&mut t, &at, &p4, &o(e2, 60), lim, &work, &meter, &mut FromState(p4, &none));
        assert_eq!(raise.err(), over, "0x2603 past the walk's guard");
        assert!(set(&mut t, &at, &p4, &o(e1, 90), lim, &work, &meter, &mut FromState(p4, &none)).is_ok(), "a lowering");
        assert_eq!((vote(&t, &p4, &e1), vote(&t, &p4, &e2), budget(&t, &p4).spent), (90, 50, 140));
    }
    // The scan doesn't start on the import's own day, and starts on the next.
    assert!(!crate::decisions::scan::start(&mut s, META_DAY, META_DAY, true, true).unwrap());
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY + 1 }).unwrap();
    assert!(crate::decisions::scan::start(&mut s, META_DAY + 1, META_DAY + 1, true, true).unwrap());
    // p5 within credit, then p4 reduced: each vote by half, phase 2 at once
    // (the import's walkedHeight is above D1's leftHeight 0).
    assert_eq!(scan_at(&mut s, scan_tau, &none), ["checked", "reduce", "cut", "cut", "end"]);
    assert_eq!((vote(&s, &p4, &e1), vote(&s, &p4, &e2), vote(&s, &p5, &e1)), (50, 25, -20));
    assert_eq!((budget(&s, &p4).spent, budget(&s, &p5).spent), (75, 20));
    assert_eq!((total(&s, &e1), total(&s, &e2)), (30, 25));
    // The cut lands after D: the count of D reads the same scores.
    assert_eq!([score(&s, &e1), score(&s, &e2)], before);
    assert_eq!(finished(&s), (0, META_DAY + 1));

    // ENTRY scope: each vote to the credit, sign kept: p5's -20 against 15,
    // p4's 100 against 75 with its 50 unchanged.
    let pl = over_credit_plan(SCOPE_ENTRY);
    let mut s = over_credit_state(&pl, &[(4, 75), (5, 15)]);
    assert_eq!((budget(&s, &p4).peak, budget(&s, &p5).peak), (100, 20));
    assert!(!crate::decisions::scan::start(&mut s, META_DAY, META_DAY, true, true).unwrap());
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY + 1 }).unwrap();
    assert!(crate::decisions::scan::start(&mut s, META_DAY + 1, META_DAY + 1, true, true).unwrap());
    assert_eq!(scan_at(&mut s, scan_tau, &none), ["reduce", "cut", "end", "reduce", "unchanged", "cut", "end"]);
    assert_eq!((vote(&s, &p4, &e1), vote(&s, &p4, &e2), vote(&s, &p5, &e1)), (75, 50, -15));
    assert_eq!((budget(&s, &p4).peak, budget(&s, &p5).peak), (75, 15));
    assert_eq!((budget(&s, &p4).spent, budget(&s, &p5).spent), (125, 15));
    assert_eq!((total(&s, &e1), total(&s, &e2)), (60, 50));
    assert_eq!([score(&s, &e1), score(&s, &e2)], before);
    assert_eq!(finished(&s), (0, META_DAY + 1));
}

/// The order Friday's Main Stage takes (the fresh reviewer, 25 Nov): its
/// count runs right after the switch-on, before the first vote scan, and
/// reads the imported votes uncut. Its winner leaves ACTIVE, which sets
/// D1's leftHeight above the import's walkedHeight, so the next day's scan
/// releases the over-credit voter's vote on the winner first: p4's 100 on
/// e1 goes, its 50 on e2 is kept, and 50 against a credit of 75 needs no
/// cut. p5's vote on the winner stays, within its credit.
#[test]
fn an_imported_voter_over_credit_after_the_count_is_released_first() {
    use crate::decisions::count;
    use crate::decisions::SCOPE_DECISION;
    use crate::handlers::settlement;
    use chain_state::Overlay;
    use chain_tx::wave_ops::SettlementRequest;
    let d1 = legacy_object_id(&uid(0x41), OBJ_DECISION);
    let (e1, e2) = (legacy_object_id(&uid(0x51), OBJ_ENTRY), legacy_object_id(&uid(0x52), OBJ_ENTRY));
    let (p4, p5) = (principal(&uid(4)), principal(&uid(5)));
    let pl = over_credit_plan(SCOPE_DECISION);
    let mut s = over_credit_state(&pl, &[(4, 75), (5, 1_000)]);
    let none = crate::tdh::HeldLists::default();
    let d = T_W + 16 * HOUR;
    let rules = Rules::row7_preview(chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let prices = count::CountPrices::of(rules.prices());
    let mut closed = false;
    for (i, h) in (700..703u64).enumerate() {
        let o = SettlementRequest { decision_id: d1, occurrence: 1, max_entries: 2 };
        let mut ov = Overlay::new(&s);
        let r = settlement::count_request(&mut ov, &crate::meter::Meter::unlimited(), &prices, h, d + HOUR, &o);
        let diff = ov.into_diff();
        let step = r.unwrap_or_else(|e| panic!("count step {i}: {e:?}"));
        s.apply(&diff).unwrap();
        if step.closed {
            closed = true;
            break;
        }
    }
    assert!(closed, "D1's count of D closes");
    let r = typed::get::<crate::typed::ResultRecord, _>(&s, &keys::result(&d1, d)).unwrap();
    assert_eq!((r.winners.len(), r.winners[0].entry_id, r.winners[0].score), (1, e1, 76), "the uncut votes' score");
    let won = typed::get::<crate::typed::Entry, _>(&s, &keys::entry(&e1)).unwrap();
    assert_eq!(won.status, ENTRY_WINNER);
    let rec = typed::get::<crate::typed::Decision, _>(&s, &keys::decision(&d1)).unwrap();
    assert!(rec.left_height > 500, "leftHeight {} above the import's walkedHeight", rec.left_height);
    // The next day's scan: p5 checked (20 within 1,000), then p4 reduced
    // with phase 1: e2 kept, e1's vote released, and 50 within 75 ends it.
    assert!(!crate::decisions::scan::start(&mut s, META_DAY, META_DAY, true, true).unwrap());
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY + 1 }).unwrap();
    assert!(crate::decisions::scan::start(&mut s, META_DAY + 1, META_DAY + 1, true, true).unwrap());
    assert_eq!(scan_at(&mut s, T_W + DAY + 30_000, &none), ["checked", "reduce", "kept", "released", "end"]);
    let vote = |p: &B32, e: &B32| {
        let k = keys::vote(p, &d1, e);
        records::exists(&s, &k).unwrap().then(|| typed::get::<crate::typed::Vote, _>(&s, &k).unwrap().value)
    };
    assert_eq!((vote(&p4, &e1), vote(&p4, &e2), vote(&p5, &e1)), (None, Some(50), Some(-20)));
    let b4 = typed::get::<crate::typed::VoterBudget, _>(&s, &keys::voter_budget(&p4, &d1)).unwrap();
    assert_eq!((b4.spent, b4.active_votes), (50, 1));
}

/// The import's records at height 500 for the TDH variant, with p4 and p5
/// each a principal with one bound wallet (a consolidation of one), and the
/// TDH lists of `days`: each (day, p4's TDH, p5's TDH), held and committed
/// (TdhDay) as a node's are. Meta stays at the import's day.
fn over_tdh_state(pl: &WavesPlan, days: &[(u32, u64, u64)]) -> (State, crate::tdh::HeldLists) {
    use crate::tdh::TdhLeaf;
    use crate::typed::{AddressBinding, Principal, TdhDay};
    let mut s = records_alone(pl, 500, META_DAY).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY }).unwrap();
    let who = [(principal(&uid(4)), [0xa4; 20], [0xc4; 32]), (principal(&uid(5)), [0xa5; 20], [0xc5; 32])];
    for (p, w, cid) in &who {
        typed::put(&mut s, &keys::principal(p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        crate::bindings::bind(&mut s, p, w, AddressBinding::ANCHOR, *cid, 0, 1, &chain_tx::ids::asset_fake6529())
            .unwrap();
    }
    let mut lists = crate::tdh::HeldLists::default();
    for (day, t4, t5) in days {
        let leaf = |(_, w, cid): &([u8; 32], [u8; 20], [u8; 32]), t: u64| TdhLeaf {
            wallet: *w,
            cid: *cid,
            identity_tdh: t,
            wallet_tdh: t,
            wallet_count: 1,
        };
        let leaves = vec![leaf(&who[0], *t4), leaf(&who[1], *t5)];
        let (wallet_root, changes_root) = lists.insert(*day, leaves, vec![]).unwrap();
        let rec = TdhDay { wallet_root, wallet_count: 2, changes_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(*day), &rec).unwrap();
    }
    (s, lists)
}

/// The gate with D1 crediting by TDH, the Main Stage's credit (the
/// coordinator, 25 Nov): the same shape as the REP gate over the credit
/// read production uses (`ratings::cap` on `Meta.tdhCycleCurrent`). p4's
/// imported 150 against a TDH of 75: before the scan a raise is 0x2603 and
/// a lowering passes, a count at D reads the votes uncut, and the scan on
/// the next TDH day, not before, halves them. The scan reads the scan day's
/// TDH, not the import day's (P61 1.16 "The vote scan": c is the voter's
/// credit when the step runs): a TDH that falls from 1,000 at the import to
/// 75 on the scan day cuts, and one that rises from 75 to 300 cuts nothing.
#[test]
fn imported_votes_above_a_tdh_credit_are_cut_on_the_scan_days_tdh() {
    use crate::decisions::{count, SCOPE_DECISION};
    let d1 = legacy_object_id(&uid(0x41), OBJ_DECISION);
    let (e1, e2) = (legacy_object_id(&uid(0x51), OBJ_ENTRY), legacy_object_id(&uid(0x52), OBJ_ENTRY));
    let (p4, p5) = (principal(&uid(4)), principal(&uid(5)));
    let vote =
        |s: &State, p: &B32, e: &B32| typed::get::<crate::typed::Vote, _>(s, &keys::vote(p, &d1, e)).unwrap().value;
    let budget =
        |s: &State, p: &B32| typed::get::<crate::typed::VoterBudget, _>(s, &keys::voter_budget(p, &d1)).unwrap();
    let finished = |s: &State| {
        let sc = typed::get::<crate::typed::VoteScan, _>(s, &keys::vote_scan()).unwrap();
        (sc.scanning, sc.finished_day)
    };
    let next_day = |s: &mut State| {
        assert!(!crate::decisions::scan::start(s, META_DAY, META_DAY, true, true).unwrap(), "not on the import's day");
        typed::put(s, &keys::meta(), &Meta { tdh_cycle_current: META_DAY + 1 }).unwrap();
        assert!(crate::decisions::scan::start(s, META_DAY + 1, META_DAY + 1, true, true).unwrap());
    };
    let scan_tau = T_W + DAY + 30_000;
    let pl = over_credit_plan_from(SCOPE_DECISION, true);
    let rec = |s: &State| typed::get::<crate::typed::Decision, _>(s, &keys::decision(&d1)).unwrap();

    // 75 on both days.
    let (mut s, lists) = over_tdh_state(&pl, &[(META_DAY, 75, 1_000), (META_DAY + 1, 75, 1_000)]);
    assert_eq!(rec(&s).config.credit_source, crate::decisions::CREDIT_TDH);
    assert_eq!(crate::decisions::credit::credit(&s, &lists, &p4, &d1, &rec(&s), 0, Default::default()), Ok(75));
    assert_eq!((vote(&s, &p4, &e1), vote(&s, &p4, &e2), budget(&s, &p4).spent), (100, 50, 150), "as exported");
    let (d, lock) = (rec(&s).next_result_time, rec(&s).config.time_lock);
    let score = |s: &State, e: &B32| {
        let en = typed::get::<crate::typed::Entry, _>(s, &keys::entry(e)).unwrap();
        count::entry_score(s, e, &en, d, lock).unwrap().0
    };
    let before = [score(&s, &e1), score(&s, &e2)];
    assert_eq!(before, [76, 41]);
    {
        use crate::decisions::entry::{At, EntryOrdinal};
        use crate::decisions::vote::{set, Limits};
        use crate::error::Fail;
        let (mut t, lists) = over_tdh_state(&pl, &[(META_DAY, 75, 1_000), (META_DAY + 1, 75, 1_000)]);
        let ord = EntryOrdinal::new();
        let at = At { height: 600, tau: T_W + HOUR, ordinal: &ord };
        let work = crate::decisions::Work::at(3_700, 2_400);
        let meter = crate::meter::Meter::unlimited();
        let o = |entry_id, amount| chain_tx::wave_ops::VoteSet {
            decision_id: d1,
            expected_config_version: 2,
            entry_id,
            amount,
            prior_vote_version: 500,
            budget_scope: SCOPE_DECISION,
        };
        let lim = Limits { max_votes: 256 };
        let over = Some(Fail::field(chain_tx::codes::OVER_CREDIT, 4));
        let mut inputs = FromState(p4, &lists);
        assert_eq!(set(&mut t, &at, &p4, &o(e1, 101), lim, &work, &meter, &mut inputs).err(), over);
        assert_eq!(set(&mut t, &at, &p4, &o(e2, 60), lim, &work, &meter, &mut inputs).err(), over);
        assert!(set(&mut t, &at, &p4, &o(e1, 90), lim, &work, &meter, &mut inputs).is_ok(), "a lowering");
        assert_eq!((vote(&t, &p4, &e1), budget(&t, &p4).spent), (90, 140));
    }
    next_day(&mut s);
    assert_eq!(scan_at(&mut s, scan_tau, &lists), ["checked", "reduce", "cut", "cut", "end"]);
    assert_eq!((vote(&s, &p4, &e1), vote(&s, &p4, &e2), vote(&s, &p5, &e1)), (50, 25, -20));
    assert_eq!(budget(&s, &p4).spent, 75);
    assert_eq!([score(&s, &e1), score(&s, &e2)], before);
    assert_eq!(finished(&s), (0, META_DAY + 1));

    // Falls from 1,000 at the import to 75 on the scan day: cut on 75.
    let (mut s, lists) = over_tdh_state(&pl, &[(META_DAY, 1_000, 1_000), (META_DAY + 1, 75, 1_000)]);
    assert_eq!(crate::decisions::credit::credit(&s, &lists, &p4, &d1, &rec(&s), 0, Default::default()), Ok(1_000));
    next_day(&mut s);
    assert_eq!(scan_at(&mut s, scan_tau, &lists), ["checked", "reduce", "cut", "cut", "end"]);
    assert_eq!((vote(&s, &p4, &e1), vote(&s, &p4, &e2), budget(&s, &p4).spent), (50, 25, 75));

    // Rises from 75 at the import to 300 on the scan day: within it, no cut.
    let (mut s, lists) = over_tdh_state(&pl, &[(META_DAY, 75, 1_000), (META_DAY + 1, 300, 1_000)]);
    next_day(&mut s);
    assert_eq!(scan_at(&mut s, scan_tau, &lists), ["checked", "checked"]);
    assert_eq!((vote(&s, &p4, &e1), vote(&s, &p4, &e2), budget(&s, &p4).spent), (100, 50, 150));
    assert_eq!(finished(&s), (0, META_DAY + 1));
}

mod append;
