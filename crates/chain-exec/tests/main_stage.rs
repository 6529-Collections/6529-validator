//! The Main Stage is an ordinary decision (P61 1.16, "The Main Stage";
//! sheet 7.1): its live configuration, gaps of 2, 2 and 3 days, rolling,
//! a 24-hour time lock, one winner a result and three entries an author,
//! runs on the chain's own rules, counted by SETTLEMENT_REQUEST.
//!
//! - `imported_and_due_at_switch_on`: the decision as the waves import
//!   writes it (1.16, "Imported decisions": PUBLISHED, frozen, its next
//!   time the Wednesday 25 November 16:00 result that fell inside the
//!   freeze, each ACTIVE entry with the history of its window from
//!   6529.io's vote log, its votes and budgets as exported). After the
//!   switch-on, Thursday 26 November 00:00, it is due: two
//!   SETTLEMENT_REQUESTs count it over the window [Tue 16:00, Wed 16:00]
//!   with the votes as they stood, the time-weighted leader wins over the
//!   entry with the larger total, and the next time is Friday 16:00, index
//!   260 of the series from 31 March 2025.
//! - `cut_at_and_after_its_time_settles_to_the_same_winners`: the vote
//!   scan cuts the due decision's votes at D and after it, before the
//!   count; the count settles to the same Result and Decision, since A(D)
//!   is read from the history at or before D.

use chain_exec::decisions::{count, phase, series, status};
use chain_exec::handlers::{self, Cx};
use chain_exec::meter::Meter;
use chain_exec::typed::{
    self, AuthorEntries, Decision, DecisionEntryAt, Entry, EntryHistory, ResultRecord, Vote, VoteAt, VoteScan, VoterAt,
    VoterBudget,
};
use chain_exec::{Block, Fail, Params, Signer};
use chain_state::keys;
use chain_state::{Overlay, State};
use chain_tx::codes;
use chain_tx::hash::{keccak256, B32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::{DecisionConfig, GroupRef, SettlementRequest};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const MAX_VOTE_ABS: i64 = (1 << 53) - 1;

/// The Main Stage's live schedule (main-stage-voting.md 1): its first
/// result Monday 31 March 2025 16:00 UTC, then every Monday, Wednesday and
/// Friday at 16:00.
const FIRST_RESULT: u64 = 1_743_436_800_000;
/// Monday 23, Wednesday 25 and Friday 27 November 2026, 16:00 UTC.
const MON_23: u64 = 1_795_449_600_000;
const WED_25: u64 = 1_795_622_400_000;
const FRI_27: u64 = 1_795_795_200_000;
/// The freeze (T_w) and the switch-on.
const T_W: u64 = 1_795_564_800_000;
const SWITCH_ON: u64 = 1_795_651_200_000;

fn id(label: &str) -> B32 {
    keccak256(format!("main stage {label}").as_bytes())
}

/// The Main Stage's configuration as 6529.io runs it (INTERFACES-decisions
/// 8): RANK, TDH credit over the decision, votes of either sign up to
/// `maxVoteAbs`, open to entries and votes from 2025-03-27T15:38:18.665Z
/// to 2026-12-19T15:06:40Z.
fn main_stage(first_result: u64) -> DecisionConfig {
    DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_param: [0; 32],
        creditor: [0; 32],
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -MAX_VOTE_ABS,
        max_vote: MAX_VOTE_ABS,
        per_entry_cap: 0,
        participation_start: 1_743_089_898_665,
        participation_end: 1_797_692_800_000,
        voting_start: 1_743_089_898_665,
        voting_end: 1_797_692_800_000,
        first_result,
        gaps: vec![2 * DAY, 2 * DAY, 3 * DAY],
        rolling: true,
        schedule_end: 0,
        time_lock: DAY,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: id("outcome template"),
        ballots: 1,
        threshold: 0,
        hold_ms: 0,
        max_winners: 0,
    }
}

fn params() -> Params {
    Params::new(Rules::row7_preview(ids::NETWORK_ID_VALIDATOR_2))
}

/// An imported entry's history (1.16, "Imported decisions"): `(t,
/// totalAfter)` rows, `integralAt` summed from 0 at the first.
fn history(rows: &[(u64, i128)]) -> Vec<EntryHistory> {
    let mut out: Vec<EntryHistory> = Vec::new();
    for &(t, total) in rows {
        let integral_at = match out.last() {
            None => 0,
            Some(p) => p.integral_at + p.total_after * i128::from(t - p.t),
        };
        out.push(EntryHistory { t, total_after: total, integral_at });
    }
    out
}

/// Writes an imported ACTIVE entry of decision `d` at list place `i`.
fn import_entry(s: &mut State, d: &B32, label: &str, author: &B32, i: u32, rows: &[(u64, i128)]) -> B32 {
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&id(label)[..16]);
    let e = ids::legacy_object_id(&uuid, ids::kind::ENTRY);
    let h = history(rows);
    for (seq, r) in h.iter().enumerate() {
        typed::put(s, &keys::entry_history(&e, seq as u32), r).unwrap();
    }
    let last = h.last().cloned().unwrap_or_default();
    let entry = Entry {
        decision_id: *d,
        author: *author,
        version: 1,
        origin: 2,
        manifest_hash: id(&format!("manifest {label}")),
        content_cid: vec![],
        status: 1,
        total: last.total_after,
        integral: last.integral_at,
        t_last: if h.is_empty() { MON_23 - 30 * DAY } else { last.t },
        // 6529.io's last-increase time, (t, 0, 0).
        last_increase_time: last.t,
        last_increase_height: 0,
        last_increase_index: 0,
        history_first: 0,
        history_next: h.len() as u32,
        list_index: i,
        created_ms: MON_23 - 30 * DAY,
        result_time: 0,
        rank: 0,
        act_hash: None,
    };
    typed::put(s, &keys::entry(&e), &entry).unwrap();
    typed::put(s, &keys::decision_entry_at(d, i), &DecisionEntryAt { entry_id: e }).unwrap();
    e
}

/// Runs SETTLEMENT_REQUEST with principal zero at `tau`, height `h`.
fn settle(s: &mut State, p: &Params, d: &B32, occurrence: u32, n: u16, h: u64, tau: u64) -> (Result<(), Fail>, u64) {
    let header = TxHeader::default();
    let signer = Signer::Wallet { address: [0x22; 20] };
    let block = Block { height: h, time_ms: tau };
    // The handler's work beyond the operation's base (5.4's extras).
    let meter = Meter::unlimited();
    let op = Op::SettlementRequest(SettlementRequest { decision_id: *d, occurrence, max_entries: n });
    let no_tdh = chain_exec::tdh::HeldLists::new();
    let cx = Cx {
        header: &header,
        tx_id: &[0x33; 32],
        signer: &signer,
        block: &block,
        params: p,
        tdh: &no_tdh,
        rosters: &chain_exec::consensus::NoRosters,
        meter: &meter,
        fee: None,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let mut o = Overlay::new(&*s);
    let r = handlers::run(&mut o, &cx, &op);
    let diff = o.into_diff();
    if r.is_ok() {
        s.apply(&diff).unwrap();
    }
    (r, meter.op_work())
}

/// The Main Stage as the waves import writes it, due at Wednesday 16:00.
struct Imported {
    s: State,
    d: B32,
    cfg: DecisionConfig,
    /// e1, e2, e3.
    e: [B32; 3],
    /// The authors: e1 and e3's, e2's.
    artists: [B32; 2],
    /// (voter, entry, value) as exported.
    votes: [(B32, B32, i64); 2],
}

fn imported() -> Imported {
    let mut s = State::new();
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&id("the main stage")[..16]);
    let d = ids::legacy_object_id(&uuid, ids::kind::DECISION);
    let cfg = main_stage(FIRST_RESULT);
    // Its next time is Wednesday's, index 259 of the series.
    let sched = series::Schedule { first_result: FIRST_RESULT, gaps: &cfg.gaps, rolling: true, schedule_end: 0 };
    assert_eq!(series::next_time(&sched, 0, FIRST_RESULT, T_W), Ok(Some((259, WED_25))));
    let decision = Decision {
        wave_id: id("the main stage wave"),
        config_version: 1,
        status: status::PUBLISHED,
        frozen: true,
        origin: 2,
        submit_group: GroupRef { group_id: id("memes nominees"), version: 0 },
        vote_group: GroupRef::default(),
        config: cfg.clone(),
        next_occurrence: 259,
        next_result_time: WED_25,
        phase: phase::OPEN,
        active_entries: 3,
        designation: 0,
        policy_hash: id("policy"),
        pause_seq: 3,
        live_pauses: 0,
        left_height: 0,
        ever_main_stage: None,
    };
    typed::put(&mut s, &keys::decision(&d), &decision).unwrap();
    let (artist_a, artist_b) = (id("artist a"), id("artist b"));
    // e1 held 2,000 through the whole window; e2 rose to 2,600 at Tuesday
    // 23:00, seven hours into it; e3 was never voted on. 6529.io froze the
    // votes at T_w, Wednesday 00:00.
    let e1 = import_entry(&mut s, &d, "e1", &artist_a, 0, &[(MON_23 - 4 * HOUR, 2_000)]);
    let e2 = import_entry(&mut s, &d, "e2", &artist_b, 1, &[(WED_25 - 17 * HOUR, 2_600)]);
    let e3 = import_entry(&mut s, &d, "e3", &artist_a, 2, &[]);
    typed::put(&mut s, &keys::author_entries(&d, &artist_a), &AuthorEntries { active: 2 }).unwrap();
    typed::put(&mut s, &keys::author_entries(&d, &artist_b), &AuthorEntries { active: 1 }).unwrap();
    // The votes as exported at T_w (1.16, "Imported decisions"): one voter
    // on e1, one on e2, each with its VoteAt place, its budget on VoterAt,
    // and the scan's list count; written at the import's height.
    let h_import = 900;
    let (fan_1, fan_2) = (id("collector 1"), id("collector 2"));
    let votes = [(fan_1, e1, 2_000i64), (fan_2, e2, 2_600)];
    for (j, (voter, e, value)) in votes.iter().enumerate() {
        typed::put(&mut s, &keys::vote(voter, &d, e), &Vote { value: *value, updated_height: h_import, index: 0 })
            .unwrap();
        typed::put(&mut s, &keys::vote_at(voter, &d, 0), &VoteAt { entry_id: *e }).unwrap();
        let b = VoterBudget {
            spent: value.unsigned_abs(),
            active_votes: 1,
            walked_height: h_import,
            scan_index: j as u32,
            peak: value.unsigned_abs(),
        };
        typed::put(&mut s, &keys::voter_budget(voter, &d), &b).unwrap();
        typed::put(&mut s, &keys::voter_at(j as u32), &VoterAt { voter: *voter, decision_id: d }).unwrap();
    }
    let scan = VoteScan { voters: 2, finished_day: 20_782, ..VoteScan::default() };
    typed::put(&mut s, &keys::vote_scan(), &scan).unwrap();
    Imported { s, d, cfg, e: [e1, e2, e3], artists: [artist_a, artist_b], votes }
}

/// A cut the vote scan makes at `t`: entry `e`'s total becomes `total`,
/// with the history record `entry_change` appends.
fn cut(s: &mut State, e: &B32, t: u64, total: i128) {
    let k = keys::entry(e);
    let mut en: Entry = typed::get(s, &k).unwrap();
    let integral_at = en.integral + en.total * i128::from(t - en.t_last);
    let r = EntryHistory { t, total_after: total, integral_at };
    typed::put(s, &keys::entry_history(e, en.history_next), &r).unwrap();
    en.total = total;
    en.integral = integral_at;
    en.t_last = t;
    en.history_next += 1;
    typed::put(s, &k, &en).unwrap();
}

#[test]
fn imported_and_due_at_switch_on() {
    let p = params();
    let Imported { mut s, d, cfg, e: [e1, e2, e3], artists: [artist_a, _], votes } = imported();

    // Before the switch-on nothing counts it; at Wednesday 16:00 it was due,
    // so from the switch-on it is.
    let h0 = 1_000;
    let (r, _) = settle(&mut s, &p, &d, 258, 2, h0, SWITCH_ON + HOUR);
    assert_eq!(r, Err(Fail::field(codes::RESULT_NOT_DUE, 2)), "another occurrence");
    // Two transactions, any split: two entries, then the last and the close.
    let (r, w1) = settle(&mut s, &p, &d, 259, 2, h0 + 1, SWITCH_ON + HOUR);
    assert_eq!(r, Ok(()));
    let prices = p.rules.prices();
    assert_eq!(w1, 2 * prices.settle_scoring_unit());
    let open: ResultRecord = typed::get(&s, &keys::result(&d, WED_25)).unwrap();
    assert_eq!((open.next, open.settled_height, open.status), (2, 0, 0), "scoring, cursor at 2");
    let (r, w2) = settle(&mut s, &p, &d, 259, 2, h0 + 2, SWITCH_ON + HOUR + 30_000);
    assert_eq!(r, Ok(()));
    assert_eq!(w2, prices.settle_scoring_unit() + prices.settle_closing_unit());

    // The result: e1 by its time-weighted score, 2,000 against e2's
    // 2,600 x 17 / 24 = 1,841, though e2 holds the larger total.
    let r: ResultRecord = typed::get(&s, &keys::result(&d, WED_25)).unwrap();
    assert_eq!((r.occurrence, r.status, r.stage, r.settled_height, r.next), (259, 2, 3, h0 + 2, 3));
    assert_eq!(r.outcome_hash, cfg.outcome_template_hash);
    assert_eq!(r.winners.len(), 1);
    assert_eq!((r.winners[0].entry_id, r.winners[0].rank, r.winners[0].score), (e1, 1, 2_000));
    let won: Entry = typed::get(&s, &keys::entry(&e1)).unwrap();
    assert_eq!((won.status, won.result_time, won.rank), (2, WED_25, 1));
    let e2_score = count::entry_score(&s, &e2, &typed::get(&s, &keys::entry(&e2)).unwrap(), WED_25, DAY).unwrap();
    assert_eq!(e2_score.0, 1_841);
    let e3_score = count::entry_score(&s, &e3, &typed::get(&s, &keys::entry(&e3)).unwrap(), WED_25, DAY).unwrap();
    assert_eq!(e3_score.0, 0);

    // The next time is Friday's, 260; e2 and e3 stay ACTIVE.
    let after: Decision = typed::get(&s, &keys::decision(&d)).unwrap();
    assert_eq!((after.next_occurrence, after.next_result_time, after.active_entries), (260, FRI_27, 2));
    assert_eq!((after.status, after.phase, after.left_height), (status::PUBLISHED, phase::OPEN, h0 + 2));
    let ae: AuthorEntries = typed::get(&s, &keys::author_entries(&d, &artist_a)).unwrap();
    assert_eq!(ae.active, 1, "e1 left ACTIVE");
    // The votes stay as imported: a vote on a winner is released by its
    // voter's next act (or a VOTE_RELEASE), never by the count.
    for (voter, e, value) in votes {
        let v: Vote = typed::get(&s, &keys::vote(&voter, &d, &e)).unwrap();
        assert_eq!(v.value, value);
        let b: VoterBudget = typed::get(&s, &keys::voter_budget(&voter, &d)).unwrap();
        assert_eq!((b.spent, b.active_votes), (value.unsigned_abs(), 1));
    }
    // A second sender after the close pays and changes nothing.
    let (r, _) = settle(&mut s, &p, &d, 259, 5, h0 + 3, SWITCH_ON + 2 * HOUR);
    assert_eq!(r, Err(Fail::field(codes::RESULT_NOT_DUE, 2)));
    let (r, _) = settle(&mut s, &p, &d, 260, 5, h0 + 3, SWITCH_ON + 2 * HOUR);
    assert_eq!(r, Err(Fail::field(codes::RESULT_NOT_DUE, 0)), "Friday's not yet");
}

#[test]
fn cut_at_and_after_its_time_settles_to_the_same_winners() {
    // The vote scan cuts a due decision's votes too, before its count:
    // e1's voter to 0 at D itself, e2's to 1,000 two hours after D and to
    // 500 before the switch-on. By the totals now e2 would lead; the count
    // reads A(D) from each entry's history at or before D, so it settles
    // as with no cuts, at the same work.
    let p = params();
    let mut plain = imported();
    let mut c = imported();
    let [e1, e2, e3] = c.e;
    cut(&mut c.s, &e1, WED_25, 0);
    cut(&mut c.s, &e2, WED_25 + 2 * HOUR, 1_000);
    cut(&mut c.s, &e2, SWITCH_ON - HOUR, 500);
    assert_eq!(
        count::entry_score(&c.s, &e1, &typed::get(&c.s, &keys::entry(&e1)).unwrap(), WED_25, DAY).unwrap().0,
        2_000
    );
    let h0 = 1_000;
    for (i, (n, tau)) in [(2u16, SWITCH_ON + HOUR), (2, SWITCH_ON + HOUR + 30_000)].into_iter().enumerate() {
        let h = h0 + 1 + i as u64;
        let want = settle(&mut plain.s, &p, &plain.d, 259, n, h, tau);
        assert_eq!(want.0, Ok(()));
        assert_eq!(settle(&mut c.s, &p, &c.d, 259, n, h, tau), want, "transaction {i}");
    }
    let r: ResultRecord = typed::get(&c.s, &keys::result(&c.d, WED_25)).unwrap();
    let r_plain: ResultRecord = typed::get(&plain.s, &keys::result(&plain.d, WED_25)).unwrap();
    assert_eq!(r, r_plain);
    assert_eq!((r.status, r.winners.len()), (2, 1));
    assert_eq!((r.winners[0].entry_id, r.winners[0].rank, r.winners[0].score), (e1, 1, 2_000));
    let won: Entry = typed::get(&c.s, &keys::entry(&e1)).unwrap();
    assert_eq!((won.status, won.result_time, won.rank, won.total), (2, WED_25, 1, 0));
    // e2's score over [Tue 16:00, Wed 16:00] stays 1,841 though its total
    // is 500 now; e3's stays 0.
    for (e, want) in [(e2, 1_841), (e3, 0)] {
        let en: Entry = typed::get(&c.s, &keys::entry(&e)).unwrap();
        assert_eq!(count::entry_score(&c.s, &e, &en, WED_25, DAY).unwrap().0, want);
    }
    let after: Decision = typed::get(&c.s, &keys::decision(&c.d)).unwrap();
    let after_plain: Decision = typed::get(&plain.s, &keys::decision(&plain.d)).unwrap();
    assert_eq!(after, after_plain);
    assert_eq!((after.next_occurrence, after.next_result_time, after.active_entries), (260, FRI_27, 2));
}
