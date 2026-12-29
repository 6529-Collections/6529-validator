//! P61 1.16's vectors for entries, votes, their releases and the vote scan
//! (`vectors-decisions.json`, the reference's
//! `vectors_decisions.py`), replayed through chain-exec's handlers.
//!
//! Each log runs one app tree, as the reference does, and compares each
//! step's result code and detail, what it returned, the tree's root and
//! its record count. The reference takes the answers of other sections
//! as inputs (`isMember`, a principal's credit, the wave's status), and
//! so does this replay, through the handlers' `VoteInputs` and
//! `SubmitInputs`. DECISION_CREATE and DECISION_OPEN are the polls
//! lane's: their effects are written here as the reference writes them,
//! so the logs' roots check this module's records from the first step.
//! The count (SETTLEMENT_REQUEST), the pauses and the polls are the polls
//! lane's to replay.
//!
//! Rule version 12's vote of 0 (`rv12VoteTakeBack`) comes from the network
//! draft A, in chain-tx's `vectors/spec/vectors-rv12-take-back.json`: its
//! handler and approve logs are replayed here, its bound cases in
//! chain-tx's tests/vote_take_back.rs.
//!
//! Rule version 17's submission edits (`submissionEdit`'s `checks`,
//! `editChain`, `scanRelease` and `votes`) come from the network
//! draft B, in chain-tx's
//! `vectors/spec/vectors-submission-edit.json`, replayed here through
//! SUBMISSION_EDIT's core; chain-tx's tests/submission_edit.rs replays the
//! group's other parts.

use chain_exec::decisions::entry::{self, At, EntryOrdinal};
use chain_exec::decisions::scan::{self, ScanCredit};
use chain_exec::decisions::submission::{self, SubmitInputs};
use chain_exec::decisions::vote::{self, Limits, VoteInputs};
use chain_exec::decisions::votes::{self, Walked};
use chain_exec::decisions::{entry_status, phase, status, Work, NATIVE};
use chain_exec::meter::Meter;
use chain_exec::numbers;
use chain_exec::typed::{self, Decision, DecisionPolicy, Entry, Vote, VoteAt, VoteReduce, VoteScan, VoterBudget};
use chain_exec::{ExecError, Fail};
use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, keccak256, B32, ZERO32};
use chain_tx::ids::{self, kind};
use chain_tx::schema::{registry, Ty};
use chain_tx::submission_edit::EDIT_WINDOW_MS;
use chain_tx::wave_ops::{
    BodyField, DecisionConfig, GroupRef, SubmissionCreate, SubmissionEdit, SubmissionWithdraw, VoteRelease, VoteSet,
};
use serde_json::Value as Json;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
/// The reference's T0: a slot start in late November 2026, in ms.
const T0: u64 = 1_795_000_000_000;
const SLOT: u64 = 30_000;
const MAX_VOTE_ABS: i64 = (1 << 53) - 1;
/// Row 7's entry: maxVotesPerVoter and maxActiveEntries.
const LIM: Limits = Limits { max_votes: 256 };
const MAX_ACTIVE: u32 = 1_024;
const BIG: u128 = 1_000_000_000;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-decisions.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

/// The reference's test ids: keccak256 of "rv7 decisions " and a label.
fn id(label: &str) -> B32 {
    keccak256(format!("rv7 decisions {label}").as_bytes())
}

/// 5.4's rule-version-7 prices at the cold read price.
fn work() -> Work {
    Work::at(3_700, 2_400)
}

/// The reference's `config()`: the Main Stage's shape at a day's gap.
fn config() -> DecisionConfig {
    DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_param: ZERO32,
        creditor: ZERO32,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -MAX_VOTE_ABS,
        max_vote: MAX_VOTE_ABS,
        per_entry_cap: 0,
        participation_start: 0,
        participation_end: 0,
        voting_start: 0,
        voting_end: 0,
        first_result: T0 + DAY,
        gaps: vec![DAY],
        rolling: true,
        schedule_end: 0,
        time_lock: HOUR,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: id("template"),
        ballots: 1,
        threshold: 0,
        hold_ms: 0,
        max_winners: 0,
    }
}

/// A leaderboard: RANK with no result time.
fn leaderboard() -> DecisionConfig {
    DecisionConfig { first_result: 0, gaps: vec![], rolling: false, ..config() }
}

/// An APPROVE decision at `threshold`.
fn approving(threshold: i64, max_winners: u32) -> DecisionConfig {
    DecisionConfig { kind: 2, time_lock: 0, threshold, max_winners, ..leaderboard() }
}

/// keccak256 of the CE of the policy's signed fields (1.16).
fn policy_hash(submit: &GroupRef, vote: &GroupRef, cid: &[u8], cfg: &DecisionConfig) -> B32 {
    let r = registry();
    let mut b = Vec::new();
    b.extend(r.encode_vec(&Ty::Struct("GroupRef"), &submit.to_value()).unwrap());
    b.extend(r.encode_vec(&Ty::Struct("GroupRef"), &vote.to_value()).unwrap());
    b.extend(r.encode_vec(&Ty::Bytes(64), &chain_tx::schema::Value::Bytes(cid.to_vec())).unwrap());
    b.extend(r.encode_vec(&Ty::Struct("DecisionConfig"), &cfg.to_value()).unwrap());
    keccak256(&b)
}

/// The answers of other sections a vote reads, fixed for a step.
struct Fixed {
    member: bool,
    credit: u128,
    tdh_stale: bool,
}

impl VoteInputs for Fixed {
    fn member(&mut self, _: &dyn StateView, _: &GroupRef) -> Result<bool, Fail> {
        Ok(self.member)
    }
    fn credit(&mut self, _: &dyn StateView, _: &B32, _: &Decision, _: u128) -> Result<u128, Fail> {
        Ok(self.credit)
    }
    fn tdh_stale(&mut self, _: &dyn StateView) -> Result<bool, Fail> {
        Ok(self.tdh_stale)
    }
}

impl SubmitInputs for Fixed {
    fn wave_open(&mut self, _: &dyn StateView, _: &B32) -> Result<bool, Fail> {
        Ok(true)
    }
    fn member(&mut self, _: &dyn StateView, _: &GroupRef) -> Result<bool, Fail> {
        Ok(self.member)
    }
}

/// The scan's credits by voter; each credit reads two records (a TDH
/// credit's Principal and one wallet), as the reference's vectors price it.
struct Credits(Vec<(B32, u128)>);

impl ScanCredit for Credits {
    fn credit(&mut self, _: &dyn StateView, voter: &B32, _: &B32, _: &Decision, _: u128) -> Result<u128, ExecError> {
        Ok(self.0.iter().find(|(v, _)| v == voter).map_or(0, |(_, c)| *c))
    }
    fn reads(&mut self, _: &dyn StateView, _: &B32, _: &Decision) -> Result<u64, ExecError> {
        Ok(2)
    }
}

/// One step of a log.
#[derive(Debug)]
struct Logged {
    op: String,
    code: u16,
    detail: u32,
    returned: Option<Json>,
    root: String,
    records: u64,
}

/// One tree and its log, from height 100 as the reference's `Run`.
struct Run {
    s: State,
    h: u64,
    log: Vec<Logged>,
}

impl Run {
    fn new() -> Run {
        Run { s: State::new(), h: 100, log: Vec::new() }
    }

    fn block(&mut self) -> u64 {
        self.h += 1;
        self.h
    }

    /// Runs a handler in an overlay; its writes stay when it passes.
    fn step<T>(
        &mut self,
        op: &str,
        ret: impl Fn(&T) -> Option<Json>,
        f: impl FnOnce(&mut dyn StateWrite) -> Result<T, Fail>,
    ) -> Option<T> {
        let mut o = Overlay::new(&self.s);
        let r = f(&mut o);
        let (code, detail, returned, out) = match r {
            Ok(t) => {
                let d = o.into_diff();
                self.s.apply(&d).unwrap();
                (0, 0, ret(&t), Some(t))
            }
            Err(Fail::Rule(rj)) => (rj.code, rj.detail, None, None),
            Err(Fail::Stop(e)) => panic!("{op}: the block stops: {e}"),
        };
        let root = hex(&self.s.roots().0);
        let records = self.s.len().0;
        self.log.push(Logged { op: op.into(), code, detail, returned, root, records });
        out
    }

    /// A step that writes outside the handlers, as the reference's
    /// DECISION_CREATE and DECISION_OPEN stand-ins do here.
    fn record(&mut self, op: &str, returned: Option<Json>) {
        let root = hex(&self.s.roots().0);
        let records = self.s.len().0;
        self.log.push(Logged { op: op.into(), code: 0, detail: 0, returned, root, records });
    }

    fn get<R: typed::Record + Default>(&self, key: &[u8]) -> R {
        typed::get::<R, _>(&self.s, key).unwrap()
    }

    fn decision_of(&self, d: &B32) -> Decision {
        self.get(&keys::decision(d))
    }

    fn entry_of(&self, e: &B32) -> Entry {
        self.get(&keys::entry(e))
    }

    fn budget_of(&self, voter: &B32, d: &B32) -> VoterBudget {
        self.get(&keys::voter_budget(voter, d))
    }

    fn vote_of(&self, voter: &B32, d: &B32, e: &B32) -> Option<Vote> {
        let k = keys::vote(voter, d, e);
        records::exists(&self.s, &k).unwrap().then(|| self.get(&k))
    }

    /// Compares the log with a vector log, step by step.
    fn check(&self, want: &Json, what: &str) {
        let want = want.as_array().unwrap();
        assert_eq!(self.log.len(), want.len(), "{what}: steps");
        for (got, w) in self.log.iter().zip(want) {
            let step = format!("{what} step {} {}", w["step"], w["op"]);
            assert_eq!(got.op, w["op"].as_str().unwrap(), "{step}: op");
            assert_eq!(u64::from(got.code), w["code"].as_u64().unwrap(), "{step}: code");
            assert_eq!(u64::from(got.detail), w["detail"].as_u64().unwrap(), "{step}: detail");
            if let (Some(g), Some(r)) = (&got.returned, w.get("returned")) {
                assert_eq!(g, r, "{step}: returned");
            }
            assert_eq!(got.root, w["appStateRoot"].as_str().unwrap(), "{step}: appStateRoot");
            assert_eq!(got.records, w["records"].as_u64().unwrap(), "{step}: records");
        }
    }
}

fn walked_json(w: &Walked) -> Option<Json> {
    Some(serde_json::json!([w.read, w.released]))
}

/// DECISION_CREATE and DECISION_OPEN as the reference's `_decision` writes
/// them (the polls lane's handlers).
fn decision(run: &mut Run, label: &str, cfg: DecisionConfig) -> B32 {
    let h = run.block();
    let d_id = ids::object_id(&id(&format!("tx {label}")), 0, kind::DECISION);
    let none = GroupRef::default();
    let mut d = Decision {
        wave_id: id("wave"),
        config_version: 1,
        status: status::DRAFT,
        frozen: false,
        origin: NATIVE,
        submit_group: none,
        vote_group: none,
        policy_hash: policy_hash(&none, &none, &[], &cfg),
        next_occurrence: 0,
        next_result_time: cfg.first_result,
        phase: phase::OPEN,
        active_entries: 0,
        designation: 0,
        pause_seq: 0,
        live_pauses: 0,
        left_height: 0,
        ever_main_stage: None,
        config: cfg.clone(),
    };
    typed::put(&mut run.s, &keys::decision(&d_id), &d).unwrap();
    let pol = DecisionPolicy {
        submit_group: none,
        vote_group: none,
        metadata_cid: vec![],
        config: cfg,
        activation_height: h,
    };
    typed::put(&mut run.s, &keys::decision_policy(&d_id, 1), &pol).unwrap();
    numbers::assign(&mut run.s, chain_tx::numbers::KIND_DECISION, &ZERO32, &d_id, h).unwrap();
    run.record(&format!("DECISION_CREATE {label}"), Some(serde_json::json!([hex(&d_id), 1])));
    run.block();
    d.status = status::PUBLISHED;
    d.next_occurrence = 0;
    d.next_result_time = d.config.first_result;
    typed::put(&mut run.s, &keys::decision(&d_id), &d).unwrap();
    run.record(&format!("DECISION_OPEN {label}"), None);
    d_id
}

fn entry(run: &mut Run, d_id: &B32, label: &str, author: &B32, tau: u64) -> B32 {
    let h = run.block();
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend(id(&format!("cid {label}")));
    let o = SubmissionCreate {
        decision_id: *d_id,
        expected_config_version: 1,
        manifest_hash: id(&format!("manifest {label}")),
        content_cid: cid,
    };
    let tx = id(&format!("tx {label}"));
    let ret = |e: &B32| Some(Json::String(hex(e)));
    run.step(&format!("SUBMISSION_CREATE {label}"), ret, |s| {
        let mut f = Fixed { member: true, credit: 0, tdh_stale: false };
        submission::create(s, h, tau, &tx, author, &o, MAX_ACTIVE, &mut f)
    });
    ids::object_id(&tx, 0, kind::ENTRY)
}

/// The reference's `_vote`: VOTE_SET in a block of its own.
#[allow(clippy::too_many_arguments)]
fn vote_full(
    run: &mut Run,
    d_id: &B32,
    e_id: &B32,
    voter: &B32,
    amount: i64,
    tau: u64,
    credit: u128,
    member: bool,
    label: &str,
) -> Option<Walked> {
    let h = run.block();
    let ord = EntryOrdinal::new();
    vote_at(run, &At { height: h, tau, ordinal: &ord }, d_id, e_id, voter, amount, credit, member, label)
}

#[allow(clippy::too_many_arguments)]
fn vote_n(run: &mut Run, d_id: &B32, e_id: &B32, voter: &B32, amount: i64, tau: u64, credit: u128, label: &str) {
    vote_full(run, d_id, e_id, voter, amount, tau, credit, true, label);
}

fn vote_1(run: &mut Run, d_id: &B32, e_id: &B32, voter: &B32, amount: i64, tau: u64) {
    vote_n(run, d_id, e_id, voter, amount, tau, BIG, "");
}

/// VOTE_SET in a given block (several in one block share its ordinal).
#[allow(clippy::too_many_arguments)]
fn vote_at(
    run: &mut Run,
    at: &At<'_>,
    d_id: &B32,
    e_id: &B32,
    voter: &B32,
    amount: i64,
    credit: u128,
    member: bool,
    label: &str,
) -> Option<Walked> {
    let prior = run.vote_of(voter, d_id, e_id).map_or(0, |v| v.updated_height);
    let o = VoteSet {
        decision_id: *d_id,
        expected_config_version: 1,
        entry_id: *e_id,
        amount,
        prior_vote_version: prior,
        budget_scope: 1,
    };
    run.step(&format!("VOTE_SET {label}"), walked_json, |s| {
        let mut f = Fixed { member, credit, tdh_stale: false };
        vote::set(s, at, voter, &o, LIM, &work(), &Meter::unlimited(), &mut f)
    })
}

fn withdraw(run: &mut Run, e_id: &B32, tau: u64, label: &str) {
    let e = run.entry_of(e_id);
    let h = run.block();
    let o = SubmissionWithdraw { entry_id: *e_id, expected_version: e.version };
    run.step(label, |_: &()| None, |s| submission::withdraw(s, h, tau, &e.author, &o));
}

/// An entry leaves ACTIVE outside a handler, as the reference's setups do.
fn leave_direct(run: &mut Run, d_id: &B32, e_id: &B32, status: u8) {
    let h = run.block();
    let mut e = run.entry_of(e_id);
    let mut d = run.decision_of(d_id);
    entry::leave(&mut run.s, h, e_id, &mut e, d_id, &mut d, status).unwrap();
    typed::put(&mut run.s, &keys::entry(e_id), &e).unwrap();
    typed::put(&mut run.s, &keys::decision(d_id), &d).unwrap();
}

/// A scan block, as the reference's `_scan_block`.
fn scan_block(run: &mut Run, tau: u64, credits: &[(B32, u128)], budget: u64) -> scan::Scanned {
    let h = run.block();
    let ord = EntryOrdinal::new();
    let at = At { height: h, tau, ordinal: &ord };
    scan::step(&mut run.s, &at, budget, LIM.max_votes, &work(), &mut Credits(credits.to_vec())).unwrap()
}

fn scan_json(sc: &scan::Scanned) -> Json {
    serde_json::json!([sc.used, sc.units.iter().map(|u| u.name()).collect::<Vec<_>>()])
}

fn start_scan(run: &mut Run) {
    let day = ((T0 + DAY) / DAY) as u32;
    assert!(scan::start(&mut run.s, day, day, true, true).unwrap());
}

#[test]
fn decision_life_up_to_its_count() {
    let v = vectors();
    let want = &v["decisionLife"];
    let mut run = Run::new();
    let cfg = DecisionConfig { winners_per_result: 2, ..config() };
    let d_id = decision(&mut run, "life", cfg);
    assert_eq!(hex(&d_id), want["decisionId"].as_str().unwrap());
    let (a1, a2) = (id("author 1"), id("author 2"));
    let e: Vec<B32> =
        (0..3).map(|i| entry(&mut run, &d_id, &format!("entry {i}"), if i < 2 { &a1 } else { &a2 }, T0 + i)).collect();
    let (v1, v2, v3) = (id("voter 1"), id("voter 2"), id("voter 3"));
    let t = T0 + DAY - 2 * HOUR;
    vote_n(&mut run, &d_id, &e[0], &v1, 500, t, 1_000, "v1 e0");
    vote_n(&mut run, &d_id, &e[1], &v1, 400, t + SLOT, 1_000, "v1 e1");
    vote_n(&mut run, &d_id, &e[1], &v2, 300, t + SLOT, 300, "v2 e1");
    vote_n(&mut run, &d_id, &e[2], &v3, -200, t + 2 * SLOT, 200, "v3 e2");
    vote_n(&mut run, &d_id, &e[2], &v3, 250, t + 3 * SLOT, 200, "v3 over credit 0x2603");
    vote_n(&mut run, &d_id, &e[0], &v1, 700, t + 3 * SLOT, 1_000, "v1 over credit 0x2603");
    vote_n(&mut run, &d_id, &e[0], &v1, 450, t + 4 * SLOT, 700, "v1 lowers while over: passes");
    vote_n(&mut run, &d_id, &e[2], &v2, 1, T0 + DAY + 1, 300, "due: 0x2601");
    let log = want["log"].as_array().unwrap();
    run.check(&Json::Array(log[..run.log.len()].to_vec()), "decisionLife");
    assert_eq!(run.log.len(), 13);
}

#[test]
fn vote_set_codes() {
    let v = vectors();
    for case in v["voteSet"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let mut cfg = config();
        for (k, val) in case["config"].as_object().unwrap() {
            match k.as_str() {
                "minVote" => cfg.min_vote = val.as_i64().unwrap(),
                "maxVote" => cfg.max_vote = val.as_i64().unwrap(),
                "perEntryCap" => cfg.per_entry_cap = val.as_u64().unwrap(),
                "votingStart" => cfg.voting_start = val.as_u64().unwrap(),
                "creditScope" => cfg.credit_scope = val.as_u64().unwrap() as u8,
                other => panic!("{name}: config {other}"),
            }
        }
        let mut run = Run::new();
        let d_id = decision(&mut run, name, cfg);
        let e_id = entry(&mut run, &d_id, name, &id("ca"), T0);
        let b = &case["body"];
        assert_eq!(hex(&d_id), b["decisionId"].as_str().unwrap(), "{name}");
        assert_eq!(hex(&e_id), b["entryId"].as_str().unwrap(), "{name}");
        let o = VoteSet {
            decision_id: d_id,
            expected_config_version: 1,
            entry_id: e_id,
            amount: b["amount"].as_i64().unwrap(),
            prior_vote_version: b["priorVoteVersion"].as_u64().unwrap(),
            budget_scope: b["budgetScope"].as_u64().unwrap() as u8,
        };
        let h = run.block();
        let ord = EntryOrdinal::new();
        let at = At { height: h, tau: T0 + HOUR, ordinal: &ord };
        let mut f = Fixed {
            member: case["member"].as_bool().unwrap(),
            credit: u128::from(case["credit"].as_u64().unwrap()),
            tdh_stale: case["tdhStale"].as_bool().unwrap(),
        };
        let voter = id("cv");
        let got =
            run.step(name, walked_json, |s| vote::set(s, &at, &voter, &o, LIM, &work(), &Meter::unlimited(), &mut f));
        let l = run.log.last().unwrap();
        assert_eq!(u64::from(l.code), case["code"].as_u64().unwrap(), "{name}: code");
        assert_eq!(u64::from(l.detail), case["detail"].as_u64().unwrap(), "{name}: detail");
        assert_eq!(got.is_some(), l.code == 0);
    }
}

#[test]
fn a_walk_of_256_fits_max_tx_work() {
    let v = vectors();
    let want = &v["voteWalk"];
    let mut run = Run::new();
    let d_id = decision(&mut run, "walk256", config());
    let ents: Vec<B32> =
        (0..257).map(|i| entry(&mut run, &d_id, &format!("w{i}"), &id(&format!("wa{i}")), T0)).collect();
    let voter = id("walker");
    for (i, e) in ents.iter().take(256).enumerate() {
        vote_1(&mut run, &d_id, e, &voter, 1, T0 + HOUR + i as u64);
    }
    for e in ents.iter().take(256) {
        leave_direct(&mut run, &d_id, e, entry_status::WITHDRAWN);
    }
    let h = run.block();
    let ord = EntryOrdinal::new();
    let at = At { height: h, tau: T0 + 3 * HOUR, ordinal: &ord };
    let o = VoteSet {
        decision_id: d_id,
        expected_config_version: 1,
        entry_id: ents[256],
        amount: 1,
        prior_vote_version: 0,
        budget_scope: 1,
    };
    let m = Meter::unlimited();
    let mut f = Fixed { member: true, credit: BIG, tdh_stale: false };
    let w = run.step("walks 256", walked_json, |s| vote::set(s, &at, &voter, &o, LIM, &work(), &m, &mut f)).unwrap();
    assert_eq!((u64::from(w.read), u64::from(w.released)), (u(&want["walked"]), u(&want["released"])));
    // The walk's work as the handler charged it, with the base, the vote
    // group's isMember at its worst (68 reads, P61 1.15) and an approval:
    // the vector's bound.
    let base = 103_800 + 68 * 3_700 + 18_500;
    assert_eq!(base + m.op_work(), u(&want["opWorkAtMost"]));
}

fn u(v: &Json) -> u64 {
    v.as_u64().unwrap()
}

#[test]
fn a_bounded_walk_over_300_votes() {
    let v = vectors();
    let want = v["voteWalkBounded"].as_array().unwrap();
    let mut run = Run::new();
    let d_id = decision(&mut run, "bounded", config());
    let voter = id("many");
    let ents: Vec<B32> =
        (0..301).map(|i| entry(&mut run, &d_id, &format!("b{i}"), &id(&format!("ba{i}")), T0)).collect();
    let hb = run.block();
    let mut b = votes::budget_create(&mut run.s, hb, &voter, &d_id).unwrap();
    for (i, e_id) in ents.iter().take(300).enumerate() {
        let h = run.block();
        let ord = EntryOrdinal::new();
        let at = At { height: h, tau: T0 + HOUR, ordinal: &ord };
        let mut e = run.entry_of(e_id);
        let d = run.decision_of(&d_id);
        entry::change(&mut run.s, &at, e_id, &mut e, &d, 1).unwrap();
        typed::put(&mut run.s, &keys::entry(e_id), &e).unwrap();
        typed::put(
            &mut run.s,
            &keys::vote(&voter, &d_id, e_id),
            &Vote { value: 1, updated_height: h, index: i as u32 },
        )
        .unwrap();
        typed::put(&mut run.s, &keys::vote_at(&voter, &d_id, i as u32), &VoteAt { entry_id: *e_id }).unwrap();
    }
    b.spent = 300;
    b.active_votes = 300;
    b.peak = 1;
    typed::put(&mut run.s, &keys::voter_budget(&voter, &d_id), &b).unwrap();
    for e_id in ents.iter().take(300).step_by(2) {
        leave_direct(&mut run, &d_id, e_id, entry_status::WITHDRAWN);
    }
    for (k, w) in want.iter().enumerate() {
        let credit = u128::from(u(&w["credit"]));
        let before = run.budget_of(&voter, &d_id);
        let got = vote_full(
            &mut run,
            &d_id,
            &ents[300],
            &voter,
            k as i64 + 1,
            T0 + 3 * HOUR + k as u64 * SLOT,
            credit,
            true,
            &format!("walk {k}"),
        )
        .unwrap();
        let after = run.budget_of(&voter, &d_id);
        let l = run.log.last().unwrap();
        assert_eq!(u64::from(l.code), u(&w["code"]), "walk {k}");
        assert_eq!(serde_json::json!([got.read, got.released]), w["walkedReleased"], "walk {k}");
        assert_eq!(u64::from(before.active_votes), u(&w["activeVotesBefore"]), "walk {k}");
        assert_eq!(u64::from(after.active_votes), u(&w["activeVotesAfter"]), "walk {k}");
        assert_eq!(after.spent, u(&w["spentAfter"]), "walk {k}");
        assert_eq!(after.walked_height != before.walked_height, w["walkedHeightMoved"].as_bool().unwrap(), "walk {k}");
        assert_eq!(l.root, w["appStateRoot"].as_str().unwrap(), "walk {k}");
    }
}

#[test]
fn history_is_pruned_and_kept_only_where_counted() {
    let v = vectors();
    let want = &v["historyPrune"];
    let mut run = Run::new();
    let l = 10 * SLOT;
    let cfg = DecisionConfig { first_result: T0 + HOUR, gaps: vec![HOUR], time_lock: l, ..config() };
    let d_id = decision(&mut run, "prune", cfg);
    let e_id = entry(&mut run, &d_id, "pruned", &id("pa"), T0);
    let mut counts = Vec::new();
    for i in 0..40u64 {
        let tau = T0 + HOUR - 40 * SLOT + i * SLOT;
        vote_1(&mut run, &d_id, &e_id, &id("pv"), 10 + i as i64, tau);
        let e = run.entry_of(&e_id);
        counts.push(u64::from(e.history_next - e.history_first));
    }
    let retained: Vec<u64> = want["retained"].as_array().unwrap().iter().map(u).collect();
    assert_eq!(counts, retained);
    assert!(counts.iter().all(|c| *c <= u(&want["bound"])));
    for (name, cfg) in [("leaderboard", leaderboard()), ("approve", approving(1_000_000_000, 0))] {
        let d2 = decision(&mut run, &format!("prune {name}"), cfg);
        let e2 = entry(&mut run, &d2, &format!("pruned {name}"), &id(&format!("pa {name}")), T0);
        for i in 0..40u64 {
            vote_1(&mut run, &d2, &e2, &id(&format!("pv {name}")), 10 + i as i64, T0 + HOUR + i * SLOT);
            let e = run.entry_of(&e2);
            assert_eq!(e.history_next, e.history_first, "{name}: no history");
        }
        let w = &want["notCounted"][name];
        assert_eq!(run.entry_of(&e2).total, i128::from(w["total"].as_i64().unwrap()), "{name}");
        assert_eq!(hex(&run.s.roots().0), w["appStateRoot"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn a_walk_moves_the_vote_it_then_changes() {
    let v = vectors();
    let mut run = Run::new();
    let d_id = decision(&mut run, "index", config());
    let ents: Vec<B32> =
        (0..3).map(|i| entry(&mut run, &d_id, &format!("ix{i}"), &id(&format!("ixa{i}")), T0)).collect();
    let voter = id("ix voter");
    for (i, e) in ents.iter().enumerate() {
        vote_1(&mut run, &d_id, e, &voter, 10 + i as i64, T0 + HOUR + i as u64 * SLOT);
    }
    withdraw(&mut run, &ents[1], T0 + 2 * HOUR, "SUBMISSION_WITHDRAW the middle entry");
    let label = "does not fit at credit 30 without the walk, which moves the vote to place 1; then changes it";
    vote_n(&mut run, &d_id, &ents[2], &voter, 20, T0 + 3 * HOUR, 30, label);
    let vt = run.vote_of(&voter, &d_id, &ents[2]).unwrap();
    assert_eq!(vt.index, 1);
    vote_1_labeled(&mut run, &d_id, &ents[2], &voter, 0, T0 + 4 * HOUR, "removed from place 1");
    assert_eq!(run.budget_of(&voter, &d_id).active_votes, 1);
    run.check(&v["edges"]["voteIndexAfterWalk"]["log"], "voteIndexAfterWalk");
}

fn vote_1_labeled(run: &mut Run, d_id: &B32, e_id: &B32, voter: &B32, amount: i64, tau: u64, label: &str) {
    vote_n(run, d_id, e_id, voter, amount, tau, BIG, label);
}

#[test]
fn over_credit_a_vote_lowers_but_never_flips() {
    let v = vectors();
    let mut run = Run::new();
    let d_id = decision(&mut run, "toward zero", config());
    let e = entry(&mut run, &d_id, "tz", &id("tza"), T0);
    let voter = id("tz voter");
    vote_n(&mut run, &d_id, &e, &voter, 1_000, T0 + HOUR, 1_000, "");
    vote_n(&mut run, &d_id, &e, &voter, -1_000, T0 + 2 * HOUR, 0, "flip over credit: 0x2603");
    vote_n(&mut run, &d_id, &e, &voter, 400, T0 + 3 * HOUR, 0, "lower over credit");
    run.check(&v["edges"]["towardZero"]["log"], "towardZero");
}

#[test]
fn outside_the_vote_group_a_vote_only_lowers() {
    let v = vectors();
    let mut run = Run::new();
    let d_id = decision(&mut run, "outside", config());
    let e = entry(&mut run, &d_id, "out", &id("outa"), T0);
    let voter = id("out voter");
    vote_1(&mut run, &d_id, &e, &voter, 50, T0 + HOUR);
    vote_full(&mut run, &d_id, &e, &voter, 60, T0 + 2 * HOUR, BIG, false, "raise outside the group: 0x260A");
    vote_full(&mut run, &d_id, &e, &voter, 20, T0 + 3 * HOUR, BIG, false, "lower outside the group");
    vote_full(&mut run, &d_id, &e, &voter, 0, T0 + 4 * HOUR, BIG, false, "remove outside the group");
    run.check(&v["edges2"]["towardZeroOutside"]["log"], "towardZeroOutside");
}

#[test]
fn an_entry_leaving_during_phase_1_is_walked_next() {
    let v = vectors();
    let want = &v["edges2"]["phase1Race"];
    let mut run = Run::new();
    let cfg = DecisionConfig { first_result: T0 + 10 * DAY, ..config() };
    let d_id = decision(&mut run, "race", cfg);
    let ents: Vec<B32> = (0..6).map(|i| entry(&mut run, &d_id, &format!("r{i}"), &id(&format!("ra{i}")), T0)).collect();
    let voter = id("race voter");
    for e in &ents {
        vote_1(&mut run, &d_id, e, &voter, 20, T0 + HOUR);
    }
    withdraw(&mut run, &ents[0], T0 + 2 * HOUR, "SUBMISSION_WITHDRAW");
    start_scan(&mut run);
    let credits = [(voter, 100u128)];
    let tau = T0 + DAY + SLOT;
    let w = work();
    let first = scan_block(&mut run, tau, &credits, w.scan_check + 7_400 + 2 * (w.scan_step + w.walk_read));
    withdraw(&mut run, &ents[5], tau + 1, "SUBMISSION_WITHDRAW behind phase 1");
    let second = scan_block(&mut run, tau + SLOT, &credits, 2_000_000);
    assert_eq!(serde_json::json!([scan_json(&first), scan_json(&second)]), want["scan"]);
    let b = run.budget_of(&voter, &d_id);
    assert!(run.decision_of(&d_id).left_height >= b.walked_height);
    vote_n(&mut run, &d_id, &ents[1], &voter, 30, tau + 2 * SLOT, 100, "walks the vote left behind, then fits");
    run.check(&want["log"], "phase1Race");
}

#[test]
fn a_voter_above_the_walk_is_walked_by_the_scan() {
    let v = vectors();
    let want = &v["edges2"]["manyVotes"];
    let mut run = Run::new();
    let cfg = DecisionConfig { first_result: T0 + 10 * DAY, ..config() };
    let d_id = decision(&mut run, "many", cfg);
    let voter = id("many voter");
    let ents: Vec<B32> =
        (0..300).map(|i| entry(&mut run, &d_id, &format!("m{i}"), &id(&format!("ma{i}")), T0)).collect();
    let hb = run.block();
    let mut b = votes::budget_create(&mut run.s, hb, &voter, &d_id).unwrap();
    for (i, e_id) in ents.iter().enumerate() {
        let h = run.block();
        let ord = EntryOrdinal::new();
        let at = At { height: h, tau: T0 + HOUR, ordinal: &ord };
        let mut e = run.entry_of(e_id);
        let d = run.decision_of(&d_id);
        entry::change(&mut run.s, &at, e_id, &mut e, &d, 1).unwrap();
        typed::put(&mut run.s, &keys::entry(e_id), &e).unwrap();
        typed::put(
            &mut run.s,
            &keys::vote(&voter, &d_id, e_id),
            &Vote { value: 1, updated_height: h, index: i as u32 },
        )
        .unwrap();
        typed::put(&mut run.s, &keys::vote_at(&voter, &d_id, i as u32), &VoteAt { entry_id: *e_id }).unwrap();
    }
    b.spent = 300;
    b.active_votes = 300;
    b.peak = 1;
    typed::put(&mut run.s, &keys::voter_budget(&voter, &d_id), &b).unwrap();
    for e_id in ents.iter().take(40) {
        withdraw(&mut run, e_id, T0 + 2 * HOUR, "SUBMISSION_WITHDRAW");
    }
    let take = vote_n_ret(&mut run, &d_id, &ents[3], &voter, 0, T0 + 3 * HOUR, "take-back below the walk's reach");
    assert_eq!(serde_json::json!([take.read, take.released]), want["takeBack"]["returned"]);
    let l = run.log.last().unwrap();
    assert_eq!(l.root, want["takeBack"]["appStateRoot"].as_str().unwrap(), "take-back root");
    assert_eq!(l.records, u(&want["takeBack"]["records"]));
    assert!(run.vote_of(&voter, &d_id, &ents[3]).is_none());
    start_scan(&mut run);
    let credits = [(voter, 1_000_000u128)];
    let mut units: Vec<&str> =
        scan_block(&mut run, T0 + DAY + SLOT, &credits, 2_000_000).units.iter().map(|u| u.name()).collect();
    while records::exists(&run.s, &keys::vote_reduce()).unwrap() {
        let more = scan_block(&mut run, T0 + DAY + 2 * SLOT, &credits, 2_000_000);
        units.extend(more.units.iter().map(|u| u.name()));
    }
    let want_units: Vec<&str> = want["scanUnits"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    assert_eq!(units, want_units);
    let b = run.budget_of(&voter, &d_id);
    let a = &want["after"];
    assert_eq!(
        (b.spent, u64::from(b.active_votes), b.walked_height, u64::from(b.scan_index), b.peak),
        (u(&a["spent"]), u(&a["activeVotes"]), u(&a["walkedHeight"]), u(&a["scanIndex"]), u(&a["peak"]))
    );
    assert_eq!(hex(&run.s.roots().0), want["appStateRoot"].as_str().unwrap());
}

fn vote_n_ret(run: &mut Run, d_id: &B32, e_id: &B32, voter: &B32, amount: i64, tau: u64, label: &str) -> Walked {
    vote_full(run, d_id, e_id, voter, amount, tau, BIG, true, label).unwrap()
}

#[test]
fn a_withdrawal_in_phase_2_cuts_no_deeper_and_an_emptied_budget_pays_its_leaving() {
    let v = vectors();
    // scanEndEmpty: three voters at 5 each, credit 0: each is cut to 0 and
    // its budget, emptied, leaves VoterAt.
    let mut run = Run::new();
    let cfg = DecisionConfig { first_result: T0 + 10 * DAY, ..config() };
    let d_id = decision(&mut run, "empty", cfg.clone());
    let e = entry(&mut run, &d_id, "emp", &id("empa"), T0);
    let voters: Vec<B32> = (0..3).map(|i| id(&format!("empty voter {i}"))).collect();
    for vv in &voters {
        vote_1(&mut run, &d_id, &e, vv, 5, T0 + HOUR);
    }
    start_scan(&mut run);
    let mut prices = Vec::new();
    loop {
        run.block();
        let ord = EntryOrdinal::new();
        let at = At { height: run.h, tau: T0 + DAY + SLOT, ordinal: &ord };
        let price = scan::unit_price(&run.s, &work(), &mut Credits(vec![])).unwrap();
        let sc = scan::step(&mut run.s, &at, 1, LIM.max_votes, &work(), &mut Credits(vec![])).unwrap();
        let Some(first) = sc.units.first() else { break };
        prices.push(serde_json::json!([first.name(), price]));
    }
    assert_eq!(Json::Array(prices), v["edges2"]["scanEndEmpty"]["units"]);
    assert_eq!(typed::get::<VoteScan, _>(&run.s, &keys::vote_scan()).unwrap().voters, 0);
    // phase2Release.
    let want = &v["edges2"]["phase2Release"];
    let mut run = Run::new();
    let d_id = decision(&mut run, "phase2", cfg);
    let ea = entry(&mut run, &d_id, "p2a", &id("p2aa"), T0);
    let eb = entry(&mut run, &d_id, "p2b", &id("p2ba"), T0);
    let voter = id("p2 voter");
    vote_1(&mut run, &d_id, &ea, &voter, 100, T0 + HOUR);
    vote_1(&mut run, &d_id, &eb, &voter, 100, T0 + HOUR);
    start_scan(&mut run);
    let credits = [(voter, 50u128)];
    let first = scan_block(&mut run, T0 + DAY + SLOT, &credits, 1);
    assert_eq!(typed::get::<VoteReduce, _>(&run.s, &keys::vote_reduce()).unwrap().den, 200);
    withdraw(&mut run, &eb, T0 + DAY + SLOT + 1, "SUBMISSION_WITHDRAW in phase 2");
    let second = scan_block(&mut run, T0 + DAY + 2 * SLOT, &credits, 2_000_000);
    assert_eq!(serde_json::json!([scan_json(&first), scan_json(&second)]), want["scan"]);
    assert_eq!(run.vote_of(&voter, &d_id, &ea).unwrap().value, want["voteAfter"].as_i64().unwrap());
    assert_eq!(hex(&run.s.roots().0), want["appStateRoot"].as_str().unwrap());
}

#[test]
fn the_vote_scan_over_three_budgets() {
    let v = vectors();
    let want = &v["voteScan"];
    let mut run = Run::new();
    let cfg = DecisionConfig { first_result: T0 + 10 * DAY, ..config() };
    let d_id = decision(&mut run, "scan", cfg);
    let ents: Vec<B32> = (0..4).map(|i| entry(&mut run, &d_id, &format!("s{i}"), &id(&format!("sa{i}")), T0)).collect();
    let (within, over, stale) = (id("within"), id("over"), id("stale"));
    vote_1(&mut run, &d_id, &ents[0], &within, 100, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[0], &over, 50, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[1], &over, -50, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[2], &over, 3, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[3], &stale, 40, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[1], &stale, 60, T0 + HOUR);
    run.check(&want["setup"], "voteScan setup");
    leave_direct(&mut run, &d_id, &ents[3], entry_status::WITHDRAWN);
    let credits = [(within, 100u128), (over, 99), (stale, 50)];
    start_scan(&mut run);
    let mut tau = T0 + DAY;
    let steps = want["steps"].as_array().unwrap();
    for (k, w) in steps.iter().enumerate() {
        tau += SLOT;
        let sc = scan_block(&mut run, tau, &credits, 60_000);
        assert_eq!(scan_json(&sc), serde_json::json!([w["used"], w["units"]]), "scan step {k}");
        let vs = typed::get::<VoteScan, _>(&run.s, &keys::vote_scan()).unwrap();
        let ws = &w["scan"];
        assert_eq!(
            (vs.voters, vs.scan_day, vs.scanning, vs.scan_next, vs.finished_day),
            (
                u(&ws["voters"]) as u32,
                u(&ws["scanDay"]) as u32,
                u(&ws["scanning"]) as u8,
                u(&ws["scanNext"]) as u32,
                u(&ws["finishedDay"]) as u32
            ),
            "scan step {k}: VoteScan"
        );
        assert_eq!(hex(&run.s.roots().0), w["appStateRoot"].as_str().unwrap(), "scan step {k}: root");
        if sc.units.is_empty() {
            assert_eq!(k + 1, steps.len());
        }
    }
    let after: Vec<i64> = ents[..3].iter().map(|e| run.vote_of(&over, &d_id, e).map_or(0, |x| x.value)).collect();
    let want_after: Vec<i64> = want["overAfter"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
    assert_eq!(after, want_after);
}

#[test]
fn approve_decisions_approve_at_the_threshold() {
    let v = vectors();
    let want = &v["approve"];
    let mut run = Run::new();
    let d_id = decision(&mut run, "approve", approving(10, 2));
    let ents: Vec<B32> =
        (0..3).map(|i| entry(&mut run, &d_id, &format!("ap{i}"), &id(&format!("apa{i}")), T0)).collect();
    let (v1, v2) = (id("ap voter 1"), id("ap voter 2"));
    let t = T0 + HOUR;
    vote_1_labeled(&mut run, &d_id, &ents[0], &v1, 6, t, "6: below");
    vote_1_labeled(&mut run, &d_id, &ents[0], &v2, 4, t + SLOT, "10: approved");
    vote_1_labeled(&mut run, &d_id, &ents[1], &v1, 12, t + SLOT, "12: approved, +1 ms");
    vote_1_labeled(&mut run, &d_id, &ents[2], &v2, 20, t + 2 * SLOT, "ended: 0x2606");
    // SETTLEMENT_REQUEST on the ENDED decision, run here: 0x2606.
    settle(&mut run, &d_id, 10, t + 3 * SLOT, "ended, so refused: 0x2606");
    let log = want["log"].as_array().unwrap();
    run.check(&Json::Array(log[..run.log.len()].to_vec()), "approve");
    // The step after is WAVE_PAUSE_SET, the polls lane's handler
    // (spec_results replays the pauses): its code and detail are the ENDED
    // decision's 0x2606, field 1, and it writes nothing.
    let rest = &log[run.log.len()..];
    assert_eq!(rest.len(), 1);
    for w in rest {
        assert!(w["op"].as_str().unwrap().starts_with("WAVE_PAUSE_SET"), "{}", w["op"]);
        let code = (w["code"].as_u64().unwrap(), w["detail"].as_u64().unwrap());
        assert_eq!(code, (u64::from(chain_tx::codes::DECISION_NOT_OPEN), 1 << 16));
        assert_eq!(w["appStateRoot"], log[run.log.len() - 1]["appStateRoot"]);
        assert_eq!(w["records"], log[run.log.len() - 1]["records"]);
    }
    let d = run.decision_of(&d_id);
    assert_eq!((d.status, d.next_occurrence), (status::ENDED, 2));
}

#[test]
fn vote_release_walks_any_voter() {
    // VOTE_RELEASE of a voter with nothing to release fails 0x100C; with a
    // budget gone 0x1002, field 2; and while a reduction of the voter runs
    // 0x261C.
    let mut run = Run::new();
    let d_id = decision(&mut run, "release", config());
    let ents: Vec<B32> =
        (0..2).map(|i| entry(&mut run, &d_id, &format!("rl{i}"), &id(&format!("rla{i}")), T0)).collect();
    let voter = id("rl voter");
    vote_1(&mut run, &d_id, &ents[0], &voter, 5, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[1], &voter, 7, T0 + HOUR);
    let release = |run: &mut Run, voter: &B32| {
        let h = run.block();
        let o = VoteRelease { decision_id: d_id, voter: *voter };
        run.step("VOTE_RELEASE", walked_json, |s| vote::release(s, h, &o, LIM, &work(), &Meter::unlimited()));
        let l = run.log.last().unwrap();
        (l.code, l.detail)
    };
    assert_eq!(release(&mut run, &voter), (chain_tx::codes::NO_CHANGE, 0));
    withdraw(&mut run, &ents[0], T0 + 2 * HOUR, "SUBMISSION_WITHDRAW");
    let red = VoteReduce { voter, decision_id: d_id, phase: 1, next: 1, num: 1, den: 2, start_height: 1 };
    let mut held = run.s.copy_full();
    typed::put(&mut held, &keys::vote_reduce(), &red).unwrap();
    let mut other = Run { s: held, h: run.h, log: Vec::new() };
    assert_eq!(release(&mut other, &voter), (chain_tx::codes::VOTES_REDUCING, 0));
    assert_eq!(release(&mut run, &voter), (0, 0));
    let b = run.budget_of(&voter, &d_id);
    assert_eq!((b.spent, b.active_votes), (7, 1));
    assert_eq!(release(&mut run, &id("nobody")), (chain_tx::codes::NOT_FOUND, 2 << 16));
}

#[test]
fn the_scan_and_walk_prices_are_5_4s() {
    let v = vectors();
    let sys = &v["rv7Prices"]["system"];
    let w = work();
    assert_eq!(w.scan_check, u(&sys["scanCheck"]));
    assert_eq!(w.scan_leave, u(&sys["scanLeave"]));
    assert_eq!(w.walk_read, u(&sys["scanKept"]));
    assert_eq!(w.walk_read + w.release_more, u(&sys["scanRelease"]));
    assert_eq!(w.scan_cut, u(&sys["scanCut"]));
    assert_eq!(w.scan_cut_to_zero, u(&sys["scanCutToZero"]));
    // 5.4's text: a vote its share leaves unchanged 11,600; a reduction's
    // end that deletes an empty budget 7,400; every reduction step's three
    // reads 11,100; an approval 18,500.
    assert_eq!((w.scan_unchanged, w.scan_end_empty, w.scan_step, w.approval), (11_600, 7_400, 11_100, 18_500));
    // 3.2's commit part of the scan: its densest unit, a cut to 0, writes 8
    // records; 1 + budget / unit units a block, and 3 records shared.
    assert_eq!((1 + 2_000_000 / w.scan_cut_to_zero) * 8 + 3, u(&v["rv7Prices"]["voteScanCommitPart"]));
}

/// The records' invariants after any mix of votes, withdrawals, releases
/// and scan blocks: each voter's list and `spent`, the scan's list, each
/// ACTIVE entry's total and the decision's list of ACTIVE entries.
fn check_invariants(run: &Run, d_id: &B32, voters: &[B32], ents: &[B32]) {
    let d = run.decision_of(d_id);
    let mut listed = Vec::new();
    for i in 0..d.active_entries {
        let at: chain_exec::typed::DecisionEntryAt = run.get(&keys::decision_entry_at(d_id, i));
        let e = run.entry_of(&at.entry_id);
        assert_eq!((e.status, e.list_index), (entry_status::ACTIVE, i), "DecisionEntryAt {i}");
        listed.push(at.entry_id);
    }
    assert!(!records::exists(&run.s, &keys::decision_entry_at(d_id, d.active_entries)).unwrap());
    assert_eq!(chain_exec::decisions::read::active_entries(&run.s, d_id).unwrap(), listed);
    for e_id in ents {
        let e = run.entry_of(e_id);
        assert_eq!(e.status == entry_status::ACTIVE, listed.contains(e_id), "an entry is listed when ACTIVE");
        if e.status == entry_status::ACTIVE {
            let sum: i128 = voters.iter().filter_map(|v| run.vote_of(v, d_id, e_id)).map(|v| i128::from(v.value)).sum();
            assert_eq!(e.total, sum, "an ACTIVE entry's total is its votes' sum");
        }
    }
    let sc = typed::get::<VoteScan, _>(&run.s, &keys::vote_scan()).unwrap();
    let mut on_list = 0;
    for v in voters {
        let bk = keys::voter_budget(v, d_id);
        let mut held = Vec::new();
        for e_id in ents {
            if let Some(x) = run.vote_of(v, d_id, e_id) {
                held.push((x, *e_id));
            }
        }
        if !records::exists(&run.s, &bk).unwrap() {
            assert!(held.is_empty(), "votes without a budget");
            continue;
        }
        let b = run.budget_of(v, d_id);
        // A reduction may empty a budget; its end deletes it.
        let reducing = records::exists(&run.s, &keys::vote_reduce()).unwrap()
            && typed::get::<VoteReduce, _>(&run.s, &keys::vote_reduce()).unwrap().voter == *v;
        assert!(b.active_votes > 0 || reducing, "an empty budget is deleted");
        assert_eq!(b.active_votes as usize, held.len(), "activeVotes");
        let spent: u64 = held.iter().map(|(x, _)| x.value.unsigned_abs()).sum();
        assert_eq!(b.spent, spent, "spent is the votes' sizes");
        assert!(held.iter().all(|(x, _)| x.value != 0 && x.value.unsigned_abs() <= b.peak));
        for (x, e_id) in &held {
            let at: VoteAt = run.get(&keys::vote_at(v, d_id, x.index));
            assert_eq!(at.entry_id, *e_id, "VoteAt and Vote.index agree");
        }
        assert!(!records::exists(&run.s, &keys::vote_at(v, d_id, b.active_votes)).unwrap());
        let mut rows = held.clone();
        rows.sort_by_key(|(x, _)| x.index);
        let read: Vec<(B32, i64)> = chain_exec::decisions::read::votes_of(&run.s, v, d_id)
            .unwrap()
            .iter()
            .map(|r| (r.entry_id, r.value))
            .collect();
        assert_eq!(read, rows.iter().map(|(x, e)| (*e, x.value)).collect::<Vec<_>>(), "votes_of reads VoteAt in order");
        if b.scan_index != chain_exec::decisions::NO_INDEX {
            on_list += 1;
            let at: chain_exec::typed::VoterAt = run.get(&keys::voter_at(b.scan_index));
            assert_eq!((at.voter, at.decision_id), (*v, *d_id), "VoterAt and scanIndex agree");
        }
    }
    assert_eq!(sc.voters, on_list, "VoterAt holds every listed budget");
    assert_eq!(chain_exec::decisions::read::budgets(&run.s).unwrap().len(), on_list as usize);
    assert!(sc.scan_next <= sc.voters, "the scan's cursor stays on the list");
}

#[test]
fn invariants_hold_under_random_votes_withdrawals_releases_and_scans() {
    let mut seed: u64 = 0x6529_0007;
    let mut next = |m: u64| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) % m
    };
    for round in 0..12 {
        let mut run = Run::new();
        let scope = if round % 3 == 2 { 2 } else { 1 };
        let cfg = DecisionConfig {
            first_result: T0 + 300 * DAY,
            credit_scope: scope,
            max_entries_per_author: 255,
            ..config()
        };
        let d_id = decision(&mut run, &format!("random {round}"), cfg);
        let ents: Vec<B32> =
            (0..6).map(|i| entry(&mut run, &d_id, &format!("rnd {round} {i}"), &id(&format!("ra {i}")), T0)).collect();
        let voters: Vec<B32> = (0..4).map(|i| id(&format!("rv {round} {i}"))).collect();
        let mut tau = T0 + HOUR;
        let mut day = ((T0 + DAY) / DAY) as u32;
        for _ in 0..160 {
            tau += SLOT;
            match next(10) {
                0..=5 => {
                    let v = voters[next(4) as usize];
                    let e = ents[next(6) as usize];
                    let amount = next(41) as i64 - 20;
                    let prior = run.vote_of(&v, &d_id, &e).map_or(0, |x| x.updated_height);
                    let o = VoteSet {
                        decision_id: d_id,
                        expected_config_version: 1,
                        entry_id: e,
                        amount,
                        prior_vote_version: prior,
                        budget_scope: scope,
                    };
                    let h = run.block();
                    let ord = EntryOrdinal::new();
                    let at = At { height: h, tau, ordinal: &ord };
                    let credit = u128::from(next(120));
                    run.step("VOTE_SET", walked_json, |s| {
                        let mut f = Fixed { member: true, credit, tdh_stale: false };
                        vote::set(s, &at, &v, &o, Limits { max_votes: 3 }, &work(), &Meter::unlimited(), &mut f)
                    });
                }
                6 => {
                    let e = ents[next(6) as usize];
                    let en = run.entry_of(&e);
                    let h = run.block();
                    let o = SubmissionWithdraw { entry_id: e, expected_version: en.version };
                    run.step("SUBMISSION_WITHDRAW", |_: &()| None, |s| submission::withdraw(s, h, tau, &en.author, &o));
                }
                7 => {
                    let v = voters[next(4) as usize];
                    let h = run.block();
                    let o = VoteRelease { decision_id: d_id, voter: v };
                    run.step("VOTE_RELEASE", walked_json, |s| {
                        vote::release(s, h, &o, Limits { max_votes: 3 }, &work(), &Meter::unlimited())
                    });
                }
                _ => {
                    day += 1;
                    let _ = scan::start(&mut run.s, day, day, true, true).unwrap();
                    let credits: Vec<(B32, u128)> = voters.iter().map(|v| (*v, u128::from(next(60)))).collect();
                    let budget = 20_000 + next(200_000);
                    scan_block(&mut run, tau, &credits, budget);
                }
            }
            check_invariants(&run, &d_id, &voters, &ents);
        }
    }
}

#[test]
fn rule_version_7_prices_and_admission() {
    use chain_exec::work::{admission_op_work_stored, base_op_work_in, Stored};
    use chain_tx::ops::Op;
    use chain_tx::wave_ops as wo;
    let v = vectors();
    let rules = chain_tx::rules::Rules::row7_preview([0; 32]);
    let ops = &v["rv7Prices"]["ops"];
    let none = Stored::default();
    let full = Stored { active_votes: 256, live_pauses: 16 };
    let cases: Vec<(&str, Op, Stored)> = vec![
        ("DECISION_CREATE", Op::DecisionCreate(Box::default()), none),
        ("DECISION_OPEN", Op::DecisionOpen(wo::DecisionOpen::default()), none),
        ("DECISION_ARCHIVE", Op::DecisionArchive(wo::DecisionArchive::default()), none),
        ("WAVE_PAUSE_SET", Op::WavePauseSet(wo::WavePauseSet::default()), full),
        ("WAVE_PAUSE_REMOVE", Op::WavePauseRemove(wo::WavePauseRemove::default()), full),
        ("SUBMISSION_CREATE", Op::SubmissionCreate(wo::SubmissionCreate::default()), none),
        ("SUBMISSION_WITHDRAW", Op::SubmissionWithdraw(wo::SubmissionWithdraw::default()), none),
        ("VOTE_SET", Op::VoteSet(wo::VoteSet::default()), none),
        ("VOTE_RELEASE", Op::VoteRelease(wo::VoteRelease::default()), none),
        ("SETTLEMENT_REQUEST", Op::SettlementRequest(wo::SettlementRequest::default()), full),
        ("POLL_CREATE", Op::PollCreate(wo::PollCreate::default()), none),
        ("POLL_BALLOT_SET", Op::PollBallotSet(wo::PollBallotSet::default()), none),
    ];
    for (name, op, stored) in &cases {
        let w = &ops[*name];
        assert_eq!(base_op_work_in(op.code(), &rules), Some(u(&w["opWork"])), "{name}: opWork");
        assert_eq!(admission_op_work_stored(op, &rules, stored), Some(u(&w["admission"])), "{name}: admission");
    }
    let at256 = Stored { active_votes: 256, live_pauses: 0 };
    let vs = Op::VoteSet(wo::VoteSet::default());
    let vote_at256 = u(&ops["VOTE_SET"]["admissionAt256"]);
    assert_eq!(admission_op_work_stored(&vs, &rules, &at256), Some(vote_at256), "5,621,900");
    // A voter above maxVotesPerVoter (the import's 449) is counted at 256.
    let at449 = Stored { active_votes: 449, live_pauses: 0 };
    assert_eq!(admission_op_work_stored(&vs, &rules, &at449), Some(vote_at256));
    let vr = Op::VoteRelease(wo::VoteRelease::default());
    assert_eq!(admission_op_work_stored(&vr, &rules, &at256), Some(u(&ops["VOTE_RELEASE"]["admissionAt256"])));
    // SETTLEMENT_REQUEST at the most entries a transaction scores (27) and
    // 16 live pauses.
    let most = u16::try_from(u(&v["rv7Prices"]["maxEntriesPerSettlement"])).unwrap();
    assert_eq!(most, 27, "admissionAt27 is at maxEntriesPerSettlement");
    let sr = Op::SettlementRequest(wo::SettlementRequest { max_entries: most, ..Default::default() });
    let at16 = Stored { active_votes: 0, live_pauses: 16 };
    assert_eq!(
        admission_op_work_stored(&sr, &rules, &at16),
        Some(u(&ops["SETTLEMENT_REQUEST"]["admissionAt27"])),
        "5,651,900"
    );
    // Without state, the bound counts the most a body allows.
    assert_eq!(chain_exec::work::admission_op_work(&vs, &rules), Some(vote_at256));
}

#[test]
fn step_6_of_the_entries_and_votes() {
    use chain_tx::ops::Op;
    use chain_tx::wave_ops as wo;
    let v = vectors();
    let rules = chain_tx::rules::Rules::row7_preview([0; 32]);
    let b32 = |x: &Json| chain_tx::hash::unhex32(x.as_str().unwrap()).unwrap();
    let mut seen = 0;
    // A case with a body passes; each case after it changes that body.
    let mut bodies = std::collections::BTreeMap::new();
    for case in v["rv7DecisionOps"].as_array().unwrap() {
        let name = case["op"].as_str().unwrap();
        if let Some(b) = case.get("body") {
            bodies.insert(name, b.clone());
        }
        let mut body = bodies[name].clone();
        if let Some(change) = case.get("change") {
            for (k, x) in change.as_object().unwrap() {
                body[k] = x.clone();
            }
        }
        let op = match name {
            "SUBMISSION_CREATE" => Op::SubmissionCreate(wo::SubmissionCreate {
                decision_id: b32(&body["decisionId"]),
                expected_config_version: u(&body["expectedConfigVersion"]) as u32,
                manifest_hash: b32(&body["manifestHash"]),
                content_cid: chain_tx::hash::unhex(body["contentCid"].as_str().unwrap()).unwrap(),
            }),
            "SUBMISSION_WITHDRAW" => Op::SubmissionWithdraw(wo::SubmissionWithdraw {
                entry_id: b32(&body["entryId"]),
                expected_version: u(&body["expectedVersion"]) as u32,
            }),
            "VOTE_SET" => Op::VoteSet(wo::VoteSet {
                decision_id: b32(&body["decisionId"]),
                expected_config_version: u(&body["expectedConfigVersion"]) as u32,
                entry_id: b32(&body["entryId"]),
                amount: body["amount"].as_i64().unwrap(),
                prior_vote_version: u(&body["priorVoteVersion"]),
                budget_scope: u(&body["budgetScope"]) as u8,
            }),
            "VOTE_RELEASE" => {
                Op::VoteRelease(wo::VoteRelease { decision_id: b32(&body["decisionId"]), voter: b32(&body["voter"]) })
            }
            _ => continue,
        };
        let h = chain_tx::header::TxHeader::default();
        let got = op.check(&h, &rules).err().map_or((0, 0), |r| (r.code, r.detail));
        assert_eq!(
            (u64::from(got.0), u64::from(got.1)),
            (u(&case["code"]), u(&case["detail"])),
            "{name} {:?}",
            case.get("change")
        );
        seen += 1;
    }
    assert_eq!(seen, 10, "four bodies that pass and six faults");
}

/// A(x) from an entry's history (1.16): the newest record at or before x,
/// its integral plus its total since; 0 before the first.
fn a_at(run: &Run, e_id: &B32, x: u64) -> i128 {
    let e = run.entry_of(e_id);
    let mut a = 0;
    for seq in e.history_first..e.history_next {
        let r: chain_exec::typed::EntryHistory = run.get(&keys::entry_history(e_id, seq));
        if r.t <= x {
            a = r.integral_at + r.total_after * i128::from(x - r.t);
        }
    }
    a
}

/// An entry's score at D with time lock L, as the count reads it from the
/// history at or before D.
fn score_at(run: &Run, e_id: &B32, d: u64, l: u64) -> i128 {
    (a_at(run, e_id, d) - a_at(run, e_id, d - l)).div_euclid(i128::from(l))
}

#[test]
fn a_due_decisions_over_credit_voter_is_cut_and_its_count_reads_the_history_at_d() {
    // R1 (22 Nov): the scan checks and cuts a due decision's budgets as
    // any other's. The cut lands after D, so the count of D reads the
    // scores the votes gave at D.
    let mut run = Run::new();
    let d_id = decision(&mut run, "due cut", config());
    let ents: Vec<B32> =
        (0..2).map(|i| entry(&mut run, &d_id, &format!("dc{i}"), &id(&format!("dca{i}")), T0)).collect();
    let (v, w) = (id("dc over"), id("dc within"));
    vote_1(&mut run, &d_id, &ents[0], &v, 60, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[1], &v, -40, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[1], &w, 30, T0 + 2 * HOUR);
    let at_d = T0 + DAY;
    let before: Vec<i128> = ents.iter().map(|e| score_at(&run, e, at_d, HOUR)).collect();
    assert_eq!(before, vec![60, -10]);
    start_scan(&mut run);
    let tau = at_d + SLOT;
    assert!(chain_exec::decisions::due(&run.decision_of(&d_id), tau), "due at the scan");
    let sc = scan_block(&mut run, tau, &[(v, 50), (w, 1_000)], 2_000_000);
    let names: Vec<&str> = sc.units.iter().map(|u| u.name()).collect();
    assert_eq!(names, vec!["checked", "reduce", "cut", "cut", "end"]);
    // v's 100 spent against a credit of 50: each vote by half.
    let vals: Vec<i64> = ents.iter().map(|e| run.vote_of(&v, &d_id, e).unwrap().value).collect();
    assert_eq!(vals, vec![30, -20]);
    assert_eq!((run.entry_of(&ents[0]).total, run.entry_of(&ents[1]).total), (30, 10));
    // The count of D reads the history at or before D: the same scores.
    let after: Vec<i128> = ents.iter().map(|e| score_at(&run, e, at_d, HOUR)).collect();
    assert_eq!(after, before);
    let sc = typed::get::<VoteScan, _>(&run.s, &keys::vote_scan()).unwrap();
    assert_eq!((sc.scanning, sc.finished_day), (0, ((T0 + DAY) / DAY) as u32));
}

#[test]
fn a_reduction_running_when_its_decision_becomes_due_continues() {
    // R1: a reduction no longer ends when its decision falls due.
    let mut run = Run::new();
    let cfg = DecisionConfig { first_result: T0 + DAY + 2 * SLOT, ..config() };
    let d_id = decision(&mut run, "due mid", cfg);
    let ents: Vec<B32> =
        (0..2).map(|i| entry(&mut run, &d_id, &format!("dm{i}"), &id(&format!("dma{i}")), T0)).collect();
    let v = id("dm voter");
    vote_1(&mut run, &d_id, &ents[0], &v, 80, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[1], &v, 20, T0 + HOUR);
    start_scan(&mut run);
    // Before D: the check starts the reduction, and the budget ends there.
    let first = scan_block(&mut run, T0 + DAY + SLOT, &[(v, 50)], 1);
    assert_eq!(first.units, vec![scan::Unit::Reduce]);
    // From D the decision is due; the reduction goes on and cuts.
    let tau = T0 + DAY + 3 * SLOT;
    assert!(chain_exec::decisions::due(&run.decision_of(&d_id), tau));
    let second = scan_block(&mut run, tau, &[(v, 50)], 2_000_000);
    let names: Vec<&str> = second.units.iter().map(|u| u.name()).collect();
    assert_eq!(names, vec!["cut", "cut", "end"]);
    let vals: Vec<i64> = ents.iter().map(|e| run.vote_of(&v, &d_id, e).unwrap().value).collect();
    assert_eq!(vals, vec![40, 10]);
    assert_eq!(run.budget_of(&v, &d_id).spent, 50);
}

#[test]
fn the_scan_finishes_only_once_no_reduction_runs() {
    // R1: the finish (finishedDay, the cursors back to 0) waits for the
    // reduction the last check started.
    let mut run = Run::new();
    let cfg = DecisionConfig { first_result: T0 + 10 * DAY, ..config() };
    let d_id = decision(&mut run, "finish", cfg);
    let ents: Vec<B32> =
        (0..2).map(|i| entry(&mut run, &d_id, &format!("fw{i}"), &id(&format!("fwa{i}")), T0)).collect();
    let v = id("fw voter");
    vote_1(&mut run, &d_id, &ents[0], &v, 30, T0 + HOUR);
    vote_1(&mut run, &d_id, &ents[1], &v, 30, T0 + HOUR);
    start_scan(&mut run);
    let day = ((T0 + DAY) / DAY) as u32;
    let scan_of = |run: &Run| typed::get::<VoteScan, _>(&run.s, &keys::vote_scan()).unwrap();
    let reducing = |run: &Run| records::exists(&run.s, &keys::vote_reduce()).unwrap();
    // One unit a block: the check at scanNext 1 starts a reduction and
    // leaves scanNext 0.
    let mut tau = T0 + DAY + SLOT;
    assert_eq!(scan_block(&mut run, tau, &[(v, 20)], 1).units, vec![scan::Unit::Reduce]);
    let mut blocks = 0;
    while reducing(&run) {
        let sc = scan_of(&run);
        assert_eq!((sc.scanning, sc.scan_next, sc.finished_day), (1, 0, 0), "no finish while a reduction runs");
        tau += SLOT;
        scan_block(&mut run, tau, &[(v, 20)], 1);
        blocks += 1;
    }
    assert_eq!(blocks, 3, "two cuts and the end, one a block");
    let sc = scan_of(&run);
    assert_eq!((sc.scanning, sc.finished_day), (1, 0), "the end ran; the finish is the next block's");
    scan_block(&mut run, tau + SLOT, &[(v, 20)], 1);
    let sc = scan_of(&run);
    assert_eq!((sc.scanning, sc.scan_next, sc.finished_day), (0, 0, day));
    assert_eq!(run.budget_of(&v, &d_id).spent, 20);
}

/// SETTLEMENT_REQUEST by anyone for decision `d_id`'s next result, at
/// heights from `h` and time `tau`, until the count closes: its Result and
/// the Decision after it.
fn count_all(run: &mut Run, d_id: &B32, h: u64, tau: u64) -> (chain_exec::typed::ResultRecord, Decision) {
    let rules = chain_tx::rules::Rules::row7_preview(ids::NETWORK_ID_VALIDATOR_2);
    let prices = chain_exec::decisions::count::CountPrices::of(rules.prices());
    let d = run.decision_of(d_id);
    let o = chain_tx::wave_ops::SettlementRequest { decision_id: *d_id, occurrence: d.next_occurrence, max_entries: 2 };
    let mut closed = false;
    for i in 0..4 {
        let s = &mut run.s;
        let step =
            chain_exec::handlers::settlement::count_request(s, &Meter::unlimited(), &prices, h + i, tau, &o).unwrap();
        if step.closed {
            closed = true;
            break;
        }
    }
    assert!(closed, "the count closes in four transactions");
    (run.get(&keys::result(d_id, d.next_result_time)), run.decision_of(d_id))
}

#[test]
fn a_due_decision_the_scan_cut_counts_as_if_uncut() {
    // R1 across both halves (the integration's merge): the vote scan cuts a
    // due decision's over-credit voter after D, then SETTLEMENT_REQUEST
    // counts D. The Result and the Decision after it equal those of the
    // same chain with no scan, though the cut, had it come before D, would
    // put e2 ahead of e1.
    let build = || {
        let mut run = Run::new();
        let cfg = DecisionConfig { winners_per_result: 2, ..config() };
        let d_id = decision(&mut run, "r1 count", cfg);
        let ents: Vec<B32> =
            (0..3).map(|i| entry(&mut run, &d_id, &format!("rc{i}"), &id(&format!("rca{i}")), T0)).collect();
        let (v, w) = (id("rc over"), id("rc within"));
        vote_1(&mut run, &d_id, &ents[0], &v, 60, T0 + HOUR);
        vote_1(&mut run, &d_id, &ents[1], &v, 50, T0 + HOUR);
        vote_1(&mut run, &d_id, &ents[1], &w, 30, T0 + 2 * HOUR);
        vote_1(&mut run, &d_id, &ents[2], &w, 70, T0 + 2 * HOUR);
        (run, d_id, ents, v, w)
    };
    let at_d = T0 + DAY;
    let (mut cut, d_id, ents, v, w) = build();
    let (mut plain, ..) = build();
    start_scan(&mut cut);
    let tau = at_d + SLOT;
    assert!(chain_exec::decisions::due(&cut.decision_of(&d_id), tau), "due at the scan");
    let sc = scan_block(&mut cut, tau, &[(v, 50), (w, 1_000)], 2_000_000);
    assert!(sc.units.iter().any(|u| u.name() == "cut"), "the scan cuts v's votes: {:?}", scan_json(&sc));
    let after: Vec<i64> = ents[..2].iter().map(|e| cut.vote_of(&v, &d_id, e).unwrap().value).collect();
    assert!(after[0] < 60 && after[1] < 50, "{after:?}");
    // Cut before D, e1 would hold 30 plus v's cut 50, below e2's 70.
    assert!(cut.entry_of(&ents[1]).total < cut.entry_of(&ents[2]).total);
    let (r_cut, d_cut) = count_all(&mut cut, &d_id, 900, at_d + 2 * SLOT);
    let (r_plain, d_plain) = count_all(&mut plain, &d_id, 900, at_d + 2 * SLOT);
    assert_eq!(r_cut, r_plain);
    assert_eq!(d_cut, d_plain);
    let won: Vec<(B32, i64, i64)> =
        r_cut.winners.iter().map(|x| (x.entry_id, i64::from(x.rank), x.score as i64)).collect();
    assert_eq!(won, vec![(ents[1], 1, 80), (ents[2], 2, 70)]);
    for (e, rank) in [(ents[1], 1), (ents[2], 2)] {
        let (a, b) = (cut.entry_of(&e), plain.entry_of(&e));
        assert_eq!((a.status, a.rank, a.result_time), (b.status, b.rank, b.result_time));
        assert_eq!((a.status, u64::from(a.rank), a.result_time), (entry_status::WINNER, rank, at_d));
    }
}

/// SETTLEMENT_REQUEST for decision `d_id`'s next result in a block of its
/// own at `tau`, as the reference's `_settle`.
fn settle(run: &mut Run, d_id: &B32, n: u16, tau: u64, label: &str) {
    let rules = chain_tx::rules::Rules::row7_preview(ids::NETWORK_ID_VALIDATOR_2);
    let prices = chain_exec::decisions::count::CountPrices::of(rules.prices());
    let h = run.block();
    let d = run.decision_of(d_id);
    let o = chain_tx::wave_ops::SettlementRequest { decision_id: *d_id, occurrence: d.next_occurrence, max_entries: n };
    run.step(
        &format!("SETTLEMENT_REQUEST {label}"),
        |_| None,
        |s| chain_exec::handlers::settlement::count_request(s, &Meter::unlimited(), &prices, h, tau, &o),
    );
}

/// A Result as the reference's `jsonable` writes it.
fn result_json(r: &chain_exec::typed::ResultRecord) -> Json {
    let winners: Vec<Json> = r
        .winners
        .iter()
        .map(|w| {
            serde_json::json!({
                "entryId": hex(&w.entry_id),
                "rank": w.rank,
                "score": i64::try_from(w.score).unwrap(),
                "lastIncreaseTime": w.last_increase_time,
                "lastIncreaseHeight": w.last_increase_height,
                "lastIncreaseIndex": w.last_increase_index,
            })
        })
        .collect();
    serde_json::json!({
        "occurrence": r.occurrence,
        "status": r.status,
        "pauseId": r.pause_id,
        "winners": winners,
        "outcomeHash": hex(&r.outcome_hash),
        "settledHeight": r.settled_height,
        "stage": r.stage,
        "next": r.next,
        "origin": r.origin,
    })
}

/// `got` holds every field `want` names, with the same value (the
/// reference's `_strip` leaves settledHeight out).
fn holds(got: &Json, want: &Json, what: &str) {
    match (got, want) {
        (Json::Object(g), Json::Object(w)) => {
            for (k, x) in w {
                holds(g.get(k).unwrap_or_else(|| panic!("{what}: no {k}")), x, &format!("{what}.{k}"));
            }
        }
        (Json::Array(g), Json::Array(w)) => {
            assert_eq!(g.len(), w.len(), "{what}: length");
            for (i, (a, b)) in g.iter().zip(w).enumerate() {
                holds(a, b, &format!("{what}[{i}]"));
            }
        }
        _ => assert_eq!(got, want, "{what}"),
    }
}

/// `edges.atD` (vectors_decisions.py): with timeLock 0, two changes in the
/// slot before D keep the record the count reads, a vote at exactly D is
/// refused 0x2601 RESULT_PENDING, and the count runs in the block at D.
#[test]
fn edges_at_d() {
    let v = vectors();
    let want = &v["edges"]["atD"];
    let mut run = Run::new();
    let at_d = T0 + DAY;
    let d_id = decision(&mut run, "at D", DecisionConfig { time_lock: 0, ..config() });
    let lead = entry(&mut run, &d_id, "lead", &id("la"), T0);
    let other = entry(&mut run, &d_id, "other", &id("oa"), T0);
    vote_1(&mut run, &d_id, &lead, &id("lv"), 15, T0 + HOUR);
    vote_1(&mut run, &d_id, &other, &id("ov"), 1, T0 + HOUR);
    let h = run.block();
    let ord = EntryOrdinal::new();
    let before = At { height: h, tau: at_d - SLOT, ordinal: &ord };
    vote_at(&mut run, &before, &d_id, &lead, &id("x1"), 1, BIG, true, "the slot before D");
    vote_at(&mut run, &before, &d_id, &lead, &id("x2"), 1, BIG, true, "the slot before D, again");
    let h = run.block();
    let ord = EntryOrdinal::new();
    let at = At { height: h, tau: at_d, ordinal: &ord };
    assert!(vote_at(&mut run, &at, &d_id, &other, &id("x3"), 100, BIG, true, "at D: 0x2601").is_none());
    settle(&mut run, &d_id, 10, at_d, "count at D");
    run.check(&want["log"], "atD");
    let r: chain_exec::typed::ResultRecord = run.get(&keys::result(&d_id, at_d));
    assert_eq!((r.winners[0].entry_id, r.winners[0].score), (lead, 17));
    holds(&result_json(&r), &want["result"], "atD result");
}

/// `dueScan.continuesPastD`: a reduction begun before D, its budget ending
/// mid-way (`stopsAtD`) or run on after D (`continues`), each scan block's
/// units and work, the log through the count, and the two counts' Results
/// alike but for the height each closed at.
#[test]
fn due_scan_continues_past_d() {
    let v = vectors();
    let want = &v["dueScan"]["continuesPastD"];
    let at_d = T0 + DAY;
    let cfg =
        DecisionConfig { first_result: at_d, gaps: vec![DAY], time_lock: HOUR, winners_per_result: 3, ..config() };
    let w = work();
    let mut results = Vec::new();
    for (name, after) in [("stopsAtD", false), ("continues", true)] {
        let mut run = Run::new();
        let d_id = decision(&mut run, "due scan", cfg.clone());
        let ents: Vec<B32> =
            (0..3).map(|i| entry(&mut run, &d_id, &format!("ds{i}"), &id(&format!("dsa{i}")), T0)).collect();
        let (v1, v2) = (id("ds voter 1"), id("ds voter 2"));
        vote_1(&mut run, &d_id, &ents[0], &v1, 100, at_d - 2 * HOUR);
        vote_1(&mut run, &d_id, &ents[1], &v1, -30, at_d - 2 * HOUR);
        vote_1(&mut run, &d_id, &ents[1], &v2, 50, at_d - 90 * 60_000);
        vote_1(&mut run, &d_id, &ents[2], &v2, 60, at_d - 30 * 60_000);
        start_scan(&mut run);
        let credits = [(v1, 10), (v2, 1_000_000_000)];
        let budget = 2 * (w.scan_check + 7_400) + w.scan_step + w.scan_cut;
        let mut steps = vec![scan_json(&scan_block(&mut run, at_d - 10 * SLOT, &credits, budget))];
        let red: VoteReduce = run.get(&keys::vote_reduce());
        assert_eq!((red.voter, red.next), (v1, 1), "{name}: the reduction runs on v1 from its second vote");
        if after {
            steps.push(scan_json(&scan_block(&mut run, at_d + SLOT, &credits, 2_000_000)));
            assert!(!records::exists(&run.s, &keys::vote_reduce()).unwrap(), "{name}");
            assert_eq!(run.vote_of(&v1, &d_id, &ents[0]).unwrap().value, 7, "{name}");
        }
        assert_eq!(Json::Array(steps), want[name]["scan"], "{name}: the scan blocks");
        settle(&mut run, &d_id, 10, at_d + 2 * SLOT, &format!("the count, {name}"));
        run.check(&want[name]["log"], name);
        let r: chain_exec::typed::ResultRecord = run.get(&keys::result(&d_id, at_d));
        let mut got = result_json(&r);
        got.as_object_mut().unwrap().remove("settledHeight");
        holds(&got, &want[name]["result"], name);
        results.push(got);
    }
    assert_eq!(results[0], results[1], "the cuts after D leave the count alone");
}

/// `dueScan.finishWaits`: one budget over three votes, one unit a block;
/// the check takes scanNext to 0 and starts a reduction, and the scan
/// stays open (scanning 1) until the reduction ends, then finishes; each
/// block's units, cursors and reduction, and the tree's root after.
#[test]
fn due_scan_finish_waits() {
    let v = vectors();
    let want = &v["dueScan"]["finishWaits"];
    let mut run = Run::new();
    let d_id = decision(&mut run, "finish", DecisionConfig { first_result: T0 + 10 * DAY, ..config() });
    let ents: Vec<B32> =
        (0..3).map(|i| entry(&mut run, &d_id, &format!("fw{i}"), &id(&format!("fwa{i}")), T0)).collect();
    let voter = id("fw voter");
    for e in &ents {
        vote_1(&mut run, &d_id, e, &voter, 10, T0 + HOUR);
    }
    start_scan(&mut run);
    let mut seen = Vec::new();
    for k in 0..8 {
        let sc = scan_block(&mut run, T0 + DAY + k * SLOT, &[(voter, 6)], 1);
        let vs: VoteScan = run.get(&keys::vote_scan());
        seen.push(serde_json::json!({
            "units": sc.units.iter().map(|u| u.name()).collect::<Vec<_>>(),
            "scanning": vs.scanning,
            "scanNext": vs.scan_next,
            "reduction": records::exists(&run.s, &keys::vote_reduce()).unwrap(),
        }));
        if vs.scanning == 0 {
            break;
        }
    }
    assert_eq!(Json::Array(seen), want["blocks"]);
    assert_eq!(hex(&run.s.roots().0), want["appStateRoot"].as_str().unwrap());
}

/// VOTE_SET's check 15 is exact (`check15Exact`, judge 7): with maxVoteAbs
/// 2^54 - 1, a voter holding 1,024 imported votes at that size has spent
/// 2^64 - 1,024; a new vote of 2^54 - 1 makes the need 2^64 + 2^54 - 1,025,
/// past a credit of 2^64 - 1, and is refused 0x2603 field 4 (a uint64 sum
/// would wrap and pass). The budget is set as the import leaves it, with
/// no walk (walkedHeight at or after the decision's leftHeight).
#[test]
fn check_15_compares_the_exact_need() {
    let v = vectors();
    let want = &v["check15Exact"];
    let m = want["maxVoteAbs"].as_i64().unwrap();
    assert_eq!(m, (1 << 54) - 1);
    let mut run = Run::new();
    let d_id = decision(&mut run, "check 15", DecisionConfig { min_vote: -m, max_vote: m, ..config() });
    let e_id = entry(&mut run, &d_id, "check 15", &id("c15 author"), T0);
    let voter = id("c15 voter");
    let spent = 1_024 * m as u64;
    assert_eq!(u128::from(spent), u128::from(want["spent"].as_u64().unwrap()));
    let b = VoterBudget { spent, active_votes: 1_024, walked_height: run.h, scan_index: 0, peak: m as u64 };
    typed::put(&mut run.s, &keys::voter_budget(&voter, &d_id), &b).unwrap();
    let credit = u128::from(u64::MAX);
    assert!(vote_full(&mut run, &d_id, &e_id, &voter, m, T0 + HOUR, credit, true, "past 2^64: refused by check 15")
        .is_none());
    run.check(&want["log"], "check15Exact");
    assert_eq!(u128::from(spent) + m as u128, u128::from(spent) + u128::from(want["amount"].as_u64().unwrap()));
}

/// `rv12VoteTakeBack`'s handler and approve logs (P61 1.16 and 5.4, rule
/// version 12; the reference): the handler, which no rule version
/// changes, in one tree. A voter holds 248 votes in a decision, 247 of them
/// on entries that left. A vote of 0 on its ACTIVE vote, with no credit and
/// outside the vote group, walks nothing and writes the entry's history; on
/// a stale vote it releases that vote alone; a new vote of 1 that fits its
/// credit only after the walk still walks. Then, in an APPROVE decision of
/// threshold 1, -5 and +3 leave the entry at -2, and taking the -5 back
/// lifts it to 3, which approves it and writes its Result.
#[test]
fn a_vote_of_0_walks_nothing_and_can_approve_its_entry() {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-rv12-take-back.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let v = &v["rv12VoteTakeBack"];
    let want = &v["handler"];
    let mut run = Run::new();
    let d_id = decision(&mut run, "take back", config());
    assert_eq!(hex(&d_id), want["decisionId"].as_str().unwrap());
    let ents: Vec<B32> =
        (0..249).map(|i| entry(&mut run, &d_id, &format!("tb{i}"), &id(&format!("tba{i}")), T0)).collect();
    let voter = id("taker");
    let hb = run.block();
    let mut b = votes::budget_create(&mut run.s, hb, &voter, &d_id).unwrap();
    for (i, e_id) in ents.iter().take(248).enumerate() {
        let h = run.block();
        let ord = EntryOrdinal::new();
        let at = At { height: h, tau: T0 + HOUR, ordinal: &ord };
        let mut e = run.entry_of(e_id);
        let d = run.decision_of(&d_id);
        entry::change(&mut run.s, &at, e_id, &mut e, &d, 1).unwrap();
        typed::put(&mut run.s, &keys::entry(e_id), &e).unwrap();
        typed::put(
            &mut run.s,
            &keys::vote(&voter, &d_id, e_id),
            &Vote { value: 1, updated_height: h, index: i as u32 },
        )
        .unwrap();
        typed::put(&mut run.s, &keys::vote_at(&voter, &d_id, i as u32), &VoteAt { entry_id: *e_id }).unwrap();
    }
    assert_eq!(u(&want["storedVotes"]), 248);
    b.spent = 248;
    b.active_votes = 248;
    b.peak = 1;
    typed::put(&mut run.s, &keys::voter_budget(&voter, &d_id), &b).unwrap();
    assert_eq!(u(&want["staleVotes"]), 247);
    for e_id in ents.iter().take(247) {
        leave_direct(&mut run, &d_id, e_id, entry_status::WITHDRAWN);
    }
    assert!(run.decision_of(&d_id).left_height >= run.budget_of(&voter, &d_id).walked_height, "a walk could run");
    let takes: [(usize, i64, u128, bool, &str); 3] = [
        (247, 0, 0, false, "amount 0 on its ACTIVE vote, no credit, outside the vote group"),
        (100, 0, 0, false, "amount 0 on a stale vote: the take-back"),
        (248, 1, 1, true, "a new vote of 1 that fits its credit only after the walk"),
    ];
    let steps = want["steps"].as_array().unwrap();
    assert_eq!(steps.len(), takes.len());
    for (k, (&(e, amount, credit, member, label), w)) in takes.iter().zip(steps).enumerate() {
        assert_eq!(w["op"].as_str().unwrap(), label);
        assert_eq!((w["amount"].as_i64().unwrap(), u128::from(u(&w["credit"]))), (amount, credit), "{label}");
        assert_eq!(w["member"].as_bool().unwrap(), member, "{label}");
        let before = run.budget_of(&voter, &d_id);
        let e0 = run.entry_of(&ents[e]);
        let tau = T0 + 3 * HOUR + k as u64 * SLOT;
        let got = vote_full(&mut run, &d_id, &ents[e], &voter, amount, tau, credit, member, label);
        let after = run.budget_of(&voter, &d_id);
        let e1 = run.entry_of(&ents[e]);
        let l = run.log.last().unwrap();
        assert_eq!(u64::from(l.code), u(&w["code"]), "{label}");
        let walked = got.map(|g| serde_json::json!([g.read, g.released]));
        assert_eq!(walked.as_ref(), Some(&w["walkedReleased"]), "{label}");
        assert_eq!(u64::from(before.active_votes), u(&w["activeVotesBefore"]), "{label}");
        assert_eq!(u64::from(after.active_votes), u(&w["activeVotesAfter"]), "{label}");
        assert_eq!(u64::from(e1.history_next - e0.history_next), u(&w["historyWritten"]), "{label}");
        assert_eq!(l.root, w["appStateRoot"].as_str().unwrap(), "{label}");
    }
    // The APPROVE decision, in the same tree.
    let want = &v["approve"];
    let a_id = decision(&mut run, "take back approve", approving(1, 1));
    assert_eq!(hex(&a_id), want["decisionId"].as_str().unwrap());
    let e_id = entry(&mut run, &a_id, "tb approve", &id("tb approve author"), T0);
    let t = T0 + 4 * HOUR;
    let minus = id("tb minus");
    vote_1_labeled(&mut run, &a_id, &e_id, &minus, -5, t, "-5");
    vote_1_labeled(&mut run, &a_id, &e_id, &id("tb plus"), 3, t, "+3: -2, below 1");
    assert_eq!(run.entry_of(&e_id).total, i128::from(want["totalBefore"].as_i64().unwrap()));
    let label = "amount 0 in place of -5: lifts it to 3 and approves it";
    vote_1_labeled(&mut run, &a_id, &e_id, &minus, 0, t + SLOT, label);
    // The tree's last three steps, numbered from 0 over its whole log.
    let log = want["log"].as_array().unwrap();
    let n = run.log.len();
    assert_eq!(log.len(), 3);
    assert_eq!(u(&log[0]["step"]), (n - 3) as u64);
    for (got, w) in run.log[n - 3..].iter().zip(log) {
        let step = format!("approve step {} {}", w["step"], w["op"]);
        assert_eq!(got.op, w["op"].as_str().unwrap(), "{step}: op");
        assert_eq!((u64::from(got.code), u64::from(got.detail)), (u(&w["code"]), u(&w["detail"])), "{step}");
        assert_eq!(got.returned.as_ref(), Some(&w["returned"]), "{step}: returned");
        assert_eq!(got.root, w["appStateRoot"].as_str().unwrap(), "{step}: appStateRoot");
        assert_eq!(got.records, u(&w["records"]), "{step}: records");
    }
    let r: chain_exec::typed::ResultRecord = run.get(&keys::result(&a_id, t + SLOT));
    holds(&result_json(&r), &want["result"], "the Result");
    assert_eq!(r.winners.first().map(|w| w.entry_id), Some(e_id));
}

// ----------------------------------- rule version 17's submission edits

/// The reference's MIN.
const MIN: u64 = 60_000;

/// `submissionEdit`,
/// from chain-tx's extract.
fn edit_vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-submission-edit.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    v["submissionEdit"].clone()
}

/// What SUBMISSION_EDIT reads of other sections, fixed for a step: the
/// wave's OPEN test and `isMember(submitGroup, p)`.
struct EditInputs {
    member: bool,
    wave_open: bool,
}

impl SubmitInputs for EditInputs {
    fn wave_open(&mut self, _: &dyn StateView, _: &B32) -> Result<bool, Fail> {
        Ok(self.wave_open)
    }
    fn member(&mut self, _: &dyn StateView, _: &GroupRef) -> Result<bool, Fail> {
        Ok(self.member)
    }
}

/// The reference's `_edit_body`.
fn edit_body(e_id: &B32, version: u32, label: &str) -> SubmissionEdit {
    SubmissionEdit {
        entry_id: *e_id,
        expected_version: version,
        manifest_hash: id(&format!("manifest {label}")),
        content_cid: [&[0x01, 0x55, 0x12, 0x20][..], &id(&format!("cid {label}"))].concat(),
    }
}

/// The reference's `_edit`: SUBMISSION_EDIT of `e_id` in a block of its
/// own. Returns the id the edit makes when it lands.
#[allow(clippy::too_many_arguments)]
fn edit_entry(
    run: &mut Run,
    e_id: &B32,
    version: u32,
    label: &str,
    p: &B32,
    tau: u64,
    member: bool,
    open: bool,
) -> B32 {
    let h = run.block();
    let tx = id(&format!("tx edit {label}"));
    let o = edit_body(e_id, version, label);
    let ret = |e: &B32| Some(Json::String(hex(e)));
    run.step(&format!("SUBMISSION_EDIT {label}"), ret, |s| {
        submission::edit(s, h, tau, &tx, p, &o, &mut EditInputs { member, wave_open: open })
    });
    ids::object_id(&tx, 0, kind::ENTRY)
}

/// DECISION_ARCHIVE as the reference's `decision_archive` writes it (the
/// polls handler; the reference's tree holds no Wave): the Decision
/// ARCHIVED, SETTLING when it was due, its `leftHeight` the block's.
fn archive(run: &mut Run, d_id: &B32, tau: u64) {
    let h = run.block();
    let mut d = run.decision_of(d_id);
    let was_due = d.status == status::PUBLISHED && chain_exec::decisions::due(&d, tau);
    d.status = status::ARCHIVED;
    d.phase = if was_due { phase::SETTLING } else { phase::OPEN };
    d.left_height = h;
    typed::put(&mut run.s, &keys::decision(d_id), &d).unwrap();
    run.record("DECISION_ARCHIVE", Some(serde_json::json!(-1)));
}

/// What replaced `e_id`: it, then each entry an EntryEditedTo names, one
/// read a step, to the latest version, which has none.
fn edited_to(run: &Run, e_id: &B32) -> Vec<B32> {
    let mut chain = vec![*e_id];
    loop {
        let k = keys::entry_edited_to(chain.last().unwrap());
        if !records::exists(&run.s, &k).unwrap() {
            return chain;
        }
        let r: chain_exec::typed::EntryEditedTo = run.get(&k);
        chain.push(r.next);
    }
}

/// `submissionEdit.checks` and `editChain.latestLeftActive`: each handler
/// check in order on
/// one tree, with its code and detail; the first edit at 5 minutes and its
/// records, EntryEditedTo among them, and its new state's 769 bytes (the
/// `price` group's); the old entry again (0x2609); a second edit at the
/// window's last millisecond, counted from the first submission; one at 15
/// minutes (0x261E, field 1); another author's entry, and the latest
/// version's withdrawal after the window, whose swap gives the place the
/// three versions held to the other author's entry. EntryEditedTo still
/// leads from the first version to the third, three reads.
#[test]
fn submission_edit_checks_records_and_the_edit_chain() {
    let v = edit_vectors();
    let want = &v["checks"];
    let mut run = Run::new();
    let (a, b) = (id("edit author a"), id("edit author b"));
    let cfg = DecisionConfig { winners_per_result: 3, ..config() };
    let d_id = decision(&mut run, "edit checks", cfg.clone());
    assert_eq!(hex(&d_id), want["decisionId"].as_str().unwrap());
    let ea = entry(&mut run, &d_id, "edit a", &a, T0);
    assert_eq!(hex(&ea), want["entry"].as_str().unwrap());
    let ew = entry(&mut run, &d_id, "edit withdrawn", &a, T0);
    withdraw(&mut run, &ew, T0 + 1, "SUBMISSION_WITHDRAW");
    let gone = decision(&mut run, "edit archived", cfg);
    let eg = entry(&mut run, &gone, "edit in archived", &a, T0);
    archive(&mut run, &gone, T0 + MIN);
    let due_cfg = DecisionConfig { first_result: T0 + 10 * MIN, gaps: vec![DAY], ..config() };
    let soon = decision(&mut run, "edit due", due_cfg);
    let es = entry(&mut run, &soon, "edit due", &a, T0);
    let short_cfg = DecisionConfig { participation_end: T0 + 5 * MIN, ..config() };
    let short = decision(&mut run, "edit participation", short_cfg);
    let ep = entry(&mut run, &short, "edit participation", &a, T0);
    let open_test = "the wave's OPEN test given false (no PUBLISHED decision's wave is CLOSED)";
    let refused: [(B32, u32, &str, B32, u64, bool, bool); 9] = [
        (id("no entry"), 1, "no such entry", a, T0 + MIN, true, true),
        (ea, 1, "by another author", b, T0 + MIN, true, true),
        (ea, 2, "a stale version", a, T0 + MIN, true, true),
        (ew, 2, "a withdrawn entry", a, T0 + MIN, true, true),
        (ea, 1, open_test, a, T0 + MIN, true, false),
        (eg, 1, "an ACTIVE entry of an ARCHIVED decision", a, T0 + 2 * MIN, true, true),
        (es, 1, "while the decision is due", a, T0 + 10 * MIN, true, true),
        (ep, 1, "after the participation period", a, T0 + 6 * MIN, true, true),
        (ea, 1, "outside the submit group", a, T0 + MIN, false, true),
    ];
    for (e, version, label, p, tau, member, open) in refused {
        edit_entry(&mut run, &e, version, label, &p, tau, member, open);
    }
    // The first edit's new state, measured on the tree as it stands.
    let first = "first edit, at 5 minutes";
    let mut ov = Overlay::new(&run.s);
    let o = edit_body(&ea, 1, first);
    let tx = id(&format!("tx edit {first}"));
    submission::edit(&mut ov, run.h + 1, T0 + 5 * MIN, &tx, &a, &o, &mut EditInputs { member: true, wave_open: true })
        .unwrap();
    let new_bytes = chain_exec::work::new_state_bytes(&run.s, &ov.into_diff()).unwrap();
    assert_eq!(Some(new_bytes), v["price"]["newStateBytes"].as_u64(), "the new Entry, its numbers and EntryEditedTo");
    let ea1 = edit_entry(&mut run, &ea, 1, first, &a, T0 + 5 * MIN, true, true);
    let rec = &want["afterFirstEdit"];
    let old = run.entry_of(&ea);
    let new = run.entry_of(&ea1);
    assert_eq!((old.status, old.version), (entry_status::EDITED, 2));
    assert_eq!(u64::from(old.version), u(&rec["oldEntry"]["version"]));
    assert_eq!(u64::from(old.status), u(&rec["oldEntry"]["status"]));
    assert_eq!(
        (new.status, new.version, new.created_ms, new.total, new.list_index, new.author),
        (entry_status::ACTIVE, 1, T0, 0, old.list_index, a)
    );
    assert_eq!(new.created_ms, u(&rec["newEntry"]["createdMs"]));
    assert_eq!(u64::from(new.list_index), u(&rec["decisionEntryAt"]["i"]));
    let at: chain_exec::typed::DecisionEntryAt = run.get(&keys::decision_entry_at(&d_id, old.list_index));
    assert_eq!(hex(&at.entry_id), rec["decisionEntryAt"]["entryId"].as_str().unwrap());
    let d = run.decision_of(&d_id);
    assert_eq!((u64::from(d.active_entries), d.left_height), (u(&rec["activeEntries"]), u(&rec["leftHeight"])));
    let ae: chain_exec::typed::AuthorEntries = run.get(&keys::author_entries(&d_id, &a));
    assert_eq!(u64::from(ae.active), u(&rec["authorEntries"]));
    assert_eq!(rec["entryEditedTo"]["entryId"].as_str().unwrap(), hex(&ea));
    assert_eq!(rec["entryEditedTo"]["next"].as_str().unwrap(), hex(&ea1));
    assert_eq!(edited_to(&run, &ea), [ea, ea1]);
    edit_entry(&mut run, &ea, 2, "the old entry again: EDITED is not ACTIVE", &a, T0 + 6 * MIN, true, true);
    let second = "a second edit at the window's last millisecond, counted from the first submission";
    let ea2 = edit_entry(&mut run, &ea1, 1, second, &a, T0 + EDIT_WINDOW_MS - 1, true, true);
    assert_eq!(run.entry_of(&ea2).created_ms, T0);
    edit_entry(&mut run, &ea2, 1, "at 15 minutes: the window has closed", &a, T0 + EDIT_WINDOW_MS, true, true);
    let eb = entry(&mut run, &d_id, "edit other author", &b, T0 + EDIT_WINDOW_MS);
    withdraw(&mut run, &ea2, T0 + EDIT_WINDOW_MS + 1, "SUBMISSION_WITHDRAW after the window: no window applies");
    run.check(&want["log"], "submissionEdit.checks");
    // editChain: the place the three versions held now holds the other
    // author's entry; EntryEditedTo leads from the first to the third.
    let c = &v["editChain"]["latestLeftActive"];
    let slot = old.list_index;
    let at: chain_exec::typed::DecisionEntryAt = run.get(&keys::decision_entry_at(&d_id, slot));
    assert_eq!((u64::from(slot), hex(&at.entry_id)), (u(&c["slot"]), c["slotNowHolds"].as_str().unwrap().to_string()));
    assert_eq!(hex(&run.entry_of(&eb).author), c["slotHolderAuthor"].as_str().unwrap());
    let chain = edited_to(&run, &ea);
    assert_eq!(chain, [ea, ea1, ea2]);
    let named: Vec<String> = c["chain"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert_eq!(chain.iter().map(|e| hex(e.as_slice())).collect::<Vec<_>>(), named);
    assert_eq!((chain.len() as u64, hex(&ea)), (u(&c["reads"]), c["from"].as_str().unwrap().to_string()));
    assert_eq!(u64::from(run.entry_of(&ea2).status), u(&c["latestStatus"]));
    assert_eq!(edited_to(&run, &ea1), [ea1, ea2]);
    assert_eq!(edited_to(&run, &ea2), [ea2]);
}

/// `submissionEdit.votes`: after the edit every vote on the old entry,
/// the author's own included, counts nothing. A vote on it fails 0x2609;
/// v1's next VOTE_SET puts all its credit on the new entry, its walk
/// releasing the old vote, and so does the author's; v2's vote that fits
/// leaves its old vote in place until a VOTE_RELEASE anyone sends; v4
/// takes its vote back. The count of D ranks the two ACTIVE entries, 120
/// and 110, and the old entry's 200 counts nowhere.
#[test]
fn the_votes_on_an_edited_entry() {
    let v = edit_vectors();
    let want = &v["votes"];
    let mut run = Run::new();
    let (a, b) = (id("edit author a"), id("edit author b"));
    let d_id = decision(&mut run, "edit votes", DecisionConfig { winners_per_result: 3, ..config() });
    assert_eq!(hex(&d_id), want["decisionId"].as_str().unwrap());
    let e1 = entry(&mut run, &d_id, "votes e1", &a, T0);
    let e2 = entry(&mut run, &d_id, "votes e2", &b, T0 + 1);
    let [v1, v2, v3, v4] = [1, 2, 3, 4].map(|i| id(&format!("edit voter {i}")));
    vote_n(&mut run, &d_id, &e1, &v1, 100, T0 + MIN, 100, "v1 puts all its credit, 100, on e1");
    vote_n(&mut run, &d_id, &e1, &v2, 60, T0 + MIN, 200, "v2 60 on e1");
    vote_n(&mut run, &d_id, &e1, &v4, 30, T0 + MIN, 30, "v4 30 on e1");
    vote_n(&mut run, &d_id, &e2, &v3, 50, T0 + MIN, 50, "v3 50 on e2");
    vote_n(&mut run, &d_id, &e1, &a, 10, T0 + MIN, 10, "the author puts its 10 on its own entry e1");
    let e1b = edit_entry(&mut run, &e1, 1, "the author edits e1", &a, T0 + 5 * MIN, true, true);
    assert_eq!(
        [hex(&e1), hex(&e1b), hex(&e2)],
        [&want["oldEntry"], &want["newEntry"], &want["otherEntry"]].map(|j| j.as_str().unwrap().to_string())
    );
    let vote_of = |run: &Run, voter: &B32, e: &B32| run.vote_of(voter, &d_id, e).map_or(0, |x| x.value);
    let spent = |run: &Run, voter: &B32| {
        let k = keys::voter_budget(voter, &d_id);
        if records::exists(&run.s, &k).unwrap() {
            run.budget_of(voter, &d_id).spent
        } else {
            0
        }
    };
    let after = &want["afterEdit"];
    assert_eq!(u64::from(run.entry_of(&e1).status), u(&after["oldEntryStatus"]));
    assert_eq!(run.entry_of(&e1).total, i128::from(after["oldEntryTotal"].as_i64().unwrap()));
    assert_eq!(run.entry_of(&e1b).total, i128::from(after["newEntryTotal"].as_i64().unwrap()));
    assert_eq!(vote_of(&run, &v1, &e1), after["v1VoteOnOld"].as_i64().unwrap());
    assert_eq!(spent(&run, &v1), u(&after["v1Spent"]));
    assert_eq!(vote_of(&run, &a, &e1), after["authorVoteOnOld"].as_i64().unwrap());
    assert_eq!(spent(&run, &a), u(&after["authorSpent"]));
    vote_n(&mut run, &d_id, &e1, &v1, 100, T0 + 6 * MIN, 100, "v1 on the old entry: not ACTIVE");
    let label = "v1's next VOTE_SET puts all 100 on the new entry: its walk releases the old vote";
    vote_n(&mut run, &d_id, &e1b, &v1, 100, T0 + 20 * MIN, 100, label);
    assert_eq!((vote_of(&run, &v1, &e1), vote_of(&run, &v1, &e1b), spent(&run, &v1)), (0, 100, 100));
    let label = "the author's own vote was reset too: its next VOTE_SET puts its 10 on the new entry, the walk \
                 releasing the old";
    vote_n(&mut run, &d_id, &e1b, &a, 10, T0 + 20 * MIN + SLOT, 10, label);
    assert_eq!((vote_of(&run, &a, &e1), vote_of(&run, &a, &e1b), spent(&run, &a)), (0, 10, 10));
    let label = "v2's 40 on e2 fits without a walk: its old vote stays, counting nothing";
    vote_n(&mut run, &d_id, &e2, &v2, 40, T0 + 21 * MIN, 200, label);
    assert_eq!((vote_of(&run, &v2, &e1), spent(&run, &v2)), (60, 100));
    let h = run.block();
    let o = VoteRelease { decision_id: d_id, voter: v2 };
    run.step("VOTE_RELEASE of v2, sent by anyone", walked_json, |s| {
        vote::release(s, h, &o, LIM, &work(), &Meter::unlimited())
    });
    assert_eq!((vote_of(&run, &v2, &e1), spent(&run, &v2)), (0, 40));
    vote_n(&mut run, &d_id, &e1, &v4, 0, T0 + 23 * MIN, 30, "v4 takes its vote back from the old entry");
    assert_eq!(spent(&run, &v4), 0, "its budget is gone");
    vote_n(&mut run, &d_id, &e2, &v4, 30, T0 + 24 * MIN, 30, "v4 puts its 30 on e2");
    settle(&mut run, &d_id, 10, T0 + DAY, "the count of D: two ACTIVE entries");
    run.check(&want["log"], "submissionEdit.votes");
    let r: chain_exec::typed::ResultRecord = run.get(&keys::result(&d_id, T0 + DAY));
    holds(&result_json(&r), &want["result"], "the Result");
    let ranked: Vec<(B32, i128)> = r.winners.iter().map(|w| (w.entry_id, w.score)).collect();
    assert_eq!(ranked, [(e2, 120), (e1b, 110)]);
    let old = run.entry_of(&e1);
    assert_eq!(
        (u64::from(old.status), old.total),
        (u(&want["oldEntryAfter"]["status"]), i128::from(want["oldEntryAfter"]["total"].as_i64().unwrap()))
    );
}

/// `submissionEdit.editChain.latestMovedWhileActive`: A at place 0, e at 1,
/// e edited to e1 at 1; A withdrawn, so e1, the last, moves to place 0 by
/// the swap and place 1 empties; another author's X lands at 1. e's
/// `listIndex` (1) then names X while e1 is still ACTIVE, so only
/// EntryEditedTo finds e's latest version, two reads.
#[test]
fn edit_chain_finds_the_latest_after_a_swap() {
    let v = edit_vectors();
    let want = &v["editChain"]["latestMovedWhileActive"];
    let mut run = Run::new();
    let (a, b, c) = (id("edit author a"), id("edit author b"), id("edit author c"));
    let d_sw = decision(&mut run, "edit swap", DecisionConfig { winners_per_result: 3, ..config() });
    assert_eq!(hex(&d_sw), want["decisionId"].as_str().unwrap());
    let ex = entry(&mut run, &d_sw, "swap A", &b, T0);
    let es = entry(&mut run, &d_sw, "swap e", &a, T0);
    let es1 = edit_entry(&mut run, &es, 1, "swap e", &a, T0 + MIN, true, true);
    withdraw(&mut run, &ex, T0 + 2 * MIN, "SUBMISSION_WITHDRAW of A");
    let (old, new) = (run.entry_of(&es), run.entry_of(&es1));
    assert_eq!((old.list_index, new.list_index, new.status), (1, 0, entry_status::ACTIVE));
    assert!(!records::exists(&run.s, &keys::decision_entry_at(&d_sw, 1)).unwrap(), "place 1 empties");
    let exx = entry(&mut run, &d_sw, "swap X", &c, T0 + 3 * MIN);
    run.check(&want["log"], "editChain.latestMovedWhileActive");
    let at: chain_exec::typed::DecisionEntryAt = run.get(&keys::decision_entry_at(&d_sw, 1));
    assert_eq!(at.entry_id, exx);
    assert_eq!(hex(&exx), want["placeOfOldListIndexHolds"].as_str().unwrap());
    assert_eq!(hex(&c), want["placeHolderAuthor"].as_str().unwrap());
    let chain = edited_to(&run, &es);
    assert_eq!(chain, [es, es1]);
    let named: Vec<String> =
        want["chain"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert_eq!(chain.iter().map(|e| hex(e.as_slice())).collect::<Vec<_>>(), named);
    assert_eq!((chain.len() as u64, hex(&es)), (u(&want["reads"]), want["from"].as_str().unwrap().to_string()));
    assert_eq!(
        (u64::from(old.list_index), u64::from(new.list_index), u64::from(run.entry_of(&es1).status)),
        (u(&want["oldListIndex"]), u(&want["latestListIndex"]), u(&want["latestStatus"]))
    );
}

/// `submissionEdit.scanRelease`: the vote scan's phase 1 releases a vote on
/// an EDITED entry before any cut. v votes 60 on e and 40 on f with credit
/// 100, and its credit falls to 50. With e edited, phase 1 releases the 60
/// (spent 40, within 50) and the reduction ends with f's 40 uncut; without
/// the edit the share 50/100 cuts both, e's 60 to 30 and f's 40 to 20.
#[test]
fn the_scan_releases_a_vote_on_an_edited_entry_before_any_cut() {
    let v = edit_vectors();
    let a = id("edit author a");
    let b = id("edit author b");
    for (name, edited) in [("edited", true), ("notEdited", false)] {
        let want = &v["scanRelease"][name];
        let mut run = Run::new();
        let cfg = DecisionConfig { first_result: T0 + 10 * DAY, ..config() };
        let d_sc = decision(&mut run, &format!("edit scan {name}"), cfg);
        assert_eq!(hex(&d_sc), want["decisionId"].as_str().unwrap(), "{name}");
        let ee = entry(&mut run, &d_sc, &format!("scan e {name}"), &a, T0);
        let ef = entry(&mut run, &d_sc, &format!("scan f {name}"), &b, T0);
        let vv = id("edit scan voter");
        vote_n(&mut run, &d_sc, &ee, &vv, 60, T0 + MIN, 100, "v 60 on e");
        vote_n(&mut run, &d_sc, &ef, &vv, 40, T0 + MIN, 100, "v 40 on f");
        if edited {
            edit_entry(&mut run, &ee, 1, &format!("scan e {name}"), &a, T0 + 5 * MIN, true, true);
        }
        run.check(&want["setup"], &format!("scanRelease.{name} setup"));
        let credit = u128::from(u(&want["credit"]));
        start_scan(&mut run);
        let mut tau = T0 + DAY;
        let steps = want["steps"].as_array().unwrap();
        for (k, w) in steps.iter().enumerate() {
            tau += SLOT;
            let sc = scan_block(&mut run, tau, &[(vv, credit)], 60_000);
            assert_eq!(scan_json(&sc), serde_json::json!([w["used"], w["units"]]), "{name} scan step {k}");
            let rk = keys::vote_reduce();
            let reduce = &w["reduce"];
            if reduce.as_object().unwrap().is_empty() {
                assert!(!records::exists(&run.s, &rk).unwrap(), "{name} scan step {k}: no reduction");
            } else {
                let r: VoteReduce = run.get(&rk);
                assert_eq!(hex(&r.voter), reduce["voter"].as_str().unwrap(), "{name} scan step {k}");
                assert_eq!(hex(&r.decision_id), reduce["decisionId"].as_str().unwrap(), "{name} scan step {k}");
                let got = [u64::from(r.phase), u64::from(r.next), r.num, r.den, r.start_height];
                let fields = ["phase", "next", "num", "den", "startHeight"];
                assert_eq!(got, fields.map(|f| u(&reduce[f])), "{name} scan step {k}: VoteReduce");
            }
            assert_eq!(hex(&run.s.roots().0), w["appStateRoot"].as_str().unwrap(), "{name} scan step {k}: root");
            if sc.units.is_empty() {
                assert_eq!(k + 1, steps.len(), "{name}");
            }
        }
        let vote = |e: &B32| run.vote_of(&vv, &d_sc, e).map_or(0, |x| x.value);
        assert_eq!(
            (vote(&ee), vote(&ef), run.budget_of(&vv, &d_sc).spent),
            (want["voteOnE"].as_i64().unwrap(), want["voteOnF"].as_i64().unwrap(), u(&want["spent"])),
            "{name}"
        );
    }
}
