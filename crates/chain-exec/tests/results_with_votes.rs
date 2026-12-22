//! P61 1.16's logs that need both halves of rule version 7's decisions:
//! the results-and-polls lane's lifecycle and count, and the decisions
//! lane's entries and votes (`decisions::submission`, `decisions::vote`).
//!
//! - `decisionLife`, all 24 steps: CREATE, OPEN, three entries, votes over
//!   and within credit, a vote refused while due, a count in two
//!   transactions at D, two late senders refused, a vote after the close,
//!   a withdrawal, two VOTE_RELEASEs, a take-back, an archive while due and
//!   its count; each step's code, detail, opWork where returned, and the
//!   root and record count of the records the reference's tree holds.
//! - `settleChunks`: one count split four ways writes the same Result but
//!   for `settledHeight`, byte for byte the reference's.
//! - The Main Stage's live configuration natively: DECISION_CREATE with its
//!   schedule from a coming Monday, three entries an author, votes, a
//!   count on Monday, Wednesday's skipped by a pause, Friday's counted.
//!
//! - `moderationHook`: the groups lane's MODERATION_DECIDE takes an entry
//!   out through the decisions lane's `entry::leave` (DISQUALIFIED, out of
//!   DecisionEntryAt by swap, `leftHeight` its block), roots and records
//!   of a tree that also holds the Wave and the Moderation record.
//!
//! The votes' membership and credit are inputs, as the reference's are.

use chain_exec::decisions::count::CountPrices;
use chain_exec::decisions::entry::At;
use chain_exec::decisions::submission::{self, SubmitInputs};
use chain_exec::decisions::vote::{self, Limits, VoteInputs};
use chain_exec::decisions::{phase, status, Work};
use chain_exec::handlers::settlement;
use chain_exec::handlers::{self, Cx};
use chain_exec::meter::Meter;
use chain_exec::typed::{self, Decision, Entry, ResultRecord, Vote, Wave};
use chain_exec::{Block, EntryOrdinal, Fail, Params, Signer};
use chain_state::keys::{self, family_of};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, keccak256, B32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::{
    self as wo, DecisionArchive, DecisionConfig, DecisionCreate, DecisionOpen, GroupRef, SettlementRequest,
    SubmissionCreate, SubmissionWithdraw, VoteRelease, VoteSet, WavePauseSet,
};
use serde_json::Value as Json;

const T0: u64 = 1_795_000_000_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const SLOT: u64 = 30_000;
const MAX_VOTE_ABS: i64 = (1 << 53) - 1;
const LIM: Limits = Limits { max_votes: 256 };
const BIG: u128 = 1_000_000_000;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-decisions.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn id(label: &str) -> B32 {
    keccak256(format!("rv7 decisions {label}").as_bytes())
}

/// The reference's `config(**kw)` defaults.
fn config() -> DecisionConfig {
    DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -MAX_VOTE_ABS,
        max_vote: MAX_VOTE_ABS,
        first_result: T0 + DAY,
        gaps: vec![DAY],
        rolling: true,
        time_lock: HOUR,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: id("template"),
        ballots: 1,
        ..DecisionConfig::default()
    }
}

/// A vote's or an entry's inputs, fixed for its step.
struct Fixed {
    credit: u128,
}

impl VoteInputs for Fixed {
    fn member(&mut self, _: &dyn StateView, _: &GroupRef) -> Result<bool, Fail> {
        Ok(true)
    }
    fn credit(&mut self, _: &dyn StateView, _: &B32, _: &Decision, _: u128) -> Result<u128, Fail> {
        Ok(self.credit)
    }
    fn tdh_stale(&mut self, _: &dyn StateView) -> Result<bool, Fail> {
        Ok(false)
    }
}

impl SubmitInputs for Fixed {
    fn wave_open(&mut self, _: &dyn StateView, _: &B32) -> Result<bool, Fail> {
        Ok(true)
    }
    fn member(&mut self, _: &dyn StateView, _: &GroupRef) -> Result<bool, Fail> {
        Ok(true)
    }
}

/// Whether the reference's tree holds the record at `key`: families
/// 0x0601 to 0x0614, the DECISION and ENTRY numbers, and the queue.
fn reference_record(key: &[u8]) -> bool {
    match family_of(key) {
        Some(0x0601..=0x0614) | Some(0x1101..=0x1104) => true,
        Some(keys::family::NUMBER_COUNTER | keys::family::NUMBER_TO_ID | keys::family::ID_TO_NUMBER) => {
            matches!(key.get(2), Some(9 | 10))
        }
        _ => false,
    }
}

struct Run {
    s: State,
    h: u64,
    params: Params,
    log: Vec<Json>,
    at: usize,
    /// moderationHook's Wave as the reference puts it: its tree holds the
    /// Wave and Moderation families too, and the Wave as put, since its
    /// DECISION_CREATE takes a copy of the wave (the handler here counts
    /// the decision on the Wave it holds).
    wave_as_put: Option<Wave>,
}

impl Run {
    fn new(log: &Json) -> Run {
        let mut s = State::new();
        let wave = Wave { version: 1, controller: id("manager"), status: wo::wave::OPEN, ..Wave::default() };
        typed::put(&mut s, &keys::wave(&id("wave")), &wave).unwrap();
        let params = Params::new(Rules::row7_preview(ids::NETWORK_ID_VALIDATOR_2));
        Run { s, h: 100, params, log: log.as_array().cloned().unwrap_or_default(), at: 0, wave_as_put: None }
    }

    fn block(&mut self) -> u64 {
        self.h += 1;
        self.h
    }

    fn reference_root(&self) -> (B32, u64) {
        let mut t = State::new();
        let mut n = 0;
        for (k, v) in self.s.entries().unwrap() {
            let waves = matches!(family_of(&k), Some(keys::family::WAVE | keys::family::MODERATION));
            if reference_record(&k) || (waves && self.wave_as_put.is_some()) {
                t.set(&k, v).unwrap();
                n += 1;
            }
        }
        if let Some(w) = &self.wave_as_put {
            typed::put(&mut t, &keys::wave(&id("wave")), w).unwrap();
        }
        (t.roots().0, n)
    }

    /// Runs `f` in an overlay; its writes stay when it passes. Checks the
    /// log's next step, when there is a log.
    fn step<T>(&mut self, name: &str, f: impl FnOnce(&mut dyn StateWrite) -> Result<T, Fail>) -> (Option<T>, Json) {
        let mut o = Overlay::new(&self.s);
        let r = f(&mut o);
        let diff = o.into_diff();
        let (code, detail, out) = match r {
            Ok(t) => {
                self.s.apply(&diff).unwrap();
                (0, 0, Some(t))
            }
            Err(Fail::Rule(rj)) => (u64::from(rj.code), u64::from(rj.detail), None),
            Err(Fail::Stop(e)) => panic!("{name}: the block stops: {e}"),
        };
        if self.log.is_empty() {
            return (out, Json::Null);
        }
        let want = self.log[self.at].clone();
        self.at += 1;
        assert_eq!(want["op"].as_str().unwrap(), name, "step {}", want["step"]);
        assert_eq!((code, detail), (want["code"].as_u64().unwrap(), want["detail"].as_u64().unwrap()), "{name}");
        let (root, n) = self.reference_root();
        assert_eq!(hex(&root), want["appStateRoot"].as_str().unwrap(), "{name}: the root");
        assert_eq!(n, want["records"].as_u64().unwrap(), "{name}: the records");
        (out, want)
    }

    /// A handler run through the dispatch, as principal `p`'s wallet.
    fn op(&mut self, name: &str, p: B32, label: &str, op: &Op, tau: u64) -> Json {
        let height = self.block();
        let block = Block { height, time_ms: tau };
        let header = TxHeader { principal: p, key_type: 1, ..TxHeader::default() };
        let signer = Signer::Wallet { address: [0x11; 20] };
        let tx_id = id(&format!("tx {label}"));
        let params = self.params.clone();
        let ord = EntryOrdinal::new();
        let tdh = chain_exec::tdh::HeldLists::new();
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &params,
            tdh: &tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &chain_exec::meter::UNMETERED,
            fee: None,
            entry_ordinal: &ord,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        self.step(name, |s| handlers::run(s, &cx, op)).1
    }

    fn decision(&mut self, label: &str, cfg: DecisionConfig, tau: u64) -> B32 {
        let body = DecisionCreate {
            wave_id: id("wave"),
            expected_version: 1,
            submit_group: GroupRef::default(),
            vote_group: GroupRef::default(),
            metadata_cid: vec![],
            decision: Box::new(cfg),
        };
        self.op(&format!("DECISION_CREATE {label}"), id("manager"), label, &Op::DecisionCreate(Box::new(body)), tau);
        let d = ids::object_id(&id(&format!("tx {label}")), 0, ids::kind::DECISION);
        let o = DecisionOpen { decision_id: d, expected_config_version: 1, ..DecisionOpen::default() };
        self.op(&format!("DECISION_OPEN {label}"), id("manager"), label, &Op::DecisionOpen(o), tau);
        d
    }

    fn entry(&mut self, d: &B32, label: &str, author: &B32, tau: u64) -> B32 {
        let h = self.block();
        let mut cid = vec![0x01, 0x55, 0x12, 0x20];
        cid.extend(id(&format!("cid {label}")));
        let o = SubmissionCreate {
            decision_id: *d,
            expected_config_version: 1,
            manifest_hash: id(&format!("manifest {label}")),
            content_cid: cid,
        };
        let tx = id(&format!("tx {label}"));
        self.step(&format!("SUBMISSION_CREATE {label}"), |s| {
            submission::create(s, h, tau, &tx, author, &o, 1_024, &mut Fixed { credit: 0 })
        });
        ids::object_id(&tx, 0, ids::kind::ENTRY)
    }

    #[allow(clippy::too_many_arguments)]
    fn vote(&mut self, d: &B32, e: &B32, voter: &B32, amount: i64, tau: u64, credit: u128, label: &str) {
        let h = self.block();
        let ord = EntryOrdinal::new();
        let at = At { height: h, tau, ordinal: &ord };
        let prior = self.vote_of(voter, d, e).map_or(0, |v| v.updated_height);
        let o = VoteSet {
            decision_id: *d,
            expected_config_version: 1,
            entry_id: *e,
            amount,
            prior_vote_version: prior,
            budget_scope: 1,
        };
        let work = Work::at(3_700, 2_400);
        self.step(&format!("VOTE_SET {label}"), |s| {
            vote::set(s, &at, voter, &o, LIM, &work, &Meter::unlimited(), &mut Fixed { credit })
        });
    }

    fn vote_of(&self, voter: &B32, d: &B32, e: &B32) -> Option<Vote> {
        let k = keys::vote(voter, d, e);
        records::exists(&self.s, &k).unwrap().then(|| typed::get(&self.s, &k).unwrap())
    }

    fn get(&self, d: &B32) -> Decision {
        typed::get(&self.s, &keys::decision(d)).unwrap()
    }

    /// SETTLEMENT_REQUEST by anyone at `tau`; checks its opWork against the
    /// log's.
    fn settle(&mut self, d: &B32, n: u16, tau: u64, label: &str) {
        let h = self.block();
        let o = SettlementRequest { decision_id: *d, occurrence: self.get(d).next_occurrence, max_entries: n };
        let meter = Meter::unlimited();
        let prices = CountPrices::of(self.params.rules.prices());
        let name = format!("SETTLEMENT_REQUEST {label}");
        let (out, want) = self.step(&name, |s| settlement::count_request(s, &meter, &prices, h, tau, &o));
        if let (Some(step), false) = (out, want.is_null()) {
            let r = &want["returned"];
            let base = vectors()["rv7Prices"]["ops"]["SETTLEMENT_REQUEST"]["opWork"].as_u64().unwrap();
            assert_eq!(Some(u64::from(step.units)), r["units"].as_u64(), "{name}: units");
            assert_eq!(Some(u64::from(step.pauses_read)), r["pausesRead"].as_u64(), "{name}: pauses");
            assert_eq!(Some(u64::from(step.history_reads)), r["historyReads"].as_u64(), "{name}: history reads");
            assert_eq!(Some(step.closed), r["closed"].as_bool(), "{name}: closed");
            assert_eq!(Some(base + meter.op_work()), r["opWork"].as_u64(), "{name}: opWork");
        }
    }
}

#[test]
fn a_decision_from_creation_to_its_archived_count() {
    let v = vectors();
    let want = &v["decisionLife"];
    let mut run = Run::new(&want["log"]);
    let d = run.decision("life", DecisionConfig { winners_per_result: 2, ..config() }, T0);
    assert_eq!(hex(&d), want["decisionId"].as_str().unwrap());
    let (a1, a2) = (id("author 1"), id("author 2"));
    let e: Vec<B32> =
        (0..3).map(|i| run.entry(&d, &format!("entry {i}"), if i < 2 { &a1 } else { &a2 }, T0 + i)).collect();
    let (v1, v2, v3) = (id("voter 1"), id("voter 2"), id("voter 3"));
    let t = T0 + DAY - 2 * HOUR;
    run.vote(&d, &e[0], &v1, 500, t, 1_000, "v1 e0");
    run.vote(&d, &e[1], &v1, 400, t + SLOT, 1_000, "v1 e1");
    run.vote(&d, &e[1], &v2, 300, t + SLOT, 300, "v2 e1");
    run.vote(&d, &e[2], &v3, -200, t + 2 * SLOT, 200, "v3 e2");
    run.vote(&d, &e[2], &v3, 250, t + 3 * SLOT, 200, "v3 over credit 0x2603");
    run.vote(&d, &e[0], &v1, 700, t + 3 * SLOT, 1_000, "v1 over credit 0x2603");
    run.vote(&d, &e[0], &v1, 450, t + 4 * SLOT, 700, "v1 lowers while over: passes");
    run.vote(&d, &e[2], &v2, 1, T0 + DAY + 1, 300, "due: 0x2601");
    run.settle(&d, 2, T0 + DAY, "at D, due: 2 of 3 units");
    run.settle(&d, 2, T0 + DAY + SLOT, "the last unit, closes");
    run.settle(&d, 5, T0 + DAY + 2 * SLOT, "again: 0x261B");
    run.settle(&d, 5, T0 + DAY + 3 * SLOT, "again: 0x261B");
    // The first result: the reference's record, field for field.
    let r: ResultRecord = typed::get(&run.s, &keys::result(&d, T0 + DAY)).unwrap();
    let w = &want["firstResult0"];
    assert_eq!(
        (u64::from(r.status), u64::from(r.stage)),
        (w["status"].as_u64().unwrap(), w["stage"].as_u64().unwrap())
    );
    assert_eq!(Some(r.settled_height), w["settledHeight"].as_u64());
    assert_eq!(hex(&r.outcome_hash), w["outcomeHash"].as_str().unwrap());
    for (got, x) in r.winners.iter().zip(w["winners"].as_array().unwrap()) {
        assert_eq!(hex(&got.entry_id), x["entryId"].as_str().unwrap());
        assert_eq!(Some(i64::from(got.rank)), x["rank"].as_i64());
        assert_eq!(Some(got.score as i64), x["score"].as_i64());
        assert_eq!(Some(got.last_increase_time), x["lastIncreaseTime"].as_u64());
        assert_eq!(Some(got.last_increase_height), x["lastIncreaseHeight"].as_u64());
    }
    run.vote(&d, &e[2], &v1, 100, T0 + DAY + 4 * SLOT, 1_000, "v1 fits without a walk: the winners' votes stay");
    let h = run.block();
    let o = SubmissionWithdraw { entry_id: e[2], expected_version: 1 };
    run.step("SUBMISSION_WITHDRAW entry 2", |s| submission::withdraw(s, h, T0 + DAY + 5 * SLOT, &a2, &o));
    for label in ["VOTE_RELEASE v3", "VOTE_RELEASE v3 again: 0x1002"] {
        let h = run.block();
        let o = VoteRelease { decision_id: d, voter: v3 };
        let work = Work::at(3_700, 2_400);
        run.step(label, |s| vote::release(s, h, &o, LIM, &work, &Meter::unlimited()));
    }
    run.vote(&d, &e[2], &v1, 0, T0 + DAY + 8 * SLOT, 1_000, "v1 takes back from a withdrawn entry");
    let arch = DecisionArchive { decision_id: d, expected_config_version: 1, disposition: 1 };
    run.op("DECISION_ARCHIVE while due", id("manager"), "archive", &Op::DecisionArchive(arch), T0 + 2 * DAY + 1);
    run.settle(&d, 5, T0 + 2 * DAY + SLOT, "the archived count");
    let dd = run.get(&d);
    assert_eq!((dd.status, dd.phase), (status::ARCHIVED, phase::OPEN));
    assert_eq!(run.at, run.log.len(), "every step of the log ran");
}

#[test]
fn a_count_split_any_way_writes_one_result() {
    let v = vectors();
    for case in v["settleChunks"].as_array().unwrap() {
        let mut run = Run::new(&Json::Null);
        let cfg = DecisionConfig { winners_per_result: 3, time_lock: 2 * HOUR, ..config() };
        let d = run.decision("chunks", cfg, T0);
        let ents: Vec<B32> =
            (0..10).map(|i| run.entry(&d, &format!("c{i}"), &id(&format!("a{}", i % 3)), T0 + i)).collect();
        for (i, e) in ents.iter().enumerate() {
            let amount = ((i as i64 * 37) % 11) * 10;
            run.vote(&d, e, &id(&format!("cv{i}")), amount, T0 + DAY - HOUR - i as u64 * SLOT, BIG, "");
        }
        let mut tau = T0 + DAY + SLOT;
        for n in case["split"].as_array().unwrap() {
            run.settle(&d, n.as_u64().unwrap() as u16, tau, "");
            tau += SLOT;
        }
        let r: ResultRecord = typed::get(&run.s, &keys::result(&d, T0 + DAY)).unwrap();
        assert_eq!(Some(r.settled_height), case["settledHeight"].as_u64(), "{}", case["split"]);
        let same = ResultRecord { settled_height: 0, ..r };
        let bytes = records::encode_value(keys::family::RESULT, typed::Record::to_fields(&same)).unwrap();
        assert_eq!(hex(&bytes), case["resultButSettledHeight"].as_str().unwrap(), "{}", case["split"]);
    }
}

/// Monday 30 November 2026, 16:00 UTC: a Main Stage time.
const MON_30: u64 = 1_796_054_400_000;

#[test]
fn the_main_stage_configuration_natively() {
    let mut run = Run::new(&Json::Null);
    let cfg = DecisionConfig {
        min_vote: -MAX_VOTE_ABS,
        max_vote: MAX_VOTE_ABS,
        participation_start: 1_743_089_898_665,
        participation_end: 1_797_692_800_000,
        voting_start: 1_743_089_898_665,
        voting_end: 1_797_692_800_000,
        first_result: MON_30,
        gaps: vec![2 * DAY, 2 * DAY, 3 * DAY],
        rolling: true,
        time_lock: DAY,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ..config()
    };
    let start = MON_30 - 3 * DAY;
    let d = run.decision("main stage", cfg, start);
    assert_eq!(run.get(&d).status, status::PUBLISHED);
    // Three entries an author: a fourth is refused (0x2605).
    let (artist, other) = (id("artist"), id("other artist"));
    let mine: Vec<B32> = (0..3).map(|i| run.entry(&d, &format!("ms {i}"), &artist, start + i)).collect();
    let fourth = SubmissionCreate {
        decision_id: d,
        expected_config_version: 1,
        manifest_hash: id("manifest 4"),
        content_cid: [&[0x01u8, 0x55, 0x12, 0x20][..], &id("cid 4")].concat(),
    };
    let h = run.block();
    let (none, _) = run.step("4th", |s| {
        submission::create(s, h, start + 9, &id("tx 4"), &artist, &fourth, 1_024, &mut Fixed { credit: 0 })
    });
    assert!(none.is_none());
    let theirs = run.entry(&d, "ms other", &other, start + 10);
    // Monday's window is [Sun 16:00, Mon 16:00]: the other artist's entry
    // leads on the time-weighted score though one of mine is ahead at D.
    let (c1, c2) = (id("collector 1"), id("collector 2"));
    run.vote(&d, &theirs, &c1, 600, MON_30 - 2 * DAY, BIG, "");
    run.vote(&d, &mine[0], &c2, 1_000, MON_30 - 6 * HOUR, BIG, "");
    run.settle(&d, 2, MON_30 + SLOT, "");
    run.settle(&d, 2, MON_30 + 2 * SLOT, "");
    let r: ResultRecord = typed::get(&run.s, &keys::result(&d, MON_30)).unwrap();
    assert_eq!((r.status, r.winners.len()), (2, 1));
    assert_eq!((r.winners[0].entry_id, r.winners[0].score), (theirs, 600), "600 all day against 1,000 x 6 / 24");
    let won: Entry = typed::get(&run.s, &keys::entry(&theirs)).unwrap();
    assert_eq!((won.status, won.rank, won.result_time), (2, 1, MON_30));
    // Next: Wednesday, then Friday, then Monday.
    let dd = run.get(&d);
    assert_eq!((dd.next_occurrence, dd.next_result_time, dd.active_entries), (1, MON_30 + 2 * DAY, 3));
    // A pause over Wednesday skips it; Friday is counted.
    let pause = WavePauseSet {
        decision_id: d,
        expected_config_version: 1,
        start: MON_30 + 2 * DAY - HOUR,
        end: MON_30 + 2 * DAY + HOUR,
        reason: 1,
        ..WavePauseSet::default()
    };
    run.op("pause", id("manager"), "pause", &Op::WavePauseSet(pause), MON_30 + DAY);
    run.settle(&d, 5, MON_30 + 2 * DAY + SLOT, "");
    let skipped: ResultRecord = typed::get(&run.s, &keys::result(&d, MON_30 + 2 * DAY)).unwrap();
    assert_eq!((skipped.status, skipped.pause_id), (1, 1));
    assert_eq!(run.get(&d).next_result_time, MON_30 + 4 * DAY);
    run.settle(&d, 5, MON_30 + 4 * DAY + SLOT, "");
    let fri: ResultRecord = typed::get(&run.s, &keys::result(&d, MON_30 + 4 * DAY)).unwrap();
    assert_eq!((fri.winners[0].entry_id, fri.winners[0].score), (mine[0], 1_000));
    let dd = run.get(&d);
    assert_eq!((dd.next_occurrence, dd.next_result_time), (3, MON_30 + 7 * DAY));
}

#[test]
fn moderation_takes_an_entry_out_through_the_decisions_hooks() {
    let v = vectors();
    let want = &v["moderationHook"];
    let mut run = Run::new(&want["log"]);
    let wave = Wave {
        version: 1,
        controller: id("manager"),
        wave_type: 1,
        status: wo::wave::OPEN,
        policy_version: 1,
        policy_hash: id("policy"),
        origin: 1,
        ..Wave::default()
    };
    typed::put(&mut run.s, &keys::wave(&id("wave")), &wave).unwrap();
    run.wave_as_put = Some(wave);
    let d = run.decision("moderated", config(), T0);
    assert_eq!(hex(&d), want["decisionId"].as_str().unwrap());
    let e1 = run.entry(&d, "m1", &id("ma1"), T0);
    let e2 = run.entry(&d, "m2", &id("ma2"), T0);
    let body = wo::ModerationDecide {
        wave_id: id("wave"),
        policy_version: 1,
        action: 1,
        subjects: vec![wo::SubjectRef { subject_id: e1, version: 1 }],
        reason_hash: id("why"),
        until: 0,
    };
    run.op("MODERATION_DECIDE e1", id("manager"), "moderate", &Op::ModerationDecide(body), T0 + HOUR);
    assert_eq!(run.at, run.log.len(), "every step of the log ran");
    let e: Entry = typed::get(&run.s, &keys::entry(&e1)).unwrap();
    let dd = run.get(&d);
    assert_eq!((e.status, dd.active_entries, dd.left_height), (wo::entry::DISQUALIFIED, 1, run.h));
    let at0: typed::DecisionEntryAt = typed::get(&run.s, &keys::decision_entry_at(&d, 0)).unwrap();
    assert_eq!(at0.entry_id, e2, "e2 moved into e1's place");
    // The handler's Wave counts the decision; the reference's copy did.
    let w: Wave = typed::get(&run.s, &keys::wave(&id("wave"))).unwrap();
    assert_eq!((w.decisions, w.version), (1, 1));
}

/// The vote scan's credits by voter, two reads a credit (the reference's
/// `_scan_block`).
struct ScanCredits(Vec<(B32, u128)>);

impl chain_exec::decisions::scan::ScanCredit for ScanCredits {
    fn credit(
        &mut self,
        _: &dyn StateView,
        voter: &B32,
        _: &B32,
        _: &Decision,
        _: u128,
    ) -> Result<u128, chain_exec::ExecError> {
        Ok(self.0.iter().find(|(v, _)| v == voter).map_or(0, |(_, c)| *c))
    }
    fn reads(&mut self, _: &dyn StateView, _: &B32, _: &Decision) -> Result<u64, chain_exec::ExecError> {
        Ok(2)
    }
}

#[test]
fn a_cut_while_due_leaves_the_count_unchanged() {
    // dueScan.cutBeforeCount (R1, P61 draft A): two chains alike but for
    // voter 1's credit at the scan, one block after D. The scan cuts voter
    // 1 in the second; the count then reads A(D) from each entry's history
    // at or before D, so both write the same Result but for the height.
    let v = vectors();
    let want = &v["dueScan"]["cutBeforeCount"];
    let at_d = T0 + DAY;
    let mut results = Vec::new();
    for (name, credit1) in [("uncut", BIG), ("cut", 10)] {
        let w = &want[name];
        let mut run = Run::new(&w["log"]);
        let cfg =
            DecisionConfig { first_result: at_d, gaps: vec![DAY], time_lock: HOUR, winners_per_result: 3, ..config() };
        let d = run.decision("due scan", cfg, T0);
        let ents: Vec<B32> = (0..3).map(|i| run.entry(&d, &format!("ds{i}"), &id(&format!("dsa{i}")), T0)).collect();
        let (v1, v2) = (id("ds voter 1"), id("ds voter 2"));
        run.vote(&d, &ents[0], &v1, 100, at_d - 2 * HOUR, BIG, "");
        run.vote(&d, &ents[1], &v1, -30, at_d - 2 * HOUR, BIG, "");
        run.vote(&d, &ents[1], &v2, 50, at_d - 90 * 60_000, BIG, "");
        run.vote(&d, &ents[2], &v2, 60, at_d - 30 * 60_000, BIG, "");
        let day = (at_d / DAY) as u32;
        assert!(chain_exec::decisions::scan::start(&mut run.s, day, day, true, true).unwrap());
        let h = run.block();
        let ord = EntryOrdinal::new();
        let at = At { height: h, tau: at_d + SLOT, ordinal: &ord };
        let mut credits = ScanCredits(vec![(v1, credit1), (v2, BIG)]);
        let work = Work::at(3_700, 2_400);
        let sc =
            chain_exec::decisions::scan::step(&mut run.s, &at, 2_000_000, LIM.max_votes, &work, &mut credits).unwrap();
        let units: Vec<&str> = sc.units.iter().map(|u| u.name()).collect();
        let want_units: Vec<&str> = w["scanUnits"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
        assert_eq!(units, want_units, "{name}: the scan's units");
        if name == "cut" {
            let e1: Entry = typed::get(&run.s, &keys::entry(&ents[1])).unwrap();
            assert_eq!(e1.total, 48);
            assert!(e1.last_increase_time < at_d, "the cut raised e1 and left its last increase");
        }
        run.settle(&d, 10, at_d + 2 * SLOT, &format!("the count, {name}"));
        assert_eq!(run.at, run.log.len(), "{name}: every step of the log ran");
        let r: ResultRecord = typed::get(&run.s, &keys::result(&d, at_d)).unwrap();
        let x = &w["result"];
        assert_eq!(
            (u64::from(r.occurrence), u64::from(r.status), u64::from(r.stage), u64::from(r.next)),
            (
                x["occurrence"].as_u64().unwrap(),
                x["status"].as_u64().unwrap(),
                x["stage"].as_u64().unwrap(),
                x["next"].as_u64().unwrap()
            ),
            "{name}"
        );
        assert_eq!(Some(r.settled_height), x["settledHeight"].as_u64(), "{name}");
        assert_eq!(hex(&r.outcome_hash), x["outcomeHash"].as_str().unwrap(), "{name}");
        let winners = x["winners"].as_array().unwrap();
        assert_eq!(r.winners.len(), winners.len(), "{name}");
        for (got, wx) in r.winners.iter().zip(winners) {
            assert_eq!(hex(&got.entry_id), wx["entryId"].as_str().unwrap(), "{name}");
            assert_eq!(Some(i64::from(got.rank)), wx["rank"].as_i64(), "{name}");
            assert_eq!(Some(got.score as i64), wx["score"].as_i64(), "{name}");
            assert_eq!(Some(got.last_increase_time), wx["lastIncreaseTime"].as_u64(), "{name}");
            assert_eq!(Some(got.last_increase_height), wx["lastIncreaseHeight"].as_u64(), "{name}");
            assert_eq!(Some(u64::from(got.last_increase_index)), wx["lastIncreaseIndex"].as_u64(), "{name}");
        }
        results.push(ResultRecord { settled_height: 0, ..r });
    }
    assert_eq!(results[0], results[1], "the cut changes no Result but its height");
}
