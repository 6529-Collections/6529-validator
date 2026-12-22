//! Rule 7 records decisions, pauses, counts and polls in Waves
//! (P61 section 1.16). The fixture manifest pins
//! `vectors-decisions.json` with four scenarios.
//! These are `scoreWindow`, `settlePauses`, `polls` and `policyReplaceDecision`. A
//! score window's case runs the count's score over its history. Each log
//! step runs the node's handler, or the poll's close item, and is checked
//! against the log: its code and detail, its opWork where the reference
//! returns it, and the tree's root and record count after it.
//!
//! The reference runs 1.16's handlers on a tree of their own records and
//! takes the membership answers, the wave and the TDH day as inputs. The
//! node reads them from state, so the replay holds a Wave the manager
//! controls (whose `isManager` reads nothing), the day's Meta and TdhDay,
//! and each ballot's AddressBinding, and compares the root of the records
//! the reference's tree holds: families 0x0601 to 0x0614, the DECISION and
//! ENTRY numbers (kinds 9 and 10), and the queue.

use std::cell::RefCell;

use chain_exec::decisions::score::{self, History, Point};
use chain_exec::handlers::{self, Cx};
use chain_exec::meter::Meter;
use chain_exec::tdh::{Actor, DayLists, TdhInputs, TdhLeaf};
use chain_exec::typed::{self, AddressBinding, Decision, Meta, RoleGrant, TdhDay, Wave};
use chain_exec::{items, Block, Env, ExecError, Fail, Params, Signer};
use chain_state::keys::{self, family_of};
use chain_state::state::StateWrite;
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, keccak256, unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::{
    self as wave_ops, DecisionConfig, DecisionCreate, DecisionOpen, GroupRef, PollBallotSet, PollCreate,
    SettlementRequest, WavePauseRemove, WavePauseSet, WavePolicyReplace,
};
use serde_json::Value as Json;

const T0: u64 = 1_795_000_000_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const SLOT: u64 = 30_000;
const MAX_VOTE_ABS: i64 = (1 << 53) - 1;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-decisions.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The reference's `_id(label)`.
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

/// The TDH answers a step reads: a POLL_BALLOT_SET's leaf.
#[derive(Default)]
struct Leaf(RefCell<Option<TdhLeaf>>);

impl TdhInputs for Leaf {
    fn leaf(&self, _: &DayLists, _: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        Err(ExecError::Input("no day list"))
    }
    fn cluster(&self, _: &DayLists, _: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        Err(ExecError::Input("no day list"))
    }
    fn change(&self, _: &DayLists, _: u32) -> Result<[u8; 20], ExecError> {
        Err(ExecError::Input("no change list"))
    }
    fn paired(&self, _: &DayLists, _: &[u8; 20], _: &[u8; 20]) -> Result<bool, ExecError> {
        Err(ExecError::Input("no pair list"))
    }
    fn actor(&self, _: &DayLists, _: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        Err(ExecError::Input("no actor list"))
    }
    fn leaf_under(&self, _: u32, _: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        let leaf = *self.0.borrow();
        Ok(leaf.filter(|l| l.wallet == *a))
    }
}

/// Whether the reference's tree holds the record at `key`.
fn reference_record(key: &[u8]) -> bool {
    match family_of(key) {
        Some(0x0601..=0x0614) | Some(0x1101..=0x1104) => true,
        Some(keys::family::NUMBER_COUNTER | keys::family::NUMBER_TO_ID | keys::family::ID_TO_NUMBER) => {
            matches!(key.get(2), Some(9 | 10))
        }
        _ => false,
    }
}

/// One tree, one log: the node's state, and the reference's view of it.
struct Run {
    s: State,
    h: u64,
    params: Params,
    tdh: Leaf,
    log: Vec<Json>,
    at: usize,
}

/// What a step did.
struct Did {
    result: Result<(), Fail>,
    op_work: u64,
}

impl Run {
    fn new(log: &Json) -> Run {
        let params = Params::new(Rules::row7_preview(ids::NETWORK_ID_VALIDATOR_2));
        let mut s = State::new();
        // The manager's wave: it controls it, so `isManager` reads nothing.
        let wave = Wave { version: 1, controller: id("manager"), status: wave_ops::wave::OPEN, ..Wave::default() };
        typed::put(&mut s, &keys::wave(&id("wave")), &wave).unwrap();
        Run { s, h: 100, params, tdh: Leaf::default(), log: log.as_array().unwrap().clone(), at: 0 }
    }

    fn block(&mut self, tau: u64) -> Block {
        self.h += 1;
        Block { height: self.h, time_ms: tau }
    }

    /// The records the reference's tree holds, and their root.
    fn reference_root(&self) -> (B32, u64) {
        let mut t = State::new();
        let mut n = 0;
        for (k, v) in self.s.entries().unwrap() {
            if reference_record(&k) {
                t.set(&k, v).unwrap();
                n += 1;
            }
        }
        (t.roots().0, n)
    }

    /// Checks the log's next step: its name, code, detail, root and count.
    fn check(&mut self, name: &str, r: &Result<(), Fail>) -> Json {
        let want = self.log[self.at].clone();
        self.at += 1;
        assert!(want["op"].as_str().unwrap().ends_with(name), "step {}: {} is not {name}", want["step"], want["op"]);
        let (code, detail) = match r {
            Ok(()) => (0, 0),
            Err(Fail::Rule(r)) => (u64::from(r.code), u64::from(r.detail)),
            Err(Fail::Stop(e)) => panic!("{name}: the block stops: {e}"),
        };
        assert_eq!((code, detail), (want["code"].as_u64().unwrap(), want["detail"].as_u64().unwrap()), "{name}");
        let (root, n) = self.reference_root();
        if hex(&root) != want["appStateRoot"].as_str().unwrap() {
            // The records the root covers, to compare with the reference's.
            for (k, v) in self.s.entries().unwrap() {
                if reference_record(&k) {
                    eprintln!("{} {}", hex(&k), hex(&v));
                }
            }
        }
        assert_eq!(hex(&root), want["appStateRoot"].as_str().unwrap(), "{name}: the root");
        assert_eq!(n, want["records"].as_u64().unwrap(), "{name}: the records");
        want
    }

    /// Runs `op` as principal `p`'s wallet in a block at `tau`, with tx id
    /// `_id("tx " + label)`, and applies its writes when it succeeds.
    fn run(&mut self, p: B32, label: &str, op: &Op, tau: u64) -> Did {
        let block = self.block(tau);
        let address = [0x11; 20];
        let header = TxHeader {
            principal: p,
            key_type: 1,
            key_id: chain_tx::hash::address_word(&address),
            ..TxHeader::default()
        };
        let signer = Signer::Wallet { address };
        // The handler's work beyond its operation's base (5.4's extras).
        let meter = Meter::unlimited();
        let tx_id = id(&format!("tx {label}"));
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &self.params,
            tdh: &self.tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(&self.s);
        let result = handlers::run(&mut o, &cx, op);
        let diff = o.into_diff();
        if result.is_ok() {
            self.s.apply(&diff).unwrap();
        }
        Did { result, op_work: meter.op_work() }
    }

    fn decision(&self, d: &B32) -> Decision {
        typed::get(&self.s, &keys::decision(d)).unwrap()
    }

    fn settle(&mut self, d: &B32, n: u16, tau: u64, label: &str) {
        let occurrence = self.decision(d).next_occurrence;
        let op = Op::SettlementRequest(SettlementRequest { decision_id: *d, occurrence, max_entries: n });
        let did = self.run(ZERO32, "settle", &op, tau);
        let want = self.check(&format!("SETTLEMENT_REQUEST {label}"), &did.result);
        if did.result.is_ok() {
            let opwork = self.base("SETTLEMENT_REQUEST") + did.op_work;
            assert_eq!(Some(opwork), want["returned"]["opWork"].as_u64(), "{label}: opWork");
        }
    }

    /// DECISION_CREATE and DECISION_OPEN by the manager, as the
    /// reference's `_decision`.
    fn decision_life_start(&mut self, label: &str, cfg: DecisionConfig, tau: u64) -> B32 {
        let body = DecisionCreate {
            wave_id: id("wave"),
            expected_version: 1,
            submit_group: GroupRef::default(),
            vote_group: GroupRef::default(),
            metadata_cid: vec![],
            decision: Box::new(cfg),
        };
        let did = self.run(id("manager"), label, &Op::DecisionCreate(Box::new(body)), tau);
        let want = self.check(&format!("DECISION_CREATE {label}"), &did.result);
        let d = ids::object_id(&id(&format!("tx {label}")), 0, ids::kind::DECISION);
        assert_eq!(hex(&d), want["decisionId"].as_str().unwrap());
        let open = Op::DecisionOpen(DecisionOpen { decision_id: d, expected_config_version: 1, ..Default::default() });
        let did = self.run(id("manager"), label, &open, tau);
        self.check(&format!("DECISION_OPEN {label}"), &did.result);
        d
    }

    /// An operation's base opWork as the reference prices it (`rv7Prices`).
    fn base(&self, name: &str) -> u64 {
        vectors()["rv7Prices"]["ops"][name]["opWork"].as_u64().unwrap()
    }

    fn done(&self) {
        assert_eq!(self.at, self.log.len(), "every step of the log ran");
    }
}

#[test]
fn pauses_skip_a_result_and_the_next_is_counted() {
    let v = vectors();
    let mut run = Run::new(&v["settlePauses"]["log"]);
    let d =
        run.decision_life_start("paused", DecisionConfig { first_result: T0 + DAY, gaps: vec![DAY], ..config() }, T0);
    assert_eq!(hex(&d), v["settlePauses"]["decisionId"].as_str().unwrap());
    let pause = |run: &mut Run, label: &str, tau: u64, start: u64, end: u64| {
        let o = WavePauseSet {
            decision_id: d,
            expected_config_version: 1,
            pause_id: 0,
            expected_pause_version: 0,
            start,
            end,
            reason: 1,
        };
        let did = run.run(id("manager"), label, &Op::WavePauseSet(o), tau);
        let want = run.check(&format!("WAVE_PAUSE_SET {label}"), &did.result);
        if did.result.is_ok() {
            // The PauseAt entries the add read, at 3,700 each.
            let read = want["returned"].as_u64().unwrap();
            assert_eq!(did.op_work, read * 3_700, "{label}: opWork beyond the base");
        }
    };
    pause(&mut run, "covers D_0", T0, T0 + DAY - HOUR, T0 + DAY + HOUR);
    pause(&mut run, "also covers D_0", T0, T0 + DAY, 0);
    pause(&mut run, "ends before D_0", T0, T0 + HOUR, T0 + 2 * HOUR);
    pause(&mut run, "future, to remove", T0, T0 + 5 * DAY, T0 + 6 * DAY);
    pause(&mut run, "start in the past: 0x2610", T0 + 10, T0, 0);
    let remove = |run: &mut Run, label: &str, tau: u64, pause_id: u32| {
        let o = WavePauseRemove { decision_id: d, pause_id, expected_pause_version: 1 };
        let did = run.run(id("manager"), label, &Op::WavePauseRemove(o), tau);
        let want = run.check(&format!("WAVE_PAUSE_REMOVE {label}"), &did.result);
        assert_eq!(did.op_work, want["returned"].as_u64().unwrap() * 3_700, "{label}: opWork beyond the base");
    };
    remove(&mut run, "a future one", T0 + 20, 4);
    run.settle(&d, 5, T0 + DAY + SLOT, "D_0 skipped");
    remove(&mut run, "the open-ended one, running", T0 + DAY + 2 * SLOT, 2);
    run.settle(&d, 5, T0 + 2 * DAY + SLOT, "D_1 counted");
    assert_eq!(u64::from(run.decision(&d).live_pauses), v["settlePauses"]["livePausesAtEnd"].as_u64().unwrap());
    run.done();
}

#[test]
fn a_poll_takes_ballots_by_cluster_and_closes() {
    let v = vectors();
    let mut run = Run::new(&v["polls"]["log"]);
    let day = u32::try_from(T0 / DAY).unwrap();
    typed::put(&mut run.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    let td = TdhDay { wallet_root: id("wallet root"), ..TdhDay::default() };
    typed::put(&mut run.s, &keys::tdh_day(day), &td).unwrap();
    let create = PollCreate {
        wave_id: id("wave"),
        options_hash: id("options"),
        option_count: 3,
        max_choices: 2,
        close_time: T0 + 2 * DAY,
        min_tdh: 10,
        only_posters: false,
        snapshot_day: day,
    };
    let did = run.run(id("manager"), "poll", &Op::PollCreate(create), T0);
    let want = run.check("POLL_CREATE", &did.result);
    let q = ids::object_id(&id("tx poll"), 0, ids::kind::POLL);
    assert_eq!(hex(&q), want["returned"].as_str().unwrap());
    assert_eq!(hex(&q), v["polls"]["pollId"].as_str().unwrap());

    let w = [0x11u8; 20];
    let leaf_a = TdhLeaf { wallet: w, cid: id("cluster a"), identity_tdh: 50, wallet_tdh: 20, wallet_count: 2 };
    let leaf_b = TdhLeaf { wallet: w, cid: id("cluster b"), identity_tdh: 5, wallet_tdh: 5, wallet_count: 1 };
    let ballot = |run: &mut Run, label: &str, selection: u32, prior: u32, leaf: TdhLeaf, bound: bool, tau: u64| {
        let p = id(&format!("p {label}"));
        let holder = if bound { p } else { id("someone else") };
        let b = AddressBinding { principal_id: holder, via: 1, ..AddressBinding::default() };
        typed::put(&mut run.s, &keys::address_binding(&w), &b).unwrap();
        *run.tdh.0.borrow_mut() = Some(leaf);
        let o = PollBallotSet { poll_id: q, selection, prior_version: prior, wallet: w };
        let did = run.run(p, label, &Op::PollBallotSet(o), tau);
        run.check(&format!("POLL_BALLOT_SET {label}"), &did.result);
    };
    ballot(&mut run, "a picks 0 and 2", 0b101, 0, leaf_a, true, T0 + HOUR);
    ballot(&mut run, "a again, same: 0x100C", 0b101, 1, leaf_a, true, T0 + HOUR);
    ballot(&mut run, "a replaces with 1", 0b010, 1, leaf_a, true, T0 + HOUR);
    ballot(&mut run, "three bits: 0x2618", 0b111, 2, leaf_a, true, T0 + HOUR);
    ballot(&mut run, "b under minTdh: 0x2619", 0b001, 0, leaf_b, true, T0 + HOUR);
    ballot(&mut run, "not bound: 0x2111", 0b001, 0, leaf_a, false, T0 + HOUR);
    ballot(&mut run, "after close: 0x2617", 0b001, 2, leaf_a, true, T0 + 2 * DAY);

    // The close item, run as the queue runs it: one with another time
    // does nothing, the poll's own closes it.
    let close = |run: &mut Run, label: &str, data: u64| -> bool {
        let block = run.block(T0 + 3 * DAY);
        let ord = chain_exec::EntryOrdinal::new();
        let env = Env { block, params: &run.params, tdh: &run.tdh, entry_ordinal: &ord };
        let it = chain_exec::decisions::polls::occurrence(&q, data);
        let mut o = Overlay::new(&run.s);
        let before = o.diff().len();
        items::run_item_at(&mut o, &it, &env).unwrap();
        let closed = o.diff().len() > before;
        let diff = o.into_diff();
        run.s.apply(&diff).unwrap();
        let want = run.check(label, &Ok(()));
        assert_eq!(Some(closed), want["returned"].as_bool(), "{label}");
        closed
    };
    assert!(!close(&mut run, "OCCURRENCE, wrong time", T0));
    assert!(close(&mut run, "OCCURRENCE", T0 + 2 * DAY));
    let r: typed::ResultRecord = typed::get(&run.s, &keys::result(&q, T0 + 2 * DAY)).unwrap();
    assert_eq!(hex(&r.outcome_hash), v["polls"]["outcomeHash"].as_str().unwrap());
    run.done();
}

#[test]
fn a_decision_scope_policy_replace() {
    let v = vectors();
    let mut run = Run::new(&v["policyReplaceDecision"]["log"]);
    let vg = GroupRef { group_id: id("vote group"), version: 0 };
    // The vote group exists at version 1: version 0 resolves, a pinned 3
    // does not.
    let g = typed::Group { version: 1, controller: id("manager"), visibility: 1, ..typed::Group::default() };
    typed::put(&mut run.s, &keys::group(&vg.group_id), &g).unwrap();
    let cid = [&[0x01u8, 0x55, 0x12, 0x20][..], &id("decision doc")].concat();
    let body = |d: B32, cv: u32, cfg: DecisionConfig, vote: GroupRef, meta: &[u8], wave: B32| WavePolicyReplace {
        wave_id: wave,
        expected_version: 1,
        decision_id: d,
        expected_config_version: cv,
        submit_group: GroupRef::default(),
        vote_group: vote,
        metadata_cid: meta.to_vec(),
        decision: Some(Box::new(cfg)),
        ..WavePolicyReplace::default()
    };
    let replace = |run: &mut Run, label: &str, o: WavePolicyReplace, tau: u64| {
        let block = run.block(tau);
        let header = TxHeader { principal: id("manager"), ..TxHeader::default() };
        let signer = Signer::Wallet { address: [0x11; 20] };
        let tx_id = id("policy");
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &run.params,
            tdh: &run.tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &chain_exec::meter::UNMETERED,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut ov = Overlay::new(&run.s);
        let r = handlers::lifecycle::policy_replace(&mut ov, &cx, &o);
        let diff = ov.into_diff();
        if r.is_ok() {
            run.s.apply(&diff).unwrap();
        }
        run.check(&format!("WAVE_POLICY_REPLACE {label}"), &r);
    };
    // A DRAFT, as the reference's: DECISION_CREATE alone.
    let draft = DecisionCreate {
        wave_id: id("wave"),
        expected_version: 1,
        submit_group: GroupRef::default(),
        vote_group: GroupRef::default(),
        metadata_cid: vec![],
        decision: Box::new(config()),
    };
    let did = run.run(id("manager"), "draft", &Op::DecisionCreate(Box::new(draft)), T0);
    run.check("DECISION_CREATE draft", &did.result);
    let dr = ids::object_id(&id("tx draft"), 0, ids::kind::DECISION);
    let none = GroupRef::default();
    let w = id("wave");
    replace(&mut run, "draft: ballots", body(dr, 1, DecisionConfig { ballots: 2, ..config() }, none, b"", w), T0);
    let moved = DecisionConfig { first_result: T0 + 2 * DAY, ..config() };
    replace(&mut run, "draft: schedule moves", body(dr, 1, moved.clone(), none, b"", w), T0);
    assert_eq!(run.decision(&dr).next_result_time, T0 + 2 * DAY);
    replace(&mut run, "draft: nothing changes", body(dr, 2, moved, none, b"", w), T0);
    replace(
        &mut run,
        "draft: stale version",
        body(dr, 1, DecisionConfig { time_lock: 0, ..config() }, none, b"", w),
        T0,
    );
    replace(&mut run, "another wave", body(dr, 2, config(), none, b"", id("other wave")), T0);

    let d = run.decision_life_start("published", DecisionConfig { per_entry_cap: 10, ..config() }, T0);
    let cap = |c: u64| DecisionConfig { per_entry_cap: c, ..config() };
    let first = DecisionConfig { first_result: T0 + 2 * DAY, ..cap(10) };
    replace(&mut run, "published: firstResult", body(d, 1, first, none, b"", w), T0 + HOUR);
    replace(&mut run, "published: a lower perEntryCap", body(d, 1, cap(5), none, b"", w), T0 + HOUR);
    let lock0 = |c: u64| DecisionConfig { time_lock: 0, ..cap(c) };
    replace(&mut run, "published: timeLock and a vote group", body(d, 1, lock0(20), vg, &cid, w), T0 + HOUR);
    let pinned = GroupRef { version: 3, ..vg };
    replace(&mut run, "published: the vote group does not resolve", body(d, 2, lock0(20), pinned, b"", w), T0 + HOUR);

    // The first entry freezes the decision: the decisions lane's
    // SUBMISSION_CREATE.
    let entry = chain_tx::wave_ops::SubmissionCreate {
        decision_id: d,
        expected_config_version: 2,
        manifest_hash: id("manifest freezes"),
        content_cid: [&[0x01u8, 0x55, 0x12, 0x20][..], &id("cid fz")].concat(),
    };
    let did = run.run(id("fz"), "freezes", &Op::SubmissionCreate(entry), T0 + HOUR);
    run.check("SUBMISSION_CREATE freezes", &did.result);
    assert!(run.decision(&d).frozen);
    let locked = DecisionConfig { time_lock: HOUR, ..cap(20) };
    replace(&mut run, "frozen: timeLock", body(d, 2, locked, vg, &cid, w), T0 + 2 * HOUR);
    replace(&mut run, "frozen: perEntryCap up", body(d, 2, lock0(30), vg, &cid, w), T0 + 2 * HOUR);
    replace(&mut run, "due", body(d, 3, lock0(40), none, b"", w), T0 + DAY + SLOT);
    run.done();
}

/// The reference's ids for the decisions these logs make.
#[test]
fn the_logs_name_the_reference_ids() {
    let v = vectors();
    let d = ids::object_id(&id("tx life"), 0, ids::kind::DECISION);
    assert_eq!(unhex32(v["decisionLife"]["decisionId"].as_str().unwrap()).unwrap(), d);
}

/// `scoreWindow`: each case's score, both searches' history reads and the
/// score at L = 0, over the history its changes write.
#[test]
fn the_score_window_scores_and_reads_as_the_reference() {
    let v = vectors();
    let cases = v["scoreWindow"].as_array().unwrap();
    assert!(!cases.is_empty());
    for c in cases {
        let mut pts: Vec<Point> = Vec::new();
        for ch in c["changes"].as_array().unwrap() {
            let (t, total) = (ch["t"].as_u64().unwrap(), i128::from(ch["total"].as_i64().unwrap()));
            let integral_at = pts.last().map_or(0, |p| p.integral_at + p.total_after * i128::from(t - p.t));
            pts.push(Point { t, total_after: total, integral_at });
        }
        let h = History { history_first: 0, history_next: pts.len() as u32 };
        let read = |seq: u32| -> Result<Point, ExecError> { Ok(pts[seq as usize]) };
        let (d, lock) = (c["D"].as_u64().unwrap(), c["timeLock"].as_u64().unwrap());
        let want = (i128::from(c["score"].as_i64().unwrap()), c["historyReads"].as_u64().unwrap() as u32);
        assert_eq!(score::score(&h, d, lock, read).unwrap(), want, "{}", c["name"]);
        let l0 = i128::from(c["scoreL0"].as_i64().unwrap());
        assert_eq!(score::score(&h, d, 0, read).unwrap().0, l0, "{} at L = 0", c["name"]);
    }
}

/// SUBMISSION_CREATE by `author`, as the reference's `_entry`.
fn submit(run: &mut Run, d: &B32, label: &str, author: &B32, tau: u64) {
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend(id(&format!("cid {label}")));
    let o = wave_ops::SubmissionCreate {
        decision_id: *d,
        expected_config_version: 1,
        manifest_hash: id(&format!("manifest {label}")),
        content_cid: cid,
    };
    let did = run.run(*author, label, &Op::SubmissionCreate(o), tau);
    run.check(&format!("SUBMISSION_CREATE {label}"), &did.result);
}

/// `edges.archiveNeverDue` (vectors_decisions.py): a leaderboard and an
/// APPROVE decision with no result time, each with an entry, archived a day
/// on: neither is ever due, so each stays phase OPEN with leftHeight the
/// archive's height.
#[test]
fn an_archive_of_a_decision_never_due_stays_open() {
    let v = vectors();
    let mut run = Run::new(&v["edges"]["archiveNeverDue"]["log"]);
    let none = DecisionConfig { first_result: 0, gaps: vec![], rolling: false, ..config() };
    let board = run.decision_life_start("leaderboard", none.clone(), T0);
    let approve = DecisionConfig { kind: 2, time_lock: 0, threshold: 5, ..none };
    let appr = run.decision_life_start("approve", approve, T0);
    for d in [board, appr] {
        let label = format!("arch {}", &hex(&d)[..10]);
        submit(&mut run, &d, &label, &id("ara"), T0);
        let o = wave_ops::DecisionArchive { decision_id: d, expected_config_version: 1, disposition: 1 };
        let did = run.run(id("manager"), "archive", &Op::DecisionArchive(o), T0 + DAY);
        run.check("DECISION_ARCHIVE", &did.result);
        let dec = run.decision(&d);
        assert_eq!((dec.phase, dec.left_height), (chain_exec::decisions::phase::OPEN, run.h));
    }
    run.done();
}

/// `edges.archiveController` (vectors_decisions.py; P61 1.16): a
/// manager who is not the wave's controller (an ADMIN grant here) archives
/// a DRAFT decision but not a PUBLISHED one (0x1004 field 1); the
/// controller archives the PUBLISHED one.
#[test]
fn only_the_controller_archives_a_published_decision() {
    let v = vectors();
    let mut run = Run::new(&v["edges"]["archiveController"]["log"]);
    let grant = RoleGrant { version: 1, granted_by: id("manager"), expires_at: 0 };
    typed::put(&mut run.s, &keys::role_grant(&id("wave"), wave_ops::role::ADMIN, &id("admin")), &grant).unwrap();
    let body = DecisionCreate {
        wave_id: id("wave"),
        expected_version: 1,
        submit_group: GroupRef::default(),
        vote_group: GroupRef::default(),
        metadata_cid: vec![],
        decision: Box::new(config()),
    };
    let did = run.run(id("manager"), "draft", &Op::DecisionCreate(Box::new(body)), T0);
    run.check("DECISION_CREATE draft", &did.result);
    let draft = ids::object_id(&id("tx draft"), 0, ids::kind::DECISION);
    let published = run.decision_life_start("published", config(), T0);
    let arch = |d: B32| {
        Op::DecisionArchive(wave_ops::DecisionArchive { decision_id: d, expected_config_version: 1, disposition: 1 })
    };
    for (who, d, step) in [
        ("admin", published, "DECISION_ARCHIVE published, a manager not the controller"),
        ("admin", draft, "DECISION_ARCHIVE draft, a manager not the controller"),
        ("manager", published, "DECISION_ARCHIVE published, the controller"),
    ] {
        let did = run.run(id(who), "archive", &arch(d), T0 + HOUR);
        run.check(step, &did.result);
    }
    assert_eq!(run.decision(&published).status, chain_exec::decisions::status::ARCHIVED);
    assert_eq!(run.decision(&draft).status, chain_exec::decisions::status::ARCHIVED);
    run.done();
}

/// `edges2.pausesEnded`: sixteen short pauses fill maxLivePauses; a 17th
/// is refused 0x2613 PAUSE_LIMIT while all run, and accepted once the
/// sixteen have ended, the add sweeping them from PauseAt.
#[test]
fn ended_pauses_make_room_for_a_new_one() {
    let v = vectors();
    let mut run = Run::new(&v["edges2"]["pausesEnded"]["log"]);
    let d = run.decision_life_start("pauses", DecisionConfig { first_result: T0 + 300 * DAY, ..config() }, T0);
    let add = |run: &mut Run, k: &str, tau: u64, start: u64, end: u64| {
        let o = WavePauseSet {
            decision_id: d,
            expected_config_version: 1,
            pause_id: 0,
            expected_pause_version: 0,
            start,
            end,
            reason: 1,
        };
        let did = run.run(id("manager"), k, &Op::WavePauseSet(o), tau);
        run.check(&format!("WAVE_PAUSE_SET {k}"), &did.result);
    };
    for k in 0..16 {
        add(&mut run, &k.to_string(), T0 + k * SLOT, T0 + k * SLOT, T0 + HOUR);
    }
    assert_eq!(run.decision(&d).live_pauses, 16);
    add(&mut run, "17th while all run: 0x2613", T0 + 20 * SLOT, T0 + 20 * SLOT, 0);
    add(&mut run, "after sixteen ended", T0 + DAY, T0 + 2 * DAY, 0);
    assert_eq!(run.decision(&d).live_pauses, 1);
    run.done();
}

/// `edges.importedPause`: a PUBLISHED decision with an ended and a running
/// pause (pauseSeq 2) and a DRAFT, through the import's units (5a, 5b and
/// the rest of 1.16's, by the import's runner in one block) at Tw + 1
/// hour, block 101; the running imported pause frozen in, then
/// WAVE_PAUSE_REMOVE of it an hour later. The tree after holds the
/// reference's records (all but the manager's Wave, which the node reads
/// for isManager and the reference takes as an input, and the import's
/// cursor), and PauseAt 0 the removed pause ended at the block's time.
#[test]
fn an_imported_running_pause_is_removed() {
    use chain_exec::import::waves::{Waves, WavesPlan};
    use chain_exec::import::{run_block_in, Imports, Kind, Plan};
    use chain_tx::waves_file as wf;
    let v = vectors();
    let want = &v["edges"]["importedPause"];
    let mut run = Run::new(&want["log"]);
    let u = |x: &str| -> [u8; 16] { keccak256(x.as_bytes())[..16].try_into().unwrap() };
    let tw = T0;
    let cfg = wf::DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -MAX_VOTE_ABS,
        max_vote: MAX_VOTE_ABS,
        first_result: tw + 5 * DAY,
        gaps: vec![DAY],
        rolling: true,
        time_lock: HOUR,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: id("template"),
        ballots: 1,
        ..wf::DecisionConfig::default()
    };
    let row = |label: &str, status: u8, pause_seq: u32| wf::DecisionRow {
        legacy_id: u(label),
        wave: [0x77; 16],
        config: cfg.clone(),
        status,
        phase: wf::PHASE_OPEN,
        config_version: 1,
        next_result_time: tw + 5 * DAY,
        pause_seq,
        created_ms: tw - DAY,
        ..wf::DecisionRow::default()
    };
    let pause = |id: u32, start: u64, end: u64| wf::PauseRow {
        decision: u("paused"),
        pause_id: id,
        start,
        end,
        reason: 1,
        version: 1,
        status: wf::PAUSE_ACTIVE,
    };
    let mut decisions = vec![row("paused", wf::PUBLISHED, 2), row("a draft", wf::DRAFT, 0)];
    decisions.sort_by_key(|r| r.legacy_id);
    let f = wf::WavesFile {
        header: wf::Header { freeze_ms: tw, ..wf::Header::default() },
        decisions,
        pauses: vec![pause(1, tw - 2 * DAY, tw - DAY), pause(2, tw - HOUR, tw + DAY)],
        ..wf::WavesFile::default()
    }
    .with_counts();
    let mut pl = WavesPlan::new([0; 32], f).unwrap();
    for d in &mut pl.decisions {
        d.wave = id("wave");
    }
    // The import's block, at the day the reference passes (Tw // DAY): the
    // runner writes every unit in it. Its cursor, like Meta, is not among
    // the reference's records.
    let block = run.block(tw + HOUR);
    typed::put(&mut run.s, &keys::meta(), &Meta { tdh_cycle_current: (tw / DAY) as u32 }).unwrap();
    let count = Plan::count(&pl);
    let cursor = typed::IdentityImport { file_hash: [0; 32], count, next: 0, start_ms: block.time_ms, done_height: 0 };
    Waves.put_cursor(&mut run.s, &cursor).unwrap();
    let kinds: [&dyn Kind; 1] = [&Waves];
    let imports = Imports::of(std::sync::Arc::new(pl));
    let ran = run_block_in(&kinds, &mut run.s, &imports, 1 << 40, 1 << 40, block.height).unwrap();
    assert_eq!(ran.units(), count, "every unit in the one block");
    chain_state::records::remove(&mut run.s, &keys::meta()).unwrap();
    let d = ids::legacy_object_id(&u("paused"), ids::kind::DECISION);
    let draft = ids::legacy_object_id(&u("a draft"), ids::kind::DECISION);
    let dec = run.decision(&d);
    assert!(dec.live_pauses == 1 && dec.frozen, "{dec:?}");
    assert!(!run.decision(&draft).frozen);
    let o = WavePauseRemove { decision_id: d, pause_id: 2, expected_pause_version: 1 };
    let did = run.run(id("manager"), "remove", &Op::WavePauseRemove(o), tw + 2 * HOUR);
    let step = &want["log"][0];
    assert_eq!(step["op"], "WAVE_PAUSE_REMOVE the running imported pause");
    assert!(did.result.is_ok() && step["code"] == 0, "{:?}", did.result.err());
    // Every record but the manager's Wave and the import's cursor.
    let (wave, cursor) = (keys::wave(&id("wave")), keys::waves_import());
    let mut t = State::new();
    let mut n = 0;
    for (k, val) in run.s.entries().unwrap() {
        if k != wave && k != cursor {
            t.set(&k, val).unwrap();
            n += 1;
        }
    }
    assert_eq!(hex(&t.roots().0), step["appStateRoot"].as_str().unwrap());
    assert_eq!(n, step["records"].as_u64().unwrap());
    let at: typed::PauseAt = typed::get(&run.s, &keys::pause_at(&d, 0)).unwrap();
    let pa = &want["pauseAt"];
    assert_eq!(
        (u64::from(at.pause_id), at.start, at.end),
        (pa["pauseId"].as_u64().unwrap(), pa["start"].as_u64().unwrap(), pa["end"].as_u64().unwrap())
    );
}
