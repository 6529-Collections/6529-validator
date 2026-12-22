//! P61 1.16's rules for a decision's lifecycle, pauses, count and polls
//! that the reference's logs leave out, each checked through the node's
//! handler with its code and detail: the count's refusals for a decision
//! with no count (APPROVE, a leaderboard), a DRAFT and an ARCHIVED one; an
//! archive of a due decision and its count after; who archives a decision
//! past DRAFT (the wave's controller alone); a pause's change, its
//! limit and its refusal on a decision with no counts; POLL_CREATE's day
//! and open-poll limit; `onlyPosters`; and a poll's close run by the
//! queue at its price.

use chain_exec::decisions::{phase, polls, status};
use chain_exec::handlers::{self, Cx};
use chain_exec::meter::Meter;
use chain_exec::tdh::{HeldLists, TdhLeaf as TdhLeafT};
use chain_exec::typed::{
    self, Decision, Group, GroupDef, Meta, Pause, PauseAt, Poll, PollCount, ResultRecord, RoleGrant, TdhDay, Wave,
};
use chain_exec::{items, Block, Env, ExecError, Fail, Params};
use chain_state::keys;
use chain_state::{Overlay, State};
use chain_tx::codes;
use chain_tx::hash::{keccak256, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::{
    self as wo, DecisionArchive, DecisionConfig, DecisionCreate, DecisionOpen, GroupRef, PollBallotSet, PollCreate,
    SettlementRequest, WavePauseSet,
};

const T0: u64 = 1_795_000_000_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;

fn id(label: &str) -> B32 {
    keccak256(format!("results rules {label}").as_bytes())
}

fn rank(first_result: u64) -> DecisionConfig {
    DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000,
        max_vote: 1_000,
        first_result,
        gaps: if first_result == 0 { vec![] } else { vec![DAY] },
        rolling: first_result != 0,
        time_lock: if first_result == 0 { 0 } else { HOUR },
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    }
}

fn approve() -> DecisionConfig {
    DecisionConfig { kind: 2, threshold: 10, max_winners: 2, ..rank(0) }
}

/// A wave the manager controls, its decisions made and opened by it.
struct World {
    s: State,
    params: Params,
    h: u64,
    tdh: HeldLists,
    /// A ballot's leaf, when a test gives one.
    tdh_leaf: Option<TdhLeafT>,
}

impl World {
    fn new() -> World {
        let mut s = State::new();
        let wave = Wave { version: 1, controller: id("manager"), status: wo::wave::OPEN, ..Wave::default() };
        typed::put(&mut s, &keys::wave(&id("wave")), &wave).unwrap();
        World {
            s,
            params: Params::new(Rules::row7_preview(ids::NETWORK_ID_VALIDATOR_2)),
            h: 100,
            tdh: HeldLists::new(),
            tdh_leaf: None,
        }
    }

    /// Runs `op` as `p` at `tau`; its writes stay when it succeeds. Returns
    /// the result and the opWork the meter holds.
    fn run(&mut self, p: B32, label: &str, op: &Op, tau: u64) -> (Result<(), Fail>, u64) {
        self.h += 1;
        let block = Block { height: self.h, time_ms: tau };
        let header = TxHeader { principal: p, key_type: 1, ..TxHeader::default() };
        let signer = chain_exec::Signer::Wallet { address: [0x11; 20] };
        // The handler's work beyond its operation's base (5.4's extras).
        let meter = Meter::unlimited();
        let tx_id = id(&format!("tx {label}"));
        let one = self.tdh_leaf.map(OneLeaf);
        let tdh: &dyn chain_exec::tdh::TdhInputs = match &one {
            Some(l) => l,
            None => &self.tdh,
        };
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &self.params,
            tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(&self.s);
        let r = handlers::run(&mut o, &cx, op);
        let diff = o.into_diff();
        if r.is_ok() {
            self.s.apply(&diff).unwrap();
        }
        (r, meter.op_work())
    }

    fn decision(&mut self, label: &str, cfg: DecisionConfig, open: bool) -> B32 {
        let body = DecisionCreate {
            wave_id: id("wave"),
            expected_version: 1,
            submit_group: GroupRef::default(),
            vote_group: GroupRef::default(),
            metadata_cid: vec![],
            decision: Box::new(cfg),
        };
        assert_eq!(self.run(id("manager"), label, &Op::DecisionCreate(Box::new(body)), T0).0, Ok(()));
        let d = ids::object_id(&id(&format!("tx {label}")), 0, ids::kind::DECISION);
        if open {
            let o = DecisionOpen { decision_id: d, expected_config_version: 1, ..DecisionOpen::default() };
            assert_eq!(self.run(id("manager"), label, &Op::DecisionOpen(o), T0).0, Ok(()));
        }
        d
    }

    fn get(&self, d: &B32) -> Decision {
        typed::get(&self.s, &keys::decision(d)).unwrap()
    }

    fn settle(&mut self, d: &B32, n: u16, tau: u64) -> Result<(), Fail> {
        let occurrence = self.get(d).next_occurrence;
        let o = SettlementRequest { decision_id: *d, occurrence, max_entries: n };
        self.run(ZERO32, "settle", &Op::SettlementRequest(o), tau).0
    }
}

fn refused(code: u16, field: u32) -> Result<(), Fail> {
    Err(Fail::field(code, field))
}

#[test]
fn only_a_due_counted_decision_is_counted() {
    let mut w = World::new();
    // APPROVE and a leaderboard are never due: 0x261B, detail 0.
    let a = w.decision("approve", approve(), true);
    assert_eq!(w.settle(&a, 5, T0 + 10 * DAY), refused(codes::RESULT_NOT_DUE, 0));
    let board = w.decision("board", rank(0), true);
    assert_eq!(w.settle(&board, 5, T0 + 10 * DAY), refused(codes::RESULT_NOT_DUE, 0));
    // A DRAFT is not PUBLISHED: 0x2606 field 1.
    let draft = w.decision("draft", rank(T0 + DAY), false);
    assert_eq!(w.settle(&draft, 5, T0 + 2 * DAY), refused(codes::DECISION_NOT_OPEN, 1));
    // Before its time, and for another occurrence: 0x261B.
    let d = w.decision("counted", rank(T0 + DAY), true);
    assert_eq!(w.settle(&d, 5, T0 + DAY - 1), refused(codes::RESULT_NOT_DUE, 0));
    let o = SettlementRequest { decision_id: d, occurrence: 1, max_entries: 5 };
    assert_eq!(w.run(ZERO32, "x", &Op::SettlementRequest(o), T0 + DAY).0, refused(codes::RESULT_NOT_DUE, 2));
    // Due from D itself: counted with no entries, the next time a day on.
    assert_eq!(w.settle(&d, 5, T0 + DAY), Ok(()));
    let r: ResultRecord = typed::get(&w.s, &keys::result(&d, T0 + DAY)).unwrap();
    assert_eq!((r.status, r.stage, r.winners.len(), r.next), (2, 3, 0, 0));
    assert_eq!((w.get(&d).next_occurrence, w.get(&d).next_result_time), (1, T0 + 2 * DAY));
    // No such decision: 0x1002 field 1.
    assert_eq!(w.settle(&id("none"), 5, T0), refused(codes::NOT_FOUND, 1));
}

#[test]
fn an_archive_of_a_due_decision_keeps_its_count() {
    let mut w = World::new();
    let d = w.decision("archived", rank(T0 + DAY), true);
    let wave_before: Wave = typed::get(&w.s, &keys::wave(&id("wave"))).unwrap();
    assert_eq!(wave_before.decisions, 1);
    let arch = DecisionArchive { decision_id: d, expected_config_version: 1, disposition: 1 };
    assert_eq!(w.run(id("manager"), "a", &Op::DecisionArchive(arch.clone()), T0 + DAY + 5).0, Ok(()));
    let dd = w.get(&d);
    assert_eq!((dd.status, dd.phase), (status::ARCHIVED, phase::SETTLING));
    let wave: Wave = typed::get(&w.s, &keys::wave(&id("wave"))).unwrap();
    assert_eq!(wave.decisions, 0, "an ARCHIVED decision is not counted in the wave");
    // Twice: 0x2606.
    assert_eq!(w.run(id("manager"), "b", &Op::DecisionArchive(arch), T0 + DAY + 6).0, refused(0x2606, 1));
    // The due occurrence is counted later by anyone; then phase OPEN, no
    // next time, and nothing more is due.
    assert_eq!(w.settle(&d, 5, T0 + 5 * DAY), Ok(()));
    let dd = w.get(&d);
    assert_eq!((dd.status, dd.phase, dd.next_result_time), (status::ARCHIVED, phase::OPEN, T0 + DAY));
    assert_eq!(w.settle(&d, 5, T0 + 6 * DAY), refused(codes::DECISION_NOT_OPEN, 1));
    // Not by someone who does not manage the wave: 0x1004.
    let e = w.decision("other", rank(T0 + DAY), true);
    let arch = DecisionArchive { decision_id: e, expected_config_version: 1, disposition: 1 };
    assert_eq!(w.run(id("stranger"), "c", &Op::DecisionArchive(arch), T0).0, refused(0x1004, 1));
}

/// P61 1.16: any manager archives a DRAFT; a PUBLISHED or ENDED
/// decision only the wave's controller. The check follows the status
/// check and the config version's.
#[test]
fn only_the_controller_archives_a_decision_past_draft() {
    let mut w = World::new();
    let admin = id("admin");
    let grant = RoleGrant { version: 1, granted_by: id("manager"), expires_at: 0 };
    typed::put(&mut w.s, &keys::role_grant(&id("wave"), wo::role::ADMIN, &admin), &grant).unwrap();
    let arch =
        |d: B32| Op::DecisionArchive(DecisionArchive { decision_id: d, expected_config_version: 1, disposition: 1 });
    // A DRAFT: an ADMIN grant archives it.
    let draft = w.decision("draft", rank(T0 + DAY), false);
    assert_eq!(w.run(admin, "a1", &arch(draft), T0).0, Ok(()));
    assert_eq!(w.get(&draft).status, status::ARCHIVED);
    // PUBLISHED: not the ADMIN grant, 0x1004 field 1, nothing written; the
    // controller does.
    let published = w.decision("published", rank(T0 + DAY), true);
    assert_eq!(w.run(admin, "a2", &arch(published), T0).0, refused(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    assert_eq!(w.get(&published).status, status::PUBLISHED);
    let stale = DecisionArchive { decision_id: published, expected_config_version: 2, disposition: 1 };
    assert_eq!(
        w.run(admin, "a3", &Op::DecisionArchive(stale), T0).0,
        refused(codes::STALE_VERSION, 2),
        "the config version is checked first"
    );
    assert_eq!(w.run(id("manager"), "a4", &arch(published), T0).0, Ok(()));
    assert_eq!(w.get(&published).status, status::ARCHIVED);
    // Archived already: the status check comes before the controller's.
    assert_eq!(w.run(admin, "a4b", &arch(published), T0).0, refused(codes::DECISION_NOT_OPEN, 1));
    // ENDED: the same.
    let ended = w.decision("ended", rank(T0 + DAY), true);
    let dk = keys::decision(&ended);
    let ended_now = Decision { status: status::ENDED, ..w.get(&ended) };
    typed::put(&mut w.s, &dk, &ended_now).unwrap();
    assert_eq!(w.run(admin, "a5", &arch(ended), T0).0, refused(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    assert_eq!(w.run(id("manager"), "a6", &arch(ended), T0).0, Ok(()));
    assert_eq!(w.get(&ended).status, status::ARCHIVED);
    // Someone who manages nothing is refused at isManager, as before.
    let other = w.decision("other draft", rank(T0 + DAY), false);
    assert_eq!(w.run(id("stranger"), "a7", &arch(other), T0).0, refused(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    assert_eq!(w.get(&other).status, status::DRAFT);
    // A member of the wave's admin group manages it: a DRAFT yes, a
    // PUBLISHED decision no.
    let g = id("admins");
    let def = GroupDef {
        predicate_mode: wo::group::LIST_ONLY,
        includes: vec![wo::Member { kind: wo::group::PRINCIPAL, value: id("member") }],
        ..GroupDef::default()
    };
    typed::put(&mut w.s, &keys::group(&g), &Group { version: 1, controller: id("manager"), ..Group::default() })
        .unwrap();
    typed::put(&mut w.s, &keys::group_def(&g, 1), &def).unwrap();
    let wk = keys::wave(&id("wave"));
    let wave = Wave { admin_group: GroupRef { group_id: g, version: 0 }, ..typed::get(&w.s, &wk).unwrap() };
    typed::put(&mut w.s, &wk, &wave).unwrap();
    let published = w.decision("published two", rank(T0 + DAY), true);
    assert_eq!(w.run(id("member"), "a8", &arch(published), T0).0, refused(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    assert_eq!(w.get(&published).status, status::PUBLISHED);
    assert_eq!(w.run(id("member"), "a9", &arch(other), T0).0, Ok(()));
    assert_eq!(w.get(&other).status, status::ARCHIVED);
}

#[test]
fn pauses_change_end_and_count_against_their_limit() {
    let mut w = World::new();
    let d = w.decision("paused", rank(T0 + 10 * DAY), true);
    let set = |pause_id: u32, version: u32, start: u64, end: u64| WavePauseSet {
        decision_id: d,
        expected_config_version: 1,
        pause_id,
        expected_pause_version: version,
        start,
        end,
        reason: 2,
    };
    // An APPROVE decision takes no pause: 0x2606.
    let a = w.decision("approve", approve(), true);
    let on_a = WavePauseSet { decision_id: a, ..set(0, 0, T0 + HOUR, 0) };
    assert_eq!(w.run(id("manager"), "p", &Op::WavePauseSet(on_a), T0).0, refused(0x2606, 1));
    // An add, then a change of its end and reason.
    assert_eq!(w.run(id("manager"), "p1", &Op::WavePauseSet(set(0, 0, T0 + HOUR, T0 + 2 * HOUR)), T0).0, Ok(()));
    let (r, ow) = w.run(id("manager"), "p2", &Op::WavePauseSet(set(1, 1, T0 + HOUR, T0 + 3 * HOUR)), T0);
    assert_eq!(r, Ok(()));
    let read = w.params.rules.prices().read();
    assert_eq!(ow, read, "the change read its entry");
    let p: Pause = typed::get(&w.s, &keys::pause(&d, 1)).unwrap();
    assert_eq!((p.end, p.reason, p.version), (T0 + 3 * HOUR, 2, 2));
    let at: PauseAt = typed::get(&w.s, &keys::pause_at(&d, 0)).unwrap();
    assert_eq!(at.end, T0 + 3 * HOUR);
    // A stale version, a moved start, an end in the past.
    assert_eq!(w.run(id("manager"), "x", &Op::WavePauseSet(set(1, 1, T0 + HOUR, 0)), T0).0, refused(0x1001, 4));
    assert_eq!(w.run(id("manager"), "x", &Op::WavePauseSet(set(1, 2, T0 + 2 * HOUR, 0)), T0).0, refused(0x2612, 5));
    let past = set(1, 2, T0 + HOUR, T0 + 30 * 60_000);
    assert_eq!(w.run(id("manager"), "x", &Op::WavePauseSet(past), T0 + HOUR).0, refused(0x2610, 6));
    // Ended: 0x2611 field 3.
    let late = set(1, 2, T0 + HOUR, 0);
    assert_eq!(w.run(id("manager"), "x", &Op::WavePauseSet(late), T0 + 3 * HOUR).0, refused(0x2611, 3));
    // The limit counts pauses not ended; an add sweeps the ended ones.
    let max = u32::from(w.params.rules.max_live_pauses);
    for i in 0..max - 1 {
        let o = set(0, 0, T0 + DAY + u64::from(i), 0);
        assert_eq!(w.run(id("manager"), &format!("l{i}"), &Op::WavePauseSet(o), T0).0, Ok(()), "pause {i}");
    }
    let full = set(0, 0, T0 + 2 * DAY, 0);
    assert_eq!(w.run(id("manager"), "full", &Op::WavePauseSet(full.clone()), T0).0, refused(0x2613, 0));
    // After pause 1 ends, an add takes its place.
    assert_eq!(w.run(id("manager"), "swept", &Op::WavePauseSet(full), T0 + 4 * HOUR).0, Ok(()));
    assert_eq!(u32::from(w.get(&d).live_pauses), max);
}

fn poll_body(close_time: u64, day: u32) -> PollCreate {
    PollCreate {
        wave_id: id("wave"),
        options_hash: id("options"),
        option_count: 4,
        max_choices: 2,
        close_time,
        min_tdh: 1,
        only_posters: false,
        snapshot_day: day,
    }
}

#[test]
fn a_poll_on_the_day_in_force_and_at_most_16_open() {
    let mut w = World::new();
    let day = 20_775;
    typed::put(&mut w.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    typed::put(&mut w.s, &keys::tdh_day(day), &TdhDay { wallet_root: id("root"), ..TdhDay::default() }).unwrap();
    // Another day: 0x1001 field 8.
    let stale = Op::PollCreate(poll_body(T0 + DAY, day - 1));
    assert_eq!(w.run(id("manager"), "stale", &stale, T0).0, refused(0x1001, 8));
    // Not the manager: 0x1004.
    assert_eq!(w.run(id("stranger"), "s", &Op::PollCreate(poll_body(T0 + DAY, day)), T0).0, refused(0x1004, 1));
    for i in 0..16u64 {
        let (r, ow) = w.run(id("manager"), &format!("q{i}"), &Op::PollCreate(poll_body(T0 + DAY + i, day)), T0);
        assert_eq!(r, Ok(()), "poll {i}");
        assert_eq!(ow, 0, "the controller manages: no read");
    }
    let c: PollCount = typed::get(&w.s, &keys::poll_count(&id("wave"))).unwrap();
    assert_eq!(c.open, 16);
    assert_eq!(w.run(id("manager"), "q16", &Op::PollCreate(poll_body(T0 + 2 * DAY, day)), T0).0, refused(0x261A, 0));
    // The queue closes the first once its close time's day bucket has
    // ended (4.4), at 14,800, and a seventeenth fits again.
    let q0 = ids::object_id(&id("tx q0"), 0, ids::kind::POLL);
    let after = ((T0 + DAY) / DAY + 1) * DAY;
    let ord = chain_exec::EntryOrdinal::new();
    let env = Env { block: Block { height: 500, time_ms: after }, params: &w.params, tdh: &w.tdh, entry_ordinal: &ord };
    let mut o = Overlay::new(&w.s);
    let ran = items::run_queue(&mut o, &env, 1, 1_000_000).unwrap();
    let diff = o.into_diff();
    w.s.apply(&diff).unwrap();
    assert_eq!(ran.work, w.params.rules.prices().poll_close());
    assert_eq!(ran.work, 14_800);
    let p: Poll = typed::get(&w.s, &keys::poll(&q0)).unwrap();
    assert_eq!(p.status, polls::poll_status::CLOSED);
    let r: ResultRecord = typed::get(&w.s, &keys::result(&q0, T0 + DAY)).unwrap();
    assert_eq!((r.status, r.stage, r.settled_height), (2, 3, 500));
    assert_eq!(r.outcome_hash, polls::outcome_hash(&q0, &id("options"), 0, &[0, 0, 0, 0]).unwrap());
    assert_eq!(w.run(id("manager"), "q17", &Op::PollCreate(poll_body(after + DAY, day)), after).0, Ok(()));
}

/// The ballots' TDH answer: one leaf under any root.
struct OneLeaf(chain_exec::tdh::TdhLeaf);

impl chain_exec::tdh::TdhInputs for OneLeaf {
    fn leaf(&self, _: &chain_exec::tdh::DayLists, _: &[u8; 20]) -> Result<Option<TdhLeafT>, ExecError> {
        Err(ExecError::Input("no day list"))
    }
    fn cluster(&self, _: &chain_exec::tdh::DayLists, _: &B32) -> Result<Vec<TdhLeafT>, ExecError> {
        Err(ExecError::Input("no day list"))
    }
    fn change(&self, _: &chain_exec::tdh::DayLists, _: u32) -> Result<[u8; 20], ExecError> {
        Err(ExecError::Input("no change list"))
    }
    fn paired(&self, _: &chain_exec::tdh::DayLists, _: &[u8; 20], _: &[u8; 20]) -> Result<bool, ExecError> {
        Err(ExecError::Input("no pair list"))
    }
    fn actor(&self, _: &chain_exec::tdh::DayLists, _: &[u8; 20]) -> Result<Option<chain_exec::tdh::Actor>, ExecError> {
        Err(ExecError::Input("no actor list"))
    }
    fn leaf_under(&self, _: u32, _: &B32, a: &[u8; 20]) -> Result<Option<TdhLeafT>, ExecError> {
        Ok((self.0.wallet == *a).then_some(self.0))
    }
}

#[test]
fn only_posters_asks_the_post_group_or_a_manager() {
    let mut w = World::new();
    let day = 20_775;
    typed::put(&mut w.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    typed::put(&mut w.s, &keys::tdh_day(day), &TdhDay { wallet_root: id("root"), ..TdhDay::default() }).unwrap();
    // The wave posts only to a list of one, not the voter.
    let g = id("posters");
    typed::put(
        &mut w.s,
        &keys::group(&g),
        &typed::Group { version: 1, controller: id("manager"), visibility: 1, active_from: T0, origin: 1 },
    )
    .unwrap();
    let def = typed::GroupDef {
        predicate_mode: wo::group::LIST_ONLY,
        includes: vec![wo::Member { kind: wo::group::PRINCIPAL, value: id("poster") }],
        activation_height: 1,
        ..typed::GroupDef::default()
    };
    typed::put(&mut w.s, &keys::group_def(&g, 1), &def).unwrap();
    let mut wave: Wave = typed::get(&w.s, &keys::wave(&id("wave"))).unwrap();
    wave.post_group = GroupRef { group_id: g, version: 0 };
    typed::put(&mut w.s, &keys::wave(&id("wave")), &wave).unwrap();
    let body = PollCreate { only_posters: true, ..poll_body(T0 + DAY, day) };
    assert_eq!(w.run(id("manager"), "q", &Op::PollCreate(body), T0).0, Ok(()));
    let q = ids::object_id(&id("tx q"), 0, ids::kind::POLL);
    let wallet = [0x22; 20];
    w.tdh_leaf = Some(TdhLeafT { wallet, cid: id("cluster"), identity_tdh: 5, wallet_tdh: 5, wallet_count: 1 });
    let bind = |w: &mut World, p: B32| {
        let b = typed::AddressBinding { principal_id: p, via: 1, ..typed::AddressBinding::default() };
        typed::put(&mut w.s, &keys::address_binding(&wallet), &b).unwrap();
    };
    let ballot = |selection| Op::PollBallotSet(PollBallotSet { poll_id: q, selection, prior_version: 0, wallet });
    // A wallet bound to someone else: 0x2111 field 4, before the poster test.
    bind(&mut w, id("someone else"));
    assert_eq!(w.run(id("voter"), "b", &ballot(1), T0 + HOUR).0, refused(0x2111, 4));
    // The voter, bound, neither a poster nor a manager: 0x260A field 1,
    // after the Wave, the group's Group and GroupDef and the ADMIN grant.
    bind(&mut w, id("voter"));
    let (r, ow) = w.run(id("voter"), "b", &ballot(1), T0 + HOUR);
    assert_eq!(r, refused(0x260A, 1));
    let read = w.params.rules.prices().read();
    assert_eq!(ow, 4 * read);
    // A poster's ballot counts; the manager's too.
    bind(&mut w, id("poster"));
    assert_eq!(w.run(id("poster"), "b", &ballot(0b11), T0 + HOUR).0, Ok(()));
    bind(&mut w, id("manager"));
    let again = Op::PollBallotSet(PollBallotSet { poll_id: q, selection: 0b100, prior_version: 1, wallet });
    assert_eq!(w.run(id("manager"), "b", &again, T0 + HOUR).0, Ok(()));
    let p: Poll = typed::get(&w.s, &keys::poll(&q)).unwrap();
    assert_eq!((p.ballots, p.tallies.clone()), (1, vec![0, 0, 1, 0]), "one cluster, its ballot replaced");
}

#[test]
fn the_waves_gate_holds_each_of_these_operations() {
    // 1.16: step 9 refuses each with 0x2507 until the waves import has
    // completed, a principal-zero SETTLEMENT_REQUEST included.
    let rules = Rules::row7_preview(ids::NETWORK_ID_VALIDATOR_2);
    let ops = [
        Op::DecisionCreate(Box::default()),
        Op::DecisionOpen(DecisionOpen::default()),
        Op::DecisionArchive(DecisionArchive::default()),
        Op::WavePauseSet(WavePauseSet::default()),
        Op::WavePauseRemove(wo::WavePauseRemove::default()),
        Op::SettlementRequest(SettlementRequest::default()),
        Op::PollCreate(PollCreate::default()),
        Op::PollBallotSet(PollBallotSet::default()),
    ];
    let running = Err(Fail::Rule(chain_tx::codes::Reject::new(codes::WAVES_IMPORT_RUNNING)));
    for op in &ops {
        assert!(chain_exec::waves::gated(&rules, op), "0x{:04X}", op.code());
        assert_eq!(chain_exec::waves::gate(&State::new(), &rules, op), running, "0x{:04X}", op.code());
    }
}

#[test]
fn a_node_keeps_an_open_polls_snapshot_day() {
    // P61 1.16: a node keeps a poll's snapshot day's wallet list while the
    // poll is OPEN, after the day's TdhDay goes; a CLOSED poll holds none.
    let mut w = World::new();
    let day = 20_775;
    let root = id("root");
    typed::put(&mut w.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    typed::put(&mut w.s, &keys::tdh_day(day), &TdhDay { wallet_root: root, ..TdhDay::default() }).unwrap();
    assert_eq!(w.run(id("manager"), "kept", &Op::PollCreate(poll_body(T0 + DAY, day)), T0).0, Ok(()));
    chain_state::records::remove(&mut w.s, &keys::tdh_day(day)).unwrap();
    let held = chain_exec::tdh::days_read(&w.s).unwrap();
    assert!(held.contains(&(day, root)), "the open poll holds its day");
    let q = ids::object_id(&id("tx kept"), 0, ids::kind::POLL);
    let mut p: Poll = typed::get(&w.s, &keys::poll(&q)).unwrap();
    p.status = polls::poll_status::CLOSED;
    typed::put(&mut w.s, &keys::poll(&q), &p).unwrap();
    assert!(!chain_exec::tdh::days_read(&w.s).unwrap().contains(&(day, root)), "closed, it lets go");
}

#[test]
fn a_count_ranks_ties_by_the_last_increase_then_the_id() {
    // P61 1.16's rank order over a count with three winners and a lock of
    // 0 (the score is the total in force just before D): equal scores rank
    // by the last increase's time, height and ordinal, latest first; an
    // entry never raised loses to one raised; then the lower entry id.
    use chain_exec::typed::{AuthorEntries, DecisionEntryAt, Entry, EntryHistory};
    let mut w = World::new();
    let cfg = DecisionConfig { winners_per_result: 3, time_lock: 0, ..rank(T0 + DAY) };
    let d = w.decision("ties", cfg, true);
    let author = id("author");
    // (id byte, total, last increase (time, height, ordinal))
    let entries: [(u8, i128, (u64, u64, u32)); 5] = [
        (0x10, 100, (T0 + 5, 2, 0)),
        (0x20, 100, (T0 + 5, 2, 1)),
        (0x30, 100, (0, 0, 0)),
        (0x05, 100, (0, 0, 0)),
        (0x40, 50, (T0 + 9, 9, 9)),
    ];
    for (i, (b, total, (t, h, ix))) in entries.iter().enumerate() {
        let e = [*b; 32];
        let rec = EntryHistory { t: T0 + HOUR, total_after: *total, integral_at: 0 };
        typed::put(&mut w.s, &keys::entry_history(&e, 0), &rec).unwrap();
        let entry = Entry {
            decision_id: d,
            author,
            version: 1,
            origin: 1,
            status: 1,
            total: *total,
            t_last: T0 + HOUR,
            last_increase_time: *t,
            last_increase_height: *h,
            last_increase_index: *ix,
            history_next: 1,
            list_index: i as u32,
            ..Entry::default()
        };
        typed::put(&mut w.s, &keys::entry(&e), &entry).unwrap();
        typed::put(&mut w.s, &keys::decision_entry_at(&d, i as u32), &DecisionEntryAt { entry_id: e }).unwrap();
    }
    typed::put(&mut w.s, &keys::author_entries(&d, &author), &AuthorEntries { active: 5 }).unwrap();
    let mut dd = w.get(&d);
    dd.active_entries = 5;
    typed::put(&mut w.s, &keys::decision(&d), &dd).unwrap();
    // Two transactions: 2 units, then 3 and the close.
    assert_eq!(w.settle(&d, 2, T0 + DAY), Ok(()));
    assert_eq!(w.settle(&d, 3, T0 + DAY + 1), Ok(()));
    let r: ResultRecord = typed::get(&w.s, &keys::result(&d, T0 + DAY)).unwrap();
    let got: Vec<(u8, u8, i128)> = r.winners.iter().map(|x| (x.entry_id[0], x.rank, x.score)).collect();
    assert_eq!(got, vec![(0x20, 1, 100), (0x10, 2, 100), (0x05, 3, 100)]);
    assert_eq!((r.next, w.get(&d).active_entries), (5, 2), "three left ACTIVE as winners");
    for (b, rank) in [(0x20u8, 1u8), (0x10, 2), (0x05, 3)] {
        let e: Entry = typed::get(&w.s, &keys::entry(&[b; 32])).unwrap();
        assert_eq!((e.status, e.rank, e.result_time), (2, rank, T0 + DAY));
    }
    let left: AuthorEntries = typed::get(&w.s, &keys::author_entries(&d, &author)).unwrap();
    assert_eq!(left.active, 2);
}
