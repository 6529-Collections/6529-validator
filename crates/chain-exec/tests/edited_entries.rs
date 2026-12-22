//! D248's status 5 EDITED (rule version 17): an entry its author replaced
//! takes WITHDRAWN's path in every rule that reads "not ACTIVE" (P61 1.16).
//! Its votes are released by VOTE_SET's take-back case, by the walk in the
//! voter's next VOTE_SET that needs the credit they hold (the walk runs
//! when check 15 or 16 fails and it can make the vote fit), and by
//! VOTE_RELEASE; the vote scan releases them; no count reads it; and no
//! operation for an ACTIVE entry takes it.
//!
//! One scenario runs twice on the same tree: once with the entry leaving
//! ACTIVE as WITHDRAWN (SUBMISSION_WITHDRAW), once as EDITED. Every step
//! gives the same code, detail and return in both runs, and after every
//! step the two trees are the same but for that entry's status: the root
//! of the EDITED tree, with that one byte read back as WITHDRAWN, is the
//! WITHDRAWN tree's root.

use chain_exec::decisions::entry::{self, At};
use chain_exec::decisions::scan::{self, ScanCredit};
use chain_exec::decisions::submission::{self, SubmitInputs};
use chain_exec::decisions::vote::{self, Limits, VoteInputs};
use chain_exec::decisions::{entry_status, phase, status, Work, NATIVE};
use chain_exec::handlers::{self, Cx};
use chain_exec::meter::Meter;
use chain_exec::numbers;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Decision, DecisionPolicy, Entry, ResultRecord, Vote, VoterBudget};
use chain_exec::{Block, EntryOrdinal, ExecError, Fail, Params, Signer};
use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, keccak256, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::{self, kind};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::submission_edit::EDIT_WINDOW_MS;
use chain_tx::wave_ops::{
    DecisionConfig, GroupRef, SettlementRequest, SubmissionCreate, SubmissionEdit, SubmissionWithdraw, VoteRelease,
    VoteSet,
};

const T0: u64 = 1_795_000_000_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const SLOT: u64 = 30_000;
const LIM: Limits = Limits { max_votes: 256 };
const BIG: u128 = 1_000_000_000;

fn id(label: &str) -> B32 {
    keccak256(format!("edited entries {label}").as_bytes())
}

fn work() -> Work {
    Work::at(3_700, 2_400)
}

/// A member, with `credit`.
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

/// The scan's credits by voter, two reads each.
struct Credits(Vec<(B32, u128)>);

impl ScanCredit for Credits {
    fn credit(&mut self, _: &dyn StateView, voter: &B32, _: &B32, _: &Decision, _: u128) -> Result<u128, ExecError> {
        Ok(self.0.iter().find(|(v, _)| v == voter).map_or(BIG, |(_, c)| *c))
    }
    fn reads(&mut self, _: &dyn StateView, _: &B32, _: &Decision) -> Result<u64, ExecError> {
        Ok(2)
    }
}

/// How the entry leaves ACTIVE in a run: SUBMISSION_WITHDRAW; leaving
/// with status EDITED alone (`entry::leave_by_id`), for the comparison with
/// WITHDRAWN on the same tree; or SUBMISSION_EDIT, which also makes the
/// new entry in its place.
#[derive(Clone, Copy, PartialEq)]
enum Leaves {
    Withdrawn,
    Edited,
    EditOp,
}

/// When e1 leaves, inside its 15-minute edit window (created at T0).
const LEAVES_AT: u64 = T0 + 12 * SLOT;

/// One run: its tree, the next height, and each step's (name, code,
/// detail, return).
struct Run {
    s: State,
    h: u64,
    log: Vec<(String, u16, u32, String)>,
}

impl Run {
    fn block(&mut self) -> u64 {
        self.h += 1;
        self.h
    }

    /// Runs `f` in an overlay at the next height; its writes stay when it
    /// passes. Logs its code, detail and `ret` of its return.
    fn step<T>(
        &mut self,
        name: &str,
        ret: impl Fn(&T) -> String,
        f: impl FnOnce(&mut dyn StateWrite, u64) -> Result<T, Fail>,
    ) {
        let h = self.block();
        let mut o = Overlay::new(&self.s);
        let r = f(&mut o, h);
        let d = o.into_diff();
        let (code, detail, out) = match r {
            Ok(t) => {
                self.s.apply(&d).unwrap();
                (0, 0, ret(&t))
            }
            Err(Fail::Rule(rj)) => (rj.code, rj.detail, String::new()),
            Err(Fail::Stop(e)) => panic!("{name}: the block stops: {e}"),
        };
        self.log.push((name.to_string(), code, detail, out));
    }

    #[allow(clippy::too_many_arguments)]
    fn vote(&mut self, name: &str, d: &B32, e: &B32, voter: &B32, amount: i64, tau: u64, credit: u128) {
        let prior = {
            let k = keys::vote(voter, d, e);
            match records::exists(&self.s, &k).unwrap() {
                true => typed::get::<Vote, _>(&self.s, &k).unwrap().updated_height,
                false => 0,
            }
        };
        let o = VoteSet {
            decision_id: *d,
            expected_config_version: 1,
            entry_id: *e,
            amount,
            prior_vote_version: prior,
            budget_scope: 1,
        };
        self.step(
            name,
            |w: &chain_exec::decisions::votes::Walked| format!("{}/{}", w.read, w.released),
            |s, h| {
                let ord = EntryOrdinal::new();
                let at = At { height: h, tau, ordinal: &ord };
                vote::set(s, &at, voter, &o, LIM, &work(), &Meter::unlimited(), &mut Fixed { credit })
            },
        );
    }

    fn budget(&self, voter: &B32, d: &B32) -> VoterBudget {
        typed::get(&self.s, &keys::voter_budget(voter, d)).unwrap()
    }

    fn has_vote(&self, voter: &B32, d: &B32, e: &B32) -> bool {
        records::exists(&self.s, &keys::vote(voter, d, e)).unwrap()
    }
}

fn config() -> DecisionConfig {
    DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -1_000_000,
        max_vote: 1_000_000,
        first_result: T0 + DAY,
        gaps: vec![DAY],
        rolling: true,
        time_lock: HOUR,
        winners_per_result: 2,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    }
}

/// A PUBLISHED decision written as DECISION_CREATE and DECISION_OPEN
/// write one.
fn decision(run: &mut Run) -> B32 {
    let h = run.block();
    let d_id = ids::object_id(&id("tx decision"), 0, kind::DECISION);
    let none = GroupRef::default();
    let cfg = config();
    let d = Decision {
        wave_id: id("wave"),
        config_version: 1,
        status: status::PUBLISHED,
        origin: NATIVE,
        submit_group: none,
        vote_group: none,
        next_result_time: cfg.first_result,
        phase: phase::OPEN,
        config: cfg.clone(),
        ..Decision::default()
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
    d_id
}

fn submit(run: &mut Run, d: &B32, label: &str, author: &B32, tau: u64) -> B32 {
    let mut cid = vec![0x01, 0x55, 0x12, 0x20];
    cid.extend(id(&format!("cid {label}")));
    let o = SubmissionCreate {
        decision_id: *d,
        expected_config_version: 1,
        manifest_hash: id(&format!("manifest {label}")),
        content_cid: cid,
    };
    let tx = id(&format!("tx {label}"));
    run.step(
        &format!("SUBMISSION_CREATE {label}"),
        |e: &B32| hex(e),
        |s, h| submission::create(s, h, tau, &tx, author, &o, 1_024, &mut Fixed { credit: 0 }),
    );
    ids::object_id(&tx, 0, kind::ENTRY)
}

/// One step of the scenario after its votes.
type Step = Box<dyn Fn(&mut Run)>;

/// The scenario, with entry e1 leaving ACTIVE as `how` at T0 + 1 h.
/// Returns the run and the ids it made.
fn scenario(how: Leaves, until: usize) -> (Run, B32, [B32; 2]) {
    let mut run = Run { s: State::new(), h: 100, log: Vec::new() };
    let d = decision(&mut run);
    let (a1, a2) = (id("author 1"), id("author 2"));
    let e1 = submit(&mut run, &d, "e1", &a1, T0);
    let e2 = submit(&mut run, &d, "e2", &a2, T0 + SLOT);
    let [v1, v2, v3, v4] = [id("voter 1"), id("voter 2"), id("voter 3"), id("voter 4")];
    let t = T0 + 10 * SLOT;
    run.vote("v1 e1", &d, &e1, &v1, 100, t, BIG);
    run.vote("v1 e2", &d, &e2, &v1, 50, t, BIG);
    run.vote("v2 e1", &d, &e1, &v2, 200, t + SLOT, BIG);
    run.vote("v3 e1", &d, &e1, &v3, 30, t + SLOT, BIG);
    run.vote("v4 e1", &d, &e1, &v4, -70, t + 2 * SLOT, BIG);
    run.vote("v4 e2", &d, &e2, &v4, 90, t + 2 * SLOT, BIG);
    let steps: Vec<Step> = vec![
        // The entry leaves ACTIVE.
        Box::new(move |run: &mut Run| {
            let e = typed::get::<Entry, _>(&run.s, &keys::entry(&e1)).unwrap();
            let o = SubmissionWithdraw { entry_id: e1, expected_version: e.version };
            run.step(
                "e1 leaves",
                |_: &()| String::new(),
                |s, h| match how {
                    Leaves::Withdrawn => submission::withdraw(s, h, LEAVES_AT, &a1, &o),
                    Leaves::Edited => entry::leave_by_id(s, h, &e1, entry_status::EDITED).map_err(Fail::Stop),
                    Leaves::EditOp => {
                        let edit = SubmissionEdit {
                            entry_id: e1,
                            expected_version: o.expected_version,
                            manifest_hash: id("manifest e1 edited"),
                            content_cid: [&[0x01, 0x55, 0x12, 0x20][..], &id("cid e1 edited")].concat(),
                        };
                        submission::edit(s, h, LEAVES_AT, &id("tx edit e1"), &a1, &edit, &mut Fixed { credit: 0 })
                            .map(|_| ())
                    }
                },
            );
        }),
        // A vote on it: 0x2609 naming field 3.
        Box::new(move |run: &mut Run| run.vote("v1 raises on e1", &d, &e1, &v1, 110, T0 + HOUR + SLOT, BIG)),
        // VOTE_SET's take-back case: v1's vote on it goes.
        Box::new(move |run: &mut Run| run.vote("v1 takes back e1", &d, &e1, &v1, 0, T0 + HOUR + SLOT, BIG)),
        // v2's next VOTE_SET needs the credit its vote on e1 holds (200 of
        // 200): check 15 fails, so the walk runs, releases that vote, and
        // the vote fits (1.16: the walk runs when it can make a vote fit).
        Box::new(move |run: &mut Run| run.vote("v2 votes on e2", &d, &e2, &v2, 20, T0 + HOUR + 2 * SLOT, 200)),
        // VOTE_RELEASE by anyone releases v3's.
        Box::new(move |run: &mut Run| {
            let o = VoteRelease { decision_id: d, voter: v3 };
            run.step(
                "VOTE_RELEASE v3",
                |w: &chain_exec::decisions::votes::Walked| format!("{}/{}", w.read, w.released),
                |s, h| vote::release(s, h, &o, LIM, &work(), &Meter::unlimited()),
            );
        }),
        // SUBMISSION_WITHDRAW takes no entry that is not ACTIVE.
        Box::new(move |run: &mut Run| {
            let e = typed::get::<Entry, _>(&run.s, &keys::entry(&e1)).unwrap();
            let o = SubmissionWithdraw { entry_id: e1, expected_version: e.version };
            run.step(
                "withdraw e1 again",
                |_: &()| String::new(),
                |s, h| submission::withdraw(s, h, T0 + HOUR + 3 * SLOT, &a1, &o),
            );
        }),
        // The next day's scan finds v4 over a credit of 50: its reduction
        // releases the vote on the entry that is not ACTIVE and keeps the
        // one on e2.
        Box::new(move |run: &mut Run| {
            let day = ((T0 + DAY) / DAY) as u32;
            assert!(scan::start(&mut run.s, day, day, true, true).unwrap());
            for i in 0..4 {
                let h = run.block();
                let ord = EntryOrdinal::new();
                let at = At { height: h, tau: T0 + 2 * HOUR + i * SLOT, ordinal: &ord };
                let sc = scan::step(&mut run.s, &at, 1_000_000, LIM.max_votes, &work(), &mut Credits(vec![(v4, 50)]))
                    .unwrap();
                let units: Vec<&str> = sc.units.iter().map(|u| u.name()).collect();
                run.log.push((format!("scan block {i}"), 0, 0, format!("{}:{}", sc.used, units.join(","))));
            }
        }),
        // The count at D reads e2 alone.
        Box::new(move |run: &mut Run| {
            let occurrence = typed::get::<Decision, _>(&run.s, &keys::decision(&d)).unwrap().next_occurrence;
            let op = Op::SettlementRequest(SettlementRequest { decision_id: d, occurrence, max_entries: 10 });
            let params = Params::new(Rules::row7_preview([0x67; 32]));
            let header = TxHeader { principal: ZERO32, key_type: 1, ..TxHeader::default() };
            let signer = Signer::Wallet { address: [0x11; 20] };
            let tdh = HeldLists::new();
            let ord = EntryOrdinal::new();
            let meter = Meter::unlimited();
            let tx = id("tx settle");
            run.step(
                "SETTLEMENT_REQUEST at D",
                |_: &()| String::new(),
                |s, h| {
                    let block = Block { height: h, time_ms: T0 + DAY + 1 };
                    let cx = Cx {
                        header: &header,
                        tx_id: &tx,
                        signer: &signer,
                        block: &block,
                        params: &params,
                        tdh: &tdh,
                        rosters: &chain_exec::consensus::NoRosters,
                        meter: &meter,
                        fee: None,
                        entry_ordinal: &ord,
                        cosigners: &[],
                        signer_key: None,
                        signed: &[],
                    };
                    handlers::run(s, &cx, &op)
                },
            );
        }),
    ];
    for f in steps.iter().take(until) {
        f(&mut run);
    }
    (run, d, [e1, e2])
}

/// The tree's root with entry `e`'s status read as `st`: a copy of its
/// records with that one changed.
fn root_with_status(s: &State, e: &B32, st: u8) -> B32 {
    let mut t = State::new();
    for (k, v) in s.entries().unwrap() {
        t.set(&k, v).unwrap();
    }
    let k = keys::entry(e);
    let en = typed::get::<Entry, _>(&t, &k).unwrap();
    typed::put(&mut t, &k, &Entry { status: st, ..en }).unwrap();
    t.roots().0
}

/// After every step, the same log and the same tree but e1's status.
#[test]
fn an_edited_entry_takes_the_withdrawn_entrys_path() {
    const STEPS: usize = 8;
    for until in 0..=STEPS {
        let (w, _, [e1, _]) = scenario(Leaves::Withdrawn, until);
        let (x, _, _) = scenario(Leaves::Edited, until);
        assert_eq!(w.log, x.log, "the logs through step {until}");
        if until == 0 {
            assert_eq!(w.s.roots(), x.s.roots());
            continue;
        }
        let ew = typed::get::<Entry, _>(&w.s, &keys::entry(&e1)).unwrap();
        let ex = typed::get::<Entry, _>(&x.s, &keys::entry(&e1)).unwrap();
        assert_eq!((ew.status, ex.status), (entry_status::WITHDRAWN, entry_status::EDITED), "step {until}");
        assert_eq!(root_with_status(&x.s, &e1, entry_status::WITHDRAWN), w.s.roots().0, "the trees after step {until}");
    }
}

/// What the scenario does, read from the EDITED run.
#[test]
fn the_votes_on_an_edited_entry_are_released_and_the_count_skips_it() {
    let (run, d, [e1, e2]) = scenario(Leaves::Edited, 8);
    let code = |name: &str| run.log.iter().find(|l| l.0 == name).map(|l| (l.1, l.2)).unwrap();
    assert_eq!(code("v1 raises on e1"), (chain_tx::codes::ENTRY_NOT_ACTIVE, 3 << 16));
    assert_eq!(code("v1 takes back e1").0, 0);
    assert_eq!(code("withdraw e1 again").0, chain_tx::codes::ENTRY_NOT_ACTIVE);
    let [v1, v2, v3, v4] = [id("voter 1"), id("voter 2"), id("voter 3"), id("voter 4")];
    for v in [v1, v2, v3, v4] {
        assert!(!run.has_vote(&v, &d, &e1), "a vote on the EDITED entry is left: {}; the log {:?}", hex(&v), run.log);
    }
    assert!(run.has_vote(&v1, &d, &e2) && run.has_vote(&v2, &d, &e2) && run.has_vote(&v4, &d, &e2));
    assert_eq!((run.budget(&v1, &d).spent, run.budget(&v2, &d).spent), (50, 20), "v1's and v2's credit is back");
    assert_eq!(run.budget(&v3, &d).active_votes, 0);
    let walked = run.log.iter().find(|l| l.0 == "v2 votes on e2").unwrap();
    assert_eq!(walked.3, "1/1", "the walk read and released v2's vote on e1");
    let scanned: Vec<&String> = run.log.iter().filter(|l| l.0.starts_with("scan block")).map(|l| &l.3).collect();
    assert!(scanned.iter().any(|u| u.contains("released")), "the scan released v4's vote on e1: {scanned:?}");
    let r = typed::get::<ResultRecord, _>(&run.s, &keys::result(&d, T0 + DAY)).unwrap();
    assert_eq!(r.winners.iter().map(|w| w.entry_id).collect::<Vec<_>>(), [e2], "the count read e2 alone");
}

/// SUBMISSION_EDIT's votes go the same way (D248): every vote on the
/// EDITED entry is released by the take-back case, the walk, VOTE_RELEASE
/// or the scan, with the codes a withdrawal gives, and the count reads the
/// new entry in its place, never the old one.
#[test]
fn an_edits_old_votes_are_released_by_the_same_rules() {
    let (run, d, [e1, e2]) = scenario(Leaves::EditOp, 8);
    let new = ids::object_id(&id("tx edit e1"), 0, kind::ENTRY);
    let old = typed::get::<Entry, _>(&run.s, &keys::entry(&e1)).unwrap();
    assert_eq!((old.status, old.version), (entry_status::EDITED, 2));
    let [v1, v2, v3, v4] = [id("voter 1"), id("voter 2"), id("voter 3"), id("voter 4")];
    for v in [v1, v2, v3, v4] {
        assert!(!run.has_vote(&v, &d, &e1), "a vote on the EDITED entry is left: {}; the log {:?}", hex(&v), run.log);
    }
    assert_eq!((run.budget(&v1, &d).spent, run.budget(&v2, &d).spent), (50, 20));
    let (w, _, _) = scenario(Leaves::Withdrawn, 8);
    let codes = |r: &Run| {
        r.log.iter().filter(|l| !l.0.starts_with("scan block")).map(|l| (l.0.clone(), l.1, l.2)).collect::<Vec<_>>()
    };
    assert_eq!(codes(&run), codes(&w), "the same codes as a withdrawal");
    let r = typed::get::<ResultRecord, _>(&run.s, &keys::result(&d, T0 + DAY)).unwrap();
    assert!(r.winners.iter().all(|w| w.entry_id != e1), "the count never reads the EDITED entry");
    assert!(r.winners.iter().any(|w| w.entry_id == e2));
    assert!(records::exists(&run.s, &keys::entry(&new)).unwrap());
}

/// SUBMISSION_EDIT's effects and checks (D248): the new entry takes the
/// old one's list place and `createdMs` and starts at zero; the counts do
/// not move; a second edit inside the 15 minutes passes, one after them
/// fails EDIT_WINDOW_CLOSED; another author, a stale version, an entry no
/// longer ACTIVE and a due decision are refused.
#[test]
fn an_edit_replaces_the_entry_in_its_place() {
    let mut run = Run { s: State::new(), h: 100, log: Vec::new() };
    let d = decision(&mut run);
    let (a1, a2) = (id("author 1"), id("author 2"));
    let e1 = submit(&mut run, &d, "e1", &a1, T0);
    let e2 = submit(&mut run, &d, "e2", &a2, T0 + SLOT);
    run.vote("v1 e1", &d, &e1, &id("voter 1"), 100, T0 + 2 * SLOT, BIG);
    let before = typed::get::<Decision, _>(&run.s, &keys::decision(&d)).unwrap();
    let edit = |entry_id: B32, v: u32, n: u8| SubmissionEdit {
        entry_id,
        expected_version: v,
        manifest_hash: [n; 32],
        content_cid: [&[0x01, 0x55, 0x12, 0x20][..], &[n; 32]].concat(),
    };
    let try_edit = |run: &mut Run, name: &str, p: &B32, o: SubmissionEdit, tau: u64| -> Result<B32, Fail> {
        let h = run.block();
        let mut ov = Overlay::new(&run.s);
        let r = submission::edit(&mut ov, h, tau, &id(&format!("tx {name}")), p, &o, &mut Fixed { credit: 0 });
        let diff = ov.into_diff();
        if r.is_ok() {
            run.s.apply(&diff).unwrap();
        }
        r
    };
    let refused = |code: u16, field: u32| Err(Fail::Rule(chain_tx::codes::Reject::field(code, field, 0)));
    // Not the author; a stale version.
    assert_eq!(try_edit(&mut run, "x", &a2, edit(e1, 1, 7), T0 + 3 * SLOT), refused(0x1004, 1));
    assert_eq!(try_edit(&mut run, "x", &a1, edit(e1, 2, 7), T0 + 3 * SLOT), refused(0x1001, 2));
    // The first edit at 5 minutes.
    let first = try_edit(&mut run, "edit 1", &a1, edit(e1, 1, 7), T0 + 10 * SLOT).unwrap();
    let h1 = run.h;
    assert_eq!(first, ids::object_id(&id("tx edit 1"), 0, kind::ENTRY));
    let old = typed::get::<Entry, _>(&run.s, &keys::entry(&e1)).unwrap();
    let new = typed::get::<Entry, _>(&run.s, &keys::entry(&first)).unwrap();
    assert_eq!((old.status, old.version, old.total), (entry_status::EDITED, 2, 100), "its votes stay");
    assert_eq!(
        (new.status, new.version, new.total, new.integral, new.list_index, new.created_ms, new.author),
        (entry_status::ACTIVE, 1, 0, 0, old.list_index, T0, a1)
    );
    assert_eq!((new.manifest_hash, new.t_last, new.history_next), ([7; 32], T0 + 10 * SLOT, 0));
    let at: chain_exec::typed::DecisionEntryAt =
        typed::get(&run.s, &keys::decision_entry_at(&d, old.list_index)).unwrap();
    assert_eq!(at.entry_id, first, "the new entry in the old one's place");
    let after = typed::get::<Decision, _>(&run.s, &keys::decision(&d)).unwrap();
    assert_eq!(after, Decision { left_height: h1, ..before.clone() }, "the counts do not move");
    let ae: chain_exec::typed::AuthorEntries = typed::get(&run.s, &keys::author_entries(&d, &a1)).unwrap();
    assert_eq!(ae.active, 1);
    assert!(records::exists(&run.s, &keys::id_to_number(chain_tx::numbers::KIND_ENTRY, &ZERO32, &first)).unwrap());
    // The old entry again: no longer ACTIVE.
    assert_eq!(try_edit(&mut run, "x", &a1, edit(e1, 2, 8), T0 + 11 * SLOT), refused(0x2609, 1));
    // A second edit before 15 minutes, of the new entry: passes; the window
    // still counts from T0.
    let second = try_edit(&mut run, "edit 2", &a1, edit(first, 1, 8), T0 + EDIT_WINDOW_MS - 1).unwrap();
    assert_eq!(typed::get::<Entry, _>(&run.s, &keys::entry(&second)).unwrap().created_ms, T0);
    // At T0 + 15 minutes the window is closed.
    assert_eq!(
        try_edit(&mut run, "x", &a1, edit(second, 1, 9), T0 + EDIT_WINDOW_MS),
        refused(chain_tx::codes::EDIT_WINDOW_CLOSED, 1)
    );
    // e2, inside its window but with the decision due: 0x2601.
    let mut due = typed::get::<Decision, _>(&run.s, &keys::decision(&d)).unwrap();
    due.next_result_time = T0 + 5 * SLOT;
    typed::put(&mut run.s, &keys::decision(&d), &due).unwrap();
    assert_eq!(try_edit(&mut run, "x", &a2, edit(e2, 1, 9), T0 + 6 * SLOT), refused(0x2601, 1));
}
