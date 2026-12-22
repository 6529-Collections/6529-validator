//! P61 1.28's vectors for the decision export, which rule version 18
//! opens (`vectors-decisions.json`'s `exportSettings`, from the
//! reference's `vectors_decisions.py` `export_vectors` in
//! draft A), replayed through chain-exec: DECISION_EXPORT_SET's step 6
//! (`step6`) and handler (`checks`, `draftThenOpen`, `series`,
//! `approve`, `legacy`), the lookup (`search`), `winnersHash` and the
//! price.
//!
//! The reference computes them over rule version 7's rule set with the
//! export opened (`over_row_7`), whose prices its SETTLEMENT_REQUEST steps
//! name, so the replay runs there. The handler reads no value a later row
//! changes: `checks` and `draftThenOpen` run again under rule version
//! 18's rule set (`Rules::export_preview`), each step's code, detail and
//! returned value the log's, and so does the price.
//!
//! Each log runs one tree, as the reference does, and each step is checked
//! against the log: its code and detail, what it returned, and the root
//! and record count of the records the reference's tree holds. The
//! reference's handlers take the wave and the membership answers as
//! inputs and never write a Wave, so the replay holds each Wave the
//! reference puts (its `_wave`) and compares that record in place of the
//! node's, whose `decisions` its DECISION_CREATE moves; the manager holds
//! an ADMIN grant on each wave (a record the reference's tree does not
//! hold). DECISION_CREATE, DECISION_OPEN, DECISION_ARCHIVE,
//! SETTLEMENT_REQUEST and DECISION_EXPORT_SET run the node's handlers;
//! SUBMISSION_CREATE and VOTE_SET their cores, with the reference's fixed
//! membership and credit answers (`Fixed`). The `legacy` log's import runs
//! the waves import's writer over the rows the reference imports.

use chain_exec::decisions::entry::At;
use chain_exec::decisions::export::{self, Lookup};
use chain_exec::decisions::submission::{self, SubmitInputs};
use chain_exec::decisions::vote::{self, Limits, VoteInputs};
use chain_exec::decisions::votes::Walked;
use chain_exec::decisions::{status, Work, LEGACY};
use chain_exec::handlers::{self, export_set, Cx};
use chain_exec::import::waves::WavesPlan;
use chain_exec::import::{Plan, Units};
use chain_exec::meter::Meter;
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, Decision, Meta, ResultRecord, RoleGrant, Wave};
use chain_exec::{Block, EntryOrdinal, Fail, Params, Signer};
use chain_state::keys::{self, family_of};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ids::{self, kind};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::wave_ops::{
    self as wave_ops, DecisionArchive, DecisionConfig, DecisionCreate, DecisionExportSet, DecisionOpen, GroupRef,
    SettlementRequest, SubmissionCreate, VoteSet,
};
use chain_tx::waves_file::{DecisionRow, EntryRow, Header, ResultRow, WavesFile, WinnerRow};
use chain_tx::work;
use serde_json::{json, Value as Json};

const T0: u64 = 1_795_000_000_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const SLOT: u64 = 30_000;
const MAX_VOTE_ABS: i64 = (1 << 53) - 1;
const NETWORK: B32 = [0x67; 32];
const LIM: Limits = Limits { max_votes: 256 };
const BIG: u128 = 1_000_000_000;

/// Rule version 7's rule set with the decision export opened over its
/// definition, as the reference computes the vectors.
fn over_row_7() -> Rules {
    chain_tx::decisions_export::opened(Rules::row7_preview(NETWORK))
}

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/vectors-decisions.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The vector group `exportSettings.<name>`.
fn group(name: &str) -> Json {
    let v = vectors();
    let g = &v["exportSettings"][name];
    assert!(!g.is_null(), "vectors-decisions.json has no exportSettings.{name}: its copy predates P61 1.28");
    g.clone()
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

/// The export line the reference's vectors set, `0x5aae` and `0xeaed`
/// around 16 zero bytes, and another.
fn line() -> [u8; 20] {
    let mut l = [0; 20];
    l[..2].copy_from_slice(&[0x5a, 0xae]);
    l[18..].copy_from_slice(&[0xea, 0xed]);
    l
}
const OTHER: [u8; 20] = [0x11; 20];

/// The reference's `body(d_id, hv, ln, notice, window, w)`: with a line,
/// a day's notice (step 6's floor) and a week's window; with none, 0 and 0.
fn body(d: &B32, hv: u32, ln: [u8; 20], w: &B32) -> DecisionExportSet {
    let (notice, window) = if ln == [0; 20] { (0, 0) } else { (86_400, 604_800) };
    DecisionExportSet {
        wave_id: *w,
        decision_id: *d,
        expected_export_version: hv,
        export_line: ln,
        export_notice_sec: notice,
        export_window_sec: window,
    }
}

/// The answers of other sections an entry and a vote read, as the
/// reference's `_entry` and `_vote` fix them: a member, with credit 10^9.
struct Fixed;

impl VoteInputs for Fixed {
    fn member(&mut self, _: &dyn StateView, _: &GroupRef) -> Result<bool, Fail> {
        Ok(true)
    }
    fn credit(&mut self, _: &dyn StateView, _: &B32, _: &Decision, _: u128) -> Result<u128, Fail> {
        Ok(BIG)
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

/// Whether the reference's tree holds the node's record at `key`: the
/// decisions' families, 0x0601 to 0x0616 with the export's, the DECISION
/// and ENTRY numbers (kinds 9 and 10), and the queue. Its Waves are
/// compared apart (`Run::waves`).
fn reference_record(key: &[u8]) -> bool {
    match family_of(key) {
        Some(0x0601..=0x0616) | Some(0x1101..=0x1104) => true,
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
    tau: u64,
    params: Params,
    log: Vec<Json>,
    at: usize,
    /// The Waves the reference put, as it holds them.
    waves: Vec<(B32, Wave)>,
    /// Whether each step's root and record count, and a settlement's
    /// opWork, are compared too: the reference's own rule set's run.
    whole: bool,
}

impl Run {
    fn new(log: &Json) -> Run {
        Run::under(log, over_row_7(), true)
    }

    /// The log run under `rules`; `whole` as `Run::whole`.
    fn under(log: &Json, rules: Rules, whole: bool) -> Run {
        Run {
            s: State::new(),
            h: 100,
            tau: T0,
            params: Params::new(rules),
            log: log.as_array().cloned().unwrap_or_default(),
            at: 0,
            waves: Vec::new(),
            whole,
        }
    }

    /// The reference's `_wave`: a Wave its controller `ctrl` holds, which
    /// the manager manages here by an ADMIN grant.
    fn wave(&mut self, wave_id: &B32, ctrl: &B32, st: u8) {
        let w = Wave {
            version: 1,
            controller: *ctrl,
            wave_type: 1,
            status: st,
            policy_version: 1,
            policy_hash: id("policy"),
            origin: 1,
            ..Wave::default()
        };
        typed::put(&mut self.s, &keys::wave(wave_id), &w).unwrap();
        let grant = RoleGrant { version: 1, granted_by: *ctrl, expires_at: 0 };
        typed::put(&mut self.s, &keys::role_grant(wave_id, wave_ops::role::ADMIN, &id("manager")), &grant).unwrap();
        self.waves.push((*wave_id, w));
    }

    fn block(&mut self, tau: u64) -> Block {
        self.h += 1;
        self.tau = tau;
        Block { height: self.h, time_ms: tau }
    }

    /// The records the reference's tree holds, and their root.
    fn reference_root(&self) -> (B32, u64) {
        let mut t = State::new();
        for (k, v) in self.s.entries().unwrap() {
            if reference_record(&k) {
                t.set(&k, v).unwrap();
            }
        }
        for (w_id, w) in &self.waves {
            typed::put(&mut t, &keys::wave(w_id), w).unwrap();
        }
        (t.roots().0, t.len().0)
    }

    /// Checks the log's next step: its name, code, detail, what it
    /// returned, and the root and count.
    fn check(&mut self, name: &str, r: &Result<(), Fail>, returned: Option<Json>) -> Json {
        let want = self.log[self.at].clone();
        self.at += 1;
        assert_eq!(want["op"].as_str().unwrap(), name, "step {}", want["step"]);
        let (code, detail) = match r {
            Ok(()) => (0, 0),
            Err(Fail::Rule(r)) => (u64::from(r.code), u64::from(r.detail)),
            Err(Fail::Stop(e)) => panic!("{name}: the block stops: {e}"),
        };
        assert_eq!((code, detail), (want["code"].as_u64().unwrap(), want["detail"].as_u64().unwrap()), "{name}");
        if let (Some(got), Some(w)) = (returned, want.get("returned")) {
            assert_eq!(&got, w, "{name}: returned");
        }
        if !self.whole {
            return want;
        }
        let (root, n) = self.reference_root();
        assert_eq!(hex(&root), want["appStateRoot"].as_str().unwrap(), "{name}: the root");
        assert_eq!(n, want["records"].as_u64().unwrap(), "{name}: the records");
        want
    }

    /// Runs `f` as principal `p`'s wallet (zero for an address account) in
    /// `block`, with tx id `_id("tx " + label)`, and keeps its writes when
    /// it succeeds. Returns its result and the opWork it metered.
    fn exec<T>(
        &mut self,
        p: B32,
        label: &str,
        block: Block,
        f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<T, Fail>,
    ) -> (Result<T, Fail>, u64) {
        let address = [0x11; 20];
        let header = TxHeader {
            principal: p,
            key_type: 1,
            key_id: chain_tx::hash::address_word(&address),
            ..TxHeader::default()
        };
        let signer = Signer::Wallet { address };
        let meter = Meter::unlimited();
        let tx_id = id(&format!("tx {label}"));
        let tdh = HeldLists::new();
        let ordinal = EntryOrdinal::new();
        let cx = Cx {
            header: &header,
            tx_id: &tx_id,
            signer: &signer,
            block: &block,
            params: &self.params,
            tdh: &tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut o = Overlay::new(&self.s);
        let r = f(&mut o, &cx);
        let diff = o.into_diff();
        if r.is_ok() {
            self.s.apply(&diff).unwrap();
        }
        (r, meter.op_work())
    }

    fn op(&mut self, p: B32, label: &str, tau: u64, op: &Op) -> Result<(), Fail> {
        let block = self.block(tau);
        self.exec(p, label, block, |s, cx| handlers::run(s, cx, op)).0
    }

    fn decision(&self, d: &B32) -> Decision {
        typed::get(&self.s, &keys::decision(d)).unwrap()
    }

    fn result(&self, d: &B32, d_ms: u64) -> ResultRecord {
        typed::get(&self.s, &keys::result(d, d_ms)).unwrap()
    }

    /// DECISION_CREATE by the manager in `wave`, logged as `name`.
    fn create(&mut self, name: &str, label: &str, wave: &B32, cfg: DecisionConfig, tau: u64) -> B32 {
        let body = DecisionCreate {
            wave_id: *wave,
            expected_version: 1,
            submit_group: GroupRef::default(),
            vote_group: GroupRef::default(),
            metadata_cid: vec![],
            decision: Box::new(cfg),
        };
        let r = self.op(id("manager"), label, tau, &Op::DecisionCreate(Box::new(body)));
        let d = ids::object_id(&id(&format!("tx {label}")), 0, kind::DECISION);
        let want = self.check(name, &r, Some(json!([hex(&d), 1])));
        if let Some(w) = want.get("decisionId") {
            assert_eq!(w.as_str().unwrap(), hex(&d), "{name}");
        }
        d
    }

    /// The reference's `_decision`: DECISION_CREATE and DECISION_OPEN by
    /// the manager, in wave `_id("wave")`.
    fn decision_life(&mut self, label: &str, cfg: DecisionConfig, tau: u64) -> B32 {
        let d = self.create(&format!("DECISION_CREATE {label}"), label, &id("wave"), cfg, tau);
        self.open(&format!("DECISION_OPEN {label}"), &d, tau);
        d
    }

    fn open(&mut self, name: &str, d: &B32, tau: u64) {
        let o = Op::DecisionOpen(DecisionOpen { decision_id: *d, expected_config_version: 1, ..Default::default() });
        let r = self.op(id("manager"), "open", tau, &o);
        self.check(name, &r, None);
    }

    /// The reference's `_settle`: SETTLEMENT_REQUEST from an address
    /// account, its opWork checked against the log's.
    fn settle(&mut self, d: &B32, n: u16, tau: u64, label: &str) {
        let occurrence = self.decision(d).next_occurrence;
        let op = Op::SettlementRequest(SettlementRequest { decision_id: *d, occurrence, max_entries: n });
        let block = self.block(tau);
        let (r, op_work) = self.exec(ZERO32, "settle", block, |s, cx| handlers::run(s, cx, &op));
        let want = self.check(&format!("SETTLEMENT_REQUEST {label}"), &r, None);
        if r.is_ok() && self.whole {
            let base = vectors()["rv7Prices"]["ops"]["SETTLEMENT_REQUEST"]["opWork"].as_u64().unwrap();
            assert_eq!(Some(base + op_work), want["returned"]["opWork"].as_u64(), "{label}: opWork");
        }
    }

    /// The reference's `_entry`: SUBMISSION_CREATE by `author`.
    fn entry(&mut self, d: &B32, label: &str, author: &B32, tau: u64) -> B32 {
        let h = self.block(tau).height;
        let mut cid = vec![0x01, 0x55, 0x12, 0x20];
        cid.extend(id(&format!("cid {label}")));
        let o = SubmissionCreate {
            decision_id: *d,
            expected_config_version: 1,
            manifest_hash: id(&format!("manifest {label}")),
            content_cid: cid,
        };
        let tx = id(&format!("tx {label}"));
        let mut ov = Overlay::new(&self.s);
        let r = submission::create(&mut ov, h, tau, &tx, author, &o, 1_024, &mut Fixed);
        let diff = ov.into_diff();
        let e = r.clone().ok();
        if r.is_ok() {
            self.s.apply(&diff).unwrap();
        }
        self.check(&format!("SUBMISSION_CREATE {label}"), &r.map(|_| ()), e.map(|e| json!(hex(&e))));
        ids::object_id(&tx, 0, kind::ENTRY)
    }

    /// The reference's `_vote`: VOTE_SET in a block of its own, with
    /// credit 10^9.
    fn vote(&mut self, d: &B32, e: &B32, voter: &B32, amount: i64, tau: u64, label: &str) {
        let h = self.block(tau).height;
        let prior = {
            let k = keys::vote(voter, d, e);
            match records::exists(&self.s, &k).unwrap() {
                true => typed::get::<typed::Vote, _>(&self.s, &k).unwrap().updated_height,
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
        let ordinal = EntryOrdinal::new();
        let at = At { height: h, tau, ordinal: &ordinal };
        let mut ov = Overlay::new(&self.s);
        let r = vote::set(&mut ov, &at, voter, &o, LIM, &Work::at(3_700, 2_400), &Meter::unlimited(), &mut Fixed);
        let diff = ov.into_diff();
        let walked = r.clone().ok().map(|w: Walked| json!([w.read, w.released]));
        if r.is_ok() {
            self.s.apply(&diff).unwrap();
        }
        self.check(&format!("VOTE_SET {label}"), &r.map(|_| ()), walked);
    }

    /// The reference's `setx`: DECISION_EXPORT_SET's handler as `signer`'s
    /// wallet, without a block of its own; returns its result.
    fn set_export(&mut self, signer: &B32, b: &DecisionExportSet) -> Result<u32, Fail> {
        let block = Block { height: self.h, time_ms: self.tau };
        self.exec(*signer, "export", block, |s, cx| export_set::set(s, cx, b)).0
    }

    /// `setx` checked against the log's next step.
    fn setx(&mut self, label: &str, b: &DecisionExportSet, signer: &B32) -> u64 {
        let r = self.set_export(signer, b);
        let returned = r.as_ref().ok().map(|v| json!(v));
        let want = self.check(&format!("DECISION_EXPORT_SET {label}"), &r.map(|_| ()), returned);
        want["code"].as_u64().unwrap()
    }

    fn done(&self) {
        assert_eq!(self.at, self.log.len(), "every step of the log ran");
    }
}

/// 1.28's definition (the reference's `_definition`): every version read,
/// the highest with `fromOccurrence <= k`; 0 for none and for one with a
/// zero line.
fn by_definition(s: &State, d: &B32, k: u32) -> u32 {
    let head = export::head(s, d).unwrap();
    let best = (1..=head).filter(|v| export::version(s, d, *v).unwrap().from_occurrence <= k).max();
    match best {
        Some(v) if export::version(s, d, v).unwrap().export_line != [0; 20] => v,
        _ => 0,
    }
}

fn found(s: &State, d: &B32, k: u32) -> Lookup {
    export::settings_for(s, d, k).unwrap()
}

/// The version the export reads for the result at (d, D), or `None`, by
/// `settings_for_result`, the reference's `export_of_result`: a FINAL,
/// DECIDED, NATIVE result alone reads one; it reads the Result and then,
/// for such a result alone, the search.
fn of_result(s: &State, d: &B32, d_ms: u64) -> Option<u32> {
    let got = export::settings_for_result(s, d, d_ms).unwrap();
    let r = got.result.clone().unwrap_or_default();
    let reads = if export::exported(&r) { found(s, d, r.occurrence).reads + 1 } else { 1 };
    assert_eq!(got.lookup.reads, reads, "the reads of the result at {d_ms}");
    got.lookup.settings.map(|x| x.version)
}

#[test]
fn step_6() {
    let g = group("step6");
    let rules = over_row_7();
    let base = body(&id("d"), 0, line(), &id("wave"));
    let cases = g.as_array().unwrap();
    assert_eq!(cases.len(), 14, "the twelve and the notice's floor, refused at 0 and at 86,399");
    for case in cases {
        let mut b = base.clone();
        for (k, v) in case["change"].as_object().unwrap() {
            let n = || v.as_u64().unwrap() as u32;
            match k.as_str() {
                "waveId" => b.wave_id = unhex32(v.as_str().unwrap()).unwrap(),
                "decisionId" => b.decision_id = unhex32(v.as_str().unwrap()).unwrap(),
                "expectedExportVersion" => b.expected_export_version = n(),
                "exportLine" => b.export_line = unhex(v.as_str().unwrap()).unwrap().try_into().unwrap(),
                "exportNoticeSec" => b.export_notice_sec = n(),
                "exportWindowSec" => b.export_window_sec = n(),
                other => panic!("a change to {other}"),
            }
        }
        let got = match Op::DecisionExportSet(b).check(&TxHeader::default(), &rules) {
            Ok(()) => (0, 0),
            Err(r) => (u64::from(r.code), u64::from(r.detail)),
        };
        assert_eq!(got, (case["code"].as_u64().unwrap(), case["detail"].as_u64().unwrap()), "{}", case["change"]);
    }
}

#[test]
fn checks() {
    checks_in(Run::new(&group("checks")["log"]));
}

/// `checks` under rule version 18's rule set: each step's code, detail and
/// returned value the log's.
#[test]
fn checks_at_rule_version_18() {
    checks_in(Run::under(&group("checks")["log"], Rules::export_preview(NETWORK), false));
}

/// The `checks` log: each refusal in the handler's order, the first set
/// and the two that follow it.
fn checks_in(mut run: Run) {
    let (w, ctrl) = (id("wave"), id("controller"));
    run.wave(&w, &ctrl, wave_ops::wave::OPEN);
    run.wave(&id("closed wave"), &ctrl, wave_ops::wave::CLOSED);
    run.wave(&id("wave b"), &ctrl, wave_ops::wave::OPEN);
    let live = run.decision_life("export live", config(), T0);
    let gone = run.decision_life("export archived", config(), T0);
    let arch = Op::DecisionArchive(DecisionArchive { decision_id: gone, expected_config_version: 1, disposition: 1 });
    let r = run.op(ctrl, "archive", T0 + 1, &arch);
    run.check("DECISION_ARCHIVE", &r, None);
    let once = DecisionConfig { first_result: T0 + DAY, gaps: vec![], rolling: false, ..config() };
    let ended = run.decision_life("export ended", once, T0);
    run.settle(&ended, 10, T0 + DAY, "the only occurrence");
    assert_eq!(run.decision(&ended).status, status::ENDED);
    let in_b = run.create("DECISION_CREATE in wave b", "in b", &id("wave b"), config(), T0);
    let manager = id("manager");
    let steps: [(&str, DecisionExportSet, B32); 12] = [
        ("no wave", body(&live, 0, line(), &id("nowhere")), ctrl),
        ("a closed wave", body(&live, 0, line(), &id("closed wave")), ctrl),
        ("a manager, not the controller", body(&live, 0, line(), &w), manager),
        ("no such decision", body(&id("none"), 0, line(), &w), ctrl),
        ("a decision of another wave", body(&in_b, 0, line(), &w), ctrl),
        ("a stale version on an ARCHIVED decision: the version first", body(&gone, 1, line(), &w), ctrl),
        ("an ARCHIVED decision", body(&gone, 0, line(), &w), ctrl),
        ("an ENDED decision", body(&ended, 0, line(), &w), ctrl),
        ("no head and a zero line: nothing changes", body(&live, 0, [0; 20], &w), ctrl),
        ("the first set", body(&live, 0, line(), &w), ctrl),
        ("a stale version", body(&live, 0, OTHER, &w), ctrl),
        ("the same settings", body(&live, 1, line(), &w), ctrl),
    ];
    for (label, b, signer) in &steps {
        run.setx(label, b, signer);
    }
    run.done();
}

#[test]
fn a_draft_then_its_opening() {
    let g = group("draftThenOpen");
    draft_then_open_in(&g, Run::new(&g["log"]));
}

/// `a_draft_then_its_opening` under rule version 18's rule set: each step's
/// code, detail and returned value, and the versions it leaves, the log's.
#[test]
fn a_draft_then_its_opening_at_rule_version_18() {
    let g = group("draftThenOpen");
    draft_then_open_in(&g, Run::under(&g["log"], Rules::export_preview(NETWORK), false));
}

/// The `draftThenOpen` log: a DRAFT's sets bind from occurrence 0 whatever
/// its `nextOccurrence`, a stop from 0 stores no record, and once it is
/// PUBLISHED a set binds from the occurrence after the one open.
fn draft_then_open_in(g: &Json, mut run: Run) {
    let (w, ctrl) = (id("wave"), id("controller"));
    run.wave(&w, &ctrl, wave_ops::wave::OPEN);
    let draft = run.create("DECISION_CREATE a draft", "draft", &w, config(), T0);
    // An import left it at occurrence 5.
    let mut d = run.decision(&draft);
    d.next_occurrence = 5;
    typed::put(&mut run.s, &keys::decision(&draft), &d).unwrap();
    run.setx("DRAFT: from 0, not 5", &body(&draft, 0, line(), &w), &ctrl);
    run.setx("DRAFT: stop, from 0, no record", &body(&draft, 1, [0; 20], &w), &ctrl);
    run.setx("DRAFT: after the stop", &body(&draft, 2, OTHER, &w), &ctrl);
    assert!(!records::exists(&run.s, &keys::decision_export(&draft, 2)).unwrap());
    run.open("DECISION_OPEN", &draft, T0 + 1);
    run.setx("PUBLISHED, occurrence 0 open: from 1", &body(&draft, 3, line(), &w), &ctrl);
    run.done();
    for (k, v) in g["versionByOccurrence"].as_object().unwrap() {
        let k: u32 = k.parse().unwrap();
        assert_eq!(found(&run.s, &draft, k).settings.map(|x| u64::from(x.version)), v.as_u64(), "occurrence {k}");
    }
    let from: Vec<u64> =
        (1..=4).map(|n| u64::from(export::version(&run.s, &draft, n).unwrap().from_occurrence)).collect();
    assert_eq!(json!(from), g["fromOccurrence"]);
}

#[test]
fn due_and_passed_over_times() {
    let g = group("series");
    let mut run = Run::new(&g["log"]);
    let (w, ctrl) = (id("wave"), id("controller"));
    run.wave(&w, &ctrl, wave_ops::wave::OPEN);
    let d = run.decision_life("export series", config(), T0);
    run.setx("occurrence 0 open: from 1", &body(&d, 0, line(), &w), &ctrl);
    run.setx("occurrence 0 still open, before its count: from 1 again", &body(&d, 1, OTHER, &w), &ctrl);
    assert_eq!(export::version(&run.s, &d, 2).unwrap().from_occurrence, 1);
    run.settle(&d, 10, T0 + 4 * DAY + SLOT, "occurrence 0, three times passed over");
    assert_eq!(u64::from(run.decision(&d).next_occurrence), g["nextOccurrence"].as_u64().unwrap());
    assert_eq!(of_result(&run.s, &d, T0 + DAY), None, "occurrence 0 keeps no export");
    run.setx("occurrence 4 open: from 5", &body(&d, 2, [0; 20], &w), &ctrl);
    run.done();
    for (k, v) in g["versionByOccurrence"].as_object().unwrap() {
        let k: u32 = k.parse().unwrap();
        assert_eq!(u64::from(by_definition(&run.s, &d, k)), v.as_u64().unwrap(), "occurrence {k}");
        let l = found(&run.s, &d, k);
        assert_eq!(l.settings.map_or(0, |x| x.version), by_definition(&run.s, &d, k), "occurrence {k}: the search");
    }
}

#[test]
fn approves_are_occurrences() {
    let g = group("approve");
    let mut run = Run::new(&g["log"]);
    let (w, ctrl) = (id("wave"), id("controller"));
    run.wave(&w, &ctrl, wave_ops::wave::OPEN);
    let cfg = DecisionConfig {
        kind: 2,
        first_result: 0,
        gaps: vec![],
        rolling: false,
        time_lock: 0,
        threshold: 10,
        max_winners: 0,
        ..config()
    };
    let ap = run.decision_life("export approve", cfg, T0);
    let ents: Vec<B32> = (0..2).map(|i| run.entry(&ap, &format!("xa{i}"), &id(&format!("xaa{i}")), T0)).collect();
    run.setx("APPROVE, approval 0 open: from 1", &body(&ap, 0, line(), &w), &ctrl);
    run.vote(&ap, &ents[0], &id("xv"), 10, T0 + HOUR, "approval 0");
    run.vote(&ap, &ents[1], &id("xv"), 10, T0 + HOUR + SLOT, "approval 1");
    run.done();
    assert_eq!(of_result(&run.s, &ap, T0 + HOUR), None, "approval 0 keeps no export");
    assert_eq!(of_result(&run.s, &ap, T0 + HOUR + SLOT), Some(1));
    assert_eq!(run.result(&ap, T0 + HOUR + SLOT).occurrence, 1);
}

/// A DecisionConfig as the Waves v1 file carries it: the same fields.
fn file_config(c: &DecisionConfig) -> chain_tx::waves_file::DecisionConfig {
    chain_tx::waves_file::DecisionConfig {
        kind: c.kind,
        credit_source: c.credit_source,
        credit_param: c.credit_param,
        creditor: c.creditor,
        credit_scope: c.credit_scope,
        credit_mode: c.credit_mode,
        min_vote: c.min_vote,
        max_vote: c.max_vote,
        per_entry_cap: c.per_entry_cap,
        participation_start: c.participation_start,
        participation_end: c.participation_end,
        voting_start: c.voting_start,
        voting_end: c.voting_end,
        first_result: c.first_result,
        gaps: c.gaps.clone(),
        rolling: c.rolling,
        schedule_end: c.schedule_end,
        time_lock: c.time_lock,
        winners_per_result: c.winners_per_result,
        max_entries_per_author: c.max_entries_per_author,
        outcome_template_hash: c.outcome_template_hash,
        ballots: c.ballots,
        threshold: c.threshold,
        hold_ms: c.hold_ms,
        max_winners: c.max_winners,
    }
}

/// The reference's `u(label)`: the first 16 bytes of keccak256 of the label.
fn u16_of(label: &str) -> [u8; 16] {
    keccak256(label.as_bytes())[..16].try_into().unwrap()
}

#[test]
fn a_legacy_result_is_never_exported() {
    let g = group("legacy");
    let mut run = Run::new(&g["log"]);
    let (w, ctrl) = (id("wave"), id("controller"));
    run.wave(&w, &ctrl, wave_ops::wave::OPEN);
    // No RoleGrant in the reference's tree, and no decision created here:
    // the whole tree is compared.
    records::remove(&mut run.s, &keys::role_grant(&w, wave_ops::role::ADMIN, &id("manager"))).unwrap();
    let tw = T0;
    let cfg = DecisionConfig { first_result: tw + 5 * DAY, gaps: vec![DAY], time_lock: HOUR, ..config() };
    let mut entries: Vec<EntryRow> = (0..3)
        .map(|i| EntryRow {
            legacy_id: u16_of(&format!("old {i}")),
            decision: u16_of("rescheduled"),
            author: u16_of(&format!("old author {i}")),
            manifest_hash: id(&format!("old manifest {i}")),
            content_cid: vec![],
            status: chain_exec::decisions::entry_status::WINNER,
            created_ms: tw - 9 * DAY,
            last_increase_ms: 0,
            result_time: tw - (3 - i) * DAY,
            rank: 1,
            history: vec![],
        })
        .collect();
    entries.sort_by_key(|e| e.legacy_id);
    let results: Vec<ResultRow> = (0..3u32)
        .map(|i| ResultRow {
            decision: u16_of("rescheduled"),
            d: tw - u64::from(3 - i) * DAY,
            occurrence: i,
            status: chain_exec::decisions::RESULT_DECIDED,
            pause_id: 0,
            winners: vec![WinnerRow { entry: u16_of(&format!("old {i}")), rank: 1, score: 7 }],
        })
        .collect();
    let decision = DecisionRow {
        legacy_id: u16_of("rescheduled"),
        config: file_config(&cfg),
        status: status::PUBLISHED,
        phase: chain_exec::decisions::phase::OPEN,
        config_version: 2,
        next_occurrence: 0,
        next_result_time: tw + 5 * DAY,
        pause_seq: 0,
        created_ms: tw - 9 * DAY,
        ..DecisionRow::default()
    };
    let file = WavesFile {
        header: Header { freeze_ms: tw, ..Header::default() },
        decisions: vec![decision],
        entries,
        results,
        ..WavesFile::default()
    }
    .with_counts();
    let mut plan = WavesPlan::new([0; 32], file).unwrap();
    plan.decisions[0].wave = w;
    let ld = plan.decisions[0].id;
    // Every unit at height 101, with the day the reference's import reads.
    let day = u32::try_from(tw / DAY).unwrap();
    typed::put(&mut run.s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    run.h = 101;
    let mut units = plan.writer(&run.s, run.h).unwrap();
    for u in 0..Plan::count(&plan) {
        units.write(&mut run.s, u).unwrap();
    }
    Box::new(units).finish(&mut run.s).unwrap();
    records::remove(&mut run.s, &keys::meta()).unwrap();
    // The reference's tree is the whole tree here.
    let r = run.set_export(&ctrl, &body(&ld, 0, line(), &w));
    let want = run.log[0].clone();
    run.at = 1;
    assert_eq!(want["op"].as_str().unwrap(), "DECISION_EXPORT_SET after the import: from 1");
    assert_eq!((r.as_ref().ok().copied(), want["code"].as_u64()), (Some(1), Some(0)));
    assert_eq!(json!(r.unwrap()), want["returned"]);
    assert_eq!(hex(&run.s.roots().0), want["appStateRoot"].as_str().unwrap(), "the root");
    assert_eq!(run.s.len().0, want["records"].as_u64().unwrap(), "the records");
    run.done();
    // Occurrence 2 by the definition reads version 1; the LEGACY result of
    // occurrence 2 reads none.
    assert_eq!(u64::from(by_definition(&run.s, &ld, 2)), g["occurrence2ByDefinition"].as_u64().unwrap());
    let legacy = run.result(&ld, tw - DAY);
    assert_eq!((legacy.origin, legacy.occurrence), (LEGACY, 2));
    assert_eq!(of_result(&run.s, &ld, tw - DAY), None);
    assert!(g["legacyResultExport"].is_null());
}

#[test]
fn the_search_against_the_definition_over_40_versions() {
    let g = group("search");
    let mut run = Run::new(&Json::Null);
    let (w, ctrl) = (id("wave"), id("controller"));
    run.wave(&w, &ctrl, wave_ops::wave::OPEN);
    // `_decision` without its log: its two steps are the handlers'.
    let body_of = DecisionCreate {
        wave_id: w,
        expected_version: 1,
        submit_group: GroupRef::default(),
        vote_group: GroupRef::default(),
        metadata_cid: vec![],
        decision: Box::new(config()),
    };
    assert!(run.op(id("manager"), "export many", T0, &Op::DecisionCreate(Box::new(body_of))).is_ok());
    let d = ids::object_id(&id("tx export many"), 0, kind::DECISION);
    let open = Op::DecisionOpen(DecisionOpen { decision_id: d, expected_config_version: 1, ..Default::default() });
    assert!(run.op(id("manager"), "open", T0, &open).is_ok());
    let (mut occ, mut hv) = (0u32, 0u32);
    for i in 0..40u32 {
        occ += (i * 7) % 3;
        let mut dd = run.decision(&d);
        dd.next_occurrence = occ;
        typed::put(&mut run.s, &keys::decision(&d), &dd).unwrap();
        let ln = if i % 5 == 4 { [0; 20] } else { [(i + 1) as u8; 20] };
        if run.set_export(&ctrl, &body(&d, hv, ln, &w)).is_ok() {
            hv += 1;
        }
    }
    assert_eq!(u64::from(hv), g["versions"].as_u64().unwrap());
    let mut table = Vec::new();
    for k in 0..occ + 3 {
        let l = found(&run.s, &d, k);
        let v = l.settings.map_or(0, |x| x.version);
        assert_eq!(v, by_definition(&run.s, &d, k), "occurrence {k}");
        assert!(l.reads <= chain_tx::decisions_export::search_reads(hv));
        table.push(json!([k, v, l.reads]));
    }
    assert_eq!(json!(table), g["byOccurrence"]);
}

#[test]
fn winners_hash_of_three_winners() {
    let g = group("winnersHash");
    // The winners the reference's count gave, entries xw0 to xw2 by score.
    let winners: Vec<typed::Winner> = g["winners"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| typed::Winner {
            entry_id: unhex32(x["entryId"].as_str().unwrap()).unwrap(),
            rank: x["rank"].as_u64().unwrap() as u8,
            score: i128::from(x["score"].as_i64().unwrap()),
            ..typed::Winner::default()
        })
        .collect();
    for (i, w) in winners.iter().enumerate() {
        assert_eq!(w.entry_id, ids::object_id(&id(&format!("tx xw{i}")), 0, kind::ENTRY), "winner {i}");
    }
    assert!(winners.last().unwrap().score < 0);
    let r = ResultRecord {
        status: chain_exec::decisions::RESULT_DECIDED,
        stage: chain_exec::decisions::STAGE_FINAL,
        origin: chain_exec::decisions::NATIVE,
        winners,
        ..ResultRecord::default()
    };
    let ce = unhex(g["ce"].as_str().unwrap()).unwrap();
    assert_eq!(hex(&export::winners_hash(&r)), hex(&keccak256(&ce)));
    assert_eq!(hex(&export::winners_hash(&r)), g["hash"].as_str().unwrap());
    let none = ResultRecord { winners: vec![], ..r };
    assert_eq!(hex(&export::winners_hash(&none)), g["empty"].as_str().unwrap());
}

#[test]
fn the_price() {
    let g = group("price");
    let op = Op::DecisionExportSet(body(&id("d"), 0, line(), &id("wave")));
    for rules in [over_row_7(), Rules::export_preview(NETWORK)] {
        assert_eq!(work::base_op_work_in(op.code(), &rules), g["opWork"].as_u64(), "rule version {}", rules.version);
        assert_eq!(work::admission_op_work(&op, &rules), g["admission"].as_u64(), "rule version {}", rules.version);
    }
}
