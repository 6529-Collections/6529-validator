//! Decisions, pauses, entries, votes, the count and releases (P61 1.16,
//! rule version 7).
//!
//! The skeleton's entries (groups lane, 22 Nov): each operation gives the
//! step-1 refusal, 0x0107 UNKNOWN_VERSION, until the decisions lane lands its handler.
//! No rule set but the tests' row-7 preview accepts these operations, so no
//! chain reaches them.
//!
//! The results-and-polls lane's: DECISION_CREATE, DECISION_OPEN,
//! DECISION_ARCHIVE and the pauses run `lifecycle`'s handlers,
//! SETTLEMENT_REQUEST `settlement`'s, and WAVE_POLICY_REPLACE's decision
//! scope `lifecycle::policy_replace`, each with the transaction's
//! membership reader (`waves::Reader`).

use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::wave_ops::{self as wo, GroupRef};

use super::{lifecycle, settlement, Cx};
use crate::decisions::entry::{self, At};
use crate::decisions::submission::{self, SubmitInputs};
use crate::decisions::vote::{self, Limits, VoteInputs};
use crate::decisions::{credit, Work, CREDIT_STALE_DAYS, CREDIT_TDH};
use crate::error::{ExecError, Fail};
use crate::ptdh::credit::{self as pcredit, Contest, Own};
use crate::ptdh::signer;
use crate::typed::{self, Decision, Entry, Meta, Wave};
use crate::waves::Reader;

/// DECISION_CREATE (0x0610, P61 1.16): the step-1 refusal until its handler
/// lands. Decisions lane.
pub fn decision_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::DecisionCreate) -> Result<(), Fail> {
    lifecycle::create(s, cx, o, &mut Reader::new(cx))
}

/// DECISION_OPEN (0x0603, P61 1.16): the step-1 refusal until its handler
/// lands. Decisions lane.
pub fn decision_open(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::DecisionOpen) -> Result<(), Fail> {
    lifecycle::open(s, cx, o, &mut Reader::new(cx))
}

/// DECISION_ARCHIVE (0x0611, P61 1.16): the step-1 refusal until its handler
/// lands. Decisions lane.
pub fn decision_archive(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::DecisionArchive) -> Result<(), Fail> {
    lifecycle::archive(s, cx, o, &mut Reader::new(cx))
}

/// WAVE_PAUSE_SET (0x0601, P61 1.16): the step-1 refusal until its handler
/// lands. Decisions lane.
pub fn pause_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::WavePauseSet) -> Result<(), Fail> {
    lifecycle::pause_set(s, cx, o, &mut Reader::new(cx))
}

/// WAVE_PAUSE_REMOVE (0x0602, P61 1.16): the step-1 refusal until its handler
/// lands. Decisions lane.
pub fn pause_remove(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::WavePauseRemove) -> Result<(), Fail> {
    lifecycle::pause_remove(s, cx, o, &mut Reader::new(cx))
}

/// SUBMISSION_CREATE (0x0604, P61 1.16): `decisions::submission::create`,
/// signed by a wallet of the author.
pub fn submission_create(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::SubmissionCreate) -> Result<(), Fail> {
    let max = u32::from(cx.params.max_active_entries);
    let (height, tau, p) = (cx.block.height, cx.block.time_ms, cx.header.principal);
    submission::create(s, height, tau, cx.tx_id, &p, o, max, &mut Reads::new(cx)).map(|_| ())
}

pub(super) fn submission_create2(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &wo::SubmissionCreate,
    act: B32,
) -> Result<(), Fail> {
    let max = u32::from(cx.params.max_active_entries);
    let (height, tau, p) = (cx.block.height, cx.block.time_ms, cx.header.principal);
    submission::create_record(s, height, tau, cx.tx_id, &p, o, max, &mut Reads::new(cx), Some(act)).map(|_| ())
}

/// SUBMISSION_EDIT (0x060C, rule version 17, P61 "Submission edits: rule
/// version 17"): `decisions::submission::edit`, signed by a wallet of the
/// author, with SUBMISSION_CREATE's reads of the wave and the submit group.
pub fn submission_edit(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::SubmissionEdit) -> Result<(), Fail> {
    let (height, tau, p) = (cx.block.height, cx.block.time_ms, cx.header.principal);
    submission::edit(s, height, tau, cx.tx_id, &p, o, &mut Reads::new(cx)).map(|_| ())
}

/// SUBMISSION_WITHDRAW (0x0605, P61 1.16): `decisions::submission::withdraw`,
/// signed by a wallet of the author.
pub fn submission_withdraw(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::SubmissionWithdraw) -> Result<(), Fail> {
    submission::withdraw(s, cx.block.height, cx.block.time_ms, &cx.header.principal, o)
}

/// VOTE_SET (0x0606, P61 1.16): `decisions::vote::set`, signed by a wallet
/// of the voter or by a session key whose grant lists it, which spends its
/// FEE budget only (the fee step's).
pub fn vote_set(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::VoteSet) -> Result<(), Fail> {
    let at = At { height: cx.block.height, tau: cx.block.time_ms, ordinal: cx.entry_ordinal };
    let work = Work::of(cx.params.prices());
    vote::set(s, &at, &cx.header.principal, o, limits(cx), &work, cx.meter, &mut Reads::new(cx)).map(|_| ())
}

/// SETTLEMENT_REQUEST (0x0609, P61 1.16): the step-1 refusal until its handler
/// lands. Decisions lane.
pub fn settlement_request(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::SettlementRequest) -> Result<(), Fail> {
    settlement::request(s, cx, o).map(|_| ())
}

/// VOTE_RELEASE (0x060A, P61 1.16): `decisions::vote::release`, sent by
/// anyone for any voter; the sender pays.
pub fn vote_release(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &wo::VoteRelease) -> Result<(), Fail> {
    let work = Work::of(cx.params.prices());
    vote::release(s, cx.block.height, o, limits(cx), &work, cx.meter).map(|_| ())
}

// ------------------------------------------ what 1.15's handlers call here

/// `due(d)` (1.16; INTERFACES-decisions 3.3) at block time `tau_ms`:
/// `decisions::due`. MODERATION_DECIDE reads it.
pub fn due(d: &Decision, tau_ms: u64) -> bool {
    crate::decisions::due(d, tau_ms)
}

/// `entry_leave(e, status)` (1.16; INTERFACES-decisions 3.10): entry
/// `entry_id`, ACTIVE as `e` holds it, leaves the list of its decision's
/// ACTIVE entries as `status` (`decisions::entry::leave`), and its Entry
/// and Decision are written. MODERATION_DECIDE calls it.
pub fn entry_leave(s: &mut dyn StateWrite, entry_id: &B32, e: &Entry, status: u8, height: u64) -> Result<(), Fail> {
    let d_id = e.decision_id;
    let dk = keys::decision(&d_id);
    let mut d: Decision = typed::get_present(&*s, &dk, "an entry of no decision")?;
    let mut e = e.clone();
    entry::leave(s, height, entry_id, &mut e, &d_id, &mut d, status)?;
    typed::put(s, &keys::entry(entry_id), &e)?;
    typed::put(s, &dk, &d)?;
    Ok(())
}

/// WAVE_POLICY_REPLACE at a decision's scope (1.16; INTERFACES-decisions
/// 4.13): its checks 5 to 11 and its effects, after 1.15's checks 1 to 4
/// in `handlers::waves` (the wave exists and is OPEN, p manages it, the
/// wave's version). `r` is the transaction's membership reader. The
/// step-1 refusal until the decisions lane lands it.
pub fn policy_replace_at_decision(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    o: &wo::WavePolicyReplace,
    _wave: &Wave,
    _r: &mut Reader<'_>,
) -> Result<(), Fail> {
    lifecycle::policy_replace(s, cx, o)
}

fn limits(cx: &Cx<'_>) -> Limits {
    Limits { max_votes: u32::from(cx.params.max_votes_per_voter) }
}

/// What the entries' and votes' handlers read of other sections, through
/// the transaction's membership reader (1.15), which charges each read as
/// it is made and reads `wallets(p)` and `cap(p)` once a transaction.
struct Reads<'c, 'a> {
    cx: &'c Cx<'a>,
    r: Reader<'a>,
}

impl<'c, 'a> Reads<'c, 'a> {
    fn new(cx: &'c Cx<'a>) -> Reads<'c, 'a> {
        Reads { cx, r: Reader::new(cx) }
    }
}

impl SubmitInputs for Reads<'_, '_> {
    fn wave_open(&mut self, s: &dyn StateView, wave_id: &B32) -> Result<bool, Fail> {
        Ok(typed::get::<Wave, _>(s, &keys::wave(wave_id))?.status == wo::wave::OPEN)
    }

    fn member(&mut self, s: &dyn StateView, group: &GroupRef) -> Result<bool, Fail> {
        self.r.is_member(s, group, false)
    }
}

impl Reads<'_, '_> {
    /// VOTE_SET's TDH credit from the pTDH row (P65 sections 5 and 9),
    /// every read charged as made: `cap(p)` through the reader, then
    /// `SignerChange[p]` where P69 defines it, holder or not, then p's pTDH
    /// records as far as `need` requires. The factor scales the whole
    /// credit, received pTDH included: P69 5.7's `voteWeight`. Returns the
    /// scaled credit and the factor.
    fn ptdh_credit(
        &mut self,
        s: &dyn StateView,
        d_id: &B32,
        d: &Decision,
        need: u128,
        p69: bool,
    ) -> Result<(u128, u32), Fail> {
        let p = self.cx.header.principal;
        let all = self.r.cap(s)?;
        let wallets = self.r.wallets(s)?.to_vec();
        let own = match p69 {
            true => {
                self.cx.meter.add(self.cx.params.prices().read())?;
                let day = typed::get::<Meta, _>(s, &keys::meta())?.tdh_cycle_current;
                let x = signer::read(s, &p, day)?;
                Own { t: signer::t(s, self.cx.tdh, &wallets, x.unread_mask, all)?, factor: x.factor }
            }
            false => Own { t: all, factor: signer::FULL },
        };
        let contest = Contest { wave: d.wave_id, decision: *d_id };
        let factor = own.factor;
        Ok((pcredit::credit(&mut self.r, s, &p, &wallets, &contest, own, need)?, factor))
    }
}

/// Check 15's credit and factor as VOTE_SET's handler last worked them out
/// on this thread. P65's vectors pin both, and a test that worked them out
/// again beside the handler would not see a fault in the handler's own
/// wiring of them.
#[cfg(test)]
pub(crate) mod check_15 {
    use std::cell::Cell;

    thread_local! {
        static SEEN: Cell<Option<(u128, u32)>> = const { Cell::new(None) };
    }

    pub(super) fn note(credit: u128, factor: u32) {
        SEEN.with(|c| c.set(Some((credit, factor))));
    }

    /// The credit and factor since the last call, if the handler read a
    /// credit: none for a vote toward 0.
    pub(crate) fn take() -> Option<(u128, u32)> {
        SEEN.with(Cell::take)
    }
}

/// Outside tests nothing keeps them.
#[cfg(not(test))]
mod check_15 {
    pub(super) fn note(_: u128, _: u32) {}
}

impl VoteInputs for Reads<'_, '_> {
    fn member(&mut self, s: &dyn StateView, group: &GroupRef) -> Result<bool, Fail> {
        self.r.is_member(s, group, false)
    }

    /// 1.16's credit: a TDH credit's `cap(p)` through the reader, its
    /// wallets charged once a transaction; a REP credit's record is
    /// VOTE_SET's own read (source 3 is reserved from rule version 7).
    ///
    /// From the pTDH row a TDH credit is P65 section 5's, scaled by P69's
    /// factor (`ptdh_credit`).
    fn credit(&mut self, s: &dyn StateView, d_id: &B32, d: &Decision, need: u128) -> Result<u128, Fail> {
        let p = self.cx.header.principal;
        let rows = credit::Rows::of(&self.cx.params.rules);
        let (c, factor) = match d.config.credit_source {
            src if rows.ptdh_credit(src) => self.ptdh_credit(s, d_id, d, need, rows.p69)?,
            CREDIT_TDH => (self.r.cap(s)?, signer::FULL),
            _ => (credit::credit(s, self.cx.tdh, &p, d_id, d, need, rows)?, signer::FULL),
        };
        check_15::note(c, factor);
        Ok(c)
    }

    fn tdh_stale(&mut self, s: &dyn StateView) -> Result<bool, Fail> {
        let day = typed::get::<Meta, _>(s, &keys::meta())?.tdh_cycle_current;
        let today = self.cx.block.cycle_day().ok_or(ExecError::Invariant("a block's day past 2^32"))?;
        Ok(day.saturating_add(CREDIT_STALE_DAYS) < today)
    }
}

// Allocate exactly once per admitted ordered trial. Discard on any refusal,
// rollback or preview. Only a successful complete walk records evidence.
#[cfg(test)]
pub(crate) mod rank_trial {
    use super::*;
    use crate::decisions::votes::Walked;
    use std::collections::BTreeSet;

    #[derive(Default)]
    pub(crate) struct Sweeps(BTreeSet<(B32, B32)>);

    pub(crate) fn set(
        s: &mut dyn StateWrite,
        cx: &Cx<'_>,
        o: &wo::VoteSet,
        sweeps: &mut Sweeps,
    ) -> Result<Walked, Fail> {
        let key = (cx.header.principal, o.decision_id);
        let mut done = sweeps.0.contains(&key);
        let at = At { height: cx.block.height, tau: cx.block.time_ms, ordinal: cx.entry_ordinal };
        let walked = vote::rank_set(
            s,
            &at,
            &key.0,
            o,
            limits(cx),
            &Work::of(cx.params.prices()),
            cx.meter,
            &mut Reads::new(cx),
            &mut done,
        )?;
        if done {
            sweeps.0.insert(key);
        }
        Ok(walked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decisions::{entry_status, phase, status, NATIVE, SCOPE_DECISION};
    use crate::handlers::testkit::*;
    use crate::meter::Meter;
    use crate::params::Params;
    use crate::signer::Signer;
    use crate::tdh::{HeldLists, TdhLeaf};
    use crate::typed::{AuthorEntries, Capability, DecisionEntryAt, Entry, TdhDay, Vote};
    use chain_state::{Overlay, State};
    use chain_tx::codes;

    include!("mixed_controls.rs");

    const D: B32 = [0xd1; 32];
    const E: B32 = [0xe1; 32];
    /// BLOCK's cycle day: 1,800,000,000,000 ms.
    const TODAY: u32 = 20_833;

    fn config() -> wo::DecisionConfig {
        wo::DecisionConfig {
            kind: 1,
            credit_source: CREDIT_TDH,
            credit_scope: SCOPE_DECISION,
            credit_mode: 1,
            min_vote: -1_000_000,
            max_vote: 1_000_000,
            first_result: BLOCK.time_ms + 86_400_000,
            gaps: vec![86_400_000],
            rolling: true,
            winners_per_result: 1,
            max_entries_per_author: 3,
            ballots: 1,
            ..wo::DecisionConfig::default()
        }
    }

    /// P (wallet ADDR) holds `tdh` on day `day`, Meta names that day; a
    /// PUBLISHED decision D with one ACTIVE entry E, both groups zero.
    fn world(tdh: u64, day: u32) -> (State, HeldLists) {
        let mut s = state();
        let mut lists = HeldLists::new();
        let leaf = TdhLeaf { wallet: ADDR, cid: [0xc1; 32], identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 };
        let (wallet_root, changes_root) = lists.insert(day, vec![leaf], vec![]).unwrap();
        let td = TdhDay { wallet_root, wallet_count: 1, changes_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(day), &td).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
        let d = Decision {
            wave_id: [0x33; 32],
            config_version: 1,
            status: status::PUBLISHED,
            frozen: true,
            origin: NATIVE,
            config: config(),
            next_result_time: BLOCK.time_ms + 86_400_000,
            phase: phase::OPEN,
            active_entries: 1,
            ..Decision::default()
        };
        typed::put(&mut s, &keys::decision(&D), &d).unwrap();
        let e = Entry {
            decision_id: D,
            author: [0xa9; 32],
            version: 1,
            origin: NATIVE,
            manifest_hash: [0x4d; 32],
            status: entry_status::ACTIVE,
            t_last: BLOCK.time_ms - 1_000,
            created_ms: BLOCK.time_ms - 1_000,
            ..Entry::default()
        };
        typed::put(&mut s, &keys::entry(&E), &e).unwrap();
        typed::put(&mut s, &keys::decision_entry_at(&D, 0), &DecisionEntryAt { entry_id: E }).unwrap();
        typed::put(&mut s, &keys::author_entries(&D, &[0xa9; 32]), &AuthorEntries { active: 1 }).unwrap();
        (s, lists)
    }

    fn body(amount: i64, prior: u64) -> wo::VoteSet {
        wo::VoteSet {
            decision_id: D,
            expected_config_version: 1,
            entry_id: E,
            amount,
            prior_vote_version: prior,
            budget_scope: SCOPE_DECISION,
        }
    }

    /// VOTE_SET by `signer` over `s`, its handler's extra work.
    fn run(s: &mut dyn StateWrite, lists: &HeldLists, signer: &Signer, o: &wo::VoteSet) -> (Result<(), Fail>, u64) {
        let h = if matches!(signer, Signer::Wallet { .. }) { wallet_header() } else { session_header() };
        let p = Params::new(chain_tx::rules::Rules::row7_preview([0; 32]));
        let m = Meter::unlimited();
        let ordinal = crate::EntryOrdinal::new();
        let c = Cx { tdh: lists, meter: &m, entry_ordinal: &ordinal, ..cx(&h, signer, &p) };
        (vote_set(s, &c, o), m.op_work())
    }

    // The stock decision fixture supplies real membership, TDH and record codecs.
    // Exercise at its row7 preview prices. Outer admission is tested separately.
    #[test]
    fn rank_trial_keeps_the_rejection_and_charges_only_the_first_full_walk() {
        use crate::decisions::votes::Walked;
        let (mut s, lists) = world(1_000, TODAY);
        let h = wallet_header();
        let w = wallet();
        let p = Params::new(chain_tx::rules::Rules::row7_preview([0; 32]));
        let fresh = typed::get::<Entry, _>(&s, &keys::entry(&E)).unwrap();
        let a = [0xa1; 32];
        let b = [0xb1; 32];
        run(&mut s, &lists, &w, &body(600, 0)).0.unwrap();
        entry::leave_by_id(&mut s, BLOCK.height, &E, entry_status::WITHDRAWN).unwrap();
        for (i, id) in [(0, a), (1, b)] {
            let e = Entry { author: id, list_index: i, ..fresh.clone() };
            typed::put(&mut s, &keys::entry(&id), &e).unwrap();
            typed::put(&mut s, &keys::decision_entry_at(&D, i), &DecisionEntryAt { entry_id: id }).unwrap();
            typed::put(&mut s, &keys::author_entries(&D, &id), &AuthorEntries { active: 1 }).unwrap();
        }
        let mut d = typed::get::<Decision, _>(&s, &keys::decision(&D)).unwrap();
        d.active_entries = 2;
        typed::put(&mut s, &keys::decision(&D), &d).unwrap();
        let first = wo::VoteSet { entry_id: a, ..body(900, 0) };
        let next = wo::VoteSet { entry_id: b, ..body(200, 0) };
        let mut one = Overlay::new(&s);
        let mut two = Overlay::new(&s);
        let original = Meter::unlimited();
        let shared = Meter::unlimited();
        let left = crate::EntryOrdinal::new();
        let right = crate::EntryOrdinal::new();
        let x = Cx { tdh: &lists, meter: &original, entry_ordinal: &left, ..cx(&h, &w, &p) };
        let y = Cx { tdh: &lists, meter: &shared, entry_ordinal: &right, ..cx(&h, &w, &p) };
        let mut sweeps = rank_trial::Sweeps::default();
        vote_set(&mut one, &x, &first).unwrap();
        let done = rank_trial::set(&mut two, &y, &first, &mut sweeps).unwrap();
        assert_eq!(done, Walked { read: 1, released: 1 });
        assert_eq!(original.op_work(), shared.op_work());
        assert_eq!(one.diff(), two.diff());
        let reject = Fail::field(codes::OVER_CREDIT, 4);
        assert_eq!(vote_set(&mut one, &x, &next), Err(reject.clone()));
        assert_eq!(rank_trial::set(&mut two, &y, &next, &mut sweeps), Err(reject));
        assert_eq!(original.op_work() - shared.op_work(), 7_900);
        assert_eq!(one.diff(), two.diff());
        assert_eq!((left.mark(), right.mark()), (1, 1));
        // Discard the failed overlays and the per-trial evidence.
        drop((one, two, sweeps));
        assert_eq!(vote_of(&s).value, 600);
        let mut release = Overlay::new(&s);
        let prior = shared.op_work();
        let mut fresh = rank_trial::Sweeps::default();
        let back = rank_trial::set(&mut release, &y, &body(0, BLOCK.height), &mut fresh).unwrap();
        assert_eq!(back, Walked { read: 0, released: 1 });
        assert_eq!(shared.op_work() - prior, 12_600);
        assert_eq!(vote_of(&release).value, 0);
        assert_eq!(right.mark(), 1);
    }

    #[test]
    fn rank_trial_fails_closed_outside_the_complete_rank_path() {
        let (mut s, lists) = world(1_000, TODAY);
        let h = wallet_header();
        let w = wallet();
        run(&mut s, &lists, &w, &body(100, 0)).0.unwrap();
        let mut p = Params::new(chain_tx::rules::Rules::row7_preview([0; 32]));
        for partial in [true, false] {
            if partial {
                p.rules.max_votes_per_voter = 0;
            } else {
                p.rules.max_votes_per_voter = 248;
                let mut d = typed::get::<Decision, _>(&s, &keys::decision(&D)).unwrap();
                d.config.kind = crate::decisions::APPROVE;
                typed::put(&mut s, &keys::decision(&D), &d).unwrap();
            }
            let meter = Meter::unlimited();
            let ord = crate::EntryOrdinal::new();
            let y = Cx { tdh: &lists, meter: &meter, entry_ordinal: &ord, ..cx(&h, &w, &p) };
            let mut o = Overlay::new(&s);
            let mut marks = rank_trial::Sweeps::default();
            let result = rank_trial::set(&mut o, &y, &body(200, BLOCK.height), &mut marks);
            assert!(matches!(result, Err(Fail::Stop(ExecError::Unsupported { code: 0x0606, .. }))));
            assert!(o.diff().is_empty());
            assert_eq!((meter.op_work(), ord.mark()), (0, 0));
        }
    }

    fn vote_of(s: &dyn StateView) -> Vote {
        typed::get::<Vote, _>(s, &keys::vote(&P, &D, &E)).unwrap()
    }

    #[test]
    fn a_vote_within_credit_pays_for_ps_wallets_once() {
        let (s, lists) = world(1_000, TODAY);
        let mut o = Overlay::new(&s);
        // 1.16: a TDH credit reads cap(p); its one wallet is 3,700 RU, by
        // the transaction's first reader.
        assert_eq!(run(&mut o, &lists, &wallet(), &body(600, 0)), (Ok(()), 3_700));
        assert_eq!(vote_of(&o), Vote { value: 600, updated_height: BLOCK.height, index: 0 });
        let e = typed::get::<Entry, _>(&o, &keys::entry(&E)).unwrap();
        assert_eq!((e.total, e.last_increase_height), (600, BLOCK.height));
        // Over the cap of 1,000: 0x2603 naming field 4, the wallets paid.
        let over = run(&mut o, &lists, &wallet(), &body(1_001, BLOCK.height));
        assert_eq!(over, (Err(Fail::field(codes::OVER_CREDIT, 4)), 3_700));
        // A session key whose grant lists VOTE_SET votes as the wallet does.
        let key = session(Capability { ops: vec![chain_tx::ops::code::VOTE_SET], ..live_grant() });
        assert_eq!(run(&mut o, &lists, &key, &body(900, BLOCK.height)), (Ok(()), 3_700));
        assert_eq!(vote_of(&o).value, 900);
    }

    #[test]
    fn a_stale_tdh_day_refuses_a_raise_but_not_a_lowering() {
        // Meta names a day more than two days before the block's: 0x2614,
        // detail 0, before any credit is read; a vote moving toward 0 reads
        // no credit and passes.
        let (mut s, lists) = world(1_000, TODAY);
        assert_eq!(run(&mut s, &lists, &wallet(), &body(600, 0)).0, Ok(()));
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: TODAY - 3 }).unwrap();
        let mut o = Overlay::new(&s);
        let raise = run(&mut o, &lists, &wallet(), &body(700, BLOCK.height));
        assert_eq!(raise, (Err(Fail::field(codes::CREDIT_STALE, 0)), 0));
        assert_eq!(run(&mut o, &lists, &wallet(), &body(500, BLOCK.height)), (Ok(()), 0), "toward 0: no credit read");
        // Two days behind is not stale: the credit is read, and 1,001 is
        // over it.
        let (mut s, lists) = world(1_000, TODAY - 2);
        assert_eq!(run(&mut s, &lists, &wallet(), &body(600, 0)).0, Ok(()));
        let over = run(&mut s, &lists, &wallet(), &body(1_001, BLOCK.height));
        assert_eq!(over, (Err(Fail::field(codes::OVER_CREDIT, 4)), 3_700));
    }

    #[test]
    fn the_entry_change_takes_the_blocks_ordinal() {
        // Two changes through one context: ordinals 0 and 1, and the raise
        // records the second.
        let (s, lists) = world(1_000, TODAY);
        let mut o = Overlay::new(&s);
        let h = wallet_header();
        let w = wallet();
        let p = Params::new(chain_tx::rules::Rules::row7_preview([0; 32]));
        let ordinal = crate::EntryOrdinal::new();
        let c = Cx { tdh: &lists, entry_ordinal: &ordinal, ..cx(&h, &w, &p) };
        vote_set(&mut o, &c, &body(100, 0)).unwrap();
        vote_set(&mut o, &c, &body(200, BLOCK.height)).unwrap();
        let e = typed::get::<Entry, _>(&o, &keys::entry(&E)).unwrap();
        assert_eq!((e.total, e.last_increase_index), (200, 1));
        assert_eq!(ordinal.mark(), 2);
    }

    #[test]
    fn submission_create_reads_the_waves_status() {
        let (mut s, lists) = world(1_000, TODAY);
        let wave = Wave { status: wo::wave::OPEN, version: 1, ..Wave::default() };
        typed::put(&mut s, &keys::wave(&[0x33; 32]), &wave).unwrap();
        let mut cid = vec![0x01, 0x55, 0x12, 0x20];
        cid.extend([0x77; 32]);
        let o = wo::SubmissionCreate {
            decision_id: D,
            expected_config_version: 1,
            manifest_hash: [0x4e; 32],
            content_cid: cid,
        };
        let h = wallet_header();
        let w = wallet();
        let p = Params::new(chain_tx::rules::Rules::row7_preview([0; 32]));
        let c = Cx { tdh: &lists, ..cx(&h, &w, &p) };
        {
            let mut ov = Overlay::new(&s);
            submission_create(&mut ov, &c, &o).unwrap();
            let e_id = chain_tx::ids::object_id(&TX_ID, 0, chain_tx::ids::kind::ENTRY);
            let e = typed::get::<Entry, _>(&ov, &keys::entry(&e_id)).unwrap();
            assert_eq!((e.status, e.author, e.list_index), (entry_status::ACTIVE, P, 1));
        }
        // A CLOSED wave: 0x2501 naming field 1.
        typed::put(&mut s, &keys::wave(&[0x33; 32]), &Wave { status: wo::wave::CLOSED, ..wave }).unwrap();
        let mut ov = Overlay::new(&s);
        assert_eq!(submission_create(&mut ov, &c, &o), Err(Fail::field(codes::WAVE_CLOSED, 1)));
    }
}
