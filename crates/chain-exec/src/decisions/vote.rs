//! VOTE_SET (0x0606) and VOTE_RELEASE (0x060A), P61 1.16.
//!
//! VOTE_SET is signed by a bound wallet of p, or by a session key whose
//! grant lists it, which spends only its FEE budget. Its checks, in order:
//!
//! | # | Check | On failure |
//! | ---: | --- | --- |
//! | 0 | no VoteReduce of (p, d) under way | 0x261C, 0 |
//! | 1 | the Decision exists | 0x1002, field 1 |
//! | 2 | PUBLISHED | 0x2606, field 1 |
//! | 3 | `configVersion` is field 2 | 0x1001, field 2 |
//! | 4 | `budgetScope` is `config.creditScope` | 0x260E, field 6 |
//! | 5 | `not due(d)` | 0x2601, field 1 |
//! | 6 | inside the voting period | 0x2602, field 1 |
//! | 7 | the entry exists in d | 0x2616, field 3 |
//! | 8 | it is ACTIVE | 0x2609, field 3 |
//! | 9 | `isMember(voteGroup, p)`, unless the vote moves toward 0 | 0x260A, field 1 |
//! | 10 | a TDH credit's day at most two days behind, unless the vote moves toward 0 | 0x2614, 0 |
//! | 11 | `priorVoteVersion` is the vote's `updatedHeight` (0 with none) | 0x1001, field 5 |
//! | 12 | a negative amount only with a negative `minVote` | 0x2604, field 4 |
//! | 13 | `minVote <= amount <= maxVote` | 0x260C, field 4 |
//! | 14 | `perEntryCap` 0 or `abs(amount)` within it | 0x260B, field 4 |
//! | 15 | within credit (DECISION: `spent - abs(old) + abs(amount)`; ENTRY: `abs(amount)`), or toward 0 | 0x2603, field 4 |
//! | 16 | a new vote with `activeVotes` below `maxVotesPerVoter` | 0x260D, 0 |
//!
//! **From the pTDH row** (P65 sections 5 and 9), check 15's credit for
//! source 1 is `max(0, T - out) + in`, scaled by P69's factor, and
//! read only as far as the spending needs: a vote within the voter's own
//! room reads no received pTDH.
//!
//! **The take-back case**: `amount` 0 and a vote of p on an entry of d
//! that is not ACTIVE, or d ENDED or ARCHIVED. Checks 2, 5, 6 and 8 to 10
//! are not applied; after check 11 the vote is released by its index and
//! the operation ends.
//!
//! **The walk** runs only when check 16 fails, or check 15 fails in
//! DECISION scope with `abs(amount)` at most the credit, and the
//! decision's `leftHeight` is at or above the budget's `walkedHeight`;
//! then checks 15 and 16 are tested again.
//!
//! **An approval** (APPROVE only), last: an entry whose new total is at
//! least `threshold`, while fewer than `maxWinners` approvals are made,
//! wins at D = max(tau, nextResultTime + 1) as a Result of one winner.
//!
//! VOTE_RELEASE, which anyone may send for any voter: the VoterBudget
//! exists (0x1002, field 2); no VoteReduce of (voter, d) (0x261C, 0); the
//! walk releases at least one vote (0x100C, 0).

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::B32;
use chain_tx::wave_ops::{GroupRef, VoteRelease, VoteSet};

use super::entry::{self, At};
use super::votes::{self, Walked};
use super::{
    due, entry_status, reads_tdh, status, Work, APPROVE, NATIVE, RESULT_DECIDED, SCOPE_DECISION, SCOPE_ENTRY,
    STAGE_FINAL,
};
use crate::error::{ExecError, Fail};
use crate::meter::Meter;
use crate::typed::{self, Decision, Entry, ResultRecord, Vote, VoteAt, VoteReduce, VoterBudget, Winner};

/// What VOTE_SET reads of other sections, each only at the check that
/// needs it, its reads charged to the meter as they are made.
pub trait VoteInputs {
    /// `isMember(group, p)` (1.15), check 9.
    fn member(&mut self, s: &dyn StateView, group: &GroupRef) -> Result<bool, Fail>;
    /// p's credit in decision `d_id`, `d` its record (1.16 "Credit"), check
    /// 15; a value below 0 counts as 0. Read at most once a transaction.
    /// `need` is the spending check 15 tests: from the pTDH row a credit
    /// within which `need` fits may be answered without the reads past P65
    /// section 5's first test, so a value at or above `need` means only
    /// "within credit".
    fn credit(&mut self, s: &dyn StateView, d_id: &B32, d: &Decision, need: u128) -> Result<u128, Fail>;
    /// Check 10: `Meta.tdhCycleCurrent + CREDIT_STALE_DAYS < cycleDay(tau)`.
    fn tdh_stale(&mut self, s: &dyn StateView) -> Result<bool, Fail>;
}

/// The rule values VOTE_SET and VOTE_RELEASE read.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// `maxVotesPerVoter` (0x0668): check 16 and the walk's bound.
    pub max_votes: u32,
}

/// Whether a reduction of (voter, d) is under way: VOTE_SET and
/// VOTE_RELEASE for it fail 0x261C meanwhile.
pub fn reducing<V: StateView + ?Sized>(view: &V, voter: &B32, d_id: &B32) -> Result<bool, ExecError> {
    let rk = keys::vote_reduce();
    if !records::exists(view, &rk)? {
        return Ok(false);
    }
    let r = typed::get::<VoteReduce, _>(view, &rk)?;
    Ok(r.voter == *voter && r.decision_id == *d_id)
}

/// Charges a walk: 7,900 a vote read and 12,600 more a vote released.
fn charge_walk(meter: &Meter, work: &Work, w: &Walked) -> Result<(), Fail> {
    meter.add(u64::from(w.read) * work.walk_read + u64::from(w.released) * work.release_more)
}

/// VOTE_SET's handler after step 9, by p. Returns the walk it ran (a
/// take-back's release counts as one vote released, none read).
#[allow(clippy::too_many_arguments)]
pub fn set(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    p: &B32,
    o: &VoteSet,
    lim: Limits,
    work: &Work,
    meter: &Meter,
    inputs: &mut dyn VoteInputs,
) -> Result<Walked, Fail> {
    let d_id = o.decision_id;
    let e_id = o.entry_id;
    let tau = at.tau;
    // 0.
    if reducing(&*s, p, &d_id)? {
        return Err(Fail::field(codes::VOTES_REDUCING, 0));
    }
    // 1.
    let dk = keys::decision(&d_id);
    if !records::exists(&*s, &dk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let d = typed::get::<Decision, _>(&*s, &dk)?;
    let vk = keys::vote(p, &d_id, &e_id);
    let has_vote = records::exists(&*s, &vk)?;
    let mut vote = typed::get::<Vote, _>(&*s, &vk)?;
    let ek = keys::entry(&e_id);
    let in_d = records::exists(&*s, &ek)? && typed::get::<Entry, _>(&*s, &ek)?.decision_id == d_id;
    let mut e = if in_d { typed::get::<Entry, _>(&*s, &ek)? } else { Entry::default() };
    let closed = d.status == status::ENDED || d.status == status::ARCHIVED;
    let take_back = o.amount == 0 && has_vote && in_d && (e.status != entry_status::ACTIVE || closed);
    let cfg = &d.config;
    // 2 to 6.
    if !take_back && d.status != status::PUBLISHED {
        return Err(Fail::field(codes::DECISION_NOT_OPEN, 1));
    }
    if d.config_version != o.expected_config_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if o.budget_scope != cfg.credit_scope {
        return Err(Fail::field(codes::BUDGET_SCOPE_MISMATCH, 6));
    }
    if !take_back {
        if due(&d, tau) {
            return Err(Fail::field(codes::RESULT_PENDING, 1));
        }
        if cfg.voting_start > tau || (cfg.voting_end != 0 && tau > cfg.voting_end) {
            return Err(Fail::field(codes::VOTING_CLOSED, 1));
        }
    }
    // 7.
    if !in_d {
        return Err(Fail::field(codes::ENTRY_NOT_IN_DECISION, 3));
    }
    let old = vote.value;
    let amount = o.amount;
    // A vote moving toward 0 (no larger, never across 0) needs neither the
    // vote group nor fresh credit: a voter can always take support back.
    let toward_zero =
        amount.unsigned_abs() <= old.unsigned_abs() && (amount == 0 || old == 0 || (amount > 0) == (old > 0));
    // 8 to 10.
    if !take_back {
        if e.status != entry_status::ACTIVE {
            return Err(Fail::field(codes::ENTRY_NOT_ACTIVE, 3));
        }
        if !toward_zero && !inputs.member(&*s, &d.vote_group)? {
            return Err(Fail::field(codes::NOT_ELIGIBLE, 1));
        }
        if !toward_zero && reads_tdh(cfg.credit_source) && inputs.tdh_stale(&*s)? {
            return Err(Fail::field(codes::CREDIT_STALE, 0));
        }
    }
    // 11.
    let prior = if has_vote { vote.updated_height } else { 0 };
    if o.prior_vote_version != prior {
        return Err(Fail::field(codes::STALE_VERSION, 5));
    }
    let bk = keys::voter_budget(p, &d_id);
    let has_budget = records::exists(&*s, &bk)?;
    let mut b = typed::get::<VoterBudget, _>(&*s, &bk)?;
    if take_back {
        votes::release(s, p, &d_id, &mut b, vote.index)?;
        votes::budget_store(s, p, &d_id, &mut b)?;
        let w = Walked { read: 0, released: 1 };
        charge_walk(meter, work, &w)?;
        return Ok(w);
    }
    // 12 to 14.
    if amount < 0 && cfg.min_vote >= 0 {
        return Err(Fail::field(codes::NEGATIVE_FORBIDDEN, 4));
    }
    if amount < cfg.min_vote || amount > cfg.max_vote {
        return Err(Fail::field(codes::VOTE_OUT_OF_RANGE, 4));
    }
    if cfg.per_entry_cap != 0 && amount.unsigned_abs() > cfg.per_entry_cap {
        return Err(Fail::field(codes::OVER_CAP, 4));
    }
    // 15 and 16, then the walk when it can make the vote fit.
    let mut credit: Option<u128> = None;
    let mut fit = Room { d_id, scope: cfg.credit_scope, old, amount, toward_zero, max_votes: lim.max_votes };
    let mut code = fit.test(&*s, &d, &b, &mut credit, inputs)?;
    let helps = code == Some(codes::VOTE_LIMIT)
        || (code == Some(codes::OVER_CREDIT)
            && cfg.credit_scope == SCOPE_DECISION
            && u128::from(amount.unsigned_abs()) <= credit.unwrap_or(0));
    let mut walked = Walked::default();
    if helps && has_budget && d.left_height >= b.walked_height {
        walked = votes::walk(s, at.height, p, &d_id, &d, &mut b, lim.max_votes)?;
        charge_walk(meter, work, &walked)?;
        // The walk may have moved p's vote on the entry to a lower place.
        // It releases only votes on entries no longer ACTIVE, so the need
        // can only fall, and a credit read for the larger need still holds.
        vote = typed::get::<Vote, _>(&*s, &vk)?;
        fit.old = vote.value;
        code = fit.test(&*s, &d, &b, &mut credit, inputs)?;
    }
    match code {
        Some(c) if c == codes::VOTE_LIMIT => return Err(Fail::field(c, 0)),
        Some(c) => return Err(Fail::field(c, 4)),
        None => {}
    }
    if amount == old {
        // A repeat writes nothing but its walk's releases.
        if has_budget && walked.released > 0 {
            votes::budget_store(s, p, &d_id, &mut b)?;
        }
        return Ok(walked);
    }

    // Effects.
    let new_total = e
        .total
        .checked_sub(i128::from(old))
        .and_then(|t| t.checked_add(i128::from(amount)))
        .ok_or(ExecError::Invariant("an entry's total past int128"))?;
    entry::change(s, at, &e_id, &mut e, &d, new_total)?;
    typed::put(s, &ek, &e)?;
    if !has_budget {
        b = votes::budget_create(s, at.height, p, &d_id)?;
    }
    let spent = b
        .spent
        .checked_sub(old.unsigned_abs())
        .and_then(|x| x.checked_add(amount.unsigned_abs()))
        .ok_or(ExecError::Invariant("spent past uint64"))?;
    b.spent = spent;
    b.peak = b.peak.max(amount.unsigned_abs());
    if old == 0 {
        typed::put(s, &vk, &Vote { value: amount, updated_height: at.height, index: b.active_votes })?;
        typed::put(s, &keys::vote_at(p, &d_id, b.active_votes), &VoteAt { entry_id: e_id })?;
        b.active_votes = b.active_votes.checked_add(1).ok_or(ExecError::Invariant("activeVotes past 2^32"))?;
    } else if amount == 0 {
        votes::remove(s, p, &d_id, &mut b, vote.index)?;
    } else {
        typed::put(s, &vk, &Vote { value: amount, updated_height: at.height, index: vote.index })?;
    }
    votes::budget_store(s, p, &d_id, &mut b)?;
    if cfg.kind == APPROVE {
        approve(s, at, &e_id, &d_id, work, meter)?;
    }
    Ok(walked)
}

/// Checks 15 and 16 against the budget as it stands.
struct Room {
    d_id: B32,
    scope: u8,
    old: i64,
    amount: i64,
    toward_zero: bool,
    max_votes: u32,
}

impl Room {
    /// The code of the first of checks 15 and 16 that fails, if any. The
    /// credit is read only when the vote does not move toward 0, once.
    fn test(
        &self,
        s: &dyn StateView,
        d: &Decision,
        b: &VoterBudget,
        credit: &mut Option<u128>,
        inputs: &mut dyn VoteInputs,
    ) -> Result<Option<u16>, Fail> {
        if !self.toward_zero {
            let size = u128::from(self.amount.unsigned_abs());
            let need = match self.scope {
                SCOPE_ENTRY => size,
                _ => {
                    let rest = u128::from(b.spent)
                        .checked_sub(u128::from(self.old.unsigned_abs()))
                        .ok_or(ExecError::Invariant("spent below a vote's size"))?;
                    rest + size
                }
            };
            let c = match *credit {
                Some(c) => c,
                None => {
                    let c = inputs.credit(s, &self.d_id, d, need)?;
                    *credit = Some(c);
                    c
                }
            };
            if need > c {
                return Ok(Some(codes::OVER_CREDIT));
            }
        }
        if self.old == 0 && self.amount != 0 && b.active_votes >= self.max_votes {
            return Ok(Some(codes::VOTE_LIMIT));
        }
        Ok(None)
    }
}

/// An APPROVE decision's approval after a VOTE_SET (1.16). Returns whether
/// the entry won.
fn approve(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    e_id: &B32,
    d_id: &B32,
    work: &Work,
    meter: &Meter,
) -> Result<bool, Fail> {
    let ek = keys::entry(e_id);
    let dk = keys::decision(d_id);
    let mut e = typed::get_present::<Entry, _>(&*s, &ek, "a voted entry is absent")?;
    let mut d = typed::get_present::<Decision, _>(&*s, &dk, "a voted decision is absent")?;
    let max_winners = d.config.max_winners;
    if e.total < i128::from(d.config.threshold) || (max_winners != 0 && d.next_occurrence >= max_winners) {
        return Ok(false);
    }
    meter.add(work.approval)?;
    let k = d.next_occurrence;
    let at_ms =
        at.tau.max(d.next_result_time.checked_add(1).ok_or(ExecError::Invariant("an approval's time past 2^64"))?);
    e.result_time = at_ms;
    e.rank = 1;
    entry::leave(s, at.height, e_id, &mut e, d_id, &mut d, entry_status::WINNER)?;
    typed::put(s, &ek, &e)?;
    let winner = Winner {
        entry_id: *e_id,
        rank: 1,
        score: e.total,
        last_increase_time: e.last_increase_time,
        last_increase_height: e.last_increase_height,
        last_increase_index: e.last_increase_index,
    };
    let r = ResultRecord {
        occurrence: k,
        status: RESULT_DECIDED,
        pause_id: 0,
        winners: vec![winner],
        outcome_hash: d.config.outcome_template_hash,
        settled_height: at.height,
        stage: STAGE_FINAL,
        next: 0,
        origin: NATIVE,
    };
    typed::put(s, &keys::result(d_id, at_ms), &r)?;
    d.next_occurrence = k.checked_add(1).ok_or(ExecError::Invariant("an approval count past 2^32"))?;
    d.next_result_time = at_ms;
    if max_winners != 0 && d.next_occurrence == max_winners {
        d.status = status::ENDED;
    }
    typed::put(s, &dk, &d)?;
    Ok(true)
}

/// VOTE_RELEASE's handler after step 9, in the block at `height`. Returns
/// its walk.
pub fn release(
    s: &mut dyn StateWrite,
    height: u64,
    o: &VoteRelease,
    lim: Limits,
    work: &Work,
    meter: &Meter,
) -> Result<Walked, Fail> {
    let bk = keys::voter_budget(&o.voter, &o.decision_id);
    if !records::exists(&*s, &bk)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    if reducing(&*s, &o.voter, &o.decision_id)? {
        return Err(Fail::field(codes::VOTES_REDUCING, 0));
    }
    let d = typed::get_present::<Decision, _>(&*s, &keys::decision(&o.decision_id), "a budget's decision is absent")?;
    let mut b = typed::get::<VoterBudget, _>(&*s, &bk)?;
    let w = votes::walk(s, height, &o.voter, &o.decision_id, &d, &mut b, lim.max_votes)?;
    charge_walk(meter, work, &w)?;
    if w.released == 0 {
        return Err(Fail::field(codes::NO_CHANGE, 0));
    }
    votes::budget_store(s, &o.voter, &o.decision_id, &mut b)?;
    Ok(w)
}

// Generated from set above for differential testing only. Shared Room,
// release, prior-version, stale credit and ordered history semantics.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn rank_set(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    p: &B32,
    o: &VoteSet,
    lim: Limits,
    work: &Work,
    meter: &Meter,
    inputs: &mut dyn VoteInputs,
    swept: &mut bool,
) -> Result<Walked, Fail> {
    let d_id = o.decision_id;
    let e_id = o.entry_id;
    let tau = at.tau;
    // 0.
    if reducing(&*s, p, &d_id)? {
        return Err(Fail::field(codes::VOTES_REDUCING, 0));
    }
    // 1.
    let dk = keys::decision(&d_id);
    if !records::exists(&*s, &dk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let d = typed::get::<Decision, _>(&*s, &dk)?;
    if d.config.kind != crate::decisions::RANK || d.status != status::PUBLISHED {
        return Err(Fail::Stop(ExecError::Unsupported { what: "rank trial requires published RANK", code: 0x0606 }));
    }
    let vk = keys::vote(p, &d_id, &e_id);
    let has_vote = records::exists(&*s, &vk)?;
    let mut vote = typed::get::<Vote, _>(&*s, &vk)?;
    let ek = keys::entry(&e_id);
    let in_d = records::exists(&*s, &ek)? && typed::get::<Entry, _>(&*s, &ek)?.decision_id == d_id;
    let mut e = if in_d { typed::get::<Entry, _>(&*s, &ek)? } else { Entry::default() };
    let closed = d.status == status::ENDED || d.status == status::ARCHIVED;
    let take_back = o.amount == 0 && has_vote && in_d && (e.status != entry_status::ACTIVE || closed);
    let cfg = &d.config;
    // 2 to 6.
    if !take_back && d.status != status::PUBLISHED {
        return Err(Fail::field(codes::DECISION_NOT_OPEN, 1));
    }
    if d.config_version != o.expected_config_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if o.budget_scope != cfg.credit_scope {
        return Err(Fail::field(codes::BUDGET_SCOPE_MISMATCH, 6));
    }
    if !take_back {
        if due(&d, tau) {
            return Err(Fail::field(codes::RESULT_PENDING, 1));
        }
        if cfg.voting_start > tau || (cfg.voting_end != 0 && tau > cfg.voting_end) {
            return Err(Fail::field(codes::VOTING_CLOSED, 1));
        }
    }
    // 7.
    if !in_d {
        return Err(Fail::field(codes::ENTRY_NOT_IN_DECISION, 3));
    }
    let old = vote.value;
    let amount = o.amount;
    // A vote moving toward 0 (no larger, never across 0) needs neither the
    // vote group nor fresh credit: a voter can always take support back.
    let toward_zero =
        amount.unsigned_abs() <= old.unsigned_abs() && (amount == 0 || old == 0 || (amount > 0) == (old > 0));
    // 8 to 10.
    if !take_back {
        if e.status != entry_status::ACTIVE {
            return Err(Fail::field(codes::ENTRY_NOT_ACTIVE, 3));
        }
        if !toward_zero && !inputs.member(&*s, &d.vote_group)? {
            return Err(Fail::field(codes::NOT_ELIGIBLE, 1));
        }
        if !toward_zero && reads_tdh(cfg.credit_source) && inputs.tdh_stale(&*s)? {
            return Err(Fail::field(codes::CREDIT_STALE, 0));
        }
    }
    // 11.
    let prior = if has_vote { vote.updated_height } else { 0 };
    if o.prior_vote_version != prior {
        return Err(Fail::field(codes::STALE_VERSION, 5));
    }
    let bk = keys::voter_budget(p, &d_id);
    let has_budget = records::exists(&*s, &bk)?;
    let mut b = typed::get::<VoterBudget, _>(&*s, &bk)?;
    if b.active_votes > lim.max_votes {
        return Err(Fail::Stop(ExecError::Unsupported { what: "rank trial excludes partial walks", code: 0x0606 }));
    }
    if take_back {
        votes::release(s, p, &d_id, &mut b, vote.index)?;
        votes::budget_store(s, p, &d_id, &mut b)?;
        let w = Walked { read: 0, released: 1 };
        charge_walk(meter, work, &w)?;
        return Ok(w);
    }
    // 12 to 14.
    if amount < 0 && cfg.min_vote >= 0 {
        return Err(Fail::field(codes::NEGATIVE_FORBIDDEN, 4));
    }
    if amount < cfg.min_vote || amount > cfg.max_vote {
        return Err(Fail::field(codes::VOTE_OUT_OF_RANGE, 4));
    }
    if cfg.per_entry_cap != 0 && amount.unsigned_abs() > cfg.per_entry_cap {
        return Err(Fail::field(codes::OVER_CAP, 4));
    }
    // 15 and 16, then the walk when it can make the vote fit.
    let mut credit: Option<u128> = None;
    let mut fit = Room { d_id, scope: cfg.credit_scope, old, amount, toward_zero, max_votes: lim.max_votes };
    let mut code = fit.test(&*s, &d, &b, &mut credit, inputs)?;
    let helps = code == Some(codes::VOTE_LIMIT)
        || (code == Some(codes::OVER_CREDIT)
            && cfg.credit_scope == SCOPE_DECISION
            && u128::from(amount.unsigned_abs()) <= credit.unwrap_or(0));
    let mut walked = Walked::default();
    if helps && has_budget && d.left_height >= b.walked_height && !*swept {
        walked = votes::walk(s, at.height, p, &d_id, &d, &mut b, lim.max_votes)?;
        charge_walk(meter, work, &walked)?;
        *swept = true;
        // The walk may have moved p's vote on the entry to a lower place.
        // It releases only votes on entries no longer ACTIVE, so the need
        // can only fall, and a credit read for the larger need still holds.
        vote = typed::get::<Vote, _>(&*s, &vk)?;
        fit.old = vote.value;
        code = fit.test(&*s, &d, &b, &mut credit, inputs)?;
    }
    match code {
        Some(c) if c == codes::VOTE_LIMIT => return Err(Fail::field(c, 0)),
        Some(c) => return Err(Fail::field(c, 4)),
        None => {}
    }
    if amount == old {
        // A repeat writes nothing but its walk's releases.
        if has_budget && walked.released > 0 {
            votes::budget_store(s, p, &d_id, &mut b)?;
        }
        return Ok(walked);
    }

    // Effects.
    let new_total = e
        .total
        .checked_sub(i128::from(old))
        .and_then(|t| t.checked_add(i128::from(amount)))
        .ok_or(ExecError::Invariant("an entry's total past int128"))?;
    entry::change(s, at, &e_id, &mut e, &d, new_total)?;
    typed::put(s, &ek, &e)?;
    if !has_budget {
        b = votes::budget_create(s, at.height, p, &d_id)?;
    }
    let spent = b
        .spent
        .checked_sub(old.unsigned_abs())
        .and_then(|x| x.checked_add(amount.unsigned_abs()))
        .ok_or(ExecError::Invariant("spent past uint64"))?;
    b.spent = spent;
    b.peak = b.peak.max(amount.unsigned_abs());
    if old == 0 {
        typed::put(s, &vk, &Vote { value: amount, updated_height: at.height, index: b.active_votes })?;
        typed::put(s, &keys::vote_at(p, &d_id, b.active_votes), &VoteAt { entry_id: e_id })?;
        b.active_votes = b.active_votes.checked_add(1).ok_or(ExecError::Invariant("activeVotes past 2^32"))?;
    } else if amount == 0 {
        votes::remove(s, p, &d_id, &mut b, vote.index)?;
    } else {
        typed::put(s, &vk, &Vote { value: amount, updated_height: at.height, index: vote.index })?;
    }
    votes::budget_store(s, p, &d_id, &mut b)?;
    if cfg.kind == APPROVE {
        approve(s, at, &e_id, &d_id, work, meter)?;
    }
    Ok(walked)
}
