//! The index lists as a node reads them, for the API and the app (no rule
//! of the chain): a voter's votes in a decision (VoteAt), a decision's
//! ACTIVE entries (DecisionEntryAt) and the scan's list of budgets
//! (VoterAt), each in list order. An entry's voters are no list of the
//! chain (P61 1.16): the API keeps them from the change feed.

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::B32;

use crate::error::ExecError;
use crate::typed::{self, Decision, DecisionEntryAt, Vote, VoteAt, VoteScan, VoterAt, VoterBudget};

/// One of a voter's votes in a decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteRow {
    pub entry_id: B32,
    pub value: i64,
    pub updated_height: u64,
}

/// The voter's votes in decision `d_id`, in VoteAt order; none when the
/// voter has no budget there.
pub fn votes_of<V: StateView + ?Sized>(view: &V, voter: &B32, d_id: &B32) -> Result<Vec<VoteRow>, ExecError> {
    let b = typed::get::<VoterBudget, _>(view, &keys::voter_budget(voter, d_id))?;
    let mut out = Vec::with_capacity(b.active_votes as usize);
    for i in 0..b.active_votes {
        let at = typed::get_present::<VoteAt, _>(view, &keys::vote_at(voter, d_id, i), "a VoteAt below activeVotes")?;
        let v = typed::get_present::<Vote, _>(view, &keys::vote(voter, d_id, &at.entry_id), "a listed vote")?;
        out.push(VoteRow { entry_id: at.entry_id, value: v.value, updated_height: v.updated_height });
    }
    Ok(out)
}

/// Decision `d_id`'s ACTIVE entries, in DecisionEntryAt order.
pub fn active_entries<V: StateView + ?Sized>(view: &V, d_id: &B32) -> Result<Vec<B32>, ExecError> {
    let d = typed::get::<Decision, _>(view, &keys::decision(d_id))?;
    (0..d.active_entries)
        .map(|i| {
            let k = keys::decision_entry_at(d_id, i);
            Ok(typed::get_present::<DecisionEntryAt, _>(view, &k, "a DecisionEntryAt below activeEntries")?.entry_id)
        })
        .collect()
}

/// Every (voter, decision) budget on the scan's list, in VoterAt order.
pub fn budgets<V: StateView + ?Sized>(view: &V) -> Result<Vec<(B32, B32)>, ExecError> {
    let n = typed::get::<VoteScan, _>(view, &keys::vote_scan())?.voters;
    (0..n)
        .map(|i| {
            let at = typed::get_present::<VoterAt, _>(view, &keys::voter_at(i), "a VoterAt below voters")?;
            Ok((at.voter, at.decision_id))
        })
        .collect()
}
