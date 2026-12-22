//! A voter's votes in a decision and the scan's list of budgets (P61
//! 1.16, "A vote's release", "A VoterBudget's list").
//!
//! ```text
//! Vote[(voter, d, e)]        = (int64 value, uint64 updatedHeight, uint32 index)
//! VoteAt[(voter, d, i)]      = (bytes32 entryId)          i < activeVotes
//! VoterBudget[(voter, d)]    = (uint64 spent, uint32 activeVotes, uint64 walkedHeight,
//!                               uint32 scanIndex, uint64 peak)
//! VoterAt[i]                 = (bytes32 voter, bytes32 decisionId)    i < VoteScan.voters
//! ```
//!
//! - **Removing** the vote at `VoteAt[i]`: its Vote deleted, the last vote
//!   moved into place i (its Vote's `index` too), the last place deleted,
//!   `activeVotes - 1`. **Releasing** it is removing it and `spent -=
//!   abs(value)`; the entry's total, integral and history are not touched:
//!   the vote stopped counting when its entry left ACTIVE.
//! - **The walk**: from the last vote down to `max(0, n - maxVotesPerVoter)`,
//!   it releases each vote on an entry not ACTIVE, or every vote of an
//!   ENDED or ARCHIVED decision; it sets `walkedHeight` only when it
//!   reached the first. Walking down keeps it exact: a vote that moves
//!   comes from above, where the walk has been.
//! - **A budget's list**: a voter's first vote in d appends its budget to
//!   VoterAt; a budget left with no vote is deleted at the end of the
//!   operation or step, and leaves the list by swap (`scanNext` clamped to
//!   the list); the scan takes a budget of an ENDED or ARCHIVED decision
//!   off the list and keeps its record, with `scanIndex` NO_INDEX.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use super::{entry_status, status, NO_INDEX};
use crate::error::ExecError;
use crate::typed::{self, Decision, Entry, Vote, VoteAt, VoteScan, VoterAt, VoterBudget};

const NO_VOTE_AT: &str = "a VoteAt index below activeVotes is absent";
const NO_VOTE: &str = "a listed vote has no Vote";
const NO_VOTER_AT: &str = "a VoterAt index below voters is absent";

/// The entry of the voter's vote at `VoteAt[i]`.
pub fn entry_at<V: StateView + ?Sized>(s: &V, voter: &B32, d_id: &B32, i: u32) -> Result<B32, ExecError> {
    Ok(typed::get_present::<VoteAt, _>(s, &keys::vote_at(voter, d_id, i), NO_VOTE_AT)?.entry_id)
}

/// Removes the vote at `VoteAt[i]` from the voter's list by swap; the
/// caller adjusts `spent`.
pub fn remove(s: &mut dyn StateWrite, voter: &B32, d_id: &B32, b: &mut VoterBudget, i: u32) -> Result<(), ExecError> {
    let c = b.active_votes.checked_sub(1).ok_or(ExecError::Invariant("a vote removed from an empty list"))?;
    let e_id = entry_at(&*s, voter, d_id, i)?;
    records::remove(s, &keys::vote(voter, d_id, &e_id))?;
    if i < c {
        let moved = entry_at(&*s, voter, d_id, c)?;
        typed::put(s, &keys::vote_at(voter, d_id, i), &VoteAt { entry_id: moved })?;
        let mk = keys::vote(voter, d_id, &moved);
        let mv = typed::get_present::<Vote, _>(&*s, &mk, NO_VOTE)?;
        typed::put(s, &mk, &Vote { index: i, ..mv })?;
    }
    records::remove(s, &keys::vote_at(voter, d_id, c))?;
    b.active_votes = c;
    Ok(())
}

/// Releases the vote at `VoteAt[i]`: removes it and takes its size off
/// `spent`.
pub fn release(s: &mut dyn StateWrite, voter: &B32, d_id: &B32, b: &mut VoterBudget, i: u32) -> Result<(), ExecError> {
    let e_id = entry_at(&*s, voter, d_id, i)?;
    let value = typed::get_present::<Vote, _>(&*s, &keys::vote(voter, d_id, &e_id), NO_VOTE)?.value;
    remove(s, voter, d_id, b, i)?;
    b.spent = b.spent.checked_sub(value.unsigned_abs()).ok_or(ExecError::Invariant("spent below a vote's size"))?;
    Ok(())
}

/// What a walk did: the votes it read and the votes it released.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Walked {
    pub read: u32,
    pub released: u32,
}

/// The release walk over the voter's votes in d, at most `max_votes`
/// (`maxVotesPerVoter`) of them, from the last down. `height` is the
/// block's.
pub fn walk(
    s: &mut dyn StateWrite,
    height: u64,
    voter: &B32,
    d_id: &B32,
    d: &Decision,
    b: &mut VoterBudget,
    max_votes: u32,
) -> Result<Walked, ExecError> {
    let every = d.status == status::ENDED || d.status == status::ARCHIVED;
    let n = b.active_votes;
    let low = n.saturating_sub(max_votes);
    let mut w = Walked::default();
    for i in (low..n).rev() {
        let e_id = entry_at(&*s, voter, d_id, i)?;
        let e = typed::get_present::<Entry, _>(&*s, &keys::entry(&e_id), "a voted entry is absent")?;
        w.read += 1;
        if every || e.status != entry_status::ACTIVE {
            release(s, voter, d_id, b, i)?;
            w.released += 1;
        }
    }
    if low == 0 {
        b.walked_height = height;
    }
    Ok(w)
}

/// A voter's first vote in d (d PUBLISHED): its budget, appended to
/// VoterAt, with nothing spent yet. The caller fills and stores it.
pub fn budget_create(s: &mut dyn StateWrite, height: u64, voter: &B32, d_id: &B32) -> Result<VoterBudget, ExecError> {
    let sk = keys::vote_scan();
    let mut sc = typed::get::<VoteScan, _>(&*s, &sk)?;
    let b = VoterBudget { spent: 0, active_votes: 0, walked_height: height, scan_index: sc.voters, peak: 0 };
    typed::put(s, &keys::voter_at(sc.voters), &VoterAt { voter: *voter, decision_id: *d_id })?;
    sc.voters = sc.voters.checked_add(1).ok_or(ExecError::Invariant("VoterAt past 2^32 budgets"))?;
    typed::put(s, &sk, &sc)?;
    Ok(b)
}

/// Takes budget b off VoterAt by swap: the last budget moves into its
/// place, `scanNext` is clamped to the shorter list, and b's `scanIndex`
/// becomes NO_INDEX. The caller writes b.
pub fn leave_list(s: &mut dyn StateWrite, b: &mut VoterBudget) -> Result<(), ExecError> {
    let sk = keys::vote_scan();
    let mut sc = typed::get::<VoteScan, _>(&*s, &sk)?;
    let c = sc.voters.checked_sub(1).ok_or(ExecError::Invariant("a budget leaves an empty VoterAt"))?;
    let i = b.scan_index;
    if i > c {
        return Err(ExecError::Invariant("a budget's scanIndex past VoterAt"));
    }
    if i < c {
        let moved = typed::get_present::<VoterAt, _>(&*s, &keys::voter_at(c), NO_VOTER_AT)?;
        typed::put(s, &keys::voter_at(i), &moved)?;
        let mk = keys::voter_budget(&moved.voter, &moved.decision_id);
        let mb = typed::get_present::<VoterBudget, _>(&*s, &mk, "a listed budget is absent")?;
        typed::put(s, &mk, &VoterBudget { scan_index: i, ..mb })?;
    }
    records::remove(s, &keys::voter_at(c))?;
    sc.voters = c;
    sc.scan_next = sc.scan_next.min(c);
    typed::put(s, &sk, &sc)?;
    b.scan_index = NO_INDEX;
    Ok(())
}

/// Writes b, or, when it holds no vote, deletes it and takes it off
/// VoterAt (1.16): at the end of the operation or step that left it so.
pub fn budget_store(s: &mut dyn StateWrite, voter: &B32, d_id: &B32, b: &mut VoterBudget) -> Result<(), ExecError> {
    let k = keys::voter_budget(voter, d_id);
    if b.active_votes == 0 {
        if b.scan_index != NO_INDEX {
            leave_list(s, b)?;
        }
        records::remove(s, &k)?;
        Ok(())
    } else {
        typed::put(s, &k, b)
    }
}
