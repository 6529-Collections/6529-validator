//! Vote validity (P53 §7.2) and the votes a node holds for a cycle.
//!
//! A vote is valid when:
//! - it decodes;
//! - `t_N <= receipt time <= close_N + 5 min` (the caller passes the time);
//! - `grantHash` names the grant resolved for its account in cycle N, and
//!   that grant lists `keyId`, which is neither pooled nor barred (VA8);
//! - the key's account is not excluded, by its own incident or one its
//!   wallets carry (I5), and the vote is not void;
//! - the signature verifies.
//!
//! A vote for a root the receiver disagrees with is still valid.

use crate::exclusion::ExclusionBook;
use crate::grants::Resolved;
use crate::messages::{Evidence, Vote};
use crate::window::Window;
use keys::B32;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// Why a vote does not count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoteError {
    /// The window or resolution is for another cycle, or the vote set it
    /// was offered to is.
    WrongCycle,
    /// Received before `t_N` or after the tolerance.
    OutsideWindow,
    /// The key is in no grant resolved for this cycle (NOT_GRANTED), or it
    /// is pooled.
    NotGranted,
    /// The vote names another grant than the one resolved.
    WrongGrant,
    /// The account is excluded (EXCLUDED).
    Excluded,
    /// The vote belongs to a proven double vote.
    Void,
    BadSignature,
}

/// What gossip does with an object (P53 §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipAction {
    Accept,
    /// Drop without penalty: out of window, or an unknown grant pending a
    /// fetch.
    Ignore,
    /// Drop and penalize the peer: a bad signature or encoding.
    Reject,
}

impl VoteError {
    pub fn gossip_action(&self) -> GossipAction {
        match self {
            VoteError::BadSignature => GossipAction::Reject,
            _ => GossipAction::Ignore,
        }
    }
}

impl fmt::Display for VoteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VoteError::WrongCycle => "vote for another cycle",
            VoteError::OutsideWindow => "received outside the window",
            VoteError::NotGranted => "key not in a resolved grant",
            VoteError::WrongGrant => "grantHash is not the resolved grant",
            VoteError::Excluded => "account excluded",
            VoteError::Void => "vote void (double vote)",
            VoteError::BadSignature => "signature does not verify",
        })
    }
}

impl std::error::Error for VoteError {}

/// A valid vote and the account it counts for. Only [`validate_vote`] makes
/// one: the fields are private. So a vote whose signature was never checked
/// against its key, such as a forged copy fetched by sync, cannot enter a
/// [`VoteSet`], where it would count, could set `SPLIT`, and with a second
/// vote would make an honest key an equivocator (the verifier's probe R2-1).
/// Wrapping a vote by hand does not compile:
///
/// ```compile_fail,E0451
/// use protocol::messages::Vote;
/// use protocol::votes::AcceptedVote;
/// fn forge(vote: Vote, cid: protocol::B32) -> AcceptedVote {
///     AcceptedVote { vote, cid }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedVote {
    vote: Vote,
    cid: B32,
}

impl AcceptedVote {
    /// The vote, as received.
    pub fn vote(&self) -> &Vote {
        &self.vote
    }

    /// The account it counts for: the one its key resolved to.
    pub fn cid(&self) -> B32 {
        self.cid
    }
}

/// Check a vote (P53 §7.2). `resolved` is the resolution for the vote's
/// cycle; `receipt` is the time it was received, in Unix seconds.
pub fn validate_vote(
    vote: &Vote,
    network_id: &B32,
    window: &Window,
    resolved: &Resolved,
    exclusions: &ExclusionBook,
    receipt: u64,
) -> Result<AcceptedVote, VoteError> {
    if vote.cycle_day != window.cycle_day || resolved.cycle_day != vote.cycle_day {
        return Err(VoteError::WrongCycle);
    }
    if !window.accepts(receipt) {
        return Err(VoteError::OutsideWindow);
    }
    let (acct, key) = resolved.key(&vote.key_id).ok_or(VoteError::NotGranted)?;
    if acct.grant_hash != vote.grant_hash {
        return Err(VoteError::WrongGrant);
    }
    // The account's own exclusion, or one its wallets carry (I5).
    if exclusions.excludes(&acct.cid, &acct.wallets, vote.cycle_day) {
        return Err(VoteError::Excluded);
    }
    // A key barred since the resolution was made (VA8): invalid like a
    // pooled key. `grants::resolve_cycle_with` leaves barred keys out.
    if exclusions.is_barred(&acct.cid, &acct.wallets, &vote.key_id, vote.cycle_day) {
        return Err(VoteError::NotGranted);
    }
    if exclusions.is_void(vote.cycle_day, &vote.key_id) {
        return Err(VoteError::Void);
    }
    if !key.pubkey.verify(&vote.digest(network_id), &vote.signature) {
        return Err(VoteError::BadSignature);
    }
    Ok(AcceptedVote { vote: vote.clone(), cid: acct.cid })
}

/// The most different votes a [`VoteSet`] keeps for one key (the security
/// review's M3). A key with two is an equivocator: its votes never count,
/// and the first pair is the evidence that proves its fault (P53 §13.1;
/// one piece per key and cycle is kept). What its other votes are kept for
/// is subtraction: once void, it leaves each certificate it is in by its
/// vote for that certificate's root under its group's class (P53 §9.3), and
/// four is a double vote over two roots, each under both classes, as for
/// `certificate::FETCHED_VOTES_PER_KEY`. A vote a certificate needs and the
/// set did not keep is fetched by sync then. Without the bound one key
/// could sign ever more roots during the window, each vote valid, and grow
/// the set, and what is written for it, without limit.
pub const VOTES_PER_KEY: usize = 4;

/// What inserting a vote did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inserted {
    /// The key's first vote for the cycle: forward it.
    New,
    /// The same vote again; or another vote of a key that already holds
    /// [`VOTES_PER_KEY`] different ones, which is neither kept nor
    /// forwarded and makes no new evidence (the key's fault is proven).
    Duplicate,
    /// A second, different vote by the key: evidence, not forwarded as a
    /// vote (P53 §8.2).
    Equivocation(Box<Evidence>),
}

/// The valid votes a node holds for one cycle: those [`validate_vote`]
/// accepted, the only votes an [`AcceptedVote`] can hold, for this cycle
/// only. Every vote is kept, not only aggregates, because merges need them
/// (P53 §9.1), up to [`VOTES_PER_KEY`] per key. Votes fetched by sync after
/// the window are not valid and never go here
/// (`certificate::FetchedVotes`): a vote inserted here counts,
/// can set `SPLIT`, and a second one makes its key an equivocator.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VoteSet {
    pub cycle_day: u32,
    by_key: BTreeMap<B32, Vec<AcceptedVote>>,
}

impl VoteSet {
    pub fn new(cycle_day: u32) -> Self {
        VoteSet { cycle_day, by_key: BTreeMap::new() }
    }

    /// Hold a valid vote. A vote for another cycle than the set's is refused
    /// ([`VoteError::WrongCycle`]) and changes nothing: it is no duplicate,
    /// and with a vote of this cycle it would be no double vote either. At
    /// most [`VOTES_PER_KEY`] different votes are kept per key; a further
    /// one is a [`Inserted::Duplicate`].
    pub fn insert(&mut self, v: AcceptedVote) -> Result<Inserted, VoteError> {
        if v.vote.cycle_day != self.cycle_day {
            return Err(VoteError::WrongCycle);
        }
        let list = self.by_key.entry(v.vote.key_id).or_default();
        // The same vote, or the same message with another grantHash or
        // encoding: keep one.
        if list.iter().any(|x| x.vote.same_message(&v.vote)) || list.len() >= VOTES_PER_KEY {
            return Ok(Inserted::Duplicate);
        }
        let Some(conflict) = list.first() else {
            list.push(v);
            return Ok(Inserted::New);
        };
        // One key, one cycle, another message: a double vote.
        let e = Evidence::new(conflict.vote.clone(), v.vote.clone()).ok_or(VoteError::WrongCycle)?;
        list.push(v);
        Ok(Inserted::Equivocation(Box::new(e)))
    }

    /// Every held vote, ascending keyId.
    pub fn votes(&self) -> impl Iterator<Item = &AcceptedVote> {
        self.by_key.values().flatten()
    }

    /// The votes of one key.
    pub fn of_key(&self, key_id: &B32) -> &[AcceptedVote] {
        self.by_key.get(key_id).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Keys with two or more different votes.
    pub fn equivocators(&self) -> BTreeSet<B32> {
        self.by_key.iter().filter(|(_, l)| l.len() > 1).map(|(k, _)| *k).collect()
    }

    /// The roots with at least one vote.
    pub fn roots(&self) -> BTreeSet<B32> {
        self.votes().map(|v| v.vote.cycle_root).collect()
    }

    pub fn len(&self) -> usize {
        self.by_key.values().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}
