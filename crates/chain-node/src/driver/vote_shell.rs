//! The vote shell (ENGINE.md 6; P61 8.3, 8.8; P53 8.8): the check of a vote
//! piece from the network against the engine, and the running sums the
//! node forwards and merges into its own blocks. The shell's `VotePort`,
//! its hold queue and fork choice's votes sit beside these (H4's half).
//!
//! **The check** ([`check`]), in 8.8's order, the first that fails
//! deciding:
//! 1. The bytes decode as a CommitteeAggregate, else it is refused.
//! 2. 8.8 check 1: `target.epoch` is the current epoch or the one before
//!    (epoch 0 alone in epoch 0), else it is outside: no verdict against
//!    the sender, as Ethereum ignores an old attestation. Then the vote's
//!    slot is at most the current slot's next, one slot of clock
//!    disparity as Ethereum's `MAXIMUM_GOSSIP_CLOCK_DISPARITY`, else it is
//!    outside too: not forwarded, not held, and charged no more than an
//!    ignore (8.8, the spec lane's ruling of 12 Nov 2026 for the next -v1
//!    round).
//! 3. Check 2: `target.root` and `head` are blocks the engine holds, else
//!    the piece waits for the one it lacks ([`Checked::Unknown`]).
//! 4. Check 3: `head`'s slot is at or before the vote's, else refused.
//! 5. Check 4: the head is on its target's chain, `checkpointBlock(head,
//!    target.epoch) = target.root`, the latest block of `head`'s chain at
//!    or before the epoch's first slot; else refused. A target below the
//!    finalized block is outside.
//! 6. Check 5: the vote's slot is before the current slot. A piece of the
//!    current slot or the next is still checked at once, by step 7, and
//!    answered ([`Checked::Ahead`]): check 5 only delays a vote's effect
//!    on fork choice to the slot after it and never delays forwarding (P53
//!    8.8), since a home's piece reaches every other peer only by forward.
//! 7. 8.3's checks 3 to 5 and 7 for its one committee
//!    (`votes::check_piece_at_target`), against the checkpoint state of the vote's
//!    target, as 8.8 says ("as Ethereum's store_target_checkpoint_state"):
//!    the target block's state advanced by slot processing to the target
//!    epoch's first slot (`draw::advanced`), which holds the roster and
//!    seed mix of the vote's epoch on the vote's own branch. Never this
//!    node's head view: two epochs after a fork splits, the branches' seed
//!    mixes differ, and a valid vote for the other branch would fail under
//!    the head's committees. No one-epoch lookahead (the reference,
//!    the draft rules 8.8): 8.7's bound is the stop rule's
//!    alone, and on the checkpoint state `seedMix(e)` is the seed every
//!    block of that chain uses, `RandaoMix[e - 2]` or, after empty epochs,
//!    the target's own mix (8.2), so a vote counts however many empty
//!    epochs follow its target. A seed the state no longer keeps is
//!    outside, no verdict against its sender. A target state
//!    slot processing can't make yet (a TDH day
//!    this node doesn't hold) is checked again from the next slot
//!    ([`Checked::Early`] at the current slot); the checker doesn't try it
//!    again that slot. No test reaches it: the engine applies a block only
//!    once it holds its TDH day's lists, and keeps every day a held state
//!    can read (the finalized state's days and every day above its
//!    `tdhCycleCurrent`, `retain_tdh`), so a held target's slot processing
//!    finds its lists. It stays as the guard for an engine that loses them.
//!
//! **The cache** ([`Checker`]): a target checkpoint's state is a tree
//! rebuild and slot processing away, so the checker keeps, for each
//! (target root, target epoch) in check 1's window, every read 8.3's check
//! made on it, the state's and the roster lists'. A check on the state
//! also reads every roster entry of the vote's day, which 8.3's check
//! reads only for the positive counts, so a later piece of that target is
//! checked on the kept reads alone whatever its signers: one rebuild a
//! (target, day). A piece that needs a read not kept is checked on the
//! state again, and its reads join the kept ones.
//!
//! What passes is [`Checked::Counted`]: the piece, its signers by roster
//! index with their counts, and the keyIds with a positive count, for fork
//! choice.
//!
//! **The running sums** ([`Sums`]): one `votes::running::Running` for each
//! (voteDigest, committee) while its vote can be included in a block (8.3
//! check 1's window). A counted piece is offered to its sum (the
//! coordinator's ruling on P53's Medium 3): one that brings a signer the
//! sum lacks is added, and what goes on to the network is the sum's 8-bit
//! parts in place of the piece ([`Forward::Sum`]); one that brings none,
//! or that the sum can't hold, goes no further ([`Forward::Nothing`]).
//! The parts are what the proposer merges ([`Sums::pieces`]).

use std::cell::RefCell;
use std::collections::BTreeMap;

use chain_block::votes::running::{Running, Took};
use chain_block::votes::SigSum;
use chain_exec::consensus::votes::{check_piece_at_target, NotCounted};
use chain_exec::consensus::{Cx8, RosterEntry, RosterLists};
use chain_exec::settle::EveryHolder;
use chain_exec::ExecError;
use chain_state::state::{Entries, StateError, StateView};
use chain_tx::codes::Reject;
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::chain::Gossip;
use super::draw::advanced;
use super::inbox::{Peer, Ticket};
use super::join::Reads;
use super::ports::Now;
use crate::engine::tree::Tree;
use crate::engine::Engine;
use crate::store::Store;

/// What the check gives a piece.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Checked {
    /// It passed: the piece, its committee's members in committee order
    /// with their counts (roster indices of the vote's day, zero counts
    /// included), the keyIds of the positive counts in the same order, and
    /// the length of the vote day's roster list, which a description of
    /// its signers (8.5) is sized by.
    Counted { piece: Box<CommitteeAggregate>, signers: Vec<(u32, u8)>, keys: Vec<B32>, roster_len: u32 },
    /// It passed, but its vote's slot `slot` isn't over (8.8 check 5): it is
    /// answered and forwarded now, and counts for fork choice from slot
    /// `slot + 1`.
    Ahead { piece: Box<CommitteeAggregate>, signers: Vec<(u32, u8)>, keys: Vec<B32>, roster_len: u32, slot: u64 },
    /// 8.8 check 2: the engine doesn't hold `root`, its head or target. It
    /// waits for that block.
    Unknown { root: B32 },
    /// Checked again from slot `slot + 1`, the current slot: a target
    /// checkpoint state this node can't make yet (slot processing stops on
    /// a TDH day it doesn't hold).
    Early { slot: u64 },
    /// 8.8 check 1's window, a vote slot past the current slot's next, a
    /// target below the finalized block, or a seed the target's state no
    /// longer keeps: no verdict against its sender.
    Outside,
    /// It is invalid: its sender sent a piece no node counts.
    Refused(Bad),
}

/// Why a piece is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bad {
    /// Its bytes are not a CommitteeAggregate.
    Decode(Reject),
    /// 8.8 check 3: its head's slot is after the vote's.
    HeadAfterVote,
    /// 8.8 check 4: its head is not on its target's chain.
    OffTarget,
    /// 8.3's checks 3 to 5 or 7.
    Check(Reject),
}

/// What the network forwards for a piece, as p2p's `VoteForward` takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Forward {
    /// The piece as it came.
    AsIs,
    /// The running sum's 8-bit parts, each a CommitteeAggregate in CE, in
    /// place of the piece.
    Sum(Vec<Vec<u8>>),
    /// Nothing.
    Nothing,
}

/// The network's handle for a piece's verdict and its forward (p2p's
/// `HostHandle::vote_verdict`).
pub trait VoteHost: Send {
    fn vote_verdict(&mut self, ticket: Ticket, verdict: Gossip, forward: Forward);
}

/// The check of a piece's bytes at `now`, against the engine, with no
/// cache kept ([`Checker::check`] keeps one).
pub fn check<S: Store + Send>(chain: &Engine<S, Peer>, now: Now, bytes: &[u8]) -> Checked {
    Checker::default().check(chain, now, bytes)
}

/// The check with its cache of target checkpoint states' reads.
#[derive(Default)]
pub struct Checker {
    by_target: BTreeMap<(B32, u64), Kept>,
    /// Targets whose checkpoint state slot processing couldn't make, by
    /// the slot it was tried in: another piece of one waits for the next
    /// slot without another try, so a flood of them costs one try a
    /// target a slot.
    unmade: BTreeMap<(B32, u64), u64>,
}

/// What 8.3's check read on one target checkpoint's state: the state's
/// keys and counted ranges, and the roster lists' lengths and entries.
#[derive(Default)]
struct Kept {
    gets: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ranges: BTreeMap<(Vec<u8>, u64), Entries>,
    lens: BTreeMap<u32, u32>,
    entries: BTreeMap<(u32, u32), RosterEntry>,
}

impl Kept {
    fn join(&mut self, other: Kept) {
        self.gets.extend(other.gets);
        self.ranges.extend(other.ranges);
        self.lens.extend(other.lens);
        self.entries.extend(other.entries);
    }
}

/// A read the kept reads don't hold: the check runs again on the state.
fn not_kept() -> StateError {
    StateError::RangeOnWitness
}

impl StateView for Kept {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.gets.get(key).cloned().ok_or_else(not_kept)
    }
    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.ranges.get(&(prefix.to_vec(), count)).cloned().ok_or_else(not_kept)
    }
}

impl RosterLists for Kept {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        self.lens.get(&day).copied().ok_or(ExecError::Invariant("a roster read not kept"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.entries.get(&(day, i)).copied().ok_or(ExecError::Invariant("a roster read not kept"))
    }
}

/// A view and roster lists that keep what they are asked.
struct Keeping<'a> {
    view: &'a dyn StateView,
    lists: &'a dyn RosterLists,
    kept: RefCell<Kept>,
}

impl StateView for Keeping<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let v = self.view.get(key)?;
        self.kept.borrow_mut().gets.insert(key.to_vec(), v.clone());
        Ok(v)
    }
    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        let v = self.view.range_counted(prefix, count)?;
        self.kept.borrow_mut().ranges.insert((prefix.to_vec(), count), v.clone());
        Ok(v)
    }
}

impl RosterLists for Keeping<'_> {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        let n = self.lists.len(day)?;
        self.kept.borrow_mut().lens.insert(day, n);
        Ok(n)
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        let e = self.lists.entry(day, i)?;
        self.kept.borrow_mut().entries.insert((day, i), e);
        Ok(e)
    }
}

/// `f` on `view` and `lists` through the check's keeping, then again on
/// what it kept alone, as the check's cache answers a later piece of the
/// same target ([`Checker::check`]): equal results show `f` is a function
/// of the reads it makes on the view and lists it is handed, which the
/// cache needs of any draw the check runs (rule version 3's proposer
/// window reads Finality, the window's Participation records and the day
/// before's roster list). For the tests that hold a draw to that.
#[doc(hidden)]
pub fn kept_replay<R>(
    view: &dyn StateView,
    lists: &dyn RosterLists,
    f: impl Fn(&dyn StateView, &dyn RosterLists) -> R,
) -> (R, R) {
    let keeping = Keeping { view, lists, kept: RefCell::default() };
    let first = f(&keeping, &keeping);
    let kept = keeping.kept.into_inner();
    let again = f(&kept, &kept);
    (first, again)
}

impl Checker {
    /// The target checkpoints kept.
    pub fn kept(&self) -> usize {
        self.by_target.len()
    }

    /// The check of a piece's bytes at `now`, against the engine.
    pub fn check<S: Store + Send>(&mut self, chain: &Engine<S, Peer>, now: Now, bytes: &[u8]) -> Checked {
        let piece = match CommitteeAggregate::decode(bytes) {
            Ok(p) => p,
            Err(r) => return Checked::Refused(Bad::Decode(r)),
        };
        let sched = chain.sched();
        let v = &piece.vote;
        // Check 1: the current epoch or the one before.
        let Some(current) = sched.epoch(now.slot) else { return Checked::Outside };
        if v.target.epoch != current && v.target.epoch != current.saturating_sub(1) {
            return Checked::Outside;
        }
        // At most one slot ahead (8.8, the spec lane's ruling of 12 Nov
        // 2026): a later piece is neither forwarded nor held.
        if v.slot > now.slot.saturating_add(1) {
            return Checked::Outside;
        }
        // Check 2: both roots held.
        let tree = chain.tree();
        for root in [v.target.root, v.head] {
            if !tree.holds(&root) {
                return Checked::Unknown { root };
            }
        }
        // Check 3: the head at or before the vote's slot.
        match tree.slot_of(&v.head) {
            Some(s) if s <= v.slot => {}
            _ => return Checked::Refused(Bad::HeadAfterVote),
        }
        // Check 4: the head on its target's chain.
        let Some(start) = first_slot(sched, v.target.epoch) else { return Checked::Outside };
        match checkpoint_block(tree, &v.head, start) {
            Some(r) if r == v.target.root => {}
            Some(_) => return Checked::Refused(Bad::OffTarget),
            None => return Checked::Outside,
        }
        // Check 5: the vote's slot over. One that isn't is checked now all
        // the same, and its effect on fork choice waits.
        let ahead = |c: Checked| match c {
            Checked::Counted { piece, signers, keys, roster_len } if v.slot >= now.slot => {
                Checked::Ahead { piece, signers, keys, roster_len, slot: v.slot }
            }
            c => c,
        };
        // 8.3's checks 3 to 5 and 7, on the target's checkpoint state: kept
        // reads first, else the target block's state advanced to `start`.
        self.by_target.retain(|(_, e), _| e.saturating_add(1) >= current);
        self.unmade.retain(|_, s| *s >= now.slot);
        let target = (v.target.root, v.target.epoch);
        let bls: &dyn chain_exec::consensus::Bls = chain.bls();
        if let Some(k) = self.by_target.get(&target) {
            if let Ok(out) = check_piece_at_target(k, &target_cx(sched, bls, k, start, v.target.root), &piece) {
                return ahead(counted(sched, &piece, out, k));
            }
        }
        if self.unmade.get(&target) == Some(&now.slot) {
            return Checked::Early { slot: now.slot };
        }
        let read = chain.at(&v.target.root, |parent, inp| {
            advanced(parent, inp, start, |view, lists| {
                let keeping = Keeping { view, lists, kept: RefCell::default() };
                let out =
                    check_piece_at_target(&keeping, &target_cx(sched, bls, &keeping, start, v.target.root), &piece);
                // Every entry of the vote's day: a later piece of this
                // target with other signers needs no rebuild.
                if let Some(day) = sched.cycle_day(v.slot).and_then(|d| u32::try_from(d).ok()) {
                    if let Ok(n) = RosterLists::len(&keeping, day) {
                        for i in 0..n {
                            let _ = RosterLists::entry(&keeping, day, i);
                        }
                    }
                }
                (out, keeping.kept.into_inner())
            })
        });
        match read {
            Ok(Some(Some((Ok(out), kept)))) => {
                let k = self.by_target.entry(target).or_default();
                k.join(kept);
                ahead(counted(sched, &piece, out, k))
            }
            // The target state slot processing can't make yet: checked
            // again from the next slot. Unreached while the engine keeps
            // every TDH day a held state reads (the module's doc).
            Ok(Some(None)) => {
                self.unmade.insert(target, now.slot);
                Checked::Early { slot: now.slot }
            }
            // A target the tree no longer holds.
            Ok(None) => Checked::Unknown { root: v.target.root },
            Ok(Some(Some((Err(_), _)))) | Err(_) => Checked::Outside,
        }
    }
}

/// The context 8.3's check reads on a target checkpoint's state at
/// `start`, the target epoch's first slot, with that state's roster lists.
fn target_cx<'a>(
    sched: &'a Schedule,
    bls: &'a dyn chain_exec::consensus::Bls,
    lists: &'a dyn RosterLists,
    start: u64,
    root: B32,
) -> Cx8<'a> {
    Cx8 { slot: start, parent_slot: start, parent_root: root, sched, names: &EveryHolder, bls, rosters: lists }
}

/// What 8.3's check gave a piece, as the shell answers it: its signers'
/// keyIds from the target state's roster lists `lists`.
fn counted(
    sched: &Schedule,
    piece: &CommitteeAggregate,
    out: Result<Vec<(u32, u8)>, NotCounted>,
    lists: &dyn RosterLists,
) -> Checked {
    let v = &piece.vote;
    match out {
        Ok(signers) => {
            let Some(day) = sched.cycle_day(v.slot).and_then(|d| u32::try_from(d).ok()) else {
                return Checked::Outside;
            };
            let Ok(roster_len) = lists.len(day) else { return Checked::Outside };
            let mut keys = Vec::new();
            for &(i, n) in &signers {
                if n > 0 {
                    match lists.entry(day, i) {
                        Ok(e) => keys.push(e.key_id),
                        Err(_) => return Checked::Outside,
                    }
                }
            }
            Checked::Counted { piece: Box::new(piece.clone()), signers, keys, roster_len }
        }
        Err(NotCounted::Refused(r)) => Checked::Refused(Bad::Check(r)),
        // A seed older than the mixes the state keeps. check_piece_at_target
        // never gives PastTheSeed, 8.7's bound being the stop rule's alone.
        Err(NotCounted::SeedNotKept) | Err(NotCounted::PastTheSeed) => Checked::Outside,
    }
}

/// An epoch's first slot.
fn first_slot(sched: &Schedule, epoch: u64) -> Option<u64> {
    let mut lo = 0u64;
    let mut hi = 1u64;
    while sched.epoch(hi)? < epoch {
        lo = hi;
        hi = hi.checked_mul(2)?;
    }
    // The first slot whose epoch is `epoch`, between lo and hi.
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if sched.epoch(mid)? < epoch {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    (sched.epoch(lo)? == epoch).then_some(lo)
}

/// `checkpointBlock(head, epoch)` (8.8): the latest block of `head`'s chain
/// at or before slot `start`, the epoch's first; `None` below the
/// finalized block.
fn checkpoint_block(tree: &Tree, head: &B32, start: u64) -> Option<B32> {
    let branch = tree.branch(head).ok()?;
    for r in branch.iter().rev() {
        if tree.slot_of(r)? <= start {
            return Some(*r);
        }
    }
    let base = tree.base();
    (base.slot <= start).then_some(base.root)
}

/// The running sums, by (voteDigest, committee), each with its vote's
/// slot.
pub struct Sums {
    network_id: B32,
    by: BTreeMap<(B32, u16), (u64, Running)>,
}

impl Sums {
    pub fn new(network_id: B32) -> Sums {
        Sums { network_id, by: BTreeMap::new() }
    }

    /// Offers a counted piece to its sum: the sum's parts to forward when
    /// it added a signer, else nothing.
    pub fn offer(&mut self, piece: &CommitteeAggregate, sigs: &dyn SigSum) -> Forward {
        let key = (piece.vote.digest(&self.network_id), piece.committee);
        let took = match self.by.get_mut(&key) {
            Some((_, r)) => r.add(piece, sigs),
            None => match Running::new(piece) {
                Some(r) => {
                    self.by.insert(key, (piece.vote.slot, r));
                    Took::Added
                }
                None => Took::Other,
            },
        };
        match (took, self.by.get(&key)) {
            (Took::Added, Some((_, r))) => Forward::Sum(r.to_send().iter().filter_map(|p| p.encode().ok()).collect()),
            _ => Forward::Nothing,
        }
    }

    /// The network the sums' digests are of.
    pub fn network_id(&self) -> &B32 {
        &self.network_id
    }

    /// A part of the sum for the vote of `digest` and `committee` that
    /// counts the member at `at`: a whole aggregate with its signature,
    /// one side of a double vote's evidence.
    pub fn part_with(&self, digest: &B32, committee: u16, at: usize) -> Option<CommitteeAggregate> {
        let (_, r) = self.by.get(&(*digest, committee))?;
        r.to_send().iter().find(|p| p.counts.get(at).is_some_and(|n| *n > 0)).cloned()
    }

    /// Every sum's 8-bit parts, for the proposer's merge.
    pub fn pieces(&self) -> Vec<CommitteeAggregate> {
        self.by.values().flat_map(|(_, r)| r.to_send().iter().cloned()).collect()
    }

    /// The sums held.
    pub fn len(&self) -> usize {
        self.by.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by.is_empty()
    }

    /// Drops the sums whose vote no block at `slot` or later can include
    /// (8.3 check 1: `epoch(vote.slot) + voteInclusionEpochs <= E`).
    pub fn prune(&mut self, sched: &Schedule, slot: u64) {
        let (Some(e), Some(rules)) = (sched.epoch(slot), sched.rules_at(slot)) else { return };
        let window = u64::from(rules.vote_inclusion_epochs);
        self.by.retain(|_, (s, _)| sched.epoch(*s).is_some_and(|ve| ve.saturating_add(window) > e));
    }
}
