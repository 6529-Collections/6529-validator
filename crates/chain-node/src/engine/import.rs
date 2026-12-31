//! A block's way in (ENGINE.md 4 and 10): the pool of copies that wait,
//! the slot steps kept per (parent, slot), the blocks that wait for this
//! node's TDH day, and the judgment of each copy.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use chain_block::copy::{match_bytes, BadCopy, Matched};
use chain_block::frame::{
    check_copy, process_slots_ahead, slot_step, Applied, Cached, Inputs, Parent, StepAhead, Verdict,
};
use chain_exec::consensus::ffg::{self, Finality};
use chain_exec::consensus::{Cx8, NoBls, NoRosters};
use chain_exec::daily::TdhDailyApply;
use chain_exec::settle::Names;
use chain_exec::tdh::DayLists;
use chain_exec::{typed, ExecError};
use chain_state::{keys, Overlay};
use chain_tx::block::check_slot_above_parent;
use chain_tx::hash::{keccak256, B32};
use chain_tx::sig::Native;

use super::daily::{lists_key, OwnDay};
use super::lists::Rosters;
use super::tree::{Checkpoints, Held, Tree};
use super::{day_of, Dropped, Engine, EngineError, Gossip, Out, Wait, Why};
use crate::sm::forkchoice::{NewBlock, TwoThirds, Vote};
use crate::store::{BlockRecord, InvalidRecord, Known, Store};

pub(crate) mod ordered;

/// A block's bytes as a peer sent them.
#[derive(Clone, Debug)]
pub struct Copy<P> {
    pub bytes: Vec<u8>,
    pub from: P,
    /// When this node received it.
    pub received_ms: u64,
}

/// A copy whose bytes matched its root, on its way.
#[derive(Clone, Debug)]
pub(super) struct Pending<P> {
    pub(super) m: Matched,
    pub(super) bytes: Vec<u8>,
    pub(super) from: P,
    pub(super) received_ms: u64,
}

impl<P> Pending<P> {
    pub(super) fn root(&self) -> B32 {
        self.m.root()
    }

    fn slot(&self) -> u64 {
        self.m.block().header.slot
    }

    fn parent(&self) -> B32 {
        self.m.block().header.parent_root
    }
}

// --------------------------------------------------------------- pool

/// At most this many copies wait in the pool (2.8's buffer).
pub const POOL_MAX: usize = 64;
/// At most this many of them from one peer.
pub const POOL_PER_PEER: usize = 8;
/// At most this many of them hold their place as copies on the head's
/// chain ([`Pool::add`]'s `first`).
pub const POOL_FIRST: usize = 16;
/// Of those, at most this many from one peer: at least four peers to take
/// them all.
pub const POOL_FIRST_PER_PEER: usize = 4;

/// The copies that wait for their parent or for their slot to begin: at
/// most [`POOL_MAX`], at most [`POOL_PER_PEER`] from one peer. When a new
/// copy finds either bound reached, the one with the latest slot goes
/// first and, within a slot, the newest, among the peer's own copies for
/// its bound and among all for the pool's. So a peer that fills its share
/// delays only the copies it sent (2.8).
///
/// A copy on the head's chain (on a block the tree holds, at most a slot
/// ahead, [`Engine::hold`]) is never shut out by copies on parents the
/// tree doesn't hold: at either bound it takes the place of the oldest such
/// copy, whatever it waits for (its parent, or its slot to begin), among
/// the peer's own for its bound, and goes in; and at the pool's bound no
/// other copy takes its place. At most [`POOL_FIRST`] copies are held that
/// way at once, and at most [`POOL_FIRST_PER_PEER`] from one peer; past
/// them, or with no copy on a parent the tree doesn't hold to give way,
/// such a copy goes in as any other. Within a peer's share the order is
/// the slots' alone. Copies on held blocks waiting for their slot keep the
/// order above among themselves.
#[derive(Clone, Debug)]
pub struct Pool<P> {
    /// By (root, keccak256 of the copy's bytes): a root's copies whose
    /// bytes differ, which differ only in field 14 before the copy check
    /// judges them, wait apart, each in its own peer's share. Each with
    /// what it waits for, its arrival number, and whether it holds its
    /// place as a copy on the head's chain.
    held: BTreeMap<(B32, B32), InPool<P>>,
    next: u64,
}

/// A copy in the pool: what it waits for, its arrival number, and whether
/// it holds its place as a copy on the head's chain.
type InPool<P> = (Pending<P>, Wait, u64, bool);

impl<P: Clone + Ord> Pool<P> {
    pub fn new() -> Pool<P> {
        Pool { held: BTreeMap::new(), next: 0 }
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// Whether a copy of `root` waits, whatever its bytes.
    pub fn holds(&self, root: &B32) -> bool {
        self.held.range((*root, [0; 32])..=(*root, [0xFF; 32])).next().is_some()
    }

    /// Whether a copy of `root` with these very bytes waits.
    pub fn holds_bytes(&self, root: &B32, bytes: &[u8]) -> bool {
        self.held.contains_key(&(*root, keccak256(bytes)))
    }

    /// How many keys other than `proposer` made copies that wait on `root`,
    /// directly or through other copies here: how many other validators
    /// built on that block. The copies are unjudged, so a peer can name any
    /// key; the count is a sign, never a verdict.
    pub fn other_keys_on(&self, root: &B32, proposer: &B32) -> usize {
        let mut keys = std::collections::BTreeSet::new();
        let mut on = vec![*root];
        let mut seen = std::collections::BTreeSet::from([*root]);
        while let Some(parent) = on.pop() {
            for (p, w, _, _) in self.held.values() {
                if *w == Wait::Parent(parent) {
                    let key = p.m.block().header.proposer_key_id;
                    if key != *proposer {
                        keys.insert(key);
                    }
                    if seen.insert(p.root()) {
                        on.push(p.root());
                    }
                }
            }
        }
        keys.len()
    }

    /// Whether a copy of a block of `slot` whose field 6 is `key` waits
    /// here for a TDH day after its copy check passed: its (root, bytes'
    /// hash) among `checked`, so a forged copy under the same root, held
    /// before its own check, never counts (8.3's voter).
    pub fn holds_checked_tdh(&self, slot: u64, key: &B32, checked: &std::collections::BTreeSet<(B32, B32)>) -> bool {
        self.held.iter().any(|(k, (p, w, _, _))| {
            let h = &p.m.block().header;
            matches!(w, Wait::Tdh(_) | Wait::Lists(..))
                && h.slot == slot
                && h.proposer_key_id == *key
                && checked.contains(k)
        })
    }

    /// The copies in rule version 5's list wait, each with the (day, item
    /// key) whose lists it waits for.
    pub(super) fn lists_waits(&self) -> impl Iterator<Item = (&Pending<P>, (u32, B32))> + '_ {
        self.held.values().filter_map(|(p, w, _, _)| match w {
            Wait::Lists(day, key) => Some((p, (*day, *key))),
            _ => None,
        })
    }

    /// Whether the copy keyed (root, its bytes' hash) is held here.
    pub fn holds_key(&self, key: &(B32, B32)) -> bool {
        self.held.contains_key(key)
    }

    /// What `root`'s first copy waits for.
    pub fn wait_of(&self, root: &B32) -> Option<Wait> {
        self.held.range((*root, [0; 32])..=(*root, [0xFF; 32])).next().map(|(_, (_, w, _, _))| *w)
    }

    /// The copies `from` holds in the pool.
    pub fn of_peer(&self, from: &P) -> usize {
        self.held.values().filter(|(p, _, _, _)| p.from == *from).count()
    }

    /// The copy that goes first among those `keep` selects, by each copy
    /// and whether it holds its place on the head's chain: the latest
    /// slot, then the newest.
    fn worst(&self, keep: impl Fn(&Pending<P>, bool) -> bool) -> Option<((B32, B32), (u64, u64))> {
        self.held
            .iter()
            .filter(|(_, (p, _, _, first))| keep(p, *first))
            .map(|(k, (p, _, n, _))| (*k, (p.slot(), *n)))
            .max_by_key(|x| x.1)
    }

    /// The oldest copy on a parent `held` says the tree doesn't hold,
    /// whatever it waits for, among those `keep` selects.
    fn oldest_unheld(&self, keep: impl Fn(&Pending<P>) -> bool, held: impl Fn(&B32) -> bool) -> Option<(B32, B32)> {
        self.held
            .iter()
            .filter(|(_, (p, _, _, first))| !*first && !held(&p.parent()) && keep(p))
            .min_by_key(|(_, (_, _, n, _))| *n)
            .map(|(k, _)| *k)
    }

    /// How many copies hold their place as copies on the head's chain.
    pub fn firsts(&self) -> usize {
        self.held.values().filter(|(_, _, _, first)| *first).count()
    }

    /// How many of them `from` sent.
    pub fn firsts_of(&self, from: &P) -> usize {
        self.held.values().filter(|(p, _, _, first)| *first && p.from == *from).count()
    }

    /// Adds `p`, waiting for `wait`; `first` for a copy on the head's
    /// chain; `held` says whether the tree holds a block. `Err` gives it
    /// back when it goes first; `Ok` gives the copy it evicted, if any.
    fn add(
        &mut self,
        p: Pending<P>,
        wait: Wait,
        first: bool,
        held: impl Fn(&B32) -> bool,
    ) -> Result<Option<Pending<P>>, Box<Pending<P>>> {
        // The new copy is the newest: it goes first unless a held one has
        // a later slot.
        let rank = (p.slot(), self.next);
        let peer_full = self.of_peer(&p.from) >= POOL_PER_PEER;
        let first = first && self.firsts() < POOL_FIRST && self.firsts_of(&p.from) < POOL_FIRST_PER_PEER;
        let mut evicted = None;
        if peer_full || self.held.len() >= POOL_MAX {
            // A peer at its bound gives up its own copy, which leaves the
            // pool's count as it was.
            let mine = |q: &Pending<P>| !peer_full || q.from == p.from;
            // A copy on the head's chain first takes the place of the
            // oldest copy on a parent the tree doesn't hold: one waiting
            // for that parent, or for its slot to begin, as copies a slot
            // early on made-up parents do.
            let waiter = if first { self.oldest_unheld(mine, held) } else { None };
            // For the pool's bound, any other copy gives way to such a copy
            // and never takes its place; within a peer's own share the
            // order is the slots' alone, so a peer delays only its own.
            let worst = self.worst(|q, held_first| mine(q) && (first || peer_full || !held_first));
            let gone = match (waiter, worst) {
                (Some(key), _) => key,
                (None, Some((key, at))) if at > rank => key,
                _ => return Err(Box::new(p)),
            };
            evicted = self.held.remove(&gone).map(|(q, ..)| q);
        }
        self.held.insert((p.root(), keccak256(&p.bytes)), (p, wait, self.next, first));
        self.next += 1;
        Ok(evicted)
    }

    /// The TDH days the copies that couldn't run wait for ([`Wait::Tdh`]).
    fn tdh_days(&self) -> std::collections::BTreeSet<u32> {
        self.held
            .values()
            .filter_map(|(_, w, _, _)| match w {
                Wait::Tdh(d) => Some(*d),
                _ => None,
            })
            .collect()
    }

    /// Takes the copies waiting for parent `root`, by (slot, arrival).
    fn children(&mut self, root: &B32) -> Vec<Pending<P>> {
        self.take(|w| *w == Wait::Parent(*root))
    }

    /// Takes the copies whose slot has begun at `now_slot`, by (slot,
    /// arrival).
    fn due(&mut self, now_slot: u64) -> Vec<Pending<P>> {
        self.take(|w| matches!(w, Wait::Slot(s) if *s <= now_slot))
    }

    /// Takes the copies waiting for a TDH day whose root `f` names, by
    /// (slot, arrival).
    fn take_tdh(&mut self, f: impl Fn(&B32) -> bool) -> Vec<Pending<P>> {
        let keys: Vec<(B32, B32)> = self
            .held
            .iter()
            .filter(|(k, (_, w, _, _))| matches!(w, Wait::Tdh(_)) && f(&k.0))
            .map(|(k, _)| *k)
            .collect();
        let mut out: Vec<(u64, u64, Pending<P>)> =
            keys.iter().filter_map(|k| self.held.remove(k)).map(|(p, _, n, _)| (p.slot(), n, p)).collect();
        out.sort_by_key(|x| (x.0, x.1));
        out.into_iter().map(|x| x.2).collect()
    }

    /// Takes every copy `gone` says, in no order.
    fn take_where(&mut self, gone: impl Fn(&Pending<P>) -> bool) -> Vec<Pending<P>> {
        let keys: Vec<(B32, B32)> = self.held.iter().filter(|(_, (p, _, _, _))| gone(p)).map(|(k, _)| *k).collect();
        keys.iter().filter_map(|k| self.held.remove(k)).map(|(p, ..)| p).collect()
    }

    fn take(&mut self, f: impl Fn(&Wait) -> bool) -> Vec<Pending<P>> {
        let keys: Vec<(B32, B32)> = self.held.iter().filter(|(_, (_, w, _, _))| f(w)).map(|(k, _)| *k).collect();
        let mut out: Vec<(u64, u64, Pending<P>)> =
            keys.iter().filter_map(|k| self.held.remove(k)).map(|(p, _, n, _)| (p.slot(), n, p)).collect();
        out.sort_by_key(|x| (x.0, x.1));
        out.into_iter().map(|x| x.2).collect()
    }
}

impl<P: Clone + Ord> Default for Pool<P> {
    fn default() -> Pool<P> {
        Pool::new()
    }
}

/// At most this many roots in [`LetGo`].
pub const LET_GO_KEPT: usize = 256;
/// Of those, at most this many noted for copies one peer sent: at least
/// sixteen peers to push out a root another peer's copy noted.
pub const LET_GO_PER_PEER: usize = 16;
/// The peers a root in [`LetGo`] keeps as having noted it, at most.
pub const LET_GO_NOTERS: usize = 4;

/// The roots of copies the pool had no room for, refused or evicted, when
/// they were on a block the tree holds or on a root here: the head's chain
/// as copies of it came. A copy that waits on one of them asks peers for
/// it even when the pool has no room for that copy either, so the chain
/// is fetched block by block instead of waiting for a copy to find room.
/// Copies on parents nobody holds are not noted, so junk on made-up
/// parents asks for nothing it didn't before. In memory, the latest
/// [`LET_GO_KEPT`], each with the peer whose copy noted it, and at most
/// [`LET_GO_PER_PEER`] a peer: a peer past its share pushes out its own
/// oldest, so junk refused for room, which is never judged, can't push out
/// the roots other peers' copies noted. A root copies from two or more
/// peers noted is no one peer's: none of them pushes it out, so a forger
/// whose copy of a block came first can't flush the block's root with its
/// own junk once an honest copy of it came too. It counts towards each of
/// those peers' shares, though: a peer at its share with no root of its
/// own alone notes nothing new, so two peers noting the same junk can't
/// grow the list past their shares.
#[derive(Clone, Debug)]
pub struct LetGo<P> {
    /// Each root, with the peers whose copies noted it, the first first,
    /// at most [`LET_GO_NOTERS`], and its block's slot.
    roots: VecDeque<(B32, Vec<P>, u64)>,
    /// Parents asked for because they are here, by copies refused for room.
    asked: u64,
}

impl<P> Default for LetGo<P> {
    fn default() -> LetGo<P> {
        LetGo { roots: VecDeque::new(), asked: 0 }
    }
}

impl<P: PartialEq> LetGo<P> {
    pub fn contains(&self, root: &B32) -> bool {
        self.roots.iter().any(|(r, _, _)| r == root)
    }

    fn insert(&mut self, root: B32, from: P, slot: u64) {
        let share = self.roots.iter().filter(|(_, by, _)| by.contains(&from)).count();
        if let Some((_, by, _)) = self.roots.iter_mut().find(|(r, _, _)| *r == root) {
            if !by.contains(&from) && by.len() < LET_GO_NOTERS && share < LET_GO_PER_PEER {
                by.push(from);
            }
            return;
        }
        if share >= LET_GO_PER_PEER {
            // At its share: its oldest root of its own alone goes, or, with
            // none, nothing new is noted for it.
            match self.roots.iter().position(|(_, by, _)| by.len() == 1 && by[0] == from) {
                Some(i) => {
                    self.roots.remove(i);
                }
                None => return,
            }
        }
        self.roots.push_back((root, vec![from], slot));
        while self.roots.len() > LET_GO_KEPT {
            self.roots.pop_front();
        }
    }

    /// Forgets `root`: a block this node now holds, or knows invalid, is
    /// asked for no more, and takes no place in any peer's share.
    fn forget(&mut self, root: &B32) {
        self.roots.retain(|(r, _, _)| r != root);
    }

    /// Forgets every root of a slot at or below `slot`, the finalized
    /// one: no block there can be held any more, kept or not.
    fn retain_above(&mut self, slot: u64) {
        self.roots.retain(|(_, _, s)| *s > slot);
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// How many parents copies refused for room asked for because they
    /// were let go for room too, since the engine started.
    pub fn asked(&self) -> u64 {
        self.asked
    }
}

// --------------------------------------------------------- slot steps

/// At most this many blocks of one slot from one proposer key are noted
/// for double proposals; the first pairs are evidence enough.
pub const PROPOSALS_PER_SLOT: usize = 4;

/// At most this many slot steps are kept.
pub const STEPS_MAX: usize = 16;

type StepKey = (B32, u64);

/// One slot step per (parent root, slot), reused for every copy of that
/// slot on that parent while kept (ENGINE.md 10). Reads and writes both
/// refresh a step. At most [`STEPS_MAX`] are kept, with the least recently
/// used step evicted first, regardless of slot.
#[derive(Debug, Default)]
pub struct Steps {
    kept: BTreeMap<StepKey, StepAhead>,
    /// Oldest use first. Shared lookups update only this small queue,
    /// leaving the steps available by reference without holding a lock.
    order: Mutex<VecDeque<StepKey>>,
    /// How many steps a copy's judgment has computed, none kept for it.
    computed: u64,
}

impl Clone for Steps {
    fn clone(&self) -> Self {
        Self { kept: self.kept.clone(), order: Mutex::new(self.order().clone()), computed: self.computed }
    }
}

impl Steps {
    pub fn new() -> Steps {
        Steps::default()
    }

    pub fn len(&self) -> usize {
        self.kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// How many steps a copy's judgment has computed, finding none kept:
    /// slot processing run for a copy.
    pub fn computed(&self) -> u64 {
        self.computed
    }

    fn order(&self) -> MutexGuard<'_, VecDeque<StepKey>> {
        self.order.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn touch(&self, key: StepKey) {
        let mut order = self.order();
        if order.back() != Some(&key) {
            order.retain(|k| *k != key);
            order.push_back(key);
        }
    }

    pub fn get(&self, parent: &B32, slot: u64) -> Option<&StepAhead> {
        let key = (*parent, slot);
        let step = self.kept.get(&key)?;
        self.touch(key);
        Some(step)
    }

    /// Keeps `step`, the step of its slot on block `parent`.
    pub fn put(&mut self, parent: B32, step: StepAhead) {
        let key = (parent, step.slot());
        self.kept.insert(key, step);
        if self.kept.len() > STEPS_MAX {
            // Only previously kept steps are eligible for eviction.
            let oldest = self.order().pop_front();
            if let Some(oldest) = oldest {
                self.kept.remove(&oldest);
            }
        }
        self.touch(key);
    }

    /// Keeps only the steps on parents `keep` says.
    pub fn retain(&mut self, keep: impl Fn(&B32) -> bool) {
        self.kept.retain(|(r, _), _| keep(r));
        self.order().retain(|key| self.kept.contains_key(key));
    }
}

// ----------------------------------------------------- the TDH wait

/// At most this many blocks wait for this node's TDH day.
pub const TDH_WAIT_MAX: usize = 16;

/// At most this many of them held for an item unlike a day worked out
/// again ([`crate::engine::daily::Daily::again`]).
pub const DIFFERING_MAX: usize = 4;

/// How many of the latest comparisons with days worked out again the
/// engine keeps for the log.
pub const COMPARED_KEPT: usize = 16;

/// A block's TDH item compared with a day this node worked out again
/// (step 7), for the log: the evidence that the day is the network's, or
/// that a block differs from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compared {
    /// Its number among the comparisons since the engine started, from 1.
    pub seq: u64,
    pub day: u32,
    pub slot: u64,
    pub root: B32,
    pub proposer: B32,
    pub matched: bool,
    /// The block's item and this node's own, by `lists_key`.
    pub theirs: B32,
    pub ours: B32,
}

/// The latest [`Compared`], at most [`COMPARED_KEPT`].
#[derive(Clone, Debug, Default)]
pub struct ComparedLog {
    seq: u64,
    kept: VecDeque<Compared>,
}

impl ComparedLog {
    /// The comparisons kept, oldest first.
    pub fn latest(&self) -> Vec<Compared> {
        self.kept.iter().copied().collect()
    }
}

/// A block valid by 2.8's steps 1 to 6 that waits for this node's own
/// TDH day (step 7), with its execution kept so it doesn't run again.
#[derive(Debug)]
pub(super) struct Executed<P> {
    pub(super) p: Pending<P>,
    applied: Box<Applied>,
    checkpoints: Checkpoints,
}

/// A block that waits for this node's TDH day, as [`TdhWait::waiting`]
/// names it: its slot, root, parent, proposer's keyId and the day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    pub slot: u64,
    pub root: B32,
    pub parent: B32,
    pub proposer: B32,
    pub day: u32,
    /// Its item differs from the day this node worked out again
    /// ([`crate::engine::daily::Daily::again`]): held, not waiting for the
    /// day, which is here.
    pub differs: bool,
}

/// The blocks that wait for this node's TDH day: at most
/// [`TDH_WAIT_MAX`], the latest slot going first, then the newest. A
/// block that waits keeps its arrival time (8.8). Each is held with its
/// rank and the day it waits for.
#[derive(Debug)]
pub struct TdhWait<P> {
    held: BTreeMap<B32, (Executed<P>, u64, u32)>,
    next: u64,
    /// The held blocks whose item differs from a day worked out again:
    /// never judged again on it, let go as any other held block is.
    differing: BTreeMap<B32, B32>,
}

impl<P> TdhWait<P> {
    pub fn new() -> TdhWait<P> {
        TdhWait { held: BTreeMap::new(), next: 0, differing: BTreeMap::new() }
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    pub fn holds(&self, root: &B32) -> bool {
        self.held.contains_key(root)
    }

    /// Every block that waits, by slot then root, whatever its branch.
    pub fn waiting(&self) -> Vec<Waiting> {
        let mut all: Vec<Waiting> = self
            .held
            .iter()
            .map(|(r, (x, _, day))| Waiting {
                slot: x.p.slot(),
                root: *r,
                parent: x.p.parent(),
                proposer: x.p.m.block().header.proposer_key_id,
                day: *day,
                differs: self.differing.contains_key(r),
            })
            .collect();
        all.sort_by_key(|w| (w.slot, w.root));
        all
    }

    /// Whether `root` is held for an item unlike a day worked out again.
    pub fn differs(&self, root: &B32) -> bool {
        self.differing.contains_key(root) && self.held.contains_key(root)
    }

    /// Adds `e`, whose item differs from day `day` as this node worked it
    /// out again, the day's lists under `key`: held, never marked invalid,
    /// never judged again on that day while its lists stay `key`'s
    /// ([`Self::remade`]). As [`Self::add`].
    fn add_differing(&mut self, e: Executed<P>, day: u32, key: B32) -> Result<Option<Executed<P>>, Box<Executed<P>>> {
        // At most DIFFERING_MAX: a leader's blocks with made-up items never
        // crowd out the blocks that wait for a day this node lacks.
        if self.differing.len() >= DIFFERING_MAX {
            return Err(Box::new(e));
        }
        let root = e.p.root();
        let added = self.add(e, day);
        if added.is_ok() {
            self.differing.insert(root, key);
        }
        added
    }

    /// The held blocks that differed from a day whose lists are no longer
    /// `key_of(day)`'s (the day remade, as on the chain's day before it):
    /// out of the differing set, so step 7 judges them again. A day that
    /// doesn't read now (`None`: a read that failed, a damaged file) is no
    /// remade one, and no block can be judged on it meanwhile.
    fn remade(&mut self, key_of: impl Fn(u32) -> Option<B32>) {
        let held = &self.held;
        let mut keys: BTreeMap<u32, Option<B32>> = BTreeMap::new();
        self.differing.retain(|r, key| {
            held.get(r)
                .is_some_and(|(_, _, day)| keys.entry(*day).or_insert_with(|| key_of(*day)).is_none_or(|k| k == *key))
        });
    }

    /// Adds `e`, waiting for TDH day `day`. `Err` gives it back when it
    /// goes first; `Ok` gives the block it evicted, if any.
    fn add(&mut self, e: Executed<P>, day: u32) -> Result<Option<Executed<P>>, Box<Executed<P>>> {
        let rank = (e.p.slot(), self.next);
        let mut evicted = None;
        if self.held.len() >= TDH_WAIT_MAX {
            // A block held for an item unlike a day worked out again goes
            // first: it waits for nothing this node lacks.
            let differing = self.held.keys().copied().find(|r| self.differing.contains_key(r));
            let worst = self.held.iter().map(|(r, (x, n, _))| (*r, (x.p.slot(), *n))).max_by_key(|x| x.1);
            match (differing, worst) {
                (Some(root), _) => evicted = self.held.remove(&root).map(|(x, _, _)| x),
                (None, Some((root, at))) if at > rank => evicted = self.held.remove(&root).map(|(x, _, _)| x),
                _ => return Err(Box::new(e)),
            }
        }
        let root = e.p.root();
        self.differing.remove(&root);
        self.held.insert(root, (e, self.next, day));
        self.next += 1;
        let held = &self.held;
        self.differing.retain(|r, _| held.contains_key(r));
        Ok(evicted)
    }
}

impl<P> Default for TdhWait<P> {
    fn default() -> TdhWait<P> {
        TdhWait::new()
    }
}

impl<P> TdhWait<P> {
    /// Whether a block of `slot` whose field 6 is `key` waits here: it
    /// passed the copy check and 2.8's steps 1 to 6 (8.3's voter).
    pub fn holds_maker(&self, slot: u64, key: &B32) -> bool {
        self.held.values().any(|(x, _, _)| {
            let h = &x.p.m.block().header;
            h.slot == slot && h.proposer_key_id == *key
        })
    }
}

// ----------------------------------------------------------- judging

/// The gossip verdict, given once.
pub(super) struct Answer<'a>(pub(super) Option<&'a mut dyn FnMut(Gossip)>);

impl Answer<'_> {
    fn give(&mut self, g: Gossip) {
        if let Some(f) = self.0.take() {
            f(g);
        }
    }
}

/// A copy's judgment on its parent.
enum Judged {
    /// Its slot hasn't begun.
    Held,
    Invalid(chain_block::frame::Invalid),
    BadCopy(chain_block::copy::BadCopy),
    /// Valid by 2.8's steps 1 to 6.
    Valid(Box<Applied>, Checkpoints),
    /// Its copy checked, it carries this TDH item below the switch slot:
    /// never run (`crate::tdh_from`).
    BeforeX(TdhDailyApply),
}

/// What the store keeps for a TDH item's day under the item's key.
enum Stored {
    None,
    /// Lists that give the item's roots and counts.
    Good(Arc<OwnDay>),
    /// Lists that don't.
    Other,
}

impl Stored {
    fn good(self) -> Option<Arc<OwnDay>> {
        match self {
            Stored::Good(d) => Some(d),
            _ => None,
        }
    }
}

/// How a run left a block, for the blocks that wait on it.
enum Settled {
    Invalid(B32),
    Other,
}

/// At most this many checked blocks wait for the driver to keep them.
pub const CHECKED_MAX: usize = 64;

/// A block valid by 2.8, with this node's own TDH days it applies, that
/// waits for [`Engine::keep`]: the driver keeps it once fork choice's
/// write for its event is durable (8.8).
#[derive(Debug)]
pub(super) struct Ready<P> {
    pub(super) e: Executed<P>,
    own: Vec<Arc<OwnDay>>,
}

/// The naming outside its two places in a block: a read stops.
pub(super) struct Unread;

impl Names for Unread {
    fn namer(&self, _: &B32) -> Result<Option<B32>, ExecError> {
        Err(ExecError::Invariant("a key's naming read by fork choice's checkpoints"))
    }
}

/// The copy check's step 4 and execution of a copy on its parent, which
/// the tree holds, at `now_slot`. Copy step 4's slot rule first, then the
/// kept step of (parent, slot), or slot processing on the parent's state
/// and the step kept; then `check_copy`, the Accept that forwards the copy,
/// `execute` and the checkpoints of a valid block's post-state. The
/// parent's state is built (`Tree::state_of`, a rebuild for a parent that
/// is neither the head nor the finalized block) only for slot processing on
/// a miss and for execution, so a bad copy of a slot whose step is kept
/// costs no state. The inner `Err` is a stop: the copy can't be judged here.
#[allow(clippy::too_many_arguments)]
fn judge(
    tree: &Tree,
    store: &impl Store,
    parent: &B32,
    m: &Matched,
    now_slot: u64,
    inp: &Inputs<'_, Native>,
    steps: &mut Steps,
    answer: &mut Answer<'_>,
    signer: &mut Option<B32>,
    before_x: bool,
) -> Result<Result<Judged, ExecError>, EngineError> {
    let h = &m.block().header;
    let lost = || EngineError::Invariant("a held parent the tree lost");
    let parent_slot = tree.slot_of(parent).ok_or_else(lost)?;
    // Copy step 4's slot rule comes before any slot processing.
    if let Err(r) = check_slot_above_parent(h, parent_slot) {
        return Ok(Ok(Judged::Invalid(chain_block::frame::Invalid::SlotNotAboveParent(r))));
    }
    let mut built = None;
    let ahead = match steps.get(parent, h.slot) {
        Some(s) => s.clone(),
        None => {
            let state = tree.state_of(parent)?;
            let s = {
                let par = tree.parent(parent, &state).ok_or_else(lost)?;
                match slot_step(&par, h.slot, inp) {
                    Ok(s) => s,
                    Err(e) => return Ok(Err(e)),
                }
            };
            steps.computed += 1;
            steps.put(*parent, s.clone());
            built = Some(state);
            s
        }
    };
    let step = match process_slots_ahead(h, now_slot, ahead) {
        Ok(Cached::Ready(s)) => s,
        Ok(Cached::Held(_)) => return Ok(Ok(Judged::Held)),
        Ok(Cached::Invalid(why, _)) => return Ok(Ok(Judged::Invalid(why))),
        Err(e) => return Ok(Err(e)),
    };
    let Some(rules) = inp.sched.rules_at(step.slot()) else {
        return Ok(Err(ExecError::Invariant("a slot past the rule schedule")));
    };
    let checked = match check_copy(&step, m, &rules.network_id, inp.bls) {
        Ok(Ok(c)) => c,
        Ok(Err(bad)) => return Ok(Ok(Judged::BadCopy(bad))),
        Err(e) => return Ok(Err(e)),
    };
    answer.give(Gossip::Accept);
    // The key field 14 verified under, the proposer's or the backup's
    // (8.2): a double proposal is that key's (8.5 kind 2).
    *signer = Some(checked.signer());
    // Below the switch slot a block that applies a TDH day is never run:
    // its copy checked, it waits whatever it carries, so no item of it can
    // stop this node's execution.
    if before_x {
        if let Some(item) = m
            .block()
            .body
            .section(chain_block::codec::SEC_SYSTEM)
            .and_then(|s| s.items.iter().find_map(|i| TdhDailyApply::decode_item(i).ok()))
        {
            return Ok(Ok(Judged::BeforeX(item)));
        }
    }
    let state = match built {
        Some(s) => s,
        None => tree.state_of(parent)?,
    };
    let par = tree.parent(parent, &state).ok_or_else(lost)?;
    let verdict = match ordered::judge(tree, store, &par, m, step, checked, inp) {
        Ok(v) => v,
        Err(e) => return Ok(Err(e)),
    };
    Ok(match verdict {
        Verdict::Valid(a) => checkpoints(&par, &a, h.slot, &m.root(), inp).map(|cps| Judged::Valid(a, cps)),
        Verdict::Invalid(why) => Ok(Judged::Invalid(why)),
        Verdict::BadCopy(_) | Verdict::Held => Err(ExecError::Invariant("execute gave a copy check's verdict")),
    })
}

/// Each kind-1 FAULTS item's two votes in `m`, by voteDigest, the lower
/// first: a valid block's, whose every item FAULTS passed.
fn proven(m: &Matched, network_id: &B32) -> Vec<(B32, B32)> {
    let Some(section) = m.block().body.section(chain_block::codec::SEC_FAULTS) else { return Vec::new() };
    section
        .items
        .iter()
        .filter_map(|item| match chain_tx::consensus::decode_fault_item(item) {
            Ok(chain_tx::consensus::Evidence::Votes { a, b, .. }) => {
                let (x, y) = (a.vote.digest(network_id), b.vote.digest(network_id));
                Some((x.min(y), x.max(y)))
            }
            _ => None,
        })
        .collect()
}

/// The checkpoints of a valid block's post-state that fork choice reads:
/// `Finality`'s justified and finalized, and `ffg::unrealized`'s pair.
fn checkpoints(
    parent: &Parent<'_>,
    a: &Applied,
    slot: u64,
    root: &B32,
    inp: &Inputs<'_, Native>,
) -> Result<Checkpoints, ExecError> {
    let mut post = Overlay::new(parent.state);
    post.absorb(a.prepared.diff().clone());
    let f = typed::get::<Finality, _>(&post, &keys::finality())?;
    let cx = Cx8 {
        slot,
        parent_slot: parent.slot,
        parent_root: parent.root,
        sched: inp.sched,
        names: &Unread,
        bls: &NoBls,
        rosters: &NoRosters,
    };
    let (unrealized_justified, unrealized_finalized) = ffg::unrealized(&post, &cx, root)?;
    Ok(Checkpoints { justified: f.curr_justified, finalized: f.finalized, unrealized_justified, unrealized_finalized })
}

impl<S: Store, P: Clone + Ord + core::fmt::Debug> Engine<S, P> {
    /// Judges a copy a peer sent, at `now_slot`, the slot in progress on
    /// this node's clock. `verdict` gets the gossip verdict once, as soon
    /// as it is known: Accept before execution, so the network forwards
    /// the copy then. Then the blocks that waited on this one follow.
    pub fn receive(
        &mut self,
        copy: Copy<P>,
        now_slot: u64,
        verdict: &mut dyn FnMut(Gossip),
    ) -> Result<Vec<Out<P>>, EngineError> {
        let mut out = Vec::new();
        self.now_slot = self.now_slot.max(now_slot);
        let Copy { bytes, from, received_ms } = copy;
        let m = match match_bytes(&bytes, &self.network_id, &self.sched, &*self.bls) {
            Ok(m) => m,
            // A header naming a rule version this node's schedule doesn't
            // carry: no block of its root is valid here, but the network may
            // be on rules this release lacks, so its sender loses nothing
            // (3.3). Known invalid by its root only on a parent this node
            // knows: a header on nothing it has seen takes no room from the
            // blocks 8.7 reads.
            Err(BadCopy::RuleVersion(v)) => {
                let Ok(b) = chain_block::codec::Block::decode(&bytes) else {
                    verdict(Gossip::Reject);
                    out.push(Out::BadCopy { root: None, why: BadCopy::RuleVersion(v), from });
                    return Ok(out);
                };
                verdict(Gossip::Ignore);
                let (root, parent) = (chain_block::roots::block_root(&b.header), b.header.parent_root);
                out.push(Out::Dropped { root, why: Dropped::NotInForce });
                let known =
                    self.tree.holds(&parent) || self.lineage.contains(&parent) || self.store.known(&parent).is_some();
                if known {
                    self.not_in_force(root, &mut out);
                }
                return Ok(out);
            }
            Err(why) => {
                verdict(Gossip::Reject);
                out.push(Out::BadCopy { root: None, why, from });
                return Ok(out);
            }
        };
        let root = m.root();
        if let Some(g) = self.duplicate(&root, &bytes)? {
            verdict(g);
            out.push(self.copy_of_held(root, g, from));
            return Ok(out);
        }
        let mut answer = Answer(Some(verdict));
        let first = Pending { m, bytes, from, received_ms };
        let ran = self.drain(VecDeque::from([first]), now_slot, &mut answer, &mut out);
        answer.give(Gossip::Ignore);
        ran.map(|()| out)
    }

    /// The copies whose slot has begun at `now_slot`, judged now.
    pub fn slot_began(&mut self, now_slot: u64) -> Result<Vec<Out<P>>, EngineError> {
        let mut out = Vec::new();
        self.now_slot = self.now_slot.max(now_slot);
        let due = self.pool.due(now_slot);
        self.drain(due.into(), now_slot, &mut Answer(None), &mut out)?;
        // Rule version 5: the lists the list wait waits for, asked again.
        self.resend_lists(&mut out);
        Ok(out)
    }

    /// Notes step 7's comparison of block `e`'s `item` with this node's
    /// own day worked out again, `own`, for the log.
    fn note_compared(&mut self, p: &Pending<P>, item: &TdhDailyApply, own: &TdhDailyApply, matched: bool) {
        // This computer's own blocks prove nothing: not said.
        if self.daily.is_own(&p.m.block().header.proposer_key_id) {
            return;
        }
        let log = &mut self.compared;
        log.seq += 1;
        log.kept.push_back(Compared {
            seq: log.seq,
            day: item.cycle_day,
            slot: p.slot(),
            root: p.root(),
            proposer: p.m.block().header.proposer_key_id,
            matched,
            theirs: crate::engine::daily::lists_key(item),
            ours: crate::engine::daily::lists_key(own),
        });
        while log.kept.len() > COMPARED_KEPT {
            log.kept.pop_front();
        }
    }

    /// The latest comparisons with days worked out again.
    pub fn tdh_compared(&self) -> Vec<Compared> {
        self.compared.latest()
    }

    /// The blocks waiting for a TDH day this node has computed since, each
    /// checked against it (2.8 step 7): checked ([`Out::Checked`]) or
    /// marked, the copies that waited on a marked one dropped.
    pub fn tdh_ready(&mut self) -> Result<Vec<Out<P>>, EngineError> {
        let mut out = Vec::new();
        // Rule version 5: this node's own days served, and the copies in
        // the list wait run once execution holds their lists.
        self.serve_own()?;
        let held = self.adopt_lists()?;
        if !held.is_empty() {
            let woken = self.pool.take(|w| matches!(w, Wait::Lists(d, k) if held.contains(&(*d, *k))));
            let now = self.now_slot;
            self.drain(woken.into(), now, &mut Answer(None), &mut out)?;
        }
        self.unmark_changed_days();
        // A day remade since a held block differed from it (its lists'
        // key changed, as when the chain's day before replaced this
        // node's): the block is judged at step 7 again below.
        let daily = &self.daily;
        self.tdh_wait.remade(|day| daily.day(day).map(|o| lists_key(&o.item)));
        // Copies held for a day before a walked release made them old days
        // ([`Engine::trust_roots`]): those that couldn't run go again and
        // ask for the day's lists, and those held at step 7 ask here.
        if std::mem::take(&mut self.trust_grew) {
            // Verdicts this run made against its own day on blocks now
            // trusted are judged again, as for a changed day: out of
            // Lineage (each block on them was let go as on an invalid
            // parent, so every verdict but a rule version's goes), and a
            // held block whose item differed runs step 7 again.
            let trusted = &self.trusted_roots;
            let marked: Vec<u32> = self
                .tdh_marks
                .iter()
                .filter(|(_, (_, roots))| roots.iter().any(|r| trusted.contains(r)))
                .map(|(d, _)| *d)
                .collect();
            for d in &marked {
                self.tdh_marks.remove(d);
            }
            if !marked.is_empty() {
                self.lineage.keep_not_in_force();
            }
            self.tdh_wait.differing.retain(|r, _| !trusted.contains(r));
            // Blocks run and held at step 7 before the floor was set come
            // out through step 7, not run(): reason 6 is checked here.
            let off: Vec<B32> = self
                .tdh_wait
                .held
                .iter()
                .filter(|(r, (e, _, _))| self.off_release(r, e.p.slot(), &e.p.parent()))
                .map(|(r, _)| *r)
                .collect();
            for root in off {
                self.tdh_wait.held.remove(&root);
                self.tdh_wait.differing.remove(&root);
                out.push(Out::Dropped { root, why: Dropped::OffRelease });
                self.drop_children(&root, Dropped::OffRelease, &mut out);
            }
            let roots = &self.trusted_roots;
            let woken = self.pool.take_tdh(|r| roots.contains(r));
            let now = self.now_slot;
            self.drain(woken.into(), now, &mut Answer(None), &mut out)?;
            for (root, (e, _, _)) in &self.tdh_wait.held {
                if !self.trusted_roots.contains(root) {
                    continue;
                }
                for item in &e.applied.tdh {
                    if self.wanted.insert(item.cycle_day) {
                        out.push(Out::WantLists { day: item.cycle_day, item: Box::new(*item), slot: e.p.slot() });
                    }
                }
            }
        }
        // The copies that couldn't run for a day this node now has lists
        // for, its own or the store's, run again ([`Self::unjudged`]), at
        // the latest slot the engine was told of.
        let stored: std::collections::BTreeSet<u32> = self.store.tdh_days().into_iter().map(|(d, _)| d).collect();
        let days: Vec<u32> =
            self.pool.tdh_days().into_iter().filter(|d| stored.contains(d) || self.daily.day(*d).is_some()).collect();
        if !days.is_empty() {
            let woken = self.pool.take(|w| matches!(w, Wait::Tdh(d) if days.contains(d)));
            let now = self.now_slot;
            self.drain(woken.into(), now, &mut Answer(None), &mut out)?;
        }
        let ready: Vec<B32> = self
            .tdh_wait
            .held
            .iter()
            .filter(|(r, (e, _, _))| !self.tdh_wait.differs(r) && self.step7_due(e))
            .map(|(r, _)| *r)
            .collect();
        for root in ready {
            let Some((e, _, _)) = self.tdh_wait.held.remove(&root) else { continue };
            if let Settled::Invalid(r) = self.step7(e, &mut out)? {
                self.drop_children(&r, Dropped::ParentInvalid, &mut out);
            }
        }
        Ok(out)
    }

    /// Keeps checked block `root` ([`Out::Checked`]), once fork choice's
    /// write for its event is durable: the roster lists of its fixes and
    /// the lists of the TDH days it applies go to the store first, then the
    /// block, then the tree ([`Out::Kept`]). Then the copies that waited on
    /// it are judged at `now_slot`.
    pub fn keep(&mut self, root: &B32, now_slot: u64) -> Result<Vec<Out<P>>, EngineError> {
        let Ready { e, own } =
            self.checked.remove(root).ok_or(EngineError::Invariant("a block kept that wasn't checked"))?;
        let Executed { p, applied, checkpoints } = e;
        let mut out = Vec::new();
        if !self.tree.holds(&p.parent()) {
            // Its parent left the tree since its check.
            out.push(Out::Dropped { root: *root, why: Dropped::ParentNotHeld });
            self.drop_children(root, Dropped::ParentNotHeld, &mut out);
            return Ok(out);
        }
        for f in &applied.fixes {
            self.store.put_roster(f.day, &f.record.roster_root, &f.entries)?;
        }
        for d in &own {
            self.keep_tdh(d)?;
        }
        let header = p.m.block().header.clone();
        let record = BlockRecord {
            root: *root,
            parent: header.parent_root,
            slot: header.slot,
            height: header.height,
            day: day_of(&self.sched, header.slot)?,
            beside: applied.beside.clone(),
        };
        self.store.put_block(&record, &p.bytes)?;
        let proven = proven(&p.m, &self.network_id);
        self.tree.insert(Held { record, header, applied, checkpoints, arrival_ms: p.received_ms, proven })?;
        self.let_go.forget(root);
        out.push(Out::Kept { root: *root });
        let children = self.pool.children(root);
        self.drain(children.into(), now_slot, &mut Answer(None), &mut out)?;
        // The copies that couldn't run for a day this block applies run
        // now: execution holds its lists.
        let days: Vec<u32> = own.iter().map(|d| d.item.cycle_day).collect();
        let keys: Vec<(u32, B32)> = own.iter().map(|d| (d.item.cycle_day, lists_key(&d.item))).collect();
        let woken = self.pool.take(|w| match w {
            Wait::Tdh(d) => days.contains(d),
            Wait::Lists(d, k) => keys.contains(&(*d, *k)),
            _ => false,
        });
        self.drain(woken.into(), now_slot, &mut Answer(None), &mut out)?;
        Ok(out)
    }

    /// Drops checked block `root`, which fork choice refused, and the
    /// copies that waited on it. Its root stays unmarked.
    pub fn discard(&mut self, root: &B32) -> Vec<Out<P>> {
        let mut out = Vec::new();
        if self.checked.remove(root).is_some() {
            self.drop_children(root, Dropped::ParentNotHeld, &mut out);
        }
        out
    }

    /// What the engine makes of a copy of a root it holds, judged or waits
    /// for: `None` for a root it doesn't know, or one only other bytes of
    /// wait in the pool. A held block's copy is Accept only when its bytes
    /// are the held copy's. The root doesn't bind field 14, the signature,
    /// which is all steps 1 to 3 leave free, and a BLS signature is unique
    /// for its key and message: so other bytes under a held root are a bad
    /// copy, rejected and never forwarded, the root unmarked. The same
    /// bytes, the node's own included, are Accept on every host. In the
    /// pool, where no copy is judged yet, the same bytes are Ignore, and
    /// other bytes wait as a copy of their own, in their own peer's share:
    /// a forged copy that came first never shuts the genuine one out (2.8's
    /// buffer).
    fn duplicate(&self, root: &B32, bytes: &[u8]) -> Result<Option<Gossip>, EngineError> {
        let same = |held: &[u8]| if held == bytes { Gossip::Accept } else { Gossip::Reject };
        // Known invalid under this release ([`super::Lineage`]): never
        // valid here, so never judged again nor forwarded, a block an older
        // release kept as valid among them.
        if self.lineage.not_in_force(root) {
            return Ok(Some(Gossip::Ignore));
        }
        if let Some((e, _, _)) = self.tdh_wait.held.get(root) {
            return Ok(Some(same(&e.p.bytes)));
        }
        if let Some(r) = self.checked.get(root) {
            return Ok(Some(same(&r.e.p.bytes)));
        }
        if self.pool.holds_bytes(root, bytes) {
            return Ok(Some(Gossip::Ignore));
        }
        Ok(match self.store.known(root) {
            None => None,
            // An older release's verdict for the rule version alone: this
            // release judges the copy again ([`Self::mark`]).
            Some(Known::Invalid(r)) if r.judged_again() && !self.lineage.contains(root) => None,
            Some(Known::Valid(_)) => match self.store.block_bytes(root)? {
                Some(held) => Some(same(&held)),
                None => return Err(EngineError::Invariant("a block the store holds as valid with no bytes")),
            },
            // A root marked at copy step 4's slot rule failed the copy
            // check, which no honest peer forwards; one marked by
            // execution passed it.
            Some(Known::Invalid(r)) if r.reject.is_some_and(|x| x.code == chain_tx::codes::SLOT_NOT_ABOVE_PARENT) => {
                Some(Gossip::Reject)
            }
            Some(Known::Invalid(_)) => Some(Gossip::Ignore),
        })
    }

    /// After a finalization: lets go of every copy in the pool at or below
    /// the finalized slot or waiting for a parent the store holds but the
    /// tree no longer does, and of each block waiting for its TDH day or to
    /// be kept whose parent left the tree. Gives their roots.
    pub(super) fn let_go_finalized(&mut self) -> Vec<B32> {
        let (tree, store) = (&self.tree, &self.store);
        let fin = tree.base().slot;
        let left = |parent: &B32| !tree.holds(parent) && matches!(store.known(parent), Some(Known::Valid(_)));
        let mut gone: Vec<B32> =
            self.pool.take_where(|p| p.slot() <= fin || left(&p.parent())).iter().map(|p| p.root()).collect();
        let waits: Vec<B32> =
            self.tdh_wait.held.iter().filter(|(_, (e, _, _))| !tree.holds(&e.p.parent())).map(|(r, _)| *r).collect();
        for r in &waits {
            self.tdh_wait.held.remove(r);
        }
        let held = &self.tdh_wait.held;
        self.tdh_wait.differing.retain(|r, _| held.contains_key(r));
        let checked: Vec<B32> =
            self.checked.iter().filter(|(_, r)| !tree.holds(&r.e.p.parent())).map(|(r, _)| *r).collect();
        for r in &checked {
            self.checked.remove(r);
        }
        gone.extend(waits);
        gone.extend(checked);
        gone.sort();
        // The roots let go for room at or below the finalized slot, never
        // kept nor judged (a branch that lost, a backup's block that
        // another took the slot from), take no place in any share.
        self.let_go.retain_above(fin);
        gone
    }

    /// Notes a copy whose signature verified under `key_id`, its slot's
    /// proposer's or backup's key: a second block of that slot from that key is a double
    /// proposal (8.5's kind 2), given once a pair, the pair ordered by
    /// root, with each block noted before it. Only a header whose field 6
    /// names its signer counts; at most [`PROPOSALS_PER_SLOT`] blocks a
    /// (slot, key) are noted.
    fn note_proposal(&mut self, p: &Pending<P>, key_id: B32, out: &mut Vec<Out<P>>) {
        let h = &p.m.block().header;
        if h.proposer_key_id != key_id {
            return;
        }
        let root = p.root();
        let seen = self.proposals.entry((h.slot, key_id)).or_default();
        if seen.iter().any(|(r, _)| *r == root) || seen.len() >= PROPOSALS_PER_SLOT {
            return;
        }
        for (other, header) in seen.iter() {
            let (first, second) = if *other < root { (header.clone(), h.clone()) } else { (h.clone(), header.clone()) };
            out.push(Out::DoubleProposal { slot: h.slot, key_id, first: Box::new(first), second: Box::new(second) });
        }
        seen.push((root, h.clone()));
    }

    /// What a copy of a root the engine holds comes to, by its gossip
    /// verdict: a bad copy when its bytes are not the held block's (steps
    /// 1 to 3 passed, so the signature is what differs), else a duplicate.
    /// A root known invalid by its header alone is neither: it is held as
    /// nothing, so it is dropped as not in force, never read as held (8.7's
    /// stop ends only on a block the node holds).
    fn copy_of_held(&self, root: B32, g: Gossip, from: P) -> Out<P> {
        if self.lineage.not_in_force(&root) {
            return Out::Dropped { root, why: Dropped::NotInForce };
        }
        match g {
            Gossip::Reject if self.store.known(&root).is_none_or(|k| matches!(k, Known::Valid(_))) => {
                Out::BadCopy { root: Some(root), why: BadCopy::Signature, from }
            }
            _ => Out::Dropped { root, why: Dropped::Duplicate },
        }
    }

    /// Runs each copy of `queue` in turn; the first gets `answer`. The
    /// copies that waited on one found invalid are dropped.
    pub(super) fn drain(
        &mut self,
        mut queue: VecDeque<Pending<P>>,
        now_slot: u64,
        answer: &mut Answer<'_>,
        out: &mut Vec<Out<P>>,
    ) -> Result<(), EngineError> {
        let mut first = Some(answer);
        while let Some(p) = queue.pop_front() {
            let mut none = Answer(None);
            let a = first.take().unwrap_or(&mut none);
            if let Settled::Invalid(root) = self.run(p, now_slot, a, out)? {
                self.drop_children(&root, Dropped::ParentInvalid, out);
            }
        }
        Ok(())
    }

    /// Drops the copies waiting on `root`, and on them in turn, for `why`.
    /// Those dropped for a parent invalid are known invalid
    /// ([`super::Lineage`]).
    fn drop_children(&mut self, root: &B32, why: Dropped, out: &mut Vec<Out<P>>) {
        let mut queue = vec![*root];
        while let Some(r) = queue.pop() {
            for c in self.pool.children(&r) {
                if matches!(why, Dropped::ParentInvalid | Dropped::NotInForce) {
                    self.lineage.insert(c.root(), why == Dropped::NotInForce);
                    self.let_go.forget(&c.root());
                }
                out.push(Out::Dropped { root: c.root(), why });
                queue.push(c.root());
            }
        }
    }

    /// A copy on a parent this node holds as invalid: dropped for `why`,
    /// known invalid, and so are the copies waiting on it. On a parent
    /// marked in the store, `ParentInvalid`; on one known invalid by its
    /// header alone, `NotInForce`, its sender not charged.
    fn on_invalid(&mut self, root: B32, why: Dropped, out: &mut Vec<Out<P>>) {
        self.lineage.insert(root, why == Dropped::NotInForce);
        self.let_go.forget(&root);
        out.push(Out::Dropped { root, why });
        self.drop_children(&root, why, out);
    }

    /// A header naming a rule version not in force at its slot: its root
    /// is known invalid, and the copies waiting on it are dropped.
    fn not_in_force(&mut self, root: B32, out: &mut Vec<Out<P>>) {
        self.lineage.insert(root, true);
        self.let_go.forget(&root);
        self.drop_children(&root, Dropped::NotInForce, out);
    }

    /// Whether `p`'s header names the rule version in force at its slot
    /// under this release's schedule (header field 2, 2.8's validity step
    /// 2). It reads the header alone: no parent, no state.
    fn in_force(&self, p: &Pending<P>) -> bool {
        let h = &p.m.block().header;
        self.sched.rules_at(h.slot).map(|r| r.version) == Some(h.rule_version)
    }

    /// A copy on `parent` whose header names a rule version not in force
    /// at its slot: Ignore and dropped, its sender not charged (3.3). On a
    /// parent this node knows (the tree's, Lineage's or the store's, or one
    /// judged valid and not yet kept, checked or in the TDH wait) its root
    /// is known invalid, and the copies waiting on it are dropped; on
    /// one it doesn't, as for a rule version its schedule lacks (`receive`),
    /// a header on nothing it has seen takes no room from the blocks 8.7
    /// reads, and a later copy is judged by its header again.
    fn drop_not_in_force(&mut self, root: B32, parent: &B32, answer: &mut Answer<'_>, out: &mut Vec<Out<P>>) {
        answer.give(Gossip::Ignore);
        out.push(Out::Dropped { root, why: Dropped::NotInForce });
        let known = self.tree.holds(parent)
            || self.checked.contains_key(parent)
            || self.tdh_wait.holds(parent)
            || self.lineage.contains(parent)
            || self.store.known(parent).is_some();
        if known {
            self.not_in_force(root, out);
        }
    }

    /// Puts `p` in the pool, waiting for `wait`; whether it went in. A
    /// copy on a block the tree holds (the head, or another at or above the
    /// finalized block), of a slot begun or the next to begin, is a copy on
    /// the head's chain: copies waiting for parents give way to it
    /// ([`Pool`]). Such a copy no honest node sends more than a slot ahead,
    /// so one further ahead takes no place from them. It is one whatever
    /// it waits for: its slot (a copy that came early), or, judged on that
    /// block already, a TDH day or its lists (`unjudged`, rule version 5's
    /// list wait) or the switch slot ([`Wait::BeforeX`]). Those last waited
    /// on a parent this node holds too, and are as much the head's chain;
    /// all of them count towards [`POOL_FIRST`] and [`POOL_FIRST_PER_PEER`].
    pub(super) fn hold(&mut self, p: Pending<P>, wait: Wait, out: &mut Vec<Out<P>>) -> bool {
        let (root, parent) = (p.root(), p.parent());
        let first = self.tree.holds(&parent) && p.slot() <= self.now_slot.saturating_add(1);
        let tree = &self.tree;
        match self.pool.add(p, wait, first, |r| tree.holds(r)) {
            Ok(evicted) => {
                out.push(Out::Waiting { root, wait });
                if let Some(e) = evicted {
                    let gone = e.root();
                    out.push(Out::Dropped { root: gone, why: Dropped::Evicted });
                    self.note_let_go(gone, &e.parent(), e.from.clone(), e.slot());
                }
                true
            }
            Err(p) => {
                out.push(Out::Dropped { root, why: Dropped::Full });
                // A copy of the slot begun or the next: one the network
                // brings now, not an old orphan.
                let height = p.m.block().header.height;
                let next = self.head_height().saturating_add(1);
                let recent = (self.now_slot..=self.now_slot.saturating_add(1)).contains(&p.slot());
                // Its parent let go for room before it: asked for all the
                // same (`LetGo`). A copy the pool holds asks in `run`.
                // Nor one known invalid by its header or its parent's
                // (`Lineage`): no peer is asked for a root that can't be held.
                let unknown = !self.tree.holds(&parent)
                    && !self.pool.holds(&parent)
                    && !self.tdh_wait.holds(&parent)
                    && !self.checked.contains_key(&parent)
                    && self.store.known(&parent).is_none()
                    && !self.lineage.contains(&parent);
                if unknown && self.let_go.contains(&parent) {
                    self.let_go.asked += 1;
                    out.push(Out::Fetch { root: parent, from: p.from.clone() });
                } else if unknown && recent && height == next.saturating_add(1) {
                    // The block after the head's next one: its parent is
                    // most likely the head's next block, missed. Asked for,
                    // of its sender, as for a copy that waits; sync's share
                    // a sender bounds what junk claiming that height asks.
                    out.push(Out::Fetch { root: parent, from: p.from.clone() });
                } else if unknown && recent && height > next {
                    // Further past: more than one block missed. Sync asks
                    // the sender's status, and catches up as it does.
                    out.push(Out::Behind { from: p.from.clone() });
                }
                self.note_let_go(root, &parent, p.from.clone(), p.slot());
                false
            }
        }
    }

    /// Notes `root`, a copy on `parent` from `from` the pool had no room
    /// for, when `parent` is held or let go itself ([`LetGo`]).
    fn note_let_go(&mut self, root: B32, parent: &B32, from: P, slot: u64) {
        if self.tree.holds(parent) || self.let_go.contains(parent) {
            self.let_go.insert(root, from, slot);
        }
    }

    /// The height of the head block.
    fn head_height(&self) -> u64 {
        let head = self.tree.head();
        match self.tree.get(&head) {
            Some(h) => h.record.height,
            None => self.tree.base().height,
        }
    }

    /// The roots let go for room ([`LetGo`]).
    pub fn let_go(&self) -> &LetGo<P> {
        &self.let_go
    }

    /// One copy: its slot and its parent, then its judgment.
    fn run(
        &mut self,
        p: Pending<P>,
        now_slot: u64,
        answer: &mut Answer<'_>,
        out: &mut Vec<Out<P>>,
    ) -> Result<Settled, EngineError> {
        let (root, slot, parent) = (p.root(), p.slot(), p.parent());
        // A copy that waited, whose root another copy got held meanwhile.
        // A root the store alone knows is a restart's replay here: receive
        // judged every other copy of such a root by its bytes.
        let held = self.tree.holds(&root) || self.checked.contains_key(&root) || self.tdh_wait.holds(&root);
        if let Some(g) = if held { self.duplicate(&root, &p.bytes)? } else { None } {
            answer.give(g);
            out.push(self.copy_of_held(root, g, p.from));
            return Ok(Settled::Other);
        }
        // Header field 2 before a copy waits for anything: a header whose
        // rule version isn't the one in force at its slot is invalid
        // whatever its parent and whenever its slot begins, so it takes no
        // room in the pool and asks no peer for its parent. Its verdict is
        // the one it would get once its parent is held (below): Ignore, its
        // sender not charged (3.3), its root known invalid when its parent
        // is known (`drop_not_in_force`). Blocks a
        // straggler on an older release builds, one a slot, would otherwise
        // wait for parents no node serves and fill the pool.
        if slot > now_slot {
            if !self.in_force(&p) {
                self.drop_not_in_force(root, &parent, answer, out);
                return Ok(Settled::Other);
            }
            answer.give(Gossip::Ignore);
            self.hold(p, Wait::Slot(slot), out);
            return Ok(Settled::Other);
        }
        // No block at or below the finalized slot can be held as valid, and
        // its day may be sealed: it goes before any lookup, marking nothing.
        // On a held parent it fails copy step 4's slot rule, so no honest
        // peer forwards it.
        if slot <= self.tree.base().slot {
            answer.give(if self.tree.holds(&parent) { Gossip::Reject } else { Gossip::Ignore });
            out.push(Out::Dropped { root, why: Dropped::Finalized });
            return Ok(Settled::Other);
        }
        // A store behind the release, whose fork choice takes it only at its
        // next start: off the release chain below its block, or not built
        // on it above, as reason 6 refuses (8.8). The release's checkpoint
        // is a finalized one this node trusts. Gossip ignores it; a peer
        // that served it to sync is charged there. Copies waiting on it go
        // too: none can be on the release chain.
        if self.off_release(&root, slot, &parent) {
            answer.give(Gossip::Ignore);
            out.push(Out::Dropped { root, why: Dropped::OffRelease });
            self.drop_children(&root, Dropped::OffRelease, out);
            return Ok(Settled::Other);
        }
        if !self.tree.holds(&parent) {
            answer.give(Gossip::Ignore);
            // A parent the engine holds on its way waits for no fetch.
            let waits = self.pool.holds(&parent) || self.tdh_wait.holds(&parent) || self.checked.contains_key(&parent);
            // An older release's verdict for the rule version alone reads
            // as unknown: the parent is fetched and judged again.
            let known = self.store.known(&parent).filter(|k| !matches!(k, Known::Invalid(r) if r.judged_again()));
            // A copy that would wait for its parent: header field 2 first
            // (above). The drops below need no room and keep their order.
            let waiting = waits || (known.is_none() && !self.lineage.contains(&parent));
            if waiting && !self.in_force(&p) {
                self.drop_not_in_force(root, &parent, answer, out);
                return Ok(Settled::Other);
            }
            match known {
                _ if waits => {
                    self.hold(p, Wait::Parent(parent), out);
                }
                // On a parent judged invalid, or known invalid by its
                // header: invalid itself (Lineage).
                Some(Known::Invalid(_)) => self.on_invalid(root, Dropped::ParentInvalid, out),
                _ if self.lineage.not_in_force(&parent) => self.on_invalid(root, Dropped::NotInForce, out),
                _ if self.lineage.contains(&parent) => self.on_invalid(root, Dropped::ParentInvalid, out),
                Some(Known::Valid(_)) => out.push(Out::Dropped { root, why: Dropped::ParentNotHeld }),
                None => {
                    let from = p.from.clone();
                    if self.hold(p, Wait::Parent(parent), out) {
                        out.push(Out::Fetch { root: parent, from });
                    }
                }
            }
            return Ok(Settled::Other);
        }
        // Header field 2 before the slot's step and the signature: a
        // header whose rule version isn't the one in force at its slot is
        // invalid here whatever else it carries, and its sender loses
        // nothing (3.3). Judged first, junk of that kind would spend a
        // state step and a BLS check for free.
        if !self.in_force(&p) {
            self.drop_not_in_force(root, &parent, answer, out);
            return Ok(Settled::Other);
        }
        let mut signer = None;
        // Below the switch slot, a block the store doesn't hold as valid
        // already (a restart's replay) isn't run if it applies a TDH day.
        let before_x = slot < self.tdh_from && !matches!(self.store.known(&root), Some(Known::Valid(_)));
        // The day the block's SYSTEM item applies, read beside the held
        // days by its own execution (check 9 reads it after the item).
        let ahead = if before_x { None } else { self.ahead_for(&p.m) };
        let judged = {
            let rosters = Rosters(&self.store);
            let with = ahead.as_deref().map(|day| super::ahead::WithDay { base: &self.tdh, day });
            let tdh: &dyn chain_exec::tdh::TdhInputs = match &with {
                Some(w) => w,
                None => &self.tdh,
            };
            let inp = Inputs {
                sched: &self.sched,
                tdh,
                rosters: &rosters,
                bls: &*self.bls,
                secp: &Native,
                start: &self.start,
            };
            judge(
                &self.tree,
                &self.store,
                &parent,
                &p.m,
                now_slot,
                &inp,
                &mut self.steps,
                answer,
                &mut signer,
                before_x,
            )?
        };
        if let Some(key_id) = signer {
            self.note_proposal(&p, key_id, out);
        }
        match judged {
            // An input this node lacks: no verdict, so no mark, and never a
            // halt (`unjudged`). Accept went out already once the copy
            // check passed; before it, the copy is Ignore.
            Err(ExecError::Input(why)) => {
                // Rule version 5: lists the store keeps for a day its parent's
                // state reads (fetched, or this node's own) go to execution,
                // and the copy runs again; at most once a day lacking.
                if self.agree_at(slot) && self.adopt_for(&parent)? {
                    return self.run(p, now_slot, answer, out);
                }
                answer.give(Gossip::Ignore);
                self.unjudged(p, signer, why, out)
            }
            Err(e) => Err(EngineError::halt(&e)),
            Ok(Judged::Held) => {
                answer.give(Gossip::Ignore);
                self.hold(p, Wait::Slot(slot), out);
                Ok(Settled::Other)
            }
            Ok(Judged::BadCopy(why)) => {
                // The header's rule version is the one in force (above):
                // its sender answers for the copy.
                answer.give(Gossip::Reject);
                out.push(Out::BadCopy { root: Some(root), why, from: p.from });
                Ok(Settled::Other)
            }
            Ok(Judged::Invalid(why)) => {
                // Before the copy check passed (the slot rule) this is the
                // copy's verdict; after it, Accept went out already.
                answer.give(Gossip::Reject);
                self.mark(&p, Why::Block(why), out)
            }
            Ok(Judged::Valid(applied, checkpoints)) => self.step7(Executed { p, applied, checkpoints }, out),
            Ok(Judged::BeforeX(item)) => {
                self.before_x(p, &item, signer, out);
                Ok(Settled::Other)
            }
        }
    }

    /// 2.8's step 7 on a block valid by steps 1 to 6: each TDH_DAILY_APPLY
    /// item equals this node's own day, or the block is invalid; until the
    /// node has computed the day, the block waits.
    fn step7(&mut self, e: Executed<P>, out: &mut Vec<Out<P>>) -> Result<Settled, EngineError> {
        if self.agree_at(e.p.slot()) {
            return self.step7_agreed(e, out);
        }
        let mut own = Vec::with_capacity(e.applied.tdh.len());
        for item in &e.applied.tdh {
            let day = item.cycle_day;
            let old = self.old_at(&e.p.root(), e.p.slot());
            let kept = self.kept_day(item, out)?;
            match self.own_day(&e.p, item, kept) {
                None => {
                    let root = e.p.root();
                    if old && self.wanted.insert(day) {
                        out.push(Out::WantLists { day, item: Box::new(*item), slot: e.p.slot() });
                    }
                    match self.tdh_wait.add(e, day) {
                        Ok(evicted) => {
                            out.push(Out::Waiting { root, wait: Wait::Tdh(day) });
                            if let Some(x) = evicted {
                                out.push(Out::Dropped { root: x.p.root(), why: Dropped::Evicted });
                            }
                        }
                        Err(_) => out.push(Out::Dropped { root, why: Dropped::Full }),
                    }
                    return Ok(Settled::Other);
                }
                // A day worked out again (the backfill) was checked against
                // what this node signed, its change, pair and actor lists only
                // against the same code: a block whose item differs is held,
                // never marked invalid, and this node carries the day in no
                // block of its own until one matches (Daily::proposable).
                Some(d) if !old && !item.matches_own(&d.item) && self.daily.again(day) => {
                    // Only an item with this node's header fields (its
                    // cycleRoot) is a fair disagreement over the lists.
                    if item.daily_cycle_root() == d.item.daily_cycle_root() {
                        self.daily.compared(day, false, &e.p.m.block().header.proposer_key_id);
                    }
                    self.note_compared(&e.p, item, &d.item, false);
                    let root = e.p.root();
                    match self.tdh_wait.add_differing(e, day, lists_key(&d.item)) {
                        Ok(evicted) => {
                            out.push(Out::Waiting { root, wait: Wait::Tdh(day) });
                            if let Some(x) = evicted {
                                out.push(Out::Dropped { root: x.p.root(), why: Dropped::Evicted });
                            }
                        }
                        Err(_) => out.push(Out::Dropped { root, why: Dropped::Full }),
                    }
                    return Ok(Settled::Other);
                }
                Some(d) if !old && !item.matches_own(&d.item) => {
                    self.note_tdh_mark(day, &d.item, e.p.root());
                    return self.mark(&e.p, Why::Tdh { day }, out);
                }
                Some(d) => {
                    // A match with the day worked out again itself: a
                    // replay's lists come from the store, not from it.
                    let again = self.daily.day(day).filter(|o| self.daily.again(day) && item.matches_own(&o.item));
                    if let (false, Some(o)) = (old, again) {
                        self.daily.compared(day, true, &e.p.m.block().header.proposer_key_id);
                        self.note_compared(&e.p, item, &o.item, true);
                    }
                    own.push(d)
                }
            }
        }
        self.checked_out(e, own, out)
    }

    /// Rule version 5 in place of step 7 ([`super::agree`]): execution
    /// judged the apply against the attestations, so a block valid by
    /// steps 1 to 6 is valid. This node's own day is never compared and
    /// never holds the block. Each day it applies goes with the lists this
    /// node holds that give its item's roots: the store's under the item's
    /// key, or its own day when the item is it. A day with neither is asked
    /// for ([`Out::WantLists`]), and the blocks that read it wait for it
    /// ([`Wait::Lists`]).
    fn step7_agreed(&mut self, e: Executed<P>, out: &mut Vec<Out<P>>) -> Result<Settled, EngineError> {
        let mut own = Vec::with_capacity(e.applied.tdh.len());
        for item in &e.applied.tdh {
            let kept = self.kept_day(item, out)?;
            match kept.or_else(|| self.daily.day(item.cycle_day).filter(|o| o.item == *item)) {
                Some(d) => own.push(d),
                None if self.holds_lists(item) => {}
                None => self.want_live(item, e.p.slot(), out),
            }
        }
        self.checked_out(e, own, out)
    }

    /// The day `item` applies, as 2.8 step 7 has it for `p`'s block: an old
    /// day's ([`Engine::old_at`]) or a restart's replay of a
    /// block that passed step 7 before, from `kept`, the lists the store
    /// keeps under the item's key that give its roots; any other's from
    /// this node's daily path. `None` until it is there.
    fn own_day(&self, p: &Pending<P>, item: &TdhDailyApply, kept: Option<Arc<OwnDay>>) -> Option<Arc<OwnDay>> {
        let old = self.old_at(&p.root(), p.slot());
        let replayed = matches!(self.store.known(&p.root()), Some(Known::Valid(_)));
        match kept {
            Some(d) if old || replayed => Some(d),
            _ if old => None,
            _ => self.daily.day(item.cycle_day),
        }
    }

    /// Whether 2.8 step 7 can go on for waiting block `e`: each item's day
    /// is there, or the store keeps lists for one that step 7 refuses.
    fn step7_due(&self, e: &Executed<P>) -> bool {
        let stored: Vec<Stored> = e.applied.tdh.iter().map(|i| self.stored_day(i)).collect();
        stored.iter().any(|s| matches!(s, Stored::Other))
            || e.applied.tdh.iter().zip(stored).all(|(i, s)| self.own_day(&e.p, i, s.good()).is_some())
    }

    /// The lists the store keeps for `item`'s day under its key, checked
    /// against the item's roots and counts.
    fn stored_day(&self, item: &TdhDailyApply) -> Stored {
        let Some(lists) = self.store.tdh(item.cycle_day, &lists_key(item)) else { return Stored::None };
        let mut trial = chain_exec::tdh::HeldLists::new();
        let good = trial
            .insert_lists(item.cycle_day, lists.clone())
            .is_ok_and(|roots| roots == DayLists::of(item.cycle_day, &item.record()));
        if good {
            Stored::Good(Arc::new(OwnDay { item: *item, lists: lists.clone() }))
        } else {
            Stored::Other
        }
    }

    /// [`Self::stored_day`]'s lists once they give `item`'s roots. Ones
    /// that don't are refused ([`Out::ListsRefused`]): dropped from the
    /// store, so that the block can wait for its day as one not computed and
    /// keep the right lists under the key, and an old day may be asked for
    /// again.
    fn kept_day(&mut self, item: &TdhDailyApply, out: &mut Vec<Out<P>>) -> Result<Option<Arc<OwnDay>>, EngineError> {
        match self.stored_day(item) {
            Stored::None => Ok(None),
            Stored::Good(d) => Ok(Some(d)),
            Stored::Other => {
                let (day, key) = (item.cycle_day, lists_key(item));
                self.store.drop_tdh(day, &key)?;
                self.wanted.remove(&day);
                self.live_wanted.remove(&(day, key));
                out.push(Out::ListsRefused { day, key });
                Ok(None)
            }
        }
    }

    /// A block valid by 2.8, held until the driver keeps it: its facts for
    /// fork choice go out ([`Out::Checked`]).
    fn checked_out(
        &mut self,
        e: Executed<P>,
        own: Vec<Arc<OwnDay>>,
        out: &mut Vec<Out<P>>,
    ) -> Result<Settled, EngineError> {
        let root = e.p.root();
        if self.checked.len() >= CHECKED_MAX {
            out.push(Out::Dropped { root, why: Dropped::Full });
            return Ok(Settled::Other);
        }
        let h = &e.p.m.block().header;
        let c = &e.checkpoints;
        // Each VOTES item with its signers of a positive count, and each
        // kind-1 FAULTS item's marks (8.8), as execution gave them.
        let votes = e.applied.votes.items.iter().map(|i| Vote { vote: i.vote, keys: i.keys.clone() }).collect();
        let block = NewBlock {
            root,
            slot: h.slot,
            parent: h.parent_root,
            arrival_ms: e.p.received_ms,
            justified: c.justified,
            finalized: c.finalized,
            unrealized_justified: c.unrealized_justified,
            unrealized_finalized: c.unrealized_finalized,
            faults: e.applied.marks.clone(),
            votes,
            two_thirds: TwoThirds::default(),
            rank: e.applied.rank,
        };
        self.checked.insert(root, Ready { e, own });
        out.push(Out::Checked { root, block: Box::new(block) });
        Ok(Settled::Other)
    }

    /// Marks `p`'s root invalid. A sealed day takes no record: its blocks
    /// are all final. run drops every copy at or below the finalized slot
    /// before it gets here, so the guard is a second line of defence that
    /// no path reaches today.
    ///
    /// Header field 2's verdict, a rule version not the one in force at
    /// the block's slot, is this release's schedule's, not the chain's: a
    /// release with the entry holds the block valid, and once this node
    /// updates its store must take it (P61 3.3). So that verdict, and one
    /// over an older release's for the rule version, is kept in memory
    /// alone ([`super::Lineage`]), never written.
    fn mark(&mut self, p: &Pending<P>, why: Why, out: &mut Vec<Out<P>>) -> Result<Settled, EngineError> {
        let root = p.root();
        let day = day_of(&self.sched, p.slot())?;
        let record = InvalidRecord { root, parent: p.parent(), slot: p.slot(), day, reject: why.reject() };
        if record.is_rule_version() {
            // Neither written nor charged: the copies on it go the same way.
            out.push(Out::Dropped { root, why: Dropped::NotInForce });
            self.not_in_force(root, out);
            return Ok(Settled::Other);
        }
        if self.store.known(&root).is_some() {
            self.lineage.insert(root, false);
        } else if !self.store.is_sealed(day) {
            self.store.put_invalid(&record)?;
            // A verdict a later release judges again reads as unknown in
            // the store (`InvalidRecord::judged_again`): this release's own
            // is known here, for 8.7's stop and the copies after it.
            if record.judged_again() {
                self.lineage.insert(root, false);
            }
        }
        self.let_go.forget(&root);
        out.push(Out::Invalid { root, why, from: p.from.clone() });
        Ok(Settled::Invalid(root))
    }

    /// A block below the switch slot that carries TDH item `item`, its copy
    /// checked, never run: it waits ([`Wait::BeforeX`]) until finality lets
    /// it go. Against a day this node worked out again it is compared and
    /// said, the evidence the switch's go/no-go reads, but never counted for
    /// the day's gate: its header field 6 is unchecked.
    fn before_x(&mut self, p: Pending<P>, item: &TdhDailyApply, signer: Option<B32>, out: &mut Vec<Out<P>>) {
        let day = item.cycle_day;
        // Said, never counted for the day's gate: a block below X never
        // runs, so its header field 6 is unchecked, and only the copy
        // check's signer, the slot's proposer or from rule version 4 its
        // backup (8.2), is named, and only when field 6 is that key.
        let named = signer.filter(|s| *s == p.m.block().header.proposer_key_id);
        if let (Some(own), Some(_)) = (self.daily.day(day).filter(|_| self.daily.again(day)), named) {
            let matched = item.matches_own(&own.item);
            self.note_compared(&p, item, &own.item, matched);
        }
        let x = self.tdh_from;
        // Its own words, once for each block: a block of the chain's days
        // that waits for the switch is no fault of anyone's.
        let h = &p.m.block().header;
        let short = |b: &B32| b[..4].iter().map(|x| format!("{x:02x}")).collect::<String>();
        tracing::info!(
            "chain: the block at slot {} ({}) from key {} carries TDH day {day}; this release takes TDH days from slot \
             {x}, so it waits",
            h.slot,
            short(&p.root()),
            short(&h.proposer_key_id)
        );
        self.hold(p, Wait::BeforeX(x), out);
    }

    /// The lists of the TDH day `m`'s SYSTEM item applies, for the block's
    /// own execution beside the held days ([`super::ahead`]): `None` when
    /// the block applies no day, when execution holds the day under the
    /// item's roots already, or when this node has no lists that give them.
    /// They are the lists the store keeps under the item's key (a kept
    /// block's, which a restart replays, or an old day's fetched lists), or
    /// this node's own day when the item is it. The last day built is kept
    /// for the next copy.
    fn ahead_for(&mut self, m: &Matched) -> Option<Arc<chain_exec::tdh::HeldLists>> {
        let section = m.block().body.section(chain_block::codec::SEC_SYSTEM)?;
        let item = section.items.iter().find_map(|i| TdhDailyApply::decode_item(i).ok())?;
        let day = item.cycle_day;
        let want = DayLists::of(day, &item.record());
        if self.tdh.roots(day) == Some(want) {
            return None;
        }
        let key = lists_key(&item);
        if let Some((d, k, h)) = &self.ahead {
            if (*d, *k) == (day, key) {
                return Some(h.clone());
            }
        }
        let lists = match self.stored_day(&item) {
            Stored::Good(d) => d.lists.clone(),
            _ => match self.daily.day(day) {
                Some(own) if item.matches_own(&own.item) => own.lists.clone(),
                _ => return None,
            },
        };
        let held = Arc::new(super::ahead::one_day(day, lists, &want)?);
        self.ahead = Some((day, key, held.clone()));
        Some(held)
    }

    /// A copy whose judgment stopped for an input this node lacks
    /// (`ExecError::Input`): never a halt. A block applying a TDH day whose
    /// lists this node doesn't have under the item's roots can't run: its
    /// AUTH check 9 reads the weight on the day the block applies, and its
    /// own execution reads only lists that give the item's roots
    /// ([`Self::ahead_for`]). 2.8 step 7 still decides it with no run:
    /// - an item unlike this node's own day: invalid ([`Why::Tdh`]), unless
    ///   the day was worked out again, where it is compared, said, and let
    ///   go unmarked, as step 7 holds such a block;
    /// - an old day ([`Engine::old_at`]): its lists are asked for
    ///   ([`Out::WantLists`]), and it waits;
    /// - no day of this node's yet: it waits.
    ///
    /// A copy waits in the pool for the day ([`Wait::Tdh`]); the copies
    /// built on it wait on it with no fetch. It runs again once this node
    /// keeps a block applying the day ([`Self::keep`]) or holds lists for
    /// it ([`Self::tdh_ready`]), and finality lets it go. Any other copy is
    /// let go ([`Dropped::Unjudged`]): a later copy is judged again. Each
    /// is said at warn, with its slot, height, root, proposer key and the
    /// error. `signer` is the key field 14 verified under once the copy
    /// check passed, the slot's proposer's or its backup's (8.2).
    fn unjudged(
        &mut self,
        p: Pending<P>,
        signer: Option<B32>,
        why: &'static str,
        out: &mut Vec<Out<P>>,
    ) -> Result<Settled, EngineError> {
        let system = p.m.block().body.section(chain_block::codec::SEC_SYSTEM);
        let lacking = system.and_then(|s| {
            s.items
                .iter()
                .filter_map(|i| TdhDailyApply::decode_item(i).ok())
                .find(|item| self.tdh.roots(item.cycle_day) != Some(DayLists::of(item.cycle_day, &item.record())))
        });
        let h = &p.m.block().header;
        let short = |b: &B32| b[..4].iter().map(|x| format!("{x:02x}")).collect::<String>();
        let block = format!(
            "the block at slot {}, height {} ({}) from key {}",
            h.slot,
            h.height,
            short(&p.root()),
            short(&signer.unwrap_or(h.proposer_key_id))
        );
        let error = ExecError::Input(why);
        // Rule version 5 (design 2.4, step 6): a block on a state that reads
        // a day whose lists this node lacks waits in the list wait, and a
        // block that applies a day is never judged against this node's own.
        if self.agree_at(p.slot()) {
            let parent = p.parent();
            // The block's own item only once its copy check passed: before
            // it, anyone can name any (day, key) there.
            if let Some(item) = self.lists_lacking(&parent)?.or(lacking.filter(|_| signer.is_some())) {
                self.lists_wait_for(p, &item, signer.is_some(), &block, out);
                return Ok(Settled::Other);
            }
        } else if let Some(item) = lacking {
            let day = item.cycle_day;
            let old = self.old_at(&p.root(), p.slot());
            // Step 7 decides with no run only for a copy whose maker, the
            // proposer or from rule version 4 the backup (8.2), the copy
            // check verified and whose header names it, at or past the
            // switch slot, and never for a block the store holds as valid
            // (a restart's replay): any other only waits.
            let verified = signer.is_some_and(|s| s == h.proposer_key_id);
            let replayed = matches!(self.store.known(&p.root()), Some(Known::Valid(_)));
            // A block of a walked release chain is the chain's own, its root
            // bound to the signed release: its day's lists are asked for
            // whatever holds it below.
            if self.trusted_roots.contains(&p.root()) && self.wanted.insert(day) {
                out.push(Out::WantLists { day, item: Box::new(item), slot: p.slot() });
            }
            if !verified || replayed || p.slot() < self.tdh_from {
                let wait =
                    if p.slot() < self.tdh_from && !replayed { Wait::BeforeX(self.tdh_from) } else { Wait::Tdh(day) };
                self.hold(p, wait, out);
                return Ok(Settled::Other);
            }
            if old {
                if self.wanted.insert(day) {
                    out.push(Out::WantLists { day, item: Box::new(item), slot: p.slot() });
                }
            } else if let Some(own) = self.daily.day(day).filter(|own| !item.matches_own(&own.item)) {
                if !self.daily.again(day) {
                    self.note_tdh_mark(day, &own.item, p.root());
                    return self.mark(&p, Why::Tdh { day }, out);
                }
                if item.daily_cycle_root() == own.item.daily_cycle_root() {
                    self.daily.compared(day, false, &h.proposer_key_id);
                }
                self.note_compared(&p, &item, &own.item, false);
                out.push(Out::Dropped { root: p.root(), why: Dropped::Unjudged });
                return Ok(Settled::Other);
            }
            tracing::warn!(
                "chain: {block} applies TDH day {day}, and this node can't judge it until it holds that day's \
                 lists ({error}); it waits, not marked invalid"
            );
            // Past the copy check, `signer` given: a copy with no verdict
            // that the voter waits on, keyed as the pool keys it.
            let key = (p.root(), keccak256(&p.bytes));
            if self.hold(p, Wait::Tdh(day), out) && signer.is_some() {
                let pool = &self.pool;
                self.tdh_checked.retain(|k| pool.holds_key(k));
                self.tdh_checked.insert(key);
            }
            return Ok(Settled::Other);
        }
        tracing::warn!(
            "chain: let go {block}: this node can't judge it ({error}); it is not marked invalid, and the chain goes \
             on without it"
        );
        out.push(Out::Dropped { root: p.root(), why: Dropped::Unjudged });
        Ok(Settled::Other)
    }

    /// Notes block `root`, marked invalid at 2.8 step 7 against this node's
    /// own day `own` (its item), at most 64 a day.
    fn note_tdh_mark(&mut self, day: u32, own: &TdhDailyApply, root: B32) {
        let key = lists_key(own);
        let entry = self.tdh_marks.entry(day).or_insert_with(|| (key, Vec::new()));
        if entry.0 != key {
            *entry = (key, Vec::new());
        }
        if entry.1.len() < 64 {
            entry.1.push(root);
        }
    }

    /// The blocks this run marked invalid at step 7 against an own day that
    /// has changed since (the backfill replaced a wrong one) are judged
    /// again: out of Lineage, their store verdict read as unknown
    /// (`InvalidRecord::judged_again`), the next copy of each runs.
    fn unmark_changed_days(&mut self) {
        let changed: Vec<u32> = self
            .tdh_marks
            .iter()
            .filter(|(d, (key, _))| self.daily.day(**d).map(|o| lists_key(&o.item)) != Some(*key))
            .map(|(d, _)| *d)
            .collect();
        if changed.is_empty() {
            return;
        }
        for d in changed {
            self.tdh_marks.remove(&d);
        }
        // The blocks on them were let go as on an invalid parent: every
        // verdict but a rule version's is judged again; a block still
        // invalid is marked again.
        self.lineage.keep_not_in_force();
    }

    /// Keeps this node's own TDH day's lists: in the store under the
    /// item's key, and for execution's reads.
    fn keep_tdh(&mut self, d: &OwnDay) -> Result<(), EngineError> {
        let day = d.item.cycle_day;
        if self.ahead.as_ref().is_some_and(|(a, _, _)| *a == day) {
            self.ahead = None;
        }
        self.store.put_tdh(day, &lists_key(&d.item), &d.lists)?;
        // A day held under other lists (a fork's that finality left behind,
        // or a day this node's own replaced since) gives way to the day a
        // kept block applies.
        if self.tdh.roots(day) != Some(DayLists::of(day, &d.item.record())) {
            let roots = self
                .tdh
                .insert_lists(day, d.lists.clone())
                .map_err(|_| EngineError::Invariant("this node's TDH lists aren't ascending"))?;
            if roots != DayLists::of(day, &d.item.record()) {
                return Err(EngineError::Invariant("this node's TDH lists aren't the ones its own item names"));
            }
        }
        Ok(())
    }
}
