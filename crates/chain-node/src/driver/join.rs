//! The engine as the driver runs it: [`Chain`] for `engine::Engine`, its
//! peers the driver's [`Peer`]. Each call is the engine's own; this maps
//! the two sides' types and nothing more.
//!
//! - The engine's verdict goes to the driver's as it is given, once.
//! - An `EngineError::Halt` (execution's error, P61 9.3) is
//!   [`ChainError::Halt`] with its code; a broken invariant or any tree
//!   error, set_head on a root the tree doesn't hold among them, is the
//!   node's own bug too, a halt with `INVARIANT`. Each turns the engine off.
//!   The store's error is [`ChainError::Store`].
//! - A head move gives the proven vote pairs on the new head's chain, for
//!   the holding.
//! - [`Reads`]: what a port that works on the engine itself reads besides
//!   `Chain`, a held block as a parent with the inputs execution reads. The
//!   proposer duty and the vote shell implement their ports for
//!   `Engine<S, Peer>` and read it through `Cx::chain`.

use chain_block::frame::{Inputs, Parent};
use chain_tx::hash::B32;
use chain_tx::sig::Native;

use super::chain::{
    BlockCopy, Chain, ChainError, CopyHeader, CopyMaker, DoubleProposal, DropWhy, Gossip, Moved, Open, Out, WaitFor,
};
use super::inbox::Peer;
use crate::engine::finalize::Finalization;
use crate::engine::import::Copy;
use crate::engine::lists::Rosters;
use crate::engine::restart::Opened;
use crate::engine::{self, Engine, EngineError};
use crate::sm::forkchoice::{ChainCheckpoint, Roster};
use crate::store::Store;

impl From<EngineError> for ChainError {
    fn from(e: EngineError) -> ChainError {
        match e {
            EngineError::Store(e) => ChainError::Store(e),
            EngineError::Halt { code, why } => ChainError::Halt { code, why },
            // A broken invariant is the node's own bug (P61 9.3), and so is
            // every tree error: a block's writes failing over its parent's
            // state, or a root the tree doesn't hold or holds already where
            // the driver's order says otherwise.
            e @ (EngineError::Invariant(_) | EngineError::Tree(_)) => {
                ChainError::Halt { code: chain_tx::codes::INVARIANT, why: e.to_string() }
            }
        }
    }
}

/// What a port reads of the engine besides [`Chain`]: a block the tree
/// holds as a parent, with the inputs execution reads (the schedule, the
/// TDH lists kept, the roster lists in the store, the BLS and secp256k1
/// checks), as import builds them for a block on it. The inputs borrow the
/// store, so each read is a call with its work inside.
pub trait Reads {
    /// `f` on the head and the inputs. The tree holds its head always;
    /// one it doesn't is the node's own bug (`ChainError::Halt`).
    fn at_head<R>(&self, f: impl FnOnce(&Parent<'_>, &Inputs<'_, Native>) -> R) -> Result<R, ChainError>;

    /// `f` on the block `root` and the inputs: the head's or the finalized
    /// block's state as held, any other block's rebuilt (`Tree::state_of`).
    /// `None` when the tree doesn't hold `root`.
    fn at<R>(&self, root: &B32, f: impl FnOnce(&Parent<'_>, &Inputs<'_, Native>) -> R)
        -> Result<Option<R>, ChainError>;

    /// The switch slot: this node's blocks carry no TDH item below it
    /// (`crate::tdh_from`). 0 by default.
    fn tdh_from(&self) -> u64 {
        0
    }

    /// Whether the tree holds block `root`.
    fn holds(&self, root: &B32) -> bool;
}

impl<S: Store + Send> Reads for Engine<S, Peer> {
    fn tdh_from(&self) -> u64 {
        Engine::tdh_from(self)
    }

    fn at_head<R>(&self, f: impl FnOnce(&Parent<'_>, &Inputs<'_, Native>) -> R) -> Result<R, ChainError> {
        let tree = self.tree();
        let rosters = Rosters(self.store());
        let inp = Inputs {
            sched: self.sched(),
            tdh: self.tdh(),
            rosters: &rosters,
            bls: self.bls(),
            secp: &Native,
            start: self.start(),
        };
        // The tree holds its head always, as the finalized block or above.
        let parent = tree.parent(&tree.head(), tree.head_state()).ok_or_else(|| ChainError::Halt {
            code: chain_tx::codes::INVARIANT,
            why: "the tree doesn't hold its head".into(),
        })?;
        Ok(f(&parent, &inp))
    }

    fn at<R>(
        &self,
        root: &B32,
        f: impl FnOnce(&Parent<'_>, &Inputs<'_, Native>) -> R,
    ) -> Result<Option<R>, ChainError> {
        let tree = self.tree();
        if !tree.holds(root) {
            return Ok(None);
        }
        let state = tree.state_of(root).map_err(EngineError::Tree)?;
        let rosters = Rosters(self.store());
        let inp = Inputs {
            sched: self.sched(),
            tdh: self.tdh(),
            rosters: &rosters,
            bls: self.bls(),
            secp: &Native,
            start: self.start(),
        };
        Ok(tree.parent(root, &state).map(|parent| f(&parent, &inp)))
    }

    fn holds(&self, root: &B32) -> bool {
        self.tree().holds(root)
    }
}

fn gossip(g: engine::Gossip) -> Gossip {
    match g {
        engine::Gossip::Accept => Gossip::Accept,
        engine::Gossip::Reject => Gossip::Reject,
        engine::Gossip::Ignore => Gossip::Ignore,
    }
}

fn dropped(why: engine::Dropped) -> DropWhy {
    match why {
        engine::Dropped::Duplicate => DropWhy::Duplicate,
        engine::Dropped::ParentInvalid => DropWhy::ParentInvalid,
        engine::Dropped::ParentNotHeld => DropWhy::ParentNotHeld,
        engine::Dropped::Full => DropWhy::Full,
        engine::Dropped::Evicted => DropWhy::Evicted,
        engine::Dropped::Finalized => DropWhy::Finalized,
        engine::Dropped::NotInForce => DropWhy::NotInForce,
        engine::Dropped::Unjudged => DropWhy::Unjudged,
        engine::Dropped::OffRelease => DropWhy::OffRelease,
    }
}

fn out(o: engine::Out<Peer>) -> Option<Out> {
    Some(match o {
        engine::Out::Checked { root, block } => Out::Checked { root, block },
        engine::Out::Kept { root } => Out::Kept { root },
        engine::Out::Invalid { root, why, from } => Out::Invalid { root, why: format!("{why:?}"), from },
        engine::Out::BadCopy { root, from, .. } => Out::BadCopy { root, from },
        engine::Out::Waiting { root, wait } => Out::Waiting {
            root,
            wait: match wait {
                engine::Wait::Parent(_) => WaitFor::Parent,
                engine::Wait::Slot(_) => WaitFor::Slot,
                engine::Wait::Tdh(day) => WaitFor::Tdh(u64::from(day)),
                engine::Wait::BeforeX(x) => WaitFor::BeforeX(x),
                // Rule version 5's list wait: a TDH day's lists, fetched.
                engine::Wait::Lists(day, _) => WaitFor::Tdh(u64::from(day)),
            },
        },
        engine::Out::Dropped { root, why } => Out::Dropped { root, why: dropped(why) },
        engine::Out::Fetch { root, from } => Out::Fetch { root, from: (from != Peer::Own).then_some(from) },
        engine::Out::Behind { from } => Out::Behind { from },
        engine::Out::WantLists { day, item, slot } => Out::WantLists { day, apply: item, apply_slot: slot },
        engine::Out::ListsRefused { day, key } => Out::ListsRefused { day, key },
        engine::Out::DoubleProposal { slot, key_id, first, second } => {
            Out::DoubleProposal(Box::new(DoubleProposal { slot, key_id, first: *first, second: *second }))
        }
    })
}

/// Other keys that must have built on a waiting block before it counts as
/// the network going through it: one is a lone validator holding the day.
pub const BUILT_ON_KEYS: usize = 2;

/// The blocks waiting for one of this node's TDH days, as the snapshot
/// names them: each with the engine's head, whether it is built on the
/// head, whether at least [`BUILT_ON_KEYS`] other keys built on it, and
/// whether it is an old day, waiting for its fetched lists.
fn tdh_waiting<S: Store>(e: &Engine<S, Peer>) -> Vec<super::snapshot::TdhHeld> {
    let head = e.tree().head();
    e.tdh_wait()
        .waiting()
        .into_iter()
        .map(|w| super::snapshot::TdhHeld {
            slot: w.slot,
            root: w.root,
            parent: w.parent,
            proposer: w.proposer,
            day: w.day,
            head,
            on_head: w.parent == head,
            built_on: e.pool().other_keys_on(&w.root, &w.proposer) >= BUILT_ON_KEYS,
            differs: w.differs,
            old: e.old_at(&w.root, w.slot),
        })
        .collect()
}

fn outs(v: Vec<engine::Out<Peer>>) -> Vec<Out> {
    v.into_iter().filter_map(out).collect()
}

/// Whether `lists` are what `item` commits to: the roots and counts
/// execution keeps for a day's lists (`HeldLists::insert_lists`), which a
/// TDH item names. Lists not strictly ascending don't fit.
fn lists_fit(item: &chain_exec::daily::TdhDailyApply, lists: &chain_exec::tdh::Lists) -> bool {
    let Ok(d) = chain_exec::tdh::HeldLists::new().insert_lists(item.cycle_day, lists.clone()) else {
        return false;
    };
    (d.wallet_root, d.wallet_count, d.changes_root, d.changes_count)
        == (item.wallet_root, item.wallet_count, item.changes_root, item.changes_count)
        && (d.pairs_root, d.pairs_count, d.actors_root, d.actors_count)
            == (item.pairs_root, item.pairs_count, item.actors_root, item.actors_count)
}

impl From<Opened<Peer>> for Open {
    /// What `Engine::open` gives, for `Core::new`.
    fn from(o: Opened<Peer>) -> Open {
        Open { saved: o.saved, blocks: o.blocks, refused: o.refused, left: outs(o.left) }
    }
}

/// A copy's header alone, after the Block's schema header: no body is
/// read, and nothing is checked.
fn header_of(bytes: &[u8]) -> Option<chain_tx::block::SignedBlockHeader> {
    let mut r = chain_tx::schema::Reader::new(bytes);
    if (r.u16().ok()?, r.u16().ok()?) != (chain_tx::block::SCHEMA_BLOCK, chain_block::codec::BLOCK_VERSION) {
        return None;
    }
    chain_tx::block::SignedBlockHeader::read(&mut r).ok()
}

impl<S: Store + Send> Chain for Engine<S, Peer> {
    type Store = S;
    type Finalization = Finalization;

    fn receive(
        &mut self,
        copy: BlockCopy,
        now_slot: u64,
        verdict: &mut dyn FnMut(Gossip),
    ) -> Result<Vec<Out>, ChainError> {
        let BlockCopy { bytes, from, received_ms } = copy;
        let mut give = |g: engine::Gossip| verdict(gossip(g));
        Ok(outs(Engine::receive(self, Copy { bytes, from, received_ms }, now_slot, &mut give)?))
    }

    fn keep(&mut self, root: &B32, now_slot: u64) -> Result<Vec<Out>, ChainError> {
        Ok(outs(Engine::keep(self, root, now_slot)?))
    }

    fn discard(&mut self, root: &B32) -> Vec<Out> {
        outs(Engine::discard(self, root))
    }

    fn slot_began(&mut self, now_slot: u64) -> Result<Vec<Out>, ChainError> {
        Ok(outs(Engine::slot_began(self, now_slot)?))
    }

    fn tdh_ready(&mut self) -> Result<Vec<Out>, ChainError> {
        Ok(outs(Engine::tdh_ready(self)?))
    }

    fn set_head(&mut self, root: &B32) -> Result<Moved, ChainError> {
        let engine::HeadMoved { moved, proven, .. } = Engine::set_head(self, root)?;
        let blocks = match moved {
            engine::tree::Moved::Stayed => 0,
            engine::tree::Moved::Forward { blocks } | engine::tree::Moved::Rebuilt { blocks } => blocks,
        };
        Ok(Moved { blocks, proven })
    }

    fn lists_key(&self, item: &chain_exec::daily::TdhDailyApply) -> B32 {
        engine::daily::lists_key(item)
    }

    fn lists_match(&self, item: &chain_exec::daily::TdhDailyApply, lists: &chain_exec::tdh::Lists) -> bool {
        lists_fit(item, lists)
    }

    fn trust_through(&mut self, slot: u64) {
        Engine::trust_through(self, slot);
    }

    fn trust_roots(&mut self, release: (u64, B32), roots: Vec<B32>) {
        Engine::trust_roots(self, release, roots);
    }

    fn trusted_release(&mut self, epoch: u64, root: B32) {
        Engine::trusted_release(self, epoch, root);
    }

    fn tdh_waiting(&self) -> Vec<super::snapshot::TdhHeld> {
        tdh_waiting(self)
    }

    fn lists_wait(&self) -> Option<engine::agree::ListsWait> {
        Engine::lists_wait(self)
    }

    fn own_result(&mut self, day: u32) -> Result<(Option<engine::agree::OwnResult>, Vec<Out>), ChainError> {
        let (r, o) = Engine::own_result(self, day)?;
        Ok((r, outs(o)))
    }

    fn own_result_on(
        &mut self,
        day: u32,
        passing: &chain_exec::daily::TdhDailyApply,
    ) -> Result<(Option<engine::agree::OwnResult>, Vec<Out>), ChainError> {
        let (r, o) = Engine::own_result_on(self, day, Some(passing))?;
        Ok((r, outs(o)))
    }

    fn want_lists(&mut self, item: &chain_exec::daily::TdhDailyApply, slot: u64) -> Vec<Out> {
        outs(Engine::want_lists(self, item, slot))
    }

    fn tdh_compared(&self) -> Vec<crate::engine::import::Compared> {
        Engine::tdh_compared(self)
    }

    fn arrival(&self, root: &B32) -> Option<(u64, u64, B32, u64)> {
        self.tree().get(root).map(|h| (h.header.slot, h.header.height, h.header.proposer_key_id, h.arrival_ms))
    }

    fn copy_maker(&mut self, bytes: &[u8], now_slot: u64) -> Option<CopyMaker> {
        let b = chain_block::codec::Block::decode(bytes).ok()?;
        let h = &b.header;
        // On the head, for the slot in progress, the step a judgment would
        // compute anyway, and on the head with no rebuild (stress M2).
        let on_head = h.parent_root == self.tree().head() && h.slot == now_slot;
        if on_head && self.steps().get(&h.parent_root, h.slot).is_none() {
            let step = self.at_head(|parent, inp| {
                (parent.slot < h.slot).then(|| chain_block::frame::slot_step(parent, h.slot, inp).ok()).flatten()
            });
            if let Ok(Some(step)) = step {
                self.steps_mut().put(h.parent_root, step);
            }
        }
        let step = self.steps().get(&h.parent_root, h.slot)?;
        let rank = step.maker(&h.proposer_key_id).map_or(0, |(_, r)| r);
        Some(CopyMaker { slot: h.slot, parent: h.parent_root, rank, proposer: step.proposer().key_id })
    }

    fn copy_header(&self, bytes: &[u8]) -> Option<CopyHeader> {
        let h = header_of(bytes)?;
        let root = chain_block::roots::block_root(&h);
        Some(CopyHeader { slot: h.slot, root, parent: h.parent_root, key: h.proposer_key_id })
    }

    fn copy_maker_ahead(&mut self, bytes: &[u8], now_slot: u64) -> Option<CopyMaker> {
        let h = header_of(bytes)?;
        // On the head, for the slot after the one in progress: the step the
        // copy's judgment at the slot's start computes anyway, once.
        let on_head = h.parent_root == self.tree().head() && h.slot == now_slot.saturating_add(1);
        if on_head && self.steps().get(&h.parent_root, h.slot).is_none() {
            let step = self.at_head(|parent, inp| {
                (parent.slot < h.slot).then(|| chain_block::frame::slot_step(parent, h.slot, inp).ok()).flatten()
            });
            if let Ok(Some(step)) = step {
                self.steps_mut().put(h.parent_root, step);
            }
        }
        let step = self.steps().get(&h.parent_root, h.slot)?;
        let rank = step.maker(&h.proposer_key_id).map_or(0, |(_, r)| r);
        Some(CopyMaker { slot: h.slot, parent: h.parent_root, rank, proposer: step.proposer().key_id })
    }

    fn holds_copy(&self, root: &B32, bytes: &[u8]) -> bool {
        self.pool().holds_bytes(root, bytes)
    }

    fn holds_maker(&self, slot: u64, key: &B32) -> bool {
        Engine::holds_maker(self, slot, key)
    }

    fn waits_maker(&self, slot: u64, key: &B32) -> bool {
        // Past the copy check with no verdict, waiting for this node's TDH
        // day: executed, in step 7's TDH wait (2.8), or held in the pool
        // after its copy check. A checked copy has its verdict; one waiting
        // for its parent or slot had no copy check. Neither counts (8.3).
        Engine::waits_maker(self, slot, key)
    }

    fn rank_of(&self, root: &B32) -> Option<u8> {
        self.tree().get(root).map(|h| h.applied.rank)
    }

    fn maker_blocks(&self, slot: u64, key: &B32) -> Vec<B32> {
        Engine::maker_blocks(self, slot, key)
    }

    fn finalize(&mut self, root: &B32) -> Result<Finalization, ChainError> {
        Ok(Engine::finalize(self, root)?)
    }

    fn committed(&self, f: &Finalization) -> usize {
        f.finalized.len()
    }

    fn finalized_root(&self) -> Option<B32> {
        Some(self.tree().base().root)
    }

    fn weights(&mut self, checkpoint: ChainCheckpoint) -> Result<Option<Roster>, ChainError> {
        Ok(Engine::weights(self, &checkpoint)?)
    }

    fn store(&self) -> &S {
        Engine::store(self)
    }

    fn store_mut(&mut self) -> &mut S {
        Engine::store_mut(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::tree::TreeError;
    use crate::store::StoreError;

    #[test]
    fn the_nodes_own_bugs_halt_with_their_code() {
        let halt = |e: EngineError| match ChainError::from(e) {
            ChainError::Halt { code, .. } => Some(code),
            _ => None,
        };
        let inv = chain_tx::codes::INVARIANT;
        assert_eq!(halt(EngineError::Halt { code: 0xF00A, why: "a system fault".into() }), Some(0xF00A));
        assert_eq!(halt(EngineError::Invariant("a broken invariant")), Some(inv));
        let state = chain_state::state::StateError::BadKey;
        assert_eq!(halt(EngineError::Tree(TreeError::State(state))), Some(inv));
        assert_eq!(halt(EngineError::Tree(TreeError::Unknown([1; 32]))), Some(inv));
        assert_eq!(halt(EngineError::Tree(TreeError::Held([1; 32]))), Some(inv));
        assert!(matches!(ChainError::from(EngineError::Store(StoreError::Locked)), ChainError::Store(_)));
    }
}

#[cfg(test)]
mod lists {
    use chain_exec::daily::TdhDailyApply;
    use chain_exec::tdh::{HeldLists, Lists};

    fn item_of(lists: &Lists) -> TdhDailyApply {
        let d = HeldLists::new().insert_lists(5, lists.clone()).unwrap();
        TdhDailyApply {
            cycle_day: 5,
            wallet_root: d.wallet_root,
            wallet_count: d.wallet_count,
            changes_root: d.changes_root,
            changes_count: d.changes_count,
            pairs_root: d.pairs_root,
            pairs_count: d.pairs_count,
            actors_root: d.actors_root,
            actors_count: d.actors_count,
            ..TdhDailyApply::default()
        }
    }

    use super::lists_fit as matches;

    #[test]
    fn lists_match_their_item_by_roots_and_counts() {
        let lists = Lists { changes: vec![[1; 20], [2; 20]], ..Lists::default() };
        let item = item_of(&lists);
        assert!(matches(&item, &lists));
        let fewer = Lists { changes: vec![[1; 20]], ..Lists::default() };
        assert!(!matches(&item, &fewer), "another change list");
        let unordered = Lists { changes: vec![[2; 20], [1; 20]], ..Lists::default() };
        assert!(!matches(&item, &unordered), "not ascending");
        assert!(!matches(&TdhDailyApply { changes_count: 3, ..item }, &lists), "another count");
    }
}
