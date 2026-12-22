//! The calls the driver makes into the engine's tree and import, as agreed
//! with their builder (10-11 Nov) and as `engine::Engine` has them. A received block runs in two halves
//! around fork choice: `receive` checks it and writes nothing durable;
//! `keep` stores it, after the driver has written the `Saved` of the
//! block's fork choice event (8.8). The engine holds the checked blocks
//! and the copies that wait, by root, and judges what waited when a block
//! is kept, a slot begins or a TDH day is ready, so each call gives the
//! driver a list of [`Out`]s to work through.

use chain_tx::hash::B32;

use super::inbox::Peer;
use crate::sm::bundles::hold::Pair;
use crate::sm::forkchoice::{ChainCheckpoint, NewBlock, Roster, Saved};
use crate::store::{Store, StoreError};

/// A copy of a block for the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockCopy {
    pub bytes: Vec<u8>,
    pub from: Peer,
    pub received_ms: u64,
}

/// The gossip verdict on a copy (ENGINE.md 4, step 2): given once, Accept
/// before execution so the network forwards first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gossip {
    Accept,
    Reject,
    Ignore,
}

/// What a copy waits for, held by the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitFor {
    /// Its parent, which the engine asks peers for by root.
    Parent,
    /// Its slot to begin on the node's clock.
    Slot,
    /// This node's TDH day.
    Tdh(u64),
    /// The switch slot: a block below it that applies a TDH day.
    BeforeX(u64),
}

/// What became of a copy, or of one that waited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// Valid: for fork choice, then [`Chain::keep`] or [`Chain::discard`].
    /// Nothing of it is durable yet.
    Checked { root: B32, block: Box<NewBlock> },
    /// A checked block kept: its lists and the block in the store, the
    /// block in the tree.
    Kept { root: B32 },
    /// Invalid, and already marked so in the store; its sender loses score.
    Invalid { root: B32, why: String, from: Peer },
    /// A copy that failed the copy check: never recorded. The network had
    /// its Reject. `root` when its bytes gave one.
    BadCopy { root: Option<B32>, from: Peer },
    /// Held until it can be judged.
    Waiting { root: B32, wait: WaitFor },
    /// Not taken.
    Dropped { root: B32, why: DropWhy },
    /// A block to ask peers for by root: the parent of a copy that waits,
    /// `from` its sender, to ask first; `None` for this node's own copy.
    Fetch { root: B32, from: Option<Peer> },
    /// `from` sent a block the engine had no room for that claims a height
    /// past this node's head's next block, on a parent it doesn't hold:
    /// sync asks `from`'s status ([`super::ports::SyncPort::behind`]).
    Behind { from: Peer },
    /// Two blocks of one slot signed by its proposer (8.5's kind 2), for
    /// the mempool's pools to build a FAULTS item from.
    DoubleProposal(Box<DoubleProposal>),
    /// A block's TDH_DAILY_APPLY item waits for an old day's lists this
    /// node lacks (coordinator answer 12): sync fetches them, checks them,
    /// stores them under their key, and the engine judges the block again
    /// at `tdh_ready`.
    WantLists { day: u32, apply: Box<chain_exec::daily::TdhDailyApply>, apply_slot: u64 },
    /// Lists stored for day `day` under `key` don't give the roots and
    /// counts of the item that waits on them: the engine dropped them, so
    /// this node's own or fetched lists can take their place, and asks for
    /// them again (a `WantLists` follows).
    ListsRefused { day: u32, key: B32 },
}

/// Two blocks of one slot whose signatures verified under the slot's
/// proposer key, each header naming it; `first` has the lower root. The
/// engine gives each pair once, and again from a restart's replay; the
/// pools dedup by content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoubleProposal {
    pub slot: u64,
    pub key_id: B32,
    pub first: chain_block::codec::SignedBlockHeader,
    pub second: chain_block::codec::SignedBlockHeader,
}

/// What a copy's header says, read with no check ([`Chain::copy_header`]):
/// its slot, its root, its parent and the key its field 6 names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyHeader {
    pub slot: u64,
    pub root: B32,
    pub parent: B32,
    pub key: B32,
}

/// A copy's slot, parent and its maker's rank, with the slot's proposer's
/// key, as the kept slot step names them ([`Chain::copy_maker`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CopyMaker {
    pub slot: u64,
    pub parent: B32,
    /// 0 when field 6 names the slot's proposer, or no maker; 1 when it
    /// names the slot's backup.
    pub rank: u8,
    pub proposer: B32,
}

/// Why a copy is dropped with no verdict on its root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DropWhy {
    /// The engine holds or judged the root already, or it waits.
    Duplicate,
    /// Its parent is marked invalid.
    ParentInvalid,
    /// Its parent is a block the engine knows but doesn't hold above the
    /// finalized one.
    ParentNotHeld,
    /// A bound is full, and this copy goes first.
    Full,
    /// Another copy took its place.
    Evicted,
    /// At or below the finalized slot.
    Finalized,
    /// Its header names a rule version not in force here, or it stands on
    /// such a block: this release's verdict, its sender not charged.
    NotInForce,
    /// Its judgment stopped for an input this node lacks: no verdict, its
    /// sender not charged, and a later copy judged again.
    Unjudged,
    /// Off the release chain a store behind the release's checkpoint
    /// walked, in the run before fork choice takes that release (8.8's
    /// reason 6): refused as fork choice's reason 6 refuses, what descends
    /// from it can't be added either, and sync charges the peer that
    /// served it.
    OffRelease,
}

/// What the engine's open gives the driver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Open {
    /// Fork choice's last write, merged; `None` on the first start.
    pub saved: Option<Saved>,
    /// The finalized block and every held block above it, each with its
    /// checkpoints and votes.
    pub blocks: Vec<NewBlock>,
    /// Lists that failed their proof at load, by day and root.
    pub refused: Vec<(u32, B32)>,
    /// What the replay left, such as a block still waiting for its TDH day:
    /// the driver works through them once fork choice starts.
    pub left: Vec<Out>,
}

/// What a head change gives the driver for the bundles' holding.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Moved {
    /// The blocks the head state moved along, forward or rebuilt.
    pub blocks: usize,
    /// The vote pairs whose kind-1 item is in a block of the new head's
    /// chain: their records go (6.5's holding). Empty until P61 move 2
    /// brings FAULTS to the engine.
    pub proven: Vec<Pair>,
}

/// The engine's errors, which turn it off.
#[derive(Debug)]
pub enum ChainError {
    Store(StoreError),
    /// The node's own bug (P61 9.3): an error from execution, or a broken
    /// invariant of the engine's. It halts the node as a system fault does,
    /// with the engine's code (`INVARIANT`, 0xF001, for these), and is never
    /// a block's refusal.
    Halt {
        code: u16,
        why: String,
    },
    Engine(String),
}

impl From<StoreError> for ChainError {
    fn from(e: StoreError) -> ChainError {
        ChainError::Store(e)
    }
}

impl core::fmt::Display for ChainError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ChainError::Store(e) => write!(f, "the store: {e}"),
            ChainError::Halt { code, why } => write!(f, "halted (0x{code:04X}): {why}"),
            ChainError::Engine(why) => f.write_str(why),
        }
    }
}

/// The engine's tree and import, as the driver calls them. Every call is
/// on the driver's thread.
pub trait Chain: Send {
    type Store: Store;
    /// What a finalization did: the blocks committed, pruned, the days
    /// sealed, the lists dropped and the copies let go, for the index.
    type Finalization;

    /// A copy, through the slot step, the copy check and execution. The
    /// verdict goes to `verdict` once. The first Out other than a double
    /// proposal, a lists wish or lists refused is the copy's own; those
    /// after it follow
    /// from it: the copies that waited on it, a fetch of its parent.
    fn receive(
        &mut self,
        copy: BlockCopy,
        now_slot: u64,
        verdict: &mut dyn FnMut(Gossip),
    ) -> Result<Vec<Out>, ChainError>;

    /// Keeps a checked block: its lists, then its record and bytes, then
    /// the tree. The driver calls it only after the `Saved` of the block's
    /// fork choice event is written. Gives the Outs of the copies that
    /// waited on it.
    fn keep(&mut self, root: &B32, now_slot: u64) -> Result<Vec<Out>, ChainError>;

    /// Lets go a checked block that fork choice refused, and the copies
    /// that waited on it.
    fn discard(&mut self, root: &B32) -> Vec<Out>;

    /// Judges the copies held for a slot that has begun.
    fn slot_began(&mut self, now_slot: u64) -> Result<Vec<Out>, ChainError>;

    /// Judges the blocks that waited for a TDH day this node has computed
    /// since. A block it checks waits for its keep like any other.
    fn tdh_ready(&mut self) -> Result<Vec<Out>, ChainError>;

    /// The key an old day's lists for `item` are stored under
    /// (`Store::put_tdh`).
    fn lists_key(&self, item: &chain_exec::daily::TdhDailyApply) -> B32;

    /// Whether `lists` are the lists `item` commits to, by their roots and
    /// counts: the engine's rule, which the driver applies before it stores
    /// lists sync fetched.
    fn lists_match(&self, item: &chain_exec::daily::TdhDailyApply, lists: &chain_exec::tdh::Lists) -> bool;

    /// Blocks at or below `slot`, the release checkpoint's, are old days
    /// (2.8 step 7): each takes its TDH item as carried, against lists the
    /// store holds.
    fn trust_through(&mut self, slot: u64);

    /// The blocks `roots`, a release chain a store behind its checkpoint
    /// walked, are old days (2.8 step 7) by root: fork choice takes that
    /// release only at a restart (8.8), so the slot alone can't say; and
    /// until then the engine refuses what reason 6 would. `release` is the
    /// checkpoint block, its slot and root.
    fn trust_roots(&mut self, release: (u64, B32), roots: Vec<B32>);

    /// The release checkpoint `(epoch, root)` whose chain the engine was
    /// just told to trust ([`Chain::trust_through`], [`Chain::trust_roots`]):
    /// the daily side learns which days come as old days. Nothing by
    /// default.
    fn trusted_release(&mut self, epoch: u64, root: B32) {
        let _ = (epoch, root);
    }

    /// Rule version 5's list wait on the head (`engine::agree::ListsWait`,
    /// design 2.4 step 6): a block this node can't execute for want of a
    /// TDH day's lists waits on its head. While it is `Some` the node
    /// neither votes nor proposes, and TDH_LISTS_WAIT is raised once its
    /// `since_ms` is 10 minutes past. `None` from a chain that has none.
    fn lists_wait(&self) -> Option<crate::engine::agree::ListsWait> {
        None
    }

    /// This node's own result for TDH day `day`, for the signer
    /// (`engine::agree::OwnResult`): `Some` once the day is derived against
    /// the chain's applied day before it on the head, its lists served.
    /// The Outs (a lists wish) go to the work queue like any.
    fn own_result(&mut self, day: u32) -> Result<(Option<crate::engine::agree::OwnResult>, Vec<Out>), ChainError> {
        let _ = day;
        Ok((None, Vec::new()))
    }

    /// [`Chain::own_result`] derived against `passing`, the day before as
    /// it passes the bar in this round on the head, not yet applied (its
    /// item from the pool, by root): "applied on its head, or passing there
    /// in this round" (design 2.3).
    fn own_result_on(
        &mut self,
        day: u32,
        passing: &chain_exec::daily::TdhDailyApply,
    ) -> Result<(Option<crate::engine::agree::OwnResult>, Vec<Out>), ChainError> {
        let _ = (day, passing);
        Ok((None, Vec::new()))
    }

    /// Asks peers for `item`'s lists ahead of its apply (design 2.4 step
    /// 6's prefetch, once its root's tally passes a third of the bar),
    /// unless they are held or asked for; `slot` the head's. The Outs go to
    /// the work queue.
    fn want_lists(&mut self, item: &chain_exec::daily::TdhDailyApply, slot: u64) -> Vec<Out> {
        let _ = (item, slot);
        Vec::new()
    }

    /// Every block waiting for one of this node's TDH days, by slot, on
    /// any branch, for the snapshot: whether it is built on the head, and
    /// whether other validators built on it. Empty from a chain that holds
    /// no such wait.
    fn tdh_waiting(&self) -> Vec<super::snapshot::TdhHeld> {
        Vec::new()
    }

    /// A block the chain holds: its slot, height, proposer key and when it
    /// arrived (ms); `None` for one it doesn't hold.
    fn arrival(&self, root: &B32) -> Option<(u64, u64, B32, u64)> {
        let _ = root;
        None
    }

    /// The latest step-7 comparisons with days worked out again, for the
    /// snapshot. None from a chain that keeps none.
    fn tdh_compared(&self) -> Vec<crate::engine::import::Compared> {
        Vec::new()
    }

    /// A copy's slot, parent and makers as the slot step kept for its
    /// parent and slot names them (P61 8.2): for a copy of the slot in
    /// progress, `now_slot`, on the head, the step is computed and kept
    /// when none is, as judging the copy would; `None` for any other copy
    /// with no kept step, or bytes that don't decode. The driver orders
    /// and holds a backup's copies by it; it judges nothing.
    fn copy_maker(&mut self, _bytes: &[u8], _now_slot: u64) -> Option<CopyMaker> {
        None
    }

    /// A copy's slot, root and field 6's key as its header gives them, with
    /// no check: what the driver needs to time a copy's gossip verdict and
    /// to name it in its arrival log. `None` for bytes that don't decode,
    /// or an engine that doesn't say.
    fn copy_header(&self, _bytes: &[u8]) -> Option<CopyHeader> {
        None
    }

    /// [`Chain::copy_maker`] for a copy of the slot after `now_slot` whose
    /// parent is the head: its maker as the slot step on the head names it,
    /// the step computed and kept when none is, once for a head and slot, as
    /// the copy's judgment at the slot's start would. `None` for any other
    /// copy with no kept step, or bytes that don't decode. The driver gives
    /// the copies of the slot's proposer on the head the first places for a
    /// verdict that waits for its slot; it judges nothing.
    fn copy_maker_ahead(&mut self, _bytes: &[u8], _now_slot: u64) -> Option<CopyMaker> {
        None
    }

    /// Whether the engine holds this very copy of `root`, these bytes, to
    /// judge later (2.8's buffer: waiting for its slot or its parent).
    fn holds_copy(&self, _root: &B32, _bytes: &[u8]) -> bool {
        false
    }

    /// Whether a copy of a block of `slot` whose field 6 is `key` passed
    /// the copy check: in the tree, checked, or waiting for the TDH day.
    /// No duty reads it since the reference (8.2's backup duty reads
    /// `Engine::maker_blocks`, the same blocks [`Chain::maker_blocks`]
    /// gives); the tests do.
    fn holds_maker(&self, _slot: u64, _key: &B32) -> bool {
        false
    }

    /// Whether a copy of a block of `slot` whose field 6 is `key` passed
    /// the copy check and has no verdict yet, waiting for this node's TDH
    /// day: executed, in step 7's TDH wait (2.8), or held in the pool after
    /// its copy check (P61 8.3's voter). A checked copy has its verdict, and
    /// one waiting for its parent or slot had no copy check and is none.
    fn waits_maker(&self, _slot: u64, _key: &B32) -> bool {
        false
    }

    /// The rank of block `root` the tree holds (P61 8.2): 0 a proposer's,
    /// 1 a backup's; `None` for a block it doesn't hold.
    fn rank_of(&self, _root: &B32) -> Option<u8> {
        None
    }

    /// The valid blocks of `slot` the tree holds on any branch whose field
    /// 6 is `key`, two from a double proposal: what drops a held early
    /// backup copy at its floor (2.8) and the block 8.3's voter names after
    /// its wait, both read here; 8.2's backup duty
    /// reads the same blocks from the engine, `Engine::maker_blocks`.
    fn maker_blocks(&self, _slot: u64, _key: &B32) -> Vec<B32> {
        Vec::new()
    }

    /// Fork choice's head moved: rebuilds the head's state along it.
    fn set_head(&mut self, root: &B32) -> Result<Moved, ChainError>;

    /// Fork choice moved `finalized` to the checkpoint whose block is
    /// `root`: commits the newly finalized blocks' diffs in order, prunes,
    /// seals days and drops lists.
    fn finalize(&mut self, root: &B32) -> Result<Self::Finalization, ChainError>;

    /// How many blocks finalization `f` committed, for the pass's times
    /// (`super::ports::PassTimes`). 0 from a chain that doesn't say.
    fn committed(&self, f: &Self::Finalization) -> usize {
        let _ = f;
        0
    }

    /// The engine's finalized block, its tree's base, which a restart's
    /// catch-up compares with fork choice's finalized checkpoint
    /// (`super::core::Core`'s start). `None` from a chain that doesn't say:
    /// no catch-up.
    fn finalized_root(&self) -> Option<B32> {
        None
    }

    /// The roster of a checkpoint's state, for fork choice's
    /// `NeedWeights`; `None` while the engine can't give it yet. It may run
    /// slot processing to the checkpoint epoch's first slot.
    fn weights(&mut self, checkpoint: ChainCheckpoint) -> Result<Option<Roster>, ChainError>;

    fn store(&self) -> &Self::Store;

    /// For the driver's own writes only: fork choice's `Saved`, the
    /// holding's file and the bundles' bytes.
    fn store_mut(&mut self) -> &mut Self::Store;
}
