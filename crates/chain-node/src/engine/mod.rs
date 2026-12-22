//! The chain engine's core (ENGINE.md 3 and 4): the block tree above the
//! finalized block, with the head's state, and a block's way in.
//!
//! [`Engine`] owns the store, the tree and the TDH lists execution reads,
//! and judges each copy a peer sends ([`Engine::receive`]) as ENGINE.md 4
//! and 10 give it:
//! 1. The copy check's first three steps (`copy::match_bytes`). A root the
//!    engine holds or judged already goes no further.
//! 2. A block whose slot hasn't begun on this node's clock, or whose
//!    parent the engine doesn't hold, waits in a bounded pool (2.8's
//!    buffer, [`import::Pool`]); for a missing parent the engine asks
//!    peers for it by root ([`Out::Fetch`]). A parent the engine knows but
//!    doesn't hold above the finalized block, or holds as invalid, drops
//!    the copy before any slot processing.
//! 3. Slot processing on the parent, one step per (parent, slot), kept
//!    ([`import::Steps`]) and reused for every copy of the slot, then the
//!    copy check's step 4 (`check_copy`). A bad copy never marks its root.
//!    A copy that passes is forwarded ([`Gossip::Accept`]) before it is
//!    executed.
//! 4. `execute` on that step. Under rule versions 1 to 4, 2.8's step 7
//!    follows: each TDH_DAILY_APPLY item must equal this node's own day
//!    ([`daily::Daily`]), and the block waits until the node has computed
//!    it, with its execution kept. Under rule version 5 a day applies by
//!    attestation, which execution judges: no step 7, and a block that
//!    can't run for want of a day's lists waits in the list wait while they
//!    are fetched ([`agree`]).
//! 5. The verdict is kept by root. An invalid block is marked in the store
//!    at once. A valid one goes out with its facts for fork choice
//!    ([`Out::Checked`]) and nothing durable written: fork choice's write
//!    for its event must be durable no later than the block (8.8). The
//!    driver steps fork choice, writes that, then keeps the block
//!    ([`Engine::keep`]): its fix lists and its TDH day's lists go to the
//!    store, then the block, then the tree, and the copies that waited on
//!    it are judged in turn.
//!
//! Fork choice moves the head ([`Engine::set_head`]); the engine never
//! moves it on its own. Each time the head moves, and at a start, the
//! engine holds the BLS points it keeps to the head's set
//! ([`NodeBls::sync_points`], 8.1's `points::sync_head`), never because a
//! block merely executed. When fork choice moves `finalized`, the engine
//! commits, prunes, seals and drops lists ([`Engine::finalize`]); when it
//! asks for a checkpoint's roster, the engine gives it
//! ([`Engine::weights`]). A start is the first from the anchor or a restart
//! on the store ([`Engine::open`]). Later pieces fill the slot step cache
//! ahead of a block (8.1's precompute and the gap advance,
//! [`import::Steps::put`]) and fetch the old TDH days sync needs.

pub mod agree;
pub mod ahead;
pub mod daily;
pub mod finalize;
pub mod history;
pub mod import;
pub mod lists;
pub mod restart;
pub mod tree;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_block::anchor::Anchor;
use chain_block::codec::SignedBlockHeader;
use chain_block::copy::BadCopy;
use chain_block::frame::Invalid;
use chain_exec::consensus::auth::VerifiedGenesis;
use chain_exec::consensus::points;
use chain_exec::consensus::slot::Committed;
use chain_exec::consensus::{Bls, RosterLists};
use chain_exec::tdh::HeldLists;
use chain_exec::ExecError;
use chain_state::state::{Diff, StateView};
use chain_tx::codes::Reject;
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;

use crate::sm::forkchoice::NewBlock;
use crate::store::{AnchorRecord, BlockRecord, Known, Store, StoreError};
use daily::Daily;
use import::{Pool, Ready, Steps, TdhWait};
use lists::Rosters;
use tree::{fork_state, Base, Moved, Tree, TreeError};

/// The gossip verdict on a copy (ENGINE.md 4 step 2): Accept once the copy
/// check passes, which forwards it, Reject for a bad copy, Ignore
/// otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gossip {
    Accept,
    Reject,
    Ignore,
}

/// Why a block is invalid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// 2.8's copy step 4 slot rule or validity steps 1 to 6.
    Block(Invalid),
    /// 2.8's step 7: its TDH_DAILY_APPLY item for `day` is not this node's
    /// own day.
    Tdh { day: u32 },
}

impl Why {
    /// P61's code and detail, where it gives one. Step 7 gives none.
    pub fn reject(&self) -> Option<Reject> {
        match self {
            Why::Block(i) => i.reject(),
            Why::Tdh { .. } => None,
        }
    }
}

/// What a block waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// Its parent, by root.
    Parent(B32),
    /// Its slot to begin on this node's clock.
    Slot(u64),
    /// This node's own TDH day (2.8 step 7).
    Tdh(u32),
    /// The switch slot (`crate::tdh_from`), at or after which this release
    /// takes a block that applies a TDH day: one below it waits, unrun,
    /// until finality lets it go.
    BeforeX(u64),
    /// Rule version 5's list wait (design 2.4, step 6): the lists of TDH
    /// day `.0`, kept under item key `.1`, that its parent's state reads
    /// and this node lacks. Not this node's own day, and no verdict: it
    /// runs once the lists are fetched ([`agree`]).
    Lists(u32, B32),
}

/// Why a copy is dropped with no verdict on its root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// The engine holds or judged the root already, or it waits.
    Duplicate,
    /// Its parent is marked invalid.
    ParentInvalid,
    /// Its parent is a block the engine knows but doesn't hold above the
    /// finalized one: at or below it, off its chain, or discarded.
    ParentNotHeld,
    /// The pool or the TDH wait is full, and this copy goes first.
    Full,
    /// Another copy took its place in the pool or the TDH wait.
    Evicted,
    /// At or below the finalized block's slot, or left behind by a
    /// finalization: no such block can be held as valid.
    Finalized,
    /// Its header names a rule version other than the one in force at its
    /// slot here, or it stands on such a block ([`Lineage`]): this
    /// release's verdict under its own schedule, not the chain's (P61
    /// 3.3). The network may be on rules this release lacks, so its sender
    /// is neither rejected nor charged: an old node keeps the peers whose
    /// votes 8.7 counts, and the peers keep it.
    NotInForce,
    /// Its judgment stopped for an input this node lacks
    /// (`ExecError::Input`), other than a TDH day it applies: no verdict,
    /// so its root stays unmarked and its sender isn't charged. A later
    /// copy is judged again.
    Unjudged,
    /// Off the release chain a store behind the release's checkpoint walked,
    /// in the run its fork choice holds that release only at the next start
    /// (8.8's reason 6 in the engine, [`Engine::off_release`]): before the
    /// release block's slot, a block not on the walked chain; at or after
    /// it, one that doesn't descend from the release block. The release
    /// vouches against it. The engine charges no one; sync charges the peer
    /// that served it, as for fork choice's own reason-6 refusal
    /// (`Imported::Refused`).
    OffRelease,
}

/// What became of a copy, or of a block that waited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out<P> {
    /// Valid by 2.8, with its facts for fork choice; nothing durable is
    /// written yet. The engine holds it until the driver keeps it
    /// ([`Engine::keep`]), once fork choice's write for its event is
    /// durable, or discards it ([`Engine::discard`]).
    Checked {
        root: B32,
        block: Box<NewBlock>,
    },
    /// A checked block kept: its lists and the block in the store, the
    /// block in the tree.
    Kept {
        root: B32,
    },
    /// Marked invalid; `from` sent it.
    Invalid {
        root: B32,
        why: Why,
        from: P,
    },
    /// A bad copy (2.8's copy check): dropped, its root never marked;
    /// `root` when its bytes matched one.
    BadCopy {
        root: Option<B32>,
        why: BadCopy,
        from: P,
    },
    Waiting {
        root: B32,
        wait: Wait,
    },
    Dropped {
        root: B32,
        why: Dropped,
    },
    /// Two blocks of one slot whose signatures verified under the slot's
    /// proposer key `key_id`, which each header's field 6 names: 8.5's
    /// kind 2, the pool's to build a FAULTS item from. `first` has the
    /// lower root. Neither block's verdict changes for it.
    DoubleProposal {
        slot: u64,
        key_id: B32,
        first: Box<SignedBlockHeader>,
        second: Box<SignedBlockHeader>,
    },
    /// Ask peers for this block by root: the parent of a waiting copy,
    /// whose sender `from` is the first to ask.
    /// A copy from `from` the pool had no room for claims a height past
    /// the head's next block, at most a slot ahead, on a parent this node
    /// doesn't know: this node may be behind, and sync asks `from`'s
    /// status. The copy is unjudged; sync bounds how often a peer is asked.
    Behind {
        from: P,
    },
    Fetch {
        root: B32,
        from: P,
    },
    /// Fetch TDH day `day`'s lists from peers: a block at or below the
    /// trusted slot ([`Engine::trust_through`]) applies `item` at `slot`,
    /// an old day 2.8 step 7 takes as carried, and the store doesn't keep
    /// its lists. The lists, checked against the item's roots and counts,
    /// go to the store under `daily::lists_key(item)`; then
    /// [`Engine::tdh_ready`] judges the block. Once a day, and once more
    /// each time lists stored for the day are refused
    /// ([`Out::ListsRefused`]).
    WantLists {
        day: u32,
        item: Box<chain_exec::daily::TdhDailyApply>,
        slot: u64,
    },
    /// The store kept lists for TDH day `day` under `key`, a block's item's
    /// key, that don't give that item's roots and counts: they are dropped,
    /// so that this node's own lists or fetched ones can take their place.
    ListsRefused {
        day: u32,
        key: B32,
    },
}

/// How the head moved, and what its chain proves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadMoved {
    pub moved: Moved,
    /// Each kind-1 FAULTS item's vote pair on the head's chain above the
    /// finalized block, by voteDigest, the lower first.
    pub proven: Vec<(B32, B32)>,
    /// The kept points' sync over the new head; `None` when the head
    /// stayed, its set the same.
    pub synced: Option<points::Synced>,
}

/// The BLS checks the engine runs (chain-exec's [`Bls`]), and the points a
/// node keeps for them: a key's point is kept while a roster of the head's
/// kept days carries the key or a live ForeignKey names it (8.1, 8.3, 8.5;
/// `chain_exec::consensus::points`).
pub trait NodeBls: Bls {
    /// Holds the kept points to the set of the head whose post-state is
    /// `head`, at `slot` (`points::sync_head`), and lets go of the keys the
    /// notices queued (`Bls::keep_roster`, `Bls::keep_foreign`). The engine
    /// calls it at a start and each time the head moves. A BLS that decodes
    /// on every call keeps no point and does nothing.
    fn sync_points(
        &self,
        head: &dyn StateView,
        rosters: &dyn RosterLists,
        sched: &Schedule,
        slot: u64,
    ) -> Result<points::Synced, ExecError> {
        let _ = (head, rosters, sched, slot);
        Ok(points::Synced::default())
    }
}

/// The test chain's BLS (`chain_block::testing`) decodes on every call and
/// keeps no point.
#[cfg(feature = "test-chain")]
impl NodeBls for chain_block::testing::Keyed {}

/// Why the engine can't go on: its store failed, a broken invariant, or a
/// halt.
#[derive(Debug)]
pub enum EngineError {
    Store(StoreError),
    Tree(TreeError),
    /// A broken invariant outside a block's judgment.
    Invariant(&'static str),
    /// chain-exec returned an error where a verdict was due: a state no
    /// rule reaches. P61 9.3: the node has a fault of its own and halts as
    /// on a system fault, with `code` 0xF001 (`codes::INVARIANT`) and the
    /// error's text. The block is never marked, nothing of it is written,
    /// and the driver turns the engine off with the reason. An input this
    /// node lacks (`ExecError::Input`) in a block's judgment is no halt:
    /// the copy waits or is let go, unmarked (`import`'s `unjudged`).
    Halt {
        code: u16,
        why: String,
    },
}

impl EngineError {
    /// The halt for chain-exec's error `e`.
    pub fn halt(e: &ExecError) -> EngineError {
        EngineError::Halt { code: chain_tx::codes::INVARIANT, why: e.to_string() }
    }
}

impl From<StoreError> for EngineError {
    fn from(e: StoreError) -> EngineError {
        EngineError::Store(e)
    }
}

impl From<TreeError> for EngineError {
    fn from(e: TreeError) -> EngineError {
        EngineError::Tree(e)
    }
}

impl core::fmt::Display for EngineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            EngineError::Store(e) => write!(f, "{e}"),
            EngineError::Tree(e) => write!(f, "{e}"),
            EngineError::Invariant(why) => write!(f, "the chain engine: {why}"),
            EngineError::Halt { code, why } => write!(f, "the chain engine halts (0x{code:04X}): {why}"),
        }
    }
}

impl std::error::Error for EngineError {}

/// The chain engine's core, over a store `S`, with peers named by `P`.
pub struct Engine<S: Store, P> {
    store: S,
    sched: Schedule,
    network_id: B32,
    /// The start check's outcome on this release's genesis files
    /// (`Anchor::start`, 8.1), kept for the engine's life: AUTH's checks 4
    /// and 5 take its registry domain, slot processing its genesis seats.
    start: VerifiedGenesis,
    bls: Arc<dyn NodeBls + Send + Sync>,
    daily: Arc<dyn Daily + Send + Sync>,
    tree: Tree,
    /// The kept points' last sync.
    synced: points::Synced,
    /// The TDH lists execution reads, of each day a block applied.
    tdh: HeldLists,
    /// The lists of the last day a block's own execution read beside
    /// `tdh` ([`ahead::WithDay`]), by day and lists key, until a block that
    /// applies it is kept.
    ahead: Option<(u32, B32, std::sync::Arc<HeldLists>)>,
    /// The switch slot ([`crate::tdh_from`]): a block below it that carries
    /// a TDH item waits, unrun ([`Wait::BeforeX`]).
    tdh_from: u64,
    /// The roots this run marked invalid at 2.8 step 7, by day, with the
    /// key of this node's own day they were judged against: once that day
    /// changes (the backfill replaced a wrong one), they are judged again.
    tdh_marks: BTreeMap<u32, (B32, Vec<B32>)>,
    /// The latest slot the engine was told began (`receive`, `slot_began`):
    /// the slot the copies [`Self::tdh_ready`] wakes run at.
    now_slot: u64,
    pool: Pool<P>,
    /// The roots of copies on the head's chain the pool had no room for,
    /// refused or evicted, and of copies on those ([`import::LetGo`]).
    let_go: import::LetGo<P>,
    steps: Steps,
    tdh_wait: TdhWait<P>,
    /// The copies the pool holds for a TDH day after their copy check
    /// passed (`import`'s `unjudged`), by (root, bytes' hash) as the pool
    /// keys them: copies past the copy check with no verdict (8.3's
    /// voter). Pruned to the pool's copies at each insert.
    tdh_checked: std::collections::BTreeSet<(B32, B32)>,
    /// Checked blocks waiting for the driver to keep them.
    checked: BTreeMap<B32, Ready<P>>,
    /// The blocks whose signature verified, by (slot, proposer key), above
    /// the finalized slot: what a double proposal is found by.
    proposals: BTreeMap<(u64, B32), Vec<(B32, SignedBlockHeader)>>,
    /// Blocks at or below this slot are old days (2.8 step 7).
    trusted: u64,
    /// So are these blocks: a release chain walked by a store behind its
    /// checkpoint, whose fork choice takes the release only at a restart
    /// ([`Engine::trust_roots`]).
    trusted_roots: std::collections::BTreeSet<B32>,
    /// Roots trusted since [`Engine::tdh_ready`] last looked: copies held
    /// for a day before then ask for its lists there.
    trust_grew: bool,
    /// The release block, its slot and root, whose chain [`Engine::trust_roots`]
    /// trusts while fork choice holds no release: 8.8's reason 6 in the
    /// engine for that run ([`Engine::off_release`]).
    release_floor: Option<(u64, B32)>,
    /// The old days whose lists the store couldn't give, said once each
    /// (`finalize`'s hand-off of the chain's days).
    lists_missing_said: std::collections::BTreeSet<(u32, B32)>,
    /// The blocks the tree held at or after the release block's slot when
    /// [`Engine::trust_roots`] set the floor that don't descend from the
    /// release block: a branch a store held at a TDH day built on its own
    /// head. A block on one is off the release ([`Engine::off_release`]).
    off_branch: std::collections::BTreeSet<B32>,
    /// The old days whose lists were asked for since lists for them were
    /// last refused.
    wanted: std::collections::BTreeSet<u32>,
    /// The latest step-7 comparisons with days worked out again, for the
    /// log ([`import::Compared`]).
    compared: import::ComparedLog,
    /// Blocks known invalid by their header alone, never marked in the
    /// store ([`Lineage`]).
    lineage: Lineage,
    /// The lists of the days a block applied under rule version 5 that this
    /// node asked for ([`Out::WantLists`]), by (day, item key), with the
    /// item: once a day and key, again after lists for it are refused.
    live_wanted: BTreeMap<(u32, B32), chain_exec::daily::TdhDailyApply>,
    /// The (day, key) whose list wait was said in the log, once each.
    lists_said: std::collections::BTreeSet<(u32, B32)>,
    /// This node's own days found derived on the head chain's applied day
    /// before them, by day: (own item key, applied N - 1 item key).
    own_checked: BTreeMap<u32, (B32, Option<B32>)>,
    /// Where each UTC day's membership is kept for the daily TDH, read at
    /// the commit of the day's first block ([`crate::membership`]); `None`
    /// keeps none.
    membership: Option<crate::membership::Keeper>,
    /// When each (day, item key) of `live_wanted` was last asked for, by
    /// the start of the slot the engine was in (Unix ms), with the applying
    /// block's slot: while a block waits for its lists the ask goes again
    /// every [`agree::LISTS_RESEND_MS`].
    lists_asked: BTreeMap<(u32, B32), (u64, u64)>,
}

/// At most this many roots in [`Lineage`]: about five and a half days of
/// blocks at rule version 1's 30-second slots, far more than 8.7's window,
/// which spans two epochs.
pub const LINEAGE_MAX: usize = 16_384;

/// The blocks this node knows are invalid and keeps no record of: those
/// dropped for a parent it judged invalid or that is itself here, and those
/// whose header names a rule version other than the one in force at their
/// slot (P61 3.3: the copy check's step 2 for a version its schedule
/// doesn't carry, step 4 failing on such a header, or execution's header
/// field 2). A rule version's verdict is this release's, so it is never
/// written: once the node updates to a release with the entry, it holds
/// those blocks valid. The root binds the header, so no relay can put a
/// valid block here. 8.7's stop reads it ([`Engine::not_valid`]), and a
/// copy on such a parent is dropped as one on a marked parent is. In
/// memory, the latest [`LINEAGE_MAX`].
#[derive(Clone, Debug, Default)]
pub struct Lineage {
    /// Each root, and whether it is a rule version's verdict (not in
    /// force here, its sender not charged) or invalid on other grounds.
    set: BTreeMap<B32, bool>,
    order: std::collections::VecDeque<B32>,
}

impl Lineage {
    /// `root`, `not_in_force` when the verdict is a rule version's (its
    /// header's, or its parent's such) rather than a block's own fault.
    pub(crate) fn insert(&mut self, root: B32, not_in_force: bool) {
        if self.set.insert(root, not_in_force).is_none() {
            self.order.push_back(root);
            while self.order.len() > LINEAGE_MAX {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }

    pub fn contains(&self, root: &B32) -> bool {
        self.set.contains_key(root)
    }

    /// Takes out every verdict but a rule version's: all are judged again,
    /// a block on a parent let go among them.
    pub(crate) fn keep_not_in_force(&mut self) {
        self.set.retain(|_, not_in_force| *not_in_force);
        let set = &self.set;
        self.order.retain(|r| set.contains_key(r));
    }

    /// Whether `root` is here for a rule version's verdict.
    pub fn not_in_force(&self, root: &B32) -> bool {
        self.set.get(root).copied().unwrap_or(false)
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

/// Why this node doesn't hold a block as valid, in P61 3.3's sense: what
/// 8.7's stop counts, each a reason the block's root binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotValid {
    /// Judged invalid and marked in the store, with P61's code where it
    /// gives one.
    Invalid(Option<Reject>),
    /// Known invalid by its header ([`Lineage`]): on a parent judged
    /// invalid, or naming a rule version not in force at its slot.
    Header,
    /// Held because its slot, `slot`, hasn't begun on this node's clock.
    Ahead { slot: u64 },
}

impl<S: Store, P: Clone + Ord + core::fmt::Debug> Engine<S, P> {
    /// An engine on a new store, from the anchor this node built from its
    /// release's genesis files (`anchor::build_pinned`) on schedule
    /// `sched`: the anchor's record, its roster list and its block go to
    /// the store, then its whole state as the first finalized commit. The
    /// engine keeps the anchor's start check (`Anchor::start`) for its
    /// life. A store that holds an anchor already is refused; its engine
    /// starts by a restart.
    pub fn from_anchor(
        mut store: S,
        anchor: &Anchor,
        sched: Schedule,
        bls: Arc<dyn NodeBls + Send + Sync>,
        daily: Arc<dyn Daily + Send + Sync>,
    ) -> Result<Engine<S, P>, EngineError> {
        if store.anchor().is_some() {
            return Err(EngineError::Invariant("a store that holds an anchor starts by a restart"));
        }
        let network_id = sched.rules_at(0).ok_or(EngineError::Invariant("a schedule with no entry 0"))?.network_id;
        if network_id != anchor.header.network_id {
            return Err(EngineError::Invariant("an anchor of another network than the schedule's"));
        }
        store.put_anchor(AnchorRecord {
            chain_activation_id: anchor.chain_activation_id,
            root: anchor.root,
            genesis_files_root: anchor.genesis_files_root,
        })?;
        let r = &anchor.roster;
        store.put_roster(r.day, &r.record.roster_root, &r.entries)?;
        let record = BlockRecord {
            root: anchor.root,
            parent: anchor.header.parent_root,
            slot: 0,
            height: 0,
            day: day_of(&sched, 0)?,
            beside: anchor.beside.clone(),
        };
        store.put_block(&record, &anchor.block().encode())?;
        let entries = anchor.state.entries().map_err(|_| EngineError::Invariant("the anchor's state doesn't list"))?;
        let whole: Diff = entries.into_iter().map(|(k, v)| (k, Some(v))).collect();
        store.commit_finalized(&anchor.root, 0, &whole)?;
        let base = Base {
            root: anchor.root,
            slot: 0,
            height: 0,
            beside: anchor.beside.clone(),
            state: fork_state(&anchor.state),
        };
        let tdh_from = crate::tdh_from::switch_slot(&network_id, &sched);
        let mut e = Engine {
            store,
            sched,
            network_id,
            start: anchor.start.clone(),
            bls,
            daily,
            tree: Tree::new(base),
            synced: points::Synced::default(),
            tdh: HeldLists::new(),
            ahead: None,
            tdh_from,
            tdh_marks: BTreeMap::new(),
            now_slot: 0,
            pool: Pool::new(),
            let_go: Default::default(),
            steps: Steps::new(),
            tdh_wait: TdhWait::new(),
            tdh_checked: Default::default(),
            checked: BTreeMap::new(),
            proposals: BTreeMap::new(),
            trusted: 0,
            trusted_roots: Default::default(),
            trust_grew: false,
            release_floor: None,
            off_branch: Default::default(),
            lists_missing_said: Default::default(),
            wanted: Default::default(),
            compared: Default::default(),
            lineage: Lineage::default(),
            live_wanted: BTreeMap::new(),
            lists_said: Default::default(),
            own_checked: BTreeMap::new(),
            membership: None,
            lists_asked: BTreeMap::new(),
        };
        e.sync_points()?;
        Ok(e)
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// The store, the engine let go: what a restart opens again.
    pub fn into_store(self) -> S {
        self.store
    }

    /// The store, for the driver's own writes: fork choice's `Saved` and
    /// the bundles' files. The engine's blocks, lists and finalized state
    /// are the engine's to write.
    pub fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    pub fn sched(&self) -> &Schedule {
        &self.sched
    }

    /// The start check's outcome this engine runs under (`Anchor::start`):
    /// the registry domain and the genesis seats execution reads.
    pub fn start(&self) -> &VerifiedGenesis {
        &self.start
    }

    /// The BLS checks execution reads, for a caller that judges against
    /// the head (the mempool's shell).
    pub fn bls(&self) -> &(dyn Bls + Send + Sync) {
        &*self.bls
    }

    /// The TDH lists execution reads.
    pub fn tdh(&self) -> &HeldLists {
        &self.tdh
    }

    /// The switch slot this engine takes TDH days from ([`crate::tdh_from`]).
    pub fn tdh_from(&self) -> u64 {
        self.tdh_from
    }

    /// Sets the switch slot: a devnet's own, or a test's.
    pub fn set_tdh_from(&mut self, slot: u64) {
        self.tdh_from = slot;
    }

    /// Keeps each UTC day's membership with `keeper` from the next
    /// finalization on ([`crate::membership`]): the daily TDH's source on the
    /// days after the identity switch.
    pub fn keep_membership(&mut self, keeper: crate::membership::Keeper) {
        keeper.restore_grants(&self.store, &self.sched, self.tree.base().slot);
        keeper.grants.finalized(self.store.finalized_state(), self.sched.rules_at(self.tree.base().slot));
        self.membership = Some(keeper);
    }

    /// The pool of blocks waiting for a parent or their slot.
    pub fn pool(&self) -> &Pool<P> {
        &self.pool
    }

    /// The slot steps kept per (parent, slot).
    pub fn steps(&self) -> &Steps {
        &self.steps
    }

    /// The slot step cache, for the work that fills it ahead of a block.
    pub fn steps_mut(&mut self) -> &mut Steps {
        &mut self.steps
    }

    /// The blocks waiting for this node's TDH day.
    pub fn tdh_wait(&self) -> &TdhWait<P> {
        &self.tdh_wait
    }

    /// The valid blocks of `slot` whose field 6 is `key`, in the tree on
    /// any branch (P61 8.2: what silences the backup
    /// duty, and drops a held early backup copy at its floor, 2.8; 8.3's
    /// voter names the larger root of two).
    pub fn maker_blocks(&self, slot: u64, key: &B32) -> Vec<B32> {
        self.tree
            .blocks()
            .filter(|b| b.header.slot == slot && b.header.proposer_key_id == *key)
            .map(|b| b.record.root)
            .collect()
    }

    /// Whether a copy of a block of `slot` whose field 6 is `key` passed the
    /// copy check here, its verdict valid or still to come (no duty reads
    /// it since draft A; the tests and notes do):
    /// held in the tree on any branch, checked and waiting for fork
    /// choice's write, or waiting for this node's TDH day, executed in step
    /// 7's TDH wait (2.8) or held in the pool after its copy check
    /// ([`Wait::Tdh`]). A copy in the pool waiting for its parent or its
    /// slot has not.
    pub fn holds_maker(&self, slot: u64, key: &B32) -> bool {
        let is = |h: &chain_block::codec::SignedBlockHeader| h.slot == slot && h.proposer_key_id == *key;
        self.tree.blocks().any(|b| is(&b.header))
            || self.checked.values().any(|r| is(&r.e.p.m.block().header))
            || self.waits_maker(slot, key)
    }

    /// Whether a copy of a block of `slot` whose field 6 is `key` passed the
    /// copy check here and has no verdict yet (8.3's voter): waiting for
    /// this node's TDH day, executed in step 7's TDH wait (2.8) or held in
    /// the pool after its copy check ([`Wait::Tdh`]). A checked copy has its
    /// verdict, and one in the pool waiting for its parent or slot had no
    /// copy check.
    pub fn waits_maker(&self, slot: u64, key: &B32) -> bool {
        self.tdh_wait.holds_maker(slot, key) || self.pool.holds_checked_tdh(slot, key, &self.tdh_checked)
    }

    /// The blocks known invalid by their header alone.
    pub fn lineage(&self) -> &Lineage {
        &self.lineage
    }

    /// Why this node doesn't hold the block of `root` as valid, in P61
    /// 3.3's sense, which 8.7's stop counts: judged invalid, known invalid
    /// by its header, or waiting for its slot. `None` for a root it holds,
    /// waits on for anything else, or doesn't know: a block a peer never
    /// sent is no reason to stop.
    pub fn not_valid(&self, root: &B32) -> Option<NotValid> {
        // An older release's verdict for the rule version alone counts
        // only once this release has judged the block again (Lineage).
        if let Some(Known::Invalid(r)) =
            self.store.known(root).filter(|k| !matches!(k, Known::Invalid(r) if r.judged_again()))
        {
            return Some(NotValid::Invalid(r.reject));
        }
        if self.lineage.contains(root) {
            return Some(NotValid::Header);
        }
        match self.pool.wait_of(root) {
            Some(Wait::Slot(slot)) => Some(NotValid::Ahead { slot }),
            _ => None,
        }
    }

    /// Moves the head to `root`, a block the tree holds: fork choice's
    /// head. Gives how it moved, the vote pairs the FAULTS of the new
    /// head's chain above the finalized block prove, for the bundles'
    /// holding to let go of, and the kept points' sync over the new head.
    pub fn set_head(&mut self, root: &B32) -> Result<HeadMoved, EngineError> {
        let moved = self.tree.set_head(root)?;
        let synced = match moved {
            Moved::Stayed => None,
            _ => Some(self.sync_points()?),
        };
        Ok(HeadMoved { moved, proven: self.tree.head_proven(), synced })
    }

    /// The kept points' last sync: at the start, or when the head last
    /// moved.
    pub fn synced(&self) -> points::Synced {
        self.synced
    }

    /// Holds the kept points to the head's set (`NodeBls::sync_points`),
    /// over the head's post-state and the roster lists its Roster records
    /// name. An error of the sync is a fault of this node's own: a halt.
    pub(crate) fn sync_points(&mut self) -> Result<points::Synced, EngineError> {
        let head = self.tree.head();
        let slot = match self.tree.get(&head) {
            Some(h) => h.record.slot,
            None if head == self.tree.base().root => self.tree.base().slot,
            None => return Err(EngineError::Invariant("a head the tree doesn't hold")),
        };
        let store = Rosters(&self.store);
        let state = self.tree.head_state();
        let lists = Committed::new(state, &store);
        let synced = self.bls.sync_points(state, &lists, &self.sched, slot).map_err(|e| EngineError::halt(&e))?;
        self.synced = synced;
        Ok(synced)
    }

    /// Takes the blocks at or below `slot` as old days under 2.8 step 7:
    /// at or below a finalized checkpoint this node trusts, the release
    /// checkpoint's block, which sync gives. Such a block's
    /// TDH_DAILY_APPLY item is taken as carried, its day's lists read from
    /// the store, or fetched ([`Out::WantLists`]).
    pub fn trust_through(&mut self, slot: u64) {
        self.trusted = self.trusted.max(slot);
    }

    /// Takes the blocks `roots` as old days under 2.8 step 7: the release
    /// chain (2.7, hook 9) as sync walked it, the checkpoint's block and
    /// its ancestors, for a store that held blocks before the walk ended.
    /// Its fork choice takes the release only at a restart (8.8), so until
    /// then only the release chain's own blocks are old days, by root:
    /// another block before the checkpoint's slot is not added, nor one
    /// after it that doesn't descend from the checkpoint's block
    /// ([`Engine::off_release`]), as fork choice's reason 6 would refuse
    /// them. `release` is the checkpoint block, its slot and root. Copies
    /// already held for a day of this node's own go again at the next
    /// [`Engine::tdh_ready`], so an old day's lists are asked for.
    pub fn trust_roots(&mut self, release: (u64, B32), roots: impl IntoIterator<Item = B32>) {
        let before = self.trusted_roots.len();
        self.trusted_roots.extend(roots);
        self.trusted_roots.insert(release.1);
        self.trust_grew |= self.trusted_roots.len() > before;
        if self.release_floor.is_none_or(|(slot, _)| release.0 > slot) {
            self.release_floor = Some(release);
            self.off_branch = self.branches_off(release);
        }
    }

    /// The tree's blocks at or after `release`'s slot that don't descend
    /// from its block, walked through their parents: one at its slot other
    /// than it, and one whose ancestor there is another block or a block
    /// before it.
    ///
    /// Each block's answer is kept as it is found, so a branch is walked
    /// once, not once a block.
    fn branches_off(&self, (r_slot, r_root): (u64, B32)) -> std::collections::BTreeSet<B32> {
        // Whether each block after the release block's slot descends from it.
        let mut on: BTreeMap<B32, bool> = BTreeMap::new();
        for h in self.tree.blocks() {
            let (root, slot) = (h.record.root, h.record.slot);
            if slot < r_slot || root == r_root || on.contains_key(&root) {
                continue;
            }
            let mut path = vec![root];
            let mut at = h.record.parent;
            let found = loop {
                if at == r_root {
                    break true;
                }
                if let Some(known) = on.get(&at) {
                    break *known;
                }
                match self.tree.get(&at) {
                    Some(p) if p.record.slot > r_slot => {
                        path.push(at);
                        at = p.record.parent;
                    }
                    _ => break false,
                }
            };
            on.extend(path.into_iter().map(|r| (r, found)));
        }
        on.into_iter().filter(|(_, descends)| !descends).map(|(r, _)| r).collect()
    }

    /// Whether 8.8's reason 6 refuses the block `root` at `slot` on `parent`
    /// in a run whose fork choice holds no release ([`Engine::trust_roots`]):
    /// before the release block's slot, a block off the release chain; at
    /// or after it, one whose held parent is neither the release block nor
    /// a block after its slot that descends from it (each admitted while
    /// the floor holds does; those held before it that don't are
    /// [`Engine::branches_off`]). A parent not held yet leaves the copy to
    /// wait for it, judged here again once it is. Nothing once the
    /// finalized block is at or past that slot, where reason 5 refuses all
    /// of them.
    pub(crate) fn off_release(&self, root: &B32, slot: u64, parent: &B32) -> bool {
        let Some((r_slot, r_root)) = self.release_floor else { return false };
        if self.tree.base().slot >= r_slot || *root == r_root {
            return false;
        }
        if slot < r_slot {
            return !self.trusted_roots.contains(root);
        }
        *parent != r_root
            && (self.off_branch.contains(parent) || self.tree.slot_of(parent).is_some_and(|s| s <= r_slot))
    }

    /// The release checkpoint `(epoch, root)` whose chain this engine now
    /// trusts, by its slot ([`Engine::trust_through`]) or by root
    /// ([`Engine::trust_roots`]): said to the daily side
    /// ([`Daily::trusted_release`]), which knows which TDH days that
    /// release's blocks apply.
    pub fn trusted_release(&mut self, epoch: u64, root: B32) {
        self.daily.trusted_release(epoch, &root);
    }

    /// Whether the block `root` at `slot` is an old day (2.8 step 7): at
    /// or below the trusted slot, or one of the trusted roots.
    pub(crate) fn old_at(&self, root: &B32, slot: u64) -> bool {
        slot <= self.trusted || self.trusted_roots.contains(root)
    }
}

/// The UTC day of `slot`'s start.
pub(crate) fn day_of(sched: &Schedule, slot: u64) -> Result<u32, EngineError> {
    let ms = sched.slot_start_ms(slot).ok_or(EngineError::Invariant("a slot past the rule schedule"))?;
    u32::try_from(ms / DAY_MS).map_err(|_| EngineError::Invariant("a day past 2^32"))
}
