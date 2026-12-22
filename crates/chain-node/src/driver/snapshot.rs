//! What the API reads (ENGINE.md 8): a snapshot the driver rebuilds after
//! each pass, immutable once made and shared as an `Arc`. A reader takes
//! the last one whole and never waits on a pass.

use chain_tx::hash::B32;

use super::chain::DropWhy;
use super::inbox::Peer;
use super::ports::Now;
use crate::sm::forkchoice::{Alert, ChainCheckpoint, Head};

/// How many of the latest alerts the snapshot keeps.
pub const ALERTS_KEPT: usize = 16;

/// How many of the latest refused blocks the snapshot keeps.
pub const REFUSALS_KEPT: usize = 16;
/// The new blocks the snapshot keeps for the log ([`Snapshot::arrivals`]).
pub const ARRIVALS_KEPT: usize = 64;

/// A block kept, as it arrived (`Snapshot::arrivals`): the log says each
/// once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arrival {
    /// Its number among the blocks kept since the engine started, from 1.
    pub seq: u64,
    pub slot: u64,
    pub height: u64,
    pub proposer: B32,
    /// When it arrived, after its slot's start (negative: before), ms.
    pub after_ms: i64,
    pub via: Via,
}

/// How a kept block came to this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Gossip, pushed by a peer.
    Gossip,
    /// Sync, asked of a peer.
    Sync,
    /// This node's own block.
    Own,
}

/// A block that waits for one of this node's TDH days (P61 2.8 step 7), or,
/// an old day ([`TdhHeld::old`]), for the day's lists fetched from the
/// chain: the node takes neither it nor any block built on it until it
/// holds the day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TdhHeld {
    pub slot: u64,
    pub root: B32,
    /// The block it is built on.
    pub parent: B32,
    /// Its proposer's keyId.
    pub proposer: B32,
    /// The TDH day it applies that this node doesn't hold.
    pub day: u32,
    /// The engine's head when the snapshot was made.
    pub head: B32,
    /// It is built on the head: the head's chain can't go on through it.
    pub on_head: bool,
    /// Blocks from at least `driver::join::BUILT_ON_KEYS` other keys wait on
    /// it, directly or through each other: the network went through it,
    /// wherever this node's own blocks take its head. Those copies are
    /// unjudged, so a peer can fake it; it only ever raises an alert.
    pub built_on: bool,
    /// Its item differs from the day this node worked out again: held, not
    /// waiting for a day this node lacks, so it holds nothing back.
    pub differs: bool,
    /// It is an old day (2.8 step 7): it waits for the day's lists, which
    /// this node fetches from the chain, not for a day this node works out.
    pub old: bool,
}

impl TdhHeld {
    /// Whether it can hold this node's chain back: built on the head, or
    /// built on by other validators. Any other waiting block hangs off a
    /// branch the chain left, and the chain goes on without it.
    pub fn counts(&self) -> bool {
        (self.on_head || self.built_on) && !self.differs
    }
}

/// The waiting block that holds the chain back, of `waiting` (by slot): the
/// lowest that other validators built on, else the lowest on the head. A
/// block built on comes first, so a block on the head that this node's own
/// blocks keep moving past can't hide one the network went through.
pub fn holding(waiting: &[TdhHeld]) -> Option<TdhHeld> {
    let counted = || waiting.iter().filter(|b| !b.differs);
    counted().find(|b| b.built_on).or_else(|| counted().find(|b| b.on_head)).copied()
}

/// A block the engine refused, for the log: invalid, a copy that failed
/// its check, or one dropped for a reason other than being held or judged
/// already ([`DropWhy::Duplicate`]) or at or below the finalized slot
/// ([`DropWhy::Finalized`]), which every node sees all the time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// Its number among the refusals since the engine started, from 1: the
    /// log takes those past the last it wrote.
    pub seq: u64,
    /// `None` for a copy whose bytes gave no root.
    pub root: Option<B32>,
    pub why: Refused,
}

/// Why a block was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Invalid, and marked so in the store; its sender loses score.
    Invalid { why: String, from: Peer },
    /// The copy failed the copy check: never recorded.
    BadCopy { from: Peer },
    /// Not taken.
    Dropped(DropWhy),
}

/// What the engine is doing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Run {
    /// Waiting for a trusted clock to start fork choice.
    #[default]
    Starting,
    Running,
    /// 2.7's age refused the restart: this computer was down too long, and
    /// the node needs a newer release first (`stopped`, `release_too_old`).
    TooOld {
        down_ms: u64,
        start_ms: Option<u64>,
        clock_ms: u64,
        bound_ms: u64,
    },
    /// Off after an error, until the validator starts again: the engine
    /// never restarts itself, since a crash loop would hide the cause
    /// (`off`, `error`). The daily path goes on.
    Off(Off),
}

impl Run {
    /// Whether the engine has ended: too old or off.
    pub fn ended(&self) -> bool {
        matches!(self, Run::TooOld { .. } | Run::Off(_))
    }
}

/// Why the engine is off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Off {
    pub cause: Cause,
    /// P61 9.3's code for a halt: `INVARIANT` (0xF001) for the node's own
    /// bug, a panic or an error from execution; `None` otherwise.
    pub code: Option<u16>,
    pub detail: String,
}

impl Off {
    /// Off for `cause`, with no code.
    pub fn new(cause: Cause, detail: impl Into<String>) -> Off {
        Off { cause, code: None, detail: detail.into() }
    }

    /// The node's own bug (P61 9.3): halted with `INVARIANT`.
    pub fn halt(cause: Cause, detail: impl Into<String>) -> Off {
        Off { cause, code: Some(chain_tx::codes::INVARIANT), detail: detail.into() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// A pass panicked: the node's own bug, halted with `INVARIANT`.
    Panic,
    /// Execution failed, the node's own bug (P61 9.3): halted with
    /// `INVARIANT`, stopped following and signing.
    Halt,
    /// A store write failed.
    Store,
    /// The engine stopped, or a call into it failed.
    Engine,
    /// Fork choice or the holding couldn't start from the store.
    Start,
    /// The validator is stopping.
    Shutdown,
}

/// What happened to blocks, votes and the rest since the engine started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Copies given to the engine.
    pub received: u64,
    /// Blocks the engine checked valid.
    pub checked: u64,
    /// Blocks fork choice added and the engine kept.
    pub kept: u64,
    /// Checked blocks fork choice refused.
    pub refused: u64,
    pub invalid: u64,
    pub bad_copies: u64,
    pub dropped: u64,
    /// Copies the engine held to judge later.
    pub waited: u64,
    /// Lists that failed their proof when the engine opened.
    pub refused_lists: u64,
    /// Blocks asked of sync by root.
    pub fetches: u64,
    /// Blocks to ask for by root, with no sync wired.
    pub unfetched: u64,
    /// Ignores the network was told to keep for no later copy: given for
    /// gossip copies the engine had no room for (`NetPort::unkeep`).
    pub unkept: u64,
    /// Copies the engine had no room for that said this node may be
    /// behind, each passed to sync (`SyncPort::behind`).
    pub behind: u64,
    /// Old days' lists to fetch, with no sync wired.
    pub unfetched_lists: u64,
    /// Requests only sync may make (the follow state, the release, lists)
    /// from another port, and releases refused.
    pub refused_requests: u64,
    /// Lists sync gave that weren't asked for or don't match their item.
    pub lists_refused: u64,
    /// Stored lists the engine found don't give their item's roots, and
    /// dropped.
    pub lists_dropped: u64,
    /// Gossip verdicts and penalties with no network wired to take them.
    pub lost_verdicts: u64,
    pub lost_penalties: u64,
    /// Vote pairs to fetch again, with no network wired.
    pub unfetched_bundles: u64,
    /// Double proposals found, and those with no mempool port to take them.
    pub double_proposals: u64,
    pub unpooled_doubles: u64,
    /// Votes the vote check gave fork choice.
    pub votes_checked: u64,
    /// Votes whose keys' latest votes moved: from blocks and the network.
    pub votes_applied: u64,
    /// Network votes that would have waited, with no room left.
    pub votes_waits_dropped: u64,
    /// Moves fork choice or the holding had none for.
    pub illegal: u64,
    /// Import outcomes for a port, dropped because it has no next call:
    /// an API command's.
    pub outcomes_unread: u64,
}

/// One inbox.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Queue {
    pub queued: usize,
    pub dropped: u64,
    pub open: bool,
}

/// The inboxes, in a pass's order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Queues {
    pub blocks: Queue,
    pub votes: Queue,
    pub sync: Queue,
    pub txs: Queue,
    pub api: Queue,
}

/// The extension points wired on this node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Wired {
    pub duties: bool,
    pub votes: bool,
    pub sync: bool,
    pub net: bool,
    pub txs: bool,
    pub index: bool,
    pub read: bool,
}

/// The engine after a pass.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub run: Run,
    /// Passes run since the start.
    pub passes: u64,
    pub now: Now,
    /// Fork choice's; `None` until it starts.
    pub head: Option<Head>,
    pub justified: Option<ChainCheckpoint>,
    pub finalized: Option<ChainCheckpoint>,
    /// Keys whose latest votes don't weigh (8.8's equivocators).
    pub equivocators: usize,
    pub held_bundles: usize,
    /// Network votes held to offer fork choice again.
    pub waiting_votes: usize,
    /// Held bundles a restart wants rechecked, for the evidence path.
    pub rechecks: usize,
    pub counts: Counts,
    pub queues: Queues,
    /// Whether this node follows the chain, as sync says.
    pub follows: super::ports::Follow,
    /// Whether the node wrote the chain signer's resume floor: no duty
    /// signs before.
    pub signer_floor: bool,
    /// The latest alerts, oldest first, at most [`ALERTS_KEPT`].
    pub alerts: Vec<Alert>,
    /// The latest move a machine had none for.
    pub last_illegal: Option<&'static str>,
    /// The last stored lists the engine dropped, by day and key.
    pub last_lists_dropped: Option<(u32, chain_tx::hash::B32)>,
    /// The block waiting for one of this node's TDH days that holds the
    /// chain back ([`holding`]); `None` while none does.
    pub tdh_held: Option<TdhHeld>,
    /// Every block waiting for one of this node's TDH days, by slot, on
    /// any branch: at most `engine::import::TDH_WAIT_MAX`.
    pub tdh_waiting: Vec<TdhHeld>,
    /// The latest step-7 comparisons of blocks' items with days this node
    /// worked out again, oldest first, numbered: the log says each once.
    pub tdh_compared: Vec<crate::engine::import::Compared>,
    /// The latest blocks refused, oldest first, at most [`REFUSALS_KEPT`].
    pub refusals: Vec<Refusal>,
    /// The latest blocks kept, oldest first, at most [`ARRIVALS_KEPT`].
    pub arrivals: Vec<Arrival>,
    pub wired: Wired,
}
