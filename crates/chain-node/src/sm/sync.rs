//! Sync (the lane's PLAN 1.6, ENGINE.md 7) as a pure state machine: which
//! blocks this node asks its peers for, from whom, and what it does with
//! the answers. The engine imports the blocks; this machine only fetches
//! them and judges the peers that serve them.
//!
//! Three parts:
//! - **The release chain** (CHAIN-SPEC 2.7 and 8.8, hook 9). Before any
//!   block, the node fetches the release checkpoint's block by root, then
//!   its ancestors back to the anchor, and hands their roots to fork choice
//!   ([`Effect::ReleaseChain`]). A store that holds blocks, behind the
//!   checkpoint, walks only down to the first block at or below its
//!   finalized block's slot: 8.8 reads nothing below finalized, whose
//!   blocks reason 5 refuses, and catch-up would fetch the rest of the walk
//!   anyway. It asks only peers whose status finalized
//!   the release's epoch or a later one. Each answer must link: the block
//!   asked by root, or a range whose top block is the parent wanted and
//!   whose blocks are each the next one's parent. A range with no block
//!   falls back to the parent by root. Nothing is imported until the chain
//!   is whole. Then the walk's own blocks go to the engine from the anchor
//!   up, the lowest [`Cfg::walk_keep_bytes`] of them, so catch-up fetches
//!   them only past that. A catch-up block before the release block's slot
//!   that isn't on the release chain is a wrong answer.
//! - **Parent fetch** (2.8). A root the engine lacks ([`Event::Want`]): the
//!   parent of a block it holds, asked of that block's sender first, or a
//!   root that verified votes name. A block whose parent the engine doesn't
//!   hold can also be held here ([`Event::Orphan`]) while its parent is
//!   asked, its sender first. When the parent is held, the blocks waiting
//!   on it go to the engine in slot order; a fetched parent whose own
//!   parent is missing is held in turn. A want that [`Cfg::want_tries`]
//!   peers didn't give, or older than [`Cfg::want_ms`], is given up: what
//!   waits on it is dropped ([`Effect::GaveUp`]) and each sender is charged
//!   once, since it sent a block whose parent no peer gave. A block more
//!   than [`Cfg::orphan_reach`] slots past the head isn't held: catch-up
//!   brings it.
//! - **Catch-up** (3.5's `chain-blocks`). The node compares each peer's
//!   chain-status with its own, and fetches ([`Sync::fetching`]) while a
//!   peer claims blocks it lacks: a head more than [`Cfg::follow_slots`]
//!   past this node's, or a later finalized epoch whose block the peer
//!   gave by root and this node doesn't hold yet. It asks slot ranges from
//!   past its finalized block, at most a range below its head (so a
//!   non-finalizing chain isn't fetched from genesis); while a peer it
//!   fetches from claims a later finalized checkpoint this node doesn't
//!   hold, from right past its finalized block, starting again from there
//!   once for each later epoch claimed (a node cut off long enough builds
//!   its own blocks up to the clock, more than a range above where its
//!   chain parted from the network's),
//!   [`Cfg::batch_slots`] slots a request, at most [`Cfg::max_batches`]
//!   ranges at once and one range request outstanding a peer. A range goes
//!   to a peer that claims a head at or past its start and the finalized
//!   checkpoint the most peers ahead claim, counting the outbound peers
//!   alone when one of them is ahead, so the ranges come from one chain up
//!   to that checkpoint. The node hands the ranges to the engine in slot
//!   order, one at a time. A wrong answer charges the peer, rests it for
//!   [`Cfg::rest_ms`] and moves the range to another peer:
//!   - more than 64 blocks or 1 MiB, a block outside the range, or blocks
//!     that don't link one to the next;
//!   - a block the engine finds invalid, or a bad copy;
//!   - a chain that doesn't link to the finalized block. A range whose
//!     first block's parent the engine doesn't hold steps back: the same
//!     peer is asked by range for the 8 slots below it, then 16, doubling
//!     up to [`Cfg::batch_slots`], toward the finalized block, and the
//!     range waits with its blocks to go in after them. An honest peer
//!     holds its own chain down to the finalized block, where it must link:
//!     there, and only there, a chain that doesn't link is charged. At most
//!     [`MAX_STEPS`] steps back hold blocks at once; past them the ranges
//!     above drop theirs and wait, each asked again of its peer once it is
//!     the lowest. No request asks more than [`Cfg::batch_slots`] slots, as
//!     the bridge refuses more.
//!
//!   Blocks that link are progress however short: a home cuts its answer
//!   at what it writes in 45 s, so the rest of the range, up to the peer's
//!   claimed head, is asked again. A range with no block from a peer whose
//!   claimed head is inside it makes that head unproven for `rest_ms`, as
//!   does one that reaches its claimed head's slot with another block; a
//!   later status with a head below that range trusts it again. An empty
//!   range from a peer claiming a head past it is asked of another peer
//!   that claims so too, unless the first has served blocks lately.
//!
//!   Two more claims are fetched, never paused for: a head at or below
//!   this node's, within `follow_slots`, on another branch (the shell says
//!   whether the head block is held, with its status and, by
//!   [`Event::Held`], once any path brings it later); and the block a want
//!   chain reached past this node's orphan bounds, from the peer that gave
//!   it, for `claim_ms`. Fork choice weighs what they bring.
//!
//! **Duties pause for sync only in four cases** (DESIGN-sync-claims 3,
//! [`Sync::catching_up`]):
//! 1. until the release chain is whole;
//! 2. at start, when the first status from a trusted peer (accepted, not
//!    resting, not unproven) claims a head more than `follow_slots` ahead:
//!    until a range is in, or [`Cfg::grace_slots`] of the clock's slots,
//!    once a process; follow adds its own wait for that first status, at
//!    most the longer of 60 s and four slots;
//! 3. while catch-up moves the head and gains: a block a peer served, by
//!    range or by root, added now ([`Outcome::Held`], not
//!    [`Outcome::Known`]), moved the head forward in the last
//!    `grace_slots` clock slots; that peer, not unproven, still claims a
//!    head more than `follow_slots` past it; and the lag to that head
//!    shrank over the last `grace_slots`. So a node catching up signs
//!    nothing until its head is within `follow_slots` of the head the peer
//!    serving it claims, however far apart its answers come within the
//!    window. A node that can't catch up, behind a peer slower than the
//!    chain, signs on its head. The window counts the clock's slots, not
//!    milliseconds, as gate (4)'s does: a devnet's fast clock gave the
//!    chain's 120 s under a real second, and a node joining from a
//!    checkpoint voted between answers on a head 13 slots behind its
//!    peers' (the R4 devnet of 15 Nov). It counts slot starts, so it lasts
//!    about `grace_slots` slots, three to four of them by where in its
//!    slot the head moved; and the trusted clock's slots: while the clock
//!    isn't trusted the slot stands still, and so do the windows (nothing
//!    signs then anyway), until the clock is back.
//! 4. while far behind and closing the gap: its head more than a range
//!    ([`Cfg::batch_slots`]) behind the clock, a trusted peer claiming a
//!    head more than a range past it, and its lag to the clock now
//!    [`FAR_MIN_GAIN`] slots shorter than at its longest in the last
//!    [`FAR_STALL_SLOTS`], its last move within them. Its duties then would
//!    be on an old head, a fork of its own, and it will catch up. This
//!    case on its own: a node fed smoothly by a peer no faster than the
//!    chain, drip-fed, or told of a head no one serves isn't closing the
//!    gap and signs on its head; case 3 still holds a catch-up whose
//!    answers move the head toward the serving peer's within `grace_slots`
//!    of each other, a little faster than the clock too (fed
//!    in chunks of `FAR_MIN_GAIN` slots or more, it pauses for up to
//!    `FAR_STALL_SLOTS` after each); one whose head hasn't moved forward
//!    for `FAR_STALL_SLOTS` signs again; a node a few blocks behind, as an
//!    update's restart leaves it, pauses nothing.
//!    A crawl is told from a drip once its gap has closed by `FAR_MIN_GAIN`;
//!    a range landing closes it at once. A pause lasts at most about
//!    `FAR_STALL_SLOTS / FAR_MIN_GAIN` slots for each slot of the lag (a
//!    crawl just above that pace: 2,700 behind, some 6,750 slots); a real
//!    catch-up's hundreds of blocks a second close it far sooner. The
//!    bounds count the clock's slots at the chain thread's passes, so a
//!    starved thread stretches them. Once the head is within a range of the
//!    clock gate (4) ends, and case 3's `grace_slots` covers the last
//!    range: while its answers come within `grace_slots` of each other and
//!    close the gap, the node signs nothing until it is within
//!    `follow_slots` of the head the serving peer claims.
//!
//! No claim alone pauses anything, since only blocks fork choice took do.
//! A liar can't make case 3: it needs real blocks this node lacks. Signing
//! on any head is safe (the chain signer refuses a second proposal, a
//! double vote and a surround vote), so the gate only saves waste, and it
//! leans to signing.
//!
//! **Claims only order fetches.** Roots that verified votes name come
//! first, then proven peers' claims (a peer whose blocks the engine added
//! in the last hour, see [`SERVED_MS`]), then outbound peers', then
//! inbound peers'.
//!
//! **The ranges' scheduler.** One range is in flight a peer. A peer whose
//! head this node holds, at or below its own head, is asked no range: its
//! chain up to there is this node's, so a level head on another branch is
//! fetched from the peers that claim it. Each free
//! range goes at once to the idle peer that fits it first in that order,
//! then in bytes a second: the bytes of its blocks the engine added now
//! over its answer's time, halved toward each new answer, so blocks this
//! node held earn nothing. A peer measured at under one part in
//! [`SLOW_SHARE`] of the best rate among the peers that fit gets no range
//! while that one fits; a peer never measured gets ranges to be measured,
//! until one of them fails; a peer whose answers added nothing is
//! measured at nothing. The range that blocks import, out twice the
//! median time of the recent answers whose blocks were added (with none
//! yet, [`HEDGE_MIN_MS`]), since it was first asked (at least
//! HEDGE_MIN_MS), is asked of the best idle peer that may be asked too;
//! if the first ask's answer comes first, the hedge stays out as the
//! range's alternate. One of catch-up's ranges that steps back is asked of
//! the best idle other peer, each peer once a range (a step back's own
//! range is never asked of another). Such a second ask's answer is taken only when it links: its
//! first block goes to the engine alone, and only held lets it fill the
//! range (a hedge's, the first ask's answer then dropped) or replace the
//! range waiting on its steps back, and drop them (an alternate's);
//! otherwise the range is as it was, and the slow or stepping peer isn't
//! charged. A peer charged
//! for a chain that doesn't link has its other ranges that wait to go in
//! asked again, and its steps back dropped, the range they served
//! starting again.
//!
//! A later finalized claim this node doesn't hold,
//! from a peer whose head isn't ahead, is asked of its own peer by root,
//! one root at a time, chosen in the first tier by the seed's rotation and
//! not from the last window's peer while another's claim is due:
//! - no block, or an invalid one: the peer is charged and rested, and its
//!   claim of that root marked false for [`Cfg::mark_ms`];
//! - a block held proves it;
//! - a block whose parent isn't held opens the root's window: it is held
//!   while its parents are asked, and ranges are fetched toward it, for
//!   [`Cfg::claim_ms`] from when it was given, from the last block held
//!   toward it, or from the last range answer whose blocks link below it.
//!   When no peer gave its parent and its own peer answered without it,
//!   that peer is rested and its claim marked. A window that runs out of
//!   time judges no one: a timeout is no failure. After a window closes
//!   with its root not held, no window opens for another root for four
//!   `claim_ms`.
//!
//! A peer is judged on its own answers only, never on another's: nothing
//! is kept against a root itself, a want given up charges only a sender
//! that answered without it, and a claim is false when the chain its own
//! peer served passed it without its root (charged, rested and marked). A status is refused,
//! and its peer charged, when its finalized epoch is later than two epochs
//! before the epoch of the clock's next slot: no checkpoint finalizes
//! sooner (8.8's realized checkpoints). A mark ends after `mark_ms`, or
//! when its root is held; the peer may then be asked again.
//!
//! **Peers.** The shell names only peers it can ask (a session-host peer,
//! never an onion-host one) with [`Event::Up`]. Each keeps at most one
//! status request, one range request and one by-root request open, within
//! what p2p's chain host allows (2 chain-blocks and 1 chain-status). Picks
//! are deterministic: the eligible peers of the first tier in order,
//! rotated by [`Cfg::seed`] and a count of picks. A want goes to its sender
//! first whatever its tier. A failed or timed-out request costs no score;
//! [`Cfg::fails_to_rest`] of one kind in a row rest the peer. A refused one
//! is no failure: a node whose chain is still opening (a restart's replay)
//! refuses every request, and resting it for [`Cfg::rest_ms`] left a
//! validator whose only peers are its two sentries with none to ask once
//! both restarted. A refusal only skips the peer for [`Cfg::status_ms`],
//! one status interval, and leaves its count of failures. A rest, and
//! an unproven head, outlive a reconnect (the last [`Cfg::max_peers`] such
//! peers are kept). An answer this node had no room for is asked again of
//! the same peer.
//!
//! **The shell's contract.** Every block in an [`Effect::Import`] gets an
//! [`Event::Outcome`], in the order handed over; a block handed over twice
//! gets two. A range or walk handed over with outcomes still missing after
//! [`Cfg::request_ms`] is handed over again from its first block with
//! none, so one lost outcome stalls nothing. The release walk's ranges are
//! halved after an answer that links and stops short of the parent wanted,
//! as a slow home's cut answer does, uncharged.
//!
//! **What is held, at most** (each a [`Cfg`] field):
//! - [`Cfg::max_peers`] peers, each with three open requests;
//! - [`Cfg::max_orphans`] blocks waiting for a parent,
//!   [`Cfg::max_orphans_per_peer`] from one peer, each at most
//!   [`Cfg::max_block_bytes`] (16,384): 1 MiB at the defaults;
//! - [`Cfg::max_wants`] roots asked by root, [`Cfg::max_vote_wants`] of them
//!   with no sender and [`Cfg::max_wants_per_sender`] for one sender's
//!   blocks, so one peer's junk can't fill the wants an honest block's
//!   parent needs;
//! - [`Cfg::max_batches`] ranges and [`MAX_STEPS`] steps back, each at
//!   most 64 blocks and 1 MiB: 20 MiB at the defaults;
//! - the release chain's roots, one a slot up to the release block's slot,
//!   at most [`Cfg::max_chain`], and the walk's lowest blocks, at most
//!   [`Cfg::walk_keep_bytes`].
//!
//! Pure: time is an input, maps are ordered and every pick is a stated
//! rotation, so one sequence of events always gives the same effects. An
//! event the machine can't take is reported ([`Effect::Illegal`]) and
//! changes nothing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chain_tx::hash::B32;

use super::follow;

mod check;

pub use check::{check_range, check_roots, check_status};

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "sync";

/// Blocks one chain-blocks answer holds at most (CHAIN-SPEC 3.5).
pub const MAX_ANSWER_BLOCKS: usize = 64;

/// The bytes of those blocks, all together (CHAIN-SPEC 3.5).
pub const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// The bounds and the timing. [`Cfg::default`] is the lane's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    /// Peers tracked at most; an [`Event::Up`] past it is ignored.
    pub max_peers: usize,
    /// Blocks held waiting for their parent, at most.
    pub max_orphans: usize,
    /// The same from one peer (2.8's buffer gives 8 a peer).
    pub max_orphans_per_peer: usize,
    /// A block's bytes at most: P61 3.2's `blockMaxBytes`.
    pub max_block_bytes: usize,
    /// A block more than this many slots past the head isn't held for its
    /// parent: catch-up brings it.
    pub orphan_reach: u64,
    /// A block held for its parent longer than this is dropped.
    pub orphan_ms: u64,
    /// Roots asked by root at most.
    pub max_wants: usize,
    /// Of those, the roots with no sender, as verified votes name them.
    pub max_vote_wants: usize,
    /// Of those, the roots whose waiting block one peer sent: past it a
    /// new want for that sender's block is not taken.
    pub max_wants_per_sender: usize,
    /// A peer's status is asked again for an [`Event::Behind`] at most this
    /// often.
    pub behind_ms: u64,
    /// A want is given up after this many peers didn't give it.
    pub want_tries: usize,
    /// Or after this long.
    pub want_ms: u64,
    /// Slots one range request asks for, and the most blocks a range is
    /// linked back by root.
    pub batch_slots: u64,
    /// Ranges asked or waiting to be imported, at most.
    pub max_batches: usize,
    /// A request with no answer this long has failed, and blocks handed
    /// over this long with outcomes missing are handed over again. p2p
    /// ends a chain request after 60 s; this is the machine's own backstop.
    pub request_ms: u64,
    /// A peer's status is asked again after this long while catching up.
    pub status_ms: u64,
    /// And after this long while following.
    pub status_idle_ms: u64,
    /// A peer that gave a wrong answer or a false claim, or failed too
    /// often, isn't asked, nor its claims counted, for this long.
    pub rest_ms: u64,
    /// Failed requests in a row that rest a peer.
    pub fails_to_rest: u32,
    /// The node follows while no peer's head is more than this many slots
    /// past its own (ENGINE.md 7).
    pub follow_slots: u64,
    /// When every eligible peer was tried for a step, the node tries them
    /// again after this long.
    pub retry_ms: u64,
    /// The release chain's roots at most.
    pub max_chain: usize,
    /// The walk's lowest blocks kept for the engine, at most this many
    /// bytes; catch-up fetches the rest.
    pub walk_keep_bytes: usize,
    /// A finality-only claim's window: the blocks toward its root are
    /// fetched for this long from when its block was given, or from the
    /// last block held toward it.
    pub claim_ms: u64,
    /// A claim a peer's own answers showed false is marked this long: its
    /// claims aren't fetched while it still makes it.
    pub mark_ms: u64,
    /// The start's pause for a first status claiming a head ahead, at
    /// most; and how long an import that moved the head keeps duties
    /// paused while its peer claims a head further ahead: in the trusted
    /// clock's slots, so a devnet's fast clock gives it as many slots as
    /// the chain's (four, about 120 s of 30 s slots, by slot starts).
    pub grace_slots: u64,
    /// The rotation's start: the shell gives each node its own.
    pub seed: u64,
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg {
            max_peers: 256,
            max_orphans: 64,
            max_orphans_per_peer: 8,
            max_block_bytes: 16_384,
            orphan_reach: 64,
            orphan_ms: 240_000,
            max_wants: 128,
            max_vote_wants: 32,
            max_wants_per_sender: 8,
            behind_ms: 10_000,
            want_tries: 4,
            want_ms: 120_000,
            batch_slots: 64,
            max_batches: 4,
            request_ms: 120_000,
            status_ms: 30_000,
            status_idle_ms: 300_000,
            rest_ms: 600_000,
            fails_to_rest: 3,
            follow_slots: 2,
            retry_ms: 30_000,
            max_chain: 1 << 22,
            walk_keep_bytes: 64 << 20,
            claim_ms: 240_000,
            mark_ms: 3_600_000,
            grace_slots: 4,
            seed: 0,
        }
    }
}

/// A block as sync sees it: the shell decodes the header, computes the
/// root, and keeps the bytes for the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub root: B32,
    pub parent: B32,
    pub slot: u64,
    pub raw: Vec<u8>,
}

/// A peer's chain-status answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    pub finalized_epoch: u64,
    pub finalized_root: B32,
    /// The finalized block's slot.
    pub finalized_slot: u64,
    pub head_root: B32,
    pub head_slot: u64,
    /// The oldest slot whose block body the peer serves.
    pub oldest_body_slot: u64,
}

/// This node's chain, as the engine reads it each pass.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Local {
    pub finalized_epoch: u64,
    pub finalized_slot: u64,
    pub finalized_root: B32,
    pub head_slot: u64,
    pub head_root: B32,
    /// The slot of the node's clock.
    pub now_slot: u64,
    /// The epoch of the slot after it: the clock's slack, as the head check
    /// has.
    pub next_epoch: u64,
}

/// The release's recent finalized checkpoint (CHAIN-SPEC 2.7, hook 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub epoch: u64,
    pub root: B32,
    /// The release chain when the node already has it, from its store: the
    /// checkpoint block's slot and the roots above the anchor.
    pub known: Option<(u64, Vec<B32>)>,
}

/// What the machine starts from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    pub anchor: B32,
    pub release: Option<Release>,
    pub local: Local,
}

/// An answer to one of the machine's requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The answer's blocks, decoded, in the answer's order.
    Blocks(Vec<Block>),
    /// A chain-status answer, and whether this node holds its finalized
    /// block and its head block (the shell's store and fork choice).
    Status { status: Status, held: bool, head_held: bool },
    /// An answer within the caps that doesn't decode: an item that isn't a
    /// block, a status of the wrong size.
    Garbled,
    /// No answer this node could use: a timeout, a dropped connection, or
    /// an answer over this release's caps.
    Failed,
    /// The peer refused it: one whose chain is still opening refuses every
    /// request until its engine runs, as does one at its serving limit. No
    /// failure: the peer is skipped for one status interval, and the
    /// request asked again.
    Refused,
    /// The peer answered and this node had no room for it (the driver's
    /// sync inbox full): the same request is asked again of the same peer,
    /// with no failure, no try and no mark of having been tried;
    /// [`LOST_AT_ONCE`] in a row of one kind wait [`Cfg::retry_ms`] first.
    Lost,
}

/// What the engine made of a block (ENGINE.md 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Added, or waiting for this node's TDH day.
    Held,
    /// Held already, before this hand-over: it moved nothing.
    Known,
    /// Invalid, or refused by fork choice as off finalized, off the
    /// release chain or from the future: what descends from it can't be
    /// added either.
    Invalid,
    /// A bad copy (2.8): its root may still be good from another peer.
    BadCopy,
    /// Its parent isn't held.
    UnknownParent,
}

/// What moves the machine. `P` is the shell's peer identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<P> {
    /// A peer this node can ask connected.
    Up { peer: P, outbound: bool },
    /// It went: its open requests fail, with no charge.
    Down { peer: P },
    /// This node's chain changed.
    Local(Local),
    /// The answer to request `id`.
    Answer { peer: P, id: u64, answer: Answer },
    /// `peer` sent a block whose parent the engine doesn't hold, which
    /// this machine holds.
    Orphan { peer: P, block: Block },
    /// The engine lacks `root` (2.8): the parent of a block `from` sent,
    /// which the engine holds, or with no sender a root verified votes
    /// name.
    Want { root: B32, from: Option<P> },
    /// What the engine made of a block: of every block, so held parents
    /// release their children whatever brought them.
    Outcome { root: B32, outcome: Outcome },
    /// This node holds `root` now, whatever brought it: gossip, another
    /// path's import, the store. It is taken as an [`Outcome::Held`] of a
    /// block this machine didn't hand over: a peer whose status names it
    /// has its head (or finalized claim) held, and the blocks waiting on it
    /// go to the engine. The shell sends it, before this node's chain's
    /// change, for each root of [`Sync::unheld_heads`] its store holds, so
    /// a head held by gossip after its status came isn't fetched as
    /// another branch's (rc.27: a status taken a second before gossip
    /// brought its head read as a level head on another branch, and a
    /// range of blocks already held came down).
    Held { root: B32 },
    /// Ask every peer's status now, as when the head lags the clock
    /// (`sm::follow`'s `Lagging`): each peer not resting and with no status
    /// request open.
    AskStatuses,
    /// `peer` sent a block the engine had no room for that claims a height
    /// past this node's head's next block, on a parent this node doesn't
    /// hold: this node may be behind. That peer's status is asked now,
    /// unless it was asked within [`Cfg::behind_ms`]; a status that claims a
    /// head ahead starts catch-up as any does. The block itself is unjudged,
    /// so a liar gains one status request a peer every `behind_ms`.
    Behind { peer: P },
    /// Time passed.
    Tick,
}

/// An event the machine cannot take. It changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    /// The clock went back.
    ClockBack { now_ms: u64, was_ms: u64 },
    /// The finalized epoch went back.
    FinalizedBack { epoch: u64, was: u64 },
    /// An answer from another peer than the one asked.
    WrongPeer { id: u64 },
    /// The release chain reached slot 1 with a parent other than the
    /// anchor: the release's checkpoint isn't on this anchor's chain.
    ReleaseOffAnchor { root: B32 },
    /// The release chain passed [`Cfg::max_chain`] roots.
    ReleaseTooLong,
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect<P> {
    /// Ask `peer`'s chain-status; its answer is request `id`.
    Status {
        peer: P,
        id: u64,
    },
    /// Ask `peer` for its head chain's blocks in `[from_slot, from_slot +
    /// count)`.
    Range {
        peer: P,
        id: u64,
        from_slot: u64,
        count: u16,
    },
    /// Ask `peer` for the blocks of these roots.
    ByRoot {
        peer: P,
        id: u64,
        roots: Vec<B32>,
    },
    /// Hand these blocks to the engine, in this order, and give an outcome
    /// back for each as [`Event::Outcome`].
    Import {
        blocks: Vec<Block>,
    },
    /// One bad-message input to `peer`'s score.
    Penalize {
        peer: P,
        why: &'static str,
    },
    /// The release chain is whole: fork choice's release, the checkpoint
    /// block's slot and the roots above the anchor, each with its slot,
    /// ascending; for a store that holds blocks, the roots down to the
    /// first at or below its finalized block's slot.
    ReleaseChain {
        slot: u64,
        chain: Vec<(B32, u64)>,
    },
    /// The held block `root` is dropped: its parent couldn't be had.
    GaveUp {
        root: B32,
    },
    /// The node started or stopped catching up: it signs nothing while
    /// `on` (ENGINE.md 7).
    CatchingUp {
        on: bool,
    },
    Illegal(Illegal),
}

/// A peer as the machine keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Peer {
    outbound: bool,
    status: Option<Status>,
    status_at: Option<u64>,
    /// Its finalized claim's root is held.
    claim_held: bool,
    /// A finalized root its own answers showed false, and until when: while
    /// its status claims that root, its claims aren't fetched.
    false_claim: Option<(B32, u64)>,
    /// When it last served blocks that link, or a block that was held.
    served_ms: Option<u64>,
    /// The bytes a thousand seconds of the blocks its range answers
    /// brought that the engine added now, halved toward each new answer's;
    /// 0 before any. Blocks this node held earn nothing.
    rate: u64,
    /// Its head block is held here.
    head_held: bool,
    /// It answered a range with blocks that link: it is measured, if not
    /// yet proven by blocks added.
    answered: bool,
    /// The first slot of the range that left its head unproven.
    unproven_from: u64,
    /// A block of its, at this slot, a want chain reached past this node's
    /// bounds: its ranges are fetched up to it, until then.
    branch: Option<(u64, u64)>,
    /// The top of `branch` an answer of its own over it once brought no
    /// block for ([`Sync::import_next`]); gone when `branch` expires, when
    /// its top moves, or when a range of its over the top brings blocks.
    branch_empty: Option<u64>,
    /// The finalized root it was asked to give by root.
    probed: Option<B32>,
    /// The finalized root it gave by root and this node doesn't hold yet:
    /// it has blocks this node lacks.
    gave: Option<B32>,
    /// The open request of each kind.
    status_req: Option<u64>,
    range_req: Option<u64>,
    roots_req: Option<u64>,
    /// Not asked until then: a rest.
    rest_until: u64,
    /// Why it rests, for the log.
    rest_why: &'static str,
    /// Not asked until then either, for a refusal: a skip, which no
    /// reconnect keeps and no log names.
    skip_until: u64,
    /// Its claims don't count until then.
    unproven_until: u64,
    /// Failed requests in a row, by kind: status, range, by root.
    fails: [u32; 3],
    /// Answers lost for room in a row, by kind.
    lost: [u32; 3],
}

/// What a request was for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ask {
    Status,
    /// A catch-up range: the batch starting at this slot.
    Batch {
        start: u64,
    },
    /// A range of the release chain.
    WalkRange {
        from: u64,
        count: u16,
    },
    /// The release chain's next block by root.
    WalkRoot {
        root: B32,
    },
    /// Wants by root.
    Roots {
        roots: Vec<B32>,
    },
    /// The block of the peer's own finalized claim, by root.
    Prove {
        root: B32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Req<P> {
    peer: P,
    ask: Ask,
    deadline_ms: u64,
}

/// The release chain's fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Walk<P: Ord> {
    /// Whole, or no release: blocks before `slot` must be in `chain`.
    Done { slot: u64, chain: BTreeSet<B32> },
    Going {
        epoch: u64,
        /// The release block's slot, once fetched.
        top_slot: Option<u64>,
        /// The roots fetched, each with its slot, from the release block
        /// down.
        chain: Vec<(B32, u64)>,
        /// The lowest blocks fetched, highest first, within
        /// [`Cfg::walk_keep_bytes`].
        kept: VecDeque<Block>,
        kept_bytes: usize,
        /// The root needed next.
        need: B32,
        /// The lowest fetched block's slot: the next range ends below it.
        below: Option<u64>,
        /// The next request is by root (the release block, or after a
        /// range with no block).
        by_root: bool,
        /// Slots a range asks: halved after an answer that links but stops
        /// short of the parent wanted, as a slow home's cut answer does.
        span: u64,
        asked: Option<u64>,
        tried: BTreeSet<P>,
        retry_at: u64,
    },
    /// The release isn't on this anchor's chain.
    Stuck,
}

/// A finality-only claim's window: since when (the given block, or the
/// last range answer whose blocks link below it), and the claimed block's
/// slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Claim {
    since_ms: u64,
    slot: u64,
}

/// The start's pause, once a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grace {
    /// No trusted status yet.
    Before,
    /// The first claimed a head ahead: until that clock slot, or the
    /// first range in.
    Until(u64),
    Done,
}

/// A peer that served a block held in the last hour is proven: its ranges
/// and claims are fetched first.
pub const SERVED_MS: u64 = 3_600_000;

/// Gate (4)'s window, in the clock's slots (10 minutes of 30 s slots):
/// far behind, it holds while the lag to the clock is [`FAR_MIN_GAIN`]
/// slots shorter than at its longest in the last this many slots, and the
/// head moved within them. A head that hasn't moved for this many slots
/// ends it. Slots, not milliseconds, so a devnet's fast clock gives it as
/// many slots as the chain.
pub const FAR_STALL_SLOTS: u64 = 20;

/// How much the lag to the clock must have shrunk within
/// [`FAR_STALL_SLOTS`] for gate (4), so a node drip-fed at the chain's
/// pace, or a little faster, isn't taken for catching up: 1.4 times the
/// clock's pace over a whole window. A burst of this many slots or more in
/// a feed no faster than the chain closes the gap against the sample just
/// before it, so a node far behind that is fed in chunks pauses for up to
/// `FAR_STALL_SLOTS` after each chunk, and signs between them. That is
/// bounded and harmless: its duties then would be on an old head too.
pub const FAR_MIN_GAIN: u64 = 8;

/// Steps back that hold blocks at once, at most: 8, 16, 32, then 64 slots
/// each, about 890 slots below a range that doesn't link. Past them the
/// ranges above drop their blocks and wait, shelved, so with
/// [`Cfg::max_batches`] at most 20 ranges' blocks, 20 MiB, are held however
/// deep the chain goes.
pub const MAX_STEPS: usize = 16;

/// The range that blocks import is asked of a second peer once it is out
/// twice the median of the recent answers' times (this long with none
/// yet), and at least this long.
pub const HEDGE_MIN_MS: u64 = 10_000;

/// The recent range answers' times kept for that median; with none, it is
/// taken as 30 s.
const ANSWER_TIMES: usize = 16;

/// A peer's place for a range, the least first: its tier, its bytes a
/// second, and whether it was never measured.
type Rank = (u8, std::cmp::Reverse<u64>, bool);

/// A peer measured at under one part in this many of the best rate among
/// the peers that fit a range gets no range while that peer fits.
pub const SLOW_SHARE: u64 = 8;

/// Answers lost for room in a row, of one kind, asked again at once; past
/// them each waits [`Cfg::retry_ms`].
pub const LOST_AT_ONCE: u32 = 3;

/// The kinds of request, for their failures.
const STATUS: usize = 0;
const RANGE: usize = 1;
const BY_ROOT: usize = 2;

/// A request's kind: status, range or by root.
fn kind(ask: &Ask) -> usize {
    match ask {
        Ask::Status => STATUS,
        Ask::Batch { .. } | Ask::WalkRange { .. } => RANGE,
        Ask::WalkRoot { .. } | Ask::Roots { .. } | Ask::Prove { .. } => BY_ROOT,
    }
}

impl<P: Ord> Walk<P> {
    fn done(&self) -> bool {
        matches!(self, Walk::Done { .. })
    }
}

/// The walk's kept blocks, handed to the engine: those with no outcome
/// yet, the top's slot, and when; how many times they went again.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WalkImport {
    blocks: Vec<Block>,
    left: BTreeSet<B32>,
    since_ms: u64,
    again: u8,
}

/// How many times the walk's blocks with no outcome go to the engine again
/// ([`Cfg::request_ms`] apart) before catch-up fetches them instead: a
/// block the engine drops gives no outcome (one at or below a finalized
/// block off the walked chain), and catch-up waits while the walk's blocks
/// are out.
pub const WALK_AGAIN: u8 = 2;

/// A block held for its parent.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Orphan<P> {
    block: Block,
    peer: P,
    since_ms: u64,
}

/// A root asked by root.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Want<P: Ord> {
    /// Asked of this peer first: the sender of the block that waits on it.
    first: Option<P>,
    /// Charged once if no peer gives it: the sender of the engine's
    /// waiting block.
    sender: Option<P>,
    tried: BTreeSet<P>,
    /// The peers that answered without it: only they are judged for it.
    refused: BTreeSet<P>,
    asked: Option<u64>,
    /// Fetched, waiting for its outcome: the peer and the block.
    fetched: Option<(P, Block)>,
    since_ms: u64,
}

/// A catch-up range.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Batch<P: Ord> {
    count: u16,
    state: BatchState<P>,
    tried: BTreeSet<P>,
    retry_at: u64,
    /// A step back: asked only of this peer, for the batch at `above`,
    /// whose first block didn't link.
    pin: Option<(P, u64)>,
    /// The lowest slot this batch's peer was asked below it, stepping
    /// back.
    floor: u64,
    /// Its steps back so far: each asks twice as many slots as the last,
    /// from 8 up to a range.
    steps: u32,
    /// When it was last asked, and how long its answer took; and when it
    /// was first asked, which a re-ask doesn't move, for its hedge.
    asked_ms: u64,
    took_ms: u64,
    first_ms: Option<u64>,
    /// The bytes of its blocks the engine added now, not held before.
    fresh: u64,
    /// A second ask of the same range, when it blocks import: the request,
    /// the peer, and when.
    hedge: Option<(u64, P, u64)>,
    /// For a range that steps back, the same range asked of another peer:
    /// a linking answer replaces it and its steps back. Each peer once a
    /// range (`tried`).
    alt: Option<(u64, P, u64)>,
    /// A second ask's answer, its first block at the engine: taken if that
    /// block is held (it links), else dropped. Whether it was the
    /// alternate's, its peer, its blocks and its time.
    probe: Option<(bool, P, Vec<Block>, u64)>,
    /// A range of a chain stepping back past [`MAX_STEPS`] ranges, above
    /// the descent, its blocks dropped: asked again once it is the lowest.
    shelved: bool,
}

impl<P: Ord> Batch<P> {
    fn waiting(start: u64, count: u16) -> Batch<P> {
        Batch {
            count,
            state: BatchState::Waiting,
            tried: BTreeSet::new(),
            retry_at: 0,
            pin: None,
            floor: start,
            steps: 0,
            asked_ms: 0,
            took_ms: 0,
            first_ms: None,
            fresh: 0,
            hedge: None,
            alt: None,
            probe: None,
            shelved: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum BatchState<P> {
    Waiting,
    Asked {
        id: u64,
        peer: P,
    },
    Ready {
        peer: P,
        blocks: Vec<Block>,
    },
    /// Handed to the engine at `since_ms`; `left` are the roots with no
    /// outcome yet.
    Importing {
        peer: P,
        blocks: Vec<Block>,
        left: BTreeSet<B32>,
        since_ms: u64,
    },
}

/// Where a block handed to the engine came from, for its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Src<P> {
    Orphan {
        peer: P,
    },
    Want {
        peer: P,
    },
    Batch {
        start: u64,
    },
    /// The first block of a second ask's answer for batch `start`.
    Probe {
        start: u64,
    },
    Walk,
    /// The block of `peer`'s finalized claim.
    Prove {
        peer: P,
        block: Box<Block>,
    },
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sync<P: Ord> {
    cfg: Cfg,
    now_ms: u64,
    anchor: B32,
    local: Local,
    peers: BTreeMap<P, Peer>,
    reqs: BTreeMap<u64, Req<P>>,
    next_id: u64,
    walk: Walk<P>,
    walk_import: Option<WalkImport>,
    orphans: BTreeMap<B32, Orphan<P>>,
    wants: BTreeMap<B32, Want<P>>,
    batches: BTreeMap<u64, Batch<P>>,
    /// The first slot no batch covers.
    next_slot: u64,
    /// The highest slot of a block catch-up handed over and the engine
    /// held: finalized claims at or below it must be held by then.
    tip_slot: u64,
    /// Since when every range up to the target is in while the node is
    /// still behind.
    stalled_at: Option<u64>,
    /// The window of the finality-only claim being fetched toward, by its
    /// root: one root at a time.
    claims: BTreeMap<B32, Claim>,
    /// When a window last closed with its root not held: no window opens
    /// for another root until four `claim_ms` later.
    last_void: Option<u64>,
    /// Rested or unproven peers that went down, with when each ends, so a
    /// reconnect keeps both. At most `max_peers`.
    kept: BTreeMap<P, (u64, u64, &'static str)>,
    /// Requests lost for room to ask again: when, of whom, what, and the
    /// request they replace. At most one a request open.
    parked: Vec<(u64, P, Ask, u64)>,
    /// Blocks handed to the engine, waiting for their outcome, with when
    /// and their slot.
    /// A root handed over twice (by a range and by root) has one entry
    /// each, oldest first, as its outcomes come.
    imported: BTreeMap<B32, VecDeque<(Src<P>, u64, u64)>>,
    /// Ranges are fetched: some peer claims blocks this node lacks.
    fetching: bool,
    /// They are fetched from this node's finalized block up: the checkpoint
    /// they are fetched toward (`group`) is a later finalized one, which
    /// this node doesn't hold and a peer claiming it gave by root
    /// ([`Sync::behind`]).
    from_final: bool,
    /// The latest claimed finalized checkpoint, epoch and root, the fetch
    /// started again from the finalized block for: it does so again only
    /// for a later epoch, so a claim that comes and goes can't make it drop
    /// its ranges over and over. At most once an epoch, as no checkpoint
    /// finalizes sooner (a status past the clock's is refused); and a claim
    /// counts only once its peer gave its block by root, which the claims'
    /// windows pace. A claim found false gives this back, so a liar's high
    /// epoch holds back no honest one.
    restarted_for: (u64, B32),
    /// When a deep branch may start the fetch again from the finalized
    /// block ([`Behind::deep_branch`], [`BranchWait`]).
    branch: BranchWait,
    /// The claim a stall's retry last fetched from the finalized block for:
    /// once a claim, then a range below the head, so a fetch from the
    /// finalized block that can't help isn't asked again every `retry_ms`.
    retried_for: (u64, B32),
    /// Duties pause for sync ([`Sync::catching_up`]).
    catching_up: bool,
    grace: Grace,
    /// The last import that moved the head forward: the clock's slot
    /// then, and its peer.
    advanced: Option<(u64, P)>,
    /// Gate (4)'s window while far behind, and whether catch-up closes the
    /// gap over it.
    far_gain: FarGain,
    far_gaining: bool,
    /// The head moved onto a block whose outcome hasn't come yet.
    head_waits: Option<B32>,
    /// Gate (3)'s gain: since which clock slot, the lag to the advancing
    /// peer's claimed head then, and whether it shrank over the last
    /// `grace_slots`.
    gain: Option<(u64, u64)>,
    gaining: bool,
    /// The peer whose given block opened the last window.
    last_window: Option<P>,
    /// The latest blocks held from a peer, and the peer, oldest first: at
    /// most two answers' worth.
    recent: VecDeque<(B32, P)>,
    /// Picks made, for the rotation.
    turn: u64,
    /// The latest range answers' times, at most [`ANSWER_TIMES`].
    answer_times: VecDeque<u64>,
}

/// A finalized checkpoint as a status names it: its epoch and its root.
type Checkpoint = (u64, B32);

/// The longest wait between two fetches from the finalized block for a deep
/// branch ([`Behind::deep_branch`]): two hours.
pub const BRANCH_WAIT_MAX: u64 = 7_200_000;

/// When a deep branch may start the fetch again from the finalized block:
/// once a wait, `rest_ms` doubling up to [`BRANCH_WAIT_MAX`], so a peer that
/// keeps giving blocks that don't link costs at most one such fetch a wait,
/// ever fewer; never again while that fetch's sweep is under way (its
/// ranges not all asked up to the target yet), however long a slow link
/// makes it; one stall retry from the finalized block a fetch; and the wait
/// after the one running out back to `rest_ms` once this node has stayed
/// out of behind for `rest_ms`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BranchWait {
    /// The first wait, `rest_ms`.
    base_ms: u64,
    /// When the next fetch may start, and the wait after it.
    next_ms: u64,
    wait_ms: u64,
    /// A fetch's sweep is under way.
    sweeping: bool,
    /// The fetch's one stall retry from the finalized block is spent.
    retried: bool,
    /// Since when this node hasn't been behind.
    level_since: Option<u64>,
}

impl BranchWait {
    fn new(base_ms: u64) -> BranchWait {
        BranchWait { base_ms, next_ms: 0, wait_ms: base_ms, sweeping: false, retried: true, level_since: None }
    }

    /// Whether a deep branch may start the fetch now.
    fn due(&self, now_ms: u64) -> bool {
        !self.sweeping && self.next_ms <= now_ms
    }

    /// It started: the next one waits, longer each time.
    fn fire(&mut self, now_ms: u64) {
        self.next_ms = now_ms.saturating_add(self.wait_ms);
        self.wait_ms = self.wait_ms.saturating_mul(2).min(BRANCH_WAIT_MAX);
        self.sweeping = true;
        self.retried = false;
    }

    /// The fetch's ranges are all asked up to `target`, from `next_slot`.
    fn swept(&mut self, next_slot: u64, target: u64) {
        if next_slot > target {
            self.sweeping = false;
        }
    }

    /// A stall's retry: from the finalized block once a fetch.
    fn retry(&mut self) -> bool {
        let again = !self.retried;
        self.retried = true;
        again
    }

    /// Not behind at `now_ms`. Once that has lasted `rest_ms`, the next
    /// deep branch is a new one: its wait back to `rest_ms` after the one
    /// running out. The time it may next start stays, and a claim that comes
    /// and goes, taking this node out of behind for a pass or a few, resets
    /// nothing.
    fn level(&mut self, now_ms: u64) {
        let since = *self.level_since.get_or_insert(now_ms);
        if since.saturating_add(self.base_ms) <= now_ms && self.wait_ms != self.base_ms {
            let next_ms = self.next_ms;
            *self = BranchWait { next_ms, level_since: Some(since), ..BranchWait::new(self.base_ms) };
        }
    }

    /// Behind again.
    fn behind(&mut self) {
        self.level_since = None;
    }
}

/// Gate (4)'s trailing window while far behind: this node's head slot at
/// the first pass of each of the last [`FAR_STALL_SLOTS`] clock slots, and
/// the slot its head last moved forward in. The window slides, so no edge of it
/// lifts a pause that a range landing a moment later would have kept.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FarGain {
    /// (clock slot, head slot), oldest first, at most `FAR_STALL_SLOTS + 1`.
    seen: VecDeque<(u64, u64)>,
    /// The head slot at the last pass, and the clock slot it last moved
    /// forward in (onto a higher slot; a reorg onto a lower one isn't
    /// progress).
    head: u64,
    moved: u64,
}

impl FarGain {
    /// This pass's clock and head slots, far behind: whether catch-up closes
    /// the gap. The head moved forward within the last [`FAR_STALL_SLOTS`],
    /// and the
    /// lag to the clock is now [`FAR_MIN_GAIN`] slots shorter than at its
    /// longest within them: since some sample, the head moved on that many
    /// slots more than the clock did.
    fn closing(&mut self, now: u64, head: u64) -> bool {
        if self.seen.is_empty() || head > self.head {
            self.moved = now;
        }
        self.head = head;
        while self.seen.front().is_some_and(|(s, _)| s.saturating_add(FAR_STALL_SLOTS) < now) {
            self.seen.pop_front();
        }
        if self.seen.back().is_none_or(|(s, _)| *s < now) {
            self.seen.push_back((now, head));
        }
        let shorter =
            |(slot, at): &(u64, u64)| head.saturating_add(*slot) >= at.saturating_add(now).saturating_add(FAR_MIN_GAIN);
        now.saturating_sub(self.moved) < FAR_STALL_SLOTS && self.seen.iter().any(shorter)
    }

    /// Not far behind: the next time it is, a new window.
    fn clear(&mut self) {
        self.seen.clear();
    }
}

/// What [`Sync::behind`] finds.
#[derive(Clone, Copy, Debug)]
struct Behind {
    /// Some peer's claim keeps the node catching up.
    behind: bool,
    /// The slot to catch up to.
    target: u64,
    /// The finalized checkpoint the most peers ahead claim (the outbound
    /// ones alone when one is ahead), then the later epoch, then the higher
    /// root: the one the ranges are fetched toward.
    group: Option<Checkpoint>,
    /// `group` again when it is later than this node's, at a block it
    /// doesn't hold, and a peer claiming it gave its block by root.
    later_final: Option<Checkpoint>,
    /// A peer of `group`, outbound when this node has an outbound peer, gave
    /// blocks by root, down from its head, that reached past this node's
    /// orphan bounds without linking
    /// (`Peer::branch`): its branch parts from this node's chain further
    /// below than those bounds reach, as when this node built its own
    /// blocks while cut off and no checkpoint finalized meanwhile.
    deep_branch: bool,
}

/// Where catch-up starts: past the finalized block, and at most a range
/// below the head (DESIGN-sync-claims 3), so a non-finalizing chain isn't
/// fetched from genesis; or, `from_final`, right past the finalized block,
/// when the peers it fetches from claim a later finalized checkpoint this
/// node doesn't hold. A first block whose parent isn't held steps back.
fn start_slot(l: &Local, cfg: &Cfg, from_final: bool) -> u64 {
    let first = l.finalized_slot.saturating_add(1);
    if from_final {
        return first;
    }
    let below = l.head_slot.saturating_sub(cfg.batch_slots.saturating_sub(1));
    first.max(below)
}

impl<P: Ord + Clone> Sync<P> {
    pub fn new(cfg: Cfg, start: Start) -> Sync<P> {
        let walk = match start.release {
            None => Walk::Done { slot: 0, chain: BTreeSet::new() },
            Some(Release { known: Some((slot, chain)), .. }) => Walk::Done { slot, chain: chain.into_iter().collect() },
            Some(Release { epoch, root, known: None }) => Walk::Going {
                epoch,
                top_slot: None,
                chain: Vec::new(),
                kept: VecDeque::new(),
                kept_bytes: 0,
                need: root,
                below: None,
                by_root: true,
                span: cfg.batch_slots,
                asked: None,
                tried: BTreeSet::new(),
                retry_at: 0,
            },
        };
        Sync {
            cfg,
            now_ms: 0,
            anchor: start.anchor,
            local: start.local,
            peers: BTreeMap::new(),
            reqs: BTreeMap::new(),
            next_id: 1,
            walk,
            walk_import: None,
            orphans: BTreeMap::new(),
            wants: BTreeMap::new(),
            batches: BTreeMap::new(),
            next_slot: start_slot(&start.local, &cfg, false),
            tip_slot: start.local.finalized_slot,
            stalled_at: None,
            claims: BTreeMap::new(),
            last_void: None,
            kept: BTreeMap::new(),
            parked: Vec::new(),
            imported: BTreeMap::new(),
            fetching: false,
            from_final: false,
            restarted_for: (0, [0; 32]),
            branch: BranchWait::new(cfg.rest_ms),
            retried_for: (0, [0; 32]),
            catching_up: false,
            grace: Grace::Before,
            advanced: None,
            far_gain: FarGain::default(),
            far_gaining: false,
            head_waits: None,
            gain: None,
            gaining: false,
            last_window: None,
            recent: VecDeque::new(),
            turn: 0,
            answer_times: VecDeque::new(),
        }
    }

    /// One event at `now_ms`.
    pub fn step(mut self, now_ms: u64, e: Event<P>) -> (Sync<P>, Vec<Effect<P>>) {
        let fx = self.apply(now_ms, e);
        (self, fx)
    }

    /// One event at `now_ms`, in place. After it the machine asks what it
    /// may ask, hands over what is ready, and says whether it is catching
    /// up.
    pub fn apply(&mut self, now_ms: u64, e: Event<P>) -> Vec<Effect<P>> {
        if now_ms < self.now_ms {
            return vec![Effect::Illegal(Illegal::ClockBack { now_ms, was_ms: self.now_ms })];
        }
        if let Some(illegal) = self.illegal(&e) {
            return vec![Effect::Illegal(illegal)];
        }
        self.now_ms = now_ms;
        let mut fx = Vec::new();
        match e {
            Event::Up { peer, outbound } => self.up(peer, outbound),
            Event::Down { peer } => self.down(&peer),
            Event::Local(l) => {
                let old = self.local;
                self.local = l;
                self.note_head(old);
                self.below_finalized(&mut fx);
            }
            Event::Answer { peer, id, answer } => self.answer(peer, id, answer, &mut fx),
            Event::Orphan { peer, block } => self.orphan(peer, block, &mut fx),
            Event::Want { root, from } => self.want(root, from),
            Event::Outcome { root, outcome } => self.outcome(root, outcome, &mut fx),
            Event::Held { root } => self.held(root, &mut fx),
            Event::AskStatuses => self.peers.values_mut().for_each(|p| p.status_at = None),
            Event::Behind { peer } => self.behind_hint(&peer),
            Event::Tick => self.expire(&mut fx),
        }
        // A given block dropped for this node's bounds or its age keeps
        // its window: ranges may still bring it, and time closes it.
        self.pump(&mut fx);
        fx
    }

    fn illegal(&self, e: &Event<P>) -> Option<Illegal> {
        match e {
            Event::Local(l) if l.finalized_epoch < self.local.finalized_epoch => {
                Some(Illegal::FinalizedBack { epoch: l.finalized_epoch, was: self.local.finalized_epoch })
            }
            Event::Answer { peer, id, .. } => match self.reqs.get(id) {
                Some(r) if r.peer != *peer => Some(Illegal::WrongPeer { id: *id }),
                _ => None,
            },
            _ => None,
        }
    }

    // ---- peers ----------------------------------------------------------

    fn up(&mut self, peer: P, outbound: bool) {
        if let Some(p) = self.peers.get_mut(&peer) {
            p.outbound = outbound;
            return;
        }
        if self.peers.len() >= self.cfg.max_peers {
            return;
        }
        let (rest_until, unproven_until, rest_why) = self.kept.remove(&peer).unwrap_or((0, 0, ""));
        let p = Peer {
            outbound,
            status: None,
            status_at: None,
            claim_held: false,
            false_claim: None,
            served_ms: None,
            rate: 0,
            head_held: false,
            answered: false,
            unproven_from: 0,
            branch: None,
            branch_empty: None,
            probed: None,
            gave: None,
            status_req: None,
            range_req: None,
            roots_req: None,
            rest_until,
            rest_why,
            skip_until: 0,
            unproven_until,
            fails: [0; 3],
            lost: [0; 3],
        };
        self.peers.insert(peer, p);
    }

    fn down(&mut self, peer: &P) {
        let Some(p) = self.peers.remove(peer) else { return };
        // A rest, and an unproven head, outlive a reconnect.
        let now = self.now_ms;
        if p.rest_until > now || p.unproven_until > now {
            if self.kept.len() >= self.cfg.max_peers {
                self.kept.retain(|_, (r, u, _)| *r > now || *u > now);
            }
            if self.kept.len() < self.cfg.max_peers {
                self.kept.insert(peer.clone(), (p.rest_until, p.unproven_until, p.rest_why));
            }
        }
        let ids: Vec<u64> = self.reqs.iter().filter(|(_, r)| r.peer == *peer).map(|(id, _)| *id).collect();
        for id in ids {
            if let Some(r) = self.reqs.remove(&id) {
                self.requeue(peer, &r.ask);
            }
        }
        for w in self.wants.values_mut() {
            if w.first.as_ref() == Some(peer) {
                w.first = None;
            }
        }
    }

    /// Whether `p` may be asked now: not resting, nor skipped after a
    /// refusal.
    fn askable(&self, p: &Peer) -> bool {
        !self.rested(p) && p.skip_until <= self.now_ms
    }

    /// Whether `p` rests: asked nothing, and its claims don't count. A
    /// skip after a refusal is no rest: the claims of a peer busy for a
    /// moment still count, so catch-up doesn't start over for it.
    fn rested(&self, p: &Peer) -> bool {
        p.rest_until > self.now_ms
    }

    /// Whether `p`'s claims count.
    fn proven(&self, p: &Peer) -> bool {
        p.unproven_until <= self.now_ms
    }

    /// A peer's place in the fetch order: proven (it served a block held in
    /// the last [`SERVED_MS`]), then outbound, then inbound.
    fn tier(&self, p: &Peer) -> u8 {
        if p.served_ms.is_some_and(|t| t.saturating_add(SERVED_MS) > self.now_ms) {
            0
        } else if p.outbound {
            1
        } else {
            2
        }
    }

    /// Whether `p`'s status claims `root` and its own answers showed that
    /// claim false.
    fn marked(p: &Peer, root: &B32) -> bool {
        p.false_claim.is_some_and(|(r, _)| r == *root)
    }

    /// Marks `peer`'s claim of `root` false for `mark_ms`.
    fn mark(&mut self, peer: &P, root: B32) {
        let until = self.now_ms.saturating_add(self.cfg.mark_ms);
        if let Some(p) = self.peers.get_mut(peer) {
            p.false_claim = Some((root, until));
        }
        self.unrestart(&root);
    }

    /// A claim of `root` found false: a start from the finalized block for
    /// it holds back no later one ([`Sync::restarted_for`]).
    fn unrestart(&mut self, root: &B32) {
        if self.restarted_for.1 == *root {
            self.restarted_for = (0, [0; 32]);
        }
    }

    /// Picks one of `eligible`, those of the first tier among them
    /// ([`Self::tier`]); rotated by the seed and the picks made.
    fn pick(&mut self, eligible: Vec<P>) -> Option<P> {
        let best = eligible.iter().filter_map(|q| self.peers.get(q)).map(|p| self.tier(p)).min()?;
        let from: Vec<P> =
            eligible.into_iter().filter(|q| self.peers.get(q).is_some_and(|p| self.tier(p) == best)).collect();
        if from.is_empty() {
            return None;
        }
        let i = self.cfg.seed.wrapping_add(self.turn) % from.len() as u64;
        self.turn = self.turn.wrapping_add(1);
        from.into_iter().nth(usize::try_from(i).unwrap_or(0))
    }

    /// Opens a request to `peer` and takes its slot of that kind.
    fn ask(&mut self, peer: P, ask: Ask) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        if let Some(p) = self.peers.get_mut(&peer) {
            match ask {
                Ask::Status => p.status_req = Some(id),
                Ask::Batch { .. } | Ask::WalkRange { .. } => p.range_req = Some(id),
                Ask::WalkRoot { .. } | Ask::Roots { .. } | Ask::Prove { .. } => p.roots_req = Some(id),
            }
        }
        let deadline_ms = self.now_ms.saturating_add(self.cfg.request_ms);
        self.reqs.insert(id, Req { peer, ask, deadline_ms });
        id
    }

    /// Frees `peer`'s slot of request `id`.
    fn close(&mut self, peer: &P, id: u64) {
        if let Some(p) = self.peers.get_mut(peer) {
            for slot in [&mut p.status_req, &mut p.range_req, &mut p.roots_req] {
                if *slot == Some(id) {
                    *slot = None;
                }
            }
        }
    }

    /// A request of `ask` to `peer` got nothing: it goes to another peer.
    fn requeue(&mut self, peer: &P, ask: &Ask) {
        let now = self.now_ms;
        match ask {
            Ask::Status => {}
            Ask::Batch { start } => {
                if let Some(b) = self.batches.get_mut(start) {
                    if b.hedge.as_ref().is_some_and(|(_, q, _)| q == peer) {
                        b.hedge = None;
                    }
                    if b.alt.as_ref().is_some_and(|(_, q, _)| q == peer) {
                        b.alt = None;
                        b.tried.insert(peer.clone());
                    }
                    if matches!(&b.state, BatchState::Asked { peer: q, .. } if q == peer) {
                        // A second ask out takes over; else the range waits.
                        match b.hedge.take() {
                            Some((id, q, at)) => {
                                b.state = BatchState::Asked { id, peer: q };
                                b.asked_ms = at;
                            }
                            None => {
                                b.state = BatchState::Waiting;
                                if b.tried.is_empty() {
                                    b.retry_at = now.saturating_add(self.cfg.retry_ms);
                                }
                            }
                        }
                        b.tried.insert(peer.clone());
                    }
                }
            }
            Ask::WalkRange { .. } | Ask::WalkRoot { .. } => {
                if let Walk::Going { asked, tried, retry_at, .. } = &mut self.walk {
                    *asked = None;
                    if tried.is_empty() {
                        *retry_at = now.saturating_add(self.cfg.retry_ms);
                    }
                    tried.insert(peer.clone());
                }
            }
            Ask::Roots { roots } => {
                for r in roots {
                    if let Some(w) = self.wants.get_mut(r) {
                        if w.fetched.is_none() {
                            w.asked = None;
                            w.tried.insert(peer.clone());
                        }
                    }
                }
            }
            // Only the batch's own peer holds its chain: the batch starts
            // again with another, uncharged.
            // Asked again later.
            Ask::Prove { .. } => {
                if let Some(p) = self.peers.get_mut(peer) {
                    p.probed = None;
                }
            }
        }
    }

    /// A request failed: no charge, but enough in a row rest the peer.
    fn failed(&mut self, peer: &P, ask: &Ask) {
        let (now, rest, to_rest) = (self.now_ms, self.cfg.rest_ms, self.cfg.fails_to_rest);
        if let Some(p) = self.peers.get_mut(peer) {
            let k = kind(ask);
            p.fails[k] = p.fails[k].saturating_add(1);
            if p.fails[k] >= to_rest {
                p.fails[k] = 0;
                p.rest_until = now.saturating_add(rest);
                p.rest_why = "its last requests of one kind got no answer it could use";
            }
        }
        self.requeue(peer, ask);
    }

    /// A request refused: no failure counted, the peer skipped for one
    /// status interval ([`Cfg::status_ms`]), and the request asked again.
    /// The skip hides none of its claims (`rested`).
    fn refused(&mut self, peer: &P, ask: &Ask) {
        let until = self.now_ms.saturating_add(self.cfg.status_ms);
        if let Some(p) = self.peers.get_mut(peer) {
            p.skip_until = p.skip_until.max(until);
        }
        self.requeue(peer, ask);
    }

    /// Charges `peer` and rests it.
    fn charge(&mut self, peer: &P, why: &'static str, fx: &mut Vec<Effect<P>>) {
        fx.push(Effect::Penalize { peer: peer.clone(), why });
        let until = self.now_ms.saturating_add(self.cfg.rest_ms);
        if let Some(p) = self.peers.get_mut(peer) {
            p.rest_until = until;
            p.rest_why = why;
        }
    }

    /// A wrong answer: the peer is charged and rested, and the request goes
    /// to another peer.
    fn wrong(&mut self, peer: &P, ask: &Ask, why: &'static str, fx: &mut Vec<Effect<P>>) {
        self.charge(peer, why, fx);
        self.requeue(peer, ask);
    }

    // ---- answers --------------------------------------------------------

    fn answer(&mut self, peer: P, id: u64, answer: Answer, fx: &mut Vec<Effect<P>>) {
        // A late answer to a request already ended is dropped.
        let Some(req) = self.reqs.remove(&id) else { return };
        self.close(&peer, id);
        match (req.ask, answer) {
            (ask, Answer::Failed) => self.failed(&peer, &ask),
            (ask, Answer::Refused) => self.refused(&peer, &ask),
            (ask, Answer::Lost) => self.lost(peer, ask, id, fx),
            (ask, Answer::Garbled) => self.wrong(&peer, &ask, "an answer that doesn't decode", fx),
            (Ask::Status, Answer::Status { status: s, held, head_held }) => {
                match check_status(&s, self.local.now_slot, self.local.next_epoch) {
                    Ok(()) => {
                        let l = self.local;
                        if let Some(p) = self.peers.get_mut(&peer) {
                            let same = p.status.is_some_and(|o| o.finalized_root == s.finalized_root);
                            p.claim_held = (same && p.claim_held)
                                || held
                                || s.finalized_root == l.finalized_root
                                || s.finalized_root == l.head_root;
                            if p.false_claim.is_some_and(|(r, _)| r != s.finalized_root) {
                                p.false_claim = None;
                            }
                            // A head now below the empty range that left it
                            // unproven: it moved back, as heads can.
                            if p.unproven_until > self.now_ms && s.head_slot < p.unproven_from {
                                p.unproven_until = 0;
                            }
                            p.head_held = head_held || s.head_root == l.head_root;
                            p.status = Some(s);
                            p.status_at = Some(self.now_ms);
                            // A status says nothing of whether the peer serves
                            // blocks: its failed block requests still count.
                            p.fails[STATUS] = 0;
                        }
                        self.start_grace(&peer, &s);
                    }
                    Err(why) => self.wrong(&peer, &Ask::Status, why, fx),
                }
            }
            (ask @ Ask::Status, Answer::Blocks(_)) => self.wrong(&peer, &ask, "blocks for a status request", fx),
            (ask, Answer::Status { .. }) => self.wrong(&peer, &ask, "a status for a blocks request", fx),
            (Ask::Batch { start }, Answer::Blocks(blocks)) => self.batch_answer(peer, id, start, blocks, fx),
            (Ask::WalkRange { from, count }, Answer::Blocks(blocks)) => self.walk_range(peer, from, count, blocks, fx),
            (Ask::WalkRoot { root }, Answer::Blocks(blocks)) => self.walk_root(peer, root, blocks, fx),
            (Ask::Roots { roots }, Answer::Blocks(blocks)) => self.roots_answer(peer, roots, blocks, fx),
            (Ask::Prove { root }, Answer::Blocks(blocks)) => self.prove_answer(peer, root, blocks, fx),
        }
    }

    /// An answer to a request of kind `k`: that kind's failures end;
    /// another kind's stand.
    fn good_answer(&mut self, peer: &P, k: usize) {
        if let Some(p) = self.peers.get_mut(peer) {
            p.fails[k] = 0;
            p.lost[k] = 0;
        }
    }

    /// Request `old` of `ask` to `peer` was answered and lost for room: it
    /// is asked again of the same peer at once, the first
    /// [`LOST_AT_ONCE`] in a row of its kind, then after `retry_ms`.
    fn lost(&mut self, peer: P, ask: Ask, old: u64, fx: &mut Vec<Effect<P>>) {
        let k = kind(&ask);
        let Some(p) = self.peers.get_mut(&peer) else { return };
        p.lost[k] = p.lost[k].saturating_add(1);
        if p.lost[k] > LOST_AT_ONCE {
            let at = self.now_ms.saturating_add(self.cfg.retry_ms);
            self.parked.push((at, peer, ask, old));
            return;
        }
        self.reissue(peer, ask, old, fx);
    }

    /// Asks `ask` of `peer` again in place of request `old`, if what asked
    /// it still waits for it.
    fn reissue(&mut self, peer: P, ask: Ask, old: u64, fx: &mut Vec<Effect<P>>) {
        let id = self.next_id;
        if !self.retarget(old, id, &ask, &peer) {
            return;
        }
        let asked = self.ask(peer.clone(), ask.clone());
        debug_assert_eq!(asked, id);
        let effect = match ask {
            Ask::Status => Effect::Status { peer, id },
            Ask::Batch { start } => {
                let count = self.batches.get(&start).map_or(1, |b| b.count);
                Effect::Range { peer, id, from_slot: start, count }
            }
            Ask::WalkRange { from, count } => Effect::Range { peer, id, from_slot: from, count },
            Ask::Roots { roots } => Effect::ByRoot { peer, id, roots },
            Ask::WalkRoot { root } | Ask::Prove { root } => Effect::ByRoot { peer, id, roots: vec![root] },
        };
        fx.push(effect);
    }

    /// Moves what waits for request `old` to `new`: whether anything did.
    fn retarget(&mut self, old: u64, new: u64, ask: &Ask, peer: &P) -> bool {
        match ask {
            Ask::Status => self.peers.get(peer).is_some_and(|p| p.status_req.is_none()),
            Ask::Batch { start } => match self.batches.get_mut(start).map(|b| &mut b.state) {
                Some(BatchState::Asked { id, .. }) if *id == old => {
                    *id = new;
                    true
                }
                _ => false,
            },
            Ask::WalkRange { .. } | Ask::WalkRoot { .. } => match &mut self.walk {
                Walk::Going { asked, .. } if *asked == Some(old) => {
                    *asked = Some(new);
                    true
                }
                _ => false,
            },
            Ask::Roots { .. } => {
                let mut any = false;
                for w in self.wants.values_mut() {
                    if w.asked == Some(old) {
                        w.asked = Some(new);
                        any = true;
                    }
                }
                any
            }
            Ask::Prove { root } => self.peers.get(peer).is_some_and(|p| p.probed == Some(*root)),
        }
    }

    /// The parked re-asks whose time has come; a parked one whose peer is
    /// gone goes back to waiting, uncharged.
    fn reissue_parked(&mut self, fx: &mut Vec<Effect<P>>) {
        let now = self.now_ms;
        let (due, wait): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.parked).into_iter().partition(|(at, ..)| *at <= now);
        self.parked = wait;
        for (_, peer, ask, old) in due {
            if self.peers.contains_key(&peer) {
                self.reissue(peer, ask, old, fx);
            } else {
                self.requeue(&peer, &ask);
            }
        }
    }

    // ---- the release chain ----------------------------------------------

    fn walk_root(&mut self, peer: P, root: B32, blocks: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        let ask = Ask::WalkRoot { root };
        if let Err(why) = check_roots(&blocks, &[root], &self.cfg) {
            return self.wrong(&peer, &ask, why, fx);
        }
        let Some(b) = blocks.into_iter().next() else {
            // The peer doesn't hold it: another is asked.
            return self.requeue(&peer, &ask);
        };
        if let Walk::Going { below: Some(s), .. } = &self.walk {
            if b.slot >= *s {
                return self.wrong(&peer, &ask, "a parent at or after its child's slot", fx);
            }
        }
        self.good_answer(&peer, kind(&ask));
        self.walk_take(vec![b], fx);
    }

    fn walk_range(&mut self, peer: P, from: u64, count: u16, blocks: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        let ask = Ask::WalkRange { from, count };
        if let Err(why) = check_range(&blocks, from, count, &self.cfg) {
            return self.wrong(&peer, &ask, why, fx);
        }
        let Walk::Going { need, by_root, span, asked, .. } = &mut self.walk else { return };
        *asked = None;
        let need = *need;
        match blocks.last() {
            // No block in the range: the parent is asked by root.
            None => {
                *by_root = true;
                self.good_answer(&peer, kind(&ask));
            }
            // A block at the range's last slot that isn't the parent wanted
            // is another chain: on the right one, the parent is the last
            // block below its child.
            Some(top) if top.root != need && top.slot.saturating_add(1) >= from.saturating_add(u64::from(count)) => {
                self.wrong(&peer, &ask, "a range that doesn't reach the parent wanted", fx)
            }
            // Blocks that link and stop short of the parent: a cut answer,
            // uncharged; the next range is half as long, down to one by
            // root.
            Some(top) if top.root != need => {
                *span = (*span / 2).max(1);
                *by_root = *span <= 1;
                self.good_answer(&peer, kind(&ask));
            }
            Some(_) => {
                self.good_answer(&peer, kind(&ask));
                self.walk_take(blocks.into_iter().rev().collect(), fx);
            }
        }
    }

    /// Takes fetched release-chain blocks, the highest first, each the
    /// parent of the one before. The lowest are kept for the engine.
    fn walk_take(&mut self, down: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        let (anchor, max, keep) = (self.anchor, self.cfg.max_chain, self.cfg.walk_keep_bytes);
        // A store with blocks ends its walk at the first block at or below
        // its finalized block's slot.
        let fin_slot = self.local.finalized_slot;
        let Walk::Going { top_slot, chain, kept, kept_bytes, need, below, by_root, asked, tried, .. } = &mut self.walk
        else {
            return;
        };
        *asked = None;
        tried.clear();
        let mut end = None;
        for b in down {
            top_slot.get_or_insert(b.slot);
            chain.push((b.root, b.slot));
            *need = b.parent;
            *below = Some(b.slot);
            *by_root = false;
            let (parent, slot, root) = (b.parent, b.slot, b.root);
            *kept_bytes = kept_bytes.saturating_add(b.raw.len());
            kept.push_back(b);
            while *kept_bytes > keep {
                match kept.pop_front() {
                    Some(x) => *kept_bytes = kept_bytes.saturating_sub(x.raw.len()),
                    None => break,
                }
            }
            if chain.len() > max {
                end = Some(Err(Illegal::ReleaseTooLong));
                break;
            }
            if parent == anchor || (fin_slot > 0 && slot <= fin_slot) {
                end = Some(Ok(()));
                break;
            }
            if slot <= 1 {
                end = Some(Err(Illegal::ReleaseOffAnchor { root }));
                break;
            }
        }
        let slot = top_slot.unwrap_or(0);
        match end {
            None => {}
            Some(Ok(())) => {
                let up: Vec<(B32, u64)> = chain.iter().rev().copied().collect();
                let blocks: Vec<Block> = std::mem::take(kept).into_iter().rev().collect();
                self.walk = Walk::Done { slot, chain: up.iter().map(|(root, _)| *root).collect() };
                fx.push(Effect::ReleaseChain { slot, chain: up });
                self.import_walk(blocks, fx);
            }
            Some(Err(illegal)) => {
                self.walk = Walk::Stuck;
                fx.push(Effect::Illegal(illegal));
            }
        }
    }

    /// The walk's kept blocks, the lowest of the release chain from the
    /// anchor up, go to the engine; catch-up starts past them.
    fn import_walk(&mut self, blocks: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        if blocks.is_empty() {
            return;
        }
        let left = blocks.iter().map(|b| b.root).collect();
        self.hand_over(blocks.clone(), &Src::Walk, fx);
        self.walk_import = Some(WalkImport { blocks, left, since_ms: self.now_ms, again: 0 });
    }

    /// The walk's blocks with no outcome go to the engine again, at most
    /// [`WALK_AGAIN`] times; then catch-up fetches them instead.
    fn walk_again(&mut self, fx: &mut Vec<Effect<P>>) {
        let Some(w) = self.walk_import.take() else { return };
        if w.again >= WALK_AGAIN {
            self.walk_import = Some(w);
            return self.walk_failed();
        }
        let again = w.again + 1;
        let blocks: Vec<Block> = w.blocks.into_iter().filter(|b| w.left.contains(&b.root)).collect();
        self.import_walk(blocks, fx);
        if let Some(w) = self.walk_import.as_mut() {
            w.again = again;
        }
    }

    /// Asks the release chain's next step of a peer that finalized the
    /// release's epoch.
    fn walk_ask(&mut self, fx: &mut Vec<Effect<P>>) {
        let now = self.now_ms;
        let all: BTreeSet<P> = self.peers.keys().cloned().collect();
        let (epoch, need, below, by_root, span, tried) = match &mut self.walk {
            Walk::Going { epoch, need, below, by_root, span, asked: None, tried, retry_at, .. } => {
                if !tried.is_empty() && *retry_at <= now && all.iter().all(|p| tried.contains(p)) {
                    tried.clear();
                }
                (*epoch, *need, *below, *by_root || below.is_none(), *span, tried.clone())
            }
            _ => return,
        };
        let eligible: Vec<P> = self
            .peers
            .iter()
            .filter(|(q, p)| {
                self.askable(p)
                    && !tried.contains(*q)
                    && p.status.is_some_and(|s| s.finalized_epoch >= epoch)
                    && if by_root { p.roots_req.is_none() } else { p.range_req.is_none() }
            })
            .map(|(q, _)| q.clone())
            .collect();
        let Some(peer) = self.pick(eligible) else { return };
        let id = match below {
            Some(top) if !by_root => {
                let from = top.saturating_sub(span).max(1);
                let count = u16::try_from(top.saturating_sub(from).max(1)).unwrap_or(u16::MAX);
                let id = self.ask(peer.clone(), Ask::WalkRange { from, count });
                fx.push(Effect::Range { peer, id, from_slot: from, count });
                id
            }
            _ => {
                let id = self.ask(peer.clone(), Ask::WalkRoot { root: need });
                fx.push(Effect::ByRoot { peer, id, roots: vec![need] });
                id
            }
        };
        if let Walk::Going { asked, .. } = &mut self.walk {
            *asked = Some(id);
        }
    }

    // ---- parent fetch ---------------------------------------------------

    fn orphan(&mut self, peer: P, block: Block, fx: &mut Vec<Effect<P>>) {
        if !self.walk.done()
            || block.raw.len() > self.cfg.max_block_bytes
            || block.slot <= self.local.finalized_slot
            || self.orphans.contains_key(&block.root)
        {
            return;
        }
        if block.slot > self.local.head_slot.saturating_add(self.cfg.orphan_reach) {
            // Far ahead: catch-up brings it. Its sender's status is asked
            // again at once.
            if let Some(p) = self.peers.get_mut(&peer) {
                p.status_at = None;
            }
            return;
        }
        if self.orphans.values().filter(|o| o.peer == peer).count() >= self.cfg.max_orphans_per_peer {
            return;
        }
        let parent_waits = self.orphans.contains_key(&block.parent) || self.wants.contains_key(&block.parent);
        if !parent_waits && self.wants.len() >= self.cfg.max_wants {
            return;
        }
        if self.orphans.len() >= self.cfg.max_orphans {
            // Full: the held block with the latest slot goes, if it is later
            // than this one.
            let last = self.orphans.iter().map(|(r, o)| (o.block.slot, *r)).max();
            match last {
                Some((slot, root)) if slot > block.slot => {
                    self.orphans.remove(&root);
                    fx.push(Effect::GaveUp { root });
                }
                _ => return,
            }
        }
        if !parent_waits {
            let w = self.new_want(Some(peer.clone()), None);
            self.wants.insert(block.parent, w);
        }
        self.orphans.insert(block.root, Orphan { block, peer, since_ms: self.now_ms });
    }

    fn new_want(&self, first: Option<P>, sender: Option<P>) -> Want<P> {
        Want {
            first,
            sender,
            tried: BTreeSet::new(),
            refused: BTreeSet::new(),
            asked: None,
            fetched: None,
            since_ms: self.now_ms,
        }
    }

    /// `peer` sent a block past this node's head's next one that the engine
    /// had no room for ([`Event::Behind`]): its status is asked now, unless
    /// it was asked within `behind_ms`.
    fn behind_hint(&mut self, peer: &P) {
        let (now, wait) = (self.now_ms, self.cfg.behind_ms);
        if let Some(p) = self.peers.get_mut(peer) {
            if p.status_at.is_some_and(|t| t.saturating_add(wait) <= now) {
                p.status_at = None;
            }
        }
    }

    /// The engine lacks `root`, the parent of a block from `from` or, with
    /// no sender, a root votes name.
    fn want(&mut self, root: B32, from: Option<P>) {
        if !self.walk.done() || self.orphans.contains_key(&root) {
            return;
        }
        // One sender's share: its junk's parents can't take every place,
        // as wants of their own, or as the sender of wants votes made or
        // the peer they are asked of first.
        let share = from.as_ref().is_none_or(|f| {
            self.wants.values().filter(|w| w.sender.as_ref() == Some(f)).count() < self.cfg.max_wants_per_sender
        });
        if let Some(w) = self.wants.get_mut(&root) {
            if w.sender.is_none() && share {
                w.sender = from.clone();
            }
            if w.first.is_none() && share {
                w.first = from;
            }
            return;
        }
        let unsent = self.wants.values().filter(|w| w.sender.is_none() && w.first.is_none()).count();
        let room = self.wants.len() < self.cfg.max_wants;
        if room && share && (from.is_some() || unsent < self.cfg.max_vote_wants) {
            let w = self.new_want(from.clone(), from);
            self.wants.insert(root, w);
        }
    }

    fn roots_answer(&mut self, peer: P, roots: Vec<B32>, blocks: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        if let Err(why) = check_roots(&blocks, &roots, &self.cfg) {
            return self.wrong(&peer, &Ask::Roots { roots }, why, fx);
        }
        self.good_answer(&peer, BY_ROOT);
        let got: BTreeSet<B32> = blocks.iter().map(|b| b.root).collect();
        let missing: Vec<B32> = roots.iter().filter(|r| !got.contains(*r)).copied().collect();
        for r in &missing {
            if let Some(w) = self.wants.get_mut(r) {
                w.refused.insert(peer.clone());
            }
        }
        self.requeue(&peer, &Ask::Roots { roots: missing });
        let mut to_import = Vec::new();
        for b in blocks {
            let Some(w) = self.wants.get_mut(&b.root) else { continue };
            if w.fetched.is_some() {
                continue;
            }
            w.asked = None;
            w.fetched = Some((peer.clone(), b.clone()));
            to_import.push(b);
        }
        self.hand_over(to_import, &Src::Want { peer: peer.clone() }, fx);
    }

    /// Hands blocks to the engine in slot order, noting where they came
    /// from for their outcomes.
    fn hand_over(&mut self, mut blocks: Vec<Block>, src: &Src<P>, fx: &mut Vec<Effect<P>>) {
        if blocks.is_empty() {
            return;
        }
        blocks.sort_by_key(|b| (b.slot, b.root));
        for b in &blocks {
            self.imported.entry(b.root).or_default().push_back((src.clone(), self.now_ms, b.slot));
        }
        fx.push(Effect::Import { blocks });
    }

    /// Forgets the hand-overs from sources `gone` matches: their outcomes
    /// find nothing waiting.
    fn forget(&mut self, gone: impl Fn(&Src<P>) -> bool) {
        for q in self.imported.values_mut() {
            q.retain(|(s, ..)| !gone(s));
        }
        self.imported.retain(|_, q| !q.is_empty());
    }

    /// Asks the wants not yet asked, grouped by peer: a want goes to the
    /// sender of the block that waits on it first, then to others.
    fn wants_ask(&mut self, fx: &mut Vec<Effect<P>>) {
        let mut open: Vec<(u64, B32)> = self
            .wants
            .iter()
            .filter(|(_, w)| w.asked.is_none() && w.fetched.is_none())
            .map(|(r, w)| (w.since_ms, *r))
            .collect();
        open.sort();
        let mut groups: BTreeMap<P, Vec<B32>> = BTreeMap::new();
        for (_, root) in open {
            let Some(w) = self.wants.get(&root) else { continue };
            let (first, tried) = (w.first.clone(), w.tried.clone());
            let free = |q: &P, groups: &BTreeMap<P, Vec<B32>>| {
                self.peers.get(q).is_some_and(|p| self.askable(p) && p.roots_req.is_none())
                    && !tried.contains(q)
                    && groups.get(q).is_none_or(|g| g.len() < MAX_ANSWER_BLOCKS)
            };
            let peer = match first.filter(|q| free(q, &groups)) {
                Some(q) => Some(q),
                None => {
                    let eligible: Vec<P> = self.peers.keys().filter(|q| free(q, &groups)).cloned().collect();
                    self.pick(eligible)
                }
            };
            if let Some(q) = peer {
                groups.entry(q).or_default().push(root);
            }
        }
        for (peer, roots) in groups {
            let id = self.ask(peer.clone(), Ask::Roots { roots: roots.clone() });
            for r in &roots {
                if let Some(w) = self.wants.get_mut(r) {
                    w.asked = Some(id);
                }
            }
            fx.push(Effect::ByRoot { peer, id, roots });
        }
    }

    /// A want no peer gave: what waits on it is dropped. A sender that was
    /// asked for it and answered without it is charged once; one that
    /// wasn't, or didn't answer, is not judged on other peers' answers.
    fn give_up(&mut self, root: B32, fx: &mut Vec<Effect<P>>) {
        let (sender, refused) = match self.wants.remove(&root) {
            Some(w) => (w.sender, w.refused),
            None => (None, BTreeSet::new()),
        };
        let mut charged = BTreeSet::new();
        if let Some(s) = sender.filter(|s| refused.contains(s)) {
            charged.insert(s.clone());
            fx.push(Effect::Penalize { peer: s, why: "a block whose parent no peer gave" });
        }
        let children: Vec<B32> = self.orphans.iter().filter(|(_, o)| o.block.parent == root).map(|(r, _)| *r).collect();
        for c in children {
            if let Some(o) = self.orphans.remove(&c) {
                let own = refused.contains(&o.peer);
                if own && charged.insert(o.peer.clone()) {
                    fx.push(Effect::Penalize { peer: o.peer, why: "a block whose parent no peer gave" });
                }
                // A claim's given block whose parent no peer gave: its
                // window closes, the peer that gave it judged only when it
                // answered without that parent itself.
                self.void(c, own);
                fx.push(Effect::GaveUp { root: c });
                self.drop_below(c, fx);
            }
        }
    }

    /// A fetched want whose own parent is missing becomes a held block, its
    /// parent wanted in turn; with no room, what waits on it is dropped,
    /// with no charge.
    fn orphan_from_want(&mut self, peer: P, block: Block, sender: Option<P>, fx: &mut Vec<Effect<P>>) {
        let (root, slot, giver) = (block.root, block.slot, peer.clone());
        self.orphan(peer, block, fx);
        if !self.orphans.contains_key(&root) {
            // This node's bounds refused it: what waits on it stays, the
            // peer that gave it is asked by range up to the top of it, and
            // no one is charged, since every answer was right.
            let top = self.orphans_above(root).max(slot);
            let until = self.now_ms.saturating_add(self.cfg.claim_ms);
            if let Some(p) = self.peers.get_mut(&giver) {
                let top = p.branch.map_or(top, |(b, _)| b.max(top));
                if p.branch_empty.is_some_and(|t| t != top) {
                    p.branch_empty = None;
                }
                p.branch = Some((top, until));
                p.status_at = None;
            }
            return;
        }
        let parent = self.orphans.get(&root).map(|o| o.block.parent);
        if let (Some(s), Some(parent)) = (sender, parent) {
            // The engine's waiting block's sender is charged with the
            // deepest want if it is given up.
            if let Some(w) = self.wants.get_mut(&parent) {
                w.sender.get_or_insert(s);
            }
        }
    }

    /// The highest slot of the held blocks that descend from `root`; 0 for
    /// none.
    fn orphans_above(&self, root: B32) -> u64 {
        let (mut top, mut next) = (0, vec![root]);
        while let Some(parent) = next.pop() {
            for (r, o) in self.orphans.iter().filter(|(_, o)| o.block.parent == parent) {
                top = top.max(o.block.slot);
                next.push(*r);
            }
        }
        top
    }

    /// Drops every held block that descends from `root`, which the engine
    /// refused or which was given up.
    fn drop_below(&mut self, root: B32, fx: &mut Vec<Effect<P>>) {
        self.wants.remove(&root);
        let mut gone = vec![root];
        while let Some(parent) = gone.pop() {
            let children: Vec<B32> =
                self.orphans.iter().filter(|(_, o)| o.block.parent == parent).map(|(r, _)| *r).collect();
            for c in children {
                if self.orphans.remove(&c).is_some() {
                    fx.push(Effect::GaveUp { root: c });
                    gone.push(c);
                }
            }
        }
    }

    // ---- catch-up -------------------------------------------------------

    fn batch_answer(&mut self, peer: P, id: u64, start: u64, blocks: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        let Some(b) = self.batches.get(&start) else { return };
        let primary = matches!(&b.state, BatchState::Asked { id: i, .. } if *i == id);
        let hedge = b.hedge.as_ref().filter(|(h, ..)| *h == id).map(|(.., at)| *at);
        let alt = b.alt.as_ref().filter(|(a, ..)| *a == id).map(|(.., at)| *at);
        let asked_ms = match (primary, hedge, alt) {
            (true, ..) => b.asked_ms,
            (_, Some(at), _) | (_, _, Some(at)) => at,
            _ => return,
        };
        let ask = Ask::Batch { start };
        if let Err(why) = check_range(&blocks, start, b.count, &self.cfg) {
            return self.wrong(&peer, &ask, why, fx);
        }
        if let Walk::Done { slot, chain } = &self.walk {
            if blocks.iter().any(|x| x.slot < *slot && !chain.contains(&x.root)) {
                return self.wrong(&peer, &ask, "a block off the release chain", fx);
            }
        }
        self.good_answer(&peer, kind(&ask));
        let now = self.now_ms;
        let took = now.saturating_sub(asked_ms);
        // A second ask's blocks: the first goes to the engine alone, and
        // the range takes them only if it is held.
        if (alt.is_some() || hedge.is_some()) && !blocks.is_empty() {
            let first = blocks[0].clone();
            if let Some(b) = self.batches.get_mut(&start) {
                if alt.is_some() {
                    b.alt = None;
                } else {
                    b.hedge = None;
                }
                b.probe = Some((alt.is_some(), peer, blocks, took));
            }
            return self.hand_over(vec![first], &Src::Probe { start }, fx);
        }
        if alt.is_some() {
            if let Some(b) = self.batches.get_mut(&start) {
                b.alt = None;
                b.tried.insert(peer);
            }
            return;
        }
        // No block from an unproven-by-serving peer claiming a head past the
        // range: another peer that claims past it is asked too, so no liar
        // hides a range. With none left, the range is empty. A hedge's
        // empty answer leaves the first ask out.
        // A step back's range is its own peer's chain: its empty answer
        // stands.
        let pinned = self.batches.get(&start).is_some_and(|b| b.pin.is_some());
        if blocks.is_empty() && (hedge.is_some() || (!pinned && self.doubt_empty(start, &peer))) {
            // Its claimed head inside the range with no block: unproven,
            // as batch_done would have it.
            let end = self.batches.get(&start).map_or(start, |b| start.saturating_add(u64::from(b.count)));
            let (rest, follow, now_slot) = (self.cfg.rest_ms, self.cfg.follow_slots, self.local.now_slot);
            if let Some(p) = self.peers.get_mut(&peer) {
                let claim = p.status.map_or(0, |s| s.head_slot.min(now_slot));
                if claim < end && start.saturating_sub(1).saturating_add(follow) < claim {
                    p.unproven_until = now.saturating_add(rest);
                    p.unproven_from = start;
                }
            }
            if let Some(b) = self.batches.get_mut(&start) {
                if hedge.is_some() {
                    b.hedge = None;
                } else {
                    match b.hedge.take() {
                        Some((id, q, at)) => {
                            b.state = BatchState::Asked { id, peer: q };
                            b.asked_ms = at;
                        }
                        None => {
                            b.state = BatchState::Waiting;
                            if b.tried.is_empty() {
                                b.retry_at = now.saturating_add(self.cfg.retry_ms);
                            }
                        }
                    }
                }
                b.tried.insert(peer);
            }
            return;
        }
        // Blocks that link toward a window's claimed block keep its time,
        // so a slow peer's answers keep its claim fetched; and the answer's
        // time, for its peer's bytes a second.
        if let Some(b) = self.batches.get_mut(&start) {
            b.took_ms = took;
            // A hedge still out stays out as the range's alternate: should
            // these blocks step back, its answer may replace them.
            if let Some(h) = b.hedge.take() {
                b.alt = b.alt.take().or(Some(h));
            }
        }
        if let (false, Some(p)) = (blocks.is_empty(), self.peers.get_mut(&peer)) {
            p.answered = true;
        }
        if let Some(low) = blocks.first().map(|x| x.slot) {
            for c in self.claims.values_mut() {
                if low <= c.slot {
                    c.since_ms = now;
                }
            }
        }
        if let Some(b) = self.batches.get_mut(&start) {
            b.state = BatchState::Ready { peer, blocks };
        }
    }

    /// The verdict on a second ask's answer, from its first block's
    /// outcome. Held or Known, it links: a hedge's blocks fill the range,
    /// the first ask's answer dropped when it comes; an alternate's replace
    /// the range waiting on its steps back, and drop them. Otherwise the
    /// blocks go, the range as it was, and the peer is tried for it; an
    /// invalid block or a bad copy charges it.
    fn probed(&mut self, start: u64, outcome: Outcome, fx: &mut Vec<Effect<P>>) {
        let Some(b) = self.batches.get_mut(&start) else { return };
        let Some((alt, peer, blocks, took)) = b.probe.take() else { return };
        match outcome {
            Outcome::Held | Outcome::Known => {
                if alt {
                    // Only a range waiting on its steps back is replaced.
                    if !matches!(b.state, BatchState::Ready { .. }) || b.floor >= start {
                        return;
                    }
                    b.floor = start;
                    b.steps = 0;
                } else if !matches!(b.state, BatchState::Asked { .. }) {
                    return;
                }
                b.state = BatchState::Ready { peer, blocks };
                b.took_ms = took;
                if alt {
                    self.drop_steps_below(start);
                }
            }
            Outcome::UnknownParent => {
                b.tried.insert(peer);
            }
            Outcome::Invalid | Outcome::BadCopy => {
                b.tried.insert(peer.clone());
                let why = if outcome == Outcome::Invalid { "an invalid block" } else { "a bad copy" };
                self.charge(&peer, why, fx);
            }
        }
    }

    /// Drops the steps back below the range at `start`, and theirs in
    /// turn: the chain they were asked for is gone.
    fn drop_steps_below(&mut self, start: u64) {
        let mut above = vec![start];
        while let Some(a) = above.pop() {
            let below: Vec<u64> = self
                .batches
                .iter()
                .filter(|(_, x)| x.pin.as_ref().is_some_and(|(_, at)| *at == a))
                .map(|(s, _)| *s)
                .collect();
            for s in below {
                self.batches.remove(&s);
                self.forget(|x| *x == Src::Batch { start: s });
                above.push(s);
            }
        }
    }

    /// The median of the recent range answers' times; 30 s with none.
    fn median_answer_ms(&self) -> Option<u64> {
        let mut t: Vec<u64> = self.answer_times.iter().copied().collect();
        t.sort_unstable();
        t.get(t.len() / 2).copied()
    }

    /// Whether `p` may hold blocks of the range at `start` that this node
    /// lacks: it claims a head at or past `start` and the finalized
    /// checkpoint `group`, and not a head this node holds at or below its
    /// own (up to such a head a peer's chain is this node's own, so a range
    /// from it brings nothing; a held root claimed at a higher slot is
    /// asked, and an empty answer makes it unproven).
    fn serves(&self, p: &Peer, start: u64, group: (u64, B32)) -> bool {
        p.status.is_some_and(|s| {
            s.head_slot >= start
                && (s.finalized_epoch, s.finalized_root) == group
                && !(p.head_held && s.head_slot <= self.local.head_slot)
        })
    }

    /// The best rate among the peers that fit the range at `start`, not in
    /// `skip`.
    fn best_rate(&self, start: u64, group: (u64, B32), skip: &BTreeSet<P>) -> u64 {
        self.peers
            .iter()
            .filter(|(q, p)| !skip.contains(*q) && self.askable(p) && self.serves(p, start, group))
            .map(|(_, p)| p.rate)
            .max()
            .unwrap_or(0)
    }

    /// Whether `p` may be asked a range against `best_rate`: measured at
    /// one part in [`SLOW_SHARE`] of it or more, or never measured (no
    /// range answered with blocks) and no range failed. A peer whose
    /// answers added nothing is measured at nothing.
    fn useful(p: &Peer, best_rate: u64) -> bool {
        let unmeasured = p.rate == 0 && !p.answered;
        p.rate.saturating_mul(SLOW_SHARE) >= best_rate || (unmeasured && p.fails[RANGE] == 0)
    }

    /// A peer's place for a range: first in tier, then in bytes a second,
    /// then measured (it answered a range with blocks) before not.
    fn rank(&self, p: &Peer) -> Rank {
        (self.tier(p), std::cmp::Reverse(p.rate), !p.answered)
    }

    /// The best idle peer to ask for the range at `start`: one that may be
    /// asked, isn't unproven, isn't in `skip`, is useful against the best
    /// rate ([`Self::useful`]), and claims a head at or past `start` and the
    /// finalized checkpoint `group`; first in [`Self::rank`], rotated among
    /// equals.
    fn best_idle(&mut self, start: u64, group: (u64, B32), skip: &BTreeSet<P>) -> Option<P> {
        let best_rate = self.best_rate(start, group, skip);
        let idle: Vec<(P, Rank)> = self
            .peers
            .iter()
            .filter(|(q, p)| {
                self.askable(p)
                    && self.proven(p)
                    && p.range_req.is_none()
                    && !skip.contains(*q)
                    && Self::useful(p, best_rate)
                    && self.serves(p, start, group)
            })
            .map(|(q, p)| (q.clone(), self.rank(p)))
            .collect();
        let best = idle.iter().map(|(_, k)| *k).min()?;
        let tied: Vec<P> = idle.into_iter().filter(|(_, k)| *k == best).map(|(q, _)| q).collect();
        self.pick(tied)
    }

    /// Asks `peer` for the range at `start` as a second ask: a hedge of the
    /// range that blocks import, or the alternate of one that steps back.
    fn ask_again(&mut self, start: u64, peer: P, alt: bool, fx: &mut Vec<Effect<P>>) {
        let Some(count) = self.batches.get(&start).map(|b| b.count) else { return };
        let id = self.ask(peer.clone(), Ask::Batch { start });
        let now = self.now_ms;
        if let Some(b) = self.batches.get_mut(&start) {
            if alt {
                b.alt = Some((id, peer.clone(), now));
            } else {
                b.hedge = Some((id, peer.clone(), now));
            }
        }
        fx.push(Effect::Range { peer, id, from_slot: start, count });
    }

    /// The range that blocks import, out past twice the median answer time
    /// (at least [`HEDGE_MIN_MS`]) since it was first asked, whoever has
    /// it now, is asked of the best idle peer too: the first answer that
    /// links is taken, and the slow peer isn't charged. And each of
    /// catch-up's ranges that stepped back is asked of the best idle other
    /// peer, each peer once: an answer that links replaces it and its steps
    /// back.
    fn second_asks(&mut self, group: (u64, B32), fx: &mut Vec<Effect<P>>) {
        let now = self.now_ms;
        // Before any answer's blocks were added, there is no median: the
        // floor alone.
        let wait = match self.median_answer_ms() {
            Some(m) => m.saturating_mul(2).max(HEDGE_MIN_MS),
            None => HEDGE_MIN_MS,
        };
        let low = self.batches.iter().next().and_then(|(s, b)| match &b.state {
            BatchState::Asked { peer, .. }
                if b.hedge.is_none()
                    && b.probe.is_none()
                    && b.pin.is_none()
                    && b.first_ms.unwrap_or(now).saturating_add(wait) <= now =>
            {
                Some((*s, peer.clone()))
            }
            _ => None,
        });
        if let Some((start, slow)) = low {
            // Not a peer already tried for it, nor the slow one.
            let mut skip = self.batches.get(&start).map(|b| b.tried.clone()).unwrap_or_default();
            skip.insert(slow);
            if let Some(q) = self.best_idle(start, group, &skip) {
                self.ask_again(start, q, false, fx);
            }
        }
        // A step back's own range isn't asked of another peer: its slots
        // are below catch-up's, and a block held there says nothing of the
        // chain above.
        let stepped: Vec<(u64, P, BTreeSet<P>)> = self
            .batches
            .iter()
            .filter_map(|(s, b)| match &b.state {
                BatchState::Ready { peer, .. }
                    if b.pin.is_none() && b.floor < *s && b.alt.is_none() && b.probe.is_none() =>
                {
                    Some((*s, peer.clone(), b.tried.clone()))
                }
                _ => None,
            })
            .collect();
        for (start, own, mut skip) in stepped {
            skip.insert(own);
            if let Some(q) = self.best_idle(start, group, &skip) {
                self.ask_again(start, q, true, fx);
            }
        }
    }

    /// Whether batch `start`'s empty answer from `peer` is asked of another
    /// peer: `peer` hasn't served a block held lately, it claims a head in
    /// or past the range, and an untried peer that may be asked claims so
    /// too, with the same finalized checkpoint.
    fn doubt_empty(&self, start: u64, peer: &P) -> bool {
        let Some(b) = self.batches.get(&start) else { return false };
        let Some(me) = self.peers.get(peer) else { return false };
        let Some(mine) = me.status else { return false };
        let past = |p: &Peer| self.serves(p, start, (mine.finalized_epoch, mine.finalized_root));
        self.tier(me) != 0
            && past(me)
            && self
                .peers
                .iter()
                .any(|(q, p)| q != peer && !b.tried.contains(q) && self.askable(p) && self.proven(p) && past(p))
    }

    /// What is left of batch `start` goes back to waiting, from its first
    /// block the engine didn't hold, with `peer`, when given, not asked for
    /// it again.
    /// The chain of steps back that `start` is part of, from a peer whose
    /// chain is now known not to link: the range at the top, catch-up's
    /// own, starts again from another peer, and its steps back go (they
    /// are below catch-up's ranges, so nothing of them is asked again).
    fn chain_again(&mut self, start: u64, peer: Option<&P>) {
        let mut top = start;
        while let Some((_, above)) = self.batches.get(&top).and_then(|b| b.pin.clone()) {
            if !self.batches.contains_key(&above) {
                break;
            }
            top = above;
        }
        if top != start {
            if self.batches.get(&top).is_some_and(|b| b.pin.is_some()) {
                // The range it served is gone: the steps go with it.
                self.drop_steps_below(top);
                self.batches.remove(&top);
                self.forget(|x| *x == Src::Batch { start: top });
                return;
            }
            return self.batch_again(top, peer);
        }
        if self.batches.get(&start).is_some_and(|b| b.pin.is_some()) {
            self.drop_steps_below(start);
            self.batches.remove(&start);
            self.forget(|x| *x == Src::Batch { start });
            return;
        }
        self.batch_again(start, peer);
    }

    fn batch_again(&mut self, start: u64, peer: Option<&P>) {
        let Some(b) = self.batches.remove(&start) else { return };
        let from = match &b.state {
            BatchState::Importing { blocks, left, .. } => {
                blocks.iter().find(|x| left.contains(&x.root)).map_or(start, |x| x.slot)
            }
            _ => start,
        };
        self.forget(|s| *s == Src::Batch { start });
        // The steps back waiting on this batch go too: their chain was
        // this batch's peer's.
        self.drop_steps_below(start);
        let end = start.saturating_add(u64::from(b.count));
        let mut tried = b.tried;
        if let Some(p) = peer {
            tried.insert(p.clone());
        }
        // What is left starts at or past `start`: never more than the range
        // it was, at most `batch_slots`.
        let count = u16::try_from(end.saturating_sub(from)).unwrap_or(u16::MAX);
        if count > 0 {
            let mut x = Batch::waiting(from, count);
            x.tried = tried;
            x.retry_at = self.now_ms.saturating_add(self.cfg.retry_ms);
            self.batches.entry(from).or_insert(x);
        }
    }

    /// The ranges not asked go, and with a step back its batch above, which
    /// would only step back again.
    fn drop_waiting(&mut self) {
        let gone: Vec<(u64, Option<u64>)> = self
            .batches
            .iter()
            .filter(|(_, b)| b.state == BatchState::Waiting)
            .map(|(s, b)| (*s, b.pin.as_ref().map(|(_, a)| *a)))
            .collect();
        for (start, above) in gone {
            self.batches.remove(&start);
            if let Some(a) = above {
                self.batches.remove(&a);
                self.forget(|s| *s == Src::Batch { start: a });
            }
        }
    }

    /// Batch `start`'s first block still without an outcome, `root`, has
    /// no held parent: the same peer is asked by range for the 64 slots
    /// below what it was asked so far, toward the finalized block, and
    /// this batch waits with its blocks to go to the engine again. At the
    /// finalized block's next slot its chain must link: one that doesn't
    /// is a wrong answer, the only one stepping back charges.
    fn step_back(&mut self, start: u64, root: B32, fx: &mut Vec<Effect<P>>) {
        let Some(b) = self.batches.get(&start) else { return };
        let BatchState::Importing { peer, blocks, left, .. } = &b.state else { return };
        let Some(at) = blocks.iter().position(|x| x.root == root) else { return };
        if !blocks[at..].iter().all(|x| left.contains(&x.root)) {
            return;
        }
        // Only the first block still without an outcome steps back: a
        // later one waits on it.
        if blocks.iter().find(|x| left.contains(&x.root)).map(|x| x.root) != Some(root) {
            return;
        }
        let (peer, rest, floor) = (peer.clone(), blocks[at..].to_vec(), b.floor.min(blocks[at].slot));
        let step = (8u64 << b.steps.min(8)).min(self.cfg.batch_slots);
        for x in &rest {
            if let Some(q) = self.imported.get_mut(&x.root) {
                q.retain(|(s, ..)| *s != Src::Batch { start });
            }
        }
        self.imported.retain(|_, q| !q.is_empty());
        let first = self.local.finalized_slot.saturating_add(1);
        if floor <= first {
            return self.batch_wrong(start, &peer, "a range that doesn't link to the finalized block", fx);
        }
        // At most MAX_STEPS steps back hold blocks at once (each a range
        // at most): past them, the ranges above are shelved, blocks dropped,
        // and the descent goes on. So a deep honest fork is still left,
        // with no one charged, and a fake chain is followed down to the
        // finalized block, where it is charged, holding no more.
        let stepping = self.batches.values().filter(|x| x.pin.is_some() && !x.shelved).count();
        if stepping >= MAX_STEPS {
            // The ranges above this one, up its chain, drop their blocks
            // and wait, shelved: each is asked again (a step back of its
            // own peer) once it is the lowest, as the descent goes in.
            let mut up = self.batches.get(&start).and_then(|b| b.pin.as_ref().map(|(_, a)| *a));
            while let Some(a) = up {
                let Some(x) = self.batches.get_mut(&a) else { break };
                up = x.pin.as_ref().map(|(_, above)| *above);
                if matches!(x.state, BatchState::Ready { .. }) {
                    x.state = BatchState::Waiting;
                    x.shelved = true;
                    x.alt = None;
                    x.probe = None;
                }
            }
        }
        let lo = floor.saturating_sub(step).max(first);
        if let Some(b) = self.batches.get_mut(&start) {
            b.state = BatchState::Ready { peer: peer.clone(), blocks: rest };
            b.floor = lo;
            b.steps = b.steps.saturating_add(1);
        }
        // The step back is this peer's own chain: a range at the same
        // start, asked of another peer or none, gives way to it.
        if self.batches.get(&lo).is_some_and(|x| x.pin.as_ref().map(|(_, a)| *a) != Some(start)) {
            self.batches.remove(&lo);
            self.forget(|s| *s == Src::Batch { start: lo });
        }
        let mut x = Batch::waiting(lo, u16::try_from(floor - lo).unwrap_or(u16::MAX));
        x.pin = Some((peer, start));
        // Its own step back, if its first block doesn't link either, is
        // twice as long again.
        x.steps = self.batches.get(&start).map_or(1, |b| b.steps);
        self.batches.insert(lo, x);
    }

    /// Batch `start`'s peer served a block the engine refused, or a chain
    /// that doesn't link: it is charged and rested, and the rest of the
    /// batch goes to another peer, with every other range it answered and
    /// that waits to go in: they are of the same chain.
    fn batch_wrong(&mut self, start: u64, peer: &P, why: &'static str, fx: &mut Vec<Effect<P>>) {
        self.charge(peer, why, fx);
        self.chain_again(start, Some(peer));
        let same: Vec<u64> = self
            .batches
            .iter()
            .filter(|(_, b)| matches!(&b.state, BatchState::Ready { peer: q, .. } if q == peer))
            .map(|(s, _)| *s)
            .collect();
        for s in same {
            self.chain_again(s, Some(peer));
        }
    }

    /// Whether some peer's claim keeps the node catching up; the slot to
    /// catch up to; the finalized checkpoint the most peers ahead claim
    /// (the outbound ones alone when one is ahead), then the later epoch,
    /// then the higher root; and that checkpoint again when it is later than
    /// this node's, at a block it doesn't hold, and a peer claiming it gave
    /// its block by root. That chain parts from this node's at or above its
    /// finalized block, and may part more than a range below its head: a
    /// node cut off long enough builds its own blocks up to the clock. Its
    /// ranges then go from the finalized block up, where they link. A node
    /// merely behind on the same chain, whose finality lagged, fetches again
    /// the blocks it holds above its finalized one: they come back held, a
    /// range a request.
    fn behind(&self) -> Behind {
        let l = &self.local;
        let mut behind = !self.walk.done();
        let mut target = 0u64;
        let mut ahead: Vec<(bool, Status)> = Vec::new();
        let mut backed: Vec<Checkpoint> = Vec::new();
        let mut deep: Vec<(bool, Checkpoint)> = Vec::new();
        for p in self.peers.values() {
            let Some(s) = p.status else { continue };
            if self.rested(p) || !self.proven(p) || Self::marked(p, &s.finalized_root) {
                continue;
            }
            // Blocks this node lacks, not finality it hasn't reached: the
            // peer gave its finalized block, which isn't held here yet, and
            // the root's window is open. Fetched, never a pause.
            let finalized_ahead = s.finalized_epoch > l.finalized_epoch
                && !p.claim_held
                && p.gave == Some(s.finalized_root)
                && self.claims.contains_key(&s.finalized_root);
            // A head at or below this node's, within `follow_slots`, on
            // another branch: its blocks are fetched, and fork choice
            // weighs them.
            let other_branch = !p.head_held
                && s.head_root != l.head_root
                && s.head_slot <= l.head_slot
                && s.head_slot.saturating_add(self.cfg.follow_slots) >= l.head_slot;
            // A want chain past this node's bounds reached this peer's
            // block at `slot`.
            let hinted = p.branch.map(|(slot, _)| slot.min(s.head_slot));
            // Only a claim backed by its block, given by root (the claims'
            // windows): a status alone starts nothing. A block given isn't
            // proof of finality, as its parent isn't held yet; so the claim
            // counts only as the checkpoint the ranges are fetched toward
            // (`group`, below), and a false one marks and rests its peer.
            let later_final = (s.finalized_epoch > l.finalized_epoch
                && s.finalized_slot > l.finalized_slot
                && !p.claim_held
                && p.gave == Some(s.finalized_root))
            .then_some((s.finalized_epoch, s.finalized_root));
            let ahead_now =
                if finalized_ahead || other_branch || s.head_slot > l.head_slot.saturating_add(self.cfg.follow_slots) {
                    target = target.max(s.head_slot);
                    true
                } else if let Some(slot) = hinted {
                    target = target.max(slot);
                    true
                } else {
                    false
                };
            if ahead_now {
                behind = true;
                ahead.push((p.outbound, s));
                backed.extend(later_final);
                if p.branch.is_some() {
                    deep.push((p.outbound, (s.finalized_epoch, s.finalized_root)));
                }
            }
        }
        let any_outbound = ahead.iter().any(|(o, _)| *o);
        let mut votes: BTreeMap<(u64, B32), u64> = BTreeMap::new();
        for (o, s) in &ahead {
            if *o || !any_outbound {
                *votes.entry((s.finalized_epoch, s.finalized_root)).or_insert(0) += 1;
            }
        }
        let group = votes.into_iter().max_by_key(|(k, n)| (*n, *k)).map(|(k, _)| k);
        // The group's checkpoint alone: a minority's claim arms nothing, and
        // a liar alone is the one the ranges go to, charged where its chain
        // doesn't link to the finalized block.
        let later_final = group.filter(|g| backed.contains(g));
        // The outbound peers alone when this node has one with a status,
        // ahead, trusted or not: on a chain that finalizes nothing every peer
        // claims the same checkpoint, so this is what keeps an inbound
        // minority's made-up branch from arming anything; this node chose
        // its outbound peers, and no inbound peer can unmake them. Blocks on
        // a branch that doesn't link are judged by nothing yet (no signature
        // is checked until their parent is held), so a peer whose own range
        // over its branch's top brings no block is charged (`import_next`).
        let outbound = self.peers.values().any(|p| p.outbound && p.status.is_some());
        let deep_branch = group.is_some_and(|g| deep.iter().any(|(o, c)| *c == g && (*o || !outbound)));
        Behind { behind, target: target.min(l.now_slot), group, later_final, deep_branch }
    }

    fn catch_up(&mut self, fx: &mut Vec<Effect<P>>) {
        let Behind { behind, target, group, later_final, deep_branch } = self.behind();
        // A later finalized epoch claimed than any the fetch started from
        // the finalized block for ([`Sync::restarted_for`]).
        let fresh = later_final.filter(|(e, _)| *e > self.restarted_for.0);
        if behind != self.fetching {
            self.fetching = behind;
            if behind && self.batches.is_empty() && self.walk_import.is_none() {
                self.next_slot = start_slot(&self.local, &self.cfg, fresh.is_some());
                if let Some(claim) = fresh {
                    self.restarted_for = claim;
                }
            }
        }
        if !self.walk.done() || self.walk_import.is_some() {
            return;
        }
        // A later finalized checkpoint this node doesn't hold, from a peer
        // it fetches from: once for each later epoch claimed, every range
        // goes, asked or not, and the fetch starts again from the
        // finalized block up. Ranges a range below the head, and their
        // steps back, may never reach where the chains parted while this
        // node's own blocks keep its head at the clock (cut_gate s3). An
        // answer to a range gone is dropped; blocks held stay held.
        //
        // On a chain that finalizes nothing, a deep branch does the same, at
        // most once a wait that doubles ([`BranchWait`]): blocks given by
        // root, down from a peer's head, that reach past this node's orphan
        // bounds don't link, and the engine holds no more of them than its
        // own bounds; ranges from the finalized block up link as they come.
        let first = self.local.finalized_slot.saturating_add(1);
        let final_due = fresh.filter(|_| behind && !self.from_final);
        // Not while a backed claim's fetch from the finalized block is under
        // way: it's the same fetch.
        let branch_due = behind && deep_branch && !self.from_final && self.branch.due(self.now_ms);
        if final_due.is_some() || branch_due {
            let lowest = self.batches.keys().next().copied().map_or(self.next_slot, |b| b.min(self.next_slot));
            if lowest > first {
                let starts: Vec<u64> = self.batches.keys().copied().collect();
                for start in starts {
                    self.batches.remove(&start);
                    self.forget(|s| *s == Src::Batch { start });
                }
                self.next_slot = first;
            }
            if let Some(claim) = final_due {
                self.restarted_for = claim;
            }
            if branch_due {
                self.branch.fire(self.now_ms);
            }
        }
        self.from_final = behind && later_final.is_some();
        if !behind {
            // Nothing left to fetch.
            self.branch.level(self.now_ms);
            self.drop_waiting();
            self.stalled_at = None;
            return;
        }
        self.branch.behind();
        // Every range up to the target is in, and a peer still claims more:
        // an empty range hid blocks, or a fork. After `retry_ms` the ranges
        // start again a range below the head, the peers whose head claims
        // the ranges didn't reach now unproven.
        if self.batches.is_empty() && self.next_slot > target {
            match self.stalled_at {
                None => self.stalled_at = Some(self.now_ms),
                Some(t) if t.saturating_add(self.cfg.retry_ms) <= self.now_ms => {
                    self.stalled_at = None;
                    let again = self.from_final && self.retried_for != self.restarted_for;
                    if again {
                        self.retried_for = self.restarted_for;
                    }
                    let branch_again = deep_branch && self.branch.retry();
                    self.next_slot = start_slot(&self.local, &self.cfg, again || branch_again);
                }
                Some(_) => {}
            }
        } else {
            self.stalled_at = None;
        }
        self.branch.swept(self.next_slot, target);
        while self.batches.len() < self.cfg.max_batches && self.next_slot <= target {
            let count = (target - self.next_slot + 1).min(self.cfg.batch_slots).max(1);
            let b = Batch::waiting(self.next_slot, u16::try_from(count).unwrap_or(u16::MAX));
            self.batches.insert(self.next_slot, b);
            self.next_slot = self.next_slot.saturating_add(count);
        }
        let Some(group) = group else { return };
        // The range that blocks import first: a second ask takes an idle
        // peer before any later range does.
        self.second_asks(group, fx);
        // A shelved range is asked again once it is the lowest.
        if let Some(b) = self.batches.values_mut().next() {
            b.shelved = false;
        }
        let waiting: Vec<u64> = self
            .batches
            .iter()
            .filter(|(_, b)| b.state == BatchState::Waiting && !b.shelved)
            .map(|(s, _)| *s)
            .collect();
        for start in waiting {
            let Some(b) = self.batches.get(&start) else { continue };
            let (tried, retry_at, pin) = (b.tried.clone(), b.retry_at, b.pin.clone());
            // A step back is its own peer's: gone or resting, the batch it
            // serves starts again, uncharged.
            if let Some((q, above)) = pin {
                match self.peers.get(&q).map(|p| (self.askable(p), p.range_req.is_none())) {
                    Some((true, true)) => self.ask_range(start, q, fx),
                    Some((true, false)) => {}
                    _ => {
                        self.batches.remove(&start);
                        self.batch_again(above, Some(&q));
                    }
                }
                continue;
            }
            let fits = |q: &P, p: &Peer, tried: &BTreeSet<P>| {
                self.askable(p)
                    && self.proven(p)
                    && p.range_req.is_none()
                    && !tried.contains(q)
                    && self.serves(p, start, group)
            };
            // Each free range goes to the idle peer first in tier, then in
            // bytes a second, one range a peer: no range waits on a busy
            // peer, so a new peer gets the next one at once, to be measured.
            // A peer measured at under an eighth of the best rate measured
            // among those that fit gets none while that one fits, and one
            // never measured whose range failed waits to be measured, so a
            // slow or silent peer can't hold the ranges catch-up turns on.
            let best_rate = self.best_rate(start, group, &tried);
            let eligible_of = |tried: &BTreeSet<P>| -> Vec<P> {
                let idle: Vec<(&P, &Peer)> =
                    self.peers.iter().filter(|(q, p)| fits(q, p, tried) && Self::useful(p, best_rate)).collect();
                let best = idle.iter().map(|(_, p)| self.rank(p)).min();
                idle.into_iter().filter(|(_, p)| Some(self.rank(p)) == best).map(|(q, _)| q.clone()).collect()
            };
            let mut eligible = eligible_of(&tried);
            if eligible.is_empty() && !tried.is_empty() && retry_at <= self.now_ms {
                // Every peer was tried: they are tried again.
                eligible = eligible_of(&BTreeSet::new());
                if !eligible.is_empty() {
                    if let Some(b) = self.batches.get_mut(&start) {
                        b.tried.clear();
                    }
                }
            }
            let Some(peer) = self.pick(eligible) else { continue };
            self.ask_range(start, peer, fx);
        }
    }

    /// Asks `peer` for batch `start`'s range.
    fn ask_range(&mut self, start: u64, peer: P, fx: &mut Vec<Effect<P>>) {
        {
            let count = self.batches.get(&start).map_or(0, |b| b.count);
            debug_assert!(u64::from(count) <= self.cfg.batch_slots, "a range of {count} slots");
            let id = self.ask(peer.clone(), Ask::Batch { start });
            let now = self.now_ms;
            if let Some(b) = self.batches.get_mut(&start) {
                b.state = BatchState::Asked { id, peer: peer.clone() };
                b.asked_ms = now;
                b.first_ms.get_or_insert(now);
            }
            fx.push(Effect::Range { peer, id, from_slot: start, count });
        }
    }

    /// Hands the lowest batch to the engine once it is ready; a batch with
    /// no block ends at once.
    fn import_next(&mut self, fx: &mut Vec<Effect<P>>) {
        if self.walk_import.is_some() {
            return;
        }
        loop {
            let Some((&start, b)) = self.batches.iter().next() else { return };
            let BatchState::Ready { peer, blocks } = &b.state else { return };
            let (peer, blocks, end) = (peer.clone(), blocks.clone(), start.saturating_add(u64::from(b.count)));
            if blocks.is_empty() {
                // Its own range over the top of the branch it gave by root
                // brought no block at all: blocks that don't link are judged
                // by nothing else, so that branch was made up.
                // A second time for the same top: a first could be an
                // honest home's answer cut at its time.
                let top = self.peers.get(&peer).and_then(|p| p.branch).map(|(top, _)| top);
                if let Some(top) = top.filter(|t| *t >= start && *t < end) {
                    let again = self.peers.get(&peer).is_some_and(|p| p.branch_empty == Some(top));
                    if again {
                        self.charge(&peer, "a deep branch its own range didn't hold", fx);
                    } else if let Some(p) = self.peers.get_mut(&peer) {
                        p.branch_empty = Some(top);
                    }
                }
                self.batch_done(start, &peer, None, fx);
                continue;
            }
            self.import_batch(start, peer, blocks, fx);
            return;
        }
    }

    fn import_batch(&mut self, start: u64, peer: P, blocks: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        let left: BTreeSet<B32> = blocks.iter().map(|x| x.root).collect();
        self.hand_over(blocks.clone(), &Src::Batch { start }, fx);
        if let Some(b) = self.batches.get_mut(&start) {
            b.state = BatchState::Importing { peer, blocks, left, since_ms: self.now_ms };
        }
    }

    /// Batch `start` is in, its top block at `top`. A peer that served no
    /// block of a range holding its claimed head is unproven. Blocks that
    /// link are progress however short (a home cuts its answer at what it
    /// writes in 45 s): the peer is proven, and the rest of the range, up
    /// to its claimed head, is asked again. Then the finalized claims are
    /// checked.
    fn batch_done(&mut self, start: u64, peer: &P, top: Option<(u64, B32)>, fx: &mut Vec<Effect<P>>) {
        let Some(b) = self.batches.remove(&start) else { return };
        let end = start.saturating_add(u64::from(b.count));
        let (now, rest, follow, now_slot) = (self.now_ms, self.cfg.rest_ms, self.cfg.follow_slots, self.local.now_slot);
        let mut tail = None;
        if let Some(p) = self.peers.get_mut(peer) {
            // Bytes a second: only blocks added now count, so a peer quick
            // with blocks this node holds and slow with the ones it lacks
            // ranks as slow.
            if b.fresh > 0 {
                let r = b.fresh.saturating_mul(1_000_000) / b.took_ms.max(1);
                p.rate = if p.rate == 0 { r } else { (p.rate + r) / 2 };
                if self.answer_times.len() >= ANSWER_TIMES {
                    self.answer_times.pop_front();
                }
                self.answer_times.push_back(b.took_ms);
            }
            // A head claimed at the clock's next slot is taken as at the
            // clock's, as the target is.
            let (claim, head_root) = p.status.map_or((0, [0; 32]), |s| (s.head_slot.min(now_slot), s.head_root));
            let unproven = match top {
                None => claim < end && start.saturating_sub(1).saturating_add(follow) < claim,
                // Its range reached its claimed head's slot with another
                // block: not the head it claims.
                Some((t, r)) => {
                    claim < end && t == claim && r != head_root && p.status.is_some_and(|s| s.head_slot == claim)
                }
            };
            if unproven {
                p.unproven_until = now.saturating_add(rest);
                p.unproven_from = start;
            } else if let Some((t, _)) = top {
                p.unproven_until = 0;
                if t.saturating_add(1) < end && claim > t {
                    tail = Some(t.saturating_add(1));
                }
            }
            if p.branch.is_some_and(|(slot, _)| slot < end) {
                p.branch = None;
                // Its range over the top brought blocks: no empty answer
                // stands against it.
                if top.is_some() {
                    p.branch_empty = None;
                }
            }
        }
        if let Some(from) = tail {
            let count = u16::try_from(end.saturating_sub(from)).unwrap_or(u16::MAX);
            // The rest of the range has been out since the range was: its
            // hedge's clock runs on.
            let mut x = Batch::waiting(from, count);
            x.first_ms = b.first_ms;
            self.batches.insert(from, x);
        }
        if let Some((t, _)) = top {
            self.tip_slot = self.tip_slot.max(t);
            if matches!(self.grace, Grace::Until(_)) {
                self.grace = Grace::Done;
            }
            self.check_claims(peer, t, fx);
        }
    }

    /// A finalized claim the chain `peer` itself served passed, up to
    /// `top`, without its root is false: that peer is charged once, and
    /// its claim marked. Another peer's chain judges no one.
    fn check_claims(&mut self, peer: &P, top: u64, fx: &mut Vec<Effect<P>>) {
        let fin = self.local.finalized_epoch;
        let Some(p) = self.peers.get(peer) else { return };
        let Some(s) = p.status else { return };
        let passed = s.finalized_epoch > fin && s.finalized_slot <= top;
        if passed && !p.claim_held && !Self::marked(p, &s.finalized_root) {
            self.charge(peer, "a finalized checkpoint the chain it served passed", fx);
            self.mark(peer, s.finalized_root);
        }
    }

    /// Asks for finality-only claims' blocks by root: a later finalized
    /// claim this node doesn't hold, from a peer whose head isn't ahead
    /// (ranges bring those), each peer once a root. One root at a time:
    /// the open window's, or the one asked now; a new root only four
    /// `claim_ms` after a window closed with its root not held. Proven
    /// peers' claims first, then outbound, then inbound.
    fn prove_ask(&mut self, fx: &mut Vec<Effect<P>>) {
        let l = self.local;
        let level = l.head_slot.saturating_add(self.cfg.follow_slots);
        let fresh = self.last_void.is_none_or(|t| t.saturating_add(self.cfg.claim_ms.saturating_mul(4)) <= self.now_ms);
        let mut root_now = self.proving();
        let mut due: Vec<(u8, P, B32)> = self
            .peers
            .iter()
            .filter_map(|(q, p)| {
                let s = p.status?;
                let open = s.finalized_epoch > l.finalized_epoch
                    && s.head_slot <= level
                    && !p.claim_held
                    && !Self::marked(p, &s.finalized_root)
                    && p.probed != Some(s.finalized_root);
                (open && self.askable(p) && p.roots_req.is_none()).then(|| (self.tier(p), q.clone(), s.finalized_root))
            })
            .collect();
        if root_now.is_none() && fresh {
            // A new root: the first tier's claims, rotated by the seed and
            // the picks made, and not the last window's peer while
            // another's claim is due.
            let others: Vec<&(u8, P, B32)> = due.iter().filter(|d| Some(&d.1) != self.last_window.as_ref()).collect();
            let pool: Vec<&(u8, P, B32)> = if others.is_empty() { due.iter().collect() } else { others };
            if let Some(best) = pool.iter().map(|d| d.0).min() {
                let tied: Vec<&&(u8, P, B32)> = pool.iter().filter(|d| d.0 == best).collect();
                let i = self.cfg.seed.wrapping_add(self.turn) % tied.len() as u64;
                self.turn = self.turn.wrapping_add(1);
                root_now = tied.get(usize::try_from(i).unwrap_or(0)).map(|d| d.2);
            }
        }
        due.sort_by_key(|(t, ..)| *t);
        for (_, q, root) in due {
            if root_now != Some(root) {
                continue;
            }
            if let Some(p) = self.peers.get_mut(&q) {
                p.probed = Some(root);
            }
            let id = self.ask(q.clone(), Ask::Prove { root });
            fx.push(Effect::ByRoot { peer: q, id, roots: vec![root] });
        }
    }

    /// The finality-only root fetched toward now: the open window's, or
    /// one asked by root.
    fn proving(&self) -> Option<B32> {
        self.claims.keys().next().copied().or_else(|| {
            self.reqs.values().find_map(|r| match r.ask {
                Ask::Prove { root } => Some(root),
                _ => None,
            })
        })
    }

    /// The block of `peer`'s claim: none makes the claim false; one goes to
    /// the engine, and until it is held the peer has blocks this node
    /// lacks.
    fn prove_answer(&mut self, peer: P, root: B32, blocks: Vec<Block>, fx: &mut Vec<Effect<P>>) {
        if let Err(why) = check_roots(&blocks, &[root], &self.cfg) {
            return self.wrong(&peer, &Ask::Prove { root }, why, fx);
        }
        self.good_answer(&peer, BY_ROOT);
        match blocks.into_iter().next() {
            Some(b) => {
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.gave = Some(root);
                }
                let now = self.now_ms;
                if !self.claims.contains_key(&root) {
                    self.last_window = Some(peer.clone());
                }
                self.claims.entry(root).or_insert(Claim { since_ms: now, slot: b.slot });
                self.hand_over(vec![b.clone()], &Src::Prove { peer, block: Box::new(b) }, fx)
            }
            None => {
                self.charge(&peer, "a finalized block it can't give", fx);
                self.mark(&peer, root);
            }
        }
    }

    /// Marks past their time go, and the peer may be asked for that root
    /// again; a window at or below the finalized slot closes, and one with
    /// no block held toward its root for `claim_ms` is void.
    fn claims_due(&mut self) {
        let (now, fin, life) = (self.now_ms, self.local.finalized_slot, self.cfg.claim_ms);
        for p in self.peers.values_mut() {
            if let Some((root, until)) = p.false_claim {
                if until <= now {
                    p.false_claim = None;
                    if p.probed == Some(root) {
                        p.probed = None;
                    }
                }
            }
            if p.branch.is_some_and(|(_, until)| until <= now) {
                p.branch = None;
                p.branch_empty = None;
            }
        }
        self.claims.retain(|_, c| c.slot > fin);
        let due: Vec<B32> =
            self.claims.iter().filter(|(_, c)| c.since_ms.saturating_add(life) <= now).map(|(r, _)| *r).collect();
        for root in due {
            self.void(root, false);
        }
    }

    /// `root`'s window closed with its block not held: no window for
    /// another root opens for four `claim_ms`, and the peers asked toward
    /// it may be asked again then. When the given block's parent no peer
    /// gave (`gave_up`), the peer that gave it is rested and its claim
    /// marked false, on its own answers. A window that ran out of time
    /// judges no one: a timeout is no failure.
    fn void(&mut self, root: B32, gave_up: bool) {
        let Some(c) = self.claims.remove(&root) else { return };
        // Finality passed it: nothing to wait for, no one to judge.
        if c.slot <= self.local.finalized_slot {
            return;
        }
        let now = self.now_ms;
        self.last_void = Some(now);
        let (rest, mark) = (now.saturating_add(self.cfg.rest_ms), now.saturating_add(self.cfg.mark_ms));
        for p in self.peers.values_mut() {
            if p.probed != Some(root) {
                continue;
            }
            if gave_up && p.gave == Some(root) {
                p.rest_until = p.rest_until.max(rest);
                p.rest_why = "it claimed a finalized checkpoint it didn't give";
                p.false_claim = Some((root, mark));
            } else {
                p.probed = None;
            }
            p.gave = None;
        }
        // A window closed with its root not held: whatever closed it, a
        // start for that root holds back no other.
        self.unrestart(&root);
    }

    fn batch_peer(&self, start: u64) -> Option<P> {
        match &self.batches.get(&start)?.state {
            BatchState::Importing { peer, .. } => Some(peer.clone()),
            _ => None,
        }
    }

    fn outcome(&mut self, root: B32, outcome: Outcome, fx: &mut Vec<Effect<P>>) {
        let first = self.imported.get_mut(&root).and_then(|q| q.pop_front());
        if self.imported.get(&root).is_some_and(|q| q.is_empty()) {
            self.imported.remove(&root);
        }
        let src = first.map(|(s, ..)| s);
        if let Some(Src::Probe { start }) = src {
            if matches!(outcome, Outcome::Held | Outcome::Known) {
                self.held(root, fx);
            }
            return self.probed(start, outcome, fx);
        }
        match outcome {
            Outcome::Held | Outcome::Known => {
                let by = match &src {
                    Some(Src::Batch { start }) => self.batch_peer(*start),
                    Some(Src::Want { peer }) | Some(Src::Orphan { peer }) | Some(Src::Prove { peer, .. }) => {
                        Some(peer.clone())
                    }
                    // A probe's outcome went to `probed` first.
                    Some(Src::Walk) | Some(Src::Probe { .. }) | None => None,
                };
                if let Some(peer) = by {
                    self.served(root, peer, outcome == Outcome::Held);
                }
                self.held(root, fx);
                if let (Some(Src::Batch { start }), Outcome::Held) = (&src, outcome) {
                    if let Some(b) = self.batches.get_mut(start) {
                        let bytes = match &b.state {
                            BatchState::Importing { blocks, .. } => {
                                blocks.iter().find(|x| x.root == root).map_or(0, |x| x.raw.len() as u64)
                            }
                            _ => 0,
                        };
                        b.fresh = b.fresh.saturating_add(bytes.max(1));
                    }
                }
                match src {
                    Some(Src::Batch { start }) => self.batch_held(start, root, fx),
                    Some(Src::Walk) => self.walk_held(root),
                    // held() proved every claim of this root.
                    _ => {}
                }
            }
            Outcome::Invalid | Outcome::BadCopy => {
                let why = if outcome == Outcome::Invalid { "an invalid block" } else { "a bad copy" };
                match src {
                    Some(Src::Batch { start }) => {
                        if let Some(peer) = self.batch_peer(start) {
                            self.batch_wrong(start, &peer, why, fx);
                        }
                    }
                    // A bad copy of a wanted root: another peer is asked.
                    Some(Src::Want { peer }) if outcome == Outcome::BadCopy => {
                        self.charge(&peer, why, fx);
                        if let Some(w) = self.wants.get_mut(&root) {
                            w.fetched = None;
                            w.tried.insert(peer);
                        }
                    }
                    Some(Src::Want { peer }) | Some(Src::Orphan { peer }) => {
                        self.charge(&peer, why, fx);
                        self.drop_below(root, fx);
                    }
                    // A release-chain block the engine refuses: catch-up
                    // fetches the chain from its finalized block instead.
                    Some(Src::Walk) => self.walk_failed(),
                    // The claimed block, invalid: the claim is false. A bad
                    // copy is asked of the peer again after its rest.
                    Some(Src::Prove { peer, .. }) if outcome == Outcome::Invalid => {
                        self.charge(&peer, why, fx);
                        self.mark(&peer, root);
                        self.void(root, false);
                    }
                    Some(Src::Prove { peer, .. }) => {
                        self.charge(&peer, why, fx);
                        if let Some(p) = self.peers.get_mut(&peer) {
                            p.probed = None;
                            p.gave = None;
                        }
                    }
                    None if outcome == Outcome::Invalid => self.drop_below(root, fx),
                    Some(Src::Probe { .. }) | None => {}
                }
            }
            Outcome::UnknownParent => match src {
                Some(Src::Batch { start }) => self.step_back(start, root, fx),
                Some(Src::Want { peer }) => {
                    // The fetched block's own parent is missing: it is held
                    // in turn, and its parent wanted.
                    if let Some(w) = self.wants.remove(&root) {
                        if let Some((_, b)) = w.fetched {
                            self.orphan_from_want(peer, b, w.sender, fx);
                        }
                    }
                }
                Some(Src::Walk) => self.walk_failed(),
                // Held while its parents are asked of the peer that gave it,
                // if the bounds take it; ranges bring them meanwhile.
                Some(Src::Prove { peer, block }) => self.orphan(peer, *block, fx),
                Some(Src::Orphan { .. }) | None => self.drop_below(root, fx),
                Some(Src::Probe { .. }) => {}
            },
        }
    }

    /// `root` is held: the blocks waiting on it go to the engine, and a
    /// peer whose finalized claim it is is proven.
    fn held(&mut self, root: B32, fx: &mut Vec<Effect<P>>) {
        self.wants.remove(&root);
        self.claims.remove(&root);
        for p in self.peers.values_mut() {
            if p.status.is_some_and(|s| s.finalized_root == root) {
                p.claim_held = true;
            }
            if p.status.is_some_and(|s| s.head_root == root) {
                p.head_held = true;
            }
            if Self::marked(p, &root) {
                p.false_claim = None;
            }
        }
        let children: Vec<B32> = self.orphans.iter().filter(|(_, o)| o.block.parent == root).map(|(r, _)| *r).collect();
        for c in children {
            if let Some(o) = self.orphans.remove(&c) {
                let src = Src::Orphan { peer: o.peer.clone() };
                self.hand_over(vec![o.block], &src, fx);
            }
        }
    }

    fn walk_held(&mut self, root: B32) {
        let Some(w) = self.walk_import.as_mut() else { return };
        w.left.remove(&root);
        if w.left.is_empty() {
            let top = w.blocks.last().map_or(0, |b| b.slot);
            self.walk_import = None;
            self.next_slot = self.next_slot.max(top.saturating_add(1));
            self.tip_slot = self.tip_slot.max(top);
        }
    }

    /// The walk's blocks didn't go in: catch-up fetches them instead.
    fn walk_failed(&mut self) {
        if self.walk_import.take().is_some() {
            self.forget(|s| *s == Src::Walk);
            self.next_slot = start_slot(&self.local, &self.cfg, false);
        }
    }

    fn batch_held(&mut self, start: u64, root: B32, fx: &mut Vec<Effect<P>>) {
        let Some(b) = self.batches.get_mut(&start) else { return };
        let BatchState::Importing { peer, blocks, left, .. } = &mut b.state else { return };
        left.remove(&root);
        if left.is_empty() {
            let (peer, top) = (peer.clone(), blocks.last().map(|x| (x.slot, x.root)));
            self.batch_done(start, &peer, top, fx);
        }
    }

    // ---- time -----------------------------------------------------------

    fn expire(&mut self, fx: &mut Vec<Effect<P>>) {
        let now = self.now_ms;
        let late: Vec<u64> = self.reqs.iter().filter(|(_, r)| r.deadline_ms <= now).map(|(id, _)| *id).collect();
        for id in late {
            if let Some(r) = self.reqs.remove(&id) {
                self.close(&r.peer, id);
                self.failed(&r.peer, &r.ask);
            }
        }
        // Blocks handed over whose outcomes didn't all come: over again,
        // from the first with none, with no charge.
        let stalled: Vec<u64> = self
            .batches
            .iter()
            .filter(|(_, b)| {
                matches!(&b.state, BatchState::Importing { since_ms, .. }
                    if since_ms.saturating_add(self.cfg.request_ms) <= now)
            })
            .map(|(s, _)| *s)
            .collect();
        for start in stalled {
            self.batch_again(start, None);
        }
        if self.walk_import.as_ref().is_some_and(|w| w.since_ms.saturating_add(self.cfg.request_ms) <= now) {
            self.walk_again(fx);
        }
        let tries = self.cfg.want_tries;
        let stale: Vec<B32> = self
            .wants
            .iter()
            .filter(|(_, w)| {
                w.asked.is_none()
                    && w.fetched.is_none()
                    && (w.since_ms.saturating_add(self.cfg.want_ms) <= now || w.tried.len() >= tries)
            })
            .map(|(r, _)| *r)
            .collect();
        for root in stale {
            self.give_up(root, fx);
        }
        let old: Vec<B32> = self
            .orphans
            .iter()
            .filter(|(_, o)| o.since_ms.saturating_add(self.cfg.orphan_ms) <= now)
            .map(|(r, _)| *r)
            .collect();
        for root in old {
            if self.orphans.remove(&root).is_some() {
                fx.push(Effect::GaveUp { root });
                self.drop_below(root, fx);
            }
        }
        let request_ms = self.cfg.request_ms;
        for q in self.imported.values_mut() {
            q.retain(|(_, at, _)| at.saturating_add(request_ms) > now);
        }
        self.imported.retain(|_, q| !q.is_empty());
    }

    /// Blocks at or below the finalized slot can't be added: held ones go,
    /// and the catch-up starts no lower. A finalized claim of this node's
    /// finalized block now holds.
    fn below_finalized(&mut self, fx: &mut Vec<Effect<P>>) {
        let fin = self.local.finalized_slot;
        let low: Vec<B32> = self.orphans.iter().filter(|(_, o)| o.block.slot <= fin).map(|(r, _)| *r).collect();
        for root in low {
            self.orphans.remove(&root);
            fx.push(Effect::GaveUp { root });
        }
        let waiting: Vec<u64> = self
            .batches
            .iter()
            .filter(|(s, b)| {
                b.state == BatchState::Waiting && s.saturating_add(u64::from(b.count)) <= fin.saturating_add(1)
            })
            .map(|(s, _)| *s)
            .collect();
        for s in waiting {
            self.batches.remove(&s);
        }
        if self.batches.is_empty() && self.next_slot <= fin {
            self.next_slot = fin.saturating_add(1);
        }
        let l_root = self.local.finalized_root;
        for p in self.peers.values_mut() {
            if p.status.is_some_and(|s| s.finalized_root == l_root) {
                p.claim_held = true;
            }
        }
    }

    /// Statuses due, the release chain's next step, catch-up and the wants.
    fn pump(&mut self, fx: &mut Vec<Effect<P>>) {
        let every = if self.fetching { self.cfg.status_ms } else { self.cfg.status_idle_ms };
        let now = self.now_ms;
        let due: Vec<P> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                self.askable(p) && p.status_req.is_none() && p.status_at.is_none_or(|t| t.saturating_add(every) <= now)
            })
            .map(|(q, _)| q.clone())
            .collect();
        for peer in due {
            let id = self.ask(peer.clone(), Ask::Status);
            fx.push(Effect::Status { peer, id });
        }
        self.claims_due();
        self.reissue_parked(fx);
        self.walk_ask(fx);
        self.catch_up(fx);
        self.import_next(fx);
        // Roots verified votes name, and parents, before claims.
        self.wants_ask(fx);
        self.prove_ask(fx);
        // Last, after what this step imported and judged.
        self.update_gain();
        self.update_far_gain();
        let gate = self.gate();
        if gate != self.catching_up {
            self.catching_up = gate;
            fx.push(Effect::CatchingUp { on: gate });
        }
    }

    // ---- the gate ---------------------------------------------------------

    /// Whether duties pause for sync (DESIGN-sync-claims 3): until the
    /// release walk is done; at start, while the first trusted status
    /// claims a head ahead, until a range is in or `grace_slots`; and while
    /// an import moved the head forward in the last `grace_slots` clock
    /// slots and the peer that served it still claims a head more than
    /// `follow_slots` past it, unproven by no empty range, the lag to it
    /// shrinking; and (4) while far behind: this node's head
    /// more than a range behind the clock and a trusted peer's claimed head
    /// more than a range past it, as long as catch-up closes the gap to the
    /// clock ([`FarGain::closing`]). A node far behind that signs proposes on
    /// an old head and builds a fork of its own (the join devnet of 14 Nov,
    /// a restart on an empty store 2,700 blocks behind); a node a few blocks
    /// behind, as an update's restart leaves it, is not far behind and
    /// pauses nothing. No claim alone pauses anything: only blocks fork
    /// choice took do.
    fn gate(&self) -> bool {
        let now = self.local.now_slot;
        let level = self.local.head_slot.saturating_add(self.cfg.follow_slots);
        // `gaining` holds only within `grace_slots` of the head's last move
        // (update_gain).
        let advancing = self.gaining
            && self.advanced.as_ref().is_some_and(|(_, q)| {
                self.peers.get(q).is_some_and(|p| self.proven(p) && p.status.is_some_and(|s| s.head_slot > level))
            });
        !self.walk.done() || matches!(self.grace, Grace::Until(t) if t > now) || advancing || self.far_behind()
    }

    /// Gate (4): far behind, and catch-up closing the gap
    /// ([`Self::update_far_gain`]).
    fn far_behind(&self) -> bool {
        self.far_gaining && self.far()
    }

    /// Far behind: this node's head more than a range behind the clock, and
    /// a trusted peer's claimed head more than a range past it.
    fn far(&self) -> bool {
        let l = &self.local;
        let range = self.cfg.batch_slots;
        l.head_slot.saturating_add(range) < l.now_slot
            && self
                .peers
                .values()
                .any(|p| self.trusted(p) && p.status.is_some_and(|s| s.head_slot > l.head_slot.saturating_add(range)))
    }

    /// Gate (4) holds while catch-up closes the gap to the clock over the
    /// last [`FAR_STALL_SLOTS`] ([`FarGain::closing`]), judged at every pass.
    /// No claim alone starts it: only blocks fork choice took move the head.
    fn update_far_gain(&mut self) {
        if !self.far() {
            self.far_gain.clear();
            self.far_gaining = false;
            return;
        }
        self.far_gaining = self.far_gain.closing(self.local.now_slot, self.local.head_slot);
    }

    /// Gate (3) holds only while catch-up gains: the lag to the advancing
    /// peer's claimed head shrank over the last `grace_slots`. A node that
    /// can't catch up signs on its head, which is safe.
    fn update_gain(&mut self) {
        let now = self.local.now_slot;
        let lag = self.advanced.as_ref().filter(|(at, _)| at.saturating_add(self.cfg.grace_slots) > now).and_then(
            |(_, q)| {
                let s = self.peers.get(q)?.status?;
                Some(s.head_slot.min(self.local.now_slot).saturating_sub(self.local.head_slot))
            },
        );
        let Some(lag) = lag else {
            self.gain = None;
            self.gaining = false;
            return;
        };
        match self.gain {
            None => {
                self.gain = Some((now, lag));
                self.gaining = true;
            }
            Some((since, before)) if since.saturating_add(self.cfg.grace_slots) <= now => {
                self.gaining = lag < before;
                self.gain = Some((now, lag));
            }
            Some(_) => {}
        }
    }

    /// The first status from a trusted peer: claiming a head ahead, it
    /// starts the start's pause.
    fn start_grace(&mut self, peer: &P, s: &Status) {
        if self.grace != Grace::Before || !self.peers.get(peer).is_some_and(|p| self.trusted(p)) {
            return;
        }
        let ahead = s.head_slot > self.local.head_slot.saturating_add(self.cfg.follow_slots);
        self.grace =
            if ahead { Grace::Until(self.local.now_slot.saturating_add(self.cfg.grace_slots)) } else { Grace::Done };
    }

    /// The head moved forward onto a block a peer served: that import
    /// advanced it. A head whose outcome hasn't come waits for it.
    fn note_head(&mut self, old: Local) {
        let l = self.local;
        if l.head_root == old.head_root || l.head_slot <= old.head_slot {
            return;
        }
        match self.recent.iter().rev().find(|(r, _)| *r == l.head_root) {
            Some((_, q)) => self.advanced = Some((self.local.now_slot, q.clone())),
            None => self.head_waits = Some(l.head_root),
        }
    }

    /// `peer` served `root`, now held. Only if it was added now (`fresh`,
    /// not held before): the peer is proven (tier 0 for [`SERVED_MS`]),
    /// and if the head moved onto it, the import advanced the head.
    fn served(&mut self, root: B32, peer: P, fresh: bool) {
        if !fresh {
            return;
        }
        if let Some(p) = self.peers.get_mut(&peer) {
            p.served_ms = Some(self.now_ms);
        }
        if self.head_waits == Some(root) {
            self.head_waits = None;
            self.advanced = Some((self.local.now_slot, peer.clone()));
        }
        if self.recent.len() >= 2 * MAX_ANSWER_BLOCKS {
            self.recent.pop_front();
        }
        self.recent.push_back((root, peer));
    }

    /// A peer whose claims count for `heard` and the start: an accepted
    /// status, not resting, not unproven.
    fn trusted(&self, p: &Peer) -> bool {
        p.status.is_some() && !self.rested(p) && self.proven(p)
    }

    // ---- reads ----------------------------------------------------------

    /// Whether duties pause for sync ([`Self::gate`]): the node signs
    /// nothing then.
    pub fn catching_up(&self) -> bool {
        self.catching_up
    }

    /// Whether ranges are being fetched: some peer claims blocks this node
    /// lacks. It pauses nothing.
    pub fn fetching(&self) -> bool {
        self.fetching
    }

    /// The trusted peers: an accepted status, not resting, not unproven.
    pub fn trusted_peers(&self) -> usize {
        self.peers.values().filter(|p| self.trusted(p)).count()
    }

    /// Sync's word to `sm::follow`, as the shell gives it each pass:
    /// whether duties pause, whether a trusted peer's status came, and
    /// whether a trusted peer is up. A peer refused, resting or unproven
    /// counts for neither, so a lone liar can't keep a node from following
    /// alone ([`follow::Cfg::alone_ms`]).
    pub fn follow_word(&self) -> follow::Event {
        follow::Event::Sync { catching_up: self.catching_up, heard: self.heard(), peers: self.trusted_peers() > 0 }
    }

    /// Blocks linked back from the release checkpoint and the lowest slot
    /// reached. A finished or rejected walk no longer reports progress.
    pub fn release_walk(&self) -> Option<(u64, Option<u64>)> {
        match &self.walk {
            Walk::Going { chain, below, .. } => Some((chain.len() as u64, *below)),
            Walk::Done { .. } | Walk::Stuck => None,
        }
    }

    /// The release chain once whole: the checkpoint block's slot and the
    /// roots above the anchor, for the store and fork choice.
    pub fn release_chain(&self) -> Option<(u64, &BTreeSet<B32>)> {
        match &self.walk {
            Walk::Done { slot, chain } => Some((*slot, chain)),
            _ => None,
        }
    }

    /// Whether a trusted peer's status has come: an accepted status from a
    /// peer not resting and not unproven.
    pub fn heard(&self) -> bool {
        self.peers.values().any(|p| self.trusted(p))
    }

    /// The blocks held for their parent.
    pub fn orphans(&self) -> usize {
        self.orphans.len()
    }

    /// The roots asked by root.
    pub fn wants(&self) -> usize {
        self.wants.len()
    }

    /// The wants whose waiting block `peer` sent: the ones charged to it
    /// if no peer gives them.
    pub fn wants_sent_by(&self, peer: &P) -> usize {
        self.wants.values().filter(|w| w.sender.as_ref() == Some(peer)).count()
    }

    /// The wants asked of `peer` first.
    pub fn wants_first_of(&self, peer: &P) -> usize {
        self.wants.values().filter(|w| w.first.as_ref() == Some(peer)).count()
    }

    /// The catch-up ranges, by start slot.
    pub fn batches(&self) -> Vec<u64> {
        self.batches.keys().copied().collect()
    }

    /// `peer`'s place in the fetch order: 0 proven (blocks of its added in
    /// the last [`SERVED_MS`]), 1 outbound, 2 inbound.
    pub fn fetch_tier(&self, peer: &P) -> Option<u8> {
        self.peers.get(peer).map(|p| self.tier(p))
    }

    /// The blocks the catch-up ranges hold, answered and not yet in.
    pub fn held_blocks(&self) -> usize {
        self.held_from(None)
    }

    /// The blocks the catch-up ranges hold from `peer` (every peer's with
    /// none).
    pub fn held_from(&self, peer: Option<&P>) -> usize {
        self.batches
            .values()
            .map(|b| match &b.state {
                BatchState::Ready { peer: q, blocks } | BatchState::Importing { peer: q, blocks, .. }
                    if peer.is_none_or(|p| p == q) =>
                {
                    blocks.len()
                }
                _ => 0,
            })
            .sum()
    }

    /// The requests open.
    pub fn open(&self) -> usize {
        self.reqs.len()
    }

    /// The peers resting now: each with when its rest ends and why.
    pub fn rests(&self) -> Vec<(P, u64, &'static str)> {
        let now = self.now_ms;
        self.peers
            .iter()
            .filter(|(_, p)| p.rest_until > now)
            .map(|(q, p)| (q.clone(), p.rest_until, p.rest_why))
            .collect()
    }

    /// The peers tracked.
    pub fn peers(&self) -> usize {
        self.peers.len()
    }

    /// Whether `peer` is tracked: an [`Event::Up`] past
    /// [`Cfg::max_peers`] is ignored.
    pub fn tracks<Q: Ord + ?Sized>(&self, peer: &Q) -> bool
    where
        P: std::borrow::Borrow<Q>,
    {
        self.peers.contains_key(peer)
    }

    /// Whether the peers tracked fill [`Cfg::max_peers`].
    pub fn full(&self) -> bool {
        self.peers.len() >= self.cfg.max_peers
    }

    /// The head roots the peers' statuses name that this machine doesn't
    /// count as held, each once, ascending: at most [`Cfg::max_peers`]. The
    /// shell checks them against its store as this node's chain changes
    /// and sends [`Event::Held`] for those it holds.
    pub fn unheld_heads(&self) -> Vec<B32> {
        let mut out: Vec<B32> =
            self.peers.values().filter(|p| !p.head_held).filter_map(|p| p.status.map(|s| s.head_root)).collect();
        out.sort_unstable();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod far_gain_tests {
    use super::{FarGain, FAR_MIN_GAIN, FAR_STALL_SLOTS};

    /// One pass at each slot from `from` to `to`, the head at `head(slot)`:
    /// the slots where catch-up closes the gap.
    fn closing(g: &mut FarGain, from: u64, to: u64, head: impl Fn(u64) -> u64) -> Vec<u64> {
        (from..=to).filter(|s| g.closing(*s, head(*s))).collect()
    }

    /// A range early in the window, then nothing: the pause ends
    /// `FAR_STALL_SLOTS` after the head's last move, not a window later.
    #[test]
    fn a_stall_ends_it_far_stall_slots_after_the_last_move() {
        let mut g = FarGain::default();
        assert!(!g.closing(100, 23), "no move yet");
        assert!(g.closing(100, 87), "a range in");
        let on = closing(&mut g, 101, 200, |_| 87);
        assert_eq!(on, (101..100 + FAR_STALL_SLOTS).collect::<Vec<_>>());
    }

    /// Ranges 19 slots apart, each landing after its slot's first pass: the
    /// window slides, so no edge between them lifts the pause.
    #[test]
    fn ranges_19_slots_apart_keep_it_without_a_gap() {
        let head = |s: u64| 23 + 64 * (s / 19 + 1);
        let mut g = FarGain::default();
        let mut off = Vec::new();
        for s in 0..=400u64 {
            let before = if s == 0 { 23 } else { head(s - 1) };
            let first = g.closing(s, before);
            let second = g.closing(s, head(s));
            if (s > 0 && !first) || !second {
                off.push(s);
            }
        }
        assert!(off.is_empty(), "lifted at {off:?}");
    }

    /// At the clock's pace, or a little faster, the gap doesn't close by
    /// `FAR_MIN_GAIN` in a window; at twice the clock's pace it does.
    #[test]
    fn the_pace_that_closes_the_gap() {
        for (tenths, closes) in [(10u64, false), (12, false), (20, true), (35, true)] {
            let mut g = FarGain::default();
            let on = closing(&mut g, 0, 300, |s| 23 + s * tenths / 10);
            let late: Vec<u64> = on.into_iter().filter(|s| *s >= 2 * FAR_STALL_SLOTS).collect();
            let want: Vec<u64> = if closes { (2 * FAR_STALL_SLOTS..=300).collect() } else { Vec::new() };
            assert_eq!(late, want, "{tenths} tenths of the clock's pace");
        }
        // Twice the clock's pace from a standing start: told from a drip
        // once its gap has closed by `FAR_MIN_GAIN`.
        let mut g = FarGain::default();
        let on = closing(&mut g, 0, 30, |s| if s < 10 { 23 } else { 23 + 2 * (s - 10) });
        assert_eq!(on.first(), Some(&(10 + FAR_MIN_GAIN)), "{on:?}");
    }

    /// A feed slower than the chain in chunks bigger than `FAR_MIN_GAIN`
    /// (64 slots every 70, 0.9 times the clock's pace): each chunk closes
    /// the gap against the sample before it, so the pause holds for
    /// `FAR_STALL_SLOTS` after each chunk, and lifts between them.
    #[test]
    fn a_chunked_feed_slower_than_the_chain_pauses_after_each_chunk_only() {
        let mut g = FarGain::default();
        let on = closing(&mut g, 0, 300, |s| 23 + 64 * (s / 70));
        let want: Vec<u64> = (70..=300).filter(|s| s % 70 < FAR_STALL_SLOTS).collect();
        assert_eq!(on, want);
    }

    /// A reorg onto a lower slot isn't a move forward: it doesn't keep the
    /// pause past `FAR_STALL_SLOTS` from the last forward move.
    #[test]
    fn a_reorg_onto_a_lower_slot_is_no_progress() {
        let mut g = FarGain::default();
        assert!(!g.closing(100, 23));
        assert!(g.closing(100, 87), "a range in");
        assert!(g.closing(110, 85), "a reorg two slots down, within the window");
        assert!(!g.closing(100 + FAR_STALL_SLOTS, 85), "the last forward move was at 100");
    }
}

#[cfg(test)]
mod branch_wait_tests {
    use super::{BranchWait, BRANCH_WAIT_MAX};

    const REST: u64 = 600_000;

    /// A deep branch starts the fetch at once, then once a wait that
    /// doubles up to [`BRANCH_WAIT_MAX`].
    #[test]
    fn the_wait_doubles_to_its_most() {
        let mut w = BranchWait::new(REST);
        let mut now = 0;
        let mut gaps = Vec::new();
        let mut last = None;
        while gaps.len() < 7 {
            if w.due(now) {
                if let Some(l) = last {
                    gaps.push(now - l);
                }
                last = Some(now);
                w.fire(now);
                w.swept(1, 0);
            }
            now += 1_000;
        }
        assert_eq!(gaps, [REST, 2 * REST, 4 * REST, 8 * REST, BRANCH_WAIT_MAX, BRANCH_WAIT_MAX, BRANCH_WAIT_MAX]);
    }

    /// While a fetch's sweep is under way it isn't started again, however
    /// long a slow link makes it: past the wait, not before it's swept.
    #[test]
    fn a_sweep_longer_than_the_wait_isnt_started_again() {
        let mut w = BranchWait::new(REST);
        w.fire(0);
        w.swept(500, 900);
        assert!(!w.due(3 * REST), "still sweeping");
        w.swept(901, 900);
        assert!(w.due(3 * REST), "swept: due again past its wait");
    }

    /// One stall retry from the finalized block a fetch.
    #[test]
    fn a_fetch_gets_one_stall_retry_from_the_finalized_block() {
        let mut w = BranchWait::new(REST);
        assert!(!w.retry(), "no fetch yet");
        w.fire(0);
        assert!(w.retry());
        assert!(!w.retry(), "spent");
        w.swept(2, 1);
        w.fire(REST);
        assert!(w.retry(), "the next fetch's");
    }

    /// Once this node has stayed out of behind for `rest_ms`, the next deep
    /// branch is a new one, its wait back to `rest_ms` after the one running
    /// out; a pass or a few out of behind resets nothing.
    #[test]
    fn the_wait_resets_once_level_for_rest_ms() {
        let mut w = BranchWait::new(REST);
        for t in [0, REST, 3 * REST] {
            w.fire(t);
            w.swept(2, 1);
        }
        // Level for a moment only: the doubling stands.
        w.level(3 * REST + 1_000);
        w.behind();
        assert!(!w.due(6 * REST));
        assert!(w.due(7 * REST));
        w.fire(7 * REST);
        w.swept(2, 1);
        assert!(!w.due(14 * REST), "16 rest_ms after a moment level");
        // Level for rest_ms: the next wait is rest_ms again, after this one.
        w.level(8 * REST);
        w.level(9 * REST);
        assert!(!w.due(9 * REST), "a reset fires no sooner than the wait running out");
        assert!(w.due(15 * REST));
        w.fire(15 * REST);
        w.swept(2, 1);
        assert!(w.due(16 * REST), "rest_ms after a reset, not 32 rest_ms");
    }
}
