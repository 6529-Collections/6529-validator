//! The driver's extension points: what duties, the vote check, sync, the
//! network and the mempool do in a pass, each a trait the work that builds
//! it implements. A point nothing implements is absent ([`Ports`]), and the
//! driver says so: its inbox is closed, pushes to it come back
//! [`super::inbox::Pushed::Closed`], and the snapshot counts what had
//! nowhere to go. Nothing here pretends to do the work.
//!
//! **The engine is read-only to a port.** A port reads the engine through
//! [`Cx::chain`], a shared borrow: every write is the driver's, in its
//! order (`choice`'s module doc). A port's writes are requests the driver
//! carries out after the call returns: blocks to import, an old day's
//! lists to store ([`Cx::store_lists`]), sync's release checkpoint
//! ([`Cx::release`]) and its follow state ([`Cx::set_following`]).
//!
//! **Imports.** A port hands blocks to ENGINE.md 4's path through
//! [`Cx::import`], which numbers each. The driver receives them once the
//! call returns, in order, and the port reads what became of each in its
//! next call ([`Cx::outcomes`]): sync charges a wrong answer to the peer
//! that served it, and duties see their own block added.

use std::sync::Arc;
use std::time::Duration;

use chain_tx::codes::Reject;
use chain_tx::hash::B32;

use super::chain::{BlockCopy, Chain, ChainError, DoubleProposal, Gossip};
use super::choice::Choice;
use super::inbox::{AttestIn, Peer, SyncAnswer, Ticket, TxList, VotePiece};
use chain_exec::tdh::Lists;

use crate::shell::{Added, OwnEvent, OwnTx, Picked, Refused, Room};
use crate::sm::bundles::hold::Pair;
use crate::sm::forkchoice::{Release, Vote};

/// The time a pass runs at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Now {
    /// Protocol time in Unix milliseconds, as read at the pass's start.
    pub ms: u64,
    /// Whether the clock is trusted ([`super::clock::Time::may_sign`]).
    pub may_sign: bool,
    /// Fork choice's slot: the slot of the store's clock.
    pub slot: u64,
}

/// What a pass did before its duties, timed: fork choice's step at the
/// pass's start, the engine's finalize, the slot's start and the planner,
/// for the proposer's notes ([`Cx::times`], `proposer::Timing`). Each is
/// real time (`std::time::Instant`), whatever clock the pass reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PassTimes {
    /// Fork choice's tick at the pass's start and its settle (fork
    /// choice's write, the keeps, the head move), less the finalize in it.
    pub choice: Duration,
    /// The engine's finalizations in the pass so far, wherever they ran,
    /// each with the index's calls around it.
    pub finalize: Duration,
    /// The blocks those finalizations committed.
    pub finalized: u64,
    /// The slot's start: the copies held for the slot judged
    /// (`Chain::slot_began`), the blocks that waited for a TDH day, the
    /// rosters fork choice waits for, and the votes due, less the finalize
    /// in them.
    pub slot_start: Duration,
    /// The planner, in the duties' run; `None` before it ran, or with no
    /// planner.
    pub plan: Option<Duration>,
}

/// A block a port handed to import, numbered in the order the driver took
/// them, across every port.
pub type ImportId = u64;

/// What became of a block a port handed to import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Imported {
    /// Valid, added by fork choice and kept.
    Added,
    /// The engine holds, judged or waits for the root already.
    AlreadyHeld,
    /// Executed and invalid, its root marked; or its parent is marked
    /// invalid.
    Invalid,
    /// It failed the copy check.
    BadCopy,
    /// It waits for its parent, which the engine asks for by root.
    UnknownParent,
    /// It waits for its slot or this node's TDH day.
    Waiting,
    /// Valid, and fork choice refused it (8.8: off the finalized chain,
    /// its slot not begun, the release chain); or, in the run a store
    /// behind the release holds it only in the engine, off the walked
    /// release chain, unexecuted (`DropWhy::OffRelease`).
    Refused,
    /// Not taken: its parent not held above the finalized block, or a
    /// bound full.
    Dropped,
}

/// One import's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub id: ImportId,
    /// Its root, once its bytes gave one.
    pub root: Option<B32>,
    pub imported: Imported,
    /// Whether the driver charged its sender: `true` exactly when the
    /// engine executed it, found it invalid, and the driver gave the
    /// network the penalty (`NetPort::penalize`). An `Invalid` that isn't
    /// charged is a block on a parent marked invalid, a duplicate of an
    /// invalid root, or a penalty with no network wired: the port charges
    /// those itself if it should.
    pub charged: bool,
}

/// What an extension point works with in a call: the engine, fork choice
/// and the holding to read, the outcomes of its earlier imports, and the
/// blocks it hands to import.
pub struct Cx<'a, C> {
    /// The engine, to read.
    pub chain: &'a C,
    pub choice: &'a Choice,
    pub now: Now,
    net: Option<&'a mut dyn NetPort>,
    pool: Option<&'a mut dyn Pool<C>>,
    outcomes: Vec<Outcome>,
    next: ImportId,
    import: Vec<(ImportId, BlockCopy)>,
    lists: Vec<(u32, B32, Lists)>,
    release: Option<Release>,
    following: Option<Follow>,
    /// Sync's stop from a slot to come ([`Cx::stop_from`]).
    stop_from: Option<(u64, Follow)>,
    /// The follow state as the last pass left it.
    follows: Follow,
    /// Whether sync has heard a trusted peer's status, as the last pass
    /// left it ([`Cx::peer_heard`]).
    heard: bool,
    /// Sync's word on it in this call ([`Cx::set_heard`]).
    heard_set: Option<bool>,
    /// Whether the node read each own key's chain record.
    floor: bool,
    /// The node's own bug a port found ([`Cx::halt`]).
    halt: Option<ChainError>,
    /// What came in and when, as the driver's passes left it.
    inbound: Inbound,
    /// Blocks a port asks peers for by root ([`Cx::fetch`]).
    fetches: Vec<B32>,
    /// TDH attestations from the network for the duties (rule version 5),
    /// taken from their inbox at the pass's first step.
    attests_in: Vec<(Peer, AttestIn)>,
    /// Rule version 13's Ethereum head attestations, which come in the
    /// same inbox (`chain-eth-attest`'s one length, 278 bytes).
    eth_attests_in: Vec<(Peer, AttestIn)>,
    /// This node's own results for the TDH days a duty asked about in an
    /// earlier pass ([`Cx::own_result`]), as the engine gave them.
    own_results: std::collections::BTreeMap<u32, Option<crate::engine::agree::OwnResult>>,
    /// The days a duty asks the engine's own result for ([`Cx::ask_own`]),
    /// each on the head's applied day before it, or on the item given, the
    /// day before as it passes this round ([`Cx::ask_own_on`]).
    own_asks: Vec<(u32, Option<chain_exec::daily::TdhDailyApply>)>,
    /// TDH items whose lists a duty asks peers for ahead of their apply
    /// ([`Cx::want_lists`]).
    lists_asks: Vec<chain_exec::daily::TdhDailyApply>,
    /// What the pass did before this call, timed ([`Cx::times`]).
    times: PassTimes,
}

/// What came in from the network and when, as the driver's passes left it
/// ([`Cx::inbound`]): what the backup duty reads (8.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Inbound {
    /// When a pass last took the blocks inbox and judged what it held:
    /// every copy received before it has a verdict, or waits in the
    /// engine. 0 before the first.
    pub blocks_judged_ms: u64,
    /// When the votes step last took a checked vote piece, one that passed
    /// 8.8's check, whichever slot its vote counts from (`VotePort::heard`),
    /// or gave fork choice a vote; 0 before the first. With
    /// `last_block_ms`, the backup duty's liveness (8.2): no valid block
    /// and no checked vote piece in the last two slot lengths, and votes
    /// come every slot, empty or not.
    pub last_vote_ms: u64,
    /// When a block was last found valid (2.8); 0 before the first.
    pub last_block_ms: u64,
}

/// Whether this node follows the chain (ENGINE.md 7), as sync's follow
/// machine says: duties sign only while it does.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Follow {
    /// Catching up, or not yet known: nothing is signed.
    #[default]
    CatchingUp,
    Following,
    /// 8.7's stop: this release can't follow the network's blocks.
    Stopped(String),
}

impl<'a, C> Cx<'a, C> {
    pub(crate) fn new(
        chain: &'a C,
        choice: &'a Choice,
        now: Now,
        net: Option<&'a mut dyn NetPort>,
        pool: Option<&'a mut dyn Pool<C>>,
        outcomes: Vec<Outcome>,
        next: ImportId,
    ) -> Cx<'a, C> {
        Cx {
            chain,
            choice,
            now,
            net,
            pool,
            outcomes,
            next,
            import: Vec::new(),
            lists: Vec::new(),
            release: None,
            following: None,
            stop_from: None,
            follows: Follow::CatchingUp,
            heard: false,
            heard_set: None,
            floor: false,
            halt: None,
            inbound: Inbound::default(),
            fetches: Vec::new(),
            attests_in: Vec::new(),
            eth_attests_in: Vec::new(),
            own_results: std::collections::BTreeMap::new(),
            own_asks: Vec::new(),
            lists_asks: Vec::new(),
            times: PassTimes::default(),
        }
    }

    /// The call with what the pass did before it, timed: the duties'.
    pub(crate) fn with_times(mut self, times: PassTimes) -> Cx<'a, C> {
        self.times = times;
        self
    }

    /// What the pass did before this call, timed ([`PassTimes`]); all zero
    /// outside the duties. The pass's start is [`Now::ms`].
    pub fn times(&self) -> PassTimes {
        self.times
    }

    /// The planner's time in this pass, which the duties' run measures.
    pub(crate) fn set_plan_time(&mut self, d: Duration) {
        self.times.plan = Some(d);
    }

    /// The call with the TDH attestations the network sent since the last
    /// pass, for the duties (rule version 5).
    pub(crate) fn with_attests(
        mut self,
        attests: Vec<(Peer, AttestIn)>,
        own: std::collections::BTreeMap<u32, Option<crate::engine::agree::OwnResult>>,
    ) -> Cx<'a, C> {
        let (eth, tdh): (Vec<_>, Vec<_>) =
            attests.into_iter().partition(|(_, a)| a.bytes.len() == super::eth_attest::MSG_LEN);
        self.attests_in = tdh;
        self.eth_attests_in = eth;
        self.own_results = own;
        self
    }

    /// The TDH attestations from the network for this call, each once: the
    /// first taker has them, and gives each its verdict through
    /// [`Cx::net`].
    pub fn take_attests(&mut self) -> Vec<(Peer, AttestIn)> {
        std::mem::take(&mut self.attests_in)
    }

    /// The pass's Ethereum head attestations (rule version 13), once.
    pub fn take_eth_attests(&mut self) -> Vec<(Peer, AttestIn)> {
        std::mem::take(&mut self.eth_attests_in)
    }

    /// This node's own result for TDH day `day` as the engine gave it after
    /// the duties' last asks ([`Cx::ask_own`], `Chain::own_result`): `None`
    /// when they didn't ask for it then, `Some(None)` while the engine has
    /// none.
    pub fn own_result(&self, day: u32) -> Option<&Option<crate::engine::agree::OwnResult>> {
        self.own_results.get(&day)
    }

    /// Asks the engine for this node's own result for TDH day `day`
    /// (`Chain::own_result`) after the call returns: it comes in the next
    /// pass's [`Cx::own_result`]. The engine's wishes (a day's lists) go to
    /// its work queue.
    pub fn ask_own(&mut self, day: u32) {
        if !self.own_asks.iter().any(|(d, _)| *d == day) {
            self.own_asks.push((day, None));
        }
    }

    /// [`Cx::ask_own`] for day `day`, derived on `passing`, the day before
    /// as it passes the bar this round on the head but hasn't applied
    /// (`Chain::own_result_on`).
    pub fn ask_own_on(&mut self, day: u32, passing: chain_exec::daily::TdhDailyApply) {
        if !self.own_asks.iter().any(|(d, _)| *d == day) {
            self.own_asks.push((day, Some(passing)));
        }
    }

    /// Asks peers for `item`'s lists ahead of its apply
    /// (`Chain::want_lists`), after the call returns: the pool asks once its
    /// root's tally on the head passes a third of the bar.
    pub fn want_lists(&mut self, item: chain_exec::daily::TdhDailyApply) {
        if !self.lists_asks.contains(&item) {
            self.lists_asks.push(item);
        }
    }

    /// Asks peers for block `root`, as sync fetches a copy's missing
    /// parent: the backup duty's witness (8.2), a head that votes name and
    /// this node doesn't hold.
    pub fn fetch(&mut self, root: B32) {
        if !self.fetches.contains(&root) {
            self.fetches.push(root);
        }
    }

    /// The call with what came in and when ([`Inbound`]).
    pub fn with_inbound(mut self, inbound: Inbound) -> Cx<'a, C> {
        self.inbound = inbound;
        self
    }

    /// What came in and when, as the driver's passes left it.
    pub fn inbound(&self) -> Inbound {
        self.inbound
    }

    /// The node's own bug, found by a port: a broken invariant (P61 9.3),
    /// such as a tree without its head. After the call returns the driver
    /// stops the chain with its code, as for the engine's own halt
    /// (`Run::Off`, cause Halt), and makes none of the call's other
    /// requests. The first halt asked in a call is the one kept.
    pub fn halt(&mut self, e: ChainError) {
        if self.halt.is_none() {
            self.halt = Some(e);
        }
    }

    /// Whether a halt was asked in this call ([`Cx::halt`]): the duties
    /// after it don't run.
    pub fn halted(&self) -> bool {
        self.halt.is_some()
    }

    /// An old day's TDH lists sync fetched and checked against the item
    /// that waits on them (`SyncPort::want_lists`): the driver stores them
    /// under `key` (`Store::put_tdh`) after the call returns, then has the
    /// engine judge the blocks that waited for them.
    pub fn store_lists(&mut self, day: u32, key: B32, lists: Lists) {
        self.lists.push((day, key, lists));
    }

    /// Sync's release checkpoint (2.7, hook 9), with the release chain's
    /// roots above the anchor: the driver gives it to fork choice and has
    /// the engine take the blocks at or below its slot as old days (2.8
    /// step 7), before it stores any lists or imports anything this call
    /// asked for. Fork choice takes a release only before any block is
    /// added.
    pub fn release(&mut self, release: Release) {
        self.release = Some(release);
    }

    /// Sync's follow state for the duties, kept from this call on.
    pub fn set_following(&mut self, state: Follow) {
        self.following = Some(state);
    }

    /// Sync's stop from slot `slot` on, `gate` the stop's state: the
    /// driver puts it in force at the first pass whose slot is `slot` or
    /// later, before that pass's duties, which run before sync's own call
    /// in a pass. A start of rules this release can't run (`sync::rules`)
    /// then stops the duties for its first slot, not a pass later. Sync's
    /// next call gives it again or not: the driver keeps the word of the
    /// last call alone, none when it gave none.
    pub fn stop_from(&mut self, slot: u64, gate: Follow) {
        self.stop_from = Some((slot, gate));
    }

    /// Whether this node follows the chain, as sync last said.
    pub fn following(&self) -> &Follow {
        &self.follows
    }

    /// Sync's word on whether it has heard a trusted peer's status
    /// (`sm::sync`'s `heard`), kept from this call on. Following without
    /// one is following alone (`sm::follow`).
    pub fn set_heard(&mut self, heard: bool) {
        self.heard_set = Some(heard);
    }

    /// Whether sync has heard a trusted peer's status, as it last said:
    /// with [`Follow::Following`], this node's head is the network's as
    /// far as its peers' statuses tell, none claiming one ahead.
    pub fn peer_heard(&self) -> bool {
        self.heard
    }

    /// Whether the node read each own key's chain record
    /// (`Inboxes::floor_loaded`). No duty runs before it has; each key's
    /// start floor comes after, in the duties (`super::start_floor`).
    pub fn signer_floor_loaded(&self) -> bool {
        self.floor
    }

    pub(crate) fn with_follows(mut self, f: Follow, heard: bool, floor: bool) -> Cx<'a, C> {
        self.follows = f;
        self.heard = heard;
        self.floor = floor;
        self
    }

    /// The mempool's pool, in steps 1 (duties), 3 (votes, for the double
    /// votes' FAULTS items) and 6 (commands) when a mempool port is wired.
    pub fn pool(&mut self) -> Option<&mut (dyn Pool<C> + 'a)> {
        self.pool.as_deref_mut()
    }

    /// An own pool item through the pool, judged against the engine: C2's
    /// submit of a SignedTx, the node's own authorization or evidence.
    /// `None` with no pool here.
    pub fn add_own(&mut self, item: Vec<u8>) -> Option<Result<Added, Refused>> {
        let (chain, now) = (self.chain, self.now);
        self.pool.as_deref_mut().map(|p| p.add_own(chain, now, item))
    }

    /// A client's SignedTx through the pool as a relayed copy
    /// ([`Pool::add_relayed`]): the API mode's submit. `None` with no pool
    /// here.
    pub fn add_relayed(&mut self, item: Vec<u8>) -> Option<Result<Added, Refused>> {
        let (chain, now) = (self.chain, self.now);
        self.pool.as_deref_mut().map(|p| p.add_relayed(chain, now, item))
    }

    /// The proposer's pick for a block at `slot` on the head, within
    /// `room`. `None` with no pool here.
    pub fn pick(&mut self, slot: u64, room: &Room) -> Option<Picked> {
        let (chain, now) = (self.chain, self.now);
        self.pool.as_deref_mut().map(|p| p.pick(chain, now, slot, room))
    }

    /// A picked item the proposer's own block refused ([`Pool::refused`]).
    /// Nothing with no pool here.
    pub fn refused(&mut self, slot: u64, section: u16, item: &[u8], reject: Reject) {
        let (chain, now) = (self.chain, self.now);
        if let Some(p) = self.pool.as_deref_mut() {
            p.refused(chain, now, slot, section, item, reject);
        }
    }

    /// The network side, when one is wired: a list's verdict, the pool's
    /// own lists.
    pub fn net(&mut self) -> Option<&mut (dyn NetPort + 'a)> {
        self.net.as_deref_mut()
    }

    /// A block for ENGINE.md 4's path: the driver receives it after the
    /// call returns, in the order given, as it does a block from the
    /// network, with no verdict to give. Its outcome comes in the port's
    /// next call.
    pub fn import(&mut self, copy: BlockCopy) -> ImportId {
        let id = self.next;
        self.next += 1;
        self.import.push((id, copy));
        id
    }

    /// What became of this port's imports since its last call, each once,
    /// in the order they settled. An import still held by the engine, for
    /// a slot or a TDH day, settles as `Waiting`; one whose parent is
    /// missing as `UnknownParent`. Each outcome is final: an import that
    /// waited isn't reported again when the engine judges it later.
    pub fn outcomes(&self) -> &[Outcome] {
        &self.outcomes
    }

    pub(crate) fn into_requests(self) -> Requests {
        Requests {
            next: self.next,
            imports: self.import,
            lists: self.lists,
            release: self.release,
            following: self.following,
            stop_from: self.stop_from,
            heard: self.heard_set,
            halt: self.halt,
            fetches: self.fetches,
            own_asks: self.own_asks,
            lists_asks: self.lists_asks,
        }
    }
}

/// What a port asked of the driver in a call.
pub(crate) struct Requests {
    pub next: ImportId,
    pub imports: Vec<(ImportId, BlockCopy)>,
    pub lists: Vec<(u32, B32, Lists)>,
    pub release: Option<Release>,
    pub following: Option<Follow>,
    pub stop_from: Option<(u64, Follow)>,
    pub heard: Option<bool>,
    pub halt: Option<ChainError>,
    pub fetches: Vec<B32>,
    pub own_asks: Vec<(u32, Option<chain_exec::daily::TdhDailyApply>)>,
    pub lists_asks: Vec<chain_exec::daily::TdhDailyApply>,
}

/// An API command (ENGINE.md 8): a closure run on the driver's thread in
/// the pass's sixth step, which answers its caller itself, through a
/// one-shot channel it holds. Its imports' outcomes go nowhere.
pub type Command<C> = Box<dyn for<'a> FnOnce(&mut Cx<'a, C>) + Send>;

/// This node's duties (ENGINE.md 5): planning at each epoch start,
/// proposing and voting, and its own evidence and authorizations. It
/// signs through the chain signer and publishes through its own handles.
pub trait DutyPort<C: Chain>: Send {
    /// Whether a duty is due at `now_ms`. A duty due at a pass's start runs
    /// in its step 1. A pass that runs long checks it after each later
    /// step and yields to a duty that became due since, so the next pass
    /// starts at once with it; never in two passes running, so steps 3 to 6
    /// run at least every other pass whatever this says.
    fn due(&self, now_ms: u64) -> bool;

    /// The duties due now, first in each pass, called every pass. A block
    /// it builds and signs goes through [`Cx::import`], ENGINE.md 5's
    /// "apply the block locally through section 4's path".
    fn run(&mut self, cx: &mut Cx<'_, C>);
}

/// The check of vote pieces from the network (8.3) against the head, in
/// the pass's third step, called every pass. The port answers the network
/// itself, through each piece's ticket and its own handle to the host:
/// the verdict and what to forward (the piece as it is, the port's running
/// sum for that vote message and committee in place of the parts, or
/// nothing). It keeps those sums, at most 32 pieces each for the slot. A
/// piece whose target or head it doesn't know yet it holds (8.8's check 2:
/// at most 64 a peer, for 2 slots) and checks again in a later call, as
/// blocks arrive, within the 2 s the network waits for a verdict. It
/// returns the votes that count, for fork choice, and hands the FAULTS
/// items of the double votes it finds to the pool ([`Cx::add_own`]).
pub trait VotePort<C: Chain>: Send {
    fn pieces(&mut self, cx: &mut Cx<'_, C>, pieces: Vec<(Peer, VotePiece)>) -> Vec<Vote>;

    /// The votes answered in their own slot whose slot is over at `now`,
    /// for fork choice before the pass's duties run (8.8 check 5): a
    /// slot's maker reads the head with the last slot's votes in it, the
    /// boost gone. None from a port that holds none.
    fn due(&mut self, now: Now) -> Vec<Vote> {
        let _ = now;
        Vec::new()
    }

    /// Whether a piece passed the check since the last call, its vote
    /// counting now or at its slot's end: the backup duty's liveness reads
    /// it (8.2, `Inbound::last_vote_ms`). False from a port that keeps no
    /// such mark.
    fn heard(&mut self) -> bool {
        false
    }
}

/// Sync (ENGINE.md 7): status, following, catching up and blocks by root.
pub trait SyncPort<C: Chain>: Send {
    /// The engine lacks the block of `root`: ask peers for it by root,
    /// `from` first when given, the sender of the copy that waits on it,
    /// and charge it once on giving up.
    fn want(&mut self, root: B32, from: Option<Peer>);

    /// `from` sent a block the engine had no room for that claims a height
    /// past this node's head's next block, on a parent it doesn't hold:
    /// this node may be behind, so ask `from`'s status soon. Nothing by
    /// default.
    fn behind(&mut self, from: Peer) {
        let _ = from;
    }

    /// A block's TDH_DAILY_APPLY item at `apply_slot` waits for day
    /// `day`'s lists, which this node lacks: fetch them, check them
    /// against `apply`, store them (`Store::put_tdh` under the lists' key),
    /// through [`Cx::store_lists`]; the driver writes them and has the
    /// engine judge the blocks that waited.
    fn want_lists(&mut self, day: u32, apply: chain_exec::daily::TdhDailyApply, apply_slot: u64);

    /// Answers to sync's requests, each with its peer and the request's
    /// id, in arrival order, in the pass's fourth step; called every pass,
    /// so the outcomes of its imports come with or without answers. It
    /// gives an answer's blocks to import through [`Cx::import`], in
    /// order, and scores the peers.
    fn answers(&mut self, cx: &mut Cx<'_, C>, answers: Vec<(Peer, SyncAnswer)>);
}

/// The network side (ENGINE.md 6): what the driver tells it.
pub trait NetPort: Send {
    /// A gossip block's verdict, within 2 s of its arrival.
    fn verdict(&mut self, ticket: Ticket, verdict: Gossip);

    /// When the network stops waiting for `ticket`'s verdict, in protocol
    /// Unix milliseconds: past it the copy counted as Ignore and a verdict
    /// forwards nothing. `None` for a ticket it no longer waits on, or a
    /// network that doesn't say; the driver then gives every verdict as it
    /// comes, and holds none back for a copy's slot.
    fn verdict_due_ms(&mut self, ticket: Ticket) -> Option<u64> {
        let _ = ticket;
        None
    }

    /// The Ignore given on `ticket` was for a copy the engine had no room
    /// for (its pool full, or the copy evicted from it): it says nothing of
    /// the block, so the network answers no later copy of the message with
    /// it, and the next copy comes to the driver again. Nothing by default.
    fn unkeep(&mut self, ticket: Ticket) {
        let _ = ticket;
    }

    /// The block copies the network answered without the driver since the
    /// last call: later copies given the verdict it kept from an earlier
    /// copy of the same message, by that copy's ticket, and copies it
    /// ignored because the blocks inbox was full. Nothing by default.
    fn answered(&mut self) -> Answered {
        Answered::default()
    }

    /// `peer` sent a block whose execution made it invalid (ENGINE.md 4,
    /// step 4): it costs the peer score.
    fn penalize(&mut self, peer: &Peer, why: &str);

    /// Fetch a variant of the vote pair `pair` again, from these roots'
    /// announcers (6.5's holding, `Effect::Refetch`).
    fn refetch(&mut self, pair: Pair, roots: Vec<B32>);

    /// The pool's newly held items, as this node's own lists (6.5), but
    /// those a list the network forwards whole brought.
    fn publish_pool(&mut self, items: Vec<Vec<u8>>);

    /// A list this node took first, offered again exactly as it came
    /// (`Shell::take_again`), in case the network didn't carry it on.
    /// Nothing by default: node-net's bridge sends it on a node of one
    /// host, never a home's.
    fn resend_pool(&mut self, items: Vec<Vec<u8>>) {
        let _ = items;
    }

    /// One of this node's own TDH attestations (rule version 5), a
    /// `super::attest::AttestMsg`'s bytes, for `chain-tdh-attest`. Nothing
    /// by default: a network without the topic carries none.
    fn publish_attest(&mut self, bytes: Vec<u8>) {
        let _ = bytes;
    }

    /// One of this node's own Ethereum head attestations (rule version
    /// 13), a `super::eth_attest::EthAttestMsg`'s bytes, for
    /// `chain-eth-attest`. Nothing by default.
    fn publish_eth_attest(&mut self, bytes: Vec<u8>) {
        let _ = bytes;
    }

    /// An authorized champion signing message, for
    /// `chain-champion-keys`. Nothing by default: a network without the
    /// topic carries none.
    fn publish_champion_keys(&mut self, bytes: Vec<u8>) {
        let _ = bytes;
    }

    /// The `chain-champion-keys` messages that came since the last call,
    /// oldest first, for the champion signing service's duty, which checks
    /// them itself. None by default.
    fn take_champion_keys(&mut self) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// The check each `chain-champion-keys` message passes before the
    /// network forwards it, set once by the champion signing service's
    /// duty: its verdict is the message's. Until it is set the network
    /// forwards none. Each one not Rejected still goes to the duty
    /// ([`NetPort::take_champion_keys`]). Nothing by default.
    fn set_champion_gate(&mut self, gate: ChampionGate) {
        let _ = gate;
    }
}

/// A `chain-champion-keys` message's verdict from its bytes
/// ([`NetPort::set_champion_gate`]).
pub type ChampionGate = Arc<dyn Fn(&[u8]) -> Gossip + Send + Sync>;

/// What the network did with block copies the driver never saw
/// ([`NetPort::answered`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Answered {
    /// Later copies answered with a kept verdict, each with the ticket of
    /// the copy whose verdict it was, oldest first.
    pub kept: Vec<(Ticket, Gossip)>,
    /// Such copies past what the network lists, only counted.
    pub unlisted: u64,
    /// Copies ignored because the blocks inbox was full.
    pub inbox_full: u64,
}

/// A head move, for the mempool: the blocks of the old head's chain it
/// left and of the new one's it joined, each oldest first, from fork
/// choice's tree. A block pruned before the move was seen is in neither,
/// and an old head pruned leaves `left` empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadMove {
    pub from: Option<B32>,
    pub to: B32,
    pub left: Vec<B32>,
    pub joined: Vec<B32>,
}

/// The mempool's pools as the duties and the API's commands use them
/// (6.5), the shell's.
pub trait Pool<C>: Send {
    /// An own pool item: a SignedTx, an AuthPoolItem or a FaultPoolItem.
    /// Judged, written to own.log for a SignedTx, held and published.
    fn add_own(&mut self, chain: &C, now: Now, item: Vec<u8>) -> Result<Added, Refused>;

    /// The pick for a block at `slot` on the head, within `room` and the
    /// section caps, in block order.
    fn pick(&mut self, chain: &C, now: Now, slot: u64, room: &Room) -> Picked;

    /// What happened to this node's own transactions since the last call.
    fn own_events(&mut self) -> Vec<OwnEvent>;

    fn own(&self, tx_id: &B32) -> Option<OwnTx>;

    /// A SignedTx a client gave this node's API mode to relay (the public
    /// gateway's submit): judged, held and published as a chosen peer's
    /// copy, never written to own.log. A pool that relays nothing refuses
    /// it as full (0x0382).
    fn add_relayed(&mut self, chain: &C, now: Now, item: Vec<u8>) -> Result<Added, Refused> {
        let _ = (chain, now, item);
        Err(Refused::new(Reject::new(chain_tx::codes::PENDING_CAP)))
    }

    /// Whether the mempool holds transaction `tx_id` now: false for a pool
    /// that can't say.
    fn holds(&self, tx_id: &B32) -> bool {
        let _ = tx_id;
        false
    }

    /// Every own transaction own.log holds, with where it stands, oldest
    /// sent first, then by txId: what a send book rebuilds from after a
    /// restart. A pool that keeps no own.log holds none.
    fn own_all(&self) -> Vec<OwnTx> {
        Vec::new()
    }

    /// A picked item the proposer's own block refused at `slot`, on the
    /// head the pick read: its section (SEC_AUTH, SEC_FAULTS or SEC_TXS),
    /// its bytes as picked, and the block's refusal. The pool holds it back
    /// from picks on that head at that slot, and counts it: the pick judged
    /// it in the block's order, so a refusal means the judge and the block
    /// differ. A refusal can depend on what else the block holds, so
    /// nothing is dropped for it; the next head's judging drops what fails
    /// alone. A pool with nothing to hold back does nothing.
    fn refused(&mut self, chain: &C, now: Now, slot: u64, section: u16, item: &[u8], reject: Reject) {
        let _ = (chain, now, slot, section, item, reject);
    }
}

/// The mempool's shell (ENGINE.md 5 and 6), in the pass's fifth step. It
/// gives each list its verdict through [`Cx::net`].
pub trait TxPort<C: Chain>: Send {
    /// Its pools, which the duties and the commands reach through
    /// [`Cx::pool`].
    fn pool(&mut self) -> &mut dyn Pool<C>;

    /// The first pass after the head moved, before `lists`.
    fn head(&mut self, cx: &mut Cx<'_, C>, moved: &HeadMove);

    /// Each pass whose slot moved: expiry and hold timers.
    fn tick(&mut self, cx: &mut Cx<'_, C>);

    /// Double proposals the engine found since the last call (8.5's kind
    /// 2), before `lists`: the pools build each one's FAULTS item.
    fn double_proposals(&mut self, cx: &mut Cx<'_, C>, found: Vec<DoubleProposal>);

    /// Pool lists from the network, oldest first; called when lists came
    /// or its imports settled.
    fn lists(&mut self, cx: &mut Cx<'_, C>, lists: Vec<(Peer, TxList)>);
}

/// The index the API's queries read (ENGINE.md 8), fed from the driver
/// thread alone.
pub trait IndexPort<C: Chain>: Send {
    /// After each block kept, before the pass goes on.
    fn kept(&mut self, chain: &C, root: &B32);

    /// Just before each finalization, to the block `to`, while the tree
    /// still holds every block it finalizes. A block can be kept and
    /// finalized in one step (a release checkpoint's block, which fork
    /// choice finalizes as it is added), so its [`IndexPort::kept`] call
    /// comes after [`IndexPort::finalized`]; and a start's replay of the
    /// held blocks makes no `kept` call. An index that keeps blocks' writes
    /// until they are final takes what it lacks here. Nothing by default.
    fn finalizing(&mut self, chain: &C, to: &B32) {
        let _ = (chain, to);
    }

    /// After each finalization.
    fn finalized(&mut self, chain: &C, f: &C::Finalization);

    /// Once a pass, with the pass's interval in protocol time: the uptime
    /// log's record that the engine ran.
    fn ran(&mut self, from_ms: u64, to_ms: u64);
}

/// What the API reads beside the snapshot (ENGINE.md 8): built in the
/// pass's seventh step from the engine and fork choice, and published by
/// the port to its own readers, who never touch the engine. It must hold
/// no `State` across passes: a write to a State whose key index is shared
/// copies the whole index.
pub trait ReadPort<C: Chain>: Send {
    fn publish(&mut self, chain: &C, choice: &Choice, now: Now);
}

/// The extension points a node has wired.
pub struct Ports<C: Chain> {
    pub duties: Option<Box<dyn DutyPort<C>>>,
    pub votes: Option<Box<dyn VotePort<C>>>,
    pub sync: Option<Box<dyn SyncPort<C>>>,
    pub net: Option<Box<dyn NetPort>>,
    pub txs: Option<Box<dyn TxPort<C>>>,
    pub index: Option<Box<dyn IndexPort<C>>>,
    pub read: Option<Box<dyn ReadPort<C>>>,
}

impl<C: Chain> Default for Ports<C> {
    fn default() -> Ports<C> {
        Ports { duties: None, votes: None, sync: None, net: None, txs: None, index: None, read: None }
    }
}
