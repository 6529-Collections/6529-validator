//! The engine's network side (ENGINE.md 6) over the node's hosts: the
//! bridge between the driver's inboxes and ports and each host's chain
//! queues.
//!
//! - **Blocks from gossip** go to the driver's block inbox, each with a
//!   ticket. The driver's verdict on a ticket ([`NetPort::verdict`]) goes to
//!   every host that delivered the message, as the host's contract asks: a
//!   verdict counts on its own host only. A copy delivered by a second host
//!   while the first waits joins its ticket; one delivered after the
//!   verdict gets that verdict at once. A copy past its verdict time has
//!   counted as Ignore already and goes in without a ticket. A copy the
//!   inbox can't take is Ignore. Each ticket carries its due on the
//!   protocol clock ([`NetPort::verdict_due_ms`]): the driver holds the
//!   verdict on a copy that came before its slot began until the slot's
//!   start when that comes in time, so a relay forwards such a block then.
//! - **Transaction lists from gossip** go the same way to the transaction
//!   inbox, each marked chosen when this host dialed its peer; the
//!   mempool's port gives the verdicts. P61 6.5's hold clock starts at a
//!   list's first chosen copy, which may come after copies from peers that
//!   dialed in: such a later copy (p2p's hold copy, or a home's session
//!   host's copy of a list its onion host delivered first) goes to the
//!   inbox too, chosen and with no ticket, once a list ([`ChosenLists`]).
//!   The pool's own items go out packed into lists within the topic's caps
//!   ([`pack`]).
//! - **TDH attestations from gossip** (chain-tdh-attest, rule version 5) go
//!   the same way to the attestations inbox; the duties give the verdicts.
//!   The node's own go out one a message ([`NetPort::publish_attest`]).
//! - **Requests from peers** (chain-status, chain-blocks, chain-tdh-lists)
//!   run on the driver's thread as API commands, since the store is the
//!   engine's alone, at most [`SERVING`] at once, so peers can't fill the
//!   API's inbox: chain-tdh-lists at most [`SERVING_CHUNKS`] of them and
//!   one peer at most [`SERVING_PER_PEER`], so neither chunk requests nor
//!   a few peers can take the places a syncing node's chain-blocks need.
//!   Each answer goes back through the host that took the request; a
//!   request that can't be served is dropped, which refuses it.
//!   A chunk of a day's list ([`tdh_chunk`]) comes from the lists the store
//!   keeps beside the state, or is the byte 0x00 when it keeps none of
//!   that day under that root (P61 3.5). Each kept list's tree is computed
//!   once, off the driver's thread ([`ServedLists`]), so serving a chunk
//!   hashes nothing, and a root no kept list has is 0x00 before any list
//!   is read. The driver yields between two commands to a duty that comes
//!   due, so a flood of requests waits for the duties.
//! - **Sync's requests** ([`ChainNet::status`], [`ChainNet::blocks_by_range`],
//!   [`ChainNet::blocks_by_root`], [`ChainNet::tdh_chunk`]) go out through
//!   the newest own host ([`ChainHost::own`]) and come back to the driver's
//!   sync inbox under the id each call returned, a failure by the host's
//!   kind ([`RequestFailure`]). Sync's peers ([`ChainNet::peers`]) are the
//!   own hosts' peers.
//! - **The node's own items** (its blocks, lists and attestations,
//!   [`ChainNet::publish`]; its vote pieces, [`ChainNet::vote_out`]) go out
//!   through the newest own host only: a home's session host, never its
//!   onion host, which relays and answers only. While no own host is up
//!   they go nowhere, counted as failed.
//! - **A host that sends no own items acts as a node of its own would**
//!   (a home's onion host, rc.18). The engine's running sums are shared by
//!   both hosts and hold the node's own signers and what the session host
//!   received, so it never forwards what the engine says: it forwards a
//!   piece as it came when the piece brings a signer not yet reached on
//!   that host ([`Reached`]), and nothing otherwise. It serves the head
//!   before the slot in progress, and before an own block no own host
//!   published ([`UnsentBlocks`]), and answers no root of those blocks.
//!   A session host that hides the home's turns (W10,
//!   [`ChainHost::hides_turns`]) answers the same way, so a peer that asks
//!   it in the home's turn can't get its block before the slot's padded
//!   message took it out.
//! - **Hosts are kept by [`ChainHost::id`],** unique in the process. A
//!   home's two hosts each count their generations from 0; keyed by
//!   generation, as before rc.18, the onion host took the session host's
//!   place.
//! - **A peer the driver charges** for a block its execution found invalid
//!   ([`NetPort::penalize`]) is charged on every host, as a late Reject.
//! - **Champion signing messages** (chain-champion-keys) get the verdict of
//!   the duty's gate as they come, once p2p found their kind and size
//!   right ([`NetPort::set_champion_gate`]), and Ignore until the duty set
//!   it. The service rechecks every queued message against the current
//!   duty. Those not Rejected wait for the service
//!   ([`NetPort::take_champion_keys`]) only once the duty took any, up to
//!   [`CHAMPION_KEYS_BYTES`].

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use chain_node::driver::chain::{Chain, Gossip};
use chain_node::driver::inbox::{AttestIn, Received, SyncAnswer, SyncFailure, SyncResult, Ticket, TxList};
use chain_node::driver::ports::{Answered, ChampionGate, Command, Cx, NetPort};
use chain_node::driver::proposer::Publish;
use chain_node::driver::vote_shell::{Forward, VoteHost};
use chain_node::driver::voter::VoteOut;
use chain_node::driver::{Inboxes, Peer, Pushed};
use chain_node::engine::daily::chunks;
use chain_node::sm::bundles::hold::Pair;
use chain_node::sm::forkchoice::ChainCheckpoint;
use chain_node::store::{Known, Store};
use chain_node::sync::{SyncNet, SyncPeer};
use chain_node::wire::{self, BlocksRequest, Status};
use chain_tx::consensus::{ChainVote, CommitteeAggregate};
use chain_tx::rules::Rules;
use node_api::{Clock, B32};
use p2p::chain::{
    encode_list, list_items, ChainMessage, ChainPeer, ChainRequest, CHAIN_REQUESTS_OPEN_PER_PEER,
    CHAIN_REQUEST_TIMEOUT, CHAIN_STATUS_OPEN_PER_PEER, CHAIN_TDH_OPEN_PER_PEER, MAX_ANSWER_BYTES, MAX_TX_BYTES,
    MAX_TX_ITEMS,
};
use p2p::{
    ChainProtocol, ChainTopic, HostError, MessageId, PeerId, RequestFailure, Validation, VoteForward, VotePiece,
    VoteSchedule, VoteTicket,
};

use super::{ChainHost, ChainSink};

/// Requests from peers served at once, all hosts together: each takes a
/// place in the API's inbox until its pass runs it.
pub const SERVING: usize = 16;

/// Of the [`SERVING`] places, the most chain-tdh-lists requests hold at
/// once: a flood of chunk requests leaves 12 for chain-blocks and
/// chain-status.
pub const SERVING_CHUNKS: usize = 4;

/// Of the [`SERVING`] places, the most one peer holds at once, whatever it
/// asks: no three peers hold them all. p2p's admission caps (7 requests a
/// peer, 2 of them chunks) don't bound this, since a place is held until
/// the driver's pass runs the request.
///
/// It is what an honest peer keeps open to this node at most, p2p's open
/// caps summed: chain-blocks, chain-status and chain-tdh-lists (2, 1 and
/// 1). A place is freed when the driver runs the request, before the
/// answer is written, so an honest peer never holds more and never meets
/// this refusal; raising one of those caps raises it with them.
pub const SERVING_PER_PEER: usize = CHAIN_REQUESTS_OPEN_PER_PEER + CHAIN_STATUS_OPEN_PER_PEER + CHAIN_TDH_OPEN_PER_PEER;

// No three peers hold every place, however p2p's open caps move.
const _: () = assert!(SERVING_PER_PEER * 3 < SERVING);

/// How long a verdict is kept for a copy another host delivers later.
pub const VERDICT_KEPT: Duration = Duration::from_secs(120);

/// Verdicts kept at most.
pub const VERDICTS_KEPT: usize = 4_096;

/// Past the host's own timeout, when sync's request counts as timed out
/// whatever the host says.
const REQUEST_GRACE: Duration = Duration::from_secs(5);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

// ----------------------------------------------------------------- tickets

/// What became of a delivered copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// A new message: it goes to the driver under this ticket.
    New(Ticket),
    /// Its ticket waits already: the verdict goes to this host too.
    Joined,
    /// Judged already: this verdict, at once, given on this ticket.
    Judged(Validation, Ticket),
}

struct Pending {
    id: MessageId,
    hosts: Vec<u64>,
    /// Its due on the node's protocol clock ([`Tickets::due_ms`]).
    due_ms: u64,
}

/// The tickets of gossip blocks the driver hasn't judged yet, and the
/// verdicts of those it has, by message.
#[derive(Default)]
pub struct Tickets {
    next: Ticket,
    pending: HashMap<Ticket, Pending>,
    by_id: HashMap<MessageId, Ticket>,
    /// Tickets in the order given, with their due: the verdict time is one
    /// for the topic, so the oldest are due first.
    order: VecDeque<(Instant, Ticket)>,
    /// Each judged message's verdict, the ticket it was given on, and
    /// when it is forgotten.
    judged: HashMap<MessageId, (Validation, Ticket, Instant)>,
    /// The judged messages in the order kept, each with when it is
    /// forgotten. An entry whose message was unkept, or judged again
    /// since, no longer matches `judged` and removes nothing.
    judged_order: VecDeque<(Instant, MessageId)>,
}

impl Tickets {
    /// `host` delivered message `id`, whose verdict is due at `due`, which
    /// is `due_ms` on the node's protocol clock.
    pub fn deliver(&mut self, id: &MessageId, host: u64, due: Instant, due_ms: u64, now: Instant) -> Delivery {
        self.expire(now);
        if let Some((v, t, _)) = self.judged.get(id) {
            return Delivery::Judged(*v, *t);
        }
        if let Some(t) = self.by_id.get(id) {
            let p = self.pending.get_mut(t).expect("a ticket by id is pending");
            if !p.hosts.contains(&host) {
                p.hosts.push(host);
            }
            return Delivery::Joined;
        }
        let t = self.next;
        self.next += 1;
        self.pending.insert(t, Pending { id: id.clone(), hosts: vec![host], due_ms });
        self.by_id.insert(id.clone(), t);
        self.order.push_back((due, t));
        Delivery::New(t)
    }

    /// The driver's verdict on `ticket`: the message and the hosts it goes
    /// to; `None` for a ticket past its due or unknown.
    pub fn judge(&mut self, ticket: Ticket, v: Validation, now: Instant) -> Option<(MessageId, Vec<u64>)> {
        self.expire(now);
        let p = self.pending.remove(&ticket)?;
        self.by_id.remove(&p.id);
        while self.judged.len() >= VERDICTS_KEPT {
            let Some((at, old)) = self.judged_order.pop_front() else { break };
            self.forget(at, &old);
        }
        let kept = now + VERDICT_KEPT;
        self.judged.insert(p.id.clone(), (v, ticket, kept));
        self.judged_order.push_back((kept, p.id.clone()));
        Some((p.id, p.hosts))
    }

    /// The Ignore given on `ticket` was for a copy the driver had no room
    /// for (`NetPort::unkeep`): no later copy of its message is answered
    /// with it, so the next goes to the driver as a new message. A kept
    /// Accept or Reject, or a ticket not judged, stays as it is.
    pub fn unkeep(&mut self, ticket: Ticket) {
        let id = self
            .judged
            .iter()
            .find(|(_, (v, t, _))| *t == ticket && *v == Validation::Ignore)
            .map(|(id, _)| id.clone());
        if let Some(id) = id {
            self.judged.remove(&id);
        }
    }

    /// Forgets `id`'s verdict if it is the one kept until `at`: one
    /// unkept since, or judged again, stays as it is now.
    fn forget(&mut self, at: Instant, id: &MessageId) {
        if self.judged.get(id).is_some_and(|(_, _, kept)| *kept == at) {
            self.judged.remove(id);
        }
    }

    /// Host `id` ([`ChainHost::id`]) ended: nothing goes to it any more.
    pub fn host_gone(&mut self, id: u64) {
        self.pending.retain(|_, p| {
            p.hosts.retain(|h| *h != id);
            !p.hosts.is_empty()
        });
        let pending = &self.pending;
        self.by_id.retain(|_, t| pending.contains_key(t));
    }

    /// When the hosts stop waiting for `ticket`'s verdict, on the node's
    /// protocol clock: the due of the host that delivered it first. `None`
    /// for a ticket judged, past its due or unknown.
    pub fn due_ms(&mut self, ticket: Ticket, now: Instant) -> Option<u64> {
        self.expire(now);
        self.pending.get(&ticket).map(|p| p.due_ms)
    }

    /// Tickets waiting for a verdict.
    pub fn waiting(&self) -> usize {
        self.pending.len()
    }

    fn expire(&mut self, now: Instant) {
        while let Some(&(due, t)) = self.order.front() {
            if due > now {
                break;
            }
            self.order.pop_front();
            if let Some(p) = self.pending.remove(&t) {
                self.by_id.remove(&p.id);
            }
        }
        while let Some((kept, _)) = self.judged_order.front() {
            if *kept > now {
                break;
            }
            let (at, id) = self.judged_order.pop_front().expect("a front");
            self.forget(at, &id);
        }
    }
}

/// How many transaction lists [`ChosenLists`] keeps at most, the oldest
/// going first past it. Every chosen first copy and every hold copy puts
/// one in, and p2p's gate lets in at most 100 new chain-tx messages a
/// second and 2,048 at once on each host: over [`VERDICT_KEPT`] about
/// 14,000 a host, 28,000 for a home's two. Past the cap, a second chosen
/// copy of a list forgotten early goes to the pool too, which only offers
/// it a copy of what it holds.
pub const CHOSEN_LISTS_KEPT: usize = 32_768;

/// The transaction lists, by message ID, a copy of which from a peer a host
/// dialed has gone to the driver's inbox, each kept [`VERDICT_KEPT`]. One
/// chosen copy of a list starts P61 6.5's hold clock for what it holds, so
/// a later chosen copy is not handed on. A list whose copies so far came
/// only from peers that dialed in is not here.
#[derive(Default)]
pub struct ChosenLists {
    ids: HashMap<MessageId, Instant>,
    order: VecDeque<(Instant, MessageId)>,
}

impl ChosenLists {
    /// Whether a chosen copy of list `id` went to the inbox, within the
    /// time one is kept.
    pub fn went(&mut self, id: &MessageId, now: Instant) -> bool {
        self.expire(now);
        self.ids.contains_key(id)
    }

    /// A chosen copy of list `id` went to the inbox (the inbox took it).
    pub fn insert(&mut self, id: &MessageId, now: Instant) {
        if self.went(id, now) {
            return;
        }
        if self.ids.len() >= CHOSEN_LISTS_KEPT {
            if let Some((_, old)) = self.order.pop_front() {
                self.ids.remove(&old);
            }
        }
        let kept = now + VERDICT_KEPT;
        self.ids.insert(id.clone(), kept);
        self.order.push_back((kept, id.clone()));
    }

    fn expire(&mut self, now: Instant) {
        while let Some((kept, _)) = self.order.front() {
            if *kept > now {
                break;
            }
            let (kept, id) = self.order.pop_front().expect("a front");
            if self.ids.get(&id) == Some(&kept) {
                self.ids.remove(&id);
            }
        }
    }
}

/// When the host stops waiting for message `m`'s verdict, on the node's
/// protocol clock (`ChainNet::set_clock`), as the driver reads its receipt:
/// the host's stamp, Unix milliseconds of the system clock, plus the
/// verdict time the host gave it.
fn due_on(m: &ChainMessage, clock: Option<&dyn Clock>) -> u64 {
    let wait = u64::try_from(m.due.saturating_duration_since(m.received).as_millis()).unwrap_or(u64::MAX);
    let real = m.received_ms.saturating_add(wait);
    clock.map_or(real, |c| c.protocol_millis_at(real))
}

/// The block copies the bridge answered without the driver since the
/// driver last asked ([`NetPort::answered`]), for its arrival log: later
/// copies given a kept verdict, by the ticket that verdict was given on, at
/// most [`ANSWERS_KEPT`] listed and the rest counted, and copies ignored
/// because the blocks inbox was full. A copy a second host delivers while
/// the first host's copy of the same message waits for its verdict joins
/// that copy's ticket (`Delivery::Joined`) and is neither listed nor counted.
#[derive(Default)]
struct Answers {
    kept: Vec<(Ticket, Gossip)>,
    unlisted: u64,
    inbox_full: u64,
}

/// The kept-verdict answers listed between two passes at most.
pub const ANSWERS_KEPT: usize = 1_024;

/// The bytes of chain-champion-keys messages waiting for the duty at most;
/// past it the oldest go.
pub const CHAMPION_KEYS_BYTES: usize = 64 << 20;

/// The chain-champion-keys messages waiting for the duty, oldest first.
#[derive(Default)]
struct ChampionIn {
    /// Whether the duty took any yet: until then none waits.
    taken: bool,
    held: VecDeque<Vec<u8>>,
    bytes: usize,
    dropped: u64,
}

impl ChampionIn {
    fn push(&mut self, m: Vec<u8>) {
        if !self.taken {
            return;
        }
        self.bytes += m.len();
        self.held.push_back(m);
        while self.bytes > CHAMPION_KEYS_BYTES {
            let Some(old) = self.held.pop_front() else { break };
            self.bytes -= old.len();
            self.dropped += 1;
            if self.dropped.is_power_of_two() {
                tracing::warn!("{} chain-champion-keys messages dropped: the duty is behind", self.dropped);
            }
        }
    }

    fn take(&mut self) -> Vec<Vec<u8>> {
        self.taken = true;
        self.bytes = 0;
        self.held.drain(..).collect()
    }
}

impl Answers {
    fn kept(&mut self, ticket: Ticket, g: Gossip) {
        if self.kept.len() < ANSWERS_KEPT {
            self.kept.push((ticket, g));
        } else {
            self.unlisted += 1;
        }
    }

    fn take(&mut self) -> Answered {
        let a = std::mem::take(self);
        Answered { kept: a.kept, unlisted: a.unlisted, inbox_full: a.inbox_full }
    }
}

fn gossip_of(v: Validation) -> Gossip {
    match v {
        Validation::Accept => Gossip::Accept,
        Validation::Reject => Gossip::Reject,
        Validation::Ignore => Gossip::Ignore,
    }
}

fn validation(g: Gossip) -> Validation {
    match g {
        Gossip::Accept => Validation::Accept,
        Gossip::Reject => Validation::Reject,
        Gossip::Ignore => Validation::Ignore,
    }
}

// ----------------------------------------------------------------- serving

/// Why a request isn't served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unserved {
    /// The store holds no anchor yet.
    NoAnchor,
    /// The store lacks a block the chain names: a store fault.
    Missing(B32),
    /// The store failed a read, or a block's bytes no longer match.
    Store(String),
}

/// The head's chain at or below the finalized block, slot by slot, as
/// range requests read it: extended as finality moves, so each block is
/// walked once.
#[derive(Default)]
pub struct Canon {
    /// (slot, root), ascending, the last the finalized block.
    blocks: Vec<(u64, B32)>,
}

impl Canon {
    /// Follows the store's chain from `finalized` down to what it holds.
    pub fn follow<S: Store + ?Sized>(&mut self, store: &S, finalized: &B32) -> Result<(), Unserved> {
        if self.blocks.last().map(|b| &b.1) == Some(finalized) {
            return Ok(());
        }
        let top = self.blocks.last().copied();
        let mut walked = Vec::new();
        let mut root = *finalized;
        loop {
            let info = valid(store, &root)?;
            if let Some((slot, r)) = top {
                if info.slot <= slot {
                    if (info.slot, root) != (slot, r) {
                        // Finality never moves off its chain; a store that
                        // says so is walked again from the start.
                        self.blocks.clear();
                        return self.follow(store, finalized);
                    }
                    break;
                }
            }
            walked.push((info.slot, root));
            if info.parent == root || store.known(&info.parent).is_none() {
                // The anchor, or the oldest block the store holds.
                break;
            }
            root = info.parent;
        }
        walked.reverse();
        self.blocks.extend(walked);
        Ok(())
    }

    fn range(&self, from: u64, end: u64) -> &[(u64, B32)] {
        let lo = self.blocks.partition_point(|b| b.0 < from);
        let hi = self.blocks.partition_point(|b| b.0 < end);
        &self.blocks[lo..hi]
    }
}

fn valid<S: Store + ?Sized>(store: &S, root: &B32) -> Result<chain_node::store::BlockInfo, Unserved> {
    match store.known(root) {
        Some(Known::Valid(info)) => Ok(info),
        _ => Err(Unserved::Missing(*root)),
    }
}

/// Whether a host that sends no own items keeps a block of `block_slot`
/// from what it serves, at `slot`: one of the slot in progress or later,
/// or of a slot whose own block no own host published (`unsent`).
fn hidden(block_slot: u64, slot: u64, unsent: &BTreeSet<u64>) -> bool {
    block_slot >= slot || unsent.contains(&block_slot)
}

/// `head`, or its newest ancestor that is not [`hidden`]: the head a home's
/// onion host serves, so it never shows a block made in the slot in
/// progress (the home's own, in its turn), nor an own block the network
/// never got, until a later block builds on it.
fn before_slot<S: Store + ?Sized>(store: &S, head: B32, slot: u64, unsent: &BTreeSet<u64>) -> B32 {
    let mut root = head;
    while let Ok(info) = valid(store, &root) {
        if !hidden(info.slot, slot, unsent) || info.parent == root {
            break;
        }
        root = info.parent;
    }
    root
}

/// `b` as a host that sends no own items answers it: by root, without the
/// [`hidden`] blocks (a range stops at the head it serves already).
fn without_hidden<S: Store + ?Sized>(store: &S, b: &BlocksRequest, slot: u64, unsent: &BTreeSet<u64>) -> BlocksRequest {
    match b {
        BlocksRequest::Roots(roots) => BlocksRequest::Roots(
            roots.iter().filter(|r| !valid(store, r).is_ok_and(|i| hidden(i.slot, slot, unsent))).copied().collect(),
        ),
        other => other.clone(),
    }
}

/// What a host shows of the engine's chain: an own host ([`ChainHost::own`])
/// all of it ([`shows_all`]); a host that sends no own items, or that hides
/// the home's turns, no [`hidden`] block, as head ([`before_slot`]) or by
/// root ([`without_hidden`]).
struct Shown {
    all: bool,
    /// [`UnsentBlocks`] when the request came.
    unsent: BTreeSet<u64>,
}

impl Shown {
    /// The head it serves at `slot`.
    fn head<S: Store + ?Sized>(&self, store: &S, head: Option<B32>, slot: u64) -> Option<B32> {
        if self.all {
            head
        } else {
            head.map(|h| before_slot(store, h, slot, &self.unsent))
        }
    }

    /// The blocks request it answers at `slot`.
    fn request<S: Store + ?Sized>(&self, store: &S, b: &BlocksRequest, slot: u64) -> BlocksRequest {
        if self.all {
            b.clone()
        } else {
            without_hidden(store, b, slot, &self.unsent)
        }
    }
}

/// Whether a host shows all of the engine's chain ([`Shown`]): an own host
/// ([`ChainHost::own`]) that doesn't hide the home's turns
/// ([`ChainHost::hides_turns`]). One that does would otherwise serve the
/// home's block in its turn while the block waits for its slot's padded
/// message: a status answer and a block-sized one on its uplink, in that
/// turn alone.
fn shows_all(own: bool, hides_turns: bool) -> bool {
    own && !hides_turns
}

/// What a peer's request asks.
enum Asked {
    Status,
    Blocks(BlocksRequest),
    Chunk(chunks::Request),
}

/// The lists the store keeps, each as its server keeps it
/// ([`chunks::Served`]: its root and tree), by day and lists key.
///
/// - **Computed once** for each `(day, key)` the store keeps, when a
///   request the bridge serves sees the store keep it
///   ([`ServedLists::sync`]): one pass over each of the day's four lists,
///   on a copy of them, off the driver's thread. A request copies one day
///   at most, outside the index's lock, so a start with many kept days
///   spreads their copies (about 21 ms and 40 MB a large day) over its
///   first requests. Until a day is done its chunks are answered 0x00,
///   which costs the asker another peer and no score.
/// - **Dropped** once the store no longer keeps it.
/// - **Read first:** a request is answered from the one list of its day
///   whose root it names, hashing nothing; a root none of them has is 0x00
///   before any list is read.
///
/// It holds, for each list the store keeps, its root and its tree: about
/// 64 bytes a chunk.
#[derive(Default)]
pub struct ServedLists {
    /// `None` while the day's lists are computed.
    days: BTreeMap<(u32, B32), Option<Box<[chunks::Served; 4]>>>,
    /// Days computed since the bridge was made.
    computed: u64,
}

/// Work [`ServedLists::sync`] hands its caller to run off the driver's
/// thread.
pub type Job = Box<dyn FnOnce() + Send>;

/// The four lists in their request byte's order.
const LISTS: [chunks::List; 4] =
    [chunks::List::Wallets, chunks::List::Changes, chunks::List::Pairs, chunks::List::Actors];

impl ServedLists {
    /// Brings `index` to what `store` keeps: drops the days it let go, and
    /// hands `start` a job computing the first day it keeps that `index`
    /// lacks, on a copy of its lists: one day a call, the next at the next
    /// call. The driver's thread pays that one copy, with the index's lock
    /// let go.
    pub fn sync<S: Store + ?Sized>(index: &Arc<Mutex<ServedLists>>, store: &S, start: impl Fn(Job)) {
        let kept: BTreeSet<(u32, B32)> = store.tdh_days().into_iter().collect();
        let next = {
            let mut ix = lock(index);
            ix.days.retain(|k, _| kept.contains(k));
            kept.iter().find(|k| !ix.days.contains_key(k)).copied()
        };
        let Some((day, key)) = next else { return };
        let Some(lists) = store.tdh(day, &key) else { return };
        let lists = lists.clone();
        lock(index).days.insert((day, key), None);
        let index = index.clone();
        start(Box::new(move || {
            let served = Box::new(LISTS.map(|l| chunks::Served::of(&lists, l)));
            lock(&index).ready((day, key), served);
        }));
    }

    /// A day's lists computed. A day the store let go meanwhile stays gone.
    fn ready(&mut self, k: (u32, B32), served: Box<[chunks::Served; 4]>) {
        if let Some(slot) = self.days.get_mut(&k) {
            if slot.is_none() {
                *slot = Some(served);
                self.computed += 1;
            }
        }
    }

    /// Days computed since the bridge was made, each one pass over its
    /// four lists.
    pub fn computed(&self) -> u64 {
        self.computed
    }

    /// The days held, computed or not.
    pub fn days(&self) -> usize {
        self.days.len()
    }
}

/// The answer to a chunk request (P61 3.5) from `served`: the chunk of the
/// list kept for that day under that root, read through `lists_of`, with
/// its sibling hashes; or the byte 0x00 when no computed list of that day
/// has that root, or for a chunk past the end. `lists_of` is called only
/// for the list whose root the request names.
pub fn tdh_chunk<'a>(
    served: &ServedLists,
    lists_of: impl Fn(u32, &B32) -> Option<&'a chunks::Lists>,
    req: &chunks::Request,
) -> Vec<u8> {
    for ((day, key), kept) in served.days.range((req.cycle_day, [0u8; 32])..=(req.cycle_day, [0xFF; 32])) {
        let Some(kept) = kept else { continue };
        let list = &kept[req.list as usize - 1];
        if list.root() != req.root {
            continue;
        }
        let Some(lists) = lists_of(*day, key) else { continue };
        if let Some(bytes) = list.answer(lists, req) {
            return bytes;
        }
    }
    vec![chunks::NOT_HELD]
}

/// The chain-status answer: fork choice's finalized checkpoint and head,
/// their slots from the store, and the oldest slot whose body the node
/// holds: the anchor's, as the store keeps every body. A head below the
/// finalized block is answered as the finalized block: a peer refuses a
/// status whose finalized block is after its head (`check_status`), and
/// the driver's head follows a finalization past it anyway
/// (`Choice::take`), so this guard is a second line.
pub fn status<S: Store + ?Sized>(store: &S, head: Option<B32>, finalized: ChainCheckpoint) -> Result<Status, Unserved> {
    let fin = valid(store, &finalized.root)?;
    let head_root = head.unwrap_or(finalized.root);
    let head = valid(store, &head_root)?;
    let (head_root, head) = if head.slot < fin.slot { (finalized.root, fin) } else { (head_root, head) };
    let anchor = store.anchor().ok_or(Unserved::NoAnchor)?;
    let oldest = valid(store, &anchor.root)?;
    Ok(Status {
        finalized_epoch: finalized.epoch,
        finalized_root: finalized.root,
        finalized_slot: fin.slot,
        head_root,
        head_slot: head.slot,
        oldest_body_slot: oldest.slot,
    })
}

/// The blocks a chain-blocks request gets, within 64 blocks and the
/// answer's byte cap. A range is the head's chain, ascending, and stops at
/// the first block it can't give; roots are the blocks held, in the order
/// asked, the rest left out.
pub fn blocks<S: Store + ?Sized>(
    store: &S,
    canon: &mut Canon,
    head: Option<B32>,
    finalized: &B32,
    request: &BlocksRequest,
) -> Result<Vec<Vec<u8>>, Unserved> {
    let fits = |_: usize, bytes: usize| bytes <= MAX_ANSWER_BYTES;
    match request {
        BlocksRequest::Roots(roots) => {
            let held = roots.iter().filter_map(|r| store.block_bytes(r).ok().flatten());
            Ok(wire::pick(held, &fits))
        }
        BlocksRequest::Range { from_slot, count } => {
            let end = from_slot.saturating_add(u64::from(*count));
            canon.follow(store, finalized)?;
            let fin_slot = valid(store, finalized)?.slot;
            let mut roots: Vec<B32> = canon.range(*from_slot, end).iter().map(|b| b.1).collect();
            if end > fin_slot.saturating_add(1) {
                // Above finality: the head's chain, walked down to it.
                let mut above = Vec::new();
                let mut root = head.unwrap_or(*finalized);
                while root != *finalized {
                    let info = valid(store, &root)?;
                    if info.slot <= fin_slot {
                        break;
                    }
                    if info.slot >= *from_slot && info.slot < end {
                        above.push(root);
                    }
                    if info.slot <= *from_slot {
                        break;
                    }
                    root = info.parent;
                }
                above.reverse();
                roots.extend(above);
            }
            // Read as the answer fills; a body the store can't give ends the
            // chain there, and refuses the request if it is the first.
            let mut fault = None;
            let read = roots.iter().map_while(|r| match store.block_bytes(r) {
                Ok(Some(b)) => Some(b),
                Ok(None) => {
                    fault = Some(Unserved::Missing(*r));
                    None
                }
                Err(e) => {
                    fault = Some(Unserved::Store(e.to_string()));
                    None
                }
            });
            let out = wire::pick(read, &fits);
            match fault {
                Some(f) if out.is_empty() => Err(f),
                _ => Ok(out),
            }
        }
    }
}

// ------------------------------------------------------------------ bridge

/// What the bridge counted, for status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetCounts {
    /// Verdicts sent to a host.
    pub verdicts: u64,
    /// Of those, the ones that came past the message's verdict time.
    pub verdicts_late: u64,
    /// Gossip blocks the block inbox couldn't take, judged Ignore.
    pub blocks_dropped: u64,
    /// Transaction lists from gossip.
    pub tx_lists: u64,
    /// Of those, the ones the inbox couldn't take, judged Ignore.
    pub tx_lists_dropped: u64,
    /// Later copies of transaction lists from a peer a host dialed, handed
    /// to the inbox for P61 6.5's hold clock alone ([`ChosenLists`]).
    pub tx_hold_copies: u64,
    /// TDH attestations from gossip.
    pub attests: u64,
    /// Of those, the ones the inbox couldn't take, judged Ignore.
    pub attests_dropped: u64,
    /// Pool items too large for any list, not published.
    pub items_too_large: u64,
    /// Requests from peers answered.
    pub served: u64,
    /// Requests from peers refused: malformed, too many at once, the
    /// engine off, a store fault.
    pub refused: u64,
    /// Peers the driver charged for an invalid block, through every host.
    pub penalties: u64,
    /// Refetches asked while the vote protocol isn't wired.
    pub refetches: u64,
    /// Sync's requests sent.
    pub requests: u64,
    /// Sync's requests that failed, sent or not.
    pub requests_failed: u64,
    /// Vote pieces handed to the driver.
    pub votes: u64,
    /// Vote pieces the vote inbox couldn't take: Ignore at their time.
    pub votes_dropped: u64,
    /// This node's own vote pieces given to a host.
    pub pieces_sent: u64,
    /// Those no host took.
    pub pieces_failed: u64,
    /// The node's own blocks and lists published.
    pub published: u64,
    /// Those no host took: none up, no peer to take them, or refused.
    pub publish_failed: u64,
    /// The node's own attestations published, apart from its blocks and
    /// lists: while few peers carry chain-tdh-attest, many find no peer.
    pub attests_published: u64,
    /// Those no host took: none up, no peer on the topic, or refused.
    pub attests_failed: u64,
    /// Champion signing messages from gossip, counted on Accept or Ignore.
    /// They wait for the duty only once it took any.
    pub champion: u64,
    /// Of those that waited, the oldest that went untaken past
    /// [`CHAMPION_KEYS_BYTES`]: the duty is behind.
    pub champion_dropped: u64,
    /// The node's own champion signing messages published, apart from its
    /// blocks and lists.
    pub champion_published: u64,
    /// Those no host took: none up, no peer on the topic, or refused.
    pub champion_failed: u64,
    /// Lists the shell offered again (`NetPort::resend_pool`) that went
    /// out: each one a list the network hadn't carried on from here. Those
    /// the host refused as sent already, the usual case, aren't counted,
    /// and on a home none is offered.
    pub resent: u64,
}

#[derive(Default)]
struct Counters {
    verdicts: AtomicU64,
    verdicts_late: AtomicU64,
    blocks_dropped: AtomicU64,
    tx_lists: AtomicU64,
    tx_lists_dropped: AtomicU64,
    tx_hold_copies: AtomicU64,
    attests: AtomicU64,
    attests_dropped: AtomicU64,
    items_too_large: AtomicU64,
    served: AtomicU64,
    refused: AtomicU64,
    penalties: AtomicU64,
    refetches: AtomicU64,
    requests: AtomicU64,
    requests_failed: AtomicU64,
    votes: AtomicU64,
    votes_dropped: AtomicU64,
    pieces_sent: AtomicU64,
    pieces_failed: AtomicU64,
    published: AtomicU64,
    publish_failed: AtomicU64,
    attests_published: AtomicU64,
    attests_failed: AtomicU64,
    champion: AtomicU64,
    champion_published: AtomicU64,
    champion_failed: AtomicU64,
    resent: AtomicU64,
}

impl Counters {
    /// The counters of the node's own messages on `topic`: published, and
    /// those no host took. Attestations and champion signing messages are
    /// counted apart from blocks and lists.
    fn out(&self, topic: ChainTopic) -> (&AtomicU64, &AtomicU64) {
        match topic {
            ChainTopic::TdhAttest | ChainTopic::EthAttest => (&self.attests_published, &self.attests_failed),
            ChainTopic::ChampionKeys => (&self.champion_published, &self.champion_failed),
            ChainTopic::Block | ChainTopic::Tx => (&self.published, &self.publish_failed),
        }
    }
}

fn add(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// A host and the runtime its handle's calls run on.
#[derive(Clone)]
struct Live {
    host: ChainHost,
    rt: tokio::runtime::Handle,
    /// The host's chain peers, as its last [`PEERS_EVERY`] read gave them.
    peers: Arc<Mutex<Vec<ChainPeer>>>,
}

/// How often each host's chain peers are read for sync's
/// [`ChainNet::peers`], which runs on the driver's thread and must not wait
/// on a host.
pub const PEERS_EVERY: Duration = Duration::from_secs(1);

/// A peer as sync picks whom to ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgePeer {
    /// The peer, as the driver names it.
    pub peer: Peer,
    /// A host of this node dialed it.
    pub outbound: bool,
    /// It listens on a clearnet address, as a rack does: racks are asked
    /// first.
    pub rack: bool,
}

/// A vote piece the driver holds, by its driver ticket: the host that
/// delivered it and the host's own ticket. A piece's verdict goes back only
/// to the host that delivered it.
struct HeldVote {
    /// The delivering host's [`ChainHost::id`].
    host: u64,
    ticket: VoteTicket,
    due: Instant,
    /// On a host that sends no own items, the piece's vote, committee and
    /// counts ([`Reached`]); none on an own host or for a piece that
    /// doesn't decode.
    piece: Option<(ChainVote, u16, Vec<u8>)>,
}

/// How many slots back [`UnsentBlocks`] remembers: well past the time a
/// block takes to reach the network.
const UNSENT_SLOTS_KEPT: u64 = 64;

/// The slots of own blocks no own host published. The engine keeps such a
/// block as its head, a head no other node has; a host that sends no own
/// items serves the head before it ([`before_slot`]).
#[derive(Default)]
struct UnsentBlocks {
    slots: BTreeSet<u64>,
}

impl UnsentBlocks {
    /// Notes an own block of `slot` that no own host published.
    fn unsent(&mut self, slot: u64) {
        let keep = slot.saturating_sub(UNSENT_SLOTS_KEPT);
        self.slots.retain(|s| *s >= keep);
        self.slots.insert(slot);
    }
}

/// How many slots of votes [`Reached`] keeps, back from the newest vote
/// slot it saw: three epochs of 8 slots, past the engine's sums
/// (voteInclusionEpochs, 2 at rule version 1), which accept a repeat of a
/// vote that old.
const REACHED_SLOTS: u64 = 24;

/// One vote and committee's places reached on a host in a slot: the vote,
/// the committee, and a bit for each place.
type ReachedPlaces = (ChainVote, u16, Vec<u64>);

/// For each host that sends no own items (a home's onion host, rc.18), the
/// signers the pieces it accepted brought, by vote and committee: a node of
/// its own would hold these in its running sums. The engine's sums are
/// shared by both of the home's hosts and hold the home's own signers and
/// what the session host received, so a host that forwarded as they say
/// would pass on less than a node of its own; a peer that knows what the
/// session host sent could tell the onion host by what it doesn't pass on.
#[derive(Default)]
struct Reached {
    /// `(host, slot)`: each vote and committee's places reached, a bit each.
    by: BTreeMap<(u64, u64), Vec<ReachedPlaces>>,
    /// The newest vote slot accepted on any host.
    newest: u64,
}

impl Reached {
    /// Whether a piece of `vote`, `committee` and `counts` that `host`
    /// accepted brings a place not yet reached there; noted. Slots
    /// [`REACHED_SLOTS`] or more before the newest vote slot accepted are
    /// let go, and a piece of one is never new: a repeat or a scaled copy of
    /// an old vote goes nowhere, however its slot comes between newer ones.
    fn first(&mut self, host: u64, vote: &ChainVote, committee: u16, counts: &[u8]) -> bool {
        let slot = vote.slot;
        if slot > self.newest {
            self.newest = slot;
            let newest = slot;
            self.by.retain(|(_, s), _| s.saturating_add(REACHED_SLOTS) > newest);
        }
        if slot.saturating_add(REACHED_SLOTS) <= self.newest {
            return false;
        }
        let list = self.by.entry((host, slot)).or_default();
        let at = match list.iter().position(|(v, c, _)| v == vote && *c == committee) {
            Some(i) => i,
            None => {
                list.push((*vote, committee, Vec::new()));
                list.len() - 1
            }
        };
        let bits = &mut list[at].2;
        let mut new = false;
        for (place, _) in counts.iter().enumerate().filter(|(_, c)| **c > 0) {
            let (word, bit) = (place / 64, 1u64 << (place % 64));
            if bits.len() <= word {
                bits.resize(word + 1, 0);
            }
            new |= bits[word] & bit == 0;
            bits[word] |= bit;
        }
        new
    }

    /// Lets go of a host gone.
    fn host_gone(&mut self, host: u64) {
        self.by.retain(|(h, _), _| *h != host);
    }
}

/// What a host forwards of a piece the engine judged, given the engine's
/// `forward`. An own host ([`ChainHost::own`]) forwards it as given. A host
/// that sends no own items forwards the piece as it came when it brings a
/// signer not yet reached on that host (`new`, [`Reached::first`]), and
/// nothing otherwise, as a node of its own would: never the engine's sum,
/// which may hold the node's own signers. A scaled copy brings no new
/// signer, so it goes nowhere, as the forward bound's ruling has it.
fn host_forward(own: bool, new: bool, forward: VoteForward) -> VoteForward {
    match (own, new) {
        (true, _) => forward,
        (false, true) => VoteForward::AsIs,
        (false, false) => VoteForward::Nothing,
    }
}

/// The bridge between the driver of chain `C` and the node's hosts.
pub struct ChainNet<C: Chain + 'static> {
    /// Vote pieces waiting for the driver's verdict, by driver ticket.
    votes: Mutex<BTreeMap<Ticket, HeldVote>>,
    next_vote: AtomicU64,
    /// The vote protocol's values, given to every host as it comes up.
    vote_schedule: Mutex<Option<VoteSchedule>>,
    /// The node's protocol clock ([`ChainNet::set_clock`]): a gossiped
    /// block's receipt, which p2p stamps on the system clock, goes to the
    /// driver on it.
    clock: Mutex<Option<Arc<dyn Clock>>>,
    /// The driver's inboxes, once its core made them ([`ChainNet::attach`]).
    inboxes: OnceLock<Arc<Inboxes<C>>>,
    /// The hosts up, by [`ChainHost::id`]: the last is the newest.
    hosts: Mutex<BTreeMap<u64, Live>>,
    tickets: Mutex<Tickets>,
    /// The transaction lists a chosen copy of has gone to the inbox.
    chosen: Mutex<ChosenLists>,
    canon: Arc<Mutex<Canon>>,
    /// The lists served lately, each list's root and chunk nodes.
    served_lists: Arc<Mutex<ServedLists>>,
    serving: Arc<Mutex<Places>>,
    next_request: AtomicU64,
    counts: Arc<Counters>,
    /// Own blocks no own host published ([`UnsentBlocks`]).
    unsent: Arc<Mutex<UnsentBlocks>>,
    /// What each host that sends no own items has reached ([`Reached`]).
    reached: Mutex<Reached>,
    /// The block copies answered without the driver, for its arrival log.
    answered: Mutex<Answers>,
    /// Champion signing messages for its duty.
    champion: Mutex<ChampionIn>,
    /// The duty's check of each of them ([`NetPort::set_champion_gate`]).
    champion_gate: OnceLock<ChampionGate>,
}

impl<C: Chain + 'static> ChainNet<C> {
    /// A bridge for a driver still to be made: give its [`ChainNet::port`]
    /// to the driver's core, then the core's inboxes to
    /// [`ChainNet::attach`], and the bridge to the network
    /// ([`crate::P2pNetwork::set_chain`]). Until the inboxes come, gossip
    /// is Ignore and requests are refused.
    pub fn new() -> Arc<ChainNet<C>> {
        Arc::new(ChainNet {
            votes: Mutex::default(),
            next_vote: AtomicU64::new(0),
            vote_schedule: Mutex::default(),
            clock: Mutex::default(),
            inboxes: OnceLock::new(),
            hosts: Mutex::default(),
            tickets: Mutex::default(),
            chosen: Mutex::default(),
            canon: Arc::default(),
            served_lists: Arc::default(),
            serving: Arc::default(),
            next_request: AtomicU64::new(1),
            counts: Arc::default(),
            unsent: Arc::default(),
            reached: Mutex::default(),
            answered: Mutex::default(),
            champion: Mutex::default(),
            champion_gate: OnceLock::new(),
        })
    }

    /// The driver's inboxes, where the bridge hands what comes in. The
    /// first call sets them; `false` for a later one, which changes nothing.
    pub fn attach(&self, inboxes: Arc<Inboxes<C>>) -> bool {
        self.inboxes.set(inboxes).is_ok()
    }

    fn inboxes(&self) -> Option<&Arc<Inboxes<C>>> {
        self.inboxes.get()
    }

    /// The driver's network port, over this bridge.
    pub fn port(self: &Arc<Self>) -> Box<dyn NetPort> {
        Box::new(Port(self.clone()))
    }

    /// What the bridge counted.
    pub fn counts(&self) -> NetCounts {
        let c = &self.counts;
        let r = |a: &AtomicU64| a.load(Ordering::Relaxed);
        NetCounts {
            verdicts: r(&c.verdicts),
            verdicts_late: r(&c.verdicts_late),
            blocks_dropped: r(&c.blocks_dropped),
            tx_lists: r(&c.tx_lists),
            tx_lists_dropped: r(&c.tx_lists_dropped),
            tx_hold_copies: r(&c.tx_hold_copies),
            attests: r(&c.attests),
            attests_dropped: r(&c.attests_dropped),
            items_too_large: r(&c.items_too_large),
            served: r(&c.served),
            refused: r(&c.refused),
            penalties: r(&c.penalties),
            refetches: r(&c.refetches),
            requests: r(&c.requests),
            requests_failed: r(&c.requests_failed),
            votes: r(&c.votes),
            votes_dropped: r(&c.votes_dropped),
            pieces_sent: r(&c.pieces_sent),
            pieces_failed: r(&c.pieces_failed),
            published: r(&c.published),
            publish_failed: r(&c.publish_failed),
            attests_published: r(&c.attests_published),
            attests_failed: r(&c.attests_failed),
            champion: r(&c.champion),
            champion_dropped: lock(&self.champion).dropped,
            champion_published: r(&c.champion_published),
            champion_failed: r(&c.champion_failed),
            resent: r(&c.resent),
        }
    }

    /// The proposer's way out for its blocks: the chain-block topic, on
    /// the newest own host ([`ChainNet::publish`]).
    pub fn block_out(self: &Arc<Self>) -> Box<dyn Publish> {
        Box::new(BlockOut(self.clone()))
    }

    /// The voter's way out for this node's own pieces: the vote transport's
    /// publish_vote_piece on the newest own host ([`ChainHost::own`]), which
    /// holds a piece for its slot's deadline, or sends at once past it.
    pub fn vote_out(self: &Arc<Self>) -> Box<dyn VoteOut> {
        Box::new(PieceOut(self.clone()))
    }

    /// The vote shell's way back to the network: each piece's verdict and
    /// forward, to the host that delivered it ([`ChainNet::vote_verdict`]).
    pub fn vote_back(self: &Arc<Self>) -> Box<dyn VoteHost> {
        Box::new(VoteBack(self.clone()))
    }

    /// The node's protocol clock: a gossiped block's receipt time, which
    /// p2p stamps on the system clock (Unix milliseconds), goes to the
    /// driver on it (`Clock::protocol_millis_at`), as the engine's slots
    /// and fork choice's boost read it. The same time on mainnet; on a
    /// devnet its scaled line, so a timely copy reads as timely (8.8's
    /// boost, 2.8's early backup hold). Unset, the stamp as it is.
    pub fn set_clock(&self, clock: Arc<dyn Clock>) {
        *lock(&self.clock) = Some(clock);
    }

    /// The vote protocol's values for every host, now and as each comes up
    /// (`HostHandle::set_vote_schedule`): set at the engine's start, and
    /// again when an entry or the roster changes one. Until a host has it
    /// it sends and takes no vote.
    pub fn set_vote_schedule(&self, schedule: VoteSchedule) {
        *lock(&self.vote_schedule) = Some(schedule);
        let live: Vec<Live> = lock(&self.hosts).values().cloned().collect();
        for l in live {
            let (handle, s) = (l.host.handle.clone(), schedule);
            l.rt.spawn(async move {
                if let Err(e) = handle.set_vote_schedule(s).await {
                    tracing::warn!("a host refused the vote schedule: {e}");
                }
            });
        }
    }

    /// The driver's verdict on vote piece `ticket` (the driver's ticket),
    /// and on an Accept what to forward: it goes to the host that delivered
    /// the piece, once. `false` for a ticket unknown or past its time.
    pub fn vote_verdict(&self, ticket: Ticket, verdict: Validation, forward: VoteForward) -> bool {
        let now = Instant::now();
        let held = {
            let mut votes = lock(&self.votes);
            votes.retain(|_, v| v.due > now);
            votes.remove(&ticket)
        };
        let Some(v) = held else { return false };
        let Some(live) = lock(&self.hosts).get(&v.host).cloned() else { return false };
        // A host that sends no own items (a home's onion host) forwards as
        // a node of its own would ([`host_forward`]), so what it passes on
        // can't tie its identity to the account or to the session host.
        let new = !live.host.own
            && verdict == Validation::Accept
            && v.piece.as_ref().is_some_and(|(vote, committee, counts)| {
                lock(&self.reached).first(live.host.id, vote, *committee, counts)
            });
        let forward = host_forward(live.host.own, new, forward);
        let counts = self.counts.clone();
        add(&counts.verdicts);
        live.rt.spawn(async move {
            if let Ok(false) = live.host.handle.vote_verdict(v.ticket, verdict, forward).await {
                add(&counts.verdicts_late);
            }
        });
        true
    }

    /// The slots of own blocks no own host published lately
    /// ([`UnsentBlocks`]): a host that sends no own items serves no block of
    /// them until a later block builds on it.
    pub fn unsent_own_blocks(&self) -> Vec<u64> {
        lock(&self.unsent).slots.iter().copied().collect()
    }

    /// Hosts up now.
    pub fn hosts(&self) -> usize {
        lock(&self.hosts).len()
    }

    /// Own hosts ([`ChainHost::own`]) up now.
    pub fn own_hosts(&self) -> usize {
        lock(&self.hosts).values().filter(|l| l.host.own).count()
    }

    /// The newest own host ([`ChainHost::own`]): where the node's own items
    /// and sync's requests go out. A home's onion host is never it.
    fn own_host(&self) -> Option<Live> {
        lock(&self.hosts).values().rev().find(|l| l.host.own).cloned()
    }

    /// The chain's peers on every own host up ([`ChainHost::own`]), in peer
    /// order: outbound when a host dialed it, a rack when it listens on a
    /// clearnet address. Read from what each host gave at most
    /// [`PEERS_EVERY`] ago. A home's onion host tells the node nothing of
    /// its peers, and sync asks through its own host only.
    pub fn peers(&self) -> Vec<BridgePeer> {
        let mut by: BTreeMap<String, BridgePeer> = BTreeMap::new();
        for l in lock(&self.hosts).values().filter(|l| l.host.own) {
            for p in lock(&l.peers).iter() {
                let name = p.peer.to_string();
                let e = by.entry(name.clone()).or_insert(BridgePeer {
                    peer: Peer::Net(name),
                    outbound: false,
                    rack: false,
                });
                e.outbound |= p.outbound;
                e.rack |= p.clearnet;
            }
        }
        by.into_values().collect()
    }

    /// Asks `peer` for its chain status; the answer comes to the sync inbox
    /// under the id returned.
    pub fn status(&self, peer: &Peer) -> u64 {
        self.request(peer, ChainProtocol::Status, Vec::new())
    }

    /// Asks `peer` for its head chain's blocks from `from_slot`, `count`
    /// slots (1 to 64).
    pub fn blocks_by_range(&self, peer: &Peer, from_slot: u64, count: u16) -> u64 {
        match (BlocksRequest::Range { from_slot, count }).encode() {
            Some(b) => self.request(peer, ChainProtocol::Blocks, b),
            None => self.failed(peer, SyncFailure::Refused),
        }
    }

    /// Asks `peer` for the blocks of `roots` (1 to 64).
    pub fn blocks_by_root(&self, peer: &Peer, roots: Vec<B32>) -> u64 {
        match BlocksRequest::Roots(roots).encode() {
            Some(b) => self.request(peer, ChainProtocol::Blocks, b),
            None => self.failed(peer, SyncFailure::Refused),
        }
    }

    /// Asks `peer` for a chunk of an applied TDH day's list: the 41-byte
    /// request as it goes on the wire. A chunk waits its turn behind the
    /// peer's chain-blocks answers and may be given up unsent at a home's
    /// least; that comes back Failed, which the lists fetch takes as 3.5's
    /// missed answer time: another peer is asked, and no one is charged.
    pub fn tdh_chunk(&self, peer: &Peer, request: [u8; chunks::REQUEST_LEN]) -> u64 {
        self.request(peer, ChainProtocol::TdhLists, request.to_vec())
    }

    /// Publishes the node's own block, list, attestation or champion
    /// signing message through the newest own host ([`ChainHost::own`]); it
    /// returns at once, and [`NetCounts::publish_failed`] counts what no own
    /// host took ([`NetCounts::attests_failed`] for attestations,
    /// [`NetCounts::champion_failed`] for champion messages). A copy
    /// this node published and gets back from a peer is judged as anyone's,
    /// as the host's contract asks. A host that hides the home's turns
    /// (W10) answers for a block once its slot's padded message took it to
    /// a peer, so a block no peer got is noted unsent here too.
    pub fn publish(&self, topic: ChainTopic, data: Vec<u8>) {
        self.publish_as(topic, data, false);
    }

    /// [`ChainNet::publish`]; `again` for a list the shell offers again
    /// (`NetPort::resend_pool`): one the host refuses as sent already isn't
    /// counted, and one that goes out is counted in [`NetCounts::resent`].
    fn publish_as(&self, topic: ChainTopic, data: Vec<u8>, again: bool) {
        // An own block no own host publishes stays the engine's head: its
        // slot is noted for the hosts that send no own items
        // ([`UnsentBlocks`]).
        let slot = (topic == ChainTopic::Block).then(|| *lock(&self.vote_schedule)).flatten().map(|s| {
            let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
            s.slot_at(u64::try_from(ms).unwrap_or(u64::MAX))
        });
        let Some(live) = self.own_host() else {
            add(self.counts.out(topic).1);
            if let Some(s) = slot {
                lock(&self.unsent).unsent(s);
            }
            return;
        };
        let (handle, counts, unsent) = (live.host.handle.clone(), self.counts.clone(), self.unsent.clone());
        live.rt.spawn(async move {
            let (published, failed) = counts.out(topic);
            match handle.publish_chain(topic, data).await {
                Ok(_) => add(if again { &counts.resent } else { published }),
                // Bytes this host published or took within the verdict
                // time: they went out already.
                Err(e) if e.is_duplicate_publish() => {
                    if !again {
                        add(published);
                    }
                }
                Err(e) => {
                    add(failed);
                    if let Some(s) = slot {
                        lock(&unsent).unsent(s);
                    }
                    tracing::debug!("a chain publish failed: {e}");
                }
            }
        });
    }

    fn id(&self) -> u64 {
        self.next_request.fetch_add(1, Ordering::Relaxed)
    }

    fn failed(&self, peer: &Peer, why: SyncFailure) -> u64 {
        let id = self.id();
        add(&self.counts.requests_failed);
        if let Some(i) = self.inboxes() {
            i.sync.push(peer.clone(), SyncAnswer { id, result: SyncResult::Failed(why) });
        }
        id
    }

    fn request(&self, peer: &Peer, protocol: ChainProtocol, data: Vec<u8>) -> u64 {
        let Peer::Net(name) = peer else { return self.failed(peer, SyncFailure::Refused) };
        let Ok(peer_id) = name.parse::<PeerId>() else { return self.failed(peer, SyncFailure::Refused) };
        let Some(live) = self.own_host() else {
            return self.failed(peer, SyncFailure::Dropped);
        };
        let Some(inboxes) = self.inboxes().cloned() else { return self.failed(peer, SyncFailure::Dropped) };
        let id = self.id();
        add(&self.counts.requests);
        let counts = self.counts.clone();
        let (peer, handle) = (peer.clone(), live.host.handle.clone());
        live.rt.spawn(async move {
            let asked = handle.chain_request(peer_id, protocol, data);
            let result = match tokio::time::timeout(CHAIN_REQUEST_TIMEOUT + REQUEST_GRACE, asked).await {
                Err(_) => SyncResult::Failed(SyncFailure::Timeout),
                Ok(Ok(bytes)) => match protocol {
                    ChainProtocol::Status => SyncResult::Status(bytes),
                    ChainProtocol::Blocks => SyncResult::Blocks(list_items(&bytes).map(<[u8]>::to_vec).collect()),
                    ChainProtocol::TdhLists => SyncResult::Chunk(bytes),
                },
                Ok(Err(e)) => SyncResult::Failed(failure(&e)),
            };
            if matches!(result, SyncResult::Failed(_)) {
                add(&counts.requests_failed);
            }
            inboxes.sync.push(peer, SyncAnswer { id, result });
        });
        id
    }

    /// Sends `v` on message `id` to each of `hosts` still up.
    fn send_verdict(&self, id: &MessageId, v: Validation, hosts: &[u64]) {
        let live: Vec<Live> = {
            let all = lock(&self.hosts);
            hosts.iter().filter_map(|g| all.get(g).cloned()).collect()
        };
        for l in live {
            add(&self.counts.verdicts);
            let (handle, id, counts) = (l.host.handle.clone(), id.clone(), self.counts.clone());
            l.rt.spawn(async move {
                if let Ok(false) = handle.chain_verdict(id, v).await {
                    add(&counts.verdicts_late);
                }
            });
        }
    }

    /// A champion signing message from gossip: counted, and kept
    /// for the duty once it took any ([`ChampionIn`]).
    fn champion_in(&self, m: Vec<u8>) {
        add(&self.counts.champion);
        lock(&self.champion).push(m);
    }

    /// A champion signing message's verdict: the duty's gate's,
    /// and Ignore until the duty set one. Each one not Rejected is kept for
    /// the duty ([`ChainNet::champion_in`]), whose service checks it itself.
    /// A node without a gate never forwards these messages.
    fn champion_gossip(&self, m: Vec<u8>) -> Validation {
        let v = self.champion_gate.get().map_or(Validation::Ignore, |gate| validation(gate(&m)));
        if v != Validation::Reject {
            self.champion_in(m);
        }
        v
    }

    /// A gossip copy: its ticket, then the driver's inbox for its topic. A
    /// copy the inbox can't take is Ignore. A hold copy, and a copy another
    /// host delivered first, go to [`ChainNet::hold_copy`].
    fn gossip(&self, host: &ChainHost, m: ChainMessage) {
        let now = Instant::now();
        if m.hold_only {
            return self.hold_copy(m, now);
        }
        let ticket = if m.due <= now {
            // The host counted it as Ignore already; the copy still counts.
            None
        } else {
            let due_ms = due_on(&m, lock(&self.clock).as_deref());
            match lock(&self.tickets).deliver(&m.id, host.id, m.due, due_ms, now) {
                Delivery::Joined => return self.hold_copy(m, now),
                Delivery::Judged(v, t) => {
                    if m.topic == ChainTopic::Block {
                        lock(&self.answered).kept(t, gossip_of(v));
                    }
                    self.send_verdict(&m.id, v, &[host.id]);
                    // A rejected list starts no clock.
                    if v != Validation::Reject {
                        self.hold_copy(m, now);
                    }
                    return;
                }
                Delivery::New(t) => Some(t),
            }
        };
        let from = Peer::Net(m.from.to_string());
        let inboxes = self.inboxes();
        let (pushed, dropped) = match m.topic {
            ChainTopic::Block => {
                // Its receipt on the protocol clock (`set_clock`).
                let received_ms =
                    lock(&self.clock).as_ref().map_or(m.received_ms, |c| c.protocol_millis_at(m.received_ms));
                let r = Received { bytes: m.data, received_ms, ticket };
                (inboxes.map_or(Pushed::Closed, |i| i.blocks.push(from, r)), &self.counts.blocks_dropped)
            }
            ChainTopic::Tx => {
                add(&self.counts.tx_lists);
                // A list from a peer this host dialed starts 6.5's hold
                // clock: noted once the inbox took it, under the lock, so no
                // hold copy of it goes after.
                let mut chosen = m.outbound.then(|| lock(&self.chosen));
                let id = m.id.clone();
                let l = TxList { chosen: m.outbound, ticket, bytes: m.data };
                let pushed = inboxes.map_or(Pushed::Closed, |i| i.txs.push(from, l));
                if let (Some(c), Pushed::Queued) = (chosen.as_mut(), pushed) {
                    c.insert(&id, now);
                }
                (pushed, &self.counts.tx_lists_dropped)
            }
            // Rule version 13's Ethereum head attestations share the
            // inbox; the driver tells them apart by their one length.
            ChainTopic::TdhAttest | ChainTopic::EthAttest => {
                add(&self.counts.attests);
                let a = AttestIn { bytes: m.data, ticket };
                (inboxes.map_or(Pushed::Closed, |i| i.attests.push(from, a)), &self.counts.attests_dropped)
            }
            // A champion signing message: the duty's gate gives
            // its verdict now, and the message waits for the duty.
            ChainTopic::ChampionKeys => {
                let v = self.champion_gossip(m.data);
                let judged = ticket.and_then(|t| lock(&self.tickets).judge(t, v, Instant::now()));
                if let Some((id, hosts)) = judged {
                    self.send_verdict(&id, v, &hosts);
                }
                return;
            }
        };
        if pushed != Pushed::Queued {
            add(dropped);
            if m.topic == ChainTopic::Block {
                lock(&self.answered).inbox_full += 1;
            }
            let judged = ticket.and_then(|t| lock(&self.tickets).judge(t, Validation::Ignore, Instant::now()));
            if let Some((id, hosts)) = judged {
                self.send_verdict(&id, Validation::Ignore, &hosts);
            }
        }
    }

    /// A later copy of a transaction list from a peer a host dialed: the
    /// gate's hold copy (p2p's `ChainMessage::hold_only`), or one host's
    /// first copy of a list another host delivered already (a home's
    /// session host after its onion host), unless that list was rejected.
    /// It goes to the inbox as a chosen copy with no ticket, so P61 6.5's
    /// hold clock starts for what the list holds, unless a chosen copy of it
    /// went already; it counts as gone once the inbox took it. No verdict
    /// goes back for it; any other later copy changes nothing here.
    ///
    /// One host keeps the order, a list's first copy before its hold copy.
    /// Two hosts don't: when one host's hold copy and the other's first
    /// copy of the same list come within the same few microseconds, the
    /// hold copy can reach the inbox first. The shell then takes the items
    /// from it, chosen; the list is Ignore (it has no ticket), so the items
    /// go on in the node's own lists, and the first copy, bringing nothing
    /// new, is Ignore too and not forwarded as it came. On one host the
    /// same comes of a first copy whose verdict time ran out before the
    /// engine took it: the host never hands it over, and the hold copy is
    /// the first the pool sees. The transactions go on either way.
    fn hold_copy(&self, m: ChainMessage, now: Instant) {
        if m.topic != ChainTopic::Tx || !m.outbound {
            return;
        }
        let Some(inboxes) = self.inboxes() else { return };
        let mut chosen = lock(&self.chosen);
        if chosen.went(&m.id, now) {
            return;
        }
        let from = Peer::Net(m.from.to_string());
        let l = TxList { chosen: true, ticket: None, bytes: m.data };
        if inboxes.txs.push(from, l) == Pushed::Queued {
            chosen.insert(&m.id, now);
            drop(chosen);
            let n = self.counts.tx_hold_copies.fetch_add(1, Ordering::Relaxed) + 1;
            // One line each at debug (the dial-out devnet reads them).
            tracing::debug!("chain: hold copy {n}");
            if n.is_power_of_two() && n.trailing_zeros().is_multiple_of(4) {
                // 1, 16, 256, 4,096 ...: a line now and then, not each time.
                let copies = if n == 1 { "copy" } else { "copies" };
                tracing::info!(
                    "chain: {n} hold {copies} so far: a transaction list's later copy from a peer this node \
                     dialed, after copies only from peers that dialed in, started its hold clock (P61 6.5)"
                );
            }
        }
    }

    /// Charges `peer` on every host up: the copy's Accept went before
    /// execution found it invalid, so each host that took it from the peer
    /// scores it as a late Reject. A peer a host doesn't know costs
    /// nothing there.
    fn penalize(&self, peer: &Peer) {
        let Peer::Net(name) = peer else { return };
        let Ok(peer_id) = name.parse::<PeerId>() else { return };
        add(&self.counts.penalties);
        let live: Vec<Live> = lock(&self.hosts).values().cloned().collect();
        for l in live {
            let handle = l.host.handle.clone();
            l.rt.spawn(async move {
                let _ = handle.chain_penalize(peer_id).await;
            });
        }
    }

    fn refuse(&self, why: &str) {
        add(&self.counts.refused);
        tracing::debug!("chain request refused: {why}");
    }

    fn serve(&self, host: &ChainHost, r: ChainRequest) {
        let (asked, place) = match admit(&self.serving, r.peer, r.protocol, &r.request) {
            Ok(a) => a,
            Err(why) => return self.refuse(&why),
        };
        let Some(rt) = lock(&self.hosts).get(&host.id).map(|l| l.rt.clone()) else {
            return self.refuse("its host is gone");
        };
        let (handle, canon, counts) = (host.handle.clone(), self.canon.clone(), self.counts.clone());
        let served_lists = self.served_lists.clone();
        let responder = r.responder;
        // A host that sends no own items (a home's onion host), and a session
        // host that hides the home's turns, serve the head as it was before
        // the slot in progress and before an own block no own host
        // published, and no root of those: the home's own block would
        // otherwise show there before the network has it, or when the
        // network never got it.
        let all = shows_all(host.own, host.hides_turns);
        let shown = Shown { all, unsent: if all { BTreeSet::new() } else { lock(&self.unsent).slots.clone() } };
        let command: Command<C> = Box::new(move |cx: &mut Cx<'_, C>| {
            let _place = place;
            let slot = cx.now.slot;
            let head = shown.head(cx.chain.store(), cx.choice.head(), slot);
            let finalized = cx.choice.fc().finalized();
            let store = cx.chain.store();
            // Each request keeps the lists' index up to the store: a day
            // kept since is computed off this thread.
            ServedLists::sync(&served_lists, store, |job| {
                rt.spawn_blocking(job);
            });
            let answer = match &asked {
                Asked::Status => status(store, head, finalized).map(|s| s.encode()),
                Asked::Blocks(b) => {
                    let b = shown.request(store, b, slot);
                    blocks(store, &mut lock(&canon), head, &finalized.root, &b).map(|bs| encode_list(&bs))
                }
                Asked::Chunk(q) => Ok(tdh_chunk(&lock(&served_lists), |d, k| store.tdh(d, k), q)),
            };
            match answer {
                Ok(bytes) => {
                    add(&counts.served);
                    rt.spawn(async move {
                        let _ = handle.chain_respond(responder, bytes).await;
                    });
                }
                Err(e) => {
                    // Dropping the responder refuses the request.
                    add(&counts.refused);
                    tracing::warn!("a chain request not served: {e:?}");
                }
            }
        });
        if self.inboxes().map_or(Pushed::Closed, |i| i.api.push(Peer::Own, command)) != Pushed::Queued {
            self.refuse("the engine takes no request now");
        }
    }
}

/// Sync's network (chain_node::sync) over the bridge: each request returns
/// its id at once and answers in the sync inbox.
impl<C: Chain + 'static> SyncNet for ChainNet<C> {
    fn status(&self, peer: &Peer) -> u64 {
        ChainNet::status(self, peer)
    }

    fn blocks_by_range(&self, peer: &Peer, from_slot: u64, count: u16) -> u64 {
        ChainNet::blocks_by_range(self, peer, from_slot, count)
    }

    fn blocks_by_root(&self, peer: &Peer, roots: Vec<B32>) -> u64 {
        ChainNet::blocks_by_root(self, peer, roots)
    }

    fn tdh_chunk(&self, peer: &Peer, request: [u8; chunks::REQUEST_LEN]) -> u64 {
        ChainNet::tdh_chunk(self, peer, request)
    }

    fn penalize(&self, peer: &Peer, why: &str) {
        tracing::info!("chain peer {peer:?} gave sync a bad answer: {why}");
        ChainNet::penalize(self, peer);
    }

    fn rested(&self, peer: &Peer, minutes: u64, why: &str) {
        tracing::info!("chain sync asks peer {} nothing for {minutes} min: {why}", peer_name(peer));
    }

    fn asked_again(&self, peer: &Peer) {
        tracing::info!("chain sync asks peer {} again after its rest", peer_name(peer));
    }

    fn peers(&self) -> Vec<SyncPeer> {
        ChainNet::peers(self)
            .into_iter()
            .map(|p| SyncPeer { peer: p.peer, outbound: p.outbound, rack: p.rack })
            .collect()
    }
}

/// The proposer's block outlet over the bridge.
struct BlockOut<C: Chain + 'static>(Arc<ChainNet<C>>);

impl<C: Chain + 'static> Publish for BlockOut<C> {
    fn publish(&mut self, bytes: &[u8]) {
        self.0.publish(ChainTopic::Block, bytes.to_vec());
    }
}

/// The vote shell's verdicts over the bridge.
struct VoteBack<C: Chain + 'static>(Arc<ChainNet<C>>);

impl<C: Chain + 'static> VoteHost for VoteBack<C> {
    fn vote_verdict(&mut self, ticket: Ticket, verdict: Gossip, forward: Forward) {
        let forward = match forward {
            Forward::AsIs => VoteForward::AsIs,
            Forward::Sum(parts) => VoteForward::Sum(parts),
            Forward::Nothing => VoteForward::Nothing,
        };
        self.0.vote_verdict(ticket, validation(verdict), forward);
    }
}

/// The voter's piece outlet over the bridge.
struct PieceOut<C: Chain + 'static>(Arc<ChainNet<C>>);

impl<C: Chain + 'static> VoteOut for PieceOut<C> {
    fn publish(&mut self, piece: CommitteeAggregate) {
        let net = &self.0;
        let Ok(bytes) = piece.encode() else {
            add(&net.counts.pieces_failed);
            return;
        };
        let Some(live) = net.own_host() else {
            add(&net.counts.pieces_failed);
            return;
        };
        let counts = net.counts.clone();
        live.rt.spawn(async move {
            match live.host.handle.publish_vote_piece(bytes).await {
                Ok(()) => add(&counts.pieces_sent),
                Err(e) => {
                    add(&counts.pieces_failed);
                    tracing::debug!("a vote piece wasn't sent: {e}");
                }
            }
        });
    }
}

/// A peer's request as [`ChainNet`] serves it: what it asks, decoded, and
/// its place among those served at once, a chain-tdh-lists place for a
/// chunk; or why it is refused.
fn admit(
    places: &Arc<Mutex<Places>>,
    peer: PeerId,
    protocol: ChainProtocol,
    request: &[u8],
) -> Result<(Asked, Place), String> {
    let asked = match protocol {
        ChainProtocol::Status if request.is_empty() => Asked::Status,
        ChainProtocol::Status => return Err("a chain-status request isn't empty".into()),
        ChainProtocol::Blocks => Asked::Blocks(BlocksRequest::decode(request).map_err(|e| e.to_string())?),
        ChainProtocol::TdhLists => {
            Asked::Chunk(chunks::Request::decode(request).map_err(|e| format!("a chain-tdh-lists request: {e:?}"))?)
        }
    };
    let chunk = matches!(asked, Asked::Chunk(_));
    let place = Place::take(places, peer, chunk)?;
    Ok((asked, place))
}

/// The places held now: in all, by chain-tdh-lists requests, and by each
/// peer that holds any.
#[derive(Debug, Default)]
struct Places {
    all: usize,
    chunks: usize,
    by_peer: HashMap<PeerId, usize>,
}

/// A place among the [`SERVING`] requests served at once, given back when
/// the request is answered or dropped.
struct Place {
    places: Arc<Mutex<Places>>,
    peer: PeerId,
    chunk: bool,
}

impl Place {
    /// A place for a request from `peer`, a chain-tdh-lists one when
    /// `chunk`, or why there is none: all [`SERVING`] are held, the chunk
    /// requests' [`SERVING_CHUNKS`], or the peer's [`SERVING_PER_PEER`].
    fn take(places: &Arc<Mutex<Places>>, peer: PeerId, chunk: bool) -> Result<Place, &'static str> {
        let mut p = lock(places);
        if p.all >= SERVING {
            return Err("too many requests served at once");
        }
        if chunk && p.chunks >= SERVING_CHUNKS {
            return Err("too many chain-tdh-lists requests served at once");
        }
        if p.by_peer.get(&peer).is_some_and(|n| *n >= SERVING_PER_PEER) {
            return Err("the peer holds its share of the requests served at once");
        }
        p.all += 1;
        if chunk {
            p.chunks += 1;
        }
        *p.by_peer.entry(peer).or_default() += 1;
        Ok(Place { places: places.clone(), peer, chunk })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut p = lock(&self.places);
        p.all -= 1;
        if self.chunk {
            p.chunks -= 1;
        }
        if let Some(n) = p.by_peer.get_mut(&self.peer) {
            *n -= 1;
            if *n == 0 {
                p.by_peer.remove(&self.peer);
            }
        }
    }
}

impl<C: Chain + 'static> ChainSink for ChainNet<C> {
    fn hold_copies(&self) -> u64 {
        self.counts.tx_hold_copies.load(Ordering::Relaxed)
    }

    fn host_up(&self, host: &ChainHost) {
        let rt = tokio::runtime::Handle::current();
        if let Some(s) = *lock(&self.vote_schedule) {
            let handle = host.handle.clone();
            rt.spawn(async move {
                if let Err(e) = handle.set_vote_schedule(s).await {
                    tracing::warn!("a host refused the vote schedule: {e}");
                }
            });
        }
        let peers: Arc<Mutex<Vec<ChainPeer>>> = Arc::default();
        let (handle, held) = (host.handle.clone(), peers.clone());
        // Read until the host stops: then its calls fail.
        rt.spawn(async move {
            while let Ok(p) = handle.chain_peers().await {
                *lock(&held) = p;
                tokio::time::sleep(PEERS_EVERY).await;
            }
        });
        lock(&self.hosts).insert(host.id, Live { host: host.clone(), rt, peers });
    }

    fn message(&self, host: &ChainHost, message: ChainMessage) {
        self.gossip(host, message);
    }

    fn request(&self, host: &ChainHost, request: ChainRequest) {
        self.serve(host, request);
    }

    fn host_gone(&self, id: u64) {
        lock(&self.hosts).remove(&id);
        lock(&self.tickets).host_gone(id);
        lock(&self.votes).retain(|_, v| v.host != id);
        lock(&self.reached).host_gone(id);
    }

    fn vote(&self, host: &ChainHost, piece: VotePiece) {
        let now = Instant::now();
        let Some(inboxes) = self.inboxes() else { return };
        // On a host that sends no own items, what the piece brings
        // ([`Reached`]), read at its verdict.
        let brought = (!host.own)
            .then(|| CommitteeAggregate::decode(&piece.piece).ok())
            .flatten()
            .map(|p| (p.vote, p.committee, p.counts));
        let ticket = (piece.due > now).then(|| {
            let t = self.next_vote.fetch_add(1, Ordering::Relaxed);
            let mut votes = lock(&self.votes);
            votes.retain(|_, v| v.due > now);
            votes.insert(t, HeldVote { host: host.id, ticket: piece.ticket, due: piece.due, piece: brought });
            t
        });
        let from = Peer::Net(piece.from.to_string());
        let pushed = inboxes.votes.push(from, chain_node::driver::inbox::VotePiece { bytes: piece.piece, ticket });
        if pushed != Pushed::Queued {
            add(&self.counts.votes_dropped);
            if let Some(t) = ticket {
                lock(&self.votes).remove(&t);
            }
        } else {
            add(&self.counts.votes);
        }
    }
}

/// The driver's network port over the bridge.
struct Port<C: Chain + 'static>(Arc<ChainNet<C>>);

impl<C: Chain + 'static> NetPort for Port<C> {
    fn verdict(&mut self, ticket: Ticket, verdict: Gossip) {
        let v = validation(verdict);
        let judged = lock(&self.0.tickets).judge(ticket, v, Instant::now());
        if let Some((id, hosts)) = judged {
            self.0.send_verdict(&id, v, &hosts);
        }
    }

    fn verdict_due_ms(&mut self, ticket: Ticket) -> Option<u64> {
        lock(&self.0.tickets).due_ms(ticket, Instant::now())
    }

    fn unkeep(&mut self, ticket: Ticket) {
        lock(&self.0.tickets).unkeep(ticket);
    }

    fn answered(&mut self) -> Answered {
        lock(&self.0.answered).take()
    }

    fn penalize(&mut self, peer: &Peer, why: &str) {
        tracing::info!("chain peer {peer:?} sent an invalid block: {why}");
        self.0.penalize(peer);
    }

    fn publish_pool(&mut self, items: Vec<Vec<u8>>) {
        let (lists, too_large) = pack(items);
        for _ in 0..too_large {
            add(&self.0.counts.items_too_large);
        }
        for l in lists {
            self.0.publish(ChainTopic::Tx, encode_list(&l));
        }
    }

    fn resend_pool(&mut self, items: Vec<Vec<u8>>) {
        // A node of one host only: a rack, a sentry, a validator behind its
        // sentries, whose one host took the list and sends it. A home's
        // lists leave by its session host, and a list its onion host took
        // going out there would tie the two together.
        let home = self.0.own_host().is_none_or(|l| l.host.home);
        if home || self.0.hosts() != 1 {
            return;
        }
        let (lists, _) = pack(items);
        for l in lists {
            self.0.publish_as(ChainTopic::Tx, encode_list(&l), true);
        }
    }

    fn refetch(&mut self, pair: Pair, roots: Vec<B32>) {
        // The vote protocol isn't wired yet: nothing asks again.
        add(&self.0.counts.refetches);
        tracing::debug!("refetch of {pair:?} from {} announcers not sent: no vote protocol", roots.len());
    }

    fn publish_attest(&mut self, bytes: Vec<u8>) {
        // Through the newest own host, as the node's other own items: a
        // home's session host, never its onion host.
        self.0.publish(ChainTopic::TdhAttest, bytes);
    }

    fn publish_eth_attest(&mut self, bytes: Vec<u8>) {
        // As a TDH attestation: through the newest own host.
        self.0.publish(ChainTopic::EthAttest, bytes);
    }

    fn publish_champion_keys(&mut self, bytes: Vec<u8>) {
        // As the node's other own items: through the newest own host.
        self.0.publish(ChainTopic::ChampionKeys, bytes);
    }

    fn take_champion_keys(&mut self) -> Vec<Vec<u8>> {
        lock(&self.0.champion).take()
    }

    fn set_champion_gate(&mut self, gate: ChampionGate) {
        // The duty is made once a run: a second gate changes nothing.
        let _ = self.0.champion_gate.set(gate);
    }
}

/// The pool's items as lists, in order, each within the chain-tx topic's
/// caps ([`MAX_TX_ITEMS`] items, [`MAX_TX_BYTES`] bytes of them), and how
/// many items no list can carry.
pub fn pack(items: Vec<Vec<u8>>) -> (Vec<Vec<Vec<u8>>>, usize) {
    let (mut lists, mut list, mut bytes, mut too_large) = (Vec::new(), Vec::new(), 0usize, 0usize);
    for item in items {
        if item.is_empty() || item.len() > MAX_TX_BYTES {
            too_large += 1;
            continue;
        }
        if list.len() == MAX_TX_ITEMS || bytes + item.len() > MAX_TX_BYTES {
            lists.push(std::mem::take(&mut list));
            bytes = 0;
        }
        bytes += item.len();
        list.push(item);
    }
    if !list.is_empty() {
        lists.push(list);
    }
    (lists, too_large)
}

/// The vote protocol's values for a chain whose rules are `rules`, T0
/// `t0_ms` in protocol time and first roster `roster_keys` keys, on the
/// system clock: a devnet's protocol time runs `clock.scale()` times as
/// fast, so its slots are that much shorter there. Committees by the rule,
/// k = min(max(ceil(roster keys / 1,600), 1), 16) (P61 8.3). The padded
/// block message (W10, `p2p::chain::home_block`) reads its time and size
/// from them too: `blockSendMs` and `blockMaxHomeBytes`. T0 falls on the
/// system clock where the clock puts it (`Clock::real_millis_at`): a devnet
/// started ahead of its epoch reads the epoch's time until then, and T0 by
/// "now" would come early by what is left to the epoch. `None` when the
/// transport can't take the values.
pub fn vote_schedule(rules: &Rules, t0_ms: u64, roster_keys: usize, clock: &dyn Clock) -> Option<VoteSchedule> {
    let scale = u64::from(clock.scale().max(1));
    let keys = u32::try_from(roster_keys).ok()?;
    let s = VoteSchedule {
        genesis_ms: clock.real_millis_at(t0_ms)?,
        slot_ms: u64::from(rules.slot_ms) / scale,
        deadline_ms: u64::from(rules.vote_deadline_ms) / scale,
        padded_bytes: rules.padded_vote_bytes as usize,
        msgs_per_vote_message: rules.vote_msgs_per_vote_message.into(),
        messages_per_committee: rules.vote_messages_per_committee.into(),
        forward_bound: rules.aggregate_forward_bound.into(),
        committees: keys.div_ceil(1_600).clamp(1, 16),
        block_send_ms: u64::from(rules.block_send_ms) / scale,
        padded_block_bytes: rules.block_max_home_bytes as usize,
    };
    s.check().ok().map(|()| s)
}

/// A peer as the log names it: its peer ID.
fn peer_name(peer: &Peer) -> &str {
    match peer {
        Peer::Net(id) => id,
        Peer::Own => "this node",
    }
}

/// What a failed request was, as sync's inbox says it.
fn failure(e: &HostError) -> SyncFailure {
    match e {
        HostError::Request(r) => match r.kind {
            RequestFailure::Timeout => SyncFailure::Timeout,
            RequestFailure::Refused => SyncFailure::Refused,
            RequestFailure::BadAnswer => SyncFailure::BadAnswer,
            RequestFailure::Dropped => SyncFailure::Dropped,
        },
        // This host's own: a request it couldn't send. No refusal of the
        // peer's, and none of its fault either, but it counts toward the
        // peer's rest as in rc.17: sync can't ask it again at once without
        // a loop, and a sync that builds such requests rests each peer in
        // turn, with why in the log.
        HostError::Malformed(_) | HostError::TooLarge { .. } => SyncFailure::Dropped,
        _ => SyncFailure::Dropped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::frame::Beside;
    use chain_node::store::mem::MemStore;
    use chain_node::store::{AnchorRecord, BlockRecord};
    use p2p::RequestError;
    use std::sync::atomic::AtomicUsize;

    fn id(n: u8) -> MessageId {
        MessageId::new(&[n; 20])
    }

    /// Champion signing messages wait only once the duty took
    /// any, oldest first, and past the byte cap the oldest go.
    #[test]
    fn champion_keys_messages_wait_for_a_duty_that_takes_them() {
        let mut c = ChampionIn::default();
        c.push(vec![1]);
        assert!(c.take().is_empty(), "no duty took any yet: kept none");
        c.push(vec![2]);
        c.push(vec![3]);
        assert_eq!(c.take(), [vec![2], vec![3]]);
        assert!(c.take().is_empty());
        let big = CHAMPION_KEYS_BYTES / 2;
        c.push(vec![4; big]);
        c.push(vec![5; big]);
        c.push(vec![6]);
        let held = c.take();
        assert_eq!(held.iter().map(|m| m[0]).collect::<Vec<_>>(), [5, 6], "the oldest went");
        assert_eq!(c.dropped, 1);
    }

    /// Champion signing messages are counted apart from blocks,
    /// lists and attestations: each one from gossip as it comes, whether it
    /// waits for the duty or not; those that went untaken past the byte
    /// cap; and the node's own, published or taken by no host.
    #[test]
    fn champion_keys_messages_are_counted_apart() {
        let net = ChainNet::<chain_node::engine::Engine<MemStore, Peer>>::new();
        let mut port = net.port();
        net.champion_in(vec![1]);
        assert!(port.take_champion_keys().is_empty(), "no duty took any yet: kept none");
        let big = CHAMPION_KEYS_BYTES / 2;
        net.champion_in(vec![4; big]);
        net.champion_in(vec![5; big]);
        net.champion_in(vec![6]);
        port.publish_champion_keys(vec![2]);
        let c = net.counts();
        assert_eq!((c.champion, c.champion_dropped), (4, 1), "every one counted, the oldest went: {c:?}");
        assert_eq!((c.champion_published, c.champion_failed), (0, 1), "no host is up: {c:?}");
        assert_eq!((c.published, c.publish_failed, c.attests_failed), (0, 0, 0), "counted apart: {c:?}");
        assert_eq!(port.take_champion_keys().len(), 2);
    }

    /// A champion signing message gets the verdict of the duty's
    /// gate, and Ignore until the duty set one. An Ignored one still waits
    /// for the duty, and a Rejected one doesn't. A second gate changes
    /// nothing.
    #[test]
    fn champion_keys_messages_get_the_gate_s_verdict() {
        let net = ChainNet::<chain_node::engine::Engine<MemStore, Peer>>::new();
        let mut port = net.port();
        assert!(port.take_champion_keys().is_empty(), "the duty takes");
        assert_eq!(net.champion_gossip(vec![1]), Validation::Ignore, "no gate yet");
        port.set_champion_gate(Arc::new(|m: &[u8]| match m[0] {
            1 => Gossip::Accept,
            2 => Gossip::Ignore,
            _ => Gossip::Reject,
        }));
        port.set_champion_gate(Arc::new(|_: &[u8]| Gossip::Accept));
        assert_eq!(net.champion_gossip(vec![1]), Validation::Accept);
        assert_eq!(net.champion_gossip(vec![2]), Validation::Ignore);
        assert_eq!(net.champion_gossip(vec![3]), Validation::Reject);
        assert_eq!(port.take_champion_keys(), [vec![1], vec![1], vec![2]]);
        assert_eq!(net.counts().champion, 3);
    }

    /// P61 3.5: a node asked for a chunk of a day's list it keeps answers
    /// it, and the chunk proves itself under the list's root at the
    /// requester; asked for a day, a root or a chunk it doesn't keep, it
    /// answers 0x00.
    #[test]
    fn a_kept_days_chunk_is_answered_and_one_not_kept_is_0x00() {
        use chain_exec::tdh::{self, Actor, Lists, TdhLeaf};
        use chunks::{check, Answer, List, Request};
        let addrs: Vec<[u8; 20]> = (1..=40u8).map(|i| [i; 20]).collect();
        let leaves: Vec<TdhLeaf> = addrs
            .iter()
            .map(|a| TdhLeaf { wallet: *a, cid: [a[0]; 32], identity_tdh: 10, wallet_tdh: 5, wallet_count: 1 })
            .collect();
        let actors: Vec<Actor> = addrs.iter().map(|a| Actor::new(*a, &[[0xEE; 20]], &[])).collect();
        let lists = Lists { leaves, changes: addrs[..3].to_vec(), pairs: vec![(addrs[0], addrs[1])], actors };
        let mut store = MemStore::new();
        store.put_tdh(9, &[0x4B; 32], &lists).unwrap();
        let index = Arc::new(Mutex::new(ServedLists::default()));
        ServedLists::sync(&index, &store, |job| job());
        assert_eq!(lock(&index).computed(), 1, "the one day kept");
        let serve = |req: &Request| tdh_chunk(&lock(&index), |d, k| store.tdh(d, k), req);
        // 40 actors: two chunks of 32.
        let root = tdh::actors_root(&lists.actors);
        for chunk in 0..2 {
            let req = Request { cycle_day: 9, list: List::Actors, root, chunk };
            assert!(matches!(check(&req, 40, &serve(&req)), Ok(Answer::Chunk(_))), "chunk {chunk}");
        }
        let wallets = Request { cycle_day: 9, list: List::Wallets, root: tdh::wallet_root(&lists.leaves), chunk: 0 };
        assert!(matches!(check(&wallets, 40, &serve(&wallets)), Ok(Answer::Chunk(e)) if e.len() == 40));
        let changes = Request { cycle_day: 9, list: List::Changes, root: tdh::changes_root(&lists.changes), chunk: 0 };
        assert!(matches!(check(&changes, 3, &serve(&changes)), Ok(Answer::Chunk(_))));
        for req in
            [Request { cycle_day: 8, ..wallets }, Request { root: [1; 32], ..wallets }, Request { chunk: 1, ..wallets }]
        {
            assert_eq!(serve(&req), vec![chunks::NOT_HELD], "{req:?}");
        }
    }

    /// Three kept days of 300 wallets and 40 actors each, their lists
    /// different: twelve lists, more than the old cache's eight.
    fn three_days() -> (MemStore, Vec<(u32, chain_exec::tdh::Lists)>) {
        use chain_exec::tdh::{Actor, Lists, TdhLeaf};
        let mut store = MemStore::new();
        let mut days = Vec::new();
        for day in [7u32, 8, 9] {
            let addrs: Vec<[u8; 20]> = (0..300u32)
                .map(|i| {
                    let mut a = [0u8; 20];
                    a[..4].copy_from_slice(&i.to_be_bytes());
                    a[19] = day as u8;
                    a
                })
                .collect();
            let leaves: Vec<TdhLeaf> = addrs
                .iter()
                .map(|a| TdhLeaf {
                    wallet: *a,
                    cid: [a[3]; 32],
                    identity_tdh: u64::from(day),
                    wallet_tdh: 5,
                    wallet_count: 1,
                })
                .collect();
            let actors: Vec<Actor> = addrs[..40].iter().map(|a| Actor::new(*a, &[[0xEE; 20]], &[])).collect();
            let lists = Lists { leaves, changes: addrs[..30].to_vec(), pairs: vec![(addrs[0], addrs[1])], actors };
            store.put_tdh(day, &[day as u8; 32], &lists).unwrap();
            days.push((day, lists));
        }
        (store, days)
    }

    fn requests(day: u32, lists: &chain_exec::tdh::Lists) -> Vec<(chunks::Request, u32)> {
        use chain_exec::tdh;
        use chunks::{List, Request};
        let mut out = Vec::new();
        let roots = [
            (List::Wallets, tdh::wallet_root(&lists.leaves), lists.leaves.len()),
            (List::Changes, tdh::changes_root(&lists.changes), lists.changes.len()),
            (List::Pairs, tdh::pairs_root(&lists.pairs), lists.pairs.len()),
            (List::Actors, tdh::actors_root(&lists.actors), lists.actors.len()),
        ];
        for (list, root, count) in roots {
            for chunk in 0..(count as u32).div_ceil(list.chunk_size()) {
                out.push((Request { cycle_day: day, list, root, chunk }, count as u32));
            }
        }
        out
    }

    /// The reviewer's case: a requester rotating through more lists than
    /// the old cache held made every request a full pass over its list.
    /// Each kept day is computed once now, and every chunk after is read.
    #[test]
    fn a_kept_list_is_computed_once_and_each_chunk_is_read_from_it() {
        let (store, days) = three_days();
        let index = Arc::new(Mutex::new(ServedLists::default()));
        let reads = AtomicUsize::new(0);
        for round in 0..3 {
            for (day, lists) in &days {
                for (req, count) in requests(*day, lists) {
                    // As each served request does.
                    ServedLists::sync(&index, &store, |job| job());
                    let lists_of = |d: u32, k: &B32| {
                        reads.fetch_add(1, Ordering::Relaxed);
                        store.tdh(d, k)
                    };
                    let bytes = tdh_chunk(&lock(&index), lists_of, &req);
                    assert!(
                        matches!(chunks::check(&req, count, &bytes), Ok(chunks::Answer::Chunk(_))),
                        "round {round}: {req:?}"
                    );
                }
            }
        }
        let asked: usize = days.iter().map(|(d, l)| requests(*d, l).len()).sum::<usize>() * 3;
        assert_eq!(lock(&index).computed(), 3, "one pass a kept day, however many are asked");
        assert_eq!(reads.load(Ordering::Relaxed), asked, "one list read a request, the one named");
    }

    /// A root no kept list of the day has, a day not kept, and a day still
    /// being computed are all 0x00, with no list read.
    #[test]
    fn a_root_not_kept_is_0x00_before_any_list_is_read() {
        let (store, days) = three_days();
        let index = Arc::new(Mutex::new(ServedLists::default()));
        let held: Mutex<Vec<Job>> = Mutex::default();
        ServedLists::sync(&index, &store, |job| lock(&held).push(job));
        let reads = AtomicUsize::new(0);
        let serve = |req: &chunks::Request| {
            let lists_of = |d: u32, k: &B32| {
                reads.fetch_add(1, Ordering::Relaxed);
                store.tdh(d, k)
            };
            tdh_chunk(&lock(&index), lists_of, req)
        };
        let (good, _) = requests(days[0].0, &days[0].1)[0];
        // Still computed off the thread: 0x00.
        assert_eq!(serve(&good), vec![chunks::NOT_HELD]);
        for job in std::mem::take(&mut *lock(&held)) {
            job();
        }
        assert_ne!(serve(&good), vec![chunks::NOT_HELD]);
        assert_eq!(reads.swap(0, Ordering::Relaxed), 1);
        // Another day's root, a root no list has, a day not kept.
        let (other_day, _) = requests(days[1].0, &days[1].1)[0];
        for req in [
            chunks::Request { root: other_day.root, ..good },
            chunks::Request { root: [1; 32], ..good },
            chunks::Request { cycle_day: 5, ..good },
        ] {
            assert_eq!(serve(&req), vec![chunks::NOT_HELD], "{req:?}");
        }
        assert_eq!(reads.load(Ordering::Relaxed), 0, "no list read for a root not kept");
    }

    /// A start with eight kept days copies one a request, the next at the
    /// next, so no request pays for them all (draft A's L1 on draft B).
    #[test]
    fn a_start_with_many_kept_days_copies_one_a_request() {
        use chain_exec::tdh::{Lists, TdhLeaf};
        let mut store = MemStore::new();
        for day in 1..=8u32 {
            let leaves = vec![TdhLeaf {
                wallet: [day as u8; 20],
                cid: [1; 32],
                identity_tdh: 1,
                wallet_tdh: 1,
                wallet_count: 1,
            }];
            store.put_tdh(day, &[day as u8; 32], &Lists { leaves, ..Lists::default() }).unwrap();
        }
        let index = Arc::new(Mutex::new(ServedLists::default()));
        for call in 1..=8 {
            let started = AtomicUsize::new(0);
            ServedLists::sync(&index, &store, |job| {
                started.fetch_add(1, Ordering::Relaxed);
                job();
            });
            assert_eq!(started.load(Ordering::Relaxed), 1, "call {call}: one day");
            assert_eq!(lock(&index).computed(), call as u64);
        }
        ServedLists::sync(&index, &store, |_| panic!("every day computed"));
        assert_eq!(lock(&index).days(), 8);
    }

    /// A day the store lets go leaves the index, and a computation that
    /// finishes after doesn't bring it back.
    #[test]
    fn a_day_the_store_lets_go_leaves_the_index() {
        let (mut store, days) = three_days();
        let index = Arc::new(Mutex::new(ServedLists::default()));
        let held: Mutex<Vec<Job>> = Mutex::default();
        for _ in 0..3 {
            ServedLists::sync(&index, &store, |job| lock(&held).push(job));
        }
        assert_eq!(lock(&index).days(), 3);
        store.drop_tdh(7, &[7; 32]).unwrap();
        ServedLists::sync(&index, &store, |_| panic!("nothing new to compute"));
        assert_eq!(lock(&index).days(), 2);
        for job in std::mem::take(&mut *lock(&held)) {
            job();
        }
        let ix = lock(&index);
        assert_eq!((ix.days(), ix.computed()), (2, 2));
        drop(ix);
        let (req, _) = requests(days[0].0, &days[0].1)[0];
        assert_eq!(tdh_chunk(&lock(&index), |d, k| store.tdh(d, k), &req), vec![chunks::NOT_HELD]);
    }

    fn peer_id(n: u8) -> PeerId {
        let key = libp2p::identity::Keypair::ed25519_from_bytes([n; 32]).unwrap();
        key.public().to_peer_id()
    }

    /// draft C's item 4 on draft D: a flood of chunk requests holds at
    /// most SERVING_CHUNKS places, so a syncing node's chain-blocks request
    /// still gets one, and a chunk request's place goes back when it is
    /// answered.
    #[test]
    fn a_flood_of_chunk_requests_leaves_places_for_chain_blocks() {
        assert_eq!((SERVING, SERVING_CHUNKS, SERVING_PER_PEER), (16, 4, 4));
        let places: Arc<Mutex<Places>> = Arc::default();
        let mut held = Vec::new();
        for n in 0..8u8 {
            for _ in 0..2 {
                if let Ok(p) = Place::take(&places, peer_id(n), true) {
                    held.push(p);
                }
            }
        }
        assert_eq!(held.len(), SERVING_CHUNKS, "eight peers' chunk requests hold four places");
        let refused = Place::take(&places, peer_id(9), true).err();
        assert_eq!(refused, Some("too many chain-tdh-lists requests served at once"));
        let blocks: Vec<Place> = (10..13u8)
            .flat_map(|n| (0..4).map(move |_| n))
            .map(|n| Place::take(&places, peer_id(n), false).expect("a chain-blocks place"))
            .collect();
        let p = lock(&places);
        assert_eq!((p.all, p.chunks), (16, 4));
        drop(p);
        drop(blocks);
        held.pop();
        assert!(Place::take(&places, peer_id(9), true).is_ok(), "a chunk place back");
    }

    /// draft C's L2 on draft E: serve()'s requests take their places
    /// through `admit`: a chain-tdh-lists one a chunk place, the others
    /// not, each under its peer; one that doesn't decode takes none.
    #[test]
    fn a_request_takes_a_chunk_place_only_for_chain_tdh_lists() {
        let places: Arc<Mutex<Places>> = Arc::default();
        let chunk = chunks::Request { cycle_day: 9, list: chunks::List::Wallets, root: [1; 32], chunk: 0 }.encode();
        let range = BlocksRequest::Range { from_slot: 1, count: 2 }.encode().unwrap();
        let (asked, c) = admit(&places, peer_id(1), ChainProtocol::TdhLists, &chunk).unwrap();
        assert!(matches!(asked, Asked::Chunk(_)));
        let (asked, b) = admit(&places, peer_id(2), ChainProtocol::Blocks, &range).unwrap();
        assert!(matches!(asked, Asked::Blocks(_)));
        let (asked, st) = admit(&places, peer_id(2), ChainProtocol::Status, &[]).unwrap();
        assert!(matches!(asked, Asked::Status));
        {
            let p = lock(&places);
            assert_eq!((p.all, p.chunks), (3, 1), "the chunk request alone holds a chunk place");
            assert_eq!((p.by_peer[&peer_id(1)], p.by_peer[&peer_id(2)]), (1, 2));
        }
        assert!(admit(&places, peer_id(3), ChainProtocol::Status, &[0]).is_err());
        assert!(admit(&places, peer_id(3), ChainProtocol::TdhLists, &[0; 3]).is_err());
        assert_eq!(lock(&places).all, 3, "a request that doesn't decode takes no place");
        drop((c, b, st));
        assert_eq!(lock(&places).all, 0);
    }

    /// An honest peer keeps at most p2p's open caps summed open to this
    /// node, and SERVING_PER_PEER is that sum (draft C's L1).
    #[test]
    fn a_peers_share_is_what_p2p_lets_it_keep_open() {
        let open = CHAIN_REQUESTS_OPEN_PER_PEER + CHAIN_STATUS_OPEN_PER_PEER + CHAIN_TDH_OPEN_PER_PEER;
        assert_eq!(SERVING_PER_PEER, open);
    }

    /// No peer holds more than SERVING_PER_PEER places, so three peers
    /// can't hold all SERVING: a fourth still gets its share.
    #[test]
    fn one_peer_holds_at_most_its_share_of_the_places() {
        let places: Arc<Mutex<Places>> = Arc::default();
        let a: Vec<Place> = (0..SERVING_PER_PEER).map(|_| Place::take(&places, peer_id(1), false).unwrap()).collect();
        assert_eq!(
            Place::take(&places, peer_id(1), false).err(),
            Some("the peer holds its share of the requests served at once")
        );
        assert_eq!(
            Place::take(&places, peer_id(1), true).err(),
            Some("the peer holds its share of the requests served at once"),
            "chunk requests count in the share"
        );
        let others: Vec<Place> = (2..4u8)
            .flat_map(|n| (0..SERVING_PER_PEER).map(move |_| n))
            .map(|n| Place::take(&places, peer_id(n), false).unwrap())
            .collect();
        let fourth: Vec<Place> =
            (0..SERVING_PER_PEER).map(|_| Place::take(&places, peer_id(4), false).unwrap()).collect();
        assert_eq!(lock(&places).all, SERVING);
        assert_eq!(Place::take(&places, peer_id(5), false).err(), Some("too many requests served at once"));
        // A peer's places go back as its requests are answered.
        drop(a);
        assert!(!lock(&places).by_peer.contains_key(&peer_id(1)));
        assert!(Place::take(&places, peer_id(1), false).is_ok());
        drop((others, fourth));
    }

    /// A message delivered by two hosts gets one ticket; its verdict goes
    /// to both, and to a third host that delivers it later.
    #[test]
    fn one_ticket_per_message_and_its_verdict_to_every_host() {
        let mut t = Tickets::default();
        let now = Instant::now();
        let due = now + Duration::from_secs(2);
        assert_eq!(t.deliver(&id(1), 7, due, 0, now), Delivery::New(0));
        assert_eq!(t.deliver(&id(1), 8, due, 0, now), Delivery::Joined);
        assert_eq!(t.deliver(&id(1), 8, due, 0, now), Delivery::Joined);
        assert_eq!(t.deliver(&id(2), 7, due, 0, now), Delivery::New(1));
        assert_eq!(t.waiting(), 2);
        assert_eq!(t.judge(0, Validation::Accept, now), Some((id(1), vec![7, 8])));
        assert_eq!(t.judge(0, Validation::Reject, now), None, "a ticket is judged once");
        assert_eq!(t.deliver(&id(1), 9, due, 0, now), Delivery::Judged(Validation::Accept, 0));
        assert_eq!(t.waiting(), 1);
    }

    /// An Ignore the driver gave for want of room is kept for no later
    /// copy: the next copy of the message is a new one, with its own
    /// ticket, so the engine judges it again. An Accept or a Reject stays
    /// kept, and so does any other Ignore.
    #[test]
    fn an_ignore_for_want_of_room_is_kept_for_no_later_copy() {
        let mut t = Tickets::default();
        let now = Instant::now();
        let due = now + Duration::from_secs(2);
        assert_eq!(t.deliver(&id(1), 7, due, 0, now), Delivery::New(0));
        assert_eq!(t.deliver(&id(2), 7, due, 0, now), Delivery::New(1));
        assert_eq!(t.deliver(&id(3), 7, due, 0, now), Delivery::New(2));
        assert!(t.judge(0, Validation::Ignore, now).is_some());
        assert!(t.judge(1, Validation::Accept, now).is_some());
        assert!(t.judge(2, Validation::Ignore, now).is_some());
        t.unkeep(0);
        t.unkeep(1);
        t.unkeep(9);
        assert_eq!(t.deliver(&id(1), 8, due, 0, now), Delivery::New(3), "judged again");
        assert_eq!(t.deliver(&id(2), 8, due, 0, now), Delivery::Judged(Validation::Accept, 1));
        assert_eq!(t.deliver(&id(3), 8, due, 0, now), Delivery::Judged(Validation::Ignore, 2));
    }

    /// A message unkept and judged again keeps its new verdict for the
    /// whole time: the old verdict's place in the order, which the unkeep
    /// left behind, forgets nothing when its time comes.
    #[test]
    fn a_verdict_given_again_after_an_unkeep_is_kept_its_whole_time() {
        let mut t = Tickets::default();
        let now = Instant::now();
        assert_eq!(t.deliver(&id(1), 7, now + Duration::from_secs(2), 0, now), Delivery::New(0));
        assert!(t.judge(0, Validation::Ignore, now).is_some());
        t.unkeep(0);
        let later = now + Duration::from_secs(60);
        assert_eq!(t.deliver(&id(1), 8, later + Duration::from_secs(2), 0, later), Delivery::New(1));
        assert!(t.judge(1, Validation::Accept, later).is_some());
        // Past the first verdict's time, within the second's.
        let after = now + VERDICT_KEPT + Duration::from_secs(1);
        assert_eq!(
            t.deliver(&id(1), 9, after + Duration::from_secs(2), 0, after),
            Delivery::Judged(Validation::Accept, 1)
        );
    }

    /// The cap on kept verdicts counts the verdicts kept, not places in
    /// the order: places an unkeep left behind make no room.
    #[test]
    fn the_kept_verdicts_stay_within_their_cap_after_unkeeps() {
        let mut t = Tickets::default();
        let now = Instant::now();
        let due = now + Duration::from_secs(2);
        let many = |n: usize| MessageId::new(&(n as u64).to_be_bytes());
        for n in 0..8 {
            assert_eq!(t.deliver(&many(n), 1, due, 0, now), Delivery::New(n as Ticket));
            assert!(t.judge(n as Ticket, Validation::Ignore, now).is_some());
            t.unkeep(n as Ticket);
        }
        for n in 8..8 + VERDICTS_KEPT + 4 {
            assert_eq!(t.deliver(&many(n), 1, due, 0, now), Delivery::New(n as Ticket));
            assert!(t.judge(n as Ticket, Validation::Accept, now).is_some());
        }
        assert!(t.judged.len() <= VERDICTS_KEPT, "{} kept", t.judged.len());
    }

    /// A ticket past its due is gone: the hosts counted it as Ignore. A
    /// verdict is kept for later copies only for a while.
    #[test]
    fn a_ticket_past_its_due_and_an_old_verdict_are_forgotten() {
        let mut t = Tickets::default();
        let now = Instant::now();
        assert_eq!(t.deliver(&id(1), 1, now + Duration::from_secs(2), 0, now), Delivery::New(0));
        assert_eq!(t.judge(0, Validation::Accept, now + Duration::from_secs(3)), None);
        assert_eq!(
            t.deliver(&id(1), 1, now + Duration::from_secs(9), 0, now + Duration::from_secs(3)),
            Delivery::New(1)
        );
        assert!(t.judge(1, Validation::Reject, now + Duration::from_secs(4)).is_some());
        let later = now + Duration::from_secs(4) + VERDICT_KEPT;
        assert_eq!(t.deliver(&id(1), 1, later + Duration::from_secs(2), 0, later), Delivery::New(2));
    }

    /// A ticket's due on the protocol clock is there while the ticket
    /// waits: the first host's, which a second host's copy doesn't change,
    /// and gone once it is judged or past its due. The driver reads it to
    /// hold a verdict back for a copy's slot.
    #[test]
    fn a_tickets_protocol_due_is_there_until_its_verdict_or_its_due() {
        let mut t = Tickets::default();
        let now = Instant::now();
        let due = now + Duration::from_secs(2);
        assert_eq!(t.deliver(&id(1), 7, due, 5_000, now), Delivery::New(0));
        assert_eq!(t.deliver(&id(1), 8, due + Duration::from_secs(1), 6_000, now), Delivery::Joined);
        assert_eq!(t.deliver(&id(2), 7, due, 5_100, now), Delivery::New(1));
        assert_eq!(t.due_ms(0, now), Some(5_000));
        assert_eq!(t.due_ms(1, now), Some(5_100));
        assert_eq!(t.due_ms(9, now), None, "unknown");
        assert!(t.judge(0, Validation::Accept, now).is_some());
        assert_eq!(t.due_ms(0, now), None, "judged");
        assert_eq!(t.due_ms(1, due), None, "past its due");
    }

    /// The due goes to the driver on the protocol clock, as its receipt
    /// does: the host's receipt stamp plus its verdict time, on a devnet's
    /// scaled line, so 2 real seconds are 2 s times the scale there.
    #[test]
    fn a_messages_due_is_on_the_protocol_clock() {
        let received = Instant::now();
        let m = ChainMessage {
            topic: ChainTopic::Block,
            id: id(1),
            from: peer_id(1),
            outbound: false,
            hold_only: false,
            received_ms: 1_800_000_000_000,
            received,
            due: received + Duration::from_secs(2),
            data: vec![1],
        };
        assert_eq!(due_on(&m, None), 1_800_000_002_000, "mainnet: the system clock");
        let devnet = node_api::DevnetClock::new(1_800_000_000_000, 1_795_000_000, 120).unwrap();
        assert_eq!(due_on(&m, Some(&devnet)), 1_795_000_000_000 + 2_000 * 120, "a devnet's scaled line");
        assert_eq!(
            due_on(&m, Some(&devnet)) - devnet.protocol_millis_at(m.received_ms),
            240_000,
            "its verdict time, scaled, after its receipt as the driver reads it"
        );
    }

    /// A message judged already is answered with its verdict and the ticket
    /// it was given on, so the driver's log can name the block; past
    /// [`ANSWERS_KEPT`] such answers are only counted, and the book empties
    /// when the driver takes it.
    #[test]
    fn the_answers_without_the_driver_name_their_ticket() {
        let mut t = Tickets::default();
        let now = Instant::now();
        let due = now + Duration::from_secs(2);
        assert_eq!(t.deliver(&id(1), 7, due, 0, now), Delivery::New(0));
        assert!(t.judge(0, Validation::Ignore, now).is_some());
        assert_eq!(t.deliver(&id(1), 7, due, 0, now), Delivery::Judged(Validation::Ignore, 0));
        let mut a = Answers::default();
        for _ in 0..ANSWERS_KEPT + 3 {
            a.kept(0, Gossip::Ignore);
        }
        a.inbox_full += 2;
        let got = a.take();
        assert_eq!((got.kept.len(), got.unlisted, got.inbox_full), (ANSWERS_KEPT, 3, 2));
        assert_eq!(a.take(), Answered::default());
    }

    /// A host that ends takes its place in each waiting ticket with it; a
    /// ticket no host waits on is gone.
    #[test]
    fn a_host_gone_leaves_the_tickets() {
        let mut t = Tickets::default();
        let now = Instant::now();
        let due = now + Duration::from_secs(2);
        t.deliver(&id(1), 1, due, 0, now);
        t.deliver(&id(1), 2, due, 0, now);
        t.deliver(&id(2), 1, due, 0, now);
        t.host_gone(1);
        assert_eq!(t.waiting(), 1);
        assert_eq!(t.judge(0, Validation::Accept, now), Some((id(1), vec![2])));
        assert_eq!(t.judge(1, Validation::Accept, now), None);
        assert_eq!(t.deliver(&id(2), 2, due, 0, now), Delivery::New(2));
    }

    /// A list's chosen copy is noted as gone once the inbox took it, until
    /// it is forgotten after [`VERDICT_KEPT`]. Past [`CHOSEN_LISTS_KEPT`]
    /// lists the oldest goes first.
    #[test]
    fn one_chosen_copy_of_a_list_goes_on() {
        let mut c = ChosenLists::default();
        let now = Instant::now();
        assert!(!c.went(&id(1), now));
        c.insert(&id(1), now);
        assert!(c.went(&id(1), now + Duration::from_secs(1)), "a second chosen copy stays back");
        assert!(!c.went(&id(2), now), "another list");
        assert!(!c.went(&id(1), now + VERDICT_KEPT), "forgotten after the time kept");
        let many = |n: usize| MessageId::new(&(n as u64).to_be_bytes());
        let mut full = ChosenLists::default();
        for n in 0..=CHOSEN_LISTS_KEPT {
            full.insert(&many(n), now);
        }
        assert!(!full.went(&many(0), now), "the oldest went to make room");
        assert!(full.went(&many(1), now) && full.went(&many(CHOSEN_LISTS_KEPT), now));
    }

    fn root(n: u8) -> B32 {
        [n; 32]
    }

    fn body(n: u8, len: usize) -> Vec<u8> {
        vec![n; len]
    }

    /// The anchor `a` (0) at slot 0, then 1..=6 at slots 1 to 6 on one
    /// chain, and 13 at slot 3 off 2, a fork. Each block's bytes are `len`
    /// bytes of its number.
    fn store(len: usize) -> MemStore {
        let mut s = MemStore::new();
        s.put_anchor(AnchorRecord { chain_activation_id: [9; 32], root: root(100), genesis_files_root: [8; 32] })
            .unwrap();
        let mut put = |n: u8, parent: B32, slot: u64| {
            let r = BlockRecord { root: root(n), parent, slot, height: slot, day: 0, beside: Beside::new() };
            s.put_block(&r, &body(n, len)).unwrap();
        };
        put(100, [0; 32], 0);
        for n in 1..=6u8 {
            let parent = if n == 1 { root(100) } else { root(n - 1) };
            put(n, parent, u64::from(n));
        }
        put(13, root(2), 3);
        s
    }

    fn range(from_slot: u64, count: u16) -> BlocksRequest {
        BlocksRequest::Range { from_slot, count }
    }

    fn nums(blocks: &[Vec<u8>]) -> Vec<u8> {
        blocks.iter().map(|b| b[0]).collect()
    }

    /// A range is the head's chain, ascending, across the finalized block,
    /// never the fork.
    #[test]
    fn a_range_is_the_heads_chain() {
        let s = store(10);
        let mut canon = Canon::default();
        let head = Some(root(6));
        let b = |c: &mut Canon, from, count| nums(&blocks(&s, c, head, &root(3), &range(from, count)).unwrap());
        assert_eq!(b(&mut canon, 0, 64), vec![100, 1, 2, 3, 4, 5, 6]);
        assert_eq!(b(&mut canon, 2, 3), vec![2, 3, 4]);
        assert_eq!(b(&mut canon, 4, 1), vec![4]);
        assert_eq!(b(&mut canon, 5, 64), vec![5, 6]);
        assert_eq!(b(&mut canon, 7, 64), Vec::<u8>::new());
        // The finalized part is walked once.
        assert_eq!(canon.blocks.len(), 4);
        // Finality moves: the walk goes on from where it was.
        assert_eq!(nums(&blocks(&s, &mut canon, head, &root(5), &range(0, 64)).unwrap()), vec![100, 1, 2, 3, 4, 5, 6]);
        assert_eq!(canon.blocks.iter().map(|b| b.0).collect::<Vec<_>>(), vec![0, 1, 2, 3, 4, 5]);
        // The fork's head serves the fork above finality.
        let fork = nums(&blocks(&s, &mut Canon::default(), Some(root(13)), &root(2), &range(0, 64)).unwrap());
        assert_eq!(fork, vec![100, 1, 2, 13]);
    }

    /// Roots give the blocks held, in the order asked, the rest left out;
    /// an answer stops at the byte cap.
    #[test]
    fn roots_in_order_and_the_byte_cap() {
        let s = store(10);
        let asked = BlocksRequest::Roots(vec![root(4), root(77), root(13), root(1)]);
        let got = blocks(&s, &mut Canon::default(), Some(root(6)), &root(3), &asked).unwrap();
        assert_eq!(nums(&got), vec![4, 13, 1]);

        let big = store(300 * 1024);
        let got = blocks(&big, &mut Canon::default(), Some(root(6)), &root(3), &range(0, 64)).unwrap();
        assert_eq!(nums(&got), vec![100, 1, 2], "three blocks of 300 KiB fit 1 MiB, four don't");
    }

    /// The status names the finalized checkpoint and the head with their
    /// slots, and the anchor's slot as the oldest body.
    #[test]
    fn the_status_reads_the_store() {
        let s = store(10);
        let fin = ChainCheckpoint { epoch: 1, root: root(3) };
        let got = status(&s, Some(root(6)), fin).unwrap();
        let want = Status {
            finalized_epoch: 1,
            finalized_root: root(3),
            finalized_slot: 3,
            head_root: root(6),
            head_slot: 6,
            oldest_body_slot: 0,
        };
        assert_eq!(got, want);
        assert_eq!(Status::decode(&got.encode()).unwrap(), want);
        let none = status(&s, None, fin).unwrap();
        assert_eq!((none.head_root, none.head_slot), (root(3), 3), "no head yet: the finalized block");
        assert_eq!(status(&s, Some(root(77)), fin), Err(Unserved::Missing(root(77))));
        assert_eq!(status(&MemStore::new(), None, fin), Err(Unserved::Missing(root(3))));
        // A head below the finalized block, as when fork choice finalized
        // past it before the weights to pick a new one, is answered as the
        // finalized block, which the peer's check_status takes.
        let below = status(&s, Some(root(2)), fin).unwrap();
        assert_eq!((below.head_root, below.head_slot, below.finalized_slot), (root(3), 3, 3));
    }

    /// The pool's items go out in lists within the topic's caps, in order;
    /// an item no list can carry is left out and counted.
    #[test]
    fn the_pools_items_are_packed_within_the_caps() {
        let (lists, too_large) = pack(vec![vec![1; 10]; 130]);
        assert_eq!(lists.iter().map(Vec::len).collect::<Vec<_>>(), vec![64, 64, 2]);
        assert_eq!(too_large, 0);
        let (lists, too_large) =
            pack(vec![vec![1; 9_000], vec![2; 9_000], vec![3; MAX_TX_BYTES + 1], vec![], vec![4; 7_384]]);
        assert_eq!(
            lists.iter().map(|l| l.iter().map(|i| i[0]).collect::<Vec<_>>()).collect::<Vec<_>>(),
            vec![vec![1], vec![2, 4]]
        );
        assert_eq!(too_large, 2);
        assert_eq!(pack(vec![]), (vec![], 0));
    }

    /// Sync's failure is the host's kind; a request too large or
    /// malformed is refused; a host gone or stopped is dropped.
    #[test]
    fn a_failed_request_says_how() {
        let request = |kind| HostError::Request(RequestError { kind, why: "a peer".into() });
        assert_eq!(failure(&request(RequestFailure::Timeout)), SyncFailure::Timeout);
        assert_eq!(failure(&request(RequestFailure::Refused)), SyncFailure::Refused);
        assert_eq!(failure(&request(RequestFailure::Dropped)), SyncFailure::Dropped);
        assert_eq!(failure(&request(RequestFailure::BadAnswer)), SyncFailure::BadAnswer);
        assert_eq!(failure(&HostError::TooLarge { len: 5_000, max: 4_096 }), SyncFailure::Dropped);
        assert_eq!(failure(&HostError::NoChain), SyncFailure::Dropped);
    }

    /// An own host forwards what the engine says. A host that sends no own
    /// items (a home's onion host) forwards a piece as it came when it brings
    /// a signer not yet reached there, and nothing otherwise, whatever the
    /// engine's shared sums say.
    #[test]
    fn a_host_without_own_items_forwards_as_a_node_of_its_own_would() {
        let sum = || VoteForward::Sum(vec![vec![1, 2]]);
        for new in [false, true] {
            assert_eq!(host_forward(true, new, sum()), sum());
            assert_eq!(host_forward(true, new, VoteForward::Nothing), VoteForward::Nothing);
        }
        for f in [sum(), VoteForward::Nothing, VoteForward::AsIs] {
            assert_eq!(host_forward(false, true, f.clone()), VoteForward::AsIs);
            assert_eq!(host_forward(false, false, f), VoteForward::Nothing);
        }
    }

    /// What a host reached, by vote and committee: a piece that brings a
    /// place not reached there is new, a repeat or a scaled copy isn't, one
    /// that adds a place is; another host, vote or committee keeps its own
    /// record. A scaled copy of an older vote, between newer ones, isn't
    /// new; 24 slots back from the newest a slot is let go and a piece of it
    /// is never new; a host gone takes its record with it.
    #[test]
    fn reached_says_which_piece_brings_a_signer_new_on_its_host() {
        let v = ChainVote { slot: 10, ..ChainVote::default() };
        let w = ChainVote { slot: 10, head: [1; 32], ..ChainVote::default() };
        let mut r = Reached::default();
        assert!(r.first(7, &v, 2, &[0, 1, 0, 0]));
        assert!(!r.first(7, &v, 2, &[0, 1, 0, 0]), "a repeat");
        assert!(!r.first(7, &v, 2, &[0, 9, 0, 0]), "a scaled copy");
        assert!(r.first(7, &v, 2, &[0, 1, 0, 3]), "it adds a place");
        let mut far = vec![0; 70];
        far[65] = 1;
        assert!(r.first(7, &v, 2, &far), "a place past the first word");
        assert!(!r.first(7, &v, 2, &far));
        assert!(r.first(8, &v, 2, &[0, 1, 0, 0]), "another host");
        assert!(r.first(7, &w, 2, &[0, 1, 0, 0]), "another vote");
        assert!(r.first(7, &v, 1, &[0, 1, 0, 0]), "another committee");
        assert!(!r.first(7, &v, 2, &[]), "no place");
        let at = |slot| ChainVote { slot, ..ChainVote::default() };
        assert!(r.first(7, &at(16), 2, &[1]));
        assert!(!r.first(7, &v, 2, &[0, 7, 0, 0]), "a scaled copy of a vote 6 slots older");
        assert!(r.first(7, &at(17), 2, &[1]));
        assert!(!r.first(7, &v, 2, &[0, 3, 0, 0]), "and again after another newer one");
        assert!(r.first(7, &at(34), 2, &[1]));
        assert!(r.by.keys().all(|(_, s)| *s > 10), "slot 10 let go at 34");
        assert!(!r.first(7, &v, 2, &[0, 1, 0, 0]), "a piece of a slot let go is never new");
        assert!(!r.first(8, &at(9), 2, &[1]), "on any host");
        r.host_gone(7);
        assert!(r.by.keys().all(|(h, _)| *h != 7));
        let mut u = UnsentBlocks::default();
        u.unsent(10);
        u.unsent(74);
        assert_eq!(u.slots.iter().copied().collect::<Vec<_>>(), vec![10, 74]);
        u.unsent(75);
        assert_eq!(u.slots.iter().copied().collect::<Vec<_>>(), vec![74, 75], "slot 10 let go at 75");
    }

    /// A host that sends no own items serves the head before the slot in
    /// progress and before an own block no own host published, until a
    /// later block builds on it; asked by root it leaves those out.
    #[test]
    fn the_head_and_roots_a_host_without_own_items_serves() {
        let s = store(10);
        let none = BTreeSet::new();
        assert_eq!(before_slot(&s, root(6), 7, &none), root(6));
        assert_eq!(before_slot(&s, root(6), 6, &none), root(5), "the slot in progress");
        assert_eq!(before_slot(&s, root(6), 7, &BTreeSet::from([6])), root(5), "unsent");
        assert_eq!(before_slot(&s, root(6), 6, &BTreeSet::from([5])), root(4));
        assert_eq!(before_slot(&s, root(6), 7, &BTreeSet::from([5])), root(6), "a later block built on it");
        let asked = BlocksRequest::Roots(vec![root(6), root(5), root(13), root(77)]);
        let BlocksRequest::Roots(left) = without_hidden(&s, &asked, 6, &BTreeSet::from([5])) else { panic!() };
        assert_eq!(left, vec![root(13), root(77)]);
        assert_eq!(without_hidden(&s, &range(0, 4), 6, &none), range(0, 4));
        // What each host shows: an own host everything, the other no hidden
        // block, and an own host that hides the home's turns (W10) shows as
        // the other.
        assert!(shows_all(true, false));
        assert!(!shows_all(false, false), "a home's onion host");
        assert!(!shows_all(true, true), "a session host that pads its own blocks");
        let own = Shown { all: true, unsent: BTreeSet::from([5]) };
        let other = Shown { all: false, unsent: BTreeSet::from([5]) };
        assert_eq!(own.head(&s, Some(root(6)), 6), Some(root(6)));
        assert_eq!(other.head(&s, Some(root(6)), 6), Some(root(4)));
        assert_eq!(other.head(&s, None, 6), None);
        assert_eq!(own.request(&s, &asked, 6), asked);
        assert_eq!(other.request(&s, &asked, 6), BlocksRequest::Roots(vec![root(13), root(77)]));
    }

    /// W10: the hosts' schedule carries the padded block message's time and
    /// size, `blockSendMs` and `blockMaxHomeBytes`, on the system clock: a
    /// devnet's time as fast as its slots, the size as it is.
    #[test]
    fn the_schedule_carries_the_padded_block_messages_time_and_size() {
        let rules = Rules::v1([0; 32]);
        let real = node_api::ManualClock::at(2_000_000_000);
        let s = vote_schedule(&rules, 1_999_999_000_000, 10, &real).expect("a schedule");
        assert_eq!((s.slot_ms, s.deadline_ms, s.block_send_ms, s.padded_block_bytes), (30_000, 17_000, 500, 16_384));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let devnet = node_api::DevnetClock::new(now, 1_791_676_800, 10).unwrap();
        let s = vote_schedule(&rules, 1_791_676_800_000 - 60_000, 10, &devnet).expect("a devnet schedule");
        assert_eq!((s.slot_ms, s.deadline_ms, s.block_send_ms, s.padded_block_bytes), (3_000, 1_700, 50, 16_384));
    }

    /// The hosts' slot 0 is the engine's, on a devnet that starts ahead of
    /// its epoch (`devnet init --start-in`, a minute by default) too: there
    /// the devnet clock reads the epoch's time until the epoch comes. Taken
    /// by "now", T0 came early by what was left to the epoch. In the W10
    /// live-Tor run of 14 November (30 s slots, 2-hour cycles) that was
    /// about 59 s, nearly two slots: the hosts' slots began 1.4 s after the
    /// engine's, and each own block, made just after its slot began, fell
    /// at the end of the hosts' slot before, after that slot's padded
    /// message. On a clock that runs, mainnet's among them, T0 is where it
    /// was.
    #[test]
    fn the_hosts_slot_0_is_the_engines_on_a_devnet_started_ahead_of_its_epoch() {
        // A devnet's rules at 30 s slots and 2-hour cycles, in protocol ms.
        let mut rules = Rules::v1([0; 32]);
        (rules.slot_ms, rules.vote_deadline_ms, rules.block_send_ms) = (360_000, 204_000, 6_000);
        let scale = 12;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let (epoch_real, epoch_protocol) = (now + 60_000, 1_791_676_800);
        let devnet = node_api::DevnetClock::new(epoch_real, epoch_protocol, scale).unwrap();
        let t0 = epoch_protocol * 1_000 + 90_000_000;
        let s = vote_schedule(&rules, t0, 10, &devnet).expect("a devnet schedule");
        assert_eq!(s.genesis_ms, epoch_real + 7_500_000, "T0 from the epoch, not from now");
        assert_eq!(devnet.at_real(s.genesis_ms), t0, "at the hosts' slot 0 the devnet clock reads T0");
        assert_eq!(devnet.at_real(s.start_of(5)), t0 + 5 * 360_000, "and at their slot 5, the engine's");
        assert_eq!(s.slot_ms, 30_000);
        assert_eq!(s.block_message_of(5) - s.start_of(5), 1_500, "the padded message 1.5 s into the slot");
        // The system clock, as on mainnet: T0 where "now" puts it.
        let t0 = 1_999_999_000_000;
        let ms = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let before = ms();
        let s = vote_schedule(&Rules::v1([0; 32]), t0, 10, &node_api::SystemClock::new()).expect("a schedule");
        let after = ms();
        assert!(s.genesis_ms.abs_diff(t0) <= after.saturating_sub(before) + 1, "{} against {t0}", s.genesis_ms);
    }

    /// The page's figure for hiding which blocks are this computer's
    /// (`node_api::chain::hide_block_turns_upload`) counts each copy as the
    /// host sends it on Tor (`p2p::chain::home_block_wire_bytes`): two
    /// copies a slot, at rule version 1's size and others, a frame yamux
    /// cuts and one it doesn't.
    #[test]
    fn the_pages_upload_figure_is_the_hosts_wire_bytes() {
        for size in [1u32, 400, 16_380, 16_381, 16_384] {
            let host = 2 * 2_880 * p2p::chain::home_block_wire_bytes(size as usize) as u64;
            assert_eq!(node_api::chain::hide_block_turns_upload(size, 30_000), host, "{size} bytes");
        }
        assert_eq!(p2p::chain::HOME_BLOCK_COPIES, 2);
        assert_eq!(node_api::chain::hide_block_turns_upload(16_384, 30_000), 100_661_760);
    }
}
