//! The chain's gossip: a gossipsub of its own, on a stream of its own, with
//! a gate of its own in front.
//!
//! The daily topics and the chain's never share a gossipsub. Each has its
//! own per-peer send queue, its own stream on each connection (the chain's
//! protocol is [`ChainConfig::gossip_protocol`]), its own mesh and its own
//! peer score. So:
//! - a daily publish or forward never waits behind a chain message in a
//!   send queue, and a full chain queue drops chain messages only;
//! - nothing the chain does moves a peer's daily score: a peer that floods
//!   the chain topics is graylisted on them alone.
//!
//! On the wire, yamux takes the streams' frames in turn, but every stream of
//! a connection shares the noise session's buffers and the transport's
//! below them, first in first out. So every message the chain gossipsub
//! sends (forwards, IWANT replies, its own publishes) waits for the chain's
//! send budget first ([`super::ChainBudget`], through gossipsub's send pace),
//! which keeps the chain's bytes under the uplink and at most a message
//! ahead on each connection: that is what bounds a daily vote's wait. The
//! chain publishes to its mesh only, not to every peer, and answers an IWANT
//! once per peer.
//!
//! The mesh follows the budget ([`super::ChainMesh::for_budget`]): its top
//! is the copies of a full block the budget sends within
//! [`super::BLOCK_TO_MESH_TIME`], since a publish goes to every mesh peer
//! (gossipsub's mesh of up to 12 would take a home's onion host about 10 s
//! for one full block). A paced mesh refuses grafts past its top, from
//! peers this host dialed too, so it never grows past it, from the start.
//!
//! A host's chain role ([`super::ChainRole`]): a rack and a home's two
//! hosts forward (node-net); a publish-only host, the network design's home
//! session host, is kept for tests and tools. It subscribes to no
//! chain topic, so it receives and forwards no chain gossip and is in no
//! mesh; it publishes the home's own items through gossipsub's fanout to at
//! most [`super::PUBLISH_FANOUT`] of its peers, sends no IHAVE for them
//! (a peer outside the fanout would ask, and get, a copy too), and with
//! fewer peers up publishes to those there are, the next publish topping
//! the fanout up. A session host's peers are its session peers only, so
//! that is where its items go. A peer that publishes without subscribing
//! marks itself as a home's session host, but session hosts are known for
//! what they are already (a fresh identity, outbound only), and its items
//! are signed by its own keys anyway: nothing here links it to its onion
//! host.
//!
//! The send order, in each peer's queue and in the budget: the node's own
//! block first, then its other own publishes, then forwarded blocks, then
//! blocks sent in reply to an IWANT, then the answer with the floor, then
//! forwarded lists and attestations and those sent in reply to an IWANT,
//! then the other answers (`chain/budget.rs`). Control
//! messages and subscriptions go before all of them, unpaced, and so do
//! IHAVE and IWANT, from a lane of their own bounded as the others are
//! (32): to a peer that stops reading, the rest are refused and counted
//! (`PeerStats::unsent`). The node's own publishes and forwarded blocks
//! wait in lanes of their own ahead of forwarded lists, so an own block
//! never waits for a queued forward. An own publish is never dropped for
//! its time in the queue. A forwarded block, and a block sent in reply to
//! an IWANT, waits until its vote deadline at most
//! ([`super::BLOCK_FORWARD_WAIT`]), and at most
//! [`super::BLOCKS_WAITING_PER_PEER`] of each wait for a peer at once: a
//! mesh peer gets no IHAVE for a block, so a copy dropped any sooner
//! would never reach it. A forwarded list or attestation is dropped,
//! uncounted, 5 s after it was queued.
//! A message dropped from a peer's queue costs that peer no score: it
//! waited for this node's budget.
//!
//! Known limits, accepted for rc.16:
//! - An IWANT reply that waits for a home's budget may come too late, or be
//!   dropped at 5 s, and the peer that asked counts a broken promise (P7)
//!   against the home. A home's score suffers only past about 3 such drops
//!   a second to one peer.
//! - If the stream a paced message was to go on fails, the handler opens a
//!   new one for it (`handler.rs`). No test covers it: the memory transport
//!   cannot fail a stream on demand. At most one message per connection
//!   waits so.
//!
//! The gate mirrors the daily one (`gate.rs`): every chain message passes it
//! before gossipsub keeps any state, within the chain's limits
//! ([`super::limits`]) and with a place reserved in the application's chain
//! queue; a copy of a message the host ignored is let in again, for the
//! engine to judge afresh; control actions must name a chain topic and stay
//! within their sender's control budget. A peer below the chain's graylist
//! threshold gets nothing in.
//!
//! A chain topic is one the host carries ([`ChainConfig::with_champion_keys`]
//! for a devnet's chain-champion-keys): a message or control action on a
//! topic of this chain's that the host doesn't carry is refused and charged
//! to its sender as one on no topic of this chain's, the same as before the
//! topic was made. Passed on, such a message would cost a token and a cache
//! entry, then be dropped by gossipsub as unsubscribed, with nothing charged.
//!
//! P61 6.5's hold clock starts at a transaction's first copy from a peer
//! the node chose, which may come after copies from peers that dialed in.
//! Gossipsub drops every later copy as a duplicate, whoever sent it. So
//! when a chain-tx message's first copy came from a peer this host did not
//! dial, the gate notes it, and the first later copy from a peer this host
//! dialed goes to the engine as well, once, as a hold copy
//! ([`ChainMessage::hold_only`]), after the first copy. It still goes to
//! gossipsub as the duplicate it is. Without it, a node that only dials
//! out, such as one that restarted and dialed every validator, had its
//! transactions held by every validator with no clock, and they expired
//! unproposed (the waves devnet's w12, 23 Nov 2026).
//!
//! Gossipsub itself kept two more such copies from coming at all, and on
//! chain-tx (P61 3.5) the vendored gossipsub no longer
//! does (`Behaviour::set_chosen_copies`):
//! - on a list's first copy over 1,000 bytes it sent an IDONTWANT to its
//!   mesh peers, so with that copy from a peer this host did not dial, the
//!   peers this host dialed never sent theirs. Now such a first copy brings
//!   no IDONTWANT to the peers this host dialed; every other IDONTWANT is
//!   as before, a first copy from a peer dialed both ways included;
//! - it never forwarded a message to a peer that had sent it a copy, so a
//!   peer that dialed this host and sent the list first never got this
//!   host's copy, which may be the one its clock needs. Now, with
//!   [`ChainConfig::forward_to_dialers`] (every host but a home's), a
//!   mesh peer that dialed this host gets the forward anyway, unless its
//!   IDONTWANT came. Direct peers keep gossipsub's rule.
//!
//! This host dialed a peer while one of its open connections to it is one
//! this host dialed, and the peer dialed this host while one is one the
//! peer dialed; two peers can each have dialed the other. The wire is
//! gossipsub 1.2's as before. Each way between two peers carries at most
//! one copy of a list more than gossipsub sends, and only toward a peer
//! that dialed the sender; a node's own list comes back from each mesh peer
//! it dialed that is not a home.

use std::collections::{HashMap, HashSet, VecDeque};
use std::task::{Context, Poll};
use std::time::Instant;

use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::gossipsub::{self, MessageId, PublishError, TopicHash};
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use tokio::sync::mpsc;

use super::keep::{self, Asker, KeepAnswer, KeptSet};
use super::limits::{ChainLimiter, Charge};
use super::sighting::{ChainSightings, SightingBook, KEPT_SLOTS};
use super::{ChainConfig, ChainMessage, ChainPlace, ChainRole, ChainTopic, ChainTopics, SendOrder};
use crate::behaviour::{encoded_message_len, heartbeats_in, message_id};
use crate::gate::{key_of, Key, Seen, SeenIds};
use crate::host::{HostConfig, HostError};
use crate::limits::{budget_key, BudgetKey, GossipRefusal};
use crate::provisional;

/// The chain's gossipsub, with its subscription whitelist.
pub(crate) type ChainGossipsub =
    gossipsub::Behaviour<gossipsub::IdentityTransform, gossipsub::WhitelistSubscriptionFilter>;

type HandlerEvent = THandlerOutEvent<ChainGossipsub>;

/// Chain messages queued to one peer at most, in each of three lanes (the
/// node's own blocks, its other own publishes, forwards): about half a
/// megabyte of full ones. Past it a chain message to that peer is not
/// queued (gossipsub counts it failed); daily ones have their own queue.
/// Public only for a test's compile-time guard on the batches it sends.
#[doc(hidden)]
pub const SEND_QUEUE: usize = 32;

/// How long a forwarded chain list may wait in a peer's queue for the send
/// budget before it is dropped (gossipsub's default is 1 s). A forwarded
/// block waits longer ([`super::BLOCK_FORWARD_WAIT`]), and the node's own
/// publishes as long as they must. The queue bounds what waits.
pub(crate) const CHAIN_FORWARD_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The chain gossipsub's send pace: the chain's send budget, with blocks
/// ahead of lists, own and forwarded.
struct ChainPace {
    budget: super::ChainBudget,
    block: TopicHash,
}

impl ChainPace {
    /// [`gossipsub::SendPace::wait`], at `now`.
    fn wait_at(&self, peer: &PeerId, bytes: usize, class: gossipsub::SendClass, now: Instant) -> std::time::Duration {
        let order = match class {
            gossipsub::SendClass::OwnFirst => SendOrder::OwnBlock,
            gossipsub::SendClass::Own => SendOrder::OwnItem,
            gossipsub::SendClass::RackFirst => SendOrder::RackBlock,
            gossipsub::SendClass::ForwardFirst => SendOrder::ForwardBlock,
            gossipsub::SendClass::KeptFirst => SendOrder::KeptBlock,
            gossipsub::SendClass::AskedFirst => SendOrder::AskedBlock,
            gossipsub::SendClass::Forward => SendOrder::Forward,
        };
        self.budget.ask_gossip(peer, bytes, order, now)
    }
}

impl gossipsub::SendPace for ChainPace {
    /// Blocks go first, the node's own and forwarded alike.
    fn first(&self, topic: &TopicHash) -> bool {
        *topic == self.block
    }

    fn wait(&self, peer: &PeerId, bytes: usize, class: gossipsub::SendClass) -> std::time::Duration {
        self.wait_at(peer, bytes, class, Instant::now())
    }

    /// A block's IWANT replies to peers other than kept homes stay within
    /// the budget's reply cap ([`super::ChainBudget::admit_reply`]).
    fn admit_reply(&self, peer: &PeerId, id: &gossipsub::MessageId, bytes: usize) -> bool {
        self.budget.admit_reply(peer, &id.0, bytes, Instant::now())
    }

    /// Tokio's timer: the host's tasks drive it, where futures-timer's one
    /// thread can be starved for seconds by a busy process.
    fn delay(&self, wait: std::time::Duration) -> gossipsub::PaceDelay {
        Box::pin(tokio::time::sleep(wait))
    }
}

/// Gossipsub's gossip window, in heartbeats (its default, as on the daily
/// topics).
const GOSSIP_HISTORY: usize = 3;

/// The chain gossipsub's configuration: the daily one's timing and
/// validation, on the chain's own protocol, with each chain topic's cap.
pub(crate) fn gossipsub_config(cfg: &HostConfig, chain: &ChainConfig) -> Result<gossipsub::Config, HostError> {
    let topics = ChainTopics::new(&chain.tag);
    let mesh = match chain.role {
        ChainRole::Forwarding => super::ChainMesh::for_budget(&chain.budget),
        ChainRole::PublishOnly => super::ChainMesh::publish_only(),
    };
    let mut b = gossipsub::ConfigBuilder::default();
    // Gossipsub 1.2's wire: its IDONTWANT stops copies a peer has already
    // (P53 8.7), which 1.1's never could.
    b.protocol_id(chain.gossip_protocol(), gossipsub::Version::V1_2)
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .validate_messages()
        .message_id_fn(|m: &gossipsub::Message| message_id(m.topic.as_str(), &m.data))
        .max_transmit_size(provisional::MAX_TRANSMIT_SIZE)
        .heartbeat_interval(cfg.gossip_heartbeat)
        // The first heartbeat one heartbeat in, not gossipsub's 5 s: grafts
        // fill the mesh to its top, and the first heartbeat prunes it to D
        // (gossipsub prunes at the top). From then on the mesh holds still,
        // so a block published in the first seconds goes to the mesh it
        // keeps.
        .heartbeat_initial_delay(cfg.gossip_heartbeat)
        .history_length(heartbeats_in(cfg.mcache_window, cfg.gossip_heartbeat))
        .history_gossip(GOSSIP_HISTORY)
        .duplicate_cache_time(cfg.duplicate_cache_time)
        .iwant_followup_time(provisional::IWANT_FOLLOWUP_TIME)
        .connection_handler_queue_len(SEND_QUEUE)
        // Every message sent waits for the chain's send budget, the node's
        // own block first.
        .send_pace(std::sync::Arc::new(ChainPace {
            budget: chain.budget.clone(),
            block: topics.hash(ChainTopic::Block),
        }))
        // The mesh only: a flood publish to every chain peer at once would
        // spend seconds of a home's budget on one block.
        .flood_publish(false)
        // The mesh is held to what the budget sends a full block to in
        // a few seconds (`ChainMesh`): a publish goes to every mesh peer.
        .mesh_n_low(mesh.n_low)
        .mesh_n(mesh.n)
        .mesh_n_high(mesh.n_high)
        .mesh_outbound_min(mesh.outbound_min)
        // An IWANT is answered once per peer.
        .gossip_retransimission(1)
        // A forwarded list waits for the budget in its queue a few seconds
        // before it is dropped, a forwarded block, or one sent in reply to
        // an IWANT, until its vote deadline at most, and at most a few of
        // them at once for a peer. With a pace, the node's own publishes
        // are never dropped for their wait.
        .forward_queue_duration(CHAIN_FORWARD_WAIT)
        .first_forward_duration(chain.block_forward_wait)
        .first_forward_queue_len(super::BLOCKS_WAITING_PER_PEER);
    if chain.pad_own_blocks {
        // A home that hides its turns sends no IDONTWANT: one sent when a
        // block's first copy comes would be timed off its own message in
        // its turn. It takes more copies of each block in
        // (`chain/home_block.rs`).
        b.idontwant_message_size_threshold(usize::MAX);
    }
    if chain.role == ChainRole::PublishOnly {
        // No IHAVE for what it publishes: a peer outside its fanout would
        // ask for it, and the host would send it to more than its fanout.
        b.gossip_lazy(0).gossip_factor(0.0);
    }
    if cfg.topic_size_limits {
        for t in ChainTopic::ALL {
            let hash = topics.hash(t);
            b.max_transmit_size_for_topic(encoded_message_len(chain.max_message_bytes(t), hash.as_str().len()), hash);
        }
    }
    // Each RPC's parts, by topic this host carries and control part, for
    // the node's hourly line (`traffic`).
    b.rpc_bytes(cfg.traffic.chain_gossip(chain));
    b.build().map_err(|e| HostError::Config(format!("chain gossipsub: {e}")))
}

/// A chain message the gate let in for the engine.
#[derive(Debug)]
pub(crate) struct ChainAdmitted {
    /// The peer that sent this copy.
    pub(crate) source: PeerId,
    pub(crate) id: MessageId,
    pub(crate) topic: ChainTopic,
    pub(crate) data: Vec<u8>,
    /// Its place in the application's chain queue, if any.
    pub(crate) place: Option<ChainPlace>,
    /// Its charge on the pending window, if any.
    pub(crate) charge: Option<Charge>,
    /// When the first copy arrived.
    pub(crate) received: Instant,
    /// A later copy of a message the host ignored, which gossipsub never
    /// saw: its verdict is the host's alone.
    pub(crate) readmitted: bool,
    /// Readmitted from a peer whose copy of it the host ignored and counted
    /// against it: it paid for the message, so an Ignore of this copy, or
    /// its time running out, costs it nothing more.
    pub(crate) paid: bool,
}

/// A later chain-tx copy for P61 6.5's hold clock alone
/// ([`ChainMessage::hold_only`]): from a peer this host dialed, of a
/// message whose first copy came from a peer this host did not dial.
#[derive(Debug)]
pub(crate) struct ChainHoldCopy {
    /// The peer that sent this copy, one this host dialed.
    pub(crate) source: PeerId,
    pub(crate) id: MessageId,
    pub(crate) data: Vec<u8>,
    /// Its place in the application's chain queue.
    pub(crate) place: ChainPlace,
    /// When this copy arrived.
    pub(crate) received: Instant,
}

/// What the chain's gate reports.
#[derive(Debug)]
pub(crate) enum ChainGateEvent {
    /// A gossipsub event other than a message: nothing the host acts on.
    Other,
    /// A later chain-tx copy for the hold clock, after its first copy's
    /// [`ChainGateEvent::Message`].
    HoldCopy(Box<ChainHoldCopy>),
    /// Messages to `peer` gossipsub did not send since its last heartbeat:
    /// its queue was full, a forward's time in it was up, or the peer sent
    /// an IDONTWANT for a copy waiting for the budget.
    Unsent { peer: PeerId, messages: u64 },
    /// A chain message for the engine.
    Message(Box<ChainAdmitted>),
    /// A peer on the release's relay list subscribed to chain-block: it is
    /// a rack now ([`ChainGossip::is_rack`]).
    Rack(PeerId),
    /// Chain messages (and control actions) of `peer` refused before
    /// gossipsub saw them since the last such event, per topic where it
    /// names one: `rate_limited` charged to it (in the chain's ignore load),
    /// `dropped` not.
    Refused {
        /// The peer.
        peer: PeerId,
        /// Charged refusals, per topic.
        rate_limited: [u64; ChainTopic::COUNT],
        /// Refusals of the host's own doing.
        dropped: u64,
    },
}

/// Why a block from the padded block message is not let in
/// ([`ChainGossip::receive_padded`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Padded {
    /// The peer's chain score is below the graylist threshold: dropped, as
    /// its gossip is.
    Graylisted,
    /// Gossipsub holds the block, or it is being judged: a copy.
    Copy,
    /// Past the chain-block topic's limits, or this host saturated
    /// ([`GossipRefusal::is_peers_doing`] says which).
    Refused(GossipRefusal),
}

/// One peer's connections, as the chain's gate counts them.
#[derive(Clone, Copy, Debug)]
struct Link {
    key: BudgetKey,
    connections: usize,
    /// Of them, the ones this host dialed.
    dialed: usize,
}

/// Refusals not yet reported for one peer.
type Refusals = ([u64; ChainTopic::COUNT], u64);

/// The chain-tx messages whose first copy the gate let in from a peer this
/// host did not dial, each kept until gossipsub's duplicate cache forgets
/// its ID (the gate's `seen` holds it as long): the first later copy from a
/// peer this host dialed goes to the engine for the hold clock, once. The
/// gate's admissions bound it: chain-tx lets in at most 100 new messages a
/// second and 2,048 at once, so over the duplicate cache's 120 s it holds
/// about 14,000 at most.
#[derive(Default)]
struct InboundFirst {
    ids: HashMap<Key, Instant>,
    order: VecDeque<(Instant, Key)>,
}

impl InboundFirst {
    /// `key`'s first copy came in, kept until `expires`.
    fn insert(&mut self, key: Key, expires: Instant, now: Instant) {
        self.purge(now);
        self.ids.insert(key, expires);
        self.order.push_back((expires, key));
    }

    /// Whether `key`'s first copy came in and no hold copy went yet.
    fn has(&mut self, key: &Key, now: Instant) -> bool {
        self.purge(now);
        self.ids.contains_key(key)
    }

    /// [`InboundFirst::has`], and the note goes: a hold copy went, or
    /// none may.
    fn take(&mut self, key: &Key, now: Instant) -> bool {
        self.purge(now);
        self.ids.remove(key).is_some()
    }

    fn purge(&mut self, now: Instant) {
        while let Some(&(expires, key)) = self.order.front() {
            if expires > now {
                break;
            }
            self.order.pop_front();
            if self.ids.get(&key) == Some(&expires) {
                self.ids.remove(&key);
            }
        }
    }
}

/// The messages the host ignored, each with the peers it counted the
/// message against ([`ChainGossip::mark_ignored_by`]), kept as long as the
/// gate's `seen` holds the ID: each such peer's next copy, as its answer to
/// this host's IWANT may be, is judged afresh with no rate token taken and
/// no Ignore charged. A note for each counted copy, so bounded as
/// [`InboundFirst`] is, by the gate's admissions.
#[derive(Default)]
struct Paid {
    ids: HashMap<(Key, PeerId), Instant>,
    order: VecDeque<(Instant, Key, PeerId)>,
}

impl Paid {
    /// `peer` was counted for `key`, kept until `expires`.
    fn insert(&mut self, key: Key, peer: PeerId, expires: Instant, now: Instant) {
        self.purge(now);
        self.ids.insert((key, peer), expires);
        self.order.push_back((expires, key, peer));
    }

    /// Whether `peer` paid for `key`; if so, its note goes: one copy goes
    /// free. Another peer's note stays.
    fn take(&mut self, key: &Key, peer: &PeerId, now: Instant) -> bool {
        self.purge(now);
        self.ids.remove(&(*key, *peer)).is_some()
    }

    fn purge(&mut self, now: Instant) {
        while let Some(&(expires, key, peer)) = self.order.front() {
            if expires > now {
                break;
            }
            self.order.pop_front();
            if self.ids.get(&(key, peer)) == Some(&expires) {
                self.ids.remove(&(key, peer));
            }
        }
    }
}

/// The chain's gossipsub behind its gate (see the module documentation).
pub(crate) struct ChainGossip {
    inner: ChainGossipsub,
    pub(crate) topics: ChainTopics,
    /// The topics the host carries, by [`ChainTopic`]'s place: the only
    /// ones the gate lets in ([`ChainGossip::carried_topic`]).
    carried: [bool; ChainTopic::COUNT],
    pub(crate) limiter: ChainLimiter,
    seen: SeenIds,
    reservations: HashMap<Key, (ChainPlace, Charge, Instant)>,
    /// Chain-tx messages whose first copy came from a peer this host did
    /// not dial, until a copy from a peer it dialed comes (P61 6.5).
    inbound_first: InboundFirst,
    /// Messages the host ignored, with each peer counted for one, until
    /// that peer's next copy or until `seen` forgets the message.
    paid: Paid,
    /// Hold copies whose first copy gossipsub has not handed on yet: each
    /// goes after it ([`ChainGossip::claim`]), or with it if gossipsub
    /// drops it.
    holds_waiting: HashMap<Key, ChainHoldCopy>,
    events: VecDeque<ChainGateEvent>,
    refusals: HashMap<PeerId, Refusals>,
    places: mpsc::Sender<ChainMessage>,
    links: HashMap<PeerId, Link>,
    /// This host's peer ID.
    local: PeerId,
    /// The release's relay list in force ([`ChainGossip::set_racks`]).
    listed: HashSet<PeerId>,
    /// The racks [`ChainGateEvent::Rack`] named since they subscribed.
    told: HashSet<PeerId>,
    /// On a rack, the homes that keep it (P53 8.7's keep protocol).
    kept: KeptSet,
    /// Each open inbound connection, and whether it came in over an onion
    /// listener: only those get a kept slot.
    inbound: HashMap<ConnectionId, bool>,
    /// Tests only: any inbound connection counts as an onion one
    /// ([`ChainConfig::keep_over_any_inbound`]).
    keep_over_any_inbound: bool,
    /// At home, what its kept racks did with its blocks (ChainSighting).
    sightings: SightingBook,
}

impl ChainGossip {
    /// The chain's gossip, for `chain` with the host's `cfg`: subscribed to
    /// the chain's topics, with its own score.
    pub(crate) fn new(
        cfg: &HostConfig,
        chain: &ChainConfig,
        places: mpsc::Sender<ChainMessage>,
        local: PeerId,
    ) -> Result<Self, HostError> {
        let topics = ChainTopics::new(&chain.tag);
        let whitelist: HashSet<TopicHash> = chain.carried().map(|t| topics.hash(t)).collect();
        let mut inner = ChainGossipsub::new_with_subscription_filter(
            gossipsub::MessageAuthenticity::Anonymous,
            gossipsub_config(cfg, chain)?,
            gossipsub::WhitelistSubscriptionFilter(whitelist),
        )
        .map_err(|e| HostError::Config(format!("chain gossipsub: {e}")))?;
        inner
            .with_peer_score(super::score_params(&topics), crate::scoring::score_thresholds())
            .map_err(|e| HostError::Config(format!("chain peer score: {e}")))?;
        for p in &cfg.direct_peers {
            inner.add_explicit_peer(p);
        }
        // On chain-tx a copy from a peer this host dialed is the one P61
        // 6.5's hold clock needs (P61 3.5): this host's IDONTWANT never stops
        // it, and, but at home, a mesh peer that dialed this host gets its
        // forward though it sent a copy first (the module documentation).
        let tx = chain.chosen_copies.then(|| topics.hash(ChainTopic::Tx));
        inner.set_chosen_copies(tx, chain.forward_to_dialers);
        inner.set_rack_ihave_to_all(chain.rack_ihave_to_all);
        inner.set_rack_direct(chain.rack_direct_peering);
        // A block's reply count lasts as long as the message cache can
        // answer an IWANT for it: its history, in whole heartbeats.
        let history = heartbeats_in(cfg.mcache_window, cfg.gossip_heartbeat) as u32;
        chain.budget.set_reply_window(cfg.gossip_heartbeat * history);
        // A publish-only host carries no chain gossip: it publishes through
        // gossipsub's fanout.
        if chain.role == ChainRole::Forwarding {
            for t in chain.carried() {
                inner.subscribe(topics.ident(t)).map_err(|e| HostError::Config(format!("subscribe {t}: {e}")))?;
            }
        }
        Ok(Self {
            inner,
            topics,
            carried: ChainTopic::ALL.map(|t| chain.carried().any(|c| c == t)),
            limiter: ChainLimiter::new(chain, cfg.limiter_peers()),
            seen: SeenIds::new(cfg.duplicate_cache_time),
            reservations: HashMap::new(),
            inbound_first: InboundFirst::default(),
            paid: Paid::default(),
            holds_waiting: HashMap::new(),
            events: VecDeque::new(),
            refusals: HashMap::new(),
            places,
            links: HashMap::new(),
            local,
            listed: HashSet::new(),
            told: HashSet::new(),
            kept: KeptSet::new(chain.kept_cap.unwrap_or_else(|| keep::kept_cap(&chain.budget))),
            inbound: HashMap::new(),
            keep_over_any_inbound: chain.keep_over_any_inbound,
            sightings: SightingBook::new(
                cfg.gossip_heartbeat * heartbeats_in(cfg.mcache_window, cfg.gossip_heartbeat) as u32,
                Instant::now(),
            ),
        })
    }

    /// A keep from `peer` on its connection `conn` at `now` (`chain/keep.rs`):
    /// the answer, or none past the hour's keeps (left unanswered). A kept
    /// home's block replies go ahead of other peers' and outside the reply
    /// cap.
    pub(crate) fn keep(&mut self, peer: PeerId, conn: ConnectionId, now: Instant) -> Option<KeepAnswer> {
        let block = self.topics.hash(ChainTopic::Block);
        let asker = Asker {
            peer,
            conn,
            onion: self.inbound.get(&conn).is_some_and(|onion| *onion || self.keep_over_any_inbound),
            subscribed: self.inner.all_peers().any(|(p, topics)| *p == peer && topics.contains(&&block)),
            listed: self.listed.contains(&peer),
        };
        let answer = self.kept.keep(&asker, self.is_rack_host(), now);
        if answer == Some(KeepAnswer::Kept) {
            self.inner.add_kept_home(peer);
        }
        answer
    }

    /// `peer` keeps this rack no more: an unkeep, or it left chain-block.
    pub(crate) fn unkeep(&mut self, peer: &PeerId) {
        self.kept.remove(peer);
        self.inner.remove_kept_home(peer);
    }

    /// A home's kept racks by slot (P53 8.7, two at most): each delivers
    /// every block, and ChainSighting counts what each did with them. A slot
    /// whose rack changes starts its counts again.
    pub(crate) fn set_kept_slots(&mut self, slots: [Option<PeerId>; KEPT_SLOTS]) {
        self.drain_sightings();
        self.sightings.set_slots(slots, super::sighting::unix_now());
        self.inner.set_kept_racks(self.sightings.kept().collect());
    }

    /// ChainSighting's snapshot now: counts and quantiles, no peer.
    pub(crate) fn sightings(&mut self) -> ChainSightings {
        self.drain_sightings();
        self.sightings.snapshot(Instant::now())
    }

    /// Hand the chain gossipsub's sightings to the book.
    fn drain_sightings(&mut self) {
        let now = Instant::now();
        for s in self.inner.take_sightings() {
            self.sightings.record(s, now);
        }
    }

    /// How many homes keep this rack.
    pub(crate) fn kept_homes(&self) -> usize {
        self.kept.len()
    }

    /// Forget the keeps of peers past the hour.
    pub(crate) fn prune_keeps(&mut self, now: Instant) {
        self.kept.prune(now);
    }

    /// The release's relay list in force, by peer ID (P53 8.7): this host
    /// is a rack when its own peer ID is on it, and then the other peers on
    /// it are its direct peers on chain-block (the vendored gossipsub's
    /// `set_racks`). Returns the peers the new list makes racks: listed,
    /// and subscribed already.
    pub(crate) fn set_racks(&mut self, listed: HashSet<PeerId>) -> Vec<PeerId> {
        let others: HashSet<PeerId> = listed.iter().copied().filter(|p| *p != self.local).collect();
        self.inner.set_racks(listed.contains(&self.local).then_some(others));
        self.listed = listed;
        self.told.retain(|p| self.listed.contains(p));
        let new: Vec<PeerId> =
            self.listed.iter().copied().filter(|p| !self.told.contains(p) && self.is_rack(p)).collect();
        self.told.extend(new.iter().copied());
        new
    }

    /// Whether this host is a rack: its own peer ID is on the release's
    /// relay list.
    pub(crate) fn is_rack_host(&self) -> bool {
        self.listed.contains(&self.local)
    }

    /// The peers on the release's relay list but this host.
    pub(crate) fn listed_racks(&self) -> impl Iterator<Item = &PeerId> {
        self.listed.iter().filter(|p| **p != self.local)
    }

    /// Whether `peer` is a rack (P53 8.7): on the release's relay list and
    /// subscribed to chain-block on this host's chain gossip.
    pub(crate) fn is_rack(&self, peer: &PeerId) -> bool {
        let block = self.topics.hash(ChainTopic::Block);
        *peer != self.local
            && self.listed.contains(peer)
            && self.inner.all_peers().any(|(p, topics)| p == peer && topics.contains(&&block))
    }

    /// The chain's gossipsub.
    pub(crate) fn gossipsub(&self) -> &ChainGossipsub {
        &self.inner
    }

    /// The chain's gossipsub, to report verdicts and scores.
    pub(crate) fn gossipsub_mut(&mut self) -> &mut ChainGossipsub {
        &mut self.inner
    }

    /// Whether this host dialed one of its open connections to `peer`.
    pub(crate) fn dialed(&self, peer: &PeerId) -> bool {
        self.links.get(peer).is_some_and(|l| l.dialed > 0)
    }

    /// Whether `peer` dialed one of this host's open connections to it.
    pub(crate) fn dialed_us(&self, peer: &PeerId) -> bool {
        self.links.get(peer).is_some_and(|l| l.connections > l.dialed)
    }

    /// The peers the chain's gossip has a connection to, each with whether
    /// this host dialed one of them.
    pub(crate) fn linked(&self) -> impl Iterator<Item = (PeerId, bool)> + '_ {
        self.links.iter().map(|(p, l)| (*p, l.dialed > 0))
    }

    /// Whether the application's chain queue is gone.
    pub(crate) fn queue_closed(&self) -> bool {
        self.places.is_closed()
    }

    /// Publish this node's own chain message, and remember the ID
    /// gossipsub now holds.
    pub(crate) fn publish(&mut self, topic: ChainTopic, data: Vec<u8>) -> Result<MessageId, PublishError> {
        let id = self.inner.publish(self.topics.hash(topic), data)?;
        self.seen.insert(key_of(&id), Instant::now());
        Ok(id)
    }

    /// Stop carrying the chain's topics: the host unsubscribes once nothing
    /// reads its chain queue, so its mesh peers find others.
    pub(crate) fn unsubscribe_all(&mut self) {
        for t in ChainTopic::ALL {
            let ident = self.topics.ident(t).clone();
            self.inner.unsubscribe(&ident);
        }
    }

    /// The host ignored `id`: a later copy is let in again.
    pub(crate) fn mark_ignored(&mut self, id: &MessageId) {
        self.seen.set(&key_of(id), Seen::Ignored);
    }

    /// The host ignored `id` and counted it against `peer`, whose copy it
    /// was: as [`ChainGossip::mark_ignored`], and `peer`'s next copy is
    /// judged with no rate token taken and no Ignore charged
    /// ([`ChainAdmitted::paid`]).
    pub(crate) fn mark_ignored_by(&mut self, id: &MessageId, peer: PeerId) {
        let k = key_of(id);
        self.seen.set(&k, Seen::Ignored);
        if let Some(expires) = self.seen.expires(&k) {
            self.paid.insert(k, peer, expires, Instant::now());
        }
    }

    /// The host accepted or rejected `id` for good.
    pub(crate) fn mark_settled(&mut self, id: &MessageId) {
        self.seen.set(&key_of(id), Seen::Held);
    }

    /// The host rejected `id`: no hold copy goes for it, not even one the
    /// gate has reported already and the host not yet taken.
    pub(crate) fn forget_hold(&mut self, id: &MessageId) {
        let k = key_of(id);
        self.inbound_first.take(&k, Instant::now());
        self.holds_waiting.remove(&k);
        self.events.retain(|e| !matches!(e, ChainGateEvent::HoldCopy(h) if key_of(&h.id) == k));
    }

    /// A block `peer` sent in the padded block message
    /// (`chain/home_block.rs`): let in as a gossip copy from `peer` is (a
    /// token of its rate, then, as a new message, its place in the topic's
    /// window and in the application's queue), then handed to gossipsub as
    /// a message received from `peer` (the vendored `receive_from`). From
    /// there it goes to the engine and on to the mesh as any gossip
    /// message, and back to `peer` too as a mesh peer's copy would reach
    /// it. A block gossipsub holds already, or is being judged, is a copy;
    /// one the host ignored is judged afresh.
    pub(crate) fn receive_padded(&mut self, peer: PeerId, data: Vec<u8>, now: Instant) -> Result<(), Padded> {
        if self.graylisted(&peer) {
            return Err(Padded::Graylisted);
        }
        let key = self.key_of_peer(&peer);
        self.limiter.take_rate(&peer, key, ChainTopic::Block, now).map_err(Padded::Refused)?;
        let id = self.topics.message_id(ChainTopic::Block, &data);
        let k = key_of(&id);
        match self.seen.get(&k, now) {
            None => {}
            // A block the host ignored, which gossipsub holds: judged afresh
            // as a later gossip copy is, its verdict the host's alone; from
            // a peer it counted the block against, with its rate token given
            // back, as in `screen`.
            Some(Seen::Ignored) => {
                let paid = self.paid.take(&k, &peer, now);
                if paid {
                    self.limiter.give_back_rate(&peer, key, ChainTopic::Block);
                }
                let (place, charge) =
                    self.admit_new(peer, ChainTopic::Block, data.len(), now).map_err(Padded::Refused)?;
                self.seen.set(&k, Seen::Revalidating);
                self.events.push_back(ChainGateEvent::Message(Box::new(ChainAdmitted {
                    source: peer,
                    id,
                    topic: ChainTopic::Block,
                    data,
                    place: Some(place),
                    charge: Some(charge),
                    received: now,
                    readmitted: true,
                    paid,
                })));
                return Ok(());
            }
            Some(_) => return Err(Padded::Copy),
        }
        let (place, charge) = self.admit_new(peer, ChainTopic::Block, data.len(), now).map_err(Padded::Refused)?;
        self.seen.insert(k, now);
        if let Some((_, old, _)) = self.reservations.insert(k, (place, charge, now)) {
            self.limiter.release(old);
        }
        let topic = self.topics.hash(ChainTopic::Block);
        self.inner.receive_from(&peer, topic, data);
        Ok(())
    }

    fn key_of_peer(&self, peer: &PeerId) -> BudgetKey {
        self.links.get(peer).map_or(BudgetKey::Peer(*peer), |l| l.key)
    }

    /// Charge a new message of `peer` and reserve its place in the
    /// application's chain queue, or refuse it.
    pub(crate) fn admit_new(
        &mut self,
        peer: PeerId,
        topic: ChainTopic,
        bytes: usize,
        now: Instant,
    ) -> Result<(ChainPlace, Charge), GossipRefusal> {
        let (key, dialed) = (self.key_of_peer(&peer), self.dialed(&peer));
        let charge = self.limiter.admit(peer, key, topic, bytes, dialed, now)?;
        match self.places.clone().try_reserve_owned() {
            Ok(place) => Ok((place, charge)),
            Err(_) => {
                self.limiter.release(charge);
                Err(GossipRefusal::Saturated)
            }
        }
    }

    /// A hold copy of message `id` (key `k`) from `peer` ([`ChainHoldCopy`]),
    /// with its place in the application's chain queue: reported at once,
    /// or after its first copy's message while gossipsub has not handed
    /// that on yet, so the engine takes the first copy first. `false` when
    /// the queue is full.
    fn hold_copy(&mut self, peer: PeerId, id: MessageId, k: Key, data: &[u8], now: Instant) -> bool {
        let Ok(place) = self.places.clone().try_reserve_owned() else {
            return false;
        };
        let h = ChainHoldCopy { source: peer, id, data: data.to_vec(), place, received: now };
        if self.reservations.contains_key(&k) {
            self.holds_waiting.insert(k, h);
        } else {
            self.events.push_back(ChainGateEvent::HoldCopy(Box::new(h)));
        }
        true
    }

    /// Whether `peer`'s chain score is below the graylist threshold.
    fn graylisted(&self, peer: &PeerId) -> bool {
        self.inner.peer_score(peer).is_some_and(|s| s < provisional::SCORE_GRAYLIST_THRESHOLD)
    }

    /// The gate's lookup: the chain topic a gossipsub hash names, if this
    /// host carries it. One of this chain's the host doesn't carry (a
    /// devnet's chain-champion-keys where it is off) is no topic of this
    /// chain's here, as before the topic was made.
    fn carried_topic(&self, hash: &TopicHash) -> Option<ChainTopic> {
        self.topics.topic_of(hash).filter(|t| self.carried[t.index()])
    }

    /// Decide on one message of an RPC from `peer`: `Some` passes it on.
    fn screen(
        &mut self,
        peer: PeerId,
        m: gossipsub::RawMessage,
        now: Instant,
        refused: &mut Refusals,
    ) -> Option<gossipsub::RawMessage> {
        let key = self.key_of_peer(&peer);
        let mut refuse = |limiter: &mut ChainLimiter, topic: Option<ChainTopic>, r: GossipRefusal| {
            if r.is_peers_doing() {
                let t = topic.unwrap_or(ChainTopic::Tx);
                limiter.ignored(peer, t, now);
                refused.0[t.index()] += 1;
            } else {
                refused.1 += 1;
            }
        };
        let Some(topic) = self.carried_topic(&m.topic) else {
            // No topic of this chain's that this host carries: the peer's
            // doing.
            refuse(&mut self.limiter, None, GossipRefusal::Rate);
            return None;
        };
        // Every message, copies included, costs a token of the key's rate,
        // taken before the message is hashed.
        if let Err(r) = self.limiter.take_rate(&peer, key, topic, now) {
            refuse(&mut self.limiter, Some(topic), r);
            return None;
        }
        let id = message_id(m.topic.as_str(), &m.data);
        let k = key_of(&id);
        let bytes = m.data.len();
        match self.seen.get(&k, now) {
            // A duplicate to gossipsub, which counts it and drops it. The
            // first chain-tx copy from a peer this host dialed, of a message
            // whose first copy came from a peer this host did not dial,
            // goes to the engine as well, for P61 6.5's hold clock.
            // The note goes only once the hold copy has its place: with the
            // engine's queue full it stays, for a later copy. That is this
            // host's doing, and charged to no one.
            Some(Seen::Held) => {
                if topic == ChainTopic::Tx
                    && self.dialed(&peer)
                    && self.inbound_first.has(&k, now)
                    && self.hold_copy(peer, id, k, &m.data, now)
                {
                    self.inbound_first.take(&k, now);
                }
                Some(m)
            }
            // A copy of one being judged afresh: the same bytes. One from a
            // peer this host dialed is dropped here too, but its hold note
            // stays: the copy being judged went to the engine with its own
            // sender's direction, and a later chosen copy still brings the
            // hold copy once the verdict is in.
            Some(Seen::Revalidating) => None,
            // A copy of one the host ignored: judged afresh, and let in as a
            // new message is (`ChainLimiter::admit`). One from a peer it
            // counted the message against, as its answer to this host's IWANT
            // may be, gets its rate token back, and an Ignore of it is neither
            // counted nor charged (`ChainAdmitted::paid`); once, as the note
            // goes with it.
            Some(Seen::Ignored) => {
                let paid = self.paid.take(&k, &peer, now);
                if paid {
                    self.limiter.give_back_rate(&peer, key, topic);
                }
                match self.admit_new(peer, topic, bytes, now) {
                    Ok((place, charge)) => {
                        self.seen.set(&k, Seen::Revalidating);
                        self.events.push_back(ChainGateEvent::Message(Box::new(ChainAdmitted {
                            source: peer,
                            id,
                            topic,
                            data: m.data,
                            place: Some(place),
                            charge: Some(charge),
                            received: now,
                            readmitted: true,
                            paid,
                        })));
                    }
                    Err(r) => refuse(&mut self.limiter, Some(topic), r),
                }
                None
            }
            None => match self.admit_new(peer, topic, bytes, now) {
                Ok((place, charge)) => {
                    self.seen.insert(k, now);
                    if topic == ChainTopic::Tx && !self.dialed(&peer) {
                        if let Some(expires) = self.seen.expires(&k) {
                            self.inbound_first.insert(k, expires, now);
                        }
                    }
                    if let Some((_, old, _)) = self.reservations.insert(k, (place, charge, now)) {
                        self.limiter.release(old);
                    }
                    Some(m)
                }
                Err(r) => {
                    refuse(&mut self.limiter, Some(topic), r);
                    None
                }
            },
        }
    }

    /// Decide on one control action: `true` passes it on. It must name no
    /// topic or one of this chain's that this host carries, within its
    /// key's control budget.
    fn screen_control(
        &mut self,
        peer: PeerId,
        c: &gossipsub::ControlAction,
        now: Instant,
        refused: &mut Refusals,
    ) -> bool {
        let known = c.topic().is_none_or(|t| self.carried_topic(t).is_some());
        let key = self.key_of_peer(&peer);
        if known && self.limiter.admit_control(key, c.len(), now).is_ok() {
            return true;
        }
        self.limiter.ignored(peer, ChainTopic::Tx, now);
        refused.0[ChainTopic::Tx.index()] += 1;
        false
    }

    /// Gossipsub has emitted every message it was handed: what is left
    /// unclaimed it did not deliver, nor goes a hold copy that waited for
    /// it.
    fn undelivered(&mut self) {
        for (_, (_, charge, _)) in self.reservations.drain() {
            self.limiter.release(charge);
        }
        self.holds_waiting.clear();
    }

    /// A message event from gossipsub: claim its reservation. A hold copy
    /// that waited for it goes next ([`ChainGossip::hold_copy`]).
    fn claim(&mut self, source: PeerId, id: MessageId, message: gossipsub::Message) -> ChainGateEvent {
        let Some(topic) = self.carried_topic(&message.topic) else {
            // No topic this host carries: gossipsub delivers only subscribed
            // ones, and every subscription is one of them.
            return ChainGateEvent::Other;
        };
        let key = key_of(&id);
        let (place, charge, received) = match self.reservations.remove(&key) {
            Some((place, charge, received)) => (Some(place), Some(charge), received),
            None => (None, None, Instant::now()),
        };
        if let Some(h) = self.holds_waiting.remove(&key) {
            self.events.push_back(ChainGateEvent::HoldCopy(Box::new(h)));
        }
        let data = message.data;
        ChainGateEvent::Message(Box::new(ChainAdmitted {
            source,
            id,
            topic,
            data,
            place,
            charge,
            received,
            readmitted: false,
            paid: false,
        }))
    }
}

impl NetworkBehaviour for ChainGossip {
    type ConnectionHandler = <ChainGossipsub as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = ChainGateEvent;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner.handle_pending_inbound_connection(id, local, remote)
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        local: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_inbound_connection(id, peer, local, remote)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: Option<PeerId>,
        addresses: &[Multiaddr],
        role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner.handle_pending_outbound_connection(id, peer, addresses, role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.inner.handle_established_outbound_connection(id, peer, addr, role, port_use)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match &event {
            FromSwarm::ConnectionEstablished(e) => {
                if let libp2p::core::ConnectedPoint::Listener { local_addr, .. } = e.endpoint {
                    self.inbound.insert(e.connection_id, crate::onion::is_onion(local_addr));
                }
                let key = budget_key(e.peer_id, e.endpoint.get_remote_address());
                let l = self.links.entry(e.peer_id).or_insert(Link { key, connections: 0, dialed: 0 });
                l.connections += 1;
                l.dialed += usize::from(e.endpoint.is_dialer());
                // The limits keep the connected peers and their keys: at
                // their bound, the state of those not connected goes first.
                self.limiter.connected(e.peer_id, key);
            }
            FromSwarm::ConnectionClosed(e) => {
                self.inbound.remove(&e.connection_id);
                if let Some(l) = self.links.get_mut(&e.peer_id) {
                    l.connections = l.connections.saturating_sub(1);
                    l.dialed = l.dialed.saturating_sub(usize::from(e.endpoint.is_dialer()));
                    if e.remaining_established == 0 || l.connections == 0 {
                        self.links.remove(&e.peer_id);
                        self.told.remove(&e.peer_id);
                    }
                }
                // A kept home's entry ends with its last connection (push
                // design review 1, Medium 4); gossipsub drops its own then.
                if e.remaining_established == 0 {
                    self.kept.remove(&e.peer_id);
                    self.limiter.disconnected(&e.peer_id);
                }
            }
            _ => {}
        }
        self.inner.on_swarm_event(event)
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, id: ConnectionId, event: THandlerOutEvent<Self>) {
        let event = match event {
            HandlerEvent::Message { mut rpc, invalid_messages } => {
                let now = Instant::now();
                if self.graylisted(&peer) {
                    // Gossipsub drops a graylisted peer's RPCs: none of it
                    // costs the chain's limits anything first.
                    rpc.messages.clear();
                    rpc.control_msgs.clear();
                } else {
                    let mut refused: Refusals = ([0; ChainTopic::COUNT], 0);
                    for m in std::mem::take(&mut rpc.messages) {
                        if let Some(m) = self.screen(peer, m, now, &mut refused) {
                            rpc.messages.push(m);
                        }
                    }
                    let mut controls = std::mem::take(&mut rpc.control_msgs);
                    controls.retain(|c| self.screen_control(peer, c, now, &mut refused));
                    rpc.control_msgs = controls;
                    if refused != ([0; ChainTopic::COUNT], 0) {
                        let r = self.refusals.entry(peer).or_insert_with(|| {
                            let rate_limited = [0; ChainTopic::COUNT];
                            self.events.push_back(ChainGateEvent::Refused { peer, rate_limited, dropped: 0 });
                            ([0; ChainTopic::COUNT], 0)
                        });
                        for (all, now) in r.0.iter_mut().zip(refused.0) {
                            *all += now;
                        }
                        r.1 += refused.1;
                    }
                }
                HandlerEvent::Message { rpc, invalid_messages }
            }
            other => other,
        };
        self.inner.on_connection_handler_event(peer, id, event)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.drain_sightings();
        if let Some(mut e) = self.events.pop_front() {
            if let ChainGateEvent::Refused { peer, rate_limited, dropped } = &mut e {
                (*rate_limited, *dropped) = self.refusals.remove(peer).unwrap_or_default();
            }
            return Poll::Ready(ToSwarm::GenerateEvent(e));
        }
        if self.events.capacity() > 1024 {
            self.events.shrink_to(64);
        }
        match self.inner.poll(cx) {
            Poll::Ready(ev) => Poll::Ready(ev.map_out(|e| match e {
                gossipsub::Event::Message { propagation_source, message_id, message } => {
                    self.claim(propagation_source, message_id, message)
                }
                gossipsub::Event::SlowPeer { peer_id, failed_messages } => ChainGateEvent::Unsent {
                    peer: peer_id,
                    messages: (failed_messages.priority + failed_messages.non_priority) as u64,
                },
                // A listed peer's chain-block subscription makes it a rack:
                // said once, until it unsubscribes or leaves.
                gossipsub::Event::Subscribed { peer_id, topic }
                    if self.topics.topic_of(&topic) == Some(ChainTopic::Block)
                        && peer_id != self.local
                        && self.listed.contains(&peer_id)
                        && self.told.insert(peer_id) =>
                {
                    ChainGateEvent::Rack(peer_id)
                }
                gossipsub::Event::Unsubscribed { peer_id, topic }
                    if self.topics.topic_of(&topic) == Some(ChainTopic::Block) =>
                {
                    self.told.remove(&peer_id);
                    // A home that left chain-block keeps no rack.
                    self.unkeep(&peer_id);
                    ChainGateEvent::Other
                }
                _ => ChainGateEvent::Other,
            })),
            Poll::Pending => {
                self.undelivered();
                Poll::Pending
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The chain's gossip limits count a peer connected until its last
    /// connection closes: a peer with two connections that closes one is
    /// still connected (its penalty and proof kept at the bound), and gone
    /// once both have closed.
    #[test]
    fn a_peer_leaves_the_chain_limits_at_its_last_close_only() {
        use libp2p::core::ConnectedPoint;
        use libp2p::swarm::behaviour::{ConnectionClosed, ConnectionEstablished};
        use libp2p::swarm::ConnectionId;
        let cfg = HostConfig::memory(crate::Identity::FreshPerSession, vec![]);
        let chain = ChainConfig::new(super::super::ChainTag([2; 8]), super::super::ChainBudget::new(1 << 20));
        let (tx, _rx) = mpsc::channel(4);
        let mut g = ChainGossip::new(&cfg, &chain, tx, PeerId::random()).unwrap();
        let peer = PeerId::random();
        let (local, remote): (Multiaddr, Multiaddr) = ("/memory/1".parse().unwrap(), "/memory/2".parse().unwrap());
        let point = ConnectedPoint::Listener { local_addr: local.clone(), send_back_addr: remote.clone() };
        for (n, other_established) in [(1, 0), (2, 1)] {
            let id = ConnectionId::new_unchecked(n);
            drop(g.handle_established_inbound_connection(id, peer, &local, &remote).unwrap());
            g.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id: id,
                endpoint: &point,
                failed_addresses: &[],
                other_established,
            }));
        }
        assert!(g.limiter.is_connected(&peer));
        let closed = |n, remaining_established| {
            FromSwarm::ConnectionClosed(ConnectionClosed {
                peer_id: peer,
                connection_id: ConnectionId::new_unchecked(n),
                endpoint: &point,
                cause: None,
                remaining_established,
            })
        };
        g.on_swarm_event(closed(1, 1));
        assert!(g.limiter.is_connected(&peer), "one of its two connections closed");
        g.on_swarm_event(closed(2, 0));
        assert!(!g.limiter.is_connected(&peer), "both closed");
    }

    /// A chain-tx message whose first copy came in gives one hold copy at
    /// most, and none once gossipsub's duplicate cache has forgotten it.
    #[test]
    fn an_inbound_first_message_gives_one_hold_copy() {
        let mut f = InboundFirst::default();
        let now = Instant::now();
        let (a, b) = (key_of(&MessageId::new(b"a")), key_of(&MessageId::new(b"b")));
        let ttl = std::time::Duration::from_secs(120);
        f.insert(a, now + ttl, now);
        f.insert(b, now + ttl, now);
        assert!(!f.take(&key_of(&MessageId::new(b"c")), now), "none came in");
        assert!(f.has(&a, now) && f.has(&a, now), "asking spends nothing");
        assert!(f.take(&a, now));
        assert!(!f.take(&a, now) && !f.has(&a, now), "one hold copy");
        assert!(!f.has(&b, now + ttl), "forgotten with gossipsub's duplicate cache");
    }

    /// A peer a message was counted against gets one copy of it free, and
    /// only that peer: another's note is its own, and each note goes with
    /// its free copy or with gossipsub's duplicate cache.
    #[test]
    fn a_paid_note_frees_one_copy_from_its_payer() {
        let mut p = Paid::default();
        let now = Instant::now();
        let (m, n) = (key_of(&MessageId::new(b"m")), key_of(&MessageId::new(b"n")));
        let ttl = std::time::Duration::from_secs(120);
        let (a, b, c) = (PeerId::random(), PeerId::random(), PeerId::random());
        p.insert(m, a, now + ttl, now);
        p.insert(m, b, now + ttl, now);
        assert!(!p.take(&m, &c, now), "c paid nothing");
        assert!(!p.take(&n, &a, now), "a paid for m only");
        assert!(p.take(&m, &a, now), "b's note leaves a's");
        assert!(!p.take(&m, &a, now), "one copy free");
        assert!(p.take(&m, &b, now), "a's free copy leaves b's note");
        p.insert(m, a, now + ttl, now);
        assert!(!p.take(&m, &a, now + ttl), "forgotten with gossipsub's duplicate cache");
        assert!(p.ids.is_empty() && p.order.is_empty());
    }

    /// A gate with two peers connected: one that dialed it, and one it
    /// dialed. Its chain queue's receiver comes back with it.
    fn gate_with_peers(queue: usize) -> (ChainGossip, mpsc::Receiver<ChainMessage>, PeerId, PeerId) {
        use libp2p::core::ConnectedPoint;
        use libp2p::swarm::behaviour::ConnectionEstablished;
        use libp2p::swarm::ConnectionId;
        let cfg = HostConfig::memory(crate::Identity::FreshPerSession, vec![]);
        let chain = ChainConfig::new(super::super::ChainTag([2; 8]), super::super::ChainBudget::new(1 << 20));
        let (tx, rx) = mpsc::channel(queue);
        let mut g = ChainGossip::new(&cfg, &chain, tx, PeerId::random()).unwrap();
        let (came_in, chosen) = (PeerId::random(), PeerId::random());
        let (local, remote): (Multiaddr, Multiaddr) = ("/memory/1".parse().unwrap(), "/memory/2".parse().unwrap());
        let listener = ConnectedPoint::Listener { local_addr: local.clone(), send_back_addr: remote.clone() };
        let dialer = ConnectedPoint::Dialer {
            address: remote.clone(),
            role_override: Endpoint::Dialer,
            port_use: PortUse::Reuse,
        };
        let (a, b) = (ConnectionId::new_unchecked(1), ConnectionId::new_unchecked(2));
        drop(g.handle_established_inbound_connection(a, came_in, &local, &remote).unwrap());
        drop(g.handle_established_outbound_connection(b, chosen, &remote, Endpoint::Dialer, PortUse::Reuse).unwrap());
        for (peer, id, point) in [(came_in, a, &listener), (chosen, b, &dialer)] {
            g.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id: id,
                endpoint: point,
                failed_addresses: &[],
                other_established: 0,
            }));
        }
        assert!(!g.dialed(&came_in) && g.dialed(&chosen));
        (g, rx, came_in, chosen)
    }

    /// A chain-tx message of `data` as gossipsub reads it, and its ID.
    fn tx_message(g: &ChainGossip, data: &[u8]) -> (gossipsub::RawMessage, MessageId) {
        let topic = g.topics.hash(ChainTopic::Tx);
        let id = message_id(topic.as_str(), data);
        let m = gossipsub::RawMessage {
            source: None,
            data: data.to_vec(),
            sequence_number: None,
            topic,
            signature: None,
            key: None,
            validated: false,
        };
        (m, id)
    }

    /// The message gossipsub hands on for `m`.
    fn handed_on(m: &gossipsub::RawMessage) -> gossipsub::Message {
        gossipsub::Message { source: None, data: m.data.clone(), sequence_number: None, topic: m.topic.clone() }
    }

    /// A chain-tx message's first copy comes in; a copy from a peer this
    /// host dialed comes before gossipsub has handed the first on. The
    /// first copy's message goes first, then the hold copy, once: a third
    /// copy from that peer gives none.
    #[test]
    fn a_hold_copy_goes_after_its_first_copys_message() {
        let (mut g, _rx, came_in, chosen) = gate_with_peers(8);
        let now = Instant::now();
        let mut refused: Refusals = ([0; ChainTopic::COUNT], 0);
        let (m, id) = tx_message(&g, &[7; 40]);
        assert!(g.screen(came_in, m.clone(), now, &mut refused).is_some(), "the first copy goes to gossipsub");
        assert!(g.screen(chosen, m.clone(), now, &mut refused).is_some(), "and the later one, a duplicate to it");
        assert!(g.events.is_empty(), "the hold copy waits for the first copy's message");
        let first = g.claim(came_in, id.clone(), handed_on(&m));
        assert!(matches!(&first, ChainGateEvent::Message(a) if a.source == came_in && a.id == id));
        assert!(matches!(g.events.pop_front(), Some(ChainGateEvent::HoldCopy(h)) if h.source == chosen && h.id == id));
        assert!(g.screen(chosen, m, now, &mut refused).is_some());
        assert!(g.events.is_empty(), "one hold copy a message");
        assert_eq!(refused, ([0; ChainTopic::COUNT], 0));
    }

    /// A hold copy whose first copy gossipsub never handed on (its poll
    /// came back Pending with the reservation still there) goes nowhere.
    #[test]
    fn a_hold_copy_whose_first_copy_never_went_on_goes_nowhere() {
        let (mut g, _rx, came_in, chosen) = gate_with_peers(8);
        let now = Instant::now();
        let mut refused: Refusals = ([0; ChainTopic::COUNT], 0);
        let (m, _) = tx_message(&g, &[8; 40]);
        assert!(g.screen(came_in, m.clone(), now, &mut refused).is_some());
        assert!(g.screen(chosen, m, now, &mut refused).is_some());
        assert_eq!(g.holds_waiting.len(), 1);
        g.undelivered();
        assert!(g.holds_waiting.is_empty() && g.events.is_empty());
    }

    /// A message the host rejected gives no hold copy: not one waiting for
    /// the first copy's message, not one reported and not yet taken, and
    /// none for a chosen copy that comes after the verdict.
    #[test]
    fn a_rejected_message_gives_no_hold_copy() {
        let (mut g, _rx, came_in, chosen) = gate_with_peers(8);
        let now = Instant::now();
        let mut refused: Refusals = ([0; ChainTopic::COUNT], 0);
        // Waiting for the first copy's message when the host rejects it.
        let (m, id) = tx_message(&g, &[9; 40]);
        assert!(g.screen(came_in, m.clone(), now, &mut refused).is_some());
        assert!(g.screen(chosen, m.clone(), now, &mut refused).is_some());
        g.forget_hold(&id);
        assert!(matches!(g.claim(came_in, id, handed_on(&m)), ChainGateEvent::Message(_)));
        assert!(g.events.is_empty(), "the waiting hold copy went with the note");
        // Reported with the first copy's message, then the host rejects it.
        let (m, id) = tx_message(&g, &[10; 40]);
        assert!(g.screen(came_in, m.clone(), now, &mut refused).is_some());
        assert!(g.screen(chosen, m.clone(), now, &mut refused).is_some());
        assert!(matches!(g.claim(came_in, id.clone(), handed_on(&m)), ChainGateEvent::Message(_)));
        assert_eq!(g.events.len(), 1);
        g.forget_hold(&id);
        assert!(g.events.is_empty(), "the reported hold copy is called back");
        // Rejected first, then a chosen copy.
        let (m, id) = tx_message(&g, &[11; 40]);
        assert!(g.screen(came_in, m.clone(), now, &mut refused).is_some());
        assert!(matches!(g.claim(came_in, id.clone(), handed_on(&m)), ChainGateEvent::Message(_)));
        g.forget_hold(&id);
        assert!(g.screen(chosen, m, now, &mut refused).is_some());
        assert!(g.events.is_empty() && g.holds_waiting.is_empty());
    }

    /// With the engine's queue full no hold copy goes, and the note stays:
    /// the next chosen copy, once there is room, brings it. Nothing is
    /// charged to the peer for it.
    #[test]
    fn a_full_queue_keeps_the_hold_note() {
        let (mut g, mut rx, came_in, chosen) = gate_with_peers(1);
        let now = Instant::now();
        let mut refused: Refusals = ([0; ChainTopic::COUNT], 0);
        let (m, id) = tx_message(&g, &[12; 40]);
        assert!(g.screen(came_in, m.clone(), now, &mut refused).is_some());
        let first = g.claim(came_in, id.clone(), handed_on(&m));
        let ChainGateEvent::Message(a) = first else { panic!("the first copy's message") };
        // The queue's one place holds the first copy.
        a.place.expect("a place").send(ChainMessage {
            topic: ChainTopic::Tx,
            id: id.clone(),
            from: came_in,
            outbound: false,
            hold_only: false,
            received_ms: 0,
            received: now,
            due: now,
            data: m.data.clone(),
        });
        assert!(g.screen(chosen, m.clone(), now, &mut refused).is_some());
        assert!(g.events.is_empty(), "no room: no hold copy");
        assert_eq!(refused, ([0; ChainTopic::COUNT], 0), "and nothing charged");
        assert!(rx.try_recv().is_ok());
        assert!(g.screen(chosen, m, now, &mut refused).is_some());
        assert!(matches!(g.events.pop_front(), Some(ChainGateEvent::HoldCopy(h)) if h.id == id));
    }

    /// The chain gossipsub's pace puts blocks first, own and forwarded: a
    /// forwarded block waiting for the budget holds back a forwarded list,
    /// which asks first once nothing is owed but must wait for the block.
    /// The pace is asked at set times, so no late timer can change it.
    #[test]
    fn the_pace_puts_blocks_ahead_of_lists() {
        use gossipsub::{SendClass, SendPace};
        let topics = ChainTopics::new(&super::super::ChainTag([1; 8]));
        let pace = ChainPace { budget: super::super::ChainBudget::new(100_000), block: topics.hash(ChainTopic::Block) };
        assert!(pace.first(&topics.hash(ChainTopic::Block)) && !pace.first(&topics.hash(ChainTopic::Tx)));
        // An attestation goes as a list does: an own one with the other own
        // publishes, a forwarded one with the forwarded lists.
        assert!(!pace.first(&topics.hash(ChainTopic::TdhAttest)));
        let (p, list, block) = (PeerId::random(), PeerId::random(), PeerId::random());
        let t = Instant::now();
        // 34,000 owed in all, 0.34 s: the block and the list both wait.
        assert!(pace.wait_at(&p, 34_000, SendClass::Forward, t).is_zero());
        assert!(!pace.wait_at(&block, 1_000, SendClass::ForwardFirst, t).is_zero());
        assert!(!pace.wait_at(&list, 1_000, SendClass::Forward, t).is_zero());
        // Once it is paid, the list asks first and still waits, for the
        // block's wait and its slack; the block goes.
        let paid = t + std::time::Duration::from_millis(355);
        assert!(!pace.wait_at(&list, 1_000, SendClass::Forward, paid).is_zero());
        assert!(pace.wait_at(&block, 1_000, SendClass::ForwardFirst, paid).is_zero());
    }
}
