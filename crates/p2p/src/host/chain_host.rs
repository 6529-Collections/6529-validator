//! The host's side of the 6529 chain ([`crate::chain`]): its gossip and
//! its requests.
//!
//! Chain gossip runs on the chain's own gossipsub ([`ChainGossip`]), behind
//! its own gate. A message the gate lets in goes to the engine on the
//! chain's own queue, with no validation worker: the engine judges each in
//! its own time and reports the verdict by message ID
//! ([`super::HostHandle::chain_verdict`]). The verdict must come within the
//! topic's verdict time, counted from the message's receipt; a message with
//! no verdict by then counts as Ignore. The daily topics keep their workers
//! and queues, so a slow block never delays them.
//!
//! Verdicts count as on the daily topics, on the chain's own score:
//! - Accept forwards the message, and is a step towards proving its relayer
//!   on that chain topic (never on a daily one).
//! - Reject costs the relaying peer score: gossipsub's P4 on the chain topic
//!   and the rejected share of its chain messages.
//! - Ignore neither forwards nor charges one message, but each counts
//!   towards the relayer's chain ignore load, as a message past its time,
//!   or refused at the gate, does.
//!
//! Accepted and rejected IDs are kept for [`provisional::VERDICT_TIME`], so
//! a late copy is neither delivered nor judged twice, and the host refuses
//! to publish bytes it published or accepted within that time. A copy of an
//! ignored message is let in again and goes to the engine afresh; if it is
//! accepted it is delivered but not forwarded, since gossipsub never saw it:
//! a block that late is of no use to the mesh, and a late forward would look
//! like an origin's publish on the wire. A verdict after a message's time
//! comes too late, except a Reject: the relayer of the copy that expired is
//! charged, and a later copy is rejected without the engine. A verdict for
//! an ID the host never delivered changes nothing.
//!
//! A peer has paid for a message once a copy of it from that peer was
//! counted as ignored or as past its time: its next copy, as its answer to
//! this host's IWANT may be, is judged afresh with its rate token given
//! back, and an Ignore of that copy, or its time running out, is neither
//! counted nor charged. Each peer pays for itself, and its copy after the
//! free one pays again. The free copy still takes a place in the topic's
//! window, as any new message does.
//!
//! One later copy goes to the engine besides: the first chain-tx copy from
//! a peer this host dialed, of a message whose first copy came in from a
//! peer that dialed this host. It is marked [`ChainMessage::hold_only`],
//! comes after the first copy, and only starts P61 6.5's hold clock: it
//! waits for no verdict, and nothing is forwarded or scored by it.
//!
//! Chain requests come in as the daily sync requests do (admitted per peer
//! by the codec before their body is read, then queued; a full queue
//! refuses the request), with a request budget and an answer memory budget
//! of their own, and time out after [`chain::CHAIN_REQUEST_TIMEOUT`]. Chain
//! answers are written chunk by chunk within the chain's send budget
//! ([`chain::ChainBudget`]), each peer at most its share, one chain-blocks
//! answer at a time to each peer (a status answer, one short chunk, goes
//! between their chunks), the floor to the peers in turn, within
//! [`chain::CHAIN_ANSWER_TIME`], so they leave a home's uplink room for the
//! daily path and one greedy peer can't take the rate from the others.
//! Answers are checked against the protocol's cap both ways: this host
//! sends none over it, and an answer over it fails the request.
//!
//! Accepted lists and attestations are forwarded while their copies to the
//! mesh stay within a second of the send budget, both topics together, and
//! 40 lists and 80 attestations a second, the attestations up to 240 at
//! once (one refused by a cap takes nothing from the allowance, nor the
//! other way round); past that a list or an attestation is delivered to the
//! engine but not forwarded. Blocks are always forwarded.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use libp2p::gossipsub::{MessageId, PublishError};
use libp2p::request_response::{self, InboundRequestId, OutboundRequestId};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, DialError};
use libp2p::{Multiaddr, PeerId};
use tokio::sync::mpsc;

use super::chain_home_block::HomeBlockHost;
use super::chain_votes::VoteHost;
use super::{
    Answering, Command, Event, Final, Host, HostConfig, HostError, Reply, RequestError, RequestFailure, Verdicts,
    MAX_STATS_ENTRIES,
};
use crate::behaviour::SyncBehaviour;
use crate::chain::keep::KeepLimits;
use crate::chain::{
    self, ChainAdmitted, ChainConfig, ChainGateEvent, ChainGossip, ChainHoldCopy, ChainMessage, ChainPeer,
    ChainProtocol, ChainRequest, ChainResponder, ChainTopic, ChainTopics, Charge, KeepAnswer, KeepRequest, VotePiece,
};
use crate::codec;
use crate::gate::{key_of, Key};
use crate::limits::{AnswerBudget, AnswerCharge, Bucket, SharedAnswerBudget, SharedLimiter};
use crate::provisional;
use crate::scoring::{self, PeerStats};
use crate::validation::Validation;

/// Expired messages remembered at most, for a late Reject to charge.
const MAX_EXPIRED: usize = 16_384;

/// A chain message delivered to the engine, waiting for its verdict.
struct Pending {
    topic: ChainTopic,
    source: PeerId,
    charge: Option<Charge>,
    readmitted: bool,
    /// Its peer paid for the message already ([`ChainAdmitted::paid`]).
    paid: bool,
    due: Instant,
    /// Its length.
    bytes: usize,
}

/// Messages whose time ran out, by ID: who relayed them, so a late Reject
/// charges that peer. Kept for gossipsub's message cache window, at most
/// [`MAX_EXPIRED`]; the oldest go first.
#[derive(Default)]
struct Expired {
    map: HashMap<Key, (Instant, PeerId, ChainTopic)>,
    order: VecDeque<(Instant, Key)>,
}

impl Expired {
    fn purge(&mut self, now: Instant) {
        while let Some((until, key)) = self.order.front().copied() {
            if until > now && self.map.len() < MAX_EXPIRED {
                break;
            }
            self.order.pop_front();
            if self.map.get(&key).is_some_and(|(u, _, _)| *u == until) {
                self.map.remove(&key);
            }
        }
    }

    fn insert(&mut self, key: Key, source: PeerId, topic: ChainTopic, until: Instant, now: Instant) {
        self.purge(now);
        self.map.insert(key, (until, source, topic));
        self.order.push_back((until, key));
    }

    fn take(&mut self, key: &Key, now: Instant) -> Option<(PeerId, ChainTopic)> {
        self.purge(now);
        self.map.remove(key).map(|(_, p, t)| (p, t))
    }
}

/// What the host keeps of the chain.
pub(super) struct ChainHost {
    pub(super) cfg: ChainConfig,
    pub(super) topics: ChainTopics,
    /// Messages delivered and not yet judged, by message ID.
    pending: HashMap<Key, Pending>,
    /// When each is due.
    due: BTreeSet<(Instant, Key)>,
    /// Accepted and rejected chain messages, apart from the daily ones.
    pub(super) verdicts: Verdicts,
    /// Messages whose time ran out.
    expired: Expired,
    /// How long gossipsub keeps a message: how long an expired one is
    /// remembered.
    mcache_window: Duration,
    /// The ignore loads past which a peer, proven or not, loses chain
    /// score: the daily ones' values.
    ignore_flood_threshold: f64,
    ignore_flood_threshold_unproven: f64,
    /// What the engine's verdicts and the chain's limits made of each
    /// peer's chain messages and requests.
    stats: HashMap<PeerId, PeerStats>,
    /// Where inbound chain requests go.
    requests: mpsc::Sender<ChainRequest>,
    /// The chain requests' budget, shared with their codecs.
    limiter: SharedLimiter,
    /// The memory chain answers hold, per peer and for the host.
    answers: SharedAnswerBudget,
    /// Accepted lists forwarded a second.
    forwarded_lists: Bucket,
    /// Accepted attestations forwarded a second.
    forwarded_attests: Bucket,
    /// The bytes of forwarded lists' and attestations' copies, against the
    /// send budget's rate: what decides whether an accepted one is
    /// forwarded.
    forward_ahead: Bucket,
    /// Accepted chain-champion-keys messages forwarded a second: a devnet's,
    /// apart from the lists' and attestations'.
    forwarded_champion: Bucket,
    /// Their copies' bytes against their share of the send budget's rate
    /// ([`chain::CHAMPION_FORWARD_SHARE`]), apart from `forward_ahead`.
    champion_ahead: Bucket,
    /// Answers handed over and not yet written.
    answering: HashMap<(ChainProtocol, InboundRequestId), Answering>,
    /// This host's requests waiting for their answers.
    outgoing: HashMap<(ChainProtocol, OutboundRequestId), Reply<Vec<u8>>>,
    /// This host's requests open to each peer on each protocol, and those
    /// waiting for one of them to end ([`chain::CHAIN_REQUESTS_OPEN_PER_PEER`],
    /// [`chain::CHAIN_STATUS_OPEN_PER_PEER`]).
    open_requests: HashMap<(PeerId, ChainProtocol), usize>,
    waiting_requests: HashMap<(PeerId, ChainProtocol), VecDeque<WaitingRequest>>,
    /// The chain's topics were dropped: nothing reads the chain queue.
    unsubscribed: bool,
    /// The vote protocol's side (`host/chain_votes.rs`).
    pub(super) votes: VoteHost,
    /// The padded block message's side (`host/chain_home_block.rs`).
    pub(super) home_block: HomeBlockHost,
    /// The addresses of the release's relays ([`Host::set_racks`]), to dial
    /// on a rack.
    rack_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    /// On a rack, its dials to the other racks ([`Host::dial_racks`]).
    rack_dials: HashMap<PeerId, RackDial>,

    /// At home, the keeps sent to racks: one open to a rack at a time and 6
    /// an hour.
    keep_limits: KeepLimits,
    /// At home, the keeps and unkeeps waiting for their racks' answers.
    keeps: HashMap<OutboundRequestId, (PeerId, KeepReply)>,
}

/// A rack's dial to another rack: the one under way, if any, its failures
/// in a row, and when it may be dialed again.
#[derive(Default)]
struct RackDial {
    pending: Option<ConnectionId>,
    failures: u32,
    next: Option<Instant>,
}

/// Who waits for a keep's answer.
enum KeepReply {
    Keep(Reply<KeepAnswer>),
    Unkeep(Reply<()>),
}

impl ChainHost {
    /// `peer` connected (its first connection): the chain's request
    /// budget, answer memory and send shares keep its state ahead of every
    /// peer not connected at their bound.
    pub(super) fn peer_connected(&self, peer: PeerId) {
        self.limiter.lock().unwrap_or_else(|e| e.into_inner()).connected(peer);
        self.answers.lock().unwrap_or_else(|e| e.into_inner()).connected(peer);
        self.cfg.budget.connected(peer);
    }

    /// The most peers the chain's request budget, answer memory and send
    /// shares remember (tests).
    #[cfg(test)]
    pub(super) fn max_peers(&self) -> [usize; 3] {
        let requests = self.limiter.lock().unwrap_or_else(|e| e.into_inner()).max_peers();
        let answers = self.answers.lock().unwrap_or_else(|e| e.into_inner()).max_peers();
        [requests, answers, self.cfg.budget.max_peers()]
    }

    /// Whether the chain's request budget, answer memory and send shares
    /// were told `peer` is connected (tests).
    #[cfg(test)]
    pub(super) fn told(&self, peer: &PeerId) -> [bool; 3] {
        let requests = self.limiter.lock().unwrap_or_else(|e| e.into_inner()).is_connected(peer);
        let answers = self.answers.lock().unwrap_or_else(|e| e.into_inner()).is_connected(peer);
        [requests, answers, self.cfg.budget.is_connected(peer)]
    }

    /// `peer`'s last connection closed: its chain state goes first at the
    /// bound.
    pub(super) fn peer_disconnected(&self, peer: &PeerId) {
        self.limiter.lock().unwrap_or_else(|e| e.into_inner()).disconnected(peer);
        self.answers.lock().unwrap_or_else(|e| e.into_inner()).disconnected(peer);
        self.cfg.budget.disconnected(peer);
    }

    pub(super) fn new(
        cfg: ChainConfig,
        host: &HostConfig,
        requests: mpsc::Sender<ChainRequest>,
        limiter: SharedLimiter,
        votes: mpsc::Sender<VotePiece>,
    ) -> Self {
        // Answers wait for the send budget as they are written, so here they
        // are bounded by the memory they hold only.
        let answers = AnswerBudget::new(cfg.answer_bytes_pinned_per_peer, cfg.answer_bytes_pinned, UNMETERED)
            .with_max_peers(host.limiter_peers());
        // The send budget's per-peer shares at the same bound.
        cfg.budget.set_max_peers(host.limiter_peers());
        let lists = f64::from(chain::MAX_FORWARDED_LISTS_PER_SEC);
        let forwarded_lists = Bucket::full(lists, Instant::now());
        let attests = f64::from(chain::MAX_FORWARDED_ATTESTS_BURST);
        let forwarded_attests = Bucket::full(attests, Instant::now());
        let forward_ahead = Bucket::full(forward_burst(&cfg, 1), Instant::now());
        let champion = f64::from(chain::MAX_FORWARDED_CHAMPION_BURST);
        let forwarded_champion = Bucket::full(champion, Instant::now());
        let champion_ahead = Bucket::full(champion_forward_burst(&cfg, 1), Instant::now());
        let votes = VoteHost::new(votes, &cfg);
        Self {
            topics: ChainTopics::new(&cfg.tag),
            cfg,
            pending: HashMap::new(),
            due: BTreeSet::new(),
            verdicts: Verdicts::new(provisional::VERDICT_TIME, provisional::MAX_VERDICTS),
            expired: Expired::default(),
            mcache_window: host.mcache_window,
            ignore_flood_threshold: host.ignore_flood_threshold,
            ignore_flood_threshold_unproven: host.ignore_flood_threshold_unproven,
            stats: HashMap::new(),
            requests,
            limiter,
            answers: Arc::new(Mutex::new(answers)),
            forwarded_lists,
            forwarded_attests,
            forward_ahead,
            forwarded_champion,
            champion_ahead,
            answering: HashMap::new(),
            outgoing: HashMap::new(),
            open_requests: HashMap::new(),
            waiting_requests: HashMap::new(),
            unsubscribed: false,
            votes,
            home_block: HomeBlockHost::default(),
            rack_addrs: HashMap::new(),
            rack_dials: HashMap::new(),
            keep_limits: KeepLimits::default(),
            keeps: HashMap::new(),
        }
    }

    /// Whether the chain message `key` waits for the engine's verdict.
    pub(super) fn waits(&self, key: &Key) -> bool {
        self.pending.contains_key(key)
    }

    /// When the next pending message or vote piece is due, if any.
    pub(super) fn next_due(&self) -> Option<Instant> {
        let message = self.due.first().map(|(due, _)| *due);
        match (message, self.votes.next_due()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }
}

/// A chain request waiting for a slot at its peer: its payload and who
/// waits for the answer.
type WaitingRequest = (Vec<u8>, Reply<Vec<u8>>);

/// What became of the node's own chain message ([`Host::chain_publish`]).
enum Published {
    /// Published on the chain's gossip now.
    Now(MessageId),
    /// A block held for its slot's padded block message.
    Held(MessageId),
}

/// The answer rate the memory budget is given: none, since the send budget
/// paces answers as they are written.
const UNMETERED: u64 = 1 << 50;

/// How many forwarded lists' copies may run ahead of the send budget:
/// [`chain::FORWARD_AHEAD`] of the rate it runs at, under the Tor ceiling
/// too, and at least one full list to each of the `copies` mesh peers, but
/// never more than the rate sends in a list's time in the queue
/// ([`chain::CHAIN_FORWARD_WAIT`]): a list whose copies would wait longer
/// would age out there unsent. So at the onion host's least, 2,500 B/s,
/// a full list to two mesh peers is not forwarded at all.
fn forward_burst(cfg: &ChainConfig, copies: usize) -> f64 {
    let rate = forward_rate(cfg);
    let ahead = rate * chain::FORWARD_AHEAD.as_secs_f64();
    let lists = (copies.max(1) * cfg.max_message_bytes(ChainTopic::Tx)) as f64;
    ahead.max(lists.min(rate * chain::CHAIN_FORWARD_WAIT.as_secs_f64()))
}

/// How fast forwarded lists' copies may go on: the send budget's running
/// rate ([`chain::ChainBudget::running_bytes_per_sec`]), so under a ceiling
/// lists give way at the rate the uplink carries, not the one configured.
fn forward_rate(cfg: &ChainConfig) -> f64 {
    cfg.budget.running_bytes_per_sec() as f64
}

/// [`forward_burst`] for forwarded chain-champion-keys messages, on their
/// share of the rate ([`champion_forward_rate`]): at least one of the
/// largest to each of the `copies` mesh peers, within what that share
/// sends in a forward's time in the queue.
fn champion_forward_burst(cfg: &ChainConfig, copies: usize) -> f64 {
    let rate = champion_forward_rate(cfg);
    let ahead = rate * chain::FORWARD_AHEAD.as_secs_f64();
    let largest = (copies.max(1) * cfg.max_message_bytes(ChainTopic::ChampionKeys)) as f64;
    ahead.max(largest.min(rate * chain::CHAIN_FORWARD_WAIT.as_secs_f64()))
}

/// How fast forwarded champion messages' copies may go on: their share of
/// the send budget's running rate ([`chain::CHAMPION_FORWARD_SHARE`]).
fn champion_forward_rate(cfg: &ChainConfig) -> f64 {
    forward_rate(cfg) * chain::CHAMPION_FORWARD_SHARE
}

/// Take a forwarded message's `copies` bytes from `ahead` (at `rate`, up to
/// `burst`) and one message from `count`, its topic's forwards a second
/// (`per_sec`: [`chain::MAX_FORWARDED_LISTS_PER_SEC`] or
/// [`chain::MAX_FORWARDED_ATTESTS_PER_SEC`]) up to `at_once` (the lists'
/// rate, or [`chain::MAX_FORWARDED_ATTESTS_BURST`]), if both have them; one
/// refused by either takes nothing from the other.
fn forward_takes(
    ahead: &mut Bucket,
    (count, per_sec, at_once): (&mut Bucket, u32, u32),
    (rate, burst): (f64, f64),
    copies: f64,
    now: Instant,
) -> bool {
    let (per_sec, at_once) = (f64::from(per_sec), f64::from(at_once));
    if !(ahead.has(rate, burst, copies, now) && count.has(per_sec, at_once, 1.0, now)) {
        return false;
    }
    ahead.take(rate, burst, copies, now) && count.take(per_sec, at_once, 1.0, now)
}

impl Host {
    pub(super) fn chain(&mut self) -> &mut ChainHost {
        self.chain.as_mut().expect("called only on a host that carries a chain")
    }

    pub(super) fn chain_gossip(&mut self) -> &mut ChainGossip {
        self.swarm.behaviour_mut().chain_gossip.as_mut().expect("a host with a chain has its gossip")
    }

    /// Report a verdict to the chain's gossipsub, unless it never saw this
    /// copy; whether it still had the message.
    fn report_chain(&mut self, id: &MessageId, source: &PeerId, verdict: Validation, readmitted: bool) -> bool {
        !readmitted && self.chain_gossip().gossipsub_mut().report_message_validation_result(id, source, verdict.into())
    }

    /// The chain's commands; on a host without a chain each fails with
    /// [`HostError::NoChain`].
    pub(super) fn on_chain_command(&mut self, cmd: Command) {
        match cmd {
            Command::ChainPublish { topic, data, reply } => match self.chain_publish(topic, data) {
                // Answered once the block went in its slot's padded block
                // message, or failed to go (`host/chain_home_block.rs`).
                Ok(Published::Held(id)) => self.chain().home_block.answer_later(id, reply),
                Ok(Published::Now(id)) => {
                    let _ = reply.send(Ok(id));
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            },
            Command::ChainVerdict { id, verdict, reply } => {
                let r = if self.chain.is_some() {
                    Ok(self.on_chain_verdict(&id, verdict))
                } else {
                    Err(HostError::NoChain)
                };
                let _ = reply.send(r);
            }
            Command::ChainMeshPeers { topic, reply } => {
                let r = match (&self.chain, self.swarm.behaviour().chain_gossip.as_ref()) {
                    (Some(c), Some(g)) => Ok(g.gossipsub().mesh_peers(&c.topics.hash(topic)).copied().collect()),
                    _ => Err(HostError::NoChain),
                };
                let _ = reply.send(r);
            }
            Command::ChainStats { peer, reply } => {
                self.absorb_chain_refusals();
                let r = match &self.chain {
                    Some(c) => {
                        let in_flight = c.limiter.lock().unwrap_or_else(|e| e.into_inner()).inflight(&peer) as u64;
                        let mut stats = c.stats.get(&peer).copied();
                        if in_flight > 0 {
                            stats.get_or_insert_default().requests_in_flight = in_flight;
                        }
                        Ok(stats)
                    }
                    None => Err(HostError::NoChain),
                };
                let _ = reply.send(r);
            }
            Command::ChainPeerScore { peer, reply } => {
                let r = match self.swarm.behaviour().chain_gossip.as_ref() {
                    Some(g) => Ok(g.gossipsub().peer_score(&peer)),
                    None => Err(HostError::NoChain),
                };
                let _ = reply.send(r);
            }
            Command::ChainPenalize { peer, reply } => {
                let _ = reply.send(self.chain_penalize(peer));
            }
            Command::ChainPeers { reply } => {
                let _ = reply.send(self.chain_peers());
            }
            Command::ChainRequest { peer, protocol, data, reply } => self.chain_request(peer, protocol, data, reply),
            Command::ChainRespond { responder, data, reply } => {
                let _ = reply.send(self.chain_respond(responder, data));
            }
            Command::ChainSetRacks { racks, reply } => {
                let _ = reply.send(self.set_racks(racks));
            }
            Command::ChainSetKeptRacks { slots, reply } => {
                let r = match self.swarm.behaviour_mut().chain_gossip.as_mut() {
                    Some(g) => {
                        g.set_kept_slots(slots);
                        Ok(())
                    }
                    None => Err(HostError::NoChain),
                };
                let _ = reply.send(r);
            }
            Command::ChainSightings { reply } => {
                let r = match self.swarm.behaviour_mut().chain_gossip.as_mut() {
                    Some(g) => Ok(g.sightings()),
                    None => Err(HostError::NoChain),
                };
                let _ = reply.send(r);
            }
            Command::ChainKeepRack { peer, reply } => self.keep_rack(peer, reply),
            Command::ChainUnkeepRack { peer, reply } => self.unkeep_rack(peer, reply),
            Command::ChainKeptHomes { reply } => {
                let r = match self.swarm.behaviour().chain_gossip.as_ref() {
                    Some(g) => Ok(g.kept_homes()),
                    None => Err(HostError::NoChain),
                };
                let _ = reply.send(r);
            }
            Command::ChainIsRack { peer, reply } => {
                let r = match self.swarm.behaviour().chain_gossip.as_ref() {
                    Some(g) => Ok(g.is_rack(&peer)),
                    None => Err(HostError::NoChain),
                };
                let _ = reply.send(r);
            }
            Command::ChainHomeBlockStats { peer, reply } => {
                let _ = reply.send(self.home_block_stats(peer));
            }
            _ => {}
        }
    }

    /// The release's relay list in force ([`super::HostHandle::set_racks`]):
    /// each address must name its peer. On a rack the outbound cap becomes
    /// [`chain::RACK_OUTBOUND_CONNECTIONS`] and the other racks are dialed.
    fn set_racks(&mut self, racks: Vec<Multiaddr>) -> Result<(), HostError> {
        if self.chain.is_none() {
            return Err(HostError::NoChain);
        }
        let mut addrs: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
        for a in racks {
            let Some(peer) = super::peer_of(&a) else {
                return Err(HostError::Config(format!("a relay's address must end in /p2p/<peer id>: {a}")));
            };
            addrs.entry(peer).or_default().push(a);
        }
        let racks_now = self.chain_gossip().set_racks(addrs.keys().copied().collect());
        let rack = self.chain_gossip().is_rack_host();
        let outbound = if rack { chain::RACK_OUTBOUND_CONNECTIONS } else { provisional::MAX_OUTBOUND_CONNECTIONS };
        let limits = self.swarm.behaviour_mut().limits.limits_mut();
        *limits = std::mem::take(limits).with_max_established_outgoing(Some(outbound));
        self.chain().rack_dials.retain(|p, _| addrs.contains_key(p));
        self.chain().rack_addrs = addrs;
        for peer in racks_now {
            self.emit(Event::Rack(peer));
        }
        self.dial_racks();
        Ok(())
    }

    /// On a rack, dial each other rack on the list that is not connected
    /// (P53 8.7: racks hold a connection to every other rack): one dial to a
    /// rack under way at a time, a rack whose dial failed again only after
    /// its backoff ([`chain::RACK_REDIAL_FIRST`]), and at most
    /// [`chain::RACK_DIALS_PENDING`] under way at once.
    fn dial_racks(&mut self) {
        let Some(g) = self.swarm.behaviour().chain_gossip.as_ref() else { return };
        if !g.is_rack_host() {
            return;
        }
        let missing: Vec<PeerId> = g.listed_racks().filter(|p| !self.swarm.is_connected(p)).copied().collect();
        let now = Instant::now();
        let mut pending = self.chain().rack_dials.values().filter(|d| d.pending.is_some()).count();
        for peer in missing {
            if pending >= chain::RACK_DIALS_PENDING {
                break;
            }
            let d = self.chain().rack_dials.entry(peer).or_default();
            if d.pending.is_some() || d.next.is_some_and(|next| next > now) {
                continue;
            }
            let addrs = self.chain().rack_addrs.get(&peer).cloned().unwrap_or_default();
            match self.dial_rack(peer, addrs) {
                Ok(Some(conn)) => {
                    self.chain().rack_dials.entry(peer).or_default().pending = Some(conn);
                    pending += 1;
                }
                Ok(None) => {}
                Err(e) => {
                    tracing::debug!(%peer, "could not dial a rack: {e}");
                    rack_dial_failed(self.chain().rack_dials.entry(peer).or_default(), now);
                }
            }
        }
    }

    /// Dial the rack `peer` at `addrs`, unless it is connected or a dial to
    /// it is under way (`None` then); the dial's connection.
    fn dial_rack(&mut self, peer: PeerId, addrs: Vec<Multiaddr>) -> Result<Option<ConnectionId>, HostError> {
        let mut all = Vec::new();
        for a in addrs {
            all.extend(self.dial_policy.route(a)?.addrs);
        }
        if all.is_empty() {
            return Err(HostError::Dial(format!("no address to dial {peer} at")));
        }
        let opts = DialOpts::peer_id(peer).addresses(all).condition(PeerCondition::DisconnectedAndNotDialing).build();
        let conn = opts.connection_id();
        match self.swarm.dial(opts) {
            Ok(()) => Ok(Some(conn)),
            Err(DialError::DialPeerConditionFalse(_)) => Ok(None),
            Err(e) => Err(HostError::Dial(e.to_string())),
        }
    }

    /// A connection to `peer` is up (`connected`), or the dial `conn` failed:
    /// a connected rack's backoff starts again, and a rack dial that failed
    /// waits for its next.
    pub(super) fn rack_dial_ended(&mut self, conn: ConnectionId, peer: Option<PeerId>, connected: bool) {
        let Some(c) = self.chain.as_mut() else { return };
        if connected {
            if let Some(p) = peer {
                c.rack_dials.remove(&p);
            }
        }
        if let Some(d) = c.rack_dials.values_mut().find(|d| d.pending == Some(conn)) {
            d.pending = None;
            if !connected {
                rack_dial_failed(d, Instant::now());
            }
        }
    }

    /// Publish this node's own chain message, checked against the topic's
    /// cap and, on chain-tx, the list frame, on chain-tdh-attest the
    /// attestation's shape ([`chain::check_attest`]). Bytes this host
    /// published or accepted within the verdict time are refused as a
    /// duplicate. On a host that pads its own blocks, a block is held for
    /// its slot's padded message instead, with no verdict kept for it
    /// (`host/chain_home_block.rs`), and the same block again is a
    /// duplicate.
    fn chain_publish(&mut self, topic: ChainTopic, data: Vec<u8>) -> Result<Published, HostError> {
        let size_limits = self.topic_size_limits;
        let Some(c) = &mut self.chain else { return Err(HostError::NoChain) };
        if data.is_empty() {
            return Err(HostError::Malformed(format!("an empty {topic} message")));
        }
        let max = c.cfg.max_message_bytes(topic);
        if size_limits && data.len() > max {
            return Err(HostError::TooLarge { len: data.len(), max });
        }
        if size_limits && topic == ChainTopic::Tx {
            chain::check_list(&data, c.cfg.tx_list()).map_err(|e| HostError::Malformed(format!("{topic}: {e}")))?;
        }
        if size_limits && topic == ChainTopic::TdhAttest {
            chain::check_attest(&data).map_err(|e| HostError::Malformed(format!("{topic}: {e}")))?;
        }
        if size_limits && topic == ChainTopic::EthAttest {
            chain::check_eth_attest(&data).map_err(|e| HostError::Malformed(format!("{topic}: {e}")))?;
        }
        if size_limits && topic == ChainTopic::ChampionKeys {
            chain::check_champion_keys(&data).map_err(|e| HostError::Malformed(format!("{topic}: {e}")))?;
        }
        let now = Instant::now();
        let id = c.topics.message_id(topic, &data);
        if c.verdicts.get(&id, now) == Some(Final::Accepted) || c.home_block.handed_over(&id) {
            return Err(HostError::Publish(PublishError::Duplicate));
        }
        if topic == ChainTopic::Block && self.hold_own_block(&id, &data) {
            return Ok(Published::Held(id));
        }
        let id = self.chain_publish_now(topic, data)?;
        if topic == ChainTopic::Block {
            // On a host that pads its own blocks, one that couldn't be went
            // as it is; on one that doesn't, though the setting is on, every
            // own block does.
            self.own_block_shown();
        }
        Ok(Published::Now(id))
    }

    /// Publish this node's own chain message on the chain's gossip now,
    /// its checks made.
    pub(super) fn chain_publish_now(&mut self, topic: ChainTopic, data: Vec<u8>) -> Result<MessageId, HostError> {
        let now = Instant::now();
        let id = self.chain_gossip().publish(topic, data).map_err(HostError::Publish)?;
        // A copy of it, once gossipsub has forgotten it, is not delivered
        // back, and the same bytes are not published again for an hour.
        self.chain().verdicts.insert(&id, Final::Accepted, now);
        Ok(id)
    }

    /// An event of the chain's gossip.
    pub(super) fn on_chain_gossip_event(&mut self, e: ChainGateEvent) {
        match e {
            ChainGateEvent::Message(a) => self.on_chain_gossip(*a),
            ChainGateEvent::HoldCopy(h) => self.on_chain_hold_copy(*h),
            ChainGateEvent::Refused { peer, rate_limited, dropped } => {
                let s = self.chain_stats(peer);
                s.rate_limited += rate_limited.iter().sum::<u64>();
                s.dropped += dropped;
                if rate_limited.iter().any(|n| *n > 0) {
                    self.update_chain_score(peer);
                }
            }
            ChainGateEvent::Unsent { peer, messages } => self.chain_stats(peer).unsent += messages,
            ChainGateEvent::Rack(peer) => self.emit(Event::Rack(peer)),
            ChainGateEvent::Other => {}
        }
    }

    /// A hold copy the gate let in ([`ChainHoldCopy`]): to the engine after
    /// its first copy, for the hold clock alone. No verdict is waited for,
    /// so nothing is forwarded or scored by it. None goes for a list this
    /// host refused: one over its caps or framed wrong (as the first copy
    /// was, before the engine), or one rejected, by the first copy's
    /// verdict when that came before the hold copy got here, or after
    /// gossipsub forgot it. A hold copy that comes while the first copy is
    /// still with the engine goes on, and the pool refuses its items as it
    /// refused the first copy's. Its place goes back unused.
    fn on_chain_hold_copy(&mut self, h: ChainHoldCopy) {
        let now = Instant::now();
        let Some(c) = &mut self.chain else { return };
        if chain::precheck(&c.cfg, ChainTopic::Tx, &h.data).is_some()
            || matches!(c.verdicts.get(&h.id, now), Some(Final::Rejected))
        {
            return;
        }
        h.place.send(ChainMessage {
            topic: ChainTopic::Tx,
            id: h.id,
            from: h.source,
            outbound: true,
            hold_only: true,
            received_ms: chain::unix_ms_at(h.received),
            received: h.received,
            due: h.received,
            data: h.data,
        });
    }

    /// A chain message the gate let in: checked against its caps, then
    /// delivered to the engine with its time running.
    fn on_chain_gossip(&mut self, a: ChainAdmitted) {
        let now = Instant::now();
        let Some(c) = &mut self.chain else { return };
        let precheck = chain::precheck(&c.cfg, a.topic, &a.data);
        let known = c.verdicts.get(&a.id, now);
        let key = key_of(&a.id);
        // Over its cap, empty, or a list whose frame is wrong: rejected
        // before the engine. A champion message whose first byte the host
        // doesn't know: Ignored before the engine, and settled as the
        // engine's Ignores are.
        if let Some(verdict) = precheck {
            self.release_chain(a.charge);
            self.settle_chain(&a.id, a.source, a.topic, verdict, a.readmitted, a.paid, now);
            return;
        }
        // A copy of a message already accepted or rejected, after gossipsub
        // forgot it: the same verdict, without the engine, as on the daily
        // topics.
        if let Some(v) = known {
            self.release_chain(a.charge);
            self.chain_gossip().mark_settled(&a.id);
            match v {
                Final::Accepted => {
                    self.report_chain(&a.id, &a.source, Validation::Ignore, a.readmitted);
                    self.chain_gossip().limiter.ignored(a.source, a.topic, now);
                    self.chain_stats(a.source).replayed += 1;
                }
                Final::Rejected => {
                    self.chain_gossip().forget_hold(&a.id);
                    let in_cache = self.report_chain(&a.id, &a.source, Validation::Reject, a.readmitted);
                    self.chain_stats(a.source).record(Validation::Reject);
                    if !in_cache {
                        self.chain_gossip().limiter.late_rejected(a.source, a.topic, now);
                        self.chain_stats(a.source).late_rejected += 1;
                    }
                }
            }
            self.update_chain_score(a.source);
            return;
        }
        let (place, charge) = match (a.place, a.charge) {
            (Some(place), charge) => (place, charge),
            (None, _) => match self.chain_gossip().admit_new(a.source, a.topic, a.data.len(), now) {
                Ok((place, charge)) => (place, Some(charge)),
                Err(refusal) => {
                    // Gossipsub holds it: ignored, and a later copy is let in.
                    self.report_chain(&a.id, &a.source, Validation::Ignore, a.readmitted);
                    self.chain_gossip().mark_ignored(&a.id);
                    if refusal.is_peers_doing() {
                        self.chain_stats(a.source).rate_limited += 1;
                        self.chain_gossip().limiter.ignored(a.source, a.topic, now);
                        self.update_chain_score(a.source);
                    } else {
                        self.chain_stats(a.source).dropped += 1;
                    }
                    return;
                }
            },
        };
        let c = self.chain();
        let due = a.received + c.cfg.verdict_time(a.topic);
        if c.pending.contains_key(&key) || due <= now {
            // Its time was up before it got here, or a copy is already with
            // the engine: not delivered, and gossipsub told so.
            drop(place);
            self.release_chain(charge);
            self.report_chain(&a.id, &a.source, Validation::Ignore, a.readmitted);
            if due <= now {
                // A copy its peer paid for already costs it nothing more;
                // any other is that peer's payment for the message.
                if a.paid {
                    self.chain_gossip().mark_ignored(&a.id);
                } else {
                    self.chain_gossip().mark_ignored_by(&a.id, a.source);
                    self.chain_stats(a.source).expired += 1;
                }
            }
            return;
        }
        let (bytes, readmitted, paid) = (a.data.len(), a.readmitted, a.paid);
        c.pending.insert(key, Pending { topic: a.topic, source: a.source, charge, readmitted, paid, due, bytes });
        c.due.insert((due, key));
        let outbound = self.chain_gossip().dialed(&a.source);
        place.send(ChainMessage {
            topic: a.topic,
            id: a.id,
            from: a.source,
            outbound,
            hold_only: false,
            received_ms: chain::unix_ms_at(a.received),
            received: a.received,
            due,
            data: a.data,
        });
    }

    /// The engine's verdict on message `id`: `true` if the message was
    /// still waiting for it, `false` if its time was up or the host never
    /// delivered it.
    fn on_chain_verdict(&mut self, id: &MessageId, verdict: Validation) -> bool {
        let now = Instant::now();
        let key = key_of(id);
        let c = self.chain();
        let Some(p) = c.pending.remove(&key) else {
            // Too late: it counted as Ignore. A Reject still charges the
            // relayer of the copy that expired, and a later copy is
            // rejected without the engine. An ID never delivered here
            // changes nothing.
            if verdict == Validation::Reject {
                if let Some((source, topic)) = c.expired.take(&key, now) {
                    c.verdicts.insert(id, Final::Rejected, now);
                    self.chain_gossip().limiter.late_rejected(source, topic, now);
                    let s = self.chain_stats(source);
                    s.record(Validation::Reject);
                    s.late_rejected += 1;
                    self.update_chain_score(source);
                }
            }
            return false;
        };
        c.due.remove(&(p.due, key));
        self.release_chain(p.charge);
        // An accepted list or attestation is forwarded only while the send
        // budget keeps up and within its topic's forwards a second; else it
        // is delivered but not forwarded. Blocks are forwarded however far
        // behind.
        if verdict == Validation::Accept
            && p.topic != ChainTopic::Block
            && !p.readmitted
            && !self.chain_forward(p.topic, p.bytes, &p.source, now)
        {
            let in_cache = self.report_chain(id, &p.source, Validation::Ignore, false);
            let c = self.chain();
            c.verdicts.insert(id, Final::Accepted, now);
            let s = c.stats.entry(p.source).or_default();
            s.record(Validation::Accept);
            if in_cache {
                s.late_accepted += 1;
            }
            let g = self.chain_gossip();
            g.mark_settled(id);
            g.limiter.accepted(p.source, p.topic, now);
            self.update_chain_score(p.source);
            return true;
        }
        let in_cache = self.settle_chain(id, p.source, p.topic, verdict, p.readmitted, p.paid, now);
        if verdict == Validation::Accept && !in_cache {
            // Delivered, not forwarded: gossipsub never saw this copy.
            self.chain_stats(p.source).late_accepted += 1;
        }
        true
    }

    /// Messages whose time is up: each counts as Ignore, and towards its
    /// relayer's chain ignore load; its relayer is remembered for a late
    /// Reject.
    ///
    /// A copy its relayer paid for already ([`ChainAdmitted::paid`]) costs
    /// it nothing more; any other has the relayer pay, as an Ignore does.
    pub(super) fn chain_expire(&mut self) {
        let now = Instant::now();
        self.vote_expire(now);
        loop {
            let Some(c) = &mut self.chain else { return };
            let Some(&(due, key)) = c.due.first() else { return };
            if due > now {
                return;
            }
            c.due.pop_first();
            let Some(p) = c.pending.remove(&key) else { continue };
            let until = now + c.mcache_window;
            c.expired.insert(key, p.source, p.topic, until, now);
            let id = MessageId::new(&key);
            self.release_chain(p.charge);
            self.report_chain(&id, &p.source, Validation::Ignore, p.readmitted);
            // A copy its peer paid for already costs it nothing more; any
            // other is that peer's payment for the message.
            if p.paid {
                self.chain_gossip().mark_ignored(&id);
                continue;
            }
            self.chain_gossip().mark_ignored_by(&id, p.source);
            self.chain_gossip().limiter.ignored(p.source, p.topic, now);
            self.chain_stats(p.source).expired += 1;
            self.update_chain_score(p.source);
        }
    }

    /// Record a verdict on a chain message, as [`Host::settle`] does on a
    /// daily one, with the chain's own gossipsub, kept verdicts, limits and
    /// statistics. Returns whether gossipsub still had the message.
    ///
    /// An Ignore of a copy its relayer `paid` for already
    /// ([`ChainAdmitted::paid`]) is neither counted nor charged again.
    #[allow(clippy::too_many_arguments)]
    fn settle_chain(
        &mut self,
        id: &MessageId,
        source: PeerId,
        topic: ChainTopic,
        verdict: Validation,
        readmitted: bool,
        paid: bool,
        now: Instant,
    ) -> bool {
        let in_cache = self.report_chain(id, &source, verdict, readmitted);
        let again = paid && verdict == Validation::Ignore;
        if !again {
            self.chain_stats(source).record(verdict);
        }
        match verdict {
            Validation::Accept => {
                self.chain().verdicts.insert(id, Final::Accepted, now);
                let g = self.chain_gossip();
                g.mark_settled(id);
                g.limiter.accepted(source, topic, now);
            }
            Validation::Reject => {
                self.chain().verdicts.insert(id, Final::Rejected, now);
                let g = self.chain_gossip();
                g.mark_settled(id);
                // A rejected list holds nothing a clock could start for.
                g.forget_hold(id);
                if !in_cache {
                    self.chain_gossip().limiter.late_rejected(source, topic, now);
                    self.chain_stats(source).late_rejected += 1;
                }
            }
            Validation::Ignore if again => self.chain_gossip().mark_ignored(id),
            Validation::Ignore => {
                let g = self.chain_gossip();
                g.mark_ignored_by(id, source);
                g.limiter.ignored_verdict(source, topic, now);
            }
        }
        self.update_chain_score(source);
        in_cache
    }

    /// The chain gossip's peers, with whether this host dialed each and
    /// whether a connection it dialed reached a clearnet address.
    fn chain_peers(&mut self) -> Result<Vec<ChainPeer>, HostError> {
        if self.chain.is_none() {
            return Err(HostError::NoChain);
        }
        let mut peers: Vec<ChainPeer> = self
            .chain_gossip()
            .linked()
            .map(|(peer, outbound)| ChainPeer { peer, outbound, clearnet: false })
            .collect();
        for p in &mut peers {
            p.clearnet = self
                .connections
                .iter()
                .any(|(id, (q, a))| *q == p.peer && self.dialed.contains(id) && !crate::onion::is_onion(a));
        }
        peers.sort_by_key(|p| p.peer);
        Ok(peers)
    }

    /// A chain block `peer` relayed turned out invalid after its verdict:
    /// charged as a Reject past its time (`report_chain`'s settle path).
    fn chain_penalize(&mut self, peer: PeerId) -> Result<(), HostError> {
        if self.chain.is_none() {
            return Err(HostError::NoChain);
        }
        let now = Instant::now();
        self.chain_gossip().limiter.late_rejected(peer, ChainTopic::Block, now);
        self.chain_stats(peer).late_rejected += 1;
        self.update_chain_score(peer);
        Ok(())
    }

    /// The chain gossipsub's application score for `peer`, from the chain's
    /// own verdicts and loads alone: the rejected share of its chain
    /// messages, its chain ignore flood and its chain late rejects, as the
    /// daily score counts them. It moves nothing of the daily score.
    pub(super) fn update_chain_score(&mut self, peer: PeerId) {
        let now = Instant::now();
        let Some(c) = &self.chain else { return };
        let rejected = c.stats.get(&peer).map_or(0.0, PeerStats::app_score);
        let (proven_threshold, unproven_threshold) = (c.ignore_flood_threshold, c.ignore_flood_threshold_unproven);
        let g = self.chain_gossip();
        let threshold = if g.limiter.is_proven(&peer) { proven_threshold } else { unproven_threshold };
        let (load, late) = g.limiter.loads(&peer, now);
        let score = rejected + scoring::ignore_flood_score(load, threshold) + scoring::late_reject_score(late);
        g.gossipsub_mut().set_application_score(&peer, score);
    }

    /// Whether an accepted list or attestation of `bytes` on `topic`, from
    /// `relayer`, is forwarded: its copies to the topic's mesh (all but its
    /// relayer, or on chain-tx all of it when the relayer dialed this host
    /// and [`ChainConfig::forward_to_dialers`] is on, P61 3.5 in
    /// draft A) no more than [`chain::FORWARD_AHEAD`] of the send budget
    /// ahead, and one of its topic's forwards a second left. A devnet's
    /// champion message goes the same way on budgets of its own: its
    /// forwards a second and its share of the send budget
    /// ([`chain::CHAMPION_FORWARD_SHARE`]).
    fn chain_forward(&mut self, topic: ChainTopic, bytes: usize, relayer: &PeerId, now: Instant) -> bool {
        let Some(c) = &self.chain else { return true };
        let hash = c.topics.hash(topic);
        let to_dialers = c.cfg.chosen_copies && c.cfg.forward_to_dialers;
        let g = self.chain_gossip();
        let back = topic == ChainTopic::Tx && to_dialers && g.dialed_us(relayer);
        // The relayer gets no copy unless it is sent one back, and none
        // when it is not in the mesh.
        let mesh = g.gossipsub().mesh_peers(&hash).count();
        let skipped = !back && g.gossipsub().mesh_peers(&hash).any(|p| p == relayer);
        let copies = mesh.saturating_sub(usize::from(skipped)).max(1);
        let c = self.chain();
        // The node accepts a champion message before its signing service
        // checks it: a peer's junk there takes neither the lists' nor the
        // attestations' forwards or bytes.
        let (ahead, rate, burst) = if topic == ChainTopic::ChampionKeys {
            (&mut c.champion_ahead, champion_forward_rate(&c.cfg), champion_forward_burst(&c.cfg, copies))
        } else {
            (&mut c.forward_ahead, forward_rate(&c.cfg), forward_burst(&c.cfg, copies))
        };
        let count = match topic {
            ChainTopic::TdhAttest | ChainTopic::EthAttest => {
                (&mut c.forwarded_attests, chain::MAX_FORWARDED_ATTESTS_PER_SEC, chain::MAX_FORWARDED_ATTESTS_BURST)
            }
            ChainTopic::Block | ChainTopic::Tx => {
                (&mut c.forwarded_lists, chain::MAX_FORWARDED_LISTS_PER_SEC, chain::MAX_FORWARDED_LISTS_PER_SEC)
            }
            ChainTopic::ChampionKeys => {
                (&mut c.forwarded_champion, chain::MAX_FORWARDED_CHAMPION_PER_SEC, chain::MAX_FORWARDED_CHAMPION_BURST)
            }
        };
        forward_takes(ahead, count, (rate, burst), (bytes * copies) as f64, now)
    }

    /// A chain message no longer waits: release its charge.
    fn release_chain(&mut self, charge: Option<Charge>) {
        if let Some(charge) = charge {
            self.chain_gossip().limiter.release(charge);
        }
    }

    pub(super) fn chain_stats(&mut self, peer: PeerId) -> &mut PeerStats {
        self.chain().stats.entry(peer).or_default()
    }

    /// The behaviour of the chain protocol `protocol`.
    fn chain_sync(&mut self, protocol: ChainProtocol) -> Option<&mut SyncBehaviour> {
        let b = self.swarm.behaviour_mut();
        match protocol {
            ChainProtocol::Blocks => b.chain_blocks.as_mut(),
            ChainProtocol::Status => b.chain_status.as_mut(),
            ChainProtocol::TdhLists => b.chain_tdh_lists.as_mut(),
        }
    }

    /// Send a chain request, within the protocol's request cap; the answer
    /// goes to `reply`.
    fn chain_request(&mut self, peer: PeerId, protocol: ChainProtocol, data: Vec<u8>, reply: Reply<Vec<u8>>) {
        let Some(c) = &self.chain else {
            let _ = reply.send(Err(HostError::NoChain));
            return;
        };
        let max = c.cfg.max_request_bytes(protocol);
        if data.len() > max {
            let _ = reply.send(Err(HostError::TooLarge { len: data.len(), max }));
            return;
        }
        if protocol == ChainProtocol::TdhLists && data.len() != max {
            // This host's own fault, not the peer's refusal.
            let why = format!("a chain-tdh-lists request is {max} bytes, not {}", data.len());
            let _ = reply.send(Err(HostError::Request(RequestError::new(RequestFailure::Dropped, why))));
            return;
        }
        if self.dial_policy.allowed.as_ref().is_some_and(|a| !a.contains(&peer)) {
            let e = RequestError::new(RequestFailure::Refused, "sentry-only mode: not an allowed peer");
            let _ = reply.send(Err(HostError::Request(e)));
            return;
        }
        if self.chain_sync(protocol).is_none() {
            let _ = reply.send(Err(HostError::NoChain));
            return;
        }
        let c = self.chain();
        let slots = match protocol {
            ChainProtocol::Blocks => c.cfg.max_open_requests_per_peer,
            ChainProtocol::Status => c.cfg.max_open_status_per_peer,
            ChainProtocol::TdhLists => c.cfg.max_open_tdh_per_peer,
        };
        let open = c.open_requests.get(&(peer, protocol)).copied().unwrap_or(0);
        if open >= slots.max(1) {
            let waiting = c.waiting_requests.entry((peer, protocol)).or_default();
            if waiting.len() >= chain::CHAIN_REQUESTS_WAITING_PER_PEER {
                let why = format!("too many {} requests waiting for this peer", protocol.name());
                let _ = reply.send(Err(HostError::Request(RequestError::new(RequestFailure::Dropped, why))));
            } else {
                waiting.push_back((data, reply));
            }
            return;
        }
        self.send_chain_request(peer, protocol, data, reply);
    }

    /// Open a chain request to `peer`, counted among those open to it.
    fn send_chain_request(&mut self, peer: PeerId, protocol: ChainProtocol, data: Vec<u8>, reply: Reply<Vec<u8>>) {
        let Some(b) = self.chain_sync(protocol) else {
            let _ = reply.send(Err(HostError::NoChain));
            return;
        };
        let id = b.send_request(&peer, data);
        let c = self.chain();
        c.outgoing.insert((protocol, id), reply);
        *c.open_requests.entry((peer, protocol)).or_default() += 1;
    }

    /// One of this host's chain requests of `protocol` to `peer` ended: the
    /// next one waiting for it, if any whose caller still waits, is opened.
    fn chain_request_ended(&mut self, peer: PeerId, protocol: ChainProtocol) {
        let c = self.chain();
        let key = (peer, protocol);
        if let Some(n) = c.open_requests.get_mut(&key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.open_requests.remove(&key);
            }
        }
        let next = loop {
            let Some(waiting) = c.waiting_requests.get_mut(&key) else { break None };
            match waiting.pop_front() {
                Some((_, reply)) if reply.is_closed() => continue,
                Some(request) => break Some(request),
                None => {
                    c.waiting_requests.remove(&key);
                    break None;
                }
            }
        };
        if c.waiting_requests.get(&key).is_some_and(VecDeque::is_empty) {
            c.waiting_requests.remove(&key);
        }
        if let Some((data, reply)) = next {
            self.send_chain_request(peer, protocol, data, reply);
        }
    }

    /// Hand a chain answer over: within the protocol's cap and, for
    /// chain-blocks, a list within its caps; held in memory, charged to the
    /// chain's answer memory per peer and for the host, until it is written
    /// or fails. It is written at the peer's share of the send budget,
    /// after the chain's gossip past the answers' floor, once the peer's
    /// earlier chain-blocks answers are written; a status answer waits for
    /// none of them. On any error the responder is dropped, which refuses
    /// the request.
    fn chain_respond(&mut self, responder: ChainResponder, data: Bytes) -> Result<(), HostError> {
        let Some(c) = &mut self.chain else { return Err(HostError::NoChain) };
        let ChainResponder { protocol, request_id, peer, channel, admission } = responder;
        let max = c.cfg.max_answer_bytes(protocol);
        if data.len() > max {
            return Err(HostError::TooLarge { len: data.len(), max });
        }
        chain::check_answer(&c.cfg, protocol, &data).map_err(HostError::Malformed)?;
        let charge = match AnswerCharge::charge(&c.answers, peer, &data, Instant::now()) {
            Ok(charge) => charge,
            Err(refusal) => {
                self.chain_stats(peer).answers_refused += 1;
                return Err(HostError::Respond(format!("answer refused: {refusal:?}")));
            }
        };
        let Some(b) = self.chain_sync(protocol) else { return Err(HostError::NoChain) };
        b.send_response(channel, data).map_err(|_| HostError::Respond("the request is no longer open".into()))?;
        self.chain()
            .answering
            .insert((protocol, request_id), Answering { _admission: admission, _charge: charge, _written: None });
        Ok(())
    }

    /// An event of a chain request protocol.
    pub(super) fn on_chain_sync(
        &mut self,
        protocol: ChainProtocol,
        event: request_response::Event<codec::Request, Bytes>,
    ) {
        use request_response::{Event as E, Message as M};
        let Some(c) = &mut self.chain else { return };
        match event {
            E::Message { peer, message: M::Request { request_id, request, channel }, .. } => {
                // Admitted by the codec before its body was read; the
                // admission rides with the responder, then the answer.
                let codec::Request { data, admission } = request;
                // A chain-tdh-lists request is exactly its 41 bytes (P61
                // 3.5): a shorter one is refused here, as one over the cap
                // is by the codec.
                if protocol == ChainProtocol::TdhLists && data.len() != c.cfg.max_request_bytes(protocol) {
                    drop((admission, channel));
                    c.stats.entry(peer).or_default().requests_refused += 1;
                    return;
                }
                let responder = ChainResponder { protocol, request_id, peer, channel, admission };
                let request = ChainRequest { peer, protocol, request: data, responder };
                if let Err(e) = c.requests.try_send(request) {
                    // Dropping it refuses it and ends its admission.
                    self.chain_stats(peer).requests_refused += 1;
                    tracing::debug!(%protocol, "chain request refused: {e}");
                }
            }
            E::Message { peer, message: M::Response { request_id, response }, .. } => {
                if let Some(reply) = c.outgoing.remove(&(protocol, request_id)) {
                    let r = chain::check_answer(&c.cfg, protocol, &response)
                        .map_err(|why| HostError::Request(RequestError::new(RequestFailure::BadAnswer, why)));
                    let _ = reply.send(r.map(|()| Vec::from(response)));
                    self.chain_request_ended(peer, protocol);
                }
            }
            E::OutboundFailure { peer, request_id, error, .. } => {
                if let Some(reply) = c.outgoing.remove(&(protocol, request_id)) {
                    let _ = reply.send(Err(HostError::Request(RequestError::outbound(&error))));
                    self.chain_request_ended(peer, protocol);
                }
            }
            E::ResponseSent { request_id, .. } | E::InboundFailure { request_id, .. } => {
                // Written, or never will be: its admission and charge end.
                c.answering.remove(&(protocol, request_id));
            }
        }
    }

    /// Move the chain request budget's refusals into the chain statistics.
    fn absorb_chain_refusals(&mut self) {
        let Some(c) = &mut self.chain else { return };
        let refusals = c.limiter.lock().unwrap_or_else(|e| e.into_inner()).take_refusals();
        for (peer, n) in refusals {
            c.stats.entry(peer).or_default().requests_refused += n;
        }
        for (peer, n) in c.cfg.budget.take_reply_refusals() {
            c.stats.entry(peer).or_default().replies_refused += n;
        }
    }

    /// Keep the rack `peer` (`HostHandle::keep_rack`): refused at once past
    /// the limits, with no stream opened.
    fn keep_rack(&mut self, peer: PeerId, reply: Reply<KeepAnswer>) {
        if self.chain.is_none() {
            let _ = reply.send(Err(HostError::NoChain));
            return;
        }
        if !self.chain().keep_limits.take(peer, Instant::now()) {
            let _ = reply.send(Ok(KeepAnswer::Refused));
            return;
        }
        let Some(k) = self.swarm.behaviour_mut().chain_keep.as_mut() else { return };
        let id = k.send_request(&peer, KeepRequest::Keep);
        let c = self.chain();
        c.keep_limits.opened(peer);
        c.keeps.insert(id, (peer, KeepReply::Keep(reply)));
    }

    /// Keep the rack `peer` no more (`HostHandle::unkeep_rack`).
    fn unkeep_rack(&mut self, peer: PeerId, reply: Reply<()>) {
        let Some(k) = self.swarm.behaviour_mut().chain_keep.as_mut() else {
            let _ = reply.send(Err(HostError::NoChain));
            return;
        };
        let id = k.send_request(&peer, KeepRequest::Unkeep);
        self.chain().keeps.insert(id, (peer, KeepReply::Unkeep(reply)));
    }

    /// An event of the keep protocol: at a rack a keep or unkeep to answer
    /// at once (or, past the hour's keeps, to drop unanswered); at home a
    /// rack's answer.
    pub(super) fn on_chain_keep(&mut self, event: request_response::Event<KeepRequest, KeepAnswer>) {
        use request_response::{Event as E, Message as M, OutboundFailure};
        if self.chain.is_none() {
            return;
        }
        match event {
            E::Message { peer, connection_id, message: M::Request { request, channel, .. } } => {
                let answer = match request {
                    KeepRequest::Keep => self.chain_gossip().keep(peer, connection_id, Instant::now()),
                    KeepRequest::Unkeep => {
                        self.chain_gossip().unkeep(&peer);
                        Some(KeepAnswer::Kept)
                    }
                };
                if let (Some(answer), Some(k)) = (answer, self.swarm.behaviour_mut().chain_keep.as_mut()) {
                    let _ = k.send_response(channel, answer);
                }
            }
            E::Message { message: M::Response { request_id, response }, .. } => {
                self.keep_ended(request_id, Ok(response));
            }
            E::OutboundFailure { request_id, error, .. } => {
                let r = match error {
                    OutboundFailure::UnsupportedProtocols => Ok(KeepAnswer::Unsupported),
                    e => {
                        let kind = RequestError::outbound(&e).kind;
                        Err(HostError::Request(RequestError::new(kind, format!("keep: {e}"))))
                    }
                };
                self.keep_ended(request_id, r);
            }
            _ => {}
        }
    }

    /// A keep or unkeep sent from here ended with `r`.
    fn keep_ended(&mut self, id: OutboundRequestId, r: Result<KeepAnswer, HostError>) {
        let c = self.chain();
        let Some((peer, reply)) = c.keeps.remove(&id) else { return };
        match reply {
            KeepReply::Keep(reply) => {
                c.keep_limits.closed(peer);
                let _ = reply.send(r);
            }
            KeepReply::Unkeep(reply) => {
                let _ = reply.send(r.map(|_| ()));
            }
        }
    }

    /// Every maintenance interval:
    /// - the chain's limits forget what a new peer's would hold, and the
    ///   chain scores are refreshed as the loads decay;
    /// - the statistics of peers neither connected nor banned are dropped
    ///   once there are too many;
    /// - once nothing reads the chain's message queue, the host leaves the
    ///   chain's topics, so its mesh peers find others instead of a host that
    ///   takes no chain message.
    pub(super) fn chain_maintain(&mut self, now: Instant) {
        if self.chain.is_none() {
            return;
        }
        self.chain_gossip().limiter.prune(now);
        self.chain_gossip().prune_keeps(now);
        self.chain().keep_limits.prune(now);
        self.dial_racks();
        self.absorb_chain_refusals();
        let connected: Vec<PeerId> = self.swarm.connected_peers().copied().collect();
        for p in &connected {
            self.update_chain_score(*p);
        }
        let banned: Vec<PeerId> = self.banned.keys().copied().collect();
        let closed = self.chain_gossip().queue_closed();
        let c = self.chain();
        c.limiter.lock().unwrap_or_else(|e| e.into_inner()).prune(now);
        c.expired.purge(now);
        if c.stats.len() > MAX_STATS_ENTRIES {
            c.stats.retain(|p, _| connected.contains(p) || banned.contains(p));
        }
        let keep: Vec<PeerId> = connected.iter().chain(&banned).copied().collect();
        c.votes.prune(&keep);
        c.home_block.prune(&keep);
        if closed && !c.unsubscribed {
            c.unsubscribed = true;
            tracing::warn!("nothing reads the chain's messages: leaving the chain's topics");
            self.chain_gossip().unsubscribe_all();
        }
    }
}

/// A rack dial failed at `now`: the next waits [`chain::RACK_REDIAL_FIRST`],
/// doubled for each failure in a row before it, up to
/// [`chain::RACK_REDIAL_MAX`].
fn rack_dial_failed(d: &mut RackDial, now: Instant) {
    d.pending = None;
    let wait = chain::RACK_REDIAL_FIRST.saturating_mul(1 << d.failures.min(16));
    d.next = Some(now + wait.min(chain::RACK_REDIAL_MAX));
    d.failures = d.failures.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A list refused by the lists-a-second cap spends none of the
    /// forward-ahead allowance, and the other way round. Attestations have a
    /// cap of their own beside the lists', [`chain::MAX_FORWARDED_ATTESTS_BURST`]
    /// at once and [`chain::MAX_FORWARDED_ATTESTS_PER_SEC`] a second after,
    /// and share the allowance.
    #[test]
    fn a_refused_forward_takes_nothing() {
        let t = Instant::now();
        let cap = chain::MAX_FORWARDED_LISTS_PER_SEC;
        let per_sec = f64::from(cap);
        let (mut ahead, mut lists) = (Bucket::full(100_000.0, t), Bucket::full(per_sec, t));
        let rate = (1_000.0, 100_000.0);
        for _ in 0..cap {
            assert!(forward_takes(&mut ahead, (&mut lists, cap, cap), rate, 1_000.0, t));
        }
        assert!(!forward_takes(&mut ahead, (&mut lists, cap, cap), rate, 1_000.0, t));
        assert!(ahead.has(1_000.0, 100_000.0, 60_000.0, t), "the cap's refusal spent the allowance");
        // The lists' cap is spent, the attestations' is not; they share the
        // allowance.
        let (attest_cap, at_once) = (chain::MAX_FORWARDED_ATTESTS_PER_SEC, chain::MAX_FORWARDED_ATTESTS_BURST);
        let mut attests = Bucket::full(f64::from(at_once), t);
        for _ in 0..at_once {
            assert!(forward_takes(&mut ahead, (&mut attests, attest_cap, at_once), rate, 100.0, t));
        }
        assert!(!forward_takes(&mut ahead, (&mut attests, attest_cap, at_once), rate, 100.0, t));
        assert!(!ahead.has(1_000.0, 100_000.0, 60_000.0, t), "the attestations took from the allowance");
        // A second on, 80 more attestations go, and no more.
        let later = t + Duration::from_secs(1);
        let mut fresh = Bucket::full(100_000.0, later);
        for _ in 0..attest_cap {
            assert!(forward_takes(&mut fresh, (&mut attests, attest_cap, at_once), rate, 100.0, later));
        }
        assert!(!forward_takes(&mut fresh, (&mut attests, attest_cap, at_once), rate, 100.0, later));
        let mut lists = Bucket::full(per_sec, t);
        assert!(!forward_takes(&mut ahead, (&mut lists, cap, cap), rate, 70_000.0, t));
        assert!(lists.has(per_sec, per_sec, per_sec, t), "the allowance's refusal spent a list");
    }
}
