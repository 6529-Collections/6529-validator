//! The host: one libp2p swarm on its own task, driven through a cloneable
//! [`HostHandle`] and reporting through [`Events`].
//!
//! Three paths lead from the host to the application, each bounded on its
//! own, so that none can crowd out another:
//!
//! - **Accepted gossip** is lossless. Every message first passes the gossip
//!   gate (`gate.rs`), before gossipsub sees it: within its sender's budget
//!   and the global ones, and with a place reserved in the application's
//!   message queue. A message refused there never reaches gossipsub, so a
//!   later honest copy is let in. A message let in waits for a validation
//!   worker in its sender's queue (served in turn with other senders'), for
//!   at most the validation deadline; if the validator accepts it, the host
//!   reports Accept to gossipsub (which forwards it) and delivers it in the
//!   same step. A message this host forwards is never lost before the
//!   application sees it.
//! - **Sync requests** are admitted per peer and across peers by the codec
//!   (in-flight count and byte budgets, charged before the body is read),
//!   then queued; a full queue refuses the request. A request stays admitted
//!   until its answer is written or it fails, and the answer is charged to
//!   its peer's answer budget and the host's while it is held.
//! - **Other events** (connections, subscriptions, bans, addresses) are
//!   queued and dropped, with a count, if the application falls behind.
//! - **The 6529 chain**, on a host that carries one ([`HostConfig::chain`]):
//!   its gossip runs on a gossipsub, a stream and send queues of its own,
//!   and its messages wait for the chain engine's verdict on a queue of
//!   their own; its requests and answers have budgets of their own. None of
//!   it shares a queue or a budget with the daily path, or moves a peer's
//!   daily score (`host/chain_host.rs`, [`crate::chain`]).
//!
//! Verdicts: an ignored message is not final, so a later copy is validated
//! afresh (P53 section 8.2, as amended); accepted and rejected IDs are kept
//! for an hour, so a late copy is neither delivered nor validated twice. A
//! verdict that comes after gossipsub dropped the message from its cache
//! still counts: a reject costs the relayer score, an accept is delivered
//! and forwarded once gossipsub has forgotten the ID.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::StreamExt;
use libp2p::gossipsub::{self, MessageId, PublishError};
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::request_response::{self, InboundRequestId, OutboundRequestId, ResponseChannel};
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{self, ConnectionError, ConnectionId, DialError, SwarmEvent};
use libp2p::{identify, Multiaddr, PeerId, Swarm};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::sync::{mpsc, oneshot, watch};

use crate::behaviour::{self, Behaviour, BehaviourEvent, SyncBehaviour};
use crate::chain::{
    self, ChainConfig, ChainEvents, ChainGossip, ChainMessage, ChainProtocol, ChainRequest, ChainResponder, ChainTopic,
    VoteForward, VotePiece, VoteSchedule, VoteStats, VoteTicket,
};
use crate::codec;
use crate::gate::{key_of, Admitted, GateEvent, GossipGate, Place};
use crate::limits::{
    Admission, AnswerBudget, AnswerCharge, GlobalGossipLimits, InboundRefusal, RequestLimiter, SharedAnswerBudget,
    SharedLimiter,
};
use crate::onion::is_onion;
use crate::protocols::{self, SyncProtocol, KAD_PROTOCOL};
use crate::providers::{self, ProviderRecordStats};
use crate::provisional;
use crate::scoring::{self, PeerStats};
use crate::sm::peer_table::{self, FailKind, Outcome as DialOutcome, PeerTable};
use crate::topics::{Topic, Topics};
#[cfg(feature = "tor")]
use crate::tor::{OnionListen, Tor, TorError};
use crate::transport::{self, TransportKind};
use crate::validation::{self, MessageValidator, Validation};

mod chain_home_block;
mod chain_host;
mod chain_votes;

use chain_host::ChainHost;
use chain_votes::VoteCommand;

/// How often the host unblocks expired bans and re-checks scores.
const MAINTENANCE_INTERVAL: Duration = Duration::from_secs(10);
/// Peers whose validation statistics are kept after they disconnect, at most.
const MAX_STATS_ENTRIES: usize = 10_000;
/// Times a late forward that finds no peer is tried before it is given up.
const LATE_FORWARD_TRIES: u32 = 30;

/// Where a validator runs, which sets the privacy defaults (section 8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Home or desktop: outbound only, over Tor, fresh identity (VA19).
    Home,
    /// Rack or sentry: public listening address, stable identity.
    Rack,
}

/// The host's libp2p identity.
#[derive(Clone, Debug)]
pub enum Identity {
    /// A new Ed25519 key each time a host is built (home default, VA19).
    FreshPerSession,
    /// A kept key (rack sentries). Loading and storing it is the caller's job.
    Stable(Box<Keypair>),
}

/// Host configuration. Start from [`HostConfig::home`],
/// [`HostConfig::home_via_relays`], [`HostConfig::rack`],
/// [`HostConfig::rack_behind_sentries`] or [`HostConfig::memory`].
#[derive(Clone, Debug)]
pub struct HostConfig {
    /// Home or rack.
    pub mode: Mode,
    /// The network whose topics and identify version this host uses.
    pub network_id: [u8; 32],
    /// identify's agent string: in a node, [`protocols::agent_version`] of
    /// its release (node-net sets it). The default,
    /// [`protocols::AGENT_VERSION`] alone, is what releases up to
    /// 0.1.0-rc.8 sent.
    pub agent_version: String,
    /// The libp2p identity.
    pub identity: Identity,
    /// The network stack.
    pub transport: TransportKind,
    /// Clearnet (or memory) addresses to listen on. Must be empty at home.
    pub listen_addrs: Vec<Multiaddr>,
    /// Public addresses this host is reachable at, announced to peers beside
    /// the listening addresses it may announce (a rack behind a port
    /// forward, for instance). Refused at home.
    pub external_addrs: Vec<Multiaddr>,
    /// Announce loopback and private listening addresses too. Off: a host
    /// listening on 0.0.0.0 would announce the addresses it uses on its own
    /// network (P53 section 8.1's sentries). For private test networks.
    pub announce_private_addrs: bool,
    /// Peers to dial at start and seed Kademlia with, each ending in
    /// `/p2p/<peer id>`.
    pub bootstrap: Vec<Multiaddr>,
    /// Dial [`HostConfig::bootstrap`] at start. Off where the application
    /// makes every dial itself, and is told how each ended
    /// ([`HostHandle::dial_tracked`]): a dial the host made too would run
    /// beside it, and its end would reach no one.
    pub dial_bootstrap: bool,
    /// Add QUIC beside TCP on clearnet stacks.
    pub quic: bool,
    /// Run Kademlia at all. Off in sentry-only mode, where the host finds
    /// no peers beyond its sentries.
    pub kademlia: bool,
    /// Serve the Kademlia DHT. Off (client mode) unless set.
    pub kad_server: bool,
    /// The Kademlia keys whose provider records a server keeps for others:
    /// the wave relays' key of the chain it carries
    /// ([`crate::chain::wave_relays_key`]), so that relays find each other
    /// through the validator network without being its peers. Empty, the
    /// default: every record and provider stays refused, and Kademlia's
    /// configuration is as before. Ignored unless [`HostConfig::kademlia`]
    /// and [`HostConfig::kad_server`] ([`HostConfig::check`] warns). A
    /// record is kept as [`crate::providers`] says: at most
    /// [`provisional::MAX_PROVIDER_ADDRS`] addresses of a few bytes, at
    /// the IP address the provider connects from; one record a source
    /// network; at most [`provisional::MAX_PROVIDERS_PER_KEY`] a key; each
    /// for [`provisional::KAD_PROVIDER_TTL`]. node-net sets it only where
    /// `[p2p] wave_relay_records` is on, on a clearnet rack or a devnet.
    pub kad_provider_keys: Vec<Vec<u8>>,
    /// DCUtR hole punching.
    pub dcutr: bool,
    /// AutoNAT reachability probes (client and server).
    pub autonat: bool,
    /// Offer the relay service (P53 section 8.1), if the operator opts in:
    /// rack only, with the limits of [`behaviour::relay_service_config`].
    /// The relay sees both peers' IP addresses.
    pub relay_service: bool,
    /// Sentry-only mode (P53 section 8.1): when set, the host connects to
    /// these peers only, both ways. Every dial must name one of them.
    pub allowed_peers: Option<Vec<PeerId>>,
    /// Direct gossip peers (`[p2p] direct_peers`): a sentry's own
    /// validators, a validator's sentries. Gossipsub sends each one, while
    /// it is connected and subscribed to a topic, every message it publishes
    /// or relays there, and never grafts or prunes it: a busy sentry, whose
    /// mesh is pruned to 6 every few seconds, cannot leave its validator out
    /// (6529's on rc.8: out 78-97% of the time). Both sides list each other.
    /// Every 300 heartbeats gossipsub dials one that is not connected, by
    /// peer ID alone: that finds an address only where Kademlia has one
    /// (else the dial fails at once, at DEBUG); the host dials none itself.
    /// In sentry-only mode only the allowed peers connect.
    pub direct_peers: Vec<PeerId>,
    /// Gossip messages per second one peer (or one public address) may send.
    pub gossip_messages_per_sec: u32,
    /// The burst of gossip messages one proven peer may send.
    pub gossip_burst: u32,
    /// The burst of an unproven peer (slow start).
    pub gossip_slow_start_burst: u32,
    /// Gossip limits across all peers.
    pub global_gossip: GlobalGossipLimits,
    /// Inbound established connections at most (and so the limiters' maps,
    /// [`HostConfig::limiter_peers`]): a home's
    /// [`provisional::MAX_INBOUND_CONNECTIONS`], a rack's
    /// [`provisional::RACK_MAX_INBOUND_CONNECTIONS`] (B114: a Bootstrap that
    /// every validator connects to raises it; `[p2p] max_inbound`). Past it
    /// an inbound connection is closed as it is established, and the host
    /// says so at INFO, once a minute at most.
    pub max_inbound: u32,
    /// Inbound connections through this node's onion service still in
    /// their handshake at once ([`provisional::HOME_ONION_PENDING_INBOUND`]
    /// at home; on a rack, the pending slots' own bound).
    pub max_pending_onion_inbound: usize,
    /// New inbound peer identities accepted per second, all together: a
    /// home's [`provisional::NEW_INBOUND_PEERS_PER_SEC`], a rack's
    /// [`provisional::RACK_NEW_INBOUND_PEERS_PER_SEC`].
    pub new_inbound_peers_per_sec: u32,
    /// Their burst.
    pub new_inbound_peer_burst: u32,
    /// The ignore load past which a peer loses application score.
    pub ignore_flood_threshold: f64,
    /// The same for a peer not yet proven (fewer than
    /// [`provisional::PROVEN_AFTER_ACCEPTED`] accepted messages): lower, so a
    /// fresh identity that floods is dropped sooner.
    pub ignore_flood_threshold_unproven: f64,
    /// The longest a gossip message waits for a validation worker.
    pub validation_deadline: Duration,
    /// Accepted gossip messages buffered for the application.
    pub message_buffer: usize,
    /// Admitted sync requests buffered for the application.
    pub request_buffer: usize,
    /// Bytes of admitted, unanswered sync requests, all peers together.
    pub max_pending_request_bytes: usize,
    /// Bytes of unwritten sync answers per peer.
    pub answer_bytes_pinned_per_peer: usize,
    /// Bytes of unwritten sync answers, all peers together.
    pub answer_bytes_pinned: usize,
    /// Sync answer bytes per second per peer.
    pub answer_bytes_per_sec_per_peer: u64,
    /// Other events buffered for the application.
    pub event_buffer: usize,
    /// Gossipsub heartbeat.
    pub gossip_heartbeat: Duration,
    /// Sync request timeout.
    pub request_timeout: Duration,
    /// Idle connection timeout.
    pub idle_connection_timeout: Duration,
    /// How long a gossipsub stream must have been open before traffic on it
    /// forgets its connection's earlier stream attempts
    /// ([`provisional::GOSSIP_ATTEMPTS_FORGIVEN_AFTER`]; tests shorten it).
    pub gossip_attempts_forgiven_after: Duration,
    /// Tests only: gossipsub as rc.15 runs it, upstream 0.50.0's paths
    /// (stream attempts counted for the connection's life, gossip disabled
    /// silently at the fifth, a stream closed with a FIN on a read error,
    /// IHAVE and IWANT in one RPC, control received up to 16 KiB): the
    /// mixed-release tests' older peer.
    #[doc(hidden)]
    pub gossip_as_rc15: bool,
    /// Sync requests in a row that fail on a connected peer before the host
    /// closes its connections and reports [`Event::PeerBroken`]; 0 never.
    /// Over Tor a timeout, an end unanswered or a refusal backs the
    /// protocol off instead ([`HostConfig::sync_backoff`]).
    pub broken_after_failures: u32,
    /// Over Tor (the request's own connection), how long a sync request
    /// that timed out, ended unanswered or was refused stops further
    /// requests of its protocol to that peer: [`provisional::SYNC_BACKOFF`].
    /// Tests shorten it. Each backoff is drawn uniformly within a quarter
    /// either side of it ([`backoff_of`]), so askers that backed off
    /// together don't all ask again at once.
    pub sync_backoff: Duration,
    /// Where each backoff's draw comes from, uniform in [0, 1): the system's
    /// random numbers; tests inject their own.
    pub backoff_draw: BackoffDraw,
    /// Pings in a row that fail on one connection before the host closes it
    /// (and reports [`Event::PeerBroken`]); 0 never. Only the pings every
    /// 15 s count, never the delay probe's ([`crate::pinger`]).
    pub broken_after_ping_failures: u32,
    /// The delay probe's settings ([`crate::probe`]); tests shorten its base
    /// window.
    pub probe: crate::probe::ProbeConfig,
    /// The pings' timings ([`crate::pinger::Config`]): libp2p-ping's (tests
    /// shorten them).
    #[doc(hidden)]
    pub ping: crate::pinger::Config,
    /// What paces `/peers` answers piece by piece ([`crate::codec::AnswerPace`]):
    /// node-net's sender below daily votes. None: each answer is written
    /// whole.
    pub peers_pace: Option<crate::codec::PaceRef>,
    /// How long gossipsub keeps a message in its message cache. Tests
    /// shorten it.
    #[doc(hidden)]
    pub mcache_window: Duration,
    /// How long gossipsub keeps a message ID in its duplicate cache. Tests
    /// shorten it.
    #[doc(hidden)]
    pub duplicate_cache_time: Duration,
    /// Enforce each topic's size limit inside gossipsub, on publish and on
    /// receipt. Always on in a node; tests switch it off to play a peer that
    /// publishes oversized messages.
    #[doc(hidden)]
    pub topic_size_limits: bool,
    /// On the memory transport only: how late this host reads what a peer
    /// sends, as a slow link (an onion circuit) would deliver it. Tests set
    /// it; zero otherwise.
    #[doc(hidden)]
    pub memory_latency: Duration,
    /// Test only, on the memory transport: the uplink this host writes on,
    /// all its connections together, at most its bytes a second, as a slow
    /// uplink (a home's Tor circuit) would carry them; hosts given clones
    /// of one share it ([`crate::transport::MemoryUplink`]). None (no
    /// limit) otherwise.
    #[doc(hidden)]
    pub memory_uplink: Option<crate::transport::MemoryUplink>,
    /// Test only, on the memory transport: each connection's slow link, a
    /// one-way time drawn for each burst it reads and writes, as a home's
    /// Tor circuit to its rack ([`crate::transport::MemoryLink`]). None
    /// otherwise.
    #[doc(hidden)]
    pub memory_link: Option<crate::transport::MemoryLink>,
    /// Tests only: on the memory transport, a stall of this host's
    /// connections that the test starts ([`crate::transport::MemoryStall`]).
    #[doc(hidden)]
    pub memory_stall: Option<crate::transport::MemoryStall>,
    /// Topics the host leaves unsubscribed (tests: a peer outside the
    /// daily-vote mesh). Empty: every topic.
    #[doc(hidden)]
    pub not_subscribed: Vec<Topic>,
    /// Test only, on the memory transport: the host's connections count as
    /// riding Tor, so the delay probe runs over Tor ([`crate::probe`]) and
    /// the ceiling with it.
    #[doc(hidden)]
    pub memory_rides_tor: bool,
    /// The host's lower-ranked budgets, which the ceiling caps together on
    /// a host whose every connection rides Tor ([`crate::ceiling`]): the
    /// `/peers` answers' and the chain's, each its configured rate and its
    /// floor. Unused on clearnet.
    pub lower_ranked: crate::ceiling::Rates,
    /// The daily sync protocols, besides `/peers`, whose answers are
    /// lower-ranked bytes (the cells' chain stand-in answers on one). Over
    /// Tor the host counts each answer's stream once, its
    /// [`ANSWER_STREAM_CELLS`] cells, with the budgets' bytes; the answer's
    /// data its sender tells with [`HostHandle::note_lower_ranked`], piece
    /// by piece. `/peers` answers the host counts whole. Empty by default.
    /// The chain's answers are another type (`ChainProtocol`), served by
    /// the chain host's own request-response: their stream is counted in
    /// that answer path at the merge, and tested in the joint cell.
    pub lower_ranked_answers: Vec<SyncProtocol>,
    /// Test only, for the must-fails: `false` counts an answer's data
    /// alone, not its stream, as before 11 November.
    #[doc(hidden)]
    pub answer_streams: bool,
    /// Test only, a what-if: gossipsub's mesh sizes (low, target, high)
    /// in place of its defaults (5, 6, 12), for every topic.
    #[doc(hidden)]
    pub gossip_mesh: Option<(usize, usize, usize)>,
    /// Identify's periodic request interval in place of its default (5
    /// minutes): a home's hosts over Tor take
    /// [`provisional::TOR_IDENTIFY_INTERVAL`] (30 minutes,
    /// [`HostConfig::home`]); a rack keeps 5, on its onion links too. Tests
    /// set others, as to measure the ceiling without identify's bursts.
    pub identify_interval: Option<Duration>,
    /// Over Tor, whether the host runs the delay probe and the ceiling
    /// ([`crate::ceiling`]). True but on a home's session host beside an
    /// onion host, which keeps its budgets' fixed rates: the two share one
    /// Tor client and its guard, so a ceiling there would read the onion
    /// host's queue and make a timing channel between them (the
    /// coordinator, 11 November).
    pub ceiling: bool,
    /// The TLS key and certificate for listening on WebSocket-over-TLS
    /// addresses (`/tls/ws`, [`crate::wss`]): a Bootstrap's port 443 (B119).
    /// `None`: such a listen address is refused. Dialing one needs none.
    pub wss: Option<crate::wss::WssServer>,
    /// The 6529 chain this host carries ([`crate::chain`]): its topics and
    /// protocols beside the daily ones. `None`, the default: no chain topic
    /// and no chain protocol, as in a release without the chain.
    pub chain: Option<ChainConfig>,
    /// Where the host counts what each protocol's streams carry
    /// ([`crate::traffic`]): fresh by default; a node gives each of its
    /// hosts' roles one, so a host built again counts on.
    pub traffic: Arc<crate::traffic::Traffic>,
}

impl HostConfig {
    fn base(mode: Mode, transport: TransportKind, identity: Identity) -> Self {
        Self {
            mode,
            network_id: provisional::network_id(),
            agent_version: protocols::AGENT_VERSION.to_string(),
            identity,
            transport,
            listen_addrs: Vec::new(),
            external_addrs: Vec::new(),
            announce_private_addrs: false,
            bootstrap: provisional::BOOTSTRAP_NODES.iter().filter_map(|a| a.parse().ok()).collect(),
            dial_bootstrap: true,
            quic: false,
            kademlia: true,
            kad_server: false,
            kad_provider_keys: Vec::new(),
            dcutr: false,
            autonat: false,
            relay_service: false,
            allowed_peers: None,
            direct_peers: Vec::new(),
            gossip_messages_per_sec: provisional::GOSSIP_MESSAGES_PER_SEC_PER_PEER,
            gossip_burst: provisional::GOSSIP_BURST_PER_PEER,
            gossip_slow_start_burst: provisional::GOSSIP_SLOW_START_BURST,
            global_gossip: GlobalGossipLimits::default(),
            max_inbound: provisional::MAX_INBOUND_CONNECTIONS,
            max_pending_onion_inbound: provisional::MAX_PENDING_CONNECTIONS as usize,
            new_inbound_peers_per_sec: provisional::NEW_INBOUND_PEERS_PER_SEC,
            new_inbound_peer_burst: provisional::NEW_INBOUND_PEER_BURST,
            ignore_flood_threshold: provisional::SCORE_IGNORE_FLOOD_THRESHOLD,
            ignore_flood_threshold_unproven: provisional::SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN,
            validation_deadline: provisional::VALIDATION_DEADLINE,
            message_buffer: provisional::MESSAGE_BUFFER,
            request_buffer: provisional::REQUEST_BUFFER,
            max_pending_request_bytes: provisional::MAX_PENDING_REQUEST_BYTES,
            answer_bytes_pinned_per_peer: provisional::MAX_ANSWER_BYTES_PINNED_PER_PEER,
            answer_bytes_pinned: provisional::MAX_ANSWER_BYTES_PINNED,
            answer_bytes_per_sec_per_peer: provisional::MAX_ANSWER_BYTES_PER_SEC_PER_PEER,
            event_buffer: provisional::EVENT_BUFFER,
            gossip_heartbeat: provisional::GOSSIP_HEARTBEAT,
            request_timeout: provisional::REQUEST_TIMEOUT,
            idle_connection_timeout: provisional::IDLE_CONNECTION_TIMEOUT,
            gossip_attempts_forgiven_after: provisional::GOSSIP_ATTEMPTS_FORGIVEN_AFTER,
            gossip_as_rc15: false,
            broken_after_failures: provisional::BROKEN_PEER_REQUEST_FAILURES,
            sync_backoff: provisional::SYNC_BACKOFF,
            backoff_draw: BackoffDraw::default(),
            broken_after_ping_failures: provisional::BROKEN_CONNECTION_PING_FAILURES,
            probe: crate::probe::ProbeConfig::default(),
            ping: crate::pinger::Config::default(),
            peers_pace: None,
            mcache_window: provisional::MCACHE_WINDOW,
            duplicate_cache_time: provisional::DUPLICATE_CACHE_TIME,
            topic_size_limits: true,
            memory_latency: Duration::ZERO,
            memory_uplink: None,
            memory_link: None,
            memory_stall: None,
            not_subscribed: Vec::new(),
            memory_rides_tor: false,
            lower_ranked: crate::ceiling::Rates::default(),
            lower_ranked_answers: Vec::new(),
            answer_streams: true,
            ceiling: true,
            gossip_mesh: None,
            identify_interval: None,
            wss: None,
            chain: None,
            traffic: crate::traffic::Traffic::new(),
        }
    }

    fn home_with(transport: TransportKind) -> Self {
        let identity = if provisional::HOME_FRESH_IDENTITY {
            Identity::FreshPerSession
        } else {
            Identity::Stable(Box::new(Keypair::generate_ed25519()))
        };
        let mut c = Self::base(Mode::Home, transport, identity);
        c.max_pending_onion_inbound = provisional::HOME_ONION_PENDING_INBOUND;
        c.kad_server = provisional::HOME_KAD_SERVER;
        c.dcutr = provisional::HOME_DCUTR;
        c.autonat = provisional::HOME_AUTONAT;
        c
    }

    /// Home defaults (VA19): every connection through the built-in Tor
    /// client, no listening address, a fresh identity, Kademlia client mode,
    /// no DCUtR or AutoNAT. Add an onion service with
    /// [`HostConfig::with_onion`] to be reachable without a port.
    ///
    /// Over Tor every small write is a whole cell, so its periodic traffic
    /// is cut (rc.27): identify asks every
    /// [`provisional::TOR_IDENTIFY_INTERVAL`] (30 minutes, not 5), and the
    /// delay probe runs only while the lower-ranked bytes pass its floors'
    /// share ([`provisional::HOME_TOR_PROBE_BUSY_FOR`]). Its transport sets
    /// yamux's own pings to [`provisional::TOR_YAMUX_PING_INTERVAL`]
    /// (`transport`). Its pings stay at [`provisional::PING_INTERVAL`]; a
    /// home's onion host sets [`provisional::ONION_HOST_PING_INTERVAL`]
    /// (node-net).
    #[cfg(feature = "tor")]
    pub fn home(tor: Tor) -> Self {
        let mut c = Self::home_with(TransportKind::Tor { tor, onion: None });
        c.identify_interval = Some(provisional::TOR_IDENTIFY_INTERVAL);
        c.probe.tor.busy_for = provisional::HOME_TOR_PROBE_BUSY_FOR;
        c
    }

    /// Home where Tor is blocked and no bridge works (P53 section 8.1): the
    /// home defaults, with clearnet connections to the named `relays` only
    /// (each ending in `/p2p/<relay id>`) and every other peer reached
    /// through a circuit on one of them. The relays see the node's IP
    /// address; the host warns about it. The relays must allow circuits
    /// large and long enough for v1's traffic, as this crate's relay service
    /// does ([`behaviour::relay_service_config`]); a circuit that dies is
    /// redialed.
    pub fn home_via_relays(relays: Vec<Multiaddr>) -> Self {
        Self::home_with(TransportKind::RelayFallback { relays })
    }

    /// Home with Tor switched off by the operator: the same defaults over
    /// clearnet TCP and QUIC. Peers see the node's IP address; the host
    /// logs a warning and lists it in [`Host::warnings`].
    pub fn home_without_tor() -> Self {
        let mut c = Self::home_with(TransportKind::Clearnet);
        c.quic = true;
        c
    }

    /// Rack defaults: clearnet TCP and QUIC on `listen_addrs`, a stable
    /// identity, Kademlia server mode, AutoNAT and DCUtR, a rack's inbound
    /// cap ([`provisional::RACK_MAX_INBOUND_CONNECTIONS`]) and its admission
    /// of new inbound identities
    /// ([`provisional::RACK_NEW_INBOUND_PEERS_PER_SEC`], bursts of
    /// [`provisional::RACK_NEW_INBOUND_PEER_BURST`]). Add an onion address
    /// with [`HostConfig::with_onion`], or the relay service with
    /// [`HostConfig::relay_service`].
    pub fn rack(identity: Keypair, listen_addrs: Vec<Multiaddr>) -> Self {
        let mut c = Self::base(Mode::Rack, TransportKind::Clearnet, Identity::Stable(Box::new(identity)));
        c.listen_addrs = listen_addrs;
        c.max_inbound = provisional::RACK_MAX_INBOUND_CONNECTIONS;
        c.new_inbound_peers_per_sec = provisional::RACK_NEW_INBOUND_PEERS_PER_SEC;
        c.new_inbound_peer_burst = provisional::RACK_NEW_INBOUND_PEER_BURST;
        c.quic = true;
        c.kad_server = true;
        c.autonat = true;
        c.dcutr = true;
        c
    }

    /// A rack validator behind its own sentries (P53 section 8.1): it talks
    /// to `sentries` only (each ending in `/p2p/<peer id>`), which gossip
    /// publicly for it. It may listen on `listen_addrs` (a private network)
    /// for them. See [`HostConfig::with_sentries`].
    pub fn rack_behind_sentries(identity: Keypair, sentries: Vec<Multiaddr>, listen_addrs: Vec<Multiaddr>) -> Self {
        Self::rack(identity, listen_addrs).with_sentries(sentries)
    }

    /// Sentry-only mode: allow `sentries` and no other peer, both ways; dial
    /// them at start; no Kademlia, AutoNAT, DCUtR or relay service, which
    /// would find, probe or reach other peers.
    pub fn with_sentries(mut self, sentries: Vec<Multiaddr>) -> Self {
        self.allowed_peers = Some(sentries.iter().filter_map(peer_of).collect());
        self.bootstrap = sentries;
        self.kademlia = false;
        self.kad_server = false;
        self.autonat = false;
        self.dcutr = false;
        self.relay_service = false;
        self
    }

    /// An in-memory node for tests: rack-like (stable identity if given,
    /// Kademlia server), no network. It keeps a home's admission (2 new
    /// inbound identities a second, bursts of 64) and inbound cap (64), not
    /// [`HostConfig::rack`]'s.
    pub fn memory(identity: Identity, listen_addrs: Vec<Multiaddr>) -> Self {
        let mut c = Self::base(Mode::Rack, TransportKind::Memory, identity);
        c.listen_addrs = listen_addrs;
        c.bootstrap = Vec::new();
        c.kad_server = true;
        c
    }

    /// Listen on an onion service too. At home this keeps the node outbound
    /// only on clearnet while letting peers and a paired app reach it; on a
    /// rack it adds an onion address beside the clearnet one.
    ///
    /// At home with a fresh identity per session (the default), the onion
    /// address is not announced: one stable address beside a new peer ID
    /// each session would link the sessions. Give it to the paired app or
    /// to chosen peers directly, or take a stable identity to announce it.
    ///
    /// At home the service takes the home's rate and burst of introductions
    /// ([`provisional::HOME_ONION_INTRO_RATE`],
    /// [`provisional::HOME_ONION_INTRO_BURST`]) when `onion` asks for more.
    ///
    /// On a Tor client not yet connected the service starts down, under the
    /// address its key gives, and waits to be launched
    /// ([`crate::tor::OnionService::waiting`]; node-net's onion watcher
    /// launches it at Tor's first READY). Connect Tor first to have it
    /// launched with the host.
    #[cfg(feature = "tor")]
    pub fn with_onion(mut self, tor: Tor, mut onion: OnionListen) -> Self {
        self.transport = match self.mode {
            Mode::Home => {
                onion.intro_rate = onion.intro_rate.min(provisional::HOME_ONION_INTRO_RATE);
                onion.intro_burst = onion.intro_burst.min(provisional::HOME_ONION_INTRO_BURST);
                TransportKind::Tor { tor, onion: Some(onion) }
            }
            Mode::Rack => TransportKind::ClearnetAndOnion { tor, onion: Some(onion) },
        };
        self
    }

    /// The peers whose limiter state the host keeps (request and answer
    /// budgets, gossip state and budget keys): its connection caps,
    /// [`HostConfig::max_inbound`] and [`provisional::MAX_OUTBOUND_CONNECTIONS`],
    /// with a quarter's headroom ([`provisional::LIMITER_PEERS_HEADROOM_QUARTERS`]),
    /// never below [`provisional::MAX_LIMITER_PEERS`]. A home at 64 inbound
    /// keeps 4,096; a rack at 16,384, 20,520. A rack at 16,384 inbound with
    /// the old fixed 4,096 reset its connected peers' ignore loads and slow
    /// starts.
    ///
    /// Past the bound, the state of a peer not connected goes first, the
    /// least recently used with nothing in flight (in gossip, a clean one
    /// before one still carrying an ignore load or late rejects, so churn
    /// doesn't wash a flooder's penalty off); the least recently used
    /// connected peer's goes only when every idle state is a connected
    /// peer's. That is also when every state of a peer not connected is busy
    /// (a request in flight, an answer held, a message pending), which
    /// lasts only while those are. The limiters are told who is connected
    /// (the host tells the request and answer budgets, the gate the gossip
    /// limiter), so identities that come and go can't push out the state of
    /// the peers a host holds.
    ///
    /// The cost. A map holds a power of two of slots, at most 7/8 full,
    /// each slot its key and value and a control byte, and never shrinks.
    /// The five maps of state (request budgets and refusals, answer budgets,
    /// gossip state and budget keys: 144, 88, 136, 168 and 272 bytes a
    /// pair) hold 32,768 slots each at a rack's 20,520: up to about 25 MiB,
    /// kept once reached. The request and answer budgets' sets of connected
    /// peers, and the gossip limiter's count of connected peers per key,
    /// take about 8 MiB more at a full rack's 16,416 connections; the
    /// gossip limiter's map of connected peers is the gate's, moved.
    ///
    /// At the bound, each new peer costs a prune and a scan of its map,
    /// under the limiter's lock (the request and answer budgets' locks are
    /// shared with the connections): up to 20,520 entries on a rack, five
    /// times the old bound's 4,096. The scan reads a mark on each entry, no
    /// lookup. The churn test at a rack's size (3,864 evictions in each
    /// gossip map, each with a prune) takes about 17 s a run in a release
    /// build, about 2 ms an eviction (two passes over 20,520 entries, bound
    /// by memory more than by work), and about 29 s, 4 ms an eviction, in a
    /// debug build; the probe of 16,384 peers below the bound, 0.2 s.
    pub fn limiter_peers(&self) -> usize {
        let caps = self.max_inbound as usize + provisional::MAX_OUTBOUND_CONNECTIONS as usize;
        (caps * provisional::LIMITER_PEERS_HEADROOM_QUARTERS).div_ceil(4).max(provisional::MAX_LIMITER_PEERS)
    }

    /// Whether the host announces addresses at all: always on a rack; at
    /// home only when the node listens on an onion service, its only kind
    /// of listening address there, and keeps a stable identity. A fresh
    /// identity per session beside a stable onion address would link the
    /// sessions. What it announces is [`HostConfig::announces`].
    pub fn announces_addresses(&self) -> bool {
        match self.mode {
            Mode::Rack => true,
            Mode::Home => self.listens_on_onion() && matches!(self.identity, Identity::Stable(_)),
        }
    }

    /// Whether the host announces `addr`, one of its listening addresses:
    /// onion and memory addresses, names, and public IP addresses (a relay
    /// circuit: its relay's); loopback, private and link-local ones only
    /// with [`HostConfig::announce_private_addrs`]. At home, nothing but an
    /// onion address, and that only with a stable identity.
    pub fn announces(&self, addr: &Multiaddr) -> bool {
        AnnouncePolicy::of(self).announces(addr)
    }

    fn listens_on_onion(&self) -> bool {
        match &self.transport {
            #[cfg(feature = "tor")]
            TransportKind::Tor { onion, .. } | TransportKind::ClearnetAndOnion { onion, .. } => onion.is_some(),
            _ => false,
        }
    }

    /// Check the privacy rules; returns warnings to show the operator.
    fn check(&self) -> Result<Vec<String>, HostError> {
        let mut warnings = Vec::new();
        if self.mode == Mode::Home {
            if provisional::HOME_OUTBOUND_ONLY && !self.listen_addrs.is_empty() {
                return Err(HostError::Config(
                    "a home validator listens on no clearnet address; use an onion service".into(),
                ));
            }
            if !self.external_addrs.is_empty() {
                return Err(HostError::Config("a home validator announces no clearnet address".into()));
            }
            if self.relay_service {
                return Err(HostError::Config(
                    "a home validator offers no relay service: it has no public address".into(),
                ));
            }
            if let TransportKind::RelayFallback { .. } = self.transport {
                warnings.push(
                    "Tor is unavailable: the named relays see this validator's IP address; other peers do not"
                        .to_string(),
                );
            } else if self.transport.exposes_ip() {
                warnings.push(
                    "Tor is off: this validator's IP address is visible to every peer it connects to".to_string(),
                );
            }
            if let Identity::Stable(_) = self.identity {
                warnings.push("a stable peer identity links this validator's sessions".to_string());
            }
        }
        if self.relay_service && self.allowed_peers.is_some() {
            return Err(HostError::Config("a validator behind sentries relays for no one".into()));
        }
        if let TransportKind::RelayFallback { relays } = &self.transport {
            transport::check_relays(relays)?;
            if self.dcutr || self.autonat {
                return Err(HostError::Config(
                    "the relay fallback runs without DCUtR and AutoNAT, which would reveal or probe direct addresses"
                        .into(),
                ));
            }
        }
        if let Some(allowed) = &self.allowed_peers {
            for addr in &self.bootstrap {
                if !peer_of(addr).is_some_and(|p| allowed.contains(&p)) {
                    return Err(HostError::Config(format!("sentry {addr} must end in /p2p/<an allowed peer id>")));
                }
            }
        }
        if matches!(self.transport, TransportKind::Memory)
            && self.listen_addrs.iter().any(|a| !a.to_string().starts_with("/memory/"))
        {
            return Err(HostError::Config("the memory transport listens on /memory addresses only".into()));
        }
        let serves_kad = self.kademlia && self.kad_server;
        if !serves_kad && !self.kad_provider_keys.is_empty() {
            warnings.push("kad_provider_keys is ignored: this host serves no Kademlia".to_string());
        }
        if let Some(c) = &self.chain {
            // Gossipsub must still hold a message when its verdict comes.
            if ChainTopic::ALL.iter().any(|t| c.verdict_time(*t) >= self.mcache_window) {
                return Err(HostError::Config("a chain verdict time must be shorter than the message cache".into()));
            }
        }
        Ok(warnings)
    }
}

/// Whether `addr` is an onion, memory or DNS address, or starts with a
/// public IP address.
fn is_public_or_named(addr: &Multiaddr) -> bool {
    match addr.iter().next() {
        Some(Protocol::Ip4(ip)) => {
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_multicast())
        }
        Some(Protocol::Ip6(ip)) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast())
        }
        Some(_) => true,
        None => false,
    }
}

/// How a request that got no answer ended, for a caller that acts on
/// it: sync waits after a timeout, scores a peer that refused, and asks
/// another when the connection or this host dropped it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestFailure {
    /// No answer within the protocol's time.
    Timeout,
    /// The peer, or this host's policy, refused it: the protocol not
    /// spoken, the stream closed unanswered (as a node whose chain is
    /// still opening closes every chain request), a peer sentry-only mode
    /// doesn't allow.
    Refused,
    /// An answer came that broke this release's cap on it, or its form.
    BadAnswer,
    /// The connection or this host dropped it: the dial failed, the
    /// connection closed, too many requests waiting for the peer, a
    /// request this host couldn't send, a `/peers` request to a peer not
    /// connected ([`SyncProtocol::connected_only`]).
    Dropped,
}

/// A request that got no answer: how it ended, and the words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestError {
    /// How it ended.
    pub kind: RequestFailure,
    /// The words: the peer's, request-response's or this host's.
    pub why: String,
}

impl RequestError {
    pub(crate) fn new(kind: RequestFailure, why: impl Into<String>) -> RequestError {
        RequestError { kind, why: why.into() }
    }

    /// The failure request-response reports for an outbound request.
    pub(crate) fn outbound(e: &request_response::OutboundFailure) -> RequestError {
        use request_response::OutboundFailure as F;
        let kind = match e {
            F::Timeout => RequestFailure::Timeout,
            // The codec's own time, and a frame over its cap.
            F::Io(e) if e.kind() == std::io::ErrorKind::TimedOut => RequestFailure::Timeout,
            F::Io(e) if e.kind() == std::io::ErrorKind::InvalidData => RequestFailure::BadAnswer,
            // This host's own request over its cap: no fault of the peer's.
            F::Io(e) if e.kind() == std::io::ErrorKind::InvalidInput => RequestFailure::Dropped,
            // Closed with no answer: an end of the stream, a reset.
            F::UnsupportedProtocols | F::Io(_) => RequestFailure::Refused,
            F::DialFailure | F::ConnectionClosed => RequestFailure::Dropped,
        };
        RequestError::new(kind, e.to_string())
    }
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.why)
    }
}

/// Host errors.
#[derive(Debug)]
pub enum HostError {
    /// The configuration is invalid.
    Config(String),
    /// The transport stack could not be built.
    Transport(String),
    /// Tor failed.
    #[cfg(feature = "tor")]
    Tor(TorError),
    /// Gossipsub refused to publish (no subscribed peer, duplicate, size).
    Publish(gossipsub::PublishError),
    /// A payload exceeds its limit.
    TooLarge {
        /// Payload length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// An outbound request failed: how ([`RequestFailure`]) and why.
    Request(RequestError),
    /// The peer doesn't speak the request's protocol: an older release
    /// (one without `/peers`, say). Its connection works.
    Unsupported(String),
    /// A response could not be sent: the request is gone, or the answer was
    /// over the peer's answer budget or the host's (the request is refused).
    Respond(String),
    /// Dialing failed at once, or the dial policy refused the address.
    Dial(String),
    /// Requests of `protocol` to this peer are backed off for `left` more:
    /// over Tor its last one timed out, ended unanswered or was refused
    /// ([`HostConfig::sync_backoff`]). Ask another peer, or this one after.
    Backoff {
        /// The protocol backed off.
        protocol: SyncProtocol,
        /// How long it has left.
        left: Duration,
    },
    /// Listening failed, or the mode allows no listening address.
    Listen(String),
    /// The host carries no chain ([`HostConfig::chain`]).
    NoChain,
    /// A chain message or answer is empty, or its list's frame is wrong.
    Malformed(String),
    /// The host task has stopped.
    Stopped,
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HostError::Config(e) => write!(f, "configuration: {e}"),
            HostError::Transport(e) => write!(f, "transport: {e}"),
            #[cfg(feature = "tor")]
            HostError::Tor(e) => write!(f, "{e}"),
            HostError::Publish(e) => write!(f, "publish: {e}"),
            HostError::TooLarge { len, max } => write!(f, "payload of {len} bytes exceeds {max}"),
            HostError::Request(e) => write!(f, "request: {e}"),
            HostError::Unsupported(e) => write!(f, "request: {e}"),
            HostError::Respond(e) => write!(f, "respond: {e}"),
            HostError::Dial(e) => write!(f, "dial: {e}"),
            HostError::Backoff { protocol, left } => {
                write!(f, "request: {protocol} to this peer backed off for {} s more", left.as_secs())
            }
            HostError::Listen(e) => write!(f, "listen: {e}"),
            HostError::NoChain => write!(f, "this host carries no chain"),
            HostError::Malformed(e) => write!(f, "malformed: {e}"),
            HostError::Stopped => write!(f, "host stopped"),
        }
    }
}

impl std::error::Error for HostError {}

impl HostError {
    /// Gossipsub refused a publish because it has seen the message already:
    /// publishing it again (after a restart, say) changes nothing.
    pub fn is_duplicate_publish(&self) -> bool {
        matches!(self, HostError::Publish(PublishError::Duplicate))
    }

    /// The peer doesn't speak the request's protocol ([`HostError::Unsupported`]).
    pub fn is_unsupported(&self) -> bool {
        matches!(self, HostError::Unsupported(_))
    }

    /// Gossipsub refused a publish because no peer is there to take it yet;
    /// a later try may succeed.
    pub fn is_publish_without_peers(&self) -> bool {
        matches!(self, HostError::Publish(PublishError::NoPeersSubscribedToTopic | PublishError::AllQueuesFull(_)))
    }

    /// Gossipsub refused a publish because every queue to the peers that
    /// take it was full. It put the message in its duplicate cache and its
    /// message cache first all the same, so the same bytes published again
    /// are refused as a duplicate ([`HostError::is_duplicate_publish`])
    /// until it forgets the ID, though no peer was sent the message: it
    /// goes out from the message cache only to a peer that asks for it by
    /// ID, after this node's own heartbeat announces it (IHAVE) or another
    /// peer does.
    pub fn is_publish_queues_full(&self) -> bool {
        matches!(self, HostError::Publish(PublishError::AllQueuesFull(_)))
    }
}

/// An accepted gossip message.
#[derive(Clone, Debug)]
pub struct GossipMessage {
    /// Its topic.
    pub topic: Topic,
    /// `keccak256(topic || data)[..20]`, the topic as its full name.
    pub id: MessageId,
    /// The peer that relayed it (not its author: gossip is unsigned).
    pub propagation_source: PeerId,
    /// The payload, a CE record.
    pub data: Vec<u8>,
}

/// Answers one inbound sync request; pass it to [`HostHandle::respond`].
/// Dropping it refuses the request. Until the answer is written (or the
/// request fails) the request counts against its peer's in-flight limit.
#[derive(Debug)]
pub struct SyncResponder {
    protocol: SyncProtocol,
    request_id: InboundRequestId,
    peer: PeerId,
    channel: ResponseChannel<Bytes>,
    admission: Option<Admission>,
    /// When the host took the request.
    received: Instant,
}

impl SyncResponder {
    /// How long ago the host took the request: an answer that can't be
    /// written before its asker's timeout ([`provisional::REQUEST_TIMEOUT`])
    /// is better refused (dropped) than sent to a stream already given up.
    pub fn age(&self) -> Duration {
        self.received.elapsed()
    }

    /// Whether the request is still open: false once its stream failed or
    /// closed, the requester gave up waiting or the connection went. An
    /// answer held back can be dropped then.
    pub fn is_open(&self) -> bool {
        self.channel.is_open()
    }
}

/// An inbound sync request.
#[derive(Debug)]
pub struct SyncRequest {
    /// The requesting peer.
    pub peer: PeerId,
    /// Which sync protocol.
    pub protocol: SyncProtocol,
    /// The request payload.
    pub request: Vec<u8>,
    /// Where the answer goes.
    pub responder: SyncResponder,
}

/// What the host reports.
#[derive(Debug)]
pub enum Event {
    /// A gossip message the validator accepted (it is forwarded too).
    Message(GossipMessage),
    /// A peer asks for data over a sync protocol.
    SyncRequest(SyncRequest),
    /// First connection to a peer.
    PeerConnected(PeerId),
    /// Last connection to a peer closed.
    PeerDisconnected(PeerId),
    /// A peer subscribed to one of our topics.
    Subscribed {
        /// The peer.
        peer: PeerId,
        /// The topic.
        topic: Topic,
    },
    /// A connected peer stopped answering: its last sync requests failed
    /// ([`HostConfig::broken_after_failures`] in a row), or one connection's
    /// pings did. The host closed its connections (or that one); dial it
    /// again, on a fresh circuit and by another address if it has one.
    PeerBroken {
        /// The peer.
        peer: PeerId,
        /// The addresses of the connections closed (the dialed address, or
        /// the address an inbound one came from): dial another first.
        addrs: Vec<Multiaddr>,
        /// What failed, in words.
        reason: String,
    },
    /// A peer fell below the graylist threshold and was blocked.
    PeerBanned {
        /// The peer.
        peer: PeerId,
        /// Its gossipsub score when blocked.
        score: f64,
    },
    /// The host listens on a new address (clearnet, memory or onion).
    ListenAddr(Multiaddr),
    /// A chain message for the engine's verdict
    /// ([`HostHandle::chain_verdict`]).
    ChainMessage(ChainMessage),
    /// A peer asks for chain data ([`HostHandle::chain_respond`]).
    ChainRequest(ChainRequest),
    /// A vote piece for the engine's verdict ([`HostHandle::vote_verdict`]).
    VotePiece(VotePiece),
    /// A peer on the release's relay list ([`HostHandle::set_racks`])
    /// subscribed to chain-block: it is a rack now
    /// ([`HostHandle::is_rack`]). Sent again when a new list names a rack
    /// already subscribed.
    Rack(PeerId),
    /// A dial to `addr` failed, and why: through Tor, from Arti's error
    /// kind ([`crate::DialFailure`]). One per address the dial tried.
    DialFailed {
        /// The peer dialed, when the dial named one.
        peer: Option<PeerId>,
        /// The address that failed.
        addr: Multiaddr,
        /// Why.
        failure: crate::DialFailure,
    },
}

/// What the host reports, on three bounded queues (see the module
/// documentation): accepted gossip, sync requests, and other events, and
/// the chain's own queues on a host that carries one. [`Events::recv`]
/// takes from whichever has something; or take the queues apart with
/// [`Events::take_chain`] and [`Events::into_parts`].
#[derive(Debug)]
pub struct Events {
    messages: mpsc::Receiver<GossipMessage>,
    requests: mpsc::Receiver<SyncRequest>,
    others: mpsc::Receiver<Event>,
    chain: Option<ChainEvents>,
}

/// The next event of the chain's queues, if there are any.
async fn chain_recv(chain: Option<&mut ChainEvents>) -> Option<Event> {
    match chain {
        Some(c) => c.recv().await,
        None => None,
    }
}

impl Events {
    /// The next event from any queue; `None` once the host has stopped and
    /// every queue is drained.
    pub async fn recv(&mut self) -> Option<Event> {
        tokio::select! {
            Some(m) = self.messages.recv() => Some(Event::Message(m)),
            Some(r) = self.requests.recv() => Some(Event::SyncRequest(r)),
            Some(e) = chain_recv(self.chain.as_mut()) => Some(e),
            Some(e) = self.others.recv() => Some(e),
            else => None,
        }
    }

    /// The next event already queued, without waiting.
    pub fn try_recv(&mut self) -> Result<Event, TryRecvError> {
        let m = match self.messages.try_recv() {
            Ok(m) => return Ok(Event::Message(m)),
            Err(e) => e,
        };
        let r = match self.requests.try_recv() {
            Ok(r) => return Ok(Event::SyncRequest(r)),
            Err(e) => e,
        };
        let c = match self.chain.as_mut().map(ChainEvents::try_recv) {
            Some(Ok(e)) => return Ok(e),
            Some(Err(e)) => e,
            None => TryRecvError::Disconnected,
        };
        match self.others.try_recv() {
            Ok(e) => Ok(e),
            Err(TryRecvError::Disconnected) if [m, r, c].iter().all(|e| *e == TryRecvError::Disconnected) => {
                Err(TryRecvError::Disconnected)
            }
            Err(_) => Err(TryRecvError::Empty),
        }
    }

    /// The chain's queues, taken out: [`Events::recv`] no longer reads
    /// them. `None` on a host that carries no chain, or once taken.
    pub fn take_chain(&mut self) -> Option<ChainEvents> {
        self.chain.take()
    }

    /// The three queues: accepted gossip, sync requests, other events.
    /// Keep the gossip queue: once it is dropped nothing can be delivered,
    /// so the host accepts, and forwards, no message. The chain's queues
    /// are dropped unless [`Events::take_chain`] took them first.
    pub fn into_parts(self) -> (mpsc::Receiver<GossipMessage>, mpsc::Receiver<SyncRequest>, mpsc::Receiver<Event>) {
        (self.messages, self.requests, self.others)
    }
}

type Reply<T> = oneshot::Sender<Result<T, HostError>>;

enum Command {
    Publish {
        topic: Topic,
        data: Vec<u8>,
        reply: Reply<MessageId>,
    },
    Request {
        peer: PeerId,
        protocol: SyncProtocol,
        data: Vec<u8>,
        reply: Reply<Vec<u8>>,
    },
    Respond {
        responder: SyncResponder,
        data: Bytes,
        written: Option<oneshot::Sender<()>>,
        reply: Reply<()>,
    },
    Dial {
        addr: Multiaddr,
        reply: Reply<()>,
    },
    DialPeer {
        peer: PeerId,
        addrs: Vec<Multiaddr>,
        reply: Reply<bool>,
    },
    DialTracked {
        peer: PeerId,
        addrs: Vec<Multiaddr>,
        reply: Reply<Option<oneshot::Receiver<DialOutcome>>>,
    },
    DialTrackedConn {
        peer: PeerId,
        addrs: Vec<Multiaddr>,
        reply: Reply<Option<(ConnectionId, oneshot::Receiver<DialOutcome>)>>,
    },
    CloseConnection {
        conn: ConnectionId,
        reply: Reply<bool>,
    },
    ListenOn {
        addr: Multiaddr,
        reply: Reply<()>,
    },
    ConnectedPeers {
        reply: Reply<Vec<PeerId>>,
    },
    Disconnect {
        peer: PeerId,
        reply: Reply<()>,
    },
    LetGo {
        peer: PeerId,
        reply: Reply<()>,
    },
    TakeBack {
        peer: PeerId,
        reply: Reply<()>,
    },
    CanDial {
        addr: Multiaddr,
        reply: Reply<()>,
    },
    PeerAgents {
        reply: Reply<Vec<(PeerId, String)>>,
    },
    PeerScore {
        peer: PeerId,
        reply: Reply<Option<f64>>,
    },
    PeerStats {
        peer: PeerId,
        reply: Reply<Option<PeerStats>>,
    },
    MeshPeers {
        topic: Topic,
        reply: Reply<Vec<PeerId>>,
    },
    DirectPeers {
        topic: Topic,
        reply: Reply<Vec<PeerId>>,
    },
    ListenAddrs {
        reply: Reply<Vec<Multiaddr>>,
    },
    ExternalAddrs {
        reply: Reply<Vec<Multiaddr>>,
    },
    RoutingAddrs {
        peer: PeerId,
        reply: Reply<Vec<Multiaddr>>,
    },
    PeerAddrs {
        peer: PeerId,
        reply: Reply<Vec<Multiaddr>>,
    },
    ChainPublish {
        topic: ChainTopic,
        data: Vec<u8>,
        reply: Reply<MessageId>,
    },
    ChainVerdict {
        id: MessageId,
        verdict: Validation,
        reply: Reply<bool>,
    },
    ChainMeshPeers {
        topic: ChainTopic,
        reply: Reply<Vec<PeerId>>,
    },
    ChainStats {
        peer: PeerId,
        reply: Reply<Option<PeerStats>>,
    },
    ChainPeerScore {
        peer: PeerId,
        reply: Reply<Option<f64>>,
    },
    ChainRequest {
        peer: PeerId,
        protocol: ChainProtocol,
        data: Vec<u8>,
        reply: Reply<Vec<u8>>,
    },
    ChainRespond {
        responder: ChainResponder,
        data: Bytes,
        reply: Reply<()>,
    },
    ChainPenalize {
        peer: PeerId,
        reply: Reply<()>,
    },
    ChainPeers {
        reply: Reply<Vec<crate::chain::ChainPeer>>,
    },
    ChainSetRacks {
        racks: Vec<Multiaddr>,
        reply: Reply<()>,
    },
    ChainIsRack {
        peer: PeerId,
        reply: Reply<bool>,
    },
    ChainSetKeptRacks {
        slots: [Option<PeerId>; crate::chain::KEPT_SLOTS],
        reply: Reply<()>,
    },
    ChainSightings {
        reply: Reply<crate::chain::ChainSightings>,
    },
    ChainKeepRack {
        peer: PeerId,
        reply: Reply<crate::chain::KeepAnswer>,
    },
    ChainUnkeepRack {
        peer: PeerId,
        reply: Reply<()>,
    },
    ChainKeptHomes {
        reply: Reply<usize>,
    },
    ChainHomeBlockStats {
        peer: PeerId,
        reply: Reply<Option<crate::chain::HomeBlockStats>>,
    },
    Vote(VoteCommand),
    Shutdown,
}

/// A cloneable handle to a running host. The host stops when every handle
/// is dropped or [`HostHandle::shutdown`] is called.
#[derive(Clone, Debug)]
pub struct HostHandle {
    local_peer_id: PeerId,
    commands: mpsc::Sender<Command>,
    peers: watch::Receiver<PeerView>,
    votes: watch::Receiver<Option<Instant>>,
    delay: watch::Receiver<crate::probe::DelayView>,
    gossip: watch::Receiver<GossipHealth>,
    closes: watch::Receiver<crate::closes::ConnectionCloses>,
    noted: Arc<Noted>,
    provider_stats: Arc<Mutex<ProviderRecordStats>>,
}

/// Gossip's health on this host, for the node's status
/// ([`HostHandle::gossip_health`]): each count since the host started,
/// with the unix second it last grew.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GossipHealth {
    /// Connections whose gossipsub handler reached its stream-attempt cap
    /// on its inbound side, each closed so that a redial starts afresh.
    pub disabled_inbound: u64,
    /// The same on the outbound side.
    pub disabled_outbound: u64,
    /// When one last did.
    pub last_disabled: Option<u64>,
    /// Inbound gossipsub streams dropped because an RPC on one was over a
    /// decode limit: its frame ([`provisional::MAX_TRANSMIT_SIZE`]), its
    /// publish count, or its control bytes
    /// ([`provisional::MAX_CONTROL_BYTES_RECEIVED`]). The sender's next
    /// write fails, and it opens another stream.
    pub decode_limit_errors: u64,
    /// When one last was.
    pub last_decode_limit_error: Option<u64>,
    /// Inbound gossipsub streams dropped for another read error: an RPC
    /// that isn't protobuf, or the stream failing under it. Not the
    /// remote's end of the stream.
    pub other_read_errors: u64,
    /// When one last was.
    pub last_other_read_error: Option<u64>,
    /// Peers whose connection refused gossipsub (an older peer's handler
    /// at its cap answers so too).
    pub not_supported: u64,
    /// When one last did.
    pub last_not_supported: Option<u64>,
    /// Connections closed because their peer refused gossipsub while its
    /// identify listed it, at most one a peer in
    /// [`provisional::GOSSIP_REFUSAL_CLOSE_EVERY`].
    pub refusal_closes: u64,
    /// When one last was.
    pub last_refusal_close: Option<u64>,
    /// Messages to peers dropped because their gossip queue was full, or
    /// because a publish waited in it past gossipsub's 5 s publish timeout
    /// (gossipsub reports both as one count).
    pub queue_full_drops: u64,
    /// When one last was.
    pub last_queue_full: Option<u64>,
}

/// The peers whose event was logged, and when: one line a peer in `every`
/// at most.
struct LogEvery {
    every: Duration,
    at: HashMap<PeerId, Instant>,
}

impl LogEvery {
    fn new(every: Duration) -> Self {
        Self { every, at: HashMap::new() }
    }

    /// Whether to log `peer`'s event now: not within `every` of the last
    /// line for it. Noted if so.
    fn due(&mut self, peer: PeerId, now: Instant) -> bool {
        if self.at.get(&peer).is_some_and(|t| now.saturating_duration_since(*t) < self.every) {
            return false;
        }
        self.at.insert(peer, now);
        true
    }

    /// Forgets the peers last logged `every` ago or more.
    fn prune(&mut self, now: Instant) {
        let every = self.every;
        self.at.retain(|_, t| now.saturating_duration_since(*t) < every);
    }
}

/// The unix second now.
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// A backoff's length from its base and a draw `u` in [0, 1]: uniform over
/// the base less a quarter to the base and a quarter (90 to 150 s at 2
/// minutes), so the askers a slow peer refused together ask again apart.
pub fn backoff_of(base: Duration, u: f64) -> Duration {
    base.mul_f64(0.75 + 0.5 * u.clamp(0.0, 1.0))
}

/// The draws behind [`backoff_of`], uniform in [0, 1)
/// ([`HostConfig::backoff_draw`]): the system's random numbers by default.
#[derive(Clone)]
pub struct BackoffDraw(pub Arc<dyn Fn() -> f64 + Send + Sync>);

impl Default for BackoffDraw {
    /// The system's: a hash of a counter under std's randomly keyed
    /// hasher (its keys from the OS's random numbers), enough for a jitter.
    fn default() -> Self {
        BackoffDraw(Arc::new(|| {
            use std::hash::{BuildHasher, Hasher};
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_u64(N.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
            (h.finish() >> 11) as f64 / (1u64 << 53) as f64
        }))
    }
}

impl fmt::Debug for BackoffDraw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackoffDraw")
    }
}

/// Whether a request on `conn` to `peer` rode Tor, from the host's side
/// (`all_tor`: every connection of a Tor host does): an onion address's
/// connection does; with the connection gone, any of the peer's onion
/// ones.
fn rides_tor(
    all_tor: bool,
    connections: &HashMap<ConnectionId, (PeerId, Multiaddr)>,
    conn: ConnectionId,
    peer: &PeerId,
) -> bool {
    if all_tor {
        return true;
    }
    match connections.get(&conn) {
        Some((_, addr)) => is_onion(addr),
        None => connections.values().any(|(p, a)| p == peer && is_onion(a)),
    }
}

/// Whether a failed sync request backs its protocol off for the peer
/// rather than counting toward a broken peer: over Tor (`tor`, the
/// request's own connection), a timeout, a closed connection, or an I/O
/// error but malformed data (an end of file, a refusal, a reset). Not a
/// protocol the peer doesn't speak, nor bytes that break the codec: those
/// are violations and still count.
fn backs_off(tor: bool, error: &request_response::OutboundFailure) -> bool {
    use request_response::OutboundFailure as F;
    tor && match error {
        F::Timeout | F::ConnectionClosed => true,
        F::Io(e) => !matches!(e.kind(), std::io::ErrorKind::InvalidData | std::io::ErrorKind::InvalidInput),
        F::UnsupportedProtocols | F::DialFailure => false,
    }
}

/// The peer and protocol pairs backed off ([`HostError::Backoff`]), each
/// until when: at most `kept`, the one ending soonest dropped past it, and
/// those over pruned on each start and each sweep.
#[derive(Debug)]
struct Backoffs {
    until: HashMap<(PeerId, SyncProtocol), Instant>,
    /// The backoffs in a row of each pair, no answer between.
    runs: HashMap<(PeerId, SyncProtocol), u32>,
    kept: usize,
}

impl Backoffs {
    fn new(kept: usize) -> Self {
        Backoffs { until: HashMap::new(), runs: HashMap::new(), kept: kept.max(1) }
    }

    /// One more backoff in `key`'s run: true when the run reaches `to`
    /// (one failure toward a broken peer), and it starts again. Past the
    /// cap the shortest run goes.
    fn run_up(&mut self, key: (PeerId, SyncProtocol), to: u32) -> bool {
        let n = self.runs.entry(key).or_default();
        *n += 1;
        let reached = *n >= to.max(1);
        if reached {
            self.runs.remove(&key);
        }
        while self.runs.len() > self.kept {
            let Some(least) = self.runs.iter().min_by_key(|(_, n)| **n).map(|(k, _)| *k) else { break };
            self.runs.remove(&least);
        }
        reached
    }

    /// An answer of `key`'s protocol from its peer: its run starts again.
    fn answered(&mut self, key: &(PeerId, SyncProtocol)) {
        self.runs.remove(key);
    }

    /// `key` backed off until `until`.
    fn start(&mut self, key: (PeerId, SyncProtocol), until: Instant, now: Instant) {
        self.prune(now);
        self.until.insert(key, until);
        while self.until.len() > self.kept {
            let Some(soonest) = self.until.iter().min_by_key(|(_, u)| **u).map(|(k, _)| *k) else { break };
            self.until.remove(&soonest);
        }
    }

    /// How long `key` is backed off for at `now`, if it is.
    fn left(&self, key: &(PeerId, SyncProtocol), now: Instant) -> Option<Duration> {
        self.until.get(key).map(|u| u.saturating_duration_since(now)).filter(|l| !l.is_zero())
    }

    fn prune(&mut self, now: Instant) {
        self.until.retain(|_, u| *u > now);
    }
}

/// Lower-ranked bytes the host's users sent through it
/// ([`HostHandle::note_lower_ranked`]), until the host reads them: when
/// they last went to each peer, and their bytes in all.
#[derive(Debug, Default)]
struct Noted {
    peers: Mutex<HashMap<PeerId, Instant>>,
    bytes: std::sync::atomic::AtomicU64,
    /// Their wire bytes: over Tor each send's whole cells
    /// (`transport::cells_of`), else its bytes.
    wire: std::sync::atomic::AtomicU64,
    /// The wire bytes the host counts with them itself: its `/peers`
    /// answers', their streams with them, and the streams of the answers
    /// of [`HostConfig::lower_ranked_answers`].
    answered: std::sync::atomic::AtomicU64,
    /// The host's transport counts cells (over Tor).
    cells: bool,
    /// Test only ([`HostConfig::answer_streams`] false): no answer's
    /// stream counted.
    data_only: bool,
}

impl Noted {
    /// What `bytes` of a send cost on the host's wire.
    fn wire_of(&self, bytes: u64) -> u64 {
        if self.cells {
            crate::transport::cells_of(bytes)
        } else {
            bytes
        }
    }

    /// The lower-ranked wire bytes counted so far: the noted sends' and the
    /// host's own answers'.
    fn lower_wire(&self) -> u64 {
        self.wire.load(std::sync::atomic::Ordering::Relaxed) + self.answered.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// What an answer's stream costs on the host's wire beside its data:
    /// over Tor [`ANSWER_STREAM_CELLS`] whole cells, else nothing counted.
    fn stream_wire(&self) -> u64 {
        if self.cells && !self.data_only {
            ANSWER_STREAM_CELLS * crate::transport::CELL as u64
        } else {
            0
        }
    }

    /// What an answer of `len` bytes costs on the host's wire, its stream
    /// with it: written whole, or in pieces of `piece` bytes, each its own
    /// write and flush ([`crate::codec::AnswerPace`]).
    fn answer_wire(&self, len: u64, piece: Option<usize>) -> u64 {
        let data = match piece.map(|p| p.max(1) as u64) {
            Some(p) if self.cells => (len / p) * self.wire_of(p) + self.wire_of(len % p),
            _ => self.wire_of(len),
        };
        data + self.stream_wire()
    }
}

/// What an answer's stream costs over Tor beside its data, in whole cells:
/// four frames flushed apart, each a cell (Arti sends every flush as one,
/// tor-proto `client/stream/data.rs` `flush_buf`; yamux 0.14 flushes its
/// socket after each frame, `connection.rs`):
/// - multistream-select's header and its echo of the protocol, which the
///   listener flushes one at a time before the request is read
///   (multistream-select 0.14 `listener_select.rs`, `SendHeader` and
///   `SendMessage`, each then `Flush`);
/// - the answer's 4-byte length, its own write ([`crate::codec`],
///   `write_frame`), so its own yamux frame;
/// - the stream's close, yamux's FIN.
///
/// Measured on the memory Arti uplink (`tests/tor_probe_host.rs`,
/// `an_answers_stream_costs_four_cells_over_tor`), so a libp2p upgrade
/// that frames answers otherwise fails there.
///
/// Counted at handover, when [`HostHandle::respond`] hands the answer to
/// its stream: a paced answer whose stream fails part-way has counted
/// pieces that never go, at most one answer a failure, which reads the
/// other bytes low and errs high. A refused or dropped stream's own cells
/// (the echo, the reset) land in the other bytes, which errs safe.
pub const ANSWER_STREAM_CELLS: u64 = 4;

/// The connected peers as the host's [`PeerTable`] says
/// ([`HostHandle::peers`]).
pub type PeerView = Arc<peer_table::View<PeerId>>;

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Command")
    }
}

impl HostHandle {
    /// The host's peer ID.
    pub fn local_peer_id(&self) -> PeerId {
        self.local_peer_id
    }

    async fn call<T>(&self, make: impl FnOnce(Reply<T>) -> Command) -> Result<T, HostError> {
        let (tx, rx) = oneshot::channel();
        self.commands.send(make(tx)).await.map_err(|_| HostError::Stopped)?;
        rx.await.map_err(|_| HostError::Stopped)?
    }

    /// Publish `data` on `topic`. The caller has signed and encoded it; the
    /// host only checks the topic's size limit.
    pub async fn publish(&self, topic: Topic, data: Vec<u8>) -> Result<MessageId, HostError> {
        self.call(|reply| Command::Publish { topic, data, reply }).await
    }

    /// Send a sync request to `peer` and wait for its answer. A peer not
    /// connected is dialed first, except for `/peers`
    /// ([`SyncProtocol::connected_only`]): that request then fails at once
    /// ([`RequestFailure::Dropped`]), with no dial.
    pub async fn request(&self, peer: PeerId, protocol: SyncProtocol, data: Vec<u8>) -> Result<Vec<u8>, HostError> {
        self.call(|reply| Command::Request { peer, protocol, data, reply }).await
    }

    /// Answer an inbound sync request. The answer stays in memory until it is
    /// written, charged to the peer's answer budget and the host's; over
    /// either, the request is refused ([`HostError::Respond`]). Answer many
    /// requests for one large object with clones of one [`Bytes`]: it is
    /// held, and counted, once.
    pub async fn respond(&self, responder: SyncResponder, data: impl Into<Bytes>) -> Result<(), HostError> {
        let data = data.into();
        self.call(|reply| Command::Respond { responder, data, written: None, reply }).await
    }

    /// [`HostHandle::respond`], and what ends once the answer is written to
    /// its stream or never will be (the stream failed, the host stopped):
    /// await it to know the answer has left the host's hands. Written means
    /// handed to the connection's multiplexer, not yet sent on the wire.
    pub async fn respond_written(
        &self,
        responder: SyncResponder,
        data: impl Into<Bytes>,
    ) -> Result<impl std::future::Future<Output = ()>, HostError> {
        let data = data.into();
        let (tx, rx) = oneshot::channel();
        self.call(|reply| Command::Respond { responder, data, written: Some(tx), reply }).await?;
        Ok(async move {
            let _ = rx.await;
        })
    }

    /// When this host last handed a daily vote ([`Topic::Votes`]) to
    /// gossipsub to send: a vote it published, or one it accepted, which
    /// gossipsub forwards (late forwards included). A watch: the latest is
    /// always there. Lower-ranked traffic waits behind it (node-net holds
    /// `/peers` answers for a second after each).
    pub fn daily_votes_sent(&self) -> watch::Receiver<Option<Instant>> {
        self.votes.clone()
    }

    /// The queueing delay this host's uplink holds a byte for, as the delay
    /// probe reads it ([`crate::probe`]): one host's own, never another's.
    /// Over Tor it carries the host's ceiling too, each lower-ranked
    /// budget's cap ([`crate::probe::DelayView::caps`]): the chain's for
    /// `ChainBudget`. A watch, updated with each reading.
    pub fn lower_ranked_delay(&self) -> watch::Receiver<crate::probe::DelayView> {
        self.delay.clone()
    }

    /// Gossip's health: connections closed at gossipsub's stream-attempt
    /// cap, gossip streams dropped for read errors, peers refusing
    /// gossipsub, messages dropped at full queues. A watch, updated at each
    /// change.
    pub fn gossip_health(&self) -> watch::Receiver<GossipHealth> {
        self.gossip.clone()
    }

    /// What became of the provider records peers sent this host: kept,
    /// renewed, replaced, evicted, expired, refused
    /// ([`HostConfig::kad_provider_keys`]). All zero on a host that keeps
    /// none.
    pub fn provider_records(&self) -> ProviderRecordStats {
        *providers::lock(&self.provider_stats)
    }

    /// The host's closed connections by cause ([`crate::closes`]): closed
    /// here, by the peer or its path, an I/O error, idle. A watch, updated
    /// at each close.
    pub fn connection_closes(&self) -> watch::Receiver<crate::closes::ConnectionCloses> {
        self.closes.clone()
    }

    /// Test only: the lower-ranked wire bytes the host has counted so far
    /// (over Tor in whole cells): the sends told with
    /// [`HostHandle::note_lower_ranked`], its `/peers` answers and the
    /// streams of the answers of [`HostConfig::lower_ranked_answers`].
    #[doc(hidden)]
    pub fn lower_ranked_wire(&self) -> u64 {
        self.noted.lower_wire()
    }

    /// Tells the host that `bytes` lower-ranked bytes (the chain's: its
    /// publishes, forwards and answers) were just handed to it for `peer`.
    /// The host counts its own `/peers` answers, and the streams of the
    /// answers of [`HostConfig::lower_ranked_answers`]; the chain calls this
    /// for each of its sends, an answer's piece by piece. The delay probe then runs while they flow, a probe
    /// reading counts as queueing only if such bytes went before it, and
    /// the ceiling tells them from the host's other bytes. Never blocks.
    pub fn note_lower_ranked(&self, peer: PeerId, bytes: usize) {
        self.noted.peers.lock().unwrap_or_else(|e| e.into_inner()).insert(peer, Instant::now());
        self.noted.bytes.fetch_add(bytes as u64, std::sync::atomic::Ordering::Relaxed);
        self.noted.wire.fetch_add(self.noted.wire_of(bytes as u64), std::sync::atomic::Ordering::Relaxed);
    }

    /// Dial an address (with `/p2p/<id>` to check the peer's identity). In
    /// sentry-only mode the address must name an allowed peer; in the relay
    /// fallback a peer other than a relay is dialed through the relays.
    pub async fn dial(&self, addr: Multiaddr) -> Result<(), HostError> {
        self.call(|reply| Command::Dial { addr, reply }).await
    }

    /// Dial `peer` at `addrs` unless it is connected already (`Ok(false)`
    /// then), each address under the same policy as [`HostHandle::dial`]'s.
    /// A dial already under way does not stop another: over Tor each dial
    /// is a fresh attempt on circuits of its own, and one stalled in an
    /// onion service's introduction or rendezvous can take minutes to fail.
    pub async fn dial_peer(&self, peer: PeerId, addrs: Vec<Multiaddr>) -> Result<bool, HostError> {
        self.call(|reply| Command::DialPeer { peer, addrs, reply }).await
    }

    /// Listen on another address. Refused at home, which listens on no
    /// address but its onion service (VA19).
    pub async fn listen_on(&self, addr: Multiaddr) -> Result<(), HostError> {
        self.call(|reply| Command::ListenOn { addr, reply }).await
    }

    /// The connected peers, from the host's table of connections: the
    /// peers with a connection identified on this network. A watch: the
    /// latest view is always there, however late it is read, so nothing is
    /// lost when its reader falls behind ([`crate::sm::peer_table`]).
    pub fn peers(&self) -> watch::Receiver<PeerView> {
        self.peers.clone()
    }

    /// Dial `peer` at `addrs`, each address under the same policy as
    /// [`HostHandle::dial`]'s, whatever connections it has (one closing,
    /// one not identified yet): the caller decides when to dial and keeps
    /// its own dials from piling up. The receiver gets how the dial ended:
    /// identified, closed before identify (refused at the other end),
    /// another network, or failed and why. The host closes a connection
    /// that has not identified within a minute, so every dial ends.
    /// Always `Some` today: `None` would be a dial libp2p declined.
    pub async fn dial_tracked(
        &self,
        peer: PeerId,
        addrs: Vec<Multiaddr>,
    ) -> Result<Option<oneshot::Receiver<DialOutcome>>, HostError> {
        self.call(|reply| Command::DialTracked { peer, addrs, reply }).await
    }

    /// [`HostHandle::dial_tracked`], with the ID of the connection the dial
    /// opens, so that the caller can close that one connection
    /// ([`HostHandle::close_connection`]) and leave the peer's others: a
    /// node-net address book's feeler, which dials a peer that may be
    /// connected already.
    pub async fn dial_tracked_conn(
        &self,
        peer: PeerId,
        addrs: Vec<Multiaddr>,
    ) -> Result<Option<(ConnectionId, oneshot::Receiver<DialOutcome>)>, HostError> {
        self.call(|reply| Command::DialTrackedConn { peer, addrs, reply }).await
    }

    /// Closes the one connection `conn` and no other of its peer: `false`
    /// if it is not open. Its peer stays up in [`HostHandle::peers`] while
    /// another connection of it is.
    pub async fn close_connection(&self, conn: ConnectionId) -> Result<bool, HostError> {
        self.call(|reply| Command::CloseConnection { conn, reply }).await
    }

    /// Whether this host would dial `addr` (its mode and route allow it),
    /// without dialing it.
    pub async fn can_dial(&self, addr: Multiaddr) -> Result<(), HostError> {
        self.call(|reply| Command::CanDial { addr, reply }).await
    }

    /// Closes every connection of `peer`: it is down in [`HostHandle::peers`]
    /// at once, and a dial of it still under way ends as failed, not
    /// refused.
    pub async fn disconnect(&self, peer: PeerId) -> Result<(), HostError> {
        self.call(|reply| Command::Disconnect { peer, reply }).await
    }

    /// Lets `peer` go (0.31.1): closes its connections, as
    /// [`HostHandle::disconnect`] does, and dials it no more until
    /// [`HostHandle::take_back`]. Every dial of it is refused, Kademlia's
    /// included, and Kademlia drops it from its table and doesn't learn it
    /// again; its own connections in are taken as before. A home's address
    /// book lets go of the start relays it doesn't keep (node-net): the
    /// onion host's Kademlia dialed one again, and the home held three.
    pub async fn let_go(&self, peer: PeerId) -> Result<(), HostError> {
        self.call(|reply| Command::LetGo { peer, reply }).await
    }

    /// Dials `peer` again after [`HostHandle::let_go`], and Kademlia learns
    /// it again from its identify.
    pub async fn take_back(&self, peer: PeerId) -> Result<(), HostError> {
        self.call(|reply| Command::TakeBack { peer, reply }).await
    }

    /// Peers with an open connection.
    pub async fn connected_peers(&self) -> Result<Vec<PeerId>, HostError> {
        self.call(|reply| Command::ConnectedPeers { reply }).await
    }

    /// What each connected peer named itself in identify (its agent
    /// string, [`protocols::sanitized_agent`]), for counting peers by
    /// release ([`protocols::agent_release`]). A peer that has not identified
    /// yet is not listed. Self-reported and unsigned: nothing may decide on
    /// it.
    pub async fn peer_agents(&self) -> Result<Vec<(PeerId, String)>, HostError> {
        self.call(|reply| Command::PeerAgents { reply }).await
    }

    /// A peer's gossipsub score, if the host has one.
    pub async fn peer_score(&self, peer: PeerId) -> Result<Option<f64>, HostError> {
        self.call(|reply| Command::PeerScore { peer, reply }).await
    }

    /// What validation and the limits made of a peer's messages and
    /// requests.
    pub async fn peer_stats(&self, peer: PeerId) -> Result<Option<PeerStats>, HostError> {
        self.call(|reply| Command::PeerStats { peer, reply }).await
    }

    /// The peers in our mesh for `topic`.
    pub async fn mesh_peers(&self, topic: Topic) -> Result<Vec<PeerId>, HostError> {
        self.call(|reply| Command::MeshPeers { topic, reply }).await
    }

    /// The direct peers ([`HostConfig::direct_peers`]) connected and
    /// subscribed to `topic`: gossipsub sends them every message on it, as
    /// to the mesh, and they are never in the mesh.
    pub async fn direct_peers(&self, topic: Topic) -> Result<Vec<PeerId>, HostError> {
        self.call(|reply| Command::DirectPeers { topic, reply }).await
    }

    /// Addresses the host listens on.
    pub async fn listen_addrs(&self) -> Result<Vec<Multiaddr>, HostError> {
        self.call(|reply| Command::ListenAddrs { reply }).await
    }

    /// Addresses the host announces to peers (identify sends these).
    pub async fn external_addrs(&self) -> Result<Vec<Multiaddr>, HostError> {
        self.call(|reply| Command::ExternalAddrs { reply }).await
    }

    /// The addresses Kademlia's routing table holds for `peer` (empty if
    /// none, or if Kademlia is off).
    pub async fn routing_addrs(&self, peer: PeerId) -> Result<Vec<Multiaddr>, HostError> {
        self.call(|reply| Command::RoutingAddrs { peer, reply }).await
    }

    /// The remote addresses of `peer`'s open connections, each once (empty
    /// if none is open): where it was reached, or where its connection came
    /// from. A dialed address keeps its `/p2p/<id>`.
    pub async fn peer_addrs(&self, peer: PeerId) -> Result<Vec<Multiaddr>, HostError> {
        self.call(|reply| Command::PeerAddrs { peer, reply }).await
    }

    /// Publish this node's own chain message on `topic`: a Block v1, a list
    /// of pool items ([`crate::chain::encode_list`]), or one of its TDH
    /// attestations. The host checks the topic's cap, the list's frame and
    /// the attestation's shape ([`crate::chain::check_attest`]). With no
    /// peer on the topic the publish fails
    /// ([`HostError::is_publish_without_peers`]), and the same bytes may be
    /// published again later. Bytes this host published, or accepted,
    /// within [`provisional::VERDICT_TIME`] are refused as a duplicate
    /// ([`HostError::is_duplicate_publish`]): a peer that holds
    /// them would not take them again. On a host that pads its own blocks
    /// ([`crate::ChainConfig::pad_own_blocks`]) a block is held for its
    /// slot's padded block message instead, and this returns once the
    /// message took it to a peer, or with an error when it went nowhere
    /// (`host/chain_home_block.rs`).
    pub async fn publish_chain(&self, topic: ChainTopic, data: Vec<u8>) -> Result<MessageId, HostError> {
        self.call(|reply| Command::ChainPublish { topic, data, reply }).await
    }

    /// The engine's verdict on the chain message `id`, which this host
    /// delivered ([`Event::ChainMessage`]). Accept forwards it, Reject costs
    /// its relayer score, Ignore does neither. `Ok(true)` if the message
    /// still waited for it; `Ok(false)` if its verdict time was up (it
    /// counted as Ignore; a Reject still charges its relayer) or the host
    /// never delivered it.
    ///
    /// The contract for the engine:
    /// - Reject only what is invalid in every state: a bad encoding, a bad
    ///   signature, another network. What depends on state (a nonce passed,
    ///   an unknown parent), and what this release cannot read (a newer
    ///   schema or operation), is Ignore.
    /// - Accept a valid message the engine already holds, its own included:
    ///   a message this node published on one host is Accept on every other
    ///   host that delivers it. Gossipsub's caches keep a host from sending
    ///   it twice. A host that held back the node's own blocks and lists
    ///   would show its peers whose they are, and so link a home's onion
    ///   host to its validator. Judge the node's own messages as soon as
    ///   anyone's, no sooner. A list that only wraps again items held from
    ///   other lists may be Ignore, as for anyone's.
    /// - A verdict counts on this host only: send it to every host that
    ///   delivered the ID.
    /// - Skip a message past its `due`: it has counted as Ignore already.
    pub async fn chain_verdict(&self, id: MessageId, verdict: Validation) -> Result<bool, HostError> {
        self.call(|reply| Command::ChainVerdict { id, verdict, reply }).await
    }

    /// The peers in this host's mesh for the chain topic `topic`.
    pub async fn chain_mesh_peers(&self, topic: ChainTopic) -> Result<Vec<PeerId>, HostError> {
        self.call(|reply| Command::ChainMeshPeers { topic, reply }).await
    }

    /// The release's relay list in force (P53 8.5 and 8.7), from node-net:
    /// each relay's address, ending in `/p2p/<peer id>`. A peer on it that
    /// subscribes to chain-block is a rack ([`Self::is_rack`]), and
    /// [`Event::Rack`] says so. This host is a rack when its own peer ID is
    /// on the list. Then, on chain-block, the other racks are its direct
    /// peers. A block it gets from a peer that is no rack goes to every
    /// other rack first, and one from a rack to none of them. Its own block
    /// goes to every other rack too. On a block's first copy an IDONTWANT
    /// goes to every other rack at once, but the one it came from and those
    /// that sent one for it. Racks are not in each other's mesh. At its
    /// heartbeat the rack announces blocks to every other peer, not to a
    /// sample. It keeps a connection to every other rack, dialing those not
    /// connected now and at each maintenance tick, with up to
    /// [`chain::RACK_OUTBOUND_CONNECTIONS`] outbound connections, not 32.
    /// A new list replaces the old one; an empty one leaves no rack.
    pub async fn set_racks(&self, racks: Vec<Multiaddr>) -> Result<(), HostError> {
        self.call(|reply| Command::ChainSetRacks { racks, reply }).await
    }

    /// Whether `peer` is a rack (P53 8.7): on the release's relay list
    /// ([`Self::set_racks`]) and subscribed to chain-block on this host.
    pub async fn is_rack(&self, peer: PeerId) -> Result<bool, HostError> {
        self.call(|reply| Command::ChainIsRack { peer, reply }).await
    }

    /// A home's kept racks, from node-net's kept-relay draw (P53 8.7: a
    /// home keeps two). Each delivers every block: a kept rack's
    /// announcement of a block is asked for though a request for it is out
    /// to another peer, at most one request to each kept rack, so a stall on
    /// one rack's path is covered by the other's. Every other peer keeps
    /// gossipsub's rule, one request out for a message at a time. The racks
    /// come by the peers lane's kept-rack slot, 0 and 1: ChainSighting
    /// counts by slot, and a slot whose rack changes starts its counts
    /// again ([`Self::chain_sightings`]). A new set replaces the old.
    pub async fn set_kept_racks(&self, slots: [Option<PeerId>; crate::chain::KEPT_SLOTS]) -> Result<(), HostError> {
        self.call(|reply| Command::ChainSetKeptRacks { slots, reply }).await
    }

    /// At home, ChainSighting's snapshot (`chain::sighting`): what its kept
    /// racks did with its blocks, by slot, and how often both stalled
    /// together, for P53 8.7's field check. Counts and quantiles only; the
    /// per-block times stay in this host.
    pub async fn chain_sightings(&self) -> Result<crate::chain::ChainSightings, HostError> {
        self.call(|reply| Command::ChainSightings { reply }).await
    }

    /// Tell the rack `peer` that this home keeps it (P53 8.7's keep
    /// protocol, `chain::keep`): node-net keeps each of its two kept racks
    /// after its 10-minute settle and again after a reconnect. Kept, the
    /// rack sends this home's block replies ahead of strangers' and outside
    /// its reply cap. Told full or refused, the home counts that rack as
    /// not kept: node-net draws another in its place at the loss rule's
    /// pace (at most once a minute, never the other kept rack), and the
    /// home stays on announce-and-fetch with the old one until the new one
    /// is kept. One keep open to a rack at a time and 6 an hour; past them
    /// it is refused at once, with no stream opened. A rack of an older
    /// release answers [`crate::chain::KeepAnswer::Unsupported`].
    pub async fn keep_rack(&self, peer: PeerId) -> Result<crate::chain::KeepAnswer, HostError> {
        self.call(|reply| Command::ChainKeepRack { peer, reply }).await
    }

    /// Tell the rack `peer` that this home keeps it no more: at a redraw,
    /// once the new rack is kept.
    pub async fn unkeep_rack(&self, peer: PeerId) -> Result<(), HostError> {
        self.call(|reply| Command::ChainUnkeepRack { peer, reply }).await
    }

    /// On a rack, how many homes keep it.
    pub async fn kept_homes(&self) -> Result<usize, HostError> {
        self.call(|reply| Command::ChainKeptHomes { reply }).await
    }

    /// Send a chain request to `peer` and wait for its answer. The request
    /// must be within the protocol's request cap; an answer over the
    /// protocol's answer cap, or a chain-blocks answer whose list is
    /// malformed, fails the request ([`HostError::Request`]). At most
    /// [`chain::CHAIN_REQUESTS_OPEN_PER_PEER`] chain-blocks requests,
    /// [`chain::CHAIN_STATUS_OPEN_PER_PEER`] chain-status requests and
    /// [`chain::CHAIN_TDH_OPEN_PER_PEER`] chain-tdh-lists requests are open
    /// to one peer at once; the rest wait here in order, no stream opened,
    /// until one of their protocol ends, and
    /// [`chain::CHAIN_REQUEST_TIMEOUT`] runs from when a request is sent.
    /// Past [`chain::CHAIN_REQUESTS_WAITING_PER_PEER`] of one protocol
    /// waiting for a peer, a request of that protocol fails at once. A
    /// request dropped while it waits is never sent.
    pub async fn chain_request(
        &self,
        peer: PeerId,
        protocol: ChainProtocol,
        data: Vec<u8>,
    ) -> Result<Vec<u8>, HostError> {
        self.call(|reply| Command::ChainRequest { peer, protocol, data, reply }).await
    }

    /// Answer an inbound chain request ([`Event::ChainRequest`]): within
    /// the protocol's answer cap, and for chain-blocks a list of blocks
    /// ([`crate::chain::encode_list`]). The answer stays in memory until it
    /// is written, charged to the chain's answer budgets for the peer and
    /// for the host, apart from the daily ones; over either, the request is
    /// refused ([`HostError::Respond`]).
    pub async fn chain_respond(&self, responder: ChainResponder, data: impl Into<Bytes>) -> Result<(), HostError> {
        let data = data.into();
        self.call(|reply| Command::ChainRespond { responder, data, reply }).await
    }

    /// What the chain made of `peer`: its chain messages accepted, ignored,
    /// rejected or past their time, refused by the chain's limits, and
    /// accepted but not forwarded; its chain requests refused and in
    /// flight; its chain answers refused. Apart from
    /// [`HostHandle::peer_stats`], which counts the daily path only.
    pub async fn chain_stats(&self, peer: PeerId) -> Result<Option<PeerStats>, HostError> {
        self.call(|reply| Command::ChainStats { peer, reply }).await
    }

    /// A peer's score on the chain's own gossipsub, if the host has one:
    /// apart from its daily score ([`HostHandle::peer_score`]), which
    /// nothing on the chain moves.
    pub async fn chain_peer_score(&self, peer: PeerId) -> Result<Option<f64>, HostError> {
        self.call(|reply| Command::ChainPeerScore { peer, reply }).await
    }

    /// The engine found a chain block `peer` relayed invalid after it gave
    /// the copy its verdict (Accept before execution, so the network
    /// forwards first): the peer is charged as for a Reject that came past
    /// its time, on the chain's score alone.
    pub async fn chain_penalize(&self, peer: PeerId) -> Result<(), HostError> {
        self.call(|reply| Command::ChainPenalize { peer, reply }).await
    }

    /// The peers the chain's gossip has a connection to, each with whether
    /// this host dialed it and whether it listens on a clearnet address,
    /// in peer order. NoChain on a host without the chain.
    pub async fn chain_peers(&self) -> Result<Vec<crate::chain::ChainPeer>, HostError> {
        self.call(|reply| Command::ChainPeers { reply }).await
    }

    /// The vote protocol's values from the rule schedule in force, and the
    /// slot clock ([`VoteSchedule`]); set again when an entry changes one.
    /// Until it is set the host sends no vote piece and takes none.
    pub async fn set_vote_schedule(&self, schedule: VoteSchedule) -> Result<(), HostError> {
        self.call(|reply| Command::Vote(VoteCommand::Schedule { schedule, reply })).await
    }

    /// Send this node's own vote piece, a CE `CommitteeAggregate`, at its
    /// slot's vote deadline, or at once past it: padded to its session
    /// peers on a home's session host, as it is to the chain-block mesh,
    /// the connected racks and the direct peers on any other host
    /// (`host/chain_votes.rs`). One piece a committee.
    pub async fn publish_vote_piece(&self, piece: Vec<u8>) -> Result<(), HostError> {
        self.call(|reply| Command::Vote(VoteCommand::Publish { piece, reply })).await
    }

    /// The engine's verdict on the vote piece `ticket`
    /// ([`Event::VotePiece`]), and on an Accept what to forward: `true` if
    /// the piece still waited for it, `false` if its time was up. A sum
    /// must be of the piece's vote message and committee.
    pub async fn vote_verdict(
        &self,
        ticket: VoteTicket,
        verdict: Validation,
        forward: VoteForward,
    ) -> Result<bool, HostError> {
        self.call(|reply| Command::Vote(VoteCommand::Verdict { ticket, verdict, forward, reply })).await
    }

    /// What the vote protocol did with `peer`'s frames, and sent it.
    pub async fn vote_stats(&self, peer: PeerId) -> Result<Option<VoteStats>, HostError> {
        self.call(|reply| Command::Vote(VoteCommand::Stats { peer, reply })).await
    }

    /// What the padded block message (`chain/home_block.rs`) did with
    /// `peer`'s frames, and sent it.
    pub async fn home_block_stats(&self, peer: PeerId) -> Result<Option<crate::chain::HomeBlockStats>, HostError> {
        self.call(|reply| Command::ChainHomeBlockStats { peer, reply }).await
    }

    /// Stop the host.
    pub async fn shutdown(&self) {
        let _ = self.commands.send(Command::Shutdown).await;
    }
}

/// Where the host may dial (section 8.1's modes).
#[derive(Clone, Debug, Default)]
struct DialPolicy {
    /// Sentry-only mode: the only peers it may connect to.
    allowed: Option<HashSet<PeerId>>,
    /// Relay fallback: the relays, the only clearnet destinations.
    relays: Vec<Multiaddr>,
}

/// One dial the policy allows: the dial itself, and the peer and addresses
/// to seed Kademlia with.
struct Route {
    opts: DialOpts,
    peer: Option<PeerId>,
    addrs: Vec<Multiaddr>,
}

impl DialPolicy {
    fn route(&self, addr: Multiaddr) -> Result<Route, HostError> {
        let peer = peer_of(&addr);
        if let Some(allowed) = &self.allowed {
            if !peer.is_some_and(|p| allowed.contains(&p)) {
                return Err(HostError::Dial(format!("sentry-only mode: {addr} is not an allowed peer")));
            }
        }
        if !self.relays.is_empty() && !transport::is_circuit(&addr) && !transport::is_relay_address(&addr, &self.relays)
        {
            let Some(peer) = peer else {
                return Err(HostError::Dial(format!("relay fallback: {addr} names no peer to reach through a relay")));
            };
            let addrs = transport::circuits_to(peer, &self.relays);
            let opts = DialOpts::peer_id(peer).addresses(addrs.clone()).condition(PeerCondition::Always).build();
            return Ok(Route { opts, peer: Some(peer), addrs });
        }
        Ok(Route { opts: DialOpts::from(addr.clone()), peer, addrs: vec![addr] })
    }

    /// The relay fallback's redial of `peer`: its relay's own addresses if
    /// it is a relay, else circuits through every relay.
    fn redial(&self, peer: PeerId) -> Option<DialOpts> {
        if self.relays.is_empty() {
            return None;
        }
        let own: Vec<Multiaddr> = self.relays.iter().filter(|r| peer_of(r) == Some(peer)).cloned().collect();
        let addrs = if own.is_empty() { transport::circuits_to(peer, &self.relays) } else { own };
        Some(DialOpts::peer_id(peer).addresses(addrs).condition(PeerCondition::DisconnectedAndNotDialing).build())
    }

    /// Whether a learned address may go into Kademlia.
    fn learns(&self, addr: &Multiaddr) -> bool {
        self.relays.is_empty() || transport::is_circuit(addr)
    }
}

/// A gossip message waiting for, or in, validation.
struct Job {
    id: MessageId,
    source: PeerId,
    topic: Topic,
    data: Vec<u8>,
    place: Place,
    charge: Option<(PeerId, usize)>,
    received: Instant,
    readmitted: bool,
}

/// One message's validation, done.
struct Validated {
    job: Job,
    verdict: Validation,
}

/// Messages waiting for a validation worker, a queue per peer, served in
/// turn: a peer that sends many, or slow, messages delays its own.
#[derive(Default)]
struct Validations {
    queues: HashMap<PeerId, VecDeque<Job>>,
    turn: VecDeque<PeerId>,
    running: usize,
}

impl Validations {
    fn push(&mut self, job: Job) {
        let q = self.queues.entry(job.source).or_default();
        if q.is_empty() {
            self.turn.push_back(job.source);
        }
        q.push_back(job);
    }

    /// The next job, from the next peer in turn.
    fn next(&mut self) -> Option<Job> {
        while let Some(peer) = self.turn.pop_front() {
            let Some(q) = self.queues.get_mut(&peer) else { continue };
            let Some(job) = q.pop_front() else {
                self.queues.remove(&peer);
                continue;
            };
            if q.is_empty() {
                self.queues.remove(&peer);
            } else {
                self.turn.push_back(peer);
            }
            return Some(job);
        }
        None
    }

    /// Take out every job that has waited `deadline` or more.
    fn expired(&mut self, deadline: Duration, now: Instant) -> Vec<Job> {
        let mut out = Vec::new();
        self.queues.retain(|_, q| {
            while q.front().is_some_and(|j| now.saturating_duration_since(j.received) >= deadline) {
                out.extend(q.pop_front());
            }
            !q.is_empty()
        });
        let queues = &self.queues;
        self.turn.retain(|p| queues.contains_key(p));
        out
    }

    fn waiting(&self) -> usize {
        self.queues.values().map(VecDeque::len).sum()
    }
}

/// A verdict the host keeps: accepted or rejected (an ignore is not final).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Final {
    Accepted,
    Rejected,
}

/// Accepted and rejected message IDs, for [`provisional::VERDICT_TIME`], at
/// most [`provisional::MAX_VERDICTS`]: a late copy (after gossipsub forgot
/// the ID) is neither delivered nor validated twice.
struct Verdicts {
    map: HashMap<[u8; 20], (Instant, Final)>,
    order: VecDeque<(Instant, [u8; 20])>,
    ttl: Duration,
    max: usize,
}

impl Verdicts {
    fn new(ttl: Duration, max: usize) -> Self {
        Self { map: HashMap::new(), order: VecDeque::new(), ttl, max: max.max(1) }
    }

    fn purge(&mut self, now: Instant) {
        while let Some((expires, key)) = self.order.front().copied() {
            if expires > now && self.map.len() < self.max {
                break;
            }
            self.order.pop_front();
            if self.map.get(&key).is_some_and(|(e, _)| *e == expires) {
                self.map.remove(&key);
            }
        }
    }

    fn insert(&mut self, id: &MessageId, verdict: Final, now: Instant) {
        self.purge(now);
        let key = key_of(id);
        let expires = now + self.ttl;
        self.map.insert(key, (expires, verdict));
        self.order.push_back((expires, key));
    }

    fn get(&mut self, id: &MessageId, now: Instant) -> Option<Final> {
        self.purge(now);
        self.map.get(&key_of(id)).map(|(_, v)| *v)
    }
}

/// An accepted message gossipsub could not forward (it had left the message
/// cache, or gossipsub never saw this copy): published once gossipsub has
/// forgotten its ID. Gossipsub forgets lazily, when it next takes in a
/// message, so the publish is retried until `give_up`.
struct LateForward {
    due: Instant,
    give_up: Instant,
    topic: Topic,
    data: Vec<u8>,
    tries: u32,
}

/// A redial of a peer whose relayed connection failed.
struct Redial {
    attempts: u32,
    next: Instant,
}

/// An answer handed over and not yet written: the request stays admitted
/// and the answer charged until then.
struct Answering {
    _admission: Option<Admission>,
    _charge: AnswerCharge,
    /// Dropped with it: [`HostHandle::respond_written`]'s end.
    _written: Option<oneshot::Sender<()>>,
}

/// The libp2p host of P53 section 8.
pub struct Host {
    swarm: Swarm<Behaviour>,
    mode: Mode,
    topics: Topics,
    validator: Arc<dyn MessageValidator>,
    identify_version: String,
    /// Each connected peer's agent string, from its last identify
    /// ([`HostHandle::peer_agents`]); dropped with its last connection.
    agents: HashMap<PeerId, String>,
    announce: AnnouncePolicy,
    stats: HashMap<PeerId, PeerStats>,
    /// When each connection limit's refusal was last logged (B114).
    refusals_logged_at: HashMap<InboundRefusal, Instant>,
    /// [`HostConfig::direct_peers`].
    direct_peers: HashSet<PeerId>,
    limiter: SharedLimiter,
    answers: SharedAnswerBudget,
    answering: HashMap<(SyncProtocol, InboundRequestId), Answering>,
    ignore_flood_threshold: f64,
    ignore_flood_threshold_unproven: f64,
    /// Addresses given to Kademlia, per peer (see [`KadAddrs`]).
    kad_addrs: KadAddrs,
    /// The provider records it keeps for others: those of
    /// [`HostConfig::kad_provider_keys`] on a Kademlia server, none
    /// elsewhere ([`providers::Keeper`]).
    providers: providers::Keeper,
    validation_deadline: Duration,
    duplicate_cache_time: Duration,
    validations: Validations,
    verdicts: Verdicts,
    late: VecDeque<LateForward>,
    late_bytes: usize,
    validated_tx: mpsc::Sender<Validated>,
    validated_rx: mpsc::Receiver<Validated>,
    dial_policy: DialPolicy,
    redials: HashMap<PeerId, Redial>,
    pending: HashMap<(SyncProtocol, OutboundRequestId), Reply<Vec<u8>>>,
    /// Sync requests in a row that failed, per connected peer.
    request_failures: HashMap<PeerId, u32>,
    /// Over Tor, the peer and protocol pairs backed off, and for how long.
    backoffs: Backoffs,
    sync_backoff: Duration,
    backoff_draw: BackoffDraw,
    /// Pings in a row that failed, per connection.
    ping_failures: HashMap<ConnectionId, u32>,
    /// Each open connection's peer and remote address.
    connections: HashMap<ConnectionId, (PeerId, Multiaddr)>,
    /// The open connections this host dialed.
    dialed: std::collections::HashSet<ConnectionId>,
    broken_after_failures: u32,
    broken_after_ping_failures: u32,
    banned: HashMap<PeerId, Instant>,
    messages: mpsc::Sender<GossipMessage>,
    requests: mpsc::Sender<SyncRequest>,
    events: mpsc::Sender<Event>,
    commands: mpsc::Receiver<Command>,
    /// The table of connections ([`crate::sm::peer_table`]), the one record
    /// of which peers are connected.
    table: PeerTable<PeerId, ConnectionId>,
    /// Where its view goes ([`HostHandle::peers`]).
    table_tx: watch::Sender<PeerView>,
    /// When a daily vote last went to gossipsub to send
    /// ([`HostHandle::daily_votes_sent`]).
    votes_tx: watch::Sender<Option<Instant>>,
    /// The delay probe ([`crate::probe`]) and where its readings go
    /// ([`HostHandle::lower_ranked_delay`]).
    probe: crate::probe::Probe,
    probe_every: Duration,
    ping_config: crate::pinger::Config,
    delay_tx: watch::Sender<crate::probe::DelayView>,
    /// Gossip's health ([`HostHandle::gossip_health`]).
    gossip_tx: watch::Sender<GossipHealth>,
    /// The closed connections by cause ([`HostHandle::connection_closes`]),
    /// and when each cause last had its log line.
    closes_tx: watch::Sender<crate::closes::ConnectionCloses>,
    close_log: crate::closes::CloseLog,
    /// Open connections this host has asked the swarm to close
    /// ([`Host::close_conn`], [`Host::close_peer`]): each counts as closed
    /// here, whatever error its close meets.
    closing: HashSet<ConnectionId>,
    /// Peers whose gossip queue dropped messages, and when it last did.
    slow_peers: HashMap<PeerId, Instant>,
    /// Peers that refused gossipsub on a connection, logged once each.
    no_gossip: HashSet<PeerId>,
    /// Peers whose identify lists gossipsub's protocol.
    speaks_gossip: HashSet<PeerId>,
    /// Connections that refused gossipsub before their peer's identify
    /// came: closed if it lists gossipsub.
    refused_early: HashMap<PeerId, ConnectionId>,
    /// When a connection of each peer was last closed for refusing
    /// gossipsub; kept [`provisional::GOSSIP_REFUSAL_CLOSE_EVERY`].
    refusal_closed: HashMap<PeerId, Instant>,
    /// Peers whose connection closed at gossipsub's stream-attempt cap was
    /// logged ([`provisional::GOSSIP_CAP_LOG_EVERY`]).
    cap_logged: LogEvery,
    /// Every connection rides Tor: the probe runs over Tor.
    all_tor: bool,
    /// The chain's lower-ranked sends ([`HostHandle::note_lower_ranked`]).
    noted: Arc<Noted>,
    /// What each protocol's streams carried ([`crate::traffic`]): the
    /// host counts its delay probe's pings there.
    traffic: Arc<crate::traffic::Traffic>,
    /// The bytes every connection has handed its transport, and the bytes
    /// of the host's own `/peers` answers: what the ceiling measures.
    wire: Arc<std::sync::atomic::AtomicU64>,
    peers_answered: u64,
    /// The `/peers` answers' piece ([`HostConfig::peers_pace`]), and the
    /// protocols whose answer streams count with the budgets' bytes.
    peers_piece: Option<usize>,
    lower_ranked_answers: Vec<SyncProtocol>,
    /// The table's illegal moves so far, and the last
    /// [`peer_table::ILLEGAL_KEPT`] by name, in its view for the node to
    /// report (`node_api::sm::illegal` logs and raises each).
    table_illegal: u64,
    table_recent_illegal: VecDeque<(String, String)>,
    /// The dials the node is told the end of ([`HostHandle::dial_tracked`]).
    tracked: HashMap<ConnectionId, oneshot::Sender<DialOutcome>>,
    /// When the host started: the table's clock.
    started: Instant,
    warnings: Vec<String>,
    dropped_events: u64,
    topic_size_limits: bool,
    /// The transport reaches onion addresses (a Tor client in it).
    dials_onion: bool,
    #[cfg(feature = "tor")]
    onion_services: Vec<crate::tor::OnionService>,
    /// The chain this host carries, if any.
    chain: Option<ChainHost>,
}

/// Which listening addresses the host announces (see
/// [`HostConfig::announces`]): the parts of the configuration that decide
/// it, and not the rest (the key, for one).
#[derive(Clone, Debug)]
struct AnnouncePolicy {
    mode: Mode,
    any: bool,
    private: bool,
    external: Vec<Multiaddr>,
}

impl AnnouncePolicy {
    fn of(c: &HostConfig) -> Self {
        Self {
            mode: c.mode,
            any: c.announces_addresses(),
            private: c.announce_private_addrs,
            external: c.external_addrs.clone(),
        }
    }

    fn announces(&self, addr: &Multiaddr) -> bool {
        if !self.any {
            return false;
        }
        if self.mode == Mode::Home {
            return is_onion(addr);
        }
        self.private || is_public_or_named(addr)
    }
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Host").field("peer_id", self.swarm.local_peer_id()).finish_non_exhaustive()
    }
}

impl Host {
    /// Build a host. Call inside a tokio runtime; then [`Host::spawn`] it
    /// (or await [`Host::run`]) and use the handle and the events.
    ///
    /// The host starts listening on its configured addresses, launches its
    /// onion service if any, subscribes to the seven topics (and the
    /// chain's two, if it carries one) and dials its relays (relay fallback)
    /// and bootstrap peers.
    pub fn new(config: HostConfig, validator: impl MessageValidator) -> Result<(Host, HostHandle, Events), HostError> {
        let warnings = config.check()?;
        for w in &warnings {
            tracing::warn!("{w}");
        }
        let key = match &config.identity {
            Identity::FreshPerSession => Keypair::generate_ed25519(),
            Identity::Stable(k) => (**k).clone(),
        };
        let local_peer_id = key.public().to_peer_id();
        // A fresh identity gets fresh Tor circuits too, so sessions do not
        // share a circuit.
        #[cfg(feature = "tor")]
        let config = match (&config.identity, config.transport.clone()) {
            (Identity::FreshPerSession, TransportKind::Tor { tor, onion }) => {
                HostConfig { transport: TransportKind::Tor { tor: tor.isolated(), onion }, ..config }
            }
            _ => config,
        };
        let (message_tx, message_rx) = mpsc::channel(config.message_buffer.max(1));
        let (request_tx, request_rx) = mpsc::channel(config.request_buffer.max(1));
        let (event_tx, event_rx) = mpsc::channel(config.event_buffer.max(1));
        let (table_tx, table_rx) = watch::channel(PeerView::default());
        let (votes_tx, votes_rx) = watch::channel(None);
        let (delay_tx, delay_rx) = watch::channel(crate::probe::DelayView::default());
        let (gossip_tx, gossip_rx) = watch::channel(GossipHealth::default());
        let (closes_tx, closes_rx) = watch::channel(crate::closes::ConnectionCloses::default());
        // Without the tor feature there is no Tor transport.
        #[cfg(feature = "tor")]
        let all_tor = matches!(config.transport, TransportKind::Tor { .. });
        #[cfg(not(feature = "tor"))]
        let all_tor = false;
        let all_tor = all_tor || (config.memory_rides_tor && matches!(config.transport, TransportKind::Memory));
        let wire = Arc::new(std::sync::atomic::AtomicU64::new(0));
        // Over Tor the transport counts cells; on the memory transport, only
        // an Arti uplink does.
        let cells = all_tor
            && match config.transport {
                TransportKind::Memory => config.memory_uplink.as_ref().is_some_and(|u| u.carries_cells()),
                _ => true,
            };
        let noted = Arc::new(Noted { cells, data_only: !config.answer_streams, ..Noted::default() });
        let provider_stats = Arc::new(Mutex::new(ProviderRecordStats::default()));
        let probe_seed =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(1, |d| d.as_nanos() as u64);
        let (cmd_tx, cmd_rx) = mpsc::channel(provisional::COMMAND_BUFFER);
        let (validated_tx, validated_rx) = mpsc::channel(provisional::VALIDATION_WORKERS.max(1));

        let topics = Topics::new(&config.network_id);
        // Every limiter keeps the state of as many peers as the host may
        // hold, with headroom (`HostConfig::limiter_peers`).
        let limiter_peers = config.limiter_peers();
        let limiter: SharedLimiter = Arc::new(Mutex::new(
            RequestLimiter::with_capacity(
                provisional::MAX_INFLIGHT_REQUESTS_PER_PEER,
                provisional::MAX_REQUEST_BYTES_PER_SEC_PER_PEER,
                limiter_peers,
            )
            .with_max_pending_bytes(config.max_pending_request_bytes),
        ));
        let answers: SharedAnswerBudget = Arc::new(Mutex::new(
            AnswerBudget::new(
                config.answer_bytes_pinned_per_peer,
                config.answer_bytes_pinned,
                config.answer_bytes_per_sec_per_peer,
            )
            .with_max_peers(limiter_peers),
        ));
        let built = transport::build(
            &key,
            &config.transport,
            config.quic,
            config.memory_latency,
            config.memory_uplink.clone(),
            config.memory_link.clone(),
            config.memory_stall.clone(),
            config.wss.as_ref(),
            wire.clone(),
            config.traffic.clone(),
        )?;
        let (chain_events, chain_wiring, chain) = match &config.chain {
            Some(c) => {
                let (message_tx, messages) = mpsc::channel(c.message_buffer.max(1));
                let (request_tx, requests) = mpsc::channel(c.request_buffer.max(1));
                // A peer's chain requests in flight at once are few, each
                // protocol's apart (`ChainConfig::admitted_per_peer`) within
                // `max_admitted_requests_per_peer`: past them one is
                // refused before its answer is queued.
                let caps = ChainProtocol::ALL.map(|p| c.admitted_per_peer(p));
                let limiter: SharedLimiter = Arc::new(Mutex::new(
                    RequestLimiter::with_capacity(
                        c.max_admitted_requests_per_peer.max(1),
                        provisional::MAX_REQUEST_BYTES_PER_SEC_PER_PEER,
                        limiter_peers,
                    )
                    .with_class_caps(&caps)
                    .with_max_peer_pending_bytes(chain::MAX_PENDING_REQUEST_BYTES_PER_PEER)
                    .with_max_pending_bytes(chain::MAX_PENDING_REQUEST_BYTES),
                ));
                let wiring = (ChainGossip::new(&config, c, message_tx, key.public().to_peer_id())?, limiter.clone());
                let (vote_tx, votes) = mpsc::channel(c.vote_buffer.max(1));
                let host = ChainHost::new(c.clone(), &config, request_tx, limiter, vote_tx);
                (Some(ChainEvents { messages, requests, votes }), Some(wiring), Some(host))
            }
            None => (None, None, None),
        };
        let behaviour = behaviour::build(
            &key,
            &config,
            &topics,
            built.relay_client,
            limiter.clone(),
            message_tx.clone(),
            chain_wiring,
        )?;
        let mut swarm = Swarm::new(
            built.transport,
            behaviour,
            local_peer_id,
            swarm::Config::with_tokio_executor().with_idle_connection_timeout(config.idle_connection_timeout),
        );

        for t in Topic::ALL.into_iter().filter(|t| !config.not_subscribed.contains(t)) {
            swarm
                .behaviour_mut()
                .gossipsub
                .gossipsub_mut()
                .subscribe(topics.ident(t))
                .map_err(|e| HostError::Config(format!("subscribe {t}: {e}")))?;
        }
        for addr in config.listen_addrs.iter().chain(&built.onion_addrs) {
            swarm.listen_on(addr.clone()).map_err(|e| HostError::Listen(format!("{addr}: {}", why(&e))))?;
        }
        for addr in &config.external_addrs {
            swarm.add_external_address(addr.clone());
        }
        #[cfg(feature = "tor")]
        let dials_onion =
            matches!(config.transport, TransportKind::Tor { .. } | TransportKind::ClearnetAndOnion { .. });
        #[cfg(not(feature = "tor"))]
        let dials_onion = false;
        let dial_policy = DialPolicy {
            allowed: config.allowed_peers.as_ref().map(|p| p.iter().copied().collect()),
            relays: config.transport.relays().to_vec(),
        };
        let relays = dial_policy.relays.len();
        for (i, addr) in dial_policy.relays.iter().chain(&config.bootstrap).enumerate() {
            let route = match dial_policy.route(addr.clone()) {
                Ok(r) => r,
                Err(e) => {
                    tracing::debug!("bootstrap entry skipped: {e}");
                    continue;
                }
            };
            if let (Some(peer), Some(kad)) = (route.peer, swarm.behaviour_mut().kad.as_mut()) {
                for a in &route.addrs {
                    kad.add_address(&peer, a.clone());
                }
            }
            // The relays always; the bootstrap list unless the application
            // dials it itself.
            if i >= relays && !config.dial_bootstrap {
                continue;
            }
            if let Err(e) = swarm.dial(route.opts) {
                tracing::debug!("bootstrap dial failed: {e}");
            }
        }

        let host = Host {
            swarm,
            mode: config.mode,
            topics,
            validator: Arc::new(validator),
            identify_version: protocols::identify_protocol_version(&config.network_id),
            agents: HashMap::new(),
            stats: HashMap::new(),
            refusals_logged_at: HashMap::new(),
            direct_peers: config.direct_peers.iter().copied().collect(),
            limiter,
            answers,
            answering: HashMap::new(),
            ignore_flood_threshold: config.ignore_flood_threshold,
            ignore_flood_threshold_unproven: config.ignore_flood_threshold_unproven,
            kad_addrs: KadAddrs::with_max_peers(limiter_peers),
            providers: providers::Keeper::new(
                if config.kademlia && config.kad_server { config.kad_provider_keys.clone() } else { Vec::new() },
                config.announce_private_addrs,
                limiter_peers,
                provider_stats.clone(),
            ),
            validation_deadline: config.validation_deadline,
            duplicate_cache_time: config.duplicate_cache_time,
            validations: Validations::default(),
            verdicts: Verdicts::new(provisional::VERDICT_TIME, provisional::MAX_VERDICTS),
            late: VecDeque::new(),
            late_bytes: 0,
            validated_tx,
            validated_rx,
            dial_policy,
            redials: HashMap::new(),
            pending: HashMap::new(),
            request_failures: HashMap::new(),
            backoffs: Backoffs::new(provisional::SYNC_BACKOFFS_KEPT),
            sync_backoff: config.sync_backoff,
            backoff_draw: config.backoff_draw.clone(),
            ping_failures: HashMap::new(),
            connections: HashMap::new(),
            dialed: Default::default(),
            broken_after_failures: config.broken_after_failures,
            broken_after_ping_failures: config.broken_after_ping_failures,
            banned: HashMap::new(),
            messages: message_tx,
            requests: request_tx,
            events: event_tx,
            table: PeerTable::default(),
            table_tx,
            votes_tx,
            probe: {
                let p = crate::probe::Probe::new(config.probe, probe_seed);
                if all_tor && config.ceiling {
                    p.over_tor(config.lower_ranked, Instant::now())
                } else {
                    p
                }
            },
            probe_every: config.probe.every,
            ping_config: config.ping,
            delay_tx,
            gossip_tx,
            closes_tx,
            close_log: crate::closes::CloseLog::default(),
            closing: HashSet::new(),
            slow_peers: HashMap::new(),
            no_gossip: HashSet::new(),
            speaks_gossip: HashSet::new(),
            refused_early: HashMap::new(),
            refusal_closed: HashMap::new(),
            cap_logged: LogEvery::new(provisional::GOSSIP_CAP_LOG_EVERY),
            all_tor,
            noted: noted.clone(),
            traffic: config.traffic.clone(),
            wire,
            peers_answered: 0,
            peers_piece: config.peers_pace.as_ref().map(|p| p.0.piece()),
            lower_ranked_answers: config.lower_ranked_answers.clone(),
            table_illegal: 0,
            table_recent_illegal: VecDeque::new(),
            tracked: HashMap::new(),
            started: Instant::now(),
            commands: cmd_rx,
            warnings,
            dropped_events: 0,
            topic_size_limits: config.topic_size_limits,
            dials_onion,
            #[cfg(feature = "tor")]
            onion_services: built.onion_services,
            announce: AnnouncePolicy::of(&config),
            chain,
        };
        if !config.direct_peers.is_empty() {
            tracing::info!(
                "{} direct gossip peers get every message, outside the mesh ([p2p] direct_peers)",
                config.direct_peers.len()
            );
        }
        let events = Events { messages: message_rx, requests: request_rx, others: event_rx, chain: chain_events };
        let handle = HostHandle {
            local_peer_id,
            commands: cmd_tx,
            peers: table_rx,
            votes: votes_rx,
            delay: delay_rx,
            gossip: gossip_rx,
            closes: closes_rx,
            noted,
            provider_stats,
        };
        Ok((host, handle, events))
    }

    /// The host's peer ID.
    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// The onion services this host listens on: their state, a probe from
    /// outside and a rebuild in place (`node-net` watches them).
    #[cfg(feature = "tor")]
    pub fn onion_services(&self) -> &[crate::tor::OnionService] {
        &self.onion_services
    }

    /// Privacy warnings for the operator (Tor off or blocked, stable
    /// identity at home).
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Run on a new tokio task.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(self.run())
    }

    /// Run until every handle is dropped or shutdown is requested.
    pub async fn run(mut self) {
        let mut tick = tokio::time::interval(MAINTENANCE_INTERVAL);
        let mut sweep = tokio::time::interval(provisional::SWEEP_INTERVAL);
        let mut probe = tokio::time::interval(self.probe_every);
        probe.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = probe.tick() => self.probe_round(),
                event = self.swarm.select_next_some() => self.on_swarm_event(event),
                Some(v) = self.validated_rx.recv() => self.on_validated(v),
                cmd = self.commands.recv() => match cmd {
                    Some(Command::Shutdown) | None => break,
                    Some(cmd) => self.on_command(cmd),
                },
                _ = sweep.tick() => self.sweep(),
                _ = tick.tick() => self.maintain(),
                _ = until(self.chain.as_ref().and_then(ChainHost::next_due)) => self.chain_expire(),
            }
        }
        #[cfg(feature = "tor")]
        for s in self.onion_services.drain(..) {
            s.close();
        }
        tracing::debug!(dropped_events = self.dropped_events, "host stopped");
    }

    /// Feeds the table of connections, does what it says, and publishes its
    /// view when it changed.
    fn table_step(&mut self, event: peer_table::Event<PeerId, ConnectionId>) {
        let now = self.started.elapsed().as_millis() as u64;
        let before = (self.table.version, self.table_illegal);
        let table = std::mem::take(&mut self.table);
        let (table, effects) = peer_table::step(&peer_table::Cfg::default(), table, event, now);
        self.table = table;
        let mut results = Vec::new();
        for effect in effects {
            match effect {
                peer_table::Effect::Up(_) | peer_table::Effect::Down(_) => {}
                peer_table::Effect::Close(conn) => {
                    tracing::debug!("closing a connection: no identify within a minute, or all closed after a sleep");
                    self.close_conn(conn);
                }
                peer_table::Effect::Disconnect(peer) => {
                    tracing::debug!(%peer, "peer is on another network; disconnecting");
                    self.close_peer(peer);
                }
                peer_table::Effect::Result { conn, outcome, .. } => {
                    if let Some(tx) = self.tracked.remove(&conn) {
                        results.push((tx, outcome));
                    }
                }
                peer_table::Effect::Illegal { from, event } => {
                    self.table_illegal += 1;
                    if self.table_recent_illegal.len() == peer_table::ILLEGAL_KEPT {
                        self.table_recent_illegal.pop_front();
                    }
                    self.table_recent_illegal.push_back((from, event));
                }
            }
        }
        if (self.table.version, self.table_illegal) != before {
            let mut view = peer_table::view(&self.table);
            view.illegal = self.table_illegal;
            view.recent_illegal = self.table_recent_illegal.iter().cloned().collect();
            self.table_tx.send_replace(Arc::new(view));
        }
        // Each dial's end after the view it made: whoever hears that a dial
        // identified finds the peer connected in the view.
        for (tx, outcome) in results {
            let _ = tx.send(outcome);
        }
    }

    fn gate(&mut self) -> &mut GossipGate {
        &mut self.swarm.behaviour_mut().gossipsub
    }

    fn emit(&mut self, event: Event) {
        if let Err(e) = self.events.try_send(event) {
            self.dropped_events += 1;
            tracing::warn!("event dropped: {e}");
        }
    }

    fn sync(&mut self, protocol: SyncProtocol) -> &mut SyncBehaviour {
        let b = self.swarm.behaviour_mut();
        match protocol {
            SyncProtocol::Votes => &mut b.sync_votes,
            SyncProtocol::Grants => &mut b.sync_grants,
            SyncProtocol::Objects => &mut b.sync_objects,
            SyncProtocol::Proofs => &mut b.sync_proofs,
            SyncProtocol::History => &mut b.sync_history,
            SyncProtocol::Peers => &mut b.sync_peers,
        }
    }

    fn on_command(&mut self, cmd: Command) {
        match cmd {
            Command::Publish { topic, data, reply } => {
                let r = if self.topic_size_limits && data.len() > topic.max_message_bytes() {
                    Err(HostError::TooLarge { len: data.len(), max: topic.max_message_bytes() })
                } else {
                    let hash = self.topics.hash(topic);
                    let r = self.gate().publish(hash, data).map_err(HostError::Publish);
                    if let Ok(id) = &r {
                        // A copy of our own message, once gossipsub has
                        // forgotten it, is not delivered back to us.
                        self.verdicts.insert(id, Final::Accepted, Instant::now());
                        self.vote_sent(topic);
                    }
                    r
                };
                let _ = reply.send(r);
            }
            Command::Request { peer, protocol, data, reply } => {
                if data.len() > provisional::MAX_SYNC_REQUEST_BYTES {
                    let _ = reply
                        .send(Err(HostError::TooLarge { len: data.len(), max: provisional::MAX_SYNC_REQUEST_BYTES }));
                    return;
                }
                if self.dial_policy.allowed.as_ref().is_some_and(|a| !a.contains(&peer)) {
                    let e = RequestError::new(RequestFailure::Refused, "sentry-only mode: not an allowed peer");
                    let _ = reply.send(Err(HostError::Request(e)));
                    return;
                }
                if let Some(left) = self.backoffs.left(&(peer, protocol), Instant::now()) {
                    let _ = reply.send(Err(HostError::Backoff { protocol, left }));
                    return;
                }
                // Request-response dials a peer that isn't connected. A
                // `/peers` ask goes only over a connection open now, so a
                // relay that asks a home just as the home lets it go doesn't
                // dial the home back.
                if protocol.connected_only() && !self.sync(protocol).is_connected(&peer) {
                    let why = format!("peer not connected; a {protocol} request never dials");
                    let _ = reply.send(Err(HostError::Request(RequestError::new(RequestFailure::Dropped, why))));
                    return;
                }
                let id = self.sync(protocol).send_request(&peer, data);
                self.pending.insert((protocol, id), reply);
            }
            Command::Respond { responder, data, written, reply } => {
                let r = self.respond(responder, data, written);
                let _ = reply.send(r);
            }
            Command::Dial { addr, reply } => {
                let r = self
                    .dial_policy
                    .route(addr)
                    .and_then(|route| self.swarm.dial(route.opts).map_err(|e| HostError::Dial(e.to_string())));
                let _ = reply.send(r);
            }
            Command::DialPeer { peer, addrs, reply } => {
                let r = self.dial_peer(peer, addrs, false).map(|r| r.is_some());
                let _ = reply.send(r);
            }
            Command::DialTracked { peer, addrs, reply } => {
                let r = self.dial_peer(peer, addrs, true).map(Option::flatten);
                let _ = reply.send(r);
            }
            Command::DialTrackedConn { peer, addrs, reply } => {
                let _ = reply.send(self.dial_tracked_conn(peer, addrs));
            }
            Command::CloseConnection { conn, reply } => {
                let _ = reply.send(Ok(self.close_conn(conn)));
            }
            Command::ListenOn { addr, reply } => {
                let r = self.listen_on(addr);
                let _ = reply.send(r);
            }
            Command::CanDial { addr, reply } => {
                let r = if is_onion(&addr) && !self.dials_onion {
                    Err(HostError::Dial(format!("{addr}: this host has no Tor client to reach an onion address")))
                } else {
                    self.dial_policy.route(addr).map(|_| ())
                };
                let _ = reply.send(r);
            }
            Command::Disconnect { peer, reply } => {
                self.table_step(peer_table::Event::ClosePeer { peer });
                let _ = reply.send(Ok(()));
            }
            Command::LetGo { peer, reply } => {
                let b = self.swarm.behaviour_mut();
                b.held.hold(peer);
                if let Some(kad) = b.kad.as_mut() {
                    kad.remove_peer(&peer);
                }
                self.table_step(peer_table::Event::ClosePeer { peer });
                let _ = reply.send(Ok(()));
            }
            Command::TakeBack { peer, reply } => {
                self.swarm.behaviour_mut().held.release(&peer);
                let _ = reply.send(Ok(()));
            }
            Command::ConnectedPeers { reply } => {
                let _ = reply.send(Ok(self.swarm.connected_peers().copied().collect()));
            }
            Command::PeerAgents { reply } => {
                let _ = reply.send(Ok(self.agents.iter().map(|(p, a)| (*p, a.clone())).collect()));
            }
            Command::PeerScore { peer, reply } => {
                let _ = reply.send(Ok(self.gate().gossipsub().peer_score(&peer)));
            }
            Command::PeerStats { peer, reply } => {
                self.absorb_refusals();
                let in_flight = self.limiter.lock().unwrap_or_else(|e| e.into_inner()).inflight(&peer) as u64;
                let mut stats = self.stats.get(&peer).copied();
                if in_flight > 0 {
                    stats.get_or_insert_default().requests_in_flight = in_flight;
                }
                let _ = reply.send(Ok(stats));
            }
            Command::MeshPeers { topic, reply } => {
                let hash = self.topics.hash(topic);
                let _ = reply.send(Ok(self.gate().gossipsub().mesh_peers(&hash).copied().collect()));
            }
            Command::DirectPeers { topic, reply } => {
                let hash = self.topics.hash(topic);
                let peers = self.swarm.behaviour().gossipsub.gossipsub().all_peers();
                let direct = peers.filter(|(p, topics)| self.direct_peers.contains(p) && topics.contains(&&hash));
                let _ = reply.send(Ok(direct.map(|(p, _)| *p).collect()));
            }
            Command::ListenAddrs { reply } => {
                let _ = reply.send(Ok(self.swarm.listeners().cloned().collect()));
            }
            Command::ExternalAddrs { reply } => {
                let _ = reply.send(Ok(self.swarm.external_addresses().cloned().collect()));
            }
            Command::RoutingAddrs { peer, reply } => {
                let addrs = self.swarm.behaviour_mut().kad.as_mut().and_then(|k| kad_addresses(k, peer));
                let _ = reply.send(Ok(addrs.unwrap_or_default()));
            }
            Command::PeerAddrs { peer, reply } => {
                let mut addrs: Vec<Multiaddr> =
                    self.connections.values().filter(|(p, _)| *p == peer).map(|(_, a)| a.clone()).collect();
                addrs.sort();
                addrs.dedup();
                let _ = reply.send(Ok(addrs));
            }
            cmd @ (Command::ChainPublish { .. }
            | Command::ChainVerdict { .. }
            | Command::ChainMeshPeers { .. }
            | Command::ChainStats { .. }
            | Command::ChainPeerScore { .. }
            | Command::ChainPenalize { .. }
            | Command::ChainPeers { .. }
            | Command::ChainRequest { .. }
            | Command::ChainRespond { .. }
            | Command::ChainSetRacks { .. }
            | Command::ChainIsRack { .. }
            | Command::ChainSetKeptRacks { .. }
            | Command::ChainSightings { .. }
            | Command::ChainKeepRack { .. }
            | Command::ChainUnkeepRack { .. }
            | Command::ChainKeptHomes { .. }
            | Command::ChainHomeBlockStats { .. }) => self.on_chain_command(cmd),
            Command::Vote(cmd) => self.on_vote_command(cmd),
            Command::Shutdown => {}
        }
    }

    /// Hand an answer over, charged to its peer's answer budget and the
    /// host's; the request stays admitted until it is written or fails.
    fn respond(
        &mut self,
        responder: SyncResponder,
        data: Bytes,
        written: Option<oneshot::Sender<()>>,
    ) -> Result<(), HostError> {
        let SyncResponder { protocol, request_id, peer, channel, admission, .. } = responder;
        if data.len() > provisional::MAX_SYNC_RESPONSE_BYTES {
            return Err(HostError::TooLarge { len: data.len(), max: provisional::MAX_SYNC_RESPONSE_BYTES });
        }
        let charge = match AnswerCharge::charge(&self.answers, peer, &data, Instant::now()) {
            Ok(c) => c,
            Err(refusal) => {
                // Dropping the channel refuses the request.
                self.stats.entry(peer).or_default().answers_refused += 1;
                return Err(HostError::Respond(format!("answer refused: {refusal:?}")));
            }
        };
        let len = data.len() as u64;
        self.sync(protocol)
            .send_response(channel, data)
            .map_err(|_| HostError::Respond("the request is no longer open".into()))?;
        if protocol == SyncProtocol::Peers {
            self.probe.carried(peer, Instant::now());
            self.peers_answered += len;
            self.noted
                .answered
                .fetch_add(self.noted.answer_wire(len, self.peers_piece), std::sync::atomic::Ordering::Relaxed);
        } else if self.lower_ranked_answers.contains(&protocol) {
            // Its data the sender tells, piece by piece; its stream, once,
            // here.
            self.noted.answered.fetch_add(self.noted.stream_wire(), std::sync::atomic::Ordering::Relaxed);
        }
        self.answering
            .insert((protocol, request_id), Answering { _admission: admission, _charge: charge, _written: written });
        Ok(())
    }

    /// Dial `peer` at `addrs` unless it is connected (`None` then); with
    /// `tracked`, the receiver of how the dial ends.
    #[allow(clippy::type_complexity)]
    fn dial_peer(
        &mut self,
        peer: PeerId,
        addrs: Vec<Multiaddr>,
        tracked: bool,
    ) -> Result<Option<Option<oneshot::Receiver<DialOutcome>>>, HostError> {
        let mut all = Vec::new();
        for a in addrs {
            let a = match peer_of(&a) {
                Some(p) if p == peer => a,
                Some(_) => return Err(HostError::Dial(format!("{a} names another peer than {peer}"))),
                None => a.with_p2p(peer).map_err(|a| HostError::Dial(format!("{a}: not an address of {peer}")))?,
            };
            all.extend(self.dial_policy.route(a)?.addrs);
        }
        if all.is_empty() {
            return Err(HostError::Dial(format!("no address to dial {peer} at")));
        }
        let condition = if tracked { PeerCondition::Always } else { PeerCondition::Disconnected };
        let opts = DialOpts::peer_id(peer).addresses(all).condition(condition).build();
        let conn = opts.connection_id();
        match self.swarm.dial(opts) {
            Ok(()) if tracked => {
                let (tx, rx) = oneshot::channel();
                self.tracked.insert(conn, tx);
                self.table_step(peer_table::Event::Dialing { peer, conn });
                Ok(Some(Some(rx)))
            }
            Ok(()) => Ok(Some(None)),
            Err(DialError::DialPeerConditionFalse(_)) => Ok(None),
            Err(e) => Err(HostError::Dial(e.to_string())),
        }
    }

    /// A tracked dial of `peer` at `addrs`, as [`Self::dial_peer`]'s, and
    /// the ID of the connection it opens.
    fn dial_tracked_conn(
        &mut self,
        peer: PeerId,
        addrs: Vec<Multiaddr>,
    ) -> Result<Option<(ConnectionId, oneshot::Receiver<DialOutcome>)>, HostError> {
        let mut all = Vec::new();
        for a in addrs {
            let a = match peer_of(&a) {
                Some(p) if p == peer => a,
                Some(_) => return Err(HostError::Dial(format!("{a} names another peer than {peer}"))),
                None => a.with_p2p(peer).map_err(|a| HostError::Dial(format!("{a}: not an address of {peer}")))?,
            };
            all.extend(self.dial_policy.route(a)?.addrs);
        }
        if all.is_empty() {
            return Err(HostError::Dial(format!("no address to dial {peer} at")));
        }
        let opts = DialOpts::peer_id(peer).addresses(all).condition(PeerCondition::Always).build();
        let conn = opts.connection_id();
        match self.swarm.dial(opts) {
            Ok(()) => {
                let (tx, rx) = oneshot::channel();
                self.tracked.insert(conn, tx);
                self.table_step(peer_table::Event::Dialing { peer, conn });
                Ok(Some((conn, rx)))
            }
            Err(DialError::DialPeerConditionFalse(_)) => Ok(None),
            Err(e) => Err(HostError::Dial(e.to_string())),
        }
    }

    /// Listen on `addr`, if the mode allows it: a home validator listens on
    /// no address but its onion service, which it sets up when built.
    fn listen_on(&mut self, addr: Multiaddr) -> Result<(), HostError> {
        if self.mode == Mode::Home && provisional::HOME_OUTBOUND_ONLY {
            return Err(HostError::Listen(format!(
                "a home validator listens on no address but its onion service; not {}",
                if is_onion(&addr) { "an onion address added later" } else { "a clearnet address" }
            )));
        }
        self.swarm.listen_on(addr).map(|_| ()).map_err(|e| HostError::Listen(why(&e)))
    }

    fn on_swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::Behaviour(e) => self.on_behaviour_event(e),
            SwarmEvent::ConnectionEstablished { peer_id, connection_id, endpoint, num_established, .. } => {
                let inbound = endpoint.is_listener();
                self.table_step(peer_table::Event::Established { peer: peer_id, conn: connection_id, inbound });
                self.connections.insert(connection_id, (peer_id, endpoint.get_remote_address().clone()));
                if !inbound {
                    self.dialed.insert(connection_id);
                }
                let clearnet = !self.all_tor && !is_onion(endpoint.get_remote_address());
                self.probe.opened(connection_id, peer_id, clearnet, Instant::now());
                self.redials.remove(&peer_id);
                self.rack_dial_ended(connection_id, Some(peer_id), true);
                if num_established.get() == 1 {
                    // The request and answer budgets of peers not connected
                    // go first at the limiters' bound.
                    self.limiter.lock().unwrap_or_else(|e| e.into_inner()).connected(peer_id);
                    self.answers.lock().unwrap_or_else(|e| e.into_inner()).connected(peer_id);
                    if let Some(c) = &self.chain {
                        c.peer_connected(peer_id);
                    }
                    self.emit(Event::PeerConnected(peer_id));
                }
            }
            SwarmEvent::ConnectionClosed { peer_id, connection_id, num_established, cause, .. }
                if num_established > 0 =>
            {
                self.table_step(peer_table::Event::Closed { peer: peer_id, conn: connection_id });
                self.probe.closed(connection_id);
                self.ping_failures.remove(&connection_id);
                self.connections.remove(&connection_id);
                self.dialed.remove(&connection_id);
                self.note_close(peer_id, connection_id, cause.as_ref());
            }
            SwarmEvent::ConnectionClosed { peer_id, connection_id, endpoint, cause, .. } => {
                self.table_step(peer_table::Event::Closed { peer: peer_id, conn: connection_id });
                self.probe.closed(connection_id);
                self.ping_failures.remove(&connection_id);
                self.connections.remove(&connection_id);
                self.dialed.remove(&connection_id);
                self.note_close(peer_id, connection_id, cause.as_ref());
                self.request_failures.remove(&peer_id);
                self.agents.remove(&peer_id);
                self.slow_peers.remove(&peer_id);
                self.no_gossip.remove(&peer_id);
                self.speaks_gossip.remove(&peer_id);
                self.refused_early.remove(&peer_id);
                // The peer's request budget stays with the limiter until it
                // has refilled: reconnecting does not reset it. It goes first
                // at the limiters' bound.
                self.limiter.lock().unwrap_or_else(|e| e.into_inner()).disconnected(&peer_id);
                self.answers.lock().unwrap_or_else(|e| e.into_inner()).disconnected(&peer_id);
                if let Some(c) = &self.chain {
                    c.peer_disconnected(&peer_id);
                }
                self.emit(Event::PeerDisconnected(peer_id));
                // In the relay fallback, a relayed connection that failed (a
                // circuit at its relay's limit, a relay gone) is redialed.
                let relayed = transport::is_circuit(endpoint.get_remote_address())
                    || self.dial_policy.relays.iter().any(|r| peer_of(r) == Some(peer_id));
                if relayed
                    && matches!(cause, Some(ConnectionError::IO(_)))
                    && !self.dial_policy.relays.is_empty()
                    && !self.banned.contains_key(&peer_id)
                {
                    let next = Instant::now() + provisional::RELAY_REDIAL_FIRST;
                    self.redials.entry(peer_id).or_insert(Redial { attempts: 0, next });
                }
            }
            SwarmEvent::NewListenAddr { address, .. } => {
                if self.announce.announces(&address) {
                    self.swarm.add_external_address(address.clone());
                }
                self.emit(Event::ListenAddr(address))
            }
            SwarmEvent::ExpiredListenAddr { address, .. } => {
                if !self.announce.external.contains(&address) {
                    self.swarm.remove_external_address(&address);
                }
            }
            SwarmEvent::OutgoingConnectionError { connection_id, peer_id, error, .. } => {
                tracing::debug!("outgoing connection failed: {error}");
                self.rack_dial_ended(connection_id, peer_id, false);
                let kind = match &error {
                    DialError::Denied { .. } => FailKind::Denied,
                    e => FailKind::of_words(&e.to_string()),
                };
                self.table_step(peer_table::Event::DialFailed { conn: connection_id, kind });
                if let DialError::Transport(tried) = &error {
                    for (addr, e) in tried {
                        if let libp2p::TransportError::Other(io) = e {
                            let failure = crate::DialFailure::of(io);
                            self.emit(Event::DialFailed { peer: peer_id, addr: addr.clone(), failure });
                        }
                    }
                }
            }
            SwarmEvent::IncomingConnectionError { error, .. } => {
                // B114: a limit refused a peer; said once a minute at most per
                // limit, in words that name it: only the inbound cap makes
                // the node full. The peer sees a connection that closes as
                // it opens, whichever it was.
                let (refusal, words) = match &error {
                    libp2p::swarm::ListenError::Denied { cause } => {
                        if let Some(e) = cause.downcast_ref::<libp2p::connection_limits::Exceeded>() {
                            let r = InboundRefusal::of(e);
                            (r, r.words(e))
                        } else if cause.downcast_ref::<crate::gate::NewPeerRateExceeded>().is_some() {
                            (InboundRefusal::NewIdentities, InboundRefusal::NewIdentities.line())
                        } else if cause.downcast_ref::<libp2p::allow_block_list::Blocked>().is_some() {
                            (InboundRefusal::Blocked, InboundRefusal::Blocked.line())
                        } else {
                            tracing::debug!("incoming connection failed: {error}");
                            return;
                        }
                    }
                    _ => {
                        tracing::debug!("incoming connection failed: {error}");
                        return;
                    }
                };
                let now = Instant::now();
                let last = self.refusals_logged_at.get(&refusal);
                if last.is_none_or(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
                    self.refusals_logged_at.insert(refusal, now);
                    tracing::info!("{words}");
                }
            }
            _ => {}
        }
    }

    fn on_behaviour_event(&mut self, event: BehaviourEvent) {
        match event {
            BehaviourEvent::Gossipsub(GateEvent::Message(a)) => self.on_gossip(a),
            BehaviourEvent::Gossipsub(GateEvent::Refused { peer, rate_limited, dropped }) => {
                let s = self.stats.entry(peer).or_default();
                s.rate_limited += rate_limited;
                s.dropped += dropped;
                if rate_limited > 0 {
                    self.update_app_score(peer);
                    self.check_score(peer);
                }
            }
            BehaviourEvent::Gossipsub(GateEvent::Gossipsub(gossipsub::Event::StreamAttemptsExceeded {
                peer_id,
                connection_id,
                inbound,
            })) => {
                // Gossipsub closes the connection (asked of the swarm before
                // this event, so before it closes: closed here); a redial
                // starts a fresh handler. Logged once a peer a minute,
                // counted every time.
                if self.connections.contains_key(&connection_id) {
                    self.closing.insert(connection_id);
                }
                if self.cap_logged.due(peer_id, Instant::now()) {
                    tracing::info!(%peer_id, inbound, "gossip went off on a connection to this peer; it is closed");
                }
                self.gossip_tx.send_modify(|g| {
                    if inbound {
                        g.disabled_inbound += 1;
                    } else {
                        g.disabled_outbound += 1;
                    }
                    g.last_disabled = Some(unix_now());
                });
            }
            BehaviourEvent::Gossipsub(GateEvent::Gossipsub(gossipsub::Event::InboundReadError {
                peer_id,
                decode_limit,
                ..
            })) => {
                // Gossipsub logged it at debug and dropped the stream; the
                // peer opens another to send more.
                tracing::debug!(%peer_id, decode_limit, "a gossip stream from this peer failed to read; dropped");
                self.gossip_tx.send_modify(|g| {
                    if decode_limit {
                        g.decode_limit_errors += 1;
                        g.last_decode_limit_error = Some(unix_now());
                    } else {
                        g.other_read_errors += 1;
                        g.last_other_read_error = Some(unix_now());
                    }
                });
            }
            BehaviourEvent::Gossipsub(GateEvent::Gossipsub(gossipsub::Event::GossipsubNotSupported {
                peer_id,
                connection_id,
            })) => {
                if self.no_gossip.insert(peer_id) {
                    tracing::info!(%peer_id, "a connection to this peer refused gossipsub");
                }
                self.gossip_tx.send_modify(|g| {
                    g.not_supported += 1;
                    g.last_not_supported = Some(unix_now());
                });
                if self.speaks_gossip.contains(&peer_id) {
                    self.close_refusal(peer_id, connection_id);
                } else {
                    self.refused_early.insert(peer_id, connection_id);
                }
            }
            BehaviourEvent::Gossipsub(GateEvent::Gossipsub(gossipsub::Event::SlowPeer {
                peer_id,
                failed_messages,
            })) => {
                let dropped = (failed_messages.priority + failed_messages.non_priority) as u64;
                if self.slow_peers.insert(peer_id, Instant::now()).is_none() {
                    tracing::info!(%peer_id, dropped, "gossip to this peer drops messages: its queue is full");
                }
                if dropped > 0 {
                    self.gossip_tx.send_modify(|g| {
                        g.queue_full_drops += dropped;
                        g.last_queue_full = Some(unix_now());
                    });
                }
            }
            BehaviourEvent::Gossipsub(GateEvent::Gossipsub(gossipsub::Event::Subscribed { peer_id, topic })) => {
                if let Some(topic) = self.topics.topic_of(&topic) {
                    self.emit(Event::Subscribed { peer: peer_id, topic });
                }
            }
            BehaviourEvent::SyncVotes(e) => self.on_sync(SyncProtocol::Votes, e),
            BehaviourEvent::SyncGrants(e) => self.on_sync(SyncProtocol::Grants, e),
            BehaviourEvent::SyncObjects(e) => self.on_sync(SyncProtocol::Objects, e),
            BehaviourEvent::SyncProofs(e) => self.on_sync(SyncProtocol::Proofs, e),
            BehaviourEvent::SyncHistory(e) => self.on_sync(SyncProtocol::History, e),
            BehaviourEvent::SyncPeers(e) => self.on_sync(SyncProtocol::Peers, e),
            BehaviourEvent::ChainGossip(e) => self.on_chain_gossip_event(e),
            BehaviourEvent::ChainBlocks(e) => self.on_chain_sync(ChainProtocol::Blocks, e),
            BehaviourEvent::ChainStatus(e) => self.on_chain_sync(ChainProtocol::Status, e),
            BehaviourEvent::ChainTdhLists(e) => self.on_chain_sync(ChainProtocol::TdhLists, e),
            BehaviourEvent::ChainKeep(e) => self.on_chain_keep(e),
            BehaviourEvent::ChainVotes(e) => self.on_votes_event(e),
            BehaviourEvent::ChainHomeBlock(e) => self.on_home_block_event(e),
            BehaviourEvent::Identify(identify::Event::Received { peer_id, connection_id, info }) => {
                let same_network = info.protocol_version == self.identify_version;
                self.table_step(peer_table::Event::Identified { peer: peer_id, conn: connection_id, same_network });
                self.on_identify(peer_id, info)
            }
            BehaviourEvent::Ping(e) => self.on_ping(e),
            BehaviourEvent::Kad(libp2p::kad::Event::InboundRequest {
                request: libp2p::kad::InboundRequest::AddProvider { record: Some(record) },
            }) => self.on_add_provider(record),
            _ => {}
        }
    }

    /// A provider record a peer asks this host to keep (Kademlia's
    /// ADD_PROVIDER; Kademlia has checked that the record names the peer
    /// that sent it). A host with no [`HostConfig::kad_provider_keys`]
    /// ignores it, as before. Otherwise, as [`providers`] says: first the
    /// key and the peer's budget, then the addresses at the IP addresses
    /// the peer's connections come from (its own, from the table of
    /// connections), then its place among the key's records. Kademlia
    /// answers GET_PROVIDERS from that store. Each outcome is counted
    /// ([`HostHandle::provider_records`]).
    fn on_add_provider(&mut self, mut record: libp2p::kad::ProviderRecord) {
        if !self.providers.is_on() {
            return;
        }
        let now = Instant::now();
        if !self.providers.takes(record.key.as_ref(), record.provider, now) {
            return;
        }
        let sources: Vec<std::net::IpAddr> = self.table.peers.get(&record.provider).map_or_else(Vec::new, |e| {
            e.conns
                .keys()
                .filter_map(|c| self.connections.get(c))
                .filter_map(|(_, remote)| providers::source_ip(remote))
                .collect()
        });
        let policy = &self.dial_policy;
        record.addresses.retain(|a| policy.learns(a));
        let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() else { return };
        if let Err(why) = self.providers.keep(kad.store_mut(), record, &sources, now, random_below) {
            tracing::debug!("a provider record was not kept: {why:?}");
        }
    }

    /// Report a verdict to gossipsub, unless gossipsub never saw this copy;
    /// whether gossipsub still had the message.
    fn report(&mut self, id: &MessageId, source: &PeerId, verdict: Validation, readmitted: bool) -> bool {
        !readmitted && self.gate().gossipsub_mut().report_message_validation_result(id, source, verdict.into())
    }

    /// A message the gate let in.
    fn on_gossip(&mut self, a: Admitted) {
        let now = Instant::now();
        // Too large or empty: rejected before the validator.
        if let Some(verdict) = validation::precheck(a.topic, &a.data) {
            self.gate().validated(a.charge);
            self.settle(&a.id, a.source, verdict, a.readmitted, now);
            return;
        }
        // A copy of a message already accepted or rejected, after gossipsub
        // forgot it: the same verdict, without the validator, and no second
        // delivery.
        if let Some(v) = self.verdicts.get(&a.id, now) {
            self.gate().validated(a.charge);
            self.gate().mark_settled(&a.id);
            match v {
                // Delivered and forwarded already: ignored. Gossipsub had
                // forgotten it, so it took a place in the global budgets
                // as a new message: it counts towards the sender's ignore
                // load, or replaying old valid messages would drain those
                // budgets for free (security review H4).
                Final::Accepted => {
                    self.report(&a.id, &a.source, Validation::Ignore, a.readmitted);
                    self.gate().limits().ignored(a.source, now);
                    self.stats.entry(a.source).or_default().replayed += 1;
                    self.update_app_score(a.source);
                    self.check_score(a.source);
                }
                // Relaying a known-invalid message costs as much as the first.
                Final::Rejected => {
                    let in_cache = self.report(&a.id, &a.source, Validation::Reject, a.readmitted);
                    self.stats.entry(a.source).or_default().record(Validation::Reject);
                    if !in_cache {
                        self.gate().limits().late_rejected(a.source, now);
                        self.stats.entry(a.source).or_default().late_rejected += 1;
                    }
                    self.update_app_score(a.source);
                    self.check_score(a.source);
                }
            }
            return;
        }
        let (place, charge) = match (a.place, a.charge) {
            (Some(place), charge) => (place, charge),
            (None, _) => match self.gate().admit_unreserved(a.source, a.data.len(), now) {
                Ok((place, charge)) => (place, Some(charge)),
                Err(refusal) => {
                    // Gossipsub holds it: ignored, and a later copy is let in.
                    self.report(&a.id, &a.source, Validation::Ignore, a.readmitted);
                    self.gate().mark_ignored(&a.id);
                    let s = self.stats.entry(a.source).or_default();
                    if refusal.is_peers_doing() {
                        s.rate_limited += 1;
                        self.gate().limits().ignored(a.source, now);
                        self.update_app_score(a.source);
                        self.check_score(a.source);
                    } else {
                        s.dropped += 1;
                    }
                    return;
                }
            },
        };
        self.validations.push(Job {
            id: a.id,
            source: a.source,
            topic: a.topic,
            data: a.data,
            place,
            charge,
            received: a.received,
            readmitted: a.readmitted,
        });
        self.dispatch();
    }

    /// Start validations while workers are free, peers in turn. A message
    /// past its deadline is ignored instead.
    fn dispatch(&mut self) {
        while self.validations.running < provisional::VALIDATION_WORKERS {
            let Some(job) = self.validations.next() else { break };
            let now = Instant::now();
            if now.saturating_duration_since(job.received) >= self.validation_deadline {
                self.expire(job, now);
                continue;
            }
            self.validations.running += 1;
            let validator = self.validator.clone();
            let results = self.validated_tx.clone();
            tokio::spawn(async move {
                let (verdict, job) = validate_blocking(validator, job).await;
                let _ = results.send(Validated { job, verdict }).await;
            });
        }
    }

    /// A message waited past its deadline: ignored unvalidated, before it
    /// leaves gossipsub's cache. Its relayer sent more than its share, so it
    /// counts towards the relayer's ignore load; a later copy is validated.
    fn expire(&mut self, job: Job, now: Instant) {
        self.gate().validated(job.charge);
        self.report(&job.id, &job.source, Validation::Ignore, job.readmitted);
        self.gate().mark_ignored(&job.id);
        self.gate().limits().ignored(job.source, now);
        self.stats.entry(job.source).or_default().expired += 1;
        self.update_app_score(job.source);
        self.check_score(job.source);
    }

    fn on_validated(&mut self, v: Validated) {
        self.validations.running = self.validations.running.saturating_sub(1);
        let Validated { job, verdict } = v;
        self.gate().validated(job.charge);
        // Accept only what can be delivered.
        let verdict =
            if verdict == Validation::Accept && self.messages.is_closed() { Validation::Ignore } else { verdict };
        let now = Instant::now();
        let in_cache = self.settle(&job.id, job.source, verdict, job.readmitted, now);
        if verdict == Validation::Accept {
            if in_cache {
                // Gossipsub forwards it now.
                self.vote_sent(job.topic);
            } else {
                // Gossipsub could not forward it: forward it once gossipsub
                // has forgotten the ID.
                self.stats.entry(job.source).or_default().late_accepted += 1;
                self.forward_late(job.topic, &job.id, job.data.clone(), now);
            }
            job.place.send(GossipMessage {
                topic: job.topic,
                id: job.id,
                propagation_source: job.source,
                data: job.data,
            });
        }
        self.dispatch();
    }

    /// Record a verdict: report it to gossipsub (Accept forwards the message)
    /// unless gossipsub never saw this copy, keep it if final, and update the
    /// relaying peer's statistics and score. Returns whether gossipsub still
    /// had the message.
    fn settle(&mut self, id: &MessageId, source: PeerId, verdict: Validation, readmitted: bool, now: Instant) -> bool {
        let in_cache = self.report(id, &source, verdict, readmitted);
        self.stats.entry(source).or_default().record(verdict);
        match verdict {
            Validation::Accept => {
                self.verdicts.insert(id, Final::Accepted, now);
                self.gate().mark_settled(id);
                self.gate().limits().accepted(source, now);
            }
            Validation::Reject => {
                self.verdicts.insert(id, Final::Rejected, now);
                self.gate().mark_settled(id);
                if !in_cache {
                    // Gossipsub's P4 cannot see it: the application score
                    // charges it instead.
                    self.gate().limits().late_rejected(source, now);
                    self.stats.entry(source).or_default().late_rejected += 1;
                }
                tracing::debug!("rejected a message");
            }
            Validation::Ignore => {
                self.gate().mark_ignored(id);
                self.gate().limits().ignored(source, now);
            }
        }
        self.update_app_score(source);
        if verdict != Validation::Accept {
            self.check_score(source);
        }
        in_cache
    }

    /// A message on `topic` went to gossipsub to send: if a daily vote,
    /// [`HostHandle::daily_votes_sent`] moves on.
    fn vote_sent(&self, topic: Topic) {
        if topic == Topic::Votes {
            self.votes_tx.send_replace(Some(Instant::now()));
        }
    }

    /// Queue an accepted message gossipsub could not forward, to publish once
    /// gossipsub has forgotten its ID. The oldest go first past the byte
    /// bound.
    fn forward_late(&mut self, topic: Topic, id: &MessageId, data: Vec<u8>, now: Instant) {
        let due = self.gate().forgets_at(id, now).unwrap_or(now);
        let give_up = due + self.duplicate_cache_time;
        self.late_bytes += data.len();
        self.late.push_back(LateForward { due, give_up, topic, data, tries: 0 });
        while self.late_bytes > provisional::MAX_LATE_FORWARD_BYTES {
            let Some(old) = self.late.pop_front() else { break };
            self.late_bytes -= old.data.len();
        }
    }

    /// Gossipsub's application score (P5) for `peer`: the rejected share of
    /// its messages, its late rejects and its ignore flood.
    fn update_app_score(&mut self, peer: PeerId) {
        let now = Instant::now();
        let rejected = self.stats.get(&peer).map_or(0.0, PeerStats::app_score);
        let (proven_threshold, unproven_threshold) =
            (self.ignore_flood_threshold, self.ignore_flood_threshold_unproven);
        let limits = self.gate().limits();
        // A fresh identity that floods is dropped sooner (security review
        // H4).
        let threshold = if limits.is_proven(&peer) { proven_threshold } else { unproven_threshold };
        let load = limits.ignore_load(&peer, now);
        let late = limits.late_rejects(&peer, now);
        let score = rejected + scoring::ignore_flood_score(load, threshold) + scoring::late_reject_score(late);
        self.gate().gossipsub_mut().set_application_score(&peer, score);
    }

    fn on_sync(&mut self, protocol: SyncProtocol, event: request_response::Event<codec::Request, Bytes>) {
        use request_response::{Event as E, Message as M};
        match event {
            E::Message { peer, message: M::Request { request_id, request, channel }, .. } => {
                // The codec admitted it (in-flight count and byte budgets)
                // before reading its body; the admission rides with the
                // responder, then with the answer, until it is written or
                // the request fails.
                let codec::Request { data, admission } = request;
                let responder =
                    SyncResponder { protocol, request_id, peer, channel, admission, received: Instant::now() };
                let request = SyncRequest { peer, protocol, request: data, responder };
                if let Err(e) = self.requests.try_send(request) {
                    // Dropping the request refuses it and ends its admission.
                    self.stats.entry(peer).or_default().requests_refused += 1;
                    tracing::debug!(%protocol, "sync request refused: {e}");
                }
            }
            E::Message { peer, message: M::Response { request_id, response }, .. } => {
                self.request_failures.remove(&peer);
                self.backoffs.answered(&(peer, protocol));
                if let Some(reply) = self.pending.remove(&(protocol, request_id)) {
                    let _ = reply.send(Ok(Vec::from(response)));
                }
            }
            E::OutboundFailure { peer, connection_id, request_id, error } => {
                let reason = error.to_string();
                if let Some(reply) = self.pending.remove(&(protocol, request_id)) {
                    let e = if matches!(error, request_response::OutboundFailure::UnsupportedProtocols) {
                        HostError::Unsupported(reason.clone())
                    } else {
                        HostError::Request(RequestError::outbound(&error))
                    };
                    let _ = reply.send(Err(e));
                }
                // A dial that failed is no connection that answers nothing.
                // Nor is a `/peers` request that failed in any way: an older
                // release has no `/peers`, and a relay holds its answers
                // behind daily votes, for minutes in a vote window, and drops
                // one held too long. A slow or missing answer is no fault
                // (design 4.2), and asking each hour must not close a
                // connection that works. Every other protocol is one a peer
                // of this network speaks and answers at once, so a stream it
                // won't take, or a request it leaves unanswered, counts.
                //
                // Over Tor (the request's own connection) a timeout, an end
                // unanswered or a refusal backs the protocol off for that
                // peer instead: a home's onion host capped at its floors
                // answers slowly by design (the coordinator, 11 November). A
                // protocol violation still counts; a stalled circuit is the
                // pings' to catch.
                let peers = protocol == SyncProtocol::Peers;
                if !matches!(error, request_response::OutboundFailure::DialFailure) && !peers {
                    if backs_off(self.rides_tor(connection_id, &peer), &error) {
                        self.back_off(peer, protocol, &reason);
                    } else {
                        self.on_request_failed(peer, protocol, reason);
                    }
                }
            }
            E::ResponseSent { request_id, .. } | E::InboundFailure { request_id, .. } => {
                // The answer is written, or will never be: its admission and
                // its charge end here.
                self.answering.remove(&(protocol, request_id));
            }
        }
    }

    /// Whether a request on `conn` to `peer` rode Tor, from this host's
    /// side: every connection does on a Tor host, and an onion address's
    /// does anywhere; with the connection gone, any of the peer's.
    fn rides_tor(&self, conn: ConnectionId, peer: &PeerId) -> bool {
        rides_tor(self.all_tor, &self.connections, conn, peer)
    }

    /// Over Tor a request of `protocol` to `peer` timed out, ended
    /// unanswered or was refused: no more of them to that peer for
    /// [`HostConfig::sync_backoff`]. Toward a broken peer only every
    /// [`provisional::SYNC_BACKOFFS_TO_BROKEN`] in a row with no answer of
    /// it between, one failure: a peer that pings and never answers is
    /// dropped in the end, a slow one never.
    fn back_off(&mut self, peer: PeerId, protocol: SyncProtocol, reason: &str) {
        let now = Instant::now();
        let backoff = backoff_of(self.sync_backoff, (self.backoff_draw.0)());
        self.backoffs.start((peer, protocol), now + backoff, now);
        self.stats.entry(peer).or_default().request_backoffs += 1;
        tracing::info!(
            %peer,
            %protocol,
            secs = backoff.as_secs(),
            "a sync request over Tor failed ({reason}); no more of these to this peer for a while"
        );
        let to = provisional::SYNC_BACKOFFS_TO_BROKEN;
        if self.backoffs.run_up((peer, protocol), to) {
            self.on_request_failed(
                peer,
                protocol,
                format!("{to} backoffs in a row with no answer, the last: {reason}"),
            );
        }
    }

    /// A sync request to `peer` failed: a reset or closed stream, a
    /// timeout, a protocol it does not speak (except `/peers`). After
    /// [`HostConfig::broken_after_failures`] in a row on a connected peer,
    /// its connections are closed and [`Event::PeerBroken`] reported: over
    /// Tor a connection's circuit can turn slow or stall while the
    /// connection stays up, and nothing else would close it.
    fn on_request_failed(&mut self, peer: PeerId, protocol: SyncProtocol, reason: String) {
        if self.broken_after_failures == 0 || !self.swarm.is_connected(&peer) {
            return;
        }
        let n = self.request_failures.entry(peer).or_default();
        *n += 1;
        let n = *n;
        if n < self.broken_after_failures {
            return;
        }
        self.request_failures.remove(&peer);
        tracing::info!(
            %peer,
            %protocol,
            "the last {n} sync requests to this peer failed ({reason}); closing its connections to dial it again"
        );
        let addrs: Vec<Multiaddr> =
            self.connections.values().filter(|(p, _)| *p == peer).map(|(_, a)| a.clone()).collect();
        self.close_peer(peer);
        let reason = format!("{n} sync requests in a row failed ({reason})");
        self.emit(Event::PeerBroken { peer, addrs, reason });
    }

    /// What the probe is told before each step: the chain's sends noted
    /// since the last ([`HostHandle::note_lower_ranked`]), and the bytes
    /// counted so far.
    fn probe_counts(&mut self, now: Instant) {
        let mut noted: Vec<(PeerId, Instant)> =
            self.noted.peers.lock().unwrap_or_else(|e| e.into_inner()).drain().collect();
        noted.sort_by_key(|(_, at)| *at);
        for (peer, at) in noted {
            self.probe.carried(peer, at);
        }
        let lower = self.peers_answered + self.noted.bytes.load(std::sync::atomic::Ordering::Relaxed);
        let lower_wire = self.noted.lower_wire();
        self.probe.counted_wire(self.wire.load(std::sync::atomic::Ordering::Relaxed), lower_wire, lower, now);
    }

    /// One round of the delay probe: the probed set pinged, while
    /// lower-ranked bytes went within the second (over Tor, within
    /// [`crate::probe::TorProbe::active_for`]).
    fn probe_round(&mut self) {
        let votes = self.topics.hash(Topic::Votes);
        let mesh: HashSet<PeerId> = self.gate().gossipsub().mesh_peers(&votes).copied().collect();
        let now = Instant::now();
        self.probe_counts(now);
        for (peer, conn) in self.probe.due(now, &mesh) {
            self.swarm.behaviour_mut().ping.probe(peer, conn);
            self.traffic.probe_sent();
        }
        // Probes out read more as they wait, and readings go stale.
        let view = self.probe.view(now);
        self.delay_tx.send_if_modified(|v| {
            let changed = *v != view;
            if changed {
                *v = view;
            }
            changed
        });
    }

    /// Closes `conn`, noted as closed here; false if it wasn't open.
    fn close_conn(&mut self, conn: ConnectionId) -> bool {
        let open = self.swarm.close_connection(conn);
        if open {
            self.closing.insert(conn);
        }
        open
    }

    /// Closes every connection of `peer`, each noted as closed here.
    fn close_peer(&mut self, peer: PeerId) {
        self.mark_closing_peer(peer);
        let _ = self.swarm.disconnect_peer_id(peer);
    }

    /// Notes every open connection of `peer` as closed here, for a close
    /// asked now (here, or by a behaviour: the ban list's).
    fn mark_closing_peer(&mut self, peer: PeerId) {
        self.closing.extend(self.connections.iter().filter(|(_, (p, _))| *p == peer).map(|(c, _)| *c));
    }

    /// Connection `conn` of `peer` closed, as the swarm said (`cause`):
    /// counted by its cause ([`HostHandle::connection_closes`]), and logged
    /// at most one line a cause in [`crate::closes::CLOSE_LOG_EVERY`], with
    /// the connections still open (and an I/O error's text).
    fn note_close(&mut self, peer: PeerId, conn: ConnectionId, cause: Option<&ConnectionError>) {
        let kind = crate::closes::CloseCause::of(self.closing.remove(&conn), cause);
        self.closes_tx.send_modify(|c| c.add(kind, unix_now()));
        if let Some(held) = self.close_log.due(kind, Instant::now()) {
            let error = match cause {
                Some(ConnectionError::IO(e)) => Some(e),
                _ => None,
            };
            tracing::info!(%peer, "{}", crate::closes::close_line(kind, error, self.connections.len(), held));
        }
    }

    /// A ping on one connection. Its round trip is a reading for the delay
    /// probe; a probe's timeout reads as its whole wait. After
    /// [`HostConfig::broken_after_ping_failures`] failures in a row of the
    /// pings every [`HostConfig::ping`] interval (15 s; a home's onion host's
    /// 60 s), the connection is closed and [`Event::PeerBroken`] reported
    /// (libp2p's ping only reports them). A probe's ping that fails never
    /// counts; the stream opened after it, if its negotiation fails, does
    /// (`pinger::Config::closes_a_stall_within`).
    fn on_ping(&mut self, e: crate::pinger::Event) {
        let crate::pinger::Event { peer, connection, result, probe } = e;
        let now = Instant::now();
        self.probe_counts(now);
        let reading = match &result {
            Ok(rtt) => self.probe.ping(connection, *rtt, probe, now),
            Err(crate::pinger::Failure::Timeout) if probe => {
                self.probe.timed_out(connection, self.ping_config.probe_timeout(), now)
            }
            Err(crate::pinger::Failure::Unsupported) => {
                self.probe.unsupported(connection, now);
                false
            }
            Err(_) if probe => {
                self.probe.lost(connection);
                false
            }
            Err(_) => false,
        };
        if reading {
            self.delay_tx.send_replace(self.probe.view(now));
        }
        if probe {
            return;
        }
        let failure = match result {
            Ok(_) => {
                self.ping_failures.remove(&connection);
                return;
            }
            // A peer without ping says nothing about the connection.
            Err(crate::pinger::Failure::Unsupported) => return,
            Err(f) => f,
        };
        if self.broken_after_ping_failures == 0 {
            return;
        }
        let n = self.ping_failures.entry(connection).or_default();
        *n += 1;
        let n = *n;
        if n < self.broken_after_ping_failures {
            return;
        }
        self.ping_failures.remove(&connection);
        tracing::info!(%peer, "{n} pings in a row failed on a connection to this peer ({failure}); closing it");
        let addrs = self.connections.get(&connection).map(|(_, a)| a.clone()).into_iter().collect();
        if self.close_conn(connection) {
            let reason = format!("{n} pings in a row failed ({failure})");
            self.emit(Event::PeerBroken { peer, addrs, reason });
        }
    }

    /// A connection of `peer` refused gossipsub, which its identify lists:
    /// closed, so that a redial starts both ends' handlers afresh, unless
    /// one of its connections was closed so within
    /// [`provisional::GOSSIP_REFUSAL_CLOSE_EVERY`] (a peer that always
    /// refuses drives no redial loop).
    fn close_refusal(&mut self, peer: PeerId, conn: ConnectionId) {
        let now = Instant::now();
        let every = provisional::GOSSIP_REFUSAL_CLOSE_EVERY;
        if self.refusal_closed.get(&peer).is_some_and(|at| now.saturating_duration_since(*at) < every) {
            return;
        }
        if self.close_conn(conn) {
            self.refusal_closed.insert(peer, now);
            tracing::info!(%peer, "a connection to this peer refused gossipsub, which it speaks; closed it");
            self.gossip_tx.send_modify(|g| {
                g.refusal_closes += 1;
                g.last_refusal_close = Some(unix_now());
            });
        }
    }

    fn on_identify(&mut self, peer: PeerId, info: identify::Info) {
        if info.protocol_version != self.identify_version {
            // The table of connections closes it.
            return;
        }
        self.home_block_identified(&peer, &info.protocols);
        if info.protocols.iter().any(|p| p.as_ref().starts_with("/meshsub/")) {
            self.speaks_gossip.insert(peer);
            if let Some(conn) = self.refused_early.remove(&peer) {
                self.close_refusal(peer, conn);
            }
        }
        // Connected peers only: an identify that arrives after the peer's
        // last connection closed is not kept.
        if self.swarm.is_connected(&peer) {
            self.agents.insert(peer, protocols::sanitized_agent(&info.agent_version));
        }
        // A peer let go stays out of Kademlia's table, though it connects
        // in ([`HostHandle::let_go`]): a relay checking a home.
        if info.protocols.iter().any(|p| p.as_ref() == KAD_PROTOCOL) && !self.swarm.behaviour().held.holds(&peer) {
            // Kademlia gets a few of the peer's addresses, public ones only
            // (private and loopback ones too on a private test network), and
            // in the relay fallback circuit addresses only: direct ones would
            // never be dialed. Identify lets a peer announce hundreds, as
            // often as it likes (security review H5).
            let policy = &self.dial_policy;
            let private = self.announce.private;
            let offered =
                info.listen_addrs.into_iter().filter(|a| policy.learns(a) && (private || is_public_or_named(a)));
            if let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() {
                let held = kad_addresses(kad, peer);
                for addr in self.kad_addrs.learn(peer, held, offered, Instant::now()) {
                    kad.add_address(&peer, addr);
                }
            }
        }
    }

    fn check_score(&mut self, peer: PeerId) {
        if self.banned.contains_key(&peer) {
            return;
        }
        let Some(score) = self.gate().gossipsub().peer_score(&peer) else { return };
        if score < provisional::SCORE_GRAYLIST_THRESHOLD {
            tracing::info!(%peer, score, "peer below the graylist threshold; blocking it");
            // The ban list closes its connections: closed here.
            self.mark_closing_peer(peer);
            self.swarm.behaviour_mut().blocked.block_peer(peer);
            self.banned.insert(peer, Instant::now() + provisional::BAN_DURATION);
            self.redials.remove(&peer);
            if self.banned.len() > provisional::MAX_BANNED_PEERS {
                // The oldest ban goes first: a fresh identity is never reused.
                let oldest = self.banned.iter().min_by_key(|(_, until)| **until).map(|(p, _)| *p);
                if let Some(p) = oldest {
                    self.banned.remove(&p);
                    self.swarm.behaviour_mut().blocked.unblock_peer(p);
                }
            }
            self.emit(Event::PeerBanned { peer, score });
        }
    }

    /// Move the limiter's refusal counts into the peer statistics.
    fn absorb_refusals(&mut self) {
        let refusals = self.limiter.lock().unwrap_or_else(|e| e.into_inner()).take_refusals();
        for (peer, n) in refusals {
            self.stats.entry(peer).or_default().requests_refused += n;
        }
    }

    /// Every [`provisional::SWEEP_INTERVAL`]: messages past their validation
    /// deadline, late forwards that are due, redials that are due.
    fn sweep(&mut self) {
        self.table_step(peer_table::Event::Tick);
        let now = Instant::now();
        self.backoffs.prune(now);
        for job in self.validations.expired(self.validation_deadline, now) {
            self.expire(job, now);
        }
        self.dispatch();

        let mut keep = VecDeque::new();
        while let Some(mut f) = self.late.pop_front() {
            if f.due > now {
                keep.push_back(f);
                continue;
            }
            let hash = self.topics.hash(f.topic);
            let retry = match self.gate().publish(hash, f.data.clone()) {
                Ok(_) => {
                    self.vote_sent(f.topic);
                    false
                }
                // Gossipsub still holds the ID: it forgets expired IDs when
                // it next takes in a message.
                Err(PublishError::Duplicate) => now < f.give_up,
                Err(e) => {
                    tracing::debug!("late forward deferred: {e}");
                    f.tries += 1;
                    f.tries < LATE_FORWARD_TRIES
                }
            };
            if retry {
                f.due = now + provisional::SWEEP_INTERVAL;
                keep.push_back(f);
            } else {
                self.late_bytes -= f.data.len();
            }
        }
        self.late = keep;

        let due: Vec<PeerId> = self.redials.iter().filter(|(_, r)| r.next <= now).map(|(p, _)| *p).collect();
        for peer in due {
            let Some(opts) = self.dial_policy.redial(peer) else {
                self.redials.remove(&peer);
                continue;
            };
            tracing::debug!(%peer, "redialing through the relays");
            if let Err(e) = self.swarm.dial(opts) {
                tracing::debug!("redial failed: {e}");
            }
            let r = self.redials.get_mut(&peer).expect("due redial");
            r.attempts += 1;
            if r.attempts >= provisional::RELAY_REDIAL_ATTEMPTS {
                self.redials.remove(&peer);
            } else {
                let wait = provisional::RELAY_REDIAL_FIRST.saturating_mul(1 << r.attempts.min(16));
                r.next = now + wait.min(provisional::RELAY_REDIAL_MAX);
            }
        }
    }

    fn maintain(&mut self) {
        let now = Instant::now();
        // A peer whose gossip queue dropped nothing for a while is back.
        let quiet: Vec<PeerId> = self
            .slow_peers
            .iter()
            .filter(|(_, at)| now.saturating_duration_since(**at) >= provisional::SLOW_PEER_QUIET)
            .map(|(p, _)| *p)
            .collect();
        for peer in quiet {
            self.slow_peers.remove(&peer);
            tracing::info!(%peer, "gossip to this peer drops no more messages");
        }
        let every = provisional::GOSSIP_REFUSAL_CLOSE_EVERY;
        self.refusal_closed.retain(|_, at| now.saturating_duration_since(*at) < every);
        self.cap_logged.prune(now);
        let expired: Vec<PeerId> = self.banned.iter().filter(|(_, until)| **until <= now).map(|(p, _)| *p).collect();
        for peer in expired {
            self.banned.remove(&peer);
            self.swarm.behaviour_mut().blocked.unblock_peer(peer);
        }
        self.absorb_refusals();
        self.limiter.lock().unwrap_or_else(|e| e.into_inner()).prune(now);
        let connected: Vec<PeerId> = self.swarm.connected_peers().copied().collect();
        for peer in &connected {
            // Ignore loads and late rejects decay: refresh the application
            // score first.
            self.update_app_score(*peer);
            self.check_score(*peer);
        }
        self.gate().limits().prune(now);
        self.chain_maintain(now);
        if self.stats.len() > MAX_STATS_ENTRIES {
            let keep: HashSet<PeerId> = connected.into_iter().chain(self.banned.keys().copied()).collect();
            self.stats.retain(|p, _| keep.contains(p));
        }
        tracing::trace!(
            waiting = self.validations.waiting(),
            answering = self.answering.len(),
            late = self.late.len(),
            "maintenance"
        );
    }
}

/// Wait until `due`; forever if `None`.
async fn until(due: Option<Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due.into()).await,
        None => std::future::pending().await,
    }
}

/// Run the validator on tokio's blocking pool. A validator that panics
/// ignores the message.
async fn validate_blocking(validator: Arc<dyn MessageValidator>, mut job: Job) -> (Validation, Job) {
    let (topic, source, data) = (job.topic, job.source, std::mem::take(&mut job.data));
    let r = tokio::task::spawn_blocking(move || {
        let verdict = validator.validate(topic, &source, &data);
        (verdict, data)
    })
    .await;
    match r {
        Ok((verdict, data)) => {
            job.data = data;
            (verdict, job)
        }
        Err(e) => {
            tracing::warn!("the validator failed: {e}");
            (Validation::Ignore, job)
        }
    }
}

/// An index below `n` (which is not 0), picked at random: the provider
/// record that makes room on a full key ([`providers::admit`]). Not for
/// secrets: std's per-process random hash keys, fresh for each call.
fn random_below(n: usize) -> usize {
    use std::hash::{BuildHasher, RandomState};
    (RandomState::new().hash_one(Instant::now()) % n.max(1) as u64) as usize
}

/// The addresses Kademlia's routing table holds for `peer` (without their
/// `/p2p` suffix); `None` if the peer has no entry there, or a pending one.
fn kad_addresses(
    kad: &mut libp2p::kad::Behaviour<libp2p::kad::store::MemoryStore>,
    peer: PeerId,
) -> Option<Vec<Multiaddr>> {
    let bucket = kad.kbucket(peer)?;
    let entry = bucket.iter().find(|e| *e.node.key.preimage() == peer)?;
    Some(entry.node.value.iter().map(without_peer).collect())
}

/// `addr` without a trailing `/p2p/<id>`.
/// An error with its causes: a transport's own error says nothing of the
/// I/O error under it (a listen refused on Windows read "tcp/49700: ").
fn why(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        let c_s = c.to_string();
        if !c_s.is_empty() && !s.contains(&c_s) {
            s = if s.is_empty() { c_s } else { format!("{s}: {c_s}") };
        }
        cause = c.source();
    }
    s
}

fn without_peer(addr: &Multiaddr) -> Multiaddr {
    let mut a = addr.clone();
    if matches!(a.iter().last(), Some(Protocol::P2p(_))) {
        a.pop();
    }
    a
}

/// How long the host trusts its own record of the addresses it gave
/// Kademlia for a peer Kademlia shows no entry for: a pending entry (its
/// bucket full) is applied or dropped within Kademlia's pending timeout.
const KAD_RECORD_TRUST: Duration = Duration::from_secs(60);

/// The addresses the host gave Kademlia, per peer (security review H5):
/// Kademlia keeps every address it is given and does work linear in their
/// number for each new one, so the host gives it at most
/// [`provisional::MAX_KAD_ADDRS_PER_PEER`] per peer. What Kademlia holds is
/// read from its routing table; for a peer with no visible entry (a pending
/// one) the host's own recent record stands in. As many peers are recorded
/// as the host's limiters keep ([`HostConfig::limiter_peers`], never fewer
/// than [`provisional::MAX_KAD_ADDR_PEERS`]); the least recently taught is
/// forgotten first. At a rack's 20,520 the map takes about 4 MiB of slots
/// (120 bytes a pair), and the addresses, which the record shares with the
/// copies given Kademlia.
#[derive(Debug)]
struct KadAddrs {
    peers: HashMap<PeerId, (Instant, Vec<Multiaddr>)>,
    /// The most peers recorded.
    max_peers: usize,
}

impl Default for KadAddrs {
    fn default() -> Self {
        Self::with_max_peers(provisional::MAX_KAD_ADDR_PEERS)
    }
}

impl KadAddrs {
    /// A record of at most `max_peers` peers.
    fn with_max_peers(max_peers: usize) -> Self {
        Self { peers: HashMap::new(), max_peers: max_peers.max(1) }
    }

    /// Of `offered`, the addresses to give Kademlia for `peer`, which holds
    /// `held` (`None`: no visible entry): new ones, until it holds the
    /// bound.
    fn learn(
        &mut self,
        peer: PeerId,
        held: Option<Vec<Multiaddr>>,
        offered: impl IntoIterator<Item = Multiaddr>,
        now: Instant,
    ) -> Vec<Multiaddr> {
        let mut known = match held {
            Some(h) => h,
            None => match self.peers.get(&peer) {
                Some((at, record)) if now.saturating_duration_since(*at) < KAD_RECORD_TRUST => record.clone(),
                _ => Vec::new(),
            },
        };
        let mut out = Vec::new();
        for a in offered {
            if known.len() >= provisional::MAX_KAD_ADDRS_PER_PEER {
                break;
            }
            let a = without_peer(&a);
            if !known.contains(&a) {
                known.push(a.clone());
                out.push(a);
            }
        }
        if !out.is_empty() {
            if !self.peers.contains_key(&peer) && self.peers.len() >= self.max_peers {
                let oldest = self.peers.iter().min_by_key(|(_, (at, _))| *at).map(|(p, _)| *p);
                if let Some(p) = oldest {
                    self.peers.remove(&p);
                }
            }
            self.peers.insert(peer, (now, known));
        }
        out
    }
}

/// The peer ID at the end of a multiaddr, if any.
pub fn peer_of(addr: &Multiaddr) -> Option<PeerId> {
    match addr.iter().last() {
        Some(Protocol::P2p(p)) => Some(p),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The host's upkeep forgets the peers whose cap line is a minute old,
    /// and keeps the newer.
    #[tokio::test]
    async fn the_hosts_upkeep_prunes_the_cap_log() {
        let (mut host, _, _) =
            Host::new(HostConfig::memory(Identity::FreshPerSession, vec![]), crate::AcceptAll).unwrap();
        let (old, new) = (PeerId::random(), PeerId::random());
        let now = Instant::now();
        let then = now.checked_sub(provisional::GOSSIP_CAP_LOG_EVERY + Duration::from_secs(1)).expect("a minute ago");
        assert!(host.cap_logged.due(old, then) && host.cap_logged.due(new, now));
        host.maintain();
        assert!(!host.cap_logged.at.contains_key(&old), "the old line forgotten");
        assert!(host.cap_logged.at.contains_key(&new), "the new one kept");
    }

    /// The review's L1: a peer that trips gossipsub's stream-attempt cap in
    /// a loop is logged once a minute; another peer, and the same one a
    /// minute on, are logged again.
    #[test]
    fn a_peer_tripping_the_cap_in_a_loop_is_logged_once_a_minute() {
        let mut log = LogEvery::new(provisional::GOSSIP_CAP_LOG_EVERY);
        let (p, q) = (PeerId::random(), PeerId::random());
        let t0 = Instant::now();
        let trips = (0..100u64).filter(|i| log.due(p, t0 + Duration::from_millis(500 * i))).count();
        assert_eq!(trips, 1, "100 trips in 50 s, one line");
        assert!(log.due(q, t0 + Duration::from_secs(1)), "another peer has its own line");
        assert!(log.due(p, t0 + provisional::GOSSIP_CAP_LOG_EVERY), "a minute on, a line again");
        log.prune(t0 + Duration::from_secs(200));
        assert!(log.at.is_empty(), "forgotten after a minute");
    }

    /// Over Tor a noted send costs its whole cells: 2,048 bytes are 5 cells,
    /// 2,570 wire bytes; 1 byte is one. Elsewhere its bytes.
    #[test]
    fn a_noted_send_costs_its_cells_over_tor() {
        let tor = Noted { cells: true, ..Noted::default() };
        assert_eq!(tor.wire_of(2_048), 5 * 514);
        assert_eq!(tor.wire_of(1), 514);
        assert_eq!(Noted::default().wire_of(2_048), 2_048);
    }

    /// Over Tor a timeout, a closed connection, an end of file or a reset
    /// backs the protocol off; a protocol the peer doesn't speak and bytes
    /// that break the codec still count toward a broken peer, and on
    /// clearnet everything does.
    #[test]
    fn over_tor_a_slow_answer_backs_off_and_a_violation_counts() {
        use request_response::OutboundFailure as F;
        use std::io::{Error, ErrorKind};
        let io = |k: ErrorKind| F::Io(Error::new(k, "x"));
        for e in [F::Timeout, F::ConnectionClosed, io(ErrorKind::UnexpectedEof), io(ErrorKind::ConnectionReset)] {
            assert!(backs_off(true, &e), "{e:?}");
            assert!(!backs_off(false, &e), "clearnet: {e:?}");
        }
        for e in [F::UnsupportedProtocols, F::DialFailure, io(ErrorKind::InvalidData)] {
            assert!(!backs_off(true, &e), "{e:?}");
        }
    }

    /// Over Tor from the request's own connection: a peer reached both on
    /// an onion address and on clearnet backs off over the onion one and
    /// counts toward broken over the clearnet one; with the connection gone,
    /// any onion one of the peer's makes it Tor; a Tor host's every
    /// connection is.
    #[test]
    fn a_request_rides_tor_by_its_own_connection() {
        let peer = PeerId::random();
        let other = PeerId::random();
        let onion: Multiaddr =
            "/onion3/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd:1234".parse().expect("onion");
        let clear: Multiaddr = "/ip4/192.0.2.7/tcp/4001".parse().expect("ip4");
        let c = |n: usize| ConnectionId::new_unchecked(n);
        let conns: HashMap<ConnectionId, (PeerId, Multiaddr)> =
            [(c(1), (peer, onion.clone())), (c(2), (peer, clear.clone())), (c(3), (other, clear))].into();
        assert!(rides_tor(false, &conns, c(1), &peer), "the onion connection");
        assert!(!rides_tor(false, &conns, c(2), &peer), "the clearnet one");
        assert!(rides_tor(false, &conns, c(9), &peer), "gone: the peer has an onion one");
        assert!(!rides_tor(false, &conns, c(9), &other), "gone: only clearnet ones");
        assert!(rides_tor(true, &conns, c(2), &peer), "a Tor host's every connection");
        use request_response::OutboundFailure as F;
        assert!(backs_off(rides_tor(false, &conns, c(1), &peer), &F::Timeout), "backs off over the onion one");
        assert!(!backs_off(rides_tor(false, &conns, c(2), &peer), &F::Timeout), "counts over the clearnet one");
    }

    /// A backoff's length maps its draw onto 90 to 150 s at 2 minutes: 0 to
    /// 90 s, 1 to 150 s, a half to the base.
    #[test]
    fn a_backoff_is_drawn_within_a_quarter_of_its_base() {
        let base = Duration::from_secs(120);
        assert_eq!(backoff_of(base, 0.0), Duration::from_secs(90));
        assert_eq!(backoff_of(base, 1.0), Duration::from_secs(150));
        assert_eq!(backoff_of(base, 0.5), base);
    }

    /// The draw production uses, `BackoffDraw::default()`: 1,000 draws all
    /// in [0, 1), nearly all distinct, and each tenth of the range holding
    /// 60 to 140 of them (100 expected, a standard deviation of 9.5; a
    /// fair draw fails that about once in 3,700 runs).
    #[test]
    fn the_default_draw_is_uniform_and_fresh() {
        let draw = BackoffDraw::default();
        let us: Vec<f64> = (0..1_000).map(|_| (draw.0)()).collect();
        assert!(us.iter().all(|u| (0.0..1.0).contains(u)), "within [0, 1)");
        let mut bits: Vec<u64> = us.iter().map(|u| u.to_bits()).collect();
        bits.sort_unstable();
        bits.dedup();
        assert!(bits.len() >= 990, "{} distinct of 1,000", bits.len());
        let mut tenths = [0u32; 10];
        for u in &us {
            tenths[(u * 10.0) as usize] += 1;
        }
        assert!(tenths.iter().all(|n| (60..=140).contains(n)), "each tenth: {tenths:?}");
    }

    /// Four backoffs started together end apart. Over 200 fixed seeds, each
    /// drawing 4 backoffs of 2 minutes: the mean spread of their ends (the
    /// last less the first) is at least 30 s, its expectation 36 s (60 s x
    /// 3/5, the range of 4 uniform draws over 60 s; over 200 seeds its
    /// standard deviation about 0.85 s); and fewer than 20% of the seeds
    /// spread under 20 s, the expectation 11.1% (4r^3 - 3r^4 at r = 1/3;
    /// over 200 seeds about 2.2 points). Not pairwise spacing: independent
    /// draws promise the spread, not even gaps.
    #[test]
    fn backoffs_started_together_end_apart() {
        // splitmix64: a fixed-seed source of draws in [0, 1).
        fn draws(seed: u64) -> impl FnMut() -> f64 {
            let mut x = seed;
            move || {
                x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = x;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
            }
        }
        let base = Duration::from_secs(120);
        let mut spreads = Vec::new();
        for seed in 0..200u64 {
            let mut draw = draws(seed);
            let ends: Vec<f64> = (0..4).map(|_| backoff_of(base, draw()).as_secs_f64()).collect();
            let (lo, hi) = ends.iter().fold((f64::MAX, 0.0f64), |(l, h), e| (l.min(*e), h.max(*e)));
            spreads.push(hi - lo);
        }
        let mean = spreads.iter().sum::<f64>() / spreads.len() as f64;
        let under = spreads.iter().filter(|s| **s < 20.0).count() as f64 / spreads.len() as f64;
        assert!(mean >= 30.0, "mean spread {mean:.1} s");
        assert!(under < 0.2, "{:.1}% under 20 s", 100.0 * under);
    }

    /// A run of backoffs: every fifth in a row counts one failure toward a
    /// broken peer, and an answer starts it again, so a peer answering one
    /// request in five never gets there.
    #[test]
    fn five_backoffs_in_a_row_count_one_failure_and_an_answer_resets_them() {
        let mut b = Backoffs::new(8);
        let key = (PeerId::random(), SyncProtocol::Votes);
        let counted: Vec<bool> = (0..15).map(|_| b.run_up(key, 5)).collect();
        assert_eq!(counted.iter().filter(|c| **c).count(), 3, "one in every five: {counted:?}");
        assert!(counted[4] && counted[9] && counted[14]);
        for _ in 0..100 {
            for _ in 0..4 {
                assert!(!b.run_up(key, 5), "four in a row count nothing");
            }
            b.answered(&key);
        }
    }

    /// The backoffs stay bounded: expired ones pruned, and past the cap the
    /// one ending soonest dropped.
    #[test]
    fn the_backoffs_stay_bounded() {
        let t = Instant::now();
        let mut b = Backoffs::new(3);
        let key =
            |n: u8| (PeerId::random(), if n.is_multiple_of(2) { SyncProtocol::Votes } else { SyncProtocol::History });
        let keys: Vec<_> = (0..4u8).map(key).collect();
        for (i, k) in keys.iter().enumerate() {
            b.start(*k, t + Duration::from_secs(10 + i as u64), t);
        }
        assert_eq!(b.until.len(), 3, "capped");
        assert_eq!(b.left(&keys[0], t), None, "the one ending soonest went");
        assert_eq!(b.left(&keys[3], t), Some(Duration::from_secs(13)));
        b.prune(t + Duration::from_secs(12));
        assert_eq!(b.until.len(), 1, "the ended ones pruned");
        assert_eq!(b.left(&keys[3], t + Duration::from_secs(13)), None, "over at its end");
    }

    /// Over Tor an answer costs its data's cells and its stream's 4, once:
    /// a 300-byte answer 5 cells; a 10,000-byte one in pieces of 2,048, four
    /// of 5 cells and one of 1,808 bytes in 4, and the stream's 4: 28
    /// cells, where whole it would be 21 and 4. Elsewhere its bytes.
    #[test]
    fn an_answer_costs_its_cells_and_its_stream_once_over_tor() {
        let tor = Noted { cells: true, ..Noted::default() };
        assert_eq!(tor.answer_wire(300, None), 5 * 514);
        assert_eq!(tor.answer_wire(300, Some(2_048)), 5 * 514);
        assert_eq!(tor.answer_wire(10_000, Some(2_048)), 28 * 514);
        assert_eq!(tor.answer_wire(10_000, None), 25 * 514);
        assert_eq!(tor.stream_wire(), 4 * 514);
        let clear = Noted::default();
        assert_eq!((clear.answer_wire(300, Some(2_048)), clear.stream_wire()), (300, 0));
    }

    /// A transport's error prints nothing of the I/O error under it.
    #[test]
    fn a_refused_listen_says_why() {
        let io = std::io::Error::new(std::io::ErrorKind::AddrInUse, "address in use");
        let e: libp2p::TransportError<std::io::Error> = libp2p::TransportError::Other(io);
        assert_eq!(e.to_string(), "", "libp2p's own words");
        assert_eq!(why(&e), "address in use");
    }

    /// A host's three limiters keep the state of as many peers as
    /// `HostConfig::limiter_peers` says, and its record of the addresses
    /// given Kademlia as many: a rack's 20,520 at 16,384 inbound.
    #[tokio::test]
    async fn a_hosts_limiters_are_sized_from_its_connection_caps() {
        let addr: Multiaddr = "/memory/52999".parse().unwrap();
        let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr]);
        cfg.max_inbound = provisional::RACK_MAX_INBOUND_CONNECTIONS;
        let (mut host, _, _) = Host::new(cfg, crate::AcceptAll).unwrap();
        assert_eq!(host.limiter.lock().unwrap().max_peers(), 20_520);
        assert_eq!(host.answers.lock().unwrap().max_peers(), 20_520);
        assert_eq!(host.gate().limits().max_peers(), 20_520);
        assert_eq!(host.kad_addrs.max_peers, 20_520);
    }

    /// A rack's chain limiters are sized as its daily ones: the chain's
    /// request budget, answer memory, each topic's gossip limits and the
    /// send budget's shares keep the state of 20,520 peers at 16,384
    /// inbound.
    #[tokio::test]
    async fn a_racks_chain_limiters_are_sized_from_its_connection_caps() {
        let addr: Multiaddr = "/memory/52997".parse().unwrap();
        let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr]);
        cfg.max_inbound = provisional::RACK_MAX_INBOUND_CONNECTIONS;
        cfg.chain = Some(chain::ChainConfig::new(chain::ChainTag([0; 8]), chain::ChainBudget::rack()));
        let (mut host, _, _) = Host::new(cfg, crate::AcceptAll).unwrap();
        assert_eq!(host.chain.as_ref().unwrap().max_peers(), [20_520; 3]);
        let gossip = host.swarm.behaviour_mut().chain_gossip.as_mut().unwrap();
        assert_eq!(gossip.limiter.max_peers(), 20_520);
    }

    /// The chain lane's review: at a rack's size, the record of the
    /// addresses given Kademlia for a peer with no visible entry outlives
    /// 16,384 other peers taught, so its next identify gives Kademlia none
    /// again. With the old 4,096, 4,096 others take it, and the same eight
    /// go to Kademlia again.
    #[test]
    fn a_racks_kademlia_record_outlives_4096_others() {
        let rack = HostConfig::rack(Keypair::generate_ed25519(), vec![]);
        let mine: Vec<Multiaddr> = (1..=8).map(|i| format!("/ip4/203.0.113.{i}/tcp/4001").parse().unwrap()).collect();
        let theirs: Multiaddr = "/ip4/198.51.100.1/tcp/4001".parse().unwrap();
        let run = |max_peers: usize, others: u32| {
            let mut k = KadAddrs::with_max_peers(max_peers);
            let t = Instant::now();
            let p = PeerId::random();
            assert_eq!(k.learn(p, None, mine.clone(), t).len(), 8);
            let mut now = t;
            for _ in 0..others {
                now += Duration::from_micros(1);
                k.learn(PeerId::random(), None, [theirs.clone()], now);
            }
            k.learn(p, None, mine.clone(), now).len()
        };
        assert_eq!(run(rack.limiter_peers(), provisional::RACK_MAX_INBOUND_CONNECTIONS), 0, "remembered");
        let old = provisional::MAX_KAD_ADDR_PEERS;
        assert_eq!(run(old, old as u32), 8, "the old bound: forgotten, all eight again");
    }

    /// A host tells its three limiters a peer is connected at its first
    /// connection and gone at its last close (M1: their bound drops the
    /// state of peers not connected first): with two connections, one
    /// closed leaves the peer connected to all three; both closed, to
    /// none.
    #[tokio::test]
    async fn a_host_tells_its_limiters_who_is_connected() {
        let addr: Multiaddr = "/memory/52998".parse().unwrap();
        let (mut a, _a_handle, _a_events) =
            Host::new(HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]), crate::AcceptAll).unwrap();
        let (b, b_handle, _b_events) =
            Host::new(HostConfig::memory(Identity::FreshPerSession, vec![]), crate::AcceptAll).unwrap();
        let peer = b.local_peer_id();
        let b_task = b.spawn();
        fn links(a: &Host, peer: &PeerId) -> usize {
            a.connections.values().filter(|(p, _)| p == peer).count()
        }
        async fn until_links(a: &mut Host, peer: &PeerId, n: usize) {
            while links(a, peer) != n {
                let event = a.swarm.select_next_some().await;
                a.on_swarm_event(event);
            }
        }
        fn told(a: &mut Host, peer: &PeerId) -> [bool; 3] {
            let request = a.limiter.lock().unwrap().is_connected(peer);
            let answer = a.answers.lock().unwrap().is_connected(peer);
            [request, answer, a.gate().limits().is_connected(peer)]
        }
        async fn until(a: &mut Host, peer: &PeerId, want: bool) {
            while told(a, peer) != [want; 3] {
                let event = a.swarm.select_next_some().await;
                a.on_swarm_event(event);
            }
        }
        assert_eq!(told(&mut a, &peer), [false; 3]);
        let dial = {
            let (b_handle, addr) = (b_handle.clone(), addr.clone());
            tokio::spawn(async move { b_handle.dial(addr).await })
        };
        tokio::time::timeout(Duration::from_secs(20), until(&mut a, &peer, true)).await.expect("told connected");
        dial.await.unwrap().unwrap();
        // A second connection, then that one closed: still connected.
        let a_id = a.local_peer_id();
        let second = {
            let (b_handle, addr) = (b_handle.clone(), addr.clone());
            tokio::spawn(async move { b_handle.dial_tracked_conn(a_id, vec![addr]).await })
        };
        tokio::time::timeout(Duration::from_secs(20), until_links(&mut a, &peer, 2)).await.expect("two connections");
        let (conn, _) = second.await.unwrap().unwrap().expect("a tracked dial");
        assert_eq!(told(&mut a, &peer), [true; 3]);
        assert!(b_handle.close_connection(conn).await.unwrap());
        tokio::time::timeout(Duration::from_secs(20), until_links(&mut a, &peer, 1)).await.expect("one closed");
        assert_eq!(told(&mut a, &peer), [true; 3], "one connection left");
        b_handle.shutdown().await;
        b_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(20), until(&mut a, &peer, false)).await.expect("told gone");
        assert_eq!(told(&mut a, &peer), [false; 3]);
    }

    /// A host with the chain tells the chain's four limiters a peer is
    /// connected at its first connection and gone at its last close: the
    /// chain's request budget, answer memory, send shares and gossip
    /// limits.
    #[tokio::test]
    async fn a_host_tells_its_chain_limiters_who_is_connected() {
        let chained = |listen: Vec<Multiaddr>| {
            let mut cfg = HostConfig::memory(Identity::FreshPerSession, listen);
            cfg.chain = Some(chain::ChainConfig::new(chain::ChainTag([0; 8]), chain::ChainBudget::new(1 << 20)));
            cfg
        };
        let addr: Multiaddr = "/memory/52996".parse().unwrap();
        let (mut a, _a_handle, _a_events) = Host::new(chained(vec![addr.clone()]), crate::AcceptAll).unwrap();
        let (b, b_handle, _b_events) = Host::new(chained(vec![]), crate::AcceptAll).unwrap();
        let peer = b.local_peer_id();
        let b_task = b.spawn();
        fn told(a: &mut Host, peer: &PeerId) -> [bool; 4] {
            let [requests, answers, budget] = a.chain.as_ref().unwrap().told(peer);
            let gossip = a.swarm.behaviour_mut().chain_gossip.as_mut().unwrap().limiter.is_connected(peer);
            [requests, answers, budget, gossip]
        }
        async fn until(a: &mut Host, peer: &PeerId, want: bool) {
            while told(a, peer) != [want; 4] {
                let event = a.swarm.select_next_some().await;
                a.on_swarm_event(event);
            }
        }
        assert_eq!(told(&mut a, &peer), [false; 4]);
        let dial = {
            let b_handle = b_handle.clone();
            tokio::spawn(async move { b_handle.dial(addr).await })
        };
        tokio::time::timeout(Duration::from_secs(20), until(&mut a, &peer, true)).await.expect("told connected");
        dial.await.unwrap().unwrap();
        b_handle.shutdown().await;
        b_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(20), until(&mut a, &peer, false)).await.expect("told gone");
    }

    #[test]
    fn home_announces_its_onion_only_with_a_stable_identity() {
        let relay = PeerId::random();
        let relays = vec![format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}").parse().unwrap()];
        for cfg in [HostConfig::home_without_tor(), HostConfig::home_via_relays(relays)] {
            assert!(!cfg.announces_addresses());
            assert!(!cfg.announces(&"/ip4/8.8.4.4/tcp/4001".parse().unwrap()));
        }
        assert!(HostConfig::rack(Keypair::generate_ed25519(), Vec::new()).announces_addresses());
    }

    #[test]
    fn racks_announce_public_addresses_only() {
        let mut rack = HostConfig::rack(Keypair::generate_ed25519(), Vec::new());
        let relay = PeerId::random();
        for public in [
            "/ip4/8.8.4.4/tcp/4001".to_string(),
            "/ip6/2001:4860::8888/udp/4001/quic-v1".to_string(),
            "/dns4/sentry.example/tcp/4001".to_string(),
            "/memory/41000".to_string(),
            format!("/ip4/8.8.4.4/tcp/4001/p2p/{relay}/p2p-circuit"),
        ] {
            assert!(rack.announces(&public.parse().unwrap()), "{public}");
        }
        for private in [
            "/ip4/127.0.0.1/tcp/4001",
            "/ip4/10.0.0.2/tcp/4001",
            "/ip4/192.168.1.20/tcp/4001",
            "/ip4/169.254.1.1/tcp/4001",
            "/ip4/0.0.0.0/tcp/4001",
            "/ip6/::1/tcp/4001",
            "/ip6/fd12::1/tcp/4001",
            "/ip6/fe80::1/tcp/4001",
        ] {
            assert!(!rack.announces(&private.parse().unwrap()), "{private}");
        }
        rack.announce_private_addrs = true;
        assert!(rack.announces(&"/ip4/10.0.0.2/tcp/4001".parse().unwrap()));
    }

    #[test]
    fn home_refuses_external_addresses_and_the_relay_service() {
        let mut home = HostConfig::home_without_tor();
        home.external_addrs = vec!["/ip4/8.8.4.4/tcp/4001".parse().unwrap()];
        assert!(matches!(home.check(), Err(HostError::Config(_))));
        let mut home = HostConfig::home_without_tor();
        home.relay_service = true;
        assert!(matches!(home.check(), Err(HostError::Config(_))));
        let mut rack = HostConfig::rack(Keypair::generate_ed25519(), Vec::new());
        rack.relay_service = true;
        rack.check().unwrap();
        let sentry = PeerId::random();
        let behind = rack.with_sentries(vec![format!("/ip4/10.0.0.2/tcp/4001/p2p/{sentry}").parse().unwrap()]);
        assert!(!behind.relay_service);
    }

    #[test]
    fn dial_policy_routes_through_relays_and_keeps_to_sentries() {
        let relay = PeerId::random();
        let peer = PeerId::random();
        let relay_addr: Multiaddr = format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}").parse().unwrap();
        let policy = DialPolicy { allowed: None, relays: vec![relay_addr.clone()] };
        // A relay is dialed directly.
        assert_eq!(policy.route(relay_addr.clone()).unwrap().addrs, vec![relay_addr.clone()]);
        // Any other peer only through a circuit, whatever address it gave.
        let route = policy.route(format!("/ip4/192.0.2.8/tcp/4001/p2p/{peer}").parse().unwrap()).unwrap();
        assert_eq!(route.peer, Some(peer));
        assert_eq!(route.addrs, transport::circuits_to(peer, std::slice::from_ref(&relay_addr)));
        assert!(policy.route("/ip4/192.0.2.8/tcp/4001".parse().unwrap()).is_err());
        assert!(!policy.learns(&"/ip4/192.0.2.8/tcp/4001".parse().unwrap()));
        // Redials: a relay at its own address, a peer through the relays.
        assert!(policy.redial(relay).is_some() && policy.redial(peer).is_some());
        assert!(DialPolicy::default().redial(peer).is_none());

        let sentry = PeerId::random();
        let policy = DialPolicy { allowed: Some([sentry].into_iter().collect()), relays: Vec::new() };
        assert!(policy.route(format!("/memory/1/p2p/{sentry}").parse().unwrap()).is_ok());
        assert!(policy.route(format!("/memory/1/p2p/{peer}").parse().unwrap()).is_err());
        assert!(policy.route("/memory/1".parse().unwrap()).is_err());
    }

    #[test]
    fn sentry_mode_turns_off_discovery() {
        let sentry = PeerId::random();
        let cfg = HostConfig::rack_behind_sentries(
            Keypair::generate_ed25519(),
            vec![format!("/ip4/10.0.0.2/tcp/4001/p2p/{sentry}").parse().unwrap()],
            Vec::new(),
        );
        assert!(!cfg.kademlia && !cfg.autonat && !cfg.dcutr && !cfg.relay_service);
        assert_eq!(cfg.allowed_peers, Some(vec![sentry]));
        cfg.check().unwrap();
        // A sentry without its peer ID cannot be allowed.
        let bad = HostConfig::rack_behind_sentries(
            Keypair::generate_ed25519(),
            vec!["/ip4/10.0.0.2/tcp/4001".parse().unwrap()],
            Vec::new(),
        );
        assert!(matches!(bad.check(), Err(HostError::Config(_))));
    }

    #[test]
    fn relay_fallback_refuses_hole_punching() {
        let relay = PeerId::random();
        let mut cfg =
            HostConfig::home_via_relays(vec![format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}").parse().unwrap()]);
        assert!(cfg.check().unwrap().iter().any(|w| w.contains("relays see")));
        cfg.dcutr = true;
        assert!(matches!(cfg.check(), Err(HostError::Config(_))));
        assert!(matches!(HostConfig::home_via_relays(Vec::new()).check(), Err(HostError::Config(_))));
    }

    /// Only a Kademlia server keeps provider records, and only of the keys
    /// it is given ([`HostConfig::kad_provider_keys`]): a host given keys
    /// that serves no Kademlia keeps none, and its configuration check says
    /// so. A host given none keeps none and warns of nothing, as before;
    /// its counts stay zero.
    #[tokio::test]
    async fn only_a_server_keeps_provider_records_of_its_keys() {
        let key = crate::chain::wave_relays_key(&crate::ChainTag([7; 8]));
        let rack = |port: u16, keys: Vec<Vec<u8>>, server: bool, kademlia: bool| {
            let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
            let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr]);
            cfg.kad_server = server;
            cfg.kademlia = kademlia;
            cfg.kad_provider_keys = keys;
            let warned = cfg.check().unwrap().iter().any(|w| w.contains("kad_provider_keys"));
            let peers = cfg.limiter_peers();
            let (host, handle, _events) = Host::new(cfg, crate::AcceptAll).unwrap();
            assert_eq!(handle.provider_records(), ProviderRecordStats::default());
            assert_eq!(host.providers.max_peers(), peers, "budgets for as many peers as the limiters keep");
            (host.providers.keys().to_vec(), warned)
        };
        assert_eq!(rack(52_990, vec![key.clone()], true, true), (vec![key.clone()], false));
        assert_eq!(rack(52_991, vec![key.clone()], false, true), (Vec::new(), true));
        assert_eq!(rack(52_993, vec![key], true, false), (Vec::new(), true));
        assert_eq!(rack(52_992, Vec::new(), true, true), (Vec::new(), false));
        assert!(HostConfig::memory(Identity::FreshPerSession, Vec::new()).kad_provider_keys.is_empty());
    }

    /// Security review H5, the library half (its proof of concept
    /// `secrev_kad_unit`): Kademlia keeps every address it is given, each
    /// insert costing time linear in their number. Fed 40,000 addresses for
    /// one peer through the host's path, it holds eight.
    #[test]
    fn kademlia_gets_a_few_addresses_per_peer() {
        use libp2p::kad::{self, store::MemoryStore};
        let local = PeerId::random();
        let cfg = kad::Config::new(libp2p::StreamProtocol::new("/x/kad"));
        let mut k = kad::Behaviour::with_config(local, MemoryStore::new(local), cfg);
        let mut taught = KadAddrs::default();
        let peer = PeerId::random();
        let t = Instant::now();
        let mut n = 0u32;
        let started = Instant::now();
        for batch in 0..40u64 {
            let offered: Vec<Multiaddr> = (0..1000)
                .map(|_| {
                    n += 1;
                    format!("/ip4/198.51.100.{}/tcp/{}", n % 250, 1 + n).parse().unwrap()
                })
                .collect();
            let held = kad_addresses(&mut k, peer);
            for a in taught.learn(peer, held, offered, t + Duration::from_secs(batch)) {
                k.add_address(&peer, a);
            }
        }
        let held = kad_addresses(&mut k, peer).unwrap();
        assert_eq!(held.len(), provisional::MAX_KAD_ADDRS_PER_PEER);
        assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
        // Addresses Kademlia dropped make room again.
        assert_eq!(taught.learn(peer, Some(held[..6].to_vec()), held.clone(), t).len(), 2);
        let fresh = |i: u32| -> Vec<Multiaddr> {
            (0..20).map(|j| format!("/ip4/203.0.113.{j}/tcp/{i}").parse().unwrap()).collect()
        };
        // With no visible entry (a pending one), the host's own record
        // stands in for a minute, then a fresh start.
        let other = PeerId::random();
        assert_eq!(taught.learn(other, None, fresh(1), t).len(), 8);
        assert!(taught.learn(other, None, fresh(2), t + Duration::from_secs(30)).is_empty());
        assert_eq!(taught.learn(other, None, fresh(3), t + Duration::from_secs(61)).len(), 8);
        // An address with its peer ID is the same address.
        let p2p = |a: &Multiaddr| a.clone().with_p2p(other).unwrap();
        let mut again = KadAddrs::default();
        let a: Multiaddr = "/ip4/203.0.113.9/tcp/4001".parse().unwrap();
        assert_eq!(again.learn(other, None, [a.clone(), p2p(&a)], t), vec![a]);
    }

    #[test]
    fn verdicts_expire_and_are_bounded() {
        let mut v = Verdicts::new(Duration::from_secs(10), 3);
        let t = Instant::now();
        let ids: Vec<MessageId> = (0..5u8).map(|i| crate::message_id("t", &[i])).collect();
        v.insert(&ids[0], Final::Accepted, t);
        v.insert(&ids[1], Final::Rejected, t);
        assert_eq!(v.get(&ids[0], t), Some(Final::Accepted));
        assert_eq!(v.get(&ids[1], t + Duration::from_secs(5)), Some(Final::Rejected));
        assert_eq!(v.get(&ids[1], t + Duration::from_secs(11)), None);
        // At the bound the oldest is forgotten first.
        let t = t + Duration::from_secs(20);
        for id in &ids[2..5] {
            v.insert(id, Final::Accepted, t);
        }
        v.insert(&ids[0], Final::Accepted, t);
        assert_eq!(v.get(&ids[2], t), None);
        assert_eq!(v.get(&ids[4], t), Some(Final::Accepted));
    }

    #[test]
    fn validations_take_peers_in_turn() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let (tx, _rx) = mpsc::channel::<GossipMessage>(16);
        let t = Instant::now();
        let mut v = Validations::default();
        let job = |source: PeerId, i: u8, received: Instant| Job {
            id: crate::message_id("t", &[i]),
            source,
            topic: Topic::Votes,
            data: vec![i],
            place: tx.clone().try_reserve_owned().unwrap(),
            charge: None,
            received,
            readmitted: false,
        };
        for i in 0..4 {
            v.push(job(a, i, t));
        }
        v.push(job(b, 10, t + Duration::from_secs(5)));
        // a's flood does not delay b's message past a's first.
        let order: Vec<u8> = std::iter::from_fn(|| v.next()).map(|j| j.data[0]).collect();
        assert_eq!(order, vec![0, 10, 1, 2, 3]);
        // Past the deadline jobs come out of every queue.
        for i in 0..3 {
            v.push(job(a, i, t));
        }
        v.push(job(b, 10, t + Duration::from_secs(5)));
        let expired = v.expired(Duration::from_secs(8), t + Duration::from_secs(10));
        assert_eq!(expired.len(), 3);
        assert_eq!(v.waiting(), 1);
        assert_eq!(v.next().map(|j| j.data[0]), Some(10));
        assert!(v.next().is_none());
    }
}
