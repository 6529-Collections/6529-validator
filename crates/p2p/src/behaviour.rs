//! The libp2p behaviours the host composes (P53 section 8): limits first,
//! then gossipsub behind the gossip gate, the five sync protocols and
//! `/peers`, the chain's gossip and request protocols on a host that
//! carries a chain ([`crate::chain`]), identify, Kademlia, AutoNAT, the
//! relay v2 client, the opt-in relay service, DCUtR and ping.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::identity::Keypair;
use libp2p::kad::store::MemoryStore;
use libp2p::request_response::{self, ProtocolSupport};
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{
    allow_block_list, autonat, connection_limits, dcutr, gossipsub, identify, kad, relay, Multiaddr, PeerId,
    StreamProtocol,
};
use tokio::sync::mpsc;

use crate::chain::keep::{self, KeepCodec};
use crate::chain::votes::ChainVotes;
use crate::chain::{ChainBudget, ChainHomeBlock};
use crate::chain::{ChainGossip, ChainProtocol};
use crate::codec::{self, SyncCodec};
use crate::gate::{GossipGate, Gossipsub, NewPeerLimits};
use crate::host::{GossipMessage, HostConfig, HostError};
use crate::limits::{GossipLimiter, HeldOff, PendingPerIp, SharedLimiter};
use crate::protocols::{self, SyncProtocol, KAD_PROTOCOL};
use crate::provisional;
use crate::scoring;
use crate::topics::{Topic, Topics};

#[derive(NetworkBehaviour)]
pub(crate) struct Behaviour {
    pub(crate) limits: connection_limits::Behaviour,
    /// Inbound handshakes per address (security review M6).
    pub(crate) pending_per_ip: PendingPerIp,
    pub(crate) blocked: allow_block_list::Behaviour<allow_block_list::BlockedPeers>,
    /// The peers the application let go: never dialed, Kademlia's dials
    /// included ([`crate::HostHandle::let_go`]).
    pub(crate) held: HeldOff,
    /// Sentry-only mode: every peer outside the list is refused, both ways.
    pub(crate) allowed: Toggle<allow_block_list::Behaviour<allow_block_list::AllowedPeers>>,
    pub(crate) gossipsub: GossipGate,
    pub(crate) sync_votes: SyncBehaviour,
    pub(crate) sync_grants: SyncBehaviour,
    pub(crate) sync_objects: SyncBehaviour,
    pub(crate) sync_proofs: SyncBehaviour,
    pub(crate) sync_history: SyncBehaviour,
    /// Peer exchange: every host speaks it, so a home's two hosts look the
    /// same to identify; node-net decides who is answered.
    pub(crate) sync_peers: SyncBehaviour,
    /// The chain's gossip, on a gossipsub and a stream of its own, and its
    /// request protocols, on a host that carries a chain.
    pub(crate) chain_gossip: Toggle<ChainGossip>,
    pub(crate) chain_blocks: Toggle<SyncBehaviour>,
    pub(crate) chain_status: Toggle<SyncBehaviour>,
    pub(crate) chain_tdh_lists: Toggle<SyncBehaviour>,
    /// The chain's vote protocol (`chain/votes.rs`).
    pub(crate) chain_votes: Toggle<ChainVotes>,
    /// The padded block message (`chain/home_block.rs`): every host that
    /// carries the chain takes it; a home that hides its turns sends it.
    pub(crate) chain_home_block: Toggle<ChainHomeBlock>,
    /// The chain's keep protocol (P53 8.7, `chain/keep.rs`): one byte each
    /// way, answered by the host, outside the chain requests' counts.
    pub(crate) chain_keep: Toggle<libp2p::request_response::Behaviour<KeepCodec>>,
    /// Identify, each connection's periodic requests spread over the
    /// interval ([`crate::identify_jitter`]).
    pub(crate) identify: crate::identify_jitter::Jittered,
    pub(crate) kad: Toggle<kad::Behaviour<MemoryStore>>,
    pub(crate) autonat: Toggle<autonat::Behaviour>,
    pub(crate) relay_client: relay::client::Behaviour,
    /// The opt-in relay service (section 8.1).
    pub(crate) relay: Toggle<relay::Behaviour>,
    pub(crate) dcutr: Toggle<dcutr::Behaviour>,
    /// libp2p-ping's pings, and the delay probe's ([`crate::pinger`]).
    pub(crate) ping: crate::pinger::Behaviour,
}

/// The message ID of `data` published on `topic` (the full topic name, such
/// as `/6529/validator/1/305a60a8/votes`): `keccak256(topic || data)[..20]`
/// (section 8.2, as amended). The same object relayed by different peers is
/// one message; the same bytes on another topic are another.
pub fn message_id(topic: &str, data: &[u8]) -> gossipsub::MessageId {
    let mut preimage = Vec::with_capacity(topic.len() + data.len());
    preimage.extend_from_slice(topic.as_bytes());
    preimage.extend_from_slice(data);
    gossipsub::MessageId::new(&commit::keccak256(&preimage)[..20])
}

fn varint_len(mut n: usize) -> usize {
    let mut len = 1;
    while n >= 0x80 {
        n >>= 7;
        len += 1;
    }
    len
}

/// The size gossipsub's receive path measures for an anonymous message of
/// `payload` bytes on a topic whose name is `topic_len` bytes: the protobuf
/// encoding of the message, its `data` field (tag, length, bytes) and its
/// `topic` field. Under `StrictNoSign` no other field is present.
pub fn encoded_message_len(payload: usize, topic_len: usize) -> usize {
    (1 + varint_len(payload) + payload) + (1 + varint_len(topic_len) + topic_len)
}

/// Gossipsub's per-topic limit for `topic`: its largest object (section
/// 7.1) with the framing [`encoded_message_len`] adds.
pub(crate) fn topic_transmit_limit(topic: Topic, topics: &Topics) -> usize {
    encoded_message_len(topic.max_message_bytes(), topics.hash(topic).as_str().len())
}

/// Gossipsub's gossip window, in heartbeats (its default).
const GOSSIP_HISTORY: usize = 3;

/// Heartbeats in `window`, and at least gossipsub's gossip window.
pub(crate) fn heartbeats_in(window: Duration, heartbeat: Duration) -> usize {
    let n = window.as_secs_f64() / heartbeat.as_secs_f64().max(1e-3);
    (n.ceil() as usize).max(GOSSIP_HISTORY)
}

pub(crate) fn gossipsub_config(cfg: &HostConfig, topics: &Topics) -> Result<gossipsub::Config, HostError> {
    let mut b = gossipsub::ConfigBuilder::default();
    // StrictNoSign: no author, no sequence number, no signature. Every v1
    // object carries its own signature, and anonymous publishing is what the
    // gossipsub specification recommends for publisher privacy.
    b.validation_mode(gossipsub::ValidationMode::Anonymous)
        .validate_messages()
        .message_id_fn(|m: &gossipsub::Message| message_id(m.topic.as_str(), &m.data))
        .max_transmit_size(provisional::MAX_TRANSMIT_SIZE)
        .heartbeat_interval(cfg.gossip_heartbeat)
        // The message cache keeps a message for the window, so a validation
        // result within it still reaches gossipsub.
        .history_length(heartbeats_in(cfg.mcache_window, cfg.gossip_heartbeat))
        .history_gossip(GOSSIP_HISTORY)
        .duplicate_cache_time(cfg.duplicate_cache_time)
        .iwant_followup_time(provisional::IWANT_FOLLOWUP_TIME)
        // An rc.15 peer's IHAVE or IWANT up to the frame, not 0.50's 16
        // KiB; ours go in RPCs of 16 KiB at most (the vendored patch).
        .max_control_message_size(provisional::MAX_CONTROL_BYTES_RECEIVED)
        .substream_attempts_forgiven_after(cfg.gossip_attempts_forgiven_after);
    if cfg.gossip_as_rc15 {
        b.as_upstream_0_50().max_control_message_size(16 * 1024);
    }
    if let Some((low, n, high)) = cfg.gossip_mesh {
        b.mesh_n_low(low).mesh_n(n).mesh_n_high(high).mesh_outbound_min((n / 2).min(low.saturating_sub(1)));
    }
    if cfg.topic_size_limits {
        // Gossipsub checks the payload's length on publish but the encoded
        // message's on receipt: the receive limit adds the framing, so an
        // object at its section 7.1 maximum passes both. The host checks the
        // payload itself against the maximum on both paths.
        for t in Topic::ALL {
            b.max_transmit_size_for_topic(topic_transmit_limit(t, topics), topics.hash(t));
        }
    }
    // Each RPC's parts, by topic and control part, for the node's hourly
    // line (`traffic`).
    b.rpc_bytes(cfg.traffic.daily_gossip());
    b.build().map_err(|e| HostError::Config(format!("gossipsub: {e}")))
}

/// The opt-in relay service's limits (section 8.1): conservative counts
/// (reservations, circuits, and libp2p's default rate limiters), with
/// circuits sized for v1's traffic. libp2p's defaults (two minutes and
/// 128 KiB per circuit) cannot carry one roster (2 MiB, section 7.1) or a
/// 4 MiB sync answer, and cut a home validator's session every two minutes.
pub fn relay_service_config() -> relay::Config {
    relay::Config {
        max_reservations: provisional::RELAY_MAX_RESERVATIONS,
        max_reservations_per_peer: provisional::RELAY_MAX_RESERVATIONS_PER_PEER,
        reservation_duration: provisional::RELAY_RESERVATION_DURATION,
        max_circuits: provisional::RELAY_MAX_CIRCUITS,
        max_circuits_per_peer: provisional::RELAY_MAX_CIRCUITS_PER_PEER,
        max_circuit_duration: provisional::RELAY_MAX_CIRCUIT_DURATION,
        max_circuit_bytes: provisional::RELAY_MAX_CIRCUIT_BYTES,
        ..relay::Config::default()
    }
}

/// One sync protocol: request-response with the [`SyncCodec`], wrapped so
/// that each connection's codec knows its peer and charges that peer's
/// budget before reading a request's body.
pub(crate) struct SyncBehaviour {
    inner: request_response::Behaviour<SyncCodec>,
    connecting: Arc<Mutex<Option<PeerId>>>,
}

impl SyncBehaviour {
    pub(crate) fn new(protocol: SyncProtocol, cfg: &HostConfig, limiter: SharedLimiter) -> Self {
        let connecting = Arc::new(Mutex::new(None));
        let codec =
            SyncCodec::gated(protocol.max_request_bytes(), protocol.max_response_bytes(), limiter, connecting.clone());
        // `/peers` answers in pieces, each after the host's pace.
        let codec = match (&cfg.peers_pace, protocol) {
            (Some(pace), SyncProtocol::Peers) => codec.in_pieces(pace.clone()),
            _ => codec,
        };
        let inner = request_response::Behaviour::with_codec(
            codec,
            [(protocol.stream_protocol(), ProtocolSupport::Full)],
            request_response::Config::default()
                .with_request_timeout(cfg.request_timeout)
                .with_max_concurrent_streams(provisional::MAX_SYNC_STREAMS_PER_CONNECTION),
        );
        Self { inner, connecting }
    }

    /// A request protocol of another name and size limits, its answers
    /// written at `pace` if given (with whether they are short), its
    /// requests timing out after `timeout`: the chain's.
    pub(crate) fn with_protocol(
        protocol: StreamProtocol,
        max_request: usize,
        max_response: usize,
        pace: Option<(ChainBudget, bool)>,
        timeout: Duration,
        limiter: SharedLimiter,
        class: Option<usize>,
    ) -> Self {
        let connecting = Arc::new(Mutex::new(None));
        let codec = SyncCodec::gated(max_request, max_response, limiter, connecting.clone());
        let codec = match pace {
            Some((p, short)) => codec.paced(p, short),
            None => codec,
        };
        let codec = match class {
            Some(c) => codec.classed(c),
            None => codec,
        };
        let inner = request_response::Behaviour::with_codec(
            codec,
            [(protocol, ProtocolSupport::Full)],
            request_response::Config::default()
                .with_request_timeout(timeout)
                .with_max_concurrent_streams(provisional::MAX_SYNC_STREAMS_PER_CONNECTION),
        );
        Self { inner, connecting }
    }

    pub(crate) fn send_request(&mut self, peer: &PeerId, data: Vec<u8>) -> request_response::OutboundRequestId {
        self.inner.send_request(peer, codec::Request::from(data))
    }

    /// Whether `peer` has a connection open, as request-response sees it
    /// (any connection, whether or not the peer speaks the protocol): a
    /// request sent now goes over it. Otherwise [`Self::send_request`]
    /// dials the peer.
    pub(crate) fn is_connected(&self, peer: &PeerId) -> bool {
        self.inner.is_connected(peer)
    }

    pub(crate) fn send_response(
        &mut self,
        channel: request_response::ResponseChannel<Bytes>,
        data: Bytes,
    ) -> Result<(), Bytes> {
        self.inner.send_response(channel, data)
    }

    /// Run `f`, which creates a connection's handler and with it a clone of
    /// the codec, with `peer` as the connection's peer.
    fn binding<T>(&mut self, peer: PeerId, f: impl FnOnce(&mut request_response::Behaviour<SyncCodec>) -> T) -> T {
        *self.connecting.lock().unwrap_or_else(|e| e.into_inner()) = Some(peer);
        let r = f(&mut self.inner);
        *self.connecting.lock().unwrap_or_else(|e| e.into_inner()) = None;
        r
    }
}

type Inner = request_response::Behaviour<SyncCodec>;

impl NetworkBehaviour for SyncBehaviour {
    type ConnectionHandler = <Inner as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = <Inner as NetworkBehaviour>::ToSwarm;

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
        self.binding(peer, |inner| inner.handle_established_inbound_connection(id, peer, local, remote))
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
        self.binding(peer, |inner| inner.handle_established_outbound_connection(id, peer, addr, role, port_use))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        self.inner.on_swarm_event(event)
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, id: ConnectionId, event: THandlerOutEvent<Self>) {
        self.inner.on_connection_handler_event(peer, id, event)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}

pub(crate) fn build(
    key: &Keypair,
    cfg: &HostConfig,
    topics: &Topics,
    relay_client: relay::client::Behaviour,
    limiter: SharedLimiter,
    places: mpsc::Sender<GossipMessage>,
    chain: Option<(ChainGossip, SharedLimiter)>,
) -> Result<Behaviour, HostError> {
    let (chain_gossip, chain_limiter) = chain.unzip();
    let local = key.public().to_peer_id();

    let whitelist: HashSet<_> = Topic::ALL.iter().map(|t| topics.hash(*t)).collect();
    let mut gossipsub = Gossipsub::new_with_subscription_filter(
        gossipsub::MessageAuthenticity::Anonymous,
        gossipsub_config(cfg, topics)?,
        gossipsub::WhitelistSubscriptionFilter(whitelist),
    )
    .map_err(|e| HostError::Config(format!("gossipsub: {e}")))?;
    gossipsub
        .with_peer_score(scoring::score_params(topics), scoring::score_thresholds())
        .map_err(|e| HostError::Config(format!("peer score: {e}")))?;
    // A sentry's validators, a validator's sentries: every message, outside
    // the mesh (`HostConfig::direct_peers`). The mesh sizes stay gossipsub's
    // defaults for every peer.
    for p in &cfg.direct_peers {
        gossipsub.add_explicit_peer(p);
    }
    let gossip_limits = GossipLimiter::new(
        cfg.gossip_messages_per_sec,
        cfg.gossip_burst,
        provisional::MAX_PENDING_VALIDATIONS_PER_PEER,
        provisional::SCORE_IGNORE_FLOOD_DECAY,
    )
    .with_slow_start(cfg.gossip_slow_start_burst, provisional::PROVEN_AFTER_ACCEPTED)
    .with_global(cfg.global_gossip)
    .with_max_peers(cfg.limiter_peers());
    let gate = GossipGate::new(
        gossipsub,
        topics.clone(),
        gossip_limits,
        cfg.duplicate_cache_time,
        places,
        NewPeerLimits { per_sec: cfg.new_inbound_peers_per_sec, burst: cfg.new_inbound_peer_burst },
    );

    let identify_cfg = identify::Config::new(protocols::identify_protocol_version(&cfg.network_id), key.public());
    let identify_cfg = match cfg.identify_interval {
        Some(d) => identify_cfg.with_interval(d),
        None => identify_cfg,
    };
    let identify_cfg = identify_cfg
        .with_agent_version(cfg.agent_version.clone())
        // Listening addresses are never announced as such: a host on
        // 0.0.0.0 would announce its loopback and private addresses. The
        // host adds those it may announce as external addresses, which
        // identify sends (see `HostConfig::announces_addresses`).
        .with_hide_listen_addrs(true)
        // No cache of the addresses peers announce: identify would offer
        // them for every dial of the peer, private ones included, and
        // report each new one to every behaviour. The host gives
        // Kademlia a few public ones per peer instead (security review
        // H5).
        .with_cache_size(0);
    let identify_interval = identify_cfg.interval();
    let identify = crate::identify_jitter::Jittered::new(identify::Behaviour::new(identify_cfg), identify_interval);

    let kad = cfg.kademlia.then(|| {
        let mut kad_cfg = kad::Config::new(StreamProtocol::new(KAD_PROTOCOL));
        kad_cfg
            .set_periodic_bootstrap_interval(Some(provisional::KAD_BOOTSTRAP_INTERVAL))
            // Kademlia is for finding peers only: other nodes' records are
            // neither stored nor served, except the provider records of
            // `HostConfig::kad_provider_keys` (the wave relays'), which the
            // host stores itself, with their own expiry (`crate::providers`).
            .set_record_filtering(kad::StoreInserts::FilterBoth);
        let mut kad = kad::Behaviour::with_config(local, MemoryStore::new(local), kad_cfg);
        kad.set_mode(Some(if cfg.kad_server { kad::Mode::Server } else { kad::Mode::Client }));
        kad
    });

    let allowed = cfg.allowed_peers.as_ref().map(|peers| {
        let mut a = allow_block_list::Behaviour::<allow_block_list::AllowedPeers>::default();
        for p in peers {
            a.allow_peer(*p);
        }
        a
    });

    let autonat = cfg.autonat.then(|| autonat::Behaviour::new(local, autonat::Config::default()));
    let dcutr = cfg.dcutr.then(|| dcutr::Behaviour::new(local));
    let relay = cfg.relay_service.then(|| relay::Behaviour::new(local, relay_service_config()));
    // The chain's request protocols, with its caps, its own request budget
    // apart from the daily one, and its answers paced by the chain's send
    // budget.
    let chain_sync = |p: ChainProtocol| {
        let (c, limiter) = cfg.chain.as_ref().zip(chain_limiter.clone())?;
        let (protocol, max_request, max_answer) =
            (p.stream_protocol(&c.tag), c.max_request_bytes(p), c.max_answer_bytes(p));
        let pace = Some((c.budget.clone(), p.short_answers()));
        Some(SyncBehaviour::with_protocol(
            protocol,
            max_request,
            max_answer,
            pace,
            crate::chain::CHAIN_REQUEST_TIMEOUT,
            limiter,
            Some(p.index()),
        ))
    };

    Ok(Behaviour {
        limits: connection_limits::Behaviour::new(crate::limits::connection_limits(cfg.max_inbound)),
        pending_per_ip: PendingPerIp::default().with_onion(cfg.max_pending_onion_inbound),
        blocked: allow_block_list::Behaviour::default(),
        held: HeldOff::default(),
        allowed: Toggle::from(allowed),
        gossipsub: gate,
        sync_votes: SyncBehaviour::new(SyncProtocol::Votes, cfg, limiter.clone()),
        sync_grants: SyncBehaviour::new(SyncProtocol::Grants, cfg, limiter.clone()),
        sync_objects: SyncBehaviour::new(SyncProtocol::Objects, cfg, limiter.clone()),
        sync_proofs: SyncBehaviour::new(SyncProtocol::Proofs, cfg, limiter.clone()),
        sync_history: SyncBehaviour::new(SyncProtocol::History, cfg, limiter.clone()),
        sync_peers: SyncBehaviour::new(SyncProtocol::Peers, cfg, limiter),
        chain_gossip: Toggle::from(chain_gossip),
        chain_blocks: Toggle::from(chain_sync(ChainProtocol::Blocks)),
        chain_status: Toggle::from(chain_sync(ChainProtocol::Status)),
        chain_tdh_lists: Toggle::from(chain_sync(ChainProtocol::TdhLists)),
        chain_votes: Toggle::from(
            cfg.chain.as_ref().map(|c| ChainVotes::new(c.votes_protocol(), c.budget.clone(), c.pads_own_votes())),
        ),
        chain_home_block: Toggle::from(
            cfg.chain
                .as_ref()
                .map(|c| ChainHomeBlock::new(c.home_block_protocol(), c.budget.clone(), c.pad_own_blocks)),
        ),
        chain_keep: Toggle::from(cfg.chain.as_ref().map(|c| {
            use libp2p::request_response::{Behaviour, Config, ProtocolSupport};
            let protocols = [(keep::keep_protocol(&c.tag), ProtocolSupport::Full)];
            Behaviour::with_codec(KeepCodec, protocols, Config::default().with_request_timeout(keep::KEEP_TIMEOUT))
        })),
        identify,
        kad: Toggle::from(kad),
        autonat: Toggle::from(autonat),
        relay_client,
        relay: Toggle::from(relay),
        dcutr: Toggle::from(dcutr),
        ping: crate::pinger::Behaviour::new(cfg.ping),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn message_id_is_truncated_keccak_of_topic_and_data() {
        // keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
        assert_eq!(message_id("", b"").0, hex("c5d2460186f7233c927e7db2dcc703c0e500b653"));
        // The topic goes in front of the data: "ab" || "c" is "abc".
        // keccak256("abc") = 4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45
        assert_eq!(message_id("ab", b"c").0, hex("4e03657aea45a94fc7d47ba826c8d667c0d1e6e3"));
        assert_eq!(message_id("ab", b"c"), message_id("a", b"bc"));
        let topics = Topics::new(&provisional::network_id());
        let votes = topics.hash(Topic::Votes);
        let certs = topics.hash(Topic::Certs);
        assert_eq!(message_id(votes.as_str(), b"vote"), message_id(votes.as_str(), b"vote"));
        assert_ne!(message_id(votes.as_str(), b"vote"), message_id(votes.as_str(), b"vote2"));
        // The same bytes on another topic are another message.
        assert_ne!(message_id(votes.as_str(), b"vote"), message_id(certs.as_str(), b"vote"));
    }

    #[test]
    fn framing_is_counted() {
        assert_eq!(varint_len(0), 1);
        assert_eq!(varint_len(127), 1);
        assert_eq!(varint_len(128), 2);
        assert_eq!(varint_len(16_383), 2);
        assert_eq!(varint_len(16_384), 3);
        // A 2,048-byte report on "/6529/validator/1/305a60a8/reports" (34
        // bytes): data field 1 + 2 + 2,048, topic field 1 + 1 + 34.
        assert_eq!(encoded_message_len(2048, 34), 2087);
        let topics = Topics::new(&provisional::network_id());
        for t in Topic::ALL {
            let limit = topic_transmit_limit(t, &topics);
            assert!(limit > t.max_message_bytes() && limit <= t.max_message_bytes() + 64, "{t}: {limit}");
            // The whole RPC (one publish field around the message) fits.
            assert!(1 + varint_len(limit) + limit <= provisional::MAX_TRANSMIT_SIZE, "{t}");
        }
        assert_eq!(topic_transmit_limit(Topic::Certs, &topics), 65_536 + 4 + 34);
    }

    #[test]
    fn the_message_cache_spans_the_validation_window() {
        assert_eq!(heartbeats_in(provisional::MCACHE_WINDOW, Duration::from_secs(1)), 30);
        assert_eq!(heartbeats_in(provisional::MCACHE_WINDOW, Duration::from_millis(100)), 300);
        assert_eq!(heartbeats_in(Duration::from_millis(100), Duration::from_secs(1)), GOSSIP_HISTORY);
    }

    #[test]
    fn the_relay_service_carries_a_sync_answer() {
        let c = relay_service_config();
        assert!(c.max_circuit_bytes >= 2 * provisional::MAX_SYNC_RESPONSE_BYTES as u64);
        assert!(c.max_circuit_duration >= Duration::from_secs(600));
        assert!(c.max_reservations <= 128 && c.max_circuits <= 16);
        // libp2p's rate limiters stay.
        assert!(!c.reservation_rate_limiters.is_empty() && !c.circuit_src_rate_limiters.is_empty());
    }
}
