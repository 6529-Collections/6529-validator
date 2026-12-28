//! Every tunable value of the p2p host, in one place.
//!
//! Two kinds live here, each labelled in its doc comment:
//!
//! - **Owner decisions** (P53 section 18). Their doc comment starts
//!   "decided: VAx (D144)": the owner adopted P53's recommendations on
//!   2026-10-31 (D144).
//! - **Estimates and crate choices.** Numbers P53 marks [E], and tuning this
//!   crate chose where P53 is silent. Their doc comment says which.
//!
//! Changing any of them is a one-line edit here; nothing else in the crate
//! repeats a value. The 6529 chain's caps and verdict times are P61's, not
//! P53's: they are in [`crate::chain`].

use std::time::Duration;

// ---------------------------------------------------------------------------
// Owner decisions (D144)
// ---------------------------------------------------------------------------

/// decided: VA2 (D144).
///
/// The NETWORK_ID whose first 8 hex digits name every topic (P53 section
/// 8.2): chain ID `6529-validator-1` with no genesis (section 3.1). The chain
/// ID itself is `commit::network::V1_CHAIN_ID`, so the `commit` crate stays
/// the one place it is written; this crate only derives names from it.
pub fn network_id() -> [u8; 32] {
    commit::network::v1_network_id()
}

/// decided: VA15 (D144).
///
/// Bootstrap multiaddrs shipped with the release (section 8.5). Trusted
/// community members run the first ones (VA15, D144); the list stays empty
/// until their addresses are known, and D120 requires that nothing run by
/// 6529 be needed. Operators supply their own list.
pub const BOOTSTRAP_NODES: &[&str] = &[];

/// decided: VA18 (D144).
///
/// The lease, in cycles (section 6.2). A joining node syncs the votes and
/// certificates of the lease plus the current cycle (section 8.3: "the last
/// eight cycles"); see [`crate::protocols::sync_history`].
pub const LEASE_CYCLES: u32 = 7;

/// decided: VA19 (D144).
///
/// Home validators use the built-in Tor client for every connection by
/// default (section 8.1).
pub const HOME_USES_TOR: bool = true;

/// decided: VA19 (D144).
///
/// Home validators listen on no clearnet address: outbound only, or
/// reachable only by onion address.
pub const HOME_OUTBOUND_ONLY: bool = true;

/// decided: VA19 (D144).
///
/// Home validators take a fresh libp2p peer identity each session.
pub const HOME_FRESH_IDENTITY: bool = true;

/// decided: VA19 (D144).
///
/// Kademlia runs in client mode at home: no DHT server.
pub const HOME_KAD_SERVER: bool = false;

/// decided: VA19 (D144).
///
/// DCUtR hole punching is off at home: it reveals both peers' addresses to
/// each other.
pub const HOME_DCUTR: bool = false;

/// decided: VA19 (D144) (derived by this crate).
///
/// AutoNAT is off at home: an outbound-only node has no address to probe,
/// and a probe over Tor would test an exit relay, not the node.
pub const HOME_AUTONAT: bool = false;

// ---------------------------------------------------------------------------
// Estimates [E] and values P53 states (sections 7.1, 8.2, 8.4)
// ---------------------------------------------------------------------------

/// P53 section 8.2 (stated; settled in section 8.6, 2026-10-15): gossipsub's
/// `max_transmit_size` is 65 KiB, the largest certificate (64 KiB, section
/// 7.1) plus 1 KiB. Gossipsub counts each RPC's protobuf framing (field
/// tags, length prefixes, the topic name) against this limit, so under 64
/// KiB a 64 KiB certificate could not be sent at all.
pub const MAX_TRANSMIT_SIZE: usize = MAX_CERT_BYTES + 1024;

/// provisional: P53 estimate [E], section 7.1. Largest Vote on `votes`.
pub const MAX_VOTE_BYTES: usize = 256;
/// provisional: P53 estimate [E], section 7.1. Largest Grant on `grants`.
pub const MAX_GRANT_BYTES: usize = 2560;
/// provisional: P53 estimate [E], section 7.1. Largest Certificate on `certs`.
pub const MAX_CERT_BYTES: usize = 64 * 1024;
/// provisional: P53 estimate [E], section 7.1. Largest CycleReport or
/// CompareReport on `reports`.
pub const MAX_REPORT_BYTES: usize = 2048;
/// provisional: P53 estimate [E], section 7.1. Largest Evidence on `evidence`.
pub const MAX_EVIDENCE_BYTES: usize = 512;
/// provisional: P53 estimate [E], section 7.1. Largest TProof on `proofs`
/// (section 4.6).
pub const MAX_TPROOF_BYTES: usize = 4096;
/// The largest message on `releases`: the signed release list and its
/// signature in one envelope (`docs/releases-feed.md`; the releases crate's
/// `MAX_ENVELOPE_BYTES` is below it). Under [`MAX_TRANSMIT_SIZE`] with room
/// for the RPC's framing.
pub const MAX_RELEASES_BYTES: usize = 60 * 1024;

/// provisional: P53 estimate [E], section 7.1. Largest sync response (a page
/// of votes, a Roster object of up to 2 MiB, certificates, 64 cycles of T
/// proofs).
pub const MAX_SYNC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// provisional: crate choice, not in P53. Largest sync request: one second
/// of a peer's request budget.
pub const MAX_SYNC_REQUEST_BYTES: usize = 1024 * 1024;
/// provisional: crate choice. Largest `/peers` request: the request is a
/// 4-byte header (node-net's `records`).
pub const MAX_PEERS_REQUEST_BYTES: usize = 64;
/// provisional: crate choice. Largest `/peers` answer: a relay's 32 signed
/// peer records of at most 300 bytes each fit with room to spare.
pub const MAX_PEERS_RESPONSE_BYTES: usize = 16 * 1024;

/// provisional: P53 estimate [E], section 8.4 (the crate's value, which
/// section 8.6 settled in place of the draft's 1,000). Inbound sync requests
/// one peer may have admitted and unanswered, across protocols and
/// connections.
pub const MAX_INFLIGHT_REQUESTS_PER_PEER: usize = 64;
/// provisional: P53 estimate [E], section 8.4. Concurrent streams of one
/// sync protocol on one connection, inbound and outbound together; further
/// inbound streams are reset unread. With six protocols (the five sync
/// protocols and `/peers`) and two connections per peer, a peer holds at
/// most 192 such streams, of which at most
/// [`MAX_INFLIGHT_REQUESTS_PER_PEER`] carry admitted requests.
pub const MAX_SYNC_STREAMS_PER_CONNECTION: usize = 16;
/// provisional: P53 estimate [E], section 8.4. Request bytes per second per
/// peer; also the burst a peer may spend at once.
pub const MAX_REQUEST_BYTES_PER_SEC_PER_PEER: u64 = 1024 * 1024;
/// provisional: P53 estimate [E], section 8.4. Inbound connections.
pub const MAX_INBOUND_CONNECTIONS: u32 = 64;
/// provisional: the coordinator, 11 November. A rack's inbound connections
/// at most by default: the busiest rack on the release list holds about
/// 4,000 at once, and about 8,000 while an update's handovers overlap.
/// `[p2p] max_inbound` sets another.
pub const RACK_MAX_INBOUND_CONNECTIONS: u32 = 16_384;
/// provisional: P53 estimate [E], section 8.4. Outbound connections.
pub const MAX_OUTBOUND_CONNECTIONS: u32 = 32;

// ---------------------------------------------------------------------------
// Crate choices (not in P53)
// ---------------------------------------------------------------------------

/// provisional: crate choice. Pending (unestablished) connections per
/// direction.
pub const MAX_PENDING_CONNECTIONS: u32 = 32;
/// provisional: crate choice. Established connections to one peer.
pub const MAX_CONNECTIONS_PER_PEER: u32 = 2;

/// provisional: crate choice. How long a message ID stays in gossipsub's
/// duplicate cache, which keeps state for every message it has seen and has
/// no size bound of its own. Two minutes, the life of gossipsub's other
/// per-message record (its score deliveries), cover propagation and IHAVE
/// gossip; the host's own verdict store ([`VERDICT_TIME`]) remembers
/// accepted and rejected IDs for longer, in less memory.
pub const DUPLICATE_CACHE_TIME: Duration = Duration::from_secs(120);
/// provisional: crate choice. How long a gossipsub stream must have been
/// open before traffic on it forgets its connection's earlier stream
/// attempts in its direction (the vendored gossipsub's patch, 11
/// November). An idle stream forgives at its next message.
/// Gossipsub disables a connection's gossip at its fifth stream open;
/// upstream counts them for the connection's life, so a Tor circuit's
/// stalls, each costing a stream negotiation timeout, added up over days
/// until gossip went off on a connection that worked. Every open still
/// counts, so a reopen loop, failing or not, still reaches the cap, and the
/// connection is then closed.
pub const GOSSIP_ATTEMPTS_FORGIVEN_AFTER: Duration = Duration::from_secs(60);
/// provisional: crate choice. The most control bytes (IHAVE, IWANT and the
/// rest, and subscriptions) one received gossipsub RPC may carry: the
/// frame's own limit, [`MAX_TRANSMIT_SIZE`], and no more, because no larger
/// control part can arrive: the whole RPC frame is capped there, and no
/// sender can encode a longer one (13,796 ids, about 304 KiB, never fit one
/// RPC). Gossipsub 0.50's default, 16 KiB, dropped the stream of an older
/// peer's IHAVE or IWANT of more than about 740 ids, which rc.13 to rc.15
/// send in one RPC of up to the frame; this host sends its own in RPCs of
/// 16 KiB at most, which every 0.50 peer takes.
pub const MAX_CONTROL_BYTES_RECEIVED: usize = MAX_TRANSMIT_SIZE;
/// provisional: crate choice. A peer whose gossip queue was full is told
/// as back to normal once no message to it was dropped for this long.
pub const SLOW_PEER_QUIET: Duration = Duration::from_secs(30);
/// provisional: crate choice. A connection whose peer refuses gossipsub
/// while its identify lists gossipsub's protocol is closed, so that a redial
/// gives both ends fresh handlers (an rc.15 peer whose handler disabled
/// itself at the stream-attempt cap refuses so); at most once per peer in
/// this long, so a peer that always refuses can't drive a redial loop.
pub const GOSSIP_REFUSAL_CLOSE_EVERY: Duration = Duration::from_secs(600);
/// provisional: crate choice. The host logs a peer's connection closed at
/// gossipsub's stream-attempt cap at most once in this long. A peer that
/// trips the cap in a loop comes back as a new connection each time, at
/// up to the new-identity rate, and would drive the log; the counts in
/// [`crate::host::GossipHealth`] stay exact.
pub const GOSSIP_CAP_LOG_EVERY: Duration = Duration::from_secs(60);
/// provisional: crate choice. How long the host remembers the IDs of
/// messages it accepted or rejected, so a late copy is neither delivered nor
/// validated twice. Votes arrive over hours.
pub const VERDICT_TIME: Duration = Duration::from_secs(3600);
/// provisional: crate choice. Accepted and rejected IDs the host remembers
/// at most (about 60 bytes each); past it the oldest are forgotten first.
pub const MAX_VERDICTS: usize = 262_144;
/// provisional: crate choice. Gossipsub heartbeat.
pub const GOSSIP_HEARTBEAT: Duration = Duration::from_secs(1);
/// provisional: crate choice. How long gossipsub's message cache keeps a
/// message (its `history_length`, in heartbeats): a validation result
/// reported within this window reaches gossipsub (an Accept forwards the
/// message, a Reject costs the relayer P4). Gossipsub's default is 5
/// heartbeats.
pub const MCACHE_WINDOW: Duration = Duration::from_secs(30);
/// provisional: crate choice. The longest a message waits for a validation
/// worker. Past it the message is ignored unvalidated, reported before it
/// leaves the message cache, and counted towards its relayer's ignore load;
/// a later copy is validated afresh.
pub const VALIDATION_DEADLINE: Duration = Duration::from_secs(15);
/// provisional: crate choice. How often the host looks for messages past
/// [`VALIDATION_DEADLINE`], late forwards that are due, and redials.
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// provisional: crate choice. Bytes of messages accepted after they left
/// gossipsub's message cache, held until gossipsub forgets their ID and
/// they can be forwarded; past it the oldest are delivered but not
/// forwarded.
pub const MAX_LATE_FORWARD_BYTES: usize = 4 * 1024 * 1024;
/// provisional: crate choice. Time a peer has to answer an IWANT; Tor adds
/// round trips, so it is longer than the 3 s default.
pub const IWANT_FOLLOWUP_TIME: Duration = Duration::from_secs(10);

/// provisional: crate choice. A sync request with no answer fails after
/// this; Tor circuits make the first exchange slow.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// provisional: crate choice. Sync requests in a row that fail on a
/// connected peer (a reset stream, a timeout, a protocol it does not speak)
/// before the host closes its connections and reports it broken, so that it
/// is dialed again on a fresh circuit. A connection's circuit through Tor can
/// turn slow or stall while the connection stays up, and nothing else would
/// close it (the rc.3 devnet: a joiner asked a peer that answered nothing,
/// every few seconds, for eight minutes). Over Tor, a request that times
/// out, ends unanswered or is refused counts toward [`SYNC_BACKOFF`]
/// instead, and a stalled circuit is left to the pings'
/// [`BROKEN_CONNECTION_PING_FAILURES`].
pub const BROKEN_PEER_REQUEST_FAILURES: u32 = 3;
/// provisional: crate choice (the coordinator, 11 November). Over Tor, a
/// sync request to a peer that times out, ends unanswered or is refused
/// stops further requests of that protocol to that peer this long, in place
/// of counting toward a broken peer: a home's onion host capped at its
/// floors answers slowly by design, and dropping it as broken took it out
/// of its askers' meshes (H6's cells). A protocol violation still counts.
/// Each backoff is drawn uniformly within a quarter either side, 90 to 150
/// s (`host::backoff_of`): askers a peer refused together ask again apart
/// (in H6's cells without it, 27 re-asks within 2.6 s, 18 of them in one
/// second, and the slowest votes after the first spell there).
pub const SYNC_BACKOFF: Duration = Duration::from_secs(120);
/// provisional: crate choice. The most peer and protocol backoffs a host
/// keeps; past it the one that ends soonest goes.
pub const SYNC_BACKOFFS_KEPT: usize = 4096;
/// provisional: crate choice (the coordinator, 11 November). Backoffs in a
/// row of one protocol to one peer, with no answer of it between, that
/// count one failure toward a broken peer: a Tor peer that answers pings and
/// never a sync request is dropped after [`BROKEN_PEER_REQUEST_FAILURES`]
/// such runs, at its 15th timeout: 15 timeouts of 60 s and the 14 backoffs
/// of 90 to 150 s between them, 36 to 50 minutes (43 at the mean); a capped
/// home that answers now and then never is. A refusal reads as an end of
/// file, so a peer refusing one asker for about 10 minutes builds a run; a
/// distinct refusal code is a wire change for a later train.
pub const SYNC_BACKOFFS_TO_BROKEN: u32 = 5;
/// provisional: crate choice. Pings in a row that fail on one connection
/// before the host closes it (libp2p's ping only reports a failure). A
/// failed ping waits [`libp2p::ping::Config`]'s 20 s timeout; pings go out
/// every [`PING_INTERVAL`] (15 s), on a home's onion host every
/// [`ONION_HOST_PING_INTERVAL`] (60 s). A connection that stalls is closed
/// 65 to 80 s after the stall begins at 15 s, 110 to 170 s at 60 s
/// (`pinger::Config::closes_a_stall_within`); one whose circuit ends closes
/// at once. Over Tor nothing else closes a stalled connection sooner: yamux's
/// own pings time nothing out, and a sync request that times out there
/// counts toward [`SYNC_BACKOFF`], not a broken peer.
pub const BROKEN_CONNECTION_PING_FAILURES: u32 = 3;
/// provisional: crate choice. The time from a ping's echo to the next ping
/// on a connection (libp2p-ping's 15 s), on every host but a home's onion
/// host ([`ONION_HOST_PING_INTERVAL`]). The pings are what closes a
/// connection whose Tor circuit stalls ([`BROKEN_CONNECTION_PING_FAILURES`]).
pub const PING_INTERVAL: Duration = Duration::from_secs(15);
/// provisional: crate choice (rc.27; until rc.26 [`PING_INTERVAL`], 15 s).
/// The pings' interval on a home's onion host, which relays for other
/// validators and sends none of the home's own votes or blocks (node-net
/// `hosts::onion_host_config`). Over Tor each ping and each echo is a whole
/// 514-byte cell: at 15 s, on both ends, about 450 cells an hour each way on
/// every connection, about 0.27 MB an hour each way; at 60 s a quarter of
/// that. A stalled connection there closes 110 to 170 s after it stalls, not
/// 65 to 80 s. The session host, which carries the home's own votes and
/// blocks to the racks, keeps [`PING_INTERVAL`].
pub const ONION_HOST_PING_INTERVAL: Duration = Duration::from_secs(60);
/// provisional: crate choice (rc.27; until rc.26 yamux's fixed 10 s). The
/// time from a pong to yamux's next round-trip ping on a connection through
/// Tor (the vendored yamux's `Config::set_ping_interval`;
/// `transport::tor_yamux`). Those pings only measure the round trip that
/// yamux's receive-window tuning reads; they test and close nothing. Over
/// Tor each ping and each pong is a whole cell: at 10 s about 600 cells an
/// hour each way on every connection, about 0.36 MB an hour each way; at
/// 10 minutes about 12. The first ping still goes when the connection
/// starts, so the tuning has a round trip from then on. Clearnet
/// connections keep yamux's 10 s: a rack serving a catch-up there tunes its
/// windows past 256 KiB on a fast link.
pub const TOR_YAMUX_PING_INTERVAL: Duration = Duration::from_secs(600);
/// provisional: crate choice (rc.27; until rc.26 libp2p-identify's 5
/// minutes). Identify's periodic request on a host whose every connection
/// goes through Tor (`HostConfig::home`); the first request still goes at
/// once on each new connection, and a change of this host's protocols is
/// still pushed at once. Each request costs about 2 cells out and 4 back,
/// and the peer's the reverse.
pub const TOR_IDENTIFY_INTERVAL: Duration = Duration::from_secs(30 * 60);
/// provisional: crate choice (rc.27; until rc.26 zero: any send). The delay
/// probe over Tor starts once the host's lower-ranked bytes of the last
/// [`crate::probe::TorProbe::active_for`] (10 s) reach what its budgets'
/// floors together send in this long (`TorProbe::busy_for`), and runs until
/// they fall below half of it: at a home's onion host 2,900 B/s, so 14,500
/// bytes in the 10 s to start and 7,250 to keep running. Below that the
/// host sends about its floors or less, which the ceiling never cuts, and
/// the probe (4 pings every 2 s and their echoes, a cell each) waits
/// (`probe`'s "When the probe runs over Tor"). 5 s, not 10: a burst starts
/// the probe sooner, so the ceiling's first spell stays within its bound
/// (node-net's `tor_ceiling_link`: at 10 s the first spell's slowest vote
/// was 3.8 to 4.0 s, at 5 s 3.0 to 3.3 s, probing on any send 3.4 to 3.7 s).
/// Set on a home's hosts over Tor (`HostConfig::home`).
pub const HOME_TOR_PROBE_BUSY_FOR: Duration = Duration::from_secs(5);
/// provisional: crate choice. A dial through Tor, with Noise, yamux and
/// multistream-select, must finish within this. Longer than
/// [`UPGRADE_TIMEOUT`]: Arti looks an onion service's descriptor up on one
/// directory after another, each with its own circuit to build (the rc.3
/// devnet: a dial cut at 60 s while Arti, a second later, connected).
pub const TOR_UPGRADE_TIMEOUT: Duration = Duration::from_secs(120);
/// provisional: crate choice. A connection with nothing to do closes after
/// this. Long, because re-dialing over Tor is expensive.
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(600);
/// provisional: crate choice. Noise, yamux and multistream-select must finish
/// within this on a new outbound connection; the dial itself (a Tor circuit
/// to an onion service, say) counts too.
pub const UPGRADE_TIMEOUT: Duration = Duration::from_secs(60);
/// provisional: crate choice. Noise, yamux and multistream-select must finish
/// within this on a new inbound connection (a few round trips, over Tor
/// too): a peer that opens connections and never finishes the handshake
/// holds a pending slot ([`MAX_PENDING_CONNECTIONS`]) this long at most
/// (security review M6).
pub const INBOUND_UPGRADE_TIMEOUT: Duration = Duration::from_secs(15);
/// provisional: crate choice. Payload bytes per WebSocket frame and per
/// reassembled message, including during setup. A Noise record has a
/// two-byte length. Larger sync responses span multiple records.
pub const MAX_WEBSOCKET_DATA_BYTES: usize = 1024 * 1024;
/// provisional: crate choice. QUIC receive credit in bytes for one stream.
/// Start with the same window as yamux. Reading replenishes the credit, so
/// larger sync messages can still pass over a single stream.
pub const QUIC_STREAM_RECEIVE_BYTES: u32 = 256 * 1024;
/// provisional: crate choice. Receive credit across all streams of a QUIC
/// connection. A single bulk stream can use at most half of this window.
pub const QUIC_CONNECTION_RECEIVE_BYTES: u32 = 512 * 1024;
/// provisional: crate choice. Concurrent bidirectional streams opened by
/// the remote peer. Leave room beyond the peer's admitted sync requests
/// for protocol negotiation, gossip and control traffic.
pub const QUIC_MAX_INBOUND_STREAMS: u32 = 128;
/// provisional: crate choice. Inbound connections still in their handshake
/// from one IP address (IPv6: one /64), so that one address cannot hold
/// every pending slot (security review M6). Peers reached through Tor exits
/// share addresses; eight handshakes at once per exit leave them room.
pub const MAX_PENDING_INBOUND_PER_IP: usize = 8;
/// provisional: crate choice. Kademlia random walk interval.
pub const KAD_BOOTSTRAP_INTERVAL: Duration = Duration::from_secs(300);
/// provisional: crate choice. How long a Kademlia server keeps a provider
/// record of a key it keeps them for ([`crate::HostConfig::kad_provider_keys`],
/// the wave relays'). A relay renews its own every wave-net
/// `MeshConfig::lookup_interval` (10 minutes by default), so a live relay's
/// record outlasts five missed renewals, and a relay gone is forgotten
/// within the hour. Keep it a few lookup intervals long if either changes.
pub const KAD_PROVIDER_TTL: Duration = Duration::from_secs(3600);
/// provisional: crate choice. The addresses of one provider record a server
/// keeps ([`crate::providers`]): all at the IP address the relay connects
/// from, so TCP and QUIC at most.
pub const MAX_PROVIDER_ADDRS: usize = 2;
/// provisional: crate choice. The bytes of one provider record address a
/// server keeps. The longest address of the kept shapes,
/// `/ip6/<ip>/udp/<port>/quic-v1/p2p/<the widest peer ID>`, is 70.
pub const MAX_PROVIDER_ADDR_BYTES: usize = 80;
/// provisional: crate choice. Provider records a server keeps a key: those
/// of Kademlia's memory store, its default (k = 20). When the key is full a
/// record from a new source network takes the place of one picked at
/// random ([`crate::providers`]).
pub const MAX_PROVIDERS_PER_KEY: usize = 20;
/// provisional: crate choice. How often one source group (an IPv4 /24, an
/// IPv6 /32) may make room on a full key ([`crate::providers`]): half a
/// [`KAD_PROVIDER_TTL`], three of a relay's renewals. An hour locked out
/// honest relays that had evicted each other for longer; a simulation held
/// them about as well under churn either way.
pub const PROVIDER_EVICT_EVERY: Duration = Duration::from_secs(1800);
/// provisional: crate choice. Source groups remembered for
/// [`PROVIDER_EVICT_EVERY`]; past it, with none of them that old, no new
/// group makes room.
pub const MAX_EVICTING_GROUPS: usize = 4096;
/// provisional: crate choice. Provider records one peer may send for a kept
/// key per [`PROVIDER_ADD_WINDOW`]; the rest are dropped before any other
/// work. A relay sends one every wave-net lookup interval (10 minutes).
pub const PROVIDER_ADDS_PER_PEER: u32 = 2;
/// provisional: crate choice. The window of [`PROVIDER_ADDS_PER_PEER`].
pub const PROVIDER_ADD_WINDOW: Duration = Duration::from_secs(60);
/// provisional: crate choice. The least time between two log lines about
/// provider records evicted, replaced or refused.
pub const PROVIDER_LOG_EVERY: Duration = Duration::from_secs(600);
/// provisional: crate choice. How long a peer that fell below the graylist
/// threshold stays blocked. Peer IDs only, never IP addresses (section 8.1:
/// peers behind Tor share addresses).
pub const BAN_DURATION: Duration = Duration::from_secs(3600);

/// provisional: crate choice. Gossipsub score below which the host gossips
/// nothing to a peer.
pub const SCORE_GOSSIP_THRESHOLD: f64 = -10.0;
/// provisional: crate choice. Score below which the host publishes nothing
/// to a peer.
pub const SCORE_PUBLISH_THRESHOLD: f64 = -50.0;
/// provisional: crate choice. Score below which a peer is graylisted; the
/// host then blocks it for [`BAN_DURATION`] (section 8.4: "below the
/// graylist threshold it is dropped").
pub const SCORE_GRAYLIST_THRESHOLD: f64 = -80.0;
/// provisional: crate choice. P4 weight per topic: the penalty is this times
/// the square of the decayed count of rejected messages, so three rejected
/// messages from a new peer cross the graylist threshold.
pub const SCORE_INVALID_MESSAGE_WEIGHT: f64 = -10.0;
/// provisional: crate choice. Per-second decay of the P4 counter (half-life
/// about 11.5 minutes).
pub const SCORE_INVALID_MESSAGE_DECAY: f64 = 0.999;
/// provisional: crate choice. Cap on the positive score a peer earns from
/// topics, so good history buys only a little tolerance.
pub const SCORE_TOPIC_CAP: f64 = 20.0;
/// provisional: crate choice. Application score of a peer all of whose
/// relayed messages were rejected (section 8.4's "share of its messages that
/// were rejected").
pub const SCORE_APP_REJECT_SHARE_WEIGHT: f64 = -50.0;
/// provisional: crate choice. The rejected share is computed over at least
/// this many messages, so one bad message is not a 100% share.
pub const SCORE_APP_MIN_SAMPLE: u64 = 10;

/// provisional: crate choice. The fewest peers whose limiter state (request
/// and answer budgets, gossip state and budget keys) a host keeps, connected
/// or not. A disconnected peer's budget is kept until it has refilled, so
/// reconnecting does not reset it; past the bound the least recently used
/// idle entry of a peer not connected is dropped, a connected peer's only
/// when there is none idle. A host keeps more when its connection caps call
/// for it ([`crate::HostConfig::limiter_peers`]): a rack at 16,384 inbound
/// keeps 20,520.
pub const MAX_LIMITER_PEERS: usize = 4096;
/// provisional: crate choice. A host's limiter maps hold its connection caps
/// (inbound and outbound) times this, in quarters: 5, a quarter's headroom
/// for peers gone but not yet refilled.
pub const LIMITER_PEERS_HEADROOM_QUARTERS: usize = 5;

/// provisional: crate choice. Gossip messages per second one peer may hand
/// to validation (a token bucket); over it, messages are ignored unvalidated
/// and count towards the peer's ignore load.
pub const GOSSIP_MESSAGES_PER_SEC_PER_PEER: u32 = 100;
/// provisional: crate choice. The bucket's size: a full roster's votes (at
/// most 13,796, section 7.1) relayed by one peer fit in one burst.
pub const GOSSIP_BURST_PER_PEER: u32 = 16_384;

/// provisional: crate choice. Validation callbacks running at once, each on
/// tokio's blocking pool, never on the host's task.
pub const VALIDATION_WORKERS: usize = 4;
/// provisional: crate choice. Messages waiting for or in validation; over
/// it, new messages are ignored unvalidated.
pub const MAX_PENDING_VALIDATIONS: usize = 1024;
/// provisional: crate choice. Messages from one peer waiting for or in
/// validation; over it, that peer's messages are ignored and count towards
/// its ignore load.
pub const MAX_PENDING_VALIDATIONS_PER_PEER: usize = 128;

/// provisional: crate choice. A peer's ignore load is the count of its
/// ignored messages (by the validator, the rate limit or its validation
/// queue), decayed by [`SCORE_IGNORE_FLOOD_DECAY`] each second. Up to this
/// load nothing happens: a node that lacks grants can ignore a whole roster
/// of honest votes.
pub const SCORE_IGNORE_FLOOD_THRESHOLD: f64 = 20_000.0;
/// provisional: crate choice. Application score per squared unit of ignore
/// load over the threshold: about 900 more ignored messages graylist a peer.
pub const SCORE_IGNORE_FLOOD_WEIGHT: f64 = -0.0001;
/// provisional: crate choice. Per-second decay of the ignore load
/// (half-life about 11.5 minutes): a peer must ignore-flood at over 20
/// messages a second, sustained, to cross the threshold.
pub const SCORE_IGNORE_FLOOD_DECAY: f64 = 0.999;
/// provisional: crate choice. The ignore-flood threshold of an unproven peer
/// (fewer than [`PROVEN_AFTER_ACCEPTED`] accepted messages): a fresh
/// identity that floods messages the host ignores, or that it refuses over
/// the budgets, loses score after a few thousand, not twenty thousand
/// (security review H4). Sustained, that is about four ignored messages a
/// second; an honest peer's first deliveries to a node that ignores them
/// all (one without the grants yet) stay well below it until a whole
/// roster arrives within minutes.
pub const SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN: f64 = 4096.0;

/// provisional: crate choice. New gossip messages per second, from all peers
/// together, that the host lets into gossipsub (each costs gossipsub about
/// 1.4 KB for [`DUPLICATE_CACHE_TIME`]). Copies of a message gossipsub
/// already holds are not counted. Over it, new messages are dropped before
/// gossipsub sees them: no state, no penalty, and a later copy is accepted.
pub const GLOBAL_NEW_MESSAGES_PER_SEC: u32 = 200;
/// provisional: crate choice. The burst of [`GLOBAL_NEW_MESSAGES_PER_SEC`]: a
/// full roster's votes (13,796, section 7.1).
pub const GLOBAL_NEW_MESSAGE_BURST: u32 = 16_384;
/// provisional: crate choice. The share of [`GLOBAL_NEW_MESSAGES_PER_SEC`]
/// open to unproven peers (fewer than [`PROVEN_AFTER_ACCEPTED`] accepted
/// messages), together: fresh identities cannot crowd out proven ones.
pub const UNPROVEN_NEW_MESSAGES_PER_SEC: u32 = 20;
/// provisional: crate choice. The burst of [`UNPROVEN_NEW_MESSAGES_PER_SEC`].
pub const UNPROVEN_NEW_MESSAGE_BURST: u32 = 1024;
/// provisional: crate choice. Bytes of new gossip messages per second, from
/// all peers together, let into gossipsub.
pub const GLOBAL_GOSSIP_BYTES_PER_SEC: u32 = 1024 * 1024;
/// provisional: crate choice. The burst of [`GLOBAL_GOSSIP_BYTES_PER_SEC`].
pub const GLOBAL_GOSSIP_BYTE_BURST: u32 = 8 * 1024 * 1024;
/// provisional: crate choice. Bytes of messages waiting for or in validation,
/// all peers together.
pub const MAX_PENDING_VALIDATION_BYTES: usize = 16 * 1024 * 1024;
/// provisional: crate choice. Slow start: the gossip burst of a peer that has
/// not yet had [`PROVEN_AFTER_ACCEPTED`] messages accepted (a fresh identity
/// is unknown). Its rate is the same as a proven peer's.
pub const GOSSIP_SLOW_START_BURST: u32 = 256;
/// provisional: crate choice. Accepted messages after which a peer is proven:
/// it gets the full burst and the global budget beyond the unproven share.
pub const PROVEN_AFTER_ACCEPTED: u64 = 16;
/// provisional: crate choice. Fair shares (security review H4): while a
/// global gossip budget (new messages, the unproven peers' share, new
/// bytes) is below half its burst, a budget key (a peer, or a public
/// address) may draw on it only within its share: the budget's rate divided
/// by the keys that offered new messages within this window, in bursts of
/// half the budget's burst divided the same way. One key, or a handful, can
/// no longer take what every other peer needs.
pub const GOSSIP_SHARE_WINDOW: Duration = Duration::from_secs(10);
/// provisional: crate choice. The smallest burst of a key's share of new
/// messages, however many keys share.
pub const GOSSIP_SHARE_MIN_MESSAGES: u32 = 16;
/// provisional: crate choice. The smallest burst of a key's share of new
/// bytes: two of the largest messages.
pub const GOSSIP_SHARE_MIN_BYTES: u32 = 2 * MAX_TRANSMIT_SIZE as u32;
/// provisional: crate choice. Gossipsub control actions (IHAVE, IWANT,
/// GRAFT, PRUNE, IDONTWANT) one budget key may send per second, in bursts
/// of [`GOSSIP_CONTROL_BURST`] (security review C1). An honest peer sends a
/// few a heartbeat per topic, and an IDONTWANT for each message over 1,000
/// bytes it receives (a grant, a certificate). Over it, or naming a topic
/// outside this network's six, an action is dropped before gossipsub sees
/// it and counts towards the peer's ignore load.
pub const GOSSIP_CONTROL_PER_SEC: u32 = 1000;
/// provisional: crate choice. The burst of [`GOSSIP_CONTROL_PER_SEC`]: the
/// IDONTWANTs for a full roster of grants (13,796) fit one burst.
pub const GOSSIP_CONTROL_BURST: u32 = 16_384;
/// provisional: crate choice. Message IDs (and PRUNE peer records) one budget
/// key's control actions may carry per second, in bursts of
/// [`GOSSIP_CONTROL_ID_BURST`]: a full roster's votes (13,796) gossiped in
/// IHAVEs and asked for in IWANTs fit one burst.
pub const GOSSIP_CONTROL_IDS_PER_SEC: u32 = 10_000;
/// provisional: crate choice. The burst of [`GOSSIP_CONTROL_IDS_PER_SEC`].
pub const GOSSIP_CONTROL_ID_BURST: u32 = 50_000;
/// provisional: crate choice. Addresses of one peer the host gives Kademlia
/// (security review H5): Kademlia keeps every address it is given and does
/// work linear in their number for each new one, and identify lets a peer
/// announce hundreds per message, as often as it likes.
pub const MAX_KAD_ADDRS_PER_PEER: usize = 8;
/// provisional: crate choice. The fewest peers whose addresses the host
/// remembers having given Kademlia; past the bound the least recently seen
/// is forgotten, and its next identify may give Kademlia up to
/// [`MAX_KAD_ADDRS_PER_PEER`] addresses again. A host remembers as many as
/// its limiters keep ([`crate::HostConfig::limiter_peers`]): a rack at
/// 16,384 inbound, 20,520.
pub const MAX_KAD_ADDR_PEERS: usize = 4096;
/// provisional: crate choice. New inbound peer identities per second the host
/// accepts connections from (a peer with no open connection is new), all
/// together: every identity costs state (scores, budgets) for a while, so
/// identity churn is bounded, not just each identity.
pub const NEW_INBOUND_PEERS_PER_SEC: u32 = 2;
/// provisional: crate choice. The burst of [`NEW_INBOUND_PEERS_PER_SEC`].
pub const NEW_INBOUND_PEER_BURST: u32 = 64;
/// provisional: crate choice. A rack's [`NEW_INBOUND_PEERS_PER_SEC`]: a relay
/// or a Bootstrap takes the network's joiners and their reconnects, so it
/// admits three times a home's.
pub const RACK_NEW_INBOUND_PEERS_PER_SEC: u32 = 6;
/// provisional: crate choice. The burst of [`RACK_NEW_INBOUND_PEERS_PER_SEC`].
pub const RACK_NEW_INBOUND_PEER_BURST: u32 = 256;
/// provisional: crate choice. Peers kept banned at most; past it the oldest
/// ban is lifted first (a fresh identity is never reused anyway).
pub const MAX_BANNED_PEERS: usize = 16_384;
/// provisional: crate choice. How long gossipsub keeps a disconnected peer's
/// non-positive score (its default is an hour): long enough to outlast a
/// reconnect, short enough that identity churn does not pile up state.
pub const SCORE_RETAIN_TIME: Duration = Duration::from_secs(600);
/// provisional: crate choice. Broken IWANT promises (gossipsub P7) a peer
/// may have before it loses score. A message the host drops under its
/// global limits can be the answer to an IWANT, so honest peers must not be
/// graylisted for a few of them.
pub const SCORE_BEHAVIOUR_PENALTY_THRESHOLD: f64 = 32.0;
/// provisional: crate choice. Weight of each broken promise past the
/// threshold, squared (gossipsub's default is -10 from the first).
pub const SCORE_BEHAVIOUR_PENALTY_WEIGHT: f64 = -1.0;
/// provisional: crate choice. Per-second decay of the broken promise count.
pub const SCORE_BEHAVIOUR_PENALTY_DECAY: f64 = 0.9;
/// provisional: crate choice. Application score per squared unit of a peer's
/// late rejects: messages judged invalid after gossipsub had dropped them
/// from its cache, or re-validated copies, which gossipsub's P4 no longer
/// sees. The same weight as P4, so three graylist a fresh peer.
pub const SCORE_LATE_REJECT_WEIGHT: f64 = SCORE_INVALID_MESSAGE_WEIGHT;
/// provisional: crate choice. Per-second decay of the late reject count, as
/// P4's.
pub const SCORE_LATE_REJECT_DECAY: f64 = SCORE_INVALID_MESSAGE_DECAY;

/// provisional: crate choice. Accepted gossip messages buffered for the
/// application. A message is accepted, and so forwarded, only once a place
/// here is reserved for it; when the application falls behind, new messages
/// are ignored instead (not forwarded, no penalty).
pub const MESSAGE_BUFFER: usize = 4096;
/// provisional: crate choice. Admitted sync requests buffered for the
/// application; when full, new requests are refused.
pub const REQUEST_BUFFER: usize = 1024;
/// provisional: crate choice. Other events (connections, subscriptions,
/// bans, addresses) buffered for the application before the host drops new
/// ones (and logs it).
pub const EVENT_BUFFER: usize = 4096;
/// provisional: crate choice. Commands buffered from handles.
pub const COMMAND_BUFFER: usize = 1024;

/// provisional: crate choice. Bytes of admitted inbound sync requests, all
/// peers together, until they are answered or fail (each request is charged
/// its bytes as they arrive). Over it, requests are refused.
pub const MAX_PENDING_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// provisional: crate choice. Bytes of admitted inbound sync requests of one
/// peer until they are answered or fail: two of the largest requests
/// (security review H6). Over it, the peer's requests are refused.
pub const MAX_PENDING_REQUEST_BYTES_PER_PEER: usize = 2 * MAX_SYNC_REQUEST_BYTES;
/// provisional: crate choice. A sync request's first body bytes must arrive
/// within this of its length prefix (security review H6): a requester writes
/// the prefix and the body at once, so a peer that announces a length and
/// stalls holds its admitted request for this long, not for the whole body's
/// deadline.
pub const SYNC_FIRST_CHUNK_TIME: Duration = Duration::from_secs(2);
/// provisional: crate choice. A sync request's length prefix must arrive
/// within this of its stream opening. The requester writes the request only
/// once the protocol is agreed (multistream-select V1), so the prefix comes a
/// whole round trip after the stream opened here, and a round trip through
/// an onion circuit can take seconds. At 2 s (0.1.0, the same deadline as the
/// body's) every request on a slow circuit failed while its connection stayed
/// up: the devnet's Tor joiners waited for good on a peer that answered
/// nothing. Nothing is admitted before the prefix arrives, so a stream
/// without one holds only its place among the connection's streams
/// ([`MAX_SYNC_STREAMS_PER_CONNECTION`]).
pub const SYNC_PREFIX_TIME: Duration = Duration::from_secs(20);
/// provisional: crate choice. Bytes of sync answers handed to one peer and
/// not yet written (or failed): held in memory until then.
pub const MAX_ANSWER_BYTES_PINNED_PER_PEER: usize = 8 * 1024 * 1024;
/// provisional: crate choice. Bytes of sync answers handed over and not yet
/// written, all peers together. Clones of one shared answer (`Bytes`) count
/// once.
pub const MAX_ANSWER_BYTES_PINNED: usize = 32 * 1024 * 1024;
/// provisional: crate choice. Sync answer bytes per second per peer; the
/// burst is twice that.
pub const MAX_ANSWER_BYTES_PER_SEC_PER_PEER: u64 = 4 * 1024 * 1024;
/// provisional: crate choice. A sync request body, and a sync answer, must
/// be read or written within this plus [`SYNC_MIN_BYTES_PER_SEC`]: a peer
/// that stops reading cannot pin an answer for the whole request timeout.
pub const SYNC_IO_BASE_TIME: Duration = Duration::from_secs(10);
/// provisional: crate choice. The slowest transfer rate a sync body or answer
/// may have (Tor circuits are usually far faster).
pub const SYNC_MIN_BYTES_PER_SEC: u64 = 128 * 1024;

/// provisional: crate choice. The opt-in relay service (section 8.1):
/// reservations held at once.
pub const RELAY_MAX_RESERVATIONS: usize = 32;
/// provisional: crate choice. Reservations per peer.
pub const RELAY_MAX_RESERVATIONS_PER_PEER: usize = 2;
/// provisional: crate choice. How long a reservation lasts before renewal.
pub const RELAY_RESERVATION_DURATION: Duration = Duration::from_secs(3600);
/// provisional: crate choice. Circuits relayed at once.
pub const RELAY_MAX_CIRCUITS: usize = 16;
/// provisional: crate choice. Circuits relayed at once per peer.
pub const RELAY_MAX_CIRCUITS_PER_PEER: usize = 4;
/// provisional: crate choice. A circuit's longest life. libp2p's default is
/// two minutes, too short for a home validator's session.
pub const RELAY_MAX_CIRCUIT_DURATION: Duration = Duration::from_secs(30 * 60);
/// provisional: crate choice. Bytes a circuit carries, both ways together.
/// libp2p's default, 128 KiB, cannot carry one roster (section 7.1).
pub const RELAY_MAX_CIRCUIT_BYTES: u64 = 16 * 1024 * 1024;
/// provisional: crate choice. The relay fallback redials a peer whose relayed
/// connection failed (a circuit at its relay's limit, for instance), first
/// after this, doubling each time.
pub const RELAY_REDIAL_FIRST: Duration = Duration::from_secs(2);
/// provisional: crate choice. The longest wait between redials.
pub const RELAY_REDIAL_MAX: Duration = Duration::from_secs(300);
/// provisional: crate choice. Redials of one peer before giving up.
pub const RELAY_REDIAL_ATTEMPTS: u32 = 8;
/// provisional: crate choice. Onion services: streams one rendezvous circuit
/// may open at once (Arti's default is 65,535). A libp2p connection over
/// Tor is one stream.
pub const ONION_MAX_STREAMS_PER_CIRCUIT: u32 = 4;
/// provisional: crate choice. A rack's onion service: introduction
/// requests per second each of its introduction points passes on (Arti's
/// default leaves it to the consensus). Arti keeps 3 introduction points,
/// so in all up to 18 a second. Each costs the service a rendezvous circuit.
pub const ONION_INTRO_RATE: u32 = 6;
/// provisional: crate choice. The burst of [`ONION_INTRO_RATE`] at each
/// introduction point of a rack's onion service (a Bootstrap's: every new
/// validator introduces itself): with 3 points, up to 768 at once in all.
pub const ONION_INTRO_BURST: u32 = 256;
/// provisional: crate choice. A home's onion service: introduction requests
/// per second at each introduction point, up to 12 a second in all (up to
/// 16 inbound peers at home).
pub const HOME_ONION_INTRO_RATE: u32 = 4;
/// provisional: crate choice. The burst of [`HOME_ONION_INTRO_RATE`] at each
/// introduction point of a home's onion service, up to 48 at once in all
/// (the peer-to-peer release: up to 16 inbound peers at home; each
/// introduction costs the home a rendezvous circuit).
pub const HOME_ONION_INTRO_BURST: u32 = 16;
/// provisional: crate choice. Inbound connections through a home's onion
/// service still in their handshake at once. Onion clients have no address,
/// so [`MAX_PENDING_INBOUND_PER_IP`] can't tell them apart: without this a
/// flood of introductions could hold every pending slot
/// ([`MAX_PENDING_CONNECTIONS`]). A rack's onion service keeps the pending
/// slots' own bound.
pub const HOME_ONION_PENDING_INBOUND: usize = 8;
/// provisional: crate choice. The virtual port an onion service's own
/// reachability probe connects to (`tor::OnionService::probe`): the
/// transport answers it and hangs up, and libp2p never sees it. Port 9 is
/// the discard service's.
pub const ONION_PROBE_PORT: u16 = 9;
/// provisional: crate choice. How long a rebuild of an onion service waits
/// for Arti to let go of the old service's state before it gives up.
pub const ONION_REBUILD_WAIT: Duration = Duration::from_secs(30);

// Compile-time checks that the values above stay consistent.
const _: () = {
    assert!(SCORE_GRAYLIST_THRESHOLD < SCORE_PUBLISH_THRESHOLD);
    assert!(SCORE_PUBLISH_THRESHOLD < SCORE_GOSSIP_THRESHOLD);
    assert!(SCORE_GOSSIP_THRESHOLD <= 0.0);
    // Three rejected messages from a fresh peer graylist it; two do not.
    assert!(9.0 * SCORE_INVALID_MESSAGE_WEIGHT < SCORE_GRAYLIST_THRESHOLD);
    assert!(4.0 * SCORE_INVALID_MESSAGE_WEIGHT > SCORE_GRAYLIST_THRESHOLD);
    // gossipsub refuses per-topic limits below 100 bytes; every object, with
    // its framing, fits the transmit size.
    let caps =
        [MAX_VOTE_BYTES, MAX_GRANT_BYTES, MAX_CERT_BYTES, MAX_REPORT_BYTES, MAX_EVIDENCE_BYTES, MAX_TPROOF_BYTES];
    let mut i = 0;
    while i < caps.len() {
        assert!(caps[i] >= 100 && caps[i] + 128 <= MAX_TRANSMIT_SIZE);
        i += 1;
    }
    // P53 section 8.2's value (section 8.6).
    assert!(MAX_TRANSMIT_SIZE == 65 * 1024);
    // A sync answer of 64 cycles of T proofs, one per program, fits.
    assert!(64 * 2 * MAX_TPROOF_BYTES <= MAX_SYNC_RESPONSE_BYTES);
    // Validation results always fit their channel.
    assert!(MAX_PENDING_VALIDATIONS_PER_PEER <= MAX_PENDING_VALIDATIONS);
    assert!(MAX_PENDING_VALIDATIONS <= MESSAGE_BUFFER);
    assert!(GOSSIP_BURST_PER_PEER >= 13_796);
    assert!(GLOBAL_NEW_MESSAGE_BURST >= 13_796);
    assert!(GOSSIP_SLOW_START_BURST <= GOSSIP_BURST_PER_PEER);
    assert!(UNPROVEN_NEW_MESSAGES_PER_SEC <= GLOBAL_NEW_MESSAGES_PER_SEC);
    assert!(UNPROVEN_NEW_MESSAGE_BURST <= GLOBAL_NEW_MESSAGE_BURST);
    // A certificate at its maximum fits every byte budget.
    assert!(MAX_CERT_BYTES <= GLOBAL_GOSSIP_BYTE_BURST as usize);
    assert!(MAX_CERT_BYTES <= MAX_PENDING_VALIDATION_BYTES);
    // A message is judged, or ignored past its deadline, before it leaves
    // gossipsub's cache, with sweeps to spare.
    assert!(VALIDATION_DEADLINE.as_secs() + 2 * SWEEP_INTERVAL.as_secs() < MCACHE_WINDOW.as_secs());
    assert!(MCACHE_WINDOW.as_secs() < DUPLICATE_CACHE_TIME.as_secs());
    assert!(DUPLICATE_CACHE_TIME.as_secs() < VERDICT_TIME.as_secs());
    // Late rejects can graylist a peer (section 8.4): three do.
    assert!(9.0 * SCORE_LATE_REJECT_WEIGHT < SCORE_GRAYLIST_THRESHOLD);
    // The largest answer fits a peer's pinned budget and its burst.
    assert!(MAX_SYNC_RESPONSE_BYTES <= MAX_ANSWER_BYTES_PINNED_PER_PEER);
    assert!(MAX_ANSWER_BYTES_PINNED_PER_PEER <= MAX_ANSWER_BYTES_PINNED);
    assert!(MAX_SYNC_RESPONSE_BYTES as u64 <= 2 * MAX_ANSWER_BYTES_PER_SEC_PER_PEER);
    assert!(MAX_SYNC_REQUEST_BYTES <= MAX_PENDING_REQUEST_BYTES_PER_PEER);
    assert!(MAX_PENDING_REQUEST_BYTES_PER_PEER <= MAX_PENDING_REQUEST_BYTES);
    assert!(SYNC_FIRST_CHUNK_TIME.as_secs() < SYNC_IO_BASE_TIME.as_secs());
    // A request's prefix may take a slow circuit's round trip, well past
    // the body's first-chunk deadline, and still lands before the request
    // times out at the requester.
    assert!(SYNC_FIRST_CHUNK_TIME.as_secs() < SYNC_PREFIX_TIME.as_secs());
    assert!(SYNC_PREFIX_TIME.as_secs() < REQUEST_TIMEOUT.as_secs());
    // The unproven threshold is the lower one, and still above what an
    // honest peer's first deliveries reach in an ordinary hour.
    assert!(SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN < SCORE_IGNORE_FLOOD_THRESHOLD);
    assert!(SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN >= 2048.0);
    // A share's burst fits the largest message, and never passes the budget.
    assert!(GOSSIP_SHARE_MIN_BYTES as usize >= MAX_TRANSMIT_SIZE);
    assert!(GOSSIP_SHARE_MIN_BYTES <= GLOBAL_GOSSIP_BYTE_BURST);
    assert!(GOSSIP_SHARE_MIN_MESSAGES <= UNPROVEN_NEW_MESSAGE_BURST);
    // A full roster's IDs, and its IDONTWANTs, fit the control bursts.
    assert!(GOSSIP_CONTROL_ID_BURST >= 13_796);
    assert!(GOSSIP_CONTROL_BURST >= 13_796);
    assert!(GOSSIP_CONTROL_PER_SEC <= GOSSIP_CONTROL_BURST);
    // Inbound handshakes end sooner than outbound dials, and one address
    // cannot hold every pending slot.
    assert!(INBOUND_UPGRADE_TIMEOUT.as_secs() < UPGRADE_TIMEOUT.as_secs());
    assert!(UPGRADE_TIMEOUT.as_secs() <= TOR_UPGRADE_TIMEOUT.as_secs());
    // A peer is reported broken only after more than one failed request.
    assert!(BROKEN_PEER_REQUEST_FAILURES >= 2 && BROKEN_CONNECTION_PING_FAILURES >= 2);
    assert!(MAX_PENDING_INBOUND_PER_IP < MAX_PENDING_CONNECTIONS as usize);
    assert!(HOME_ONION_PENDING_INBOUND < MAX_PENDING_CONNECTIONS as usize);
    // Allow a full gossip frame, a second stream and room for control traffic.
    assert!(QUIC_STREAM_RECEIVE_BYTES as usize >= MAX_TRANSMIT_SIZE);
    assert!(QUIC_STREAM_RECEIVE_BYTES <= QUIC_CONNECTION_RECEIVE_BYTES / 2);
    assert!(QUIC_MAX_INBOUND_STREAMS as usize > MAX_INFLIGHT_REQUESTS_PER_PEER);
    assert!(HOME_ONION_INTRO_BURST <= ONION_INTRO_BURST);
    // A burst under its rate, or a rate of 0, may leave the introduction
    // points' defense off.
    assert!(HOME_ONION_INTRO_BURST >= HOME_ONION_INTRO_RATE);
    assert!(ONION_INTRO_BURST >= ONION_INTRO_RATE);
    assert!(HOME_ONION_INTRO_RATE > 0 && HOME_ONION_INTRO_RATE <= ONION_INTRO_RATE);
    // A rack admits at least what a home does.
    assert!(NEW_INBOUND_PEERS_PER_SEC <= RACK_NEW_INBOUND_PEERS_PER_SEC);
    assert!(NEW_INBOUND_PEER_BURST <= RACK_NEW_INBOUND_PEER_BURST);
    assert!(MAX_INBOUND_CONNECTIONS <= RACK_MAX_INBOUND_CONNECTIONS);
    // A relayed circuit carries the largest answer.
    assert!(MAX_SYNC_RESPONSE_BYTES as u64 <= RELAY_MAX_CIRCUIT_BYTES);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_entries_parse_and_name_their_peer() {
        for a in BOOTSTRAP_NODES {
            let m: libp2p::Multiaddr = a.parse().expect("bootstrap multiaddr");
            assert!(crate::host::peer_of(&m).is_some(), "{a} lacks /p2p/<id>");
        }
    }

    #[test]
    fn network_id_is_p53_value() {
        assert_eq!(commit::hex32(&network_id()), "0x305a60a8768fcb3908a775373e58a0f8c60642dba778d8158c8cbd75284cd102");
    }
}
