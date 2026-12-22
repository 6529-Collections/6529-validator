//! Limits (P53 section 8.4), per peer and across all peers together: sync
//! requests in flight and their bytes, sync answers held in memory, gossip
//! messages handed to gossipsub and to validation, gossipsub control
//! messages, and connection counts.
//!
//! Per-peer budgets are keyed by peer ID and outlive connections: a peer
//! that disconnects keeps its spent budget until it has refilled, so
//! reconnecting buys nothing. A fresh identity costs nothing to make, so
//! every per-peer budget sits under a global one, and a fresh identity starts
//! with a small gossip burst (slow start). Under contention each budget key
//! draws on a global gossip budget only within its fair share, so a few keys
//! cannot take what every other peer needs. Clearnet peers on one public IP
//! address (one /64 for IPv6) share one gossip budget; peers behind Tor or a
//! relay share addresses with strangers, so theirs stay per identity. Every
//! map is bounded; past the bound the least recently used idle entry of a
//! peer not connected is dropped (in gossip, a clean one before one still
//! carrying a penalty), a connected peer's only when every idle entry is a
//! connected peer's: when every entry of a peer not connected is busy (a
//! request in flight, an answer held, a message pending), which lasts only
//! while those are. The limiters are told who is connected.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use libp2p::connection_limits::ConnectionLimits;
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{
    dummy, ConnectionDenied, ConnectionId, FromSwarm, ListenFailure, NetworkBehaviour, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

use crate::provisional;

/// Connection limits: `max_inbound` inbound established connections
/// ([`crate::HostConfig::max_inbound`]: 64 [E] at home, 16,384 on a rack; a
/// Bootstrap raises it) and 32 outbound, with bounded pending connections
/// and at most two per peer.
pub fn connection_limits(max_inbound: u32) -> ConnectionLimits {
    ConnectionLimits::default()
        .with_max_established_incoming(Some(max_inbound))
        .with_max_established_outgoing(Some(provisional::MAX_OUTBOUND_CONNECTIONS))
        .with_max_pending_incoming(Some(provisional::MAX_PENDING_CONNECTIONS))
        .with_max_pending_outgoing(Some(provisional::MAX_PENDING_CONNECTIONS))
        .with_max_established_per_peer(Some(provisional::MAX_CONNECTIONS_PER_PEER))
}

/// Which of [`connection_limits`] refused an inbound connection. libp2p's
/// `Exceeded` gives the limit's number and names the limit only in its
/// message, which this reads (the unit test pins it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum InboundRefusal {
    /// The inbound cap, [`crate::HostConfig::max_inbound`]: the node is
    /// full.
    Full,
    /// The peer has [`provisional::MAX_CONNECTIONS_PER_PEER`] connections
    /// open to this node already.
    PerPeer,
    /// [`provisional::MAX_PENDING_CONNECTIONS`] other inbound connections are
    /// in their handshake.
    Handshakes,
    /// New peer identities arrive faster than the host takes them
    /// ([`crate::HostConfig::new_inbound_peers_per_sec`]).
    NewIdentities,
    /// The peer is blocked for its score.
    Blocked,
    /// Another limit.
    Other,
}

impl InboundRefusal {
    pub(crate) fn of(e: &libp2p::connection_limits::Exceeded) -> Self {
        let what = e.to_string();
        if what.contains("established incoming connections") {
            Self::Full
        } else if what.contains("established connections per peer") {
            Self::PerPeer
        } else if what.contains("pending incoming connections") {
            Self::Handshakes
        } else {
            Self::Other
        }
    }

    /// The log line: which limit, in words. Only the inbound cap says the
    /// node is full (B114's line said so for every limit: a sentry at 66 of
    /// its 256 said "full" every few minutes, when one peer opened a third
    /// connection).
    pub(crate) fn words(self, e: &libp2p::connection_limits::Exceeded) -> String {
        let n = e.limit();
        match self {
            Self::Full => format!(
                "refused an inbound connection: this node is full, with {n} inbound connections; a Bootstrap raises \
                 [p2p] max_inbound"
            ),
            Self::PerPeer => format!(
                "refused an inbound connection: its peer has {n} connections to this node already, the most one \
                 peer may have"
            ),
            Self::Handshakes => format!(
                "refused an inbound connection: {n} other inbound connections are still in their handshake, the \
                 most at once"
            ),
            Self::NewIdentities | Self::Blocked => self.line(),
            Self::Other => format!("refused an inbound connection: {e}"),
        }
    }

    /// The log line of a refusal that is not a connection limit's.
    pub(crate) fn line(self) -> String {
        match self {
            Self::NewIdentities => "refused an inbound connection: new peers are arriving faster than this node \
                                    takes them; each tries again"
                .to_string(),
            Self::Blocked => "refused an inbound connection from a peer blocked for its score".to_string(),
            other => format!("refused an inbound connection: {other:?}"),
        }
    }
}

/// The group whose inbound handshakes [`PendingPerIp`] bounds together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Group {
    /// One IPv4 address, or one IPv6 /64.
    Ip(IpAddr),
    /// Every connection through this node's onion service: onion clients
    /// have no address (the transport gives the service's own as theirs).
    Onion,
}

/// `remote`'s group; memory connections have none.
fn group(remote: &Multiaddr) -> Option<Group> {
    match remote.iter().next() {
        Some(Protocol::Ip4(ip)) => Some(Group::Ip(IpAddr::V4(ip))),
        Some(Protocol::Ip6(ip)) => {
            let mut seg = ip.segments();
            seg[4..].fill(0);
            Some(Group::Ip(IpAddr::V6(seg.into())))
        }
        Some(Protocol::Onion3(_)) => Some(Group::Onion),
        _ => None,
    }
}

/// At most `max` inbound connections in their handshake from one IP address
/// (IPv6: one /64), so that one address cannot hold every pending slot of
/// [`connection_limits`] (security review M6), and at most `onion` through
/// the node's onion service, all together. Any address counts, private and
/// loopback ones too; memory connections have none.
#[derive(Debug)]
pub struct PendingPerIp {
    max: usize,
    onion: usize,
    by_group: HashMap<Group, usize>,
    pending: HashMap<ConnectionId, Group>,
}

impl PendingPerIp {
    /// A bound of `max` handshakes per address; through the onion service,
    /// only the pending slots' own.
    pub fn new(max: usize) -> Self {
        Self { max, onion: usize::MAX, by_group: HashMap::new(), pending: HashMap::new() }
    }

    /// At most `onion` handshakes through the onion service at once
    /// ([`crate::HostConfig::max_pending_onion_inbound`]).
    pub fn with_onion(mut self, onion: usize) -> Self {
        self.onion = onion;
        self
    }

    /// Handshakes under way from `remote`'s address group.
    pub fn pending_from(&self, remote: &Multiaddr) -> usize {
        group(remote).and_then(|g| self.by_group.get(&g).copied()).unwrap_or(0)
    }

    fn done(&mut self, id: ConnectionId) {
        let Some(g) = self.pending.remove(&id) else { return };
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.by_group.entry(g) {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
            }
        }
    }
}

impl Default for PendingPerIp {
    fn default() -> Self {
        Self::new(provisional::MAX_PENDING_INBOUND_PER_IP)
    }
}

/// Inbound handshakes from one address, or through the onion service, are
/// over their bound.
#[derive(Debug)]
struct TooManyHandshakes {
    onion: bool,
}

impl fmt::Display for TooManyHandshakes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.onion {
            f.write_str("too many inbound handshakes through the onion service at once")
        } else {
            f.write_str("too many inbound handshakes from one address")
        }
    }
}

impl std::error::Error for TooManyHandshakes {}

/// The peers this host doesn't dial: those the application let go
/// ([`crate::HostHandle::let_go`]), as a home's address book lets go of
/// the start relays it doesn't keep (node-net). Every dial of one is refused
/// here, Kademlia's included, and so is the connection a dial already under
/// way opens to it. A held peer's own dials in are taken as before, so a
/// relay's uptime checks still reach the home.
#[derive(Debug, Default)]
pub struct HeldOff {
    peers: HashSet<PeerId>,
}

impl HeldOff {
    /// Stops dialing `peer`.
    pub fn hold(&mut self, peer: PeerId) {
        self.peers.insert(peer);
    }

    /// Dials `peer` again.
    pub fn release(&mut self, peer: &PeerId) {
        self.peers.remove(peer);
    }

    /// Whether `peer` is held off.
    pub fn holds(&self, peer: &PeerId) -> bool {
        self.peers.contains(peer)
    }

    fn refuse(&self, peer: Option<PeerId>) -> Result<(), ConnectionDenied> {
        match peer {
            Some(p) if self.holds(&p) => Err(ConnectionDenied::new(LetGo(p))),
            _ => Ok(()),
        }
    }
}

/// A dial of a peer the application let go.
#[derive(Debug)]
struct LetGo(PeerId);

impl fmt::Display for LetGo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} was let go: this host doesn't dial it", self.0)
    }
}

impl std::error::Error for LetGo {}

impl NetworkBehaviour for HeldOff {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = std::convert::Infallible;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: Option<PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.refuse(peer)?;
        Ok(Vec::new())
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        // A dial under way when the peer was let go, or one with no peer
        // named.
        self.refuse(Some(peer))?;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(&mut self, _: PeerId, _: ConnectionId, e: THandlerOutEvent<Self>) {
        libp2p::core::util::unreachable(e)
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

impl NetworkBehaviour for PendingPerIp {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = std::convert::Infallible;

    fn handle_pending_inbound_connection(
        &mut self,
        id: ConnectionId,
        _: &Multiaddr,
        remote: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        let Some(g) = group(remote) else { return Ok(()) };
        let max = if g == Group::Onion { self.onion } else { self.max };
        let n = self.by_group.entry(g).or_default();
        if *n >= max {
            return Err(ConnectionDenied::new(TooManyHandshakes { onion: g == Group::Onion }));
        }
        *n += 1;
        self.pending.insert(id, g);
        Ok(())
    }

    fn handle_established_inbound_connection(
        &mut self,
        id: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.done(id);
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        // A handshake that failed, timed out or was denied (here or by
        // another behaviour) ends too.
        if let FromSwarm::ListenFailure(ListenFailure { connection_id, .. }) = event {
            self.done(connection_id);
        }
    }

    fn on_connection_handler_event(&mut self, _: PeerId, _: ConnectionId, e: THandlerOutEvent<Self>) {
        libp2p::core::util::unreachable(e)
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

/// Why an inbound request was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The peer already has the maximum number of requests in flight.
    InFlight,
    /// The peer has used its byte budget for now.
    Rate,
    /// The peer's admitted requests hold its maximum of bytes
    /// ([`provisional::MAX_PENDING_REQUEST_BYTES_PER_PEER`]).
    PeerPending,
    /// The host holds its maximum of admitted request bytes, all peers
    /// together.
    Global,
}

/// A token bucket refilling at a rate up to a cap; both are given on each
/// call, so one type serves every budget.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Bucket {
    tokens: f64,
    refilled: Instant,
}

impl Bucket {
    pub(crate) fn full(cap: f64, now: Instant) -> Self {
        Self { tokens: cap, refilled: now }
    }

    pub(crate) fn refill(&mut self, rate: f64, cap: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.refilled).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate).min(cap);
        self.refilled = now;
    }

    /// Refill to `now`, then take `cost` tokens if there are that many.
    pub(crate) fn take(&mut self, rate: f64, cap: f64, cost: f64, now: Instant) -> bool {
        self.refill(rate, cap, now);
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }

    /// Give back `cost` tokens taken, up to `cap`.
    pub(crate) fn give(&mut self, cap: f64, cost: f64) {
        self.tokens = (self.tokens + cost).min(cap);
    }

    /// Refill to `now`: whether `cost` tokens could be taken.
    pub(crate) fn has(&mut self, rate: f64, cap: f64, cost: f64, now: Instant) -> bool {
        self.refill(rate, cap, now);
        self.tokens >= cost
    }

    /// Whether the bucket, refilled to `now`, is full again.
    pub(crate) fn is_full_at(&self, rate: f64, cap: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.refilled).as_secs_f64();
        self.tokens + elapsed * rate >= cap
    }
}

/// Classes of request a limiter caps apart, at most.
pub const CLASSES: usize = 4;

#[derive(Clone, Copy, Debug)]
struct Budget {
    inflight: usize,
    /// Of those, by class ([`RequestLimiter::with_class_caps`]).
    class_inflight: [usize; CLASSES],
    /// Bytes of its admitted requests, until they are answered or fail.
    pending: usize,
    bucket: Bucket,
    used: Instant,
    /// Whether the peer is connected: at the bound, budgets of peers not
    /// connected go first.
    connected: bool,
}

impl Budget {
    /// Charge `cost` bytes within the peer's rate, its bound of admitted
    /// bytes and the host's room.
    fn charge(&mut self, cost: usize, max_pending: usize, global_room: usize) -> Result<(), Refusal> {
        if cost as f64 > self.bucket.tokens {
            Err(Refusal::Rate)
        } else if self.pending + cost > max_pending {
            Err(Refusal::PeerPending)
        } else if cost > global_room {
            Err(Refusal::Global)
        } else {
            self.bucket.tokens -= cost as f64;
            self.pending += cost;
            Ok(())
        }
    }
}

/// Admission control for inbound sync requests: per peer, at most
/// `max_inflight` admitted and unanswered requests, at most
/// [`provisional::MAX_PENDING_REQUEST_BYTES_PER_PEER`] of their bytes, and a
/// token bucket of `bytes_per_sec` that also bounds the burst; across all
/// peers, at most [`provisional::MAX_PENDING_REQUEST_BYTES`] admitted and
/// unanswered. A request is admitted when its length prefix arrives and its
/// bytes are charged as they arrive, so a length announced and never sent
/// costs nothing but a place in flight; it stays in flight until its answer
/// is written or it fails.
///
/// Who is connected: the owner calls [`Self::connected`] at a peer's first
/// connection and [`Self::disconnected`] at its last close (in a host, the
/// `SwarmEvent::ConnectionEstablished` arm when `num_established` is 1 and
/// the `ConnectionClosed` arm when it is 0). At the bound the budgets of
/// peers not connected go first. A limiter never told counts every peer as
/// not connected: the least recently used idle budget goes, as before.
#[derive(Debug)]
pub struct RequestLimiter {
    max_inflight: usize,
    /// Each class's own cap of requests in flight a peer; none, no cap.
    class_max: [Option<usize>; CLASSES],
    bytes_per_sec: f64,
    max_peers: usize,
    max_pending_bytes: usize,
    max_peer_pending_bytes: usize,
    pending_bytes: usize,
    peers: HashMap<PeerId, Budget>,
    refusals: HashMap<PeerId, u64>,
    /// Peers with an open connection, as the host tells
    /// ([`Self::connected`]).
    connected: HashSet<PeerId>,
}

impl Default for RequestLimiter {
    fn default() -> Self {
        Self::new(provisional::MAX_INFLIGHT_REQUESTS_PER_PEER, provisional::MAX_REQUEST_BYTES_PER_SEC_PER_PEER)
    }
}

impl RequestLimiter {
    /// A limiter with the given per-peer bounds.
    pub fn new(max_inflight: usize, bytes_per_sec: u64) -> Self {
        Self::with_capacity(max_inflight, bytes_per_sec, provisional::MAX_LIMITER_PEERS)
    }

    /// The most budgets it remembers (tests).
    #[cfg(test)]
    pub(crate) fn max_peers(&self) -> usize {
        self.max_peers
    }

    /// Whether the host told `peer` connected (tests).
    #[cfg(test)]
    pub(crate) fn is_connected(&self, peer: &PeerId) -> bool {
        self.connected.contains(peer)
    }

    /// A limiter remembering at most `max_peers` budgets.
    pub fn with_capacity(max_inflight: usize, bytes_per_sec: u64, max_peers: usize) -> Self {
        Self {
            max_inflight,
            class_max: [None; CLASSES],
            bytes_per_sec: bytes_per_sec as f64,
            max_peers: max_peers.max(1),
            max_pending_bytes: provisional::MAX_PENDING_REQUEST_BYTES,
            max_peer_pending_bytes: provisional::MAX_PENDING_REQUEST_BYTES_PER_PEER,
            pending_bytes: 0,
            peers: HashMap::new(),
            refusals: HashMap::new(),
            connected: HashSet::new(),
        }
    }

    /// `peer` connected (its first connection): at the bound its budget
    /// goes only after every budget of a peer not connected.
    pub fn connected(&mut self, peer: PeerId) {
        self.connected.insert(peer);
        if let Some(b) = self.peers.get_mut(&peer) {
            b.connected = true;
        }
    }

    /// `peer`'s last connection closed: its budget is kept until it has
    /// refilled, as before, and goes first at the bound.
    pub fn disconnected(&mut self, peer: &PeerId) {
        self.connected.remove(peer);
        if let Some(b) = self.peers.get_mut(peer) {
            b.connected = false;
        }
    }

    /// The same limiter with a per-peer bound of `max` admitted and
    /// unanswered request bytes.
    pub fn with_max_peer_pending_bytes(mut self, max: usize) -> Self {
        self.max_peer_pending_bytes = max;
        self
    }

    /// The same limiter with a global bound of `max_pending_bytes` admitted
    /// and unanswered request bytes.
    pub fn with_max_pending_bytes(mut self, max_pending_bytes: usize) -> Self {
        self.max_pending_bytes = max_pending_bytes;
        self
    }

    /// Admit a request from `peer` at `now` and charge its first `bytes`
    /// (at least one: every request costs a byte, so empty requests are rate
    /// limited too), or refuse it. An admitted request is in flight until
    /// [`Self::finish`]; charge its later bytes with [`Self::charge`] as they
    /// arrive.
    pub fn admit(&mut self, peer: PeerId, bytes: usize, now: Instant) -> Result<(), Refusal> {
        self.admit_announced(peer, bytes, bytes, now)
    }

    /// Caps of requests in flight a peer by class, within `max_inflight`:
    /// class `i` at most `caps[i]`. A request of a class at its cap is
    /// refused as one over `max_inflight` is ([`Refusal::InFlight`]).
    pub fn with_class_caps(mut self, caps: &[usize]) -> Self {
        for (i, c) in caps.iter().take(CLASSES).enumerate() {
            self.class_max[i] = Some(*c);
        }
        self
    }

    /// [`Self::admit_announced`] for a request of `class`, within its cap.
    pub fn admit_class(
        &mut self,
        peer: PeerId,
        class: Option<usize>,
        first: usize,
        announced: usize,
        now: Instant,
    ) -> Result<(), Refusal> {
        if let Some(c) = class.filter(|c| *c < CLASSES) {
            let full =
                self.class_max[c].is_some_and(|max| self.peers.get(&peer).is_some_and(|b| b.class_inflight[c] >= max));
            if full {
                return self.count_refusal(peer, Err(Refusal::InFlight));
            }
        }
        self.admit_announced(peer, first, announced, now)?;
        if let Some(c) = class.filter(|c| *c < CLASSES) {
            if let Some(b) = self.peers.get_mut(&peer) {
                b.class_inflight[c] += 1;
            }
        }
        Ok(())
    }

    /// [`Self::finish`] for a request of `class`.
    pub fn finish_class(&mut self, peer: &PeerId, class: Option<usize>, bytes: usize) {
        if let Some(c) = class.filter(|c| *c < CLASSES) {
            if let Some(b) = self.peers.get_mut(peer) {
                b.class_inflight[c] = b.class_inflight[c].saturating_sub(1);
            }
        }
        self.finish(peer, bytes);
    }

    /// [`Self::admit`] for a request that announces `announced` bytes in
    /// all: refused at once if they could not be charged now (over the
    /// peer's rate, its bound or the host's), though only `first` are
    /// charged; the rest are charged as they arrive.
    pub fn admit_announced(
        &mut self,
        peer: PeerId,
        first: usize,
        announced: usize,
        now: Instant,
    ) -> Result<(), Refusal> {
        let cap = self.bytes_per_sec;
        if !self.peers.contains_key(&peer) {
            self.make_room(now);
        }
        let global_room = self.max_pending_bytes.saturating_sub(self.pending_bytes);
        let max_peer = self.max_peer_pending_bytes;
        let connected = self.connected.contains(&peer);
        let b = self.peers.entry(peer).or_insert(Budget {
            inflight: 0,
            class_inflight: [0; CLASSES],
            pending: 0,
            bucket: Bucket::full(cap, now),
            used: now,
            connected,
        });
        b.bucket.refill(cap, cap, now);
        b.used = now;
        let cost = first.max(1);
        let verdict = if b.inflight >= self.max_inflight {
            Err(Refusal::InFlight)
        } else {
            // Would the whole request fit now? Nothing is charged for it.
            let mut whole = *b;
            whole
                .charge(announced.max(cost), max_peer, global_room)
                .and_then(|()| b.charge(cost, max_peer, global_room))
                .map(|()| b.inflight += 1)
        };
        if verdict.is_ok() {
            self.pending_bytes += cost;
        }
        self.count_refusal(peer, verdict)
    }

    /// Charge `bytes` more of an admitted request of `peer`, as they arrive,
    /// or refuse them (the request then fails). [`Self::finish`] releases
    /// every byte charged.
    pub fn charge(&mut self, peer: PeerId, bytes: usize, now: Instant) -> Result<(), Refusal> {
        if bytes == 0 {
            return Ok(());
        }
        let cap = self.bytes_per_sec;
        let global_room = self.max_pending_bytes.saturating_sub(self.pending_bytes);
        let max_peer = self.max_peer_pending_bytes;
        // A peer with a request in flight keeps its budget (it is never
        // evicted).
        let verdict = match self.peers.get_mut(&peer) {
            Some(b) if b.inflight > 0 => {
                b.bucket.refill(cap, cap, now);
                b.used = now;
                b.charge(bytes, max_peer, global_room)
            }
            _ => Err(Refusal::InFlight),
        };
        if verdict.is_ok() {
            self.pending_bytes += bytes;
        }
        self.count_refusal(peer, verdict)
    }

    fn count_refusal(&mut self, peer: PeerId, verdict: Result<(), Refusal>) -> Result<(), Refusal> {
        if verdict.is_err() && (self.refusals.len() < self.max_peers || self.refusals.contains_key(&peer)) {
            *self.refusals.entry(peer).or_default() += 1;
        }
        verdict
    }

    /// A request of `peer`, charged `bytes` in all, was answered or failed.
    pub fn finish(&mut self, peer: &PeerId, bytes: usize) {
        let bytes = bytes.max(1);
        if let Some(b) = self.peers.get_mut(peer) {
            b.inflight = b.inflight.saturating_sub(1);
            b.pending = b.pending.saturating_sub(bytes);
        }
        self.pending_bytes = self.pending_bytes.saturating_sub(bytes);
    }

    /// Bytes of `peer`'s admitted requests in flight.
    pub fn pending_bytes_of(&self, peer: &PeerId) -> usize {
        self.peers.get(peer).map_or(0, |b| b.pending)
    }

    /// Requests of `peer` in flight.
    pub fn inflight(&self, peer: &PeerId) -> usize {
        self.peers.get(peer).map_or(0, |b| b.inflight)
    }

    /// Bytes of admitted requests in flight, all peers together.
    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    /// Budgets remembered.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Whether no budget is remembered.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Refusals counted since the last call, per peer.
    pub fn take_refusals(&mut self) -> HashMap<PeerId, u64> {
        std::mem::take(&mut self.refusals)
    }

    /// Drop budgets that have refilled and have nothing in flight: they are
    /// the same as a new peer's.
    pub fn prune(&mut self, now: Instant) {
        let cap = self.bytes_per_sec;
        self.peers.retain(|_, b| b.inflight > 0 || !b.bucket.is_full_at(cap, cap, now));
    }

    /// Before adding a budget at the bound: prune, then drop the least
    /// recently used idle budget of a peer not connected, or if every idle
    /// budget is a connected peer's, the least recently used of those. One
    /// scan of the budgets, under the limiter's lock.
    fn make_room(&mut self, now: Instant) {
        if self.peers.len() < self.max_peers {
            return;
        }
        self.prune(now);
        if self.peers.len() < self.max_peers {
            return;
        }
        let oldest = self
            .peers
            .iter()
            .filter(|(_, b)| b.inflight == 0)
            .min_by_key(|(_, b)| (b.connected, b.used))
            .map(|(p, _)| *p);
        if let Some(p) = oldest {
            self.peers.remove(&p);
        }
    }
}

/// A [`RequestLimiter`] shared between the host and its connections, where
/// the sync codec charges each request as its length prefix arrives.
pub type SharedLimiter = Arc<Mutex<RequestLimiter>>;

/// An admitted inbound request. Dropping it ends the request's time in
/// flight and releases its bytes: the host keeps it until the answer is
/// written or the request fails.
pub struct Admission {
    limiter: SharedLimiter,
    peer: PeerId,
    bytes: usize,
    class: Option<usize>,
}

impl Admission {
    /// Admit a request of `peer` in `limiter`, charging its first `bytes`
    /// (at least one); the request is in flight until the returned value is
    /// dropped.
    pub fn admit(limiter: &SharedLimiter, peer: PeerId, bytes: usize, now: Instant) -> Result<Self, Refusal> {
        Self::admit_announced(limiter, peer, bytes, bytes, now)
    }

    /// Admit a request of `peer` announcing `announced` bytes, charging
    /// only its first `first` (see [`RequestLimiter::admit_announced`]).
    pub fn admit_announced(
        limiter: &SharedLimiter,
        peer: PeerId,
        first: usize,
        announced: usize,
        now: Instant,
    ) -> Result<Self, Refusal> {
        Self::admit_class(limiter, peer, None, first, announced, now)
    }

    /// [`Self::admit_announced`] for a request of `class`, within its cap
    /// ([`RequestLimiter::with_class_caps`]).
    pub fn admit_class(
        limiter: &SharedLimiter,
        peer: PeerId,
        class: Option<usize>,
        first: usize,
        announced: usize,
        now: Instant,
    ) -> Result<Self, Refusal> {
        let mut l = limiter.lock().unwrap_or_else(|e| e.into_inner());
        l.admit_class(peer, class, first, announced, now)?;
        Ok(Self { limiter: limiter.clone(), peer, bytes: first.max(1), class })
    }

    /// Charge `bytes` more of the request as they arrive, or refuse them.
    pub fn charge(&mut self, bytes: usize, now: Instant) -> Result<(), Refusal> {
        self.limiter.lock().unwrap_or_else(|e| e.into_inner()).charge(self.peer, bytes, now)?;
        self.bytes += bytes;
        Ok(())
    }

    /// The requesting peer.
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// The bytes charged so far.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.limiter.lock().unwrap_or_else(|e| e.into_inner()).finish_class(&self.peer, self.class, self.bytes);
    }
}

impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Admission").field("peer", &self.peer).field("bytes", &self.bytes).finish()
    }
}

/// Why a sync answer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnswerRefusal {
    /// The peer already holds its maximum of unwritten answer bytes.
    PeerPinned,
    /// The host holds its maximum of unwritten answer bytes, all peers
    /// together.
    GlobalPinned,
    /// The peer has used its answer byte rate for now.
    Rate,
}

#[derive(Clone, Copy, Debug)]
struct AnswerPeer {
    pinned: usize,
    bucket: Bucket,
    used: Instant,
    /// Whether the peer is connected: at the bound, those not connected go
    /// first.
    connected: bool,
}

/// The memory sync answers hold: an answer handed to the host stays in
/// memory until it is written or its request fails. Per peer, at most
/// `per_peer` bytes held and `rate` bytes a second (bursts of twice that);
/// across all peers, at most `global` bytes held, where clones of one
/// [`Bytes`] count once.
///
/// Who is connected: as for [`RequestLimiter`], [`Self::connected`] at a
/// peer's first connection and [`Self::disconnected`] at its last close. At
/// the bound the budgets of peers not connected go first; never told, the
/// least recently used idle budget goes, as before.
#[derive(Debug)]
pub struct AnswerBudget {
    per_peer: usize,
    global: usize,
    rate: f64,
    max_peers: usize,
    pinned: usize,
    peers: HashMap<PeerId, AnswerPeer>,
    /// Held answers by allocation (address and length): how many.
    objects: HashMap<(usize, usize), usize>,
    /// Peers with an open connection, as the host tells
    /// ([`Self::connected`]).
    connected: HashSet<PeerId>,
}

impl Default for AnswerBudget {
    fn default() -> Self {
        Self::new(
            provisional::MAX_ANSWER_BYTES_PINNED_PER_PEER,
            provisional::MAX_ANSWER_BYTES_PINNED,
            provisional::MAX_ANSWER_BYTES_PER_SEC_PER_PEER,
        )
    }
}

impl AnswerBudget {
    /// A budget of `per_peer` and `global` bytes held, and `rate` bytes a
    /// second per peer.
    pub fn new(per_peer: usize, global: usize, rate: u64) -> Self {
        Self {
            per_peer,
            global,
            rate: rate as f64,
            max_peers: provisional::MAX_LIMITER_PEERS,
            pinned: 0,
            peers: HashMap::new(),
            objects: HashMap::new(),
            connected: HashSet::new(),
        }
    }

    /// `peer` connected (its first connection): at the bound its budget
    /// goes only after every budget of a peer not connected.
    pub fn connected(&mut self, peer: PeerId) {
        self.connected.insert(peer);
        if let Some(p) = self.peers.get_mut(&peer) {
            p.connected = true;
        }
    }

    /// `peer`'s last connection closed: its budget is kept until it has
    /// refilled, as before, and goes first at the bound.
    pub fn disconnected(&mut self, peer: &PeerId) {
        self.connected.remove(peer);
        if let Some(p) = self.peers.get_mut(peer) {
            p.connected = false;
        }
    }

    /// The same budget remembering at most `max_peers` peers.
    pub fn with_max_peers(mut self, max_peers: usize) -> Self {
        self.max_peers = max_peers.max(1);
        self
    }

    /// The most peers it remembers (tests).
    #[cfg(test)]
    pub(crate) fn max_peers(&self) -> usize {
        self.max_peers
    }

    /// Whether the host told `peer` connected (tests).
    #[cfg(test)]
    pub(crate) fn is_connected(&self, peer: &PeerId) -> bool {
        self.connected.contains(peer)
    }

    fn charge(&mut self, peer: PeerId, data: &Bytes, now: Instant) -> Result<(usize, usize), AnswerRefusal> {
        let len = data.len();
        let key = (data.as_ptr() as usize, len);
        let shared = self.objects.contains_key(&key);
        let (rate, cap) = (self.rate, 2.0 * self.rate);
        if !self.peers.contains_key(&peer) && self.peers.len() >= self.max_peers {
            self.peers.retain(|_, p| p.pinned > 0 || !p.bucket.is_full_at(rate, cap, now));
            if self.peers.len() >= self.max_peers {
                // A peer not connected first, then the least recently used.
                let oldest = self
                    .peers
                    .iter()
                    .filter(|(_, p)| p.pinned == 0)
                    .min_by_key(|(_, p)| (p.connected, p.used))
                    .map(|(p, _)| *p);
                if let Some(p) = oldest {
                    self.peers.remove(&p);
                }
            }
        }
        let connected = self.connected.contains(&peer);
        let p = self.peers.entry(peer).or_insert(AnswerPeer {
            pinned: 0,
            bucket: Bucket::full(cap, now),
            used: now,
            connected,
        });
        p.used = now;
        if p.pinned + len > self.per_peer {
            return Err(AnswerRefusal::PeerPinned);
        }
        if !shared && self.pinned + len > self.global {
            return Err(AnswerRefusal::GlobalPinned);
        }
        if !p.bucket.take(rate, cap, len as f64, now) {
            return Err(AnswerRefusal::Rate);
        }
        p.pinned += len;
        *self.objects.entry(key).or_default() += 1;
        if !shared {
            self.pinned += len;
        }
        Ok(key)
    }

    fn release(&mut self, peer: &PeerId, key: (usize, usize)) {
        if let Some(p) = self.peers.get_mut(peer) {
            p.pinned = p.pinned.saturating_sub(key.1);
        }
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.objects.entry(key) {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
                self.pinned = self.pinned.saturating_sub(key.1);
            }
        }
    }

    /// Answer bytes held, all peers together (a shared answer once).
    pub fn pinned(&self) -> usize {
        self.pinned
    }

    /// Answer bytes held for `peer`.
    pub fn pinned_for(&self, peer: &PeerId) -> usize {
        self.peers.get(peer).map_or(0, |p| p.pinned)
    }
}

/// An [`AnswerBudget`] shared between the host and the charges it hands out.
pub type SharedAnswerBudget = Arc<Mutex<AnswerBudget>>;

/// A sync answer charged to its peer and to the host. Dropping it releases
/// the charge: the host keeps it until the answer is written or fails.
pub struct AnswerCharge {
    budget: SharedAnswerBudget,
    peer: PeerId,
    key: (usize, usize),
}

impl AnswerCharge {
    /// Charge `data`, an answer to `peer`, or refuse it.
    pub fn charge(
        budget: &SharedAnswerBudget,
        peer: PeerId,
        data: &Bytes,
        now: Instant,
    ) -> Result<Self, AnswerRefusal> {
        let key = budget.lock().unwrap_or_else(|e| e.into_inner()).charge(peer, data, now)?;
        Ok(Self { budget: budget.clone(), peer, key })
    }
}

impl Drop for AnswerCharge {
    fn drop(&mut self) {
        self.budget.lock().unwrap_or_else(|e| e.into_inner()).release(&self.peer, self.key);
    }
}

impl fmt::Debug for AnswerCharge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnswerCharge").field("peer", &self.peer).field("bytes", &self.key.1).finish()
    }
}

/// Whose gossip budget a connection draws on: its peer's own, or, for a
/// direct clearnet connection from a public address, the address's (one
/// IPv4 address, one IPv6 /64), shared by every identity there.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BudgetKey {
    /// The peer's own budget.
    Peer(PeerId),
    /// The budget of one public IP address (IPv6: its /64).
    Ip(IpAddr),
}

/// The budget key of `peer` reached at `remote`: its IP group if `remote`
/// is a direct connection from a public address, else the peer itself.
/// Relayed (`/p2p-circuit`), onion, memory, loopback and private addresses
/// are per peer: peers behind Tor or a relay share addresses with strangers.
pub fn budget_key(peer: PeerId, remote: &Multiaddr) -> BudgetKey {
    if remote.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
        return BudgetKey::Peer(peer);
    }
    match remote.iter().next() {
        Some(Protocol::Ip4(ip))
            if !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()) =>
        {
            BudgetKey::Ip(IpAddr::V4(ip))
        }
        Some(Protocol::Ip6(ip))
            if !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || ip.is_multicast()) =>
        {
            let mut seg = ip.segments();
            seg[4..].fill(0);
            BudgetKey::Ip(IpAddr::V6(seg.into()))
        }
        _ => BudgetKey::Peer(peer),
    }
}

/// Why a gossip message (or a control action) was not let in (to
/// gossipsub, or to validation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GossipRefusal {
    /// The peer sent more than its rate (its own, or its address's), or a
    /// control action over its control budget or naming a topic not of this
    /// network.
    Rate,
    /// Too many of the peer's messages wait for validation.
    Pending,
    /// The peer's key is over its fair share of a global budget (new
    /// messages, the unproven peers' share, or new bytes) while that budget
    /// is under contention.
    Share,
    /// The global budget of new messages (or of new bytes, or the unproven
    /// peers' share) is spent for now, within the peer's share.
    Global,
    /// This host is saturated: too many messages, or bytes, wait for
    /// validation, or the application's queue is full. Not the peer's
    /// doing.
    Saturated,
}

impl GossipRefusal {
    /// Whether the refusal is charged to the sender, and counts towards its
    /// ignore load: every refusal but [`GossipRefusal::Saturated`] (security
    /// review H4: a refusal over the global budgets used to cost nothing, so
    /// a flooder that kept them empty was never penalized). A peer relays a
    /// message once (or answers an IWANT for it), so an honest relayer's
    /// charges stay within what it relays, which the proven peers'
    /// threshold allows for a whole roster.
    pub fn is_peers_doing(self) -> bool {
        !matches!(self, GossipRefusal::Saturated)
    }
}

/// Global gossip limits, all peers together (see [`GossipLimiter`]).
#[derive(Clone, Copy, Debug)]
pub struct GlobalGossipLimits {
    /// New messages per second let into gossipsub.
    pub new_per_sec: u32,
    /// Their burst.
    pub new_burst: u32,
    /// The unproven peers' share: new messages per second.
    pub unproven_per_sec: u32,
    /// Its burst.
    pub unproven_burst: u32,
    /// New message bytes per second.
    pub bytes_per_sec: u32,
    /// Their burst.
    pub byte_burst: u32,
    /// Messages waiting for or in validation.
    pub max_pending: usize,
    /// Their bytes.
    pub max_pending_bytes: usize,
}

impl Default for GlobalGossipLimits {
    fn default() -> Self {
        Self {
            new_per_sec: provisional::GLOBAL_NEW_MESSAGES_PER_SEC,
            new_burst: provisional::GLOBAL_NEW_MESSAGE_BURST,
            unproven_per_sec: provisional::UNPROVEN_NEW_MESSAGES_PER_SEC,
            unproven_burst: provisional::UNPROVEN_NEW_MESSAGE_BURST,
            bytes_per_sec: provisional::GLOBAL_GOSSIP_BYTES_PER_SEC,
            byte_burst: provisional::GLOBAL_GOSSIP_BYTE_BURST,
            max_pending: provisional::MAX_PENDING_VALIDATIONS,
            max_pending_bytes: provisional::MAX_PENDING_VALIDATION_BYTES,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PeerGossip {
    ignore_load: f64,
    load_at: Instant,
    late_rejects: f64,
    late_at: Instant,
    pending: usize,
    accepted: u64,
    used: Instant,
    /// Whether the peer is connected: at the bound, the state of peers not
    /// connected goes first.
    connected: bool,
}

impl PeerGossip {
    /// Whether the peer still carries a penalty: an ignore load of a
    /// message or more, or late rejects not yet decayed (as last decayed).
    fn penalized(&self) -> bool {
        self.ignore_load >= 1.0 || self.late_rejects >= 0.01
    }

    fn decay(&mut self, per_sec: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.load_at).as_secs_f64();
        if elapsed > 0.0 {
            self.ignore_load *= per_sec.powf(elapsed);
            self.load_at = now;
        }
    }

    fn decay_late(&mut self, per_sec: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.late_at).as_secs_f64();
        if elapsed > 0.0 {
            self.late_rejects *= per_sec.powf(elapsed);
            self.late_at = now;
        }
    }
}

/// A budget key's shares of the global gossip budgets (see
/// [`GossipLimiter`]).
#[derive(Clone, Copy, Debug)]
struct Shares {
    new: Bucket,
    unproven: Bucket,
    bytes: Bucket,
}

#[derive(Clone, Copy, Debug)]
struct KeyBudget {
    bucket: Bucket,
    proven: bool,
    used: Instant,
    shares: Shares,
    /// When the key last offered a new message: it counts among the keys
    /// sharing the global budgets for [`provisional::GOSSIP_SHARE_WINDOW`].
    offered: Option<Instant>,
    /// Gossipsub control actions, and the message IDs they carry.
    control: Bucket,
    control_ids: Bucket,
    /// Whether a peer reached through the key is connected: at the bound,
    /// keys with none go first.
    live: bool,
}

/// How long a proven peer that sends nothing stays proven.
const PROVEN_IDLE: Duration = Duration::from_secs(3600);
/// How long a key that offered new messages is kept, so that its spent
/// share is not reset by forgetting it.
const SHARE_IDLE: Duration = Duration::from_secs(60);
/// How long a count of the keys sharing the global budgets is reused.
const SHARE_RECOUNT: Duration = Duration::from_millis(100);

/// Control-message limits per budget key (see [`GossipLimiter::admit_control`]).
#[derive(Clone, Copy, Debug)]
pub struct ControlLimits {
    /// Control actions per second.
    pub per_sec: u32,
    /// Their burst.
    pub burst: u32,
    /// Message IDs (and PRUNE peer records) per second.
    pub ids_per_sec: u32,
    /// Their burst.
    pub id_burst: u32,
}

impl Default for ControlLimits {
    fn default() -> Self {
        Self {
            per_sec: provisional::GOSSIP_CONTROL_PER_SEC,
            burst: provisional::GOSSIP_CONTROL_BURST,
            ids_per_sec: provisional::GOSSIP_CONTROL_IDS_PER_SEC,
            id_burst: provisional::GOSSIP_CONTROL_ID_BURST,
        }
    }
}

/// A share of a global budget of `per_sec` and `burst` among `n` keys: the
/// rate divided by `n`, in bursts of half the burst divided by `n`, but at
/// least `min`.
fn share_of(per_sec: u32, burst: u32, n: usize, min: u32) -> (f64, f64) {
    let n = n.max(1) as f64;
    (f64::from(per_sec) / n, (f64::from(burst) / (2.0 * n)).max(f64::from(min)))
}

/// Whether a draw of `cost` on `global` (of `burst`) needs the key's share,
/// and the share lacks it: the global budget is under contention (it would
/// fall below half its burst) and the key's share holds less than `cost`.
fn over_share(global: &Bucket, burst: u32, share: &Bucket, cost: f64) -> bool {
    global.tokens - cost < f64::from(burst) / 2.0 && share.tokens < cost
}

/// Take `cost` from a share, which never goes below empty: outside
/// contention a key draws on the global budget beyond its share.
fn spend(share: &mut Bucket, cost: f64) {
    share.tokens = (share.tokens - cost).max(0.0);
}

/// Gossip limits. Per budget key (a peer, or a public address): a token
/// bucket of messages, of `burst` for a proven key and the slow-start burst
/// before (copies of messages gossipsub already holds count too). Per peer:
/// the messages waiting for validation, the accepted count that proves it,
/// the ignore load (the decaying count of ignored messages) behind the
/// ignore-flood score, and the decaying count of late rejects (judged
/// invalid where gossipsub's P4 could not see it). Across all peers: new
/// messages and bytes per second, the unproven peers' share, and what waits
/// for validation.
///
/// Fair shares (security review H4): while a global budget is under
/// contention (below half its burst), a key draws on it only within its
/// share, the budget's rate divided by the keys that offered new messages
/// in the last [`provisional::GOSSIP_SHARE_WINDOW`]. A key over its share is
/// refused ([`GossipRefusal::Share`]), and the refusal is charged to the
/// sender; the keys within their shares keep getting in. Per key too: a
/// budget of gossipsub control actions and of the message IDs they carry
/// ([`Self::admit_control`]).
///
/// Who is connected: the owner calls [`Self::connected`] with the peer's
/// budget key ([`budget_key`] of the connection's remote address) at each
/// `FromSwarm::ConnectionEstablished` (the first connection's key is kept,
/// later ones change nothing) and [`Self::disconnected`] at
/// `FromSwarm::ConnectionClosed` when `remaining_established` is 0, in its
/// behaviour's `on_swarm_event`, as the gate does. At the bound the state of
/// peers not connected goes first, a clean one before one still carrying a
/// penalty, and the budgets of keys with no peer connected. A limiter never
/// told counts every peer as not connected: the least recently used, as
/// before (and penalties last among them).
#[derive(Debug)]
pub struct GossipLimiter {
    per_sec: f64,
    burst: f64,
    slow_start: f64,
    proven_after: u64,
    decay: f64,
    late_decay: f64,
    max_pending: usize,
    max_peers: usize,
    peers: HashMap<PeerId, PeerGossip>,
    keys: HashMap<BudgetKey, KeyBudget>,
    /// Peers with an open connection, as the gate tells
    /// ([`Self::connected`]): their budget key, their first connection's.
    links: HashMap<PeerId, BudgetKey>,
    /// Budget keys with a peer connected: how many.
    live_keys: HashMap<BudgetKey, usize>,
    global: GlobalGossipLimits,
    control: ControlLimits,
    new: Bucket,
    unproven: Bucket,
    bytes: Bucket,
    pending: usize,
    pending_bytes: usize,
    /// The keys sharing the global budgets, all and unproven, as counted at
    /// the instant.
    sharing: (Instant, usize, usize),
}

impl GossipLimiter {
    /// A limiter of `per_sec` messages a second per peer, bursts of `burst`
    /// (slow start: [`provisional::GOSSIP_SLOW_START_BURST`] until proven),
    /// at most `max_pending` waiting per peer, the ignore load decaying by
    /// `decay` a second, and the default global limits.
    pub fn new(per_sec: u32, burst: u32, max_pending: usize, decay: f64) -> Self {
        let now = Instant::now();
        let global = GlobalGossipLimits::default();
        let burst = f64::from(burst.max(1));
        Self {
            per_sec: f64::from(per_sec),
            burst,
            slow_start: f64::from(provisional::GOSSIP_SLOW_START_BURST).min(burst),
            proven_after: provisional::PROVEN_AFTER_ACCEPTED,
            decay,
            late_decay: provisional::SCORE_LATE_REJECT_DECAY,
            max_pending,
            max_peers: provisional::MAX_LIMITER_PEERS,
            peers: HashMap::new(),
            keys: HashMap::new(),
            links: HashMap::new(),
            live_keys: HashMap::new(),
            global,
            control: ControlLimits::default(),
            new: Bucket::full(f64::from(global.new_burst), now),
            unproven: Bucket::full(f64::from(global.unproven_burst), now),
            bytes: Bucket::full(f64::from(global.byte_burst), now),
            pending: 0,
            pending_bytes: 0,
            sharing: (now, 0, 0),
        }
    }

    /// The same limiter remembering the state of at most `max_peers` peers
    /// and as many budget keys.
    pub fn with_max_peers(mut self, max_peers: usize) -> Self {
        self.max_peers = max_peers.max(1);
        self
    }

    /// The most peers it remembers (tests).
    #[cfg(test)]
    pub(crate) fn max_peers(&self) -> usize {
        self.max_peers
    }

    /// The same limiter with `control` limits per budget key.
    pub fn with_control(mut self, control: ControlLimits) -> Self {
        self.control = control;
        self
    }

    /// The same limiter with `slow_start` as an unproven key's burst, and
    /// `proven_after` accepted messages to prove a peer.
    pub fn with_slow_start(mut self, slow_start: u32, proven_after: u64) -> Self {
        self.slow_start = f64::from(slow_start.max(1)).min(self.burst);
        self.proven_after = proven_after;
        self
    }

    /// The same limiter with `global` limits, its buckets full.
    pub fn with_global(mut self, global: GlobalGossipLimits) -> Self {
        let now = Instant::now();
        self.global = global;
        self.new = Bucket::full(f64::from(global.new_burst), now);
        self.unproven = Bucket::full(f64::from(global.unproven_burst), now);
        self.bytes = Bucket::full(f64::from(global.byte_burst), now);
        self
    }

    /// `peer` connected (its first connection), reached through `key`: at
    /// the bound its state goes only after that of every peer not
    /// connected, and its key's after every key with no peer connected.
    pub fn connected(&mut self, peer: PeerId, key: BudgetKey) {
        let Entry::Vacant(e) = self.links.entry(peer) else { return };
        e.insert(key);
        *self.live_keys.entry(key).or_default() += 1;
        if let Some(b) = self.peers.get_mut(&peer) {
            b.connected = true;
        }
        if let Some(k) = self.keys.get_mut(&key) {
            k.live = true;
        }
    }

    /// `peer`'s last connection closed. Its state is kept as before (a
    /// proven peer's for an hour, a spent budget until it has refilled) and
    /// goes first at the bound; so does its key's, once no peer reached
    /// through it is connected.
    pub fn disconnected(&mut self, peer: &PeerId) {
        let Some(key) = self.links.remove(peer) else { return };
        if let Some(b) = self.peers.get_mut(peer) {
            b.connected = false;
        }
        if let Entry::Occupied(mut e) = self.live_keys.entry(key) {
            *e.get_mut() -= 1;
            if *e.get() == 0 {
                e.remove();
                if let Some(k) = self.keys.get_mut(&key) {
                    k.live = false;
                }
            }
        }
    }

    /// The budget key of a connected peer, its first connection's.
    pub fn key_of(&self, peer: &PeerId) -> Option<BudgetKey> {
        self.links.get(peer).copied()
    }

    /// Whether `peer` has an open connection, as the gate told.
    pub fn is_connected(&self, peer: &PeerId) -> bool {
        self.links.contains_key(peer)
    }

    /// The state of `peer`, new if it has none. At the bound: prune (which
    /// decays every penalty to now), then drop the least recently used
    /// state with nothing pending of a peer not connected, a clean one
    /// before one still carrying a penalty (so churn can't wash a flooder's
    /// ignore load or late rejects off), or if all are connected peers', the
    /// least recently used of those. One scan of the states, under the
    /// limiter.
    fn peer(&mut self, peer: PeerId, now: Instant) -> &mut PeerGossip {
        if !self.peers.contains_key(&peer) && self.peers.len() >= self.max_peers {
            self.prune(now);
            if self.peers.len() >= self.max_peers {
                let oldest = self
                    .peers
                    .iter()
                    .filter(|(_, b)| b.pending == 0)
                    .min_by_key(|(_, b)| (b.connected, b.penalized(), b.used))
                    .map(|(p, _)| *p);
                if let Some(p) = oldest {
                    self.peers.remove(&p);
                }
            }
        }
        let connected = self.links.contains_key(&peer);
        let b = self.peers.entry(peer).or_insert(PeerGossip {
            ignore_load: 0.0,
            load_at: now,
            late_rejects: 0.0,
            late_at: now,
            pending: 0,
            accepted: 0,
            used: now,
            connected,
        });
        b.used = now;
        b
    }

    /// The budget of `key`, new if it has none. At the bound: prune, then
    /// drop the least recently used budget of a key with no peer
    /// connected, or if all have one, the least recently used of those.
    fn key(&mut self, key: BudgetKey, proven: bool, now: Instant) -> &mut KeyBudget {
        if !self.keys.contains_key(&key) && self.keys.len() >= self.max_peers {
            self.prune(now);
            if self.keys.len() >= self.max_peers {
                let oldest = self.keys.iter().min_by_key(|(_, b)| (b.live, b.used)).map(|(k, _)| *k);
                if let Some(k) = oldest {
                    self.keys.remove(&k);
                }
            }
        }
        let live = self.live_keys.contains_key(&key);
        let cap = if proven { self.burst } else { self.slow_start };
        let (g, c) = (self.global, self.control);
        let b = self.keys.entry(key).or_insert_with(|| KeyBudget {
            bucket: Bucket::full(cap, now),
            proven,
            used: now,
            // A new key's shares start full at the smallest burst; they
            // refill at the key's share of each rate.
            shares: Shares {
                new: Bucket::full(f64::from(provisional::GOSSIP_SHARE_MIN_MESSAGES.min(g.new_burst)), now),
                unproven: Bucket::full(f64::from(provisional::GOSSIP_SHARE_MIN_MESSAGES.min(g.unproven_burst)), now),
                bytes: Bucket::full(f64::from(provisional::GOSSIP_SHARE_MIN_BYTES.min(g.byte_burst)), now),
            },
            offered: None,
            control: Bucket::full(f64::from(c.burst), now),
            control_ids: Bucket::full(f64::from(c.id_burst), now),
            live,
        });
        b.used = now;
        b
    }

    /// The keys that offered new messages within the share window, all and
    /// unproven; recounted at most every [`SHARE_RECOUNT`].
    fn sharing(&mut self, now: Instant) -> (usize, usize) {
        let (at, all, unproven) = self.sharing;
        if now.saturating_duration_since(at) < SHARE_RECOUNT && all > 0 {
            return (all, unproven);
        }
        let window = provisional::GOSSIP_SHARE_WINDOW;
        let (mut all, mut unproven) = (0, 0);
        for k in self.keys.values() {
            if k.offered.is_some_and(|t| now.saturating_duration_since(t) < window) {
                all += 1;
                if !k.proven {
                    unproven += 1;
                }
            }
        }
        self.sharing = (now, all, unproven);
        (all, unproven)
    }

    /// Whether `peer` has had enough messages accepted to be proven.
    pub fn is_proven(&self, peer: &PeerId) -> bool {
        self.peers.get(peer).is_some_and(|p| p.accepted >= self.proven_after)
    }

    /// Let one message of `peer`, reached through `key`, of `bytes` bytes,
    /// in at `now`, or refuse it. A `new` message (one gossipsub does not
    /// hold) is also charged to the global budgets, within the key's fair
    /// share of each while it is under contention, and waits for validation
    /// until [`Self::validated`]; a copy of one gossipsub holds only costs a
    /// token of the key's bucket. Every refusal but [`GossipRefusal::Rate`]
    /// costs the key a token too: the peer did send the message.
    pub fn admit(
        &mut self,
        peer: PeerId,
        key: BudgetKey,
        bytes: usize,
        new: bool,
        now: Instant,
    ) -> Result<(), GossipRefusal> {
        let proven = self.is_proven(&peer);
        let (per_sec, burst, slow_start, max_pending) = (self.per_sec, self.burst, self.slow_start, self.max_pending);
        let peer_pending = self.peer(peer, now).pending;
        let k = self.key(key, proven, now);
        k.proven |= proven;
        let cap = if k.proven { burst } else { slow_start };
        if !k.bucket.take(per_sec, cap, 1.0, now) {
            return Err(GossipRefusal::Rate);
        }
        if !new {
            return Ok(());
        }
        if peer_pending >= max_pending {
            return Err(GossipRefusal::Pending);
        }
        // The key offers a new message: it shares the global budgets now.
        k.offered = Some(now);
        let mut s = k.shares;
        let g = self.global;
        self.new.refill(f64::from(g.new_per_sec), f64::from(g.new_burst), now);
        self.unproven.refill(f64::from(g.unproven_per_sec), f64::from(g.unproven_burst), now);
        self.bytes.refill(f64::from(g.bytes_per_sec), f64::from(g.byte_burst), now);
        let (all, unproven) = self.sharing(now);
        let min_messages = provisional::GOSSIP_SHARE_MIN_MESSAGES;
        let (rate, cap) = share_of(g.new_per_sec, g.new_burst, all, min_messages.min(g.new_burst));
        s.new.refill(rate, cap, now);
        let (rate, cap) = share_of(g.unproven_per_sec, g.unproven_burst, unproven, min_messages.min(g.unproven_burst));
        s.unproven.refill(rate, cap, now);
        let (rate, cap) =
            share_of(g.bytes_per_sec, g.byte_burst, all, provisional::GOSSIP_SHARE_MIN_BYTES.min(g.byte_burst));
        s.bytes.refill(rate, cap, now);
        let cost = bytes as f64;
        let verdict = if self.new.tokens < 1.0 || (!proven && self.unproven.tokens < 1.0) || self.bytes.tokens < cost {
            Err(GossipRefusal::Global)
        } else if over_share(&self.new, g.new_burst, &s.new, 1.0)
            || (!proven && over_share(&self.unproven, g.unproven_burst, &s.unproven, 1.0))
            || over_share(&self.bytes, g.byte_burst, &s.bytes, cost)
        {
            Err(GossipRefusal::Share)
        } else if self.pending >= g.max_pending || self.pending_bytes + bytes > g.max_pending_bytes {
            Err(GossipRefusal::Saturated)
        } else {
            self.new.tokens -= 1.0;
            spend(&mut s.new, 1.0);
            if !proven {
                self.unproven.tokens -= 1.0;
                spend(&mut s.unproven, 1.0);
            }
            self.bytes.tokens -= cost;
            spend(&mut s.bytes, cost);
            self.pending += 1;
            self.pending_bytes += bytes;
            Ok(())
        };
        if let Some(k) = self.keys.get_mut(&key) {
            k.shares = s;
        }
        verdict?;
        self.peer(peer, now).pending += 1;
        Ok(())
    }

    /// Let one gossipsub control action of a peer reached through `key`,
    /// carrying `ids` message IDs (or PRUNE peer records), in at `now`, or
    /// refuse it ([`GossipRefusal::Rate`]): per key, a budget of actions and
    /// one of IDs (security review C1).
    pub fn admit_control(&mut self, key: BudgetKey, ids: usize, now: Instant) -> Result<(), GossipRefusal> {
        let c = self.control;
        let k = self.key(key, false, now);
        k.control.refill(f64::from(c.per_sec), f64::from(c.burst), now);
        k.control_ids.refill(f64::from(c.ids_per_sec), f64::from(c.id_burst), now);
        if k.control.tokens < 1.0 || k.control_ids.tokens < ids as f64 {
            return Err(GossipRefusal::Rate);
        }
        k.control.tokens -= 1.0;
        k.control_ids.tokens -= ids as f64;
        Ok(())
    }

    /// A new message of `peer`, of `bytes` bytes, no longer waits: it was
    /// judged, ignored past its deadline, or turned out to be a duplicate.
    pub fn validated(&mut self, peer: &PeerId, bytes: usize) {
        if let Some(b) = self.peers.get_mut(peer) {
            b.pending = b.pending.saturating_sub(1);
        }
        self.pending = self.pending.saturating_sub(1);
        self.pending_bytes = self.pending_bytes.saturating_sub(bytes);
    }

    /// A message of `peer` was accepted: one step towards being proven.
    pub fn accepted(&mut self, peer: PeerId, now: Instant) {
        let b = self.peer(peer, now);
        b.accepted = b.accepted.saturating_add(1);
    }

    /// Count one ignored message of `peer`; returns its ignore load.
    pub fn ignored(&mut self, peer: PeerId, now: Instant) -> f64 {
        let decay = self.decay;
        let b = self.peer(peer, now);
        b.decay(decay, now);
        b.ignore_load += 1.0;
        b.ignore_load
    }

    /// The ignore load of `peer` at `now`.
    pub fn ignore_load(&mut self, peer: &PeerId, now: Instant) -> f64 {
        let decay = self.decay;
        self.peers.get_mut(peer).map_or(0.0, |b| {
            b.decay(decay, now);
            b.ignore_load
        })
    }

    /// Count one late reject of `peer`; returns its decayed count.
    pub fn late_rejected(&mut self, peer: PeerId, now: Instant) -> f64 {
        let decay = self.late_decay;
        let b = self.peer(peer, now);
        b.decay_late(decay, now);
        b.late_rejects += 1.0;
        b.late_rejects
    }

    /// The decayed count of `peer`'s late rejects at `now`.
    pub fn late_rejects(&mut self, peer: &PeerId, now: Instant) -> f64 {
        let decay = self.late_decay;
        self.peers.get_mut(peer).map_or(0.0, |b| {
            b.decay_late(decay, now);
            b.late_rejects
        })
    }

    /// Messages waiting for or in validation, all peers together, and their
    /// bytes.
    pub fn pending(&self) -> (usize, usize) {
        (self.pending, self.pending_bytes)
    }

    /// Drop state that is the same as a new peer's or key's: nothing
    /// pending, no ignore load left, not proven (or idle for an hour), full
    /// buckets, and no new message offered for a minute (its spent share
    /// refilled).
    pub fn prune(&mut self, now: Instant) {
        let (per_sec, burst, slow_start, decay) = (self.per_sec, self.burst, self.slow_start, self.decay);
        let late_decay = self.late_decay;
        let c = self.control;
        self.peers.retain(|_, b| {
            b.decay(decay, now);
            b.decay_late(late_decay, now);
            b.pending > 0 || b.penalized() || (b.accepted > 0 && now.saturating_duration_since(b.used) < PROVEN_IDLE)
        });
        self.keys.retain(|_, k| {
            let cap = if k.proven { burst } else { slow_start };
            !k.bucket.is_full_at(per_sec, cap, now)
                || (k.proven && now.saturating_duration_since(k.used) < PROVEN_IDLE)
                || k.offered.is_some_and(|t| now.saturating_duration_since(t) < SHARE_IDLE)
                || !k.control.is_full_at(f64::from(c.per_sec), f64::from(c.burst), now)
                || !k.control_ids.is_full_at(f64::from(c.ids_per_sec), f64::from(c.id_burst), now)
        });
    }

    /// Peers remembered.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Whether no peer or key is remembered.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty() && self.keys.is_empty()
    }
}

impl Default for GossipLimiter {
    fn default() -> Self {
        Self::new(
            provisional::GOSSIP_MESSAGES_PER_SEC_PER_PEER,
            provisional::GOSSIP_BURST_PER_PEER,
            provisional::MAX_PENDING_VALIDATIONS_PER_PEER,
            provisional::SCORE_IGNORE_FLOOD_DECAY,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflight_cap() {
        let mut l = RequestLimiter::new(3, 1_000_000);
        let p = PeerId::random();
        let t = Instant::now();
        for _ in 0..3 {
            l.admit(p, 10, t).unwrap();
        }
        assert_eq!(l.admit(p, 10, t), Err(Refusal::InFlight));
        l.finish(&p, 10);
        assert_eq!(l.inflight(&p), 2);
        l.admit(p, 10, t).unwrap();
        // Other peers have their own budget.
        l.admit(PeerId::random(), 10, t).unwrap();
        assert_eq!(l.take_refusals().get(&p), Some(&1));
        assert!(l.take_refusals().is_empty());
    }

    #[test]
    fn byte_rate() {
        let mut l = RequestLimiter::new(1000, 1000);
        let p = PeerId::random();
        let t = Instant::now();
        l.admit(p, 600, t).unwrap();
        assert_eq!(l.admit(p, 600, t), Err(Refusal::Rate));
        // Half a second refills 500 bytes: 900 available.
        l.admit(p, 600, t + Duration::from_millis(500)).unwrap();
        // The bucket never holds more than one second's worth.
        assert_eq!(l.admit(p, 1001, t + Duration::from_secs(60)), Err(Refusal::Rate));
        l.admit(p, 1000, t + Duration::from_secs(60)).unwrap();
    }

    #[test]
    fn admitted_bytes_are_bounded_across_peers() {
        // Each peer may send 1,000 bytes; together at most 2,500 wait.
        let mut l = RequestLimiter::new(10, 1000).with_max_pending_bytes(2500);
        let t = Instant::now();
        let peers: Vec<PeerId> = (0..3).map(|_| PeerId::random()).collect();
        l.admit(peers[0], 1000, t).unwrap();
        l.admit(peers[1], 1000, t).unwrap();
        assert_eq!(l.admit(peers[2], 1000, t), Err(Refusal::Global));
        l.admit(peers[2], 500, t).unwrap();
        assert_eq!(l.pending_bytes(), 2500);
        // An answered request frees its bytes for anyone.
        l.finish(&peers[0], 1000);
        l.admit(peers[2], 400, t).unwrap();
        assert_eq!(l.pending_bytes(), 1900);
    }

    #[test]
    fn spent_budgets_outlive_connections_until_refilled() {
        let mut l = RequestLimiter::new(1000, 1000);
        let p = PeerId::random();
        let t = Instant::now();
        l.admit(p, 1000, t).unwrap();
        l.finish(&p, 1000);
        // Pruning keeps a spent budget: a reconnecting peer finds it spent.
        l.prune(t + Duration::from_millis(100));
        assert_eq!(l.admit(p, 1000, t + Duration::from_millis(100)), Err(Refusal::Rate));
        // Once refilled it is dropped, which changes nothing for the peer.
        l.prune(t + Duration::from_secs(2));
        assert!(l.is_empty());
        l.admit(p, 1000, t + Duration::from_secs(2)).unwrap();
    }

    #[test]
    fn budgets_are_bounded_and_evict_the_least_recently_used() {
        let mut l = RequestLimiter::with_capacity(10, 1000, 3);
        let t = Instant::now();
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for (i, p) in peers.iter().take(3).enumerate() {
            l.admit(*p, 1000, t + Duration::from_millis(i as u64)).unwrap();
            l.finish(p, 1000);
        }
        // A fourth peer evicts the first, the least recently used.
        l.admit(peers[3], 1000, t + Duration::from_millis(10)).unwrap();
        assert_eq!(l.len(), 3);
        assert_eq!(l.admit(peers[1], 100, t + Duration::from_millis(11)), Err(Refusal::Rate));
        l.admit(peers[0], 1000, t + Duration::from_millis(11)).unwrap();
        // A peer with a request in flight is never evicted.
        let mut l = RequestLimiter::with_capacity(10, 1000, 1);
        l.admit(peers[0], 1000, t).unwrap();
        l.admit(peers[1], 10, t).unwrap();
        assert_eq!(l.inflight(&peers[0]), 1);
    }

    #[test]
    fn admissions_end_when_dropped() {
        let shared: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(2, 1000)));
        let p = PeerId::random();
        let t = Instant::now();
        let a = Admission::admit(&shared, p, 1, t).unwrap();
        let b = Admission::admit(&shared, p, 7, t).unwrap();
        assert_eq!(Admission::admit(&shared, p, 1, t).unwrap_err(), Refusal::InFlight);
        drop(a);
        assert_eq!(shared.lock().unwrap().inflight(&p), 1);
        assert_eq!(shared.lock().unwrap().pending_bytes(), 7);
        drop(b);
        assert_eq!(shared.lock().unwrap().inflight(&p), 0);
        assert_eq!(shared.lock().unwrap().pending_bytes(), 0);
    }

    #[test]
    fn spec_defaults() {
        let l = RequestLimiter::default();
        assert_eq!(l.max_inflight, provisional::MAX_INFLIGHT_REQUESTS_PER_PEER);
        assert_eq!(l.max_inflight, 64, "P53 section 8.4");
        assert_eq!(l.bytes_per_sec, 1_048_576.0);
    }

    #[test]
    fn answers_are_charged_per_peer_and_together() {
        let budget: SharedAnswerBudget = Arc::new(Mutex::new(AnswerBudget::new(1000, 1500, 10_000)));
        let (a, b) = (PeerId::random(), PeerId::random());
        let t = Instant::now();
        let big = Bytes::from(vec![1u8; 800]);
        let first = AnswerCharge::charge(&budget, a, &big, t).unwrap();
        // a holds 800 of its 1,000.
        let other = Bytes::from(vec![2u8; 300]);
        assert_eq!(AnswerCharge::charge(&budget, a, &other, t).unwrap_err(), AnswerRefusal::PeerPinned);
        // 800 distinct bytes for b would pass 1,500 together.
        let big_b = Bytes::from(vec![3u8; 800]);
        assert_eq!(AnswerCharge::charge(&budget, b, &big_b, t).unwrap_err(), AnswerRefusal::GlobalPinned);
        // A clone of a's answer is the same memory: it counts once together.
        let shared = AnswerCharge::charge(&budget, b, &big.clone(), t).unwrap();
        assert_eq!(budget.lock().unwrap().pinned(), 800);
        assert_eq!(budget.lock().unwrap().pinned_for(&b), 800);
        drop(first);
        assert_eq!(budget.lock().unwrap().pinned(), 800);
        drop(shared);
        assert_eq!(budget.lock().unwrap().pinned(), 0);
        assert_eq!(budget.lock().unwrap().pinned_for(&a), 0);
    }

    #[test]
    fn answer_bytes_are_rate_limited_per_peer() {
        let budget: SharedAnswerBudget = Arc::new(Mutex::new(AnswerBudget::new(10_000, 10_000, 1000)));
        let p = PeerId::random();
        let t = Instant::now();
        // The burst is two seconds' worth.
        drop(AnswerCharge::charge(&budget, p, &Bytes::from(vec![0u8; 2000]), t).unwrap());
        let next = Bytes::from(vec![0u8; 500]);
        assert_eq!(AnswerCharge::charge(&budget, p, &next, t).unwrap_err(), AnswerRefusal::Rate);
        AnswerCharge::charge(&budget, p, &next, t + Duration::from_millis(500)).unwrap();
    }

    #[test]
    fn budget_keys_group_public_clearnet_addresses_only() {
        let p = PeerId::random();
        let key = |s: &str| budget_key(p, &s.parse().unwrap());
        assert_eq!(key("/ip4/8.8.4.4/tcp/4001"), BudgetKey::Ip("8.8.4.4".parse().unwrap()));
        assert_eq!(
            key("/ip6/2001:4860:1:2:3:4:5:6/udp/4001/quic-v1"),
            BudgetKey::Ip("2001:4860:1:2::".parse().unwrap())
        );
        let relay = PeerId::random();
        for per_peer in [
            "/ip4/127.0.0.1/tcp/4001".to_string(),
            "/ip4/10.1.2.3/tcp/4001".to_string(),
            "/ip4/192.168.1.2/tcp/4001".to_string(),
            "/ip6/::1/tcp/4001".to_string(),
            "/ip6/fd00::1/tcp/4001".to_string(),
            "/memory/7".to_string(),
            format!("/ip4/8.8.4.4/tcp/4001/p2p/{relay}/p2p-circuit"),
        ] {
            assert_eq!(key(&per_peer), BudgetKey::Peer(p), "{per_peer}");
        }
    }

    fn limiter(per_sec: u32, burst: u32, max_pending: usize) -> GossipLimiter {
        GossipLimiter::new(per_sec, burst, max_pending, 0.5)
    }

    /// A host keeps the limiter state of every peer it may hold, with a
    /// quarter's headroom, never fewer than 4,096: a home 4,096, a rack at
    /// 16,384 inbound 20,520, a rack held to 512 by its setting 4,096.
    #[test]
    fn the_limiters_are_sized_from_the_hosts_connection_caps() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        assert_eq!(rack.limiter_peers(), 20_520);
        let held = crate::HostConfig { max_inbound: 512, ..rack.clone() };
        assert_eq!(held.limiter_peers(), provisional::MAX_LIMITER_PEERS);
        let big = crate::HostConfig { max_inbound: 32_768, ..rack };
        assert_eq!(big.limiter_peers(), 41_000);
        let home = crate::HostConfig::memory(crate::Identity::FreshPerSession, vec![]);
        assert_eq!(home.limiter_peers(), provisional::MAX_LIMITER_PEERS);
    }

    /// The inbound review's probe, at a rack's size: a peer proven, with an
    /// ignore load, keeps both after 16,384 other active peers came after
    /// it, in a gossip limiter sized from the rack's caps. With the old
    /// fixed 4,096, 4,096 others take a clean proven peer's state: proven
    /// no more. (One with an ignore load now outlasts clean state even
    /// there: the review of draft A.)
    #[test]
    fn a_racks_gossip_limiter_keeps_a_peers_state_past_4096_others() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let run = |max_peers: usize, others: u32, loaded: bool| {
            let mut g = limiter(100, 16_384, 128).with_max_peers(max_peers);
            let t = Instant::now();
            let p = PeerId::random();
            for _ in 0..20 {
                g.accepted(p, t);
            }
            if loaded {
                g.ignored(p, t);
                g.ignored(p, t);
            }
            assert!(g.is_proven(&p) && (!loaded || g.ignore_load(&p, t) > 1.0));
            let mut now = t;
            for _ in 0..others {
                now += Duration::from_micros(1);
                g.accepted(PeerId::random(), now);
            }
            (g.is_proven(&p), g.ignore_load(&p, now))
        };
        let (proven, load) = run(rack.limiter_peers(), provisional::RACK_MAX_INBOUND_CONNECTIONS, true);
        assert!(proven && load > 1.0, "sized from the rack's caps: proven {proven}, ignore load {load}");
        let old = provisional::MAX_LIMITER_PEERS;
        let (proven, _) = run(old, old as u32, false);
        assert!(!proven, "the old fixed bound: a clean peer proven no more");
        let (proven, load) = run(old, old as u32, true);
        assert!(proven && load > 1.0, "a loaded one outlasts clean state: proven {proven}, ignore load {load}");
    }

    /// The same for a peer's spent request budget: kept after 16,384 others
    /// at a rack's size, so churn doesn't refill it; with the old 4,096,
    /// gone.
    #[test]
    fn a_racks_request_limiter_keeps_a_spent_budget_past_4096_others() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let run = |max_peers: usize, others: u32| {
            let mut l = RequestLimiter::with_capacity(10, 1000, max_peers);
            let t = Instant::now();
            let p = PeerId::random();
            l.admit(p, 1000, t).unwrap();
            l.finish(&p, 1000);
            let mut now = t;
            for _ in 0..others {
                now += Duration::from_micros(1);
                let q = PeerId::random();
                l.admit(q, 1000, now).unwrap();
                l.finish(&q, 1000);
            }
            l.admit(p, 100, now)
        };
        assert_eq!(run(rack.limiter_peers(), provisional::RACK_MAX_INBOUND_CONNECTIONS), Err(Refusal::Rate));
        assert!(
            run(provisional::MAX_LIMITER_PEERS, provisional::MAX_LIMITER_PEERS as u32).is_ok(),
            "refilled by churn"
        );
    }

    /// M1, the inbound review: at a rack's size, 16,384 connected quiet
    /// peers, proven and with a spent budget key, then 8,000 identities
    /// that connect, have a message accepted and leave. The churn takes the
    /// maps past their bound; what goes is the churned identities' state, so
    /// every connected peer stays proven and keeps its key's budget. Not
    /// told who is connected (the least recently used first, as before),
    /// the quiet connected peers' state goes.
    #[test]
    fn a_racks_gossip_limiter_keeps_its_connected_peers_proven_under_churn() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let n = provisional::RACK_MAX_INBOUND_CONNECTIONS as usize;
        let run = |told: bool| {
            let mut g = limiter(1, 4, 128).with_max_peers(rack.limiter_peers());
            let mut now = Instant::now();
            let quiet: Vec<PeerId> = (0..n).map(|_| PeerId::random()).collect();
            for &p in &quiet {
                now += Duration::from_micros(1);
                if told {
                    g.connected(p, BudgetKey::Peer(p));
                }
                for _ in 0..provisional::PROVEN_AFTER_ACCEPTED {
                    g.accepted(p, now);
                }
                g.admit(p, BudgetKey::Peer(p), 100, false, now).unwrap();
            }
            now += Duration::from_secs(1);
            for _ in 0..8_000 {
                now += Duration::from_micros(1);
                let q = PeerId::random();
                if told {
                    g.connected(q, BudgetKey::Peer(q));
                }
                g.admit(q, BudgetKey::Peer(q), 100, false, now).unwrap();
                g.accepted(q, now);
                if told {
                    g.disconnected(&q);
                }
            }
            let proven = quiet.iter().filter(|p| g.is_proven(p)).count();
            let keys = quiet.iter().filter(|p| g.keys.contains_key(&BudgetKey::Peer(**p))).count();
            (proven, keys)
        };
        assert_eq!(run(true), (n, n), "every connected peer proven, with its key");
        let (proven, keys) = run(false);
        assert!(proven < n && keys < n, "the least recently used first: {proven} proven, {keys} keys of {n}");
    }

    /// The review of draft A (its Medium): a disconnected peer's penalty
    /// outlives churn. At a rack's size, 16,384 connected quiet peers; a
    /// flooder with late rejects leaves, then a clean peer, newer; then
    /// 8,000 identities connect, have a message accepted and leave. What
    /// goes is clean state: the newer clean peer's and churned ones', never
    /// the flooder's, whose late rejects are still there. Without the
    /// penalty in the order, the flooder, the oldest not connected, goes
    /// first and comes back clean.
    #[test]
    fn a_disconnected_flooders_penalty_outlives_churn_at_a_racks_size() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let mut g = limiter(1, 4, 128).with_max_peers(rack.limiter_peers());
        let mut now = Instant::now();
        for _ in 0..provisional::RACK_MAX_INBOUND_CONNECTIONS {
            now += Duration::from_micros(1);
            let p = PeerId::random();
            g.connected(p, BudgetKey::Peer(p));
            for _ in 0..provisional::PROVEN_AFTER_ACCEPTED {
                g.accepted(p, now);
            }
        }
        let [flooder, clean] = [(); 2].map(|()| PeerId::random());
        now += Duration::from_micros(1);
        g.connected(flooder, BudgetKey::Peer(flooder));
        for _ in 0..3 {
            g.late_rejected(flooder, now);
        }
        g.disconnected(&flooder);
        now += Duration::from_micros(1);
        g.connected(clean, BudgetKey::Peer(clean));
        g.accepted(clean, now);
        g.disconnected(&clean);
        now += Duration::from_secs(1);
        for _ in 0..8_000 {
            now += Duration::from_micros(1);
            let q = PeerId::random();
            g.connected(q, BudgetKey::Peer(q));
            g.accepted(q, now);
            g.disconnected(&q);
        }
        assert!(!g.peers.contains_key(&clean), "the clean peer not connected went");
        let left = g.late_rejects(&flooder, now);
        assert!(left > 2.9, "the flooder's late rejects kept: {left}");
    }

    /// The same for request budgets: 16,384 connected quiet peers that
    /// spent theirs, then 8,000 identities that spend theirs and leave.
    /// Every connected peer's budget is still spent; not told who is
    /// connected, the churn refilled the oldest.
    #[test]
    fn a_racks_request_limiter_keeps_its_connected_peers_budgets_under_churn() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let n = provisional::RACK_MAX_INBOUND_CONNECTIONS as usize;
        let run = |told: bool| {
            let mut l = RequestLimiter::with_capacity(10, 1000, rack.limiter_peers());
            let spend = |l: &mut RequestLimiter, p: PeerId, now: Instant| {
                l.admit(p, 1000, now).unwrap();
                l.finish(&p, 1000);
            };
            let mut now = Instant::now();
            let quiet: Vec<PeerId> = (0..n).map(|_| PeerId::random()).collect();
            for &p in &quiet {
                now += Duration::from_micros(1);
                if told {
                    l.connected(p);
                }
                spend(&mut l, p, now);
            }
            for _ in 0..8_000 {
                now += Duration::from_micros(1);
                let q = PeerId::random();
                if told {
                    l.connected(q);
                }
                spend(&mut l, q, now);
                if told {
                    l.disconnected(&q);
                }
            }
            quiet.iter().filter(|p| l.admit(**p, 100, now) == Err(Refusal::Rate)).count()
        };
        assert_eq!(run(true), n, "every connected peer's budget still spent");
        let spent = run(false);
        assert!(spent < n, "the least recently used first: {spent} of {n} still spent");
    }

    /// The same for answer budgets.
    #[test]
    fn a_racks_answer_budget_keeps_its_connected_peers_budgets_under_churn() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let n = provisional::RACK_MAX_INBOUND_CONNECTIONS as usize;
        let burst = Bytes::from(vec![0u8; 2000]);
        let one = Bytes::from(vec![0u8; 100]);
        let run = |told: bool| {
            let mut b = AnswerBudget::new(1 << 20, 1 << 30, 1000).with_max_peers(rack.limiter_peers());
            let spend = |b: &mut AnswerBudget, p: PeerId, now: Instant| {
                let key = b.charge(p, &burst, now).unwrap();
                b.release(&p, key);
            };
            let mut now = Instant::now();
            let quiet: Vec<PeerId> = (0..n).map(|_| PeerId::random()).collect();
            for &p in &quiet {
                now += Duration::from_micros(1);
                if told {
                    b.connected(p);
                }
                spend(&mut b, p, now);
            }
            for _ in 0..8_000 {
                now += Duration::from_micros(1);
                let q = PeerId::random();
                if told {
                    b.connected(q);
                }
                spend(&mut b, q, now);
                if told {
                    b.disconnected(&q);
                }
            }
            quiet.iter().filter(|p| b.charge(**p, &one, now) == Err(AnswerRefusal::Rate)).count()
        };
        assert_eq!(run(true), n, "every connected peer's budget still spent");
        let spent = run(false);
        assert!(spent < n, "the least recently used first: {spent} of {n} still spent");
    }

    /// A limiter's state of a peer, as the marks tests see it.
    trait Marked {
        /// Make state for `p` at `at` that a prune keeps.
        fn touch(&mut self, p: PeerId, at: Instant);
        fn on(&mut self, p: PeerId);
        fn off(&mut self, p: PeerId);
        fn has(&self, p: &PeerId) -> bool;
    }

    impl Marked for RequestLimiter {
        fn touch(&mut self, p: PeerId, at: Instant) {
            self.admit(p, 400, at).unwrap();
            self.finish(&p, 400);
        }
        fn on(&mut self, p: PeerId) {
            self.connected(p);
        }
        fn off(&mut self, p: PeerId) {
            self.disconnected(&p);
        }
        fn has(&self, p: &PeerId) -> bool {
            self.peers.contains_key(p)
        }
    }

    impl Marked for AnswerBudget {
        fn touch(&mut self, p: PeerId, at: Instant) {
            let key = self.charge(p, &Bytes::from(vec![0u8; 800]), at).unwrap();
            self.release(&p, key);
        }
        fn on(&mut self, p: PeerId) {
            self.connected(p);
        }
        fn off(&mut self, p: PeerId) {
            self.disconnected(&p);
        }
        fn has(&self, p: &PeerId) -> bool {
            self.peers.contains_key(p)
        }
    }

    /// A gossip limiter's peer states.
    struct GossipPeers(GossipLimiter);

    impl Marked for GossipPeers {
        fn touch(&mut self, p: PeerId, at: Instant) {
            self.0.accepted(p, at);
        }
        fn on(&mut self, p: PeerId) {
            self.0.connected(p, BudgetKey::Peer(p));
        }
        fn off(&mut self, p: PeerId) {
            self.0.disconnected(&p);
        }
        fn has(&self, p: &PeerId) -> bool {
            self.0.peers.contains_key(p)
        }
    }

    /// A gossip limiter's budget keys, one a peer.
    struct GossipKeys(GossipLimiter);

    impl Marked for GossipKeys {
        fn touch(&mut self, p: PeerId, at: Instant) {
            self.0.admit_control(BudgetKey::Peer(p), 1, at).unwrap();
        }
        fn on(&mut self, p: PeerId) {
            self.0.connected(p, BudgetKey::Peer(p));
        }
        fn off(&mut self, p: PeerId) {
            self.0.disconnected(&p);
        }
        fn has(&self, p: &PeerId) -> bool {
            self.0.keys.contains_key(&BudgetKey::Peer(*p))
        }
    }

    /// At a bound of two: a peer told connected after its state was made
    /// (a request before the host saw its connection, a peer back) is
    /// marked, and its state outlives a newer one of a peer not connected;
    /// a peer told gone is unmarked, and its state goes before an older one
    /// of a connected peer; when every state is a connected peer's, the
    /// least recently used goes and the bound holds.
    fn the_marks_follow_the_hooks(m: &mut impl Marked, what: &str) {
        let t = Instant::now();
        let us = |n: u64| t + Duration::from_micros(n);
        let [p, q, r, s, u] = [(); 5].map(|()| PeerId::random());
        m.touch(p, us(1));
        m.on(p);
        m.touch(q, us(2));
        m.touch(r, us(3));
        assert!(m.has(&p) && !m.has(&q) && m.has(&r), "{what}: the older connected peer's kept");
        m.touch(p, us(4));
        m.off(p);
        m.on(r);
        m.touch(s, us(5));
        assert!(!m.has(&p) && m.has(&r) && m.has(&s), "{what}: the newer peer gone goes first");
        m.on(s);
        m.touch(u, us(6));
        assert!(!m.has(&r) && m.has(&s) && m.has(&u), "{what}: all connected, the least recently used goes");
    }

    #[test]
    fn the_marks_follow_the_hooks_in_every_limiter() {
        the_marks_follow_the_hooks(&mut RequestLimiter::with_capacity(10, 1000, 2), "request budgets");
        the_marks_follow_the_hooks(&mut AnswerBudget::new(1 << 20, 1 << 30, 1000).with_max_peers(2), "answer budgets");
        the_marks_follow_the_hooks(&mut GossipPeers(limiter(1, 4, 128).with_max_peers(2)), "gossip peers");
        the_marks_follow_the_hooks(&mut GossipKeys(limiter(1, 4, 128).with_max_peers(2)), "gossip keys");
    }

    /// A budget key shared by peers on one public address stays marked
    /// while any of them is connected, and only then.
    #[test]
    fn a_shared_key_is_marked_while_any_of_its_peers_is_connected() {
        let mut g = limiter(1, 4, 128).with_max_peers(2);
        let t = Instant::now();
        let us = |n: u64| t + Duration::from_micros(n);
        let ip = BudgetKey::Ip("203.0.113.7".parse().unwrap());
        let [a, b] = [(); 2].map(|()| PeerId::random());
        let [x, y, z] = [(); 3].map(|()| BudgetKey::Peer(PeerId::random()));
        g.connected(a, ip);
        g.connected(b, ip);
        assert_eq!((g.key_of(&a), g.key_of(&b)), (Some(ip), Some(ip)));
        g.admit_control(ip, 1, us(1)).unwrap();
        g.disconnected(&a);
        assert!(!g.is_connected(&a) && g.is_connected(&b));
        g.admit_control(x, 1, us(2)).unwrap();
        g.admit_control(y, 1, us(3)).unwrap();
        assert!(g.keys.contains_key(&ip) && !g.keys.contains_key(&x), "one peer still connected through it");
        g.disconnected(&b);
        g.admit_control(z, 1, us(4)).unwrap();
        assert!(!g.keys.contains_key(&ip) && g.keys.contains_key(&y), "no peer connected through it now");
        assert!(g.links.is_empty() && g.live_keys.is_empty());
    }

    /// The same for a peer's spent answer budget (the chain lane's review):
    /// kept after 16,384 others at a rack's size, so churn doesn't refill
    /// it; with the old 4,096, gone.
    #[test]
    fn a_racks_answer_budget_keeps_a_spent_budget_past_4096_others() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let burst = Bytes::from(vec![0u8; 2000]);
        let one = Bytes::from(vec![0u8; 100]);
        let run = |max_peers: usize, others: u32| {
            let mut b = AnswerBudget::new(1 << 20, 1 << 30, 1000).with_max_peers(max_peers);
            let spend = |b: &mut AnswerBudget, p: PeerId, now: Instant| {
                let key = b.charge(p, &burst, now).unwrap();
                b.release(&p, key);
            };
            let t = Instant::now();
            let p = PeerId::random();
            spend(&mut b, p, t);
            let mut now = t;
            for _ in 0..others {
                now += Duration::from_micros(1);
                spend(&mut b, PeerId::random(), now);
            }
            b.charge(p, &one, now).map(|_| ())
        };
        assert_eq!(run(rack.limiter_peers(), provisional::RACK_MAX_INBOUND_CONNECTIONS), Err(AnswerRefusal::Rate));
        let old = provisional::MAX_LIMITER_PEERS;
        assert_eq!(run(old, old as u32), Ok(()), "refilled by churn");
    }

    /// The limiters' maps' sizes at a full rack, for the docs. A map holds a
    /// power of two of slots, at most 7/8 full, each its key and value and a
    /// control byte; it doubles as entries come and never shrinks. The five
    /// maps of state hold up to the bound, 20,520 entries; the connected
    /// peers' sets, up to the connection caps, 16,416.
    #[test]
    #[ignore = "prints the limiter maps' sizes; run by hand"]
    fn limiter_entry_sizes_by_hand() {
        use std::mem::size_of;
        let slots = |n: usize| (n * 8).div_ceil(7).next_power_of_two();
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let n = rack.limiter_peers();
        let caps = rack.max_inbound as usize + provisional::MAX_OUTBOUND_CONNECTIONS as usize;
        let rows = [
            ("request budgets", size_of::<(PeerId, Budget)>(), n),
            ("request refusals", size_of::<(PeerId, u64)>(), n),
            ("answer budgets", size_of::<(PeerId, AnswerPeer)>(), n),
            ("gossip peers", size_of::<(PeerId, PeerGossip)>(), n),
            ("gossip keys", size_of::<(BudgetKey, KeyBudget)>(), n),
            ("request connected", size_of::<PeerId>(), caps),
            ("answer connected", size_of::<PeerId>(), caps),
            ("gossip links (the gate's map before)", size_of::<(PeerId, BudgetKey)>(), caps),
            ("gossip live keys", size_of::<(BudgetKey, usize)>(), caps),
        ];
        let mut total = 0;
        for (name, kv, at) in rows {
            let bytes = slots(at) * (kv + 1);
            total += bytes;
            eprintln!("{name}: {kv} B a pair, {at} entries in {} slots, {} KiB", slots(at), bytes / 1024);
        }
        eprintln!("the gate's map before: {} B a pair", size_of::<(PeerId, (BudgetKey, usize))>());
        eprintln!("all: {} KiB", total / 1024);
    }

    #[test]
    fn gossip_rate_and_pending() {
        let mut g = limiter(10, 3, 2);
        let p = PeerId::random();
        let k = BudgetKey::Peer(p);
        let t = Instant::now();
        g.admit(p, k, 10, true, t).unwrap();
        g.admit(p, k, 10, true, t).unwrap();
        assert_eq!(g.admit(p, k, 10, true, t), Err(GossipRefusal::Pending));
        g.validated(&p, 10);
        // The refused message cost its token: the burst of three is spent.
        assert_eq!(g.admit(p, k, 10, true, t), Err(GossipRefusal::Rate));
        // 100 ms refills one message.
        g.admit(p, k, 10, true, t + Duration::from_millis(100)).unwrap();
        assert_eq!(g.pending(), (2, 20));
    }

    #[test]
    fn copies_cost_tokens_but_nothing_global() {
        let mut g = limiter(10, 3, 1).with_global(GlobalGossipLimits { new_burst: 1, ..Default::default() });
        let p = PeerId::random();
        let k = BudgetKey::Peer(p);
        let t = Instant::now();
        g.admit(p, k, 10, true, t).unwrap();
        // A copy of a message gossipsub holds: no place waiting, no global
        // token.
        g.admit(p, k, 10, false, t).unwrap();
        assert_eq!(g.pending(), (1, 10));
        g.admit(p, k, 10, false, t).unwrap();
        assert_eq!(g.admit(p, k, 10, false, t), Err(GossipRefusal::Rate));
    }

    #[test]
    fn fresh_identities_share_a_global_budget() {
        let global = GlobalGossipLimits {
            new_per_sec: 0,
            new_burst: 100,
            unproven_per_sec: 0,
            unproven_burst: 5,
            ..Default::default()
        };
        let mut g = limiter(1000, 1000, 100).with_global(global);
        let t = Instant::now();
        // Twenty fresh identities, each with tokens of its own, get five new
        // messages in between them.
        let mut admitted = 0;
        for _ in 0..20 {
            let p = PeerId::random();
            if g.admit(p, BudgetKey::Peer(p), 10, true, t).is_ok() {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 5);
        // A proven peer draws on the rest of the global budget, not on the
        // unproven peers' share: freely down to half the budget (95 tokens
        // left, so 45 messages), then within its share of it, which it spent
        // meanwhile (and which refills at no rate here).
        let honest = PeerId::random();
        for _ in 0..provisional::PROVEN_AFTER_ACCEPTED {
            g.accepted(honest, t);
        }
        assert!(g.is_proven(&honest));
        for _ in 0..45 {
            g.admit(honest, BudgetKey::Peer(honest), 10, true, t).unwrap();
        }
        assert_eq!(g.admit(honest, BudgetKey::Peer(honest), 10, true, t), Err(GossipRefusal::Share));
        // And the global budget ends for it too.
        let mut g = limiter(1000, 1000, 100).with_global(GlobalGossipLimits { new_per_sec: 0, new_burst: 3, ..global });
        for _ in 0..provisional::PROVEN_AFTER_ACCEPTED {
            g.accepted(honest, t);
        }
        for _ in 0..3 {
            g.admit(honest, BudgetKey::Peer(honest), 10, true, t).unwrap();
        }
        assert_eq!(g.admit(honest, BudgetKey::Peer(honest), 10, true, t), Err(GossipRefusal::Global));
    }

    #[test]
    fn global_bytes_and_saturation() {
        let global = GlobalGossipLimits {
            bytes_per_sec: 0,
            byte_burst: 1000,
            max_pending: 2,
            max_pending_bytes: 900,
            ..Default::default()
        };
        let mut g = limiter(1000, 1000, 100).with_global(global);
        let t = Instant::now();
        let p = PeerId::random();
        let k = BudgetKey::Peer(p);
        g.admit(p, k, 600, true, t).unwrap();
        // 600 more bytes: 400 are left of the byte burst.
        assert_eq!(g.admit(p, k, 600, true, t), Err(GossipRefusal::Global));
        // 350 bytes fit the burst, but not the 900 bytes waiting.
        assert_eq!(g.admit(p, k, 350, true, t), Err(GossipRefusal::Saturated));
        g.admit(p, k, 300, true, t).unwrap();
        assert_eq!(g.admit(p, k, 1, true, t), Err(GossipRefusal::Saturated));
        // Only the host's own saturation is free for the sender.
        assert!(!GossipRefusal::Saturated.is_peers_doing());
        for r in [GossipRefusal::Rate, GossipRefusal::Pending, GossipRefusal::Share, GossipRefusal::Global] {
            assert!(r.is_peers_doing(), "{r:?}");
        }
    }

    #[test]
    fn slow_start_until_proven() {
        let mut g = limiter(0, 1000, 10_000).with_slow_start(4, 2);
        let t = Instant::now();
        let p = PeerId::random();
        let k = BudgetKey::Peer(p);
        for _ in 0..4 {
            g.admit(p, k, 1, false, t).unwrap();
        }
        assert_eq!(g.admit(p, k, 1, false, t), Err(GossipRefusal::Rate));
        // Proven, the key's bucket fills to the full burst.
        let mut g = limiter(1000, 1000, 10_000).with_slow_start(4, 2);
        g.accepted(p, t);
        g.accepted(p, t);
        let mut n = 0;
        while g.admit(p, k, 1, false, t + Duration::from_secs(5)).is_ok() {
            n += 1;
        }
        assert_eq!(n, 1000);
    }

    #[test]
    fn identities_on_one_address_share_its_bucket() {
        let mut g = limiter(0, 1000, 10_000).with_slow_start(4, 1);
        let t = Instant::now();
        let ip = BudgetKey::Ip("8.8.4.4".parse().unwrap());
        let mut admitted = 0;
        for _ in 0..10 {
            let p = PeerId::random();
            if g.admit(p, ip, 1, false, t).is_ok() {
                admitted += 1;
            }
        }
        assert_eq!(admitted, 4);
    }

    #[test]
    fn late_rejects_decay_like_p4() {
        let mut g = limiter(10, 3, 2);
        let p = PeerId::random();
        let t = Instant::now();
        for _ in 0..3 {
            g.late_rejected(p, t);
        }
        assert_eq!(g.late_rejects(&p, t), 3.0);
        let later = g.late_rejects(&p, t + Duration::from_secs(693));
        assert!((later - 1.5).abs() < 0.01, "{later}");
    }

    #[test]
    fn ignore_load_decays() {
        let mut g = limiter(10, 3, 2);
        let p = PeerId::random();
        let t = Instant::now();
        for _ in 0..8 {
            g.ignored(p, t);
        }
        assert_eq!(g.ignore_load(&p, t), 8.0);
        assert!((g.ignore_load(&p, t + Duration::from_secs(2)) - 2.0).abs() < 1e-9);
        g.prune(t + Duration::from_secs(10));
        assert!(g.is_empty());
    }

    /// Security review H6: a request's bytes are charged as they arrive, a
    /// length announced and never sent holds one byte, and one peer's
    /// admitted bytes are bounded.
    #[test]
    fn request_bytes_are_charged_as_they_arrive() {
        let mut l = RequestLimiter::new(64, 1 << 20).with_max_peer_pending_bytes(1500).with_max_pending_bytes(4000);
        let (p, q) = (PeerId::random(), PeerId::random());
        let t = Instant::now();
        // Announcing 1,000 bytes charges one.
        l.admit_announced(p, 1, 1000, t).unwrap();
        assert_eq!((l.pending_bytes(), l.pending_bytes_of(&p)), (1, 1));
        l.charge(p, 600, t).unwrap();
        l.charge(p, 399, t).unwrap();
        assert_eq!(l.pending_bytes_of(&p), 1000);
        // The peer's bound: 1,500 admitted bytes, announced or arrived.
        assert_eq!(l.admit_announced(p, 1, 600, t), Err(Refusal::PeerPending));
        l.admit_announced(p, 1, 400, t).unwrap();
        assert_eq!(l.charge(p, 500, t), Err(Refusal::PeerPending));
        assert_eq!(l.pending_bytes_of(&p), 1001);
        // Finishing releases everything charged.
        l.finish(&p, 1000);
        l.finish(&p, 1);
        assert_eq!((l.pending_bytes(), l.pending_bytes_of(&p), l.inflight(&p)), (0, 0, 0));
        // Many stalled announcements hold almost nothing of the host's room.
        for _ in 0..60 {
            l.admit_announced(q, 1, 1000, t).unwrap();
        }
        assert_eq!(l.pending_bytes(), 60);
        l.admit_announced(p, 1, 1000, t).unwrap();
        // Bytes of a request not in flight are refused.
        assert_eq!(l.charge(PeerId::random(), 10, t), Err(Refusal::InFlight));
        assert_eq!(l.take_refusals().len(), 2);
    }

    #[test]
    fn admissions_charge_more_as_bytes_arrive() {
        let shared: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(4, 1000)));
        let p = PeerId::random();
        let t = Instant::now();
        let mut a = Admission::admit_announced(&shared, p, 1, 900, t).unwrap();
        a.charge(500, t).unwrap();
        assert_eq!(a.bytes(), 501);
        // Over the peer's rate: refused, and nothing more charged.
        assert_eq!(a.charge(600, t), Err(Refusal::Rate));
        assert_eq!(shared.lock().unwrap().pending_bytes(), 501);
        // Announcing more than the peer could send now is refused at once.
        assert_eq!(Admission::admit_announced(&shared, p, 1, 600, t).unwrap_err(), Refusal::Rate);
        drop(a);
        assert_eq!(shared.lock().unwrap().pending_bytes(), 0);
    }

    /// Security review H4: one key that floods keeps the global budget
    /// under contention, and then gets only its share; a quiet key within
    /// its share keeps getting in.
    #[test]
    fn a_quiet_key_keeps_its_share_under_contention() {
        let global = GlobalGossipLimits { unproven_per_sec: 20, unproven_burst: 1024, ..Default::default() };
        let mut g = limiter(1000, 1000, 10_000).with_global(global).with_slow_start(1000, 16);
        let t = Instant::now();
        let (a, h) = (PeerId::random(), PeerId::random());
        let (mut a_in, mut a_share, mut h_in, mut h_tries) = (0u32, 0u32, 0u32, 0u32);
        for ms in (0..60_000u64).step_by(2) {
            let now = t + Duration::from_millis(ms);
            match g.admit(a, BudgetKey::Peer(a), 100, true, now) {
                Ok(()) => {
                    a_in += 1;
                    g.validated(&a, 100);
                }
                Err(GossipRefusal::Share) => a_share += 1,
                Err(_) => {}
            }
            if ms % 1000 == 500 {
                h_tries += 1;
                if g.admit(h, BudgetKey::Peer(h), 100, true, now).is_ok() {
                    h_in += 1;
                    g.validated(&h, 100);
                }
            }
        }
        assert_eq!(h_in, h_tries, "the quiet key was refused");
        // The flooder got the burst's upper half and about the rate since.
        assert!(a_in < 512 + 20 * 60 + 100, "{a_in}");
        assert!(a_share > 25_000, "{a_share}");
    }

    /// Security review C1: control actions, and the IDs they carry, are
    /// budgeted per key.
    #[test]
    fn control_actions_are_budgeted_per_key() {
        let mut g =
            limiter(10, 3, 2).with_control(ControlLimits { per_sec: 10, burst: 5, ids_per_sec: 100, id_burst: 300 });
        let t = Instant::now();
        let (k, other) = (BudgetKey::Peer(PeerId::random()), BudgetKey::Peer(PeerId::random()));
        for _ in 0..5 {
            g.admit_control(k, 0, t).unwrap();
        }
        assert_eq!(g.admit_control(k, 0, t), Err(GossipRefusal::Rate));
        g.admit_control(k, 0, t + Duration::from_millis(100)).unwrap();
        // IDs: a burst of 300.
        g.admit_control(other, 250, t).unwrap();
        assert_eq!(g.admit_control(other, 51, t), Err(GossipRefusal::Rate));
        g.admit_control(other, 50, t).unwrap();
        // Spent budgets are kept until they refill.
        g.prune(t + Duration::from_millis(500));
        assert_eq!(g.admit_control(other, 300, t + Duration::from_millis(500)), Err(GossipRefusal::Rate));
        g.prune(t + Duration::from_secs(10));
        assert!(g.is_empty());
    }

    /// Security review M6: inbound handshakes are bounded per address.
    #[test]
    fn inbound_handshakes_are_bounded_per_address() {
        let mut b = PendingPerIp::new(2);
        let local: Multiaddr = "/ip4/192.0.2.1/tcp/4001".parse().unwrap();
        let a: Multiaddr = "/ip4/198.51.100.7/tcp/50000".parse().unwrap();
        let a2: Multiaddr = "/ip4/198.51.100.7/tcp/50001".parse().unwrap();
        let v6: Multiaddr = "/ip6/2001:db8:1:2:3:4:5:6/tcp/1".parse().unwrap();
        let v6_same_64: Multiaddr = "/ip6/2001:db8:1:2:ff:ff:ff:ff/tcp/2".parse().unwrap();
        let id = ConnectionId::new_unchecked;
        b.handle_pending_inbound_connection(id(1), &local, &a).unwrap();
        b.handle_pending_inbound_connection(id(2), &local, &a2).unwrap();
        assert!(b.handle_pending_inbound_connection(id(3), &local, &a).is_err());
        assert_eq!(b.pending_from(&a), 2);
        // An established connection frees its place.
        b.handle_established_inbound_connection(id(1), PeerId::random(), &local, &a).unwrap();
        b.handle_pending_inbound_connection(id(4), &local, &a).unwrap();
        // So does a failed one (here: denied elsewhere, or timed out).
        let error = libp2p::swarm::ListenError::Aborted;
        b.on_swarm_event(FromSwarm::ListenFailure(ListenFailure {
            local_addr: &local,
            send_back_addr: &a,
            error: &error,
            connection_id: id(2),
            peer_id: None,
        }));
        assert_eq!(b.pending_from(&a), 1);
        // IPv6 by /64; memory connections are not bounded, and onion ones
        // only by the pending slots' own bound unless one is given.
        b.handle_pending_inbound_connection(id(5), &local, &v6).unwrap();
        b.handle_pending_inbound_connection(id(6), &local, &v6_same_64).unwrap();
        assert!(b.handle_pending_inbound_connection(id(7), &local, &v6).is_err());
        for i in 10..20 {
            b.handle_pending_inbound_connection(id(i), &local, &"/memory/7".parse().unwrap()).unwrap();
        }
        assert_eq!(b.pending_from(&"/memory/7".parse().unwrap()), 0);
        let onion: Multiaddr = "/onion3/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd:6529".parse().unwrap();
        for i in 20..40 {
            b.handle_pending_inbound_connection(id(i), &onion, &onion).unwrap();
        }
    }

    /// The peer-to-peer release: at home, at most
    /// [`provisional::HOME_ONION_PENDING_INBOUND`] connections through the
    /// onion service in their handshake at once. Onion clients have no
    /// address (each arrives with the service's own), so the bound per
    /// address can't tell them apart; a flood of introductions would
    /// otherwise hold every pending slot. Addresses keep their own bound.
    #[test]
    fn handshakes_through_the_onion_service_are_bounded_together() {
        let n = provisional::HOME_ONION_PENDING_INBOUND;
        let mut b = PendingPerIp::new(2).with_onion(n);
        let onion: Multiaddr = "/onion3/vww6ybal4bd7szmgncyruucpgfkqahzddi37ktceo3ah7ngmcopnpyyd:6529".parse().unwrap();
        let ip: Multiaddr = "/ip4/198.51.100.7/tcp/50000".parse().unwrap();
        let id = ConnectionId::new_unchecked;
        for i in 0..n {
            b.handle_pending_inbound_connection(id(i), &onion, &onion).unwrap();
        }
        let e = b.handle_pending_inbound_connection(id(100), &onion, &onion).unwrap_err();
        let why = e.downcast_ref::<TooManyHandshakes>().expect("this behaviour's refusal");
        assert!(why.to_string().contains("through the onion service"), "{why}");
        assert_eq!(b.pending_from(&onion), n);
        b.handle_pending_inbound_connection(id(200), &ip, &ip).unwrap();
        // One that finishes frees its place, as one that fails does.
        b.handle_established_inbound_connection(id(0), PeerId::random(), &onion, &onion).unwrap();
        b.handle_pending_inbound_connection(id(101), &onion, &onion).unwrap();
        assert!(b.handle_pending_inbound_connection(id(102), &onion, &onion).is_err());
    }

    /// The refusals of [`connection_limits`], each from libp2p's own
    /// behaviour: the inbound cap, the per-peer limit, the handshakes.
    fn refusals() -> [libp2p::connection_limits::Exceeded; 3] {
        use libp2p::connection_limits::{Behaviour, Exceeded};
        use libp2p::core::ConnectedPoint;
        use libp2p::swarm::behaviour::ConnectionEstablished;
        let local: Multiaddr = "/ip4/192.0.2.1/tcp/4001".parse().unwrap();
        let remote: Multiaddr = "/ip4/198.51.100.7/tcp/50000".parse().unwrap();
        let point = ConnectedPoint::Listener { local_addr: local.clone(), send_back_addr: remote.clone() };
        let id = ConnectionId::new_unchecked;
        let exceeded = |r: Result<(), ConnectionDenied>| r.unwrap_err().downcast::<Exceeded>().unwrap();
        let mut b = Behaviour::new(connection_limits(3));
        let established = |b: &mut Behaviour, peer: PeerId, n: usize| {
            b.handle_established_inbound_connection(id(n), peer, &local, &remote).map(drop).unwrap();
            b.on_swarm_event(FromSwarm::ConnectionEstablished(ConnectionEstablished {
                peer_id: peer,
                connection_id: id(n),
                endpoint: &point,
                failed_addresses: &[],
                other_established: 0,
            }));
        };
        // One peer with its two connections, a third from it: per peer.
        let busy = PeerId::random();
        established(&mut b, busy, 1);
        established(&mut b, busy, 2);
        let per_peer = exceeded(b.handle_established_inbound_connection(id(3), busy, &local, &remote).map(drop));
        // A third peer fills the cap of 3; a fourth: full.
        established(&mut b, PeerId::random(), 4);
        let full =
            exceeded(b.handle_established_inbound_connection(id(5), PeerId::random(), &local, &remote).map(drop));
        // The handshakes.
        let mut b = Behaviour::new(connection_limits(3));
        for n in 0..provisional::MAX_PENDING_CONNECTIONS as usize {
            b.handle_pending_inbound_connection(id(n), &local, &remote).unwrap();
        }
        let handshakes = exceeded(b.handle_pending_inbound_connection(id(99), &local, &remote));
        [full, per_peer, handshakes]
    }

    /// The sentries' "this node is full" every few minutes at 66 of 256
    /// inbound connections: the line said "full" for any of the connection
    /// limits. Each says which it is; only the cap says full.
    #[test]
    fn an_inbound_refusal_says_which_limit() {
        let [full, per_peer, handshakes] = refusals();
        assert_eq!(InboundRefusal::of(&full), InboundRefusal::Full);
        assert_eq!(InboundRefusal::of(&per_peer), InboundRefusal::PerPeer);
        assert_eq!(InboundRefusal::of(&handshakes), InboundRefusal::Handshakes);
        let words = |e| InboundRefusal::of(e).words(e);
        assert_eq!(
            words(&full),
            "refused an inbound connection: this node is full, with 3 inbound connections; a Bootstrap raises [p2p] \
             max_inbound"
        );
        assert_eq!(
            words(&per_peer),
            "refused an inbound connection: its peer has 2 connections to this node already, the most one peer may \
             have"
        );
        assert_eq!(
            words(&handshakes),
            "refused an inbound connection: 32 other inbound connections are still in their handshake, the most at \
             once"
        );
        for e in [&per_peer, &handshakes] {
            assert!(!words(e).contains("full") && !words(e).contains("max_inbound"), "{}", words(e));
        }
        // The refusals that are not connection limits have lines of their
        // own: the dialing peer sees the same closed connection for all.
        assert!(InboundRefusal::NewIdentities.line().contains("new peers are arriving faster"));
        assert!(InboundRefusal::Blocked.line().contains("blocked for its score"));
        assert!(!InboundRefusal::NewIdentities.line().contains("full"));
    }

    /// 0.31.1: a peer let go is never dialed, by any behaviour, nor is the
    /// connection a dial under way opens to it kept; its own dials in are
    /// taken; taken back, it is dialed again. Others are never touched.
    #[test]
    fn a_peer_held_off_is_never_dialed_but_may_dial_in() {
        let mut b = HeldOff::default();
        let (held, other) = (PeerId::random(), PeerId::random());
        let addr: Multiaddr = "/memory/7".parse().unwrap();
        let id = ConnectionId::new_unchecked;
        b.hold(held);
        assert!(b.holds(&held) && !b.holds(&other));
        let e = b.handle_pending_outbound_connection(id(1), Some(held), &[], Endpoint::Dialer).unwrap_err();
        let why = e.downcast_ref::<LetGo>().map(ToString::to_string).unwrap_or_default();
        assert!(why.ends_with("was let go: this host doesn't dial it"), "{why}");
        assert!(b
            .handle_established_outbound_connection(id(2), held, &addr, Endpoint::Dialer, PortUse::Reuse)
            .is_err());
        b.handle_established_inbound_connection(id(3), held, &addr, &addr).unwrap();
        b.handle_pending_outbound_connection(id(4), Some(other), &[], Endpoint::Dialer).unwrap();
        b.handle_pending_outbound_connection(id(5), None, &[], Endpoint::Dialer).unwrap();
        b.release(&held);
        b.handle_pending_outbound_connection(id(6), Some(held), &[], Endpoint::Dialer).unwrap();
        b.handle_established_outbound_connection(id(7), held, &addr, Endpoint::Dialer, PortUse::Reuse).unwrap();
    }
}
