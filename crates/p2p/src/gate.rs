//! The gossip gate: every gossip message a peer sends passes here before
//! gossipsub sees it (P53 sections 8.2 and 8.4).
//!
//! Gossipsub keeps state for every message it receives (its duplicate cache,
//! its score deliveries, its message cache), whatever the host later makes
//! of it, and a peer identity costs nothing to make. So the gate decides
//! before gossipsub does:
//!
//! - **Limits.** A message is let in only within its sender's budget (the
//!   peer's own, or its public address's, with a slow start for unproven
//!   peers) and, if gossipsub does not hold it yet, within the global budgets
//!   of new messages and bytes and the room left for validation, including a
//!   place in the application's queue. A refused message never reaches
//!   gossipsub: no state, no duplicate cache entry, so a later honest copy is
//!   let in (P53 section 8.2, as amended). Under contention a budget key
//!   gets only its fair share of the global budgets, and every refusal but
//!   the host's own saturation is charged to the sender's ignore load
//!   (security review H4).
//! - **Control messages.** Gossipsub keeps state for control actions too (a
//!   PRUNE's backoff, for one). An action naming a topic outside this
//!   network's six, or over its key's control budget (actions, and the
//!   message IDs they carry), is dropped before gossipsub sees it and
//!   charged to the sender (security review C1).
//! - **Ignored messages come back.** The gate mirrors gossipsub's duplicate
//!   cache. A copy of a message the host ignored (judged Ignore, or past its
//!   validation deadline), which gossipsub would drop as a duplicate, is
//!   taken out before gossipsub sees it and handed to the host to validate
//!   afresh.
//! - **Identity churn.** New inbound identities (peers with no open
//!   connection) are let in at a global rate.
//!
//! The host reads what the gate let in as [`GateEvent::Message`], each with
//! the place reserved for it in the application's queue.

use std::collections::{HashMap, VecDeque};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::gossipsub::{self, MessageId, PublishError, TopicHash};
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};
use tokio::sync::mpsc::{self, OwnedPermit};

use crate::behaviour::message_id;
use crate::host::GossipMessage;
use crate::limits::{budget_key, Bucket, BudgetKey, GossipLimiter, GossipRefusal};
use crate::topics::{Topic, Topics};

/// Gossipsub with the v1 subscription whitelist.
pub(crate) type Gossipsub = gossipsub::Behaviour<gossipsub::IdentityTransform, gossipsub::WhitelistSubscriptionFilter>;

/// What gossipsub's connection handlers report (an RPC received, among
/// others).
type GossipHandlerEvent = THandlerOutEvent<Gossipsub>;

/// A message ID as the gate keys it.
pub(crate) type Key = [u8; 20];

pub(crate) fn key_of(id: &MessageId) -> Key {
    let mut k = [0u8; 20];
    let n = id.0.len().min(20);
    k[..n].copy_from_slice(&id.0[..n]);
    k
}

/// A place in the application's message queue.
pub(crate) type Place = OwnedPermit<GossipMessage>;

/// A message the gate let in for validation.
#[derive(Debug)]
pub(crate) struct Admitted {
    /// The peer that sent this copy.
    pub(crate) source: PeerId,
    pub(crate) id: MessageId,
    pub(crate) topic: Topic,
    pub(crate) data: Vec<u8>,
    /// The place reserved for it in the application's queue, if any.
    pub(crate) place: Option<Place>,
    /// Who was charged for its wait (peer and bytes): release with
    /// [`GossipGate::validated`].
    pub(crate) charge: Option<(PeerId, usize)>,
    /// When the first copy arrived.
    pub(crate) received: Instant,
    /// A later copy of a message the host ignored, which gossipsub never saw:
    /// its verdict is the host's alone.
    pub(crate) readmitted: bool,
}

/// What the gate reports.
#[derive(Debug)]
pub(crate) enum GateEvent {
    /// A gossipsub event other than a message.
    Gossipsub(gossipsub::Event),
    /// A message to validate.
    Message(Admitted),
    /// Messages (and control actions) of `peer` refused before gossipsub saw
    /// them since the last such event: `rate_limited` charged to it (counted
    /// in its ignore load), `dropped` not. One event per peer at a time,
    /// however many RPCs.
    Refused {
        /// The peer.
        peer: PeerId,
        /// Over its rate, its validation share, its share of the global
        /// budgets or the global budgets, or its control budget; or naming
        /// a topic outside this network's six.
        rate_limited: u64,
        /// The host saturated.
        dropped: u64,
    },
}

/// What gossipsub holds for an ID, as far as the gate knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    /// In its duplicate cache: a copy is a duplicate to it.
    Held,
    /// Held, but the host ignored it: a copy is validated afresh.
    Ignored,
    /// Held, ignored, and a later copy is being validated.
    Revalidating,
}

/// A mirror of gossipsub's duplicate cache: an ID enters when the gate lets
/// a new message in (or the host publishes one) and leaves after the same
/// time, slightly before gossipsub forgets it. The chain's gossip keeps one
/// of its own ([`crate::chain`]).
pub(crate) struct SeenIds {
    map: HashMap<Key, (Instant, Seen)>,
    order: VecDeque<(Instant, Key)>,
    ttl: Duration,
}

impl SeenIds {
    /// A mirror of a duplicate cache that keeps IDs `duplicate_cache_time`.
    pub(crate) fn new(duplicate_cache_time: Duration) -> Self {
        Self { map: HashMap::new(), order: VecDeque::new(), ttl: duration_minus_margin(duplicate_cache_time) }
    }

    pub(crate) fn purge(&mut self, now: Instant) {
        while let Some((expires, key)) = self.order.front().copied() {
            if expires > now {
                break;
            }
            self.order.pop_front();
            if self.map.get(&key).is_some_and(|(e, _)| *e == expires) {
                self.map.remove(&key);
            }
        }
    }

    pub(crate) fn get(&mut self, key: &Key, now: Instant) -> Option<Seen> {
        self.purge(now);
        self.map.get(key).map(|(_, s)| *s)
    }

    pub(crate) fn insert(&mut self, key: Key, now: Instant) {
        let expires = now + self.ttl;
        self.map.insert(key, (expires, Seen::Held));
        self.order.push_back((expires, key));
    }

    pub(crate) fn set(&mut self, key: &Key, state: Seen) {
        if let Some((_, s)) = self.map.get_mut(key) {
            *s = state;
        }
    }

    pub(crate) fn expires(&self, key: &Key) -> Option<Instant> {
        self.map.get(key).map(|(e, _)| *e)
    }
}

struct Reservation {
    source: PeerId,
    place: Place,
    bytes: usize,
    received: Instant,
}

/// Global limits on new inbound identities.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NewPeerLimits {
    /// New identities per second.
    pub(crate) per_sec: u32,
    /// Their burst.
    pub(crate) burst: u32,
}

/// Gossipsub behind the gate (see the module documentation).
pub(crate) struct GossipGate {
    inner: Gossipsub,
    topics: Topics,
    limits: GossipLimiter,
    seen: SeenIds,
    reservations: HashMap<Key, Reservation>,
    events: VecDeque<GateEvent>,
    /// Refusals not yet reported, per peer; each peer here has one
    /// [`GateEvent::Refused`] queued, which collects them when emitted.
    refusals: HashMap<PeerId, (u64, u64)>,
    places: mpsc::Sender<GossipMessage>,
    new_peers: Bucket,
    new_peer_limits: NewPeerLimits,
}

impl GossipGate {
    pub(crate) fn new(
        inner: Gossipsub,
        topics: Topics,
        limits: GossipLimiter,
        duplicate_cache_time: Duration,
        places: mpsc::Sender<GossipMessage>,
        new_peer_limits: NewPeerLimits,
    ) -> Self {
        Self {
            inner,
            topics,
            limits,
            seen: SeenIds::new(duplicate_cache_time),
            reservations: HashMap::new(),
            events: VecDeque::new(),
            refusals: HashMap::new(),
            places,
            new_peers: Bucket::full(f64::from(new_peer_limits.burst), Instant::now()),
            new_peer_limits,
        }
    }

    /// Gossipsub itself.
    pub(crate) fn gossipsub(&self) -> &Gossipsub {
        &self.inner
    }

    /// Gossipsub itself, to report verdicts and scores.
    pub(crate) fn gossipsub_mut(&mut self) -> &mut Gossipsub {
        &mut self.inner
    }

    /// The gossip limits (ignore loads, proven peers).
    pub(crate) fn limits(&mut self) -> &mut GossipLimiter {
        &mut self.limits
    }

    /// Publish through gossipsub, and remember the ID it now holds.
    pub(crate) fn publish(&mut self, topic: TopicHash, data: Vec<u8>) -> Result<MessageId, PublishError> {
        let id = self.inner.publish(topic, data)?;
        self.seen.insert(key_of(&id), Instant::now());
        Ok(id)
    }

    /// When gossipsub forgets `id`, as far as the gate knows; `None` if it
    /// already has.
    pub(crate) fn forgets_at(&mut self, id: &MessageId, now: Instant) -> Option<Instant> {
        self.seen.purge(now);
        self.seen.expires(&key_of(id)).map(|e| e + SEEN_MARGIN)
    }

    /// The host ignored `id`: a later copy, which gossipsub would drop as a
    /// duplicate, is validated afresh.
    pub(crate) fn mark_ignored(&mut self, id: &MessageId) {
        self.seen.set(&key_of(id), Seen::Ignored);
    }

    /// The host accepted or rejected `id` for good.
    pub(crate) fn mark_settled(&mut self, id: &MessageId) {
        self.seen.set(&key_of(id), Seen::Held);
    }

    /// A message charged to `charge` no longer waits for validation.
    pub(crate) fn validated(&mut self, charge: Option<(PeerId, usize)>) {
        if let Some((peer, bytes)) = charge {
            self.limits.validated(&peer, bytes);
        }
    }

    /// Let in a message gossipsub delivered without a reservation (the
    /// mirror was behind gossipsub's cache): charge it and reserve its place,
    /// or refuse it.
    pub(crate) fn admit_unreserved(
        &mut self,
        source: PeerId,
        bytes: usize,
        now: Instant,
    ) -> Result<(Place, (PeerId, usize)), GossipRefusal> {
        let key = self.budget_key(source);
        self.admit_new(source, key, bytes, now)
    }

    fn budget_key(&self, peer: PeerId) -> BudgetKey {
        self.limits.key_of(&peer).unwrap_or(BudgetKey::Peer(peer))
    }

    /// Charge a new message and reserve its place in the application's
    /// queue.
    fn admit_new(
        &mut self,
        peer: PeerId,
        key: BudgetKey,
        bytes: usize,
        now: Instant,
    ) -> Result<(Place, (PeerId, usize)), GossipRefusal> {
        self.limits.admit(peer, key, bytes, true, now)?;
        match self.places.clone().try_reserve_owned() {
            Ok(place) => Ok((place, (peer, bytes))),
            Err(_) => {
                self.limits.validated(&peer, bytes);
                Err(GossipRefusal::Saturated)
            }
        }
    }

    /// Decide on one message of an RPC from `peer`: `Some` passes it on to
    /// gossipsub.
    fn screen(
        &mut self,
        peer: PeerId,
        key: BudgetKey,
        m: gossipsub::RawMessage,
        now: Instant,
        refused: &mut (u64, u64),
    ) -> Option<gossipsub::RawMessage> {
        let mut refuse = |limits: &mut GossipLimiter, r: GossipRefusal| {
            if r.is_peers_doing() {
                limits.ignored(peer, now);
                refused.0 += 1;
            } else {
                refused.1 += 1;
            }
        };
        let Some(topic) = self.topics.topic_of(&m.topic) else {
            // Gossipsub would keep state for a topic no one here subscribed
            // to: the peer's doing.
            refuse(&mut self.limits, GossipRefusal::Rate);
            return None;
        };
        let id = message_id(m.topic.as_str(), &m.data);
        let k = key_of(&id);
        let bytes = m.data.len();
        match self.seen.get(&k, now) {
            Some(Seen::Held) => match self.limits.admit(peer, key, bytes, false, now) {
                // A duplicate to gossipsub, which counts it.
                Ok(()) => Some(m),
                Err(r) => {
                    refuse(&mut self.limits, r);
                    None
                }
            },
            Some(Seen::Revalidating) => {
                // A copy of one being validated afresh: same bytes.
                if let Err(r) = self.limits.admit(peer, key, bytes, false, now) {
                    refuse(&mut self.limits, r);
                }
                None
            }
            Some(Seen::Ignored) => {
                match self.admit_new(peer, key, bytes, now) {
                    Ok((place, charge)) => {
                        self.seen.set(&k, Seen::Revalidating);
                        self.events.push_back(GateEvent::Message(Admitted {
                            source: peer,
                            id,
                            topic,
                            data: m.data,
                            place: Some(place),
                            charge: Some(charge),
                            received: now,
                            readmitted: true,
                        }));
                    }
                    Err(r) => refuse(&mut self.limits, r),
                }
                None
            }
            None => match self.admit_new(peer, key, bytes, now) {
                Ok((place, _)) => {
                    self.seen.insert(k, now);
                    self.reservations.insert(k, Reservation { source: peer, place, bytes, received: now });
                    Some(m)
                }
                Err(r) => {
                    refuse(&mut self.limits, r);
                    None
                }
            },
        }
    }

    /// Decide on one control action of an RPC from `peer`: `true` passes it
    /// on to gossipsub. An action naming a topic outside this network's six,
    /// or over the key's control budget, is dropped and charged to the peer
    /// (security review C1: gossipsub 0.50 kept a PRUNE's backoff for any
    /// topic named, for up to an hour).
    fn screen_control(
        &mut self,
        peer: PeerId,
        key: BudgetKey,
        c: &gossipsub::ControlAction,
        now: Instant,
        refused: &mut (u64, u64),
    ) -> bool {
        let known = c.topic().is_none_or(|t| self.topics.topic_of(t).is_some());
        if known && self.limits.admit_control(key, c.len(), now).is_ok() {
            return true;
        }
        self.limits.ignored(peer, now);
        refused.0 += 1;
        false
    }

    /// A message event from gossipsub: claim its reservation.
    fn claim(&mut self, source: PeerId, id: MessageId, message: gossipsub::Message) -> GateEvent {
        let Some(topic) = self.topics.topic_of(&message.topic) else {
            return GateEvent::Gossipsub(gossipsub::Event::Message {
                propagation_source: source,
                message_id: id,
                message,
            });
        };
        let (place, charge, received) = match self.reservations.remove(&key_of(&id)) {
            Some(r) => (Some(r.place), Some((r.source, r.bytes)), r.received),
            None => (None, None, Instant::now()),
        };
        GateEvent::Message(Admitted {
            source,
            id,
            topic,
            data: message.data,
            place,
            charge,
            received,
            readmitted: false,
        })
    }

    /// Release reservations gossipsub did not turn into messages
    /// (duplicates after all, a graylisted sender, an invalid message).
    fn release_unclaimed(&mut self) {
        for (_, r) in self.reservations.drain() {
            self.limits.validated(&r.source, r.bytes);
        }
    }
}

/// The gate forgets an ID this much before gossipsub does, so it never
/// takes a copy for a duplicate that gossipsub would let in.
pub(crate) const SEEN_MARGIN: Duration = Duration::from_millis(500);

fn duration_minus_margin(d: Duration) -> Duration {
    d.saturating_sub(SEEN_MARGIN)
}

impl NetworkBehaviour for GossipGate {
    type ConnectionHandler = <Gossipsub as NetworkBehaviour>::ConnectionHandler;
    type ToSwarm = GateEvent;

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
        if !self.limits.is_connected(&peer) {
            let l = self.new_peer_limits;
            if !self.new_peers.take(f64::from(l.per_sec), f64::from(l.burst), 1.0, Instant::now()) {
                return Err(ConnectionDenied::new(NewPeerRateExceeded));
            }
        }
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
            // The limiter keeps the connected peers and their budget keys:
            // at its bound, the state of those not connected goes first.
            FromSwarm::ConnectionEstablished(e) => {
                let key = budget_key(e.peer_id, e.endpoint.get_remote_address());
                self.limits.connected(e.peer_id, key);
            }
            FromSwarm::ConnectionClosed(e) if e.remaining_established == 0 => {
                self.limits.disconnected(&e.peer_id);
            }
            _ => {}
        }
        self.inner.on_swarm_event(event)
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, id: ConnectionId, event: THandlerOutEvent<Self>) {
        let event = match event {
            GossipHandlerEvent::Message { mut rpc, invalid_messages } => {
                let now = Instant::now();
                let key = self.budget_key(peer);
                let mut refused = (0, 0);
                for m in std::mem::take(&mut rpc.messages) {
                    if let Some(m) = self.screen(peer, key, m, now, &mut refused) {
                        rpc.messages.push(m);
                    }
                }
                let mut controls = std::mem::take(&mut rpc.control_msgs);
                controls.retain(|c| self.screen_control(peer, key, c, now, &mut refused));
                rpc.control_msgs = controls;
                if refused != (0, 0) {
                    let r = self.refusals.entry(peer).or_insert_with(|| {
                        self.events.push_back(GateEvent::Refused { peer, rate_limited: 0, dropped: 0 });
                        (0, 0)
                    });
                    r.0 += refused.0;
                    r.1 += refused.1;
                }
                GossipHandlerEvent::Message { rpc, invalid_messages }
            }
            other => other,
        };
        self.inner.on_connection_handler_event(peer, id, event)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        if let Some(mut e) = self.events.pop_front() {
            if let GateEvent::Refused { peer, rate_limited, dropped } = &mut e {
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
                other => GateEvent::Gossipsub(other),
            })),
            Poll::Pending => {
                // Gossipsub has emitted every message it was handed: what is
                // left unclaimed it did not deliver.
                self.release_unclaimed();
                Poll::Pending
            }
        }
    }
}

/// Inbound connections from new identities are over their global rate.
#[derive(Debug)]
pub(crate) struct NewPeerRateExceeded;

impl std::fmt::Display for NewPeerRateExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("too many new peers: connections from new identities are over their rate")
    }
}

impl std::error::Error for NewPeerRateExceeded {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mirror_forgets_before_gossipsub() {
        let ttl = Duration::from_secs(120);
        let mut seen = SeenIds { map: HashMap::new(), order: VecDeque::new(), ttl: duration_minus_margin(ttl) };
        let t = Instant::now();
        let k = [7u8; 20];
        seen.insert(k, t);
        assert_eq!(seen.get(&k, t + Duration::from_secs(100)), Some(Seen::Held));
        seen.set(&k, Seen::Ignored);
        assert_eq!(seen.get(&k, t + Duration::from_secs(119)), Some(Seen::Ignored));
        // Gone before gossipsub's 120 s are up.
        assert_eq!(seen.get(&k, t + ttl - Duration::from_millis(100)), None);
        assert!(seen.map.is_empty() && seen.order.is_empty());
        // Re-inserting renews it; the stale order entry does not remove it.
        seen.insert(k, t);
        seen.insert(k, t + Duration::from_secs(60));
        assert_eq!(seen.get(&k, t + Duration::from_secs(150)), Some(Seen::Held));
        assert_eq!(seen.get(&k, t + Duration::from_secs(200)), None);
    }

    #[test]
    fn keys_are_the_twenty_id_bytes() {
        let id = message_id("/6529/validator/1/305a60a8/votes", b"vote");
        assert_eq!(key_of(&id).as_slice(), id.0.as_slice());
    }
}
