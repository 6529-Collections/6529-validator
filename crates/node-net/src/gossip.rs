//! Inbound gossip (`docs/node/ARCHITECTURE.md` section 2.5): the p2p host
//! hands every message to [`GossipValidator`] on its validation threads.
//!
//! 1. `proofs`: ignored, unread (0.1 wires no T proof verifier, section 10).
//!    `releases`: not a protocol object; the release check judges it
//!    ([`ReleaseFeed::offer`]: a newer list signed by 6529 is accepted and
//!    forwarded, the list already held ignored, anything else rejected)
//!    and the node never sees it. Without a release check it is ignored.
//! 2. The bytes must decode as one protocol object
//!    (`protocol::messages::Message::decode`): otherwise Reject.
//! 3. The object must travel on its own topic (a vote on `votes`, a
//!    CycleReport or CompareReport on `reports`; a Roster on none):
//!    otherwise Reject.
//! 4. P53 §8.2's forwarding limits, which only the network sees whole
//!    ([`ForwardLimits`]): a certificate at most once per relaying peer per
//!    cycle per 15 protocol minutes, at most four grants per account per
//!    cycle, the first CycleReport and CompareReport per key per cycle, the
//!    first evidence per key and cycle. Past them: Ignore, before the node
//!    spends a signature check on it.
//! 5. The node's [`InboundValidator`] judges it against its view, with the
//!    receipt time in protocol time. A limit's place is taken before the
//!    node judges and given back unless it accepts.
//!
//! An accepted message is kept with its receipt time until the host
//! delivers it ([`GossipValidator::take_accepted`]), so the node applies it
//! with the time it judged it at.

use crate::{peer_ref, topic_kind, topic_of};
use node_api::ports::{InboundValidator, ReleaseFeed, TopicKind, Verdict};
use node_api::Clock;
use p2p::topics::Topics;
use p2p::{MessageValidator, PeerId, Topic, Validation};
use protocol::messages::{DelegateGrant, Grant, Message};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

/// Accepted messages kept for delivery, at most. Past it the oldest is
/// dropped; its delivery then decodes again and takes the delivery time.
pub const ACCEPTED_KEPT: usize = 16_384;

/// The p2p host's [`MessageValidator`] over the node's [`InboundValidator`].
#[derive(Clone)]
pub struct GossipValidator {
    inner: Arc<dyn InboundValidator>,
    clock: Arc<dyn Clock>,
    topics: Topics,
    accepted: Arc<Mutex<Accepted>>,
    limits: Arc<Mutex<ForwardLimits>>,
    releases: Option<Arc<dyn ReleaseFeed>>,
    /// What either of a home's two hosts accepted and delivered: they share
    /// this validator (its clones share the map).
    seen: Arc<Mutex<Seen>>,
    /// A home's onion host's handle ([`GossipValidator::for_onion_host`]):
    /// the node is given its relaying peers as [`ONION_HOST_FROM`] names.
    onion_host: bool,
    /// How long a message one host accepted is accepted on the other
    /// without the node: [`p2p::provisional::VERDICT_TIME`], a test's own.
    verdict_time: std::time::Duration,
}

/// How a message the onion host relayed names its relaying peer to the
/// node: `onion-host:<peer id>`, which is no peer ID, so the node can never
/// ask that peer anything, and acts on nothing it relayed alone
/// ([`node_api::ports::PeerRef::via_onion_host`]). A peer connected to both
/// of a home's hosts would otherwise see the session host ask it for what
/// it relayed to the onion host, and know the two belong together.
pub use node_api::ports::ONION_HOST_FROM;

/// Messages accepted and delivered, by message ID, for a home's two hosts
/// (the peer-to-peer release): the session host and the onion host both
/// receive most messages. A copy one host receives after the other accepted
/// it is accepted again without asking the node (whose own records would
/// call it a duplicate and ignore it, and the second host would then not
/// forward it), within the second host's own forwarding limits; and the
/// node is given each message once
/// ([`GossipValidator::deliver_once`]).
#[derive(Default)]
struct Seen {
    /// Accepted, with when: accepted again on the other host for
    /// [`p2p::provisional::VERDICT_TIME`], the time a host keeps its own
    /// verdict (wall time, as the host keeps it).
    accepted: Bounded<Vec<u8>, std::time::Instant>,
    /// Given to the node already.
    delivered: Bounded<Vec<u8>, ()>,
}

#[derive(Default)]
struct Accepted {
    map: HashMap<Vec<u8>, (Message, u64)>,
    order: VecDeque<Vec<u8>>,
}

impl GossipValidator {
    /// A validator for the network `network_id`.
    pub fn new(inner: Arc<dyn InboundValidator>, clock: Arc<dyn Clock>, network_id: &[u8; 32]) -> Self {
        GossipValidator {
            inner,
            clock,
            topics: Topics::new(network_id),
            accepted: Arc::default(),
            limits: Arc::default(),
            releases: None,
            seen: Arc::default(),
            onion_host: false,
            verdict_time: p2p::provisional::VERDICT_TIME,
        }
    }

    /// Signed release lists on `releases` go to `feed`.
    pub fn with_releases(mut self, feed: Option<Arc<dyn ReleaseFeed>>) -> Self {
        self.releases = feed;
        self
    }

    /// The handle of a home's onion host. It shares with this one what was
    /// accepted and delivered (so the node is given a message once and both
    /// hosts forward it), but not the forwarding limits, so a peer can't
    /// learn whether the two hosts belong together by spending a limit on
    /// one and watching the other. Its relaying peers reach the node as
    /// [`ONION_HOST_FROM`] names, which the node can't ask.
    pub fn for_onion_host(&self) -> Self {
        GossipValidator { limits: Arc::default(), onion_host: true, ..self.clone() }
    }

    /// How the node is told who relayed a message from `peer`.
    pub fn from_ref(&self, peer: &PeerId) -> node_api::ports::PeerRef {
        if self.onion_host {
            node_api::ports::PeerRef(format!("{ONION_HOST_FROM}{peer}"))
        } else {
            peer_ref(peer)
        }
    }

    /// A message this node published itself on `topic`: accepted and
    /// delivered as far as the hosts sharing this validator go. When a copy
    /// comes back to the onion host from the network, it is forwarded like
    /// any other, without asking the node (which holds it, and would call it
    /// a duplicate). Without this the onion host would relay every message
    /// but the home's own, and its peers would learn which keys run here.
    pub fn own(&self, topic: Topic, data: &[u8]) {
        let id = self.topics.message_id(topic, data).0;
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.accepted.set(id.clone(), std::time::Instant::now());
        seen.delivered.set(id, ());
    }

    /// The verdict on `data` received on `topic` from `from`, and for an
    /// accepted message the decoded object and its receipt time.
    pub fn judge(&self, topic: Topic, from: &PeerId, data: &[u8]) -> (Verdict, Option<(Message, u64)>) {
        let kind = topic_kind(topic);
        if kind == TopicKind::Proofs {
            return (Verdict::Ignore, None);
        }
        if kind == TopicKind::Releases {
            let verdict = self.releases.as_ref().map_or(Verdict::Ignore, |r| r.offer(data, &self.from_ref(from)));
            return (verdict, None);
        }
        let Ok(message) = Message::decode(data) else {
            return (Verdict::Reject, None);
        };
        if topic_of(&message) != Some(kind) {
            return (Verdict::Reject, None);
        }
        let receipt = self.clock.now();
        let Some(slot) = self.limits.lock().unwrap_or_else(|e| e.into_inner()).reserve(&message, from, receipt) else {
            return (Verdict::Ignore, None);
        };
        match self.inner.validate(kind, &message, &self.from_ref(from), receipt) {
            Verdict::Accept => (Verdict::Accept, Some((message, receipt))),
            v => {
                self.limits.lock().unwrap_or_else(|e| e.into_inner()).release(slot);
                (v, None)
            }
        }
    }

    /// The object and receipt time of an accepted message, once (by the
    /// message ID the host gave it).
    pub fn take_accepted(&self, id: &p2p::MessageId) -> Option<(Message, u64)> {
        let mut a = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
        a.map.remove(&id.0)
    }

    /// The object and receipt time of a delivered message: as judged, or,
    /// if no longer kept, decoded again with the time now.
    pub fn delivered(&self, m: &p2p::GossipMessage) -> Option<(Message, u64)> {
        self.take_accepted(&m.id).or_else(|| Message::decode(&m.data).ok().map(|msg| (msg, self.clock.now())))
    }

    /// [`GossipValidator::delivered`], once per message ID across the hosts
    /// that share this validator: `None` for a message the node was given
    /// already, by this host or the other.
    pub fn deliver_once(&self, m: &p2p::GossipMessage) -> Option<(Message, u64)> {
        {
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            if seen.delivered.get(&m.id.0).is_some() {
                // Taken out of the kept verdicts too: nothing will read it.
                drop(seen);
                self.take_accepted(&m.id);
                return None;
            }
            seen.delivered.set(m.id.0.clone(), ());
        }
        self.delivered(m)
    }

    /// Whether the message with `id` was accepted, by either host, within
    /// [`p2p::provisional::VERDICT_TIME`].
    fn accepted_lately(&self, id: &[u8]) -> bool {
        let seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        seen.accepted.get(&id.to_vec()).is_some_and(|at| at.elapsed() <= self.verdict_time)
    }

    /// Takes a place under this host's forwarding limits for `data`, relayed
    /// by `from`, without asking the node: whether there was one. A release
    /// list is under no limit of these.
    fn spend_limits(&self, topic: Topic, from: &PeerId, data: &[u8]) -> bool {
        if topic_kind(topic) == TopicKind::Releases {
            return true;
        }
        let Ok(message) = Message::decode(data) else { return true };
        self.limits.lock().unwrap_or_else(|e| e.into_inner()).reserve(&message, from, self.clock.now()).is_some()
    }

    fn mark_accepted(&self, id: Vec<u8>) {
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).accepted.set(id, std::time::Instant::now());
    }

    fn keep(&self, id: Vec<u8>, entry: (Message, u64)) {
        let mut a = self.accepted.lock().unwrap_or_else(|e| e.into_inner());
        if a.map.insert(id.clone(), entry).is_none() {
            a.order.push_back(id);
        }
        while a.map.len() > ACCEPTED_KEPT || a.order.len() > 2 * ACCEPTED_KEPT {
            let Some(old) = a.order.pop_front() else { break };
            a.map.remove(&old);
        }
    }
}

/// Keys each limit remembers, at most; past it the oldest is forgotten.
pub const LIMIT_KEYS: usize = 65_536;
/// A relaying peer's certificates of one cycle: one per this many protocol
/// seconds (P53 §8.2).
pub const CERT_INTERVAL_SECS: u64 = 15 * 60;
/// Grants of one account per cycle (P53 §8.2 [E]).
pub const GRANTS_PER_ACCOUNT_PER_CYCLE: u32 = 4;

/// A map that forgets its oldest keys past [`LIMIT_KEYS`].
struct Bounded<K, V> {
    map: HashMap<K, V>,
    order: VecDeque<K>,
}

impl<K, V> Default for Bounded<K, V> {
    fn default() -> Self {
        Bounded { map: HashMap::new(), order: VecDeque::new() }
    }
}

impl<K: Hash + Eq + Clone, V> Bounded<K, V> {
    fn get(&self, k: &K) -> Option<&V> {
        self.map.get(k)
    }

    fn set(&mut self, k: K, v: V) {
        if self.map.insert(k.clone(), v).is_none() {
            self.order.push_back(k);
        }
        while self.map.len() > LIMIT_KEYS || self.order.len() > 2 * LIMIT_KEYS {
            let Some(old) = self.order.pop_front() else { break };
            self.map.remove(&old);
        }
    }

    fn remove(&mut self, k: &K) {
        self.map.remove(k);
    }
}

/// P53 §8.2's forwarding limits, by relaying peer, account and key.
#[derive(Default)]
pub struct ForwardLimits {
    certs: Bounded<(PeerId, u32), u64>,
    grants: Bounded<(keys::Address, u64), u32>,
    reports: Bounded<(u8, [u8; 32], u32), ()>,
    evidence: Bounded<([u8; 32], u32), ()>,
}

/// A place a message took under a limit, given back unless the node
/// accepts it.
pub enum Slot {
    /// No limit applies.
    Free,
    /// A certificate's turn, and the turn before it.
    Cert((PeerId, u32), Option<u64>),
    /// One of an account's grants of the cycle.
    Grant((keys::Address, u64)),
    /// The first report of its kind for a key and cycle.
    Report((u8, [u8; 32], u32)),
    /// The first evidence for a key and cycle.
    Evidence(([u8; 32], u32)),
}

impl ForwardLimits {
    /// Takes `message`'s place, relayed by `from` at protocol time `now`;
    /// `None` when the limit is reached.
    pub fn reserve(&mut self, message: &Message, from: &PeerId, now: u64) -> Option<Slot> {
        Some(match message {
            Message::Certificate(c) => {
                let key = (*from, c.cycle_day);
                let prev = self.certs.get(&key).copied();
                if prev.is_some_and(|t| now < t.saturating_add(CERT_INTERVAL_SECS)) {
                    return None;
                }
                self.certs.set(key, now);
                Slot::Cert(key, prev)
            }
            // A delegate's grant is its wallet's (P53 §5.2): it takes a
            // place in the account's limit, given back when it is ignored.
            Message::Grant(Grant { account, .. })
            | Message::DelegateGrant(DelegateGrant { grant: Grant { account, .. }, .. }) => {
                let key = (*account, now / 86_400);
                let n = self.grants.get(&key).copied().unwrap_or(0);
                if n >= GRANTS_PER_ACCOUNT_PER_CYCLE {
                    return None;
                }
                self.grants.set(key, n + 1);
                Slot::Grant(key)
            }
            Message::CycleReport(r) => self.first_report(1, r.key_id, r.cycle_day)?,
            Message::CompareReport(r) => self.first_report(2, r.key_id, r.cycle_day)?,
            Message::Evidence(e) => {
                let key = (e.a.key_id, e.a.cycle_day);
                if self.evidence.get(&key).is_some() {
                    return None;
                }
                self.evidence.set(key, ());
                Slot::Evidence(key)
            }
            _ => Slot::Free,
        })
    }

    fn first_report(&mut self, kind: u8, key_id: [u8; 32], day: u32) -> Option<Slot> {
        let key = (kind, key_id, day);
        if self.reports.get(&key).is_some() {
            return None;
        }
        self.reports.set(key, ());
        Some(Slot::Report(key))
    }

    /// Gives a place back: the node did not accept the message.
    pub fn release(&mut self, slot: Slot) {
        match slot {
            Slot::Free => {}
            Slot::Cert(key, Some(t)) => self.certs.set(key, t),
            Slot::Cert(key, None) => self.certs.remove(&key),
            Slot::Grant(key) => {
                let n = self.grants.get(&key).copied().unwrap_or(1);
                self.grants.set(key, n.saturating_sub(1));
            }
            Slot::Report(key) => self.reports.remove(&key),
            Slot::Evidence(key) => self.evidence.remove(&key),
        }
    }
}

impl MessageValidator for GossipValidator {
    fn validate(&self, topic: Topic, propagation_source: &PeerId, data: &[u8]) -> Validation {
        let id = self.topics.message_id(topic, data).0;
        // Accepted on the other host already (or the home's own): forwarded
        // here too without asking the node, and not delivered again. It
        // still spends this host's own forwarding limits, as any message
        // judged here would, and past one it is ignored: otherwise the home's
        // own message, accepted where another key's is not, would show a
        // peer which keys run here.
        if self.accepted_lately(&id) {
            return if self.spend_limits(topic, propagation_source, data) {
                Validation::Accept
            } else {
                Validation::Ignore
            };
        }
        match self.judge(topic, propagation_source, data) {
            (Verdict::Accept, Some(entry)) => {
                self.keep(id.clone(), entry);
                self.mark_accepted(id);
                Validation::Accept
            }
            (Verdict::Accept, None) => {
                self.mark_accepted(id);
                Validation::Accept
            }
            (Verdict::Ignore, _) => Validation::Ignore,
            (Verdict::Reject, _) => Validation::Reject,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::ports::PeerRef;
    use node_api::ManualClock;
    use protocol::ce::TopLevel;

    struct Fixed(Verdict, Mutex<Vec<(TopicKind, u64)>>);

    impl InboundValidator for Fixed {
        fn validate(&self, topic: TopicKind, _m: &Message, _from: &PeerRef, receipt_unix: u64) -> Verdict {
            self.1.lock().unwrap().push((topic, receipt_unix));
            self.0
        }
    }

    fn vote() -> Vec<u8> {
        let sk = keys::bls::SecretKey::from_ikm(&[1; 32]).unwrap();
        protocol::messages::Vote {
            cycle_day: 20_745,
            cycle_root: [3; 32],
            source_class: keys::digests::SourceClass::Verified,
            key_id: sk.public_key().key_id(),
            grant_hash: [4; 32],
            signature: sk.sign_report(&[0; 32], 1, keys::digests::ReportKind::Cycle, &[0; 32]),
        }
        .encode()
        .unwrap()
    }

    /// The release check's stand-in: a fixed verdict, and what it was shown.
    struct Feed(Verdict, Mutex<Vec<(Vec<u8>, String)>>);

    impl ReleaseFeed for Feed {
        fn offer(&self, envelope: &[u8], from: &PeerRef) -> Verdict {
            self.1.lock().unwrap().push((envelope.to_vec(), from.0.clone()));
            self.0
        }
    }

    /// `releases` goes to the release check, never to the node; without
    /// one it is ignored, and a protocol object on it is not shown to the
    /// node either.
    #[test]
    fn release_lists_go_to_the_release_check_only() {
        let peer = PeerId::random();
        let (g, inner) = validator(Verdict::Accept);
        assert_eq!(g.validate(Topic::Releases, &peer, b"6529RLS1 list"), Validation::Ignore);
        for v in [Verdict::Accept, Verdict::Ignore, Verdict::Reject] {
            let feed = Arc::new(Feed(v, Mutex::default()));
            // A validator of its own: clones share what was accepted (a
            // home's two hosts), and the first feed accepts this list.
            let (g, _) = validator(Verdict::Accept);
            let g = g.with_releases(Some(feed.clone()));
            let expect = match v {
                Verdict::Accept => Validation::Accept,
                Verdict::Ignore => Validation::Ignore,
                Verdict::Reject => Validation::Reject,
            };
            assert_eq!(g.validate(Topic::Releases, &peer, b"6529RLS1 list"), expect);
            assert_eq!(g.validate(Topic::Releases, &peer, &vote()), expect);
            let seen = feed.1.lock().unwrap();
            assert_eq!(seen[0], (b"6529RLS1 list".to_vec(), peer.to_base58()));
            assert_eq!(seen.len(), 2);
        }
        assert!(inner.1.lock().unwrap().is_empty(), "the node saw nothing");
        // Nothing is kept for delivery.
        assert!(g.accepted.lock().unwrap().map.is_empty());
    }

    fn validator(v: Verdict) -> (GossipValidator, Arc<Fixed>) {
        let inner = Arc::new(Fixed(v, Mutex::default()));
        let clock = Arc::new(ManualClock::at(20_745 * 86_400 + 60));
        (GossipValidator::new(inner.clone(), clock, &[7; 32]), inner)
    }

    #[test]
    fn the_node_judges_objects_on_their_own_topic_only() {
        let peer = PeerId::random();
        let (g, inner) = validator(Verdict::Accept);
        assert_eq!(g.validate(Topic::Votes, &peer, &vote()), Validation::Accept);
        assert_eq!(inner.1.lock().unwrap().as_slice(), &[(TopicKind::Votes, 20_745 * 86_400 + 60)]);
        // A vote on another topic, garbage, a proof: not shown to the node.
        assert_eq!(g.validate(Topic::Certs, &peer, &vote()), Validation::Reject);
        assert_eq!(g.validate(Topic::Votes, &peer, &[0x53, 0x01, 0, 1, 9]), Validation::Reject);
        assert_eq!(g.validate(Topic::Proofs, &peer, &vote()), Validation::Ignore);
        assert_eq!(g.validate(Topic::Proofs, &peer, b"junk"), Validation::Ignore);
        assert_eq!(inner.1.lock().unwrap().len(), 1);
        let (g, _) = validator(Verdict::Ignore);
        assert_eq!(g.validate(Topic::Votes, &peer, &vote()), Validation::Ignore);
        let (g, _) = validator(Verdict::Reject);
        assert_eq!(g.validate(Topic::Votes, &peer, &vote()), Validation::Reject);
    }

    #[test]
    fn an_accepted_message_is_delivered_with_the_time_it_was_judged() {
        let peer = PeerId::random();
        let (g, _) = validator(Verdict::Accept);
        let data = vote();
        assert_eq!(g.validate(Topic::Votes, &peer, &data), Validation::Accept);
        let id = g.topics.message_id(Topic::Votes, &data);
        let m = p2p::GossipMessage { topic: Topic::Votes, id: id.clone(), propagation_source: peer, data };
        let (msg, receipt) = g.delivered(&m).unwrap();
        assert!(matches!(msg, Message::Vote(_)));
        assert_eq!(receipt, 20_745 * 86_400 + 60);
        assert!(g.take_accepted(&id).is_none(), "taken once");
        // Not kept any more: decoded again.
        assert!(g.delivered(&m).is_some());
    }

    /// A node that accepts a message the first time and calls every later
    /// copy a duplicate, as the node's own records do.
    struct FirstOnly(Mutex<u32>);

    impl InboundValidator for FirstOnly {
        fn validate(&self, _: TopicKind, _m: &Message, _from: &PeerRef, _: u64) -> Verdict {
            let mut n = self.0.lock().unwrap();
            *n += 1;
            if *n == 1 {
                Verdict::Accept
            } else {
                Verdict::Ignore
            }
        }
    }

    /// A home's two hosts share one validator: a copy the second host gets
    /// after the first accepted it is accepted there too, without the node,
    /// so both hosts forward it. Without the rule the node calls it a
    /// duplicate, and the onion host would not relay what the session host
    /// received first.
    #[test]
    fn a_message_accepted_on_one_host_is_accepted_on_the_other_without_the_node() {
        let inner = Arc::new(FirstOnly(Mutex::new(0)));
        let clock = Arc::new(ManualClock::at(20_745 * 86_400 + 60));
        let session = GossipValidator::new(inner.clone(), clock, &[7; 32]);
        let onion = session.for_onion_host();
        let data = vote();
        assert_eq!(session.validate(Topic::Votes, &PeerId::random(), &data), Validation::Accept);
        assert_eq!(onion.validate(Topic::Votes, &PeerId::random(), &data), Validation::Accept);
        assert_eq!(*inner.0.lock().unwrap(), 1, "the node judged it once");
        // Past the time a host keeps its own verdict, it is judged again.
        let short = GossipValidator { verdict_time: std::time::Duration::from_millis(5), ..onion.clone() };
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(short.validate(Topic::Votes, &PeerId::random(), &data), Validation::Ignore);
        assert_eq!(*inner.0.lock().unwrap(), 2);
        // A message nobody accepted is judged by the node on each host.
        let (g, fixed) = validator(Verdict::Ignore);
        let g2 = g.clone();
        assert_eq!(g.validate(Topic::Votes, &PeerId::random(), &data), Validation::Ignore);
        assert_eq!(g2.validate(Topic::Votes, &PeerId::random(), &data), Validation::Ignore);
        assert_eq!(fixed.1.lock().unwrap().len(), 2);
    }

    /// The home's own message, published through the session host, is
    /// forwarded by the onion host when it comes back from the network,
    /// without asking the node (which holds it, and calls it a duplicate).
    #[test]
    fn the_homes_own_message_is_forwarded_by_the_onion_host() {
        let inner = Arc::new(FirstOnly(Mutex::new(1)));
        let clock = Arc::new(ManualClock::at(20_745 * 86_400 + 60));
        let session = GossipValidator::new(inner.clone(), clock, &[7; 32]);
        let onion = session.for_onion_host();
        let data = vote();
        // Without the mark, the node says duplicate and the onion host
        // drops it.
        assert_eq!(onion.validate(Topic::Votes, &PeerId::random(), &data), Validation::Ignore);
        session.own(Topic::Votes, &data);
        assert_eq!(onion.validate(Topic::Votes, &PeerId::random(), &data), Validation::Accept);
        // And it is not given to the node again.
        let id = session.topics.message_id(Topic::Votes, &data);
        let m = p2p::GossipMessage { topic: Topic::Votes, id, propagation_source: PeerId::random(), data };
        assert!(onion.deliver_once(&m).is_none());
    }

    /// The home's own message, taken without the node, still spends the
    /// onion host's own forwarding limits: past one (a fifth grant of an
    /// account in a cycle) the onion host ignores the home's own grant as it
    /// ignores another's, so a peer can't tell them apart. Under the limit it
    /// is forwarded. The node is asked about neither.
    #[test]
    fn the_homes_own_message_over_a_limit_is_ignored_like_another_keys() {
        let (session, inner) = validator(Verdict::Accept);
        let onion = session.for_onion_host();
        let p = PeerId::random();
        let bytes = |m: Message| {
            let Message::Grant(g) = m else { unreachable!() };
            g.encode().unwrap()
        };
        for v in 1..=4u64 {
            assert_eq!(onion.validate(Topic::Grants, &p, &bytes(grant(1, v))), Validation::Accept);
        }
        let asked = inner.1.lock().unwrap().len();
        let own = bytes(grant(1, 5));
        session.own(Topic::Grants, &own);
        let own_verdict = onion.validate(Topic::Grants, &p, &own);
        let other_verdict = onion.validate(Topic::Grants, &p, &bytes(grant(1, 6)));
        assert_eq!(own_verdict, other_verdict);
        assert_eq!(own_verdict, Validation::Ignore);
        let under = bytes(grant(2, 1));
        session.own(Topic::Grants, &under);
        assert_eq!(onion.validate(Topic::Grants, &p, &under), Validation::Accept);
        assert_eq!(inner.1.lock().unwrap().len(), asked, "the node was asked about none of them");
    }

    /// The onion host names its relaying peers to the node in a form the
    /// node can't ask, and keeps forwarding limits of its own.
    #[test]
    fn the_onion_host_names_its_relays_apart_and_keeps_its_own_limits() {
        let (session, inner) = validator(Verdict::Accept);
        let onion = session.for_onion_host();
        let peer = PeerId::random();
        assert_eq!(session.from_ref(&peer).0, peer.to_base58());
        let named = onion.from_ref(&peer).0;
        assert!(named.starts_with(ONION_HOST_FROM) && named.parse::<PeerId>().is_err(), "{named}");
        // The node hears the onion host's relay under that name.
        let data = vote();
        assert_eq!(onion.validate(Topic::Votes, &peer, &data), Validation::Accept);
        assert_eq!(inner.1.lock().unwrap().len(), 1);
        assert!(!Arc::ptr_eq(&session.limits, &onion.limits), "limits of its own");
        assert!(Arc::ptr_eq(&session.seen, &onion.seen) && Arc::ptr_eq(&session.accepted, &onion.accepted));
    }

    /// The node is given each message once, whichever host delivers it
    /// first.
    #[test]
    fn the_node_is_given_each_message_once() {
        let (session, _) = validator(Verdict::Accept);
        let onion = session.clone();
        let data = vote();
        assert_eq!(session.validate(Topic::Votes, &PeerId::random(), &data), Validation::Accept);
        assert_eq!(onion.validate(Topic::Votes, &PeerId::random(), &data), Validation::Accept);
        let id = session.topics.message_id(Topic::Votes, &data);
        let m = |from| p2p::GossipMessage {
            topic: Topic::Votes,
            id: id.clone(),
            propagation_source: from,
            data: data.clone(),
        };
        assert!(onion.deliver_once(&m(PeerId::random())).is_some());
        assert!(session.deliver_once(&m(PeerId::random())).is_none());
        assert!(onion.deliver_once(&m(PeerId::random())).is_none());
        assert!(session.accepted.lock().unwrap().map.is_empty(), "nothing left kept for delivery");
    }

    #[test]
    fn the_accepted_store_is_bounded() {
        let (g, _) = validator(Verdict::Accept);
        let data = vote();
        for i in 0..(ACCEPTED_KEPT + 10) {
            let id = (i as u64).to_be_bytes().to_vec();
            g.keep(id, (Message::decode(&data).unwrap(), 1));
        }
        let a = g.accepted.lock().unwrap();
        assert_eq!(a.map.len(), ACCEPTED_KEPT);
        assert!(!a.map.contains_key(0u64.to_be_bytes().as_slice()));
    }

    fn the_vote() -> protocol::messages::Vote {
        let Message::Vote(v) = Message::decode(&vote()).unwrap() else { unreachable!() };
        v
    }

    fn certificate(day: u32) -> Message {
        let h = commit::tdh::CycleHeader {
            cycle_day: day,
            boundary: u64::from(day) * 86_400,
            tdh_rule_id: [1; 32],
            cutoff_number: 1,
            cutoff_hash: [2; 32],
            cutoff_timestamp: 1,
            wallet_root: [3; 32],
            wallet_count: 1,
            identity_count: 1,
            total_tdh: 1,
            token_root: [4; 32],
            token_count: 1,
        };
        Message::Certificate(protocol::messages::Certificate {
            cycle_day: day,
            header: h,
            weight_basis: [5; 32],
            roster_root: [6; 32],
            roster_count: 1,
            w: 1,
            groups: vec![],
            signed_weight: 0,
            raw_signed_tdh: 0,
            raw_registered_tdh: 0,
            network_tdh: 1,
            signing_accounts: 0,
            flags: 0,
            excluded_accounts: vec![],
        })
    }

    /// A revoking grant (no keys) of the test wallet `wallet`, signed.
    fn grant(wallet: u8, auth_version: u64) -> Message {
        let secret = keys::keccak256(&[wallet; 1]);
        let mut g = protocol::messages::Grant {
            account: keys::eip712::address_of_secret(&secret).unwrap(),
            auth_version,
            ref_block_number: 1,
            ref_block_hash: [1; 32],
            keys: vec![],
            wallet_signature: [0; 65],
        };
        g.wallet_signature = keys::eip712::sign(&secret, &g.grant_hash(&keys::provisional::registry_domain())).unwrap();
        Message::Grant(g)
    }

    #[test]
    fn certificates_grants_and_evidence_are_limited_by_peer_account_and_key() {
        let (p, q) = (PeerId::random(), PeerId::random());
        let mut l = ForwardLimits::default();
        let t = 20_745 * 86_400;
        // A relaying peer's certificates of one cycle: one per 15 minutes.
        assert!(l.reserve(&certificate(20_745), &p, t).is_some());
        assert!(l.reserve(&certificate(20_745), &p, t + 899).is_none());
        assert!(l.reserve(&certificate(20_745), &q, t + 899).is_some(), "another peer");
        assert!(l.reserve(&certificate(20_744), &p, t + 899).is_some(), "another cycle");
        assert!(l.reserve(&certificate(20_745), &p, t + 900).is_some());
        // A refused certificate gives its turn back.
        let s = l.reserve(&certificate(20_746), &p, t).unwrap();
        l.release(s);
        assert!(l.reserve(&certificate(20_746), &p, t + 1).is_some());
        // Four grants per account per cycle; a refused one does not count.
        for v in 1..=4 {
            assert!(l.reserve(&grant(1, v), &p, t).is_some());
        }
        assert!(l.reserve(&grant(1, 5), &q, t + 60).is_none());
        assert!(l.reserve(&grant(2, 1), &p, t).is_some(), "another account");
        assert!(l.reserve(&grant(1, 5), &p, t + 86_400).is_some(), "the next cycle");
        let s = l.reserve(&grant(3, 1), &p, t).unwrap();
        l.release(s);
        for v in 1..=4 {
            assert!(l.reserve(&grant(3, v), &p, t).is_some());
        }
        // The first evidence per key and cycle.
        let (a, mut b) = (the_vote(), the_vote());
        b.cycle_root = [9; 32];
        let ev = Message::Evidence(protocol::messages::Evidence { a: a.clone(), b: b.clone() });
        assert!(l.reserve(&ev, &p, t).is_some());
        assert!(l.reserve(&Message::Evidence(protocol::messages::Evidence { a: b, b: a }), &q, t).is_none());
        // Votes are the node's: a second vote is evidence, which it makes.
        assert!(matches!(l.reserve(&Message::Vote(the_vote()), &p, t), Some(Slot::Free)));
    }

    #[test]
    fn a_limited_message_never_reaches_the_node() {
        let (g, inner) = validator(Verdict::Accept);
        let p = PeerId::random();
        for v in 1..=5u64 {
            let Message::Grant(gr) = grant(1, v) else { unreachable!() };
            let expected = if v <= 4 { Validation::Accept } else { Validation::Ignore };
            assert_eq!(g.validate(Topic::Grants, &p, &gr.encode().unwrap()), expected, "grant {v}");
        }
        assert_eq!(inner.1.lock().unwrap().len(), 4, "the fifth never reached the node");
        // A grant the node ignores gives its place back.
        let (g, inner) = validator(Verdict::Ignore);
        for v in 1..=5u64 {
            let Message::Grant(gr) = grant(2, v) else { unreachable!() };
            assert_eq!(g.validate(Topic::Grants, &p, &gr.encode().unwrap()), Validation::Ignore);
        }
        assert_eq!(inner.1.lock().unwrap().len(), 5);
    }

    /// A grant a contract wallet's delegate signs (schemaVersion 2) is its
    /// wallet's for the account's limit. One the node ignores, its signer
    /// not the account's delegate in the chain's state, costs the peer no
    /// score and takes no place, and each later copy is judged afresh. A
    /// Grant of an unknown schemaVersion is rejected before the node sees
    /// it, as before.
    #[test]
    fn a_delegate_s_grant_the_node_ignores_is_judged_afresh() {
        let p = PeerId::random();
        let by_delegate = |wallet: u8, auth_version: u64| {
            let Message::Grant(g) = grant(wallet, auth_version) else { unreachable!() };
            DelegateGrant { grant: g, delegate_seq: 1 }.encode().unwrap()
        };
        let own = |wallet: u8, auth_version: u64| {
            let Message::Grant(g) = grant(wallet, auth_version) else { unreachable!() };
            g.encode().unwrap()
        };
        // Ignored: the same copy, past the account's limit, each one judged.
        let (g, inner) = validator(Verdict::Ignore);
        let data = by_delegate(1, 1);
        for _ in 0..6 {
            assert_eq!(g.validate(Topic::Grants, &p, &data), Validation::Ignore);
        }
        assert_eq!(inner.1.lock().unwrap().len(), 6);
        // Accepted, it takes a place in its wallet's limit beside the
        // wallet's own grants.
        let (g, inner) = validator(Verdict::Accept);
        for v in 1..=2u64 {
            assert_eq!(g.validate(Topic::Grants, &p, &by_delegate(3, v)), Validation::Accept);
            assert_eq!(g.validate(Topic::Grants, &p, &own(3, v + 2)), Validation::Accept);
        }
        assert_eq!(g.validate(Topic::Grants, &p, &by_delegate(3, 5)), Validation::Ignore, "the account's fifth");
        assert_eq!(inner.1.lock().unwrap().len(), 4);
        // An unknown schemaVersion: rejected, and never shown to the node.
        let mut unknown = by_delegate(4, 1);
        unknown[2..4].copy_from_slice(&3u16.to_be_bytes());
        let (g, inner) = validator(Verdict::Accept);
        assert_eq!(g.validate(Topic::Grants, &p, &unknown), Validation::Reject);
        assert!(inner.1.lock().unwrap().is_empty());
    }
}
