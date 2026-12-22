//! A vote naming a grant this node doesn't hold.
//!
//! 7 Nov: an account's sixth authorization reached few validators before
//! its key voted with it. A home validator heard the vote, asked three
//! peers for the grant twice within two seconds, found none that held it
//! yet, and never asked again; it judged the vote 32 minutes later, when
//! the grant reached it another way. A node now asks again on a schedule
//! (20 s, 1, 2, 5, 10 and 30 minutes, then hourly), and logs the hold.

mod common;

use common::*;
use node_api::ports::{InboundValidator, NetEvent, NetStatus, Network, PeerRef, SyncServer, TopicKind};
use node_api::status::Outcome;
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::{Clock, PortError};
use protocol::ce::TopLevel;
use protocol::messages::boundary;
use std::sync::Arc;
use std::time::Duration;

/// A node's network whose grant requests to `from` fail.
struct NoGrantsFrom {
    inner: Arc<dyn Network>,
    from: PeerRef,
}

impl Network for NoGrantsFrom {
    fn start(&self, v: Arc<dyn InboundValidator>, s: Arc<dyn SyncServer>) -> Result<(), PortError> {
        self.inner.start(v, s)
    }
    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        self.inner.publish(topic, ce)
    }
    fn request(&self, p: &PeerRef, r: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
        if *p == self.from && matches!(r, SyncRequest::Grants(_)) {
            return Err(PortError::Unavailable("request timed out".into()));
        }
        self.inner.request(p, r, timeout)
    }
    fn peers(&self) -> Vec<PeerRef> {
        self.inner.peers()
    }
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        self.inner.next_event(max_wait)
    }
    fn status(&self) -> NetStatus {
        self.inner.status()
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
}

/// The keys whose votes `i` holds for `day`.
fn votes_held(sim: &Sim, i: usize, day: u32) -> u32 {
    sim.node(i).status_api().cycle(day).unwrap().votes_by_root.iter().map(|(_, keys, _)| *keys).sum()
}

#[test]
fn a_vote_held_for_an_unknown_grant_is_judged_soon_after_a_peer_has_the_grant() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 0 can't have the grant from node 3, whose key votes with it.
    specs[0].wrap_net =
        Some(Arc::new(|inner: Arc<dyn Network>| Arc::new(NoGrantsFrom { inner, from: peer(3) }) as Arc<dyn Network>));
    let net = devnet();
    let mut sim = Sim::new("unknown-grant", specs, ids.clone(), grants_for(&net, &ids, &keys));
    // Nodes 1 and 2 never hear node 3, and no grant goes by gossip: node 0
    // hears node 3's vote, and its other peers don't hold the grant yet.
    sim.bus.set_links(&[3], &[1, 2], false);
    for i in 0..4 {
        sim.bus.deaf.lock().unwrap().insert((i, TopicKind::Grants));
    }
    sim.run_until(after_final(D0), 600);
    // Account 3's second authorization, the same key, in force from D0 + 1.
    let g2 = grant(&net, &ids[3], 2, cutoff_number(D0), &[(&keys[3], 1)]);
    let hash = node_api::hex::h32(&g2.grant_hash(&net.registry_domain));
    sim.node(3).import_grant(&g2).unwrap();
    // Node 3 votes with it; node 0 hears the vote and asks at once: node 3
    // can't answer it, nodes 1 and 2 don't hold the grant yet.
    sim.run_until(boundary(D0 + 1), 600);
    while sim.record(3, D0 + 1).keys.first().is_none_or(|o| o.outcome != Outcome::Signed) {
        assert!(sim.clock.now() < boundary(D0 + 1) + 3 * 3600, "node 3 signs");
        sim.run_until(sim.clock.now() + 10, 10);
    }
    let theirs = sim.record(3, D0 + 1);
    assert_eq!(theirs.keys[0].grant_hash.as_deref(), Some(hash.as_str()), "node 3 voted with the new grant");
    sim.run_until(sim.clock.now() + 90, 10);
    assert_eq!(votes_held(&sim, 0, D0 + 1), 3, "node 0 holds node 3's vote back: it lacks the grant");
    // A peer of node 0 gets the grant, as a sentry did a minute and a half
    // after the vote on 7 Nov.
    sim.node(1).import_grant(&g2).unwrap();
    let t = sim.clock.now();
    while sim.clock.now() < t + 600 && votes_held(&sim, 0, D0 + 1) < 4 {
        sim.run_until(sim.clock.now() + 10, 10);
    }
    assert_eq!(votes_held(&sim, 0, D0 + 1), 4, "node 0 asked again, took the grant and judged the vote");
}

/// An account's first authorization: node 0 holds no grant of the key, so
/// it can't check the vote's signature, and the want counts against the
/// peer that relayed it (three asks, after waits of 5 and 30 minutes).
#[test]
fn a_new_key_s_first_vote_is_judged_once_a_peer_has_its_grant() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[0].wrap_net =
        Some(Arc::new(|inner: Arc<dyn Network>| Arc::new(NoGrantsFrom { inner, from: peer(3) }) as Arc<dyn Network>));
    let net = devnet();
    // Account 3 has no authorization yet anywhere.
    let mut grants = grants_for(&net, &ids, &keys);
    grants.truncate(3);
    let mut sim = Sim::new("new-key", specs, ids.clone(), grants);
    sim.bus.set_links(&[3], &[1, 2], false);
    for i in 0..4 {
        sim.bus.deaf.lock().unwrap().insert((i, TopicKind::Grants));
    }
    sim.run_until(after_final(D0), 600);
    // Its first, in force from D0 + 1, imported at node 3 only.
    let g = grant(&net, &ids[3], 1, cutoff_number(D0), &[(&keys[3], 1)]);
    sim.node(3).import_grant(&g).unwrap();
    sim.run_until(boundary(D0 + 1), 600);
    while sim.record(3, D0 + 1).keys.first().is_none_or(|o| o.outcome != Outcome::Signed) {
        assert!(sim.clock.now() < boundary(D0 + 1) + 3 * 3600, "node 3 signs");
        sim.run_until(sim.clock.now() + 10, 10);
    }
    sim.run_until(sim.clock.now() + 90, 10);
    assert_eq!(votes_held(&sim, 0, D0 + 1), 3, "node 0 holds node 3's vote back: it lacks the grant");
    sim.node(1).import_grant(&g).unwrap();
    let t = sim.clock.now();
    while sim.clock.now() < t + 900 && votes_held(&sim, 0, D0 + 1) < 4 {
        sim.run_until(sim.clock.now() + 10, 10);
    }
    assert_eq!(votes_held(&sim, 0, D0 + 1), 4, "node 0 asked again, took the grant and judged the vote");
}

/// A peer that answers every ask with nothing, and hears nothing.
struct Silent;

impl SyncServer for Silent {
    fn answer(&self, _from: &PeerRef, request: &SyncRequest) -> SyncAnswer {
        match request {
            SyncRequest::Votes { cycle_day, .. } => {
                SyncAnswer::Votes { cycle_day: *cycle_day, votes: vec![], more: false, next_after: None }
            }
            _ => SyncAnswer::Objects(vec![]),
        }
    }
}

impl InboundValidator for Silent {
    fn validate(
        &self,
        _t: TopicKind,
        _m: &protocol::messages::Message,
        _f: &PeerRef,
        _r: u64,
    ) -> node_api::ports::Verdict {
        node_api::ports::Verdict::Ignore
    }
}

/// A peer that holds a copy of a key's vote takes the key's two hash
/// places with replays naming made-up grants, and fills its held places
/// with made-up votes, before the real vote reaches node 0: node 0 drops
/// the real vote. When the real grant reaches node 0 another way, it asks
/// its peers once for that key's vote, and counts it.
#[test]
fn a_vote_left_out_while_its_key_s_places_were_taken_counts_once_its_grant_comes() {
    use protocol::ce::TopLevel;
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let mut sim = Sim::new("squatted", specs, ids.clone(), grants_for(&net, &ids, &keys));
    for i in 0..4 {
        sim.bus.deaf.lock().unwrap().insert((i, TopicKind::Grants));
    }
    // Node 2's place is the hostile peer.
    sim.kill(2);
    sim.bus.register(2, Arc::new(Silent), Arc::new(Silent));
    let evil = SimNet { i: 2, bus: sim.bus.clone() };
    sim.run_until(after_final(D0), 600);
    let day = D0 + 1;
    // Account 3's second authorization, the same key, in force from day:
    // node 1 has it, node 0 doesn't yet.
    let g2 = grant(&net, &ids[3], 2, cutoff_number(D0), &[(&keys[3], 1)]);
    sim.node(3).import_grant(&g2).unwrap();
    sim.node(1).import_grant(&g2).unwrap();
    // Node 0 hears no vote for now, and no certificate all day (a peer's
    // roster would bring the grant to it).
    sim.bus.deaf.lock().unwrap().extend([(0, TopicKind::Votes), (0, TopicKind::Certs)]);
    sim.run_until(boundary(day), 600);
    while sim.record(3, day).keys.first().is_none_or(|o| o.outcome != Outcome::Signed) {
        assert!(sim.clock.now() < boundary(day) + 3 * 3600, "node 3 signs");
        sim.run_until(sim.clock.now() + 10, 10);
    }
    sim.run_until(sim.clock.now() + 60, 10);
    let real_ce = sim.published_votes(&kid(&keys[3]), day).into_iter().next().expect("node 3's vote");
    let real = protocol::messages::Vote::decode(&real_ce).unwrap();
    // Node 0 hears again: first the replays and the made-up votes, then the
    // real vote, all from the hostile peer.
    sim.bus.deaf.lock().unwrap().remove(&(0, TopicKind::Votes));
    let stranger = bls("not the key's holder");
    for n in 0..4u64 {
        let mut v = real.clone();
        v.grant_hash = keys::keccak256(format!("made-up grant {n}").as_bytes());
        if n >= 2 {
            v.signature = stranger.sign_report(&[0; 32], 0, keys::digests::ReportKind::Cycle, &[0; 32]);
        }
        evil.publish(TopicKind::Votes, v.encode().unwrap()).unwrap();
        sim.run_until(sim.clock.now() + 10, 10);
    }
    let base = votes_held(&sim, 0, day);
    evil.publish(TopicKind::Votes, real_ce).unwrap();
    sim.run_until(sim.clock.now() + 600, 10);
    assert_eq!(votes_held(&sim, 0, day), base, "node 0 left node 3's vote out: its places were taken");
    // The real grant reaches node 0 another way.
    sim.node(0).import_grant(&g2).unwrap();
    let t = sim.clock.now();
    while sim.clock.now() < t + 600 && votes_held(&sim, 0, day) <= base {
        sim.run_until(sim.clock.now() + 10, 10);
    }
    // The page of votes from node 3's key on: node 3's, and those after it.
    let after = votes_held(&sim, 0, day);
    assert!(after > base, "node 0 asked for node 3's vote once its grant came: {base} held, then {after}");
}

/// A node's network that records the grants it asks for by hash.
struct GrantAsks {
    inner: Arc<dyn Network>,
    asked: Arc<std::sync::Mutex<Vec<[u8; 32]>>>,
}

impl Network for GrantAsks {
    fn start(&self, v: Arc<dyn InboundValidator>, s: Arc<dyn SyncServer>) -> Result<(), PortError> {
        self.inner.start(v, s)
    }
    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        self.inner.publish(topic, ce)
    }
    fn request(&self, p: &PeerRef, r: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
        if let SyncRequest::Grants(node_api::sync::GrantQuery::ByHash(hs)) = r {
            self.asked.lock().unwrap().extend(hs.iter().copied());
        }
        self.inner.request(p, r, timeout)
    }
    fn peers(&self) -> Vec<PeerRef> {
        self.inner.peers()
    }
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        self.inner.next_event(max_wait)
    }
    fn status(&self) -> NetStatus {
        self.inner.status()
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
}

/// The peer-to-peer release: a vote naming a made-up grant, relayed to a
/// home's onion host alone, makes the node ask nobody for that grant. The
/// session host's ask would tell a peer connected to both hosts that the
/// two belong together, and a made-up grant hash costs nothing. The same
/// vote from a peer of the session host is asked about, as before.
#[test]
fn a_vote_only_the_onion_host_relayed_makes_the_node_ask_nobody() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let a = asked.clone();
    specs[0].wrap_net = Some(Arc::new(move |inner: Arc<dyn Network>| {
        Arc::new(GrantAsks { inner, asked: a.clone() }) as Arc<dyn Network>
    }));
    let net = devnet();
    let mut sim = Sim::new("onion-host-grant", specs, ids.clone(), grants_for(&net, &ids, &keys));
    sim.run_until(after_final(D0), 600);
    // Node 0 resolves the next day and signs: its open cycle takes votes.
    sim.run_until(boundary(D0 + 1), 600);
    while sim.record(0, D0 + 1).keys.first().is_none_or(|o| o.outcome != Outcome::Signed) {
        assert!(sim.clock.now() < boundary(D0 + 1) + 3 * 3600, "node 0 signs");
        sim.run_until(sim.clock.now() + 10, 10);
    }
    // A vote by a key no grant names, with a made-up grant hash.
    let made_up = |seed: u8| {
        let sk = keys::bls::SecretKey::from_ikm(&[seed; 32]).unwrap();
        protocol::messages::Message::Vote(protocol::messages::Vote {
            cycle_day: D0 + 1,
            cycle_root: [3; 32],
            source_class: keys::digests::SourceClass::Verified,
            key_id: sk.public_key().key_id(),
            grant_hash: [seed; 32],
            signature: sk.sign_report(&[0; 32], 1, keys::digests::ReportKind::Cycle, &[0; 32]),
        })
    };
    let inbound = sim.node(0).inbound();
    let via_onion = PeerRef(format!("{}{}", node_api::ports::ONION_HOST_FROM, peer(1).0));
    let _ = inbound.validate(TopicKind::Votes, &made_up(0x41), &via_onion, sim.clock.now());
    let t = sim.clock.now();
    sim.run_until(t + 120, 10);
    assert!(!asked.lock().unwrap().contains(&[0x41; 32]), "asked for a grant only the onion host heard of");
    // The control: the same kind of vote from a peer of the session host
    // is asked about.
    let _ = inbound.validate(TopicKind::Votes, &made_up(0x42), &peer(1), sim.clock.now());
    let t = sim.clock.now();
    sim.run_until(t + 120, 10);
    assert!(asked.lock().unwrap().contains(&[0x42; 32]), "a session peer's relay is asked about");
}

/// The peer-to-peer release: a certificate on a roster this node doesn't
/// hold, relayed to a home's onion host alone, is kept to check but never
/// forwarded. Once a certificate through the session host brought its
/// roster, the session host would publish what a peer of both hosts sent
/// the onion host alone. The same from a peer of the session host is kept
/// to forward, as before.
#[test]
fn a_certificate_only_the_onion_host_relayed_is_never_forwarded() {
    let (specs, ids, keys) = equal(3, 1_000);
    let net = devnet();
    let mut sim = Sim::new("onion-host-cert", specs, ids.clone(), grants_for(&net, &ids, &keys));
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    // A certificate of the open day as node 1 holds it.
    let ask = SyncRequest::Objects(node_api::sync::ObjectQuery::Certificates(D0 + 1));
    let mut held = Vec::new();
    while held.is_empty() {
        assert!(sim.clock.now() < boundary(D0 + 1) + 20 * 3600, "node 1 holds a certificate of D0 + 1");
        if let SyncAnswer::Objects(o) = sim.node(1).inbound().answer(&peer(0), &ask) {
            held = o;
        }
        sim.run_until(sim.clock.now() + 60, 10);
    }
    let real = protocol::messages::Certificate::decode(&held[0]).unwrap();
    // On rosters node 0 doesn't hold: kept until they come.
    let on_roster = |root: u8| {
        let mut c = real.clone();
        c.roster_root = [root; 32];
        protocol::messages::Message::Certificate(c)
    };
    let inbound = sim.node(0).inbound();
    let (kept, forwarded) = (sim.node(0).held_peer_certs(D0 + 1), sim.node(0).held_peer_certs_to_forward(D0 + 1));
    let via_onion = PeerRef(format!("{}{}", node_api::ports::ONION_HOST_FROM, peer(1).0));
    let _ = inbound.validate(TopicKind::Certs, &on_roster(0x71), &via_onion, sim.clock.now());
    assert_eq!(sim.node(0).held_peer_certs(D0 + 1), kept + 1, "kept to check");
    assert_eq!(sim.node(0).held_peer_certs_to_forward(D0 + 1), forwarded, "never forwarded");
    // The control: the same from a peer of the session host.
    let _ = inbound.validate(TopicKind::Certs, &on_roster(0x72), &peer(1), sim.clock.now());
    assert_eq!(sim.node(0).held_peer_certs_to_forward(D0 + 1), forwarded + 1, "a session peer's is forwarded");
}
