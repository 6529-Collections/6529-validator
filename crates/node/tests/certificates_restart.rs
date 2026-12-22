//! Certificates a node takes up again after a restart.
//!
//! The store kept this node's certificates and every peer's that verified
//! in one folder, and a restart took up the newest file of each root. A
//! peer's final certificate, stored after this node's own, came back as
//! this node's, with the peer's signers and flags. Received certificates
//! are kept apart now, and a restart takes up its own.

mod common;

use common::*;
use node_api::ports::{ObjectKind, TopicKind};
use node_api::status::CertificateView;
use node_api::sync::{SyncAnswer, SyncRequest};

/// Node 0 of a 4-node devnet holds a FINAL certificate of D0 + 1 with its
/// own signature only (it heard no vote, no certificate, and no sync
/// answer that day); node 1's holds all four. Returns the day, node 0's
/// record of the certificate, its certificate file, and node 1's.
fn lone_final(name: &str) -> (Sim, u32, CertificateView, Vec<u8>, Vec<u8>) {
    use protocol::ce::TopLevel;
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new(name, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    {
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((0, TopicKind::Votes));
        deaf.insert((0, TopicKind::Certs));
    }
    sim.bus.no_sync.lock().unwrap().insert(0);
    let day = D0 + 1;
    sim.run_until(after_final(day) + 600, 300);
    let before = sim.record(0, day).certificate.expect("node 0's certificate");
    assert_eq!(before.signed_keys, 1, "{before:?}");
    assert!(before.flags.iter().any(|f| f == "FINAL"), "{before:?}");
    let own = sim.node(0).status_api().certificate_ce(day).expect("its certificate file");
    let theirs = sim
        .published(TopicKind::Certs)
        .into_iter()
        .filter(|(i, _)| *i == 1)
        .map(|(_, ce)| ce)
        .rfind(|ce| protocol::messages::Certificate::decode(ce).is_ok_and(|c| c.cycle_day == day))
        .expect("node 1's final certificate");
    (sim, day, before, own, theirs)
}

#[test]
fn a_restart_after_the_final_time_holds_its_own_final_certificate() {
    use node_api::ports::Network;
    let (mut sim, day, before, own, theirs) = lone_final("restart-own-final");
    // Then node 1's final certificate reaches it: it verifies, adds
    // signers no one may join any more, and is kept in the store.
    sim.bus.deaf.lock().unwrap().remove(&(0, TopicKind::Certs));
    SimNet { i: 1, bus: sim.bus.clone() }.publish(TopicKind::Certs, theirs).unwrap();
    sim.run_until(after_final(day) + 1200, 300);
    let received = sim.node(0).ports().store.objects(day, ObjectKind::ReceivedCertificate).unwrap();
    assert!(!received.is_empty(), "the peer's certificate, kept apart");
    assert_eq!(sim.record(0, day).certificate.unwrap().signed_keys, 1, "no signer joins after the final time");
    // A restart takes up its own final certificate, not the peer's.
    sim.kill(0);
    sim.start(0);
    sim.run_until(after_final(day) + 2400, 300);
    let after = sim.record(0, day).certificate.expect("node 0's certificate after the restart");
    assert_eq!((after.signed_keys, &after.cycle_root, &after.flags), (1, &before.cycle_root, &before.flags));
    // What it holds and serves is its own certificate, not the peer's (the
    // record alone did not show it: a CERTIFIED day's record is kept).
    let served = sim.node(0).status_api().certificate_ce(day).expect("its certificate file after the restart");
    assert!(served == own, "it serves the peer's certificate as its own");
}

/// A data folder written before received certificates were kept apart
/// holds a peer's FINAL certificate as this node's own, newer than its
/// own. A restart from it takes up the one its saved record shows.
#[test]
fn a_restart_from_an_older_data_folder_holds_its_own_final_certificate() {
    let (mut sim, day, before, own, theirs) = lone_final("restart-older-folder");
    sim.node(0).ports().store.put_object(day, ObjectKind::Certificate, &theirs).unwrap();
    sim.kill(0);
    sim.start(0);
    sim.run_until(after_final(day) + 2400, 300);
    let after = sim.record(0, day).certificate.expect("node 0's certificate after the restart");
    assert_eq!((after.signed_keys, &after.cycle_root, &after.flags), (1, &before.cycle_root, &before.flags));
    let served = sim.node(0).status_api().certificate_ce(day).expect("its certificate file after the restart");
    assert!(served == own, "it serves the peer's certificate as its own");
}

/// A peer's final certificate that reaches a node as it starts again,
/// past the final time, does not take the place of its own.
#[test]
fn a_peer_s_final_certificate_before_the_first_pass_gives_way_to_its_own() {
    use node_api::ports::Network;
    let (mut sim, day, before, own, theirs) = lone_final("restart-gap");
    sim.kill(0);
    sim.bus.deaf.lock().unwrap().remove(&(0, TopicKind::Certs));
    sim.start(0);
    SimNet { i: 1, bus: sim.bus.clone() }.publish(TopicKind::Certs, theirs).unwrap();
    sim.run_until(after_final(day) + 2400, 300);
    let after = sim.record(0, day).certificate.expect("node 0's certificate after the restart");
    assert_eq!((after.signed_keys, &after.cycle_root, &after.flags), (1, &before.cycle_root, &before.flags));
    let served = sim.node(0).status_api().certificate_ce(day).expect("its certificate file after the restart");
    assert!(served == own, "it serves the peer's certificate as its own");
}

/// A node that starts again in the signing time with a partial certificate
/// of few signers (it heard few votes before) asks peers for the day's
/// votes, also when none answer at first, and its certificate takes them
/// in at the next pass, without a second restart. (After an update, a
/// tester's validator showed 2 accounts where the network had 105 until it
/// was restarted twice.)
#[test]
fn a_start_in_the_signing_time_takes_the_days_votes_into_its_certificate() {
    let (specs, ids, keys) = equal(5, 1_000);
    let mut sim = Sim::new("start-midday", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    let day = D0 + 1;
    {
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((0, TopicKind::Votes));
        deaf.insert((0, TopicKind::Certs));
    }
    sim.bus.no_sync.lock().unwrap().insert(0);
    let t = protocol::messages::boundary(day) + 4 * 3600;
    sim.run_until(t, 300);
    let before = sim.record(0, day).certificate.expect("node 0's certificate");
    assert_eq!(before.signed_keys, 1, "{before:?}");
    assert_eq!(sim.record(1, day).certificate.map(|c| c.signed_keys), Some(5));
    // A restart: gossip reaches it again, but its peers answer no request
    // for its first half hour.
    sim.kill(0);
    {
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.remove(&(0, TopicKind::Votes));
        deaf.remove(&(0, TopicKind::Certs));
    }
    sim.start(0);
    sim.run_until(t + 1800, 300);
    sim.bus.no_sync.lock().unwrap().remove(&0);
    sim.run_until(t + 1800 + 3600, 300);
    let after = sim.record(0, day).certificate.expect("node 0's certificate after the restart");
    let held: u32 = sim.node(0).status_api().cycle(day).unwrap().votes_by_root.iter().map(|(_, k, _)| *k).sum();
    assert_eq!(held, 5, "the day's votes, asked of peers after the start");
    assert_eq!((after.signed_keys, &after.cycle_root), (5, &before.cycle_root), "{after:?}");
}

/// A peer that answers every ask for votes with an empty last page and
/// holds no certificate.
struct EmptyAnswers;

impl node_api::ports::SyncServer for EmptyAnswers {
    fn answer(&self, _from: &node_api::ports::PeerRef, request: &SyncRequest) -> SyncAnswer {
        match request {
            SyncRequest::Votes { cycle_day, .. } => {
                SyncAnswer::Votes { cycle_day: *cycle_day, votes: vec![], more: false, next_after: None }
            }
            _ => SyncAnswer::Objects(vec![]),
        }
    }
}

struct Deaf;

impl node_api::ports::InboundValidator for Deaf {
    fn validate(
        &self,
        _t: TopicKind,
        _m: &protocol::messages::Message,
        _f: &node_api::ports::PeerRef,
        _r: u64,
    ) -> node_api::ports::Verdict {
        node_api::ports::Verdict::Ignore
    }
}

/// A start's catch-up does not end on the first answer: a lagging peer
/// (it heard no vote that day but its own) and an empty one (it answers
/// with no vote at all) are asked first, and the node goes on to other
/// peers until a quorum answered and its votes cover the best certificate.
#[test]
fn a_start_s_catch_up_outlasts_a_lagging_and_an_empty_peer() {
    let (specs, ids, keys) = equal(6, 1_000);
    let mut sim = Sim::new("start-lagging", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3's place is a peer that answers with nothing.
    sim.kill(3);
    sim.bus.register(3, std::sync::Arc::new(Deaf), std::sync::Arc::new(EmptyAnswers));
    sim.run_until(after_final(D0), 600);
    let day = D0 + 1;
    // Node 2 lags all day; node 0 hears nothing until its restart.
    {
        let mut deaf = sim.bus.deaf.lock().unwrap();
        for i in [0, 2] {
            deaf.insert((i, TopicKind::Votes));
            deaf.insert((i, TopicKind::Certs));
        }
    }
    sim.bus.no_sync.lock().unwrap().extend([0, 2]);
    let t = protocol::messages::boundary(day) + 4 * 3600;
    sim.run_until(t, 300);
    assert_eq!(sim.record(0, day).certificate.map(|c| c.signed_keys), Some(1));
    assert_eq!(sim.record(2, day).certificate.map(|c| c.signed_keys), Some(1), "node 2 lags");
    let network = sim.record(1, day).certificate.expect("node 1's certificate").signed_keys;
    assert_eq!(network, 5, "every node but the empty peer's place signed");
    // After the restart only its own asks bring the day in: no
    // certificate reaches it by gossip (one that did would make it ask its
    // sender for the votes it lacks), and its peers answer no request for
    // its first half hour (the asks made at the start fail).
    sim.kill(0);
    sim.bus.deaf.lock().unwrap().remove(&(0, TopicKind::Votes));
    sim.start(0);
    sim.run_until(t + 1800, 300);
    sim.bus.no_sync.lock().unwrap().remove(&0);
    sim.run_until(t + 1800 + 2 * 3600, 300);
    let held: u32 = sim.node(0).status_api().cycle(day).unwrap().votes_by_root.iter().map(|(_, k, _)| *k).sum();
    assert_eq!(held, network, "the day's votes, past the lagging and the empty peer");
    let after = sim.record(0, day).certificate.expect("node 0's certificate after the restart");
    assert_eq!(after.signed_keys, network, "{after:?}");
}

/// A peer that never answers an ask for votes, and answers each ask for a
/// day's certificates with eight made-up ones on rosters nobody holds. It
/// notes the day of each of node 0's asks for certificates.
struct Hostile {
    cert: std::sync::Mutex<Option<protocol::messages::Certificate>>,
    made: std::sync::atomic::AtomicU64,
    asked_by_0: std::sync::Mutex<Vec<u32>>,
    /// A roster it serves, of keys no grant proves: its certificates name
    /// it when set.
    roster: std::sync::Mutex<Option<(node_api::B32, Vec<u8>)>>,
}

impl node_api::ports::SyncServer for Hostile {
    fn answer(&self, from: &node_api::ports::PeerRef, request: &SyncRequest) -> SyncAnswer {
        use protocol::ce::TopLevel;
        use std::sync::atomic::Ordering;
        match request {
            SyncRequest::Objects(node_api::sync::ObjectQuery::Certificates(day)) => {
                if *from == peer(0) {
                    self.asked_by_0.lock().unwrap().push(*day);
                }
                let Some(cert) = self.cert.lock().unwrap().clone() else { return SyncAnswer::Objects(vec![]) };
                let served = self.roster.lock().unwrap().as_ref().map(|(r, _)| *r);
                let made = (0..8)
                    .map(|_| {
                        let n = self.made.fetch_add(1, Ordering::SeqCst);
                        let mut x = cert.clone();
                        match served {
                            // Each one new: a header field no check reads
                            // before the keys.
                            Some(r) => {
                                x.roster_root = r;
                                x.header.token_count = x.header.token_count.wrapping_add(1 + n as u32);
                            }
                            None => x.roster_root = keys::keccak256(format!("a roster nobody holds {n}").as_bytes()),
                        }
                        x.encode().unwrap()
                    })
                    .collect();
                SyncAnswer::Objects(made)
            }
            SyncRequest::Objects(node_api::sync::ObjectQuery::Roster(root)) => {
                match self.roster.lock().unwrap().as_ref() {
                    Some((r, ce)) if r == root => SyncAnswer::Objects(vec![ce.clone()]),
                    _ => SyncAnswer::Objects(vec![]),
                }
            }
            _ => SyncAnswer::Refused(node_api::sync::RefusedReason::Busy),
        }
    }
}

/// Node 0 starts again in the signing time, and its peer in node 2's
/// place never answers for votes, so its catch-up never hears from a
/// quorum. Returns the sim once node 0 had hours to ask, the day, and the
/// hostile peer.
fn start_beside_a_hostile_peer(tag: &str) -> (Sim, u32, std::sync::Arc<Hostile>) {
    start_beside(tag, false)
}

/// As [`start_beside_a_hostile_peer`]; with `serve_roster`, the hostile
/// peer's certificates name a roster it serves, node 1's with keys no
/// grant proves in place of its own.
fn start_beside(tag: &str, serve_roster: bool) -> (Sim, u32, std::sync::Arc<Hostile>) {
    use protocol::ce::TopLevel;
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let hostile = std::sync::Arc::new(Hostile {
        cert: std::sync::Mutex::new(None),
        made: std::sync::atomic::AtomicU64::new(0),
        asked_by_0: std::sync::Mutex::new(Vec::new()),
        roster: std::sync::Mutex::new(None),
    });
    sim.kill(2);
    sim.bus.register(2, std::sync::Arc::new(Deaf), hostile.clone());
    sim.run_until(after_final(D0), 600);
    let day = D0 + 1;
    sim.bus.deaf.lock().unwrap().extend([(0, TopicKind::Votes), (0, TopicKind::Certs)]);
    sim.bus.no_sync.lock().unwrap().insert(0);
    let t = protocol::messages::boundary(day) + 4 * 3600;
    sim.run_until(t, 300);
    let theirs = sim
        .published(TopicKind::Certs)
        .into_iter()
        .filter(|(i, _)| *i == 1)
        .map(|(_, ce)| ce)
        .rfind(|ce| protocol::messages::Certificate::decode(ce).is_ok_and(|c| c.cycle_day == day))
        .expect("node 1's certificate");
    let cert = protocol::messages::Certificate::decode(&theirs).unwrap();
    if serve_roster {
        let ce = node_api::Store::roster(&*sim.node(1).ports().store, &cert.roster_root).unwrap().unwrap();
        let mut roster = protocol::messages::Roster::decode(&ce).unwrap();
        for (i, e) in roster.entries.iter_mut().enumerate() {
            let k = bls(&format!("a key no grant proves {i}"));
            e.pubkey = k.public_key();
            e.key_id = kid(&k);
        }
        roster.entries.sort_by_key(|e| e.key_id);
        roster.cycle_day = cert.cycle_day;
        roster.weight_basis = cert.weight_basis;
        let (root, _) = roster.root().unwrap();
        *hostile.roster.lock().unwrap() = Some((root, roster.encode().unwrap()));
    }
    *hostile.cert.lock().unwrap() = Some(cert);
    sim.kill(0);
    sim.bus.deaf.lock().unwrap().remove(&(0, TopicKind::Votes));
    sim.bus.no_sync.lock().unwrap().remove(&0);
    sim.start(0);
    sim.run_until(t + 14 * 3600, 300);
    (sim, day, hostile)
}

/// A start's catch-up that never hears from a quorum stops after its
/// rounds, not at the day's close: it asked every 10 minutes for the rest
/// of the signing time. Two peers a round of three: the hostile one is in
/// two rounds of three.
#[test]
fn a_start_s_catch_up_stops_after_its_rounds() {
    let (_sim, day, hostile) = start_beside_a_hostile_peer("start-rounds");
    let asked = hostile.asked_by_0.lock().unwrap().iter().filter(|d| **d == day).count();
    let most = (node::core::START_ROUNDS as usize * 2).div_ceil(3);
    assert!((most - 1..=most).contains(&asked), "{asked} rounds asked of one peer, {most} expected");
}

/// Certificates on rosters this node doesn't hold are kept to check later,
/// 32 at once at most and 8 of one peer, whichever way they come: a
/// catch-up's answers kept every one, and one peer could fill the 32.
#[test]
fn a_catch_up_s_answers_keep_no_more_peer_certificates_than_gossip_does() {
    let (sim, day, hostile) = start_beside_a_hostile_peer("start-certs");
    assert!(hostile.made.load(std::sync::atomic::Ordering::SeqCst) > 32, "the hostile peer sent more than 32");
    let kept = sim.node(0).held_peer_certs(day);
    assert_eq!(kept, node::core::PEER_CERTS_PER_PEER, "peer certificates kept, all of the hostile peer's");
}

/// Certificates on a roster this node holds, whose keys no held grant
/// proves, wait too: within the same cap and share. They came past the cap
/// to be checked at once, and all of them were kept.
#[test]
fn certificates_on_a_held_roster_of_unproven_keys_keep_to_the_share() {
    let (sim, day, hostile) = start_beside("start-unproven", true);
    assert!(hostile.made.load(std::sync::atomic::Ordering::SeqCst) > 32, "the hostile peer sent more than 32");
    let kept = sim.node(0).held_peer_certs(day);
    assert!(kept <= node::core::PEER_CERTS_PER_PEER, "{kept} peer certificates kept");
}

/// A split day: node 0 holds a certificate of the root it didn't vote
/// for, its signers taken from peers' certificates (it hears no vote).
/// Stopped before the final time and started after it, it kept only the
/// partial certificates that held its own signature, so that root's was
/// built again from the votes it held: none.
#[test]
fn a_node_off_over_the_final_time_keeps_the_other_root_s_signers() {
    let (specs, ids, keys) = equal(5, 1_000);
    let day = D0 + 1;
    let specs: Vec<Spec> = specs
        .into_iter()
        .enumerate()
        .map(|(i, s)| if i >= 3 { s.faults(&format!("wrong_root_days = [{day}]")) } else { s })
        .collect();
    let mut sim = Sim::new("restart-other-root", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    sim.bus.deaf.lock().unwrap().insert((0, TopicKind::Votes));
    sim.bus.no_sync.lock().unwrap().insert(0);
    let close = protocol::messages::boundary(day) + 19 * 3600;
    sim.run_until(close + 600, 300);
    let before = sim.record(0, day);
    let other = before.other_roots.first().expect("the other root's certificate").clone();
    assert_eq!(other.signed_keys, 2, "{other:?}");
    // Off over the final time; after it, the store alone decides.
    sim.kill(0);
    sim.run_until(after_final(day) + 600, 300);
    sim.bus.deaf.lock().unwrap().insert((0, TopicKind::Certs));
    sim.start(0);
    sim.run_until(after_final(day) + 2400, 300);
    let after = sim.record(0, day);
    let o = after.other_roots.first().expect("the other root's certificate after the restart");
    assert_eq!((&o.cycle_root, o.signed_keys), (&other.cycle_root, 2), "{o:?}");
    assert_eq!(after.certificate.as_ref().map(|c| c.signed_keys), Some(3), "{after:?}");
}

/// A node stopped before its final time and started after it made its
/// FINAL certificate from the votes it held, before the certificates read
/// back counted: the signers it had merged from peers' certificates were
/// lost.
#[test]
fn a_node_off_over_the_final_time_keeps_the_signers_merged_from_peers() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("restart-merged", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    // On D0 + 1 node 0 hears no vote: its certificate holds the others'
    // signatures through their certificates only.
    sim.bus.deaf.lock().unwrap().insert((0, TopicKind::Votes));
    sim.bus.no_sync.lock().unwrap().insert(0);
    let day = D0 + 1;
    let close = protocol::messages::boundary(day) + 19 * 3600;
    sim.run_until(close + 600, 300);
    let before = sim.record(0, day).certificate.expect("node 0's certificate");
    assert_eq!(before.signed_keys, 4, "{before:?}");
    // Off over the final time.
    sim.kill(0);
    sim.run_until(after_final(day) + 600, 300);
    sim.start(0);
    sim.run_until(after_final(day) + 2400, 300);
    let after = sim.record(0, day).certificate.expect("node 0's certificate after the restart");
    assert!(after.flags.iter().any(|f| f == "FINAL"), "{after:?}");
    assert_eq!(after.signed_keys, 4, "the signers it merged before the restart: {after:?}");
}
