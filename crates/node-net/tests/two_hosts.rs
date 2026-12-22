//! A home's two hosts (the peer-to-peer release, step 1), in one process
//! over `/memory`: the session host carries the home's own messages and
//! requests, the onion host takes other validators' connections and relays
//! theirs, and `sm::home_hosts` stops the onion host while Tor goes through
//! Snowflake. The hosts stand in for a home's: no Tor here, so what the
//! machine looks at is given ([`P2pNetwork::with_two_hosts`]).

mod common;

use common::*;
use node_api::ports::{NetEvent, Network, PeerRef, TopicKind};
use node_api::sync::{ObjectQuery, SyncAnswer, SyncRequest};
use node_net::sm::home_hosts::OnionHost;
use node_net::P2pNetwork;
use protocol::ce::TopLevel;
use std::sync::atomic::Ordering;
use std::time::Duration;

/// The rule this step exists for: the home's own messages leave only
/// through the session host. A peer connected to the onion host alone, with
/// the votes mesh formed, never receives the home's vote; a peer of the
/// session host does. Publishing through the onion host too, or instead,
/// fails it.
#[test]
fn the_homes_own_messages_leave_only_through_the_session_host() {
    let s = memory_node("s");
    let o = memory_node("o");
    // S is the session host's only peer, O the onion host's; S and O don't
    // know each other.
    let home = Home::new("own", vec![s.dial_addr()], vec![]);
    o.net.dial(home.onion_dial()).unwrap();
    eventually("the session host and S", || s.net.peers().contains(&home.session));
    eventually("the onion host and O", || o.net.peers().contains(&home.onion()));
    eventually("O's and S's votes meshes", || o.net.status().mesh_peers >= 1 && s.net.status().mesh_peers >= 1);
    // The node is told of the session host's peer only.
    assert_eq!(home.net.peers(), vec![s.id.clone()]);
    let st = home.net.status();
    assert_eq!((st.peers, st.onion_host_peers), (1, 1));
    assert_eq!(st.onion_host_peer_id.as_deref(), Some(home.onion().0.as_str()));

    let f = Fixture::new(&[10]);
    let own = vote(&f.keys[0], DAY, [3; 32], None, &f.nid).encode().unwrap();
    let home_node =
        Node { net: home.net.clone(), fake: home.fake.clone(), addr: memory_addr(), id: home.session.clone() };
    publish(&home_node, TopicKind::Votes, &own);
    assert!(s.wait_accepted(&own).is_some(), "the session host's peer has the home's vote");
    let at_o: Vec<Vec<u8>> = o
        .drain(Duration::from_secs(3))
        .into_iter()
        .filter_map(|e| if let NetEvent::Accepted(i) = e { Some(i.ce) } else { None })
        .collect();
    assert!(!at_o.contains(&own), "the onion host's peer never got the home's own vote");

    // The onion host relays and delivers what its peers send.
    let theirs = vote(&f.keys[0], DAY, [4; 32], None, &f.nid).encode().unwrap();
    publish(&o, TopicKind::Votes, &theirs);
    assert!(home.accepted(Duration::from_secs(5)).contains(&theirs), "the node got O's vote through the onion host");
}

/// A message both hosts receive reaches the node once.
#[test]
fn a_message_both_hosts_receive_reaches_the_node_once() {
    let x = memory_node("x");
    let home = Home::new("once", vec![x.dial_addr()], vec![]);
    x.net.dial(home.onion_dial()).unwrap();
    eventually("x and both hosts", || x.net.peers().len() == 2);
    eventually("x's votes mesh holds both", || x.net.status().mesh_peers >= 2);
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [5; 32], None, &f.nid).encode().unwrap();
    publish(&x, TopicKind::Votes, &v);
    let got = home.accepted(Duration::from_secs(4));
    assert_eq!(got.iter().filter(|ce| **ce == v).count(), 1, "delivered once");
}

/// Onto Snowflake the onion host stops at once (its peers see it go); the
/// session host carries on. Off Snowflake it starts again, with the same
/// peer ID, once Tor has been off it for the hold. Without the rule the
/// onion host would stay up over Snowflake, and this fails.
#[test]
fn the_onion_host_stops_over_snowflake_and_starts_again_after_the_hold() {
    let s = memory_node("s");
    let o = memory_node("o");
    let home = Home::new("snowflake", vec![s.dial_addr()], vec![]);
    let onion_id = home.onion();
    o.net.dial(home.onion_dial()).unwrap();
    eventually("both hosts have their peer", || {
        s.net.peers().contains(&home.session) && o.net.peers().contains(&onion_id)
    });

    home.snowflake.store(true, Ordering::SeqCst);
    eventually("the onion host stops", || home.net.onion_host_peer().is_none());
    eventually("its peer sees it go", || !o.net.peers().contains(&onion_id));
    assert_eq!(home.net.onion_host_state(), OnionHost::Held { clear_since: None });
    assert_eq!(home.net.status().onion_host_peers, 0);
    assert!(home.net.status().onion_host_peer_id.is_none());
    // The session host carried on.
    assert!(s.net.peers().contains(&home.session));
    std::thread::sleep(Duration::from_secs(2));
    assert!(home.net.onion_host_peer().is_none(), "held while over Snowflake");

    home.snowflake.store(false, Ordering::SeqCst);
    // The machine looks every 100 ms here: for most of the hold it stays
    // down, then it starts.
    let cleared = std::time::Instant::now();
    while cleared.elapsed() < HOLD * 4 / 5 {
        assert!(home.net.onion_host_peer().is_none(), "started {:?} into a hold of {HOLD:?}", cleared.elapsed());
        std::thread::sleep(LOOK / 2);
    }
    eventually("the onion host starts again", || home.net.onion_host_peer().is_some());
    assert_eq!(home.onion(), onion_id, "the same identity");
    assert_eq!(home.net.onion_host_state(), OnionHost::Running);
    o.net.dial(home.onion_dial()).unwrap();
    eventually("its peer reaches it again", || o.net.peers().contains(&onion_id));
}

/// The onion host tells no peer which keys run here, not even one it chose
/// to dial: anyone can reach its onion address, and the keys would tie the
/// address to the account. The node is never asked. (A test home's plan is
/// a rack's, which tells anyone: so without the onion host's own rule this
/// peer gets the statement.)
#[test]
fn the_onion_host_tells_no_peer_which_keys_run_here() {
    let o = memory_node("o-keys");
    let home = Home::new("keys", vec![], vec![o.dial_addr()]);
    home.fake.held.lock().unwrap().peer_keys = Some(vec![b"a statement".to_vec()]);
    eventually("the onion host dialed its chosen peer", || o.net.peers().contains(&home.onion()));
    let asked_before = home.fake.asked.lock().unwrap().len();
    let answer = o.net.request(&home.onion(), &SyncRequest::Objects(ObjectQuery::PeerKeys), Duration::from_secs(20));
    assert_eq!(answer.unwrap(), SyncAnswer::Objects(vec![]), "no keys from the onion host");
    assert_eq!(home.fake.asked.lock().unwrap().len(), asked_before, "the node was not asked");
}

/// Every event the node was told within `d`.
fn events(net: &P2pNetwork, d: Duration) -> Vec<NetEvent> {
    let end = std::time::Instant::now() + d;
    let mut out = Vec::new();
    while std::time::Instant::now() < end {
        if let Some(e) = net.next_event(Duration::from_millis(100)) {
            out.push(e);
        }
    }
    out
}

/// The home's own vote, published through the session host, comes back to
/// the onion host from a peer connected to both, and the onion host
/// forwards it to its other peers like any vote. The node holds its own
/// vote and calls every copy a duplicate, as the real node does: without
/// the onion host knowing the home's own messages, it would relay every
/// vote but the home's, and its peers would learn which keys run here.
#[test]
fn the_onion_host_relays_the_homes_own_vote_when_it_comes_back() {
    let m = memory_node("m-both");
    let o = memory_node("o-only");
    let home = Home::new("relays-own", vec![m.dial_addr()], vec![]);
    let f = Fixture::new(&[10]);
    let own = vote(&f.keys[0], DAY, [6; 32], None, &f.nid);
    // The node holds its own vote from the moment it signs it.
    let held: std::collections::HashSet<String> =
        [format!("{:?}", protocol::messages::Message::Vote(own.clone()))].into_iter().collect();
    *home.fake.holds.lock().unwrap() = Some(held);
    let own = own.encode().unwrap();
    m.net.dial(home.onion_dial()).unwrap();
    o.net.dial(home.onion_dial()).unwrap();
    eventually("m and both hosts, o and the onion host", || m.net.peers().len() == 2 && o.net.peers().len() == 1);
    eventually("the votes meshes", || m.net.status().mesh_peers >= 2 && o.net.status().mesh_peers >= 1);
    let home_node =
        Node { net: home.net.clone(), fake: home.fake.clone(), addr: memory_addr(), id: home.session.clone() };
    publish(&home_node, TopicKind::Votes, &own);
    assert!(m.wait_accepted(&own).is_some());
    assert!(o.wait_accepted(&own).is_some(), "the onion host relayed the home's own vote");
}

/// What the onion host relays reaches the node under a name it can't ask:
/// a peer connected to both hosts would otherwise see the session host ask
/// it about what it sent the onion host. What the session host relays is
/// named by the peer, as before.
#[test]
fn the_node_never_learns_whom_to_ask_from_the_onion_host() {
    let s = memory_node("s-names");
    let o = memory_node("o-names");
    let home = Home::new("names", vec![s.dial_addr()], vec![]);
    o.net.dial(home.onion_dial()).unwrap();
    eventually("both peers", || s.net.peers().len() == 1 && o.net.peers().len() == 1);
    eventually("the votes meshes", || s.net.status().mesh_peers >= 1 && o.net.status().mesh_peers >= 1);
    let f = Fixture::new(&[10]);
    let (via_onion, via_session) = (
        vote(&f.keys[0], DAY, [7; 32], None, &f.nid).encode().unwrap(),
        vote(&f.keys[0], DAY, [8; 32], None, &f.nid).encode().unwrap(),
    );
    publish(&o, TopicKind::Votes, &via_onion);
    publish(&s, TopicKind::Votes, &via_session);
    let mut from = std::collections::HashMap::new();
    let end = std::time::Instant::now() + WAIT;
    while from.len() < 2 && std::time::Instant::now() < end {
        if let Some(NetEvent::Accepted(i)) = home.net.next_event(Duration::from_millis(100)) {
            from.insert(i.ce.clone(), i.from.clone());
        }
    }
    let onion_from = from.get(&via_onion).expect("O's vote reached the node");
    assert!(onion_from.0.starts_with(node_net::gossip::ONION_HOST_FROM), "{onion_from:?}");
    assert_ne!(onion_from, &o.id);
    let ask = SyncRequest::Objects(ObjectQuery::PeerKeys);
    assert!(home.net.request(onion_from, &ask, Duration::from_secs(5)).is_err(), "the node can't ask it");
    assert_eq!(from.get(&via_session), Some(&s.id));
    assert!(home.fake.judged.lock().unwrap().iter().all(|(_, f, _)| *f != o.id.0), "the node never heard O's name");
}

/// The node is told of the session host's peers only, and stopping the
/// onion host tells it of no peer: not of a peer only the onion host had,
/// nor of one the session host still holds.
#[test]
fn stopping_the_onion_host_tells_the_node_of_no_peer() {
    let m = memory_node("m-told");
    let o = memory_node("o-told");
    let home = Home::new("told", vec![m.dial_addr()], vec![]);
    m.net.dial(home.onion_dial()).unwrap();
    o.net.dial(home.onion_dial()).unwrap();
    eventually("m and both hosts, o and the onion host", || m.net.peers().len() == 2 && o.net.peers().len() == 1);
    let mut told = events(&home.net, Duration::from_secs(1));
    home.snowflake.store(true, Ordering::SeqCst);
    eventually("the onion host stops", || home.net.onion_host_peer().is_none());
    told.extend(events(&home.net, Duration::from_secs(2)));
    let about = |p: &PeerRef| {
        told.iter()
            .filter(|e| matches!(e, NetEvent::PeerConnected(x) | NetEvent::PeerDisconnected(x) if x == p))
            .count()
    };
    assert_eq!(about(&o.id), 0, "never told of the onion host's peer");
    assert!(
        !told.iter().any(|e| matches!(e, NetEvent::PeerDisconnected(x) if *x == m.id)),
        "the session host still holds m: {told:?}"
    );
    assert_eq!(home.net.peers(), vec![m.id.clone()]);
}
