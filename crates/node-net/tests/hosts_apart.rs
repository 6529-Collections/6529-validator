//! A home's two hosts keep their `/peers` timing apart (step 3, piece A's
//! review, H1; the coordinator, 10 November). Each host holds its answers
//! behind its own daily votes only, and every refusal goes out at once.
//! With one vote clock for both, any peer could time the onion host's
//! answers against the session host's votes, and the session host's
//! refusals against the onion host's forwards, and so link the onion
//! host's identity to the session host and the validator's keys. The
//! review measured about 1 s after the other host's vote, against 12 to
//! 19 ms (an answer) and 4 ms (a refusal) with nothing about.
//!
//! In each test the session host dials `a` only and the onion host dials
//! `b` only. `a` and `b` never meet, so neither host sees the other's vote
//! on the network.

mod common;

use common::*;
use node_api::ports::{NetEvent, Network, TopicKind};
use node_net::network::OnionReach;
use node_net::records::Answer;
use protocol::ce::TopLevel;
use std::time::{Duration, Instant};

const ASK: Duration = Duration::from_secs(20);
/// Well inside the gap: a step this large shows a hold.
const APART: Duration = Duration::from_millis(300);
const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";

/// The home's own vote, through its session host.
fn publish_home(home: &Home, ce: &[u8]) {
    let end = Instant::now() + WAIT;
    loop {
        match home.net.publish(TopicKind::Votes, ce.to_vec()) {
            Ok(()) => return,
            Err(e) if e.is_transient() && Instant::now() < end => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => panic!("publish: {e}"),
        }
    }
}

fn saw_a_vote(n: &Node) -> bool {
    n.drain(Duration::from_millis(500)).iter().any(|e| matches!(e, NetEvent::Accepted(_)))
}

/// The onion host's answer doesn't wait for the session host's vote: `b`
/// asks it before and right after the home votes, and both answers come
/// within 300 ms. With one clock for both hosts the second waits about a
/// second.
#[test]
fn the_onion_hosts_answer_never_waits_for_the_session_hosts_vote() {
    let a = memory_node("apart-session-peer");
    let b = memory_node("apart-onion-asker");
    let home = Home::new("apart-home", vec![a.dial_addr()], vec![b.dial_addr()]);
    home.net.set_onion_reach(OnionReach::Up { addr: ONION.parse().unwrap() });
    eventually("the home reaches a and b", || {
        a.net.peers().contains(&home.session) && b.net.peers().contains(&home.onion())
    });
    eventually("the session host's votes mesh", || home.net.status().mesh_peers >= 1);
    eventually("the onion host's record", || home.net.own_record().is_some());
    let asked = || {
        let t = Instant::now();
        let got = b.net.ask_records(&home.onion(), ASK).unwrap();
        assert!(matches!(got, Answer::Records(ref r) if r.len() == 1), "the onion host's own record: {got:?}");
        t.elapsed()
    };
    let quick = asked();
    let f = Fixture::new(&[10]);
    publish_home(&home, &vote(&f.keys[0], 3, [9; 32], None, &f.nid).encode().unwrap());
    let after = asked();
    assert!(!saw_a_vote(&b), "b never saw the home's vote");
    eprintln!("hosts_apart: the onion host's answer, {quick:?} with no vote, {after:?} after the session host's");
    assert!(quick < APART, "with no vote about: {quick:?}");
    assert!(after < APART, "right after the session host's vote: {after:?}");
}

/// The session host's refusal doesn't wait, for the onion host's forward
/// or for its own vote: `a` asks it before and after each, and every
/// refusal comes within 300 ms. Held behind one clock for both hosts, the
/// second waits about a second; held behind its own, the third does.
#[test]
fn the_session_hosts_refusal_never_waits_for_a_vote() {
    let a = memory_node("apart2-session-peer");
    let b = memory_node("apart2-onion-peer");
    let home = Home::new("apart2-home", vec![a.dial_addr()], vec![b.dial_addr()]);
    eventually("the home reaches a and b", || {
        a.net.peers().contains(&home.session) && b.net.peers().contains(&home.onion())
    });
    eventually("the session host's votes mesh", || home.net.status().mesh_peers >= 1);
    let asked = || {
        let t = Instant::now();
        assert_eq!(a.net.ask_records(&home.session, ASK).unwrap(), Answer::Refused);
        t.elapsed()
    };
    let quick = asked();
    let f = Fixture::new(&[10, 20]);
    // b hands the onion host a vote, which it takes and forwards.
    publish(&b, TopicKind::Votes, &vote(&f.keys[0], 4, [8; 32], None, &f.nid).encode().unwrap());
    let end = Instant::now() + WAIT;
    while home.accepted(Duration::from_millis(100)).is_empty() {
        assert!(Instant::now() < end, "the onion host never took b's vote");
    }
    let after_forward = asked();
    assert!(!saw_a_vote(&a), "a never saw b's vote");
    publish_home(&home, &vote(&f.keys[1], 5, [7; 32], None, &f.nid).encode().unwrap());
    let after_own = asked();
    eprintln!("hosts_apart: the session host's refusal, {quick:?} with no vote");
    eprintln!("hosts_apart: {after_forward:?} after the onion host's forward, {after_own:?} after its own vote");
    assert!(quick < APART, "with no vote about: {quick:?}");
    assert!(after_forward < APART, "right after the onion host's forward: {after_forward:?}");
    assert!(after_own < APART, "right after its own vote: {after_own:?}");
}
