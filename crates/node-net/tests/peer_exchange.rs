//! Peer exchange (the peer-to-peer release, steps 2 and 3), in one process
//! over `/memory`: a home's onion host signs its own record and answers
//! `/6529/validator/1/peers`, with that record only, to the peers it dialed
//! and to peers with a useful delivery; its session host refuses every such
//! request; a relay (a rack with the relay service) answers any peer and
//! asks every peer, and keeps what peers that came in give it apart. No Tor
//! here, so each host's onion reach is given
//! ([`node_net::P2pNetwork::set_onion_reach`]).

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::{Network, PeerRef, TopicKind};
use node_net::network::{OnionDown, OnionReach};
use node_net::records::{self, Answer, PeerRecord, RecordState, Source};
use node_net::P2pNetwork;
use p2p::{HostConfig, Identity, Multiaddr, PeerId};
use protocol::ce::TopLevel;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";
const ASK: Duration = Duration::from_secs(20);

fn up() -> OnionReach {
    OnionReach::Up { addr: ONION.parse().unwrap() }
}

/// A made-up onion address of its own for each `n`.
fn onion_n(n: u8) -> String {
    let c = (b'a' + n) as char;
    format!("/onion3/{}:6529", std::iter::repeat_n(c, 56).collect::<String>())
}

/// A relay: a rack with the relay service on, dialing `dial`, its own
/// record at a made-up onion address once it has one, which address books
/// dial at its `/memory` address. It asks its peers again every second
/// here.
fn relay_node(name: &str, n: u8, dial: Vec<Multiaddr>) -> Node {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    hc.bootstrap = dial;
    let mut cfg = config(Mode::Rack);
    cfg.p2p.relay_service = true;
    let timings = node_net::exchange::Timings { ask_every: Duration::from_secs(1), ..exchange_timings() };
    let net = Arc::new(
        P2pNetwork::with_host_config(params(cfg, &tmp(name)), hc)
            .with_exchange_timings(timings)
            .with_book_addrs(book_addrs()),
    );
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    register_onion(&onion_n(n), addr.clone());
    net.set_onion_reach(OnionReach::Up { addr: onion_n(n).parse().unwrap() });
    eventually("the relay's own record", || net.own_record().is_some());
    let id = net.local_peer().unwrap();
    Node { net, fake, addr, id }
}

/// The record held of `peer` and its bucket, once there is one.
fn held(net: &P2pNetwork, peer: &PeerRef, source: Source) -> PeerRecord {
    let mut got = None;
    eventually(&format!("a record of {} held, {source:?}", peer.0), || {
        got = net.held_record(peer).filter(|(_, s)| *s == source);
        got.is_some()
    });
    PeerRecord::decode(&got.unwrap().0).unwrap()
}

fn names(rs: &[Vec<u8>]) -> Vec<String> {
    rs.iter().map(|b| PeerRecord::decode(b).unwrap().peer_id().unwrap().to_base58()).collect()
}

/// The records of an answer, which must be one.
fn records_of(a: Answer) -> Vec<Vec<u8>> {
    match a {
        Answer::Records(r) => r,
        Answer::Refused => panic!("refused"),
    }
}

/// The onion host's own record, once it has made one.
fn own_record(home: &Home) -> Vec<u8> {
    let mut own = None;
    eventually("the onion host's own record", || {
        own = home.net.own_record();
        own.is_some()
    });
    own.unwrap()
}

/// A peer the onion host dialed is answered at once, with the host's own
/// record first; a peer that came in and did nothing else (a stranger) is
/// refused. When the service goes down, the next look makes an
/// `unreachable` record, the next answer holds it, and the peer that held
/// the `open` one replaces it. Without the rule for dialed peers, x is
/// refused; without the stranger's refusal, y is answered; without the
/// unreachable record going out, x keeps the open one.
#[test]
fn peers_are_answered_if_dialed_and_strangers_are_refused() {
    let x = memory_node("x-dialed");
    let y = memory_node("y-stranger");
    let home = Home::new("peers-dialed", vec![], vec![x.dial_addr()]);
    home.net.set_onion_reach(up());
    let own = own_record(&home);
    y.net.dial(home.onion_dial()).unwrap();
    eventually("x and y reach the onion host", || {
        x.net.peers().contains(&home.onion()) && y.net.peers().contains(&home.onion())
    });

    let got = records_of(x.net.ask_records(&home.onion(), ASK).unwrap());
    assert_eq!(got.first(), Some(&own), "the dialed peer gets the host's own record first");
    let r = records::verify(&got[0], &home.net.params().network.network_id, NOW, None).unwrap();
    assert_eq!(r.peer_id().map(|p| p.to_base58()), Some(home.onion().0), "signed by the onion host");
    assert_eq!(r.addrs, vec![ONION.parse::<Multiaddr>().unwrap()]);
    assert_eq!(y.net.ask_records(&home.onion(), ASK).unwrap(), Answer::Refused, "a stranger");

    let open = held(&x.net, &home.onion(), Source::Inbound);
    assert_eq!(open.state, RecordState::Open, "x holds the open record");

    home.net.set_onion_reach(OnionReach::Down { reason: OnionDown::FailingTests, since_unix: NOW });
    eventually("the unreachable record", || {
        home.net.own_record().is_some_and(|b| PeerRecord::decode(&b).unwrap().state == RecordState::Unreachable)
    });
    let after = records_of(x.net.ask_records(&home.onion(), ASK).unwrap());
    assert!(!after.contains(&own), "the open record is not handed out");
    let now_held = held(&x.net, &home.onion(), Source::Inbound);
    assert_eq!((now_held.state, now_held.seq), (RecordState::Unreachable, open.seq + 1), "x replaced it");
}

/// A home's session host never answers `/peers`, not even to a peer it
/// dialed itself; the onion host answers that same peer. The node is never
/// asked. Given an exchange of its own, the session host would answer x.
#[test]
fn the_session_host_never_serves_peers() {
    let x = memory_node("x-both");
    let home = Home::new("peers-session", vec![x.dial_addr()], vec![x.dial_addr()]);
    home.net.set_onion_reach(up());
    let own = own_record(&home);
    eventually("x and both hosts", || x.net.peers().len() == 2);
    let asked = home.fake.asked.lock().unwrap().len();
    assert_eq!(x.net.ask_records(&home.session, ASK).unwrap(), Answer::Refused, "the session host refuses");
    assert_eq!(records_of(x.net.ask_records(&home.onion(), ASK).unwrap())[0], own, "the onion host answers");
    assert_eq!(home.fake.asked.lock().unwrap().len(), asked, "the node was never asked");
}

/// A peer that came in is answered once it has made a useful delivery (a
/// vote this host accepted first from it) and been connected for the
/// delivery wait (2 s here, 10 minutes in a release); one connected as long
/// with nothing delivered is refused. Without the delivery rule, w is
/// answered.
#[test]
fn a_peer_that_came_in_is_answered_after_a_useful_delivery() {
    let z = memory_node("z-useful");
    let w = memory_node("w-idle");
    let home = Home::new("peers-useful", vec![], vec![]);
    home.net.set_onion_reach(up());
    let own = own_record(&home);
    z.net.dial(home.onion_dial()).unwrap();
    w.net.dial(home.onion_dial()).unwrap();
    eventually("z and w reach the onion host", || home.net.status().onion_host_peers == 2);
    eventually("z's votes mesh", || z.net.status().mesh_peers >= 1);

    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [9; 32], None, &f.nid).encode().unwrap();
    publish(&z, TopicKind::Votes, &v);
    let end = std::time::Instant::now() + WAIT;
    while !home.accepted(Duration::from_millis(500)).contains(&v) {
        assert!(std::time::Instant::now() < end, "the onion host never took z's vote");
    }
    std::thread::sleep(exchange_timings().useful_after + Duration::from_millis(500));

    assert_eq!(records_of(z.net.ask_records(&home.onion(), ASK).unwrap()).first(), Some(&own));
    assert_eq!(w.net.ask_records(&home.onion(), ASK).unwrap(), Answer::Refused, "nothing delivered");
}

/// Never in a record or an answer: the session host's peer ID or its key,
/// an account, a key ID or a key statement. Every record of the answer is
/// signed by the onion host and verifies. The node is never asked.
#[test]
fn no_answer_names_the_session_host_or_an_account() {
    let x = memory_node("x-scan");
    let home = Home::new("peers-scan", vec![x.dial_addr()], vec![x.dial_addr()]);
    let f = Fixture::new(&[10, 20]);
    let statement = b"key statement 7f3c peer-keys marker".to_vec();
    home.fake.held.lock().unwrap().peer_keys = Some(vec![statement.clone()]);
    home.net.set_onion_reach(up());
    own_record(&home);
    eventually("x and both hosts", || x.net.peers().len() == 2);
    let asked = home.fake.asked.lock().unwrap().len();

    let got = records_of(x.net.ask_records(&home.onion(), ASK).unwrap());
    assert!(!got.is_empty());
    let session = PeerId::from_str(&home.session.0).unwrap().to_bytes();
    // An Ed25519 peer ID's last 32 bytes are its public key.
    let session_key = &session[session.len() - 32..];
    let mut forbidden: Vec<(&str, Vec<u8>)> = vec![
        ("the session host's peer ID", session.clone()),
        ("the session host's key", session_key.to_vec()),
        ("the session host's peer ID, as text", home.session.0.as_bytes().to_vec()),
        ("a key statement", statement.clone()),
    ];
    for k in &f.keys {
        forbidden.push(("a key ID", k.public_key().key_id().to_vec()));
    }
    for g in &f.grants {
        forbidden.push(("an account", g.account.0.to_vec()));
    }
    let nid = home.net.params().network.network_id;
    for bytes in &got {
        let r = records::verify(bytes, &nid, NOW, None).expect("every record verifies");
        assert_eq!(r.peer_id().map(|p| p.to_base58()), Some(home.onion().0), "signed by the onion host");
        assert_eq!(PeerRecord::decode(bytes).unwrap().encode().unwrap(), *bytes, "the listed fields and nothing else");
        for (what, needle) in &forbidden {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_slice()), "{what} in a record");
        }
    }
    assert_eq!(home.fake.asked.lock().unwrap().len(), asked, "the node was never asked");
    assert_ne!(home.session, PeerRef(home.onion().0));
}

/// The production shape: a home's onion host dials a relay (a rack with the
/// relay service on) that dials nobody. The home asks the relay and is
/// answered, so it holds the relay's record. The relay asks the home, which
/// answers it because the home dialed it, so the relay holds the home's
/// record, apart, and hands it to nobody before its feeler reached the
/// home's onion (never here: no book dials the made-up `ONION`): a stranger
/// that asks the relay gets the relay's own record and not the home's.
#[test]
fn a_home_and_the_relay_it_dials_trade_records() {
    let r = relay_node("gate-relay", 1, vec![]);
    let home = Home::new("gate-home", vec![], vec![r.dial_addr()]);
    home.net.set_onion_reach(up());
    own_record(&home);
    let relays = held(&home.net, &r.id, Source::Dialed);
    assert_eq!(relays.addrs, vec![onion_n(1).parse::<Multiaddr>().unwrap()]);
    assert!(relays.roles.relay);
    let homes = held(&r.net, &home.onion(), Source::Inbound);
    assert_eq!(homes.addrs, vec![ONION.parse::<Multiaddr>().unwrap()]);
    let y = memory_node("gate-stranger");
    y.net.dial(r.dial_addr()).unwrap();
    eventually("the stranger reaches the relay", || y.net.peers().contains(&r.id));
    let got = names(&records_of(y.net.ask_records(&r.id, ASK).unwrap()));
    assert!(got.contains(&r.id.0), "the relay's own record");
    assert!(!got.contains(&home.onion().0), "a record from a peer that came in, never reached, is never handed on");
}

/// A home's record reaches another home through a relay once the relay's
/// feeler reached the first home's onion (piece B): the relay hands on the
/// Tried entries of its book's sample. Without the feeler carried out, or
/// without the relay's answer from its book, the second home never holds
/// it.
#[test]
fn a_home_takes_the_records_of_the_homes_its_relay_reached() {
    let r = relay_node("chain-relay", 3, vec![]);
    let first = Home::new("chain-first", vec![], vec![r.dial_addr()]);
    register_onion(&onion_n(4), first.onion_dial());
    first.net.set_onion_reach(OnionReach::Up { addr: onion_n(4).parse().unwrap() });
    own_record(&first);
    held(&r.net, &first.onion(), Source::Inbound);
    let first_id = node_net::sm::address_book::Peer(first.onion().0.parse().unwrap());
    eventually("the relay's sample holds the home its feeler reached", || {
        r.net.address_book().and_then(|b| b.sample).is_some_and(|s| s.peers.contains(&first_id))
    });
    let t = node_net::exchange::Timings { ask_every: Duration::from_secs(1), ..exchange_timings() };
    let second = Home::with("chain-second", vec![], vec![r.dial_addr()], t, config(Mode::Rack));
    let got = held(&second.net, &first.onion(), Source::Dialed);
    assert_eq!(got.addrs, vec![onion_n(4).parse::<Multiaddr>().unwrap()]);
}

/// A home answers with its own record only (step 3, N-L9). It holds and
/// reaches the relay it dialed, and a peer it dialed that asks it gets one
/// record, the home's own, never the relay's. So no asker learns whom the
/// home talks to. Without the rule, the relay's record is in the answer.
#[test]
fn a_home_answers_with_its_own_record_only() {
    let r = relay_node("own-relay", 6, vec![]);
    let x = memory_node("own-asker");
    let home = Home::new("own-home", vec![], vec![r.dial_addr(), x.dial_addr()]);
    home.net.set_onion_reach(up());
    let own = own_record(&home);
    held(&home.net, &r.id, Source::Dialed);
    eventually("the home reaches the relay and x", || {
        r.net.peers().contains(&home.onion()) && x.net.peers().contains(&home.onion())
    });
    assert_eq!(records_of(x.net.ask_records(&home.onion(), ASK).unwrap()), vec![own]);
}

/// A relay's `/peers` answers wait behind its daily votes (step 3, piece
/// A): an ask just after the relay published a vote is answered about a
/// second later, and one with no vote about is answered at once. A refusal
/// goes at once, vote or not. Without the hold wired to the host's votes,
/// both answers go at once; held, the refusal would wait too.
#[test]
fn a_relays_answer_waits_a_second_after_its_vote() {
    let y = memory_node("hold-asker");
    let z = memory_node("hold-asker-2");
    let r = relay_dialing("hold-relay", 7, vec![y.dial_addr(), z.dial_addr()], exchange_timings(), None);
    eventually("the relay reaches y and z", || y.net.peers().contains(&r.id) && z.net.peers().contains(&r.id));
    eventually("the relay's votes mesh", || r.net.status().mesh_peers >= 2);
    let asked = |n: &Node, answered: bool| {
        let t = std::time::Instant::now();
        let got = n.net.ask_records(&r.id, ASK).unwrap();
        assert_eq!(matches!(got, Answer::Records(_)), answered, "{got:?}");
        t.elapsed()
    };
    let quick = asked(&y, true);
    assert!(quick < Duration::from_millis(500), "with no vote about: {quick:?}");
    let f = Fixture::new(&[10]);
    publish(&r, TopicKind::Votes, &vote(&f.keys[0], DAY, [9; 32], None, &f.nid).encode().unwrap());
    // y again: a second ask within 50 minutes, refused at once.
    let refused = asked(&y, false);
    let held = asked(&z, true);
    assert!(refused < Duration::from_millis(300), "a refusal right after a vote: {refused:?}");
    assert!(held >= Duration::from_millis(500) && held < Duration::from_secs(3), "after a vote: {held:?}");
}

/// A relay that dials `dial`, with exchange timings `timings` and, if
/// given, its lower-ranked bytes on `budget`: the peers it dials don't ask
/// it of their own accord, so a test's asks are the only ones.
fn relay_dialing(
    name: &str,
    n: u8,
    dial: Vec<Multiaddr>,
    timings: node_net::exchange::Timings,
    budget: Option<Arc<dyn node_net::below_votes::SendBudget>>,
) -> Node {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    hc.bootstrap = dial;
    let mut cfg = config(Mode::Rack);
    cfg.p2p.relay_service = true;
    let mut net = P2pNetwork::with_host_config(params(cfg, &tmp(name)), hc).with_exchange_timings(timings);
    if let Some(b) = budget {
        net = net.with_send_budget(b);
    }
    let net = Arc::new(net);
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    net.set_onion_reach(OnionReach::Up { addr: onion_n(n).parse().unwrap() });
    eventually("the relay's own record", || net.own_record().is_some());
    let id = net.local_peer().unwrap();
    Node { net, fake, addr, id }
}

/// A held answer dropped spends nothing of its asker's limits (step 3,
/// piece A's review, M1). The relay publishes a vote every 0.4 s, so its
/// answers wait; past the longest hold (1 s here, 15 s in a release) the
/// answer to `y` is dropped and `y` gets nothing. Once the votes stop, `y`
/// asks again and is answered, not refused as a second ask within 50
/// minutes. Without the refund, it is refused.
#[test]
fn a_dropped_answer_spends_nothing_of_its_askers_limits() {
    let y = memory_node("drop-asker");
    let timings = node_net::exchange::Timings { held_at_most: Duration::from_secs(1), ..exchange_timings() };
    let r = relay_dialing("drop-relay", 8, vec![y.dial_addr()], timings, None);
    eventually("the relay reaches y", || y.net.peers().contains(&r.id));
    eventually("the relay's votes mesh", || r.net.status().mesh_peers >= 1);
    let f = Fixture::new(&[10, 20, 30, 40, 50, 60, 70]);
    std::thread::scope(|s| {
        s.spawn(|| {
            for (i, k) in f.keys.iter().enumerate() {
                publish(&r, TopicKind::Votes, &vote(k, DAY + i as u32, [6; 32], None, &f.nid).encode().unwrap());
                std::thread::sleep(Duration::from_millis(400));
            }
        });
        std::thread::sleep(Duration::from_millis(200));
        let t = std::time::Instant::now();
        let held = y.net.ask_records(&r.id, ASK);
        let waited = t.elapsed();
        assert!(!matches!(held, Ok(Answer::Records(_))), "dropped, not answered: {held:?}");
        assert!(waited >= Duration::from_millis(800) && waited < Duration::from_secs(5), "{waited:?}");
    });
    std::thread::sleep(Duration::from_millis(1200));
    assert!(matches!(y.net.ask_records(&r.id, ASK).unwrap(), Answer::Records(_)), "answered, not refused");
}

/// A relay's answers draw on its host's send budget: at 500 B/s, of two
/// answers asked at once the second waits about the first's bytes (an own
/// record, some 250 bytes: half a second). On the plan's budget, a rack's
/// 1 MiB/s, both go at once.
#[test]
fn a_relays_answers_draw_on_its_send_budget() {
    let y = memory_node("budget-asker-y");
    let z = memory_node("budget-asker-z");
    let budget: Arc<dyn node_net::below_votes::SendBudget> = Arc::new(node_net::below_votes::Budget::new(500));
    let r = relay_dialing("budget-relay", 9, vec![y.dial_addr(), z.dial_addr()], exchange_timings(), Some(budget));
    eventually("the relay reaches y and z", || y.net.peers().contains(&r.id) && z.net.peers().contains(&r.id));
    let timed = |n: &Node| {
        let t = std::time::Instant::now();
        assert!(matches!(n.net.ask_records(&r.id, ASK).unwrap(), Answer::Records(_)));
        t.elapsed()
    };
    let (ty, tz) = std::thread::scope(|s| {
        let a = s.spawn(|| timed(&y));
        let b = s.spawn(|| timed(&z));
        (a.join().unwrap(), b.join().unwrap())
    });
    let (first, second) = (ty.min(tz), ty.max(tz));
    assert!(first < Duration::from_millis(300), "the first at once: {first:?}");
    assert!(second >= Duration::from_millis(300), "the second waits its turn in the budget: {second:?}");
}

/// A rack without the relay role refuses a peer it didn't dial; a relay
/// answers it.
#[test]
fn a_rack_without_the_relay_role_refuses_a_stranger() {
    let rack = memory_node("plain-rack");
    // The tests share an address map. The chain-first home uses onion 4.
    let r = relay_node("plain-relay", 2, vec![]);
    let y = memory_node("plain-stranger");
    y.dial(&rack);
    y.dial(&r);
    eventually("the stranger reaches both", || y.net.peers().len() == 2);
    assert_eq!(y.net.ask_records(&rack.id, ASK).unwrap(), Answer::Refused);
    assert!(matches!(y.net.ask_records(&r.id, ASK).unwrap(), Answer::Records(_)));
}

/// A withdrawal doesn't wait for a signature (the second review's N-L2).
/// A relay's record is being renewed, slowly here, when its onion goes
/// down: the open record stops going out at the next look, not when the
/// renewal's signature is done.
#[test]
fn a_withdrawal_does_not_wait_for_a_signature() {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    let mut cfg = config(Mode::Rack);
    cfg.p2p.relay_service = true;
    let sign_delay = Duration::from_secs(3);
    let timings = node_net::exchange::Timings { sign_delay, ..exchange_timings() };
    let clock = Arc::new(node_api::ManualClock::at(NOW));
    let mut p = params(cfg, &tmp("withdraw-unwaited"));
    p.clock = clock.clone();
    let net = Arc::new(P2pNetwork::with_host_config(p, hc).with_exchange_timings(timings));
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    net.set_onion_reach(OnionReach::Up { addr: onion_n(5).parse().unwrap() });
    eventually("the relay's own record", || net.own_record().is_some());
    let open = PeerRecord::decode(&net.own_record().unwrap()).unwrap();
    // Half an hour before it expires: the next look renews it, slowly.
    clock.set(open.expires - 1800);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(net.own_record().map(|b| PeerRecord::decode(&b).unwrap().seq), Some(open.seq), "renewing");
    let down = std::time::Instant::now();
    net.set_onion_reach(OnionReach::Down { reason: OnionDown::FailingTests, since_unix: NOW });
    eventually("withdrawn", || net.own_record().is_none());
    assert!(down.elapsed() < sign_delay / 2, "withdrawn in {:?}, not after the signature", down.elapsed());
}

/// Who takes part is wired by host plan (the third review's M-i): a home
/// without Tor runs one host and no onion service, so it makes no record
/// and refuses `/peers` even with its reach up; a rack, the control, makes
/// one. Were every single-host plan given an exchange, the home would.
#[test]
fn a_home_without_tor_takes_no_part_and_a_rack_does() {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    let params = params(config(Mode::Home), &tmp("no-tor-home"));
    assert_eq!(node_net::hosts::plan(&params), node_net::HostPlan::HomeWithoutTor);
    let net = Arc::new(P2pNetwork::with_host_config(params, hc).with_exchange_timings(exchange_timings()));
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    let home = Node { id: net.local_peer().unwrap(), net, fake, addr };
    home.net.set_onion_reach(up());
    let rack = memory_node("no-tor-control");
    rack.net.set_onion_reach(up());
    eventually("the rack's own record", || rack.net.own_record().is_some());
    std::thread::sleep(Duration::from_millis(500));
    assert!(home.net.own_record().is_none(), "a home without Tor makes no record");
    let y = memory_node("no-tor-asker");
    y.dial(&home);
    eventually("the asker reaches the home", || y.net.peers().contains(&home.id));
    assert_eq!(y.net.ask_records(&home.id, ASK).unwrap(), Answer::Refused);
}
