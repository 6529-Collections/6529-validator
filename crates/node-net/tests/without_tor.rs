//! "Connect without Tor on this network" (B119) end to end: a home node
//! with Tor on, whose Tor never connects (its one way in is a bridge on a
//! documentation address, RFC 5737), and a rack on loopback. The choice is
//! refused until Tor is blocked and while the computer cannot tell its
//! network; once made, the node reaches the rack without Tor and sends it a
//! vote; on another network it goes back to Tor, and back on the chosen
//! one it connects without Tor again, by itself; "Use Tor here again"
//! undoes it; a restart on the chosen network starts without Tor at once.
//! Nothing here reaches the internet.

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::{Network, TopicKind};
use node_net::{NetworkSense, P2pNetwork, WithoutTorHere};
use p2p::{HostConfig, Keypair};
use protocol::ce::TopLevel;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The network the computer is on, as the test sets it.
#[derive(Clone, Default)]
struct TestNetwork(Arc<Mutex<Option<String>>>);

impl TestNetwork {
    fn set(&self, facts: Option<&str>) {
        *self.0.lock().unwrap() = facts.map(str::to_string);
    }
}

impl NetworkSense for TestNetwork {
    fn facts(&self) -> Option<String> {
        self.0.lock().unwrap().clone()
    }
}

/// A Tor client that never connects: its only way in is a bridge on a
/// documentation address.
fn offline_tor(rt: &tokio::runtime::Runtime, dir: &Path) -> p2p::tor::Tor {
    rt.block_on(async {
        let mut s = p2p::tor::TorSettings::in_dir(dir.join("tor"));
        s.bridges = vec!["192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        s.trust_all_file_permissions = true;
        p2p::tor::Tor::new(&s)
    })
    .unwrap()
}

/// The home node: Tor on, the rack as its only bootstrap peer, its Tor
/// judged blocked once `blocked_after` passed without a connection.
fn home(dir: &Path, rack: &Node, tor: p2p::tor::Tor, here: Arc<WithoutTorHere>, blocked_after: Duration) -> P2pNetwork {
    let mut cfg = config(Mode::Home);
    cfg.tor.enabled = Some(true);
    cfg.p2p.replace_bootstrap = true;
    cfg.p2p.bootstrap = vec![format!("rack-op={}", rack.dial_addr())];
    let mut p = params(cfg, dir);
    p.tor = Some(tor);
    let net = P2pNetwork::new(p)
        .unwrap()
        .with_tor_blocked_after(blocked_after)
        .with_network_check_every(Duration::from_millis(200));
    net.set_without_tor(here);
    net
}

#[test]
fn the_holders_choice_holds_on_that_network_only() {
    let mut rc = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    rc.announce_private_addrs = true;
    rc.quic = false;
    let rack = start("rack", rc, "/ip4/127.0.0.1/tcp/0".parse().unwrap());
    eventually("the rack listens", || !rack.net.listen_addrs().is_empty());
    let rack = Node { addr: rack.net.listen_addrs()[0].clone(), ..rack };

    let tor_rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tmp("without-tor");
    let net = TestNetwork::default();
    let book = dir.join("network").join(node_net::without_tor::BOOK_FILE);
    let switch = Arc::new(AtomicBool::new(false));
    let here = Arc::new(WithoutTorHere::at(&book, Box::new(net.clone()), switch.clone()));
    let tor = offline_tor(&tor_rt, &dir);

    // Never before Tor is blocked: a node whose Tor is judged blocked only
    // after an hour, so these checks can't race the judgement (CI, 10 Nov:
    // with 1 s the judgement came before the first status read).
    let here0 = Arc::new(WithoutTorHere::at(&book, Box::new(net.clone()), Arc::new(AtomicBool::new(false))));
    let early = home(&dir, &rack, tor.clone(), here0.clone(), Duration::from_secs(3600));
    let fake = Arc::new(FakeNode::default());
    early.start(fake.clone(), fake).unwrap();
    let s = early.status();
    assert_eq!(s.without_tor_here, Some(false));
    assert_eq!(s.tor_state, "BOOTSTRAPPING");
    net.set(Some("gateway-mac 02:00:00:00:00:0a"));
    let e = early.connect_without_tor(true).unwrap_err().to_string();
    assert!(e.contains("still trying to connect"), "{e}");
    assert!(!here0.is_on() && here0.networks() == 0);
    early.shutdown();
    drop(early);

    // Once Tor is blocked (after 1 s here), and never on a network it can't
    // tell.
    let node = home(&dir, &rack, tor.clone(), here.clone(), Duration::from_secs(1));
    let fake = Arc::new(FakeNode::default());
    node.start(fake.clone(), fake).unwrap();
    assert_eq!(node.status().without_tor_here, Some(false));
    eventually("Tor blocked", || node.status().tor_state == "BLOCKED");
    net.set(None);
    let e = node.connect_without_tor(true).unwrap_err().to_string();
    assert!(e.contains("can't tell which network"), "{e}");
    assert!(!here.is_on() && here.networks() == 0);

    // The holder's choice on network A: the rack, without Tor.
    net.set(Some("gateway-mac 02:00:00:00:00:0a"));
    node.connect_without_tor(true).unwrap();
    assert!(here.is_on() && switch.load(std::sync::atomic::Ordering::SeqCst));
    let s = node.status();
    assert_eq!((s.without_tor_here, s.tor_state.as_str()), (Some(true), "OFF"));
    eventually("the home node reaches the rack without Tor", || node.peers().contains(&rack.id));
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [6; 32], None, &f.nid).encode().unwrap();
    let end = std::time::Instant::now() + WAIT;
    while let Err(e) = node.publish(TopicKind::Votes, v.clone()) {
        assert!(e.is_transient() && std::time::Instant::now() < end, "{e}");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(rack.wait_accepted(&v).is_some(), "the vote reached the rack");

    // Network B: back to Tor by itself, so the rack is out of reach.
    net.set(Some("gateway-mac 02:00:00:00:00:0b"));
    eventually("Tor again on another network", || !here.is_on());
    eventually("no peer through the offline Tor", || node.peers().is_empty());
    let s = node.status();
    assert_eq!(s.without_tor_here, Some(false));
    assert_ne!(s.tor_state, "OFF");

    // Back on A: without Tor again, by itself.
    net.set(Some("gateway-mac 02:00:00:00:00:0a"));
    eventually("without Tor again on the chosen network", || here.is_on());
    eventually("the rack again", || node.peers().contains(&rack.id));

    // A restart on A starts without Tor at once.
    node.shutdown();
    drop(node);
    let switch2 = Arc::new(AtomicBool::new(false));
    let here2 = Arc::new(WithoutTorHere::at(&book, Box::new(net.clone()), switch2.clone()));
    let again = home(&dir, &rack, tor, here2.clone(), Duration::from_secs(1));
    let fake = Arc::new(FakeNode::default());
    again.start(fake.clone(), fake).unwrap();
    assert!(here2.is_on(), "the start reads the choice");
    assert_eq!(again.status().tor_state, "OFF");
    eventually("the rack after the restart", || again.peers().contains(&rack.id));

    // Use Tor here again: undone for A, and kept so.
    again.connect_without_tor(false).unwrap();
    assert!(!here2.is_on());
    assert_eq!(again.status().without_tor_here, Some(false));
    assert_eq!(here2.networks(), 0);
    again.shutdown();
    drop(tor_rt);
}

/// A rack, or a home node with Tor off, is never offered the choice.
#[test]
fn only_a_home_node_with_tor_on_has_the_choice() {
    let dir = tmp("without-tor-rack");
    let here = Arc::new(WithoutTorHere::at(
        &dir.join("book.json"),
        Box::new(TestNetwork(Arc::new(Mutex::new(Some("gateway-mac 02:00:00:00:00:0c".into()))))),
        Arc::default(),
    ));
    for mode in [Mode::Rack, Mode::Home] {
        let mut cfg = config(mode);
        cfg.p2p.replace_bootstrap = true;
        let n = P2pNetwork::new(params(cfg, &dir)).unwrap();
        n.set_without_tor(here.clone());
        let fake = Arc::new(FakeNode::default());
        n.start(fake.clone(), fake).unwrap();
        assert_eq!(n.status().without_tor_here, None, "{mode:?}");
        assert!(n.connect_without_tor(true).is_err(), "{mode:?}");
        n.shutdown();
    }
    assert_eq!(here.networks(), 0);
}

/// B119's port 443: a Bootstrap listening on libp2p over WebSocket over TLS
/// with its own self-signed certificate, and a node without Tor that
/// reaches it there and sends it a vote. The certificate is not checked
/// (without vendor/libp2p-websocket's patch the client would refuse it);
/// Noise checks the peer inside, by the peer ID dialed.
#[test]
fn a_node_reaches_a_bootstrap_over_websocket_and_tls() {
    let mut rc = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0/tls/ws".parse().unwrap()]);
    rc.announce_private_addrs = true;
    rc.quic = false;
    rc.wss = Some(p2p::wss::WssServer::self_signed().unwrap());
    let rack = start("rack-wss", rc, "/ip4/127.0.0.1/tcp/0/tls/ws".parse().unwrap());
    eventually("the rack listens over wss", || rack.net.listen_addrs().iter().any(p2p::wss::is_wss));
    let listen = rack.net.listen_addrs().into_iter().find(p2p::wss::is_wss).unwrap();
    assert!(listen.to_string().contains("/tls/ws"), "{listen}");
    let dir = tmp("home-wss");
    let mut cfg = config(Mode::Home);
    cfg.p2p.replace_bootstrap = true;
    cfg.p2p.bootstrap = vec![format!("rack-op={listen}/p2p/{}", rack.id.0)];
    let home = P2pNetwork::new(params(cfg, &dir)).unwrap();
    let fake = Arc::new(FakeNode::default());
    home.start(fake.clone(), fake).unwrap();
    eventually("the node reaches the Bootstrap over wss", || home.peers().contains(&rack.id));
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [5; 32], None, &f.nid).encode().unwrap();
    let end = std::time::Instant::now() + WAIT;
    while let Err(e) = home.publish(TopicKind::Votes, v.clone()) {
        assert!(e.is_transient() && std::time::Instant::now() < end, "{e}");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(rack.wait_accepted(&v).is_some(), "the vote reached the Bootstrap over wss");
    home.shutdown();
}
