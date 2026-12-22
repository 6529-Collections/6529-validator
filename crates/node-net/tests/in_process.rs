//! Several nodes in one process, each a real [`node_net::P2pNetwork`] with
//! its own runtime and libp2p host, connected over `/memory` (or loopback
//! TCP for the devnet and home tests), with a fake node behind each: gossip
//! through the node's validator, the sync protocols through the wire
//! records, and D130's history agreement end to end with real keys, grants,
//! certificates and reports.

mod common;

use common::*;
use node_api::config::{Config, DevnetSection, Mode, NetworkChoice};
use node_api::ports::{HistoryPeers, NetEvent, Network, PeerRef, TopicKind};
use node_api::sync::{GrantQuery, ObjectQuery, RefusedReason, SyncAnswer, SyncRequest};
use node_net::wire::BundlePages;
use node_net::{BootstrapPeer, HistoryClient, P2pNetwork};
use p2p::{AcceptAll, Host, HostConfig, Identity, Keypair, Topic};
use protocol::ce::TopLevel;
use protocol::exclusion::ExclusionBook;
use protocol::messages::{History, Message};
use std::sync::Arc;
use std::time::Duration;

fn connected(a: &Node, b: &Node) {
    eventually("a connection", || a.net.peers().contains(&b.id) && b.net.peers().contains(&a.id));
}

/// A line of three: a - b - c, with their votes meshes formed.
fn line() -> (Node, Node, Node) {
    let (a, b, c) = (memory_node("a"), memory_node("b"), memory_node("c"));
    b.dial(&a);
    c.dial(&b);
    connected(&a, &b);
    connected(&b, &c);
    eventually("votes meshes", || {
        a.net.status().mesh_peers >= 1 && b.net.status().mesh_peers >= 2 && c.net.status().mesh_peers >= 1
    });
    (a, b, c)
}

#[test]
fn gossip_crosses_the_network_once_judged_by_each_node() {
    let (a, b, c) = line();
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [3; 32], None, &f.nid).encode().unwrap();
    publish(&a, TopicKind::Votes, &v);
    let at_b = b.wait_accepted(&v).expect("b accepts the vote");
    let at_c = c.wait_accepted(&v).expect("c accepts it from b");
    assert_eq!((at_b.topic, &at_b.from, at_b.receipt_unix), (TopicKind::Votes, &a.id, NOW));
    assert_eq!(at_c.from, b.id, "c heard it from b, its only peer");
    assert!(matches!(at_c.message, Message::Vote(_)));
    // Published again (a restart): no error, no second delivery.
    a.net.publish(TopicKind::Votes, v.clone()).unwrap();
    assert!(c.drain(Duration::from_secs(1)).iter().all(|e| !matches!(e, NetEvent::Accepted(_))));
    // Each node judged it once, with the protocol time of receipt.
    assert_eq!(b.fake.judged.lock().unwrap().as_slice(), &[(TopicKind::Votes, a.id.0.clone(), NOW)]);
    // The adapter refuses to publish what is not an object of the topic.
    assert!(a.net.publish(TopicKind::Certs, v.clone()).is_err());
    assert!(a.net.publish(TopicKind::Votes, b"junk".to_vec()).is_err());
    assert!(a.net.publish(TopicKind::Proofs, v).is_err(), "no T proofs in 0.1");
    let s = b.net.status();
    assert_eq!((s.peers, s.tor_state.as_str()), (2, "OFF"));
    // Its peers by what each sent in identify: these hosts' default, the
    // name alone (a node's own names its release, hosts.rs).
    eventually("both peers identified", || b.net.status().peer_agents.iter().map(|a| a.peers).sum::<u32>() == 2);
    let agents = b.net.status().peer_agents;
    assert_eq!(agents, [node_api::status::PeerAgents { agent: p2p::protocols::AGENT_VERSION.into(), peers: 2 }]);
}

#[test]
fn invalid_misplaced_and_ignored_gossip_stops_at_the_first_honest_node() {
    let (a, b, c) = line();
    let f = Fixture::new(&[10]);
    let bad = vote(&f.keys[0], DAY, [3; 32], Some([0xFF; 32]), &f.nid).encode().unwrap();
    let ignored = vote(&f.keys[0], DAY, [3; 32], Some([0xEE; 32]), &f.nid).encode().unwrap();
    let good = vote(&f.keys[0], DAY, [4; 32], None, &f.nid).encode().unwrap();
    publish(&a, TopicKind::Votes, &bad);
    publish(&a, TopicKind::Votes, &ignored);
    publish(&a, TopicKind::Votes, &good);
    assert!(c.wait_accepted(&good).is_some());
    let at_c: Vec<Vec<u8>> = c
        .drain(Duration::from_secs(1))
        .into_iter()
        .filter_map(|e| if let NetEvent::Accepted(i) = e { Some(i.ce) } else { None })
        .collect();
    assert!(!at_c.contains(&bad) && !at_c.contains(&ignored));
    assert_eq!(c.fake.judged.lock().unwrap().len(), 1, "c judged only the good vote");

    // A raw host that relays a vote on the certs topic, junk on votes, and
    // a vote on proofs: b's node never sees them, and c receives none.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr]);
    hc.network_id = node_api::NetworkParams::devnet("nettest").unwrap().network_id;
    hc.gossip_heartbeat = Duration::from_millis(100);
    let handle = rt.block_on(async {
        let (host, handle, events) = Host::new(hc, AcceptAll).unwrap();
        host.spawn();
        tokio::spawn(async move {
            let mut events = events;
            while events.recv().await.is_some() {}
        });
        handle.dial(b.dial_addr()).await.unwrap();
        handle
    });
    eventually("the raw host connects", || b.net.peers().len() == 3);
    let before = b.fake.judged.lock().unwrap().len();
    let misplaced = vote(&f.keys[0], DAY, [5; 32], None, &f.nid).encode().unwrap();
    rt.block_on(async {
        for _ in 0..50 {
            if handle.publish(Topic::Certs, misplaced.clone()).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let _ = handle.publish(Topic::Votes, vec![0x53, 0x01, 0, 1, 0]).await;
        let _ = handle.publish(Topic::Proofs, misplaced.clone()).await;
    });
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(b.fake.judged.lock().unwrap().len(), before, "nothing reached b's node");
    let ces: Vec<Vec<u8>> = c
        .drain(Duration::from_millis(500))
        .into_iter()
        .filter_map(|e| if let NetEvent::Accepted(i) = e { Some(i.ce) } else { None })
        .collect();
    assert!(ces.is_empty());
}

#[test]
fn every_sync_protocol_answers_through_the_wire() {
    let (a, b) = (memory_node("sync-a"), memory_node("sync-b"));
    a.dial(&b);
    connected(&a, &b);
    let f = Fixture::new(&[10, 20, 30]);
    let votes: Vec<_> = (0..3).map(|i| vote(&f.keys[i], DAY, f.root(), None, &f.nid)).collect();
    for v in &votes {
        b.fake.hold_vote(v);
    }
    for g in &f.grants {
        b.fake.hold_grant(g, &f.rd);
    }
    let cert = f.certificate(&[0, 1, 2]);
    b.fake.hold_certificate(&cert);
    b.fake.hold_roster(&f.roster);
    let history = History { root: [0xab; 32], count: 20_000 };
    b.fake.hold_report(&f.report(0, history));
    let bundle = bundle_bytes(20_000, 40);
    b.fake.held.lock().unwrap().bundle = Some(BundlePages::new(Arc::new(bundle.clone()), history).unwrap());

    let t = Duration::from_secs(20);
    let ask = |r: SyncRequest| a.net.request(&b.id, &r, t).unwrap();
    let SyncAnswer::Votes { votes: got, more, .. } = ask(SyncRequest::Votes { cycle_day: DAY, after: None }) else {
        panic!()
    };
    assert_eq!(got.len(), 3);
    assert!(!more);
    let mut sorted: Vec<_> = votes.iter().map(|v| (v.key_id, v.encode().unwrap())).collect();
    sorted.sort();
    let after = Some(sorted[0].0);
    let SyncAnswer::Votes { votes: rest, .. } = ask(SyncRequest::Votes { cycle_day: DAY, after }) else { panic!() };
    assert_eq!(rest, sorted[1..].iter().map(|(_, v)| v.clone()).collect::<Vec<_>>());
    let hashes = vec![f.grants[1].grant_hash(&f.rd)];
    assert_eq!(
        ask(SyncRequest::Grants(GrantQuery::ByHash(hashes))),
        SyncAnswer::Grants(vec![f.grants[1].encode().unwrap()])
    );
    let by_account = GrantQuery::ByAccount { account: f.grants[2].account, min_auth_version: 1 };
    assert_eq!(ask(SyncRequest::Grants(by_account)), SyncAnswer::Grants(vec![f.grants[2].encode().unwrap()]));
    assert_eq!(
        ask(SyncRequest::Objects(ObjectQuery::Certificates(DAY))),
        SyncAnswer::Objects(vec![cert.encode().unwrap()])
    );
    let roster = ask(SyncRequest::Objects(ObjectQuery::Roster(cert.roster_root)));
    assert_eq!(roster, SyncAnswer::Objects(vec![f.roster.encode().unwrap()]), "a 3-entry roster");
    assert_eq!(ask(SyncRequest::Objects(ObjectQuery::Roster([9; 32]))), SyncAnswer::Refused(RefusedReason::NotHeld));
    let SyncAnswer::Objects(reports) = ask(SyncRequest::Objects(ObjectQuery::CycleReports(DAY))) else { panic!() };
    assert_eq!(reports.len(), 1);
    assert_eq!(ask(SyncRequest::Objects(ObjectQuery::Evidence(DAY))), SyncAnswer::Objects(vec![]));
    assert_eq!(ask(SyncRequest::Proofs { from: DAY - 3, to: DAY }), SyncAnswer::Proofs(vec![]));
    let page = ask(SyncRequest::History {
        history_root: history.root,
        history_count: history.count,
        from_leaf: 0,
        max_leaves: 8192,
    });
    let SyncAnswer::History { from_leaf: 0, more: true, entries } = page else { panic!("{page:?}") };
    assert!(entries.len() > 8192 * 44);
    // The server saw each request from a, by its peer ID.
    assert!(b.fake.asked.lock().unwrap().iter().all(|(from, _)| *from == a.id.0));
    // A peer not connected, a peer ID that is none.
    let stranger = PeerRef(Keypair::generate_ed25519().public().to_peer_id().to_base58());
    assert!(a.net.request(&stranger, &SyncRequest::Proofs { from: 1, to: 2 }, Duration::from_secs(3)).is_err());
    let bad = a.net.request(&PeerRef("nobody".into()), &SyncRequest::Proofs { from: 1, to: 2 }, t);
    assert!(matches!(bad, Err(node_api::PortError::Invalid(_))));
    // Out of bounds requests never leave.
    assert!(a.net.request(&b.id, &SyncRequest::Grants(GrantQuery::ByHash(vec![])), t).is_err());
}

/// A bundle-shaped byte string of `leaves` leaves of `leaf_len` bytes.
fn bundle_bytes(leaves: u64, leaf_len: usize) -> Vec<u8> {
    let mut b = b"6529HB\x00\x01".to_vec();
    b.extend_from_slice(&[0; 8 + 32 + 8 + 32 + 8]);
    b.extend_from_slice(&leaves.to_be_bytes());
    for i in 0..leaves {
        b.extend_from_slice(&(leaf_len as u32).to_be_bytes());
        b.extend(std::iter::repeat_n((i % 251) as u8, leaf_len));
    }
    let h = keys::keccak256(&b);
    b.extend_from_slice(&h);
    b
}

/// Serving nodes that hold cycle DAY: the STRONG certificate signed by
/// every key, its roster, the grants, the CycleReports of keys 0-2
/// reporting `history`, and the bundle.
fn serving(name: &str, f: &Fixture, history: History, bundle: &[u8]) -> Node {
    let n = memory_node(name);
    n.fake.hold_certificate(&f.certificate(&[0, 1, 2, 3]));
    n.fake.hold_roster(&f.roster);
    for g in &f.grants {
        n.fake.hold_grant(g, &f.rd);
    }
    for i in 0..3 {
        n.fake.hold_report(&f.report(i, history));
    }
    n.fake.held.lock().unwrap().bundle = Some(BundlePages::new(Arc::new(bundle.to_vec()), history).unwrap());
    n
}

fn op(n: &Node, operator: &str) -> BootstrapPeer {
    let peer: p2p::PeerId = n.id.0.parse().unwrap();
    BootstrapPeer { operator: operator.into(), addr: n.dial_addr(), peer }
}

#[test]
fn a_joining_node_takes_the_history_two_operators_agree_on() {
    let f = Fixture::new(&[10, 10, 10, 10]);
    let history = History { root: [0x6a; 32], count: 12_000 };
    let bundle = bundle_bytes(12_000, 60);
    let s1 = serving("hist-s1", &f, history, &bundle);
    let s2 = serving("hist-s2", &f, history, &bundle);
    let s3 = serving("hist-s3", &f, history, &bundle);
    // A fourth peer that holds nothing: it counts against, and 3 of 4 is
    // still a strict majority.
    let empty = memory_node("hist-empty");
    let joiner = memory_node("hist-joiner");
    for s in [&s1, &s2, &s3, &empty] {
        joiner.dial(s);
        connected(&joiner, s);
    }
    let net: Arc<dyn Network> = joiner.net.clone();
    let canonical = |_: u64, _: &[u8; 32]| true;
    let client = HistoryClient::new(net.clone(), &[op(&s1, "op-a"), op(&s2, "op-a"), op(&s3, "op-b")]);
    let agreement = client.find_agreement(&[DAY], &f.rd, &f.nid, &ExclusionBook::new(), &canonical).unwrap();
    assert_eq!(agreement.agreed.history, history);
    assert_eq!(agreement.agreed.cycle_root, f.root());
    assert_eq!((agreement.agreed.peers_agreed, agreement.agreed.peers_asked), (3, 4));
    assert!(agreement.note.contains(&node_api::hex::h32(&history.root)), "{}", agreement.note);
    // The bundle, page by page from the peers in turn, byte-identical.
    assert_eq!(client.bundle(&history).unwrap(), bundle);
    // Another history than the one served: no peer holds it.
    assert!(client.bundle(&History { root: [1; 32], count: 12_000 }).is_err());

    // D156: who runs them is not counted. Bootstrap nodes named alike agree
    // as any three peers do.
    let one = HistoryClient::new(net.clone(), &[op(&s1, "op-a"), op(&s2, "op-a"), op(&s3, "op-a")]);
    assert_eq!(one.served(DAY, 2).unwrap().len(), 4);
    assert_eq!(
        one.find_agreement(&[DAY], &f.rd, &f.nid, &ExclusionBook::new(), &canonical).unwrap().agreed,
        agreement.agreed
    );
    // Without the grants' refBlocks canonical, no key is proven: no agreement.
    let no = |_: u64, _: &[u8; 32]| false;
    assert!(client.find_agreement(&[DAY], &f.rd, &f.nid, &ExclusionBook::new(), &no).is_err());
}

/// D156: who served the history, for transparency. The peers that served
/// the day's certificate, each with where it is (the memory transport is a
/// local one) and its account statements as it sent them; one that refuses
/// the question, as a release before it does, names none. A peer that
/// served nothing is not listed.
#[test]
fn the_machines_that_served_the_history_are_listed_with_their_statements() {
    let f = Fixture::new(&[10, 10, 10, 10]);
    let history = History { root: [0x6b; 32], count: 50 };
    let bundle = bundle_bytes(50, 10);
    let (s1, s2) = (serving("src-s1", &f, history, &bundle), serving("src-s2", &f, history, &bundle));
    let empty = memory_node("src-empty");
    let joiner = memory_node("src-joiner");
    for s in [&s1, &s2, &empty] {
        joiner.dial(s);
        connected(&joiner, s);
    }
    let statement = protocol::peerkeys::PeerKeyStatement::sign(&f.keys[0], &f.nid, s1.id.0.as_bytes()).encode();
    s1.fake.held.lock().unwrap().peer_keys = Some(vec![statement.clone()]);
    // Each connection's remote address, never anything but the peer's own.
    let addrs = joiner.net.peer_addresses(&s1.id);
    assert!(!addrs.is_empty() && addrs.iter().all(|a| a.starts_with("/memory/")), "{addrs:?}");
    assert!(joiner.net.peer_addresses(&PeerRef("nobody".into())).is_empty());

    let client = HistoryClient::new(joiner.net.clone(), &[op(&s1, ""), op(&s2, "")]);
    assert!(client.sources(DAY).is_empty(), "nothing asked yet");
    assert_eq!(client.served(DAY, 1).unwrap().len(), 3);
    assert_eq!(client.bundle(&history).unwrap(), bundle);
    let sources = client.sources(DAY);
    // In the order the peers were asked, which the host's list of
    // connected peers decides: compared as a set.
    let ids: std::collections::BTreeSet<&PeerRef> = sources.iter().map(|x| &x.peer).collect();
    assert_eq!(ids, [&s1.id, &s2.id].into_iter().collect(), "the empty peer served nothing");
    assert_eq!(sources.len(), 2, "{sources:?}");
    assert!(sources.iter().all(|x| x.location == node_net::location::LOCATION_LOCAL), "{sources:?}");
    let of = |id: &PeerRef| sources.iter().find(|x| &x.peer == id).unwrap();
    assert_eq!(of(&s1.id).statements, Some(vec![statement]));
    assert_eq!(of(&s2.id).statements, None, "refused: an older release");
    assert!(client.sources(DAY + 1).iter().all(|x| x.peer != empty.id));
}

#[test]
fn a_minority_cannot_move_the_history() {
    let f = Fixture::new(&[10, 10, 10, 10]);
    let history = History { root: [0x6a; 32], count: 100 };
    let bundle = bundle_bytes(100, 10);
    let s1 = serving("min-s1", &f, history, &bundle);
    // Two peers serve nothing: one of three agrees, no strict majority.
    let (e1, e2) = (memory_node("min-e1"), memory_node("min-e2"));
    let joiner = memory_node("min-joiner");
    for s in [&s1, &e1, &e2] {
        joiner.dial(s);
        connected(&joiner, s);
    }
    let client = HistoryClient::new(joiner.net.clone(), &[op(&s1, "op-a"), op(&e1, "op-b"), op(&e2, "op-c")]);
    let r = client.find_agreement(&[DAY], &f.rd, &f.nid, &ExclusionBook::new(), &|_, _| true);
    assert!(r.is_err());
}

#[test]
fn a_home_node_without_tor_reaches_a_rack_and_announces_nothing() {
    // The rack on loopback (announcing it: a private test network).
    let key = Keypair::generate_ed25519();
    let mut rc = HostConfig::rack(key, vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    rc.announce_private_addrs = true;
    rc.quic = false;
    let rack = start("rack", rc, "/ip4/127.0.0.1/tcp/0".parse().unwrap());
    eventually("the rack listens", || !rack.net.listen_addrs().is_empty());
    let listen = rack.net.listen_addrs()[0].clone();
    let dial = format!("{listen}/p2p/{}", rack.id.0);
    // The home node, as `validator run` would build it: Tor off, outbound only.
    let dir = tmp("home");
    let mut cfg = config(Mode::Home);
    cfg.p2p.bootstrap = vec![format!("test-op={dial}")];
    let p = params(cfg, &dir);
    let home = P2pNetwork::new(p).unwrap();
    let fake = Arc::new(FakeNode::default());
    home.start(fake.clone(), fake).unwrap();
    eventually("the home node reaches its bootstrap node", || home.peers().contains(&rack.id));
    let s = home.status();
    assert!(s.announced.is_empty(), "a home node announces no address: {:?}", s.announced);
    assert_eq!(s.tor_state, "OFF");
    assert!(s.warnings.iter().any(|w| w.contains("Tor is off")), "{:?}", s.warnings);
    assert!(!rack.net.status().announced.is_empty());
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [8; 32], None, &f.nid).encode().unwrap();
    eventually("the votes mesh", || home.status().mesh_peers >= 1);
    let end = std::time::Instant::now() + WAIT;
    while let Err(e) = home.publish(TopicKind::Votes, v.clone()) {
        assert!(e.is_transient() && std::time::Instant::now() < end, "{e}");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(rack.wait_accepted(&v).is_some());
    home.shutdown();
    assert!(home.peers().is_empty());
    assert!(home.publish(TopicKind::Votes, v).is_err(), "stopped");
}

#[test]
fn a_home_node_whose_tor_cannot_connect_falls_back_to_its_relays() {
    // The relay: a rack offering the relay service on loopback.
    let mut rc = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    rc.announce_private_addrs = true;
    rc.quic = false;
    rc.relay_service = true;
    let relay = start("relay", rc, "/ip4/127.0.0.1/tcp/0".parse().unwrap());
    eventually("the relay listens", || !relay.net.listen_addrs().is_empty());
    let dial = format!("{}/p2p/{}", relay.net.listen_addrs()[0], relay.id.0);
    // A Tor client whose only way in is a bridge on a documentation
    // address (RFC 5737): it never connects, and nothing reaches Tor.
    let tor_rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tmp("fallback");
    let tor = tor_rt
        .block_on(async {
            let mut s = p2p::tor::TorSettings::in_dir(dir.join("tor"));
            s.bridges = vec!["192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567".into()];
            s.trust_all_file_permissions = true;
            p2p::tor::Tor::new(&s)
        })
        .unwrap();
    let mut cfg = config(Mode::Home);
    cfg.tor.enabled = Some(true);
    cfg.p2p.relays = vec![dial.clone()];
    cfg.p2p.bootstrap = vec![format!("relay-op={dial}")];
    let mut p = params(cfg, &dir);
    p.tor = Some(tor);
    let home = P2pNetwork::new(p).unwrap().with_tor_timeout(Duration::from_secs(3));
    let fake = Arc::new(FakeNode::default());
    home.start(fake.clone(), fake).unwrap();
    let s = home.status();
    assert_eq!(s.tor_state, "BLOCKED");
    assert!(s.warnings.iter().any(|w| w.contains("configured relays")), "{:?}", s.warnings);
    assert!(s.warnings.iter().any(|w| w.contains("relays see")), "the host's own warning: {:?}", s.warnings);
    let warned = home.next_event(Duration::from_secs(1));
    assert!(matches!(warned, Some(NetEvent::Warning(_))), "{warned:?}");
    eventually("the home node reaches its relay", || home.peers().contains(&relay.id));
    assert!(home.status().announced.is_empty());
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [7; 32], None, &f.nid).encode().unwrap();
    eventually("the votes mesh", || home.status().mesh_peers >= 1);
    let end = std::time::Instant::now() + WAIT;
    while let Err(e) = home.publish(TopicKind::Votes, v.clone()) {
        assert!(e.is_transient() && std::time::Instant::now() < end, "{e}");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(relay.wait_accepted(&v).is_some());
    home.shutdown();
    drop(tor_rt);
}

#[test]
fn devnet_nodes_find_each_other_from_the_genesis() {
    // Two free loopback ports.
    let ports: Vec<u16> =
        (0..2).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()).collect();
    let dir = tmp("devnet");
    let keys: Vec<Keypair> = (0..2).map(|_| Keypair::generate_ed25519()).collect();
    let mut genesis = String::from(
        "format = 1\nname = \"nettest\"\nepoch_real_unix_ms = 1000000\nfirst_day = 20800\nlast_day = 20803\n\
         cycle_seconds = 120\n\n[bundles]\nkind = \"synthetic\"\nseed = 6529\n\n[[identities]]\n\
         wallets = [\"0x1111111111111111111111111111111111111111\"]\nrank = 1\n\n",
    );
    for (i, k) in keys.iter().enumerate() {
        genesis.push_str(&format!(
            "[[nodes]]\nname = \"node-{i}\"\nlisten = \"/ip4/127.0.0.1/tcp/{}\"\npeer_id = \"{}\"\n\
             ui_bind = \"127.0.0.1:{}\"\nbootstrap = {}\n\n",
            ports[i],
            k.public().to_peer_id(),
            46_100 + i,
            i == 0
        ));
    }
    std::fs::write(dir.join("devnet.toml"), genesis).unwrap();
    let nets: Vec<P2pNetwork> = (0..2)
        .map(|i| {
            let node_dir = dir.join(format!("node-{i}"));
            std::fs::create_dir_all(node_dir.join("p2p")).unwrap();
            std::fs::write(node_dir.join("p2p").join("identity.key"), keys[i].to_protobuf_encoding().unwrap()).unwrap();
            let mut cfg: Config = config(Mode::Rack);
            cfg.network = NetworkChoice::Devnet;
            cfg.devnet = Some(DevnetSection {
                genesis: "../devnet.toml".into(),
                node_index: i as u32,
                faults: Default::default(),
                history_from_network: false,
                switch_day: None,
                eth_horizon_ms: None,
                ethereum: None,
            });
            P2pNetwork::new(params(cfg, &node_dir)).unwrap()
        })
        .collect();
    // node-1 first: node-0 is not listening yet, so it must dial again.
    for n in nets.iter().rev() {
        let fake = Arc::new(FakeNode::default());
        n.start(fake.clone(), fake).unwrap();
        std::thread::sleep(Duration::from_millis(500));
    }
    let id0 = PeerRef(keys[0].public().to_peer_id().to_base58());
    let id1 = PeerRef(keys[1].public().to_peer_id().to_base58());
    eventually("node-1 reaches node-0", || nets[1].peers().contains(&id0) && nets[0].peers().contains(&id1));
    assert_eq!(nets[0].local_peer(), Some(id0));
    // The devnet's loopback address is announced (a private test network).
    assert!(nets[0].status().announced.iter().any(|a| a.contains("127.0.0.1")));
    let f = Fixture::new(&[10]);
    let v = vote(&f.keys[0], DAY, [9; 32], None, &f.nid).encode().unwrap();
    eventually("the votes mesh", || nets[1].status().mesh_peers >= 1);
    let end = std::time::Instant::now() + WAIT;
    while let Err(e) = nets[1].publish(TopicKind::Votes, v.clone()) {
        assert!(e.is_transient() && std::time::Instant::now() < end, "{e}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let end = std::time::Instant::now() + WAIT;
    loop {
        assert!(std::time::Instant::now() < end, "node-0 never got the vote");
        if let Some(NetEvent::Accepted(i)) = nets[0].next_event(Duration::from_millis(200)) {
            if i.ce == v {
                break;
            }
        }
    }
}

#[test]
fn starting_twice_is_refused_and_a_stopped_network_answers_nothing() {
    let n = memory_node("twice");
    let fake = Arc::new(FakeNode::default());
    assert!(n.net.start(fake.clone(), fake).is_err());
    n.net.shutdown();
    assert!(n.net.next_event(Duration::from_millis(10)).is_none());
    assert!(n.net.request(&n.id, &SyncRequest::Proofs { from: 1, to: 1 }, Duration::from_secs(1)).is_err());
    n.net.shutdown();
}

/// 0.31.2: each connected peer's release, as it named it in identify, by
/// peer (`Network::peer_releases`, the Network page's connections): a
/// node's own agent string gives its release; another program's, the name
/// alone of an old release, an over-long or odd string give "unknown",
/// never the string itself. A stopped network lists none.
#[test]
fn each_connected_peer_s_release_comes_from_its_agent_string() {
    use node_api::status::AGENT_RELEASE_UNKNOWN;
    use p2p::protocols::agent_version;
    let named = |name: &str, agent: String| {
        let addr = memory_addr();
        let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
        hc.gossip_heartbeat = Duration::from_millis(100);
        hc.agent_version = agent;
        start(name, hc, addr)
    };
    let b = memory_node("rel-b");
    let peers = [
        (named("rel-on", agent_version("0.31.2")), "0.31.2"),
        (named("rel-comment", "6529-validator/0.31.2 (a later comment)".into()), "0.31.2"),
        (named("rel-other", "rust-libp2p/0.57.0".into()), AGENT_RELEASE_UNKNOWN),
        (named("rel-long", format!("6529-validator/0.31.2{}", "x".repeat(300))), AGENT_RELEASE_UNKNOWN),
        (named("rel-odd", "6529-validator/0.31.2\u{1b}[2J<b>".into()), AGENT_RELEASE_UNKNOWN),
    ];
    for (p, _) in &peers {
        p.dial(&b);
        connected(p, &b);
    }
    eventually("every peer identified", || b.net.peer_releases().len() == peers.len());
    let got: std::collections::BTreeMap<String, String> =
        b.net.peer_releases().into_iter().map(|(p, r)| (p.0, r)).collect();
    for (p, want) in &peers {
        assert_eq!(got.get(&p.id.0).map(String::as_str), Some(*want), "{}: {got:?}", p.id.0);
    }
    // b sends the memory hosts' default, the name alone: no release.
    let (on, _) = &peers[0];
    eventually("b identified", || on.net.peer_releases().iter().any(|(p, _)| *p == b.id));
    let of_b: Vec<String> = on.net.peer_releases().into_iter().filter(|(p, _)| *p == b.id).map(|(_, r)| r).collect();
    assert_eq!(of_b, [AGENT_RELEASE_UNKNOWN]);
    // The count by agent string is as before: the raw strings, cut to 64.
    let counted: u32 = b.net.status().peer_agents.iter().map(|a| a.peers).sum();
    assert_eq!(counted, peers.len() as u32);
    b.net.shutdown();
    assert!(b.net.peer_releases().is_empty());
}
