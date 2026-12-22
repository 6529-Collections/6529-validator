//! The relay fallback where Tor is blocked (P53 section 8.1, VA19). A home
//! host makes clearnet connections to its named relay only and reaches every
//! other peer through a `/p2p-circuit`; it dials no other clearnet address
//! and resolves no other name (second review, finding 5).
//!
//! Third review, finding 6: with libp2p's default relay limits (two minutes
//! and 128 KiB a circuit) a 200 KiB sync answer failed, the circuit died and
//! the host did not redial. The relay fallback now needs relays with this
//! crate's relay service limits ([`p2p::relay_service_config`]), which the
//! relays here use and which any rack host can offer; and a circuit that
//! dies is redialed.
//!
//! Loopback TCP only: a relay server (or a rack host offering the relay
//! service), a rack host with a reservation on it, decoy listeners standing
//! in for the addresses the home host must never dial, and the home host.

use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use libp2p::core::upgrade::Version;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, noise, ping, relay, swarm, tcp, yamux, Swarm, Transport};
use p2p::{AcceptAll, Event, Host, HostConfig, HostError, Keypair, Multiaddr, PeerId, SyncProtocol, Topic};

const DEADLINE: Duration = Duration::from_secs(30);

#[derive(NetworkBehaviour)]
struct RelayServer {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
    ping: ping::Behaviour,
}

/// A circuit relay v2 server with `config` on loopback TCP; returns its
/// address with `/p2p/<id>`.
async fn relay_server(config: relay::Config) -> Multiaddr {
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = RelayServer {
        relay: relay::Behaviour::new(id, config),
        // On the validators' network: hosts drop peers of other networks.
        identify: identify::Behaviour::new(identify::Config::new(
            p2p::protocols::identify_protocol_version(&p2p::provisional::network_id()),
            key.public(),
        )),
        ping: ping::Behaviour::default(),
    };
    let mut sw = Swarm::new(transport, behaviour, id, swarm::Config::with_tokio_executor());
    sw.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).unwrap();
    let addr = loop {
        if let SwarmEvent::NewListenAddr { address, .. } = sw.select_next_some().await {
            break address;
        }
    };
    // A relay serves reservations only with a confirmed external address.
    sw.add_external_address(addr.clone());
    tokio::spawn(async move {
        loop {
            sw.select_next_some().await;
        }
    });
    addr.with_p2p(id).unwrap()
}

/// The size of the answer to a request for "big": more than libp2p's
/// default circuit carries.
const BIG_ANSWER: usize = 200 * 1024;

/// The rack's answer to a sync request.
fn answer(request: &[u8]) -> Vec<u8> {
    if request == b"big" {
        vec![0x33; BIG_ANSWER]
    } else {
        [b"rack|".as_slice(), request].concat()
    }
}

/// A rack host on loopback TCP with a reservation on `relay`; it answers
/// sync requests with [`answer`] and sends the gossip it gets to the
/// returned channel.
async fn rack_on(relay: &Multiaddr) -> (PeerId, p2p::HostHandle, tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>) {
    let mut cfg = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    cfg.bootstrap = Vec::new();
    cfg.quic = false;
    cfg.gossip_heartbeat = Duration::from_millis(100);
    let (rack, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = rack.local_peer_id();
    rack.spawn();
    handle.listen_on(relay.clone().with(libp2p::multiaddr::Protocol::P2pCircuit)).await.unwrap();
    let reserved = tokio::time::timeout(DEADLINE, async {
        loop {
            if let Some(Event::ListenAddr(a)) = events.recv().await {
                if p2p::transport::is_circuit(&a) {
                    return;
                }
            }
        }
    })
    .await;
    assert!(reserved.is_ok(), "no reservation on the relay");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let responder = handle.clone();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            match ev {
                Event::SyncRequest(r) => {
                    let _ = responder.respond(r.responder, answer(&r.request)).await;
                }
                Event::Message(m) => {
                    let _ = tx.send(m.data);
                }
                _ => {}
            }
        }
    });
    (id, handle, rx)
}

/// A home host in the relay fallback through `relay`, connected to `rack`.
async fn home_through(relay: &Multiaddr, rack: PeerId) -> (p2p::HostHandle, p2p::Events) {
    let mut cfg = HostConfig::home_via_relays(vec![relay.clone()]);
    cfg.gossip_heartbeat = Duration::from_millis(100);
    cfg.bootstrap = vec![format!("/ip4/127.0.0.1/tcp/1/p2p/{rack}").parse().unwrap()];
    let (home, handle, events) = Host::new(cfg, AcceptAll).unwrap();
    home.spawn();
    let deadline = Instant::now() + DEADLINE;
    while !handle.connected_peers().await.unwrap().contains(&rack) {
        assert!(Instant::now() < deadline, "the home host never reached the rack through the relay");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    (handle, events)
}

/// Finding 6: a rack host offers the relay service (opt-in), and a home
/// host in the relay fallback reaches another rack through it, sync
/// answers and certificates included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rack_host_offers_the_relay_service() {
    let mut cfg = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    cfg.bootstrap = Vec::new();
    cfg.quic = false;
    cfg.relay_service = true;
    // A relay serves reservations only at an address it announces: here a
    // loopback one.
    cfg.announce_private_addrs = true;
    let (relay_host, relay_handle, mut relay_events) = Host::new(cfg, AcceptAll).unwrap();
    let relay_id = relay_host.local_peer_id();
    relay_host.spawn();
    let listen = loop {
        if let Some(Event::ListenAddr(a)) = relay_events.recv().await {
            break a;
        }
    };
    tokio::spawn(async move { while relay_events.recv().await.is_some() {} });
    let relay = listen.with_p2p(relay_id).unwrap();

    let (rack_id, rack_handle, mut got) = rack_on(&relay).await;
    let (home_handle, _home_events) = home_through(&relay, rack_id).await;
    let big = home_handle.request(rack_id, SyncProtocol::Objects, b"big".to_vec()).await.unwrap();
    assert_eq!(big.len(), BIG_ANSWER);
    let deadline = Instant::now() + DEADLINE;
    while !home_handle.mesh_peers(Topic::Certs).await.unwrap().contains(&rack_id) {
        assert!(Instant::now() < deadline, "no mesh over the circuit");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let cert = vec![0x45u8; p2p::provisional::MAX_CERT_BYTES];
    home_handle.publish(Topic::Certs, cert.clone()).await.unwrap();
    let got_cert = tokio::time::timeout(DEADLINE, got.recv()).await.expect("certificate over the circuit").unwrap();
    assert_eq!(got_cert, cert);
    // The home host's only clearnet connection is the relay.
    let mut peers = home_handle.connected_peers().await.unwrap();
    peers.sort();
    let mut want = vec![relay_id, rack_id];
    want.sort();
    assert_eq!(peers, want);
    for h in [home_handle, rack_handle, relay_handle] {
        h.shutdown().await;
    }
}

/// Finding 6: when a relay closes a circuit (here after 3 s), the home host
/// redials the peer through the relay, and traffic resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_circuit_is_redialed() {
    let relay =
        relay_server(relay::Config { max_circuit_duration: Duration::from_secs(3), ..p2p::relay_service_config() })
            .await;
    let (rack_id, rack_handle, _got) = rack_on(&relay).await;
    let (home_handle, mut home_events) = home_through(&relay, rack_id).await;
    assert_eq!(home_handle.request(rack_id, SyncProtocol::Votes, b"one".to_vec()).await.unwrap(), b"rack|one");
    // The circuit dies, and the rack is reached again.
    let (mut lost, mut back) = (false, false);
    let deadline = Instant::now() + DEADLINE;
    while !back {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, home_events.recv()).await.expect("the rack was not reached again") {
            Some(Event::PeerDisconnected(p)) if p == rack_id => lost = true,
            Some(Event::PeerConnected(p)) if p == rack_id && lost => back = true,
            Some(_) => {}
            None => panic!("the home host stopped"),
        }
    }
    assert_eq!(home_handle.request(rack_id, SyncProtocol::Votes, b"two".to_vec()).await.unwrap(), b"rack|two");
    home_handle.shutdown().await;
    rack_handle.shutdown().await;
}

/// A loopback TCP listener that counts the connections it accepts.
fn decoy() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    l.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || loop {
        match l.accept() {
            Ok(_) => {
                h.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => std::thread::sleep(Duration::from_millis(5)),
        }
    });
    (port, hits)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_reaches_peers_only_through_its_relay() {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }
    let relay = relay_server(p2p::relay_service_config()).await;

    // The rack host: loopback TCP, and a reservation on the relay.
    let mut rack_cfg = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    rack_cfg.bootstrap = Vec::new();
    rack_cfg.quic = false;
    rack_cfg.gossip_heartbeat = Duration::from_millis(100);
    let (rack, rack_handle, mut rack_events) = Host::new(rack_cfg, AcceptAll).unwrap();
    let rack_id = rack.local_peer_id();
    rack.spawn();
    rack_handle.listen_on(relay.clone().with(libp2p::multiaddr::Protocol::P2pCircuit)).await.unwrap();
    let (got_tx, mut got) = tokio::sync::mpsc::unbounded_channel();
    let responder = rack_handle.clone();
    let reserved = tokio::time::timeout(DEADLINE, async {
        loop {
            if let Some(Event::ListenAddr(a)) = rack_events.recv().await {
                if p2p::transport::is_circuit(&a) {
                    return;
                }
            }
        }
    })
    .await;
    assert!(reserved.is_ok(), "no reservation on the relay");
    tokio::spawn(async move {
        while let Some(ev) = rack_events.recv().await {
            match ev {
                Event::SyncRequest(r) => {
                    let _ = responder.respond(r.responder, answer(&r.request)).await;
                }
                Event::Message(m) => {
                    let _ = got_tx.send(m.data);
                }
                _ => {}
            }
        }
    });

    // Addresses the home host must never dial: the rack's own clearnet
    // address (a decoy port), another peer by IP, and one by name.
    let (rack_port, rack_hits) = decoy();
    let (ip_port, ip_hits) = decoy();
    let (dns_port, dns_hits) = decoy();
    let other = PeerId::random();
    let mut home_cfg = HostConfig::home_via_relays(vec![relay.clone()]);
    home_cfg.gossip_heartbeat = Duration::from_millis(100);
    home_cfg.bootstrap = vec![
        format!("/ip4/127.0.0.1/tcp/{rack_port}/p2p/{rack_id}").parse().unwrap(),
        format!("/ip4/127.0.0.1/tcp/{ip_port}/p2p/{other}").parse().unwrap(),
        format!("/dns4/localhost/tcp/{dns_port}/p2p/{other}").parse().unwrap(),
    ];
    let (home, home_handle, _home_events) = Host::new(home_cfg, AcceptAll).unwrap();
    assert!(home.warnings().iter().any(|w| w.contains("relays see")));
    home.spawn();

    // The bootstrap entry for the rack is reached through the relay.
    let deadline = Instant::now() + DEADLINE;
    while !home_handle.connected_peers().await.unwrap().contains(&rack_id) {
        assert!(Instant::now() < deadline, "the home host never reached the rack through the relay");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // An address without a peer cannot be routed, and is not dialed.
    assert!(matches!(
        home_handle.dial(format!("/ip4/127.0.0.1/tcp/{ip_port}").parse().unwrap()).await,
        Err(HostError::Dial(_))
    ));
    // A peer's clearnet address is dialed through the relay instead.
    home_handle.dial(format!("/dns4/localhost/tcp/{dns_port}/p2p/{other}").parse().unwrap()).await.unwrap();
    // No listening, either.
    assert!(home_handle.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).await.is_err());

    // Sync and gossip work over the circuit.
    let answer = home_handle.request(rack_id, SyncProtocol::Votes, b"cycle".to_vec()).await.unwrap();
    assert_eq!(answer, b"rack|cycle");
    let deadline = Instant::now() + DEADLINE;
    while !home_handle.mesh_peers(Topic::Votes).await.unwrap().contains(&rack_id) {
        assert!(Instant::now() < deadline, "no mesh over the circuit");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    home_handle.publish(Topic::Votes, vec![0x77; 201]).await.unwrap();
    let vote = tokio::time::timeout(DEADLINE, got.recv()).await.expect("vote over the circuit").unwrap();
    assert_eq!(vote, vec![0x77; 201]);
    // A sync answer and a certificate larger than libp2p's default circuit
    // allows (128 KiB in all) cross it.
    let big = home_handle.request(rack_id, SyncProtocol::Objects, b"big".to_vec()).await.unwrap();
    assert_eq!(big.len(), BIG_ANSWER);
    let cert = vec![0x44u8; p2p::provisional::MAX_CERT_BYTES];
    home_handle.publish(Topic::Certs, cert.clone()).await.unwrap();
    let got_cert = tokio::time::timeout(DEADLINE, got.recv()).await.expect("certificate over the circuit").unwrap();
    assert_eq!(got_cert, cert);

    // Every connection of the home host went to the relay: the rack's
    // connection is relayed, and no decoy saw a connection.
    tokio::time::sleep(Duration::from_secs(2)).await;
    for (what, hits) in
        [("the rack's clearnet port", &rack_hits), ("a peer's IP", &ip_hits), ("a peer's name", &dns_hits)]
    {
        assert_eq!(hits.load(Ordering::Relaxed), 0, "the home host dialed {what} directly");
    }
    let relay_id = p2p::peer_of(&relay).unwrap();
    let mut peers = home_handle.connected_peers().await.unwrap();
    peers.sort();
    let mut want = vec![relay_id, rack_id];
    want.sort();
    assert_eq!(peers, want);
    home_handle.shutdown().await;
    rack_handle.shutdown().await;
}
