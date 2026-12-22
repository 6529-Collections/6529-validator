//! Home hosts over the built-in Tor client, offline (findings 8 and 11).
//!
//! Arti is configured with one bridge on a closed loopback port, so every
//! attempt it makes to reach Tor fails on this machine: nothing leaves it.
//! The home host's behaviour is checked against decoy listeners standing in
//! for the clearnet addresses it is asked to reach.

#![cfg(feature = "tor")]

use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use p2p::tor::{OnionListen, Tor, TorSettings};
use p2p::{AcceptAll, Host, HostConfig, HostError, Identity, Keypair, Multiaddr, PeerId};

/// A Tor client that cannot reach the Tor network: its only bridge is a
/// closed loopback port.
fn offline_tor(name: &str) -> (Tor, PathBuf) {
    let dir = std::env::temp_dir().join(format!("p2p-home-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut settings = TorSettings::in_dir(&dir);
    settings.trust_all_file_permissions = true;
    settings.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
    (Tor::new(&settings).expect("tor client"), dir)
}

/// A loopback TCP listener counting the connections it accepts.
fn tcp_decoy() -> (u16, Arc<AtomicUsize>) {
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

/// A loopback UDP socket counting the datagrams it receives.
fn udp_decoy() -> (u16, Arc<AtomicUsize>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    s.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            if s.recv(&mut buf).is_ok() {
                h.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    (port, hits)
}

fn addr(s: String) -> Multiaddr {
    s.parse().unwrap()
}

/// Finding 8: the home host over Tor opens no clearnet listener and makes
/// no clearnet connection, whether asked to reach a peer by IP, by name or
/// over QUIC, at start or later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_over_tor_opens_no_clearnet_socket() {
    let (tor, dir) = offline_tor("sockets");
    let (tcp_port, tcp_hits) = tcp_decoy();
    let (dns_port, dns_hits) = tcp_decoy();
    let (later_port, later_hits) = tcp_decoy();
    let (udp_port, udp_hits) = udp_decoy();
    let peer = PeerId::random();

    let mut cfg = HostConfig::home(tor);
    cfg.bootstrap = vec![
        addr(format!("/ip4/127.0.0.1/tcp/{tcp_port}/p2p/{peer}")),
        addr(format!("/dns4/localhost/tcp/{dns_port}/p2p/{peer}")),
        addr(format!("/ip4/127.0.0.1/udp/{udp_port}/quic-v1/p2p/{peer}")),
    ];
    let (host, handle, _events) = Host::new(cfg, AcceptAll).unwrap();
    assert!(host.warnings().is_empty());
    host.spawn();

    // Later dials go to Tor too (which cannot reach anything here).
    handle.dial(addr(format!("/ip4/127.0.0.1/tcp/{later_port}/p2p/{peer}"))).await.unwrap();
    let _ = handle.dial(addr(format!("/ip4/127.0.0.1/udp/{udp_port}/quic-v1"))).await;
    // No listener, at start or on request.
    assert!(matches!(handle.listen_on(addr("/ip4/127.0.0.1/tcp/0".into())).await, Err(HostError::Listen(_))));
    assert!(handle.listen_on(addr("/ip4/127.0.0.1/udp/0/quic-v1".into())).await.is_err());
    assert!(handle.listen_addrs().await.unwrap().is_empty());

    tokio::time::sleep(Duration::from_secs(3)).await;
    for (what, hits) in [
        ("a peer's IP", &tcp_hits),
        ("a peer's name, resolved locally", &dns_hits),
        ("a peer dialed later", &later_hits),
        ("a peer over QUIC", &udp_hits),
    ] {
        assert_eq!(hits.load(Ordering::Relaxed), 0, "the home host reached {what} outside Tor");
    }
    assert!(handle.connected_peers().await.unwrap().is_empty());
    handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding 11: a home host with a fresh identity each session does not
/// announce its onion address, which would link the sessions; with a
/// stable identity (already linkable, and warned about) it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn home_onion_is_announced_only_with_a_stable_identity() {
    let (tor, dir) = offline_tor("onion");
    let onion = OnionListen::open("p2p-home-test", 4001);
    let fresh = HostConfig::home(tor.clone()).with_onion(tor.clone(), onion.clone());
    assert!(matches!(fresh.identity, Identity::FreshPerSession));
    assert!(!fresh.announces_addresses());
    let mut stable = HostConfig::home(tor.clone()).with_onion(tor.clone(), onion);
    stable.identity = Identity::Stable(Box::new(Keypair::generate_ed25519()));
    assert!(stable.announces_addresses());
    // Without an onion service a home host announces nothing either way.
    assert!(!HostConfig::home(tor).announces_addresses());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The peer-to-peer release: a home's onion service takes the home's limits
/// on introductions (a burst of 16 at 4 a second) and handshakes through it
/// (8 at once); a rack's keeps its own (256 at 6 a second, and the pending
/// slots' bound), and admits new identities at 6 a second, bursts of 256.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_home_onion_service_takes_the_home_limits() {
    use p2p::provisional;
    let (tor, dir) = offline_tor("limits");
    let onion = OnionListen::open("p2p-home-limits", 4001);
    assert_eq!(onion.intro_burst, provisional::ONION_INTRO_BURST);
    let home = HostConfig::home(tor.clone()).with_onion(tor.clone(), onion.clone());
    let p2p::TransportKind::Tor { onion: Some(o), .. } = &home.transport else { panic!("a home onion host") };
    assert_eq!(o.intro_burst, provisional::HOME_ONION_INTRO_BURST);
    assert_eq!(o.intro_rate, provisional::HOME_ONION_INTRO_RATE);
    assert_eq!(home.max_pending_onion_inbound, provisional::HOME_ONION_PENDING_INBOUND);
    assert_eq!(
        (home.new_inbound_peers_per_sec, home.new_inbound_peer_burst),
        (provisional::NEW_INBOUND_PEERS_PER_SEC, provisional::NEW_INBOUND_PEER_BURST)
    );
    // A lower rate and burst asked for are kept.
    let low = OnionListen { intro_rate: 2, intro_burst: 4, ..onion.clone() };
    let home = HostConfig::home(tor.clone()).with_onion(tor.clone(), low);
    let p2p::TransportKind::Tor { onion: Some(o), .. } = &home.transport else { panic!("a home onion host") };
    assert_eq!((o.intro_rate, o.intro_burst), (2, 4));
    let rack = HostConfig::rack(Keypair::generate_ed25519(), Vec::new()).with_onion(tor.clone(), onion);
    let p2p::TransportKind::ClearnetAndOnion { onion: Some(o), .. } = &rack.transport else { panic!("a rack") };
    assert_eq!((o.intro_rate, o.intro_burst), (provisional::ONION_INTRO_RATE, provisional::ONION_INTRO_BURST));
    assert_eq!(rack.max_pending_onion_inbound, provisional::MAX_PENDING_CONNECTIONS as usize);
    // A rack admits new inbound identities at 6 a second, bursts of 256,
    // and holds 16,384 inbound connections; a home 64.
    assert_eq!((rack.new_inbound_peers_per_sec, rack.new_inbound_peer_burst), (6, 256));
    assert_eq!(rack.max_inbound, 16_384);
    assert_eq!(home.max_inbound, provisional::MAX_INBOUND_CONNECTIONS);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Third review, finding 11, end to end: a home host listening on an onion
/// service announces nothing with a fresh identity, and its onion address
/// with a stable one. Identify sends exactly the host's external addresses
/// (listening addresses are never announced as such), so these are what
/// peers would learn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_onion_announcement_end_to_end() {
    let (tor, dir) = offline_tor("onion-e2e");
    for (stable, nickname) in [(false, "p2p-home-fresh"), (true, "p2p-home-stable")] {
        let onion = OnionListen::open(nickname, 4001);
        let mut cfg = HostConfig::home(tor.clone()).with_onion(tor.clone(), onion);
        if stable {
            cfg.identity = Identity::Stable(Box::new(Keypair::generate_ed25519()));
        }
        let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
        host.spawn();
        let listen = tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if let Some(p2p::Event::ListenAddr(a)) = events.recv().await {
                    if p2p::onion::is_onion(&a) {
                        return a;
                    }
                }
            }
        })
        .await
        .expect("the onion listening address");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let announced = handle.external_addrs().await.unwrap();
        if stable {
            assert_eq!(announced, vec![listen]);
        } else {
            assert!(announced.is_empty(), "a fresh identity announced {announced:?}");
        }
        handle.shutdown().await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The onion service as a handle, and the Tor client replaced in place (the
/// node's last resort for a service that stays unreachable). Offline: Arti
/// launches the service and keeps its key without reaching Tor, but its
/// descriptor publisher waits for a directory before it can stop, so a
/// rebuild is checked live (`tests/tor_live.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_onion_service_handle_and_a_replaced_tor_client() {
    let (tor, dir) = offline_tor("onion-handle");
    let onion = OnionListen::open("p2p-home-handle", 4001);
    let mut cfg = HostConfig::home(tor.clone()).with_onion(tor.clone(), onion);
    cfg.identity = Identity::Stable(Box::new(Keypair::generate_ed25519()));
    let (host, handle, _events) = Host::new(cfg, AcceptAll).unwrap();
    let service = host.onion_services()[0].clone();
    host.spawn();
    let addr = service.address().clone();
    assert!(p2p::onion::is_onion(&addr));
    assert_eq!(service.rebuilds(), 0);
    assert!(!service.status().state.reachable(), "offline: not reachable");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(handle.listen_addrs().await.unwrap().contains(&addr));

    // Its probe, offline, fails within the time it is given.
    let t = std::time::Instant::now();
    let err = service.probe(Duration::from_secs(2)).await.unwrap_err();
    assert!(t.elapsed() < Duration::from_secs(10), "{err}");

    // The Tor client replaced: every handle, isolated ones too, takes the
    // new one from then on.
    let before = tor.client();
    let isolated = tor.isolated();
    let isolated_before = isolated.client();
    assert!(Arc::ptr_eq(&isolated_before, &isolated.client()), "one isolated client per generation");
    tor.replace_unbootstrapped().expect("a new client");
    assert_eq!((tor.restarts(), isolated.restarts(), service.tor().restarts()), (1, 1, 1));
    assert!(!Arc::ptr_eq(&before, &tor.client()));
    assert!(!Arc::ptr_eq(&isolated_before, &isolated.client()));
    assert!(Arc::ptr_eq(&isolated.client(), &isolated.client()));
    handle.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
