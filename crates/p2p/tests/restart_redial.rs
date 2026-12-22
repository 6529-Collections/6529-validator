//! A rack started again on the same port dials the peers it dialed before,
//! at once (rc.9, the network D168).
//!
//! libp2p dials from the listening port by default. After a restart the
//! node dials the same peer from the same port, and its side of the old
//! connection, which it closed, is still in TIME_WAIT: Windows refuses the
//! bind with WSAEADDRINUSE (os error 10048) for up to four minutes, and
//! libp2p-tcp 0.45 dials again from a new port only on Linux's
//! EADDRNOTAVAIL. On the rc.9 devnets every node switched chains in the same
//! second, and some reached none of their peers for two minutes and missed
//! the first day. `p2p::transport::NewPort` gives every TCP dial a port of
//! its own. On Linux and macOS the test passes either way; on Windows it
//! fails without the fix.

mod common;

use std::time::{Duration, Instant};

use common::{connected, strict};
use p2p::{Host, HostConfig, HostHandle, Keypair, Multiaddr, PeerId};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn rack(key: &Keypair, port: u16) -> (HostHandle, PeerId) {
    let mut cfg = HostConfig::rack(key.clone(), vec![format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap()]);
    cfg.bootstrap = Vec::new();
    cfg.quic = false;
    let (host, handle, mut events) = Host::new(cfg, strict()).expect("a rack");
    let id = host.local_peer_id();
    host.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    (handle, id)
}

async fn listening(h: &HostHandle) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while h.listen_addrs().await.unwrap().is_empty() {
        assert!(Instant::now() < deadline, "never listened");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rack_started_again_on_its_port_dials_its_peers_at_once() {
    let (port_a, port_b) = (free_port(), free_port());
    let (key_a, key_b) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
    let (a, a_id) = rack(&key_a, port_a);
    let (b, b_id) = rack(&key_b, port_b);
    listening(&a).await;
    listening(&b).await;
    let a_addr: Multiaddr = format!("/ip4/127.0.0.1/tcp/{port_a}/p2p/{a_id}").parse().unwrap();
    b.dial(a_addr.clone()).await.unwrap();
    connected(&b, a_id, true).await;

    // B stops first, so its side of the connection is the one in TIME_WAIT.
    b.shutdown().await;
    connected(&a, b_id, false).await;

    // B again: the same identity on the same port, dialing A at once.
    let (b2, b2_id) = rack(&key_b, port_b);
    assert_eq!(b2_id, b_id);
    listening(&b2).await;
    let t = Instant::now();
    b2.dial(a_addr).await.unwrap();
    connected(&b2, a_id, true).await;
    assert!(t.elapsed() < Duration::from_secs(10), "took {:?}", t.elapsed());
    a.shutdown().await;
    b2.shutdown().await;
}
