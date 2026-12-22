//! A connected peer that answers nothing (the rc.3 devnet's Tor joiners),
//! on the memory transport.
//!
//! On release night's binary, in one devnet run of twelve, a Tor joiner kept
//! a connection to a peer whose every sync request failed within seconds
//! while the connection stayed up: the peer's host gave each request 2 s
//! from its stream's opening to send its length prefix, and the requester
//! sends it a round trip after (multistream-select V1), which over that
//! onion circuit took longer. Nothing closed the connection, so the joiner
//! asked the same silent peer for eight minutes.
//!
//! - A request over a link with a 2.5 s delay is answered (0.1.0 refused it
//!   at the 2 s deadline, every time).
//! - A peer whose requests keep failing is closed and reported broken after
//!   three in a row, and can be dialed again; `dial_peer` does not dial a
//!   connected peer.
//! - Asking an older release for `/peers`, which it doesn't speak, never
//!   closes its connection; a sync protocol it won't take still counts.
//! - Nor does a `/peers` request left unanswered (a relay holds its answers
//!   behind daily votes, and drops one held too long); an unanswered votes
//!   request still counts.
//! - A `/peers` request to a peer that just closed its connection fails at
//!   once and never dials it; a votes request dials it.
//! - Each close is counted by its cause (0.28.1): closed here on the host
//!   that closed it, closed by the peer on the other.

mod common;

use std::time::{Duration, Instant};

use common::{connected, eventually, memory_config, spawn_node};
use p2p::{
    AcceptAll, ConnectionCloses, Event, Host, HostError, HostHandle, Multiaddr, PeerId, RequestFailure, SyncProtocol,
};

/// A host whose application drops unanswered every sync request `drop`
/// picks (the requester sees its stream end at once), answers the others
/// with `ok`, and keeps its connections.
fn spawn_dropping(drop_it: fn(&[u8]) -> bool) -> (HostHandle, PeerId, Multiaddr) {
    let (cfg, addr) = memory_config();
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let h = handle.clone();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                if drop_it(&r.request) {
                    drop(r);
                } else {
                    let _ = h.respond(r.responder, b"ok".to_vec()).await;
                }
            }
        }
    });
    (handle, id, addr.with_p2p(id).unwrap())
}

/// A peer that answers nothing.
fn spawn_silent() -> (HostHandle, PeerId, Multiaddr) {
    spawn_dropping(|_| true)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_answers_nothing_is_closed_reported_and_dialed_again() {
    let a = spawn_node(AcceptAll, |_| {});
    let (_silent, id, addr) = spawn_silent();
    a.handle.dial(addr.clone()).await.unwrap();
    connected(&a.handle, id, true).await;

    // Two failures: the connection stays (a peer can miss a request).
    for _ in 0..2 {
        let t = Instant::now();
        let r = a.handle.request(id, SyncProtocol::Objects, b"certificates".to_vec()).await;
        assert!(r.is_err(), "{r:?}");
        assert!(t.elapsed() < Duration::from_secs(5), "it fails at once, not at the request timeout");
    }
    assert!(a.handle.connected_peers().await.unwrap().contains(&id));
    assert!(a.seen.lock().unwrap().broken.is_empty());

    // The third: its connections are closed and it is reported broken, with
    // the address it was reached at, so it is dialed again by another one.
    assert!(a.handle.request(id, SyncProtocol::Objects, b"certificates".to_vec()).await.is_err());
    connected(&a.handle, id, false).await;
    eventually("the peer reported broken", || !a.seen.lock().unwrap().broken.is_empty()).await;
    let (peer, addrs, reason) = a.seen.lock().unwrap().broken[0].clone();
    assert_eq!(peer, id);
    assert!(addrs.iter().any(|x| x.iter().next() == addr.iter().next()), "{addrs:?}");
    assert!(reason.starts_with("3 sync requests in a row failed"), "{reason}");
    eventually("its disconnection", || a.seen.lock().unwrap().disconnected.contains(&id)).await;

    // Closed by this host: its count says so.
    let closes = a.handle.connection_closes().borrow().clone();
    assert!(closes.here >= 1 && (closes.by_peer, closes.io_error, closes.idle) == (0, 0, 0), "{closes:?}");

    // Dialed again, it connects; a second dial while connected is skipped.
    assert!(a.handle.dial_peer(id, vec![addr.clone()]).await.unwrap());
    connected(&a.handle, id, true).await;
    assert!(!a.handle.dial_peer(id, vec![addr.clone()]).await.unwrap());
    // An address naming another peer is refused.
    assert!(a.handle.dial_peer(PeerId::random(), vec![addr]).await.is_err());
}

/// An answer resets the count: a peer that fails now and then is never
/// closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_answers_between_failures_stays() {
    let a = spawn_node(AcceptAll, |_| {});
    let (_b, id, addr) = spawn_dropping(|r| r == b"drop");
    a.handle.dial(addr).await.unwrap();
    connected(&a.handle, id, true).await;
    for _ in 0..3 {
        for _ in 0..2 {
            assert!(a.handle.request(id, SyncProtocol::Objects, b"drop".to_vec()).await.is_err());
        }
        assert_eq!(a.handle.request(id, SyncProtocol::Objects, b"x".to_vec()).await.unwrap(), b"ok");
    }
    assert!(a.handle.connected_peers().await.unwrap().contains(&id));
    assert!(a.seen.lock().unwrap().broken.is_empty());
    // Three in a row, though, and it is closed.
    for _ in 0..3 {
        assert!(a.handle.request(id, SyncProtocol::Objects, b"drop".to_vec()).await.is_err());
    }
    connected(&a.handle, id, false).await;
}

/// The rc.3 devnet's slow onion circuit, on the memory transport: the server
/// reads 2.5 s late, so a request's length prefix reaches it 2.5 s after the
/// stream opened there. It is answered (0.1.0's 2 s deadline refused it,
/// every time, and the connection stayed up).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_over_a_slow_round_trip_is_answered() {
    let latency = Duration::from_millis(2500);
    assert!(latency > p2p::provisional::SYNC_FIRST_CHUNK_TIME && latency < p2p::provisional::SYNC_PREFIX_TIME);
    let server = spawn_node(AcceptAll, |c| c.memory_latency = latency);
    let client = spawn_node(AcceptAll, |_| {});
    client.dial(&server).await;
    connected(&client.handle, server.id, true).await;
    for _ in 0..2 {
        let t = Instant::now();
        let answer = client.handle.request(server.id, SyncProtocol::Objects, b"hello".to_vec()).await.unwrap();
        assert!(answer.ends_with(b"|hello"), "{answer:?}");
        assert!(t.elapsed() >= latency, "{:?}", t.elapsed());
    }
    assert!(client.seen.lock().unwrap().broken.is_empty());
}

/// A raw libp2p peer on the memory transport that speaks ping and nothing
/// else, as a release without `/peers` lacks it, and dials `target`.
/// Returns its peer ID.
fn ping_only_peer(target: Multiaddr) -> PeerId {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::{noise, ping, swarm, yamux, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let mut sw = Swarm::new(
        transport,
        ping::Behaviour::default(),
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(target).unwrap();
    tokio::spawn(async move {
        loop {
            sw.select_next_some().await;
        }
    });
    id
}

/// A `/peers` request a peer can't take because it doesn't speak the
/// protocol is no sign of a broken connection: four of them to a peer
/// without it leave the connection up. (Counted as failures, the third
/// would close it, and a node asking an older relay each hour would lose
/// that relay every three hours.) A sync protocol is one every peer of
/// this network speaks: three votes requests the same peer won't take
/// still close it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_the_protocol_is_never_closed_for_it() {
    let a = spawn_node(AcceptAll, |_| {});
    let id = ping_only_peer(a.addr.clone().with_p2p(a.id).unwrap());
    connected(&a.handle, id, true).await;
    for _ in 0..4 {
        let r = a.handle.request(id, SyncProtocol::Peers, b"records".to_vec()).await;
        assert!(r.as_ref().is_err_and(p2p::HostError::is_unsupported), "{r:?}");
    }
    assert!(a.handle.connected_peers().await.unwrap().contains(&id), "closed for a protocol it lacks");
    assert!(a.seen.lock().unwrap().broken.is_empty());
    for _ in 0..3 {
        assert!(a.handle.request(id, SyncProtocol::Votes, b"votes".to_vec()).await.is_err());
    }
    connected(&a.handle, id, false).await;
    eventually("the peer reported broken", || !a.seen.lock().unwrap().broken.is_empty()).await;
}

/// A `/peers` request its peer leaves unanswered is no fault (design 4.2):
/// a relay holds its answers behind daily votes and drops one held too
/// long. Four of them leave the connection up; three votes requests the
/// same peer drops still close it. Counted as failures, the third `/peers`
/// one would close it, and a home would lose its relay at each vote window.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_request_left_unanswered_never_closes_a_connection() {
    let a = spawn_node(AcceptAll, |_| {});
    let (_dropper, id, addr) = spawn_dropping(|r| r == b"records");
    a.handle.dial(addr).await.unwrap();
    connected(&a.handle, id, true).await;
    for _ in 0..4 {
        let r = a.handle.request(id, SyncProtocol::Peers, b"records".to_vec()).await;
        assert!(r.as_ref().is_err_and(|e| !e.is_unsupported()), "{r:?}");
    }
    assert!(a.handle.connected_peers().await.unwrap().contains(&id), "closed for answers held back");
    assert!(a.seen.lock().unwrap().broken.is_empty());
    for _ in 0..3 {
        assert!(a.handle.request(id, SyncProtocol::Votes, b"records".to_vec()).await.is_err());
    }
    connected(&a.handle, id, false).await;
    eventually("the peer reported broken", || !a.seen.lock().unwrap().broken.is_empty()).await;
}

/// A `/peers` request goes to a connected peer only. Asked of a home that
/// has just closed its connection, a relay's request fails at once and
/// doesn't dial the home, though Kademlia holds the home's address and a
/// votes request does dial it. Request-response dials a peer that isn't
/// connected: without the rule, the `/peers` request connects the two
/// again and the home answers it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peers_request_never_dials() {
    let relay = spawn_node(AcceptAll, |_| {});
    let home = spawn_node(AcceptAll, |_| {});
    home.dial(&relay).await;
    connected(&relay.handle, home.id, true).await;
    let deadline = Instant::now() + Duration::from_secs(30);
    while relay.handle.routing_addrs(home.id).await.unwrap().is_empty() {
        assert!(Instant::now() < deadline, "Kademlia never held the home's address");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Kademlia's first lookups, which dial the peers they name, are over.
    tokio::time::sleep(Duration::from_secs(2)).await;
    home.handle.disconnect(relay.id).await.unwrap();
    connected(&relay.handle, home.id, false).await;

    let t = Instant::now();
    let r = relay.handle.request(home.id, SyncProtocol::Peers, b"records".to_vec()).await;
    assert!(matches!(&r, Err(HostError::Request(e)) if e.kind == RequestFailure::Dropped), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(1), "not at once: {:?}", t.elapsed());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!relay.handle.connected_peers().await.unwrap().contains(&home.id), "the relay dialed the home");
    {
        let seen = home.seen.lock().unwrap();
        assert!(seen.requests.is_empty(), "a request reached the home: {:?}", seen.requests);
        assert_eq!(seen.connected.iter().filter(|p| **p == relay.id).count(), 1, "connected again");
    }

    // The home can be reached: a votes request dials it.
    let answer = relay.handle.request(home.id, SyncProtocol::Votes, b"votes".to_vec()).await.unwrap();
    assert_eq!(answer, [SyncProtocol::Votes.name().as_bytes(), b"|votes"].concat());
    connected(&relay.handle, home.id, true).await;
}

/// 0.28.1: each close is counted by its cause, for `status --json`
/// `net.closes`. A host that closes its connections to a peer counts each
/// closed here; the peer counts the same connections closed by the peer
/// (yamux reads the close, "connection is closed", or a write finds the
/// pipe broken), and none of the other causes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_close_is_counted_by_its_cause_on_both_ends() {
    let a = spawn_node(AcceptAll, |_| {});
    let b = spawn_node(AcceptAll, |_| {});
    let (on_a, on_b) = (a.handle.connection_closes(), b.handle.connection_closes());
    a.dial(&b).await;
    connected(&a.handle, b.id, true).await;
    connected(&b.handle, a.id, true).await;
    // Kademlia's first lookups, which dial the peers they name, are over.
    tokio::time::sleep(Duration::from_secs(2)).await;
    // What each counted before the disconnect.
    let (a0, b0) = (on_a.borrow().clone(), on_b.borrow().clone());
    let since = |c: &ConnectionCloses, c0: &ConnectionCloses| {
        (c.here - c0.here, c.by_peer - c0.by_peer, c.io_error - c0.io_error, c.idle - c0.idle)
    };

    a.handle.disconnect(b.id).await.unwrap();
    connected(&a.handle, b.id, false).await;
    connected(&b.handle, a.id, false).await;
    eventually("both ends to count the closes", || {
        let ((here, ..), (h, p, e, i)) = (since(&on_a.borrow(), &a0), since(&on_b.borrow(), &b0));
        here >= 1 && h + p + e + i == here
    })
    .await;
    let (x, y) = (since(&on_a.borrow(), &a0), since(&on_b.borrow(), &b0));
    assert_eq!((x.1, x.2, x.3), (0, 0, 0), "a: {x:?}");
    assert_eq!(y, (0, x.0, 0, 0), "b: {y:?}");
    assert!(on_a.borrow().last.is_some() && on_b.borrow().last.is_some());
}

/// `SyncResponder::is_open` turns false once the request is no longer
/// open: here at the answering host's own request timeout (1 s). So an
/// answer held back past it is dropped, and the request's admission goes
/// with it, before node-net's 5 minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_responder_held_past_the_request_timeout_is_no_longer_open() {
    let a = spawn_node(AcceptAll, |_| {});
    let (mut cfg, addr) = memory_config();
    cfg.request_timeout = Duration::from_secs(1);
    let (host, _handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                let _ = tx.send(r);
            }
        }
    });
    a.handle.dial(addr.with_p2p(id).unwrap()).await.unwrap();
    connected(&a.handle, id, true).await;
    let h = a.handle.clone();
    let asked = tokio::spawn(async move { h.request(id, SyncProtocol::Peers, b"records".to_vec()).await });
    let r = rx.recv().await.expect("the request");
    assert!(r.responder.is_open(), "open while the request waits");
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!r.responder.is_open(), "closed at the request timeout");
    assert!(asked.await.unwrap().is_err(), "the asker got nothing");
}
