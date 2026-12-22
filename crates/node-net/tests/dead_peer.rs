//! A joiner connected to a peer that answers nothing (the rc.3 devnet's Tor
//! joiners), end to end over `/memory`: real `P2pNetwork`s with fake nodes
//! that hold a STRONG cycle, and a host whose application drops every sync
//! request (its connection stays up, its requests fail at once).
//!
//! - The history round counts the silent peer as asked and not answered,
//!   and agrees with the peers that answer.
//! - After three failed requests in a row the network closes the silent
//!   peer's connection (the node sees it go) and dials it again within
//!   seconds, as it does every bootstrap node: a fresh connection.

mod common;

use common::*;
use node_api::ports::{HistoryPeers, NetEvent, Network, PeerRef};
use node_net::wire::BundlePages;
use node_net::{BootstrapPeer, HistoryClient};
use p2p::{AcceptAll, Event, Host, HostConfig, Identity, Multiaddr};
use protocol::exclusion::ExclusionBook;
use protocol::messages::History;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A node that holds the STRONG certificate of cycle DAY, its roster, the
/// grants and the reports of keys 0-2.
fn serving(name: &str, f: &Fixture, history: History) -> Node {
    let n = memory_node(name);
    n.fake.hold_certificate(&f.certificate(&[0, 1, 2, 3]));
    n.fake.hold_roster(&f.roster);
    for g in &f.grants {
        n.fake.hold_grant(g, &f.rd);
    }
    for i in 0..3 {
        n.fake.hold_report(&f.report(i, history));
    }
    let bundle = vec![0u8; 8];
    n.fake.held.lock().unwrap().bundle = BundlePages::new(Arc::new(bundle), history).ok();
    n
}

/// A peer that answers nothing: its host drops every sync request (the
/// requester's stream ends at once) and keeps every connection. Returns
/// its peer, its address, and how many connections it has taken.
fn silent_peer() -> (PeerRef, Multiaddr, Arc<AtomicUsize>) {
    let addr = memory_addr();
    let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    cfg.gossip_heartbeat = Duration::from_millis(100);
    // The test nodes' network, or identify tells them apart and they part.
    cfg.network_id = node_api::NetworkParams::devnet("nettest").unwrap().network_id;
    let connections = Arc::new(AtomicUsize::new(0));
    let (tx, rx) = std::sync::mpsc::channel();
    let count = connections.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async move {
            let (host, _handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
            tx.send(host.local_peer_id()).unwrap();
            host.spawn();
            while let Some(ev) = events.recv().await {
                match ev {
                    Event::SyncRequest(r) => drop(r),
                    Event::PeerConnected(_) => {
                        count.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
            }
        });
    });
    let id = rx.recv().unwrap();
    (PeerRef(id.to_base58()), addr.with_p2p(id).unwrap(), connections)
}

fn op(n: &Node, operator: &str) -> BootstrapPeer {
    BootstrapPeer { operator: operator.into(), addr: n.dial_addr(), peer: n.id.0.parse().unwrap() }
}

#[test]
fn a_silent_peer_counts_as_not_answered_is_closed_and_dialed_again() {
    let f = Fixture::new(&[10, 10, 10, 10]);
    let history = History { root: [0x6a; 32], count: 1 };
    let s1 = serving("dead-s1", &f, history);
    let s2 = serving("dead-s2", &f, history);
    let (dead, dead_addr, dead_conns) = silent_peer();
    let joiner = memory_node("dead-joiner");
    joiner.dial(&s1);
    joiner.dial(&s2);
    // As a holder's `peers add` dials it: from then on it is redialed too.
    joiner.net.dial(dead_addr.clone()).unwrap();
    eventually("three peers", || {
        let p = joiner.net.peers();
        p.contains(&s1.id) && p.contains(&s2.id) && p.contains(&dead)
    });
    let dead_op =
        BootstrapPeer { operator: "op-silent".into(), addr: dead_addr.clone(), peer: dead.0.parse().unwrap() };
    let net: Arc<dyn Network> = joiner.net.clone();
    let client = HistoryClient::new(net, &[dead_op, op(&s1, "op-a"), op(&s2, "op-b")]);

    // The round: the silent peer is asked, does not answer, and counts as
    // asked; the two that answer agree.
    let t = Instant::now();
    let served = client.served(DAY, 2).unwrap();
    assert_eq!(served.len(), 3, "the silent peer is in the count");
    assert!(t.elapsed() < Duration::from_secs(10), "its request fails at once: {:?}", t.elapsed());
    let agreement = client
        .find_agreement(&[DAY], &f.rd, &f.nid, &ExclusionBook::new(), &|_, _| true)
        .expect("an agreement from the peers that answer");
    assert_eq!((agreement.agreed.peers_agreed, agreement.agreed.peers_asked), (2, 3));

    // That was its second failed request in a row (find_agreement asked it
    // again); the third closes its connection, and the node sees it go.
    let _ = client.served(DAY, 2);
    let mut gone = false;
    let end = Instant::now() + WAIT;
    while !gone && Instant::now() < end {
        if let Some(NetEvent::PeerDisconnected(p)) = joiner.net.next_event(Duration::from_millis(100)) {
            gone = p == dead;
        }
    }
    assert!(gone, "the silent peer's connection was closed");
    // With it gone the round asks the two that answer.
    if !joiner.net.peers().contains(&dead) {
        let served = client.served(DAY, 2).unwrap();
        assert!(served.len() >= 2);
    }
    // Dialed again within seconds: a second connection.
    eventually("a new connection to the silent peer", || dead_conns.load(Ordering::Relaxed) >= 2);
    eventually("the silent peer connected again", || joiner.net.peers().contains(&dead));
}
