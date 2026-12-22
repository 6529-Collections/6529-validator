//! 0.31.1: a peer the application lets go ([`p2p::HostHandle::let_go`]) is
//! dialed by no one until it is taken back: not by the application, not by
//! Kademlia, which forgets it and doesn't learn it again from its identify.
//! Its own dials in are taken. A home's address book lets go of the start
//! relays it doesn't keep (node-net): the onion host's Kademlia dialed one
//! again and kept the connection, and the home held three relays (Windows
//! CI, node-net's addrbook_shell).

mod common;

use std::time::{Duration, Instant};

use common::{connected, spawn_node};
use p2p::{AcceptAll, HostHandle, PeerId};

/// Whether `h`'s Kademlia holds an address of `p`.
async fn routed(h: &HostHandle, p: PeerId) -> bool {
    !h.routing_addrs(p).await.unwrap().is_empty()
}

/// Wait until `h` holds `p`'s identify.
async fn identified(h: &HostHandle, p: PeerId) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !h.peer_agents().await.unwrap().iter().any(|(q, _)| *q == p) {
        assert!(Instant::now() < deadline, "no identify from {p}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Must fail: without the hold, the dial of the relay let go connects, and
/// the relay's identify puts it back into Kademlia's table.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_let_go_is_dialed_by_no_one_until_taken_back() {
    let home = spawn_node(AcceptAll, |_| {});
    let relay = spawn_node(AcceptAll, |_| {});
    home.dial(&relay).await;
    connected(&home.handle, relay.id, true).await;
    identified(&home.handle, relay.id).await;
    assert!(routed(&home.handle, relay.id).await, "Kademlia holds the relay");

    home.handle.let_go(relay.id).await.unwrap();
    connected(&home.handle, relay.id, false).await;
    assert!(!routed(&home.handle, relay.id).await, "Kademlia forgot the relay");
    assert!(home.handle.dial(relay.dial_addr()).await.is_err(), "a dial of the relay let go is refused");
    assert!(!home.handle.connected_peers().await.unwrap().contains(&relay.id));

    // The relay's own dial in is taken, and its identify doesn't put it
    // back into Kademlia's table.
    relay.dial(&home).await;
    connected(&home.handle, relay.id, true).await;
    identified(&home.handle, relay.id).await;
    assert!(!routed(&home.handle, relay.id).await, "Kademlia learned the relay let go again");
    relay.handle.disconnect(home.id).await.unwrap();
    connected(&home.handle, relay.id, false).await;

    // Taken back, it is dialed again, and Kademlia holds it again.
    home.handle.take_back(relay.id).await.unwrap();
    home.dial(&relay).await;
    connected(&home.handle, relay.id, true).await;
    identified(&home.handle, relay.id).await;
    assert!(routed(&home.handle, relay.id).await, "Kademlia holds the relay taken back");
}
