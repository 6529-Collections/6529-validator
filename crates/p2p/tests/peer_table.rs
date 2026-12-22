//! The host's table of connections (`p2p::sm::peer_table`): the one record
//! of which peers are connected, published on a watch channel.
//!
//! - A node whose application falls behind loses no connection change:
//!   the events queue drops what it cannot hold, the table's view does not.
//!   Before the table, the node's copy of "connected" was built from those
//!   events, and a lost disconnection left a peer "connected" for good,
//!   never dialed again.
//! - A Bootstrap at its inbound cap closes a new peer's connection as it
//!   is established: the peer never counts it as connected, and its dial
//!   ends as refused.
//! - A dial of a peer connected already can be closed by itself, by its
//!   connection's ID, and the peer's other connection stays up.

mod common;

use common::{eventually, memory_config, spawn_node, strict};
use p2p::sm::peer_table::Outcome;
use p2p::Host;

fn up(handle: &p2p::HostHandle) -> std::collections::BTreeSet<p2p::PeerId> {
    handle.peers().borrow().up.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_reads_no_events_still_sees_who_is_connected() {
    // A host whose events queue holds one, never read.
    let (mut cfg, addr) = memory_config();
    cfg.event_buffer = 1;
    let (host, handle, _events) = Host::new(cfg, strict()).expect("host");
    host.spawn();
    let other = spawn_node(strict(), |_| {});
    let others: Vec<_> = (0..3).map(|_| spawn_node(strict(), |_| {})).collect();
    for o in &others {
        o.handle.dial(addr.clone()).await.unwrap();
    }
    other.handle.dial(addr.clone()).await.unwrap();
    eventually("four peers identified", || up(&handle).len() == 4).await;
    assert!(up(&handle).contains(&other.id));
    // It goes: the events about it are long past what the queue holds.
    other.handle.shutdown().await;
    eventually("the peer gone from the view", || !up(&handle).contains(&other.id)).await;
    assert_eq!(up(&handle).len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_refused_at_the_cap_is_never_a_peer_and_its_dial_says_so() {
    let bootstrap = spawn_node(strict(), |c| c.max_inbound = 1);
    let first = spawn_node(strict(), |_| {});
    first.dial(&bootstrap).await;
    eventually("the first peer identified", || up(&bootstrap.handle).contains(&first.id)).await;
    let late = spawn_node(strict(), |_| {});
    let mut seen_up = false;
    let rx = late.handle.dial_tracked(bootstrap.id, vec![bootstrap.dial_addr()]).await.unwrap().expect("a dial");
    let mut changes = late.handle.peers();
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(20), async {
        tokio::pin!(rx);
        loop {
            tokio::select! {
                o = &mut rx => break o.expect("an outcome"),
                _ = changes.changed() => seen_up |= changes.borrow().up.contains(&bootstrap.id),
            }
        }
    })
    .await
    .expect("the dial ended");
    assert_eq!(outcome, Outcome::ClosedBeforeIdentify);
    assert!(!seen_up, "the refused Bootstrap counted as a peer");
    assert!(late.ever_connected(&bootstrap.id), "the connection did open before it was closed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_that_connects_ends_identified() {
    let a = spawn_node(strict(), |_| {});
    let b = spawn_node(strict(), |_| {});
    let rx = b.handle.dial_tracked(a.id, vec![a.dial_addr()]).await.unwrap().expect("a dial");
    assert_eq!(rx.await.unwrap(), Outcome::Identified);
    assert!(up(&b.handle).contains(&a.id));
    // Connected already: the caller decides, and a second dial is made and
    // ends too.
    let rx = b.handle.dial_tracked(a.id, vec![a.dial_addr()]).await.unwrap().expect("a second dial");
    assert_eq!(rx.await.unwrap(), Outcome::Identified);
}

/// Connections by direction, as the table counts them.
fn directions(handle: &p2p::HostHandle) -> (u32, u32) {
    let v = handle.peers().borrow().clone();
    (v.inbound, v.outbound)
}

/// node-net's feeler: a dial of a peer connected inbound opens a
/// connection of its own, and closing that one by its ID leaves the
/// inbound one up. Without `close_connection`, only a disconnect would end
/// the dial's connection, and it closes the inbound one too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_of_a_peer_connected_inbound_closes_its_own_connection_only() {
    let a = spawn_node(strict(), |_| {});
    let b = spawn_node(strict(), |_| {});
    b.dial(&a).await;
    eventually("b up at a, inbound", || up(&a.handle).contains(&b.id) && directions(&a.handle) == (1, 0)).await;
    let (conn, rx) = a.handle.dial_tracked_conn(b.id, vec![b.dial_addr()]).await.unwrap().expect("a dial");
    assert_eq!(rx.await.unwrap(), Outcome::Identified);
    eventually("a's own connection to b", || directions(&a.handle) == (1, 1)).await;
    assert!(a.handle.close_connection(conn).await.unwrap());
    eventually("its own connection closed", || directions(&a.handle) == (1, 0)).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(up(&a.handle).contains(&b.id), "the inbound one stays up");
    assert!(up(&b.handle).contains(&a.id), "and b still has a");
    assert_eq!(directions(&a.handle), (1, 0));
    assert!(!a.handle.close_connection(conn).await.unwrap(), "closed already");
}
