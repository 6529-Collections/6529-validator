//! B114: a Bootstrap at its inbound cap closed every new peer's connection
//! as it was established, so new validators reached it and lost it at the
//! first sync. The cap is `HostConfig::max_inbound` (`[p2p] max_inbound`):
//! a Bootstrap with it raised holds more than the protocol's 64 inbound
//! peers and still lets a joiner in, whose first sync request is answered.

mod common;

use common::{eventually, spawn_node, strict, Node};
use p2p::SyncProtocol;

/// `n` hosts, each connected to `to`: sixteen at a time, so the handshakes
/// in flight stay under the host's pending limit (32), as joiners arriving
/// one by one would.
async fn dial_all(to: &Node, n: usize) -> Vec<Node> {
    let mut out: Vec<Node> = Vec::with_capacity(n);
    while out.len() < n {
        let batch = (n - out.len()).min(16);
        for _ in 0..batch {
            let c = spawn_node(strict(), |_| {});
            c.dial(to).await;
            out.push(c);
        }
        let want = out.len();
        eventually("the batch connected", || futures_lite_block(inbound(to)) >= want).await;
    }
    out
}

async fn inbound(node: &Node) -> usize {
    node.handle.connected_peers().await.unwrap().len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bootstrap_with_a_raised_cap_takes_more_than_64_and_a_joiner_still_gets_in() {
    // A burst large enough for every dial at once; the cap is what is tested.
    let bootstrap = spawn_node(strict(), |c| {
        c.max_inbound = 80;
        c.new_inbound_peer_burst = 128;
    });
    let peers = dial_all(&bootstrap, 72).await;
    let mut n = 0;
    eventually("72 inbound peers", || {
        n = futures_lite_block(inbound(&bootstrap));
        n >= 72
    })
    .await;
    assert!(n > 64, "{n} inbound");
    let joiner = spawn_node(strict(), |_| {});
    joiner.dial(&bootstrap).await;
    eventually("the joiner connected", || futures_lite_block(inbound(&joiner)) == 1).await;
    let answer = joiner.handle.request(bootstrap.id, SyncProtocol::Votes, b"first".to_vec()).await.unwrap();
    assert!(answer.ends_with(b"|first"), "the joiner's first sync is answered");
    drop(peers);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_at_the_default_cap_refuses_the_65th() {
    let bootstrap = spawn_node(strict(), |c| c.new_inbound_peer_burst = 128);
    let peers = dial_all(&bootstrap, 64).await;
    eventually("64 inbound peers", || futures_lite_block(inbound(&bootstrap)) == 64).await;
    let late = spawn_node(strict(), |_| {});
    let _ = late.handle.dial(bootstrap.dial_addr()).await;
    // The host refuses the 65th as its connection is established, so the
    // host never holds it. The late peer may see its side of the connection
    // for a moment before the close reaches it: under load (the whole
    // workspace's tests at once) that took over the two seconds this test
    // once slept, and it failed. So the host's side is checked throughout,
    // and the late peer's until its close arrives.
    let watch = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while std::time::Instant::now() < watch {
        assert!(!bootstrap.handle.connected_peers().await.unwrap().contains(&late.id), "the host took the 65th");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    eventually("the 65th is refused", || {
        !futures_lite_block(late.handle.connected_peers()).unwrap().contains(&bootstrap.id)
    })
    .await;
    assert!(!bootstrap.handle.connected_peers().await.unwrap().contains(&late.id), "the host took the 65th");
    assert_eq!(inbound(&bootstrap).await, 64);
    drop(peers);
}

/// Runs a future to completion from inside a polling closure.
fn futures_lite_block<F: std::future::Future>(f: F) -> F::Output {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}
