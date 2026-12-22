//! A Signer behind two Sentries, restarted (rc.4 on 6529's network: both
//! Signers' votes meshes stayed empty for hours after their restarts, while
//! each Sentry counted the Signer in its own mesh).
//!
//! A restarted Signer's new connection reached its Sentries while their
//! connection from its last run was still open (a QUIC connection waits 10 s
//! for its idle timeout; the process was restarted at once). gossipsub says
//! hello (its subscriptions) on a peer's first connection only, so the
//! Sentries never told the new process they subscribe, and it never grafted
//! them; they kept it in their meshes from before. The patched gossipsub
//! (`vendor/libp2p-gossipsub`) says hello again on a known peer's new
//! connection, and when one of its connections closes.

mod common;

use std::time::{Duration, Instant};

use common::{connected, memory_addr, mesh_has, spawn_node, strict};
use p2p::multiaddr::Protocol;
use p2p::{Host, HostConfig, HostHandle, Identity, Keypair, Multiaddr, PeerId, Topic};

fn signer(key: &Keypair, addr: &Multiaddr, sentries: Vec<Multiaddr>, heartbeat: Duration) -> (HostHandle, PeerId) {
    let mut cfg =
        HostConfig::memory(Identity::Stable(Box::new(key.clone())), vec![addr.clone()]).with_sentries(sentries);
    cfg.gossip_heartbeat = heartbeat;
    let (host, handle, mut events) = Host::new(cfg, strict()).expect("signer");
    let id = host.local_peer_id();
    host.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    (handle, id)
}

async fn mesh(handle: &HostHandle) -> usize {
    handle.mesh_peers(Topic::Votes).await.map(|m| m.len()).unwrap_or(0)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signer_restarted_behind_its_sentries_meshes_again() {
    let heartbeat = Duration::from_millis(1000);
    let s1 = spawn_node(strict(), |c| c.gossip_heartbeat = heartbeat);
    let s2 = spawn_node(strict(), |c| c.gossip_heartbeat = heartbeat);
    let e1 = spawn_node(strict(), |c| c.gossip_heartbeat = heartbeat);
    s1.dial(&s2).await;
    e1.dial(&s1).await;
    e1.dial(&s2).await;
    mesh_has(&s1, &[&s2, &e1]).await;
    let key = Keypair::generate_ed25519();
    let addr = memory_addr();
    let sentries = vec![s1.dial_addr(), s2.dial_addr()];
    let (h, id) = signer(&key, &addr, sentries.clone(), heartbeat);
    connected(&h, s1.id, true).await;
    let t = Instant::now();
    while mesh(&h).await < 2 && t.elapsed() < Duration::from_secs(120) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("first start: mesh {} after {:.1} s", mesh(&h).await, t.elapsed().as_secs_f64());
    // Some traffic, and the signer's own vote.
    for i in 0..5u8 {
        let _ = e1.handle.publish(Topic::Votes, common::payload(i, Topic::Votes, 100)).await;
    }
    let _ = h.publish(Topic::Votes, common::payload(0x42, Topic::Votes, 100)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    // Restart: the same identity, the same vote published again.
    h.shutdown().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (h, id2) = signer(&key, &memory_addr(), sentries, heartbeat);
    assert_eq!(id, id2);
    connected(&h, s1.id, true).await;
    let t = Instant::now();
    let _ = h.publish(Topic::Votes, common::payload(0x42, Topic::Votes, 100)).await;
    let mut last = usize::MAX;
    while t.elapsed() < Duration::from_secs(150) {
        let m = mesh(&h).await;
        if m != last {
            let s1score = s1.handle.peer_score(id).await.unwrap();
            let s2score = s2.handle.peer_score(id).await.unwrap();
            let s1mesh = s1.handle.mesh_peers(Topic::Votes).await.unwrap().contains(&id);
            println!(
                "{:>5.1} s: signer mesh {m}; sentry scores {s1score:?} {s2score:?}; in s1's mesh {s1mesh}",
                t.elapsed().as_secs_f64()
            );
            last = m;
        }
        if m >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(mesh(&h).await >= 2, "the signer's mesh did not recover");
}

/// TCP and QUIC on loopback, on ports the system picks. A port chosen here
/// can be taken or excluded: Windows hands out 49152-65535 to outgoing
/// connections and reserves blocks of it (the pull-request CI on Windows:
/// `Listen("/ip4/127.0.0.1/tcp/49700: ")`, and `udp/49901` under load here,
/// inside a reserved UDP block), so the test failed before any peer met.
fn loopback() -> Vec<Multiaddr> {
    vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap(), "/ip4/127.0.0.1/udp/0/quic-v1".parse().unwrap()]
}

/// The TCP and the QUIC address `handle` listens on, once both are bound.
async fn bound(handle: &HostHandle, id: PeerId) -> Vec<Multiaddr> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let addrs = handle.listen_addrs().await.unwrap();
        let quic = |a: &Multiaddr| a.iter().any(|p| matches!(p, Protocol::QuicV1));
        let tcp = addrs.iter().find(|a| !quic(a) && a.iter().any(|p| matches!(p, Protocol::Tcp(n) if n > 0)));
        let udp = addrs.iter().find(|a| quic(a) && a.iter().any(|p| matches!(p, Protocol::Udp(n) if n > 0)));
        if let (Some(t), Some(u)) = (tcp, udp) {
            return vec![t.clone().with_p2p(id).unwrap(), u.clone().with_p2p(id).unwrap()];
        }
        assert!(Instant::now() < deadline, "not listening on TCP and QUIC: {addrs:?}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A rack on loopback with TCP and QUIC, as 6529's sentries run.
async fn rack(heartbeat: Duration) -> (HostHandle, PeerId, Vec<Multiaddr>) {
    let key = Keypair::generate_ed25519();
    let mut cfg = HostConfig::rack(key, loopback());
    cfg.gossip_heartbeat = heartbeat;
    cfg.announce_private_addrs = true;
    cfg.bootstrap = vec![];
    let (host, handle, mut events) = Host::new(cfg, strict()).expect("rack");
    let id = host.local_peer_id();
    host.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let addrs = bound(&handle, id).await;
    (handle, id, addrs)
}

fn rack_signer(key: &Keypair, sentries: Vec<Multiaddr>, heartbeat: Duration) -> HostHandle {
    let mut cfg = HostConfig::rack_behind_sentries(key.clone(), sentries, loopback());
    cfg.gossip_heartbeat = heartbeat;
    cfg.announce_private_addrs = true;
    let (host, handle, mut events) = Host::new(cfg, strict()).expect("signer");
    host.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    handle
}

/// The same over loopback TCP and QUIC, each Sentry by both, as the AWS
/// Signers dial theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signer_restarted_behind_sentries_over_tcp_and_quic_meshes_again() {
    let heartbeat = Duration::from_millis(1000);
    let (s1, s1id, s1addrs) = rack(heartbeat).await;
    let (s2, s2id, s2addrs) = rack(heartbeat).await;
    s1.dial(s2addrs[0].clone()).await.unwrap();
    s1.dial(s2addrs[1].clone()).await.unwrap();
    connected(&s1, s2id, true).await;
    let sentries: Vec<Multiaddr> = s1addrs.iter().chain(&s2addrs).cloned().collect();
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let h = rack_signer(&key, sentries.clone(), heartbeat);
    connected(&h, s1id, true).await;
    let t = Instant::now();
    while mesh(&h).await < 2 && t.elapsed() < Duration::from_secs(60) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("first start: mesh {} after {:.1} s", mesh(&h).await, t.elapsed().as_secs_f64());
    let _ = h.publish(Topic::Votes, common::payload(0x42, Topic::Votes, 100)).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    h.shutdown().await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let h = rack_signer(&key, sentries, heartbeat);
    connected(&h, s1id, true).await;
    let t = Instant::now();
    let _ = h.publish(Topic::Votes, common::payload(0x42, Topic::Votes, 100)).await;
    let mut last = usize::MAX;
    while t.elapsed() < Duration::from_secs(180) {
        let m = mesh(&h).await;
        if m != last {
            let sc = (s1.peer_score(id).await.unwrap(), s2.peer_score(id).await.unwrap());
            let in_mesh = (
                s1.mesh_peers(Topic::Votes).await.unwrap().contains(&id),
                s2.mesh_peers(Topic::Votes).await.unwrap().contains(&id),
            );
            println!(
                "{:>5.1} s: signer mesh {m}; sentry scores {sc:?}; in the sentries' meshes {in_mesh:?}",
                t.elapsed().as_secs_f64()
            );
            last = m;
        }
        if m >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(mesh(&h).await >= 2, "the signer's mesh did not recover");
}

/// The restart as the Sentries may see it: the Signer's new connection
/// comes up while its old one is still open there (a QUIC connection waits
/// for its idle timeout; a process that died did not close it), and the old
/// one closes after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signer_whose_old_connection_outlives_its_restart_meshes_again() {
    let heartbeat = Duration::from_millis(1000);
    let s1 = spawn_node(strict(), |c| c.gossip_heartbeat = heartbeat);
    let s2 = spawn_node(strict(), |c| c.gossip_heartbeat = heartbeat);
    let e1 = spawn_node(strict(), |c| c.gossip_heartbeat = heartbeat);
    s1.dial(&s2).await;
    e1.dial(&s1).await;
    e1.dial(&s2).await;
    mesh_has(&s1, &[&s2, &e1]).await;
    let key = Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let sentries = vec![s1.dial_addr(), s2.dial_addr()];
    let (old, _) = signer(&key, &memory_addr(), sentries.clone(), heartbeat);
    let t = Instant::now();
    while mesh(&old).await < 2 && t.elapsed() < Duration::from_secs(60) {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(mesh(&old).await, 2);
    // The new process connects while the old connection is still up.
    let (new, _) = signer(&key, &memory_addr(), sentries, heartbeat);
    connected(&new, s1.id, true).await;
    connected(&new, s2.id, true).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    old.shutdown().await;
    let t = Instant::now();
    let hello_by = 2 * heartbeat;
    let mut last = usize::MAX;
    while t.elapsed() < Duration::from_secs(60) {
        let m = mesh(&new).await;
        if m != last {
            let in_mesh = (
                s1.handle.mesh_peers(Topic::Votes).await.unwrap().contains(&id),
                s2.handle.mesh_peers(Topic::Votes).await.unwrap().contains(&id),
            );
            println!(
                "{:>5.1} s: new signer's mesh {m}; in the sentries' meshes {in_mesh:?}",
                t.elapsed().as_secs_f64()
            );
            last = m;
        }
        if m >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(mesh(&new).await >= 2, "the restarted signer's mesh did not recover");
    assert!(t.elapsed() <= hello_by, "the mesh took {:?}, more than two heartbeats", t.elapsed());
}
