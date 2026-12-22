//! Regression tests for the proofs of concept of the security review of
//! 0.1.0 (2026-10-31) against the gossip gate's budgets (H4), the sync
//! budgets (H6) and inbound handshakes (M6). Each began as a test that
//! passed while the attack worked; each now passes only while it fails.
//! In-memory transport, but for one loopback TCP test.

mod common;

use std::time::{Duration, Instant};

use common::*;
use p2p::limits::{BudgetKey, GossipLimiter, GossipRefusal};
use p2p::provisional as pv;
use p2p::{AcceptAll, PeerId, SyncProtocol, Topic};

/// H4 (limiter level, the host's exact limiter and defaults): five unproven
/// attacker identities each send 100 Ignore-class messages a second for a
/// simulated hour. They once took the whole unproven share (20/s) and an
/// honest unproven peer (a home validator, fresh identity) almost never got
/// a message in, while no attacker ever lost score. Now each key gets its
/// fair share under contention: the honest peer gets in every time, and
/// every refusal but the host's own saturation is charged, so each
/// attacker's ignore load passes the unproven threshold within a minute and
/// its score falls below the graylist threshold.
#[test]
fn an_unproven_flood_neither_drains_the_share_nor_goes_unpenalized() {
    let mut g = GossipLimiter::new(
        pv::GOSSIP_MESSAGES_PER_SEC_PER_PEER,
        pv::GOSSIP_BURST_PER_PEER,
        pv::MAX_PENDING_VALIDATIONS_PER_PEER,
        pv::SCORE_IGNORE_FLOOD_DECAY,
    )
    .with_slow_start(pv::GOSSIP_SLOW_START_BURST, pv::PROVEN_AFTER_ACCEPTED);
    let t0 = Instant::now();
    let attackers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
    let honest = PeerId::random();
    let (mut honest_tries, mut honest_in) = (0u32, 0u32);
    let mut worst = 0.0f64;
    let mut banned_after = None;
    // 1 ms steps for an hour. Attacker i sends at ms = i*2 mod 10 (100/s
    // each); the honest peer probes once a second.
    for ms in 0..3_600_000u64 {
        let now = t0 + Duration::from_millis(ms);
        let i = (ms % 10) as usize;
        if i.is_multiple_of(2) {
            let a = attackers[i / 2];
            match g.admit(a, BudgetKey::Peer(a), 200, true, now) {
                Ok(()) => {
                    // Judged Ignore at once (unknown grant, out of window).
                    g.validated(&a, 200);
                    g.ignored(a, now);
                }
                // As the gossip gate does: charged unless the host itself
                // is saturated.
                Err(r) if r.is_peers_doing() => {
                    g.ignored(a, now);
                }
                Err(_) => {}
            }
        }
        if ms % 1000 == 377 {
            honest_tries += 1;
            if g.admit(honest, BudgetKey::Peer(honest), 200, true, now).is_ok() {
                honest_in += 1;
                g.validated(&honest, 200);
            }
        }
        if ms % 1000 == 0 {
            for a in &attackers {
                let load = g.ignore_load(a, now);
                let score = p2p::scoring::ignore_flood_score(load, pv::SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN);
                worst = worst.min(score);
                if score < pv::SCORE_GRAYLIST_THRESHOLD && banned_after.is_none() {
                    banned_after = Some(ms / 1000);
                }
            }
        }
    }
    println!(
        "honest unproven peer: {honest_in}/{honest_tries} admitted; attackers' worst ignore-flood score {worst:.0}, below the graylist after {banned_after:?} s"
    );
    assert_eq!(honest_in, honest_tries, "the honest peer was refused");
    assert!(banned_after.is_some_and(|s| s <= 90), "{banned_after:?}");

    // One attacker identity alone, sending as fast as its own rate allows:
    // penalized too.
    let mut g = GossipLimiter::new(100, 16_384, 128, pv::SCORE_IGNORE_FLOOD_DECAY).with_slow_start(256, 16);
    let a = PeerId::random();
    let mut max_load = 0.0f64;
    for ms in (0..600_000u64).step_by(10) {
        let now = t0 + Duration::from_millis(ms);
        match g.admit(a, BudgetKey::Peer(a), 200, true, now) {
            Ok(()) => {
                g.validated(&a, 200);
                g.ignored(a, now);
            }
            Err(r) if r.is_peers_doing() => {
                g.ignored(a, now);
            }
            Err(_) => {}
        }
        max_load = max_load.max(g.ignore_load(&a, now));
    }
    println!(
        "single attacker: max ignore load {max_load:.0} (unproven threshold {})",
        pv::SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN
    );
    let score = p2p::scoring::ignore_flood_score(max_load, pv::SCORE_IGNORE_FLOOD_THRESHOLD_UNPROVEN);
    assert!(score < pv::SCORE_GRAYLIST_THRESHOLD, "{score}");
    // A refusal over the global budgets is charged; only saturation is not.
    assert!(GossipRefusal::Global.is_peers_doing() && GossipRefusal::Share.is_peers_doing());
}

fn tagged(tag: u8, i: u32) -> Vec<u8> {
    let mut v = payload(tag, Topic::Votes, 201);
    v[2..6].copy_from_slice(&i.to_be_bytes());
    v
}

/// H4 (end to end): a flooder of Ignore-class votes, never proven, once
/// kept the victim's unproven share empty, so an honest unproven peer's
/// valid votes were dropped, and the flooder kept its score and its
/// connection. Now the honest votes get in, and the flooder is banned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn honest_unproven_votes_get_through_an_ignore_flood() {
    // No Kademlia, so a and h do not find each other: h is a plain honest
    // home peer of v with v's own validator.
    let v = spawn_node(strict(), |c| c.kademlia = false);
    let a = spawn_node(AcceptAll, |c| c.kademlia = false);
    let h = spawn_node(strict(), |c| c.kademlia = false);
    a.dial(&v).await;
    h.dial(&v).await;
    mesh_has(&v, &[&a, &h]).await;
    mesh_has(&a, &[&v]).await;
    mesh_has(&h, &[&v]).await;

    // Control: without the flood, h's vote gets in.
    let x0 = tagged(0x42, 999_999);
    h.handle.publish(Topic::Votes, x0.clone()).await.unwrap();
    eventually("control vote delivered", || v.messages().iter().any(|m| m.1 == x0)).await;

    // a: 90 Ignore-class votes a second (under its own 100/s rate).
    let ah = a.handle.clone();
    let flood_started = Instant::now();
    let flood = tokio::spawn(async move {
        let mut i = 0u32;
        let mut tick = tokio::time::interval(Duration::from_micros(11_111));
        loop {
            tick.tick().await;
            let _ = ah.publish(Topic::Votes, tagged(0xEE, i)).await;
            i += 1;
        }
    });
    // The 1,024 unproven burst once drained in about 13 s at 90/s.
    tokio::time::sleep(Duration::from_secs(16)).await;
    let mut sent = Vec::new();
    for i in 0..20u32 {
        let x = tagged(0x42, i);
        h.handle.publish(Topic::Votes, x.clone()).await.unwrap();
        sent.push(x);
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    eventually("honest votes delivered", || {
        let got = v.messages();
        sent.iter().all(|x| got.iter().any(|m| &m.1 == x))
    })
    .await;
    let hs = v.handle.peer_stats(h.id).await.unwrap().unwrap_or_default();
    let as_ = v.handle.peer_stats(a.id).await.unwrap().unwrap_or_default();
    println!("honest stats {hs:?}; attacker stats {as_:?}");
    assert_eq!(hs.rate_limited + hs.dropped, 0, "{hs:?}");
    // The flooder passes the unproven peers' threshold and is banned.
    let deadline = Instant::now() + Duration::from_secs(120);
    while !v.banned(&a.id) {
        assert!(Instant::now() < deadline, "the flooder was never banned: {:?}", v.handle.peer_stats(a.id).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("flooder banned {:?} after the flood began", flood_started.elapsed());
    flood.abort();
    connected(&v.handle, a.id, false).await;
}

/// A raw peer that sends a header-only 1 MiB request every `every` on two
/// sync protocols in turn, forever.
fn persistent_header_attacker(target: p2p::Multiaddr, target_id: PeerId, every: Duration) -> PeerId {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let mk = |p: SyncProtocol| {
        request_response::Behaviour::with_codec(
            HeaderOnly(1 << 20),
            [(StreamProtocol::new(p.name()), ProtocolSupport::Outbound)],
            request_response::Config::default()
                .with_request_timeout(Duration::from_secs(600))
                .with_max_concurrent_streams(100_000),
        )
    };
    #[derive(libp2p::swarm::NetworkBehaviour)]
    struct Two {
        a: request_response::Behaviour<HeaderOnly>,
        b: request_response::Behaviour<HeaderOnly>,
    }
    let mut sw = Swarm::new(
        transport,
        Two { a: mk(SyncProtocol::Votes), b: mk(SyncProtocol::Objects) },
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    sw.dial(target).unwrap();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        let mut up = false;
        let mut n = 0u64;
        loop {
            tokio::select! {
                e = sw.select_next_some() => {
                    if let SwarmEvent::ConnectionEstablished { peer_id, .. } = e {
                        up |= peer_id == target_id;
                    }
                }
                _ = tick.tick() => {
                    if up {
                        if n.is_multiple_of(2) {
                            sw.behaviour_mut().a.send_request(&target_id, ());
                        } else {
                            sw.behaviour_mut().b.send_request(&target_id, ());
                        }
                        n += 1;
                    }
                }
            }
        }
    });
    id
}

/// H6: peers that send only a 4-byte length prefix announcing 1 MiB, about
/// once a second each, and never a body byte, once held the host's whole
/// 16 MiB of admitted sync requests (each stalled request charged its full
/// length for 18 s), and honest sync requests were refused while it
/// lasted. Now a request's bytes are charged as they arrive and its first
/// chunk is due within 2 s: the stalled requests hold almost nothing, and
/// every honest request is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn header_only_peers_no_longer_starve_sync() {
    let v = spawn_node(AcceptAll, |_| {});
    let h = spawn_node(AcceptAll, |_| {});
    h.dial(&v).await;
    connected(&h.handle, v.id, true).await;
    // Control.
    h.handle.request(v.id, SyncProtocol::Votes, vec![1; 10]).await.expect("control request");

    let mut xs = Vec::new();
    for _ in 0..20 {
        xs.push(persistent_header_attacker(v.dial_addr(), v.id, Duration::from_millis(1000)));
        tokio::time::sleep(Duration::from_millis(53)).await;
    }
    tokio::time::sleep(Duration::from_secs(20)).await;
    let mut inflight = 0;
    for x in &xs {
        inflight += v.handle.peer_stats(*x).await.unwrap().unwrap_or_default().requests_in_flight;
    }
    println!("attackers in flight: {inflight} requests announcing 1 MiB, each charged a byte");
    // Each attacker has at most the requests of its last two seconds open.
    assert!(inflight <= 3 * xs.len() as u64, "{inflight}");
    let mut refused = 0;
    let t = Instant::now();
    for _ in 0..20 {
        if h.handle.request(v.id, SyncProtocol::Grants, vec![1; 10]).await.is_err() {
            refused += 1;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let hs = v.handle.peer_stats(h.id).await.unwrap().unwrap_or_default();
    println!("honest requests refused: {refused}/20 over {:?}; honest stats {hs:?}", t.elapsed());
    assert_eq!(refused, 0);
}

/// M6: 32 inbound connections that never finish the handshake (raw memory
/// channels that never speak multistream) once filled the pending inbound
/// limit for the 60 s upgrade timeout: no new peer could connect. Inbound
/// handshakes now time out after [`pv::INBOUND_UPGRADE_TIMEOUT`]: honest
/// peers get in soon after, though the stalled channels stay open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stalled_handshakes_hold_new_peers_off_briefly() {
    use libp2p::core::transport::{DialOpts, MemoryTransport, PortUse};
    use libp2p::core::{Endpoint, Transport};
    let v = spawn_node(AcceptAll, |_| {});
    let mut held = Vec::new();
    let mut t = MemoryTransport::default();
    for _ in 0..pv::MAX_PENDING_CONNECTIONS {
        let ch =
            t.dial(v.addr.clone(), DialOpts { role: Endpoint::Dialer, port_use: PortUse::New }).unwrap().await.unwrap();
        held.push(ch);
    }
    let started = Instant::now();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let honest: Vec<Node> = (0..3).map(|_| spawn_node(AcceptAll, |_| {})).collect();
    let deadline = started + pv::INBOUND_UPGRADE_TIMEOUT + Duration::from_secs(15);
    loop {
        let n = v.handle.connected_peers().await.unwrap().len();
        if n == honest.len() {
            break;
        }
        assert!(Instant::now() < deadline, "only {n} honest peers connected");
        for hn in &honest {
            let _ = hn.handle.dial(v.dial_addr()).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let took = started.elapsed();
    println!("honest peers connected {took:?} after 32 stalled handshakes began (held: {})", held.len());
    assert!(took < pv::UPGRADE_TIMEOUT, "{took:?}");
    drop(held);
}

/// M6: one IP address can hold at most [`pv::MAX_PENDING_INBOUND_PER_IP`]
/// inbound handshakes; a further connection from it is closed at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_holds_only_a_few_handshakes() {
    use std::io::Read;
    use std::net::TcpStream;

    let key = p2p::Keypair::generate_ed25519();
    let mut cfg = p2p::HostConfig::rack(key, vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    cfg.quic = false;
    cfg.announce_private_addrs = true;
    let (host, handle, mut events) = p2p::Host::new(cfg, AcceptAll).unwrap();
    host.spawn();
    let port = loop {
        match events.recv().await {
            Some(p2p::Event::ListenAddr(a)) => {
                if let Some(libp2p::multiaddr::Protocol::Tcp(p)) = a.iter().nth(1) {
                    break p;
                }
            }
            Some(_) => {}
            None => panic!("host stopped"),
        }
    };
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let stall = || {
        let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s
    };
    // Closed: the read ends (EOF or reset) before its timeout.
    let closed = |s: &mut TcpStream| {
        let mut b = [0u8; 64];
        loop {
            match s.read(&mut b) {
                Ok(0) => return true,
                // Multistream's header, which a handshake starts with.
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    return false
                }
                Err(_) => return true,
            }
        }
    };
    let mut held: Vec<TcpStream> = (0..pv::MAX_PENDING_INBOUND_PER_IP).map(|_| stall()).collect();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut extra = stall();
    let refused = tokio::task::spawn_blocking(move || closed(&mut extra)).await.unwrap();
    assert!(refused, "a connection past the per-address bound was kept");
    let first = held.remove(0);
    let still_open = tokio::task::spawn_blocking(move || {
        let mut s = first;
        !closed(&mut s)
    })
    .await
    .unwrap();
    assert!(still_open, "a handshake within the bound was closed early");
    drop(held);
    handle.shutdown().await;
}
