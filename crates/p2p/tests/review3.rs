//! Regression tests for the third adversarial review of the p2p crate (at
//! 9667094). Each test is one of the review's proofs of concept, asserting
//! the fixed behaviour; the memory ones are in `memory_answers.rs` and
//! `memory_gossip.rs`, the relay ones in `relay_fallback.rs`. In-memory
//! transport, except the identify test, which listens on loopback TCP.

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use futures::StreamExt;
use p2p::{AcceptAll, Event, Host, HostConfig, Keypair, Multiaddr, PeerId, SyncProtocol, Topic, Validation};

async fn eventually_async<F: std::future::Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !cond().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Accept only a payload tagged for the topic it arrived on (as a real
/// validator would: a vote on `certs` is a bad encoding), else reject.
fn topic_bound() -> impl p2p::MessageValidator {
    |t: Topic, _: &PeerId, d: &[u8]| {
        if d.len() > 1 && d[1] == t as u8 {
            Validation::Accept
        } else {
            Validation::Reject
        }
    }
}

/// A validator that sleeps 1.5 s on 0xAB (then Reject), 0xAC (then Ignore)
/// and 0xAD (then Accept); everything else as `strict`.
fn slow() -> impl p2p::MessageValidator {
    |_: Topic, _: &PeerId, d: &[u8]| match d[0] {
        0xAB => {
            std::thread::sleep(Duration::from_millis(1500));
            Validation::Reject
        }
        0xAC => {
            std::thread::sleep(Duration::from_millis(1500));
            Validation::Ignore
        }
        0xAD => {
            std::thread::sleep(Duration::from_millis(1500));
            Validation::Accept
        }
        0xFF => Validation::Reject,
        0xEE => Validation::Ignore,
        _ => Validation::Accept,
    }
}

fn tagged(tag: u8, i: u32) -> Vec<u8> {
    let mut v = payload(tag, Topic::Votes, 201);
    v[2..6].copy_from_slice(&i.to_be_bytes());
    v
}

/// Finding 3, PoC A: a relay over its own message rate relays an honest
/// vote first. The gate refuses that copy before gossipsub sees it, so the
/// honest author's copy is a new message, and is delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rate_limited_first_relay_does_not_suppress_the_honest_copy() {
    let v = spawn_node(strict(), |c| {
        c.gossip_burst = 4;
        c.gossip_messages_per_sec = 1;
    });
    let m = spawn_node(AcceptAll, |_| {});
    let h = spawn_node(AcceptAll, |_| {});
    m.dial(&v).await;
    h.dial(&v).await;
    mesh_has(&v, &[&m, &h]).await;
    mesh_has(&m, &[&v]).await;
    mesh_has(&h, &[&v]).await;

    // m spends its burst on messages v's validator ignores, then relays the
    // honest vote x before its author's copy reaches v.
    for i in 0..8u32 {
        m.handle.publish(Topic::Votes, tagged(0xEE, i)).await.unwrap();
    }
    let x = payload(0x42, Topic::Votes, 201);
    m.handle.publish(Topic::Votes, x.clone()).await.unwrap();
    eventually_async("v rate-limits m, x included", || async {
        v.handle.peer_stats(m.id).await.unwrap().is_some_and(|s| s.rate_limited >= 5)
    })
    .await;
    assert!(!v.messages().iter().any(|msg| msg.1 == x), "m's copy of x got in");

    h.handle.publish(Topic::Votes, x.clone()).await.unwrap();
    let y = payload(0x43, Topic::Votes, 201);
    h.handle.publish(Topic::Votes, y.clone()).await.unwrap();
    eventually("v delivers x and y from h", || {
        let got = v.messages();
        got.iter().any(|msg| msg.1 == x && msg.2 == h.id) && got.iter().any(|msg| msg.1 == y)
    })
    .await;
}

/// Finding 4, PoC B: the message ID binds the topic. A relay that sends an
/// honest vote's bytes on `certs` first gets that copy rejected; the real
/// vote on `votes` is another message, and is delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_bytes_on_another_topic_do_not_suppress_the_real_message() {
    let v = spawn_node(topic_bound(), |_| {});
    let m = spawn_node(AcceptAll, |_| {});
    let h = spawn_node(AcceptAll, |_| {});
    m.dial(&v).await;
    h.dial(&v).await;
    mesh_has(&v, &[&m, &h]).await;
    mesh_has(&m, &[&v]).await;
    mesh_has(&h, &[&v]).await;

    let x = payload(0x42, Topic::Votes, 201);
    m.handle.publish(Topic::Certs, x.clone()).await.unwrap();
    eventually_async("v rejects m's copy on certs", || async {
        v.handle.peer_stats(m.id).await.unwrap().is_some_and(|s| s.rejected == 1)
    })
    .await;
    h.handle.publish(Topic::Votes, x.clone()).await.unwrap();
    eventually("v delivers x on votes", || v.messages().iter().any(|msg| msg.0 == Topic::Votes && msg.1 == x)).await;
}

/// Finding 3, PoC C: a message the validator ignores ("unknown grant
/// pending a fetch") comes back by gossip. Once the grant is known, the copy
/// another peer relays is validated afresh, delivered once, and forwarded
/// when gossipsub has forgotten the first copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ignored_message_comes_back_by_gossip() {
    let known = Arc::new(AtomicBool::new(false));
    let k = known.clone();
    let v = spawn_node(
        move |_: Topic, _: &PeerId, d: &[u8]| {
            if d[0] == 0x50 && !k.load(Ordering::Relaxed) {
                Validation::Ignore
            } else {
                Validation::Accept
            }
        },
        // Gossipsub forgets an ID after 3 s here, not 120 s.
        |c| c.duplicate_cache_time = Duration::from_secs(3),
    );
    let h1 = spawn_node(AcceptAll, |_| {});
    let h2 = spawn_node(AcceptAll, |_| {});
    let c = spawn_node(AcceptAll, |_| {});
    for n in [&h1, &h2, &c] {
        n.dial(&v).await;
    }
    mesh_has(&v, &[&h1, &h2, &c]).await;
    for n in [&h1, &h2, &c] {
        mesh_has(n, &[&v]).await;
    }
    let x = payload(0x50, Topic::Votes, 201);
    let t0 = Instant::now();
    h1.handle.publish(Topic::Votes, x.clone()).await.unwrap();
    eventually_async("v ignores x", || async {
        v.handle.peer_stats(h1.id).await.unwrap().is_some_and(|s| s.ignored == 1)
    })
    .await;
    // The grant is fetched; another honest peer relays x.
    known.store(true, Ordering::Relaxed);
    h2.handle.publish(Topic::Votes, x.clone()).await.unwrap();
    eventually("v delivers x", || v.messages().iter().any(|msg| msg.1 == x)).await;
    assert_eq!(v.handle.peer_stats(h2.id).await.unwrap().unwrap().accepted, 1);
    assert!(!c.messages().iter().any(|msg| msg.1 == x), "forwarded while gossipsub still held the first copy");

    // Once gossipsub has forgotten the first copy (it does so when it next
    // takes in a message), v forwards x: c, connected only to v, gets it.
    tokio::time::sleep(Duration::from_secs(4).saturating_sub(t0.elapsed())).await;
    let z = payload(0x51, Topic::Votes, 201);
    h2.handle.publish(Topic::Votes, z.clone()).await.unwrap();
    eventually("c gets x through v", || c.messages().iter().any(|msg| msg.1 == x && msg.2 == v.id)).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(v.messages().iter().filter(|msg| msg.1 == x).count(), 1, "x delivered twice");
}

/// Finding 5, PoC D: rejects judged after gossipsub dropped the message
/// from its cache still score the relayer, and the application score
/// reaches the graylist. (The message cache spans one second here, not 30.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_rejects_still_get_the_relayer_banned() {
    let cfg = |c: &mut HostConfig| {
        c.gossip_heartbeat = Duration::from_secs(1);
        c.kademlia = false;
    };
    let v = spawn_node(slow(), |c| {
        cfg(c);
        c.mcache_window = Duration::from_secs(1);
    });
    let m = spawn_node(AcceptAll, cfg);
    let ctl = spawn_node(AcceptAll, cfg);
    m.dial(&v).await;
    ctl.dial(&v).await;
    mesh_has(&v, &[&m, &ctl]).await;
    mesh_has(&m, &[&v]).await;
    mesh_has(&ctl, &[&v]).await;

    // Control: three fast invalid messages get a peer banned (P4).
    for i in 0..3u32 {
        ctl.handle.publish(Topic::Votes, tagged(0xFF, i)).await.unwrap();
    }
    eventually("control banned", || v.banned(&ctl.id)).await;

    // m: 24 slow-to-ignore messages hold the workers for 9 s; the 20 slow
    // invalid ones behind them are judged after they left gossipsub's cache.
    for i in 0..24u32 {
        m.handle.publish(Topic::Votes, tagged(0xAC, i)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(700)).await;
    for i in 0..20u32 {
        m.handle.publish(Topic::Votes, tagged(0xAB, i)).await.unwrap();
    }
    eventually("m banned for late rejects", || v.banned(&m.id)).await;
    let s = v.handle.peer_stats(m.id).await.unwrap().unwrap();
    assert!(s.late_rejected >= 3, "{s:?}");
}

/// Finding 5, PoC E: an Accept that comes after gossipsub dropped the
/// message from its cache is delivered, and forwarded once gossipsub has
/// forgotten its ID. (Cache one second, duplicate cache four.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_accepts_are_delivered_and_forwarded() {
    let cfg = |c: &mut HostConfig| {
        c.gossip_heartbeat = Duration::from_secs(1);
        c.kademlia = false;
    };
    let v = spawn_node(slow(), |c| {
        cfg(c);
        c.mcache_window = Duration::from_secs(1);
        c.duplicate_cache_time = Duration::from_secs(4);
    });
    let a = spawn_node(AcceptAll, cfg);
    let c = spawn_node(AcceptAll, cfg);
    a.dial(&v).await;
    c.dial(&v).await;
    mesh_has(&v, &[&a, &c]).await;
    mesh_has(&a, &[&v]).await;
    mesh_has(&c, &[&v]).await;
    // Gossipsub's first heartbeat, which starts the cache's clock, comes 5 s
    // after start.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let sent: Vec<Vec<u8>> = (0..20u32).map(|i| tagged(0xAD, i)).collect();
    for m in &sent {
        a.handle.publish(Topic::Votes, m.clone()).await.unwrap();
    }
    eventually("v delivers all 20", || v.messages().iter().filter(|m| m.1[0] == 0xAD).count() == 20).await;
    // Accepted 1.5 s apart, four at a time: those after 3 s were late.
    let late = v.handle.peer_stats(a.id).await.unwrap().unwrap().late_accepted;
    assert!(late >= 8, "only {late} accepts came after gossipsub's cache");
    // Gossipsub forgets expired IDs when it next takes in a message.
    a.handle.publish(Topic::Votes, tagged(0x01, 0)).await.unwrap();
    eventually("c gets all 20 through v", || {
        let got = c.messages();
        sent.iter().all(|m| got.iter().any(|g| g.1 == *m))
    })
    .await;
    assert_eq!(v.messages().iter().filter(|m| m.1[0] == 0xAD).count(), 20, "a message delivered twice");
}

/// The late forward of an accepted vote moves `daily_votes_sent`, as a
/// forward at its accept does (step 3, piece A's review, M3): node-net
/// holds `/peers` answers behind it. Accepted after gossipsub dropped them,
/// a's votes are forwarded late, once a message on another topic makes
/// gossipsub forget their IDs; v's mark comes after that message. Without
/// the late forward's mark, it stays at the last accept in time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_forward_of_a_vote_is_marked_as_sent() {
    let cfg = |c: &mut HostConfig| {
        c.gossip_heartbeat = Duration::from_secs(1);
        c.kademlia = false;
    };
    let v = spawn_node(slow(), |c| {
        cfg(c);
        c.mcache_window = Duration::from_secs(1);
        c.duplicate_cache_time = Duration::from_secs(4);
    });
    let a = spawn_node(AcceptAll, cfg);
    let c = spawn_node(AcceptAll, cfg);
    a.dial(&v).await;
    c.dial(&v).await;
    mesh_has(&v, &[&a, &c]).await;
    mesh_has(&a, &[&v]).await;
    mesh_has(&c, &[&v]).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let sent: Vec<Vec<u8>> = (0..20u32).map(|i| tagged(0xAD, i)).collect();
    for m in &sent {
        a.handle.publish(Topic::Votes, m.clone()).await.unwrap();
    }
    eventually("v delivers all 20", || v.messages().iter().filter(|m| m.1[0] == 0xAD).count() == 20).await;
    let late = v.handle.peer_stats(a.id).await.unwrap().unwrap().late_accepted;
    assert!(late >= 8, "only {late} accepts came after gossipsub's cache");
    let marks = v.handle.daily_votes_sent();
    // Not a vote: it marks nothing, and makes gossipsub forget the IDs.
    let trigger = Instant::now();
    a.handle.publish(Topic::Certs, payload(0x01, Topic::Certs, 300)).await.unwrap();
    eventually("c gets all 20 through v", || {
        let got = c.messages();
        sent.iter().all(|m| got.iter().any(|g| g.1 == *m))
    })
    .await;
    assert!(marks.borrow().is_some_and(|t| t > trigger), "the late forwards are marked: {:?}", *marks.borrow());
}

/// Finding 5: a message that waits for a worker past the validation
/// deadline is ignored unvalidated, in time for gossipsub, and counted
/// against its relayer; peers are served in turn, so a slow peer delays its
/// own messages, not another's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_validation_lag_is_bounded_and_peers_take_turns() {
    let calls = Arc::new(AtomicUsize::new(0));
    let n = calls.clone();
    let v = spawn_node(
        move |_: Topic, _: &PeerId, d: &[u8]| {
            n.fetch_add(1, Ordering::Relaxed);
            if d[0] == 0xAD {
                std::thread::sleep(Duration::from_millis(1500));
            }
            Validation::Accept
        },
        |c| c.validation_deadline = Duration::from_secs(3),
    );
    let m = spawn_node(AcceptAll, |_| {});
    let h = spawn_node(AcceptAll, |_| {});
    m.dial(&v).await;
    h.dial(&v).await;
    mesh_has(&v, &[&m, &h]).await;
    mesh_has(&m, &[&v]).await;
    mesh_has(&h, &[&v]).await;
    // 24 slow messages: 18 s of work for four workers, 3 s allowed.
    for i in 0..24u32 {
        m.handle.publish(Topic::Votes, tagged(0xAD, i)).await.unwrap();
    }
    eventually("v busy with m", || calls.load(Ordering::Relaxed) >= 4).await;
    let t = Instant::now();
    let honest = tagged(0x07, 0);
    h.handle.publish(Topic::Votes, honest.clone()).await.unwrap();
    eventually("h's vote, served in turn", || v.messages().iter().any(|msg| msg.1 == honest)).await;
    assert!(t.elapsed() < Duration::from_secs(3), "h waited {:?} behind m", t.elapsed());
    eventually_async("m's backlog judged or expired", || async {
        v.handle.peer_stats(m.id).await.unwrap().is_some_and(|s| s.accepted + s.expired == 24)
    })
    .await;
    let s = v.handle.peer_stats(m.id).await.unwrap().unwrap();
    assert!(s.expired > 0 && s.accepted >= 8, "{s:?}");
}

/// Finding 7, PoC F: a queued sync request holds exactly the bytes it was
/// charged, and admitted requests are bounded across peers. Since the
/// security review of 0.1.0 (H6) a request's bytes are charged as they
/// arrive, so eight bodies racing for 4 MiB may leave fewer than four
/// complete: a body over the room left is refused mid-way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_requests_hold_their_charge_and_no_more() {
    let (mut cfg, addr) = memory_config();
    cfg.max_pending_request_bytes = 4 << 20;
    let (host, _handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let dial = addr.with_p2p(id).unwrap();
    let refused = Arc::new(AtomicUsize::new(0));
    let mut attackers = Vec::new();
    for _ in 0..8 {
        let x = spawn_node(AcceptAll, |_| {});
        x.handle.dial(dial.clone()).await.unwrap();
        let (h, r) = (x.handle.clone(), refused.clone());
        tokio::spawn(async move {
            if h.request(id, SyncProtocol::Objects, vec![7u8; 1 << 20]).await.is_err() {
                r.fetch_add(1, Ordering::Relaxed);
            }
        });
        attackers.push(x);
    }
    let mut held = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while refused.load(Ordering::Relaxed) + held.len() < 8 && Instant::now() < deadline {
        if let Ok(Some(Event::SyncRequest(r))) = tokio::time::timeout(Duration::from_millis(200), events.recv()).await {
            held.push(r);
        }
    }
    let charged: usize = held.iter().map(|r| r.request.len()).sum();
    let capacity: usize = held.iter().map(|r| r.request.capacity()).sum();
    println!("{} requests held, {} refused", held.len(), refused.load(Ordering::Relaxed));
    assert!(!held.is_empty() && held.len() <= 4, "the global budget holds at most four 1 MiB requests");
    assert!(charged <= 4 << 20);
    assert_eq!(capacity, charged, "a body holds more than its length");
    assert_eq!(refused.load(Ordering::Relaxed), 8 - held.len());
}

/// Finding 2: inbound connections from new identities are let in at a
/// global rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_inbound_identities_are_rate_limited() {
    let b = spawn_node(AcceptAll, |c| {
        c.new_inbound_peers_per_sec = 0;
        c.new_inbound_peer_burst = 3;
    });
    let peers: Vec<Node> = (0..5).map(|_| spawn_node(AcceptAll, |_| {})).collect();
    for p in &peers {
        let _ = p.handle.dial(b.dial_addr()).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let connected = b.handle.connected_peers().await.unwrap();
    assert_eq!(connected.len(), 3, "{connected:?}");
    // b's own dials are not limited.
    b.dial(&peers[4]).await;
    connected_to(&b, peers[4].id).await;
}

async fn connected_to(node: &Node, peer: PeerId) {
    eventually_async("connected", || async { node.handle.connected_peers().await.unwrap().contains(&peer) }).await;
}

/// Finding 10: a rack announces public addresses only. Listening on
/// loopback (as on 0.0.0.0, which adds every private interface), identify
/// sends none of those addresses; an address the operator names is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn identify_announces_no_private_address() {
    use libp2p::core::upgrade::Version;
    use libp2p::swarm::SwarmEvent;
    use libp2p::{identify, noise, swarm, tcp, yamux, Swarm, Transport};

    let public: Multiaddr = "/ip4/203.0.113.7/tcp/4001".parse().unwrap();
    let mut cfg = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
    cfg.bootstrap = Vec::new();
    cfg.quic = false;
    cfg.autonat = false;
    cfg.external_addrs = vec![public.clone()];
    let (rack, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let rack_id = rack.local_peer_id();
    rack.spawn();
    let listen = loop {
        if let Some(Event::ListenAddr(a)) = events.recv().await {
            break a;
        }
    };
    tokio::spawn(async move { while events.recv().await.is_some() {} });

    // A plain identify peer dials it and reads what it announces.
    let key = Keypair::generate_ed25519();
    let transport = tcp::tokio::Transport::new(tcp::Config::default())
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = identify::Behaviour::new(identify::Config::new(
        p2p::protocols::identify_protocol_version(&p2p::provisional::network_id()),
        key.public(),
    ));
    let mut sw = Swarm::new(transport, behaviour, key.public().to_peer_id(), swarm::Config::with_tokio_executor());
    sw.dial(listen.clone().with_p2p(rack_id).unwrap()).unwrap();
    let info = tokio::time::timeout(DEADLINE, async {
        loop {
            if let SwarmEvent::Behaviour(identify::Event::Received { peer_id, info, .. }) = sw.select_next_some().await
            {
                if peer_id == rack_id {
                    return info;
                }
            }
        }
    })
    .await
    .expect("identify from the rack");
    assert!(!info.listen_addrs.contains(&listen), "the rack announced its loopback address");
    assert_eq!(info.listen_addrs, vec![public.clone()]);
    assert_eq!(handle.external_addrs().await.unwrap(), vec![public]);
    handle.shutdown().await;
}

/// Finding 1: an answer the requester never reads is dropped after the
/// write deadline, and until then its request still counts as in flight.
/// (The memory side is `memory_answers.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unread_answers_stay_in_flight_until_they_fail() {
    let (cfg, addr) = memory_config();
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    // Answers of 1 MiB, past what the stream buffers: the write waits for a
    // reader that never comes.
    let (answered, h) = (Arc::new(AtomicUsize::new(0)), handle.clone());
    let a = answered.clone();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                if h.respond(r.responder, vec![0x5A; 1 << 20]).await.is_ok() {
                    a.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
    let x = unread_answer_attacker(addr.with_p2p(id).unwrap(), id, 2);
    eventually_async("two answered, still in flight", || async {
        answered.load(Ordering::Relaxed) == 2
            && handle.peer_stats(x).await.unwrap().is_some_and(|s| s.requests_in_flight == 2)
    })
    .await;
    let t = Instant::now();
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(handle.peer_stats(x).await.unwrap().unwrap().requests_in_flight, 2);
    // The deadline for 1 MiB: 10 s plus 8 s at 128 KiB/s.
    eventually_async("the unread answers failed", || async {
        handle.peer_stats(x).await.unwrap().is_none_or(|s| s.requests_in_flight == 0)
    })
    .await;
    let waited = t.elapsed() + Duration::from_secs(1);
    assert!(waited >= Duration::from_secs(10) && waited < Duration::from_secs(40), "{waited:?}");
}
