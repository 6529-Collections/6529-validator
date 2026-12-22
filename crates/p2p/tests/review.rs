//! Regression tests for the adversarial review of the p2p crate.
//! Each test reproduces one finding's proof of concept and asserts the fixed
//! behaviour. In-memory transport only (one test binds a loopback port to
//! check nothing listens on it): no network.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use p2p::provisional;
use p2p::{AcceptAll, Event, Host, HostConfig, HostError, Identity, Keypair, PeerId, SyncProtocol, Topic, Validation};

/// Finding 4 (poc1). P53 section 7.1 allows a 2 KiB report. Gossipsub's
/// receive path counts protobuf framing against the per-topic limit, so a
/// report near 2 KiB was rejected by every receiver and its honest publisher
/// graylisted. Every report up to the limit must be delivered, and the
/// publisher kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn largest_report_is_delivered_and_its_publisher_kept() {
    let a = spawn_node(AcceptAll, |_| {});
    let b = spawn_node(AcceptAll, |_| {});
    a.dial(&b).await;
    mesh_has(&a, &[&b]).await;
    mesh_has(&b, &[&a]).await;

    let mut sent = Vec::new();
    for i in 0..3u8 {
        let mut r = vec![0x02u8; p2p::provisional::MAX_REPORT_BYTES];
        r[1] = i;
        a.handle.publish(Topic::Reports, r.clone()).await.expect("a 2,048-byte report publishes");
        sent.push(r);
    }
    eventually("three 2,048-byte reports at b", || {
        let got = b.messages();
        sent.iter().all(|r| got.iter().any(|m| m.1 == *r))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!b.banned(&a.id), "the honest publisher was banned");
    assert!(b.handle.peer_score(a.id).await.unwrap().unwrap_or(0.0) >= 0.0);
    assert_eq!(b.handle.peer_stats(a.id).await.unwrap().unwrap_or_default().rejected, 0);
}

/// Finding 3 (poc2). The per-peer request budget (1 MiB/s, P53 section 8.4)
/// was forgotten when the peer's last connection closed, so reconnecting
/// reset it. The bytes admitted from one peer ID must stay within the budget
/// however often it reconnects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_budget_survives_reconnecting() {
    let b = spawn_node(AcceptAll, |_| {});
    let key = Keypair::generate_ed25519();
    let big = vec![1u8; 1000 * 1024];
    let t0 = Instant::now();
    let mut admitted = 0usize;
    for _ in 0..5 {
        let a = spawn_node(AcceptAll, |c| c.identity = Identity::Stable(Box::new(key.clone())));
        a.dial(&b).await;
        connected(&b.handle, a.id, true).await;
        if a.handle.request(b.id, SyncProtocol::Objects, big.clone()).await.is_ok() {
            admitted += 1;
        }
        assert!(
            a.handle.request(b.id, SyncProtocol::Objects, big.clone()).await.is_err(),
            "within one connection the budget holds"
        );
        a.handle.shutdown().await;
        connected(&b.handle, a.id, false).await;
    }
    let elapsed = t0.elapsed().as_secs_f64();
    let bytes = (admitted * big.len()) as f64;
    let allowed = p2p::provisional::MAX_REQUEST_BYTES_PER_SEC_PER_PEER as f64 * (1.0 + elapsed);
    assert!(bytes <= allowed, "{admitted} x 1,000 KiB admitted in {elapsed:.2} s: reconnecting reset the budget");
    assert!(admitted >= 1);
}

/// Finding 2 (poc3). Events shared one bounded queue that dropped on
/// overflow. Sync requests filled it; a vote that gossipsub had accepted and
/// forwarded was then dropped and never reached the application. A message
/// the host forwarded must reach the application.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn accepted_vote_reaches_the_application_despite_a_request_flood() {
    // b's application is busy and reads no event until the end.
    let (b_cfg, b_addr) = memory_config();
    let (b_host, b_handle, mut b_events) = Host::new(b_cfg, AcceptAll).unwrap();
    let b_id = b_host.local_peer_id();
    b_host.spawn();
    let b_dial = b_addr.with_p2p(b_id).unwrap();

    let a = spawn_node(AcceptAll, |_| {});
    let c = spawn_node(AcceptAll, |_| {});
    a.handle.dial(b_dial.clone()).await.unwrap();
    c.handle.dial(b_dial.clone()).await.unwrap();
    mesh_of(&b_handle, &[a.id, c.id]).await;
    mesh_of(&a.handle, &[b_id]).await;
    mesh_of(&c.handle, &[b_id]).await;

    // Nine peers, 500 one-byte requests each.
    let mut attackers = Vec::new();
    for _ in 0..9 {
        let x = spawn_node(AcceptAll, |_| {});
        x.handle.dial(b_dial.clone()).await.unwrap();
        for _ in 0..500 {
            let h = x.handle.clone();
            tokio::spawn(async move {
                let _ = h.request(b_id, SyncProtocol::Votes, vec![0u8]).await;
            });
        }
        attackers.push(x);
    }
    tokio::time::sleep(Duration::from_secs(4)).await;

    let vote = vec![0x42u8; 201];
    a.handle.publish(Topic::Votes, vote.clone()).await.unwrap();
    // c is connected only to b: c getting the vote means b accepted and
    // forwarded it.
    eventually("c receives the vote through b", || c.messages().iter().any(|m| m.1 == vote)).await;

    // b's application wakes up and reads its queue. The vote may still be on
    // its way into the queue when c has it (a loaded runner), so b waits for
    // it up to the deadline, then checks that it came once.
    let mut votes = 0;
    let deadline = Instant::now() + DEADLINE;
    while votes == 0 {
        let left = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, b_events.recv()).await {
            Ok(Some(Event::Message(m))) => votes += usize::from(m.data == vote),
            Ok(Some(_)) => {}
            Ok(None) | Err(_) => break,
        }
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    while let Ok(ev) = b_events.try_recv() {
        if let Event::Message(m) = ev {
            votes += usize::from(m.data == vote);
        }
    }
    assert_eq!(votes, 1, "b forwarded the vote but its application never got it");
}

async fn eventually_async<F: std::future::Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = Instant::now() + DEADLINE;
    while !cond().await {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Finding 4. Every topic carries an object at its section 7.1 maximum; one
/// byte more is refused on publish, and a peer that sends it anyway is
/// penalized.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_topic_carries_its_largest_object_and_no_more() {
    let a = spawn_node(AcceptAll, |_| {});
    let b = spawn_node(AcceptAll, |_| {});
    a.dial(&b).await;
    mesh_has(&a, &[&b]).await;
    mesh_has(&b, &[&a]).await;
    for t in Topic::ALL {
        let max = t.max_message_bytes();
        let data = payload(0x0A, t, max);
        a.handle.publish(t, data.clone()).await.unwrap_or_else(|e| panic!("{t} at {max} bytes: {e}"));
        eventually("the largest object", || b.messages().iter().any(|m| m.0 == t && m.1 == data)).await;
        assert!(matches!(
            a.handle.publish(t, payload(0x0B, t, max + 1)).await,
            Err(HostError::TooLarge { len, max: m }) if len == max + 1 && m == max
        ));
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(b.handle.peer_score(a.id).await.unwrap().unwrap_or(0.0) >= 0.0);
    assert_eq!(b.handle.peer_stats(a.id).await.unwrap().unwrap().rejected, 0);

    // A peer without limits sends one byte over on every topic: each is
    // rejected (by gossipsub's framed limit or by the host's own check).
    let x = spawn_node(AcceptAll, |c| c.topic_size_limits = false);
    x.dial(&b).await;
    mesh_has(&x, &[&b]).await;
    for t in Topic::ALL {
        x.handle.publish(t, payload(0x0C, t, t.max_message_bytes() + 1)).await.unwrap();
    }
    eventually_async("x penalized", || async { b.handle.peer_score(x.id).await.unwrap().is_some_and(|s| s < 0.0) })
        .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(b.messages().iter().all(|m| m.1[0] == 0x0A), "nothing over a limit was delivered");
}

/// Finding 2. With the application behind, the host ignores new messages
/// instead of accepting them: whatever it forwards, it delivers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_forwarded_is_delivered_when_the_application_falls_behind() {
    // b's application reads nothing until the end, with room for two
    // messages.
    let (mut b_cfg, b_addr) = memory_config();
    b_cfg.message_buffer = 2;
    let (b_host, b_handle, mut b_events) = Host::new(b_cfg, AcceptAll).unwrap();
    let b_id = b_host.local_peer_id();
    b_host.spawn();
    let b_dial = b_addr.with_p2p(b_id).unwrap();
    // a - b - c: c hears only what b forwards.
    let a = spawn_node(AcceptAll, |_| {});
    let c = spawn_node(AcceptAll, |_| {});
    a.handle.dial(b_dial.clone()).await.unwrap();
    c.handle.dial(b_dial).await.unwrap();
    mesh_of(&b_handle, &[a.id, c.id]).await;
    mesh_of(&a.handle, &[b_id]).await;
    mesh_of(&c.handle, &[b_id]).await;

    let votes: Vec<Vec<u8>> = (0..6u8).map(|i| payload(0x30 + i, Topic::Votes, 201)).collect();
    for v in &votes {
        a.handle.publish(Topic::Votes, v.clone()).await.unwrap();
    }
    eventually_async("b judged all six", || async {
        b_handle.peer_stats(a.id).await.unwrap().is_some_and(|s| s.accepted + s.dropped == 6)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut delivered = Vec::new();
    while let Ok(ev) = b_events.try_recv() {
        if let Event::Message(m) = ev {
            delivered.push(m.data);
        }
    }
    let forwarded: Vec<Vec<u8>> = c.messages().into_iter().map(|m| m.1).collect();
    assert_eq!(delivered.len(), 2, "the application's queue holds two");
    assert_eq!(b_handle.peer_stats(a.id).await.unwrap().unwrap().dropped, 4);
    assert!(forwarded.iter().all(|f| delivered.contains(f)), "b forwarded a message its application never got");
    assert_eq!(forwarded.len(), 2);
    // Ignoring for want of room costs the relayer nothing.
    assert!(b_handle.peer_score(a.id).await.unwrap().unwrap_or(0.0) >= 0.0);
}

/// Finding 1, as the security review of 0.1.0 (H6) changed it. A request is
/// admitted when its length prefix arrives, holding one byte of its peer's
/// budget and the host's, and its body is charged as it arrives (a request
/// announcing more than its peer could send now is refused at once, body
/// unread: `codec.rs`'s unit tests). Two stalled 1 MiB requests are both
/// admitted, hold a byte each, and fail at the first-chunk deadline; nothing
/// reaches the application.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_requests_are_charged_as_their_bodies_arrive() {
    let b = spawn_node(AcceptAll, |_| {});
    let x = header_only_attacker(b.dial_addr(), b.id, 1024 * 1024, 2);
    eventually_async("both admitted", || async {
        b.handle.peer_stats(x).await.unwrap().is_some_and(|s| s.requests_in_flight == 2)
    })
    .await;
    eventually_async("both failed at the first-chunk deadline", || async {
        b.handle.peer_stats(x).await.unwrap().unwrap_or_default().requests_in_flight == 0
    })
    .await;
    assert!(b.seen.lock().unwrap().requests.is_empty());
}

/// Finding 1. A peer holds at most a few sync streams open per connection,
/// 16 per sync protocol (P53 section 8.4): the rest are reset unread.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_sync_streams_per_peer_are_capped() {
    let b = spawn_node(AcceptAll, |_| {});
    let x = header_only_attacker(b.dial_addr(), b.id, 16, 400);
    eventually_async("streams admitted", || async {
        b.handle.peer_stats(x).await.unwrap().is_some_and(|s| s.requests_in_flight > 0)
    })
    .await;
    // Until the stalled requests fail at the first-chunk deadline.
    let until = Instant::now() + provisional::SYNC_FIRST_CHUNK_TIME / 2;
    let mut most = 0;
    while Instant::now() < until {
        let s = b.handle.peer_stats(x).await.unwrap().unwrap_or_default();
        assert_eq!(s.requests_refused, 0, "the stream cap, not the limiter, turned the rest away");
        most = most.max(s.requests_in_flight as usize);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        most > 0 && most <= provisional::MAX_SYNC_STREAMS_PER_CONNECTION,
        "{most} requests in flight on one connection"
    );
}

/// A validator that counts its calls and sleeps `delay` on payloads tagged
/// 0xAB, then judges as [`strict`] does.
fn counting(calls: Arc<AtomicUsize>, delay: Duration) -> impl p2p::MessageValidator {
    move |_: Topic, _: &PeerId, data: &[u8]| {
        calls.fetch_add(1, Ordering::Relaxed);
        if data[0] == 0xAB {
            std::thread::sleep(delay);
        }
        match data[0] {
            0xFF => Validation::Reject,
            0xEE => Validation::Ignore,
            _ => Validation::Accept,
        }
    }
}

/// Publish `n` distinct votes tagged `tag` from `node`, until gossipsub
/// refuses one.
async fn flood(node: &Node, tag: u8, n: u32) {
    for i in 0..n {
        let mut v = payload(tag, Topic::Votes, 201);
        v[2..6].copy_from_slice(&i.to_be_bytes());
        if node.handle.publish(Topic::Votes, v).await.is_err() {
            break;
        }
    }
}

/// Finding 7. A peer over its message rate is ignored without running the
/// validator, and a sustained flood of ignored messages gets it banned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_over_its_message_rate_is_ignored_then_banned() {
    let calls = Arc::new(AtomicUsize::new(0));
    let b = spawn_node(counting(calls.clone(), Duration::ZERO), |c| {
        c.gossip_burst = 20;
        c.gossip_messages_per_sec = 1;
        c.ignore_flood_threshold = 30.0;
        c.ignore_flood_threshold_unproven = 30.0;
    });
    let a = spawn_node(AcceptAll, |_| {});
    a.dial(&b).await;
    mesh_has(&a, &[&b]).await;
    mesh_has(&b, &[&a]).await;

    let t0 = Instant::now();
    flood(&a, 0x01, 1_100).await;
    eventually("b bans a", || b.banned(&a.id)).await;
    let s = b.handle.peer_stats(a.id).await.unwrap().unwrap();
    let allowed = 20 + t0.elapsed().as_secs() as usize + 1;
    assert!(calls.load(Ordering::Relaxed) <= allowed, "the validator ran {} times", calls.load(Ordering::Relaxed));
    assert!(s.rate_limited >= 900, "{s:?}");
    assert_eq!(s.rejected, 0, "banned for flooding, not for invalid messages");
}

/// Finding 7. A flood of messages the validator ignores costs the relayer
/// its place too, once past the threshold.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ignore_floods_get_the_relayer_banned() {
    let b = spawn_node(strict(), |c| {
        c.ignore_flood_threshold = 30.0;
        c.ignore_flood_threshold_unproven = 30.0;
    });
    let a = spawn_node(AcceptAll, |_| {});
    a.dial(&b).await;
    mesh_has(&a, &[&b]).await;
    mesh_has(&b, &[&a]).await;
    flood(&a, 0xEE, 1_100).await;
    eventually("b bans a", || b.banned(&a.id)).await;
    let s = b.handle.peer_stats(a.id).await.unwrap().unwrap();
    // Judged Ignore, or ignored unvalidated with too many of a's messages
    // already queued: both count.
    assert!(s.ignored + s.rate_limited >= 900, "{s:?}");
    assert!(s.ignored > 0);
    assert_eq!(s.rejected, 0);
}

/// Finding 7. A slow validator runs off the host's task: the host keeps
/// answering commands and sync requests while it works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_validation_does_not_stall_the_host() {
    let calls = Arc::new(AtomicUsize::new(0));
    let b = spawn_node(counting(calls.clone(), Duration::from_secs(3)), |_| {});
    let a = spawn_node(AcceptAll, |_| {});
    a.dial(&b).await;
    mesh_has(&a, &[&b]).await;
    mesh_has(&b, &[&a]).await;
    for i in 0..8u8 {
        let mut v = payload(0xAB, Topic::Votes, 201);
        v[2] = i;
        a.handle.publish(Topic::Votes, v).await.unwrap();
    }
    eventually("validation under way", || calls.load(Ordering::Relaxed) > 0).await;
    let t = Instant::now();
    b.handle.connected_peers().await.unwrap();
    let answer = a.handle.request(b.id, SyncProtocol::Votes, b"cycle".to_vec()).await.unwrap();
    assert!(answer.ends_with(b"cycle"));
    assert!(t.elapsed() < Duration::from_millis(1500), "the host stalled for {:?}", t.elapsed());
    eventually("the slow votes delivered", || b.messages().len() == 8).await;
}

/// Finding 6. A rack validator in sentry-only mode talks to its sentries and
/// to no one else, either way, while its gossip still reaches the network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sentry_only_validator_talks_to_its_sentries_only() {
    // s is the sentry, o another node of the network, v the validator.
    let s = spawn_node(AcceptAll, |_| {});
    let o = spawn_node(AcceptAll, |_| {});
    s.dial(&o).await;
    mesh_has(&s, &[&o]).await;
    let sentry = s.dial_addr();
    let v = spawn_node(AcceptAll, move |c| {
        let cfg = std::mem::replace(c, HostConfig::memory(Identity::FreshPerSession, Vec::new()));
        *c = cfg.with_sentries(vec![sentry]);
    });
    // It dialed its sentry at start.
    mesh_has(&v, &[&s]).await;
    mesh_has(&s, &[&v, &o]).await;

    // It dials no one else, and sends no one else requests.
    assert!(matches!(v.handle.dial(o.dial_addr()).await, Err(HostError::Dial(_))));
    assert!(matches!(v.handle.dial(o.addr.clone()).await, Err(HostError::Dial(_))));
    assert!(v.handle.request(o.id, SyncProtocol::Votes, b"x".to_vec()).await.is_err());
    // No one else gets in.
    o.dial(&v).await;
    // Gossip still flows both ways through the sentry.
    let from_v = payload(0x5A, Topic::Votes, 201);
    v.handle.publish(Topic::Votes, from_v.clone()).await.unwrap();
    eventually("o hears v through s", || o.messages().iter().any(|m| m.1 == from_v && m.2 == s.id)).await;
    let from_o = payload(0x5B, Topic::Votes, 201);
    o.handle.publish(Topic::Votes, from_o.clone()).await.unwrap();
    eventually("v hears o through s", || v.messages().iter().any(|m| m.1 == from_o)).await;

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(v.handle.connected_peers().await.unwrap(), vec![s.id]);
    assert!(!v.ever_connected(&o.id), "v connected to a peer that is not its sentry");
    assert!(!o.handle.connected_peers().await.unwrap().contains(&v.id));
}

/// Finding 12. A home host refuses to listen on any address after it
/// starts; a rack host may.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn home_hosts_refuse_to_listen() {
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let addr: p2p::Multiaddr = format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap();
    let (home, handle, _events) = Host::new(HostConfig::home_without_tor(), AcceptAll).unwrap();
    home.spawn();
    assert!(matches!(handle.listen_on(addr.clone()).await, Err(HostError::Listen(_))));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(handle.listen_addrs().await.unwrap().is_empty());
    assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err(), "the home host listens on {addr}");
    handle.shutdown().await;

    let rack = HostConfig::rack(Keypair::generate_ed25519(), Vec::new());
    let (rack, handle, _events) = Host::new(rack, AcceptAll).unwrap();
    rack.spawn();
    handle.listen_on("/ip4/127.0.0.1/tcp/0".parse().unwrap()).await.unwrap();
    handle.shutdown().await;
}
