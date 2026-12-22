//! In-memory networks of three to five hosts: gossip on every topic,
//! the five sync protocols, validation and peer scoring. No sockets, no
//! network access.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use p2p::{
    AcceptAll, Event, Host, HostConfig, HostError, HostHandle, Identity, MessageValidator, Multiaddr, PeerId,
    SyncProtocol, Topic, Validation,
};

static NEXT_PORT: AtomicU64 = AtomicU64::new(41_000);
const DEADLINE: Duration = Duration::from_secs(30);

#[derive(Default)]
struct Seen {
    messages: Vec<(Topic, Vec<u8>, PeerId)>,
    subscribed: HashSet<(PeerId, Topic)>,
    banned: Vec<(PeerId, f64)>,
    requests: Vec<(PeerId, SyncProtocol, Vec<u8>)>,
}

struct Node {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    seen: Arc<Mutex<Seen>>,
}

impl Node {
    fn messages(&self) -> Vec<(Topic, Vec<u8>, PeerId)> {
        self.seen.lock().unwrap().messages.clone()
    }

    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    async fn dial(&self, other: &Node) {
        self.handle.dial(other.dial_addr()).await.unwrap();
    }
}

/// Accept, except payloads starting 0xFF (rejected) and 0xEE (ignored).
fn strict() -> impl MessageValidator {
    |_: Topic, _: &PeerId, data: &[u8]| match data[0] {
        0xFF => Validation::Reject,
        0xEE => Validation::Ignore,
        _ => Validation::Accept,
    }
}

/// Start a host on a fresh memory address. Its application answers every
/// sync request with `<protocol name>|<request>`.
fn spawn_node(validator: impl MessageValidator, tweak: impl FnOnce(&mut HostConfig)) -> Node {
    let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
    let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    cfg.gossip_heartbeat = Duration::from_millis(100);
    tweak(&mut cfg);
    let (host, handle, mut events) = Host::new(cfg, validator).expect("host");
    let id = host.local_peer_id();
    assert!(host.warnings().is_empty());
    host.spawn();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (s, h) = (seen.clone(), handle.clone());
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            match ev {
                Event::Message(m) => {
                    assert_eq!(m.id, v1_topics().message_id(m.topic, &m.data));
                    s.lock().unwrap().messages.push((m.topic, m.data, m.propagation_source));
                }
                Event::SyncRequest(r) => {
                    s.lock().unwrap().requests.push((r.peer, r.protocol, r.request.clone()));
                    let mut answer = r.protocol.name().as_bytes().to_vec();
                    answer.push(b'|');
                    answer.extend_from_slice(&r.request);
                    h.respond(r.responder, answer).await.unwrap();
                }
                Event::Subscribed { peer, topic } => {
                    s.lock().unwrap().subscribed.insert((peer, topic));
                }
                Event::PeerBanned { peer, score } => s.lock().unwrap().banned.push((peer, score)),
                Event::PeerConnected(_)
                | Event::PeerDisconnected(_)
                | Event::PeerBroken { .. }
                | Event::ListenAddr(_)
                | Event::DialFailed { .. }
                | Event::ChainMessage(_)
                | Event::ChainRequest(_)
                | Event::Rack(_)
                | Event::VotePiece(_) => {}
            }
        }
    });
    Node { handle, id, addr, seen }
}

async fn eventually(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `node`'s mesh holds `peers` on every topic.
async fn mesh_has(node: &Node, peers: &[&Node]) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let mut all = true;
        for t in Topic::ALL {
            let mesh = node.handle.mesh_peers(t).await.unwrap();
            all &= peers.iter().all(|p| mesh.contains(&p.id));
        }
        if all {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Wait until `node` knows that every one of `peers` subscribed to `topic`.
async fn sees_subscribed(node: &Node, peers: &[&Node], topic: Topic) {
    eventually("subscriptions", || {
        let seen = node.seen.lock().unwrap();
        peers.iter().all(|p| seen.subscribed.contains(&(p.id, topic)))
    })
    .await;
}

/// A payload of `len` bytes for `topic`, tagged by its first byte.
fn payload(tag: u8, topic: Topic, len: usize) -> Vec<u8> {
    let mut v = vec![tag; len];
    v[1] = topic as u8;
    v
}

/// Sizes near each topic's largest object (P53 section 7.1).
fn size(topic: Topic) -> usize {
    match topic {
        Topic::Votes => 201,
        Topic::Grants => 2_476,
        Topic::Certs => 60_000,
        Topic::Reports => 2_000,
        Topic::Evidence => 410,
        Topic::Proofs => 1_120,
        Topic::Releases => 24_000,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_topic_crosses_a_line_of_four() {
    // a - b - c - d: messages between the ends must be validated and
    // forwarded by both middle nodes. No Kademlia, which could connect the
    // ends past the middle.
    let nodes: Vec<Node> = (0..4).map(|_| spawn_node(strict(), |c| c.kademlia = false)).collect();
    let [a, b, c, d] = [&nodes[0], &nodes[1], &nodes[2], &nodes[3]];
    a.dial(b).await;
    b.dial(c).await;
    c.dial(d).await;
    mesh_has(a, &[b]).await;
    mesh_has(b, &[a, c]).await;
    mesh_has(c, &[b, d]).await;
    mesh_has(d, &[c]).await;

    for t in Topic::ALL {
        let data = payload(0x0A, t, size(t));
        let id = a.handle.publish(t, data.clone()).await.unwrap();
        assert_eq!(id, v1_topics().message_id(t, &data));
        d.handle.publish(t, payload(0x0D, t, size(t))).await.unwrap();
    }

    let n = Topic::ALL.len();
    eventually("both messages of every topic at b and c, one each at a and d", || {
        a.messages().len() == n && b.messages().len() == 2 * n && c.messages().len() == 2 * n && d.messages().len() == n
    })
    .await;
    // Nothing arrives twice.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.messages().len(), 2 * n);
    assert_eq!(c.messages().len(), 2 * n);

    for t in Topic::ALL {
        let from_a = payload(0x0A, t, size(t));
        let from_d = payload(0x0D, t, size(t));
        // d got a's message from c, which relayed it; a got d's from b.
        assert!(d.messages().contains(&(t, from_a.clone(), c.id)), "{t} at d");
        assert!(a.messages().contains(&(t, from_d.clone(), b.id)), "{t} at a");
        assert!(b.messages().iter().any(|m| m.0 == t && m.1 == from_a));
        assert!(c.messages().iter().any(|m| m.0 == t && m.1 == from_d));
    }
}

/// `daily_votes_sent` moves when a host publishes a daily vote and when it
/// forwards one it accepted, and never for another topic: what node-net
/// holds `/peers` answers behind. Without the forward's mark, b's stays
/// empty; without the topic check, a's moves on the other topics.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_daily_votes_sent_are_publishes_and_forwards_of_votes_only() {
    let nodes: Vec<Node> = (0..3).map(|_| spawn_node(strict(), |c| c.kademlia = false)).collect();
    let [a, b, c] = [&nodes[0], &nodes[1], &nodes[2]];
    a.dial(b).await;
    b.dial(c).await;
    mesh_has(a, &[b]).await;
    mesh_has(b, &[a, c]).await;
    mesh_has(c, &[b]).await;
    let (sent_a, sent_b) = (a.handle.daily_votes_sent(), b.handle.daily_votes_sent());
    let others: Vec<Topic> = Topic::ALL.into_iter().filter(|t| *t != Topic::Votes).collect();
    for t in &others {
        a.handle.publish(*t, payload(0x0A, *t, size(*t))).await.unwrap();
    }
    eventually("the other topics at c", || c.messages().len() == others.len()).await;
    assert_eq!(*sent_a.borrow(), None, "a published no vote");
    assert_eq!(*sent_b.borrow(), None, "b forwarded no vote");
    let before = std::time::Instant::now();
    a.handle.publish(Topic::Votes, payload(0x0A, Topic::Votes, size(Topic::Votes))).await.unwrap();
    assert!(sent_a.borrow().is_some_and(|t| t >= before), "a's own vote");
    eventually("the vote at c", || c.messages().iter().any(|m| m.0 == Topic::Votes)).await;
    assert!(sent_b.borrow().is_some_and(|t| t >= before), "b forwarded the vote");
}

/// `respond_written` ends once the answer is written to its stream, not
/// when it is handed over: a 1 MiB answer, over the stream's window, on a
/// 200 KB/s uplink (p2p's test throttle) is written only as the window
/// takes it, seconds on. Ended at the handover, it would end at once. An
/// answer under the window, every `/peers` one, is written at the
/// handover: `respond_written` bounds no bytes on the wire, the pacing
/// does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_over_the_stream_window_is_written_once_the_window_takes_it() {
    let a = spawn_node(strict(), |_| {});
    let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
    let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    cfg.memory_uplink = Some(p2p::transport::MemoryUplink::new(200_000));
    let (host, h, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(ev) = events.recv().await {
            if let Event::SyncRequest(r) = ev {
                let t = std::time::Instant::now();
                let written = h.respond_written(r.responder, vec![1u8; 1 << 20]).await.unwrap();
                let handed = t.elapsed();
                written.await;
                let _ = tx.send((handed, t.elapsed()));
            }
        }
    });
    a.handle.dial(addr.with_p2p(id).unwrap()).await.unwrap();
    let answer = a.handle.request(id, SyncProtocol::Objects, b"big".to_vec()).await.unwrap();
    assert_eq!(answer.len(), 1 << 20);
    let (handed, written) = rx.recv().await.unwrap();
    assert!(handed < Duration::from_millis(500), "handed over in {handed:?}");
    assert!(written >= Duration::from_secs(2), "written in {written:?}, before its bytes were through");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_protocols_answer_requests() {
    let nodes: Vec<Node> = (0..3).map(|_| spawn_node(strict(), |_| {})).collect();
    let [a, b, c] = [&nodes[0], &nodes[1], &nodes[2]];
    a.dial(b).await;
    b.dial(c).await;
    sees_subscribed(a, &[b], Topic::Votes).await;
    sees_subscribed(c, &[b], Topic::Votes).await;

    for p in SyncProtocol::ALL {
        let request = format!("cycle 20737 via {p}").into_bytes();
        let answer = a.handle.request(b.id, p, request.clone()).await.unwrap();
        assert_eq!(answer, [p.name().as_bytes(), b"|", &request].concat());
        let answer = c.handle.request(b.id, p, request.clone()).await.unwrap();
        assert_eq!(answer, [p.name().as_bytes(), b"|", &request].concat());
    }
    // A large response: a Roster object can be 2 MiB.
    let roster_request = vec![7u8; 1024];
    let answer = b.handle.request(c.id, SyncProtocol::Objects, roster_request.clone()).await.unwrap();
    assert!(answer.ends_with(&roster_request));
    {
        let seen = b.seen.lock().unwrap();
        assert_eq!(seen.requests.iter().filter(|r| r.0 == a.id).count(), SyncProtocol::ALL.len());
        assert_eq!(seen.requests.iter().filter(|r| r.0 == c.id).count(), SyncProtocol::ALL.len());
    }

    // Oversized requests are refused before they leave.
    let too_big = vec![0u8; p2p::provisional::MAX_SYNC_REQUEST_BYTES + 1];
    assert!(matches!(a.handle.request(b.id, SyncProtocol::Votes, too_big).await, Err(HostError::TooLarge { .. })));
    // A peer we cannot reach fails, it does not hang.
    assert!(matches!(
        a.handle.request(PeerId::random(), SyncProtocol::Grants, b"x".to_vec()).await,
        Err(HostError::Request(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_request_bytes_are_rate_limited_per_peer() {
    let a = spawn_node(strict(), |_| {});
    let b = spawn_node(strict(), |_| {});
    let c = spawn_node(strict(), |_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    sees_subscribed(&b, &[&a, &c], Topic::Votes).await;
    // 1 MiB per second per peer [E]: a request of 1,000 KiB passes; a second
    // one right after does not.
    let big = vec![1u8; 1000 * 1024];
    let answer = a.handle.request(b.id, SyncProtocol::Objects, big.clone()).await.unwrap();
    assert!(answer.ends_with(&big));
    assert!(matches!(a.handle.request(b.id, SyncProtocol::Objects, big.clone()).await, Err(HostError::Request(_))));
    assert_eq!(b.handle.peer_stats(a.id).await.unwrap().unwrap().requests_refused, 1);
    // Another peer has its own budget.
    c.handle.request(b.id, SyncProtocol::Objects, big.clone()).await.unwrap();
    // The budget refills.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    a.handle.request(b.id, SyncProtocol::Objects, big).await.unwrap();
    assert_eq!(b.seen.lock().unwrap().requests.len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejected_messages_stop_and_cost_the_relayer_its_place() {
    // a publishes; b and c validate. a, b and c are fully connected.
    let a = spawn_node(AcceptAll, |_| {});
    let b = spawn_node(strict(), |_| {});
    let c = spawn_node(strict(), |_| {});
    a.dial(&b).await;
    a.dial(&c).await;
    b.dial(&c).await;
    sees_subscribed(&a, &[&b, &c], Topic::Votes).await;
    sees_subscribed(&b, &[&a, &c], Topic::Votes).await;
    sees_subscribed(&c, &[&a, &b], Topic::Votes).await;

    let good = payload(0x01, Topic::Votes, 201);
    a.handle.publish(Topic::Votes, good.clone()).await.unwrap();
    eventually("the good vote", || {
        b.messages().iter().any(|m| m.1 == good) && c.messages().iter().any(|m| m.1 == good)
    })
    .await;
    let before = b.handle.peer_score(a.id).await.unwrap().expect("score");
    assert!(before >= 0.0, "a starts in good standing: {before}");

    // An ignored message costs nothing and is not delivered.
    a.handle.publish(Topic::Votes, payload(0xEE, Topic::Votes, 201)).await.unwrap();
    // The first invalid vote.
    let bad = |i: u8| {
        let mut v = payload(0xFF, Topic::Votes, 201);
        v[2] = i;
        v
    };
    a.handle.publish(Topic::Votes, bad(0)).await.unwrap();
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let stats = b.handle.peer_stats(a.id).await.unwrap().unwrap_or_default();
        if stats.rejected == 1 && stats.ignored == 1 {
            // The good vote may have reached b through c first.
            assert!(stats.accepted <= 1);
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "b never judged the bad vote");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let after = b.handle.peer_score(a.id).await.unwrap().expect("score");
    assert!(after < 0.0, "a rejected message drops the score: {before} -> {after}");
    assert!(after < before);

    // Two more invalid votes: a falls below the graylist threshold, and b
    // and c block it.
    a.handle.publish(Topic::Votes, bad(1)).await.unwrap();
    a.handle.publish(Topic::Votes, bad(2)).await.unwrap();
    eventually("b and c ban a", || {
        b.seen.lock().unwrap().banned.iter().any(|(p, _)| *p == a.id)
            && c.seen.lock().unwrap().banned.iter().any(|(p, _)| *p == a.id)
    })
    .await;
    let (_, score) = *b.seen.lock().unwrap().banned.iter().find(|(p, _)| *p == a.id).unwrap();
    assert!(score < p2p::provisional::SCORE_GRAYLIST_THRESHOLD);
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while b.handle.connected_peers().await.unwrap().contains(&a.id) {
        assert!(tokio::time::Instant::now() < deadline, "b still connected to a");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(b.handle.connected_peers().await.unwrap().contains(&c.id));

    // Neither invalid nor ignored messages were delivered or relayed: c never
    // got anything bad from b, and b's standing with c is intact.
    for n in [&b, &c] {
        assert!(n.messages().iter().all(|m| m.1[0] == 0x01), "only the good vote is delivered");
    }
    let b_at_c = c.handle.peer_stats(b.id).await.unwrap().unwrap_or_default();
    assert_eq!(b_at_c.rejected, 0);
    assert!(c.handle.peer_score(b.id).await.unwrap().unwrap_or(0.0) >= 0.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_messages_are_refused_and_penalized() {
    // a has no topic size limits: it plays a peer that publishes a
    // 1,000-byte vote. b rejects it inside gossipsub.
    let a = spawn_node(AcceptAll, |c| c.topic_size_limits = false);
    let b = spawn_node(AcceptAll, |_| {});
    a.dial(&b).await;
    sees_subscribed(&a, &[&b], Topic::Votes).await;
    sees_subscribed(&b, &[&a], Topic::Votes).await;

    // A correct host refuses to publish it at all.
    assert!(matches!(
        b.handle.publish(Topic::Votes, vec![1u8; 1000]).await,
        Err(HostError::TooLarge { len: 1000, max: 256 })
    ));

    a.handle.publish(Topic::Votes, vec![1u8; 1000]).await.unwrap();
    // A certificate-sized message on the evidence topic, too.
    a.handle.publish(Topic::Evidence, vec![2u8; 4000]).await.unwrap();
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        if b.handle.peer_score(a.id).await.unwrap().is_some_and(|s| s < 0.0) {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "b never penalized the oversized vote");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(b.messages().is_empty());

    // Within limits, a's messages still flow.
    a.handle.publish(Topic::Votes, vec![3u8; 200]).await.unwrap();
    eventually("the in-limit vote", || b.messages().len() == 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_network_shares_no_mesh() {
    // x runs a test network: different NETWORK_ID, so different topics and
    // identify version. b disconnects it after identify.
    let b = spawn_node(strict(), |_| {});
    let mut other = p2p::provisional::network_id();
    other[0] ^= 0xFF;
    let x = spawn_node(AcceptAll, |c| c.network_id = other);
    let y = spawn_node(strict(), |_| {});
    y.dial(&b).await;
    sees_subscribed(&b, &[&y], Topic::Votes).await;
    x.dial(&b).await;

    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        // Connected first, then dropped when identify shows the mismatch.
        let peers = b.handle.connected_peers().await.unwrap();
        if !peers.contains(&x.id) && peers.contains(&y.id) {
            tokio::time::sleep(Duration::from_millis(300)).await;
            if !b.handle.connected_peers().await.unwrap().contains(&x.id) {
                break;
            }
        }
        assert!(tokio::time::Instant::now() < deadline, "b kept the foreign peer");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // x's topics are not ours: b never saw it subscribe to anything.
    assert!(b.seen.lock().unwrap().subscribed.iter().all(|(p, _)| *p != x.id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn five_nodes_full_gossip_and_fresh_identities() {
    let nodes: Vec<Node> = (0..5).map(|_| spawn_node(strict(), |_| {})).collect();
    let ids: HashSet<PeerId> = nodes.iter().map(|n| n.id).collect();
    assert_eq!(ids.len(), 5, "a fresh identity per host");
    // A ring.
    for i in 0..5 {
        nodes[i].dial(&nodes[(i + 1) % 5]).await;
    }
    for i in 0..5 {
        mesh_has(&nodes[i], &[&nodes[(i + 1) % 5], &nodes[(i + 4) % 5]]).await;
    }
    for (i, n) in nodes.iter().enumerate() {
        n.handle.publish(Topic::Votes, payload(0x10 + i as u8, Topic::Votes, 201)).await.unwrap();
    }
    eventually("every vote everywhere", || nodes.iter().all(|n| n.messages().len() == 4)).await;
    for (i, n) in nodes.iter().enumerate() {
        let mut tags: Vec<u8> = n.messages().iter().map(|m| m.1[0]).collect();
        tags.sort();
        let want: Vec<u8> = (0..5u8).filter(|j| *j as usize != i).map(|j| 0x10 + j).collect();
        assert_eq!(tags, want);
    }
}

/// `node`'s view of its peers' agent strings, once `want` holds.
async fn agents_when(node: &Node, what: &str, want: impl Fn(&[(PeerId, String)]) -> bool) -> Vec<(PeerId, String)> {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let agents = node.handle.peer_agents().await.unwrap();
        if want(&agents) {
            return agents;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}: {agents:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_connected_peer_s_release_comes_with_identify() {
    use p2p::protocols::{agent_release, agent_version, AgentRelease};
    // a names its release; b sends what any peer could: control
    // characters, a letter outside ASCII and far more than 64 characters.
    let a = spawn_node(strict(), |c| c.agent_version = agent_version("0.1.0-rc.9"));
    let wild = format!("odd\u{1b}[31m\u{e9}{}", "z".repeat(100));
    let b = spawn_node(strict(), |c| c.agent_version = wild);
    a.dial(&b).await;

    let at_b = agents_when(&b, "a's agent at b", |v| !v.is_empty()).await;
    assert_eq!(at_b, [(a.id, "6529-validator/0.1.0-rc.9".to_string())]);
    assert_eq!(agent_release(&at_b[0].1), AgentRelease::Release("0.1.0-rc.9"));
    let at_a = agents_when(&a, "b's agent at a", |v| !v.is_empty()).await;
    let kept = format!("odd?[31m?{}", "z".repeat(55));
    assert_eq!(at_a, [(b.id, kept)]);
    assert_eq!(at_a[0].1.len(), p2p::protocols::MAX_AGENT_CHARS);
    assert_eq!(agent_release(&at_a[0].1), AgentRelease::Other);

    // Gone with the peer's last connection.
    b.handle.shutdown().await;
    agents_when(&a, "b's agent gone", <[_]>::is_empty).await;
}

#[tokio::test]
async fn home_validators_do_not_listen_on_clearnet() {
    let mut cfg = HostConfig::home_without_tor();
    cfg.listen_addrs = vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()];
    assert!(matches!(Host::new(cfg, AcceptAll), Err(HostError::Config(_))));

    // Tor switched off: allowed, with a warning.
    let (host, _handle, _events) = Host::new(HostConfig::home_without_tor(), AcceptAll).unwrap();
    assert!(host.warnings().iter().any(|w| w.contains("IP address")));
    // Fresh identity each session.
    let (again, _h, _e) = Host::new(HostConfig::home_without_tor(), AcceptAll).unwrap();
    assert_ne!(host.local_peer_id(), again.local_peer_id());
}

/// The v1 topics, for message IDs.
fn v1_topics() -> p2p::topics::Topics {
    p2p::topics::Topics::new(&p2p::provisional::network_id())
}
