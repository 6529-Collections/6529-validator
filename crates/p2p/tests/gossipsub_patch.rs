//! The workspace patches libp2p-gossipsub 0.50.0 (`vendor/libp2p-gossipsub`,
//! see the root `Cargo.toml`). These tests run plain gossipsub, with no
//! gossip gate in front, and fail if a patch is not in effect:
//! - a PRUNE for a topic with no mesh stores no backoff (security review
//!   C1): against the review's PRUNE flood, unpatched, the victim kept over
//!   three times what it was sent;
//! - with a send pace, an IDONTWANT reaches a copy waiting for the pace in a
//!   connection's handler (P53 8.7): unpatched, the copy goes once its wait
//!   is over;
//! - on the topic `set_chosen_copies` names (P61 3.5), a first copy from a
//!   peer the gossipsub did not dial brings no IDONTWANT to the peers it
//!   dialed, and a message goes back to a peer that dialed it and sent it:
//!   unpatched, neither.
//!
//! Counting allocator: the tests run one at a time, each on a runtime of its
//! own that is gone before the next one starts.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::{
    idontwant_rpc, memory_addr, prune_attacker, prune_rpc, raw_gossip_listener, subscribe_rpc, GATED, PRUNES_PER_RPC,
};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
// SAFETY: forwards to the system allocator; the counter is statistics.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Ordering::Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(l) };
        if !p.is_null() {
            LIVE.fetch_add(l.size(), Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, n) };
        if !q.is_null() {
            LIVE.fetch_sub(l.size(), Ordering::Relaxed);
            LIVE.fetch_add(n, Ordering::Relaxed);
        }
        q
    }
}
#[global_allocator]
static A: Counting = Counting;

const MIB: f64 = 1024.0 * 1024.0;

/// The counting allocator's tests take turns.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// Runs `test` on a runtime of its own, alone: the runtime and the tasks it
/// spawned are gone before the next test starts.
fn one_at_a_time(test: impl std::future::Future<Output = ()>) {
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(8).enable_all().build().unwrap();
    rt.block_on(test);
    drop(rt);
}

#[test]
fn prunes_for_topics_without_a_mesh_store_nothing() {
    one_at_a_time(prune_flood());
}

async fn prune_flood() {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, Swarm, Transport};

    // The victim: plain gossipsub, subscribed to one topic.
    let key = p2p::Keypair::generate_ed25519();
    let vid = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let cfg =
        gossipsub::ConfigBuilder::default().validation_mode(gossipsub::ValidationMode::Anonymous).build().unwrap();
    let mut gs: gossipsub::Behaviour = gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, cfg).unwrap();
    gs.subscribe(&IdentTopic::new("t")).unwrap();
    let mut sw = Swarm::new(
        transport,
        gs,
        vid,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let addr = memory_addr();
    sw.listen_on(addr.clone()).unwrap();
    // The flood's end: the attacker subscribes to "sentinel" after its
    // last PRUNE, on the same stream.
    let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<()>(1);
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::Behaviour(gossipsub::Event::Subscribed { topic, .. }) = sw.select_next_some().await {
                if topic.as_str() == "sentinel" {
                    let _ = done_tx.send(()).await;
                }
            }
        }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    let base = LIVE.load(Ordering::Relaxed);

    let rpcs = 600u64;
    let wire: usize = (0..rpcs).map(|r| prune_rpc(r * PRUNES_PER_RPC, PRUNES_PER_RPC).len()).sum();
    let t = Instant::now();
    prune_attacker(addr.with_p2p(vid).unwrap(), vid, rpcs, subscribe_rpc("sentinel"));
    tokio::time::timeout(Duration::from_secs(120), done_rx.recv()).await.expect("the flood never ended").unwrap();
    let live = LIVE.load(Ordering::Relaxed).saturating_sub(base);
    println!(
        "plain gossipsub took {:.1} MiB of PRUNEs ({} topics) in {:?}; live growth {:.2} MiB",
        wire as f64 / MIB,
        rpcs * PRUNES_PER_RPC,
        t.elapsed(),
        live as f64 / MIB
    );
    assert!((live as f64) < wire as f64 / 2.0, "{live} bytes retained for {wire} sent: is the patch in effect?");
}

/// A send pace that holds every message until the test lets them go,
/// then lets each go at once: it counts the times it was asked, and the
/// bytes it let go, per peer. A held send's wait ends when the test lets
/// go, not at a time, so a slow machine makes the test slower, never
/// wrong.
struct HoldUntilReleased {
    released: tokio::sync::watch::Sender<bool>,
    asked: Mutex<HashMap<p2p::PeerId, usize>>,
    sent: Mutex<HashMap<p2p::PeerId, usize>>,
}

impl HoldUntilReleased {
    fn new() -> Self {
        Self { released: tokio::sync::watch::channel(false).0, asked: Mutex::default(), sent: Mutex::default() }
    }

    fn asked(&self, peer: &p2p::PeerId) -> usize {
        self.asked.lock().unwrap().get(peer).copied().unwrap_or(0)
    }
}

impl libp2p::gossipsub::SendPace for HoldUntilReleased {
    fn first(&self, _: &libp2p::gossipsub::TopicHash) -> bool {
        true
    }

    fn wait(&self, peer: &p2p::PeerId, bytes: usize, _: libp2p::gossipsub::SendClass) -> Duration {
        *self.asked.lock().unwrap().entry(*peer).or_default() += 1;
        if *self.released.borrow() {
            *self.sent.lock().unwrap().entry(*peer).or_default() += bytes;
            Duration::ZERO
        } else {
            Duration::from_secs(3_600)
        }
    }

    fn delay(&self, _: Duration) -> libp2p::gossipsub::PaceDelay {
        let mut released = self.released.subscribe();
        Box::pin(async move {
            let _ = released.wait_for(|r| *r).await;
        })
    }
}

/// The second patch (P53 8.7): with a send pace, a message waits for the
/// pace in its connection's handler, out of the queue's reach, as one block
/// in flight to a peer does. An IDONTWANT from the peer now reaches it
/// there: the copy is dropped before it asks the pace again, so its bytes
/// never go and never count against the pace, and it is counted unsent
/// (gossipsub's slow-peer report, `PeerStats::unsent` on the chain). An
/// IDONTWANT for another message leaves it waiting.
///
/// The sender publishes three messages to the peer, and the pace holds
/// every send until the test lets it go: the first waits in the handler,
/// the other two in the queue. Then the peer says it doesn't want the
/// third (gossipsub's own removal from the queue), then the first, then
/// subscribes to a sentinel topic on the same stream: once the sender
/// reports that subscription it has read both IDONTWANTs, and the test
/// lets the pace go. Only the second may go. Unpatched, the first goes as
/// well. Without a pace, as on the daily topics, all three go at once, as
/// before, and nothing is counted. Nothing in it waits for a time but its
/// overall limits, so load makes it slower, never wrong.
#[test]
fn an_idontwant_drops_a_copy_waiting_for_its_pace() {
    for paced in [true, false] {
        one_at_a_time(a_copy_and_its_idontwant(paced));
    }
}

/// How long any one step may take at most: a failure past it, never a
/// timing the result depends on.
const STEP: Duration = Duration::from_secs(60);

async fn a_copy_and_its_idontwant(paced: bool) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity, MessageId};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, Swarm, Transport};

    // The sender: plain gossipsub on one topic, with the pace or without.
    let key = p2p::Keypair::generate_ed25519();
    let sid = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let pace = Arc::new(HoldUntilReleased::new());
    let mut b = gossipsub::ConfigBuilder::default();
    b.validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(|m: &gossipsub::Message| MessageId::from(m.data[..20].to_vec()))
        .heartbeat_interval(Duration::from_millis(200))
        .heartbeat_initial_delay(Duration::from_millis(200));
    if paced {
        b.send_pace(pace.clone());
    }
    let mut gs: gossipsub::Behaviour =
        gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, b.build().unwrap()).unwrap();
    let topic = IdentTopic::new("block");
    gs.subscribe(&topic).unwrap();
    gs.subscribe(&IdentTopic::new("sentinel")).unwrap();
    let mut sw = Swarm::new(
        transport,
        gs,
        sid,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let addr = memory_addr();
    sw.listen_on(addr.clone()).unwrap();

    // Three messages, each opening with its 20-byte ID, of three sizes, so
    // the bytes the pace let go say which one went.
    let messages: Vec<Vec<u8>> = (1..=3u8)
        .map(|i| {
            let mut data = vec![i; 20];
            data.extend_from_slice(&vec![0xAB; 1_000 * usize::from(i)]);
            data
        })
        .collect();
    let id = |i: usize| -> [u8; 20] { messages[i][..20].try_into().unwrap() };
    // The IDONTWANTs and the sentinel wait for the test.
    let script = vec![
        (Duration::ZERO, subscribe_rpc("block")),
        (GATED, idontwant_rpc(&[id(2)])),
        (Duration::ZERO, idontwant_rpc(&[id(0)])),
        (Duration::ZERO, subscribe_rpc("sentinel")),
    ];
    let (peer, heard) = raw_gossip_listener(addr.with_p2p(sid).unwrap(), sid, "/meshsub/1.2.0", script, true);

    // The sender publishes once the peer is subscribed, says when the peer
    // subscribed to the sentinel, and counts what it reports unsent to it.
    let unsent = Arc::new(AtomicUsize::new(0));
    let (published_tx, published_rx) = tokio::sync::oneshot::channel::<()>();
    let (sentinel_tx, sentinel_rx) = tokio::sync::oneshot::channel::<()>();
    let (counted, to_publish) = (unsent.clone(), messages.clone());
    tokio::spawn(async move {
        let (mut published_tx, mut sentinel_tx) = (Some(published_tx), Some(sentinel_tx));
        // Gossipsub re-arms its heartbeat's timer without polling it, so an
        // idle gossipsub runs its heartbeat, and hands over what that
        // reports, only when something else polls it: the tick does.
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            let event = tokio::select! {
                e = sw.select_next_some() => e,
                _ = tick.tick() => continue,
            };
            match event {
                SwarmEvent::Behaviour(gossipsub::Event::Subscribed { peer_id, topic: t })
                    if peer_id == peer && t == topic.hash() =>
                {
                    for data in &to_publish {
                        sw.behaviour_mut().publish(topic.clone(), data.clone()).unwrap();
                    }
                    if let Some(tx) = published_tx.take() {
                        let _ = tx.send(());
                    }
                }
                SwarmEvent::Behaviour(gossipsub::Event::Subscribed { peer_id, .. }) if peer_id == peer => {
                    if let Some(tx) = sentinel_tx.take() {
                        let _ = tx.send(());
                    }
                }
                SwarmEvent::Behaviour(gossipsub::Event::SlowPeer { peer_id, failed_messages }) if peer_id == peer => {
                    counted.fetch_add(failed_messages.non_priority, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    });
    tokio::time::timeout(STEP, published_rx).await.expect("no subscription").unwrap();
    let wait_for = |what: &'static str, cond: Box<dyn Fn() -> bool + Send>| async move {
        let until = Instant::now() + STEP;
        while !cond() {
            assert!(Instant::now() < until, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    if paced {
        // The first waits for the pace in the handler.
        let p = pace.clone();
        wait_for("the first message to ask the pace", Box::new(move || p.asked(&peer) >= 1)).await;
    } else {
        // At once, ahead of either IDONTWANT.
        let h = heard.clone();
        wait_for("all three at the peer", Box::new(move || h.lock().unwrap().publishes.len() == 3)).await;
    }
    // The IDONTWANTs, then the sentinel; once the sender has it, it has
    // read them.
    heard.lock().unwrap().go.notify_one();
    tokio::time::timeout(STEP, sentinel_rx).await.expect("no sentinel").unwrap();
    let released = Instant::now();
    pace.released.send_replace(true);
    if paced {
        let h = heard.clone();
        wait_for("the second at the peer", Box::new(move || !h.lock().unwrap().publishes.is_empty())).await;
        // Gossipsub reports unsent messages at a heartbeat; unpatched, the
        // first goes instead, and the assertions below say so.
        let (u, h) = (unsent.clone(), heard.clone());
        wait_for(
            "the unsent report, or the first at the peer",
            Box::new(move || u.load(Ordering::Relaxed) > 0 || h.lock().unwrap().publishes.len() >= 2),
        )
        .await;
    }
    // Room for anything else to come, which it must not: two heartbeats.
    tokio::time::sleep(Duration::from_millis(400)).await;

    let got = heard.lock().unwrap().publishes.clone();
    let (asked, unsent) = (pace.asked(&peer), unsent.load(Ordering::Relaxed));
    let sent = pace.sent.lock().unwrap().get(&peer).copied().unwrap_or(0);
    println!(
        "paced {paced}: the peer got {} messages; the pace was asked {asked} times and let {sent} bytes go; \
         {unsent} unsent",
        got.len()
    );
    if paced {
        let second = messages[1].len() + "block".len();
        assert!(asked >= 2, "the first and second never waited for the pace");
        assert_eq!(got.len(), 1, "the peer got {} messages: is the patch in effect?", got.len());
        assert_eq!(sent, second, "only the second message's bytes count against the pace");
        assert!(got[0] >= released, "the second went before the pace let it go");
        assert_eq!(unsent, 1, "the first, dropped while it waited, is counted unsent");
    } else {
        assert_eq!(got.len(), 3);
        assert_eq!((asked, unsent), (0, 0));
    }
}

/// A raw peer that listens for a gossipsub to dial it (one the gossipsub
/// chose) and speaks `protocol`: it writes `script` to the peer that
/// dialed it and notes what comes in. Its peer ID, address and log.
fn raw_listener(protocol: &str, script: Vec<(Duration, Vec<u8>)>) -> (p2p::PeerId, p2p::Multiaddr, common::Heard) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let heard = common::Heard::default();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        common::Script(script, heard.clone(), true),
        [(StreamProtocol::try_from_owned(protocol.to_string()).unwrap(), ProtocolSupport::Full)],
        request_response::Config::default().with_request_timeout(Duration::from_secs(600)),
    );
    let mut sw = Swarm::new(
        transport,
        behaviour,
        id,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let addr = memory_addr();
    sw.listen_on(addr.clone()).unwrap();
    tokio::spawn(async move {
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                sw.behaviour_mut().send_request(&peer_id, ());
            }
        }
    });
    (id, addr.with_p2p(id).unwrap(), heard)
}

/// P61 3.5's patch, for the 6529 chain's chain-tx: on the topic
/// `Behaviour::set_chosen_copies` names, a message's first copy from a peer
/// the gossipsub did not dial brings no IDONTWANT to the peers it dialed,
/// and, with `forward_to_dialers`, its forward goes back to a peer that
/// dialed it and sent the message. The gossipsub dials l; x and y dial it.
/// y publishes a small message: unpatched, y gets no copy back. x
/// publishes one over the IDONTWANT line: y gets an IDONTWANT either way,
/// l only unpatched. Without `set_chosen_copies`, as on every other topic,
/// it is as upstream.
#[test]
fn chosen_copies_keep_the_copies_a_dialed_peer_needs() {
    for patched in [true, false] {
        one_at_a_time(chosen_copies(patched));
    }
}

async fn chosen_copies(patched: bool) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::gossipsub::{self, IdentTopic, MessageAuthenticity, MessageId};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, Swarm, Transport};

    let key = p2p::Keypair::generate_ed25519();
    let gid = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let cfg = gossipsub::ConfigBuilder::default()
        .validation_mode(gossipsub::ValidationMode::Anonymous)
        .message_id_fn(|m: &gossipsub::Message| MessageId::from(m.data[..20].to_vec()))
        .heartbeat_interval(Duration::from_millis(200))
        .build()
        .unwrap();
    let mut gs: gossipsub::Behaviour = gossipsub::Behaviour::new(MessageAuthenticity::Anonymous, cfg).unwrap();
    let topic = IdentTopic::new("chain-tx");
    gs.subscribe(&topic).unwrap();
    if patched {
        gs.set_chosen_copies(Some(topic.hash()), true);
    }
    let mut sw = Swarm::new(
        transport,
        gs,
        gid,
        swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
    );
    let addr = memory_addr().with_p2p(gid).unwrap();
    sw.listen_on(addr.clone()).unwrap();

    // Each message opens with its 20-byte ID.
    let message = |tag: u8, len: usize| {
        let mut data = vec![tag; 20];
        data.resize(len, 0xAB);
        data
    };
    let (small, big) = (message(1, 300), message(2, 1_200));
    let sub = (Duration::ZERO, subscribe_rpc("chain-tx"));
    let (y, y_log) = raw_gossip_listener(
        addr.clone(),
        gid,
        "/meshsub/1.2.0",
        vec![sub.clone(), (GATED, common::publish_rpc("chain-tx", &small))],
        true,
    );
    let (x, x_log) = raw_gossip_listener(
        addr.clone(),
        gid,
        "/meshsub/1.2.0",
        vec![sub.clone(), (GATED, common::publish_rpc("chain-tx", &big))],
        true,
    );
    let (l, l_addr, l_log) = raw_listener("/meshsub/1.2.0", vec![sub]);
    sw.dial(l_addr).unwrap();
    let (subscribed_tx, mut subscribed_rx) = tokio::sync::mpsc::unbounded_channel::<p2p::PeerId>();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(100));
        loop {
            let event = tokio::select! {
                e = sw.select_next_some() => e,
                _ = tick.tick() => continue,
            };
            if let SwarmEvent::Behaviour(gossipsub::Event::Subscribed { peer_id, .. }) = event {
                let _ = subscribed_tx.send(peer_id);
            }
        }
    });
    let mut seen = std::collections::HashSet::new();
    while seen.len() < 3 {
        let p = tokio::time::timeout(STEP, subscribed_rx.recv()).await.expect("no subscriptions").unwrap();
        seen.insert(p);
    }
    assert_eq!(seen, [x, y, l].into_iter().collect::<std::collections::HashSet<_>>());
    let wait_for = |what: &'static str, cond: Box<dyn Fn() -> bool + Send>| async move {
        let until = Instant::now() + STEP;
        while !cond() {
            assert!(Instant::now() < until, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let sent = |log: &common::Heard, data: &[u8]| log.lock().unwrap().published.iter().any(|d| d == data);
    let told = |log: &common::Heard, id: &[u8]| log.lock().unwrap().idontwants.iter().any(|i| i == id);

    y_log.lock().unwrap().go.notify_one();
    let (xl, s) = (x_log.clone(), small.clone());
    wait_for("the small message at x", Box::new(move || sent(&xl, &s))).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let back = sent(&y_log, &small);

    x_log.lock().unwrap().go.notify_one();
    let (yl, id) = (y_log.clone(), big[..20].to_vec());
    wait_for("y's IDONTWANT for the big message", Box::new(move || told(&yl, &id))).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let to_l = told(&l_log, &big[..20]);

    println!("patched {patched}: the small message back to y {back}; an IDONTWANT for the big one to l {to_l}");
    assert_eq!(back, patched, "a copy back to y, which dialed the gossipsub and sent it: is the patch in effect?");
    assert_eq!(to_l, !patched, "an IDONTWANT to l, which the gossipsub dialed: is the patch in effect?");
}
