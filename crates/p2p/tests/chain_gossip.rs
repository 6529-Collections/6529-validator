//! The 6529 chain's gossip on the host (`p2p::chain`, P61 3.5): only this
//! chain's topics, on the chain's own gossipsub; each message within its
//! cap, held for the engine's verdict on queues and limits of its own, and
//! counted as Ignore when the verdict does not come in time; scores of its
//! own, so chain traffic never costs a peer its daily standing.
//! In-memory transport.

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::*;
use p2p::chain::{encode_list, list_items, ChainMessage, ChainRole, ChainTopics, PendingLimits};
use p2p::provisional::SCORE_GRAYLIST_THRESHOLD;
use p2p::{
    AcceptAll, ChainConfig, ChainTag, ChainTopic, Event, Host, HostConfig, HostError, HostHandle, Multiaddr, PeerId,
    PeerStats, Topic, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
const OTHER: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x78]);

/// Payload classes: the engines here accept 0xAA, reject 0xFF, ignore 0xEE,
/// ignore 0xEC the first time and accept it after, reject 0xD0 only after
/// its time is up, and never answer anything else.
const ACCEPT: u8 = 0xAA;
const REJECT: u8 = 0xFF;
const IGNORE: u8 = 0xEE;
const IGNORE_ONCE: u8 = 0xEC;
const REJECT_LATE: u8 = 0xD0;
const SILENT: u8 = 0x00;

/// The most messages a test sends one peer before it waits for that peer
/// to count them: half the host's send queue to a peer at most
/// (`p2p::chain::SEND_QUEUE`), so a slow runner never finds the queue full.
const BATCH: u16 = 16;
const _: () = assert!(BATCH as usize <= p2p::chain::SEND_QUEUE / 2);

/// A message's class: a block's first byte, a list's first item's, an
/// attestation's or a champion message's second (the first is its version
/// or its kind).
fn class(m: &ChainMessage) -> u8 {
    match m.topic {
        ChainTopic::Block => m.data[0],
        ChainTopic::Tx => list_items(&m.data).next().map_or(SILENT, |i| i[0]),
        ChainTopic::TdhAttest | ChainTopic::EthAttest | ChainTopic::ChampionKeys => {
            m.data.get(1).copied().unwrap_or(SILENT)
        }
    }
}

/// A block of `len` bytes of class `class`, made distinct by `n`.
fn block(class: u8, n: u8, len: usize) -> Vec<u8> {
    let mut b = vec![n; len];
    b[0] = class;
    b
}

/// A list of one pool item of class `class`, made distinct by `n`.
fn txs(class: u8, n: u8) -> Vec<u8> {
    encode_list(&[vec![class, n, 0x40, 0x01]])
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

struct ChainNode {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    /// What its engine was handed.
    got: Arc<Mutex<Vec<ChainMessage>>>,
    /// The daily messages it accepted.
    daily: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl ChainNode {
    fn got(&self) -> Vec<ChainMessage> {
        self.got.lock().unwrap().clone()
    }

    fn got_class(&self, class_byte: u8) -> Vec<ChainMessage> {
        self.got().into_iter().filter(|m| class(m) == class_byte).collect()
    }

    fn daily(&self) -> Vec<Vec<u8>> {
        self.daily.lock().unwrap().clone()
    }

    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    async fn dial(&self, other: &ChainNode) {
        self.handle.dial(other.dial_addr()).await.unwrap();
    }
}

/// A host carrying the chain tagged `TAG` (unless `tweak` says otherwise),
/// whose engine judges each message by its class.
fn spawn_chain(tweak: impl FnOnce(&mut HostConfig)) -> ChainNode {
    spawn_chain_judging(true, tweak)
}

/// [`spawn_chain`], with an engine that judges nothing when `judges` is
/// false.
fn spawn_chain_judging(judges: bool, tweak: impl FnOnce(&mut HostConfig)) -> ChainNode {
    let (mut cfg, addr) = memory_config();
    // Sends at memory speed: the tests of the send budget set their own.
    cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::new(256 << 20)));
    // No discovery: lines stay lines.
    cfg.kademlia = false;
    tweak(&mut cfg);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let got = Arc::new(Mutex::new(Vec::new()));
    if let Some(mut chain) = events.take_chain() {
        let (h, g) = (handle.clone(), got.clone());
        tokio::spawn(async move {
            let mut seen_once = HashSet::new();
            while let Some(e) = chain.recv().await {
                let Event::ChainMessage(m) = e else { continue };
                g.lock().unwrap().push(m.clone());
                if !judges {
                    continue;
                }
                let v = match class(&m) {
                    ACCEPT => Some(Validation::Accept),
                    REJECT => Some(Validation::Reject),
                    IGNORE => Some(Validation::Ignore),
                    IGNORE_ONCE if seen_once.insert(m.id.clone()) => Some(Validation::Ignore),
                    IGNORE_ONCE => Some(Validation::Accept),
                    REJECT_LATE => {
                        let (h, id, due) = (h.clone(), m.id.clone(), m.due);
                        tokio::spawn(async move {
                            tokio::time::sleep_until((due + Duration::from_millis(300)).into()).await;
                            let _ = h.chain_verdict(id, Validation::Reject).await;
                        });
                        None
                    }
                    _ => None,
                };
                if let Some(v) = v {
                    let _ = h.chain_verdict(m.id, v).await;
                }
            }
        });
    }
    let daily = Arc::new(Mutex::new(Vec::new()));
    let d = daily.clone();
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            if let Event::Message(m) = e {
                d.lock().unwrap().push(m.data);
            }
        }
    });
    ChainNode { handle, id, addr, got, daily }
}

/// Wait until `cond` holds, asking every 50 ms.
async fn until<F: std::future::Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// What `h`'s daily limits made of `peer`'s messages.
async fn stats(h: &HostHandle, peer: PeerId) -> PeerStats {
    h.peer_stats(peer).await.unwrap().unwrap_or_default()
}

/// What `h`'s chain limits and engine made of `peer`'s chain messages.
async fn chain_stats(h: &HostHandle, peer: PeerId) -> PeerStats {
    h.chain_stats(peer).await.unwrap().unwrap_or_default()
}

/// Wait until `h` has counted `want` of `peer`'s chain messages Ignored,
/// asking every 50 ms. A timeout shows all of `h`'s counts for `peer`: a
/// message refused at `h`'s limits or past its verdict time counts as
/// rate limited, dropped or expired, never as Ignored.
async fn until_ignored(what: &str, h: &HostHandle, peer: PeerId, want: u64) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let s = chain_stats(h, peer).await;
        if s.ignored == want {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}: want {want} ignored, {s:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// `peer`'s daily and chain scores at `h`.
async fn scores(h: &HostHandle, peer: PeerId) -> (f64, f64) {
    let daily = h.peer_score(peer).await.unwrap().unwrap_or(0.0);
    let chain = h.chain_peer_score(peer).await.unwrap().unwrap_or(0.0);
    (daily, chain)
}

/// Wait until `handle`'s chain mesh holds `peers` on every topic it
/// carries.
async fn chain_mesh(handle: &HostHandle, peers: &[PeerId]) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let mut all = true;
        for t in ChainTopic::CARRIED {
            let mesh = handle.chain_mesh_peers(t).await.unwrap();
            all &= peers.iter().all(|p| mesh.contains(p));
        }
        if all {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the chain mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Three hosts in a line: `a` dialed `b`, `c` dialed `b`; each engine
/// judges by class.
async fn line() -> (ChainNode, ChainNode, ChainNode) {
    let (a, b, c) = (spawn_chain(|_| {}), spawn_chain(|_| {}), spawn_chain(|_| {}));
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    assert!(!a.handle.connected_peers().await.unwrap().contains(&c.id), "a line, not a triangle");
    (a, b, c)
}

/// The gate: a host with no chain configuration runs no chain gossip and
/// takes no chain message, even on its daily stream; its chain calls fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_without_a_chain_has_no_chain_topics() {
    let plain = spawn_node(AcceptAll, |_| {});
    let chained = spawn_chain(|_| {});
    chained.handle.dial(plain.dial_addr()).await.unwrap();
    mesh_of(&chained.handle, &[plain.id]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for t in ChainTopic::ALL {
        assert!(chained.handle.chain_mesh_peers(t).await.unwrap().is_empty(), "{t}");
    }
    let r = chained.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 100)).await;
    assert!(r.unwrap_err().is_publish_without_peers());
    assert!(matches!(
        plain.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 100)).await,
        Err(HostError::NoChain)
    ));
    assert!(matches!(plain.handle.chain_mesh_peers(ChainTopic::Tx).await, Err(HostError::NoChain)));
    assert!(matches!(
        plain.handle.chain_verdict(p2p::message_id("x", b"y"), Validation::Accept).await,
        Err(HostError::NoChain)
    ));
    // A peer that sends it a chain message on its daily stream is refused
    // at the daily gate, and charged for it.
    let topic = ChainTopics::new(&TAG).hash(ChainTopic::Block);
    let attacker = prune_attacker(plain.dial_addr(), plain.id, 0, publish_rpc(topic.as_str(), &block(ACCEPT, 2, 100)));
    let h = &plain.handle;
    until("the refusal", move || async move { stats(h, attacker).await.rate_limited == 1 }).await;
    assert!(plain.messages().is_empty());
}

/// The gate: of two chains' names, only this chain's tag gets in, on this
/// chain's gossip protocol. Another chain's message there is refused and
/// charged on the chain; this chain's message on the daily stream is
/// refused by the daily gate; another chain's protocol isn't spoken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_chains_tag_is_refused() {
    let ours = spawn_chain(|_| {});
    let theirs = spawn_chain(|c| c.chain = Some(ChainConfig::new(OTHER, p2p::ChainBudget::home_onion())));
    ours.dial(&theirs).await;
    mesh_of(&ours.handle, &[theirs.id]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for t in ChainTopic::ALL {
        assert!(ours.handle.chain_mesh_peers(t).await.unwrap().is_empty(), "{t}");
        assert!(theirs.handle.chain_mesh_peers(t).await.unwrap().is_empty(), "{t}");
    }
    let other = ChainTopics::new(&OTHER).hash(ChainTopic::Block);
    let own = ChainTopics::new(&TAG).hash(ChainTopic::Block);
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    let mut rpcs = publish_rpc(other.as_str(), &block(ACCEPT, 1, 100));
    rpcs.extend(publish_rpc(own.as_str(), &block(ACCEPT, 2, 100)));
    let attacker = raw_gossip_attacker(ours.dial_addr(), ours.id, &protocol, 0, rpcs);
    eventually("this chain's block", || ours.got().len() == 1).await;
    let m = &ours.got()[0];
    assert_eq!((m.topic, m.from, m.data.clone()), (ChainTopic::Block, attacker, block(ACCEPT, 2, 100)));
    assert!(!m.outbound, "the attacker dialed in");
    let h = &ours.handle;
    until("its verdict", move || async move { chain_stats(h, attacker).await.accepted == 1 }).await;
    assert_eq!(chain_stats(h, attacker).await.rate_limited, 1, "the other chain's message");
    assert_eq!(stats(h, attacker).await, PeerStats::default(), "nothing on the daily side");
    // This chain's message on the daily stream: the daily gate's to refuse.
    let daily = prune_attacker(ours.dial_addr(), ours.id, 0, publish_rpc(own.as_str(), &block(ACCEPT, 3, 100)));
    until("the daily refusal", move || async move { stats(h, daily).await.rate_limited == 1 }).await;
    // Another chain's gossip protocol: never agreed, so nothing comes in.
    let theirs_protocol = ChainConfig::new(OTHER, p2p::ChainBudget::home_onion()).gossip_protocol();
    raw_gossip_attacker(
        ours.dial_addr(),
        ours.id,
        &theirs_protocol,
        0,
        publish_rpc(own.as_str(), &block(ACCEPT, 4, 100)),
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ours.got().len(), 1);
}

/// One length-prefixed gossipsub RPC holding a GRAFT for `topic`: the RPC's
/// control (field 3), its graft (field 3), the graft's topic (field 1).
fn graft_rpc(topic: &str) -> Vec<u8> {
    // Every length here is under 128: one byte.
    let short = |n: usize| u8::try_from(n).ok().filter(|n| *n < 0x80).expect("a short field");
    let field = |tag: u8, body: &[u8]| -> Vec<u8> {
        let mut f = vec![tag, short(body.len())];
        f.extend_from_slice(body);
        f
    };
    let rpc = field(0x1a, &field(0x1a, &field(0x0a, topic.as_bytes())));
    let mut frame = vec![short(rpc.len())];
    frame.extend_from_slice(&rpc);
    frame
}

/// The gate: a host that doesn't carry chain-champion-keys (every host but
/// a devnet's with a champion committee) takes the topic as no topic of
/// this chain's. A peer's publish on it and its GRAFT for it are refused
/// and charged on the chain, as another chain's message is, and nothing of
/// the topic reaches the engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_without_the_champion_topic_refuses_and_charges_it() {
    let ours = spawn_chain(|_| {});
    let topics = ChainTopics::new(&TAG);
    let champion = topics.hash(ChainTopic::ChampionKeys);
    let own = topics.hash(ChainTopic::Block);
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    // A message of the topic's form, a message kind (2) first.
    let mut message = vec![0x5A; 100];
    message[0] = 2;
    assert!(p2p::chain::check_champion_keys(&message).is_ok());
    let mut rpcs = publish_rpc(champion.as_str(), &message);
    rpcs.extend(graft_rpc(champion.as_str()));
    rpcs.extend(publish_rpc(own.as_str(), &block(ACCEPT, 1, 100)));
    let attacker = raw_gossip_attacker(ours.dial_addr(), ours.id, &protocol, 0, rpcs);
    eventually("this chain's block", || ours.got().iter().any(|m| m.topic == ChainTopic::Block)).await;
    let topics_got: Vec<ChainTopic> = ours.got().iter().map(|m| m.topic).collect();
    assert_eq!(topics_got, [ChainTopic::Block], "only the block reaches the engine");
    let h = &ours.handle;
    until("its verdict", move || async move { chain_stats(h, attacker).await.accepted == 1 }).await;
    assert_eq!(chain_stats(h, attacker).await.rate_limited, 2, "the champion publish and GRAFT");
    assert_eq!(stats(h, attacker).await, PeerStats::default(), "nothing on the daily side");
    assert!(ours.handle.chain_mesh_peers(ChainTopic::ChampionKeys).await.unwrap().is_empty());
}

/// A host carrying a devnet's chain-champion-keys.
fn with_champion_keys(c: &mut HostConfig) {
    c.chain = c.chain.take().map(ChainConfig::with_champion_keys);
}

/// A node's own champion message opens with a first byte the host knows: one
/// it doesn't is refused at publish, though from a peer the same bytes are
/// only Ignored (`p2p::chain::precheck`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_publishes_no_champion_first_byte_it_does_not_know() {
    let own = spawn_chain(with_champion_keys);
    for first in [0x00u8, 12, 0x7F, 0x83, 0xFF] {
        let mut m = vec![0x5A; 100];
        m[0] = first;
        assert!(p2p::chain::check_champion_keys(&m).is_err(), "{first:#04x}");
        let r = own.handle.publish_chain(ChainTopic::ChampionKeys, m).await;
        assert!(matches!(r, Err(HostError::Malformed(_))), "{first:#04x}: {r:?}");
    }
}

/// A devnet's chain-champion-keys: the node accepts a champion message
/// before its signing service checks it, so a peer's junk of the right
/// kind is accepted. That junk takes forwards of its own, never the
/// lists': a list `a` sends `b` right after 48 junk messages, and each of
/// four more after 16 more, all reach `c`, where with the lists' 40 a
/// second shared every one would find them spent. And it proves nothing:
/// after 112 junk messages accepted (16 accepts prove a peer on any other
/// topic), `a` still has an unproven peer's attestation window at `b`, 32
/// waiting for a verdict, and of 40 the rest are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn champion_junk_neither_starves_tx_lists_nor_proves_its_sender() {
    let (a, b, c) = (spawn_chain(with_champion_keys), spawn_chain(with_champion_keys), spawn_chain(with_champion_keys));
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    topic_mesh(&a.handle, ChainTopic::ChampionKeys, &[b.id]).await;
    // Junk of a message kind (2), which the engine here accepts, as the
    // bridge accepts every champion message.
    let junk = |n: u8| {
        let mut j = vec![n; 100];
        j[0] = 2;
        j[1] = ACCEPT;
        j
    };
    let lists: Vec<Vec<u8>> = (1..=5).map(|n| txs(ACCEPT, n)).collect();
    let (hb, ida) = (&b.handle, a.id);
    let (mut sent, mut accepted) = (0u8, 0u64);
    for list in &lists {
        let before = if sent == 0 { 48 } else { 16 };
        for _ in 0..before {
            sent += 1;
            a.handle.publish_chain(ChainTopic::ChampionKeys, junk(sent)).await.unwrap();
        }
        a.handle.publish_chain(ChainTopic::Tx, list.clone()).await.unwrap();
        accepted += before + 1;
        until("b's verdicts", move || async move { chain_stats(hb, ida).await.accepted == accepted }).await;
    }
    assert_eq!(chain_stats(hb, ida).await.rate_limited, 0, "all within the topics' limits");
    let forwarded = || c.got().iter().filter(|m| m.topic == ChainTopic::Tx && lists.contains(&m.data)).count();
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while forwarded() < lists.len() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(forwarded(), lists.len(), "lists delivered at b but not forwarded to c");

    // Still unproven: 40 attestations the engine gives no verdict.
    for k in 1..=40u8 {
        a.handle.publish_chain(ChainTopic::TdhAttest, attestation(SILENT, k, 211)).await.unwrap();
    }
    let at_b = || b.got().iter().filter(|m| m.topic == ChainTopic::TdhAttest && m.from == ida).count() as u64;
    until("the attestations waiting or refused", move || async move {
        at_b() + chain_stats(hb, ida).await.rate_limited == 40
    })
    .await;
    assert_eq!(chain_stats(hb, ida).await.rate_limited, 8, "a's attestation window is a proven peer's");
    assert_eq!(at_b(), 32);
}

/// A devnet's chain-champion-keys message the engine Ignores costs its
/// relay nothing: with b's ignore thresholds at 0, where each ignored
/// message would lower a's chain score at once, 300 Ignored champion
/// messages from a leave it where it was, and 100 Ignored lists after them
/// lower it (by 0.0001 a squared unit: 1 for 100).
/// `a` sends the 300 champion messages in batches no larger than half its
/// send queue to b, and waits for b to count each batch, so a slow runner
/// never finds that queue full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ignored_champion_message_costs_its_relay_nothing() {
    let b = spawn_chain(|c| {
        with_champion_keys(c);
        c.ignore_flood_threshold = 0.0;
        c.ignore_flood_threshold_unproven = 0.0;
    });
    let a = spawn_chain(with_champion_keys);
    a.dial(&b).await;
    chain_mesh(&b.handle, &[a.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    topic_mesh(&a.handle, ChainTopic::ChampionKeys, &[b.id]).await;
    let (hb, ida) = (&b.handle, a.id);
    let (_, before) = scores(hb, ida).await;
    let ignored = |n: u16| {
        let mut m = vec![0; 100];
        m[0] = 2;
        m[1] = IGNORE;
        m[2..4].copy_from_slice(&n.to_be_bytes());
        m
    };
    for start in (0..300u16).step_by(usize::from(BATCH)) {
        let end = (start + BATCH).min(300);
        for n in start..end {
            a.handle.publish_chain(ChainTopic::ChampionKeys, ignored(n)).await.unwrap();
        }
        until_ignored("b's Ignores", hb, ida, u64::from(end)).await;
    }
    let c = chain_stats(hb, ida).await;
    assert_eq!((c.rate_limited, c.dropped, c.expired, c.rejected), (0, 0, 0, 0), "{c:?}");
    let (_, after) = scores(hb, ida).await;
    assert!(after >= before - 0.5, "300 Ignored champion messages cost a: {before} -> {after}");

    // Another topic's Ignore still charges: lists four at a time, an
    // unproven key's window on chain-tx.
    for batch in 0..25u8 {
        for n in batch * 4..(batch + 1) * 4 {
            a.handle.publish_chain(ChainTopic::Tx, txs(IGNORE, n)).await.unwrap();
        }
        let want = 300 + u64::from(batch + 1) * 4;
        until_ignored("b's Ignores of lists", hb, ida, want).await;
    }
    let (_, charged) = scores(hb, ida).await;
    assert!(charged <= after - 0.5, "100 Ignored lists cost a nothing: {after} -> {charged}");
}

/// A host whose own publish waits in its send pace behind an IHAVE sends
/// the message twice: its publish, then its answer to the IWANT. The
/// receiver charges it once for the two. A raw peer plays that host: it
/// offers b a list (IHAVE) and, once b asks for it (IWANT), sends it three
/// times. The test plays b's engine and Ignores each copy: the second is
/// judged afresh, but neither counted nor charged; the third pays, as the
/// first did. With b's ignore thresholds at 0, one charged Ignore puts the
/// peer's chain score at -0.0001, and two at about -0.0004. The verdict
/// time is 10 s, so a slow runner doesn't time a copy out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_one_peer_sends_twice_is_charged_once() {
    let b = spawn_chain_judging(false, |c| {
        c.ignore_flood_threshold = 0.0;
        c.ignore_flood_threshold_unproven = 0.0;
        c.chain.as_mut().unwrap().tx_verdict_time = Duration::from_secs(10);
    });
    let topics = ChainTopics::new(&TAG);
    let tx = topics.hash(ChainTopic::Tx).into_string();
    let list = txs(IGNORE, 1);
    let id: [u8; 20] = topics.message_id(ChainTopic::Tx, &list).0.try_into().unwrap();
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    let copy = || (GATED, publish_rpc(&tx, &list));
    let script = vec![(Duration::ZERO, ihave_rpc(&tx, &[id])), copy(), copy(), copy()];
    let (raw, heard) = raw_gossip_listener(b.dial_addr(), b.id, &protocol, script, true);
    eventually("b's IWANT", || !heard.lock().unwrap().iwants.is_empty()).await;
    let hb = &b.handle;
    // After each copy: b's count of the peer's Ignores, and the range of
    // the peer's chain score at b.
    let after = [(1, -0.0002..0.0), (1, -0.0002..0.0), (2, -0.0005..-0.0003)];
    for (n, (ignored, range)) in (1..).zip(after) {
        heard.lock().unwrap().go.notify_one();
        eventually("the copy at b's engine", || b.got().len() == n).await;
        let m = b.got().remove(n - 1);
        assert_eq!((m.from, m.data.as_slice()), (raw, list.as_slice()), "copy {n}");
        assert!(hb.chain_verdict(m.id, Validation::Ignore).await.unwrap(), "copy {n} came in time");
        let s = chain_stats(hb, raw).await;
        assert_eq!((s.ignored, s.rate_limited, s.dropped, s.expired), (ignored, 0, 0, 0), "copy {n}: {s:?}");
        let score = hb.chain_peer_score(raw).await.unwrap().unwrap();
        assert!(range.contains(&score), "the peer's chain score at b after copy {n}: {score}");
    }
}

/// A devnet's chain-champion-keys message whose first byte the host doesn't
/// know, as a kind a later version sends, is Ignored by the host's own
/// precheck (`p2p::chain::precheck`) and settled as the engine's Ignores
/// are: b counts it ignored, never hands it to its engine or forwards it,
/// and charges a nothing for it. `a` plays the later version: its host
/// skips its own publish checks. With b's ignore thresholds at 0, 200 of
/// them leave a's chain score at b where it was, where 200 charged Ignores
/// would lower it by 4. A message of a kind the host knows, sent after
/// them, reaches c through b, and it is the only champion message there.
/// `a` sends the 200 unknown ones in batches no larger than half its send
/// queue to b, and waits for b to count each batch, so a slow runner never
/// finds that queue full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_champion_first_byte_the_host_does_not_know_is_ignored_at_no_cost() {
    let b = spawn_chain(|c| {
        with_champion_keys(c);
        c.ignore_flood_threshold = 0.0;
        c.ignore_flood_threshold_unproven = 0.0;
    });
    let a = spawn_chain(|c| {
        with_champion_keys(c);
        c.topic_size_limits = false;
    });
    let c = spawn_chain(with_champion_keys);
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    topic_mesh(&a.handle, ChainTopic::ChampionKeys, &[b.id]).await;
    topic_mesh(&b.handle, ChainTopic::ChampionKeys, &[a.id, c.id]).await;
    let (hb, ida) = (&b.handle, a.id);
    let (_, before) = scores(hb, ida).await;
    let unknown = |n: u16| {
        let mut m = vec![0; 100];
        m[0] = 12;
        m[1] = ACCEPT;
        m[2..4].copy_from_slice(&n.to_be_bytes());
        m
    };
    assert!(p2p::chain::check_champion_keys(&unknown(0)).is_err());
    for start in (0..200u16).step_by(usize::from(BATCH)) {
        let end = (start + BATCH).min(200);
        for n in start..end {
            a.handle.publish_chain(ChainTopic::ChampionKeys, unknown(n)).await.unwrap();
        }
        let want = u64::from(end);
        until("b's verdicts", move || async move {
            let s = chain_stats(hb, ida).await;
            s.ignored + s.rejected == want
        })
        .await;
    }
    let s = chain_stats(hb, ida).await;
    assert_eq!((s.ignored, s.rejected, s.rate_limited, s.dropped, s.expired), (200, 0, 0, 0, 0), "{s:?}");
    let (_, after) = scores(hb, ida).await;
    assert!(after >= before - 0.5, "200 unknown first bytes cost a: {before} -> {after}");

    // A kind the host knows (2), which b's engine accepts, goes on to c.
    let mut known = unknown(200);
    known[0] = 2;
    a.handle.publish_chain(ChainTopic::ChampionKeys, known.clone()).await.unwrap();
    let champion = |n: &ChainNode| -> Vec<Vec<u8>> {
        n.got().into_iter().filter(|m| m.topic == ChainTopic::ChampionKeys).map(|m| m.data).collect()
    };
    eventually("the known kind at c", || !champion(&c).is_empty()).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(champion(&b), [known.clone()], "b's engine got only the known kind");
    assert_eq!(champion(&c), [known], "c got only the known kind");
}

/// Accept forwards, with the relaying peer, whether this host dialed it,
/// the receipt time and the deadline; Reject costs the relayer chain score
/// and is not forwarded; Ignore is not forwarded. The daily score never
/// moves.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verdicts_forward_charge_or_hold() {
    let (a, b, c) = line().await;
    let before = now_ms();
    let id = a.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 1000)).await.unwrap();
    eventually("the accepted block at c", || c.got_class(ACCEPT).len() == 1).await;
    let after = now_ms();
    let at_b = b.got_class(ACCEPT).remove(0);
    let at_c = c.got_class(ACCEPT).remove(0);
    assert_eq!((at_b.id.clone(), at_b.from, at_b.outbound), (id.clone(), a.id, false), "a dialed b");
    assert_eq!((at_c.id.clone(), at_c.from, at_c.outbound), (id, b.id, true), "c dialed b");
    assert!(before <= at_b.received_ms && at_b.received_ms <= at_c.received_ms && at_c.received_ms <= after);
    assert_eq!(at_b.due - at_b.received, Duration::from_secs(2));
    // Transaction lists too, due a second after receipt.
    a.handle.publish_chain(ChainTopic::Tx, txs(ACCEPT, 2)).await.unwrap();
    eventually("the accepted list at c", || c.got_class(ACCEPT).len() == 2).await;
    let list = b.got().into_iter().find(|m| m.topic == ChainTopic::Tx).unwrap();
    assert_eq!(list.due - list.received, Duration::from_secs(1));

    // Reject: not forwarded, and a loses chain score at b.
    let (daily, chain) = scores(&b.handle, a.id).await;
    a.handle.publish_chain(ChainTopic::Block, block(REJECT, 3, 1000)).await.unwrap();
    eventually("the rejection", || b.got_class(REJECT).len() == 1).await;
    let (hb, ida) = (&b.handle, a.id);
    until("the verdict counted", move || async move { chain_stats(hb, ida).await.rejected == 1 }).await;
    // P4 on chain-block (-10 for one), and the rejected share of a's chain
    // messages in the chain's application score (one of at least ten: -5).
    let (daily_after, chain_after) = scores(&b.handle, a.id).await;
    assert!(chain_after <= chain - 14.0, "{chain} -> {chain_after}");
    assert!(daily_after >= daily, "the daily score moved: {daily} -> {daily_after}");

    // Ignore: not forwarded either, and no score lost for one.
    a.handle.publish_chain(ChainTopic::Tx, txs(IGNORE, 4)).await.unwrap();
    until("the ignored list", move || async move { chain_stats(hb, ida).await.ignored == 1 }).await;
    // A later accepted message passes the same way; the rejected and the
    // ignored ones never did.
    a.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 5, 1000)).await.unwrap();
    eventually("the later block at c", || c.got_class(ACCEPT).len() == 3).await;
    assert!(c.got_class(REJECT).is_empty() && c.got_class(IGNORE).is_empty());
    assert_eq!(b.handle.chain_stats(a.id).await.unwrap().unwrap().accepted, 3);
}

/// No verdict within the topic's time (2 s for a block, 1 s for a list)
/// counts as Ignore: not forwarded, counted as expired, never before its
/// time, and a verdict after that comes too late.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_verdict_in_time_counts_as_ignore() {
    let (a, b, c) = line().await;
    a.handle.publish_chain(ChainTopic::Block, block(SILENT, 1, 1000)).await.unwrap();
    a.handle.publish_chain(ChainTopic::Tx, txs(SILENT, 2)).await.unwrap();
    eventually("both at b", || b.got().len() == 2).await;
    let got = b.got();
    let (hb, ida) = (&b.handle, a.id);
    // The list's second is up first.
    let list = got.iter().find(|m| m.topic == ChainTopic::Tx).unwrap().clone();
    let blk = got.iter().find(|m| m.topic == ChainTopic::Block).unwrap().clone();
    // Never before its time; how soon after it the test sees it depends on
    // the machine's load, so only "within the test's deadline" is checked.
    until("the list's time up", move || async move { chain_stats(hb, ida).await.expired >= 1 }).await;
    let list_age = list.received.elapsed();
    assert!(list_age >= Duration::from_millis(1000), "{list_age:?}");
    until("the block's time up", move || async move { chain_stats(hb, ida).await.expired == 2 }).await;
    let block_age = blk.received.elapsed();
    assert!(block_age >= Duration::from_millis(2000), "{block_age:?}");
    // Too late now: the accept changes nothing.
    assert!(!b.handle.chain_verdict(blk.id.clone(), Validation::Accept).await.unwrap());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(c.got().is_empty());
}

/// Readmission: a copy of a message the engine ignored, from another peer,
/// goes to the engine again, and is accepted. It is delivered, not
/// forwarded: gossipsub never saw that copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ignored_message_is_judged_again_on_a_later_copy() {
    let (a, b, c) = line().await;
    let d = spawn_chain(|_| {});
    d.dial(&b).await;
    chain_mesh(&b.handle, &[d.id]).await;
    let item = txs(IGNORE_ONCE, 7);
    a.handle.publish_chain(ChainTopic::Tx, item.clone()).await.unwrap();
    let (hb, ida, idc) = (&b.handle, a.id, c.id);
    until("the first copy ignored", move || async move { chain_stats(hb, ida).await.ignored == 1 }).await;
    // c's own copy of the same bytes.
    c.handle.publish_chain(ChainTopic::Tx, item.clone()).await.unwrap();
    until("the second copy accepted", move || async move { chain_stats(hb, idc).await.accepted == 1 }).await;
    let copies: Vec<PeerId> = b.got_class(IGNORE_ONCE).iter().map(|m| m.from).collect();
    assert_eq!(copies, [a.id, c.id], "the engine judged both copies");
    assert_eq!(chain_stats(hb, idc).await.late_accepted, 1, "accepted where gossipsub could not forward it");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(d.got().is_empty(), "not forwarded");
}

/// A Reject after the message's time is up still charges the relayer of
/// the copy that expired, and a later copy is rejected without the engine.
/// A verdict for an ID the host never delivered changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_reject_charges_the_relayer_and_rejects_later_copies() {
    let (a, b, c) = line().await;
    let bytes = block(REJECT_LATE, 8, 500);
    a.handle.publish_chain(ChainTopic::Block, bytes.clone()).await.unwrap();
    let (hb, ida, idc) = (&b.handle, a.id, c.id);
    until("the late reject", move || async move {
        let s = chain_stats(hb, ida).await;
        s.expired == 1 && s.late_rejected == 1 && s.rejected == 1
    })
    .await;
    // c's copy of the same bytes: rejected at b, the engine never asked.
    c.handle.publish_chain(ChainTopic::Block, bytes).await.unwrap();
    until("the later copy rejected", move || async move {
        let s = chain_stats(hb, idc).await;
        s.rejected == 1 && s.late_rejected == 1
    })
    .await;
    assert_eq!(b.got_class(REJECT_LATE).len(), 1, "the engine saw the first copy only");

    // An ID b never delivered: the Reject is not kept.
    let fresh = block(ACCEPT, 9, 500);
    let id = ChainTopics::new(&TAG).message_id(ChainTopic::Block, &fresh);
    assert!(!b.handle.chain_verdict(id.clone(), Validation::Reject).await.unwrap());
    a.handle.publish_chain(ChainTopic::Block, fresh).await.unwrap();
    eventually("the fresh block judged", || b.got().iter().any(|m| m.id == id)).await;
    until("and accepted", move || async move { chain_stats(hb, ida).await.accepted == 1 }).await;
}

/// A verdict counts on the host it goes to: two hosts that got the same
/// message each wait for their own, and the one that gets none lets it
/// expire. The engine sends a verdict to every host that delivered the ID.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verdict_counts_on_the_host_it_goes_to() {
    let a = spawn_chain(|_| {});
    let judging = spawn_chain(|_| {});
    let silent = spawn_chain_judging(false, |_| {});
    a.dial(&judging).await;
    a.dial(&silent).await;
    chain_mesh(&a.handle, &[judging.id, silent.id]).await;
    a.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 500)).await.unwrap();
    let (hj, hs, ida) = (&judging.handle, &silent.handle, a.id);
    until("accepted at one", move || async move { chain_stats(hj, ida).await.accepted == 1 }).await;
    until("expired at the other", move || async move { chain_stats(hs, ida).await.expired == 1 }).await;
    assert_eq!(chain_stats(hs, ida).await.accepted, 0);
    // The one that judged it would not take the same bytes again.
    assert_eq!(judging.got().len(), 1);
}

/// The pending window: per budget key, then per topic, with the other
/// topic's room untouched; room comes back when the time is up. Here the
/// unproven and inbound parts are as large as the window, so the topic's
/// total is what binds: past it the host refuses at no one's charge.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pending_window_is_bounded_per_key_and_per_topic() {
    let small = |c: &mut HostConfig| {
        let chain = c.chain.as_mut().unwrap();
        chain.block.pending = PendingLimits {
            per_key: 2,
            per_key_bytes: 64 * 1024,
            per_unproven_key: 2,
            unproven: 64,
            inbound: 64,
            total: 3,
            total_bytes: 64 * 1024,
        };
    };
    let b = spawn_chain_judging(false, small);
    let (a1, a2) = (spawn_chain(|_| {}), spawn_chain(|_| {}));
    a1.dial(&b).await;
    a2.dial(&b).await;
    chain_mesh(&b.handle, &[a1.id, a2.id]).await;
    chain_mesh(&a1.handle, &[b.id]).await;
    chain_mesh(&a2.handle, &[b.id]).await;
    for n in 0..3 {
        a1.handle.publish_chain(ChainTopic::Block, block(SILENT, n, 500)).await.unwrap();
    }
    let (hb, id1, id2) = (&b.handle, a1.id, a2.id);
    until("a1's third refused", move || async move { chain_stats(hb, id1).await.rate_limited == 1 }).await;
    eventually("a1's two in", || b.got().len() == 2).await;
    // a2's first fills the topic; its next two are the host's to refuse,
    // at no charge.
    for n in 10..13 {
        a2.handle.publish_chain(ChainTopic::Block, block(SILENT, n, 500)).await.unwrap();
    }
    until("a2's two dropped", move || async move { chain_stats(hb, id2).await.dropped == 2 }).await;
    eventually("a2's first in", || b.got().iter().filter(|m| m.from == id2).count() == 1).await;
    assert_eq!(b.got().len(), 3);
    assert_eq!(chain_stats(hb, id2).await.rate_limited, 0);
    // Transaction lists wait apart.
    a2.handle.publish_chain(ChainTopic::Tx, txs(SILENT, 20)).await.unwrap();
    eventually("a2's list in", || b.got().len() == 4).await;
    // Once the blocks' time is up there is room again.
    tokio::time::sleep(Duration::from_millis(2200)).await;
    a1.handle.publish_chain(ChainTopic::Block, block(SILENT, 30, 500)).await.unwrap();
    eventually("a1's next block in", || b.got().len() == 5).await;
}

/// The window's shares (the review's probe P1, with the agreed defaults):
/// eight fresh identities each send eight blocks the engine never judges.
/// Each unproven identity holds two, so an honest peer's block still gets
/// in and is accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_identities_cannot_fill_the_block_window() {
    let b = spawn_chain(|_| {});
    let honest = spawn_chain(|_| {});
    honest.dial(&b).await;
    chain_mesh(&b.handle, &[honest.id]).await;
    chain_mesh(&honest.handle, &[b.id]).await;
    let mut attackers = Vec::new();
    for _ in 0..8 {
        let a = spawn_chain(|_| {});
        a.dial(&b).await;
        chain_mesh(&b.handle, &[a.id]).await;
        chain_mesh(&a.handle, &[b.id]).await;
        attackers.push(a);
    }
    for (i, a) in attackers.iter().enumerate() {
        for n in 0..8u8 {
            let mut blk = block(SILENT, n, 1000);
            blk[1] = i as u8;
            a.handle.publish_chain(ChainTopic::Block, blk).await.unwrap();
        }
    }
    let hb = &b.handle;
    for a in &attackers {
        let id = a.id;
        until("each attacker's six refused", move || async move { chain_stats(hb, id).await.rate_limited == 6 }).await;
    }
    // The refusals are counted on receipt; the two each one let through
    // reach the engine on its own queue, a moment later.
    eventually("two from each fresh identity at the engine", || b.got_class(SILENT).len() >= 16).await;
    assert_eq!(b.got_class(SILENT).len(), 16, "two from each fresh identity");
    honest.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 7, 1000)).await.unwrap();
    let idh = honest.id;
    until("the honest block accepted", move || async move { chain_stats(hb, idh).await.accepted == 1 }).await;
    assert_eq!(chain_stats(hb, idh).await.dropped, 0);
}

/// Chain traffic alone never costs a peer its daily standing (the review's
/// probe P2): a peer that sends valid lists far over the chain's rate is
/// charged on the chain's own score, below its graylist with the ignore
/// thresholds at 0, while its daily score and its daily votes are
/// untouched.
///
/// The count of lists over b's rate decides the graylist (about 900 of
/// them), so it is made independent of how fast this machine runs. a sends
/// at most half its queue at a time. Wait for a's sends and b's counts.
/// b also counts refused control messages and repeated copies, so b's
/// counts alone cannot show that a's queue has drained. b takes one
/// list a second after its first 8, so all but a few are over its rate. a
/// sends until it is graylisted, at most 1,300 lists. At the defaults (50
/// a second, and a's queue overrun by a fast loop) the count depended on
/// the machine's load, and the test failed under it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_traffic_alone_never_costs_the_daily_mesh() {
    const LIMIT: u32 = 1_300;
    let b = spawn_chain(|c| {
        c.ignore_flood_threshold = 0.0;
        c.ignore_flood_threshold_unproven = 0.0;
        let tx = &mut c.chain.as_mut().unwrap().tx;
        (tx.per_sec, tx.burst, tx.slow_start_burst) = (1, 8, 8);
    });
    // Only these lists travel from a to b on the chain. Give each one a
    // distinct length so even a second send of a list counts just once.
    let lengths = Arc::new(Mutex::new(HashSet::new()));
    let heard = lengths.clone();
    let to = b.id;
    let a = spawn_chain(|c| {
        c.chain.as_ref().unwrap().budget.set_on_send(move |peer, bytes| {
            if *peer == to {
                heard.lock().unwrap().insert(bytes);
            }
        });
    });
    a.dial(&b).await;
    chain_mesh(&b.handle, &[a.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    mesh_of(&b.handle, &[a.id]).await;
    a.handle.publish(Topic::Votes, payload(1, Topic::Votes, 100)).await.unwrap();
    eventually("the first vote at b", || b.daily().len() == 1).await;
    let (hb, ida) = (&b.handle, a.id);
    let graylisted =
        move || async move { hb.chain_peer_score(ida).await.unwrap().is_some_and(|s| s < SCORE_GRAYLIST_THRESHOLD) };
    // Once a is graylisted on the chain, b counts none of a's messages.
    let mut sent = 0u32;
    while !graylisted().await {
        assert!(sent < LIMIT, "a not graylisted after {sent} lists: {:?}", chain_stats(hb, ida).await);
        let end = (sent + u32::from(BATCH)).min(LIMIT);
        for n in sent..end {
            let mut item = [&[ACCEPT][..], &n.to_be_bytes(), &[0x40, 0x01]].concat();
            item.resize(item.len() + n as usize, 0x40);
            a.handle.publish_chain(ChainTopic::Tx, encode_list(&[item])).await.expect("a publishes to b");
        }
        sent = end;
        let deadline = tokio::time::Instant::now() + DEADLINE;
        loop {
            let c = chain_stats(hb, ida).await;
            let sent_once = lengths.lock().unwrap().len();
            let counted = c.accepted + c.rate_limited + c.dropped + c.ignored;
            if (sent_once == sent as usize && counted >= u64::from(sent)) || graylisted().await {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "a sent {sent_once} of {sent} lists, b counted {c:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let c = chain_stats(hb, ida).await;
    assert_eq!(c.rejected, 0, "none of a's chain messages was invalid");
    assert!(c.rate_limited > 100, "{c:?}");
    // On the daily side: connected, its score untouched, its vote delivered.
    assert!(b.handle.connected_peers().await.unwrap().contains(&a.id));
    let (daily, _) = scores(hb, ida).await;
    assert!(daily >= 0.0, "daily score {daily}");
    a.handle.publish(Topic::Votes, payload(2, Topic::Votes, 100)).await.unwrap();
    eventually("the second vote at b", || b.daily().len() == 2).await;
    // On the chain, b takes nothing more from a.
    let before = b.got().len();
    a.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 200)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(b.got().len(), before);
}

/// Chain accepts prove a peer on the chain only. After twenty accepted
/// chain lists the peer is still unproven on the daily path, so its
/// ignored daily messages meet the unproven peers' ignore threshold (here
/// 0, and the proven peers' out of reach): its daily score falls.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chain_accepts_prove_nothing_on_the_daily_topics() {
    let (mut cfg, addr) = memory_config();
    cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::home_onion()));
    cfg.kademlia = false;
    cfg.ignore_flood_threshold = 1e12;
    cfg.ignore_flood_threshold_unproven = 0.0;
    // Every daily message is ignored; every chain message accepted.
    let ignore_all = |_: Topic, _: &PeerId, _: &[u8]| Validation::Ignore;
    let (host, handle, mut events) = Host::new(cfg, ignore_all).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    let mut chain = events.take_chain().unwrap();
    let h = handle.clone();
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            if let Event::ChainMessage(m) = e {
                let _ = h.chain_verdict(m.id, Validation::Accept).await;
            }
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let a = spawn_chain(|_| {});
    a.handle.dial(addr.with_p2p(id).unwrap()).await.unwrap();
    chain_mesh(&handle, &[a.id]).await;
    chain_mesh(&a.handle, &[id]).await;
    mesh_of(&handle, &[a.id]).await;
    // One at a time: an unproven peer may have only a few waiting.
    let (hb, ida) = (&handle, a.id);
    for n in 0..20u8 {
        a.handle.publish_chain(ChainTopic::Tx, txs(ACCEPT, n)).await.unwrap();
        let want = u64::from(n) + 1;
        until("a chain accept", move || async move { chain_stats(hb, ida).await.accepted == want }).await;
    }
    for n in 0..100u32 {
        let mut v = payload(3, Topic::Votes, 40);
        v[2..6].copy_from_slice(&n.to_be_bytes());
        a.handle.publish(Topic::Votes, v).await.unwrap();
    }
    until("the daily ignores counted", move || async move { stats(hb, ida).await.ignored == 100 }).await;
    let (daily, _) = scores(hb, ida).await;
    assert!(daily < -0.5, "daily score {daily}: the chain's accepts proved the peer on the daily path");
}

/// The configuration check: a chain verdict time as long as gossipsub's
/// message cache is refused, since gossipsub must still hold the message
/// when its verdict comes.
#[test]
fn a_verdict_time_as_long_as_the_message_cache_is_refused() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _guard = rt.enter();
    let (mut cfg, _) = memory_config();
    let mut chain = ChainConfig::new(TAG, p2p::ChainBudget::home_onion());
    chain.block_verdict_time = cfg.mcache_window;
    cfg.chain = Some(chain);
    assert!(matches!(Host::new(cfg.clone(), AcceptAll), Err(HostError::Config(_))));
    cfg.chain.as_mut().unwrap().block_verdict_time = cfg.mcache_window - Duration::from_secs(1);
    assert!(Host::new(cfg, AcceptAll).is_ok());
}

/// Each cap, at the limit and one byte (or one item) over: a sender with
/// larger caps plays the peer that sends too much. The receiver leaves
/// gossipsub's size limits off, so its own checks are the ones tested
/// (gossipsub's per-topic limits have a unit test).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_cap_at_the_limit_and_one_over() {
    let b = spawn_chain(|c| c.topic_size_limits = false);
    let big = spawn_chain(|c| {
        let chain = c.chain.as_mut().unwrap();
        chain.max_block_bytes += 1;
        chain.max_tx_items += 1;
        chain.max_tx_bytes += 1;
    });
    big.dial(&b).await;
    chain_mesh(&b.handle, &[big.id]).await;
    chain_mesh(&big.handle, &[b.id]).await;
    let (hb, idb) = (&b.handle, big.id);

    // A block of 16,384 bytes in; 16,385 rejected before the engine.
    big.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 16_384)).await.unwrap();
    eventually("the largest block", || b.got().len() == 1).await;
    big.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 2, 16_385)).await.unwrap();
    until("the oversized block rejected", move || async move { chain_stats(hb, idb).await.rejected == 1 }).await;
    assert!(scores(hb, idb).await.1 < 0.0);

    // 64 items in; 65 rejected before the engine.
    let item = |i: usize| vec![ACCEPT, i as u8, 0x40, 0x01];
    big.handle.publish_chain(ChainTopic::Tx, encode_list(&(0..64).map(item).collect::<Vec<_>>())).await.unwrap();
    eventually("the fullest list", || b.got().len() == 2).await;
    big.handle.publish_chain(ChainTopic::Tx, encode_list(&(0..65).map(item).collect::<Vec<_>>())).await.unwrap();
    until("65 items rejected", move || async move { chain_stats(hb, idb).await.rejected == 2 }).await;
    // 16,384 bytes of items in; 16,385 rejected.
    big.handle.publish_chain(ChainTopic::Tx, encode_list(&[vec![ACCEPT; 16_384]])).await.unwrap();
    eventually("the largest item", || b.got().len() == 3).await;
    big.handle.publish_chain(ChainTopic::Tx, encode_list(&[vec![ACCEPT; 8_000], vec![ACCEPT; 8_385]])).await.unwrap();
    until("16,385 bytes rejected", move || async move { chain_stats(hb, idb).await.rejected == 3 }).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(b.got().len(), 3, "the engine saw none of the oversized ones");

    // A host with the agreed caps refuses to send any of them.
    let own = spawn_chain(|_| {});
    let h = &own.handle;
    assert!(matches!(
        h.publish_chain(ChainTopic::Block, vec![1; 16_385]).await,
        Err(HostError::TooLarge { len: 16_385, max: 16_384 })
    ));
    let many = encode_list(&(0..65).map(item).collect::<Vec<_>>());
    assert!(matches!(h.publish_chain(ChainTopic::Tx, many).await, Err(HostError::Malformed(_))));
    assert!(matches!(h.publish_chain(ChainTopic::Tx, encode_list::<Vec<u8>>(&[])).await, Err(HostError::Malformed(_))));
    assert!(matches!(h.publish_chain(ChainTopic::Block, Vec::new()).await, Err(HostError::Malformed(_))));
}

/// The node's own message: published once, then refused as a duplicate for
/// the verdict time (an hour), long after gossipsub has forgotten it, so the
/// engine resends only when a peer would take it. The same for bytes the
/// host accepted from a peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_same_bytes_are_published_once_an_hour() {
    let short = |c: &mut HostConfig| c.duplicate_cache_time = Duration::from_millis(600);
    let a = spawn_chain(short);
    let b = spawn_chain(short);
    a.dial(&b).await;
    chain_mesh(&a.handle, &[b.id]).await;
    // b publishes too, below: it waits for a's subscriptions as well.
    chain_mesh(&b.handle, &[a.id]).await;
    let item = txs(ACCEPT, 9);
    a.handle.publish_chain(ChainTopic::Tx, item.clone()).await.unwrap();
    eventually("b has it", || b.got().len() == 1).await;
    // Gossipsub forgets the ID once its time is up and it next takes in a
    // message: the host still refuses the bytes.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    a.handle.publish_chain(ChainTopic::Tx, txs(ACCEPT, 10)).await.unwrap();
    eventually("b has the other", || b.got().len() == 2).await;
    assert!(a.handle.publish_chain(ChainTopic::Tx, item.clone()).await.unwrap_err().is_duplicate_publish());
    // b accepted it: b refuses to publish it too.
    b.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 11, 100)).await.unwrap();
    assert!(b.handle.publish_chain(ChainTopic::Tx, item).await.unwrap_err().is_duplicate_publish());
}

/// Lists give way to the send budget: while the budget is a second or more
/// behind, an accepted list is delivered to the engine but not forwarded;
/// a block is forwarded however far behind. Here the budget is 16 KB/s, so
/// a few 16 KiB lists to the one other mesh peer put it seconds behind.
/// b's forward also goes back to a, which dialed it (P61 3.5's copy back,
/// on as on a rack): the cap counts it, so this doubles as a check that the
/// copy back gives way too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lists_past_the_send_budget_are_delivered_not_forwarded() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::new(16_000));
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let (hb, ida) = (&b.handle, a.id);
    for n in 0..30u8 {
        let item = [&[ACCEPT, n][..], &[0x40; 16_000]].concat();
        a.handle.publish_chain(ChainTopic::Tx, encode_list(&[item])).await.unwrap();
        let want = u64::from(n) + 1;
        until("b's accept", move || async move { chain_stats(hb, ida).await.accepted == want }).await;
    }
    let shed = chain_stats(hb, ida).await.late_accepted;
    assert!(shed >= 20, "{shed} of 30 not forwarded");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let at_c = c.got().len() as u64;
    assert!((1..=30 - shed).contains(&at_c), "{at_c} at c, {shed} not forwarded");
    // A block, still seconds behind: accepted and forwarded, not set aside.
    a.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 1_000)).await.unwrap();
    until("the block accepted", move || async move { chain_stats(hb, ida).await.accepted == 31 }).await;
    assert_eq!(chain_stats(hb, ida).await.late_accepted, shed, "the block was set aside");
}

/// The node's own publishes go first and never age out (`chain/budget.rs`):
/// on a budget of 40 KB/s, with a peer's lists queued for forwarding, b
/// publishes ten lists of its own, about 8 s of its budget to its two mesh
/// peers, then a block of its own. b forwards a's lists to c alone: it
/// sends none back to a, which dialed it (`forward_to_dialers` off, as at
/// home; P61 3.5), so the budget carries the copies
/// this test counts and no other. The block overtakes the lists waiting
/// before it and reaches c within 2 s (a list's time ahead of it at a and
/// at c); every own list reaches c, the last after more than the 5 s a
/// queued publish could wait before; the forwards wait behind them all, and
/// give way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_publishes_go_first_and_are_never_dropped_for_their_wait() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| {
        let chain = c.chain.as_mut().unwrap();
        chain.budget = p2p::ChainBudget::new(40_000);
        chain.forward_to_dialers = false;
    });
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    // a's lists, accepted at b and queued there for c.
    let (hb, ida) = (&b.handle, a.id);
    // One at a time: an unproven peer has few messages waiting at once.
    for n in 0..6u8 {
        let item = [&[ACCEPT, n][..], &[0x40; 16_000]].concat();
        a.handle.publish_chain(ChainTopic::Tx, encode_list(&[item])).await.unwrap();
        let want = u64::from(n) + 1;
        until("b's accept", move || async move { chain_stats(hb, ida).await.accepted == want }).await;
    }
    let forwarded = 6 - chain_stats(hb, ida).await.late_accepted;
    assert!(forwarded >= 3, "{forwarded} of a's lists forwarded");
    // b's own lists, then its own block.
    let started = std::time::Instant::now();
    let own: Vec<Vec<u8>> =
        (0..10u8).map(|n| encode_list(&[[&[ACCEPT, 0x80 | n][..], &[0x41; 16_000]].concat()])).collect();
    for list in &own {
        b.handle.publish_chain(ChainTopic::Tx, list.clone()).await.unwrap();
    }
    let own_block = block(ACCEPT, 0xB7, 16_384);
    b.handle.publish_chain(ChainTopic::Block, own_block.clone()).await.unwrap();
    let at_c = |data: &[u8]| c.got().into_iter().find(|m| m.data == data).map(|m| m.received);
    eventually("the own block at c", || at_c(&own_block).is_some()).await;
    let block_took = at_c(&own_block).unwrap() - started;
    assert!(block_took < Duration::from_secs(2), "the own block took {block_took:?}");
    let lists_before = own.iter().filter(|l| at_c(l).is_some()).count();
    assert!(lists_before < own.len() / 2, "{lists_before} own lists before the block");
    // Every own list, the last after more than 5 s.
    eventually("every own list at c", || own.iter().all(|l| at_c(l).is_some())).await;
    let last = own.iter().filter_map(|l| at_c(l)).max().unwrap() - started;
    assert!(last > Duration::from_secs(5), "the last own list after {last:?}");
    // The forwards gave way: most were dropped after their 5 s.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let from_a = c
        .got()
        .iter()
        .filter(|m| m.topic == ChainTopic::Tx && list_items(&m.data).next().is_some_and(|i| i[1] < 0x80))
        .count();
    println!("own block at c after {block_took:?}, {lists_before} own lists before it; the last own list after {last:?}; {from_a} of {forwarded} forwards at c");
    assert!((from_a as u64) < forwarded, "{from_a} of {forwarded} forwards at c");
}

/// A forward's time in the queue runs from when it was queued and ends on
/// time (`chain/gossip.rs`): b's share for c is 2,000 B/s, so after a's
/// first list b's next forward to c would wait for it until 8.3 s; it is
/// dropped at 5 s in the queue instead, uncounted, and never reaches c. The
/// second list comes 2.5 s after the first, when the whole budget's 8,000
/// B/s has room to forward it, though c's share has not. b sends neither
/// back to a, which dialed it (`forward_to_dialers` off, as at home; P61
/// 3.5): the copies to c are the ones timed here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forward_is_dropped_when_its_time_in_the_queue_is_up() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| {
        let chain = c.chain.as_mut().unwrap();
        chain.budget = p2p::ChainBudget::new(8_000);
        chain.forward_to_dialers = false;
    });
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let (hb, ida) = (&b.handle, a.id);
    let lists: Vec<Vec<u8>> = (0..2u8).map(|n| encode_list(&[[&[ACCEPT, n][..], &[0x40; 16_000]].concat()])).collect();
    for list in &lists {
        a.handle.publish_chain(ChainTopic::Tx, list.clone()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(2_500)).await;
    }
    until("b's accepts", move || async move { chain_stats(hb, ida).await.accepted == 2 }).await;
    assert_eq!(chain_stats(hb, ida).await.late_accepted, 0, "both forwarded");
    let at_c = |data: &[u8]| c.got().iter().any(|m| m.data == data);
    eventually("the first at c", || at_c(&lists[0])).await;
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert!(!at_c(&lists[1]), "the second forward went after its time in the queue was up");
}

/// IHAVE and IWANT go with the control messages, not behind a message that
/// waits for the send budget: an IWANT's promise runs from when it is
/// queued. Here b's budget is 20 KB/s and its own lists to a raw peer in
/// its mesh wait seconds for it; the raw peer offers b a message b lacks,
/// and b's IWANT comes at once, ahead of the lists still waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_iwant_does_not_wait_behind_paced_messages() {
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::new(20_000));
    let topics = ChainTopics::new(&TAG);
    let tx = topics.hash(ChainTopic::Tx).into_string();
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    let script = vec![(Duration::ZERO, subscribe_rpc(&tx)), (Duration::from_secs(3), ihave_rpc(&tx, &[[0x5A; 20]]))];
    let (raw, heard) = raw_gossip_listener(b.dial_addr(), b.id, &protocol, script, true);
    let hb = &b.handle;
    until("the raw peer in b's mesh", move || async move {
        hb.chain_mesh_peers(ChainTopic::Tx).await.unwrap().contains(&raw)
    })
    .await;
    // Ten own lists, about 8 s of b's budget.
    for n in 0..10u8 {
        let list = encode_list(&[[&[ACCEPT, n][..], &[0x41; 16_000]].concat()]);
        b.handle.publish_chain(ChainTopic::Tx, list).await.unwrap();
    }
    eventually("b's IWANT", || !heard.lock().unwrap().iwants.is_empty()).await;
    eventually("every own list at the raw peer", || heard.lock().unwrap().publishes.len() >= 10).await;
    let log = heard.lock().unwrap();
    let (offered, asked) = (log.written[1], log.iwants[0]);
    let lists_before = log.publishes.iter().filter(|p| **p < asked).count();
    println!("b's IWANT {:?} after the offer, {lists_before} own lists before it", asked - offered);
    assert!(asked - offered < Duration::from_secs(1), "b's IWANT took {:?}", asked - offered);
    assert!(lists_before < 8, "{lists_before} own lists before b's IWANT");
}

/// IHAVE and IWANT wait in a lane of their own, bounded as the others are
/// (32): to a peer that stops reading, b's IWANTs past the bound are not
/// queued but counted unsent. The raw peer offers b 200 fresh IDs 40 times
/// a second and never reads b's stream; once that stream's window is full,
/// b's IWANTs fill the lane and the rest are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gossip_to_a_peer_that_does_not_read_is_bounded() {
    let b = spawn_chain(|_| {});
    let tx = ChainTopics::new(&TAG).hash(ChainTopic::Tx).into_string();
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    // 200 fresh IDs 40 times a second, 8,000 a second, within the sender's
    // control budget (10,000): b's IWANTs of 4.4 KB fill the stream's
    // window (256 KiB) in under 2 s, and the lane soon after.
    let mut script = vec![(Duration::ZERO, subscribe_rpc(&tx))];
    for i in 0..1_200u32 {
        let ids: Vec<[u8; 20]> = (0..200u32)
            .map(|j| {
                let mut id = [0x7A; 20];
                id[..8].copy_from_slice(&[i.to_be_bytes(), j.to_be_bytes()].concat());
                id
            })
            .collect();
        script.push((Duration::from_millis(25), ihave_rpc(&tx, &ids)));
    }
    let (raw, _) = raw_gossip_listener(b.dial_addr(), b.id, &protocol, script, false);
    let hb = &b.handle;
    until(
        "IWANTs to the peer that does not read refused",
        move || async move { chain_stats(hb, raw).await.unsent > 0 },
    )
    .await;
}

/// The home onion host's chain mesh, sampled from the start: twelve peers
/// connect, dialed by it (`home_dials`) or dialing it, and graft it on both
/// chain topics. The mesh never holds more than its cap, and the peers it
/// did not keep were pruned. Returns the cap.
async fn mesh_cap_case(home_dials: bool) -> usize {
    let cap = p2p::chain::ChainMesh::for_budget(&p2p::ChainBudget::home_onion()).n_high;
    let home = spawn_chain(|c| c.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::home_onion())));
    let peers: Vec<ChainNode> = (0..12).map(|_| spawn_chain(|_| {})).collect();
    let watch = {
        let h = home.handle.clone();
        tokio::spawn(async move {
            let mut most = 0;
            let started = tokio::time::Instant::now();
            while started.elapsed() < Duration::from_secs(4) {
                for t in ChainTopic::CARRIED {
                    most = most.max(h.chain_mesh_peers(t).await.unwrap().len());
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            most
        })
    };
    for p in &peers {
        if home_dials {
            home.dial(p).await;
        } else {
            p.dial(&home).await;
        }
    }
    let most = watch.await.unwrap();
    assert!(most <= cap, "the home's chain mesh held {most}, its cap {cap}");
    for t in ChainTopic::CARRIED {
        let mesh = home.handle.chain_mesh_peers(t).await.unwrap();
        assert!(mesh.len() >= cap - 2, "{t}: the home's mesh holds only {}", mesh.len());
        let mut meshed = 0;
        for p in &peers {
            meshed += usize::from(p.handle.chain_mesh_peers(t).await.unwrap().contains(&home.id));
        }
        assert!(meshed <= cap, "{t}: {meshed} peers have the home in their mesh");
    }
    cap
}

/// A home's chain mesh holds to its cap (`ChainMesh::for_budget`: 4 at the
/// onion host's share), grafts included: twelve peers dial it and graft
/// it, and the excess is pruned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_homes_chain_mesh_holds_to_its_cap() {
    assert_eq!(mesh_cap_case(false).await, 4);
}

/// The same with twelve peers the home dialed, whose grafts gossipsub
/// takes past the mesh's top for outbound peers: a paced mesh refuses them
/// too, from the start, so an own publish right after start goes to the
/// cap at most.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_homes_chain_mesh_holds_to_its_cap_with_peers_it_dialed() {
    mesh_cap_case(true).await;
}

/// The chain mesh's first heartbeat comes one heartbeat after start, not
/// gossipsub's 5 s (`chain/gossip.rs`). Twelve peers dial a home and graft
/// it, and fill its mesh to its top (4). Gossipsub prunes at the top, so
/// that heartbeat cuts the mesh to D (3), and from a second after the last
/// dial on, the mesh holds D, still: a block published then goes to the
/// mesh the home keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_homes_chain_mesh_settles_to_d_at_its_first_heartbeat() {
    let mesh = p2p::chain::ChainMesh::for_budget(&p2p::ChainBudget::home_onion());
    let home = spawn_chain(|c| c.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::home_onion())));
    let peers: Vec<ChainNode> = (0..12).map(|_| spawn_chain(|_| {})).collect();
    for p in &peers {
        p.dial(&home).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let started = std::time::Instant::now();
    while started.elapsed() < Duration::from_secs(2) {
        for t in ChainTopic::CARRIED {
            let n = home.handle.chain_mesh_peers(t).await.unwrap().len();
            assert_eq!(n, mesh.n, "{t}: the home's mesh holds {n} at {:?}, D {}", started.elapsed(), mesh.n);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A forwarded block is never dropped for its wait (`chain/gossip.rs`). It
/// gives way to the node's own blocks, and a mesh peer gets no IHAVE for a
/// block, so a dropped copy would never reach it. On a budget of 20 KB/s, b
/// publishes four blocks of its own, eight copies for a and c and about
/// 6.6 s of its budget. a's block, forwarded to c right after them, waits
/// past the 5 s a forwarded list may wait, and still reaches c.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_block_waiting_behind_own_blocks_still_goes() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::new(20_000));
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let own: Vec<Vec<u8>> = (0..4u8).map(|n| block(ACCEPT, 0xE0 + n, 16_384)).collect();
    let started = std::time::Instant::now();
    for blk in &own {
        b.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
    }
    let theirs = block(ACCEPT, 0xE9, 16_384);
    a.handle.publish_chain(ChainTopic::Block, theirs.clone()).await.unwrap();
    let at_c = |data: &[u8]| c.got().into_iter().find(|m| m.data == data).map(|m| m.received);
    eventually("b's own blocks at c", || own.iter().all(|o| at_c(o).is_some())).await;
    eventually("a's block at c", || at_c(&theirs).is_some()).await;
    let waited = at_c(&theirs).unwrap() - started;
    let own_last = own.iter().filter_map(|o| at_c(o)).max().unwrap() - started;
    println!("b's own blocks at c by {own_last:?}, a's block after {waited:?}");
    assert!(waited > Duration::from_secs(5), "a's block went after {waited:?}, before a list's wait was up");
}

/// At most [`p2p::chain::BLOCKS_WAITING_PER_PEER`] (4) forwarded blocks wait
/// for one peer at once (`chain/gossip.rs`); the next is not queued, and is
/// counted. On a budget of 20 KB/s, b's four own blocks hold its budget for
/// about 6.6 s, and a sends b seven blocks meanwhile: b's forwards to c
/// wait behind its own blocks, four are queued and reach c, and three are
/// counted unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_most_four_forwarded_blocks_wait_for_a_peer() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::new(20_000));
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let own: Vec<Vec<u8>> = (0..4u8).map(|n| block(ACCEPT, 0xF0 + n, 16_384)).collect();
    for blk in &own {
        b.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
    }
    let (hb, ida) = (&b.handle, a.id);
    let theirs: Vec<Vec<u8>> = (0..7u8).map(|n| block(ACCEPT, 0xF8 + n, 16_384)).collect();
    for (n, blk) in theirs.iter().enumerate() {
        a.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
        let want = n as u64 + 1;
        until("b's accept", move || async move { chain_stats(hb, ida).await.accepted == want }).await;
    }
    let at_c = |data: &[u8]| c.got().iter().any(|m| m.data == data);
    eventually("b's own blocks at c", || own.iter().all(|o| at_c(o))).await;
    let cap = p2p::chain::BLOCKS_WAITING_PER_PEER;
    eventually("the forwarded blocks queued for c", || theirs.iter().filter(|t| at_c(t)).count() >= cap).await;
    // The last of them would come 0.83 s after the one before.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let reached = theirs.iter().filter(|t| at_c(t)).count();
    let unsent = chain_stats(hb, c.id).await.unsent;
    println!("{reached} of a's 7 blocks reached c, {unsent} counted unsent");
    assert_eq!(reached, cap, "{reached} of a's 7 blocks reached c");
    assert!(unsent >= (7 - cap) as u64, "{unsent} counted unsent");
}

/// A forwarded block waits for the budget no longer than
/// [`p2p::chain::BLOCK_FORWARD_WAIT`] (17 s, its vote deadline at most) from
/// when it was queued (`chain/gossip.rs`); then it is dropped and counted.
/// On a budget of 5,000 B/s, one copy of a block every 3.3 s, b's three
/// own blocks, six copies for a and c, hold its budget for about 20 s: a's
/// block, forwarded to c after them, is dropped at 17 s and never reaches
/// c.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_block_waits_no_longer_than_its_vote_deadline() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::new(5_000));
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let own: Vec<Vec<u8>> = (0..3u8).map(|n| block(ACCEPT, 0xA0 + n, 16_384)).collect();
    let started = std::time::Instant::now();
    for blk in &own {
        b.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
    }
    let theirs = block(ACCEPT, 0xA9, 16_384);
    a.handle.publish_chain(ChainTopic::Block, theirs.clone()).await.unwrap();
    let at = |node: &ChainNode, data: &[u8]| node.got().into_iter().find(|m| m.data == data).map(|m| m.received);
    let at_c = |data: &[u8]| at(&c, data);
    eventually("b's own blocks at a and c", || own.iter().all(|o| at(&a, o).is_some() && at_c(o).is_some())).await;
    let own_last = own.iter().flat_map(|o| [at(&a, o), at_c(o)]).flatten().max().unwrap() - started;
    // The forward goes only after every own copy, and one copy's time
    // after the last: past its wait.
    let copy = Duration::from_secs_f64(16_384.0 / 5_000.0);
    assert!(own_last + copy > p2p::chain::BLOCK_FORWARD_WAIT, "b's own blocks were out after {own_last:?}");
    tokio::time::sleep(copy + Duration::from_secs(2)).await;
    let unsent = chain_stats(&b.handle, c.id).await.unsent;
    println!("b's own blocks out by {own_last:?}; a's block at c {:?}; {unsent} counted unsent", at_c(&theirs));
    assert!(at_c(&theirs).is_none(), "a's block went after its wait was up");
    assert!(unsent >= 1, "the dropped block was not counted");
}

/// A block sent in reply to an IWANT goes ahead of forwarded lists, and is
/// never dropped for its wait within [`p2p::chain::BLOCK_FORWARD_WAIT`]:
/// here eight raw peers outside b's mesh ask b for one of two blocks it
/// holds, four for each (a block's replies stay within its reply cap, 4 s
/// of the budget, about 4 copies here), about 6.6 s of b's 20 KB/s budget
/// in all, past the 5 s a list may wait, while a feeds b lists for c.
/// Every peer gets its copy, and at most one of a's lists reaches c while
/// the copies go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_replies_go_ahead_of_lists_and_none_is_dropped() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::new(20_000));
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let topics = ChainTopics::new(&TAG);
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    let blocks = [block(ACCEPT, 0xB1, 16_384), block(ACCEPT, 0xB2, 16_384)];
    let at_c = |data: &[u8]| c.got().into_iter().find(|m| m.data == data).map(|m| m.received);
    for blk in &blocks {
        a.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
        eventually("the block at c", || at_c(blk).is_some()).await;
    }
    // a's lists, one every 200 ms, for c.
    let (ha, on) = (a.handle.clone(), Arc::new(std::sync::atomic::AtomicBool::new(true)));
    let feeding = {
        let on = on.clone();
        tokio::spawn(async move {
            let mut n = 0u8;
            while on.load(std::sync::atomic::Ordering::Relaxed) {
                n = n.wrapping_add(1);
                let list = encode_list(&[[&[ACCEPT, n][..], &[0x42; 16_000]].concat()]);
                let _ = ha.publish_chain(ChainTopic::Tx, list).await;
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ids: Vec<[u8; 20]> =
        blocks.iter().map(|blk| topics.message_id(ChainTopic::Block, blk).0.try_into().unwrap()).collect();
    let asked = std::time::Instant::now();
    let askers: Vec<Heard> = (0..8)
        .map(|n| {
            let script = vec![(Duration::ZERO, iwant_rpc(&[ids[n % 2]]))];
            raw_gossip_listener(b.dial_addr(), b.id, &protocol, script, true).1
        })
        .collect();
    eventually("every asker's copy", || askers.iter().all(|h| !h.lock().unwrap().publishes.is_empty())).await;
    let last = askers.iter().map(|h| h.lock().unwrap().publishes[0]).max().unwrap();
    on.store(false, std::sync::atomic::Ordering::Relaxed);
    feeding.await.unwrap();
    let lists_between =
        c.got().iter().filter(|m| m.topic == ChainTopic::Tx && m.received > asked && m.received < last).count();
    println!("the 8 copies by {:?} after the asks, {lists_between} of a's lists at c meanwhile", last - asked);
    assert!(last - asked > Duration::from_secs(5), "the copies took only {:?}", last - asked);
    assert!(lists_between <= 1, "{lists_between} lists went while the copies waited");
}

/// A forwarded block goes ahead of forwarded lists (`chain/budget.rs`): on a
/// budget of 40 KB/s, with a's lists queued at b for c, a's block overtakes
/// them and reaches c within 3 s, before the lists still waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_block_overtakes_forwarded_lists() {
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::new(40_000));
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    // Six of a's lists, about 10 s of c's share at b, one at a time: an
    // unproven peer has few messages waiting at once.
    let (hb, ida) = (&b.handle, a.id);
    let lists: Vec<Vec<u8>> = (0..6u8).map(|n| encode_list(&[[&[ACCEPT, n][..], &[0x40; 16_000]].concat()])).collect();
    for (n, list) in lists.iter().enumerate() {
        a.handle.publish_chain(ChainTopic::Tx, list.clone()).await.unwrap();
        let want = n as u64 + 1;
        until("b's accept", move || async move { chain_stats(hb, ida).await.accepted == want }).await;
    }
    let started = std::time::Instant::now();
    let blk = block(ACCEPT, 0xB8, 16_384);
    a.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
    let at_c = |data: &[u8]| c.got().into_iter().find(|m| m.data == data).map(|m| m.received);
    eventually("the forwarded block at c", || at_c(&blk).is_some()).await;
    let took = at_c(&blk).unwrap() - started;
    let lists_before = lists.iter().filter(|l| at_c(l).is_some()).count();
    println!("forwarded block at c after {took:?}, {lists_before} of 6 lists before it");
    assert!(took < Duration::from_secs(3), "the forwarded block took {took:?}");
    assert!(lists_before < 4, "{lists_before} lists before the block");
}

/// A mesh peer's copy of a block goes ahead of the copies peers outside the
/// mesh ask for: IWANT replies go with forwarded lists (`chain/budget.rs`).
/// b runs on the onion host's budget, which sends one full block in about
/// 0.83 s. 48 raw peers outside its mesh ask b every 50 ms for each of a's
/// four blocks. b answers each peer's first ask once it holds the block,
/// and only that one, so each block queues 48 replies at b right after
/// c's copy, about 40 s of b's budget. From the second block on, each of
/// a's blocks reaches c, in b's mesh, within
/// [`p2p::chain::BLOCK_TO_MESH_TIME`]. At most 2 of the replies are
/// written between the block's publish and its copy at c: the reply
/// already under way, and one granted while b's engine judges the block.
/// If the replies shared the mesh copies' place, the 48 fresh replies
/// would race c's copy for each send the budget makes, and c's copy
/// would rarely get the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mesh_peers_block_goes_ahead_of_the_copies_others_ask_for() {
    const ASKERS: usize = 48;
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = p2p::ChainBudget::home_onion());
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let topics = ChainTopics::new(&TAG);
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    let blocks: Vec<Vec<u8>> = (0..4u8).map(|n| block(ACCEPT, 0xC0 + n, 16_384)).collect();
    let ids: Vec<[u8; 20]> =
        blocks.iter().map(|b| topics.message_id(ChainTopic::Block, b).0.try_into().unwrap()).collect();
    // Each asks every 50 ms for 20 s. An ask for a block b doesn't hold
    // yet is not counted, so the first ask after b holds it is answered,
    // and only that one (`gossip_retransimission`).
    let script: Vec<(Duration, Vec<u8>)> = (0..400).map(|_| (Duration::from_millis(50), iwant_rpc(&ids))).collect();
    // Eight at a time, as b takes only so many handshakes at once from one
    // address.
    let hb = &b.handle;
    let mut askers: Vec<Heard> = Vec::new();
    while askers.len() < ASKERS {
        for _ in 0..8 {
            askers.push(raw_gossip_listener(b.dial_addr(), b.id, &protocol, script.clone(), true).1);
        }
        let want = askers.len() + 2;
        until("the askers at b", move || async move { hb.connected_peers().await.unwrap().len() >= want }).await;
    }
    let replies = |from: std::time::Instant, to: std::time::Instant| -> usize {
        askers.iter().map(|h| h.lock().unwrap().publishes.iter().filter(|t| **t > from && **t < to).count()).sum()
    };
    let at_c = |data: &[u8]| c.got().into_iter().find(|m| m.data == data).map(|m| m.received);
    // The first block sets the replies going.
    a.handle.publish_chain(ChainTopic::Block, blocks[0].clone()).await.unwrap();
    eventually("the first block at c", || at_c(&blocks[0]).is_some()).await;
    eventually("a reply to an asker", || askers.iter().any(|h| !h.lock().unwrap().publishes.is_empty())).await;
    for (n, next) in blocks.iter().enumerate().skip(1) {
        let sent = std::time::Instant::now();
        a.handle.publish_chain(ChainTopic::Block, next.clone()).await.unwrap();
        eventually("the next block at c", || at_c(next).is_some()).await;
        let arrived = at_c(next).unwrap();
        let (took, between) = (arrived - sent, replies(sent, arrived));
        let waiting = askers.iter().filter(|h| h.lock().unwrap().publishes.is_empty()).count();
        println!("block {n} at c after {took:?}, {between} replies between, {waiting} askers still without one");
        assert!(took < p2p::chain::BLOCK_TO_MESH_TIME, "block {n} took {took:?}");
        assert!(between <= 2, "{between} replies went ahead of block {n}");
    }
}

/// The contract for a home's two hosts (`HostHandle::chain_verdict`): the
/// engine accepts a valid item it already holds, its own included, so the
/// onion host forwards the home's own lists as it forwards everyone's, and
/// no peer can tell its hosts apart by what one of them withholds. Here a
/// session host publishes a list, it reaches the home's onion host through
/// the network, and the engine, which already holds it, accepts it there:
/// the onion host forwards it on. The session host is publish-only (it
/// publishes through fanout and forwards nothing), so this is the path all
/// of a home's own items take to the rest of the network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_onion_host_forwards_the_homes_own_items() {
    // The home's two hosts, one engine for both, which holds what it sent.
    let held: Arc<Mutex<HashSet<Vec<u8>>>> = Arc::default();
    let mut hosts = Vec::new();
    for session in [true, false] {
        let (mut cfg, addr) = memory_config();
        cfg.chain = Some(if session {
            let mut c = ChainConfig::new(TAG, p2p::ChainBudget::home_session());
            c.role = ChainRole::PublishOnly;
            c
        } else {
            ChainConfig::new(TAG, p2p::ChainBudget::home_onion())
        });
        cfg.kademlia = false;
        let (host, handle, mut events) = Host::new(cfg, AcceptAll).unwrap();
        let id = host.local_peer_id();
        host.spawn();
        let mut chain = events.take_chain().unwrap();
        let (h, pool) = (handle.clone(), held.clone());
        tokio::spawn(async move {
            while let Some(e) = chain.recv().await {
                if let Event::ChainMessage(m) = e {
                    // Already held or not, a valid item is Accept.
                    let _already = pool.lock().unwrap().contains(&m.data);
                    let _ = h.chain_verdict(m.id, Validation::Accept).await;
                }
            }
        });
        tokio::spawn(async move { while events.recv().await.is_some() {} });
        hosts.push((handle, id, addr));
    }
    let (session, onion) = (&hosts[0], &hosts[1]);
    // session - x - onion - y
    let (x, y) = (spawn_chain(|_| {}), spawn_chain(|_| {}));
    session.0.dial(x.dial_addr()).await.unwrap();
    onion.0.dial(x.dial_addr()).await.unwrap();
    y.handle.dial(onion.2.clone().with_p2p(onion.1).unwrap()).await.unwrap();
    // The session host, publish-only, is in no mesh: x meshes with the
    // onion host alone.
    chain_mesh(&x.handle, &[onion.1]).await;
    chain_mesh(&y.handle, &[onion.1]).await;
    let sx = &session.0;
    until("x carries the chain, seen from the session host", move || async move {
        sx.connected_peers().await.unwrap().len() == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let list = txs(ACCEPT, 42);
    held.lock().unwrap().insert(list.clone());
    session.0.publish_chain(ChainTopic::Tx, list.clone()).await.unwrap();
    eventually("the list at y, through the onion host", || y.got().iter().any(|m| m.data == list)).await;
    let m = y.got().into_iter().find(|m| m.data == list).unwrap();
    assert_eq!(m.from, onion.1);
}

/// A publish-only host (a home's session host).
fn spawn_session(tweak: impl FnOnce(&mut HostConfig)) -> ChainNode {
    spawn_chain(|c| {
        let mut chain = ChainConfig::new(TAG, p2p::ChainBudget::home_session());
        chain.role = ChainRole::PublishOnly;
        c.chain = Some(chain);
        tweak(c);
    })
}

/// When each of `peers` first got `data`, from `since`.
fn arrivals(peers: &[ChainNode], data: &[u8], since: std::time::Instant) -> Vec<Option<Duration>> {
    peers
        .iter()
        .map(|p| p.got().into_iter().find(|m| m.data == data).map(|m| m.received.saturating_duration_since(since)))
        .collect()
}

/// Wait until `node` sees `n` peers carrying the chain topics.
async fn chain_peers(node: &ChainNode, n: usize) {
    let h = &node.handle;
    until("the session host's chain peers", move || async move { h.connected_peers().await.unwrap().len() >= n }).await;
    // Their subscriptions come with their hello.
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// A publish-only host never forwards a chain message, nor hands one to its
/// engine: a raw peer pushes a list at it, and neither its engine nor its
/// other peer ever sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_host_never_forwards_a_chain_message() {
    let session = spawn_session(|_| {});
    let other = spawn_chain(|_| {});
    session.dial(&other).await;
    chain_peers(&session, 1).await;
    for t in ChainTopic::ALL {
        assert!(session.handle.chain_mesh_peers(t).await.unwrap().is_empty(), "{t}");
    }
    let tx = ChainTopics::new(&TAG).hash(ChainTopic::Tx).into_string();
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_session()).gossip_protocol();
    let list = txs(ACCEPT, 77);
    let script = vec![(Duration::ZERO, subscribe_rpc(&tx)), (Duration::from_millis(300), publish_rpc(&tx, &list))];
    let _raw = raw_gossip_listener(session.dial_addr(), session.id, &protocol, script, true);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(session.got().is_empty(), "the session host's engine got a chain message");
    assert!(other.got().is_empty(), "the session host forwarded a chain message");
}

/// A publish-only host publishes to at most 3 of its peers (gossipsub's
/// fanout) and offers the rest nothing: five raw peers subscribe to the
/// list topic, a list reaches three of them, and over the 20 heartbeats
/// after it, none of the five gets an IHAVE. (An IHAVE would bring an IWANT
/// from a peer outside the fanout, and a copy to it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_host_publishes_to_at_most_three_peers() {
    let session = spawn_session(|_| {});
    let tx = ChainTopics::new(&TAG).hash(ChainTopic::Tx).into_string();
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_session()).gossip_protocol();
    let script = vec![(Duration::ZERO, subscribe_rpc(&tx))];
    let peers: Vec<Heard> = (0..5)
        .map(|_| raw_gossip_listener(session.dial_addr(), session.id, &protocol, script.clone(), true).1)
        .collect();
    chain_peers(&session, 5).await;
    session.handle.publish_chain(ChainTopic::Tx, txs(ACCEPT, 1)).await.unwrap();
    let got = || peers.iter().filter(|h| !h.lock().unwrap().publishes.is_empty()).count();
    eventually("three peers", || got() >= 3).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let offered = peers.iter().filter(|h| !h.lock().unwrap().ihaves.is_empty()).count();
    println!("the list at {} of 5 peers, an IHAVE at {offered}", got());
    assert_eq!(got(), 3);
    assert_eq!(offered, 0, "the session host offered its list to {offered} peers");
}

/// With fewer than 3 peers up, a publish-only host publishes to those there
/// are, and its next publish goes to the third once it is up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_host_publishes_to_those_up_and_the_rest_next_time() {
    let session = spawn_session(|_| {});
    let peers: Vec<ChainNode> = (0..3).map(|_| spawn_chain(|_| {})).collect();
    session.dial(&peers[0]).await;
    session.dial(&peers[1]).await;
    chain_peers(&session, 2).await;
    let (first, second) = (txs(ACCEPT, 1), txs(ACCEPT, 2));
    let started = std::time::Instant::now();
    session.handle.publish_chain(ChainTopic::Tx, first.clone()).await.unwrap();
    eventually("the two peers up", || arrivals(&peers[..2], &first, started).iter().all(Option::is_some)).await;
    session.dial(&peers[2]).await;
    chain_peers(&session, 3).await;
    session.handle.publish_chain(ChainTopic::Tx, second.clone()).await.unwrap();
    eventually("all three", || arrivals(&peers, &second, started).iter().all(Option::is_some)).await;
    assert!(arrivals(&peers[2..], &first, started)[0].is_none(), "the first list is not sent again");
}

/// The session host's line at its share (6,250 B/s): under a flood of its
/// own full lists, the first reaches its first peer within 3 s and its 3
/// peers within 8 s; on an idle host, a vote-sized item reaches 3 peers
/// within a quarter of a second or so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_hosts_own_items_go_out_within_its_line() {
    let session = spawn_session(|_| {});
    let peers: Vec<ChainNode> = (0..3).map(|_| spawn_chain(|_| {})).collect();
    for p in &peers {
        session.dial(p).await;
    }
    chain_peers(&session, 3).await;
    // A vote-sized item, about 500 bytes, on an idle host.
    let small = encode_list(&[[&[ACCEPT, 0xFF][..], &[0x55; 480]].concat()]);
    let started = std::time::Instant::now();
    session.handle.publish_chain(ChainTopic::Tx, small.clone()).await.unwrap();
    eventually("the small item at 3 peers", || arrivals(&peers, &small, started).iter().all(Option::is_some)).await;
    let small_took = arrivals(&peers, &small, started).into_iter().flatten().max().unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    // Five full lists of its own at once.
    let lists: Vec<Vec<u8>> = (0..5u8).map(|n| encode_list(&[[&[ACCEPT, n][..], &[0x41; 16_000]].concat()])).collect();
    let started = std::time::Instant::now();
    for l in &lists {
        session.handle.publish_chain(ChainTopic::Tx, l.clone()).await.unwrap();
    }
    eventually("the first list at 3 peers", || arrivals(&peers, &lists[0], started).iter().all(Option::is_some)).await;
    let mut first: Vec<Duration> = arrivals(&peers, &lists[0], started).into_iter().flatten().collect();
    first.sort();
    println!("vote-sized item at 3 peers after {small_took:?}; the first full list at its peers after {first:?}");
    assert!(small_took < Duration::from_millis(300), "the vote-sized item took {small_took:?}");
    assert!(first[0] < Duration::from_secs(3), "the first list's first copy took {:?}", first[0]);
    assert!(first[2] < Duration::from_secs(8), "the first list's third copy took {:?}", first[2]);
}

/// Once nothing reads the chain's message queue, the host leaves the
/// chain's topics at its next maintenance (the first comes as it starts),
/// so its peers mesh with others instead of a host that takes no chain
/// message. Its daily mesh is as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_whose_chain_queue_is_gone_leaves_the_chain_topics() {
    let (mut cfg, addr) = memory_config();
    cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::home_onion()));
    cfg.kademlia = false;
    let (host, _handle, events) = Host::new(cfg, AcceptAll).unwrap();
    let id = host.local_peer_id();
    host.spawn();
    // The daily queues kept, the chain's dropped.
    let parts = events.into_parts();
    let a = spawn_chain(|_| {});
    let other = spawn_chain(|_| {});
    a.handle.dial(addr.with_p2p(id).unwrap()).await.unwrap();
    a.dial(&other).await;
    mesh_of(&a.handle, &[id]).await;
    chain_mesh(&a.handle, &[other.id]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for t in ChainTopic::ALL {
        assert!(!a.handle.chain_mesh_peers(t).await.unwrap().contains(&id), "{t}");
    }
    drop(parts);
}

/// The engine charges a peer whose accepted block its execution found
/// invalid: on the chain's score alone, as a Reject past its time, never
/// on the daily score. A host without the chain has no such call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_penalty_costs_the_chain_score_alone() {
    let (a, b) = (spawn_chain(|_| {}), spawn_chain(|_| {}));
    a.dial(&b).await;
    chain_mesh(&a.handle, &[b.id]).await;
    let (daily, chain) = scores(&a.handle, b.id).await;
    a.handle.chain_penalize(b.id).await.unwrap();
    assert_eq!(chain_stats(&a.handle, b.id).await.late_rejected, 1);
    let (daily_after, chain_after) = scores(&a.handle, b.id).await;
    assert!(chain_after < chain, "{chain_after} < {chain}");
    assert_eq!(daily_after, daily, "the daily score never moves for the chain");
    assert_eq!(stats(&a.handle, b.id).await.late_rejected, 0);
    let plain = spawn_node(AcceptAll, |_| {});
    assert!(matches!(plain.handle.chain_penalize(b.id).await, Err(HostError::NoChain)));
}

/// Every gossip copy a host sends passes its send hook, with its peer: a's
/// own block to b, and b's forward of it to c.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_gossip_copy_passes_the_send_hook() {
    let hooked = || {
        let budget = p2p::ChainBudget::new(256 << 20);
        let heard = Arc::new(Mutex::new(Vec::new()));
        let h = heard.clone();
        budget.set_on_send(move |peer, bytes| h.lock().unwrap().push((*peer, bytes)));
        (budget, heard)
    };
    let ((ab, a_heard), (bb, b_heard)) = (hooked(), hooked());
    let a = spawn_chain(|c| c.chain.as_mut().unwrap().budget = ab);
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = bb);
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&a.handle, &[b.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    let data = block(ACCEPT, 1, 16_000);
    a.handle.publish_chain(ChainTopic::Block, data.clone()).await.unwrap();
    until("c gets the block", || async { !c.got_class(ACCEPT).is_empty() }).await;
    let to = |heard: &Arc<Mutex<Vec<(PeerId, usize)>>>, peer: PeerId| {
        heard.lock().unwrap().iter().filter(|(p, _)| *p == peer).map(|(_, n)| n).sum::<usize>()
    };
    assert!(to(&a_heard, b.id) >= data.len(), "a's hook heard {:?}", a_heard.lock().unwrap());
    assert!(to(&b_heard, c.id) >= data.len(), "b's hook heard {:?}", b_heard.lock().unwrap());
}

/// At the onion host's least under the Tor ceiling, 2,500 B/s, lists give
/// way at that rate, not the configured 20,000: with a full list from a
/// every half second for 16 s, b forwards the first few at once (a full
/// list to a mesh of six may run ahead) and then about one in 6.4 s, the
/// rest delivered but not forwarded. A block published 8 s into the flood
/// reaches c within a second and one message's time at 2,500 B/s (6.6 s):
/// it waits for no queued list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_ceilings_least_lists_give_way_at_the_running_rate() {
    let budget = p2p::ChainBudget::home_onion();
    budget.set_ceiling(Some(p2p::chain::HOME_ONION_LEAST_BYTES_PER_SEC));
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = budget);
    let c = spawn_chain(|_| {});
    a.dial(&b).await;
    c.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    // a publishes: until a has b's subscriptions (b in a's chain mesh), a
    // publish fails with NoPeersSubscribedToTopic.
    chain_mesh(&a.handle, &[b.id]).await;
    const LISTS: u8 = 32;
    let h = a.handle.clone();
    let flood = tokio::spawn(async move {
        for n in 0..LISTS {
            let item = [&[ACCEPT, n][..], &[0x40; 16_000]].concat();
            h.publish_chain(ChainTopic::Tx, encode_list(&[item])).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    tokio::time::sleep(Duration::from_secs(8)).await;
    let started = std::time::Instant::now();
    a.handle.publish_chain(ChainTopic::Block, block(ACCEPT, 1, 16_000)).await.unwrap();
    until("c gets the block", || async { c.got().iter().any(|m| m.topic == ChainTopic::Block) }).await;
    let took = started.elapsed();
    flood.await.unwrap();
    let (hb, ida) = (&b.handle, a.id);
    until("b's accepts", move || async move { chain_stats(hb, ida).await.accepted == u64::from(LISTS) + 1 }).await;
    let forwarded = u64::from(LISTS) - chain_stats(hb, ida).await.late_accepted;
    println!("the block reached c in {took:?}; b forwarded {forwarded} of {LISTS} lists");
    assert!(took < Duration::from_secs(9), "the block took {took:?}");
    // At the running rate a full list's copies to the other mesh peer
    // take 6.6 s, past the 5 s a list may wait, so none is forwarded but
    // what the first second's room lets out. At the configured rate it
    // would be about 25, and with the old six-list minimum about 8.
    assert!(forwarded <= 1, "b forwarded {forwarded} of {LISTS} lists");
}

/// At the onion host's least under the Tor ceiling, 2,500 B/s, behind a
/// load of lists, forwarded blocks go one copy at a time, a message's time
/// (6.6 s) apart: the first within one owed message (6.8 s), and a copy that
/// would go past [`p2p::chain::BLOCK_FORWARD_WAIT`] is dropped and counted,
/// never sent late. Here a sends three blocks through b to c and d, six
/// copies, about 40 s of b's budget: about two of them reach their peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_ceilings_least_a_forwarded_block_is_sent_by_its_deadline_or_not_at_all() {
    let budget = p2p::ChainBudget::home_onion();
    budget.set_ceiling(Some(p2p::chain::HOME_ONION_LEAST_BYTES_PER_SEC));
    let a = spawn_chain(|_| {});
    let b = spawn_chain(|c| c.chain.as_mut().unwrap().budget = budget);
    let (c, d) = (spawn_chain(|_| {}), spawn_chain(|_| {}));
    a.dial(&b).await;
    c.dial(&b).await;
    d.dial(&b).await;
    chain_mesh(&b.handle, &[a.id, c.id, d.id]).await;
    chain_mesh(&c.handle, &[b.id]).await;
    chain_mesh(&d.handle, &[b.id]).await;
    // a publishes: until a has b's subscriptions (b in a's chain mesh), a
    // publish fails with NoPeersSubscribedToTopic.
    chain_mesh(&a.handle, &[b.id]).await;
    // a's full lists, one every half second, from now to the end.
    let (ha, on) = (a.handle.clone(), Arc::new(std::sync::atomic::AtomicBool::new(true)));
    let feeding = {
        let on = on.clone();
        tokio::spawn(async move {
            let mut n = 0u8;
            while on.load(std::sync::atomic::Ordering::Relaxed) {
                n = n.wrapping_add(1);
                let list = encode_list(&[[&[ACCEPT, n][..], &[0x43; 16_000]].concat()]);
                let _ = ha.publish_chain(ChainTopic::Tx, list).await;
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
    };
    tokio::time::sleep(Duration::from_secs(6)).await;
    let blocks: Vec<Vec<u8>> = (0..3u8).map(|n| block(ACCEPT, 0xC0 + n, 16_384)).collect();
    let started = std::time::Instant::now();
    for blk in &blocks {
        a.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
    }
    // Every copy is out or dropped well within 17 s and a copy's time.
    tokio::time::sleep(p2p::chain::BLOCK_FORWARD_WAIT + Duration::from_secs(9)).await;
    on.store(false, std::sync::atomic::Ordering::Relaxed);
    feeding.await.unwrap();
    let mut arrivals = Vec::new();
    for node in [&c, &d] {
        for blk in &blocks {
            if let Some(m) = node.got().into_iter().find(|m| m.data == *blk) {
                arrivals.push(m.received.saturating_duration_since(started));
            }
        }
    }
    let unsent = chain_stats(&b.handle, c.id).await.unsent + chain_stats(&b.handle, d.id).await.unsent;
    println!("copies reached c and d at {arrivals:?}; {unsent} counted unsent");
    let first = arrivals.iter().min().copied().expect("no copy reached c or d");
    assert!(first < Duration::from_millis(6_800 + 1_000), "the first copy took {first:?}");
    for at in &arrivals {
        assert!(*at < p2p::chain::BLOCK_FORWARD_WAIT + Duration::from_secs(1), "a copy went late: {arrivals:?}");
    }
    assert!(arrivals.len() < 6, "every copy went: {arrivals:?}");
    assert!(unsent >= 1, "no copy past its deadline was counted");
}

/// An attestation of `len` bytes (211, or 495 with the day's item) of
/// class `class`, made distinct by `n`: version 1, then the class, and
/// hasItem as its length says.
fn attestation(class: u8, n: u8, len: usize) -> Vec<u8> {
    let mut a = vec![n; len];
    a[0] = p2p::chain::ATTEST_VERSION;
    a[1] = class;
    if len >= p2p::chain::ATTEST_BYTES {
        a[p2p::chain::ATTEST_BYTES - 1] = u8::from(len > p2p::chain::ATTEST_BYTES);
    }
    a
}

/// Wait until `handle`'s chain mesh on `topic` holds `peers`.
async fn topic_mesh(handle: &HostHandle, topic: ChainTopic, peers: &[PeerId]) {
    until(&format!("the {topic} mesh"), move || async move {
        let mesh = handle.chain_mesh_peers(topic).await.unwrap();
        peers.iter().all(|p| mesh.contains(p))
    })
    .await;
}

/// Chain-tdh-attest's rollout: a node of the release before it (rc.24)
/// never joins the topic. A host whose only chain peer is such a node has
/// no peer to publish its attestation to, keeps the peer, and the two
/// carry blocks as before. Once a peer of this release is up, attestations
/// reach it, both forms, and never the older node, which stays in the
/// block mesh, uncharged, with a chain score no lower than zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_without_the_attestation_topic_keeps_its_place() {
    let a = spawn_chain(|_| {});
    let old = spawn_chain(|c| c.chain.as_mut().unwrap().carries_attests = false);
    old.dial(&a).await;
    topic_mesh(&a.handle, ChainTopic::Block, &[old.id]).await;
    topic_mesh(&old.handle, ChainTopic::Block, &[a.id]).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for h in [&a.handle, &old.handle] {
        assert!(h.chain_mesh_peers(ChainTopic::TdhAttest).await.unwrap().is_empty());
    }
    let r = a.handle.publish_chain(ChainTopic::TdhAttest, attestation(ACCEPT, 1, 211)).await;
    assert!(r.unwrap_err().is_publish_without_peers());

    let b = spawn_chain(|_| {});
    b.dial(&a).await;
    topic_mesh(&a.handle, ChainTopic::TdhAttest, &[b.id]).await;
    topic_mesh(&b.handle, ChainTopic::TdhAttest, &[a.id]).await;
    let sent = [attestation(ACCEPT, 2, 211), attestation(ACCEPT, 3, 495)];
    for s in &sent {
        a.handle.publish_chain(ChainTopic::TdhAttest, s.clone()).await.unwrap();
    }
    eventually("b's engine has both", || b.got().iter().filter(|m| m.topic == ChainTopic::TdhAttest).count() == 2)
        .await;
    for m in b.got().iter().filter(|m| m.topic == ChainTopic::TdhAttest) {
        assert!(m.from == a.id && sent.contains(&m.data));
    }
    let (h, from) = (&b.handle, a.id);
    until("their verdicts", move || async move { chain_stats(h, from).await.accepted == 2 }).await;

    // Blocks still go to the older node.
    let blk = block(ACCEPT, 4, 100);
    a.handle.publish_chain(ChainTopic::Block, blk.clone()).await.unwrap();
    eventually("the older node's block", || old.got().iter().any(|m| m.data == blk)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(old.got().iter().all(|m| m.topic != ChainTopic::TdhAttest), "an attestation reached the older node");
    assert!(!a.handle.chain_mesh_peers(ChainTopic::TdhAttest).await.unwrap().contains(&old.id));
    assert!(a.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap().contains(&old.id));
    assert!(a.handle.connected_peers().await.unwrap().contains(&old.id));
    for (h, peer) in [(&a.handle, old.id), (&old.handle, a.id)] {
        let (_, chain) = scores(h, peer).await;
        assert!(chain >= 0.0, "a chain score of {chain}");
        let s = chain_stats(h, peer).await;
        assert_eq!((s.rejected, s.rate_limited, s.late_rejected), (0, 0, 0), "{s:?}");
    }
}

/// Chain-tdh-attest's gate: an attestation of another length, or of
/// another version, is rejected before the engine and costs its relayer a
/// reject; one of 211 or 495 bytes of version 1 goes to the engine. A host
/// refuses to publish a malformed one of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_malformed_attestation_is_rejected_before_the_engine() {
    let ours = spawn_chain(|_| {});
    let topic = ChainTopics::new(&TAG).hash(ChainTopic::TdhAttest);
    let protocol = ChainConfig::new(TAG, p2p::ChainBudget::home_onion()).gossip_protocol();
    let mut version_0 = attestation(ACCEPT, 2, 211);
    version_0[0] = 0;
    let good = [attestation(ACCEPT, 3, 211), attestation(ACCEPT, 4, 495)];
    let mut rpcs = Vec::new();
    for data in [&attestation(ACCEPT, 1, 210), &version_0, &good[0], &good[1]] {
        rpcs.extend(publish_rpc(topic.as_str(), data));
    }
    let attacker = raw_gossip_attacker(ours.dial_addr(), ours.id, &protocol, 0, rpcs);
    let h = &ours.handle;
    until("the verdicts", move || async move {
        let s = chain_stats(h, attacker).await;
        s.rejected == 2 && s.accepted == 2
    })
    .await;
    let got = ours.got();
    assert!(got.iter().all(|m| m.topic == ChainTopic::TdhAttest && m.from == attacker));
    assert_eq!(got.into_iter().map(|m| m.data).collect::<Vec<_>>(), good);
    for bad in [vec![1u8; 100], attestation(ACCEPT, 5, 212), version_0] {
        let r = ours.handle.publish_chain(ChainTopic::TdhAttest, bad).await;
        assert!(matches!(r, Err(HostError::Malformed(_))), "{r:?}");
    }
}

/// An attestation the relay's engine judges 22 s after it came, as a relay
/// busy with its own TDH compute at the round's start does (10-16 s on our
/// sentries), is still in time (`ATTEST_VERDICT_TIME`, 25 s) and still in
/// gossipsub's message cache (30 s), and goes on to the node behind the
/// relay. With the 1 s of rc.26 that verdict came too late: the relay kept
/// the attestation to itself and no proposer behind it ever had it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attestation_judged_22_s_late_still_reaches_the_next_node() {
    let relay = spawn_chain_judging(false, |_| {});
    let (home, validator) = (spawn_chain(|_| {}), spawn_chain(|_| {}));
    home.dial(&relay).await;
    validator.dial(&relay).await;
    topic_mesh(&relay.handle, ChainTopic::TdhAttest, &[home.id, validator.id]).await;
    topic_mesh(&home.handle, ChainTopic::TdhAttest, &[relay.id]).await;
    let sent = attestation(ACCEPT, 0x31, 211);
    home.handle.publish_chain(ChainTopic::TdhAttest, sent.clone()).await.unwrap();
    eventually("the relay's engine has it", || relay.got().iter().any(|m| m.data == sent)).await;
    let m = relay.got().into_iter().find(|m| m.data == sent).expect("the attestation");
    tokio::time::sleep(Duration::from_secs(22)).await;
    let in_time = relay.handle.chain_verdict(m.id, Validation::Accept).await.unwrap();
    assert!(in_time, "a verdict 22 s after the attestation came was too late");
    eventually("the validator's engine has it", || validator.got().iter().any(|m| m.data == sent)).await;
    let s = chain_stats(&relay.handle, home.id).await;
    assert_eq!((s.expired, s.late_accepted), (0, 0), "{s:?}");
}

/// The round's start under the forward cap: 250 attestations from ten
/// homes reach a relay together, and its engine judges them 25 every
/// 100 ms, as the attester checks about 30 signatures a pass. Every one
/// goes on to the node behind the relay, which forwards up to 240
/// attestations at once and 80 a second after
/// (`MAX_FORWARDED_ATTESTS_BURST`, `MAX_FORWARDED_ATTESTS_PER_SEC`). With
/// rc.26's 80 at once, about 100 of them were delivered to the relay and
/// never forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_burst_of_attestations_at_a_rounds_start_goes_on_whole() {
    const HOMES: usize = 10;
    const EACH: usize = 25;
    let relay = spawn_chain_judging(false, |_| {});
    let validator = spawn_chain(|_| {});
    validator.dial(&relay).await;
    let homes: Vec<ChainNode> = (0..HOMES).map(|_| spawn_chain(|_| {})).collect();
    for h in &homes {
        h.dial(&relay).await;
    }
    topic_mesh(&relay.handle, ChainTopic::TdhAttest, &[validator.id]).await;
    for h in &homes {
        topic_mesh(&h.handle, ChainTopic::TdhAttest, &[relay.id]).await;
    }
    // Each home's attestations, every one of them distinct.
    let mut sent = Vec::new();
    for (i, h) in homes.iter().enumerate() {
        for j in 0..EACH {
            let mut a = attestation(ACCEPT, j as u8, 211);
            a[2] = i as u8;
            h.handle.publish_chain(ChainTopic::TdhAttest, a.clone()).await.unwrap();
            sent.push(a);
        }
    }
    let all = HOMES * EACH;
    let attests = |node: &ChainNode| -> Vec<ChainMessage> {
        node.got().into_iter().filter(|m| m.topic == ChainTopic::TdhAttest).collect()
    };
    eventually("the relay's engine has them all", || attests(&relay).len() == all).await;
    for batch in attests(&relay).chunks(25) {
        for m in batch {
            let in_time = relay.handle.chain_verdict(m.id.clone(), Validation::Accept).await.unwrap();
            assert!(in_time, "a verdict within a second came too late");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    eventually("the validator's engine has them all", || attests(&validator).len() == all).await;
    let got: HashSet<Vec<u8>> = attests(&validator).into_iter().map(|m| m.data).collect();
    assert!(sent.iter().all(|a| got.contains(a)), "the validator has other attestations than the homes sent");
}

/// One hop on: the node behind the relay is busy too (its own TDH compute)
/// and holds its verdicts 3 s, while the relay's 250 forwarded
/// attestations come in. The relay is new to chain-tdh-attest there, as
/// relays are at a round's start (attestations come once a day), but it has
/// carried 16 accepted blocks: proven on a chain topic, it gets a proven
/// peer's attestation window (256), and every attestation waits for the
/// node's verdict. With the window of a peer proven on nothing (32), the
/// rest were refused and never sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_behind_a_relay_takes_the_rounds_burst_while_it_is_busy() {
    const HOMES: usize = 10;
    const EACH: usize = 25;
    let relay = spawn_chain_judging(false, |_| {});
    let validator = spawn_chain_judging(false, |_| {});
    validator.dial(&relay).await;
    let homes: Vec<ChainNode> = (0..HOMES).map(|_| spawn_chain(|_| {})).collect();
    for h in &homes {
        h.dial(&relay).await;
    }
    topic_mesh(&relay.handle, ChainTopic::TdhAttest, &[validator.id]).await;
    topic_mesh(&relay.handle, ChainTopic::Block, &[validator.id]).await;
    for h in &homes {
        topic_mesh(&h.handle, ChainTopic::TdhAttest, &[relay.id]).await;
    }
    // The relay's blocks, as a relay carries all day: 16 accepted prove it
    // on chain-block at the validator.
    let of = |node: &ChainNode, topic: ChainTopic| -> Vec<ChainMessage> {
        node.got().into_iter().filter(|m| m.topic == topic).collect()
    };
    // One at a time: an unproven key has two blocks waiting at most.
    for n in 0..16u8 {
        let b = block(ACCEPT, n, 100);
        relay.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
        eventually("the validator has the relay's block", || validator.got().iter().any(|m| m.data == b)).await;
        let m = validator.got().into_iter().find(|m| m.data == b).expect("the block");
        assert!(validator.handle.chain_verdict(m.id, Validation::Accept).await.unwrap());
    }
    // The round's attestations, through the relay, judged there 25 every
    // 100 ms.
    for (i, h) in homes.iter().enumerate() {
        for j in 0..EACH {
            let mut a = attestation(ACCEPT, j as u8, 211);
            a[2] = i as u8;
            h.handle.publish_chain(ChainTopic::TdhAttest, a).await.unwrap();
        }
    }
    let all = HOMES * EACH;
    eventually("the relay's engine has them all", || of(&relay, ChainTopic::TdhAttest).len() == all).await;
    for batch in of(&relay, ChainTopic::TdhAttest).chunks(25) {
        for m in batch {
            assert!(relay.handle.chain_verdict(m.id.clone(), Validation::Accept).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // The validator judges nothing for 3 s: every attestation waits.
    eventually("all of them wait at the validator", || of(&validator, ChainTopic::TdhAttest).len() == all).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    for m in of(&validator, ChainTopic::TdhAttest) {
        let in_time = validator.handle.chain_verdict(m.id, Validation::Accept).await.unwrap();
        assert!(in_time, "an attestation's verdict 3 s late came too late at the validator");
    }
    let s = chain_stats(&validator.handle, relay.id).await;
    assert_eq!((s.rate_limited, s.dropped, s.expired), (0, 0, 0), "{s:?}");
}
