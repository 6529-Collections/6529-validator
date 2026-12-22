//! P53 8.7's racks on the chain's gossip (`HostHandle::set_racks`): the
//! release's relays that subscribe to chain-block are racks, and racks are
//! each other's direct peers on chain-block.
//! - A block from a peer that is no rack reaches every other rack in one
//!   hop, ahead of the rack's other copies of it; a block from a rack goes
//!   to no other rack. The racks send at most m (k - 1) copies among
//!   themselves for m first-hop racks of k.
//! - On a block's first copy a rack sends an IDONTWANT to every other rack,
//!   but the one it came from, and sends no copy to a rack that sent it one.
//! - Racks are not in each other's mesh. A node's own block keeps its place
//!   ahead of the rack copies.
//! - A listed peer is a rack once it subscribes to chain-block, with an
//!   event; one that doesn't is none.
//! - A rack holds up to 256 outbound connections, not 32. A rack on the
//!   list that is down takes one dial at a time, again after a backoff, and
//!   rack dials leave room for the host's other dials.
//! - The chain's gossip speaks `chain-gossip/1.2` and announces no other
//!   gossip protocol ID (P61 3.5).
//!
//! In-memory transport.

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use p2p::chain::{ChainMessage, ChainRole, ChainTopics, RACK_DIALS_PENDING, RACK_OUTBOUND_CONNECTIONS};
use p2p::transport::{MemoryLink, MemoryUplink};
use p2p::{
    AcceptAll, ChainBudget, ChainConfig, ChainTag, ChainTopic, Event, Host, HostConfig, HostHandle, MessageId,
    Multiaddr, PeerId, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
/// A full block: rule version 1's `blockMaxBytes`.
const BLOCK: usize = 16_384;

/// A block of `BLOCK` bytes, made distinct by `n`.
fn block(n: u8) -> Vec<u8> {
    vec![n; BLOCK]
}

fn topics() -> ChainTopics {
    ChainTopics::new(&TAG)
}

fn block_id(data: &[u8]) -> MessageId {
    topics().message_id(ChainTopic::Block, data)
}

/// A host carrying the chain, whose engine accepts every message (holding
/// the verdict on IDs the test names until it releases them), and which
/// notes the racks it is told of and when each message reached it.
struct Node {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    got: Arc<Mutex<Vec<(ChainMessage, Instant)>>>,
    racks: Arc<Mutex<Vec<PeerId>>>,
    /// Every byte it writes, all its connections together.
    uplink: MemoryUplink,
    hold: Arc<Mutex<HashSet<MessageId>>>,
    /// Each failed dial's peer, as the host told it.
    dials_failed: Arc<Mutex<Vec<Option<PeerId>>>>,
}

impl Node {
    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    async fn dial(&self, other: &Node) {
        self.handle.dial(other.dial_addr()).await.unwrap();
    }

    /// When the block `data` first reached it, and from whom.
    fn got_block(&self, data: &[u8]) -> Option<(PeerId, Instant)> {
        let id = block_id(data);
        self.got.lock().unwrap().iter().find(|(m, _)| m.id == id).map(|(m, at)| (m.from, *at))
    }

    fn told_racks(&self) -> Vec<PeerId> {
        self.racks.lock().unwrap().clone()
    }
}

/// A host on `budget` in `role`, its chain verdicts due within 10 s so a
/// held one still counts.
fn spawn(budget: ChainBudget, role: ChainRole) -> Node {
    spawn_as(budget, role, true)
}

/// A home's host: it sends no chain-tx list back to a peer that dialed it
/// (P61 3.5; node-net's `chain::config_for`).
fn spawn_home(budget: ChainBudget, role: ChainRole) -> Node {
    spawn_as(budget, role, false)
}

/// [`spawn`], with P61 3.5's copy back on or off.
fn spawn_as(budget: ChainBudget, role: ChainRole, forward_to_dialers: bool) -> Node {
    let (mut cfg, addr) = memory_config();
    let mut chain = ChainConfig::new(TAG, budget);
    chain.role = role;
    chain.forward_to_dialers = forward_to_dialers;
    chain.block_verdict_time = Duration::from_secs(10);
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    // Fast enough never to hold a send back; it counts what is written.
    let uplink = MemoryUplink::new(1 << 30);
    cfg.memory_uplink = Some(uplink.clone());
    spawn_with(cfg, addr, uplink)
}

fn spawn_with(cfg: HostConfig, addr: Multiaddr, uplink: MemoryUplink) -> Node {
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let got = Arc::new(Mutex::new(Vec::new()));
    let hold: Arc<Mutex<HashSet<MessageId>>> = Arc::default();
    let mut chain = events.take_chain().expect("a chain");
    let (h, g, held) = (handle.clone(), got.clone(), hold.clone());
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            let Event::ChainMessage(m) = e else { continue };
            g.lock().unwrap().push((m.clone(), Instant::now()));
            if !held.lock().unwrap().contains(&m.id) {
                let _ = h.chain_verdict(m.id, Validation::Accept).await;
            }
        }
    });
    let racks = Arc::new(Mutex::new(Vec::new()));
    let dials_failed = Arc::new(Mutex::new(Vec::new()));
    let (r, d) = (racks.clone(), dials_failed.clone());
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            match e {
                Event::Rack(p) => r.lock().unwrap().push(p),
                Event::DialFailed { peer, .. } => d.lock().unwrap().push(peer),
                _ => {}
            }
        }
    });
    Node { handle, id, addr, got, racks, uplink, hold, dials_failed }
}

fn rack() -> Node {
    spawn(ChainBudget::rack(), ChainRole::Forwarding)
}

/// A rack whose every write takes `leg` one way, with the racks' direct
/// peering on or off (`ChainConfig::rack_direct_peering`).
fn slow_rack(leg: Duration, direct: bool) -> Node {
    let (mut cfg, addr) = memory_config();
    let mut chain = ChainConfig::new(TAG, ChainBudget::rack());
    chain.block_verdict_time = Duration::from_secs(10);
    chain.rack_direct_peering = direct;
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    let uplink = MemoryUplink::new(1 << 30);
    cfg.memory_uplink = Some(uplink.clone());
    cfg.memory_link = Some(MemoryLink::new(|_, _| Duration::ZERO, move |_, _| leg, None));
    spawn_with(cfg, addr, uplink)
}

/// The relay list of `nodes`, and of `others` (peers that listen nowhere:
/// they dial in).
fn list(nodes: &[&Node], others: &[PeerId]) -> Vec<Multiaddr> {
    let mut l: Vec<Multiaddr> = nodes.iter().map(|n| n.dial_addr()).collect();
    l.extend(others.iter().map(|p| "/memory/1".parse::<Multiaddr>().unwrap().with_p2p(*p).unwrap()));
    l
}

/// Waits until each of `nodes` counts every other as a rack.
async fn racks_up(nodes: &[&Node]) {
    for n in nodes {
        for o in nodes {
            if n.id == o.id {
                continue;
            }
            let (h, p) = (n.handle.clone(), o.id);
            until_async("racks up", move || {
                let h = h.clone();
                async move { h.is_rack(p).await.unwrap() }
            })
            .await;
        }
    }
}

/// Wait until `cond` holds, asking every 50 ms, for at most 30 s.
async fn until_async<F: std::future::Future<Output = bool>>(what: &str, mut cond: impl FnMut() -> F) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !cond().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until `node`'s chain-block mesh holds every one of `peers`.
async fn in_block_mesh(node: &Node, peers: &[PeerId]) {
    let (h, want) = (node.handle.clone(), peers.to_vec());
    until_async("the block mesh", move || {
        let (h, want) = (h.clone(), want.clone());
        async move {
            let mesh = h.chain_mesh_peers(ChainTopic::Block).await.unwrap();
            want.iter().all(|p| mesh.contains(p))
        }
    })
    .await;
}

/// The block copies the racks wrote among themselves: their bytes written
/// since `before`, in whole blocks (the control messages around them are a
/// few hundred bytes).
fn copies_written(racks: &[&Node], before: &[u64]) -> u64 {
    let bytes: u64 = racks.iter().zip(before).map(|(r, b)| r.uplink.written() - b).sum();
    bytes / BLOCK as u64
}

/// P53 8.7: a block from a peer that is no rack reaches every other rack in
/// one hop: the first rack sends it to each of them directly, and they send
/// it to no rack again. Racks are each other's direct peers, never in each
/// other's chain-block mesh. With one first-hop rack of five, the racks
/// write four copies among them, m (k - 1). No P53 vector: the case is
/// written from 8.7's text.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_block_from_a_peer_that_is_no_rack_reaches_every_other_rack_in_one_hop() {
    let racks: Vec<Node> = (0..5).map(|_| rack()).collect();
    let all: Vec<&Node> = racks.iter().collect();
    let relays = list(&all, &[]);
    for r in &racks {
        r.handle.set_racks(relays.clone()).await.unwrap();
    }
    racks_up(&all).await;
    // The proposer, no rack, reaches the first rack only.
    let proposer = spawn(ChainBudget::rack(), ChainRole::Forwarding);
    proposer.handle.set_racks(relays.clone()).await.unwrap();
    proposer.dial(&racks[0]).await;
    in_block_mesh(&proposer, &[racks[0].id]).await;
    let before: Vec<u64> = racks.iter().map(|r| r.uplink.written()).collect();

    let b = block(1);
    proposer.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    for r in &racks[1..] {
        let id = r.id;
        eventually("the block at every rack", || r.got_block(&b).is_some()).await;
        assert_eq!(r.got_block(&b).unwrap().0, racks[0].id, "{id} got it from another than the first rack");
    }
    assert_eq!(racks[0].got_block(&b).unwrap().0, proposer.id);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(copies_written(&all, &before), 4, "m (k - 1) = 4 copies among the racks");
    // No rack in another's mesh.
    let ids: HashSet<PeerId> = racks.iter().map(|r| r.id).collect();
    for r in &racks {
        let mesh = r.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap();
        assert!(mesh.iter().all(|p| !ids.contains(p)), "a rack in a rack's block mesh: {mesh:?}");
    }
}

/// P53 8.7: when the proposer reaches m racks at once, each may forward the
/// block to the k - 1 others before their IDONTWANTs arrive, and no rack
/// forwards one it got from a rack: the racks write at most m (k - 1)
/// copies among themselves. Here m = 3 of k = 6, at most 15.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_m_first_hop_racks_send_at_most_m_times_k_minus_1_copies() {
    let racks: Vec<Node> = (0..6).map(|_| rack()).collect();
    let all: Vec<&Node> = racks.iter().collect();
    let relays = list(&all, &[]);
    for r in &racks {
        r.handle.set_racks(relays.clone()).await.unwrap();
    }
    racks_up(&all).await;
    let proposer = spawn(ChainBudget::rack(), ChainRole::Forwarding);
    proposer.handle.set_racks(relays.clone()).await.unwrap();
    for r in &racks[..3] {
        proposer.dial(r).await;
    }
    in_block_mesh(&proposer, &[racks[0].id, racks[1].id, racks[2].id]).await;
    for round in 0..5u8 {
        let before: Vec<u64> = racks.iter().map(|r| r.uplink.written()).collect();
        let b = block(10 + round);
        proposer.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
        for r in &racks {
            eventually("the block at every rack", || r.got_block(&b).is_some()).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let copies = copies_written(&all, &before);
        println!("round {round}: {copies} copies among the racks");
        assert!((3..=15).contains(&copies), "{copies} copies: at least one to each later rack, at most 15");
    }
}

/// P53 8.7: a rack sends no copy to the rack it got a block from, nor to
/// one that sent it an IDONTWANT for the block, and a block from a rack
/// goes to no other rack. On a block's first copy it sends an IDONTWANT to
/// every other rack, but the one it came from and those that sent one for
/// it. The other racks here are raw peers on the chain's gossip protocol
/// that note what they get:
/// - x1 publishes block a: no rack gets a copy, x2 and x3 its IDONTWANT;
/// - the proposer publishes b, and x2 says it has b while the rack's
///   verdict waits: x1 and x3 get b, x2 doesn't;
/// - x3 says it has c before c reaches the rack: x1 and x2 get c and its
///   IDONTWANT, x3 neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_rack_sends_no_copy_to_its_source_or_to_a_rack_that_said_it_has_the_block() {
    let r0 = rack();
    let protocol = ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol();
    let topic = topics().hash(ChainTopic::Block).into_string();
    let (a, b, c) = (block(1), block(2), block(3));
    let raw_id = |d: &[u8]| -> [u8; 20] { block_id(d).0.as_slice().try_into().unwrap() };
    let sub = subscribe_rpc(&topic);
    let script = |at: u64, rpc: Vec<u8>| vec![(Duration::ZERO, sub.clone()), (Duration::from_millis(at), rpc)];
    let x1 = raw_gossip_listener(r0.dial_addr(), r0.id, &protocol, script(1500, publish_rpc(&topic, &a)), true);
    let x2 = raw_gossip_listener(r0.dial_addr(), r0.id, &protocol, script(4000, idontwant_rpc(&[raw_id(&b)])), true);
    let x3 = raw_gossip_listener(r0.dial_addr(), r0.id, &protocol, script(6000, idontwant_rpc(&[raw_id(&c)])), true);
    let others = [x1.0, x2.0, x3.0];
    r0.handle.set_racks(list(&[&r0], &others)).await.unwrap();
    // The proposer, no rack.
    let proposer = rack();
    proposer.handle.set_racks(list(&[&r0], &others)).await.unwrap();
    proposer.dial(&r0).await;
    in_block_mesh(&proposer, &[r0.id]).await;
    for x in others {
        let h = r0.handle.clone();
        until_async("the raw racks are racks", move || {
            let h = h.clone();
            async move { h.is_rack(x).await.unwrap() }
        })
        .await;
    }
    let written = |x: &common::Heard| x.lock().unwrap().written.len();
    // a, from x1.
    eventually("block a at the rack", || r0.got_block(&a).is_some()).await;
    // b: its verdict waits until x2's IDONTWANT is in.
    r0.hold.lock().unwrap().insert(block_id(&b));
    proposer.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    eventually("block b at the rack", || r0.got_block(&b).is_some()).await;
    eventually("x2's IDONTWANT", || written(&x2.1) == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    r0.handle.chain_verdict(block_id(&b), Validation::Accept).await.unwrap();
    // c: after x3's IDONTWANT, within the 3 s gossipsub keeps it.
    eventually("x3's IDONTWANT", || written(&x3.1) == 2).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    proposer.handle.publish_chain(ChainTopic::Block, c.clone()).await.unwrap();
    eventually("block c at the rack", || r0.got_block(&c).is_some()).await;
    tokio::time::sleep(Duration::from_secs(1)).await;

    let published = |x: &common::Heard, d: &[u8]| x.lock().unwrap().published.iter().any(|p| p == d);
    let told = |x: &common::Heard, d: &[u8]| x.lock().unwrap().idontwants.contains(&raw_id(d).to_vec());
    let (x1, x2, x3) = (&x1.1, &x2.1, &x3.1);
    for x in [x1, x2, x3] {
        assert!(!published(x, &a), "a rack got a copy of a block from a rack");
    }
    assert!(!told(x1, &a), "an IDONTWANT to the rack the block came from");
    assert!(told(x2, &a) && told(x3, &a), "no IDONTWANT for a");
    assert!(published(x1, &b) && published(x3, &b), "b missing at a rack");
    assert!(!published(x2, &b), "a copy to a rack that sent an IDONTWANT for it");
    assert!(published(x1, &c) && published(x2, &c), "c missing at a rack");
    assert!(told(x1, &c) && told(x2, &c), "no IDONTWANT for c");
    assert!(!published(x3, &c), "a copy to a rack that sent an IDONTWANT for it before the block came");
    assert!(!told(x3, &c), "an IDONTWANT to a rack that sent one for the block");
    // A rack's blocks reach the other racks directly: no IHAVE for them.
    for x in [x1, x2, x3] {
        assert!(x.lock().unwrap().ihaves.is_empty(), "an IHAVE to a rack");
    }
}

/// P53 8.7: racks are each other's direct peers on chain-block, never in
/// each other's mesh: racks that meshed before the list came leave each
/// other's mesh at the next heartbeat, and stay out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_racks_meshed_before_the_list_leave_each_others_mesh() {
    let (r1, r2) = (rack(), rack());
    r1.dial(&r2).await;
    in_block_mesh(&r1, &[r2.id]).await;
    in_block_mesh(&r2, &[r1.id]).await;
    let relays = list(&[&r1, &r2], &[]);
    r1.handle.set_racks(relays.clone()).await.unwrap();
    r2.handle.set_racks(relays).await.unwrap();
    for (n, other) in [(&r1, r2.id), (&r2, r1.id)] {
        let h = n.handle.clone();
        until_async("a rack out of the block mesh", move || {
            let h = h.clone();
            async move { !h.chain_mesh_peers(ChainTopic::Block).await.unwrap().contains(&other) }
        })
        .await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    for (n, other) in [(&r1, r2.id), (&r2, r1.id)] {
        assert!(!n.handle.chain_mesh_peers(ChainTopic::Block).await.unwrap().contains(&other));
        assert!(n.handle.is_rack(other).await.unwrap());
    }
}

/// P53 8.7: at its heartbeat a rack announces a block (IHAVE) to every
/// other peer on the chain's gossip, not to gossipsub's sample (the larger
/// of 6 and a quarter of the peers outside the mesh). Thirty raw peers
/// subscribe to chain-block and graft nothing: the rack's mesh takes 6 of
/// them, and each of the other 24 hears an IHAVE for the block within its
/// three gossip heartbeats (`history_gossip`). With the sample, about 6 of
/// them hear one at each heartbeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_rack_announces_a_block_to_every_other_peer_not_a_sample() {
    let r0 = rack();
    r0.handle.set_racks(list(&[&r0], &[])).await.unwrap();
    let protocol = ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol();
    let topic = topics().hash(ChainTopic::Block).into_string();
    let peers: Vec<(PeerId, common::Heard)> = (0..30)
        .map(|_| {
            raw_gossip_listener(r0.dial_addr(), r0.id, &protocol, vec![(Duration::ZERO, subscribe_rpc(&topic))], true)
        })
        .collect();
    let proposer = rack();
    proposer.dial(&r0).await;
    in_block_mesh(&proposer, &[r0.id]).await;
    // The rack's mesh fills from the raw peers.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let b = block(1);
    proposer.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
    eventually("the block at the rack", || r0.got_block(&b).is_some()).await;
    // Past three heartbeats (100 ms each here), with room for the host's
    // sweep, which polls the swarm.
    tokio::time::sleep(Duration::from_secs(3)).await;
    let (mut pushed, mut announced) = (0, 0);
    for (_, heard) in &peers {
        let h = heard.lock().unwrap();
        if h.published.contains(&b) {
            pushed += 1;
        } else if !h.ihaves.is_empty() {
            announced += 1;
        }
    }
    println!("{pushed} raw peers got the block pushed, {announced} an IHAVE");
    assert_eq!(pushed + announced, peers.len(), "{pushed} pushed, {announced} announced");
}

/// P53 8.7: a rack's copies of a block from a peer that is no rack go to the
/// other racks ahead of its mesh copies, and the rack's own block keeps its
/// place ahead of both. On a slow budget (40,000 B/s, about 0.4 s a copy),
/// with four other racks and four mesh peers: the forwarded block's first
/// copy goes to whichever connection asks first, as with any send on an
/// idle budget; of the rest, the racks' go before the mesh peers'. The
/// rack's own block, published as that first copy goes, reaches every peer
/// ahead of the forwarded block's later copies.
///
/// The order between connections is the budget's polled priority: a send
/// that must wait holds those behind it back only until its wait plus
/// `WAIT_SLACK` (50 ms, chain/budget.rs). When a loaded runner fires that
/// send's timer later still, one copy behind it may go first. So the test
/// allows one such slip in each check: after the first copy, at most one
/// mesh copy before the last rack copy, and the own block's last arrival
/// before the forwarded block's third, not its second. A budget that put
/// own copies in no class ahead of forwarded ones would still fail: about
/// seven forwarded copies would go before the own block's last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_rack_copies_go_before_mesh_copies_and_an_own_block_keeps_its_place() {
    let r0 = spawn(ChainBudget::new(40_000), ChainRole::Forwarding);
    let racks: Vec<Node> = (0..4).map(|_| rack()).collect();
    let homes: Vec<Node> = (0..4).map(|_| rack()).collect();
    let proposer = rack();
    let mut listed: Vec<&Node> = racks.iter().collect();
    listed.push(&r0);
    let relays = list(&listed, &[]);
    for n in listed.iter().copied().chain(homes.iter()).chain([&proposer]) {
        n.handle.set_racks(relays.clone()).await.unwrap();
    }
    for n in homes.iter().chain([&proposer]) {
        n.dial(&r0).await;
    }
    racks_up(&listed).await;
    let mesh: Vec<PeerId> = homes.iter().map(|h| h.id).chain([proposer.id]).collect();
    in_block_mesh(&r0, &mesh).await;
    // r0's mesh holding the proposer shows that r0 has the proposer's
    // chain-block subscription, not that the proposer has r0's: until it
    // does, the proposer's publish finds no peer on the topic. r0 is on the
    // proposer's list, so it is a rack there once that subscription is in.
    let (h, p) = (proposer.handle.clone(), r0.id);
    until_async("r0's block subscription at the proposer", move || {
        let h = h.clone();
        async move { h.is_rack(p).await.unwrap() }
    })
    .await;
    // Forwarded, then the rack's own as soon as the forwarded one is in.
    let (forwarded, own) = (block(1), block(2));
    proposer.handle.publish_chain(ChainTopic::Block, forwarded.clone()).await.unwrap();
    eventually("the block at the rack", || r0.got_block(&forwarded).is_some()).await;
    r0.handle.publish_chain(ChainTopic::Block, own.clone()).await.unwrap();
    let everyone: Vec<&Node> = racks.iter().chain(homes.iter()).chain([&proposer]).collect();
    for n in &everyone {
        eventually("the own block everywhere", || n.got_block(&own).is_some()).await;
    }
    for n in racks.iter().chain(homes.iter()) {
        eventually("the forwarded block everywhere", || n.got_block(&forwarded).is_some()).await;
    }
    let at = |n: &Node, b: &[u8]| n.got_block(b).unwrap().1;
    // The forwarded block's arrivals in order, each a rack's or a home's.
    let mut arrivals: Vec<(Instant, bool)> = racks
        .iter()
        .map(|r| (at(r, &forwarded), true))
        .chain(homes.iter().map(|h| (at(h, &forwarded), false)))
        .collect();
    arrivals.sort();
    let order: String = arrivals.iter().map(|(_, rack)| if *rack { 'R' } else { 'H' }).collect();
    let last_own = everyone.iter().map(|n| at(n, &own)).max().unwrap();
    let t0 = arrivals[0].0.min(last_own);
    println!(
        "forwarded copies in order {order} at {:?}; the own block's last at {:?}",
        arrivals.iter().map(|(t, _)| t.duration_since(t0)).collect::<Vec<_>>(),
        last_own.duration_since(t0),
    );
    // After the first copy, the mesh copies that went before the last rack
    // copy: none when every rack copy goes first, one for a late timer's
    // slip, wherever it falls.
    let after_first = &order[1..];
    let last_rack = after_first.rfind('R').unwrap_or(0);
    let early = after_first[..last_rack].matches('H').count();
    assert!(early <= 1, "mesh copies before a rack copy ({early} before the last rack's): {order}");
    let before_own = arrivals.iter().filter(|(t, _)| *t < last_own).count();
    assert!(
        before_own <= 2,
        "the own block waited behind the forwarded block's copies ({before_own} arrived before its last): {order}"
    );
}

/// P53 8.7: a peer on the release's relay list is a rack once it has
/// subscribed to chain-block, and the host says so with `Event::Rack`. A
/// listed peer that doesn't subscribe (a home's publish-only session host,
/// here) is no rack, nor is a subscribed peer off the list, until a new
/// list names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_listed_peer_is_a_rack_once_it_subscribes_to_chain_block() {
    let r0 = rack();
    let unsubscribed = spawn_home(ChainBudget::home_session(), ChainRole::PublishOnly);
    let unlisted = rack();
    let listed = rack();
    r0.handle.set_racks(list(&[&r0, &unsubscribed, &listed], &[])).await.unwrap();
    for n in [&unsubscribed, &unlisted, &listed] {
        n.dial(&r0).await;
    }
    eventually("the listed rack's event", || r0.told_racks().contains(&listed.id)).await;
    assert!(r0.handle.is_rack(listed.id).await.unwrap());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!r0.handle.is_rack(unsubscribed.id).await.unwrap(), "listed, not subscribed");
    assert!(!r0.handle.is_rack(unlisted.id).await.unwrap(), "subscribed, not listed");
    assert!(!r0.handle.is_rack(r0.id).await.unwrap(), "itself");
    assert_eq!(r0.told_racks(), [listed.id]);
    // A new list names the subscribed one: the host says so at once.
    r0.handle.set_racks(list(&[&r0, &unsubscribed, &listed, &unlisted], &[])).await.unwrap();
    eventually("the newly listed rack's event", || r0.told_racks().contains(&unlisted.id)).await;
    assert!(r0.handle.is_rack(unlisted.id).await.unwrap());
    // An empty list leaves no rack.
    r0.handle.set_racks(Vec::new()).await.unwrap();
    assert!(!r0.handle.is_rack(listed.id).await.unwrap());
    // An address that names no peer is refused.
    assert!(r0.handle.set_racks(vec![r0.addr.clone()]).await.is_err());
}

/// P53 8.7: a rack holds up to 256 outbound connections, one to every other
/// rack, not section 8.4's 32: a host on the list dials 40 peers and holds
/// all 40, a host off it holds 32. The peers count the connections they
/// hold open, not every one they ever took, and the count must stay at 40
/// or 32 for a second: a host that keeps a 33rd connection leaves 33 open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_rack_holds_more_than_32_outbound_connections() {
    assert_eq!(RACK_OUTBOUND_CONNECTIONS, 256);
    for on_list in [true, false] {
        let host = rack();
        let other = rack();
        let me = if on_list { &host } else { &other };
        host.handle.set_racks(list(&[me], &[])).await.unwrap();
        let (peers, live) = dummy_listeners(40);
        for batch in peers.chunks(20) {
            for a in batch {
                host.handle.dial(a.clone()).await.unwrap();
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let want = if on_list { 40 } else { 32 };
        holds(&host, &live, want, on_list).await;
    }
}

/// `n` bare libp2p peers on the memory transport, each listening on an
/// address of its own; how many connections they hold open, together: one
/// more on each connection established, one less on each one closed.
fn dummy_listeners(n: usize) -> (Vec<Multiaddr>, Arc<Mutex<usize>>) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::swarm::{self, dummy, SwarmEvent};
    use libp2p::{noise, yamux, Swarm, Transport};

    let live = Arc::new(Mutex::new(0));
    let mut addrs = Vec::new();
    for _ in 0..n {
        let key = p2p::Keypair::generate_ed25519();
        let id = key.public().to_peer_id();
        let transport = MemoryTransport::default()
            .upgrade(Version::V1Lazy)
            .authenticate(noise::Config::new(&key).unwrap())
            .multiplex(yamux::Config::default())
            .boxed();
        let mut sw = Swarm::new(
            transport,
            dummy::Behaviour,
            id,
            swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(600)),
        );
        let addr = memory_addr();
        sw.listen_on(addr.clone()).unwrap();
        addrs.push(addr.with_p2p(id).unwrap());
        let c = live.clone();
        tokio::spawn(async move {
            loop {
                match sw.select_next_some().await {
                    SwarmEvent::ConnectionEstablished { .. } => *c.lock().unwrap() += 1,
                    SwarmEvent::ConnectionClosed { .. } => *c.lock().unwrap() -= 1,
                    _ => {}
                }
            }
        });
    }
    (addrs, live)
}

/// Wait until the peers counting into `live` hold `want` connections for a
/// whole second, asking every 50 ms, for at most 30 s: a count that only
/// passes through `want` does not settle. A timeout also says how many
/// peers `host` sees connected.
async fn holds(host: &Node, live: &Mutex<usize>, want: usize, on_list: bool) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    let mut since: Option<tokio::time::Instant> = None;
    loop {
        let now = *live.lock().unwrap();
        if now != want {
            since = None;
        } else if since.get_or_insert_with(tokio::time::Instant::now).elapsed() >= Duration::from_secs(1) {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let seen = host.handle.connected_peers().await.unwrap().len();
            panic!("on the list: {on_list}: {now} connections open, want {want}; the host sees {seen} peers");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// ChainSighting (P53 8.7's field check): a home counts what its two kept
/// racks did with a block. Two raw racks in the home's kept slots announce
/// a block and then send it unasked: the first 0.5 s after its
/// announcement, the second 3.8 s after its own, past the 3 s stall line.
/// Once the message cache lets the block go (8 s here), the snapshot shows
/// each slot's announcement, ask and copy, one stall on the second slot,
/// and the pair's count: one block both announced, one either stalled on,
/// none both did, and no censored slot. It names no rack.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_home_counts_what_its_kept_racks_did_with_a_block() {
    let (mut cfg, addr) = memory_config();
    let mut chain = ChainConfig::new(TAG, ChainBudget::home_onion());
    chain.forward_to_dialers = false;
    // Every verdict time must be under the message cache: 8 s here, below
    // an attestation's 25 s. No attestation goes in this test.
    chain.attest_verdict_time = Duration::from_secs(1);
    cfg.chain = Some(chain);
    cfg.kademlia = false;
    cfg.mcache_window = Duration::from_secs(8);
    let home = spawn_with(cfg, addr, MemoryUplink::new(1 << 30));
    let protocol = ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol();
    let topic = topics().hash(ChainTopic::Block).into_string();
    let data = block(0x5C);
    let id: [u8; 20] = block_id(&data).0.try_into().unwrap();
    let ms = Duration::from_millis;
    let rack = |announce: u64, send: u64| {
        let script = vec![
            (Duration::ZERO, subscribe_rpc(&topic)),
            (ms(announce), ihave_rpc(&topic, &[id])),
            (ms(send), publish_rpc(&topic, &data)),
        ];
        raw_gossip_listener(home.dial_addr(), home.id, &protocol, script, true)
    };
    let (first, _) = rack(2_000, 500);
    let (second, _) = rack(2_200, 3_800);
    home.handle.set_kept_racks([Some(first), Some(second)]).await.unwrap();
    tokio::time::sleep(Duration::from_secs(13)).await;
    let s = home.handle.chain_sightings().await.unwrap();
    println!("{s:?}");
    let (a, c) = (&s.slots[0], &s.slots[1]);
    assert!(a.kept_since_unix.is_some() && c.kept_since_unix.is_some());
    assert_eq!((a.announced, a.delivered, a.censored, a.stalled), (1, 1, 0, 0));
    assert_eq!((c.announced, c.delivered, c.censored, c.stalled), (1, 1, 0, 1));
    let copy = |q: Option<p2p::chain::Quantiles>| q.expect("a sample").max;
    assert!(copy(a.announce_to_copy_ms) < 1_500, "{a:?}");
    assert!(copy(c.announce_to_copy_ms) > 3_000, "{c:?}");
    assert!(a.announce_to_ask_ms.is_some() && c.ask_to_copy_ms.is_some(), "each slot was asked: {s:?}");
    // For the pair both are timed from the first announcement: the second
    // copy came 4.0 s after it.
    let pair = p2p::chain::PairCounts {
        blocks_both: 1,
        either_stalled: 1,
        both_stalled: 0,
        slot_stalled: [0, 1],
        censored: 0,
        slot_censored: [0, 0],
    };
    assert_eq!((s.pair_total, s.pair_24h), (pair, pair));
    let text = format!("{s:?}");
    assert!(!text.contains(&first.to_string()) && !text.contains(&second.to_string()));
}

/// Review Medium 2: what the racks' direct peering is for, apart from
/// announcing to every peer. Twenty racks, more than a mesh holds (12),
/// each write between them taking P53 8.7's "rack to racks" leg, 0.7 s. A
/// proposer's block reaches the first rack. With direct peering, the first
/// rack's copies reach every other rack in one leg, all within 1 s of it.
/// Must fail: direct peering off, the announcements to every peer kept
/// (`ChainConfig::rack_direct_peering`). The racks outside the first
/// rack's mesh get the block a second hop or an announcement, request and
/// reply later, past 1.2 s: the bound's one rack-to-racks leg fails, and
/// its slack with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_without_direct_peering_the_racks_outside_a_mesh_take_more_legs() {
    let leg = Duration::from_millis(700);
    for direct in [true, false] {
        let racks: Vec<Node> = (0..20).map(|_| slow_rack(leg, direct)).collect();
        let all: Vec<&Node> = racks.iter().collect();
        let relays = list(&all, &[]);
        for r in &racks {
            r.handle.set_racks(relays.clone()).await.unwrap();
        }
        // Every rack counts every other as a rack: connected over 0.7 s
        // legs, at most 8 rack dials under way at once.
        let deadline = Instant::now() + Duration::from_secs(150);
        for n in &racks {
            for o in &racks {
                while n.id != o.id && !n.handle.is_rack(o.id).await.unwrap() {
                    assert!(Instant::now() < deadline, "the racks never all connected");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }
        // Meshes settle: the first heartbeat prunes to D.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let proposer = spawn(ChainBudget::new(256 << 20), ChainRole::Forwarding);
        proposer.dial(&racks[0]).await;
        in_block_mesh(&proposer, &[racks[0].id]).await;
        let b = block(if direct { 0xD1 } else { 0xD0 });
        proposer.handle.publish_chain(ChainTopic::Block, b.clone()).await.unwrap();
        let rs = &racks;
        let bb = b.clone();
        until_async("the block at every rack", move || {
            let bb = bb.clone();
            async move { rs.iter().all(|r| r.got_block(&bb).is_some()) }
        })
        .await;
        let first = racks[0].got_block(&b).unwrap().1;
        let lags: Vec<Duration> = racks[1..].iter().map(|r| r.got_block(&b).unwrap().1 - first).collect();
        let most = lags.iter().max().copied().unwrap();
        let past = lags.iter().filter(|l| **l > Duration::from_millis(1_200)).count();
        println!("direct peering {direct}: the other racks had the block {most:?} after the first at most; {past} of 19 past 1.2 s");
        if direct {
            assert!(most <= Duration::from_secs(1), "with direct peering a rack took {most:?}");
        } else {
            assert!(past > 0, "without direct peering every rack still had it within 1.2 s ({most:?})");
        }
    }
}

/// P61 3.5: the chain's gossip is gossipsub 1.2's wire
/// on a stream of its own, `/6529/validator/1/<tag>/chain-gossip/1.2`, and
/// announces no other protocol ID. A host with the chain lists, beyond what
/// a host without it lists, that one gossip ID, the chain's three request
/// protocols (chain-blocks, chain-status and chain-tdh-lists), its keep
/// protocol (P53 8.7), its vote protocol and the padded block message
/// (W10): no `/meshsub`, no other version.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p61_3_5_the_chain_gossip_speaks_chain_gossip_1_2_and_announces_nothing_else() {
    let chain = rack();
    // The same host without the chain (and, as the racks here, without
    // Kademlia).
    let (mut cfg, addr) = memory_config();
    cfg.kademlia = false;
    let version = p2p::protocols::identify_protocol_version(&cfg.network_id);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let plain_id = host.local_peer_id();
    host.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });

    let with: HashSet<String> = listed_protocols(chain.dial_addr(), chain.id, &version).await.into_iter().collect();
    let without: HashSet<String> =
        listed_protocols(addr.with_p2p(plain_id).unwrap(), plain_id, &version).await.into_iter().collect();
    let gossip = ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol();
    assert_eq!(gossip, format!("/6529/validator/1/{TAG}/chain-gossip/1.2"));
    let added: Vec<&String> = with.difference(&without).collect();
    assert!(added.contains(&&gossip), "{gossip} not listed: {added:?}");
    let prefix = format!("/6529/validator/1/{TAG}/chain-");
    for p in &added {
        assert!(p.starts_with(&prefix), "the chain added {p}");
        assert!(**p == gossip || !p.contains("gossip"), "a second gossip ID: {p}");
    }
    assert_eq!(added.len(), 7, "the chain's gossip, three request protocols, keep, votes, home-block: {added:?}");
    assert!(added.contains(&&format!("{prefix}tdh-lists")), "{added:?}");
    assert!(added.contains(&&format!("{prefix}votes")), "{added:?}");
    assert!(added.contains(&&format!("{prefix}home-block")), "{added:?}");
    assert!(without.is_subset(&with), "the chain took something away: {:?}", without.difference(&with));
    handle.shutdown().await;
    chain.handle.shutdown().await;
}

/// The protocol IDs `target` lists to identify, asked by a peer that
/// speaks the chain's gossip and the daily one.
///
/// A host's gossipsub sends its subscriptions to a new peer at once, and a
/// peer that refuses the stream turns that connection's handler off, which
/// takes the gossip's ID off what the host lists on it. So a bare peer got
/// the full list only when its identify answer came first (a red on
/// Windows CI, 43613668717). What a bare peer sees is left out on purpose:
/// the list is each connection's own. The list holds still because this
/// peer takes both gossips' streams, so no handler of the host's turns
/// off; a longer wait wouldn't do it. The host's second answer, half a
/// second on, is read so that a handler turned off would show as a shorter
/// list.
async fn listed_protocols(target: Multiaddr, target_id: PeerId, version: &str) -> Vec<String> {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::gossipsub::{self, MessageAuthenticity};
    use libp2p::swarm::{self, NetworkBehaviour, SwarmEvent};
    use libp2p::{identify, noise, yamux, Swarm, Transport};

    #[derive(NetworkBehaviour)]
    struct Probe {
        identify: identify::Behaviour,
        chain: gossipsub::Behaviour,
        daily: gossipsub::Behaviour,
    }

    let key = p2p::Keypair::generate_ed25519();
    let id = key.public().to_peer_id();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let gossip =
        |config: gossipsub::Config| gossipsub::Behaviour::new(MessageAuthenticity::Signed(key.clone()), config);
    let chain = gossipsub::ConfigBuilder::default()
        .protocol_id(ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol(), gossipsub::Version::V1_2)
        .build()
        .unwrap();
    let behaviour = Probe {
        identify: identify::Behaviour::new(
            identify::Config::new(version.to_string(), key.public()).with_interval(Duration::from_millis(500)),
        ),
        chain: gossip(chain).unwrap(),
        daily: gossip(gossipsub::Config::default()).unwrap(),
    };
    let mut sw = Swarm::new(transport, behaviour, id, swarm::Config::with_tokio_executor());
    sw.dial(target).unwrap();
    let mut answers = 0;
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if let SwarmEvent::Behaviour(ProbeEvent::Identify(identify::Event::Received { peer_id, info, .. })) =
                sw.select_next_some().await
            {
                answers += usize::from(peer_id == target_id);
                if answers == 2 {
                    return info.protocols.iter().map(ToString::to_string).collect();
                }
            }
        }
    })
    .await
    .expect("the host's identify, twice")
}

/// P53 8.7 (the coordinator's (e), 11 November): a home's two kept racks
/// each deliver every block. A kept rack's announcement of a block is asked
/// for though a request for it is out to another peer, with one request
/// out to each kept rack at most; every other peer, and every other topic,
/// keeps gossipsub's rule of one request out for a message. Three raw peers
/// announce the same block to a home: a stranger first, then kept rack A,
/// then kept rack B, then A and the stranger again; then A and B announce
/// the same list; last, the stranger and B each a list of its own no frame
/// named before. Without `set_kept_racks` (must fail) only the stranger
/// is asked for the block.
///
/// Each announcement goes when the test lets it (no peer answers an IWANT,
/// so every request stays out, for 10 s): the next goes once the home has
/// asked for the one before as it should. An announcement the home must
/// not ask for is only let go: the home handles a peer's frames in order,
/// so its IWANT for that peer's next announcement shows it handled the one
/// before, and each peer's last announcement is one the home asks for.
/// The counts are read when they reach what is expected, by a deadline,
/// then again a second later.
/// Before, each peer's announcements went on timers of their own from its
/// connection, and the counts were read after 4 s: on a slow runner the
/// stranger's announcement could come after rack A's, or its IWANT after
/// the read, and the stranger counted no request (16 Nov, and 0.28.0's CI
/// on 24 Nov).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_home_asks_each_kept_rack_for_a_block_though_a_request_is_out() {
    let protocol = ChainConfig::new(TAG, ChainBudget::home_onion()).gossip_protocol();
    let (block_topic, tx_topic) =
        (topics().hash(ChainTopic::Block).into_string(), topics().hash(ChainTopic::Tx).into_string());
    let (block_id, tx_id) = ([0xB1; 20], [0x71; 20]);
    // A list each for the stranger and B that no other frame names.
    let (last_c, last_b) = ([0x73; 20], [0x72; 20]);
    let asked = |h: &common::Heard| h.lock().unwrap().iwants.len();
    let written = |h: &common::Heard| h.lock().unwrap().written.len();
    for kept in [true, false] {
        let home = spawn_home(ChainBudget::home_onion(), ChainRole::Forwarding);
        // Two subscriptions, then each announcement when the test lets it go.
        let peer = |announces: Vec<Vec<u8>>| {
            let mut script =
                vec![(Duration::ZERO, subscribe_rpc(&block_topic)), (Duration::ZERO, subscribe_rpc(&tx_topic))];
            script.extend(announces.into_iter().map(|rpc| (GATED, rpc)));
            raw_gossip_listener(home.dial_addr(), home.id, &protocol, script, true)
        };
        let block = || ihave_rpc(&block_topic, &[block_id]);
        let list = |id: [u8; 20]| ihave_rpc(&tx_topic, &[id]);
        let (stranger, heard_c) = peer(vec![block(), block(), list(last_c)]);
        let (rack_a, heard_a) = peer(vec![block(), block(), list(tx_id)]);
        let (rack_b, heard_b) = peer(vec![block(), list(tx_id), list(last_b)]);
        for (p, h) in [(stranger, &heard_c), (rack_a, &heard_a), (rack_b, &heard_b)] {
            connected(&home.handle, p, true).await;
            eventually("its subscriptions sent", || written(h) == 2).await;
        }
        if kept {
            home.handle.set_kept_racks([Some(rack_a), Some(rack_b)]).await.unwrap();
        }
        // The block: the stranger first, then A and B; then A and the
        // stranger again, while their requests are out.
        announce(&heard_c, Some(1)).await;
        announce(&heard_a, kept.then_some(1)).await;
        announce(&heard_b, kept.then_some(1)).await;
        announce(&heard_a, None).await;
        announce(&heard_c, None).await;
        // The list: A first, then B while A's request is out.
        announce(&heard_a, Some(if kept { 2 } else { 1 })).await;
        announce(&heard_b, None).await;
        // The stranger's and B's own lists, asked for: their frames before
        // were handled by then.
        announce(&heard_c, Some(2)).await;
        announce(&heard_b, Some(if kept { 2 } else { 1 })).await;
        // A: the block once (not again while its request is out) and the
        // list; B: the block (not the list, whose request is out to A) and
        // its own list; the stranger: the block once and its own list.
        // With no kept racks: the block asked of the first announcer only,
        // the list of A, and each own list.
        let want = if kept { (2, 2, 2) } else { (1, 1, 2) };
        let counts = || (asked(&heard_a), asked(&heard_b), asked(&heard_c));
        // Until they are as expected (every 50 ms, 20 s at most), then a
        // second more, for any IWANT too many.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while counts() != want && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (a, b, c) = counts();
        println!("kept racks set: {kept}; IWANTs: kept rack A {a}, kept rack B {b}, stranger {c}");
        if kept {
            assert_eq!((a, b, c), want, "kept racks: each asked for the block once, the shared list once in all");
        } else {
            assert_eq!((a, b, c), want, "no kept racks: the block asked of the first announcer only");
        }
        home.handle.shutdown().await;
    }
}

/// One announcement of a raw peer's script: its next gated frame goes, and
/// is sent; with `iwants`, the home has asked that peer that many times in
/// all by then. With none it is only let go: the home's IWANT for that
/// peer's next announcement shows it was handled.
async fn announce(h: &common::Heard, iwants: Option<usize>) {
    let written = || h.lock().unwrap().written.len();
    let sent = written() + 1;
    h.lock().unwrap().go.notify_one();
    eventually("the announcement sent", || written() == sent).await;
    if let Some(n) = iwants {
        eventually("the home's IWANT", || h.lock().unwrap().iwants.len() == n).await;
    }
}

/// Review Medium 1, P53 8.7: a rack dials each other rack on the list that
/// is not connected, but a dead rack takes one pending dial at a time,
/// dialed again only after a backoff (10 s, doubling with each failure,
/// up to 10 minutes), and the rack dials pending at once are at most
/// `RACK_DIALS_PENDING`, so the outbound handshake slots a daily dial needs
/// stay free. Forty listed racks here accept a connection and never answer
/// (a dial pends until its 60 s upgrade time runs out); over 50 s each
/// takes at most one dial, at most 8 take one, and a dial to a live peer
/// still connects. Before the fix each was dialed again every 10 s, and
/// the dead racks held all 32 pending slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_dead_racks_take_one_pending_dial_each_and_a_daily_dial_still_goes() {
    assert_eq!(RACK_DIALS_PENDING, 8);
    let host = rack();
    let (dead, accepted) = silent_listeners(40);
    let mut l = list(&[&host], &[]);
    l.extend(dead.iter().cloned());
    host.handle.set_racks(l).await.unwrap();
    // Five maintenance rounds and more, short of the upgrade time.
    tokio::time::sleep(Duration::from_secs(52)).await;
    let per: Vec<usize> = accepted.iter().map(|a| *a.lock().unwrap()).collect();
    let dialed = per.iter().filter(|n| **n > 0).count();
    println!("dials taken by the dead racks: {per:?}");
    assert!(per.iter().all(|n| *n <= 1), "a dead rack took more than one dial: {per:?}");
    assert!(dialed <= RACK_DIALS_PENDING && dialed > 0, "{dialed} dead racks dialed at once");
    // A daily dial goes: a live peer connects.
    let other = rack();
    host.dial(&other).await;
    connected(&host.handle, other.id, true).await;
}

/// Review Medium 1: below the cap on rack dials too, a dead rack takes one
/// pending dial at a time. Four listed racks accept a connection and never
/// answer; over 52 s, five maintenance rounds and short of the 60 s upgrade
/// time, each takes exactly one dial, where a dial every round was five.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_dead_rack_takes_one_pending_dial_at_a_time() {
    let host = rack();
    let (dead, accepted) = silent_listeners(4);
    let mut l = list(&[&host], &[]);
    l.extend(dead.iter().cloned());
    host.handle.set_racks(l).await.unwrap();
    tokio::time::sleep(Duration::from_secs(52)).await;
    let per: Vec<usize> = accepted.iter().map(|a| *a.lock().unwrap()).collect();
    println!("dials taken by the four dead racks: {per:?}");
    assert_eq!(per, [1, 1, 1, 1], "each dead rack's dials");
}

/// Review Medium 1: a listed rack whose dials fail at once (nothing listens
/// at its address) is dialed again only after its backoff: 10 s after the
/// first failure, 20 s after the second, 40 s after the third. Over 55 s,
/// with the maintenance every 10 s, that is 3 or 4 dials each, where a dial
/// every maintenance was 6.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p53_8_7_a_rack_whose_dials_fail_is_dialed_again_after_a_backoff() {
    let host = rack();
    let dead: Vec<Multiaddr> = (0..4).map(|_| memory_addr().with_p2p(PeerId::random()).unwrap()).collect();
    let mut l = list(&[&host], &[]);
    l.extend(dead.iter().cloned());
    host.handle.set_racks(l).await.unwrap();
    tokio::time::sleep(Duration::from_secs(55)).await;
    let failed = host.dials_failed.lock().unwrap().clone();
    let per: Vec<usize> = dead
        .iter()
        .map(|a| {
            let p = a.iter().find_map(|p| match p {
                p2p::multiaddr::Protocol::P2p(id) => Some(id),
                _ => None,
            });
            failed.iter().filter(|f| **f == p).count()
        })
        .collect();
    println!("failed dials to each dead rack over 55 s: {per:?}");
    assert!(per.iter().all(|n| (1..=4).contains(n)), "dials to dead racks: {per:?}");
}

/// `n` listeners on the memory transport that take a connection and never
/// answer it; the addresses name a peer each (made up), and each counts the
/// connections it took.
fn silent_listeners(n: usize) -> (Vec<Multiaddr>, Vec<Arc<Mutex<usize>>>) {
    use libp2p::core::transport::{ListenerId, MemoryTransport, Transport, TransportEvent};

    let mut addrs = Vec::new();
    let mut counts = Vec::new();
    for _ in 0..n {
        let addr = memory_addr();
        let mut t = MemoryTransport::default();
        t.listen_on(ListenerId::next(), addr.clone()).unwrap();
        let count = Arc::new(Mutex::new(0));
        let c = count.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            let mut t = Box::pin(t);
            loop {
                let e = futures::future::poll_fn(|cx| t.as_mut().poll(cx)).await;
                if let TransportEvent::Incoming { upgrade, .. } = e {
                    if let Ok(socket) = upgrade.await {
                        *c.lock().unwrap() += 1;
                        held.push(socket);
                    }
                }
            }
        });
        addrs.push(addr.with_p2p(PeerId::random()).unwrap());
        counts.push(count);
    }
    (addrs, counts)
}
