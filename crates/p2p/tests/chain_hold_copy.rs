//! P61 6.5's hold clock past gossipsub's duplicate drop: a chain-tx
//! message whose first copy came from a peer this host did not dial goes
//! to the engine once more, marked hold-only, when a peer this host dialed
//! sends it, after the first copy. Gossipsub drops every later copy as a
//! duplicate, whoever sent it, so before this the engine saw the first copy
//! alone: a transaction relayed by a node that only dials out started no
//! hold clock at any validator it reached first (the waves devnet's w12,
//! 23 Nov 2026, where two transactions expired unproposed).
//!
//! P61 3.5's two chain-tx rules make sure such a
//! copy comes: a list's first copy from a peer this host did not dial
//! brings no IDONTWANT to the peers this host dialed, and a mesh peer that
//! dialed this host gets its forward though it sent the list (the vendored
//! gossipsub's `set_chosen_copies`). Before them, an IDONTWANT stopped the
//! copies of a list over 1,000 bytes from the peers a host dialed, and
//! gossipsub never sent a list back to a peer that sent it. In-memory
//! transport.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use p2p::chain::{encode_list, ChainMessage, ChainTopics};
use p2p::{
    AcceptAll, ChainConfig, ChainTag, ChainTopic, Event, Host, HostConfig, HostHandle, Keypair, Multiaddr, PeerId,
    Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);

/// Whether the engine got `m` for the hold clock alone.
fn hold_only(m: &ChainMessage) -> bool {
    m.hold_only
}

struct ChainNode {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    /// What its engine was handed, in order.
    got: Arc<Mutex<Vec<ChainMessage>>>,
}

impl ChainNode {
    /// The copies of `data` its engine was handed, in order.
    fn copies(&self, data: &[u8]) -> Vec<ChainMessage> {
        self.got.lock().unwrap().iter().filter(|m| m.data == data).cloned().collect()
    }

    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    async fn dial(&self, other: &ChainNode) {
        self.handle.dial(other.dial_addr()).await.unwrap();
    }

    async fn dial_addr_of(&self, addr: &Multiaddr) {
        self.handle.dial(addr.clone()).await.unwrap();
    }

    async fn connected_to(&self, peer: PeerId) {
        connected(&self.handle, peer, true).await;
    }
}

/// Which messages an engine rejects, by their bytes.
type Rejects = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

/// A host carrying the chain, whose engine accepts every message
/// `accept_after` after it came and gives a hold copy no verdict.
fn spawn(accept_after: Duration) -> ChainNode {
    spawn_judging(accept_after, Arc::new(|_: &[u8]| false))
}

/// [`spawn`], its engine rejecting the messages `rejects` names.
fn spawn_judging(accept_after: Duration, rejects: Rejects) -> ChainNode {
    spawn_with(accept_after, rejects, |_| {})
}

/// An engine that rejects nothing.
fn no_rejects() -> Rejects {
    Arc::new(|_: &[u8]| false)
}

/// A list waits 10 s for its verdict, not 1 s: a test whose engine judges
/// a list seconds after it came, so that copies come first even on a
/// loaded machine.
fn slow_verdicts(cfg: &mut HostConfig) {
    if let Some(chain) = cfg.chain.as_mut() {
        chain.tx_verdict_time = Duration::from_secs(10);
    }
}

/// [`spawn_judging`], its configuration changed by `tweak` last.
fn spawn_with(accept_after: Duration, rejects: Rejects, tweak: impl FnOnce(&mut HostConfig)) -> ChainNode {
    let (mut cfg, addr) = memory_config();
    cfg.chain = Some(ChainConfig::new(TAG, p2p::ChainBudget::new(256 << 20)));
    // No discovery: who dials whom stays as the test says.
    cfg.kademlia = false;
    tweak(&mut cfg);
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let got = Arc::new(Mutex::new(Vec::new()));
    let mut chain = events.take_chain().expect("a chain queue");
    let (h, g) = (handle.clone(), got.clone());
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            let Event::ChainMessage(m) = e else { continue };
            g.lock().unwrap().push(m.clone());
            if hold_only(&m) {
                continue;
            }
            let (h, v) = (h.clone(), if rejects(&m.data) { Validation::Reject } else { Validation::Accept });
            tokio::spawn(async move {
                tokio::time::sleep(accept_after).await;
                let _ = h.chain_verdict(m.id, v).await;
            });
        }
    });
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    ChainNode { handle, id, addr, got }
}

/// A list of one pool item, made distinct by `n`: a transfer's size.
fn list(n: u8) -> Vec<u8> {
    let mut item = vec![n; 342];
    item[..2].copy_from_slice(&0x4001u16.to_be_bytes());
    encode_list(&[item])
}

fn topic(t: ChainTopic) -> String {
    ChainTopics::new(&TAG).hash(t).into_string()
}

fn protocol() -> String {
    ChainConfig::new(TAG, p2p::ChainBudget::rack()).gossip_protocol()
}

/// A raw peer that dials `to` (it came in, for `to`) and publishes `data`
/// on `t` once the test lets it go (`Log::go`).
fn caller(to: &ChainNode, t: ChainTopic, data: &[u8]) -> (PeerId, Heard) {
    let script = vec![(Duration::ZERO, subscribe_rpc(&topic(t))), (GATED, publish_rpc(&topic(t), data))];
    raw_gossip_listener(to.dial_addr(), to.id, &protocol(), script, true)
}

/// A raw peer that listens on the chain's gossip protocol, for a host to
/// dial (one it chose), and publishes `data` on `t` to the host that dialed
/// it once the test lets it go. Its peer ID, address and log.
fn listener(t: ChainTopic, data: &[u8]) -> (PeerId, Multiaddr, Heard) {
    let script = vec![(Duration::ZERO, subscribe_rpc(&topic(t))), (GATED, publish_rpc(&topic(t), data))];
    raw_peer(p2p::Keypair::generate_ed25519(), None, script)
}

/// A raw peer with identity `key` on the chain's gossip protocol: it
/// listens for a host to dial it, dials `to` if given, and writes `script`
/// to each peer it connects to, once, on its first connection: a second
/// stream from it would replace the first in the peer's gossipsub handler,
/// and a gated frame might then go out on the stream the peer dropped.
/// Its peer ID, address and log.
fn raw_peer(key: Keypair, to: Option<Multiaddr>, script: Vec<(Duration, Vec<u8>)>) -> (PeerId, Multiaddr, Heard) {
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::request_response::{self, ProtocolSupport};
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, StreamProtocol, Swarm, Transport};

    let id = key.public().to_peer_id();
    let heard = Heard::default();
    let transport = MemoryTransport::default()
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(&key).unwrap())
        .multiplex(yamux::Config::default())
        .boxed();
    let behaviour = request_response::Behaviour::with_codec(
        Script(script, heard.clone(), true),
        [(StreamProtocol::try_from_owned(protocol()).unwrap(), ProtocolSupport::Full)],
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
    if let Some(to) = to {
        sw.dial(to).unwrap();
    }
    tokio::spawn(async move {
        let mut written_to = std::collections::HashSet::new();
        loop {
            if let SwarmEvent::ConnectionEstablished { peer_id, .. } = sw.select_next_some().await {
                if written_to.insert(peer_id) {
                    sw.behaviour_mut().send_request(&peer_id, ());
                }
            }
        }
    });
    (id, addr.with_p2p(id).unwrap(), heard)
}

/// A list of four pool items, made distinct by `n`: about 1,400 bytes, over
/// gossipsub's 1,000-byte IDONTWANT line.
fn big_list(n: u8) -> Vec<u8> {
    let items: Vec<Vec<u8>> = (0..4u8)
        .map(|i| {
            let mut item = vec![n; 342];
            item[..2].copy_from_slice(&0x4001u16.to_be_bytes());
            item[2] = i;
            item
        })
        .collect();
    encode_list(&items)
}

/// A chain-block message of `len` bytes, made distinct by `n`.
fn block(n: u8, len: usize) -> Vec<u8> {
    let mut b = vec![0xb1; len];
    b[1] = 3;
    b[2] = n;
    b
}

/// The ID of `data` on `t`, as an IDONTWANT carries it.
fn id_of(t: ChainTopic, data: &[u8]) -> Vec<u8> {
    p2p::message_id(&topic(t), data).0
}

/// A script that subscribes to chain-tx and chain-block, then writes each
/// of `frames` once the test lets it go.
fn gated(frames: Vec<Vec<u8>>) -> Vec<(Duration, Vec<u8>)> {
    let mut script = vec![
        (Duration::ZERO, subscribe_rpc(&topic(ChainTopic::Tx))),
        (Duration::ZERO, subscribe_rpc(&topic(ChainTopic::Block))),
    ];
    script.extend(frames.into_iter().map(|f| (GATED, f)));
    script
}

/// A raw peer that dials `to` and writes `script` (it came in, for `to`).
fn raw_caller(to: &ChainNode, script: Vec<(Duration, Vec<u8>)>) -> (PeerId, Heard) {
    let (id, _, heard) = raw_peer(p2p::Keypair::generate_ed25519(), Some(to.dial_addr()), script);
    (id, heard)
}

/// The publish of `data` on `t`, as one RPC.
fn publish(t: ChainTopic, data: &[u8]) -> Vec<u8> {
    publish_rpc(&topic(t), data)
}

/// Whether a raw peer was sent `data`.
fn was_sent(heard: &Heard, data: &[u8]) -> bool {
    heard.lock().unwrap().published.iter().any(|d| d == data)
}

/// Whether a raw peer was sent an IDONTWANT for `id`.
fn told_dont_want(heard: &Heard, id: &[u8]) -> bool {
    heard.lock().unwrap().idontwants.iter().any(|i| i == id)
}

/// Wait until `handle`'s mesh on `t` holds `peers`.
async fn mesh_on(handle: &HostHandle, t: ChainTopic, peers: &[PeerId]) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let mesh = handle.chain_mesh_peers(t).await.unwrap();
        if peers.iter().all(|p| mesh.contains(p)) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the {t:?} mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Time for a copy or an IDONTWANT that would go to reach its peer.
const SETTLE: Duration = Duration::from_millis(500);

/// Lets a raw peer's gated publish go.
fn go(heard: &Heard) {
    heard.lock().unwrap().go.notify_one();
}

/// Wait until `handle`'s chain-tx mesh holds `peers`.
async fn tx_mesh(handle: &HostHandle, peers: &[PeerId]) {
    let deadline = tokio::time::Instant::now() + DEADLINE;
    loop {
        let mesh = handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap();
        if peers.iter().all(|p| mesh.contains(p)) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the chain-tx mesh");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The first copy of a list comes from a peer that dialed c; a peer c
/// dialed sends it next: its copy goes to c's engine as a hold copy, after
/// the first. A second peer c dialed, and another that dialed c, send it
/// too: nothing more. (Must fail before the hold copy: c's engine got the
/// first copy alone.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_later_copy_from_a_peer_this_host_dialed_goes_on_for_the_hold() {
    let c = spawn(Duration::ZERO);
    let l = list(1);
    let (came_in, came_in_log) = caller(&c, ChainTopic::Tx, &l);
    c.connected_to(came_in).await;
    go(&came_in_log);
    eventually("c's first copy", || c.copies(&l).len() == 1).await;

    let (chosen, chosen_addr, chosen_log) = listener(ChainTopic::Tx, &l);
    c.dial_addr_of(&chosen_addr).await;
    c.connected_to(chosen).await;
    go(&chosen_log);
    eventually("c's hold copy", || c.copies(&l).len() == 2).await;
    let got = c.copies(&l);
    assert_eq!((got[0].from, got[0].outbound, hold_only(&got[0])), (came_in, false, false), "the first copy");
    assert_eq!((got[1].from, got[1].outbound, hold_only(&got[1])), (chosen, true, true), "the hold copy");

    let (again, again_addr, again_log) = listener(ChainTopic::Tx, &l);
    c.dial_addr_of(&again_addr).await;
    c.connected_to(again).await;
    let (other, other_log) = caller(&c, ChainTopic::Tx, &l);
    c.connected_to(other).await;
    go(&again_log);
    go(&other_log);
    eventually("both sent it", || {
        again_log.lock().unwrap().written.len() == 2 && other_log.lock().unwrap().written.len() == 2
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.copies(&l).len(), 2, "one hold copy a message");
}

/// A list whose first copy came from a peer c dialed has started its clock:
/// later copies, from peers c dialed or not, give no hold copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_copy_from_a_peer_this_host_dialed_needs_no_hold_copy() {
    let c = spawn(Duration::ZERO);
    let l = list(2);
    let (chosen, chosen_addr, chosen_log) = listener(ChainTopic::Tx, &l);
    c.dial_addr_of(&chosen_addr).await;
    c.connected_to(chosen).await;
    go(&chosen_log);
    eventually("c's first copy", || c.copies(&l).len() == 1).await;
    let first = &c.copies(&l)[0];
    assert_eq!((first.from, first.outbound, hold_only(first)), (chosen, true, false));

    let (came_in, came_in_log) = caller(&c, ChainTopic::Tx, &l);
    let (again, again_addr, again_log) = listener(ChainTopic::Tx, &l);
    c.dial_addr_of(&again_addr).await;
    for p in [came_in, again] {
        c.connected_to(p).await;
    }
    go(&came_in_log);
    go(&again_log);
    eventually("both sent it", || {
        came_in_log.lock().unwrap().written.len() == 2 && again_log.lock().unwrap().written.len() == 2
    })
    .await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.copies(&l).len(), 1);
}

/// A list c's engine rejected gives no hold copy: its first copy came in
/// and was rejected, and a peer c dialed sends it after. A rejected list
/// holds nothing a clock could start for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rejected_list_gives_no_hold_copy() {
    let l = list(4);
    let bad = l.clone();
    let c = spawn_judging(Duration::ZERO, Arc::new(move |data: &[u8]| data == bad.as_slice()));
    let (came_in, came_in_log) = caller(&c, ChainTopic::Tx, &l);
    c.connected_to(came_in).await;
    go(&came_in_log);
    eventually("c's first copy", || c.copies(&l).len() == 1).await;
    let h = &c.handle;
    let rejected = || async move { h.chain_stats(came_in).await.unwrap().unwrap_or_default().rejected == 1 };
    let deadline = tokio::time::Instant::now() + DEADLINE;
    while !rejected().await {
        assert!(tokio::time::Instant::now() < deadline, "timed out waiting for the reject");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (chosen, chosen_addr, chosen_log) = listener(ChainTopic::Tx, &l);
    c.dial_addr_of(&chosen_addr).await;
    c.connected_to(chosen).await;
    go(&chosen_log);
    eventually("it sent it", || chosen_log.lock().unwrap().written.len() == 2).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.copies(&l).len(), 1, "no hold copy of a rejected list");
}

/// The hold clock is the pool's: a block whose first copy came in and whose
/// second came from a peer c dialed gives no hold copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_gives_no_hold_copy() {
    let c = spawn(Duration::ZERO);
    let mut block = vec![0xb1; 700];
    block[1] = 3;
    let (came_in, came_in_log) = caller(&c, ChainTopic::Block, &block);
    c.connected_to(came_in).await;
    go(&came_in_log);
    eventually("c's first copy", || c.copies(&block).len() == 1).await;
    let (chosen, chosen_addr, chosen_log) = listener(ChainTopic::Block, &block);
    c.dial_addr_of(&chosen_addr).await;
    c.connected_to(chosen).await;
    go(&chosen_log);
    eventually("it sent it", || chosen_log.lock().unwrap().written.len() == 2).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(c.copies(&block).len(), 1);
}

/// w12's case on three hosts: x only dials out, to b and c, and c dialed b.
/// x publishes a list; b and c each get their first copy from x, which
/// dialed them. b judges at once and forwards it to c; c judges each list
/// half a second after it came, so c's forward to b goes later. b's copy
/// is c's first from a peer it dialed: c's engine gets it as a hold copy,
/// after x's. b dialed no one, so b gets none. On a slow runner b's forward
/// can reach c before x's own copy: c's first copy is then chosen and needs
/// no hold copy, and the next try takes a fresh list. (Must fail before the
/// hold copy: c's engine got x's copy alone and its clock never started.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_from_a_node_that_only_dials_out_reaches_a_peer_that_dialed_another() {
    let (x, b, c) = (spawn(Duration::ZERO), spawn(Duration::ZERO), spawn(Duration::from_millis(500)));
    c.dial(&b).await;
    x.dial(&b).await;
    x.dial(&c).await;
    tx_mesh(&x.handle, &[b.id, c.id]).await;
    tx_mesh(&b.handle, &[x.id, c.id]).await;
    tx_mesh(&c.handle, &[x.id, b.id]).await;
    for n in 0..10u8 {
        let l = list(30 + n);
        x.handle.publish_chain(ChainTopic::Tx, l.clone()).await.unwrap();
        eventually("c's first copy", || !c.copies(&l).is_empty()).await;
        let first = c.copies(&l)[0].clone();
        if first.from != x.id {
            assert_eq!((first.from, first.outbound, hold_only(&first)), (b.id, true, false), "chosen first");
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(c.copies(&l).len(), 1, "a list first from a chosen peer needs no hold copy");
            continue;
        }
        eventually("c's hold copy from b", || c.copies(&l).len() == 2).await;
        let got = c.copies(&l);
        assert_eq!((got[0].from, got[0].outbound, hold_only(&got[0])), (x.id, false, false), "x dialed c");
        assert_eq!((got[1].from, got[1].outbound, hold_only(&got[1])), (b.id, true, true), "c dialed b");
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(b.copies(&l).len(), 1, "b dialed no one");
        assert_eq!(c.copies(&l).len(), 2, "one hold copy");
        return;
    }
    panic!("in 10 tries x's copy never reached c before b's");
}

/// P61 3.5, the first chain-tx rule, end to end: c dialed b. A big list's
/// first copy reaches c from a peer that dialed it, and c sends b no
/// IDONTWANT for it, so b's forward still comes: c's hold copy. b's own
/// first copy came in from another peer after c's, and b judges at once; c
/// judges each list 5 s after it came (its verdict time 10 s), so it has
/// forwarded nothing to b first. (Must fail before P61 3.5: c's IDONTWANT stopped b's forward, and
/// c's clock never started.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_big_list_first_in_still_comes_from_a_peer_this_host_dialed() {
    let (b, c) = (spawn(Duration::ZERO), spawn_with(Duration::from_secs(5), no_rejects(), slow_verdicts));
    c.dial(&b).await;
    tx_mesh(&c.handle, &[b.id]).await;
    tx_mesh(&b.handle, &[c.id]).await;
    let l = big_list(1);
    let (x1, x1_log) = caller(&c, ChainTopic::Tx, &l);
    let (x2, x2_log) = caller(&b, ChainTopic::Tx, &l);
    c.connected_to(x1).await;
    b.connected_to(x2).await;
    go(&x1_log);
    eventually("c's first copy", || c.copies(&l).len() == 1).await;
    // An IDONTWANT c sent would reach b before b has the list.
    tokio::time::sleep(SETTLE).await;
    go(&x2_log);
    eventually("b's copy", || b.copies(&l).len() == 1).await;
    eventually("c's hold copy from b", || c.copies(&l).len() == 2).await;
    let got = c.copies(&l);
    assert_eq!((got[0].from, got[0].outbound, hold_only(&got[0])), (x1, false, false), "x1 dialed c");
    assert_eq!((got[1].from, got[1].outbound, hold_only(&got[1])), (b.id, true, true), "c dialed b");
}

/// P61 3.5, the second chain-tx rule, end to end: x dialed c and c dialed
/// b. c's first copy came from x, and c's forward was b's first copy; b's
/// forward goes back to c though c sent it the list, and c's engine takes
/// it as its hold copy. (Must fail before P61 3.5: gossipsub never forwards
/// a message to a peer that sent it.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_dialed_this_host_gets_its_forward_though_it_sent_the_list() {
    let (b, c) = (spawn(Duration::ZERO), spawn(Duration::ZERO));
    c.dial(&b).await;
    tx_mesh(&c.handle, &[b.id]).await;
    tx_mesh(&b.handle, &[c.id]).await;
    let l = list(5);
    let (x, x_log) = caller(&c, ChainTopic::Tx, &l);
    c.connected_to(x).await;
    go(&x_log);
    eventually("c's hold copy from b", || c.copies(&l).len() == 2).await;
    let got = c.copies(&l);
    assert_eq!((got[0].from, got[0].outbound, hold_only(&got[0])), (x, false, false), "x dialed c");
    assert_eq!((got[1].from, got[1].outbound, hold_only(&got[1])), (b.id, true, true), "c dialed b");
    let at_b = b.copies(&l);
    assert_eq!(at_b.len(), 1);
    assert_eq!((at_b[0].from, at_b[0].outbound), (c.id, false), "b's first copy came from c, which dialed it");
}

/// What c sends on the wire for a big list (P61 3.5's first rule): a first
/// copy from x, a peer c did not dial, brings no IDONTWANT to l1 and l2,
/// which c dialed, and one to y, which dialed c. As before: a big block's first
/// copy from the same peer brings one to every mesh peer, a small list's
/// none, and a big list whose first copy came from l1, which c dialed, one
/// to every other mesh peer. (Must fail before P61 3.5 on the first.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_big_lists_first_copy_from_a_peer_that_dialed_brings_no_idontwant_to_the_peers_this_host_dialed() {
    let c = spawn(Duration::ZERO);
    let (big1, blk, small, big2) = (big_list(10), block(11, 1_500), list(12), big_list(13));
    let (x, x_log) = raw_caller(
        &c,
        gated(vec![publish(ChainTopic::Tx, &big1), publish(ChainTopic::Block, &blk), publish(ChainTopic::Tx, &small)]),
    );
    let (y, y_log) = raw_caller(&c, gated(vec![]));
    let (l1, l1_addr, l1_log) =
        raw_peer(Keypair::generate_ed25519(), None, gated(vec![publish(ChainTopic::Tx, &big2)]));
    let (l2, l2_addr, l2_log) = raw_peer(Keypair::generate_ed25519(), None, gated(vec![]));
    c.dial_addr_of(&l1_addr).await;
    c.dial_addr_of(&l2_addr).await;
    for p in [x, y, l1, l2] {
        c.connected_to(p).await;
    }
    for t in [ChainTopic::Tx, ChainTopic::Block] {
        mesh_on(&c.handle, t, &[x, y, l1, l2]).await;
    }

    let id = id_of(ChainTopic::Tx, &big1);
    go(&x_log);
    eventually("y's IDONTWANT for x's big list", || told_dont_want(&y_log, &id)).await;
    tokio::time::sleep(SETTLE).await;
    for (name, log) in [("l1", &l1_log), ("l2", &l2_log), ("x", &x_log)] {
        assert!(!told_dont_want(log, &id), "{name} was told c doesn't want the list");
    }

    let id = id_of(ChainTopic::Block, &blk);
    go(&x_log);
    eventually("every mesh peer's IDONTWANT for the block", || {
        [&y_log, &l1_log, &l2_log].iter().all(|log| told_dont_want(log, &id))
    })
    .await;

    let id = id_of(ChainTopic::Tx, &small);
    go(&x_log);
    eventually("c's copy of the small list", || c.copies(&small).len() == 1).await;
    tokio::time::sleep(SETTLE).await;
    for (name, log) in [("x", &x_log), ("y", &y_log), ("l1", &l1_log), ("l2", &l2_log)] {
        assert!(!told_dont_want(log, &id), "{name} was told c doesn't want a small list");
    }

    let id = id_of(ChainTopic::Tx, &big2);
    go(&l1_log);
    eventually("every other mesh peer's IDONTWANT for l1's big list", || {
        [&x_log, &y_log, &l2_log].iter().all(|log| told_dont_want(log, &id))
    })
    .await;
    assert!(!told_dont_want(&l1_log, &id), "its sender");
}

/// Whom c forwards a list to (P61 3.5's second rule): y dialed c and sent
/// it first, and gets c's forward too. As before: l, which c dialed, gets
/// none back of a list it sent first; a block goes back to no sender; and a
/// list whose sender told c it doesn't want it, before sending it, goes back
/// to it neither. z, which dialed c and sends nothing, gets each. (Must fail
/// before P61 3.5 on the first.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_goes_back_to_a_sender_that_dialed_this_host() {
    let c = spawn(Duration::ZERO);
    let (s1, s2, blk, s3) = (list(20), list(21), block(22, 700), list(23));
    let mut id3 = [0u8; 20];
    id3.copy_from_slice(&id_of(ChainTopic::Tx, &s3));
    let mut y_script =
        gated(vec![publish(ChainTopic::Tx, &s1), publish(ChainTopic::Block, &blk), idontwant_rpc(&[id3])]);
    y_script.push((Duration::ZERO, publish(ChainTopic::Tx, &s3)));
    let (y, y_log) = raw_caller(&c, y_script);
    let (z, z_log) = raw_caller(&c, gated(vec![]));
    let (l, l_addr, l_log) = raw_peer(Keypair::generate_ed25519(), None, gated(vec![publish(ChainTopic::Tx, &s2)]));
    c.dial_addr_of(&l_addr).await;
    for p in [y, z, l] {
        c.connected_to(p).await;
    }
    for t in [ChainTopic::Tx, ChainTopic::Block] {
        mesh_on(&c.handle, t, &[y, z, l]).await;
    }

    go(&y_log);
    eventually("c's forward of y's list to z and l", || was_sent(&z_log, &s1) && was_sent(&l_log, &s1)).await;
    eventually("c's forward of y's list back to y", || was_sent(&y_log, &s1)).await;

    go(&l_log);
    eventually("c's forward of l's list to y and z", || was_sent(&y_log, &s2) && was_sent(&z_log, &s2)).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!was_sent(&l_log, &s2), "a list back to l, which c dialed");

    go(&y_log);
    eventually("c's forward of y's block to z and l", || was_sent(&z_log, &blk) && was_sent(&l_log, &blk)).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!was_sent(&y_log, &blk), "a block back to its sender");

    go(&y_log);
    eventually("c's forward of y's last list to z", || was_sent(&z_log, &s3)).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!was_sent(&y_log, &s3), "a list back to a sender that doesn't want it");
}

/// A direct peer keeps gossipsub's rule; P61 3.5's second rule is for mesh
/// peers. v dials its sentry s, and s takes v as a direct peer, as a
/// validator behind sentries and its sentry do: a list v sends s goes to
/// s's mesh but not back to v, and a list from another peer goes to v. Beside
/// it, w, a mesh peer that dialed s, gets its own list back, so the test
/// would see a copy back to v. (Fails before P61 3.5 on w's list only.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_peer_gets_no_list_back() {
    let v_key = Keypair::generate_ed25519();
    let v_id = v_key.public().to_peer_id();
    let s = spawn_with(Duration::ZERO, no_rejects(), |c| c.direct_peers = vec![v_id]);
    let (s1, s2, s3) = (list(30), list(31), list(32));
    let (v, _, v_log) = raw_peer(v_key, Some(s.dial_addr()), gated(vec![publish(ChainTopic::Tx, &s1)]));
    let (w, w_log) = raw_caller(&s, gated(vec![publish(ChainTopic::Tx, &s2)]));
    let (x, x_log) = raw_caller(&s, gated(vec![publish(ChainTopic::Tx, &s3)]));
    for p in [v, w, x] {
        s.connected_to(p).await;
    }
    mesh_on(&s.handle, ChainTopic::Tx, &[w, x]).await;
    assert!(!s.handle.chain_mesh_peers(ChainTopic::Tx).await.unwrap().contains(&v), "a direct peer is in no mesh");

    go(&v_log);
    eventually("s's forward of v's list to its mesh", || was_sent(&w_log, &s1) && was_sent(&x_log, &s1)).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!was_sent(&v_log, &s1), "a list back to the direct peer that sent it");

    go(&x_log);
    eventually("s's forward of x's list to its direct peer", || was_sent(&v_log, &s3)).await;

    go(&w_log);
    eventually("s's forward of w's list back to w", || was_sent(&w_log, &s2)).await;
}

/// P61 3.5's second rule on a pair dialed both ways: c and b each dialed
/// the other, so each counts the other as a peer it dialed (6.5's chosen
/// peer). x dialed c; c's first copy came from x, and c's forward was b's
/// first copy. b's forward still goes back to c, which dialed b, and c's
/// engine takes it as its hold copy. (Must fail before P61 3.5, and with a
/// rule that sends back only to peers a host did not dial.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_dialed_both_ways_gets_the_forward_back_too() {
    let (b, c) = (spawn(Duration::ZERO), spawn(Duration::ZERO));
    c.dial(&b).await;
    c.connected_to(b.id).await;
    let _dial = b.handle.dial_tracked_conn(c.id, vec![c.dial_addr()]).await.unwrap().expect("b's own dial of c");
    let directions = |h: &HostHandle| {
        let v = h.peers().borrow().clone();
        (v.inbound, v.outbound)
    };
    eventually("a connection each way", || directions(&b.handle) == (1, 1) && directions(&c.handle) == (1, 1)).await;
    tx_mesh(&c.handle, &[b.id]).await;
    tx_mesh(&b.handle, &[c.id]).await;
    let l = list(6);
    let (x, x_log) = caller(&c, ChainTopic::Tx, &l);
    c.connected_to(x).await;
    go(&x_log);
    eventually("c's hold copy from b", || c.copies(&l).len() == 2).await;
    let got = c.copies(&l);
    assert_eq!((got[0].from, got[0].outbound, hold_only(&got[0])), (x, false, false), "x dialed c");
    assert_eq!((got[1].from, got[1].outbound, hold_only(&got[1])), (b.id, true, true), "c dialed b");
    let at_b = b.copies(&l);
    assert_eq!(at_b.len(), 1);
    assert_eq!((at_b[0].from, at_b[0].outbound), (c.id, true), "b dialed c too: a chosen first copy");
}

/// P61 3.5's first rule counts a peer dialed both ways as one this host
/// dialed: w and c each dialed the other, so a big list's first copy from w
/// starts c's clock, and c's IDONTWANT for it goes as before, to l, which c
/// dialed, and to y, which dialed c. (A rule keyed on whether the sender
/// dialed this host would keep it from l.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_big_lists_first_copy_from_a_peer_dialed_both_ways_brings_idontwants_as_before() {
    let c = spawn(Duration::ZERO);
    let big = big_list(40);
    let (w, w_addr, w_log) =
        raw_peer(Keypair::generate_ed25519(), Some(c.dial_addr()), gated(vec![publish(ChainTopic::Tx, &big)]));
    c.connected_to(w).await;
    c.dial_addr_of(&w_addr).await;
    let directions = |h: &HostHandle| {
        let v = h.peers().borrow().clone();
        (v.inbound, v.outbound)
    };
    // Both of w's connections are open, one each way: c dialed w, and w
    // dialed c (c's only peer yet, so its counts are w's).
    eventually("a connection each way between c and w", || directions(&c.handle) == (1, 1)).await;
    let (y, y_log) = raw_caller(&c, gated(vec![]));
    let (l, l_addr, l_log) = raw_peer(Keypair::generate_ed25519(), None, gated(vec![]));
    c.dial_addr_of(&l_addr).await;
    for p in [y, l] {
        c.connected_to(p).await;
    }
    mesh_on(&c.handle, ChainTopic::Tx, &[w, y, l]).await;

    let id = id_of(ChainTopic::Tx, &big);
    go(&w_log);
    eventually("c's copy", || !c.copies(&big).is_empty()).await;
    let first = &c.copies(&big)[0];
    assert_eq!((first.from, first.outbound), (w, true), "w's copy, from a peer c dialed");
    eventually("c's IDONTWANTs to l and y", || told_dont_want(&l_log, &id) && told_dont_want(&y_log, &id)).await;
    // w's two connections stayed up through it: with y's (in) and l's
    // (out), two each way.
    assert_eq!(directions(&c.handle), (2, 2), "c's connections, by who dialed them");
}

/// P61 3.5's second rule for every sender that dialed c, not the first
/// alone: y1's copy came first, and y2's before c's verdict, both from
/// peers that dialed c, and both get c's forward back. l's came then too,
/// from a peer c dialed, and gets none; z, which sent nothing, gets it.
/// (Must fail before P61 3.5.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_sender_that_dialed_this_host_gets_the_list_back() {
    let c = spawn_with(Duration::from_secs(2), no_rejects(), slow_verdicts);
    let lst = list(41);
    let (y1, y1_log) = raw_caller(&c, gated(vec![publish(ChainTopic::Tx, &lst)]));
    let (y2, y2_log) = raw_caller(&c, gated(vec![publish(ChainTopic::Tx, &lst)]));
    let (z, z_log) = raw_caller(&c, gated(vec![]));
    let (l, l_addr, l_log) = raw_peer(Keypair::generate_ed25519(), None, gated(vec![publish(ChainTopic::Tx, &lst)]));
    c.dial_addr_of(&l_addr).await;
    for p in [y1, y2, z, l] {
        c.connected_to(p).await;
    }
    mesh_on(&c.handle, ChainTopic::Tx, &[y1, y2, z, l]).await;

    go(&y1_log);
    eventually("c's first copy, y1's", || c.copies(&lst).len() == 1).await;
    // Before c's verdict, 2 s after y1's copy came.
    go(&y2_log);
    go(&l_log);
    eventually("c's forward to z", || was_sent(&z_log, &lst)).await;
    eventually("c's forward back to y1 and y2", || was_sent(&y1_log, &lst) && was_sent(&y2_log, &lst)).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!was_sent(&l_log, &lst), "a list back to l, which c dialed");
    assert_eq!(c.copies(&lst)[0].from, y1, "y1's copy first");
}
