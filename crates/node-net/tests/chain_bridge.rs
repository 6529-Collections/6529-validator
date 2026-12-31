//! The engine's side of the hosts (`node_net::chain::bridge`) between two
//! real `P2pNetwork`s over `/memory`: a node's own block reaches the other
//! node's driver inbox with a ticket, and the driver's verdict goes back to
//! the host that delivered it; the pool's own items reach the transaction
//! inbox the same way, and the node's own attestations the attestations
//! inbox; a devnet's champion signing messages reach the other node's duty;
//! sync's request goes out, and a peer's request comes in as an API
//! command for the driver's pass. The driver here is the test: it takes
//! the inboxes as a pass would.

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::{Network, PeerRef};
use node_net::chain::bridge::ChainNet;
use node_net::chain::{ChainHost, ChainParams, ChainSink};
use node_net::P2pNetwork;
use p2p::chain::ChainRequest;
use p2p::{ChainMessage, ChainTopic, HostConfig, HostError, Identity, PeerId, VotePiece, VoteSchedule};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chain_node::driver::chain::{BlockCopy, Chain, ChainError, Gossip, Moved, Out};
use chain_node::driver::inbox::{SyncFailure, SyncResult};
use chain_node::driver::ports::NetPort;
use chain_node::driver::vote_shell::Forward;
use chain_node::driver::{Caps, Inboxes, Peer};
use chain_node::shell::port::list_gossip;
use chain_node::shell::run::{AtNext, ListVerdict, Shell};
use chain_node::sm::forkchoice::{ChainCheckpoint, Roster};
use chain_node::sm::mempool::{Cfg, Namespace, Rules as MempoolRules, Tx};
use chain_node::store::mem::MemStore;
use chain_tx::codes::Reject;
use chain_tx::consensus::{ChainVote, CommitteeAggregate};
use chain_tx::hash::keccak256;
use chain_tx::rules::Rules;

const TAG: [u8; 8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];

/// The chain type the inboxes carry commands for. These tests never run a
/// pass, so nothing calls it.
struct NoChain(MemStore);

/// Its finalization, which no pass makes.
struct NoFinality;

impl Chain for NoChain {
    type Store = MemStore;
    type Finalization = NoFinality;
    fn receive(&mut self, _: BlockCopy, _: u64, _: &mut dyn FnMut(Gossip)) -> Result<Vec<Out>, ChainError> {
        unreachable!("no pass runs")
    }
    fn keep(&mut self, _: &[u8; 32], _: u64) -> Result<Vec<Out>, ChainError> {
        unreachable!("no pass runs")
    }
    fn discard(&mut self, _: &[u8; 32]) -> Vec<Out> {
        unreachable!("no pass runs")
    }
    fn slot_began(&mut self, _: u64) -> Result<Vec<Out>, ChainError> {
        unreachable!("no pass runs")
    }
    fn tdh_ready(&mut self) -> Result<Vec<Out>, ChainError> {
        unreachable!("no pass runs")
    }
    fn lists_key(&self, _: &chain_exec::daily::TdhDailyApply) -> [u8; 32] {
        unreachable!("no pass runs")
    }
    fn lists_match(&self, _: &chain_exec::daily::TdhDailyApply, _: &chain_exec::tdh::Lists) -> bool {
        unreachable!("no pass runs")
    }
    fn trust_through(&mut self, _: u64) {
        unreachable!("no pass runs")
    }
    fn trust_roots(&mut self, _: (u64, [u8; 32]), _: Vec<[u8; 32]>) {
        unreachable!("no pass runs")
    }
    fn set_head(&mut self, _: &[u8; 32]) -> Result<Moved, ChainError> {
        unreachable!("no pass runs")
    }
    fn finalize(&mut self, _: &[u8; 32]) -> Result<NoFinality, ChainError> {
        unreachable!("no pass runs")
    }
    fn weights(&mut self, _: ChainCheckpoint) -> Result<Option<Roster>, ChainError> {
        unreachable!("no pass runs")
    }
    fn store(&self) -> &MemStore {
        &self.0
    }
    fn store_mut(&mut self) -> &mut MemStore {
        &mut self.0
    }
}

struct Side {
    node: Node,
    inboxes: Arc<Inboxes<NoChain>>,
    bridge: Arc<ChainNet<NoChain>>,
    hosts: Arc<Hosts>,
}

/// The bridge as the network's sink, keeping each host that is up, so a
/// test can ask a host itself whether it is ready.
struct Hosts {
    bridge: Arc<ChainNet<NoChain>>,
    up: Mutex<Vec<ChainHost>>,
}

impl Hosts {
    fn new(bridge: &Arc<ChainNet<NoChain>>) -> Arc<Hosts> {
        Arc::new(Hosts { bridge: bridge.clone(), up: Mutex::default() })
    }

    /// The host that sends the node's own items, or a home's onion host.
    fn get(&self, own: bool) -> ChainHost {
        self.up.lock().unwrap().iter().rev().find(|h| h.own == own).expect("the host is up").clone()
    }
}

impl ChainSink for Hosts {
    fn host_up(&self, host: &ChainHost) {
        self.up.lock().unwrap().push(host.clone());
        self.bridge.host_up(host);
    }
    fn message(&self, host: &ChainHost, message: ChainMessage) {
        self.bridge.message(host, message);
    }
    fn request(&self, host: &ChainHost, request: ChainRequest) {
        self.bridge.request(host, request);
    }
    fn host_gone(&self, id: u64) {
        self.up.lock().unwrap().retain(|h| h.id != id);
        self.bridge.host_gone(id);
    }
    fn vote(&self, host: &ChainHost, piece: VotePiece) {
        self.bridge.vote(host, piece);
    }
    fn hold_copies(&self) -> u64 {
        self.bridge.hold_copies()
    }
}

fn side(name: &str) -> Side {
    side_with(name, true)
}

/// A side whose bridge has its driver's inboxes when `attached`; else, as
/// a node whose chain is still opening, none.
fn side_with(name: &str, attached: bool) -> Side {
    side_config(name, attached, |_| {})
}

/// [`side_with`], its host's configuration changed by `tweak`.
fn side_config(name: &str, attached: bool, tweak: impl FnOnce(&mut HostConfig)) -> Side {
    side_caps(name, attached, Caps::default(), false, tweak)
}

/// A side whose host has no Kademlia, for a test that depends on who dialed
/// whom: through it two sides can find each other at a third, and dial.
fn side_no_kad(name: &str) -> Side {
    side_config(name, true, |c| c.kademlia = false)
}

/// A side whose hosts carry a devnet's champion signing topic when
/// `champion_keys`, as a genesis that names a committee turns it on.
fn side_keys(name: &str, champion_keys: bool) -> Side {
    side_caps(name, true, Caps::default(), champion_keys, |_| {})
}

/// [`side_config`], its driver's inboxes of `caps`, its hosts carrying
/// chain-champion-keys when `champion_keys`.
fn side_caps(name: &str, attached: bool, caps: Caps, champion_keys: bool, tweak: impl FnOnce(&mut HostConfig)) -> Side {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    tweak(&mut hc);
    let dir = tmp(name);
    let net = Arc::new(P2pNetwork::with_host_config(params(config(Mode::Rack), &dir), hc));
    let inboxes = Arc::new(Inboxes::new(caps));
    let bridge = ChainNet::new();
    if attached {
        assert!(bridge.attach(inboxes.clone()));
        assert!(!bridge.attach(inboxes.clone()), "the inboxes are set once");
    }
    let hosts = Hosts::new(&bridge);
    net.set_chain(ChainParams { tag: TAG, sink: hosts.clone(), champion_keys });
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    let id = net.local_peer().unwrap();
    eventually("the host is up", || bridge.hosts() == 1);
    Side { node: Node { net, fake, addr, id }, inboxes, bridge, hosts }
}

/// Publishes until the other side's inbox holds it (the mesh forms in a
/// few heartbeats; a publish without a mesh peer fails).
fn deliver(from: &Side, to: &Side, topic: ChainTopic, data: &[u8], held: impl Fn(&Side) -> bool) {
    eventually("the other side's inbox holds it", || {
        if !held(to) {
            from.bridge.publish(topic, data.to_vec());
            std::thread::sleep(Duration::from_millis(200));
        }
        held(to)
    });
}

#[test]
fn a_block_crosses_to_the_driver_and_its_verdict_goes_back() {
    let (a, b) = (side("bridge-a"), side("bridge-b"));
    b.node.dial(&a.node);
    eventually("connected", || a.node.net.peers().len() == 1 && b.node.net.peers().len() == 1);

    // Each side's sync sees the other: b dialed a, which listens on a
    // memory address, no onion.
    eventually("b sees a as an outbound rack", || {
        b.bridge.peers()
            == vec![node_net::chain::bridge::BridgePeer {
                peer: Peer::Net(a.node.id.0.clone()),
                outbound: true,
                rack: true,
            }]
    });
    eventually("a sees b, inbound", || {
        a.bridge.peers()
            == vec![node_net::chain::bridge::BridgePeer {
                peer: Peer::Net(b.node.id.0.clone()),
                outbound: false,
                rack: false,
            }]
    });

    let block = vec![0xb1; 700];
    deliver(&a, &b, ChainTopic::Block, &block, |s| !s.inboxes.blocks.is_empty());
    let got = b.inboxes.blocks.take();
    assert_eq!(got.len(), 1, "one copy, one ticket");
    let (from, r) = &got[0];
    assert_eq!(from, &Peer::Net(a.node.id.0.clone()));
    assert_eq!(r.bytes, block);
    let ticket = r.ticket.expect("a copy within its verdict time has a ticket");
    let mut port = b.bridge.port();
    port.verdict(ticket, Gossip::Accept);
    eventually("the verdict reached the host", || b.bridge.counts().verdicts == 1);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(b.bridge.counts().verdicts_late, 0, "the host still waited for it");
    // A second verdict on the ticket goes nowhere.
    port.verdict(ticket, Gossip::Reject);
    assert_eq!(b.bridge.counts().verdicts, 1);
    assert!(a.inboxes.blocks.is_empty(), "a's own block never comes back to a's driver");

    // The pool's own items go out as a list; it reaches the transaction
    // inbox with a ticket, marked chosen: b dialed a. The mempool's
    // verdict goes back the same way.
    let item = vec![0x40, 1, 2, 3];
    let list = p2p::chain::encode_list(std::slice::from_ref(&item));
    let mut a_port = a.bridge.port();
    eventually("b's transaction inbox holds the list", || {
        if b.inboxes.txs.is_empty() {
            a_port.publish_pool(vec![item.clone()]);
            std::thread::sleep(Duration::from_millis(200));
        }
        !b.inboxes.txs.is_empty()
    });
    let txs = b.inboxes.txs.take();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].1.bytes, list);
    assert!(txs[0].1.chosen, "a list from a peer this node dialed");
    port.verdict(txs[0].1.ticket.expect("a ticket"), Gossip::Accept);
    eventually("the list's verdict reached the host", || b.bridge.counts().verdicts == 2);
    assert_eq!(b.bridge.counts().tx_lists, 1);
    assert!(a.bridge.counts().published >= 2);
    a.node.net.shutdown();
    b.node.net.shutdown();
}

/// A stand-in attestation (rule version 5) of `len` bytes, 211 or 495,
/// made distinct by `n`: version 1, and hasItem as its length says.
fn attestation(n: u8, len: usize) -> Vec<u8> {
    let mut a = vec![n; len];
    a[0] = p2p::chain::ATTEST_VERSION;
    a[p2p::chain::ATTEST_BYTES - 1] = u8::from(len > p2p::chain::ATTEST_BYTES);
    a
}

/// Rule version 5: an attestation the duties hand the port
/// (`NetPort::publish_attest`) goes out on chain-tdh-attest, counted apart
/// from blocks and lists, and reaches the other node's attestations inbox
/// with a ticket; the duties' verdict goes back to the host that delivered
/// it, as a list's does. One the inbox can't take (here its one place is
/// held) is Ignore at once, and counted.
#[test]
fn an_attestation_crosses_to_the_attestations_inbox_and_its_verdict_goes_back() {
    let a = side("bridge-attest-a");
    let caps = Caps { attests: 1, attests_per_peer: 1, ..Caps::default() };
    let b = side_caps("bridge-attest-b", true, caps, false, |_| {});
    b.node.dial(&a.node);
    eventually("connected", || a.node.net.peers().len() == 1 && b.node.net.peers().len() == 1);
    let (first, second) = (attestation(1, 495), attestation(2, 211));
    let mut a_port = a.bridge.port();
    eventually("b's attestations inbox holds it", || {
        if b.inboxes.attests.is_empty() {
            a_port.publish_attest(first.clone());
            std::thread::sleep(Duration::from_millis(200));
        }
        !b.inboxes.attests.is_empty()
    });
    // The inbox's one place is held: the next is Ignore at once.
    a_port.publish_attest(second.clone());
    eventually("the second dropped, Ignore", || {
        let c = b.bridge.counts();
        c.attests_dropped == 1 && c.verdicts == 1
    });
    let got = b.inboxes.attests.take();
    assert_eq!(got.len(), 1, "one copy, one ticket");
    let (from, at) = &got[0];
    assert_eq!(from, &Peer::Net(a.node.id.0.clone()));
    assert_eq!(at.bytes, first);
    let ticket = at.ticket.expect("a copy within its verdict time has a ticket");
    b.bridge.port().verdict(ticket, Gossip::Accept);
    eventually("the verdict reached the host", || b.bridge.counts().verdicts == 2);
    std::thread::sleep(Duration::from_millis(300));
    let (ac, bc) = (a.bridge.counts(), b.bridge.counts());
    assert_eq!(bc.verdicts_late, 0, "the host still waited for both");
    assert_eq!((bc.attests, bc.attests_dropped, bc.tx_lists, bc.blocks_dropped), (2, 1, 0, 0), "{bc:?}");
    assert!(b.inboxes.txs.is_empty() && b.inboxes.blocks.is_empty(), "an attestation went to another inbox");
    assert!(ac.attests_published >= 2, "{ac:?}");
    assert_eq!((ac.published, ac.publish_failed), (0, 0), "attestations are counted apart: {ac:?}");
    assert!(a.inboxes.attests.is_empty(), "a's own attestation never comes back to a's duties");
    a.node.net.shutdown();
    b.node.net.shutdown();
}

/// With no host up, an own attestation goes nowhere and is counted so,
/// apart from blocks and lists.
#[test]
fn an_attestation_with_no_host_up_is_counted_failed() {
    let bridge = ChainNet::<NoChain>::new();
    assert!(bridge.attach(Arc::new(Inboxes::new(Caps::default()))));
    bridge.port().publish_attest(attestation(3, 211));
    let c = bridge.counts();
    assert_eq!((c.attests_failed, c.attests_published, c.publish_failed), (1, 0, 0), "{c:?}");
}

/// A devnet's champion signing topic, on at both nodes (`ChainParams`'
/// `champion_keys`, which a genesis that names a committee turns on): a
/// message the duty hands the port (`NetPort::publish_champion_keys`)
/// reaches the other node's duty (`NetPort::take_champion_keys`) once and
/// as sent, Accept goes back at once to the host that delivered it (the
/// signing service checks its messages itself), and no driver inbox sees it.
#[test]
fn a_champion_message_reaches_the_duty_on_a_devnet_host() {
    let a = side_keys("bridge-champion-a", true);
    let b = side_keys("bridge-champion-b", true);
    b.node.dial(&a.node);
    eventually("connected", || a.node.net.peers().len() == 1 && b.node.net.peers().len() == 1);
    // Each duty took once, as a running duty takes on each pass: until a
    // duty took any, none waits for it.
    let (mut a_port, mut b_port) = (a.bridge.port(), b.bridge.port());
    assert!(a_port.take_champion_keys().is_empty() && b_port.take_champion_keys().is_empty());
    // A first byte the hosts take: key creation's round 1 kind, 1.
    let mut sent = vec![0xc4; 300];
    sent[0] = 1;
    // Sent until it reaches b: the mesh forms in a few heartbeats, and a
    // publish with no mesh peer fails.
    let end = std::time::Instant::now() + Duration::from_secs(30);
    let got = loop {
        a_port.publish_champion_keys(sent.clone());
        std::thread::sleep(Duration::from_millis(200));
        let got = b_port.take_champion_keys();
        if !got.is_empty() {
            break got;
        }
        assert!(std::time::Instant::now() < end, "b's duty never took a's message");
    };
    assert_eq!(got, [sent], "b's duty took a's message once, as sent");
    eventually("b's Accept went back to its host", || b.bridge.counts().verdicts == 1);
    std::thread::sleep(Duration::from_millis(300));
    assert!(b_port.take_champion_keys().is_empty(), "one copy reached b's duty");
    assert!(b.inboxes.blocks.is_empty() && b.inboxes.txs.is_empty(), "a driver inbox took it");
    assert!(b.inboxes.attests.is_empty(), "the attestations inbox took it");
    assert!(a_port.take_champion_keys().is_empty(), "a's own message never comes back to a's duty");
    // Counted apart from blocks, lists and attestations, at both ends.
    let (ac, bc) = (a.bridge.counts(), b.bridge.counts());
    assert_eq!((bc.champion, bc.champion_dropped, bc.tx_lists, bc.attests), (1, 0, 0, 0), "{bc:?}");
    assert!(ac.champion_published >= 1, "{ac:?}");
    assert_eq!((ac.published, ac.publish_failed, ac.attests_failed), (0, 0, 0), "{ac:?}");
    a.node.net.shutdown();
    b.node.net.shutdown();
}

/// A stand-in head for a node's mempool shell: every transaction
/// admissible, each the first nonce of a namespace of its own.
struct AnyTx(Rules);

impl AtNext for AnyTx {
    fn slot_ms(&self) -> u64 {
        1_000_000
    }
    fn rules(&self) -> &Rules {
        &self.0
    }
    fn base_fees(&self) -> (u128, u128) {
        (1, 1)
    }
    fn envelope(&self, signed_tx: &[u8]) -> Option<Result<Tx, Reject>> {
        let tx_id = keccak256(signed_tx);
        Some(Ok(Tx {
            tx_id,
            ns: Namespace { principal: [0; 32], key_id: tx_id, lane: 0 },
            nonce: 0,
            max_fee: 1_000_000,
            tip_per_ru: 0,
            bytes: signed_tx.len() as u32,
            max_work: 100,
            expires_at: u64::MAX,
        }))
    }
    fn next_nonce(&self, _: &Namespace) -> Option<u64> {
        Some(0)
    }
    fn admit(&self, _: &[&[u8]], _: &[u8]) -> Option<Result<(), Reject>> {
        Some(Ok(()))
    }
    fn auth(&self, _: &[u8]) -> Option<Result<(), Reject>> {
        Some(Ok(()))
    }
    fn fault(&self, _: &[u8]) -> Option<Result<(), Reject>> {
        Some(Ok(()))
    }
    fn in_order(&self, a: &[&[u8]], f: &[&[u8]], t: &[&[u8]]) -> Option<[Vec<bool>; 3]> {
        Some([vec![true; a.len()], vec![true; f.len()], vec![true; t.len()]])
    }
}

/// A stand-in signed transfer, a transfer's size: the SignedTx schema ID,
/// then `n`.
fn transfer(n: u8) -> Vec<u8> {
    let mut t = vec![n; 342];
    t[..2].copy_from_slice(&0x4001u16.to_be_bytes());
    t
}

/// rc.20: a transfer crosses a node in between. A, B and C in a line (B
/// dials A, C dials B, A and C never meet). A publishes a one-transfer
/// list, as a home sends its own transfer. B's driver, a mempool shell over
/// a stand-in head, takes it, and its verdict goes back as the port gives
/// it (`list_gossip`): Accept, so gossipsub forwards the list, and C's
/// driver gets it from B. B publishes nothing of its own. Before, every
/// list was Ignore, and B published the transfer again as its own list,
/// the same bytes gossipsub had just taken from A, which it refused as a
/// duplicate: the transfer stopped at B, as the stuck transfers of 16 Nov
/// stopped at the sentries. (Must-fail with `list_gossip` giving Ignore
/// for Accept.)
#[test]
fn a_transfer_crosses_a_node_in_between() {
    let (a, b, c) = (side_no_kad("bridge-line-a"), side_no_kad("bridge-line-b"), side_no_kad("bridge-line-c"));
    b.node.dial(&a.node);
    c.node.dial(&b.node);
    eventually("a line", || {
        a.node.net.peers().len() == 1 && b.node.net.peers().len() == 2 && c.node.net.peers().len() == 1
    });
    let own_log = tmp("bridge-line-b-pool").join("mempool").join("own.log");
    let rules = MempoolRules { nonce_window: 16, hold_ms: 100, hold_random_wait_ms: 0 };
    let mut shell = Shell::open(&own_log, Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    let head = AnyTx(Rules::v1([7; 32]));
    let (mut a_port, mut b_port) = (a.bridge.port(), b.bridge.port());
    let from_b = Peer::Net(b.node.id.0.clone());
    let (mut sent, mut verdicts) = (Vec::new(), Vec::new());
    let end = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        // A fresh transfer each try, until the meshes have formed.
        let tx = transfer(sent.len() as u8);
        a_port.publish_pool(vec![tx.clone()]);
        sent.push(p2p::chain::encode_list(&[tx]));
        std::thread::sleep(Duration::from_millis(300));
        // B's pass, as the shell's port runs it.
        for (peer, l) in b.inboxes.txs.take() {
            let Peer::Net(id) = &peer else { continue };
            let v = shell.list(&head, keccak256(id.as_bytes()), l.chosen, &l.bytes, now_ms());
            verdicts.push(v);
            if let Some(t) = l.ticket {
                b_port.verdict(t, list_gossip(v));
            }
        }
        for items in shell.take_list_items() {
            b_port.publish_pool(items);
        }
        std::thread::sleep(Duration::from_millis(300));
        if c.inboxes.txs.take().iter().any(|(p, l)| *p == from_b && sent.contains(&l.bytes)) {
            break;
        }
        assert!(std::time::Instant::now() < end, "C never got a transfer A published; B judged {verdicts:?}");
    }
    assert!(!verdicts.is_empty() && verdicts.iter().all(|v| *v == ListVerdict::Accept), "{verdicts:?}");
    assert_eq!(b.bridge.counts().published, 0, "B sends none of it again");
    for x in [&a, &b, &c] {
        x.node.net.shutdown();
    }
}

/// B's pass over its transaction inbox, as the shell's port runs it: each
/// list judged, its verdict sent back when `on_time`, then the shell's own
/// lists published. Returns each list's bytes and verdict.
fn pass(
    b: &Side,
    shell: &mut Shell,
    head: &AnyTx,
    port: &mut Box<dyn NetPort>,
    on_time: bool,
) -> Vec<(Vec<u8>, ListVerdict)> {
    let mut judged = Vec::new();
    for (peer, l) in b.inboxes.txs.take() {
        let Peer::Net(id) = &peer else { continue };
        let v = shell.list(head, keccak256(id.as_bytes()), l.chosen, &l.bytes, now_ms());
        if let (true, Some(t)) = (on_time, l.ticket) {
            port.verdict(t, list_gossip(v));
        }
        judged.push((l.bytes, v));
    }
    for items in shell.take_list_items() {
        port.publish_pool(items);
    }
    judged
}

/// rc.20: a transfer still crosses when the first node's verdict comes too
/// late. In the line A, B, C, B takes A's one-transfer list, but its
/// verdict never goes back within its second, so B's host counts it as
/// Ignore and forwards nothing, as when every first hop is busy past its
/// verdict time. B's shell offers the list again `AGAIN_MS` later, exactly
/// as it came. Gossipsub has let the list's id go by then (B's duplicate
/// cache is 1 s here, and a later list makes it drop expired ids), so B
/// sends it, and C gets it from B. (Must-fail with `take_again` giving
/// nothing, or the bridge's `resend_pool` sending nothing.)
#[test]
fn a_transfer_whose_first_verdict_came_too_late_goes_on_later() {
    use chain_node::shell::run::AGAIN_MS;
    let a = side_no_kad("bridge-late-a");
    let b = side_config("bridge-late-b", true, |c| {
        c.kademlia = false;
        c.duplicate_cache_time = Duration::from_millis(1_000);
    });
    let c = side_no_kad("bridge-late-c");
    b.node.dial(&a.node);
    c.node.dial(&b.node);
    eventually("a line", || {
        a.node.net.peers().len() == 1 && b.node.net.peers().len() == 2 && c.node.net.peers().len() == 1
    });
    let own_log = tmp("bridge-late-b-pool").join("mempool").join("own.log");
    let rules = MempoolRules { nonce_window: 16, hold_ms: 100, hold_random_wait_ms: 0 };
    let mut shell = Shell::open(&own_log, Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
    let head = AnyTx(Rules::v1([7; 32]));
    let (mut a_port, mut b_port) = (a.bridge.port(), b.bridge.port());
    let from_b = Peer::Net(b.node.id.0.clone());
    let at_c = |want: &[u8]| c.inboxes.txs.take().iter().any(|(p, l)| *p == from_b && l.bytes == want);
    // Transfers on time until one crosses: the meshes have formed.
    let end = std::time::Instant::now() + Duration::from_secs(30);
    for n in 0u8.. {
        let tx = transfer(n);
        a_port.publish_pool(vec![tx.clone()]);
        std::thread::sleep(Duration::from_millis(300));
        pass(&b, &mut shell, &head, &mut b_port, true);
        std::thread::sleep(Duration::from_millis(300));
        if at_c(&p2p::chain::encode_list(&[tx])) {
            break;
        }
        assert!(std::time::Instant::now() < end, "no transfer crossed on time");
    }
    // One whose verdict at B never goes back.
    let late = transfer(200);
    let want = p2p::chain::encode_list(std::slice::from_ref(&late));
    a_port.publish_pool(vec![late]);
    let mut taken_at = None;
    eventually("B takes the late transfer", || {
        let judged = pass(&b, &mut shell, &head, &mut b_port, false);
        if judged.iter().any(|(l, v)| *l == want && *v == ListVerdict::Accept) {
            taken_at = Some(now_ms());
        }
        taken_at.is_some()
    });
    // Past its verdict time and B's duplicate cache: C hasn't got it.
    std::thread::sleep(Duration::from_millis(2_500));
    assert!(!at_c(&want), "B forwarded a list it gave no verdict");
    // A later list through B, on time: gossipsub drops the expired ids.
    let later = p2p::chain::encode_list(&[transfer(201)]);
    a_port.publish_pool(vec![transfer(201)]);
    eventually("B takes the later one", || {
        pass(&b, &mut shell, &head, &mut b_port, true).iter().any(|(l, _)| *l == later)
    });
    // B's pass AGAIN_MS after it took the late one: it and the lists before
    // it are offered again. B's host forwarded those in time and refuses
    // them as sent already, unless a slow machine made one late too.
    let again = shell.take_again(taken_at.unwrap() + AGAIN_MS);
    assert!(again.len() >= 2, "the lists on time and the late one: {}", again.len());
    for items in again {
        b_port.resend_pool(items);
    }
    let end = std::time::Instant::now() + Duration::from_secs(15);
    while !at_c(&want) {
        assert!(std::time::Instant::now() < end, "C never got the late transfer from B");
        std::thread::sleep(Duration::from_millis(100));
    }
    eventually("the late list counted as gone out again", || b.bridge.counts().resent >= 1);
    for x in [&a, &b, &c] {
        x.node.net.shutdown();
    }
}

/// P61 6.5 past gossipsub's duplicate drop (the waves devnet's w12, 23
/// Nov): X only dials out, to B and C, and C dialed B. X publishes a
/// one-transfer list. B's and C's drivers, mempool shells over a stand-in
/// head, each get their first copy from X, which dialed them: the transfer
/// is held with no clock. B judges first, so its verdict forwards the list
/// to C before C's own goes to B. B is a peer C dialed: its copy reaches
/// C's inbox as a hold copy, chosen and with no ticket, and C's pass starts
/// the transfer's clock from it. (Must fail before the hold copy: C's inbox
/// held X's copy alone, and the transfer never became eligible at C, as
/// w12's two transactions never did anywhere but at the node that sent
/// them.)
#[test]
fn a_transfer_from_a_node_that_only_dials_out_starts_the_hold_through_a_dialed_peer() {
    let (x, b, c) = (side_no_kad("bridge-hold-x"), side_no_kad("bridge-hold-b"), side_no_kad("bridge-hold-c"));
    c.node.dial(&b.node);
    x.node.dial(&b.node);
    x.node.dial(&c.node);
    eventually("x, b and c connected", || [&x, &b, &c].iter().all(|s| s.node.net.peers().len() == 2));
    let rules = MempoolRules { nonce_window: 16, hold_ms: 100, hold_random_wait_ms: 0 };
    let open = |name: &str| {
        let own_log = tmp(name).join("mempool").join("own.log");
        Shell::open(&own_log, Cfg::new([3; 32]), rules, 1, 1).unwrap().0
    };
    let (mut b_shell, mut c_shell) = (open("bridge-hold-b-pool"), open("bridge-hold-c-pool"));
    let head = AnyTx(Rules::v1([7; 32]));
    let (mut x_port, mut b_port, mut c_port) = (x.bridge.port(), b.bridge.port(), c.bridge.port());
    let from = |s: &Side| Peer::Net(s.node.id.0.clone());
    let end = std::time::Instant::now() + Duration::from_secs(30);
    for n in 0u8.. {
        // A fresh transfer each try, until the meshes have formed.
        let tx = transfer(n);
        let want = p2p::chain::encode_list(std::slice::from_ref(&tx));
        x_port.publish_pool(vec![tx.clone()]);
        // B's pass once X's copy is in: its Accept forwards the list.
        let b_by = std::time::Instant::now() + Duration::from_millis(800);
        let mut b_took = false;
        while !b_took && std::time::Instant::now() < b_by {
            std::thread::sleep(Duration::from_millis(20));
            b_took = pass(&b, &mut b_shell, &head, &mut b_port, true).iter().any(|(l, _)| *l == want);
        }
        // C's pass within its verdict time (1 s): X's copy and B's hold copy.
        std::thread::sleep(Duration::from_millis(300));
        let mut copies = Vec::new();
        for (peer, l) in c.inboxes.txs.take() {
            let Peer::Net(id) = &peer else { continue };
            let v =
                c_shell.list_from(&head, keccak256(id.as_bytes()), l.chosen, &l.bytes, now_ms(), l.ticket.is_some());
            if let Some(t) = l.ticket {
                c_port.verdict(t, list_gossip(v));
            }
            if l.bytes == want {
                copies.push((peer, l.chosen, l.ticket.is_some()));
            }
        }
        if b_took && copies.len() == 2 {
            assert_eq!(copies[0], (from(&x), false, true), "X's copy first, from a peer that dialed C");
            assert_eq!(copies[1], (from(&b), true, false), "B's hold copy: chosen, no ticket");
            let eligible = c_shell.mempool().eligible_at(&keccak256(&tx));
            assert!(eligible.is_some(), "C's clock started from B's copy");
            break;
        }
        assert!(
            std::time::Instant::now() < end,
            "C never got a hold copy of X's transfer from B (copies at C: {copies:?}, B took it: {b_took})"
        );
    }
    assert!(c.bridge.counts().tx_hold_copies >= 1, "{:?}", c.bridge.counts());
    assert_eq!(b.bridge.counts().tx_hold_copies, 0, "B dialed no one");
    for s in [&x, &b, &c] {
        s.node.net.shutdown();
    }
}

/// A home's two hosts: O dialed the onion host, and the session host dialed
/// S. A list O sends reaches the home's inbox first, from a peer that
/// dialed in. The same list from S then reaches the session host, from a
/// peer the home chose: it goes to the inbox as a hold copy, chosen and
/// with no ticket, so the clock starts, once. That holds while O's copy
/// waits for its verdict (its ticket joined) and after it was accepted;
/// after a reject no hold copy goes. Before, the bridge took S's copy for
/// a copy of a message another host had delivered and dropped it. (Must
/// fail before the hold copy.)
#[test]
fn a_homes_session_host_copy_after_its_onion_hosts_goes_on_for_the_hold() {
    let (s, o) = (side("bridge-hold-home-s"), side("bridge-hold-home-o"));
    let inboxes = Arc::new(Inboxes::new(Caps::default()));
    let bridge = ChainNet::<NoChain>::new();
    assert!(bridge.attach(inboxes.clone()));
    let chain = ChainParams { tag: TAG, sink: bridge.clone(), champion_keys: false };
    let home = Home::with_chain("bridge-hold-home", vec![s.node.dial_addr()], vec![], chain);
    o.node.net.dial(home.onion_dial()).unwrap();
    eventually("both hosts up", || bridge.hosts() == 2 && bridge.own_hosts() == 1);
    eventually("S and the session host, O and the onion host", || {
        s.node.net.peers().contains(&home.session) && o.node.net.peers().contains(&home.onion())
    });
    let (mut s_port, mut o_port) = (s.bridge.port(), o.bridge.port());
    let (from_s, from_o) = (Peer::Net(s.node.id.0.clone()), Peer::Net(o.node.id.0.clone()));
    // Each mesh formed: fresh transfers until one from each is in.
    let mut n = 0u8;
    for (port, who) in [(&mut s_port, &from_s), (&mut o_port, &from_o)] {
        eventually("a transfer reaches the home", || {
            port.publish_pool(vec![transfer(n)]);
            n += 1;
            std::thread::sleep(Duration::from_millis(200));
            inboxes.txs.take().iter().any(|(p, _)| p == who)
        });
    }
    // O's copy first; then, with O's ticket waiting, judged Accept, or
    // judged Reject, S's copy of the same list.
    for (n, verdict) in [(200u8, None), (201, Some(Gossip::Accept)), (202, Some(Gossip::Reject))] {
        let tx = transfer(n);
        let want = p2p::chain::encode_list(std::slice::from_ref(&tx));
        let mut got = Vec::new();
        let take = |got: &mut Vec<(Peer, bool, Option<u64>)>| {
            let lists = inboxes.txs.take().into_iter().filter(|(_, l)| l.bytes == want);
            got.extend(lists.map(|(p, l)| (p, l.chosen, l.ticket)));
        };
        o_port.publish_pool(vec![tx.clone()]);
        eventually("O's copy in the home's inbox", || {
            take(&mut got);
            !got.is_empty()
        });
        let ticket = got[0].2.expect("O's copy has a ticket");
        assert_eq!(got[0], (from_o.clone(), false, Some(ticket)), "the first copy came in");
        if let Some(v) = verdict {
            let before = bridge.counts().verdicts;
            bridge.port().verdict(ticket, v);
            eventually("the verdict went to the onion host", || bridge.counts().verdicts > before);
        }
        let holds = bridge.counts().tx_hold_copies;
        s_port.publish_pool(vec![tx]);
        if verdict == Some(Gossip::Reject) {
            std::thread::sleep(Duration::from_millis(1_000));
            take(&mut got);
            assert_eq!(got.len(), 1, "no hold copy of a rejected list");
            assert_eq!(bridge.counts().tx_hold_copies, holds);
            continue;
        }
        eventually("S's copy in the home's inbox", || {
            take(&mut got);
            got.len() == 2
        });
        assert_eq!(got[1], (from_s.clone(), true, None), "a hold copy: chosen, no ticket ({verdict:?})");
        std::thread::sleep(Duration::from_millis(500));
        take(&mut got);
        assert_eq!(got.len(), 2, "once");
        assert_eq!(bridge.counts().tx_hold_copies, holds + 1);
    }
    for n in [&s.node.net, &o.node.net, &home.net] {
        n.shutdown();
    }
}

#[test]
fn sync_asks_and_a_peers_request_waits_for_the_pass() {
    let (a, b) = (side("bridge-sync-a"), side("bridge-sync-b"));
    b.node.dial(&a.node);
    eventually("connected", || a.node.net.peers().len() == 1 && b.node.net.peers().len() == 1);

    // b asks a for its status: a's bridge hands the request to a's driver
    // as an API command. A driver that drops it refuses the request, and
    // b's sync inbox hears so under the id the call gave.
    let id = b.bridge.status(&Peer::Net(a.node.id.0.clone()));
    eventually("a's driver holds the request", || !a.inboxes.api.is_empty());
    drop(a.inboxes.api.take());
    eventually("b's sync inbox has the answer", || !b.inboxes.sync.is_empty());
    let answers = b.inboxes.sync.take();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].1.id, id);
    assert_eq!(
        answers[0].1.result,
        SyncResult::Failed(SyncFailure::Refused),
        "a request a driver drops is refused, its stream closed unanswered"
    );

    // A peer that isn't a network peer, or a range that can't be asked,
    // fails at once.
    let own = b.bridge.status(&Peer::Own);
    let none = b.bridge.blocks_by_range(&Peer::Net(a.node.id.0.clone()), 0, 0);
    let answers = b.inboxes.sync.take();
    let failed: Vec<(u64, SyncResult)> = answers.into_iter().map(|(_, a)| (a.id, a.result)).collect();
    assert_eq!(
        failed,
        vec![(own, SyncResult::Failed(SyncFailure::Refused)), (none, SyncResult::Failed(SyncFailure::Refused))]
    );
    a.node.net.shutdown();
    b.node.net.shutdown();
}

/// A node whose chain is still opening (its bridge has no driver yet)
/// refuses every chain request: the asker hears Refused, not a timeout, so
/// its sync skips the node for a moment and doesn't rest it.
#[test]
fn a_node_whose_chain_is_opening_refuses_its_requests() {
    let (a, b) = (side_with("bridge-opening-a", false), side("bridge-opening-b"));
    b.node.dial(&a.node);
    eventually("connected", || b.node.net.peers().len() == 1);
    let id = b.bridge.status(&Peer::Net(a.node.id.0.clone()));
    eventually("b's sync inbox has the answer", || !b.inboxes.sync.is_empty());
    let answers = b.inboxes.sync.take();
    assert_eq!(answers.len(), 1);
    assert_eq!(answers[0].1.id, id);
    assert_eq!(answers[0].1.result, SyncResult::Failed(SyncFailure::Refused));
}

/// An own block no own host publishes is noted by its slot, so a host that
/// sends no own items serves no block of it (the bridge's `Shown`): with no
/// own host up, and with a session host that has no peer to publish to. A
/// list isn't noted.
#[test]
fn an_own_block_no_host_publishes_is_noted_by_its_slot() {
    let inboxes = Arc::new(Inboxes::new(Caps::default()));
    let bridge = ChainNet::<NoChain>::new();
    assert!(bridge.attach(inboxes.clone()));
    let schedule = vote_schedule();
    bridge.set_vote_schedule(schedule);
    let slot_now = || schedule.slot_at(now_ms());
    bridge.publish(ChainTopic::Tx, vec![1; 10]);
    assert!(bridge.unsent_own_blocks().is_empty(), "a list isn't noted");
    let before = slot_now();
    bridge.publish(ChainTopic::Block, vec![2; 700]);
    let first = bridge.unsent_own_blocks();
    assert!(first.len() == 1 && (before..=slot_now()).contains(&first[0]), "{first:?}");
    // A session host with no peer: its publish fails, and that slot too.
    let chain = ChainParams { tag: TAG, sink: bridge.clone(), champion_keys: false };
    let home = Home::with_chain("bridge-unsent", vec![], vec![], chain);
    eventually("the session host is up", || bridge.own_hosts() == 1);
    eventually("a later slot", || slot_now() > first[0]);
    bridge.publish(ChainTopic::Block, vec![3; 700]);
    eventually("the session host's failed publish is noted", || bridge.unsent_own_blocks().len() == 2);
    assert!(bridge.unsent_own_blocks()[1] > first[0]);
    home.net.shutdown();
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// A vote schedule of 2 s slots, each piece due 1 s into its slot.
fn vote_schedule() -> VoteSchedule {
    VoteSchedule {
        genesis_ms: now_ms() + 500,
        slot_ms: 2_000,
        deadline_ms: 1_000,
        padded_bytes: 466,
        msgs_per_vote_message: 24,
        messages_per_committee: 4,
        forward_bound: 32,
        committees: 1,
        block_send_ms: 250,
        padded_block_bytes: 16_384,
    }
}

/// Waits until every host of `links` has the vote schedule and has its peer
/// in its chain-block mesh, where an unpadded piece goes, then gives a slot
/// whose deadline is 3 to 5 s away. A piece for it can be published once.
fn slot_when_ready(schedule: &VoteSchedule, links: &[(&ChainHost, &PeerRef)]) -> u64 {
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    for (host, peer) in links {
        // A host without a schedule says so before it reads the piece, and
        // one with it refuses these bytes and holds nothing.
        eventually("the host has the vote schedule", || {
            matches!(rt.block_on(host.handle.publish_vote_piece(Vec::new())), Err(HostError::Malformed(_)))
        });
        let peer: PeerId = peer.0.parse().unwrap();
        eventually("the peer is in the host's chain-block mesh", || {
            rt.block_on(host.handle.chain_mesh_peers(ChainTopic::Block)).unwrap().contains(&peer)
        });
    }
    schedule.slot_at(now_ms()) + 2
}

/// Publishes the home's own block through `bridge` until `to`'s driver holds
/// it.
fn deliver_own(bridge: &ChainNet<NoChain>, to: &Side, block: &[u8]) {
    eventually("the session host's peer holds the home's block", || {
        if !to.inboxes.blocks.is_empty() {
            return true;
        }
        bridge.publish(ChainTopic::Block, block.to_vec());
        std::thread::sleep(Duration::from_millis(200));
        !to.inboxes.blocks.is_empty()
    });
}

/// rc.18: a home's onion host passes on a piece from the network that
/// brings a signer not yet reached there, as a node of its own would,
/// whatever the engine's sums say. They are shared with the session host
/// and hold the home's own vote already, so the engine says nothing of the
/// home's piece; the one host that never passed it on would be the home's.
/// O sends the onion host the home's piece; the onion host passes it on to
/// O2. (Must-fail with the onion host doing as the engine says.)
#[test]
fn the_onion_host_passes_on_the_homes_own_vote_as_a_node_of_its_own_would() {
    let (s, o, o2) = (side("bridge-vote-s"), side("bridge-vote-o"), side("bridge-vote-o2"));
    let inboxes = Arc::new(Inboxes::new(Caps::default()));
    let bridge = ChainNet::<NoChain>::new();
    assert!(bridge.attach(inboxes.clone()));
    let hosts = Hosts::new(&bridge);
    let chain = ChainParams { tag: TAG, sink: hosts.clone(), champion_keys: false };
    let home = Home::with_chain("bridge-vote", vec![s.node.dial_addr()], vec![], chain);
    for x in [&o, &o2] {
        x.node.net.dial(home.onion_dial()).unwrap();
    }
    eventually("both hosts up", || bridge.hosts() == 2 && bridge.own_hosts() == 1);
    eventually("O and O2 on the onion host", || {
        let on = |x: &Side| x.node.net.peers().contains(&home.onion());
        on(&o) && on(&o2)
    });
    let schedule = vote_schedule();
    for b in [&bridge, &s.bridge, &o.bridge, &o2.bridge] {
        b.set_vote_schedule(schedule);
    }
    let (session, onion) = (hosts.get(true), hosts.get(false));
    let slot = slot_when_ready(
        &schedule,
        &[
            (&session, &s.node.id),
            (&s.hosts.get(true), &home.session),
            (&o.hosts.get(true), &home.onion()),
            (&onion, &o.node.id),
            (&onion, &o2.node.id),
            (&o2.hosts.get(true), &home.onion()),
        ],
    );
    let vote = ChainVote { slot, head: [6; 32], ..ChainVote::default() };
    let own = CommitteeAggregate { vote, committee: 0, counts: vec![1, 0], signature: [7; 96] };
    bridge.vote_out().publish(own.clone());
    // The home's piece, back from the network: O sends it to the onion host.
    o.bridge.vote_out().publish(own.clone());
    let from_o = Peer::Net(o.node.id.0.clone());
    let mut ticket = None;
    eventually("the home's driver holds O's copy", || {
        ticket = ticket.or_else(|| {
            inboxes.votes.take().into_iter().find(|(p, v)| *p == from_o && v.bytes == own.encode().unwrap())?.1.ticket
        });
        ticket.is_some()
    });
    // The engine's sum has the home's vote: it would forward nothing.
    bridge.vote_back().vote_verdict(ticket.unwrap(), Gossip::Accept, Forward::Nothing);
    eventually("O2 gets the home's piece from the onion host", || {
        o2.inboxes.votes.take().iter().any(|(_, v)| v.bytes == own.encode().unwrap())
    });
    for n in [&s.node.net, &o.node.net, &o2.node.net, &home.net] {
        n.shutdown();
    }
}

/// A home's two hosts (the peer-to-peer release) both carry the chain, and
/// each counts its generations from 0. The bridge keeps each apart by its
/// id: the home's own block and vote piece leave through the session host
/// alone, sync's peers are the session host's, a block the session host's
/// peer sends gets its verdict back at the session host, and while the
/// onion host is down and back the session host stays. Before rc.18 the bridge kept its hosts
/// by generation, so the onion host, starting second, took the session
/// host's place: the home's own items went out on the onion host, which
/// should send none; the session host's verdicts went to the onion host;
/// and with the onion host stopped, no host was left. (Must-fail on rc.17.)
#[test]
fn a_homes_two_hosts_stay_apart_and_its_own_items_leave_by_the_session_host() {
    // S is the session host's only peer, O the onion host's; S and O don't
    // know each other.
    let (s, o) = (side("bridge-home-s"), side("bridge-home-o"));
    let inboxes = Arc::new(Inboxes::new(Caps::default()));
    let bridge = ChainNet::<NoChain>::new();
    assert!(bridge.attach(inboxes.clone()));
    let hosts = Hosts::new(&bridge);
    let chain = ChainParams { tag: TAG, sink: hosts.clone(), champion_keys: false };
    let home = Home::with_chain("bridge-home", vec![s.node.dial_addr()], vec![], chain);
    o.node.net.dial(home.onion_dial()).unwrap();
    eventually("both hosts up, the session host the own one", || bridge.hosts() == 2 && bridge.own_hosts() == 1);
    eventually("S and the session host, O and the onion host", || {
        s.node.net.peers().contains(&home.session) && o.node.net.peers().contains(&home.onion())
    });

    // The home's own block reaches S, never O.
    let own = vec![0xb2; 700];
    deliver_own(&bridge, &s, &own);
    assert!(s.inboxes.blocks.take().iter().any(|(_, r)| r.bytes == own));
    std::thread::sleep(Duration::from_secs(1));
    assert!(o.inboxes.blocks.is_empty(), "the onion host's peer never gets the home's own block");
    // Sync's peers are the session host's, and its requests go out by it:
    // S's driver gets the home's status request.
    eventually("sync sees S alone", || {
        bridge.peers().iter().map(|p| p.peer.clone()).collect::<Vec<_>>() == vec![Peer::Net(s.node.id.0.clone())]
    });
    let _ = bridge.status(&Peer::Net(s.node.id.0.clone()));
    eventually("S's driver holds the home's status request", || !s.inboxes.api.is_empty());
    drop(s.inboxes.api.take());
    // The home's own vote piece reaches S at its slot's deadline, never O.
    let schedule = vote_schedule();
    for b in [&bridge, &s.bridge, &o.bridge] {
        b.set_vote_schedule(schedule);
    }
    // Published once: that the home's own send arrives is what is tested.
    let slot = slot_when_ready(
        &schedule,
        &[
            (&hosts.get(true), &s.node.id),
            (&s.hosts.get(true), &home.session),
            (&hosts.get(false), &o.node.id),
            (&o.hosts.get(true), &home.onion()),
        ],
    );
    let vote = ChainVote { slot, head: [5; 32], ..ChainVote::default() };
    let piece = CommitteeAggregate { vote, committee: 0, counts: vec![1], signature: [7; 96] };
    bridge.vote_out().publish(piece.clone());
    eventually("S's driver holds the home's vote piece", || !s.inboxes.votes.is_empty());
    assert_eq!(s.inboxes.votes.take()[0].1.bytes, piece.encode().unwrap());
    std::thread::sleep(Duration::from_secs(1));
    assert!(o.inboxes.votes.is_empty(), "the onion host's peer never gets the home's own vote");

    // S's block reaches the home through the session host, and the
    // driver's verdict goes back to it, in its time.
    let theirs = vec![0xb3; 700];
    eventually("the home's driver holds S's block", || {
        if inboxes.blocks.is_empty() {
            s.bridge.publish(ChainTopic::Block, theirs.clone());
            std::thread::sleep(Duration::from_millis(200));
        }
        !inboxes.blocks.is_empty()
    });
    let got = inboxes.blocks.take();
    assert_eq!((&got[0].0, &got[0].1.bytes), (&Peer::Net(s.node.id.0.clone()), &theirs));
    let ticket = got[0].1.ticket.expect("a copy within its verdict time has a ticket");
    bridge.port().verdict(ticket, Gossip::Accept);
    eventually("the verdict went to a host", || bridge.counts().verdicts == 1);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(bridge.counts().verdicts_late, 0, "the session host, which delivered it, still waited for it");

    // The onion host stops and starts again: the session host stays, and
    // the home's own items still leave through it.
    home.snowflake.store(true, std::sync::atomic::Ordering::SeqCst);
    eventually("the onion host stops", || home.net.onion_host_peer().is_none());
    eventually("the bridge holds the session host alone", || bridge.hosts() == 1 && bridge.own_hosts() == 1);
    let later = vec![0xb4; 700];
    deliver_own(&bridge, &s, &later);
    assert!(s.inboxes.blocks.take().iter().any(|(_, r)| r.bytes == later));
    home.snowflake.store(false, std::sync::atomic::Ordering::SeqCst);
    eventually("the onion host is back", || bridge.hosts() == 2 && bridge.own_hosts() == 1);
    for n in [&s.node.net, &o.node.net, &home.net] {
        n.shutdown();
    }
}

/// A gossiped block's receipt reaches the driver on the node's protocol
/// clock (`ChainNet::set_clock`): p2p stamps it on the system clock, and a
/// devnet's protocol clock runs on its own scaled line, so with no mapping
/// a timely copy read as arriving days after its slot began (rc.22's real
/// devnet, "arrived 2209438136 ms after its slot began"). On a devnet clock
/// at 10 times real speed from a protocol epoch far from the system's time,
/// the copy's received_ms is the devnet's time at its receipt; on a node
/// with no clock set, as before, the system's. Must fail: the stamp passed
/// on as p2p made it.
#[test]
fn a_gossiped_block_reaches_the_driver_on_the_protocol_clock() {
    let (a, b) = (side("arrival-a"), side("arrival-b"));
    let devnet = Arc::new(node_api::DevnetClock::new(now_ms(), 1_791_676_800, 10).unwrap());
    b.bridge.set_clock(devnet.clone());
    b.node.dial(&a.node);
    eventually("connected", || a.node.net.peers().len() == 1 && b.node.net.peers().len() == 1);
    let before = node_api::Clock::now_millis(&*devnet);
    let block = vec![0xa7; 700];
    deliver(&a, &b, ChainTopic::Block, &block, |s| !s.inboxes.blocks.is_empty());
    let after = node_api::Clock::now_millis(&*devnet);
    let got = b.inboxes.blocks.take();
    let (_, r) = got.iter().find(|(_, r)| r.bytes == block).expect("the copy");
    assert!(
        (before..=after).contains(&r.received_ms),
        "the receipt on the devnet's clock: {} not in {before}..={after}",
        r.received_ms
    );
    // The other way, to a node with no clock set: the system's time.
    let (t0, block) = (now_ms(), vec![0xa8; 700]);
    deliver(&b, &a, ChainTopic::Block, &block, |s| !s.inboxes.blocks.is_empty());
    let got = a.inboxes.blocks.take();
    let (_, r) = got.iter().find(|(_, r)| r.bytes == block).expect("the copy");
    assert!((t0..=now_ms()).contains(&r.received_ms), "the system's time: {} from {t0}", r.received_ms);
}
