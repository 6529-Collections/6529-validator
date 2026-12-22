//! The 6529 chain on the node's network (`node_net::chain`): a network
//! given the chain builds hosts that carry it under its tag, and hands each
//! host and its chain queues to the chain's sink. Real `P2pNetwork`s over
//! `/memory`.

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::Network;
use node_net::chain::{ChainHost, ChainParams, ChainSink};
use node_net::P2pNetwork;
use p2p::chain::{ChainMessage, ChainRequest};
use p2p::{ChainProtocol, ChainTopic, HostConfig, Identity, Validation};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const TAG: [u8; 8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77];
const OTHER: [u8; 8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x78];

/// A chain-status answer the test engines give: P61 3.5's 98 bytes.
const STATUS: [u8; 98] = [7; 98];

/// A test engine: it accepts every message, answers every request with
/// [`STATUS`], and keeps what it was handed.
#[derive(Default)]
struct Engine {
    up: Mutex<Vec<ChainHost>>,
    gone: Mutex<Vec<u64>>,
    messages: Mutex<Vec<ChainMessage>>,
    asked: Mutex<Vec<(ChainProtocol, Vec<u8>)>>,
}

impl ChainSink for Engine {
    fn host_up(&self, host: &ChainHost) {
        self.up.lock().unwrap().push(host.clone());
    }

    fn message(&self, host: &ChainHost, message: ChainMessage) {
        let (h, id) = (host.handle.clone(), message.id.clone());
        self.messages.lock().unwrap().push(message);
        tokio::spawn(async move {
            let _ = h.chain_verdict(id, Validation::Accept).await;
        });
    }

    fn request(&self, host: &ChainHost, request: ChainRequest) {
        self.asked.lock().unwrap().push((request.protocol, request.request.clone()));
        let h = host.handle.clone();
        tokio::spawn(async move {
            let _ = h.chain_respond(request.responder, STATUS.to_vec()).await;
        });
    }

    fn host_gone(&self, id: u64) {
        self.gone.lock().unwrap().push(id);
    }
}

impl Engine {
    fn host(&self) -> ChainHost {
        eventually("the host is up", || !self.up.lock().unwrap().is_empty());
        self.up.lock().unwrap()[0].clone()
    }
}

/// A rack node on a fresh memory address, carrying the chain tagged `tag`
/// if one is given.
fn chain_node(name: &str, tag: Option<[u8; 8]>) -> (Node, Arc<Engine>) {
    let addr = memory_addr();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    let dir = tmp(name);
    let net = Arc::new(P2pNetwork::with_host_config(params(config(Mode::Rack), &dir), hc));
    let engine = Arc::new(Engine::default());
    if let Some(tag) = tag {
        net.set_chain(ChainParams { tag, sink: engine.clone(), champion_keys: false });
    }
    let fake = Arc::new(FakeNode::default());
    net.start(fake.clone(), fake.clone()).unwrap();
    let id = net.local_peer().unwrap();
    (Node { net, fake, addr, id }, engine)
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
}

/// Publishes `data` on `topic` through `host` until a peer takes it (the
/// chain's mesh forms in a few heartbeats).
fn publish_chain(rt: &tokio::runtime::Runtime, host: &ChainHost, topic: ChainTopic, data: &[u8]) {
    let end = Instant::now() + WAIT;
    loop {
        match rt.block_on(host.handle.publish_chain(topic, data.to_vec())) {
            Ok(_) => return,
            Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => panic!("publish: {e}"),
        }
    }
}

/// A block crosses from one node's engine to the other's, which judges it,
/// and a chain request from one engine reaches the other's and comes back
/// answered, each through the host the network handed its sink.
#[test]
fn two_nodes_on_one_chain_carry_its_blocks_and_requests() {
    let rt = rt();
    let (a, ea) = chain_node("chain-a", Some(TAG));
    let (b, eb) = chain_node("chain-b", Some(TAG));
    b.dial(&a);
    eventually("connected", || a.net.peers().len() == 1 && b.net.peers().len() == 1);
    let (ha, hb) = (ea.host(), eb.host());
    assert_eq!(ha.handle.local_peer_id().to_string(), a.id.0);

    let block = vec![0xb1; 600];
    publish_chain(&rt, &ha, ChainTopic::Block, &block);
    eventually("b's engine holds a's block", || eb.messages.lock().unwrap().iter().any(|m| m.data == block));
    let m = eb.messages.lock().unwrap().iter().find(|m| m.data == block).cloned().unwrap();
    assert_eq!((m.topic, m.from), (ChainTopic::Block, ha.handle.local_peer_id()));
    assert!(ea.messages.lock().unwrap().is_empty(), "a's own block never comes back to a's engine");

    let answer = rt.block_on(ha.handle.chain_request(hb.handle.local_peer_id(), ChainProtocol::Status, vec![]));
    assert_eq!(answer.unwrap(), STATUS.to_vec());
    assert_eq!(eb.asked.lock().unwrap().as_slice(), &[(ChainProtocol::Status, vec![])]);
    a.net.shutdown();
    b.net.shutdown();
}

/// A node on another chain, or on none, never hands this chain's requests
/// to an engine: it doesn't speak the chain's protocols.
#[test]
fn a_node_on_another_chain_or_none_takes_no_request() {
    let rt = rt();
    let (a, ea) = chain_node("chain-other-a", Some(TAG));
    let (c, ec) = chain_node("chain-other-c", Some(OTHER));
    let (d, _) = chain_node("chain-other-d", None);
    c.dial(&a);
    d.dial(&a);
    eventually("connected", || a.net.peers().len() == 2);
    let ha = ea.host();
    let hc = ec.host();
    let to_c = rt.block_on(ha.handle.chain_request(hc.handle.local_peer_id(), ChainProtocol::Status, vec![]));
    assert!(to_c.is_err(), "{to_c:?}");
    let d_peer: p2p::PeerId = d.id.0.parse().unwrap();
    let to_d = rt.block_on(ha.handle.chain_request(d_peer, ChainProtocol::Status, vec![]));
    assert!(to_d.is_err(), "{to_d:?}");
    assert!(ec.asked.lock().unwrap().is_empty());
    for n in [a, c, d] {
        n.net.shutdown();
    }
}

/// When the network stops, its host ends and the sink hears it once, by
/// the host's id: what that host held is void.
#[test]
fn a_stopped_network_says_its_host_is_gone() {
    let (a, ea) = chain_node("chain-gone", Some(TAG));
    let host = ea.host();
    assert!(host.own, "a rack's one host carries its own items");
    assert!(ea.gone.lock().unwrap().is_empty());
    a.net.shutdown();
    eventually("the host is gone", || !ea.gone.lock().unwrap().is_empty());
    assert_eq!(ea.gone.lock().unwrap().as_slice(), &[host.id]);
}
