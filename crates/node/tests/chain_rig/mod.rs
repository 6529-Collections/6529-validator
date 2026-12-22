//! The four-node rig of the cut gate's in-process runs: four validator
//! nodes on the memory transport (the whole p2p host stack, the socket
//! aside), each running the 6529 chain beside its daily path as the
//! validator runs it (`node::chain_engine::run::open`, the network bridge,
//! the duties, the vote shell, sync), from one genesis built by the release
//! tooling's library over real BLS keys, under the chain's own NETWORK_ID.
//! A tap can keep every block and vote piece the nodes' duties send.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chain_block::genesis::{entry0, roster, WalletList};
use chain_exec::tdh::TdhLeaf;
use chain_node::bls::KeysBls;
use chain_node::driver::proposer::Publish;
use chain_node::driver::voter::VoteOut;
use chain_node::genesis::NETWORK_ID_FILE;
use chain_tx::consensus::{AuthKey, Authorization, CommitteeAggregate};
use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::testing::Wallet;
use keys::bls::SecretKey;
use node::chain_engine::run::{self, ChainRun, ChainSetup, DiskChain, Outlets};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::KeystoreSigner;
use node_api::config::{Config, Mode, CONFIG_FORMAT};
use node_api::ports::{InboundValidator, Network, PeerRef, SyncServer, TopicKind, Verdict};
use node_api::sync::{RefusedReason, SyncAnswer, SyncRequest};
use node_api::{Clock, DataDir, DevnetClock, NetworkParams};
use node_net::chain::bridge::{vote_schedule, ChainNet};
use node_net::chain::ChainParams;
use node_net::{NetParams, P2pNetwork};
use p2p::{HostConfig, Identity, Multiaddr};
use protocol::messages::Message;

/// The chain's NETWORK_ID: its own, not the daily devnet's.
pub const CHAIN: B32 = [0xc1; 32];
/// The genesis day, T0's.
pub const N0: u32 = 20_770;
pub const NODES: usize = 4;

/// A daily side that takes nothing: these nodes run the chain alone.
pub struct Quiet;

impl InboundValidator for Quiet {
    fn validate(&self, _: TopicKind, _: &Message, _: &PeerRef, _: u64) -> Verdict {
        Verdict::Ignore
    }
}

impl SyncServer for Quiet {
    fn answer(&self, _: &PeerRef, _: &SyncRequest) -> SyncAnswer {
        SyncAnswer::Refused(RefusedReason::NotHeld)
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

pub fn bls_key(i: usize) -> SecretKey {
    SecretKey::from_ikm(&keccak256(format!("four nodes, key {i}").as_bytes())).unwrap()
}

pub fn wallet(i: usize) -> Wallet {
    Wallet::from_seed(format!("four nodes, wallet {i}").as_bytes())
}

/// The devnet the nodes run on, whose family's registry domain their
/// chain authorizations are signed in (8.1, from rc.18).
pub const DEVNET: &str = "chain-four";

/// The genesis files every node gets: entry 0 at T0 with 2 s slots, and
/// the first roster of the four keys, each authorized by its own wallet
/// with an equal TDH, signed in the devnet's registry domain.
pub fn genesis_files() -> (Vec<u8>, Vec<u8>) {
    let domain = NetworkParams::devnet(DEVNET).unwrap().registry_domain;
    let mut r = Rules::v1(CHAIN);
    // A block's send window is half the slot: the nodes run debug builds
    // on a shared machine, where a 100 ms window lost a block a few slots
    // (H16's gate, every slot's block on time); still before the votes.
    (r.slot_ms, r.block_send_ms, r.vote_deadline_ms) = (2_000, 1_000, 1_200);
    r.system_chunk_items = r.most_system_chunk_items();
    r.issuance_start_day = N0;
    let schedule = entry0(&r, u64::from(N0) * DAY_MS).expect("entry 0");
    let auths: Vec<Authorization> = (0..NODES)
        .map(|i| {
            let (w, sk) = (wallet(i), bls_key(i));
            let pop = sk.sign_chain_pop(&CHAIN, &keys::Address(w.address())).to_bytes();
            let mut a = Authorization {
                wallet: w.address(),
                principal: [0; 32],
                auth_version: 1,
                ref_block_number: 24_000_000,
                ref_block_hash: [7; 32],
                machine_group: [0; 32],
                keys: vec![AuthKey { pubkey: sk.public_key().to_bytes(), share: 1, pop }],
                limited_key: None,
                wallet_signature: [0; 65],
            };
            a.wallet_signature = w.sign(&a.digest(&CHAIN, &domain));
            a
        })
        .collect();
    let mut leaves: Vec<TdhLeaf> = (0..NODES)
        .map(|i| {
            let w = wallet(i).address();
            TdhLeaf { wallet: w, cid: keccak256(&w), identity_tdh: 10, wallet_tdh: 10, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let list = WalletList { day: N0 - 1, leaves };
    let r = roster(&CHAIN, &domain, &schedule, &auths, &list, &KeysBls::new()).expect("roster");
    (schedule, r.bytes)
}

pub struct TestNode {
    pub net: Arc<P2pNetwork>,
    pub chain: Arc<ChainRun>,
    pub bridge: Arc<ChainNet<DiskChain>>,
    pub addr: Multiaddr,
    pub peer: String,
    pub dir: std::path::PathBuf,
    /// API mode, on the node the run turned it on for.
    pub api: Option<run::ApiMode>,
}

impl TestNode {
    pub fn dial_addr(&self) -> Multiaddr {
        format!("{}/p2p/{}", self.addr, self.peer).parse().unwrap()
    }

    /// The driver's last snapshot.
    pub fn snapshot(&self) -> Arc<chain_node::driver::Snapshot> {
        self.chain.chain().snapshot().expect("the chain runs")
    }

    /// The finalized checkpoint's epoch, 0 before any.
    pub fn finalized_epoch(&self) -> u64 {
        self.snapshot().finalized.map_or(0, |f| f.epoch)
    }

    /// The justified checkpoint's epoch, 0 before any.
    pub fn justified_epoch(&self) -> u64 {
        self.snapshot().justified.map_or(0, |j| j.epoch)
    }

    /// Blocks its engine kept, and its head's slot.
    pub fn kept(&self) -> (u64, Option<u64>) {
        let s = self.chain.chain().snapshot().expect("the chain runs");
        (s.counts.kept, s.head.map(|_| s.now.slot))
    }
}

/// Node `i` of rig run `run` on memory port `port`, from `files`, its own
/// blocks and vote pieces passing `tap` when one is given. Its folder is
/// the run's own, so two runs in one process share nothing.
pub fn node(
    run: u64,
    i: usize,
    port: u64,
    clock: Arc<dyn Clock>,
    files: &(Vec<u8>, Vec<u8>),
    tap: Option<Arc<Tap>>,
) -> TestNode {
    node_api(run, i, port, clock, files, tap, false)
}

/// [`node`], with API mode on a loopback port of its own when `api`, set
/// before the chain's open as the validator sets it (a devnet's validator
/// may run it beside its key).
pub fn node_api(
    run: u64,
    i: usize,
    port: u64,
    clock: Arc<dyn Clock>,
    files: &(Vec<u8>, Vec<u8>),
    tap: Option<Arc<Tap>>,
    api: bool,
) -> TestNode {
    let dir = std::env::temp_dir().join(format!("node-chain-four-{}-{run}-{i}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data = DataDir::new(&dir);
    let g = run::devnet_genesis_dir(&data);
    std::fs::create_dir_all(&g).unwrap();
    std::fs::write(g.join(NETWORK_ID_FILE), format!("0x{}\n", keys::hex::encode(&CHAIN))).unwrap();
    std::fs::write(g.join("schedule"), &files.0).unwrap();
    std::fs::write(g.join("roster"), &files.1).unwrap();
    std::fs::create_dir_all(data.signer()).unwrap();
    let network = NetworkParams::devnet(DEVNET).unwrap();
    let signer = Arc::new(KeystoreSigner::in_memory(&data, &network, vec![bls_key(i)]).unwrap());
    let mut cfg = Config::defaults(Mode::Rack);
    cfg.format = CONFIG_FORMAT;
    cfg.tor.enabled = Some(false);
    let params = NetParams {
        network: network.clone(),
        config: cfg.validate().unwrap(),
        data: data.clone(),
        clock: clock.clone(),
        tor: None,
    };
    let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
    let mut hc = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
    hc.gossip_heartbeat = Duration::from_millis(100);
    let net = Arc::new(P2pNetwork::with_host_config(params, hc));
    let bridge = ChainNet::<DiskChain>::new();
    // As the validator wires it: gossiped receipts on the protocol clock.
    bridge.set_clock(clock.clone());
    let (blocks, votes) = match &tap {
        Some(t) => t.wrap(bridge.block_out(), bridge.vote_out()),
        None => (bridge.block_out(), bridge.vote_out()),
    };
    let chain = Arc::new(run::open(ChainSetup {
        network,
        data,
        clock: clock.clone(),
        facts: NodeFacts { registry_domain: [0; 32], has_keys: true },
        signer,
        net: Some(bridge.port()),
        outlets: Some(Outlets { blocks, votes, verdicts: bridge.vote_back() }),
        sync: Some(bridge.clone()),
        on_thread: None,
        on_running: Some({
            let bridge = bridge.clone();
            Box::new(move |inboxes| {
                bridge.attach(inboxes);
            })
        }),
        bls: None,
        before_open: None,
        releases: None,
        devnet: None,
        checkpoint: None,
    }));
    let (Some(tag), Some(genesis)) = (chain.tag, chain.genesis.clone()) else {
        match chain.chain() {
            ChainOnNode::Off { detail, .. } | ChainOnNode::NoGenesis { detail } => panic!("node {i}: {detail}"),
            ChainOnNode::Opening { .. } | ChainOnNode::Running { .. } => unreachable!(),
        }
    };
    let rules = genesis.schedule.rules(0).expect("entry 0");
    let roster = genesis.anchor.roster.entries.len();
    let s = vote_schedule(rules, genesis.activation_ms(), roster, &*clock).expect("a vote schedule");
    bridge.set_vote_schedule(s);
    net.set_chain(ChainParams { tag, sink: bridge.clone(), champion_keys: false });
    net.start(Arc::new(Quiet), Arc::new(Quiet)).unwrap();
    let api = api.then(|| {
        let listen = "127.0.0.1:0".parse().unwrap();
        chain.api_mode(&DataDir::new(&dir), listen, true, Vec::new()).expect("API mode on a devnet node")
    });
    // As the validator does: the retired keys' source (none retired), then
    // the store and the engine open on the chain's own thread once the
    // network runs.
    chain.set_retired(Arc::new(|| Some(std::collections::BTreeSet::new())));
    chain.begin();
    assert!(chain.wait_open(Duration::from_secs(60)), "node {i}: the chain's open didn't end");
    if let ChainOnNode::Off { detail, .. } = chain.chain() {
        panic!("node {i}: {detail}");
    }
    let peer = net.local_peer().unwrap().0;
    TestNode { net, chain, bridge, addr, peer, dir, api }
}

/// What the nodes' own duties sent: every block and vote piece, kept as
/// it passes on to the network.
#[derive(Default)]
pub struct Tap {
    pub blocks: Mutex<Vec<Vec<u8>>>,
    pub pieces: Mutex<Vec<CommitteeAggregate>>,
}

impl Tap {
    fn wrap(
        self: &Arc<Self>,
        blocks: Box<dyn Publish>,
        votes: Box<dyn VoteOut>,
    ) -> (Box<dyn Publish>, Box<dyn VoteOut>) {
        (Box::new(TapBlocks(self.clone(), blocks)), Box::new(TapVotes(self.clone(), votes)))
    }
}

struct TapBlocks(Arc<Tap>, Box<dyn Publish>);

impl Publish for TapBlocks {
    fn publish(&mut self, bytes: &[u8]) {
        self.0.blocks.lock().unwrap().push(bytes.to_vec());
        self.1.publish(bytes);
    }
}

struct TapVotes(Arc<Tap>, Box<dyn VoteOut>);

impl VoteOut for TapVotes {
    fn publish(&mut self, piece: CommitteeAggregate) {
        self.0.pieces.lock().unwrap().push(piece.clone());
        self.1.publish(piece);
    }
}

/// Protocol time a second past T0, at real speed.
pub fn clock_at_t0() -> Arc<dyn Clock> {
    Arc::new(DevnetClock::new(now_ms(), u64::from(N0) * 86_400 + 1, 1).unwrap())
}

/// How long before T0 [`clock_before_t0`] starts: the start floor's margin
/// (`run::START_FLOOR_MARGIN_MS`) and 30 s more, for the nodes to follow
/// with their peers heard first, so a later margin moves it.
pub const BEFORE_T0_S: u64 = run::START_FLOOR_MARGIN_MS / 1_000 + 30;

/// Protocol time [`BEFORE_T0_S`] before T0, at real speed: the nodes start
/// before their chain, as validators do before a launch, so each key's
/// start floor (the chain's slot at the clock plus the margin, written once
/// that is past T0) is the chain's first slot, slot 0 of epoch 0, and the
/// chain runs from its start as before (cut_gate_node.rs asserts it). A
/// chain the nodes start after T0 floors them at the start plus the margin,
/// 60 slots on at 2 s slots (chain_start_floor.rs).
pub fn clock_before_t0() -> Arc<dyn Clock> {
    Arc::new(DevnetClock::new(now_ms(), u64::from(N0) * 86_400 - BEFORE_T0_S, 1).unwrap())
}

/// The four nodes started and dialed: each to node 0 and to the one
/// before it.
pub fn four(clock: Arc<dyn Clock>, tap: Option<Arc<Tap>>) -> Vec<TestNode> {
    four_from(clock, tap, &genesis_files())
}

/// The four nodes as [`four`] starts them, from the genesis `files`.
pub fn four_from(clock: Arc<dyn Clock>, tap: Option<Arc<Tap>>, files: &(Vec<u8>, Vec<u8>)) -> Vec<TestNode> {
    four_api(clock, tap, files, false)
}

/// [`four_from`], with API mode on node 0 when `api`.
pub fn four_api(clock: Arc<dyn Clock>, tap: Option<Arc<Tap>>, files: &(Vec<u8>, Vec<u8>), api: bool) -> Vec<TestNode> {
    // Memory ports and folders are the process's: each run of the rig takes
    // its own.
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let run = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = 61_000 + u64::from(std::process::id() % 1_000) * 64 + run * 8;
    let nodes: Vec<TestNode> = (0..NODES)
        .map(|i| node_api(run, i, base + i as u64, clock.clone(), files, tap.clone(), api && i == 0))
        .collect();
    for i in 1..NODES {
        nodes[i].net.dial(nodes[0].dial_addr()).unwrap();
        nodes[i].net.dial(nodes[i - 1].dial_addr()).unwrap();
    }
    nodes
}

/// Stops the nodes and removes their folders.
pub fn stop(nodes: Vec<TestNode>) {
    for n in &nodes {
        n.net.shutdown();
    }
    for n in nodes {
        let _ = std::fs::remove_dir_all(&n.dir);
    }
}
