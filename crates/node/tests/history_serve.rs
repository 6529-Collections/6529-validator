//! D130 on mainnet's data source. The live network, 2026-11-02: every
//! mainnet node refused `sync/history` (`EthSource` served nothing; only the
//! devnet's replay did), so no new validator could take the history from
//! the network.
//!
//! Here a node whose `EthSource` holds its history in a store of the mainnet
//! format (node-compute's `tests/support/mainnet_store.rs`: what a full
//! check writes, with the real boundary of 2026-10-11) answers through its
//! own sync server and a libp2p host, and a joiner takes the whole history
//! with node-net's `HistoryClient`, as `validator run` wires it, and imports
//! it into its own `EthSource` against the agreed `historyRoot` and B_M.
//!
//! The two `#[ignore]` tests measure a download of the live history's size
//! (417,143 leaves, about 132 MB) from one serving node: over a direct
//! connection, and onion to onion through live Tor.
//!
//! ```text
//! cargo test --release -p node --test history_serve -- --ignored --nocapture
//! ```

#[path = "../../node-compute/tests/support/mainnet_store.rs"]
mod mainnet_store;

use node::{FileStore, KeystoreSigner, Node, NodeParams, Ports};
use node_api::config::{Config, HistoryChoice, Mode, CONFIG_FORMAT};
use node_api::ports::{AgreedImport, DataSource, HistoryPeers, HistoryState, InboundValidator, Network, PeerRef};
use node_api::ports::{SyncServer, TopicKind, Verdict};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::{Clock, DataDir, ManualClock, NetworkParams, PortError};
use node_compute::{DualCompute, EthParams, EthSource};
use node_net::{BootstrapPeer, HistoryClient, NetParams, P2pNetwork};
use p2p::{HostConfig, Identity, Keypair, Multiaddr};
use protocol::messages::{History, Message};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn tmp(name: &str) -> std::path::PathBuf {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("node-history-serve-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A transport that never reaches a server: serving needs none.
struct Offline;

impl eth::Transport for Offline {
    fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        Err("offline".into())
    }
    fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        Err("offline".into())
    }
}

/// A mainnet configuration of `mode`, Tor as asked, the history `mode`.
fn config(mode: Mode, tor: bool, history: HistoryChoice) -> Config {
    let mut c = Config::defaults(mode);
    c.format = CONFIG_FORMAT;
    c.tor.enabled = Some(tor);
    c.ethereum.history.mode = history;
    c
}

fn clock() -> Arc<dyn Clock> {
    Arc::new(ManualClock::at(20_759 * 86_400 + 3_600))
}

fn source(data: &DataDir, history: HistoryChoice) -> EthSource {
    let config = config(Mode::Rack, false, history).validate().unwrap();
    let s = EthSource::new(EthParams { config, data: data.clone(), clock: clock(), transport: Arc::new(Offline) })
        .with_history_pin(None);
    s.open_store().unwrap();
    s
}

/// The network parameters of a test host (a private test network's).
fn net_params(cfg: Config, data: &DataDir, tor: Option<p2p::tor::Tor>) -> NetParams {
    NetParams {
        network: NetworkParams::devnet("histserve").unwrap(),
        config: cfg.validate().unwrap(),
        data: data.clone(),
        clock: clock(),
        tor,
    }
}

/// The serving node: a mainnet node whose `EthSource` holds a full check's
/// store of `leaves` leaves, answering through its own `Inbound` on `net`.
struct Server {
    node: Node<EthSource, DualCompute>,
    net: Arc<P2pNetwork>,
    id: PeerRef,
    history: History,
}

impl Server {
    /// Stops the node and its host, and removes its data directory.
    fn stop(self) {
        self.net.shutdown();
        let dir = self.node.params().data.root().to_path_buf();
        drop(self.node);
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn server(name: &str, leaves: u64, host: impl FnOnce(&DataDir) -> P2pNetwork) -> Server {
    let data = DataDir::new(tmp(name));
    mainnet_store::write(&data.eth().join("store"), leaves, false);
    let history = {
        let s = eth::Store::open(&data.eth().join("store")).unwrap();
        let c = s.history_commitment(mainnet_store::B_N).unwrap();
        History { root: c.root.0, count: c.count }
    };
    let net = Arc::new(host(&data));
    let ports = Ports {
        clock: clock(),
        store: Arc::new(FileStore::open(&data.store()).unwrap()),
        signer: Arc::new(KeystoreSigner::in_memory(&data, &NetworkParams::mainnet(), vec![]).unwrap()),
        data: source(&data, HistoryChoice::Full),
        compute: DualCompute,
        network: net.clone(),
        comparator: None,
        chain_days: None,
    };
    let config = config(Mode::Rack, false, HistoryChoice::Full).validate().unwrap();
    let params = NodeParams { network: NetworkParams::mainnet(), config, data, devnet: None };
    let node = Node::new(params, ports).unwrap();
    // The light client cannot start offline: the network is started as
    // `Node::start` starts it, with the node's own sync server.
    let inbound = node.inbound();
    net.start(inbound.clone(), inbound).unwrap();
    let id = net.local_peer().unwrap();
    Server { node, net, id, history }
}

/// A joiner's own side of the network: it judges nothing and serves nothing.
struct Quiet;

impl InboundValidator for Quiet {
    fn validate(&self, _: TopicKind, _: &Message, _: &PeerRef, _: u64) -> Verdict {
        Verdict::Ignore
    }
}

impl SyncServer for Quiet {
    fn answer(&self, _: &PeerRef, _: &SyncRequest) -> SyncAnswer {
        SyncAnswer::Refused(node_api::sync::RefusedReason::NotHeld)
    }
}

fn until(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) -> Duration {
    let t0 = Instant::now();
    while !cond() {
        assert!(t0.elapsed() < limit, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
    t0.elapsed()
}

fn bootstrap(addr: &str, id: &PeerRef) -> BootstrapPeer {
    let addr: Multiaddr = format!("{addr}/p2p/{}", id.0).parse().unwrap();
    BootstrapPeer { operator: "test-op".into(), addr, peer: id.0.parse().unwrap() }
}

/// The agreement a joiner holds on cycle 20,737's history `h`: the
/// certificate's header names the fixtures' B_N.
fn agreed(h: History, bundle: Vec<u8>) -> AgreedImport {
    let chain = mainnet_store::FixtureChain::new();
    let header = node_api::types::CycleHeader {
        cycle_day: mainnet_store::DAY,
        boundary: u64::from(mainnet_store::DAY) * 86_400,
        tdh_rule_id: [1; 32],
        cutoff_number: mainnet_store::B_N,
        cutoff_hash: chain.hash(mainnet_store::B_N).0,
        cutoff_timestamp: 1_791_676_799,
        wallet_root: [2; 32],
        wallet_count: 1,
        identity_count: 1,
        total_tdh: 10,
        token_root: [3; 32],
        token_count: 1,
    };
    AgreedImport {
        agreed: protocol::reports::AgreedHistory {
            cycle_day: mainnet_store::DAY,
            history: h,
            cycle_root: header.root(&NetworkParams::mainnet().network_id),
            roster_root: [4; 32],
            peers_agreed: 1,
            peers_asked: 1,
        },
        header,
        bundle,
        network_id: NetworkParams::mainnet().network_id,
    }
}

/// The joiner's `EthSource` imports `bundle` against the agreement, with
/// this release's pin set to the same history: its store then holds it.
fn import(h: History, bundle: Vec<u8>) -> Duration {
    let data = DataDir::new(tmp("joiner-source"));
    let pin = node_api::release::HistoryPin {
        cycle_day: mainnet_store::DAY,
        cutoff_number: mainnet_store::B_N,
        history_root: h.root,
        history_count: h.count,
    };
    let joiner = source(&data, HistoryChoice::Network).with_history_pin(Some(pin));
    let t = Instant::now();
    joiner.import_agreed(agreed(h, bundle)).unwrap();
    let took = t.elapsed();
    assert_eq!(joiner.history_state(), HistoryState::Imported { day: mainnet_store::DAY });
    drop(joiner);
    let store = eth::Store::open(&data.eth().join("store")).unwrap();
    let c = store.history_commitment(mainnet_store::B_N).unwrap();
    assert_eq!((c.root.0, c.count), (h.root, h.count), "the joiner's store holds the agreed history");
    drop(store);
    let _ = std::fs::remove_dir_all(data.root());
    took
}

/// The blocker found live: a joiner takes the whole history from a node
/// whose data source is mainnet's, over libp2p, and its own `EthSource`
/// takes it against the agreed root. A history the node does not hold is
/// refused as not held, and the joiner says every peer failed, as it did
/// live.
#[test]
fn a_joiner_takes_the_whole_history_from_a_node_on_mainnets_data_source() {
    let addr = |n: u64| -> Multiaddr { format!("/memory/{}", 63_000 + n).parse().unwrap() };
    let n = NEXT.fetch_add(10, Ordering::Relaxed);
    let (sa, ja) = (addr(n), addr(n + 1));
    let s = server("memory-server", 20_000, |data| {
        let cfg = config(Mode::Rack, false, HistoryChoice::Full);
        P2pNetwork::with_host_config(
            net_params(cfg, data, None),
            HostConfig::memory(Identity::FreshPerSession, vec![sa.clone()]),
        )
    });
    let jdata = DataDir::new(tmp("memory-joiner"));
    let jcfg = config(Mode::Rack, false, HistoryChoice::Network);
    let joiner = Arc::new(P2pNetwork::with_host_config(
        net_params(jcfg, &jdata, None),
        HostConfig::memory(Identity::FreshPerSession, vec![ja]),
    ));
    joiner.start(Arc::new(Quiet), Arc::new(Quiet)).unwrap();
    joiner.dial(format!("{sa}/p2p/{}", s.id.0).parse().unwrap()).unwrap();
    until("the joiner connects", Duration::from_secs(30), || joiner.peers().contains(&s.id));

    let client = HistoryClient::new(joiner.clone(), &[bootstrap(&sa.to_string(), &s.id)]);
    let bundle = client.bundle(&s.history).unwrap();
    let b = eth::history::HistoryBundle::decode(&bundle).unwrap();
    assert_eq!(b.logs.len() as u64, s.history.count);
    assert_eq!(b.through, mainnet_store::B_N);
    import(s.history, bundle);

    // Another history: the node refuses it as not held (one page asked),
    // and the joiner's words are the ones the live sentry logged.
    let other = History { root: [7; 32], ..s.history };
    let page = joiner.request(
        &s.id,
        &SyncRequest::History { history_root: other.root, history_count: other.count, from_leaf: 0, max_leaves: 8_192 },
        Duration::from_secs(20),
    );
    assert_eq!(page.unwrap(), SyncAnswer::Refused(node_api::sync::RefusedReason::NotHeld));
    let Err(PortError::Unavailable(why)) = client.bundle(&other) else { panic!("refused") };
    assert!(why.contains("every peer failed to serve the history at leaf 0 of 20000"), "{why}");
    joiner.shutdown();
    s.stop();
    let _ = std::fs::remove_dir_all(jdata.root());
}

/// What the data source says becomes the wire's answer: a page; `Busy` for
/// a source busy now (the joiner asks again; the node answered every error as
/// `NotHeld`, which a joiner drops the peer for); `Invalid`; `NotHeld`.
#[test]
fn the_sources_refusals_become_the_wires() {
    use node::inbound::history_answer;
    use node_api::sync::RefusedReason::{Busy, Invalid, NotHeld};
    let page = history_answer(5, Ok((vec![1, 2, 3], true)));
    assert_eq!(page, SyncAnswer::History { from_leaf: 5, entries: vec![1, 2, 3], more: true });
    let big = vec![0u8; node_api::sync::ANSWER_MAX_BYTES + 1];
    assert_eq!(history_answer(0, Ok((big, false))), SyncAnswer::Refused(Busy));
    assert_eq!(history_answer(0, Err(PortError::Unavailable("building".into()))), SyncAnswer::Refused(Busy));
    assert_eq!(history_answer(0, Err(PortError::Invalid("no such page".into()))), SyncAnswer::Refused(Invalid));
    assert_eq!(history_answer(0, Err(PortError::Refused("another root".into()))), SyncAnswer::Refused(NotHeld));
    assert_eq!(history_answer(0, Err(PortError::Io("disk".into()))), SyncAnswer::Refused(NotHeld));
}

/// Waits until `joiner` reaches `server`, then takes the whole history with
/// the joiner's client; meanwhile asks the server for its votes every half
/// second (its other sync answers must not starve). Prints the timings.
fn measure(how: &str, joiner: Arc<P2pNetwork>, s: &Server, peer: BootstrapPeer) {
    let connected = until("the joiner connects", Duration::from_secs(900), || joiner.peers().contains(&s.id));
    println!("{how}: connected in {:.1} s", connected.as_secs_f64());
    let stop = Arc::new(AtomicBool::new(false));
    let probe = {
        let (joiner, id, stop) = (joiner.clone(), s.id.clone(), stop.clone());
        std::thread::spawn(move || {
            let (mut worst, mut asked) = (Duration::ZERO, 0u32);
            while !stop.load(Ordering::Relaxed) {
                let t = Instant::now();
                let a = joiner.request(
                    &id,
                    &SyncRequest::Votes { cycle_day: 20_759, after: None },
                    Duration::from_secs(120),
                );
                if matches!(a, Ok(SyncAnswer::Votes { .. })) {
                    worst = worst.max(t.elapsed());
                    asked += 1;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            (worst, asked)
        })
    };
    let client = HistoryClient::new(joiner.clone(), &[peer]);
    let t = Instant::now();
    let bundle = client.bundle(&s.history).unwrap();
    let took = t.elapsed();
    stop.store(true, Ordering::Relaxed);
    let (worst, asked) = probe.join().unwrap();
    let mb = bundle.len() as f64 / 1e6;
    let checked = import(s.history, bundle);
    println!(
        "{how}: {} leaves, {mb:.1} MB from one serving node in {:.1} s ({:.2} MB/s); the joiner's check took {:.1} s; \
         {asked} votes requests to the server meanwhile, the slowest answered in {:.2} s",
        s.history.count,
        took.as_secs_f64(),
        mb / took.as_secs_f64(),
        checked.as_secs_f64(),
        worst.as_secs_f64()
    );
}

/// The live history's size over a direct connection: a rack on loopback
/// TCP, a home node with Tor off bootstrapping from it.
#[test]
#[ignore = "a measurement: about two minutes, and 2 GB of disk and memory"]
fn the_live_historys_size_over_a_direct_connection() {
    let t = Instant::now();
    let s = server("direct-server", mainnet_store::MAINNET_LEAVES, |data| {
        let mut hc = HostConfig::rack(Keypair::generate_ed25519(), vec!["/ip4/127.0.0.1/tcp/0".parse().unwrap()]);
        hc.announce_private_addrs = true;
        hc.quic = false;
        P2pNetwork::with_host_config(net_params(config(Mode::Rack, false, HistoryChoice::Full), data, None), hc)
    });
    println!("direct: the server's store of {} leaves written in {:.1} s", s.history.count, t.elapsed().as_secs_f64());
    until("the server listens", Duration::from_secs(30), || !s.net.listen_addrs().is_empty());
    let listen = s.net.listen_addrs()[0].to_string();
    let jdata = DataDir::new(tmp("direct-joiner"));
    let mut jc = config(Mode::Home, false, HistoryChoice::Network);
    jc.p2p.bootstrap = vec![format!("test-op={listen}/p2p/{}", s.id.0)];
    jc.p2p.replace_bootstrap = true;
    let joiner = Arc::new(P2pNetwork::new(net_params(jc, &jdata, None)).unwrap());
    joiner.start(Arc::new(Quiet), Arc::new(Quiet)).unwrap();
    measure("direct", joiner.clone(), &s, bootstrap(&listen, &s.id));
    joiner.shutdown();
    s.stop();
    let _ = std::fs::remove_dir_all(jdata.root());
}

fn tor(rt: &tokio::runtime::Runtime, dir: &std::path::Path) -> p2p::tor::Tor {
    rt.block_on(async {
        let mut s = p2p::tor::TorSettings::in_dir(dir.join("tor"));
        s.trust_all_file_permissions = true;
        p2p::tor::Tor::new(&s)
    })
    .expect("tor client")
}

/// The live history's size through live Tor: a rack with an onion service
/// and no clearnet listener serving, a home node with Tor on (as a holder
/// runs one) bootstrapping from its onion address. Needs the Tor network.
#[test]
#[ignore = "a measurement through live Tor: several minutes, and the Tor network"]
fn the_live_historys_size_over_tor() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let s = server("tor-server", mainnet_store::MAINNET_LEAVES, |data| {
        let mut rc = config(Mode::Rack, true, HistoryChoice::Full);
        rc.p2p.onion = true;
        P2pNetwork::new(net_params(rc, data, Some(tor(&rt, data.root())))).unwrap()
    });
    let mut onion = None;
    let t = until("the server's onion address", Duration::from_secs(900), || {
        onion = s.net.status().announced.into_iter().find(|a| a.contains("/onion3/"));
        onion.is_some()
    });
    println!("tor: the server's onion service published in {:.1} s", t.as_secs_f64());
    let onion = onion.unwrap();
    let jdata = DataDir::new(tmp("tor-joiner"));
    let mut jc = config(Mode::Home, true, HistoryChoice::Network);
    jc.p2p.bootstrap = vec![format!("test-op={onion}/p2p/{}", s.id.0)];
    jc.p2p.replace_bootstrap = true;
    let joiner = Arc::new(P2pNetwork::new(net_params(jc, &jdata, Some(tor(&rt, jdata.root())))).unwrap());
    joiner.start(Arc::new(Quiet), Arc::new(Quiet)).unwrap();
    measure("tor", joiner.clone(), &s, bootstrap(&onion, &s.id));
    joiner.shutdown();
    s.stop();
    let _ = std::fs::remove_dir_all(jdata.root());
    drop(rt);
}
