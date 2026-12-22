//! CUT-GATE(rc.16), check 8 (day-1 isolation): a home whose chain stops
//! mid-run signs the daily TDH exactly as it does with no chain. A real
//! chain runs through `run::open` on node 0's computer, as the validator
//! runs it, and then its driver stops:
//! - a pass panics (a port that fails, here sync's network), and the
//!   driver turns off with the panic, reported as 0xF001 (INVARIANT);
//! - the engine halts with 0xF001 itself: a block's slot processing finds
//!   a roster list its store lost (P61 9.3, the node's own fault).
//!
//! In each, the daily nodes publish the same bytes at the same steps, and
//! keep the same days and certificates, as with no chain, and node 0
//! raises CHAIN_OFF, from the stop its chain reports. The daily path never
//! waits on the chain's driver; a watchdog fails the run if it does.
//!
//! The chain's genesis is chain-block's test chain (its 6 h slots); the
//! daily nodes are the node tests' simulation (`common`), as chain_open.rs
//! runs them.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use chain_block::codec::Block;
use chain_block::testing::{self, Body, Chain as TestChain, Keyed, NID};
use chain_node::driver::inbox::{Peer, Received};
use chain_node::sync::{SyncNet, SyncPeer};
use chain_tx::schedule::encode_schedule_file;
use common::*;
use node::chain_engine::run::{self, devnet_genesis_dir, ChainRun, ChainSetup};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::KeystoreSigner;
use node_api::config::KeysSection;
use node_api::ports::{ChainDays, TopicKind};
use node_api::{Clock, DataDir, ManualClock};

const NODES: usize = 3;
const LAST: u32 = D0 + 1;

/// What the daily nodes published at each step.
type Trace = Vec<(usize, Vec<(usize, TopicKind, Vec<u8>)>)>;
/// Each node's days: the root its record carries, and its certificate's
/// signing accounts.
type Days = Vec<(Option<String>, Option<u32>)>;

/// The longest a daily run may take before the watchdog calls it waiting
/// (one takes seconds).
const WATCHDOG: Duration = Duration::from_secs(300);

/// A devnet data folder whose chain genesis is the test chain's (as
/// chain_open.rs's).
fn chain_data(tag: &str) -> DataDir {
    let root: PathBuf = temp_root(&format!("{tag}-chain"));
    let data = DataDir::new(root);
    let dir = devnet_genesis_dir(&data);
    std::fs::create_dir_all(&dir).unwrap();
    let hex: String = NID.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(dir.join("network-id"), format!("0x{hex}\n")).unwrap();
    // A devnet's roster is signed in its family's registry domain.
    std::fs::write(dir.join("roster"), testing::roster_file_in(&devnet().registry_domain)).unwrap();
    let sched = testing::sched(vec![]);
    std::fs::write(dir.join("schedule"), encode_schedule_file(&sched.entries()[..1]).unwrap()).unwrap();
    data
}

/// Sync's network for a chain whose driver must fail: no peers, until
/// `armed`, then a panic in the driver's pass that asks for them.
struct Armed(Arc<AtomicBool>);

impl SyncNet for Armed {
    fn status(&self, _: &Peer) -> u64 {
        0
    }
    fn blocks_by_range(&self, _: &Peer, _: u64, _: u16) -> u64 {
        0
    }
    fn blocks_by_root(&self, _: &Peer, _: Vec<chain_tx::hash::B32>) -> u64 {
        0
    }
    fn tdh_chunk(&self, _: &Peer, _: [u8; chain_node::engine::daily::chunks::REQUEST_LEN]) -> u64 {
        0
    }
    fn penalize(&self, _: &Peer, _: &str) {}
    fn peers(&self) -> Vec<SyncPeer> {
        if self.0.load(Ordering::SeqCst) {
            panic!("check 8's planted fault in the chain's driver");
        }
        Vec::new()
    }
}

/// The chain opened as the validator opens it, on the test chain's clock
/// at slot 1 (6 h after T0, so block 1 imports), its sync's network
/// `sync`; begun, and running.
fn running(data: &DataDir, sync: Option<Arc<dyn SyncNet>>) -> ChainRun {
    let net = devnet();
    let signer = Arc::new(KeystoreSigner::open(data, &KeysSection::default(), &net).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::at((testing::T0 + testing::SLOT_MS) / 1_000 + 60));
    let run = run::open(ChainSetup {
        network: net,
        data: data.clone(),
        clock,
        facts: NodeFacts { registry_domain: [3; 32], has_keys: false },
        signer,
        net: None,
        outlets: None,
        sync,
        on_thread: None,
        on_running: None,
        bls: Some(Arc::new(Keyed)),
        before_open: None,
        releases: None,
        devnet: None,
        checkpoint: None,
    });
    run.begin();
    assert!(run.wait_open(Duration::from_secs(60)), "the chain's open ends");
    assert!(matches!(run.chain(), ChainOnNode::Running { .. }), "the chain runs: {:?}", run.chain().stopped());
    run
}

/// Waits until the chain's own state shows a stop, and gives it (read
/// from the chain, not through the daily path's report, which the check
/// is about).
fn stopped(run: &ChainRun) -> node_api::chain_off::ChainStop {
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(s) = run.chain().stopped() {
            return s;
        }
        assert!(Instant::now() < end, "the chain's driver stopped: {:?}", run.chain().stopped());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Three daily nodes over two days, node 0 with `chain`'s TDH feed and its
/// CHAIN_OFF report (as chain_open.rs's): what was published at each step,
/// each node's days, and whether node 0 raised CHAIN_OFF at the end. On a
/// thread of its own, failed if it outlasts [`WATCHDOG`].
fn daily(tag: &'static str, chain: Option<Arc<ChainRun>>) -> (Trace, Days, bool) {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(daily_run(tag, chain.as_deref()));
    });
    match rx.recv_timeout(WATCHDOG) {
        Ok(r) => r,
        Err(_) => panic!("{tag}: the daily run waited past {WATCHDOG:?}: it waits on the chain's driver"),
    }
}

fn daily_run(tag: &str, chain: Option<&ChainRun>) -> (Trace, Days, bool) {
    let (mut specs, ids, keys) = equal(NODES, 1_000);
    specs[0].chain_days = chain.and_then(|c| c.feed.clone()).map(|f| f as Arc<dyn ChainDays>);
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    if let Some(c) = chain {
        sim.node(0).set_chain_stop(c.stopped_fn());
    }
    let mut trace = Trace::new();
    let (mut seen, mut step) = (0, 0);
    let end = after_final(LAST);
    while sim.clock.now() < end {
        sim.run_until((sim.clock.now() + 600).min(end), 600);
        let log = sim.bus.log.lock().unwrap();
        if log.len() > seen {
            trace.push((step, log[seen..].to_vec()));
            seen = log.len();
        }
        drop(log);
        step += 1;
    }
    let mut days = Vec::new();
    for i in 0..NODES {
        for day in D0..=LAST {
            let r = sim.record(i, day);
            days.push((r.cycle_root.clone(), r.certificate.map(|c| c.signing_accounts)));
        }
    }
    for day in D0..=LAST {
        for k in &keys {
            assert!(!sim.published_votes(&kid(k), day).is_empty(), "{tag}: day {day} voted");
        }
    }
    let off = sim.node(0).status_api().status().alerts.iter().any(|a| a.code == node_api::chain_off::CHAIN_OFF);
    (trace, days, off)
}

/// Every roster list file under the chain's store, removed.
fn drop_roster_lists(root: &Path) -> usize {
    let mut n = 0;
    let mut dirs = vec![root.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.ends_with(Path::new("lists").join("roster")) {
                    for f in std::fs::read_dir(&p).unwrap().flatten() {
                        std::fs::remove_file(f.path()).unwrap();
                        n += 1;
                    }
                } else {
                    dirs.push(p);
                }
            }
        }
    }
    n
}

/// Check 8, a pass that panics: the chain runs, then its driver's pass
/// panics (sync's network fails) and the driver turns off, reported as
/// 0xF001. The daily nodes publish the same bytes at the same steps, with
/// the same days, as with no chain, and node 0 raises CHAIN_OFF.
#[test]
#[ignore = "CUT-GATE(rc.16): two days of the daily simulation; run with --include-ignored"]
fn cut_gate_8_a_chain_driver_that_panics_mid_run_leaves_the_daily_vote_alone() {
    let (base, base_days, base_off) = daily("isolation-none", None);
    assert!(!base_off, "no chain, no CHAIN_OFF");

    let data = chain_data("isolation-panic");
    let armed = Arc::new(AtomicBool::new(false));
    let run = Arc::new(running(&data, Some(Arc::new(Armed(armed.clone())))));
    armed.store(true, Ordering::SeqCst);
    let stop = stopped(&run);
    assert_eq!(stop.code, Some(0xF001), "the driver's panic, reported as INVARIANT: {stop:?}");
    assert!(stop.detail.contains("after a fault"), "the driver's own stop, after the panic: {}", stop.detail);

    let (t, d, off) = daily("isolation-panic", Some(run));
    assert_eq!(t, base, "the same daily bytes at the same steps with the chain's driver off");
    assert_eq!(d, base_days);
    assert!(off, "node 0 raised CHAIN_OFF");
}

/// Check 8, the engine's own halt: the chain runs once and stops; its
/// store loses its roster lists; it opens again and runs, then the first
/// block's slot processing finds its roster list gone, and the engine
/// halts with 0xF001 (P61 9.3). The daily nodes publish the same bytes at
/// the same steps, with the same days, as with no chain, and node 0 raises
/// CHAIN_OFF.
#[test]
#[ignore = "CUT-GATE(rc.16): two days of the daily simulation; run with --include-ignored"]
fn cut_gate_8_a_chain_engine_that_halts_mid_run_leaves_the_daily_vote_alone() {
    let (base, base_days, _) = daily("isolation-none-2", None);

    let data = chain_data("isolation-halt");
    drop(running(&data, None));
    let lost = drop_roster_lists(&data.root().join("chain"));
    assert!(lost > 0, "the store kept a roster list to lose");
    let run = Arc::new(running(&data, None));
    let sched = testing::sched(vec![]);
    let c = TestChain::anchored(sched.clone(), testing::genesis(&sched));
    let b1 = c.build(1, Body::default());
    let bytes = b1.block.encode();
    assert!(Block::decode(&bytes).is_ok());
    run.inboxes()
        .expect("the chain runs")
        .blocks
        .push(Peer::Net("p".into()), Received { bytes, received_ms: testing::T0 + testing::SLOT_MS, ticket: None });
    let stop = stopped(&run);
    assert_eq!(stop.code, Some(0xF001), "the engine's halt: {stop:?}");
    assert!(stop.detail.contains("halted"), "a halt, not a panic: {}", stop.detail);

    let (t, d, off) = daily("isolation-halt", Some(run));
    assert_eq!(t, base, "the same daily bytes at the same steps with the chain's engine halted");
    assert_eq!(d, base_days);
    assert!(off, "node 0 raised CHAIN_OFF");
}
