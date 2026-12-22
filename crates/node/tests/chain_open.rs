//! The chain's open after the daily path (the node review's H1).
//!
//! `chain_engine::run::open` runs on the validator's start before the
//! daily node: it checks the genesis and opens the TDH days, nothing else.
//! The store, the index and the engine open on the chain's own thread once
//! `ChainRun::begin` is called, after the daily node and the network start.
//! A restart after finality stalled for a day replays about 2,880 blocks
//! there, minutes to hours. The test's stand-in for that replay is a
//! store open held back until the test lets it go.
//!
//! The test must fail if the store's open runs before the daily path
//! again. Then `open` waits on the held store, the watchdog sees it
//! return late, and the daily nodes never start.

mod common;

use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chain_block::testing::{self, Keyed, NID};
use chain_tx::schedule::encode_schedule_file;
use common::*;
use node::chain_engine::run::{self, devnet_genesis_dir, ChainRun, ChainSetup, OpenStep};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::KeystoreSigner;
use node_api::chain::ChainState;
use node_api::config::KeysSection;
use node_api::ports::{ChainDays, TopicKind};
use node_api::{Clock, DataDir, ManualClock};

const NODES: usize = 3;
const LAST: u32 = D0 + 1;

type Trace = Vec<(usize, Vec<(usize, TopicKind, Vec<u8>)>)>;
/// Each node's days: the root its record carries, and its certificate's
/// signing accounts.
type Days = Vec<(Option<String>, Option<u32>)>;

/// A devnet data folder whose chain genesis is the test chain's.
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

/// The chain opened as the validator opens it, its store's open held back
/// until `release` is dropped or sent to.
fn open_held(data: &DataDir, release: mpsc::Receiver<()>) -> ChainRun {
    open_at(data, OpenStep::Store, release).run
}

/// A chain opened as [`open_held`] does, held before step `at`.
struct Held {
    run: ChainRun,
    /// The open's steps, as each begins, and the thread of each
    /// `on_thread` call (`chain-days`, `chain-open`, and `chain` once the
    /// engine starts).
    seen: Arc<Mutex<Vec<String>>>,
    /// Sent to once the open reaches `at`.
    reached: mpsc::Receiver<()>,
}

fn open_at(data: &DataDir, at: OpenStep, release: mpsc::Receiver<()>) -> Held {
    let net = devnet();
    let signer = Arc::new(KeystoreSigner::open(data, &KeysSection::default(), &net).unwrap());
    let release = Mutex::new(release);
    let (reach, reached) = mpsc::channel();
    let reach = Mutex::new(reach);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (steps, threads) = (seen.clone(), seen.clone());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::at(1_794_096_000));
    let run = run::open(ChainSetup {
        network: net,
        data: data.clone(),
        clock,
        facts: NodeFacts { registry_domain: [3; 32], has_keys: false },
        signer,
        net: None,
        outlets: None,
        sync: None,
        on_thread: Some(Arc::new(move || {
            let name = std::thread::current().name().unwrap_or("").to_string();
            threads.lock().unwrap().push(format!("thread {name}"));
        })),
        on_running: None,
        bls: Some(Arc::new(Keyed)),
        before_open: Some(Arc::new(move |s| {
            steps.lock().unwrap().push(format!("{s:?}"));
            if s == at {
                let _ = reach.lock().unwrap().send(());
                let _ = release.lock().unwrap().recv();
            }
        })),
        releases: None,
        devnet: None,
        checkpoint: None,
    });
    Held { run, seen, reached }
}

/// Three daily nodes over two days, node 0 with `chain`'s TDH feed and its
/// CHAIN_OFF report: what was published at each step, and each node's
/// days' roots and certificates. `begin` runs once the nodes run.
fn daily(tag: &str, chain: Option<&ChainRun>) -> (Trace, Days) {
    let (mut specs, ids, keys) = equal(NODES, 1_000);
    specs[0].chain_days = chain.and_then(|c| c.feed.clone()).map(|f| f as Arc<dyn ChainDays>);
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    if let Some(c) = chain {
        sim.node(0).set_chain_stop(c.stopped_fn());
        c.begin();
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
    (trace, days)
}

/// H1's condition: with the chain's store open held back, as a replay of
/// about 2,880 blocks above finality holds it, `open` still returns at
/// once, the daily nodes start, and node 0 signs and publishes the same
/// bytes at the same steps as with no chain. Meanwhile the chain is
/// opening: catching up, not stopped. Once the store opens, the engine
/// runs.
#[test]
fn a_held_chain_open_holds_back_no_daily_vote() {
    let (base, base_days) = daily("chain-open-none", None);

    let data = chain_data("chain-open-held");
    let (release, held) = mpsc::channel::<()>();
    // The watchdog: `open` runs on a thread of its own, and must return
    // well before any store open could end.
    let (tx, rx) = mpsc::channel();
    let d = data.clone();
    std::thread::spawn(move || {
        let _ = tx.send(open_held(&d, held));
    });
    let started = Instant::now();
    let Ok(chain) = rx.recv_timeout(Duration::from_secs(10)) else {
        drop(release);
        panic!("the chain's open waited on its store: the daily node would start only after it");
    };
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(matches!(chain.chain(), ChainOnNode::Opening { .. }), "the store waits for `begin`");
    assert!(chain.feed.is_some() && chain.tag.is_some());

    let (t, d) = daily("chain-open-held", Some(&chain));
    assert_eq!(t, base, "the same daily bytes at the same steps while the chain's store is held");
    assert_eq!(d, base_days);
    assert!(matches!(chain.chain(), ChainOnNode::Opening { .. }), "the store was held all along");
    assert_eq!(chain.info(1, None).state, ChainState::CatchingUp);
    assert!(chain.stopped_fn()().is_none(), "opening is no stop: no CHAIN_OFF");

    drop(release);
    assert!(chain.wait_open(Duration::from_secs(60)), "the open ends once the store opens");
    assert!(matches!(chain.chain(), ChainOnNode::Running { .. }), "then the engine runs");
    assert!(chain.inboxes().is_some());
    assert!(chain.stopped_fn()().is_none());
    let store = data.root().join("chain");
    assert!(store.is_dir());
}

/// The store, the index and the engine open on the chain's own thread, not
/// the caller's, and only once `begin` is called: before it the chain's
/// folder holds the TDH days alone.
#[test]
fn nothing_but_the_days_opens_before_begin() {
    let data = chain_data("chain-open-order");
    let (release, held) = mpsc::channel::<()>();
    drop(release);
    let chain = open_held(&data, held);
    let ChainOnNode::Opening { genesis } = chain.chain() else { panic!("opening") };
    let dir = genesis.store_dir(&run::chain_dir(&data));
    let names = |d: &PathBuf| -> Vec<String> {
        let mut v: Vec<String> =
            std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    };
    assert_eq!(names(&dir), vec!["days".to_string()], "no store, no index before `begin`");
    chain.begin();
    chain.begin();
    assert!(chain.wait_open(Duration::from_secs(60)));
    assert!(matches!(chain.chain(), ChainOnNode::Running { .. }));
    assert!(names(&dir).contains(&"index".to_string()), "the index opened on `chain-open`");
}

/// An open that fails on what only the holder can fix says so (H2's M1):
/// another validator holding the store's lock is `Fix::Locked`, a folder
/// that can't be made or written is `Fix::Disk`, and both need the holder
/// (AL2) even with automatic updates installing, each with its step.
#[test]
fn an_open_the_holder_must_fix_needs_them_with_its_step() {
    use chain_node::store::disk::DiskStore;
    use node_api::chain_off::{alert, Fix, DISK_STEP, LOCKED_STEP};
    use node_api::status::Automatic;
    use node_api::types::AlertLevel;

    let stop_of = |chain: &ChainRun| chain.stopped_fn()().expect("a stop");

    // Another copy of the validator holds the chain's store.
    let data = chain_data("chain-open-locked");
    let (release, held) = mpsc::channel::<()>();
    drop(release);
    let chain = open_held(&data, held);
    let ChainOnNode::Opening { genesis } = chain.chain() else { panic!("opening") };
    let dir = genesis.store_dir(&run::chain_dir(&data));
    let other = DiskStore::open(&dir).expect("the other copy's store");
    chain.begin();
    assert!(chain.wait_open(Duration::from_secs(60)));
    let stop = stop_of(&chain);
    assert_eq!(stop.fix, Fix::Locked, "{}", stop.detail);
    let (level, words) = alert(&stop, Automatic::On);
    assert_eq!(level, AlertLevel::AL2);
    assert!(words.ends_with(LOCKED_STEP), "{words}");
    drop(other);

    // The index's folder can't be made: a file stands where it goes.
    let data = chain_data("chain-open-io");
    let (release, held) = mpsc::channel::<()>();
    drop(release);
    let chain = open_held(&data, held);
    let ChainOnNode::Opening { genesis } = chain.chain() else { panic!("opening") };
    let dir = genesis.store_dir(&run::chain_dir(&data));
    std::fs::write(dir.join("index"), b"not a folder").unwrap();
    chain.begin();
    assert!(chain.wait_open(Duration::from_secs(60)));
    let stop = stop_of(&chain);
    assert_eq!(stop.fix, Fix::Disk, "{}", stop.detail);
    let (level, words) = alert(&stop, Automatic::On);
    assert_eq!(level, AlertLevel::AL2);
    assert!(words.ends_with(DISK_STEP), "{words}");

    // The TDH days' folder can't be made, before the daily path: off at
    // once, the disk's.
    let data = chain_data("chain-open-days");
    let probe = open_held(&data, mpsc::channel::<()>().1);
    let dir = probe.genesis.as_ref().unwrap().store_dir(&run::chain_dir(&data));
    drop(probe);
    std::fs::remove_dir_all(dir.join("days")).unwrap();
    std::fs::write(dir.join("days"), b"not a folder").unwrap();
    let chain = open_held(&data, mpsc::channel::<()>().1);
    assert!(matches!(chain.chain(), ChainOnNode::Off { fix: Fix::Disk, .. }));
    assert_eq!(stop_of(&chain).fix, Fix::Disk);
}

/// A run dropped while its open waits, as a chain relaunch in the same
/// process drops it (run_chains' NextChain): the drop waits for that open,
/// which takes no store once the run is dropped, so the next run's open
/// finds the store's lock free and runs.
#[test]
fn a_run_dropped_mid_open_leaves_the_store_free_for_the_next() {
    let data = chain_data("chain-open-relaunch");
    let (release, held) = mpsc::channel::<()>();
    let first = open_held(&data, held);
    let ChainOnNode::Opening { genesis } = first.chain() else { panic!("opening") };
    let dir = genesis.store_dir(&run::chain_dir(&data));
    first.begin();
    let (dropped, gone) = mpsc::channel();
    std::thread::spawn(move || {
        drop(first);
        let _ = dropped.send(());
    });
    assert!(gone.recv_timeout(Duration::from_millis(500)).is_err(), "the drop waits for the open under way");
    drop(release);
    gone.recv_timeout(Duration::from_secs(60)).expect("the drop ends once the open has");
    let mut names: Vec<String> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    assert_eq!(names, vec!["days".to_string()], "the open after the drop took no store");
    let (release, held) = mpsc::channel::<()>();
    drop(release);
    let next = open_held(&data, held);
    next.begin();
    assert!(next.wait_open(Duration::from_secs(60)));
    assert!(matches!(next.chain(), ChainOnNode::Running { .. }), "the next run's open finds the store free");
}

/// draft A's Low on the drop's wait: a run dropped while its open is in a
/// later step (the index or its rebuild, the engine's start) waits for that
/// step alone. The open stops before the next: held at Index, it never
/// reaches Start; held at Start, no engine thread runs. Its store closes on
/// the way out, and the next run opens.
#[test]
fn a_dropped_runs_open_stops_before_its_next_step() {
    for at in [OpenStep::Index, OpenStep::Start] {
        let data = chain_data(&format!("chain-open-step-{at:?}"));
        let (release, held) = mpsc::channel::<()>();
        let Held { run: first, seen, reached } = open_at(&data, at, held);
        first.begin();
        reached.recv_timeout(Duration::from_secs(60)).expect("the open reaches the step");
        let (dropped, gone) = mpsc::channel();
        std::thread::spawn(move || {
            drop(first);
            let _ = dropped.send(());
        });
        assert!(gone.recv_timeout(Duration::from_millis(500)).is_err(), "{at:?}: the drop waits for the step");
        drop(release);
        gone.recv_timeout(Duration::from_secs(60)).expect("the drop ends once the step has");
        let seen = seen.lock().unwrap().clone();
        let steps: Vec<&str> = seen.iter().filter(|s| !s.starts_with("thread ")).map(String::as_str).collect();
        let want: &[&str] = match at {
            OpenStep::Index => &["Store", "Index"],
            _ => &["Store", "Index", "Start"],
        };
        assert_eq!(steps, want, "{at:?}: no step after the drop");
        assert!(!seen.iter().any(|s| s == "thread chain"), "{at:?}: no engine started: {seen:?}");
        let (release, held) = mpsc::channel::<()>();
        drop(release);
        let next = open_held(&data, held);
        next.begin();
        assert!(next.wait_open(Duration::from_secs(60)));
        assert!(matches!(next.chain(), ChainOnNode::Running { .. }), "{at:?}: the next run opens");
    }
}

/// The core review's L2: a devnet node given a genesis whose grants were
/// signed under another network's registryDomain (here the main family's)
/// keeps its chain off, and its words name the domain it checked under and
/// that domain's family, so an operator tells a wrong setup from a bad
/// file.
#[test]
fn a_genesis_signed_under_another_networks_domain_says_which_this_node_used() {
    let data = chain_data("chain-open-domain");
    let dir = devnet_genesis_dir(&data);
    let v2 = testing::grant_roster_file(testing::N0 - 1).encode().unwrap();
    std::fs::write(dir.join("roster"), v2).unwrap();
    let (release, held) = mpsc::channel::<()>();
    drop(release);
    let chain = open_held(&data, held);
    let ChainOnNode::Off { detail, .. } = chain.chain() else { panic!("the chain is off") };
    let family = node_api::network::DEVNET_FAMILY;
    let rd: String = devnet().registry_domain[..4].iter().map(|b| format!("{b:02x}")).collect();
    assert!(detail.contains("Refused(Account"), "{detail}");
    assert!(detail.contains(&format!("the {family} family's registryDomain (0x{rd}...)")), "{detail}");
    assert!(detail.contains("a node given another network's refuses them"), "{detail}");
}
