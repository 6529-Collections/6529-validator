//! The release's chain checkpoint and the TDH days it leaves to the chain
//! (rc.22): when the run uses the checkpoint, every day at or below its TDH
//! day comes as an old day, its lists fetched from peers, so the backfill
//! wants none of them and the page's `tdh_days.follows` doesn't wait on
//! them. A run with no checkpoint wants them as before.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chain_block::testing::{self, Keyed, N0, NID};
use chain_tx::schedule::encode_schedule_file;
use common::*;
use node::chain_engine::run::{self, devnet_genesis_dir, ChainRun, ChainSetup};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::KeystoreSigner;
use node_api::config::KeysSection;
use node_api::ports::ChainDays;
use node_api::{Clock, DataDir, ManualClock};

/// A devnet data folder whose chain genesis is the test chain's.
fn chain_data(tag: &str) -> DataDir {
    let root: PathBuf = temp_root(&format!("{tag}-chain"));
    let data = DataDir::new(root);
    let dir = devnet_genesis_dir(&data);
    std::fs::create_dir_all(&dir).unwrap();
    let hex: String = NID.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(dir.join("network-id"), format!("0x{hex}\n")).unwrap();
    std::fs::write(dir.join("roster"), testing::roster_file_in(&devnet().registry_domain)).unwrap();
    let sched = testing::sched(vec![]);
    std::fs::write(dir.join("schedule"), encode_schedule_file(&sched.entries()[..1]).unwrap()).unwrap();
    data
}

/// The chain opened as the validator opens it, with `checkpoint` as the
/// devnet's `[chain] checkpoint` line, and begun.
fn open(data: &DataDir, checkpoint: Option<String>) -> ChainRun {
    let net = devnet();
    let signer = Arc::new(KeystoreSigner::open(data, &KeysSection::default(), &net).unwrap());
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
        on_thread: None,
        on_running: None,
        bls: Some(Arc::new(Keyed)),
        before_open: None,
        releases: None,
        devnet: None,
        checkpoint,
    });
    run.begin();
    assert!(run.wait_open(Duration::from_secs(60)), "the open ends");
    assert!(matches!(run.chain(), ChainOnNode::Running { .. }), "the engine runs");
    run
}

/// A checkpoint line of the test chain, its TDH day `day`: epoch 1's first
/// slot, a block root the store doesn't hold (a new store walks to it).
fn line(day: u32) -> String {
    let sched = testing::sched(vec![]);
    let slot = sched.epoch_first_slot(1).unwrap();
    let ms = sched.slot_start_ms(slot).unwrap();
    let nid: String = NID.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{nid}:1:{slot}:0x{}:{day}:{ms}", "11".repeat(32))
}

/// The days the chain's feed wants worked out again through `through`,
/// once the engine has read its head.
fn wanted(run: &ChainRun, through: u32) -> Vec<u32> {
    let feed = run.feed.clone().expect("the chain's days");
    let start = Instant::now();
    while !feed.read_yet() {
        assert!(start.elapsed() < Duration::from_secs(60), "the engine reads its head");
        std::thread::sleep(Duration::from_millis(20));
    }
    feed.wanted(through, 64)
}

/// A checkpoint line at the anchor block, `root`, its TDH day `day`: a
/// store holds it from its first start, so fork choice takes it at a
/// restart and the engine trusts it.
fn anchor_line(root: &[u8; 32], day: u32) -> String {
    let sched = testing::sched(vec![]);
    let ms = sched.slot_start_ms(0).unwrap();
    let nid: String = NID.iter().map(|b| format!("{b:02x}")).collect();
    let root: String = root.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{nid}:0:0:0x{root}:{day}:{ms}")
}

/// No checkpoint: every day is this node's to hold. A checkpoint the run
/// uses but the engine doesn't trust (its walk never ran: no sync here):
/// every day still, the checkpoint noted as not trusted. One the engine
/// trusts: the days at or below its TDH day come from the chain.
#[test]
fn a_run_leaves_the_checkpoints_days_to_the_chain_once_the_engine_trusts_it() {
    use chain_node::store::Store as _;
    let through = N0 + 6;
    let every = (N0..=through).collect::<Vec<_>>();
    let none = open(&chain_data("old-days-none"), None);
    assert_eq!(wanted(&none, through), every, "no checkpoint");
    assert_eq!(none.feed.clone().unwrap().old_days(), None);
    drop(none);

    let walk = open(&chain_data("old-days-walk"), Some(line(N0 + 3)));
    assert_eq!(wanted(&walk, through), every, "a walk that never ends: nothing trusted");
    assert_eq!(walk.feed.clone().unwrap().old_days(), Some((N0 + 3, false)));
    drop(walk);

    let data = chain_data("old-days-trusted");
    let first = open(&data, None);
    let dir = first.genesis.as_ref().unwrap().store_dir(&run::chain_dir(&data));
    // A restart gives fork choice the release from the store, and the
    // engine trusts it, only when the store holds fork choice's saved state
    // (run::releases_of); without one it walks to the release, which never
    // ends here. So the first run goes on until fork choice has saved its
    // state (the disk store's forkchoice/saved.bin), however slow the
    // machine.
    let start = Instant::now();
    while !dir.join("forkchoice").join("saved.bin").exists() {
        assert!(start.elapsed() < Duration::from_secs(60), "the first run's fork choice saves its state");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(first);
    let store = chain_node::store::disk::DiskStore::open(&dir).unwrap();
    assert!(store.saved().is_some(), "the store holds fork choice's saved state");
    let anchor = store.anchor().unwrap().root;
    drop(store);
    let trusted = open(&data, Some(anchor_line(&anchor, N0 + 3)));
    assert_eq!(wanted(&trusted, through), (N0 + 4..=through).collect::<Vec<_>>(), "old days");
    assert_eq!(trusted.feed.clone().unwrap().old_days(), Some((N0 + 3, true)));
}

/// One chain day of one wallet, its item's roots and counts its lists'.
fn chain_day_of(day: u32) -> (chain_exec::daily::TdhDailyApply, chain_exec::tdh::Lists) {
    use chain_exec::tdh;
    let leaf =
        tdh::TdhLeaf { wallet: [0xA0; 20], cid: [0xC1; 32], identity_tdh: 100, wallet_tdh: 100, wallet_count: 1 };
    let lists = tdh::Lists { leaves: vec![leaf], ..tdh::Lists::default() };
    let item = chain_exec::daily::TdhDailyApply {
        cycle_day: day,
        wallet_root: tdh::wallet_root(&lists.leaves),
        wallet_count: 1,
        changes_root: tdh::changes_root(&lists.changes),
        pairs_root: tdh::pairs_root(&lists.pairs),
        actors_root: tdh::actors_root(&lists.actors),
        ..chain_exec::daily::TdhDailyApply::default()
    };
    (item, lists)
}

/// A chain's day a disk error kept back is written again by the feed's
/// tick, with no further hand-off from the engine: a day finality moved
/// past is never lost. The tick is chain-node's retry time.
#[test]
fn the_feeds_tick_writes_a_chains_day_kept_back() {
    use chain_node::engine::daily::days::{OwnDays, RETRY_EVERY_S};
    use chain_node::engine::daily::Daily;
    assert_eq!(node::chain_days::TICK_EVERY.as_secs(), RETRY_EVERY_S);
    let root = TempRoot::new("old-days-tick");
    let days = Arc::new(OwnDays::open(root.to_path_buf(), N0).unwrap());
    let _feed =
        node::chain_days::Feed::to_own_days_every(days.clone(), || None, None, Duration::from_millis(20)).unwrap();
    let blocked = root.join(format!("{N0}.bin"));
    std::fs::create_dir_all(&blocked).unwrap();
    let (item, lists) = chain_day_of(N0);
    days.chain_day(&item, &lists);
    assert_eq!(days.unwritten(), vec![N0]);
    std::fs::remove_dir(&blocked).unwrap();
    let start = Instant::now();
    while !(days.from_chain(N0) && days.unwritten().is_empty()) {
        assert!(start.elapsed() < Duration::from_secs(10), "the tick writes it");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(days.day(N0).map(|d| d.item), Some(item));
}
