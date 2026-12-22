//! The start floor as the validator wires it (`chain_engine::run`'s
//! duties, the plan's test 15): four nodes of the chain rig, each a data
//! folder with its key and no chain record in `signer/`, as a `keys/`
//! folder copied without its records leaves it, started after their
//! chain's T0. On a chain that has justified nothing, each node, once it
//! follows with its peers' statuses heard, writes each key's chain and
//! attest floors before the key signs: the chain record at the start's
//! slot and epoch plus the 120 s margin, its source part 0, and the attest
//! record closed through the day's round. It leaves the daily records as
//! they were (the rig runs no daily path), so the daily side keeps its own
//! rule for a key with no daily record. Then each key votes above the
//! floor: its record's vote part holds a digest at a later target.
//!
//! Four nodes over real 2 s slots: `#[ignore]`d with the rig's other gates,
//! and run by its exact name with --include-ignored.

mod chain_rig;

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{Duration, Instant};

use chain_rig::{bls_key, clock_at_t0, four, stop, CHAIN, N0};
use keys::chain_signer::{AttestRecord, ChainRecord, ChainSigner};
use node::chain_engine::run::START_FLOOR_MARGIN_MS;
use node_api::DataDir;

/// Key `i`'s chain and attest records in `dir`'s `signer/`, as they are.
fn records(dir: &Path, i: usize) -> (Option<ChainRecord>, Option<AttestRecord>) {
    let s = ChainSigner::open(DataDir::new(dir).signer(), bls_key(i), CHAIN).expect("the signer folder");
    (s.load().expect("the chain record reads"), s.load_attest().expect("the attest record reads"))
}

/// The daily signer's files in `dir`'s `signer/`, by name, with their
/// bytes: every file but the chain records, locks and a write's temporary
/// files.
fn daily_files(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    std::fs::read_dir(DataDir::new(dir).signer())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy();
            !name.contains(".chain.") && !name.ends_with(".lock") && !name.ends_with(".tmp")
        })
        .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap_or_default()))
        .collect()
}

#[test]
#[ignore = "CUT-GATE(rc.29): four nodes over real slots; run with --include-ignored"]
fn a_key_folder_without_its_records_gets_its_start_floor_before_it_signs() {
    let nodes = four(clock_at_t0(), None);
    // No chain record but the floor's: the nodes may follow, and write it,
    // before the test reads.
    for (i, n) in nodes.iter().enumerate() {
        let (chain, _) = records(&n.dir, i);
        assert!(chain.is_none_or(|c| c.vote.is_some_and(|v| v.source == 0 && v.target >= 7)), "node {i}: {chain:?}");
    }
    let daily: Vec<BTreeMap<String, Vec<u8>>> = nodes.iter().map(|n| daily_files(&n.dir)).collect();
    let start = Instant::now();
    let floored = |i: usize| {
        let (chain, attest) = records(&nodes[i].dir, i);
        chain.is_some() && attest.is_some_and(|a| a.floor.is_some())
    };
    while !(0..nodes.len()).all(floored) {
        assert!(start.elapsed() < Duration::from_secs(120), "the start floors weren't written");
        std::thread::sleep(Duration::from_millis(200));
    }
    for (i, n) in nodes.iter().enumerate() {
        let (chain, attest) = records(&n.dir, i);
        let chain = chain.unwrap();
        // 2 s slots: the margin is 60 slots, 7 epochs and more past T0.
        let proposal = chain.proposal.expect("the proposal floor");
        assert!(proposal.slot >= 60, "node {i}: {chain:?}");
        let vote = chain.vote.expect("the vote floor");
        assert!(vote.target >= 7, "node {i}: {chain:?}");
        assert_eq!(vote.source, 0, "node {i}: nothing justified, source part 0: {chain:?}");
        assert!(attest.unwrap().floor.is_some_and(|r| r >= N0), "node {i}: the day's round closed");
        assert_eq!(daily_files(&n.dir), daily[i], "node {i}: the start floor changed a daily record");
    }
    // Then each key votes above its floor: its record's vote part at a
    // later target, with the vote's digest. The floor is the margin ahead,
    // so the first such vote waits out the margin, then the floor's next
    // epoch (16 s); 120 s more covers that epoch and the rig's slowness.
    let floors: Vec<u64> =
        (0..nodes.len()).map(|i| records(&nodes[i].dir, i).0.unwrap().vote.unwrap().target).collect();
    let voted = |i: usize| {
        let v = records(&nodes[i].dir, i).0.unwrap().vote.unwrap();
        v.digest.is_some() && v.target > floors[i]
    };
    let bound = Duration::from_millis(START_FLOOR_MARGIN_MS) + Duration::from_secs(120);
    let start = Instant::now();
    while !(0..nodes.len()).all(voted) {
        assert!(start.elapsed() < bound, "no vote above the floors: {floors:?}");
        std::thread::sleep(Duration::from_millis(250));
    }
    stop(nodes);
}
