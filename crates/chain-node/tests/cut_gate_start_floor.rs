//! The start floor on four real nodes (`driver::start_floor`, the plan's
//! tests 7, 8, 9, 12 and 14): the cut gate's net on real BLS keys, each
//! node's keys signing through their own chain signers
//! (`keys::chain_signer`), records in the node's folder. After a few
//! epochs node 3 is restarted over its own store, its duties with the
//! start floor as the node wires it (a 120 s margin), its keys' folder:
//!
//! - one without their records, a new key beside them that the roster
//!   doesn't hold (a key folder copied without `signer/`): each key's
//!   records floored at the start's time, nothing signed at or below the
//!   floor, votes again from the next epoch, nothing asked of the new key;
//! - an older copy of its own (a backup restored after the key signed on):
//!   each record found older than the votes the chain counts, and floored
//!   the same way;
//! - its own, as it was: nothing floored, and it signs on.
//!
//! In each, what node 3's keys signed before and after the restart holds no
//! fault (8.5: `faults::conflicting`, or two blocks of a key at a slot), and
//! no node saw one. And a new chain whose four nodes all start 3 epochs
//! after T0, every key with no record: each floor's source part is 0, as
//! nothing is justified, so the four justify and finalize.

mod cut_gate_common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chain_exec::consensus::faults::conflicting;
use chain_node::driver::duties::Duties;
use chain_node::driver::start_floor::{floor_line, At, AttestWhy, ChainWhy, EngineWitness, FloorView, StartFloor};
use chain_tx::hash::B32;
use cut_gate_common::{Eng, Launch, Net, Signed};
use keys::bls::SecretKey;
use keys::chain_signer::{ChainRecord, ChainSigner};

const EPOCH_MS: u64 = 240_000;
const SLOT_MS: u64 = 30_000;
const MARGIN_MS: u64 = 120_000;

/// A node's start floor view, as the test reads it.
type View = Arc<Mutex<FloorView>>;

/// A new folder for test `tag`.
fn folder(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("chain-node-start-floor-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Every file of `from` copied into `to`.
fn copy_folder(from: &Path, to: &Path) {
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_file() {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// Node 3 restarted over its store with its keys' records in `dir`,
/// `extra` keys beside them, and the start floor wired: its view.
fn restart_with_floor(net: &mut Net, dir: PathBuf, extra: Vec<SecretKey>) -> Arc<Mutex<FloorView>> {
    let view = Arc::new(Mutex::new(FloorView::default()));
    let v = view.clone();
    let wrap = move |_: usize, d: &mut Duties<Eng>| {
        d.with_start_floor(Box::new(StartFloor::new(Box::new(EngineWitness), MARGIN_MS, v.clone())));
    };
    net.restart_real(3, dir, extra, &wrap);
    view
}

fn signed(net: &Net, i: usize) -> Vec<Signed> {
    net.nodes[i].signed.lock().unwrap().clone()
}

fn key_of(x: &Signed) -> B32 {
    match x {
        Signed::Proposal { key, .. } | Signed::Vote { key, .. } | Signed::Refused { key, .. } => *key,
    }
}

/// Nothing `after` signed is at or below the floor `at`: no vote whose
/// target is at or below its epoch or whose source is below the epoch
/// before, no block at or below its slot.
fn above_floor(after: &[Signed], at: &At) {
    for x in after {
        match x {
            Signed::Vote { vote, .. } => assert!(
                vote.target.epoch > at.epoch && vote.source.epoch >= at.epoch.saturating_sub(1),
                "a vote at or below the floor {at:?}: {x:?}"
            ),
            Signed::Proposal { slot, .. } => assert!(*slot > at.slot, "a block at or below the floor {at:?}: {x:?}"),
            Signed::Refused { .. } => {}
        }
    }
}

/// Node 3's keys signed votes for epoch `epoch` after the restart.
fn voted(after: &[Signed], epoch: u64) -> bool {
    after.iter().any(|x| matches!(x, Signed::Vote { vote, .. } if vote.target.epoch == epoch))
}

/// No fault in what node 3's keys signed before and after its restart, by
/// key: no two votes that conflict, no two blocks of a slot; and no node
/// saw an equivocator or a double proposal.
fn no_fault(net: &Net, before: &[Signed], after: &[Signed]) {
    let all: Vec<&Signed> = before.iter().chain(after).collect();
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            match (a, b) {
                (Signed::Vote { key: k1, vote: v1 }, Signed::Vote { key: k2, vote: v2 }) if k1 == k2 => {
                    assert!(!conflicting(v1, v2), "key {:?}: {v1:?} and {v2:?}", &k1[..4]);
                }
                (
                    Signed::Proposal { key: k1, slot: s1, root: r1 },
                    Signed::Proposal { key: k2, slot: s2, root: r2 },
                ) if k1 == k2 && s1 == s2 => assert_eq!(r1, r2, "key {:?}: two blocks at slot {s1}", &k1[..4]),
                _ => {}
            }
        }
    }
    for (i, s) in net.snapshots().iter().enumerate() {
        assert_eq!((s.equivocators, s.counts.double_proposals), (0, 0), "node {i} saw no fault");
    }
}

/// Plan tests 7, 12 and 14: node 3's keys moved to a folder without their
/// records, a new key beside them that the roster doesn't hold. Each key's
/// chain and attest records are floored at one time, the restart's first
/// pass with a trusted clock and following plus the margin; nothing is
/// signed at or below it; on a chain that justifies, each votes again from
/// the next epoch; the new key, with no seat, is asked for nothing. Must
/// fail: the start floor off, when the restart epoch's seats or slots ask
/// the keys again (a missing record signs anything).
#[test]
fn a_key_folder_without_its_records_signs_nothing_at_or_below_the_start_floor() {
    let launch = Launch { nid: [0xd7; 32], ..Launch::at_day_start(1) };
    let mut net = Net::real(launch.clone(), 3);
    net.run_to(launch.start_ms + 3 * EPOCH_MS + 3 * SLOT_MS);
    let before = signed(&net, 3);
    assert!(voted(&before, 2), "node 3 voted before");
    let new_key = SecretKey::from_ikm(&[0xd7; 32]).unwrap();
    let new_id = new_key.public_key().key_id();
    let (restart, restart_slot) = (net.now(), net.slot());
    let view = restart_with_floor(&mut net, folder("missing"), vec![new_key]);
    net.run_to(restart + 3 * EPOCH_MS);
    let v = view.lock().unwrap().clone();
    assert!(v.held.is_empty() && v.unchecked.is_empty(), "{v:?}");
    assert_eq!(v.floored.len(), 4, "its three keys and the new one: {v:?}");
    let at = v.floored[0].at;
    assert!(at.slot >= restart_slot + MARGIN_MS / SLOT_MS, "the margin: {at:?} from slot {restart_slot}");
    for f in &v.floored {
        assert_eq!(f.at, at, "one time for every key");
        assert_eq!(f.source, at.epoch - 1, "the chain has justified: the full floor");
        assert_eq!((f.decided.chain, f.decided.attest), (Some(ChainWhy::Missing), Some(AttestWhy::Missing)));
        let line = floor_line(&f.key, &f.at, &f.decided).unwrap();
        assert!(line.contains("no signing record for this chain in this folder"), "{line}");
    }
    let after = signed(&net, 3);
    above_floor(&after, &at);
    assert!(voted(&after, at.epoch + 1), "its keys vote again from the next epoch: {at:?}");
    assert!(!after.iter().any(|x| key_of(x) == new_id), "nothing asked of a key with no seat");
    no_fault(&net, &before, &after);
}

/// Plan tests 8 and 12: node 3's folder restored from a copy taken in
/// epoch 1, after its keys voted on to epoch 4. Each key's record is found
/// older than the chain: the chain counts a vote of the key for a later
/// target than the record's. Floored as a missing one is, the line naming
/// both targets; nothing signed at or below the floor; votes again from
/// the next epoch. Must fail: the evidence read off, so the restored
/// record is left alone.
#[test]
fn a_restored_older_record_is_floored_to_the_start() {
    let launch = Launch { nid: [0xd8; 32], ..Launch::at_day_start(1) };
    let mut net = Net::real(launch.clone(), 3);
    net.run_to(launch.start_ms + EPOCH_MS + 4 * SLOT_MS);
    let old = folder("old-copy");
    copy_folder(&net.dirs[3], &old);
    net.run_to(launch.start_ms + 4 * EPOCH_MS + 3 * SLOT_MS);
    let before = signed(&net, 3);
    assert!(voted(&before, 3), "node 3 voted after the copy");
    let restored = folder("restored");
    copy_folder(&old, &restored);
    let restart = net.now();
    let view = restart_with_floor(&mut net, restored, Vec::new());
    net.run_to(restart + 3 * EPOCH_MS);
    let v = view.lock().unwrap().clone();
    assert!(v.held.is_empty() && v.unchecked.is_empty(), "{v:?}");
    assert_eq!(v.floored.len(), 3, "{v:?}");
    let at = v.floored[0].at;
    for f in &v.floored {
        assert_eq!(f.source, at.epoch - 1, "the chain has justified: the full floor");
        let Some(ChainWhy::Older { record, chain }) = f.decided.chain else { panic!("not older: {f:?}") };
        let (r, c) = (record.0.expect("the copy held a vote"), chain.0.expect("the chain counts one"));
        assert!(r <= 1 && c >= 3, "the record's target {r}, the chain's {c}");
        assert_eq!(f.decided.attest, Some(AttestWhy::Missing), "no attest file, the chain record floored");
        let line = floor_line(&f.key, &f.at, &f.decided).unwrap();
        let named = format!("the record's last vote is for epoch {r}, the chain counts one for epoch {c}");
        assert!(line.contains("older than the chain shows") && line.contains(&named), "{line}");
    }
    let after = signed(&net, 3);
    above_floor(&after, &at);
    assert!(voted(&after, at.epoch + 1), "votes again from the next epoch: {at:?}");
    no_fault(&net, &before, &after);
}

/// Plan test 9: node 3 restarted on its own folder, its records level with
/// the chain: nothing floored or unchecked, every key released, and it
/// votes on. Must fail: a floor at every start (every key would skip the
/// start's epoch).
#[test]
fn a_record_level_with_the_chain_is_left_alone() {
    let launch = Launch { nid: [0xd9; 32], ..Launch::at_day_start(1) };
    let mut net = Net::real(launch.clone(), 3);
    net.run_to(launch.start_ms + 3 * EPOCH_MS + 3 * SLOT_MS);
    let before = signed(&net, 3);
    let own = net.dirs[3].clone();
    let restart = net.now();
    let epoch = (restart - launch.t0_ms) / EPOCH_MS;
    let view = restart_with_floor(&mut net, own, Vec::new());
    net.run_to(restart + 3 * EPOCH_MS);
    let v = view.lock().unwrap().clone();
    assert!(v.held.is_empty() && v.unchecked.is_empty() && v.floored.is_empty(), "{v:?}");
    let after = signed(&net, 3);
    assert!(voted(&after, epoch + 1), "it votes on");
    no_fault(&net, &before, &after);
}

/// The coordinator's launch case: a new chain whose four nodes all start 3
/// epochs after T0, so every key has no record and is floored at once,
/// past epoch 1. Nothing is justified yet and each node, following with
/// its peers' statuses heard, writes the floor's source part 0: every key
/// votes again with source 0 from the epoch after the floor's, and the
/// chain justifies and finalizes. Must fail: the source part epoch - 1
/// here, which refuses every vote (the head's justified is genesis), so
/// nothing ever justifies.
#[test]
fn four_nodes_floored_at_once_after_t0_still_justify() {
    let launch = Launch { nid: [0xda; 32], ..Launch::at_day_start(3 * EPOCH_MS + 1) };
    let views: Arc<Mutex<Vec<(usize, View)>>> = Arc::default();
    let vs = views.clone();
    let wrap = move |i: usize, d: &mut Duties<Eng>| {
        let view = Arc::new(Mutex::new(FloorView::default()));
        vs.lock().unwrap().push((i, view.clone()));
        d.with_start_floor(Box::new(StartFloor::new(Box::new(EngineWitness), MARGIN_MS, view)));
    };
    let wallets = vec![vec![(3, 10)]; cut_gate_common::NODES];
    let mut net = Net::real_of(launch.clone(), &wallets, &[], &wrap);
    let mut finalized = 0;
    while net.now() < launch.start_ms + 8 * EPOCH_MS {
        net.run_to(net.now() + SLOT_MS);
        finalized = net.snapshots().iter().map(|s| s.finalized.map_or(0, |c| c.epoch)).min().unwrap_or(0);
        if finalized > 4 {
            break;
        }
    }
    let views = views.lock().unwrap().clone();
    assert_eq!(views.len(), cut_gate_common::NODES);
    for (i, v) in &views {
        let v = v.lock().unwrap().clone();
        assert!(v.held.is_empty() && v.unchecked.is_empty(), "node {i}: {v:?}");
        assert_eq!(v.floored.len(), 3, "node {i}: {v:?}");
        for f in &v.floored {
            assert!(f.at.epoch >= 3, "node {i}: floored past epoch 1: {f:?}");
            assert_eq!(f.source, 0, "node {i}: nothing justified, source part 0: {f:?}");
        }
    }
    assert!(finalized > 4, "the four finalize past the floors' epochs: finalized {finalized}");
    for i in 0..cut_gate_common::NODES {
        let at = views.iter().find(|(j, _)| *j == i).map(|(_, v)| v.lock().unwrap().floored[0].at).unwrap();
        above_floor_targets(&signed(&net, i), &at);
    }
    no_fault(&net, &[], &signed(&net, 0));
}

/// No vote at or below the floor's target and no block at or below its
/// slot; the source part is the test's to check.
fn above_floor_targets(after: &[Signed], at: &At) {
    for x in after {
        match x {
            Signed::Vote { vote, .. } => assert!(vote.target.epoch > at.epoch, "{x:?} at {at:?}"),
            Signed::Proposal { slot, .. } => assert!(*slot > at.slot, "{x:?} at {at:?}"),
            Signed::Refused { .. } => {}
        }
    }
}

/// The judge's S6, the block part: node 3 restarted with records whose
/// vote part is as it was and whose proposal part is gone, so only the
/// chain's blocks can show them older. Each key the head's chain shows
/// proposing (a block above the finalized one, or the finalized block) is
/// floored as older by its blocks alone, its line naming the slot; a key
/// with no block there is left alone. At least one of node 3's three keys
/// proposed there. Must fail: the block evidence not read, so none is
/// floored.
#[test]
fn a_record_older_only_by_its_blocks_is_floored() {
    let launch = Launch { nid: [0xdb; 32], ..Launch::at_day_start(1) };
    let mut net = Net::real(launch.clone(), 3);
    net.run_to(launch.start_ms + 3 * EPOCH_MS + 5 * SLOT_MS);
    let before = signed(&net, 3);
    let wallets = net.wallets.clone().expect("real keys");
    let dir = folder("blocks-only");
    for (i, sk) in cut_gate_common::real_keys_of(&wallets, 3).into_iter().enumerate() {
        let rec = ChainSigner::open(&net.dirs[3], sk, launch.nid).unwrap().load().unwrap().expect("a record");
        let copy = ChainSigner::open(&dir, cut_gate_common::real_keys_of(&wallets, 3).remove(i), launch.nid).unwrap();
        std::fs::write(copy.path(), ChainRecord { proposal: None, ..rec }.encode()).unwrap();
    }
    let view = restart_with_floor(&mut net, dir, Vec::new());
    net.run_to(net.now() + 2 * EPOCH_MS);
    let v = view.lock().unwrap().clone();
    assert!(v.held.is_empty() && v.unchecked.is_empty(), "{v:?}");
    assert!(!v.floored.is_empty(), "a key of node 3 proposed above the finalized block: {v:?}");
    let after = signed(&net, 3);
    for f in &v.floored {
        let Some(ChainWhy::Older { record, chain }) = f.decided.chain else { panic!("not older: {f:?}") };
        assert_eq!(record.1, None, "the record had no block");
        assert!(chain.1.is_some(), "the chain holds one: {f:?}");
        assert!(chain.0.is_none_or(|c| record.0.is_some_and(|r| c <= r)), "not older by its votes: {f:?}");
        let line = floor_line(&f.key, &f.at, &f.decided).unwrap();
        assert!(line.contains("(the record has no block, the chain holds one at slot"), "{line}");
        assert!(!line.contains("last vote is for epoch"), "{line}");
        let mine: Vec<Signed> = after.iter().filter(|x| key_of(x) == f.key).cloned().collect();
        above_floor(&mine, &f.at);
    }
    no_fault(&net, &before, &after);
}
