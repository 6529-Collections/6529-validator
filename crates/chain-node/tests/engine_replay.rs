//! Upgrade with a finalized prefix and an unfinalized tail on disk. A fresh
//! producer on the new schedule supplies the replacement blocks out of order.
//! Reopen the node on both sides of finalization and compare every state entry.
//!
//! The fixture network runs the preview on its short clock. The blocks have
//! empty user sections to isolate slot processing, import and durable replay.
#![cfg(feature = "test-chain")]

use chain_block::testing::{genesis, logs_clock, rules, sched, Body, Chain, Keyed, NID, SLOT_MS, T0};
use chain_node::{
    engine::{daily::GivenDays, import::Copy, Engine, Gossip, NotValid, Out, Wait},
    sm::forkchoice::NewBlock,
    store::{disk::DiskStore, Store},
};
use chain_state::State;
use chain_tx::{
    hash::B32,
    ids::NETWORK_ID_CHAIN_1,
    rules::Rules,
    schedule::{Entry, Schedule},
};
use std::{collections::VecDeque, fs, path::Path, sync::Arc};

type Node = Engine<DiskStore, u8>;

fn upgrade() -> Schedule {
    assert_ne!(NID, NETWORK_ID_CHAIN_1);
    let marker = Entry::new(1, Rules { system_work_bps: 1700, ..rules() }.params(), 4, T0 + 4 * SLOT_MS);
    let s = sched(vec![marker]).map_rule_sets(|r| {
        if r.system_work_bps == 1700 {
            logs_clock(Rules::rule19_devnet(NID))
        } else {
            r.clone()
        }
    });
    assert_eq!(s.rules_at(3).unwrap().version, 1);
    let active = s.rules_at(4).unwrap();
    assert_eq!(active.version, 19);
    assert!(!active.joint_19());
    s
}

struct Step {
    slot: u64,
    root: B32,
    bytes: Vec<u8>,
    state: State,
}

fn build(c: &mut Chain, slot: u64, version: u32) -> Step {
    let block = c.build(slot, Body::default());
    assert_eq!(block.block.header.rule_version, version);
    assert_eq!(block.block.header.parent_root, c.root);
    let applied = c.apply(&block);
    assert_eq!(c.root, block.root());
    assert_eq!(applied.commitment.hash(), block.block.header.state_commitment);
    Step { slot, root: c.root, bytes: block.block.encode(), state: c.state.copy_full() }
}

fn compare(actual: &State, wanted: &State) {
    assert_eq!(actual.roots(), wanted.roots());
    assert_eq!(actual.entries().unwrap(), wanted.entries().unwrap());
}

fn open(dir: &Path, s: &Schedule, base: B32, tail: &[NewBlock]) -> Node {
    let store = DiskStore::open(dir).unwrap();
    let (node, opened) =
        Node::open(store, &genesis(s), s.clone(), Arc::new(Keyed), Arc::new(GivenDays::default()), 0).unwrap();
    assert!(opened.left.is_empty(), "{:?}", opened.left);
    assert!(opened.refused.is_empty());
    assert_eq!(opened.blocks[0].root, base);
    assert_eq!(&opened.blocks[1..], tail);
    assert_eq!(node.tree().head(), base);
    assert_eq!(node.tree().len(), tail.len());
    assert!(node.pool().is_empty());
    node
}

fn check_base(node: &Node, b: &Step) {
    assert_eq!(node.store().finalized().unwrap().root, b.root);
    assert_eq!(node.tree().base().root, b.root);
    compare(node.store().finalized_state(), &b.state);
    compare(&node.tree().base().state, &b.state);
}

fn check_head(node: &mut Node, b: &Step) {
    node.set_head(&b.root).unwrap();
    assert_eq!(node.tree().head(), b.root);
    assert_eq!(node.store().block_bytes(&b.root).unwrap().as_deref(), Some(b.bytes.as_slice()));
    compare(node.tree().head_state(), &b.state);
}

fn deliver(node: &mut Node, b: &Step, now: u64, answer: Gossip) -> Vec<Out<u8>> {
    let mut replies = Vec::new();
    let copy = Copy { bytes: b.bytes.clone(), from: 1, received_ms: 1000 + b.slot };
    let events = node.receive(copy, now, &mut |g| replies.push(g)).unwrap();
    assert_eq!(replies, [answer]);
    events
}

fn accept(node: &mut Node, b: &Step, now: u64, expected: &[B32]) -> Vec<NewBlock> {
    let mut queue = VecDeque::from(deliver(node, b, now, Gossip::Accept));
    let mut facts = Vec::new();
    let mut kept = Vec::new();
    while let Some(event) = queue.pop_front() {
        match event {
            Out::Checked { root, block } => {
                assert_eq!(root, block.root);
                assert_eq!(block.arrival_ms, 1000 + block.slot);
                // On reopening the store the original arrival time is absent.
                facts.push(NewBlock { arrival_ms: 0, ..*block });
                queue.extend(node.keep(&root, now).unwrap());
            }
            Out::Kept { root } => kept.push(root),
            other => panic!("unexpected import event {other:?}"),
        }
    }
    assert_eq!(kept.as_slice(), expected);
    assert_eq!(facts.iter().map(|b| b.root).collect::<Vec<_>>().as_slice(), expected);
    assert!(node.pool().is_empty());
    facts
}

fn rehearse(gap: u64) {
    let active = upgrade();
    let old = sched(vec![]);
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(root).unwrap();
    let dir = root.join(format!("upgrade-{}-{gap}", std::process::id()));
    fs::create_dir(&dir).unwrap();

    let mut previous = Chain::new(old.clone());
    let mut node = open(&dir, &old, previous.root, &[]);
    let base = build(&mut previous, 3, 1);
    let stale_parent = build(&mut previous, 4 + gap, 1);
    let stale_child = build(&mut previous, 5 + gap, 1);
    let mut old_facts = Vec::new();
    for b in [&base, &stale_parent, &stale_child] {
        let facts = accept(&mut node, b, b.slot, &[b.root]);
        check_head(&mut node, b);
        if b.slot > base.slot {
            old_facts.extend(facts);
        }
    }
    assert_eq!(node.finalize(&base.root).unwrap().finalized, [base.root]);
    check_base(&node, &base);
    drop(node);

    // A cold restart with the original schedule must still retrieve this tail.
    let mut node = open(&dir, &old, base.root, &old_facts);
    check_head(&mut node, &stale_child);
    drop(node);

    let mut node = open(&dir, &active, base.root, &[]);
    check_base(&node, &base);
    for b in [&stale_parent, &stale_child] {
        assert!(node.lineage().not_in_force(&b.root));
        assert_eq!(node.not_valid(&b.root), Some(NotValid::Header));
        assert!(!node.tree().holds(&b.root));
        assert_eq!(node.store().block_bytes(&b.root).unwrap().as_deref(), Some(b.bytes.as_slice()));
    }
    let mut fresh = Chain::new(active.clone());
    let prefix = build(&mut fresh, 3, 1);
    assert_eq!(prefix.bytes, base.bytes);
    compare(&prefix.state, &base.state);
    let parent = build(&mut fresh, 4 + gap, 19);
    let child = build(&mut fresh, 5 + gap, 19);
    assert_ne!(parent.root, stale_parent.root);
    assert_ne!(child.root, stale_child.root);

    let pending = deliver(&mut node, &child, child.slot, Gossip::Ignore);
    assert_eq!(
        pending,
        vec![
            Out::Waiting { root: child.root, wait: Wait::Parent(parent.root) },
            Out::Fetch { root: parent.root, from: 1 },
        ]
    );
    assert!(node.pool().holds(&child.root));
    assert!(node.store().known(&child.root).is_none());
    compare(node.tree().head_state(), &base.state);
    let facts = accept(&mut node, &parent, child.slot, &[parent.root, child.root]);
    check_head(&mut node, &child);
    check_base(&node, &base);
    drop(node);

    // First replay both restored blocks, then only the child, then neither.
    let mut node = open(&dir, &active, base.root, &facts);
    check_base(&node, &base);
    check_head(&mut node, &parent);
    check_head(&mut node, &child);
    assert_eq!(node.finalize(&parent.root).unwrap().finalized, [parent.root]);
    check_base(&node, &parent);
    drop(node);

    let mut node = open(&dir, &active, parent.root, &facts[1..]);
    check_base(&node, &parent);
    check_head(&mut node, &child);
    assert_eq!(node.finalize(&child.root).unwrap().finalized, [child.root]);
    drop(node);

    let node = open(&dir, &active, child.root, &[]);
    check_base(&node, &child);
    compare(node.tree().head_state(), &fresh.state);
    drop(node);
    assert_eq!(dir.canonicalize().unwrap().parent(), Some(root.canonicalize().unwrap().as_path()));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cold_upgrade_replaces_the_old_tail_at_activation() {
    rehearse(0)
}

#[test]
fn cold_upgrade_replaces_the_old_tail_after_a_missed_slot() {
    rehearse(1)
}

// The funded clock also carries signed user sections across the upgrade.
#[path = "../../chain-block/tests/common/market_clock.rs"]
mod market_clock;
#[path = "driver_common/mandate.rs"]
mod mandate;
#[path = "driver_common/market_reopen.rs"]
mod market_reopen;
