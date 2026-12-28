//! Reopen the storage lifecycle on both sides of finalization. Deliver
//! selected paid children before their parents, entirely inside the engine.
//! The test chooses the finalization points on this synthetic chain.
#![cfg(feature = "test-chain")]

#[path = "../../chain-block/tests/common/priced.rs"]
mod priced;
use chain_block::testing::{Chain, Keyed};
use chain_node::{
    engine::{daily::GivenDays, import::Copy, Dropped, Engine, Gossip, Out, Wait},
    sm::forkchoice::NewBlock,
    store::{disk::DiskStore, Store},
};
use chain_state::State;
use chain_tx::{
    hash::{hex, B32},
    schedule::Schedule,
};
use priced::PER_DAY as D;
use std::{
    collections::VecDeque,
    fs,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

type Node = Engine<DiskStore, u8>;
struct Frame {
    root: B32,
    slot: u64,
    bytes: Vec<u8>,
}
fn open(dir: &Path, clock: &Schedule, base: B32, tail: &[NewBlock]) -> Node {
    let store = DiskStore::open(dir).unwrap();
    let (node, seen) =
        Node::open(store, &priced::anchor(clock), clock.clone(), Arc::new(Keyed), Arc::new(GivenDays::default()), 0)
            .unwrap();
    assert!(seen.refused.is_empty());
    assert!(seen.left.is_empty());
    assert_eq!(seen.blocks[0].root, base);
    assert_eq!(&seen.blocks[1..], tail);
    assert_eq!((node.tree().head(), node.tree().len()), (base, tail.len()));
    assert!(node.pool().is_empty());
    node
}
fn same(observed: &State, c: &Chain) {
    assert_eq!(observed.roots(), c.state.roots());
    assert_eq!(observed.entries().unwrap(), c.state.entries().unwrap());
}
fn head(node: &mut Node, c: &Chain, bytes: &[u8]) {
    node.set_head(&c.root).unwrap();
    assert_eq!(node.tree().head(), c.root);
    same(node.tree().head_state(), c);
    assert_eq!(node.store().block_bytes(&c.root).unwrap().as_deref(), Some(bytes));
}
fn receive(node: &mut Node, b: &Frame, slot: u64, answer: Gossip) -> Vec<Out<u8>> {
    let mut replies = vec![];
    let copy = Copy { bytes: b.bytes.clone(), from: 1, received_ms: 1000 + b.slot };
    let events = node.receive(copy, slot, &mut |g| replies.push(g)).unwrap();
    assert_eq!(replies, [answer]);
    events
}
fn accept(node: &mut Node, child: &Frame, parent: Option<Frame>) -> Vec<NewBlock> {
    let mut roots = vec![];
    let first = if let Some(p) = parent.as_ref() {
        let prior = node.tree().head_state().roots();
        let waiting = receive(node, child, child.slot, Gossip::Ignore);
        assert_eq!(
            waiting,
            vec![Out::Waiting { root: child.root, wait: Wait::Parent(p.root) }, Out::Fetch { root: p.root, from: 1 }]
        );
        assert!(node.pool().holds(&child.root));
        assert!(node.store().known(&child.root).is_none());
        assert_eq!(
            receive(node, child, child.slot, Gossip::Ignore),
            [Out::Dropped { root: child.root, why: Dropped::Duplicate }]
        );
        assert_eq!(node.tree().head_state().roots(), prior);
        roots.push(p.root);
        p
    } else {
        child
    };
    roots.push(child.root);
    let mut pending = VecDeque::from(receive(node, first, child.slot, Gossip::Accept));
    let mut imports = Vec::new();
    let mut kept = Vec::new();
    while let Some(event) = pending.pop_front() {
        match event {
            Out::Checked { root, block } => {
                assert_eq!(root, block.root);
                assert_eq!(block.arrival_ms, 1000 + block.slot);
                imports.push(NewBlock { arrival_ms: 0, ..*block });
                pending.extend(node.keep(&root, child.slot).unwrap());
            }
            Out::Kept { root } => kept.push(root),
            other => panic!("unexpected storage import {other:?}"),
        }
    }
    assert_eq!(kept, roots);
    assert_eq!(imports.iter().map(|b| b.root).collect::<Vec<_>>(), roots);
    assert!(node.pool().is_empty());
    if let Some(p) = parent {
        assert_eq!(node.store().block_bytes(&p.root).unwrap().as_deref(), Some(p.bytes.as_slice()));
    }
    imports
}

#[test]
fn cold_import_preserves_payments_draws_and_one_refund() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "storage-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    fs::create_dir_all(dir.parent().unwrap()).unwrap();
    fs::create_dir(&dir).unwrap();
    let schedule = priced::calendar();
    let cut = schedule.entries().last().unwrap().activation_slot;
    let old = Schedule::action_clock(schedule.entries()[..schedule.entries().len() - 1].to_vec());
    assert!(old.check().is_empty());
    let mut base = priced::anchor(&old).root;
    assert_eq!(priced::anchor(&schedule).root, base);
    let mut node = Some(open(&dir, &old, base, &[]));
    let (mut tail, mut pending) = (Vec::new(), None);
    // The successful join, revision, new proof and payout each arrive after a child.
    let out_of_order = [7, D + 2, 2 * D + 3, 3 * D + 1];
    let volatile = [1, 5, 8, D + 3, 2 * D + 4, 2 * D + 6, 3 * D + 2, 38 * D, 42 * D];
    let durable = [3, 9, D + 4, 2 * D + 7, 3 * D + 4, 39 * D, 42 * D + 1];
    let (mut count, mut missed, mut hot, mut cold) = (0, 0, 0, 0);
    priced::run(|c, raw| {
        count += 1;
        let b = Frame { slot: c.slot, root: c.root, bytes: raw.to_vec() };
        let at = c.slot.checked_sub(cut);
        if at.is_some_and(|n| out_of_order.contains(&n)) {
            assert!(pending.replace(b).is_none());
            missed += 1;
            return;
        }
        let mut n = node.take().unwrap();
        tail.extend(accept(&mut n, &b, pending.take()));
        head(&mut n, c, raw);
        if at.is_some_and(|k| volatile.contains(&k)) {
            drop(n);
            n = open(&dir, &schedule, base, &tail);
            head(&mut n, c, raw);
            // The node accepts identical bytes for gossip and drops the duplicate locally.
            assert_eq!(
                receive(&mut n, &b, c.slot, Gossip::Accept),
                [Out::Dropped { root: b.root, why: Dropped::Duplicate }]
            );
            same(n.tree().head_state(), c);
            hot += 1;
        }
        let restart = c.slot == cut - 1 || at.is_some_and(|k| durable.contains(&k));
        if tail.len() >= 48 || restart {
            let roots = tail.drain(..).map(|f| f.root).collect::<Vec<_>>();
            assert_eq!(n.finalize(&c.root).unwrap().finalized, roots);
            base = c.root;
            if restart {
                drop(n);
                n = open(&dir, &schedule, base, &[]);
                head(&mut n, c, raw);
                cold += 1;
            }
            assert_eq!(n.store().finalized().unwrap().root, base);
            same(n.store().finalized_state(), c);
            same(&n.tree().base().state, c);
        }
        node = Some(n);
    });
    assert!(tail.is_empty() && pending.is_none());
    assert_eq!((missed, hot, cold), (out_of_order.len(), volatile.len(), durable.len() + 1));
    println!("PRICED_NODE|{count}|{missed}|{hot}|{cold}|{}", hex(&base));
}
