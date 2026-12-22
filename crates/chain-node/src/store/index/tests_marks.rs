//! The height marks and the walk down to a final height (the explorer's
//! block by height): every 1,024th final height's root, set as blocks
//! become final, by the driver, open's replay, a rebuild and a reconcile
//! alike; and the walk from a mark, which finds the block at a height or
//! nothing, never another block.

use std::cell::Cell;
use std::collections::BTreeSet;

use chain_block::frame::Beside;
use chain_state::state::Diff;

use super::*;
use crate::read::{final_at, BlockRead, Walked};
use crate::store::mem::MemStore;
use crate::store::{InvalidRecord, Known, Store, StoreError};

/// The root of the test chain's block at height `h`.
fn root_of(h: u64) -> B32 {
    let mut r = [0x5a; 32];
    r[..8].copy_from_slice(&h.to_be_bytes());
    r
}

/// The test chain's block at height `h`, with no rows.
fn at(h: u64) -> IndexBlock {
    IndexBlock {
        root: root_of(h),
        parent: root_of(h.saturating_sub(1)),
        slot: h,
        height: h,
        day: 20769,
        time_ms: 1_000 * h,
        proposer_key: [0x90; 32],
        proposer_account: [0x91; 32],
        txs: Vec::new(),
        settled: Vec::new(),
        fixes: Vec::new(),
        auth: Vec::new(),
        faults: Vec::new(),
        credits: Vec::new(),
        executed: true,
        extra: Default::default(),
    }
}

fn record(h: u64, parent: B32) -> BlockRecord {
    BlockRecord { root: root_of(h), parent, slot: h, height: h, day: 20769, beside: Beside::default() }
}

/// A store holding the test chain from the anchor to height `n`, all of it
/// final, its blocks' bytes ones that don't decode: a rebuild reads each
/// as a block with no rows.
fn store_to(n: u64) -> MemStore {
    let mut st = MemStore::new();
    st.put_block(&record(0, [0; 32]), b"anchor").unwrap();
    st.commit_finalized(&root_of(0), 0, &Diff::default()).unwrap();
    for h in 1..=n {
        st.put_block(&record(h, root_of(h - 1)), b"x").unwrap();
        st.commit_finalized(&root_of(h), h, &Diff::default()).unwrap();
    }
    st
}

/// The store's blocks, counting each read of what it knows of a root.
struct Counted<'s> {
    store: &'s MemStore,
    reads: Cell<u64>,
}

impl BlockRead for Counted<'_> {
    fn known(&self, root: &B32) -> Option<Known> {
        self.reads.set(self.reads.get() + 1);
        Store::known(self.store, root)
    }

    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        Store::block_bytes(self.store, root)
    }

    fn roots_at(&self, slot: u64) -> Vec<B32> {
        Store::roots_at(self.store, slot)
    }
}

/// Every 1,024th height is marked as its block becomes final; a walk to a
/// height starts at the lowest mark at or above it, or at the final tip
/// within reach; above the tip, a block not yet final is found among the
/// reader's own.
#[test]
fn every_1024th_final_height_is_marked_as_it_becomes_final() {
    let mut ix = Index::in_memory();
    for h in 1..=2101 {
        ix.kept(at(h)).unwrap();
    }
    assert_eq!(ix.walk_from(1), None, "nothing final yet");
    let fin: Vec<B32> = (1..=1500).map(root_of).collect();
    ix.finalized(&fin, &[]).unwrap();
    let fin: Vec<B32> = (1501..=2100).map(root_of).collect();
    ix.finalized(&fin, &[]).unwrap();
    assert_eq!(ix.walk_from(0), Some((1024, root_of(1024))), "the anchor, 1,024 steps down");
    assert_eq!(ix.walk_from(1), Some((1024, root_of(1024))));
    assert_eq!(ix.walk_from(1024), Some((1024, root_of(1024))));
    assert_eq!(ix.walk_from(1025), Some((2048, root_of(2048))));
    assert_eq!(ix.walk_from(2049), Some((2100, root_of(2100))), "the final tip, no mark above");
    assert_eq!(ix.walk_from(2101), None, "above the final tip");
    let chain: BTreeSet<B32> = [root_of(2101)].into_iter().collect();
    assert_eq!(ix.pending_at(2101, &chain), Some(root_of(2101)));
    assert_eq!(ix.pending_at(2101, &BTreeSet::new()), None, "not on the reader's chain");
    assert_eq!(ix.pending_at(2100, &chain), None, "final, not pending");
}

/// Open replays final.log through the same finalization, so an index
/// written before the marks existed has them after its next start.
#[test]
fn open_fills_the_marks_from_final_log() {
    let dir = std::env::temp_dir().join(format!("chain-node-index-marks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    {
        let (mut ix, _) = Index::open(&dir).unwrap();
        for h in 1..=2100 {
            ix.kept(at(h)).unwrap();
        }
        let fin: Vec<B32> = (1..=2100).map(root_of).collect();
        ix.finalized(&fin, &[]).unwrap();
    }
    let (ix, _) = Index::open(&dir).unwrap();
    assert_eq!(ix.walk_from(1000), Some((1024, root_of(1024))));
    assert_eq!(ix.walk_from(2000), Some((2048, root_of(2048))));
    assert_eq!(ix.walk_from(2049), Some((2100, root_of(2100))));
    drop(ix);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A rebuild finalizes in batches of 4,096; its marks are set across them.
/// A reconcile, which finalizes what the index lacks, sets them too.
#[test]
fn a_rebuild_and_a_reconcile_fill_the_marks() {
    let st = store_to(5000);
    let s = chain_block::testing::sched(vec![]);
    let (ix, done) = rebuild::rebuild(&st, &s, None, None, 1).unwrap();
    assert_eq!(done.left_out.len(), 5000, "bytes that don't decode, each kept with no rows");
    for m in [1024, 2048, 3072, 4096] {
        assert_eq!(ix.walk_from(m - 1), Some((m, root_of(m))), "mark {m}");
    }
    assert_eq!(ix.walk_from(4097), Some((5000, root_of(5000))));
    let mut fresh = Index::in_memory();
    rebuild::reconcile(&mut fresh, &st, &s).unwrap();
    assert_eq!(fresh.walk_from(3000), Some((3072, root_of(3072))));
}

/// The walk from a mark finds each height's block, the anchor's too, with
/// the block above it on the way, in at most 1,024 steps, each a read of
/// the store's memory.
#[test]
fn the_walk_finds_each_final_height_from_its_mark() {
    let st = store_to(3000);
    let s = chain_block::testing::sched(vec![]);
    let (ix, _) = rebuild::rebuild(&st, &s, None, None, 1).unwrap();
    let blocks = Counted { store: &st, reads: Cell::new(0) };
    for h in [0, 1, 1023, 1024, 1025, 2047, 2048, 2049, 2999, 3000] {
        blocks.reads.set(0);
        let from = ix.walk_from(h).unwrap();
        let Walked { block, child } = final_at(&blocks, from, h).unwrap();
        assert_eq!((block.height, block.root), (h, root_of(h)), "height {h}");
        assert_eq!(child, (from.0 > h).then(|| root_of(h + 1)), "height {h}'s child");
        assert!(blocks.reads.get() <= MARK_EVERY + 1, "height {h}: {} reads", blocks.reads.get());
    }
}

/// A search's range reads: the txIds, block roots and accounts the index
/// holds between two bounds, at most a page of them; an account with rows
/// of any kind is known.
#[test]
fn a_search_reads_ranges_of_the_maps() {
    let mut ix = Index::in_memory();
    let tx = |n: u8, from: u8, to: u8| IndexTx {
        position: 0,
        tx_id: [n; 32],
        op_type: chain_tx::ops::code::BALANCE_TRANSFER,
        principal: [0; 32],
        key_id: [from; 32],
        nonce_lane: 0,
        nonce: 0,
        max_fee: 1,
        transfer: Some(TransferBody { asset_id: [0xa5; 32], amount: 1, recipient_kind: 2, recipient: [to; 32] }),
        result: None,
    };
    for (h, n) in [(1u64, 0x50u8), (2, 0x51), (3, 0x60)] {
        let mut b = at(h);
        b.txs = vec![tx(n, n + 1, n + 2)];
        b.proposer_account = [n + 3; 32];
        ix.kept(b).unwrap();
    }
    ix.finalized(&[root_of(1), root_of(2), root_of(3)], &[]).unwrap();
    let (lo, hi) = ([0x50; 32], [0x5f; 32]);
    assert_eq!(ix.tx_ids_in(&lo, &hi, 10), vec![[0x50; 32], [0x51; 32]]);
    assert_eq!(ix.tx_ids_in(&lo, &hi, 1), vec![[0x50; 32]], "at most a page");
    let accounts = ix.accounts_in(&lo, &hi, 10);
    assert_eq!(accounts, [0x51, 0x52, 0x53, 0x54].map(|n| [n; 32]).to_vec(), "senders, recipients, proposers");
    assert_eq!(ix.accounts_in(&lo, &hi, 2).len(), 2);
    assert!(ix.knows_account(&[0x63; 32]) && !ix.knows_account(&[0x64; 32]), "a proposer; nobody");
    let roots = ix.roots_in(&root_of(1), &root_of(3), 10);
    assert_eq!(roots, vec![root_of(1), root_of(2), root_of(3)], "final blocks with rows");
    // Bounds the wrong way round read nothing, and never panic.
    assert!(ix.tx_ids_in(&hi, &lo, 10).is_empty() && ix.accounts_in(&hi, &lo, 10).is_empty());
    assert!(ix.roots_in(&root_of(3), &root_of(1), 10).is_empty());
    assert_eq!(ix.tx_ids_in(&lo, &lo, 10), vec![[0x50; 32]], "one key, both bounds it");
}

/// The disk store answers the walk as the memory store does, down to the
/// anchor at height 0, which the engine keeps as a block like any other,
/// after a reopen too.
#[test]
fn the_walk_reaches_the_anchor_on_the_disk_store() {
    let dir = std::env::temp_dir().join(format!("chain-node-marks-disk-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    {
        let mut st = crate::store::disk::DiskStore::open(&dir).unwrap();
        st.put_block(&record(0, [0; 32]), b"anchor").unwrap();
        for h in 1..=10 {
            st.put_block(&record(h, root_of(h - 1)), b"x").unwrap();
        }
        let w = final_at(&st, (10, root_of(10)), 0).expect("the anchor");
        assert_eq!((w.block.height, w.block.root, w.child), (0, root_of(0), Some(root_of(1))));
    }
    let st = crate::store::disk::DiskStore::open(&dir).unwrap();
    assert_eq!(final_at(&st, (10, root_of(10)), 0).map(|w| w.block.root), Some(root_of(0)), "after a reopen");
    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The node lane's condition: the walk returns nothing, never a wrong
/// block, when a parent is missing, a block on the way is invalid or not
/// at its height, or the start is out of reach.
#[test]
fn the_walk_returns_nothing_when_a_parent_is_missing() {
    let mut st = MemStore::new();
    for h in 0..=2048 {
        match h {
            1500 => {}
            1700 => st.put_block(&BlockRecord { height: 1699, ..record(h, root_of(h - 1)) }, b"x").unwrap(),
            _ => st.put_block(&record(h, root_of(h.saturating_sub(1))), b"x").unwrap(),
        }
    }
    let top = (2048, root_of(2048));
    assert_eq!(final_at(&st, top, 1800).map(|w| w.block.root), Some(root_of(1800)), "above the damage");
    assert_eq!(final_at(&st, top, 1600), None, "a block on the way at another height");
    let below_gap = (1600, root_of(1600));
    assert_eq!(final_at(&st, below_gap, 1501).map(|w| w.block.root), Some(root_of(1501)));
    assert_eq!(final_at(&st, below_gap, 1499), None, "its parent missing");
    assert_eq!(final_at(&st, top, 1000), None, "more than 1,024 steps");
    assert_eq!(final_at(&st, (1000, root_of(1000)), 1001), None, "above the start");
    assert_eq!(final_at(&st, (2049, root_of(2049)), 2049), None, "a start the store doesn't hold");
    let mut forked = store_to(10);
    let invalid = InvalidRecord { root: [0xee; 32], parent: root_of(8), slot: 9, day: 20769, reject: None };
    forked.put_invalid(&invalid).unwrap();
    assert_eq!(final_at(&forked, (9, [0xee; 32]), 8), None, "an invalid start");
}
