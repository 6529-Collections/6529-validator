//! What the disk store keeps in memory for each block it holds. For the
//! chain's life: its info (root, parent, slot, height, day), where its
//! record sits, and its place by slot, so `known` and the reads by slot and
//! day can't fail. While the block is at or above the finalized height: its
//! Beside too, the list frontiers the next block's StateCommitment reads. The figures here are the ones the store's doc gives.
//!
//! This test's allocator counts, per thread, the bytes live on the heap;
//! the store's growth over a run of blocks, divided by their number, is its
//! cost a block.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use chain_block::frame::Beside;
use chain_node::store::disk::DiskStore;
use chain_node::store::{BlockRecord, Store};
use chain_state::state::Diff;
use chain_tx::hash::{keccak256, ListAcc};

struct Counting;

thread_local! {
    static LIVE: Cell<i64> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.with(|c| c.set(c.get() + l.size() as i64));
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.with(|c| c.set(c.get() - l.size() as i64));
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        LIVE.with(|c| c.set(c.get() + new as i64 - l.size() as i64));
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn live() -> i64 {
    LIVE.with(Cell::get)
}

/// A list frontier of `n` leaves: one peak for each set bit of `n`.
fn frontier(class: &'static str, n: u64) -> ListAcc {
    ListAcc::from_frontier(class, n, vec![[7; 32]; n.count_ones() as usize]).expect("a frontier")
}

/// The root of block `i` of the run: a hash, as a block's root is, so the
/// maps by root fill as a chain's do.
fn root(i: u64) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}

/// Block `i` of a chain from the anchor, its frontiers as a year's chain
/// gives them: a transaction history of about a million blocks and a year
/// of TDH days.
fn record(i: u64) -> BlockRecord {
    let classes = Beside::new();
    BlockRecord {
        root: root(i),
        parent: if i == 0 { [0; 32] } else { root(i - 1) },
        slot: i,
        height: i,
        day: 20_000 + (i / 2_880) as u32,
        beside: Beside {
            history: frontier(classes.history.root_class(), 1_000_000 + i),
            tdh_export: frontier(classes.tdh_export.root_class(), 365),
            tdh_export_hash: [2; 32],
            eth_items: classes.eth_items.clone(),
            outbox: classes.outbox.clone(),
        },
    }
}

/// The measured cost a block held for the chain's life, rounded up to the
/// next 16 bytes.
const FOR_LIFE: i64 = 240;
/// And of a block at or above the finalized height, its Beside included:
/// from rule version 18's code on, four list frontiers, `ethItemAcc` empty
/// until the chain commits an Ethereum head and the outbox's list until it
/// writes an entry (1,240 measured).
const ABOVE_FINALITY: i64 = 1_248;

#[test]
fn a_block_costs_its_info_for_life_and_its_beside_until_finalized() {
    let d = std::env::temp_dir().join(format!("chain-node-memory-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let mut s = DiskStore::open(&d).unwrap();
    let bytes = vec![0u8; 100];
    // The anchor, its commit, and the maps' first nodes are made once.
    s.put_block(&record(0), &bytes).unwrap();
    s.commit_finalized(&root(0), 0, &Diff::new()).unwrap();
    let n = 400;
    let records: Vec<BlockRecord> = (1..=n).map(record).collect();
    let before = live();
    for r in &records {
        s.put_block(r, &bytes).unwrap();
    }
    let above = (live() - before) / n as i64;
    for r in &records {
        s.commit_finalized(&r.root, r.height, &Diff::new()).unwrap();
    }
    // The run's last block is the finalized one and keeps its Beside: the
    // growth is the other blocks' life cost and that one Beside.
    let life = (live() - before) / n as i64;
    drop(records);
    eprintln!("the disk store holds {life} bytes a block for life, {above} at or above the finalized height");
    assert!(life <= FOR_LIFE && life > FOR_LIFE - 64, "{life} bytes a block for life; the doc gives {FOR_LIFE}");
    assert!(
        above <= ABOVE_FINALITY && above > ABOVE_FINALITY - 128,
        "{above} bytes a block above finality; the doc gives {ABOVE_FINALITY}"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}
