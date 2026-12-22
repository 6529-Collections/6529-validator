//! The heap's peak while the disk store opens a folder, against what it
//! holds once open: open streams the index, holding each entry as it is
//! decoded, and each unsealed day's segment a record at a time, so its
//! peak a block stays near what it keeps a block, whatever the chain's age
//! and however many days a finality stall leaves unsealed.
//!
//! The folder holds a chain of days of 100 blocks each, every day but the
//! last sealed and every block but the last day's finalized, the frontiers
//! as a year's chain gives them.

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
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

fn grow(n: i64) {
    LIVE.with(|c| {
        let v = c.get() + n;
        c.set(v);
        PEAK.with(|p| p.set(p.get().max(v)));
    });
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        grow(l.size() as i64);
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        grow(-(l.size() as i64));
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        grow(new as i64 - l.size() as i64);
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn frontier(class: &'static str, n: u64) -> ListAcc {
    ListAcc::from_frontier(class, n, vec![[7; 32]; n.count_ones() as usize]).expect("a frontier")
}

fn root(i: u64) -> [u8; 32] {
    keccak256(&i.to_be_bytes())
}

const DAY: u64 = 100;

fn record(i: u64) -> BlockRecord {
    let classes = Beside::new();
    BlockRecord {
        root: root(i),
        parent: if i == 0 { [0; 32] } else { root(i - 1) },
        slot: i,
        height: i,
        day: 20_000 + (i / DAY) as u32,
        beside: Beside {
            history: frontier(classes.history.root_class(), 1_000_000 + i),
            tdh_export: frontier(classes.tdh_export.root_class(), 365),
            tdh_export_hash: [2; 32],
            eth_items: classes.eth_items.clone(),
            outbox: classes.outbox.clone(),
        },
    }
}

/// The bound on open's peak a block: what the store holds a block for
/// life, about 240 bytes, with room for the maps' growth while they fill.
const PEAK_A_BLOCK: i64 = 512;

#[test]
fn opening_peaks_near_what_the_store_keeps() {
    const N: u64 = 2_000;
    let d = std::env::temp_dir().join(format!("chain-node-open-peak-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    {
        let mut s = DiskStore::open(&d).unwrap();
        let bytes = vec![0u8; 100];
        for i in 0..N {
            s.put_block(&record(i), &bytes).unwrap();
        }
        let last_day = N / DAY - 1;
        for i in 0..last_day * DAY {
            s.commit_finalized(&root(i), i, &Diff::new()).unwrap();
        }
        for day in 0..last_day {
            s.seal(20_000 + day as u32).unwrap();
        }
    }
    let before = LIVE.with(Cell::get);
    PEAK.with(|p| p.set(before));
    let s = DiskStore::open(&d).unwrap();
    let peak = (PEAK.with(Cell::get) - before) / N as i64;
    let held = (LIVE.with(Cell::get) - before) / N as i64;
    eprintln!("open peaks at {peak} bytes a block and holds {held} after");
    assert!(s.opened().damaged_days.is_empty() && !s.opened().index_rebuilt);
    assert!(peak <= PEAK_A_BLOCK, "open peaks at {peak} bytes a block; the bound is {PEAK_A_BLOCK}");
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_stalls_unsealed_days_are_read_one_record_at_a_time() {
    // A finality stall of five days: day 0 finalized and sealed, days 1 to
    // 5 unsealed, each 100 blocks of 8 KiB. Open keeps the Beside of every
    // block above the finalized one, and beyond that reads each segment a
    // record at a time: its peak passes what it holds by less than a
    // quarter of one day's segment, however many days the stall leaves.
    const DAYS: u64 = 6;
    let d = std::env::temp_dir().join(format!("chain-node-open-stall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    {
        let mut s = DiskStore::open(&d).unwrap();
        let bytes = vec![0u8; 8_192];
        for i in 0..DAY * DAYS {
            s.put_block(&record(i), &bytes).unwrap();
        }
        for i in 0..DAY {
            s.commit_finalized(&root(i), i, &Diff::new()).unwrap();
        }
        s.seal(20_000).unwrap();
    }
    let day_bytes = std::fs::metadata(d.join("blocks/20001.seg")).unwrap().len() as i64;
    let before = LIVE.with(Cell::get);
    PEAK.with(|p| p.set(before));
    let s = DiskStore::open(&d).unwrap();
    let (peak, held) = (PEAK.with(Cell::get) - before, LIVE.with(Cell::get) - before);
    eprintln!(
        "a stall of {} days of {day_bytes} bytes: open peaks {} bytes above the {held} it holds",
        DAYS - 1,
        peak - held
    );
    assert!(s.known(&root(DAY * DAYS - 1)).is_some());
    assert!(peak - held < day_bytes / 4, "open peaks {} bytes above what it holds; a day is {day_bytes}", peak - held);
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}
