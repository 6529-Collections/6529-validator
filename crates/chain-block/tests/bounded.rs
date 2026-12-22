//! The copy check's work stays bounded by its input's size: no count or
//! length a peer writes makes the decoder allocate or loop past what the
//! bytes themselves hold. Measured here by the bytes and allocations the
//! copy check asks for, counted per thread by this test's allocator, on the
//! vectors' blocks, on bytes built to carry the largest counts and lengths,
//! and on edited blocks.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use chain_block::codec::{Block, BlockBody};
use chain_block::copy;
use chain_tx::rules::Rules;
use common::{bytes, nid, s2};

struct Counting;

thread_local! {
    static BYTES: Cell<usize> = const { Cell::new(0) };
    static ALLOCS: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        BYTES.with(|b| b.set(b.get() + l.size()));
        ALLOCS.with(|a| a.set(a.get() + 1));
        unsafe { System.alloc(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        BYTES.with(|b| b.set(b.get() + new));
        ALLOCS.with(|a| a.set(a.get() + 1));
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The bytes and allocations `f` asks for on this thread.
fn measure(f: impl FnOnce()) -> (usize, usize) {
    let (b0, a0) = (BYTES.with(Cell::get), ALLOCS.with(Cell::get));
    f();
    (BYTES.with(Cell::get) - b0, ALLOCS.with(Cell::get) - a0)
}

/// The bound every input must keep: allocated bytes at most 128 for each
/// input byte, and allocations at most one for each input byte, each with
/// a fixed allowance of 64 KiB and 256 allocations for the fixed work.
/// Short items cost the most for their size: each has its leaf hashed
/// through a 256-byte word buffer, about 100 bytes for each input byte.
fn within(raw: &[u8], what: &str) {
    let (n, rules) = (nid(), Rules::v1(nid()));
    let (bytes, allocs) = measure(|| {
        let _ = Block::decode(raw);
        let _ = BlockBody::decode(raw);
        let _ = copy::match_bytes(raw, &n, &rules, &common::KeysBls);
    });
    let len = raw.len();
    assert!(bytes <= 128 * len + 65_536, "{what}: {bytes} bytes allocated for {len} input bytes");
    assert!(allocs <= len + 256, "{what}: {allocs} allocations for {len} input bytes");
}

fn warm_up() {
    // The schema registry is built once, on first use: not the input's work.
    let _ =
        copy::match_bytes(&bytes(&s2()["block1"]["block"]), &nid(), &Rules::with_later_ops(nid()), &common::KeysBls);
}

#[test]
fn the_vectors_blocks() {
    warm_up();
    for b in ["block1", "block2", "block3"] {
        within(&bytes(&s2()[b]["block"]), b);
    }
    for c in s2()["judged"].as_array().unwrap() {
        within(&bytes(&c["block"]), c["name"].as_str().unwrap());
    }
}

/// A Block of block 2's header, then `body`.
fn with_body(body: &[u8]) -> Vec<u8> {
    let b2 = Block::decode(&bytes(&s2()["block2"]["block"])).unwrap();
    let mut out = vec![0x41, 0x03, 0, 1];
    out.extend_from_slice(&b2.header.encode());
    out.extend_from_slice(body);
    out
}

#[test]
fn the_largest_counts_and_lengths() {
    // Counts and lengths of 2^32 - 1 with few bytes behind them: the
    // decoder runs out of input, having allocated by the input alone.
    warm_up();
    let body = |rest: &[u8]| [&[0x41, 0x02, 0, 1][..], rest].concat();
    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    // sectionCount at its largest, then 1,000 sections of no item.
    let mut many_sections = body(&[0xff; 4]);
    for _ in 0..1_000 {
        many_sections.extend_from_slice(&[0, 3, 0, 0, 0, 0]);
    }
    cases.push(("sectionCount 2^32 - 1", many_sections));
    // itemCount at its largest, then 1,000 empty items.
    let mut many_items = body(&[0, 0, 0, 1, 0, 3, 0xff, 0xff, 0xff, 0xff]);
    many_items.extend_from_slice(&[0; 4_000]);
    cases.push(("itemCount 2^32 - 1", many_items));
    // An item's length at its largest, with 100 bytes behind it.
    let mut long_item = body(&[0, 0, 0, 1, 0, 6, 0, 0, 0, 1, 0xff, 0xff, 0xff, 0xff]);
    long_item.extend_from_slice(&[0; 100]);
    cases.push(("an item length of 2^32 - 1", long_item));
    // A TXS item whose own counts are at their largest.
    let mut tx = vec![0x40, 0x01, 0, 1];
    tx.extend_from_slice(&[0xff; 600]);
    let txs = [&[0, 0, 0, 1, 0, 6, 0, 0, 0, 1][..], &(tx.len() as u32).to_be_bytes(), &tx].concat();
    cases.push(("a TXS item of 0xff bytes", body(&txs)));
    // Many small items and many small sections, each with its leaf.
    let mut one_byte_items = body(&[0, 0, 0, 1, 0, 3, 0, 0, 0x0b, 0xb8]);
    for _ in 0..3_000 {
        one_byte_items.extend_from_slice(&[0, 0, 0, 1, 7]);
    }
    cases.push(("3,000 items of one byte", one_byte_items));
    let mut empty_items = body(&[0, 0, 0, 1, 0, 3, 0, 0, 0x0b, 0xb8]);
    empty_items.extend_from_slice(&[0; 4 * 3_000]);
    cases.push(("3,000 empty items", empty_items));
    let mut one_item_sections = body(&[0, 0, 0x03, 0xe8]);
    for i in 0..1_000u16 {
        one_item_sections.extend_from_slice(&[&i.to_be_bytes()[..], &[0, 0, 0, 1, 0, 0, 0, 1, 7]].concat());
    }
    cases.push(("1,000 sections of one item", one_item_sections));
    for (what, b) in &cases {
        within(b, what);
        within(&with_body(b), what);
    }
}

#[test]
fn edited_blocks() {
    // Block 1 with one stretch of bytes set to 0xff or 0, at every 7th
    // offset: counts and lengths inside the header, the body and the
    // transactions at their largest or smallest.
    warm_up();
    let raw = bytes(&s2()["block1"]["block"]);
    for at in (0..raw.len() - 4).step_by(7) {
        for fill in [0xff, 0x00] {
            let mut b = raw.clone();
            b[at..at + 4].fill(fill);
            within(&b, &format!("0x{fill:02x} at {at}"));
        }
    }
}
