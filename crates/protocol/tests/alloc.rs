//! Decoding allocates in proportion to its input, never to a count read
//! from it (P53 §7.1). A counting global allocator records the largest
//! single allocation and the total allocated while each input is decoded,
//! on this thread only, over valid samples, hostile counts and random
//! mutations.
//!
//! The reviewer's probe: a 589-byte certificate whose `rosterCount` is
//! 2^32 - 1 made the decoder allocate 512 MiB for a bitfield union.

mod common;

use common::{samples, Rng};
use protocol::ce::TopLevel;
use protocol::messages::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct Counting;

thread_local! {
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static LARGEST: Cell<usize> = const { Cell::new(0) };
    static TOTAL: Cell<usize> = const { Cell::new(0) };
}

fn note(size: usize) {
    // `try_with`: the allocator may run while thread-locals are torn down.
    let _ = TRACKING.try_with(|t| {
        if t.get() {
            let _ = LARGEST.try_with(|l| l.set(l.get().max(size)));
            let _ = TOTAL.try_with(|s| s.set(s.get().saturating_add(size)));
        }
    });
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        note(l.size());
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        note(new);
        unsafe { System.realloc(p, l, new) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Decode `bytes` with every decoder; return the largest single allocation
/// and the total allocated.
fn measure(bytes: &[u8]) -> (usize, usize) {
    LARGEST.with(|l| l.set(0));
    TOTAL.with(|s| s.set(0));
    TRACKING.with(|t| t.set(true));
    let _ = std::hint::black_box(Message::decode(bytes));
    let _ = std::hint::black_box(Vote::decode(bytes));
    let _ = std::hint::black_box(Grant::decode(bytes));
    let _ = std::hint::black_box(Certificate::decode(bytes));
    let _ = std::hint::black_box(CycleReport::decode(bytes));
    let _ = std::hint::black_box(CompareReport::decode(bytes));
    let _ = std::hint::black_box(Evidence::decode(bytes));
    let _ = std::hint::black_box(Roster::decode(bytes));
    let _ = std::hint::black_box(TProof::decode(bytes));
    let _ = std::hint::black_box(peek(bytes));
    TRACKING.with(|t| t.set(false));
    (LARGEST.with(|l| l.get()), TOTAL.with(|s| s.get()))
}

/// The bound: a decoded value takes at most a few times its encoding (a
/// public key is 48 bytes on the wire and about 200 in memory), plus a
/// small constant for error strings and the like.
fn bound(len: usize) -> usize {
    8 * len + 4_096
}

fn check(bytes: &[u8], what: &str) {
    let (largest, total) = measure(bytes);
    assert!(
        largest <= bound(bytes.len()),
        "{}: one allocation of {} bytes for {} input bytes",
        what,
        largest,
        bytes.len()
    );
    assert!(total <= 9 * bound(bytes.len()), "{}: {} bytes allocated for {} input bytes", what, total, bytes.len());
}

#[test]
fn decoding_allocates_in_proportion_to_the_input() {
    let corpus: Vec<Vec<u8>> = samples().iter().map(|m| m.encode().unwrap()).collect();
    for c in &corpus {
        check(c, "sample");
    }

    // The probe: every u32 field of the certificate set to hostile counts.
    let Some(cert) = corpus.iter().find(|b| b[..2] == [0x53, 0x03]) else { panic!("no certificate sample") };
    for off in 4..cert.len() - 4 {
        for v in [u32::MAX, 1 << 31, 1 << 24, 0x0010_0000, 65_536] {
            let mut b = cert.clone();
            b[off..off + 4].copy_from_slice(&v.to_be_bytes());
            check(&b, &format!("certificate, u32 {} at {}", v, off));
        }
    }
    // The same over every other sample.
    for c in &corpus {
        for off in (4..c.len().saturating_sub(4)).step_by(3) {
            let mut b = c.clone();
            b[off..off + 4].copy_from_slice(&u32::MAX.to_be_bytes());
            check(&b, "sample with a hostile u32");
        }
    }

    // Random mutations and random bytes under real headers.
    let mut rng = Rng(0xa110c);
    let ids: [u16; 8] = [0x5301, 0x5302, 0x5303, 0x5304, 0x5305, 0x5306, 0x5307, 0x5308];
    for i in 0..20_000u64 {
        let mut b = if i % 2 == 0 {
            corpus[(i as usize / 2) % corpus.len()].clone()
        } else {
            let n = 4 + rng.below(1_000) as usize;
            let mut b = rng.bytes(n);
            let id = ids[rng.below(ids.len() as u64) as usize];
            b[..2].copy_from_slice(&id.to_be_bytes());
            b[2..4].copy_from_slice(&[0, 1]);
            b
        };
        for _ in 0..1 + rng.below(3) {
            if b.len() <= 8 {
                break;
            }
            let p = 4 + rng.below(b.len() as u64 - 8) as usize;
            match rng.below(3) {
                0 => b[p..p + 4].copy_from_slice(&(rng.next() as u32).to_be_bytes()),
                1 => b[p..p + 4].copy_from_slice(&u32::MAX.to_be_bytes()),
                _ => b[p] ^= 1 << rng.below(8),
            }
        }
        check(&b, "mutation");
    }
}
