//! What a node keeps in memory while it works out days back to back
//! (rc.26). A new validator computes every day since its history's, a node
//! back after days off every day it missed, each seconds after the last.
//! Each computed day kept its records (some 220-290 MB on mainnet) until its
//! comparison with 6529.io ended or the day froze, seven days after it
//! began; and comparisons are slower than computations, so on 22 Nov a
//! 3.8 GB machine computing eight days in a row was killed for want of
//! memory. Now the newest [`node::COMPARE_RECORDS_HELD`] days keep their
//! records, one comparison runs at a time, and none starts while days are
//! left to work out.
//!
//! Here a node off for ten days comes back and works them out, one a pass,
//! each day's records weighing [`DAY_BYTES`], every comparison waiting (the
//! blind gate shut, as on a node whose keys are not granted yet). The
//! allocator counts the bytes live on the heap, every thread together, so
//! this test is alone in its binary.

mod common;

use common::*;
use node_api::Clock;
use protocol::messages::boundary;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
use std::sync::Arc;

struct Counting;

static LIVE: AtomicI64 = AtomicI64::new(0);
static PEAK: AtomicI64 = AtomicI64::new(0);

fn grew(by: i64) {
    let now = LIVE.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        grew(l.size() as i64);
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        grew(l.size() as i64);
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as i64, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        grew(new as i64 - l.size() as i64);
        unsafe { System.realloc(p, l, new) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// Each computed day's records, about.
const DAY_BYTES: usize = 32 << 20;

const MB: i64 = 1 << 20;

/// The heap's peak from now on starts at what is live now.
fn peak_from_now() -> i64 {
    let live = LIVE.load(Ordering::Relaxed);
    PEAK.store(live, Ordering::Relaxed);
    live
}

#[test]
fn a_node_working_out_ten_days_back_to_back_keeps_two_days_records() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Every comparison finds the blind gate shut and waits half an hour,
    // as one does whose keys no wallet granted yet: before rc.26 each day
    // kept its records meanwhile.
    let gate = Arc::new(SimComparator { shut_first: AtomicU32::new(u32::MAX), ..SimComparator::default() });
    specs[3].compare = Some(gate.clone());
    specs[3].records_bytes = DAY_BYTES;
    let mut sim = Sim::new("catch-up-memory", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 runs an hour, then is off for ten days.
    sim.run_until(boundary(D0), 600);
    sim.kill(3);
    let back = boundary(D0 + 10) + 2 * 3_600;
    sim.run_until(back, 1_800);
    let before = sim.made.lock().unwrap().iter().filter(|(n, _, _)| *n == 3).count();
    let calls_before = gate.calls.lock().unwrap().len();

    let base = peak_from_now();
    sim.start(3);
    // Days are worked out one a pass, two passes apart (the input, then the
    // computation); a pass every two minutes.
    let mut live_at = Vec::new();
    while sim.clock.now() < back + 3 * 3_600 {
        sim.clock.advance(120);
        sim.step();
        live_at.push(LIVE.load(Ordering::Relaxed));
    }
    let peak = PEAK.load(Ordering::Relaxed) - base;

    let made: Vec<(u32, bool)> = sim
        .made
        .lock()
        .unwrap()
        .iter()
        .filter(|(n, _, _)| *n == 3)
        .skip(before)
        .map(|(_, d, w)| (*d, w.upgrade().is_some()))
        .collect();
    let days: Vec<u32> = made.iter().map(|(d, _)| *d).collect();
    let kept: Vec<u32> = made.iter().filter(|(_, k)| *k).map(|(d, _)| *d).collect();
    let skipped: Vec<u32> =
        days.iter().copied().filter(|d| sim.record(3, *d).compare.is_some_and(|c| c.status == "SKIPPED")).collect();
    let last = *live_at.last().unwrap() - base;
    println!(
        "days worked out back to back: {days:?}; records kept at the end: {kept:?}; not compared: {skipped:?}; \
         heap above the start: peak {} MB, at the end {} MB ({} MB a day's records)",
        peak / MB,
        last / MB,
        DAY_BYTES as i64 / MB
    );

    assert_eq!(days, (D0..=D0 + 10).collect::<Vec<u32>>(), "the ten days it missed and today, in order");
    // D0 to D0 + 3 froze as they were computed (t_N + 7 days had passed)
    // and kept nothing. Of the others, the newest two keep their records
    // (today's a key can still sign); the five before them let theirs go,
    // each recorded as not compared.
    assert_eq!(kept, vec![D0 + 9, D0 + 10], "records kept at the end");
    assert_eq!(skipped, (D0 + 4..=D0 + 8).collect::<Vec<u32>>(), "not compared");
    assert_eq!(kept.len(), node::COMPARE_RECORDS_HELD);
    // No comparison started while days were left to work out: every one is
    // of the two newest days (D0 + 9, and today's once its key signed), the
    // days that keep their records; none of a day the cap let go.
    let compared: BTreeSet<u32> = gate.calls.lock().unwrap().iter().skip(calls_before).map(|(d, _)| *d).collect();
    assert!(compared.contains(&(D0 + 9)), "the days compared: {compared:?}");
    assert!(compared.is_subset(&BTreeSet::from([D0 + 9, D0 + 10])), "the days compared: {compared:?}");
    // The cap's days, the day being computed, and room for what the other
    // three nodes allocate meanwhile: one more day's worth. Before rc.26
    // the unfrozen days' records all stayed (7 here).
    let bound = (node::COMPARE_RECORDS_HELD as i64 + 2) * DAY_BYTES as i64;
    assert!(peak < bound, "the heap peaked {} MB above the start, over {} MB", peak / MB, bound / MB);
}
