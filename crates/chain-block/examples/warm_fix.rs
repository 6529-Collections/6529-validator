//! The roster fix at 8.1's candidate bound, cold and warm: the time of the
//! fix with every read from the state's tree, the time to build the warm
//! copy, the time of the fix with the candidates' entries and the admitted
//! accounts' AccountKeys from the copy, and the copy's memory. It checks the two
//! fixes are the same, work and writes included. It is not a test:
//!
//! ```text
//! cargo run -p chain-block --release --example warm_fix -- 5
//! ```
//!
//! The argument is the timed runs of each fix (3 by default); the median
//! is printed. The world is chain-exec's cost bench's (308,484 candidates,
//! 13,796 admitted).

#[path = "../tests/fix_world/mod.rs"]
mod fix_world;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::time::Instant;

use chain_block::warm::Warm;
use fix_world::{build, fix, BOUND_ADMITTED, BOUND_CANDIDATES};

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

/// The median of `reps` timed runs of `f`, in milliseconds, and its last
/// result.
fn time<T>(reps: usize, mut f: impl FnMut() -> T) -> (f64, T) {
    let mut times = Vec::with_capacity(reps);
    let mut last = None;
    for _ in 0..reps {
        let t = Instant::now();
        last = Some(f());
        times.push(t.elapsed().as_secs_f64() * 1_000.0);
    }
    times.sort_by(|a, b| a.partial_cmp(b).expect("a time"));
    (times[times.len() / 2], last.expect("one run"))
}

fn main() {
    let reps: usize = std::env::args().nth(1).and_then(|a| a.parse().ok()).unwrap_or(3);
    let t = Instant::now();
    let w = build(BOUND_CANDIDATES, BOUND_ADMITTED, false);
    println!(
        "world: {BOUND_CANDIDATES} candidates, {BOUND_ADMITTED} admitted, built in {:.1} s",
        t.elapsed().as_secs_f64()
    );
    let (cold_ms, cold) = time(reps, || fix(&w, &w.s));
    let before = LIVE.with(Cell::get);
    let (build_ms, warm) = time(1, || Warm::build(&w.s).expect("the copy"));
    let bytes = LIVE.with(Cell::get) - before;
    let view = warm.view(&w.s);
    assert!(view.is_warm());
    let (warm_ms, hot) = time(reps, || fix(&w, &view));
    assert_eq!(hot, cold, "the warm fix is the cold fix, its work and writes too");
    println!("cold fix: {cold_ms:.0} ms (median of {reps}); fix work {} RU", cold.0.work);
    println!("warm copy: {} records, built in {build_ms:.0} ms, {:.1} MB held", warm.len(), bytes as f64 / 1e6);
    println!("warm fix: {warm_ms:.0} ms (median of {reps}), the same roster, work and writes");
}
