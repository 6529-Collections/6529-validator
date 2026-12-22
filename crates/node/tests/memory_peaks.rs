//! rc.27: the page's daily memory peak holds the daily computation's
//! (node `memory`). A computation's memory peaks for seconds, between two
//! of the minute's readings; the node reads once more right after a day's
//! computation returns, before its input goes and the heap is trimmed.
//!
//! Here the peaks kept in `run/memory.json` from three hours before load
//! as the validator's start loads them, without the reading thread, so
//! only the node's own reading can raise them; then a node works out a day
//! whose records weigh [`DAY_BYTES`], and the setup view the page reads
//! says the validator's daily peak holds them. The peaks are this
//! process's, so this test is alone in its binary.

mod common;

use common::*;
use node_api::Clock;
use protocol::messages::boundary;

/// The day's records, about.
const DAY_BYTES: usize = 256 << 20;

const MB: u64 = 1 << 20;

#[test]
fn the_days_computation_is_the_daily_memory_peak() {
    let (mut specs, ids, keys) = equal(1, 1_000);
    specs[0].records_bytes = DAY_BYTES;
    let mut sim = Sim::new("memory-peaks", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let data = sim.dirs[0].clone();

    // Readings began four hours ago (the real clock's, as the node's
    // readings are), and the day so far peaked at 1 MB.
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let kept = format!(r#"{{"days":[{{"day":{},"own":{MB},"used":{MB}}}],"since":{}}}"#, now / 86_400, now - 4 * 3_600);
    std::fs::create_dir_all(data.memory_file().parent().unwrap()).unwrap();
    std::fs::write(data.memory_file(), kept).unwrap();
    node::memory::load(&data);
    let su = sim.node(0).status_api().setup().unwrap();
    assert_eq!((su.mem_peak_mb, su.mem_used_peak_mb), (Some(1), Some(1)), "the kept peaks, through the setup view");

    // The node works out D0.
    let computed = |sim: &Sim| sim.made.lock().unwrap().iter().any(|(n, d, _)| *n == 0 && *d == D0);
    while !computed(&sim) && sim.clock.now() < boundary(D0 + 1) + 6 * 3_600 {
        sim.clock.advance(600);
        sim.step();
    }
    assert!(computed(&sim), "node 0 worked out D0");

    let su = sim.node(0).status_api().setup().unwrap();
    let (own, used) = (su.mem_peak_mb.unwrap_or(0), su.mem_used_peak_mb.unwrap_or(0));
    println!("after the computation: the validator's daily peak {own} MB, the machine's {used} MB");
    let records = DAY_BYTES as u64 / MB;
    assert!(u64::from(own) >= records, "the day's {records} MB of records are in the peak: {own} MB");
    assert!(used >= own, "the machine's peak holds the validator's: {used} of {own} MB");
    assert!(su.mem_total_mb.is_some_and(|t| t >= used), "{:?} MB in all", su.mem_total_mb);
    // Kept for the next start.
    let file = std::fs::read_to_string(data.memory_file()).unwrap();
    let back = node::memory::parse(&file);
    assert!(back.days.iter().any(|d| d.own >= DAY_BYTES as u64), "{file}");
}
