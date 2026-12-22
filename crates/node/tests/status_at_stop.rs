//! A stopped node's `validator status` reads the status file, which the
//! running node writes at most every 10 s. A clean stop writes it once
//! more, so it holds the node's last state, not one up to 10 s older.

mod common;

use common::*;
use node_api::status::{ControlCommand, ControlReply};
use protocol::messages::boundary;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[test]
fn a_clean_stop_writes_the_status_file_once_more() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("status-at-stop", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.clock.set(boundary(D0) + 3600);
    let node = sim.nodes[0].take().unwrap();
    let path = sim.dirs[0].status_file();
    let read = || std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok());
    let stop = AtomicBool::new(false);
    let mut took = Duration::ZERO;
    std::thread::scope(|scope| {
        let h = scope.spawn(|| node.run(&stop));
        let deadline = Instant::now() + Duration::from_secs(60);
        // The node's first write.
        while read().is_none() {
            assert!(Instant::now() < deadline, "no status file at {}", path.display());
            std::thread::sleep(Duration::from_millis(20));
        }
        let first = Instant::now();
        assert_eq!(read().unwrap()["signing_paused"], false);
        // A change inside the 10 s the file waits between writes, then a stop.
        assert_eq!(node.status_api().control(ControlCommand::PauseSigning), Ok(ControlReply::Ok));
        assert!(node.status_api().status().signing_paused);
        stop.store(true, Ordering::SeqCst);
        h.join().unwrap().unwrap();
        took = first.elapsed();
    });
    // Within 10 s of the first write, only the write at the stop has it.
    assert!(took < Duration::from_secs(9), "the stop came {took:?} after the first write: the test can't tell");
    assert_eq!(read().unwrap()["signing_paused"], true, "the status file has the node's last state");
    sim.nodes[0] = Some(node);
}
