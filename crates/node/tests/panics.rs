//! Security review M2: a job that panics must not end its worker thread
//! silently. The node raises AL1, goes on with everything else, and runs
//! the job again when it is next due.

mod common;

use common::*;
use node_api::types::AlertLevel;
use protocol::messages::boundary;

#[test]
fn a_computation_that_panics_is_an_al1_alert_and_the_node_goes_on() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[2].panic_days = vec![D0];
    let mut sim = Sim::new("panic-compute", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    // The panicking node: an AL1 alert naming the cycle, no vote.
    let alerts = sim.node(2).status_api().alerts();
    let a = alerts.iter().find(|a| a.code == "PANIC").unwrap_or_else(|| panic!("no PANIC alert: {alerts:?}"));
    assert_eq!(a.level, AlertLevel::AL1);
    // The holder's words first; the detail for the log after them.
    assert!(a.message.starts_with("Part of the validator hit a program error"), "{}", a.message);
    assert!(a.message.contains(&format!("cycle {D0}")), "{}", a.message);
    assert_eq!(a.cycle_day, Some(D0));
    assert!(sim.published_votes(&kid(&keys[2]), D0).is_empty());
    // The others certify without it.
    for i in 0..2 {
        assert_eq!(sim.record(i, D0).certificate.unwrap().signing_accounts, 2, "node {i}");
    }
    // The node itself still answers and ticks.
    assert!(sim.node(2).tick().is_ok());
    assert_eq!(sim.node(2).status_api().status().network.chain_id, "6529-validator-devnet-sim");
}

/// Inventory L1(i): a PANIC says the node tries that part again; when the
/// next try works, the alert ends. It used to stay for good, saved, and
/// kept `validator status` at exit 5.
#[test]
fn a_panic_that_doesnt_come_again_ends_its_alert() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[2].panic_days = vec![D0];
    specs[2].panic_once = true;
    let mut sim = Sim::new("panic-once", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    assert!(!sim.published_votes(&kid(&keys[2]), D0).is_empty(), "the second try worked: it signed");
    let alerts = sim.node(2).status_api().alerts();
    assert!(alerts.iter().all(|a| a.code != "PANIC"), "{alerts:?}");
    // The day's passes ended it for good after its quiet time: the saved
    // book no longer holds it.
    sim.kill(2);
    let store = node::FileStore::open_existing(&sim.dirs[2].store()).unwrap();
    let book = node_api::Store::book(&store, node_api::ports::BookKind::Alerts).unwrap().unwrap();
    let book: serde_json::Value = serde_json::from_slice(&book).unwrap();
    assert!(book["by_id"].as_object().unwrap().keys().all(|k| !k.starts_with("PANIC")), "{book}");
}

#[test]
fn on_its_own_threads_a_panic_leaves_the_compute_thread_alive() {
    let (mut specs, ids, keys) = equal(1, 1_000);
    specs[0].panic_days = vec![D0 - 1];
    let mut sim = Sim::new("panic-threads", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.clock.set(boundary(D0) + 3600);
    let node = sim.nodes[0].take().unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let h = scope.spawn(|| node.run(&stop));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        // The first cycle panics on the compute thread; the alert comes,
        // and the thread is still there to try it again.
        loop {
            let alerts = node.status_api().alerts();
            if alerts.iter().any(|a| a.code == "PANIC") {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "no PANIC alert: {alerts:?}");
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        h.join().unwrap().unwrap();
    });
    sim.nodes[0] = Some(node);
}
