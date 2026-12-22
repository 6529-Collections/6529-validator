//! CHAIN_UNPLANNED (node_api::chain_off::UNPLANNED): while the current
//! epoch's chain duties can't be worked out, the daily driver raises it
//! each pass from what `Node::set_chain_unplanned` reports, in one wording,
//! so a failure that lasts keeps its raise time and needs the holder once
//! it has lasted an hour. It clears the pass the report says nothing, and
//! never stands beside CHAIN_OFF. A report that panics changes nothing that
//! pass.

mod common;

use common::*;
use node_api::chain_off::{ChainStop, Fix, CHAIN_OFF, CHAIN_UNPLANNED, UNPLANNED};
use node_api::types::AlertLevel;
use std::sync::{Arc, Mutex};

fn alert(sim: &Sim, id: &str) -> Option<node_api::types::Alert> {
    sim.node(0).status_api().alerts().into_iter().find(|a| a.id == id)
}

fn sim(tag: &str) -> (Sim, Arc<Mutex<bool>>) {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let sim = Sim::new(tag, specs, ids, grants);
    let failing: Arc<Mutex<bool>> = Arc::default();
    let f = failing.clone();
    sim.node(0).set_chain_unplanned(Arc::new(move || (*f.lock().unwrap()).then(|| UNPLANNED.to_string())));
    (sim, failing)
}

/// A failure that lasts, epoch after epoch, keeps one alert: it needs the
/// holder only after an hour. A plan clears it.
#[test]
fn a_lasting_failure_needs_the_holder_after_an_hour() {
    let (mut sim, failing) = sim("chain-unplanned-hour");
    sim.step();
    assert!(alert(&sim, CHAIN_UNPLANNED).is_none(), "duties planned: nothing");
    *failing.lock().unwrap() = true;
    sim.step();
    let a = alert(&sim, CHAIN_UNPLANNED).expect("raised");
    assert_eq!((a.level, a.message.as_str()), (AlertLevel::AL2, UNPLANNED));
    assert_eq!(a.needs_you, Some(false), "the planner tries again every slot: not yet the holder's");
    let raised = a.raised_unix;
    // An epoch at a time, four minutes, for more than an hour.
    for _ in 0..16 {
        sim.clock.advance(240);
        sim.step();
        assert_eq!(alert(&sim, CHAIN_UNPLANNED).expect("still raised").raised_unix, raised, "one alert");
    }
    assert_eq!(alert(&sim, CHAIN_UNPLANNED).unwrap().needs_you, Some(true), "an hour on: the holder's");
    // A report that panics changes nothing that pass.
    sim.node(0).set_chain_unplanned(Arc::new(|| panic!("a test's report panics")));
    sim.step();
    assert!(alert(&sim, CHAIN_UNPLANNED).is_some(), "as it was");
    // A plan comes: cleared.
    let f = failing.clone();
    sim.node(0).set_chain_unplanned(Arc::new(move || (*f.lock().unwrap()).then(|| UNPLANNED.to_string())));
    *failing.lock().unwrap() = false;
    sim.step();
    assert!(alert(&sim, CHAIN_UNPLANNED).is_none(), "cleared the pass a plan comes");
}

/// A stopped chain has no duties to miss: CHAIN_OFF stands alone.
#[test]
fn no_unplanned_alert_beside_chain_off() {
    let (mut sim, failing) = sim("chain-unplanned-off");
    *failing.lock().unwrap() = true;
    sim.step();
    assert!(alert(&sim, CHAIN_UNPLANNED).is_some());
    let stop = ChainStop { code: Some(0xF001), fix: Fix::Release, detail: "the chain's engine halted: a test".into() };
    sim.node(0).set_chain_stop(Arc::new(move || Some(stop.clone())));
    sim.step();
    assert!(alert(&sim, CHAIN_OFF).is_some(), "the chain stopped");
    assert!(alert(&sim, CHAIN_UNPLANNED).is_none(), "and nothing about duties beside it");
}
