//! The TDH days' alerts under rule version 5, raised each pass from what
//! `Node::set_chain_tdh` reports and cleared by id the pass it no longer
//! does (node_api::tdh_alerts): TDH_DAY_LATE and the others about a day by
//! `CODE:day`, TDH_LISTS_WAIT about none. A pass whose read gives nothing
//! changes nothing, and none stands beside CHAIN_OFF.

mod common;

use common::*;
use node_api::chain_off::{ChainStop, Fix, CHAIN_OFF};
use node_api::tdh_alerts::{day_late, disagree, lists_wait, TdhAlert, TDH_DAY_LATE, TDH_DISAGREE, TDH_LISTS_WAIT};
use node_api::types::{AlertLevel, WaitReason};
use std::sync::{Arc, Mutex};

/// What the chain gives: `None` for a read that found the view held.
type Given = Arc<Mutex<Option<Vec<TdhAlert>>>>;

fn alert(sim: &Sim, id: &str) -> Option<node_api::types::Alert> {
    sim.node(0).status_api().alerts().into_iter().find(|a| a.id == id)
}

fn sim(tag: &str) -> (Sim, Given, Arc<Mutex<Vec<Option<WaitReason>>>>) {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let sim = Sim::new(tag, specs, ids, grants);
    let given: Given = Arc::new(Mutex::new(Some(Vec::new())));
    let asked: Arc<Mutex<Vec<Option<WaitReason>>>> = Arc::default();
    let (g, a) = (given.clone(), asked.clone());
    sim.node(0).set_chain_tdh(node::ChainTdh {
        agrees: Arc::new(|| true),
        alerts: Arc::new(move |waiting: &dyn Fn(u32) -> Option<WaitReason>| {
            // A day the daily path doesn't hold waits for nothing.
            a.lock().unwrap().push(waiting(1));
            g.lock().unwrap().clone()
        }),
    });
    (sim, given, asked)
}

fn late(day: u32) -> TdhAlert {
    TdhAlert { code: TDH_DAY_LATE, day: Some(day), level: AlertLevel::AL2, words: day_late("Tue 24 Nov 2026") }
}

/// Raised by day, a note at first; cleared by id once the chain no longer
/// gives it, the others standing.
#[test]
fn each_is_raised_by_its_day_and_cleared_by_id() {
    let (mut sim, given, asked) = sim("chain-tdh-ids");
    sim.step();
    assert!(alert(&sim, "TDH_DAY_LATE:20781").is_none(), "nothing given: nothing");
    let wait = TdhAlert { code: TDH_LISTS_WAIT, day: None, level: AlertLevel::AL2, words: lists_wait(20_780) };
    *given.lock().unwrap() = Some(vec![late(20_781), late(20_782), wait.clone()]);
    sim.step();
    let a = alert(&sim, "TDH_DAY_LATE:20781").expect("raised");
    assert_eq!((a.level, a.cycle_day, a.needs_you), (AlertLevel::AL2, Some(20_781), Some(false)));
    assert!(a.message.contains("Tue 24 Nov 2026"), "{}", a.message);
    assert!(alert(&sim, "TDH_DAY_LATE:20782").is_some());
    assert!(alert(&sim, TDH_LISTS_WAIT).expect("raised").message.contains("TDH day 20780"));
    assert!(asked.lock().unwrap().iter().all(Option::is_none), "a day the daily path doesn't hold");
    // The day applied: its id goes, the next day's and the wait stay.
    *given.lock().unwrap() = Some(vec![late(20_782), wait]);
    sim.step();
    assert!(alert(&sim, "TDH_DAY_LATE:20781").is_none(), "cleared the pass the chain no longer gives it");
    assert!(alert(&sim, "TDH_DAY_LATE:20782").is_some() && alert(&sim, TDH_LISTS_WAIT).is_some());
    // A read that found the view held changes nothing.
    *given.lock().unwrap() = None;
    sim.step();
    assert!(alert(&sim, "TDH_DAY_LATE:20782").is_some() && alert(&sim, TDH_LISTS_WAIT).is_some());
    *given.lock().unwrap() = Some(Vec::new());
    sim.step();
    assert!(alert(&sim, "TDH_DAY_LATE:20782").is_none() && alert(&sim, TDH_LISTS_WAIT).is_none());
}

/// A stopped chain has no head to judge: none beside CHAIN_OFF.
#[test]
fn none_stands_beside_chain_off() {
    let (mut sim, given, _) = sim("chain-tdh-off");
    let other = TdhAlert {
        code: TDH_DISAGREE,
        day: Some(20_781),
        level: AlertLevel::AL2,
        words: disagree("Tue 24 Nov 2026", true),
    };
    *given.lock().unwrap() = Some(vec![late(20_781), other]);
    sim.step();
    assert!(alert(&sim, "TDH_DISAGREE:20781").is_some());
    let stop = ChainStop { code: Some(0xF001), fix: Fix::Release, detail: "the chain's engine halted: a test".into() };
    sim.node(0).set_chain_stop(Arc::new(move || Some(stop.clone())));
    sim.step();
    assert!(alert(&sim, CHAIN_OFF).is_some(), "the chain stopped");
    assert!(alert(&sim, "TDH_DISAGREE:20781").is_none() && alert(&sim, "TDH_DAY_LATE:20781").is_none());
}
