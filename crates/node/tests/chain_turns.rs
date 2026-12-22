//! The own chain turns' alerts, raised each pass from what
//! `Node::set_chain_turn_alerts` reports, cleared the pass it doesn't:
//! CHAIN_TURNS_MISSED (node_api::chain_off::TURNS_MISSED) in one wording,
//! so turns missed one after another keep one alert and its raise time, at
//! AL3 and then AL2, the holder's, never beside CHAIN_OFF; and
//! CHAIN_KEY_ELSEWHERE at AL1, which stands beside it; and CHAIN_DAY_MISSING
//! at AL2, the holder's after an hour, never beside CHAIN_OFF.

mod common;

use common::*;
use node_api::chain_off::{
    day_missing, key_elsewhere, ChainStop, Fix, OwnDay, CHAIN_DAY_MISSING, CHAIN_KEY_ELSEWHERE, CHAIN_OFF,
    CHAIN_TURNS_MISSED, TURNS_MISSED,
};
use node_api::types::AlertLevel;
use std::sync::{Arc, Mutex};

type Raised = Vec<(&'static str, AlertLevel, String)>;

fn alert(sim: &Sim, id: &str) -> Option<node_api::types::Alert> {
    sim.node(0).status_api().alerts().into_iter().find(|a| a.id == id)
}

fn sim(tag: &str) -> (Sim, Arc<Mutex<Raised>>) {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let sim = Sim::new(tag, specs, ids, grants);
    let raised: Arc<Mutex<Raised>> = Arc::default();
    let r = raised.clone();
    sim.node(0).set_chain_turn_alerts(Arc::new(move || r.lock().unwrap().clone()));
    (sim, raised)
}

fn missed(level: AlertLevel) -> Raised {
    vec![(CHAIN_TURNS_MISSED, level, TURNS_MISSED.to_string())]
}

/// Two turns missed are AL3, not the holder's; a third makes it AL2, the
/// holder's, as one alert; a turn made clears it.
#[test]
fn a_third_turn_missed_makes_it_the_holders_and_a_turn_made_clears_it() {
    let (mut sim, raised) = sim("chain-turns-count");
    sim.step();
    assert!(alert(&sim, CHAIN_TURNS_MISSED).is_none(), "no turns missed: nothing");
    *raised.lock().unwrap() = missed(AlertLevel::AL3);
    sim.step();
    let a = alert(&sim, CHAIN_TURNS_MISSED).expect("raised");
    assert_eq!((a.level, a.message.as_str()), (AlertLevel::AL3, TURNS_MISSED));
    assert!(a.message.contains("Daily TDH signing goes on"), "{}", a.message);
    assert_eq!(a.needs_you, Some(false), "a late block or two is bad luck: not the holder's");
    *raised.lock().unwrap() = missed(AlertLevel::AL2);
    sim.step();
    let a = alert(&sim, CHAIN_TURNS_MISSED).expect("still raised");
    assert_eq!((a.level, a.needs_you), (AlertLevel::AL2, Some(true)), "three in a row: the holder's");
    raised.lock().unwrap().clear();
    sim.step();
    assert!(alert(&sim, CHAIN_TURNS_MISSED).is_none(), "cleared the pass a turn is made");
}

/// Another computer signing with a chain key: AL1, the holder's, naming
/// the slot.
#[test]
fn a_key_signing_elsewhere_is_the_holders_at_once() {
    let (mut sim, raised) = sim("chain-turns-elsewhere");
    *raised.lock().unwrap() = vec![(CHAIN_KEY_ELSEWHERE, AlertLevel::AL1, key_elsewhere(9_610))];
    sim.step();
    let a = alert(&sim, CHAIN_KEY_ELSEWHERE).expect("raised");
    assert_eq!((a.level, a.needs_you), (AlertLevel::AL1, Some(true)));
    assert!(a.message.contains("slot 9610") && a.message.contains("goes on signing with it too"), "{}", a.message);
    assert!(
        a.message.ends_with("then restart this one to clear this."),
        "the step, which the page shows: {}",
        a.message
    );
}

/// A stopped chain makes no turns: no CHAIN_TURNS_MISSED beside CHAIN_OFF.
/// A key signing elsewhere signs on: CHAIN_KEY_ELSEWHERE stays.
#[test]
fn no_turns_alert_beside_chain_off_but_the_key_elsewhere_stays() {
    let (mut sim, raised) = sim("chain-turns-off");
    let mut both = missed(AlertLevel::AL2);
    both.push((CHAIN_KEY_ELSEWHERE, AlertLevel::AL1, key_elsewhere(9_610)));
    *raised.lock().unwrap() = both;
    sim.step();
    assert!(alert(&sim, CHAIN_TURNS_MISSED).is_some());
    let stop = ChainStop { code: Some(0xF001), fix: Fix::Release, detail: "the chain's engine halted: a test".into() };
    sim.node(0).set_chain_stop(Arc::new(move || Some(stop.clone())));
    sim.step();
    assert!(alert(&sim, CHAIN_OFF).is_some(), "the chain stopped");
    assert!(alert(&sim, CHAIN_TURNS_MISSED).is_none(), "and nothing about turns beside it");
    assert!(alert(&sim, CHAIN_KEY_ELSEWHERE).is_some(), "but the other computer still signs");
}

/// A block waiting for a TDH day this validator doesn't hold: AL2, the
/// holder's once it has lasted an hour, naming the day, in words that
/// promise no time it ends. Cleared the pass no block waits,
/// and never beside CHAIN_OFF.
#[test]
fn a_block_waiting_for_its_day_is_alerted_and_never_beside_chain_off() {
    let (mut sim, raised) = sim("chain-day-missing");
    // The sim holds no record of that day: the words make no claim about
    // daily signing (import_log::with_own_day).
    let words = day_missing("Tue 20 Oct 2026", OwnDay::Unknown);
    *raised.lock().unwrap() = vec![(CHAIN_DAY_MISSING, AlertLevel::AL2, words.clone())];
    sim.step();
    let a = alert(&sim, CHAIN_DAY_MISSING).expect("raised");
    assert_eq!((a.level, a.needs_you, a.message.as_str()), (AlertLevel::AL2, Some(false), words.as_str()));
    assert!(a.message.contains("Tue 20 Oct 2026"), "{}", a.message);
    assert!(!a.message.contains("Daily TDH signing goes on") && !a.message.contains("finality"), "{}", a.message);
    raised.lock().unwrap().clear();
    sim.step();
    assert!(alert(&sim, CHAIN_DAY_MISSING).is_none(), "cleared the pass no block waits");
    *raised.lock().unwrap() = vec![(CHAIN_DAY_MISSING, AlertLevel::AL2, words)];
    let stop = ChainStop { code: Some(0xF001), fix: Fix::Release, detail: "the chain's engine halted: a test".into() };
    sim.node(0).set_chain_stop(Arc::new(move || Some(stop.clone())));
    sim.step();
    assert!(alert(&sim, CHAIN_OFF).is_some(), "the chain stopped");
    assert!(alert(&sim, CHAIN_DAY_MISSING).is_none(), "and nothing about a waiting block beside it");
}
