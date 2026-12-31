//! Historical comparisons and keys. A retired key cannot block a
//! comparison. A transient refusal must allow another attempt, while a
//! recorded comparison prevents any later signature on that day.

mod common;

use common::*;
use node_api::status::ControlCommand;
use std::sync::Arc;

/// A key the holder retired, authorized for the day, doesn't shut the
/// gate: the comparison runs once the other key's vote is out, before
/// signing closes, and the gate is open at every try.
#[test]
fn a_retired_key_never_shuts_the_comparison() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    let retired = bls("retired");
    specs[0].keys.push(retired.clone());
    let cmp: Vec<Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    // Authorized: only its retirement keeps it from signing.
    let mut grants = grants_for(&devnet(), &ids, &keys);
    grants[0] = grant(&devnet(), &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&retired, 1)]);
    let mut sim = Sim::new("compare-retired", specs, ids.clone(), grants);
    sim.step();
    let api = sim.node(0).status_api();
    api.control(ControlCommand::RetireKey { key_id: node_api::hex::h32(&kid(&retired)) }).unwrap();
    let closes = protocol::window::Window::normal(D0).closes;
    sim.run_until(closes - 600, 600);
    let r = sim.record(0, D0);
    assert_eq!(r.compare.as_ref().expect("compared before signing closed").status, "COMPARED");
    let calls = cmp[0].calls.lock().unwrap().clone();
    let d0: Vec<_> = calls.iter().filter(|(d, _)| *d == D0).collect();
    assert!(!d0.is_empty() && d0.iter().all(|(_, issued)| *issued), "the gate opened every time: {calls:?}");
}

/// A gate found shut when the comparator asks is tried again at the next
/// due time and never recorded: the day is COMPARED, not SKIPPED.
#[test]
fn a_gate_found_shut_is_tried_again() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    let cmp: Vec<Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    cmp[0].shut_first.store(1, std::sync::atomic::Ordering::SeqCst);
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    let mut sim = Sim::new("compare-shut", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    // The first day compared found the gate shut once.
    let calls = cmp[0].calls.lock().unwrap().clone();
    let first = calls[0].0;
    let tries: Vec<bool> = calls.iter().filter(|(d, _)| *d == first).map(|(_, issued)| *issued).collect();
    assert_eq!(tries, vec![false, true], "shut once, then open: {calls:?}");
    let r = sim.record(0, first);
    assert_eq!(r.compare.as_ref().expect("compared").status, "COMPARED");
}

/// A key no authorization lists for the day can't sign it, so it doesn't
/// hold the comparison: it runs before signing closes, the gate open.
#[test]
fn a_key_the_day_does_not_authorize_does_not_hold_the_comparison() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].keys.push(bls("never authorized"));
    let cmp: Vec<Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    let mut sim = Sim::new("compare-unused", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let closes = protocol::window::Window::normal(D0).closes;
    sim.run_until(closes - 600, 600);
    let r = sim.record(0, D0);
    assert_eq!(r.compare.as_ref().expect("compared before signing closed").status, "COMPARED");
    let calls = cmp[0].calls.lock().unwrap().clone();
    assert!(calls.iter().filter(|(d, _)| *d == D0).all(|(_, issued)| *issued), "{calls:?}");
}

/// A key the comparison didn't wait for (no authorization listed it when it
/// ran) never signs that day: an authorization made before the day's
/// cutoff that arrives afterwards would let it sign a day whose comparison
/// with 6529.io it has already seen. It signs from the next day.
#[test]
fn a_key_the_comparison_did_not_wait_for_never_signs_that_day() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    let late = bls("authorized late");
    specs[0].keys.push(late.clone());
    let cmp: Vec<Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    let mut sim = Sim::new("compare-unwaited", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(protocol::messages::boundary(D0) + 2 * 3600, 600);
    let r = sim.record(0, D0);
    assert_eq!(r.compare.as_ref().expect("compared").status, "COMPARED", "{r:?}");
    // Made before the day's cutoff: it counts for the day.
    let g = grant(&devnet(), &ids[0], 2, cutoff_number(D0 - 1), &[(&keys[0], 1), (&late, 1)]);
    for i in 0..3 {
        sim.node(i).import_grant(&g).unwrap();
    }
    sim.run_until(after_final(D0) + 600, 600);
    assert!(sim.published_votes(&kid(&late), D0).is_empty(), "it never signs the compared day");
    let r = sim.record(0, D0);
    let id = node_api::hex::h32(&kid(&late));
    let k = r.keys.iter().find(|k| k.key_id == id).expect("the key's outcome");
    assert_eq!((k.outcome, k.reason.as_deref()), (node_api::status::Outcome::NotSigned, Some("NOT_GRANTED")), "{k:?}");
    sim.run_until(protocol::messages::boundary(D0 + 1) + 3 * 3600, 600);
    assert_eq!(sim.published_votes(&kid(&late), D0 + 1).len(), 1, "it signs the next day");
}

/// A key that comes to this node after the day's comparison went out (its
/// keystore moved here, the node restarted), authorized from before the
/// day's cutoff, never signs the compared day: the comparison didn't wait
/// for a key the node didn't hold (the review of rc.15's comparison rules).
/// The refusal is kept across the restart. It signs the next day.
#[test]
fn a_key_that_came_after_the_comparison_never_signs_that_day() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].keys.push(bls("never authorized"));
    let cmp: Vec<Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    let mut sim = Sim::new("compare-came-after", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(protocol::messages::boundary(D0) + 2 * 3600, 600);
    assert_eq!(sim.record(0, D0).compare.as_ref().expect("compared").status, "COMPARED");
    // Moved here: the node restarts holding it.
    let moved = bls("moved here");
    sim.kill(0);
    sim.specs[0].keys.push(moved.clone());
    let g = grant(&devnet(), &ids[0], 2, cutoff_number(D0 - 1), &[(&keys[0], 1), (&moved, 1)]);
    for i in 1..3 {
        sim.node(i).import_grant(&g).unwrap();
    }
    sim.start(0);
    sim.node(0).import_grant(&g).unwrap();
    sim.run_until(after_final(D0) + 600, 600);
    assert!(sim.published_votes(&kid(&moved), D0).is_empty(), "it never signs the compared day");
    sim.run_until(protocol::messages::boundary(D0 + 1) + 3 * 3600, 600);
    assert_eq!(sim.published_votes(&kid(&moved), D0 + 1).len(), 1, "it signs the next day");
}

/// A day compared by an earlier release, whose saved state has no latch:
/// after the upgrade's restart, a key moved here with a grant from before
/// the cutoff still never signs it (the second review: rc.13 and rc.14
/// wrote no latch, and the upgrade day is every node's).
#[test]
fn a_day_compared_before_the_upgrade_is_latched_on_restart() {
    restart_after_comparison(true);
}

#[test]
fn retiring_the_comparator_keeps_the_existing_day_closed_to_new_keys() {
    restart_after_comparison(false);
}

fn restart_after_comparison(keep_comparator: bool) {
    use node_api::Store;
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].keys.push(bls("never authorized"));
    let cmp: Vec<Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    let name = if keep_comparator { "compare-upgrade" } else { "retire-comparison" };
    let mut sim = Sim::new(name, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(protocol::messages::boundary(D0) + 2 * 3600, 600);
    assert_eq!(sim.record(0, D0).compare.as_ref().expect("compared").status, "COMPARED");
    sim.kill(0);
    if !keep_comparator {
        sim.specs[0].compare = None;
    }
    {
        // As an earlier release saved it: no latch, no keys left out.
        let store = node::FileStore::open_existing(&sim.dirs[0].store()).unwrap();
        let (record, state) = store.cycle_with_state(D0).unwrap().expect("the day");
        let mut s: node_api::sm::cycle::Cycle = serde_json::from_value(state.expect("its state")).unwrap();
        s.compare_sent = false;
        s.unwaited.clear();
        store.put_cycle_with_state(&record, &s).unwrap();
    }
    let moved = bls("moved here");
    sim.specs[0].keys.push(moved.clone());
    let g = grant(&devnet(), &ids[0], 2, cutoff_number(D0 - 1), &[(&keys[0], 1), (&moved, 1)]);
    for i in 1..3 {
        sim.node(i).import_grant(&g).unwrap();
    }
    sim.start(0);
    sim.node(0).import_grant(&g).unwrap();
    sim.run_until(after_final(D0) + 600, 600);
    assert!(sim.published_votes(&kid(&moved), D0).is_empty(), "it never signs the compared day");
    let r = sim.record(0, D0);
    let id = node_api::hex::h32(&kid(&moved));
    let k = r.keys.iter().find(|k| k.key_id == id).expect("the key's outcome");
    assert_eq!(k.reason.as_deref(), Some("NOT_GRANTED"), "said as a key the comparison didn't wait for: {k:?}");
}

/// A day that can't sign (its two computations differ) is compared within
/// the hour; the keys that were here keep the day's own reason at the
/// close, never NOT_GRANTED as keys that came after the comparison (the
/// third review: every present key was taken for a newcomer).
#[test]
fn a_day_that_cant_sign_keeps_its_own_reason_after_the_comparison() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0] = specs[0].clone().faults(&format!("dual_mismatch_days = [{D0}]"));
    let cmp: Vec<Arc<SimComparator>> = (0..3).map(|_| Default::default()).collect();
    for (s, c) in specs.iter_mut().zip(&cmp) {
        s.compare = Some(c.clone());
    }
    let mut sim = Sim::new("compare-mismatch", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(protocol::messages::boundary(D0) + 3 * 3600, 600);
    assert!(sim.record(0, D0).compare.is_some(), "compared while the day can't sign");
    sim.run_until(after_final(D0) + 600, 600);
    let r = sim.record(0, D0);
    let id = node_api::hex::h32(&kid(&keys[0]));
    let k = r.keys.iter().find(|k| k.key_id == id).expect("the key's outcome");
    assert_eq!(k.reason.as_deref(), Some("DUAL_RUN_MISMATCH"), "{k:?}");
}
