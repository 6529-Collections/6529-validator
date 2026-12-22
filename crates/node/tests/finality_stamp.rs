//! When B_N + 1 was first seen final, as the clock vouched for it when the
//! source took the stamp (`Clock::stamp_now`), never corrected again when
//! the day's input is taken. Each test but the last is a way the clock
//! changed between the stamp and the input that used to move the LATE
//! rule's finality time into the wrong window. The last is a raw stamp,
//! still corrected at the input.

mod common;

use common::*;
use node_api::types::CycleState;
use node_api::types::WaitReason;
use node_api::ClockHealth;
use protocol::messages::boundary;
use std::sync::atomic::Ordering::SeqCst;

const LATE: u64 = keys::provisional::LATE_IF_NOT_FINAL_BY_SECS;

fn late_by() -> u64 {
    boundary(D0) + LATE
}

/// Node 0's source sees B_N + 1 final by the chain's time `final_in` after
/// t_N and stamps it at its next poll; its references vouch for the time.
fn sim(tag: &str, final_in: u64) -> (Sim, Vec<keys::bls::SecretKey>) {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].chain_time = true;
    specs[0].finality_delay = final_in;
    specs[0].vouches.store(true, SeqCst);
    let sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    (sim, keys)
}

/// Node 0's stamp of D0, and whether it is raw.
fn stamp(sim: &Sim) -> Option<(u64, bool)> {
    sim.specs[0].first_seen.lock().unwrap().get(&D0).copied()
}

/// B_N + 1 is final 30 s before the late time, and node 0's clock runs two
/// minutes ahead from four minutes before it, so its own reading of that
/// moment is after the late time. Its references still vouch for the time,
/// and its input waits for the source. Returns once it stamped the block.
fn stamped_ahead(tag: &str) -> (Sim, Vec<keys::bls::SecretKey>) {
    let (mut sim, keys) = sim(tag, LATE - 30);
    sim.run_until(late_by() - 240, 60);
    assert_eq!(sim.record(0, D0).waiting, Some(WaitReason::WaitingFinality));
    sim.specs[0].hold_input.store(true, SeqCst);
    *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Unknown);
    sim.specs[0].ahead.store(120, SeqCst);
    sim.run_until(late_by() + 60, 30);
    let (t, raw) = stamp(&sim).expect("stamped");
    assert!(t <= late_by() && !raw, "the time the references vouch for, not the clock's: {t} vs {}", late_by());
    (sim, keys)
}

/// The day takes its normal window, and signs in it once the clock is
/// checked again.
fn signs_in_the_normal_window(sim: &mut Sim, keys: &[keys::bls::SecretKey]) {
    let r = sim.record(0, D0);
    assert!(!r.window.late, "the block was final in time: {r:?}");
    *sim.specs[0].health.lock().unwrap() = None;
    sim.specs[0].ahead.store(0, SeqCst);
    sim.run_until(late_by() + 40 * 60, 60);
    let r = sim.record(0, D0);
    assert!(!r.window.late, "{r:?}");
    assert_eq!(r.state, CycleState::Signed, "{r:?}");
    assert_eq!(sim.published_votes(&kid(&keys[0]), D0).len(), 1);
}

/// The clock set right and checked again before the input (it used to
/// take the clock's two-minutes-ahead reading, and the day turned LATE).
#[test]
fn a_clock_set_right_before_the_input_changes_no_stamp() {
    let (mut sim, keys) = stamped_ahead("stamp-set-right");
    *sim.specs[0].health.lock().unwrap() = None;
    sim.specs[0].ahead.store(0, SeqCst);
    sim.specs[0].hold_input.store(false, SeqCst);
    sim.run_until(late_by() + 5 * 60, 30);
    signs_in_the_normal_window(&mut sim, &keys);
}

/// A restart between the stamp and the input, the references gone with it
/// and the clock still two minutes ahead (the day used to turn LATE).
#[test]
fn a_restart_before_the_input_changes_no_stamp() {
    let (mut sim, keys) = stamped_ahead("stamp-restart");
    sim.kill(0);
    sim.specs[0].vouches.store(false, SeqCst);
    sim.specs[0].hold_input.store(false, SeqCst);
    sim.run_until(late_by() + 120, 30);
    sim.start(0);
    sim.run_until(late_by() + 15 * 60, 30);
    signs_in_the_normal_window(&mut sim, &keys);
}

/// The clock set a second time, back to the right time but not checked,
/// before the input (the stamp used to keep the first set's two minutes,
/// and the day turned LATE).
#[test]
fn a_second_set_before_the_input_changes_no_stamp() {
    let (mut sim, keys) = stamped_ahead("stamp-second-set");
    sim.specs[0].ahead.store(0, SeqCst);
    sim.specs[0].vouches.store(false, SeqCst);
    sim.specs[0].hold_input.store(false, SeqCst);
    sim.run_until(late_by() + 15 * 60, 30);
    signs_in_the_normal_window(&mut sim, &keys);
}

/// B_N + 1 final five minutes after the late time, and node 0 saw it not
/// final on a checked clock: the day is LATE. Its stamp is taken from a
/// state set by `then`.
fn late_day(tag: &str, then: impl FnOnce(&mut Sim)) -> Sim {
    let (mut sim, _) = sim(tag, LATE + 300);
    sim.run_until(late_by() + 60, 60);
    assert_eq!(sim.record(0, D0).waiting, Some(WaitReason::WaitingFinality));
    then(&mut sim);
    sim
}

/// A clock fifteen minutes behind when the block turns final, its
/// references vouching for the time (the LATE day used to take its normal
/// window: a correction could only make the time earlier).
#[test]
fn a_clock_behind_takes_no_stamp_early() {
    let mut sim = late_day("stamp-behind", |sim| {
        *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Off { offset_secs: 900 });
        sim.specs[0].ahead.store(-900, SeqCst);
    });
    // Set back, its own time reaches the next ask of the input fifteen
    // minutes later.
    sim.run_until(late_by() + 30 * 60, 30);
    let (t, raw) = stamp(&sim).expect("stamped");
    assert!(t > late_by() && !raw, "the time the references vouch for: {t}");
    let r = sim.record(0, D0);
    assert!(r.window.late, "LATE, its block final after the late time: {r:?}");
}

/// The stamp taken on a checked clock; before the input, one server's low
/// head makes the clock look ten minutes ahead (the LATE day used to take
/// its normal window, the stamp corrected ten minutes early).
#[test]
fn a_lone_low_head_after_the_stamp_changes_nothing() {
    let mut sim = late_day("stamp-low-head", |sim| sim.specs[0].hold_input.store(true, SeqCst));
    sim.run_until(late_by() + 420, 30);
    let (t, raw) = stamp(&sim).expect("stamped");
    assert!(t > late_by() && !raw, "{t}");
    *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Off { offset_secs: -600 });
    sim.specs[0].vouch_off.store(-600, SeqCst);
    sim.specs[0].hold_input.store(false, SeqCst);
    sim.run_until(late_by() + 15 * 60, 30);
    let r = sim.record(0, D0);
    assert!(r.window.late, "LATE, its block final after the late time: {r:?}");
}

/// A stamp taken while nothing vouched for the time is the clock's own
/// reading, marked raw; references that vouch by the input correct it
/// then, and the day keeps its normal window.
#[test]
fn a_raw_stamp_is_corrected_at_the_input() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].chain_time = true;
    specs[0].finality_delay = LATE - 30;
    let mut sim = Sim::new("stamp-raw", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(late_by() - 240, 60);
    sim.specs[0].hold_input.store(true, SeqCst);
    *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Unknown);
    sim.specs[0].ahead.store(120, SeqCst);
    sim.run_until(late_by() + 60, 30);
    let (t, raw) = stamp(&sim).expect("stamped");
    assert!(t > late_by() && raw, "the clock's own reading, raw: {t}");
    sim.specs[0].vouches.store(true, SeqCst);
    sim.specs[0].hold_input.store(false, SeqCst);
    sim.run_until(late_by() + 5 * 60, 30);
    signs_in_the_normal_window(&mut sim, &keys);
}

/// One source alone, ahead of the clock, moves no stamp on: the stamp is
/// raw, and the input corrects it no later than the clock.
#[test]
fn a_lone_high_head_moves_no_stamp_on() {
    let (mut sim, keys) = sim("stamp-high-head", LATE - 30);
    sim.run_until(late_by() - 240, 60);
    sim.specs[0].hold_input.store(true, SeqCst);
    *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Off { offset_secs: 600 });
    sim.specs[0].lone.store(true, SeqCst);
    sim.specs[0].vouch_off.store(600, SeqCst);
    sim.run_until(late_by() + 60, 30);
    let (t, raw) = stamp(&sim).expect("stamped");
    assert!(t <= late_by() && raw, "the clock's own reading, raw: {t}");
    sim.specs[0].hold_input.store(false, SeqCst);
    sim.run_until(late_by() + 5 * 60, 30);
    signs_in_the_normal_window(&mut sim, &keys);
}
