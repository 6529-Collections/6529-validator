//! A day's state across restarts and clock trouble, in whole simulated
//! networks: what the cycle machine (`node_api::sm::cycle`) promises once
//! it runs inside the node. Each test reproduces a way the day's state went
//! wrong before it.

mod common;

use common::*;
use node_api::ports::{Store, TopicKind};
use node_api::status::ControlCommand;
use node_api::status::Outcome;
use node_api::types::{CycleState, WaitReason};
use node_api::{Clock, ClockHealth};
use protocol::ce::TopLevel;
use protocol::messages::{boundary, flags, CycleReport};

/// No machine of `sim` took a step its table has no row for: neither in
/// the process's queue nor as an alert, once a driver raises them. The
/// queue is the process's, so a test can take another test's steps; then
/// that test fails, not this one, and no illegal step goes unseen (the
/// nodes step only while their test runs).
fn no_illegal(sim: &Sim) {
    let taken = node_api::sm::take_illegal();
    assert!(taken.moves.is_empty(), "illegal steps: {:?}", taken.moves);
    for (i, n) in sim.nodes.iter().enumerate() {
        let Some(n) = n else { continue };
        let alerts = n.status_api().status().alerts;
        assert!(!alerts.iter().any(|a| a.code == node_api::sm::ILLEGAL_TRANSITION), "node {i}: {alerts:?}");
    }
}

const SYNC: ClockHealth = ClockHealth::Synchronized { offset_secs: 0, sources: 1 };

#[test]
fn a_late_judgement_survives_a_restart() {
    // Node 0's data source has B_N + 1 final only at t_N + 20 h: the day is
    // LATE for it if it saw "not final" by t_N + 18 h. It sees that, is
    // stopped, and starts again after the block is final. Before, the
    // restart forgot what it saw, took the normal window, already closed,
    // and missed the day.
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].withhold = vec![D0];
    let mut sim = Sim::new("late-restart", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let late_by = boundary(D0) + keys::provisional::LATE_IF_NOT_FINAL_BY_SECS;
    sim.run_until(late_by + 60, 60);
    assert_eq!(sim.record(0, D0).waiting, Some(WaitReason::WaitingFinality));
    sim.kill(0);
    sim.run_until(boundary(D0) + 20 * 3600 + 120, 600);
    sim.start(0);
    sim.run_until(boundary(D0) + 21 * 3600, 60);
    let r = sim.record(0, D0);
    assert!(r.window.late, "the restart kept the LATE judgement: {r:?}");
    assert_eq!(r.state, CycleState::Signed, "{r:?}");
    no_illegal(&sim);
}

/// Node 0's data source has B_N + 1 final only at t_N + 20 h, and it saw
/// "not final" after t_N + 18 h on a trusted clock: the day is LATE for it.
/// Its clock then can't be checked when the block turns final: its
/// references lapsed (`vouches`: the last one still vouches for the time)
/// or there is none at all. It still takes the LATE window, and signs in it
/// once the clock is checked again. Before, the finality time on a clock
/// that couldn't be checked was capped at B_N + 1's own timestamp (t_N +
/// 12 s), so the day took its normal window, long closed, and was never
/// signed (consensus review R1).
fn late_day_with_the_clock_unchecked_at_finality(tag: &str, vouches: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].withhold = vec![D0];
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let late_by = boundary(D0) + keys::provisional::LATE_IF_NOT_FINAL_BY_SECS;
    sim.run_until(late_by + 120, 60);
    assert_eq!(sim.record(0, D0).waiting, Some(WaitReason::WaitingFinality));
    // From 19:00 the clock can't be checked, through the moment the block
    // turns final (20:00) and the next hour.
    sim.run_until(boundary(D0) + 19 * 3600, 600);
    *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Unknown);
    sim.specs[0].vouches.store(vouches, SeqCst);
    sim.run_until(boundary(D0) + 21 * 3600, 60);
    let r = sim.record(0, D0);
    assert!(r.window.late, "LATE with the clock unchecked at finality: {r:?}");
    assert!(sim.published_votes(&kid(&keys[0]), D0).is_empty(), "nothing signs unchecked: {r:?}");
    // Checked again: it signs in the LATE window.
    *sim.specs[0].health.lock().unwrap() = None;
    sim.specs[0].vouches.store(false, SeqCst);
    sim.run_until(boundary(D0) + 22 * 3600, 60);
    let r = sim.record(0, D0);
    assert_eq!(r.state, CycleState::Signed, "{r:?}");
    assert_eq!(sim.published_votes(&kid(&keys[0]), D0).len(), 1);
    no_illegal(&sim);
}

#[test]
fn a_late_day_stays_late_when_the_clock_lost_its_references_at_finality() {
    late_day_with_the_clock_unchecked_at_finality("late-unchecked-vouched", true);
}

#[test]
fn a_late_day_stays_late_when_the_clock_has_no_reference_at_finality() {
    late_day_with_the_clock_unchecked_at_finality("late-unchecked-none", false);
}

/// Consensus review R1's narrow path, closed in rc.15. Node 0 sees B_N + 1
/// "not final" four minutes before the late time, on a trusted clock. A
/// minute later its wall clock is set two minutes ahead (no reference
/// describes it any more), and a minute after that its last reference
/// stops vouching. The block is final on the chain thirty seconds before
/// the late time; its source first sees it then, when the clock reads two
/// minutes ahead, after the late time. Before, the finality time then read
/// the clock as it was, and the day was LATE though its block was
/// final in time; now the stamp is the last time the references vouched
/// for, carried by monotonic time, when the source takes it: the normal
/// window, signed once the clock is checked.
/// (The sim's poll asks no beacon head, so this is the case where the light
/// client syncs and every head fails: in the real node a head that answers
/// at that poll ends the hold and corrects the stamp at once.)
#[test]
fn a_clock_set_ahead_as_its_references_lapse_makes_no_day_late() {
    use std::sync::atomic::Ordering::SeqCst;
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[0].chain_time = true;
    specs[0].finality_delay = keys::provisional::LATE_IF_NOT_FINAL_BY_SECS - 30;
    specs[0].vouches.store(true, SeqCst);
    let mut sim = Sim::new("late-r1", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let late_by = boundary(D0) + keys::provisional::LATE_IF_NOT_FINAL_BY_SECS;
    sim.run_until(late_by - 240, 60);
    assert_eq!(sim.record(0, D0).waiting, Some(WaitReason::WaitingFinality));
    // The wall clock set two minutes ahead.
    *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Unknown);
    sim.specs[0].ahead.store(120, SeqCst);
    sim.run_until(late_by - 180, 30);
    // The last reference stops vouching.
    sim.specs[0].vouches.store(false, SeqCst);
    sim.run_until(late_by + 15 * 60, 30);
    let r = sim.record(0, D0);
    assert!(
        r.finalized_unix.is_some_and(|t| t <= late_by),
        "stamped by the last time the references vouched for, carried, not the clock: {r:?}"
    );
    assert!(!r.window.late, "the block was final in time: {r:?}");
    // Checked again: it signs in the normal window.
    *sim.specs[0].health.lock().unwrap() = None;
    sim.specs[0].ahead.store(0, SeqCst);
    sim.run_until(late_by + 30 * 60, 60);
    let r = sim.record(0, D0);
    assert_eq!(r.state, CycleState::Signed, "{r:?}");
    assert_eq!(sim.published_votes(&kid(&keys[0]), D0).len(), 1);
    no_illegal(&sim);
}

/// A start through a slow Tor: node 0 restarts ten minutes after B_N + 1
/// is final, with no reference, and its beacon servers aren't asked for
/// their heads for twenty minutes. The days' time holds all that while, not
/// ten minutes from the start, so no day takes its input on the clock's own
/// word; it follows the clock ten minutes after the first ask. With the
/// servers never asked (the light client never syncs), it holds an hour
/// from the start, then follows the clock: a validator whose servers are
/// all out still finalizes its days.
fn slow_start(tag: &str, asked_after: Option<u64>) {
    use std::sync::atomic::Ordering::SeqCst;
    let (specs, ids, keys) = equal(3, 1_000);
    *specs[0].health.lock().unwrap() = Some(ClockHealth::Unknown);
    specs[0].asked.store(false, SeqCst);
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let input = |sim: &Sim| sim.node(0).status_api().cycle(D0).and_then(|c| c.record.finalized_unix);
    sim.run_until(boundary(D0) - 3000, 60);
    sim.kill(0);
    let started = boundary(D0) + 1500;
    sim.run_until(started, 300);
    sim.start(0);
    let (asked_at, follows) = match asked_after {
        Some(a) => (started + a, started + a + 600),
        None => (u64::MAX, started + 3600),
    };
    sim.run_until(follows.min(asked_at) - 60, 60);
    assert_eq!(input(&sim), None, "held while the servers weren't asked");
    if asked_at < follows {
        sim.specs[0].asked.store(true, SeqCst);
    }
    sim.run_until(follows - 60, 60);
    assert_eq!(input(&sim), None, "held until {follows}");
    sim.run_until(follows + 120, 60);
    assert!(input(&sim).is_some(), "then the days follow the clock");
    assert!(sim.record(1, D0).finalized_unix.is_some(), "the others never held");
    no_illegal(&sim);
}

#[test]
fn a_slow_start_holds_the_days_until_the_beacon_servers_were_asked() {
    slow_start("slow-start", Some(1200));
}

#[test]
fn a_start_whose_beacon_servers_are_never_asked_follows_the_clock_an_hour_on() {
    slow_start("slow-start-never", None);
}

/// The day's final certificate and level on node `i`: certified, final.
fn final_level(sim: &Sim, i: usize, day: u32) -> String {
    let r = sim.record(i, day);
    assert_eq!(r.state, CycleState::Certified, "node {i} cycle {day}: {r:?}");
    let c = r.certificate.unwrap_or_else(|| panic!("node {i} cycle {day} holds no certificate"));
    assert!(c.flags.iter().any(|f| f == "FINAL"), "node {i} cycle {day}: {:?}", c.flags);
    c.level
}

#[test]
fn clocks_no_validator_can_check_never_hold_the_networks_day_back() {
    // Every validator signs, then none can check its clock (the Ethereum
    // servers that give the references are out). The day's final
    // certificate is the network's, and comes on time on every validator,
    // STRONG; only each validator's own close waits for its clock, and its
    // record says so.
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("clock-all", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3600, 300);
    assert_eq!(sim.record(0, D0).state, CycleState::Signed);
    sim.clock.set_health(ClockHealth::Unknown);
    sim.run_until(after_final(D0) + 600, 600);
    for i in 0..3 {
        assert_eq!(final_level(&sim, i, D0), "STRONG", "node {i}");
        assert_eq!(sim.record(i, D0).waiting, Some(WaitReason::Clock), "node {i}'s close waits for its clock");
    }
    // The clocks are checked again: the closes run.
    sim.clock.set_health(SYNC);
    sim.run_until(sim.clock.now() + 1800, 300);
    for i in 0..3 {
        assert_eq!(sim.record(i, D0).waiting, None, "node {i}");
    }
    no_illegal(&sim);
}

/// `n` validators of equal weight, the clocks of `untrusted` of them never
/// checked from before the day's window opens: the others sign, and the
/// day is final on every validator at its final time, whatever its level.
fn day_with_untrusted(tag: &str, n: usize, untrusted: &[usize]) -> Sim {
    let (specs, ids, keys) = equal(n, 1_000);
    for &i in untrusted {
        *specs[i].health.lock().unwrap() = Some(ClockHealth::Unknown);
    }
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0) + 600, 600);
    for i in 0..n {
        let r = sim.record(i, D0);
        let signed = r.keys[0].outcome == Outcome::Signed;
        assert_eq!(signed, !untrusted.contains(&i), "node {i}: {r:?}");
    }
    sim
}

#[test]
fn a_quarter_of_the_weight_unchecked_before_signing_the_day_is_strong_on_time() {
    let sim = day_with_untrusted("clock-quarter", 4, &[3]);
    for i in 0..4 {
        assert_eq!(final_level(&sim, i, D0), "STRONG", "node {i}");
    }
    no_illegal(&sim);
}

#[test]
fn a_third_of_the_weight_unchecked_before_signing_the_day_is_final_on_time() {
    let sim = day_with_untrusted("clock-third", 3, &[2]);
    let levels: Vec<String> = (0..3).map(|i| final_level(&sim, i, D0)).collect();
    assert!(levels.iter().all(|l| *l == levels[0]), "every validator says the same: {levels:?}");
    no_illegal(&sim);
}

#[test]
fn more_than_a_third_unchecked_before_signing_the_day_is_still_final_on_time() {
    let sim = day_with_untrusted("clock-half", 4, &[2, 3]);
    let levels: Vec<String> = (0..4).map(|i| final_level(&sim, i, D0)).collect();
    assert!(levels.iter().all(|l| *l == levels[0]), "every validator says the same: {levels:?}");
    // And the next day goes on: nothing waits for the clocks.
    let mut sim = sim;
    sim.run_until(after_final(D0 + 1) + 600, 900);
    for i in 0..4 {
        final_level(&sim, i, D0 + 1);
    }
    no_illegal(&sim);
}

#[test]
fn a_clock_stepped_back_after_the_close_signs_nothing() {
    // Node 1 is paused through its window, which closes on a trusted clock.
    // Its clock is then stepped back into the window and it resumes. Before,
    // the window was open again by the clock and the key signed a day whose
    // close had run and whose NOT_SIGNED report was out.
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("step-back", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(1).status_api().control(ControlCommand::PauseSigning).unwrap();
    let closes = boundary(D0) + 19 * 3600;
    sim.run_until(closes + 600, 300);
    assert_eq!(sim.record(1, D0).state, CycleState::NotSigned);
    sim.node(1).status_api().control(ControlCommand::ResumeSigning).unwrap();
    sim.clock.set(closes - 3600);
    for _ in 0..10 {
        sim.clock.advance(60);
        sim.step();
    }
    let r = sim.record(1, D0);
    assert_eq!(r.state, CycleState::NotSigned, "{r:?}");
    assert_eq!(r.keys[0].outcome, Outcome::NotSigned);
    assert!(sim.published_votes(&kid(&keys[1]), D0).is_empty(), "no vote after the close");
    no_illegal(&sim);
}

/// Node 1's key is paused. Three hours before the close its clock runs
/// ahead, past the day's final time, and can't be trusted, for `secs`:
/// the references put it off by as much (`off`), or none describes it and
/// the last one vouches for the right time (`vouches`), or neither. Then
/// the clock is set right and the key resumed: it signs, and the day is
/// final on every validator. Before, the clock ahead took the day to its
/// final step: certified with the others' certificate, so the key could no
/// longer sign.
fn ahead_then_set_right(tag: &str, off: bool, vouches: bool, secs: u64) {
    use std::sync::atomic::Ordering::SeqCst;
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(1).status_api().control(ControlCommand::PauseSigning).unwrap();
    let closes = boundary(D0) + 19 * 3600;
    sim.run_until(closes - 3 * 3600, 600);
    let ahead = after_final(D0) + 3600 - sim.clock.now();
    let health = if off { ClockHealth::Off { offset_secs: -(ahead as i64) } } else { ClockHealth::Unknown };
    *sim.specs[1].health.lock().unwrap() = Some(health);
    sim.specs[1].vouches.store(vouches, SeqCst);
    sim.specs[1].ahead.store(ahead as i64, SeqCst);
    let sent_before = sim.published(TopicKind::Certs).len();
    sim.run_until(sim.clock.now() + secs, 60);
    let r = sim.record(1, D0);
    assert_ne!(r.state, CycleState::Certified, "the clock ahead finalized nothing: {r:?}");
    assert!(reports_of(&sim, 1, D0).is_empty(), "and closed nothing");
    let flagged = certs_sent(&sim, 1, D0, sent_before).into_iter().filter(|c| c.has(flags::FINAL)).count();
    assert_eq!(flagged, 0, "no certificate it sent then says FINAL");
    // Set right.
    sim.specs[1].ahead.store(0, SeqCst);
    sim.specs[1].vouches.store(false, SeqCst);
    *sim.specs[1].health.lock().unwrap() = None;
    sim.node(1).status_api().control(ControlCommand::ResumeSigning).unwrap();
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
    let r = sim.record(1, D0);
    assert_eq!(r.state, CycleState::Signed, "{r:?}");
    assert_eq!(r.keys[0].outcome, Outcome::Signed);
    assert_eq!(sim.published_votes(&kid(&keys[1]), D0).len(), 1);
    sim.run_until(after_final(D0) + 600, 600);
    let levels: Vec<String> = (0..3).map(|i| final_level(&sim, i, D0)).collect();
    assert!(levels.iter().all(|l| *l == levels[0]), "every validator says the same: {levels:?}");
    no_illegal(&sim);
}

#[test]
fn a_clock_ahead_that_the_references_put_off_finalizes_nothing_early() {
    // A wrong time zone: the references say how far off the clock is, and
    // the day's time follows them.
    ahead_then_set_right("ahead-off", true, false, 3600);
}

#[test]
fn a_clock_set_ahead_since_its_last_reference_finalizes_nothing_early() {
    // Set ahead by hand: no reference describes the clock any more, but the
    // last one, carried by monotonic time, vouches for the time.
    ahead_then_set_right("ahead-vouched", false, true, 3600);
}

#[test]
fn a_clock_ahead_with_no_reference_holds_the_day_for_ten_minutes() {
    // No reference at all: the day's time holds while one may come back,
    // and the clock is set right within that.
    ahead_then_set_right("ahead-unknown", false, false, 480);
}

#[test]
fn a_computation_that_keeps_failing_is_said_and_clears_once_it_works() {
    // Node 2's computation of the day panics every time. From the third
    // start it says so (COMPUTE_STUCK), across a restart, which keeps the
    // count; once it works, the alert goes. Before, the panics repeated
    // without a word, and a restart started the count again.
    let (mut specs, ids, keys) = equal(3, 1_000);
    specs[2].panic_days = vec![D0];
    let mut sim = Sim::new("stuck", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let stuck = |sim: &Sim| {
        sim.node(2).status_api().alerts().iter().any(|a| a.code == "COMPUTE_STUCK" && a.cycle_day == Some(D0))
    };
    sim.run_until(boundary(D0) + 4 * 3600, 300);
    assert!(stuck(&sim), "{:?}", sim.node(2).status_api().alerts());
    sim.kill(2);
    sim.start(2);
    // The first try after the restart says it again: the count was kept
    // (a count that started again would need three more tries).
    for _ in 0..2 {
        sim.clock.advance(60);
        sim.step();
    }
    assert!(stuck(&sim), "after a restart: {:?}", sim.node(2).status_api().alerts());
    sim.kill(2);
    sim.specs[2].panic_days.clear();
    sim.start(2);
    sim.run_until(sim.clock.now() + 3600, 300);
    assert!(!stuck(&sim), "worked out: {:?}", sim.node(2).status_api().alerts());
    assert_eq!(sim.record(2, D0).state, CycleState::Signed);
    no_illegal(&sim);
}

#[test]
fn a_second_root_after_a_restart_stops_the_day() {
    // Node 1 works out the day with its key paused, restarts, and works it
    // out again with another root. The day stops: NONDETERMINISM, and the
    // key, resumed, signs nothing: the first root is on disk with the day's
    // state, so a restart can't forget it.
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("second-root", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(1).status_api().control(ControlCommand::PauseSigning).unwrap();
    sim.run_until(boundary(D0) + 3600, 600);
    let first = sim.record(1, D0).cycle_root.expect("worked out");
    sim.kill(1);
    sim.specs[1] = sim.specs[1].clone().faults(&format!("wrong_root_days = [{D0}]"));
    sim.start(1);
    sim.node(1).status_api().control(ControlCommand::ResumeSigning).unwrap();
    sim.run_until(sim.clock.now() + 2 * 3600, 300);
    let r = sim.record(1, D0);
    assert_eq!(r.cycle_root.as_deref(), Some(first.as_str()), "the first root is kept");
    assert!(sim.node(1).status_api().alerts().iter().any(|a| a.code == "NONDETERMINISM"));
    assert_ne!(r.keys[0].outcome, Outcome::Signed, "{r:?}");
    assert!(sim.published_votes(&kid(&keys[1]), D0).is_empty(), "no vote on a stopped day");
    no_illegal(&sim);
}

#[test]
fn a_network_restarted_after_the_final_time_keeps_its_final_certificates() {
    // Every node stops once the next day is final and starts again (the
    // devnet's S16): each still shows both days CERTIFIED with a FINAL,
    // STRONG certificate, before its first pass and after it.
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("restart-final", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1) + 1800, 600);
    for i in 0..4 {
        for d in [D0, D0 + 1] {
            assert_eq!(final_level(&sim, i, d), "STRONG", "node {i} cycle {d} before");
        }
    }
    for i in 0..4 {
        sim.kill(i);
    }
    for i in 0..4 {
        sim.start(i);
    }
    let check = |sim: &Sim, when: &str| {
        for i in 0..4 {
            for d in [D0, D0 + 1] {
                assert_eq!(final_level(sim, i, d), "STRONG", "node {i} cycle {d} {when}");
            }
        }
    };
    check(&sim, "at the start");
    for _ in 0..3 {
        sim.clock.advance(60);
        sim.step();
    }
    check(&sim, "after the first passes");
    no_illegal(&sim);
}

#[test]
fn an_upgrade_restarted_before_its_clock_is_checked_keeps_its_final_certificates() {
    // As above, but the cycle files are as an older release wrote them (no
    // saved state) and the clocks have no reference yet at the start, as on
    // every real start, so the days' time holds for a while. Before, a
    // certified day taken from such a file started at its open time: its
    // stored FINAL certificate was taken back without FINAL, sent so, and
    // kept so.
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("upgrade-final", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1) + 1800, 600);
    for i in 0..4 {
        sim.kill(i);
    }
    for i in 0..4 {
        let dir = sim.dirs[i].store().join("cycles");
        for f in std::fs::read_dir(&dir).unwrap() {
            let p = f.unwrap().path();
            let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            v.as_object_mut().unwrap().remove("machine");
            std::fs::write(&p, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        }
        *sim.specs[i].health.lock().unwrap() = Some(ClockHealth::Unknown);
    }
    let sent_before = sim.published(TopicKind::Certs).len();
    for i in 0..4 {
        sim.start(i);
    }
    let check = |sim: &Sim, when: &str| {
        for i in 0..4 {
            for d in [D0, D0 + 1] {
                assert_eq!(final_level(sim, i, d), "STRONG", "node {i} cycle {d} {when}");
                let unflagged = certs_sent(sim, i, d, sent_before).into_iter().filter(|c| !c.has(flags::FINAL)).count();
                assert_eq!(unflagged, 0, "node {i} cycle {d} {when}: a certificate sent without FINAL");
            }
        }
    };
    check(&sim, "at the start");
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
    check(&sim, "while the days' time holds");
    for i in 0..4 {
        *sim.specs[i].health.lock().unwrap() = None;
    }
    for _ in 0..3 {
        sim.clock.advance(60);
        sim.step();
    }
    check(&sim, "once the clocks are checked");
    no_illegal(&sim);
}

/// Stops every node and starts it again as if upgraded from the release
/// before this one: each cycle file without its saved state, `edit` making
/// the odd shapes that release could leave, and every clock with no
/// reference yet. Returns how many certificates the bus held at the stop.
fn restart_as_upgraded(sim: &mut Sim, edit: impl Fn(usize, u32, &mut serde_json::Value)) -> usize {
    let n = sim.nodes.len();
    for i in 0..n {
        sim.kill(i);
    }
    for i in 0..n {
        let dir = sim.dirs[i].store().join("cycles");
        for f in std::fs::read_dir(&dir).unwrap() {
            let p = f.unwrap().path();
            let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            v.as_object_mut().unwrap().remove("machine");
            let day = v["day"].as_u64().unwrap() as u32;
            edit(i, day, &mut v);
            std::fs::write(&p, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        }
        *sim.specs[i].health.lock().unwrap() = Some(ClockHealth::Unknown);
    }
    let sent = sim.published(TopicKind::Certs).len();
    for i in 0..n {
        sim.start(i);
    }
    sent
}

/// Five passes with the clocks unchecked (inside the days' time hold), then
/// the clocks checked and five more.
fn unchecked_then_checked(sim: &mut Sim, between: impl Fn(&Sim)) {
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
    between(sim);
    for i in 0..sim.nodes.len() {
        *sim.specs[i].health.lock().unwrap() = None;
    }
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
}

#[test]
fn every_day_an_older_release_left_comes_through_the_upgrade() {
    // Five validators, upgraded three times from records with no saved
    // state, each start with the clocks unchecked, then checked:
    // - in the day's window: four keys signed (SIGNED), one paused
    //   (NOT_SIGNED), one day still being worked out (COMPUTING: node 2's
    //   computation failed until the upgrade);
    // - after the close, before the final time, with a NOT_SIGNED day
    //   still saying it waits (node 1), an odd shape it could leave;
    // - the next day waiting to be LATE (its block not final by 18:00),
    //   with the first day CERTIFIED and FINAL, and on node 1 the other odd
    //   shape: a day it didn't sign CERTIFIED with no certificate anywhere
    //   (the older release certified such a day at its final time).
    // No key signs a day twice, no signature is lost, no day sends a second
    // report, every FINAL certificate stays FINAL and none goes out without
    // it, and every record still reads with the record's own fields alone,
    // as the older release reads it.
    let (mut specs, ids, keys) = equal(5, 1_000);
    specs[2].panic_days = vec![D0];
    for s in &mut specs {
        s.withhold = vec![D0 + 1];
    }
    let mut sim = Sim::new("upgrade-every", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(1).status_api().control(ControlCommand::PauseSigning).unwrap();
    let votes = |sim: &Sim, d: u32| (0..5).map(|i| sim.published_votes(&kid(&keys[i]), d).len()).collect::<Vec<_>>();
    let once = |sim: &Sim, d: u32, when: &str| {
        for (i, n) in votes(sim, d).into_iter().enumerate() {
            assert!(n <= 1, "key {i} signed cycle {d} {n} times {when}");
        }
        for i in 0..5 {
            assert!(reports_of(sim, i, d).len() <= 1, "node {i} sent two reports of cycle {d} {when}");
        }
    };

    // 1. In D0's window.
    sim.run_until(boundary(D0) + 3 * 3600, 600);
    assert_eq!(sim.record(0, D0).state, CycleState::Signed);
    assert_eq!(sim.record(1, D0).state, CycleState::NotSigned);
    assert_eq!(sim.record(2, D0).state, CycleState::Computing);
    let before = votes(&sim, D0);
    sim.specs[2].panic_days.clear();
    restart_as_upgraded(&mut sim, |_, _, _| {});
    unchecked_then_checked(&mut sim, |sim| {
        assert_eq!(votes(sim, D0), before, "nothing signs unchecked");
        assert_eq!(sim.record(2, D0).cycle_root, None, "nothing is worked out while the days' time holds");
    });
    once(&sim, D0, "after the first upgrade");
    assert_eq!(votes(&sim, D0), vec![1, 0, 1, 1, 1], "node 2 signs once it works out the day; the rest keep theirs");

    // 2. After D0's close, before its final time.
    sim.run_until(boundary(D0) + 19 * 3600 + 600, 600);
    assert_eq!(reports_of(&sim, 1, D0).len(), 1, "node 1's close sent its report");
    restart_as_upgraded(&mut sim, |i, d, v| {
        if d == D0 && i == 1 {
            v["waiting"] = "WAITING_FINALITY".into();
        }
    });
    unchecked_then_checked(&mut sim, |_| {});
    once(&sim, D0, "after the second upgrade");
    let offline = sim.node(1).status_api().alerts().into_iter().any(|a| a.code == "OFFLINE");
    assert!(!offline, "a paused key is not a computer that was off");

    // 3. D0 final; D0 + 1 waiting to be LATE.
    sim.run_until(boundary(D0 + 1) + keys::provisional::LATE_IF_NOT_FINAL_BY_SECS + 1800, 600);
    for i in 0..5 {
        assert_eq!(final_level(&sim, i, D0), "STRONG", "node {i} before the third upgrade");
    }
    let certs1 = sim.dirs[1].store().join("objects").join(D0.to_string()).join("certificates");
    let sent = restart_as_upgraded(&mut sim, |i, d, v| {
        if d == D0 && i == 1 {
            v["certificate"] = serde_json::Value::Null;
            let _ = std::fs::remove_dir_all(&certs1);
        }
    });
    let held = |sim: &Sim, when: &str| {
        for i in 0..5 {
            // Node 1's odd day stays as the older release left it: nothing
            // to keep, nothing to send, never signed.
            if i == 1 {
                assert_eq!(sim.record(1, D0).keys[0].outcome, Outcome::NotSigned, "{when}");
                assert!(certs_sent(sim, 1, D0, sent).is_empty(), "{when}");
                continue;
            }
            assert_eq!(final_level(sim, i, D0), "STRONG", "node {i} cycle {D0} {when}");
            let unflagged = certs_sent(sim, i, D0, sent).into_iter().filter(|c| !c.has(flags::FINAL)).count();
            assert_eq!(unflagged, 0, "node {i} sent cycle {D0} without FINAL {when}");
        }
    };
    held(&sim, "at the start");
    unchecked_then_checked(&mut sim, |sim| held(sim, "while unchecked"));
    held(&sim, "once checked");

    // To D0 + 1's LATE final time: everything final, everywhere the same.
    sim.run_until(after_final(D0 + 2) + 1800, 900);
    for d in [D0, D0 + 1] {
        let levels: Vec<String> = (0..5).filter(|i| d != D0 || *i != 1).map(|i| final_level(&sim, i, d)).collect();
        assert!(levels.iter().all(|l| *l == levels[0]), "cycle {d}: {levels:?}");
        once(&sim, d, "at the end");
    }
    assert!(sim.record(0, D0 + 1).window.late, "D0 + 1 signed in the next day's window");
    let c = sim.record(0, D0).certificate.unwrap();
    assert_eq!(c.signing_accounts, 4, "every signature kept: {c:?}");

    // Every record this build wrote reads with the record's own fields
    // alone (`Store::cycle`, which skips the saved state as the older
    // release's reader does).
    for i in 0..5 {
        let store = node::FileStore::open_existing(&sim.dirs[i].store()).unwrap();
        for d in store.cycle_days().unwrap() {
            assert!(store.cycle(d).unwrap().is_some(), "node {i} cycle {d}");
        }
    }
    no_illegal(&sim);
}

#[test]
fn a_day_stopped_before_its_final_time_and_started_after_it_unchecked_sends_nothing_unfinal() {
    // Node 0 signs and stops after the close, before the final time; the
    // others make the day final. It starts again after the final time with
    // no clock reference yet: while the days' time holds it sends no
    // certificate of the day without FINAL and takes nothing back from its
    // store as of before the final time; once the clock is checked the day
    // is final here too.
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("stop-final-unchecked", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 19 * 3600 + 600, 600);
    assert_eq!(sim.record(0, D0).state, CycleState::Signed);
    sim.kill(0);
    sim.run_until(after_final(D0) + 1800, 600);
    *sim.specs[0].health.lock().unwrap() = Some(ClockHealth::Unknown);
    let sent = sim.published(TopicKind::Certs).len();
    sim.start(0);
    let unfinal = |sim: &Sim| certs_sent(sim, 0, D0, sent).into_iter().filter(|c| !c.has(flags::FINAL)).count();
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
    assert_eq!(unfinal(&sim), 0, "nothing without FINAL while the days' time holds");
    *sim.specs[0].health.lock().unwrap() = None;
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
    assert_eq!(final_level(&sim, 0, D0), "STRONG");
    assert_eq!(unfinal(&sim), 0, "nor after");
    assert_eq!(sim.published_votes(&kid(&keys[0]), D0).len(), 1);
    no_illegal(&sim);
}

#[test]
fn a_day_without_a_certificate_is_never_certified() {
    // Node 1's key has no grant: it signs nothing, and alone with no peer
    // it holds no vote. Before, the final time made the day CERTIFIED with
    // no certificate.
    let (specs, ids, keys) = equal(2, 1_000);
    let grants = grants_for(&devnet(), &ids[..1], &keys[..1]);
    let mut sim = Sim::new("no-cert", specs, ids, grants);
    sim.bus.set_links(&[0], &[1], false);
    sim.run_until(after_final(D0) + 600, 900);
    let r = sim.record(1, D0);
    assert!(r.certificate.is_none(), "{r:?}");
    assert_eq!(r.state, CycleState::NotSigned, "{r:?}");
    assert_eq!(r.waiting, None, "a NOT_SIGNED day waits for nothing");
    no_illegal(&sim);
}

/// The certificates of cycle `day` node `i` sent, after the first `from`
/// certificates on the bus.
fn certs_sent(sim: &Sim, i: usize, day: u32, from: usize) -> Vec<protocol::messages::Certificate> {
    sim.published(TopicKind::Certs)
        .into_iter()
        .skip(from)
        .filter(|(n, _)| *n == i)
        .filter_map(|(_, ce)| protocol::messages::Certificate::decode(&ce).ok())
        .filter(|c| c.cycle_day == day)
        .collect()
}

/// Node `i`'s reports of cycle `day`, each once (a report sent again is
/// the same bytes; a second close would make a new one).
fn reports_of(sim: &Sim, i: usize, day: u32) -> std::collections::BTreeSet<Vec<u8>> {
    sim.published(TopicKind::Reports)
        .into_iter()
        .filter(|(n, ce)| *n == i && CycleReport::decode(ce).is_ok_and(|r| r.cycle_day == day))
        .map(|(_, ce)| ce)
        .collect()
}

#[test]
fn a_day_closed_before_a_restart_keeps_its_state_and_closes_once() {
    // Node 0 signs; node 1's key is paused through the window, so its close
    // sends a NOT_SIGNED report. Both restart after the close. Before, the
    // close-time steps were a flag in memory: a restart ran them again and
    // node 1 sent a second report of the day.
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("restart-close", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(1).status_api().control(ControlCommand::PauseSigning).unwrap();
    let closes = boundary(D0) + 19 * 3600;
    sim.run_until(closes + 600, 600);
    let before: Vec<_> = (0..2).map(|i| sim.record(i, D0)).collect();
    assert_eq!(before[0].state, CycleState::Signed);
    assert_eq!(before[1].state, CycleState::NotSigned);
    let sent: Vec<_> = (0..2).map(|i| reports_of(&sim, i, D0)).collect();
    assert_eq!(sent[1].len(), 1, "node 1's close sent its report");
    for i in 0..2 {
        sim.kill(i);
        sim.start(i);
    }
    sim.node(1).status_api().control(ControlCommand::ResumeSigning).unwrap();
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
    for i in 0..2 {
        let after = sim.record(i, D0);
        assert_eq!(
            (after.state, after.waiting, after.not_signed),
            (before[i].state, before[i].waiting, before[i].not_signed.clone()),
            "node {i}"
        );
        assert_eq!(reports_of(&sim, i, D0), sent[i], "node {i} closed the day once");
    }
    assert!(sim.published_votes(&kid(&keys[1]), D0).is_empty(), "no vote after the close");
    sim.run_until(after_final(D0), 600);
    assert_eq!(sim.record(0, D0).state, CycleState::Certified);
    no_illegal(&sim);
}

#[test]
fn a_clock_that_cannot_be_checked_jumps_past_the_close_and_ends_no_window() {
    // Node 1's key is paused. Its clock, which can't be checked and has no
    // reference at all, jumps past the close and stays there past the
    // ten minutes the day's time holds for a reference (never past the
    // final time). Then it is checked again, back inside the window, and
    // the key is resumed. A clock that can't be checked never ends a
    // window: the key signs. Before, the jump closed the day for good.
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("jump-untrusted", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(1).status_api().control(ControlCommand::PauseSigning).unwrap();
    sim.run_until(boundary(D0) + 3600, 600);
    *sim.specs[1].health.lock().unwrap() = Some(ClockHealth::Unknown);
    let closes = boundary(D0) + 19 * 3600;
    sim.clock.set(closes + 300);
    for _ in 0..13 {
        sim.clock.advance(60);
        sim.step();
    }
    // The paused key is not signed yet (PAUSED), but the day is not closed:
    // no NOT_SIGNED report, and the record says it waits for the clock.
    let r = sim.record(1, D0);
    assert_eq!(r.waiting, Some(WaitReason::Clock), "{r:?}");
    assert!(reports_of(&sim, 1, D0).is_empty(), "the jump closed nothing");
    // Checked again, inside the window.
    *sim.specs[1].health.lock().unwrap() = None;
    sim.clock.set(closes - 3600);
    sim.node(1).status_api().control(ControlCommand::ResumeSigning).unwrap();
    for _ in 0..5 {
        sim.clock.advance(60);
        sim.step();
    }
    let r = sim.record(1, D0);
    assert_eq!(r.state, CycleState::Signed, "{r:?}");
    assert_eq!(r.keys[0].outcome, Outcome::Signed);
    assert_eq!(sim.published_votes(&kid(&keys[1]), D0).len(), 1);
    sim.run_until(after_final(D0) + 600, 600);
    let levels: Vec<String> = (0..3).map(|i| final_level(&sim, i, D0)).collect();
    assert!(levels.iter().all(|l| *l == levels[0]), "every validator says the same: {levels:?}");
    no_illegal(&sim);
}

#[test]
fn a_whole_network_runs_three_days_with_restarts_and_no_illegal_step() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("no-illegal", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    for day in D0..D0 + 3 {
        sim.run_until(boundary(day) + 3600, 900);
        sim.kill(day as usize % 4);
        sim.run_until(boundary(day) + 10 * 3600, 900);
        sim.start(day as usize % 4);
        sim.run_until(after_final(day), 900);
    }
    for i in 0..4 {
        assert_eq!(sim.record(i, D0).state, CycleState::Certified, "node {i}");
    }
    no_illegal(&sim);
}
