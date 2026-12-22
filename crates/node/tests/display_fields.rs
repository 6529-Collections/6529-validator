//! The fields every screen and `validator status` read instead of working
//! them out (inventory D1, D3, D4; `node_api::display`): `data.history_held`,
//! `tor.use` and `day`, and the numbers behind the history's note
//! (`history_peers_needed`, `history_peers_connected`,
//! `history_waits_for_day`), as a running node serves them.

mod common;

use common::*;
use node_api::display::{DayState, TorUse};
use node_api::status::{STAGE_BEING_SIGNED, STAGE_PEERS};
use node_api::Clock;
use protocol::messages::boundary;

/// A node joining a running network: the history isn't held, then it is,
/// and at every pass the one answer agrees with the setup step the node
/// lists. Tor is off on a test network, so `tor.use` says so at every pass.
#[test]
fn a_joiner_says_once_whether_it_holds_the_history() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("display-held", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.start(3);
    let mut seen = vec![];
    let mut days = vec![];
    let end = after_final(D0 + 2);
    while sim.clock.now() < end {
        let next = (sim.clock.now() + 4 * 3600).min(end);
        sim.run_until(next, 600);
        let s = sim.node(3).status_api().status();
        let pending = s.setup_pending.iter().any(|p| p == "HISTORY");
        assert_eq!(s.data.history_held, Some(!pending), "{:?} {:?}", s.data, s.setup_pending);
        assert_eq!(s.history_held(), !pending);
        if s.data.history_held == Some(true) {
            assert_eq!(s.data.history_stage, None, "no stage once it is held: {:?}", s.data);
        }
        assert_eq!(s.tor.r#use, Some(TorUse::Off), "{:?}", s.tor);
        // The day's state is there at every pass; without the history it
        // is never a signed day's.
        let day = s.day.expect("the day's state");
        if s.data.history_held == Some(false) {
            assert!(
                matches!(day.state, DayState::Syncing | DayState::Launch | DayState::Joining | DayState::Waiting),
                "{day:?}"
            );
        }
        seen.push(s.data.history_held);
        days.push(day.state);
    }
    assert_eq!(seen.first(), Some(&Some(false)), "not held at first: {seen:?}");
    assert_eq!(seen.last(), Some(&Some(true)), "held once agreed and checked: {seen:?}");
    assert!(
        days.iter()
            .any(|d| matches!(d, DayState::InCertificate | DayState::Final | DayState::Sent | DayState::Sending)),
        "it signs once it holds the history: {days:?}"
    );
}

/// The history's wait in numbers, from the join machine: a joiner with no
/// peer says how many validators it needs and how many it has; once linked
/// and held, neither.
#[test]
fn a_joiner_waiting_on_peers_gives_the_numbers() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("display-join-peers", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0) + 1800, 600);
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    sim.start(3);
    let t0 = sim.clock.now();
    sim.run_until(t0 + 3600, 120);
    let d = sim.node(3).status_api().status().data;
    assert_eq!(d.history_stage.as_deref(), Some(STAGE_PEERS), "{d:?}");
    let numbers = (d.history_peers_needed, d.history_peers_connected, d.history_waits_for_day);
    assert_eq!(numbers, (Some(2), Some(0), None), "{d:?}");
    sim.bus.set_links(&[3], &[0, 1, 2], true);
    sim.run_until(after_final(D0 + 1), 600);
    let d = sim.node(3).status_api().status().data;
    assert_eq!(d.history_held, Some(true), "{d:?}");
    let numbers = (d.history_peers_needed, d.history_peers_connected, d.history_waits_for_day);
    assert_eq!(numbers, (None, None, None), "{d:?}");
}

/// Before the network's first certificate is final, the joiner waits for
/// that day: the day is given, with the validators it needs.
#[test]
fn a_joiner_waiting_on_the_first_certificate_gives_its_day() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("display-join-day", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.start(3);
    sim.run_until(boundary(D0) + 12 * 3600, 600);
    let d = sim.node(3).status_api().status().data;
    assert_eq!(d.history_stage.as_deref(), Some(STAGE_BEING_SIGNED), "{d:?}");
    let numbers = (d.history_peers_needed, d.history_peers_connected, d.history_waits_for_day);
    assert_eq!(numbers, (Some(2), None, Some(D0)), "{d:?}");
}
