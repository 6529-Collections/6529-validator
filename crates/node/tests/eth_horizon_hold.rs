//! The Ethereum fork horizon in force on a network of equal nodes: a day
//! whose B_N + 1 comes at or after it waits for finality on every node,
//! while the days before it are certified; a rule that moves it later lets
//! the held days in, and every node certifies them and the next alike.

mod common;

use common::*;
use node_api::types::{CycleState, WaitReason};
use node_api::{NetworkKind, NetworkParams};
use protocol::messages::boundary;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;

/// A real hold lasts until a release carries a later rule entry, days and
/// not hours, so the held days pass `t_N + 18 h` and take the P53 §10.2
/// LATE window. Each node's source stamps finality when it first saw it,
/// as `EthSource` does. The horizon moves at `t_{D0+3}`: D0 + 1 and D0 + 2
/// are signed late in D0 + 3's window, D0 + 3 in its own, in order, every
/// node with the same windows. The nodes keep mainnet's horizon rules, on
/// the sim's devnet identity, with the node's own horizon set as the
/// validator sets it. Must fail: the normal window forced, or the later
/// held days left without the wait.
#[test]
fn a_day_past_the_horizon_waits_and_a_later_horizon_lets_it_in() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let h = Arc::new(AtomicU64::new(boundary(D0 + 1)));
    let cell = node_api::EthHorizon::default();
    let read = h.clone();
    cell.set(Arc::new(move |_| read.load(SeqCst)));
    for s in &mut specs {
        s.horizon = Some(cell.clone());
        s.observe = true;
    }
    let mut sim = Sim::new("eth-horizon-hold", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.net = NetworkParams { kind: NetworkKind::Mainnet, ..devnet() };
    for i in 0..4 {
        sim.kill(i);
        sim.start(i);
        let node_read = h.clone();
        sim.node(i).set_eth_horizon(Arc::new(move |_| node_read.load(SeqCst)));
    }
    sim.run_until(boundary(D0 + 3), 60);
    for i in 0..4 {
        let r = sim.record(i, D0);
        assert_eq!(r.state, CycleState::Certified, "node {i}, the day before the horizon: {r:?}");
        for day in D0 + 1..=D0 + 2 {
            let r = sim.record(i, day);
            assert_eq!(r.state, CycleState::Closed, "node {i}, day {day}, past it: {r:?}");
            assert_eq!(r.waiting, Some(WaitReason::WaitingFinality), "node {i}, day {day}: {r:?}");
        }
    }
    h.store(boundary(D0 + 30), SeqCst);
    sim.run_until(after_final(D0 + 3) + 3600, 60);
    for i in 0..4 {
        let mut signed = 0;
        for day in D0 + 1..=D0 + 3 {
            let r = sim.record(i, day);
            assert_eq!(r.state, CycleState::Certified, "node {i}, day {day}: {r:?}");
            assert_eq!(r.window, sim.record(0, day).window, "node {i}, day {day}: the same window as node 0");
            assert_eq!(r.window.late, day < D0 + 3, "node {i}, day {day}: late only if held past t_N + 18 h");
            assert_eq!(r.window.closes, boundary(D0 + 3) + 19 * 3600, "node {i}, day {day}: D0 + 3's close");
            let at = r.keys[0].signed_unix.unwrap_or_else(|| panic!("node {i}, day {day}: {r:?}"));
            assert!(at >= signed, "node {i}, day {day}: signed in order");
            signed = at;
        }
    }
}
