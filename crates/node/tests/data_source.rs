//! The data source as the node shows it: a check that failed keeps what
//! the last one gave and raises DATA_SOURCE until one answers again; a store
//! of Ethereum data that won't open raises DATA_STORE while it lasts.

mod common;

use common::*;
use node_api::ports::HistoryPeers;
use node_api::status::Outcome;
use node_api::types::AlertLevel;
use node_api::Clock;
use node_api::PortError;
use protocol::messages::{boundary, History};
use protocol::reports::Served;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

fn alert(sim: &Sim, i: usize, id: &str) -> Option<node_api::types::Alert> {
    sim.node(i).status_api().alerts().into_iter().find(|a| a.id == id)
}

/// A check that failed for a reason waiting doesn't fix raises DATA_SOURCE
/// and keeps the class, the newest final block and the servers in the
/// status; the first check that answers ends the alert.
#[test]
fn a_failed_check_keeps_the_status_and_its_alert_goes_when_one_answers() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let fail = specs[0].fail_poll.clone();
    let mut sim = Sim::new("data-source", specs, ids, grants);
    let t = sim.clock.now() + 120;
    sim.run_until(t, 30);
    let data = |sim: &Sim| sim.node(0).status_api().status().data;
    let before = data(&sim);
    assert!(before.class.is_some() && before.anchor_number.is_some() && !before.servers.is_empty());
    assert!(before.anchor_block_unix.is_some() && before.failing.is_none());
    *fail.lock().unwrap() = Some("an answer that failed its check".into());
    let t = sim.clock.now() + 60;
    sim.run_until(t, 30);
    assert!(alert(&sim, 0, "DATA_SOURCE").is_some(), "raised");
    let during = data(&sim);
    assert_eq!(
        (during.class, during.anchor_number.is_some(), during.servers.len()),
        (before.class, true, before.servers.len())
    );
    let failing = during.failing.expect("the status says the checks fail");
    assert_eq!(failing.words, "a check that failed");
    assert!(failing.since_unix <= sim.clock.now());
    assert!(!sim.node(0).status_api().status().setup_pending.iter().any(|s| s == "ETHEREUM"), "no setup step again");
    *fail.lock().unwrap() = None;
    let t = sim.clock.now() + 60;
    sim.run_until(t, 30);
    assert!(alert(&sim, 0, "DATA_SOURCE").is_none(), "gone once a check answers");
    assert!(data(&sim).failing.is_none());
}

/// The data source's lasting problem (a store of Ethereum data that won't
/// open) raises DATA_STORE in its words at the next pass, and the pass
/// after it ends lets the alert go.
#[test]
fn data_store_follows_the_sources_trouble() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let trouble = specs[0].trouble.clone();
    let mut sim = Sim::new("data-store", specs, ids, grants);
    sim.step();
    assert!(alert(&sim, 0, "DATA_STORE").is_none());
    *trouble.lock().unwrap() = Some("The validator can't open its Ethereum data.".into());
    sim.step();
    let a = alert(&sim, 0, "DATA_STORE").expect("raised");
    assert_eq!((a.level, a.message.as_str()), (AlertLevel::AL2, "The validator can't open its Ethereum data."));
    let data = sim.node(0).status_api().status().data;
    assert_eq!(data.history_note.as_deref(), Some("The validator can't open its Ethereum data."));
    *trouble.lock().unwrap() = None;
    sim.step();
    assert!(alert(&sim, 0, "DATA_STORE").is_none(), "gone once the store opens");
}

/// The node's own history client, counted.
struct Counted {
    inner: node::history::PeersHistory,
    calls: Arc<AtomicU64>,
}

impl HistoryPeers for Counted {
    fn served(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        self.calls.fetch_add(1, SeqCst);
        self.inner.served(day, peers)
    }
    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError> {
        self.inner.bundle(history)
    }
}

/// A joiner whose store of Ethereum data won't open asks no peer for a
/// history (it could keep none of it), shows no history step or stage,
/// only DATA_STORE's words, and joins once the store opens.
#[test]
fn a_joiner_whose_store_wont_open_asks_for_no_history() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let trouble = specs[3].trouble.clone();
    *trouble.lock().unwrap() = Some("The validator can't open its Ethereum data.".into());
    let mut sim = Sim::new("data-store-join", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    let calls = Arc::new(AtomicU64::new(0));
    let net = Arc::new(SimNet { i: 3, bus: sim.bus.clone() });
    let client = node::history::PeersHistory::new(net, Duration::from_secs(5));
    sim.node(3).set_history_peers(Arc::new(Counted { inner: client, calls: calls.clone() }));
    let t = sim.clock.now() + 3_600;
    sim.run_until(t, 600);
    assert_eq!(calls.load(SeqCst), 0, "no peer asked while the store won't open");
    assert!(alert(&sim, 3, "DATA_STORE").is_some());
    let st = sim.node(3).status_api().status();
    assert!(!st.setup_pending.iter().any(|s| s == "HISTORY"), "{:?}", st.setup_pending);
    assert_eq!(st.data.history_stage, None);
    assert_eq!(st.data.history_note.as_deref(), Some("The validator can't open its Ethereum data."));
    *trouble.lock().unwrap() = None;
    sim.step();
    let st = sim.node(3).status_api().status();
    assert!(st.setup_pending.iter().any(|s| s == "HISTORY"), "the step is back: {:?}", st.setup_pending);
    assert!(st.data.history_stage.is_some(), "and the stage");
    sim.run_until(after_final(D0 + 2), 600);
    assert!(calls.load(SeqCst) > 0, "asked once the store opens");
    assert_eq!(sim.record(3, D0 + 2).keys[0].outcome, Outcome::Signed);
}
