//! D130 for a joining node, hardened (security review H7; conformance I15):
//! the node asks through the client `validator run` wires in (node-net's
//! `HistoryClient`), and a peer asked that does not answer counts as serving
//! nothing.

mod common;

use common::*;
use node_api::ports::HistoryPeers;
use node_api::status::Outcome;
use node_api::{Clock, PortError};
use protocol::messages::{boundary, History};
use protocol::reports::Served;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The node's own client, counted: proves the wired client is the one used.
struct Counted {
    inner: node::history::PeersHistory,
    calls: Arc<AtomicU64>,
}

impl HistoryPeers for Counted {
    fn served(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.served(day, peers)
    }
    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError> {
        self.inner.bundle(history)
    }
}

/// A client that refuses every round with its own reason.
struct Refusing;

impl HistoryPeers for Refusing {
    fn served(&self, _: u32, _: usize) -> Result<Vec<Served>, PortError> {
        Err(PortError::Unavailable("the client refuses this round".into()))
    }
    fn bundle(&self, _: &History) -> Result<Vec<u8>, PortError> {
        Err(PortError::Unavailable("no".into()))
    }
}

fn network_until_joiner(tag: &str) -> Sim {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    sim
}

#[test]
fn a_joiner_asks_through_the_wired_client() {
    let mut sim = network_until_joiner("join-wired");
    let calls = Arc::new(AtomicU64::new(0));
    let net = Arc::new(SimNet { i: 3, bus: sim.bus.clone() });
    let client = node::history::PeersHistory::new(net, Duration::from_secs(5));
    sim.node(3).set_history_peers(Arc::new(Counted { inner: client, calls: calls.clone() }));
    sim.run_until(after_final(D0 + 2), 600);
    assert!(calls.load(Ordering::SeqCst) > 0, "the wired client was asked");
    assert_eq!(sim.record(3, D0 + 1).cycle_root, sim.record(0, D0 + 1).cycle_root);
    assert_eq!(sim.record(3, D0 + 2).keys[0].outcome, Outcome::Signed);
}

#[test]
fn a_joiner_whose_client_refuses_takes_no_history() {
    let mut sim = network_until_joiner("join-refused");
    sim.node(3).set_history_peers(Arc::new(Refusing));
    sim.run_until(after_final(D0 + 2), 600);
    let r = sim.record(3, D0 + 2);
    assert_ne!(r.keys.first().map(|k| k.outcome), Some(Outcome::Signed), "{r:?}");
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert!(note.contains("the client refuses this round"), "the client's reason is shown: {note}");
}

/// P53 §11.4: the strict majority is of the peers asked. A peer that does
/// not answer is an empty answer, and too few answers are no answer.
#[test]
fn a_peer_that_does_not_answer_counts_as_serving_nothing() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("join-silent", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    let client = |sim: &Sim| {
        node::history::PeersHistory::new(Arc::new(SimNet { i: 3, bus: sim.bus.clone() }), Duration::from_secs(5))
    };
    let all = client(&sim).served(D0, 2).unwrap();
    assert_eq!(all.len(), 3);
    assert!(all.iter().all(|s| !s.certificates.is_empty()));
    sim.kill(2);
    let some = client(&sim).served(D0, 2).unwrap();
    assert_eq!(some.len(), 3, "node 2 was asked");
    assert_eq!(some.iter().filter(|s| s.certificates.is_empty()).count(), 1, "and counts as serving nothing");
    sim.kill(1);
    assert!(client(&sim).served(D0, 2).is_err(), "one answer of three is too few");
}

/// The release-night path (UI-SPEC §4; round 1's blocker): a home holder's
/// node starts with the network, before any cycle is STRONG, with its
/// history from the network. Its first cycles come before the cycle whose
/// history the network later agrees on; it can never compute them, and they
/// must not hold up the agreed cycle and every one after it.
#[test]
fn a_joiner_started_before_the_first_strong_cycle_signs_once_the_history_is_agreed() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-early", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 starts with the others, a day before the first signed cycle.
    let first_run = sim.clock.now();
    sim.start(3);
    sim.run_until(after_final(D0 + 2), 600);
    // The history of D0 was agreed once D0 was final, on D0 itself, and
    // reproduced; D0 + 1 and D0 + 2 are signed with the others' roots.
    assert_eq!(sim.record(3, D0).cycle_root, sim.record(0, D0).cycle_root);
    for day in [D0 + 1, D0 + 2] {
        let r = sim.record(3, day);
        assert_eq!(r.keys[0].outcome, Outcome::Signed, "cycle {day}: {r:?}");
        assert_eq!(r.cycle_root, sim.record(0, day).cycle_root);
        assert!(r.keys[0].in_certificate, "cycle {day}: its vote counts");
    }
    // The cycles before the agreed one are closed for good, with the code
    // that says why: this node holds no history for them, or, first, it
    // did not run yet when their windows closed (the node README).
    for day in [D0 - 2, D0 - 1] {
        let r = sim.record(3, day);
        let code = if r.window.closes < first_run { node::BEFORE_START } else { node::BEFORE_HISTORY };
        assert_eq!(r.not_signed.as_deref(), Some(code), "cycle {day}: {r:?}");
        assert_eq!(r.keys[0].reason.as_deref(), Some(code), "cycle {day}: {r:?}");
    }
    let alerts = sim.node(3).status_api().alerts();
    assert!(
        alerts.iter().all(|a| !["WAITING_HISTORY", "OFFLINE", "SIGNER_STATE"].contains(&a.code.as_str())),
        "no alert blames the holder for the days before the history: {alerts:?}"
    );
    let data = sim.node(3).status_api().status().data;
    assert_eq!(data.history_progress_permille, Some(1000), "{data:?}");
}

/// The same, when the agreement comes days after the node's first day (Tor
/// slow to reach two operators, or no peer for a while): every cycle from
/// the node's first day to the agreed one is closed, the cycles between the
/// agreed one and today are computed to catch up (never blamed on the
/// holder), and it signs the first cycle whose window is open.
#[test]
fn a_joiner_whose_agreement_comes_days_late_signs_the_next_open_cycle() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-days-late", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 starts with the others and reaches no peer until D0 + 2.
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    let first_run = sim.clock.now();
    sim.start(3);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    let waiting = sim.node(3).status_api().status().data;
    assert_eq!(waiting.history, "NONE");
    assert!(waiting.history_note.unwrap_or_default().contains("0 connected"), "the note says what it waits for");
    sim.bus.set_links(&[3], &[0, 1, 2], true);
    sim.run_until(after_final(D0 + 2), 600);
    let r = sim.record(3, D0 + 2);
    assert_eq!(r.keys[0].outcome, Outcome::Signed, "{r:?}");
    assert_eq!(r.cycle_root, sim.record(0, D0 + 2).cycle_root);
    // The simulation's roster is the same every day, and a peer serves one
    // Roster object for the root; the joiner reads it as the roster of the
    // day whose certificate names it (`roster_for_day`), so the newest
    // final cycle, D0 + 1, is the agreed one.
    assert_eq!(sim.record(3, D0 + 1).cycle_root, sim.record(0, D0 + 1).cycle_root, "the agreed cycle, reproduced");
    for day in [D0 - 2, D0 - 1, D0] {
        let r = sim.record(3, day);
        let code = if r.window.closes < first_run { node::BEFORE_START } else { node::BEFORE_HISTORY };
        assert_eq!(r.not_signed.as_deref(), Some(code), "cycle {day}: {r:?}");
        assert_eq!(r.keys[0].reason.as_deref(), Some(code), "cycle {day}");
    }
    assert!(sim.record(3, D0 + 1).cycle_root.is_some(), "the cycle after the agreed one is computed, to catch up");
    let alerts = sim.node(3).status_api().alerts();
    assert!(alerts.iter().all(|a| a.code != "OFFLINE"), "{alerts:?}");
}

/// A node restarted between the import of the agreed history and the
/// reproduction of its root (an update, a reboot): the data source still
/// holds the agreement, not yet confirmed. After the restart the node
/// computes the agreed cycle again, confirms the history and signs; a cycle
/// before the agreed one that an earlier release left waiting is closed.
#[test]
fn a_joiner_restarted_before_it_reproduced_the_agreed_root_confirms_it_and_signs() {
    use node_api::ports::{DataSource, HistoryState};
    use node_api::types::CycleState;
    use node_api::Store;
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    // Its computation of the agreed cycle fails until the restart: it holds
    // the agreement, not yet confirmed.
    specs[3].panic_days = vec![D0];
    let mut sim = Sim::new("join-restart", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.start(3);
    sim.run_until(boundary(D0 + 1) + 3 * 3600, 600);
    assert_eq!(sim.node(3).ports().data.history_state(), HistoryState::Imported { day: D0 });
    // What the holder sees meanwhile: the stage, in words, and how far
    // (B101: the blocks after the agreed history are read next, 850).
    let data = sim.node(3).status_api().status().data;
    assert_eq!((data.history.as_str(), data.history_progress_permille), ("NETWORK_AGREED", Some(850)));
    let note = data.history_note.unwrap_or_default();
    assert!(note.contains("reproducing") && !note.contains("by eye"), "{note}");
    sim.kill(3);
    sim.specs[3].panic_days.clear();
    // As an earlier release left it: the cycle before the agreed one waiting.
    {
        let store = node::FileStore::open(&sim.dirs[3].store()).unwrap();
        let mut r = store.cycle(D0 - 1).unwrap().unwrap();
        r.state = CycleState::Closed;
        r.not_signed = None;
        r.keys.clear();
        store.put_cycle(&r).unwrap();
    }
    sim.start(3);
    sim.run_until(after_final(D0 + 2), 600);
    assert_eq!(*sim.joined[3].lock().unwrap(), Some((D0, true)), "the history is confirmed after the restart");
    assert_eq!(sim.record(3, D0).cycle_root, sim.record(0, D0).cycle_root);
    // Before this data directory first ran, too: that is the first reason
    // (the node README).
    assert_eq!(sim.record(3, D0 - 1).not_signed.as_deref(), Some(node::BEFORE_START));
    for day in [D0 + 1, D0 + 2] {
        let r = sim.record(3, day);
        assert_eq!(r.keys[0].outcome, Outcome::Signed, "cycle {day}: {r:?}");
        assert_eq!(r.cycle_root, sim.record(0, day).cycle_root);
    }
    let _ = keys;
}

/// Merge round 6 (devnet S14): a restarted joiner takes back the history
/// its data source kept when it starts, and the status says so at once,
/// before the first tick, so the page and `validator status` never show "no
/// history" for a node that holds it.
#[test]
fn a_restarted_joiner_shows_its_kept_history_before_the_first_tick() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-kept", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.start(3);
    sim.run_until(after_final(D0 + 1), 600);
    let held = *sim.joined[3].lock().unwrap();
    assert_eq!(held.map(|h| h.1), Some(true), "joined and confirmed");
    sim.kill(3);
    // As on disk: the data source holds nothing until it starts and reads
    // it back.
    *sim.joined[3].lock().unwrap() = None;
    *sim.kept[3].lock().unwrap() = held;
    sim.start(3);
    let data = sim.node(3).status_api().status().data;
    assert_eq!((data.history.as_str(), data.history_progress_permille), ("NETWORK_AGREED", Some(1000)), "{data:?}");
    let _ = keys;
}

/// D130 step 6: an agreed history whose root this node does not reproduce
/// is dropped (AL1), nothing computed from it is kept, and the node asks its
/// peers again; it then signs from a history it does reproduce. Before, the
/// data source kept the bundle and the node never asked again.
#[test]
fn a_history_that_does_not_reproduce_its_root_is_dropped_and_asked_for_again() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-mismatch", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.mismatch_once[3].store(true, Ordering::SeqCst);
    sim.start(3);
    let mut raised = false;
    while sim.clock.now() < after_final(D0 + 2) && !raised {
        sim.run_until(sim.clock.now() + 60, 60);
        raised = sim.node(3).status_api().alerts().iter().any(|a| a.code == "HISTORY_MISMATCH");
    }
    assert!(raised, "the mismatch is an alert");
    sim.run_until(after_final(D0 + 2), 600);
    // rc.11: a later history held here clears it.
    let alerts = sim.node(3).status_api().alerts();
    assert!(!alerts.iter().any(|a| a.code == "HISTORY_MISMATCH"), "{alerts:?}");
    assert_eq!(*sim.joined[3].lock().unwrap(), Some((D0, true)), "asked again, and this time reproduced");
    assert_eq!(sim.record(3, D0 + 2).keys[0].outcome, Outcome::Signed);
    assert_eq!(sim.record(3, D0 + 2).cycle_root, sim.record(0, D0 + 2).cycle_root);
    let _ = keys;
}

/// A wired client that answers with its `closed` words while `open` is
/// false, counting its calls.
struct Gate {
    inner: node::history::PeersHistory,
    open: Arc<std::sync::atomic::AtomicBool>,
    calls: Arc<AtomicU64>,
    closed: Closed,
}

/// What the gated client says while closed: its own words, or node-net's
/// typed shortfall.
#[derive(Clone, Copy)]
enum Closed {
    Words(&'static str),
    Short(node_api::ports::HistoryShort),
}

/// A client's words for a wait that a new peer may end, and no quick
/// retry does (the round's peers answered; the day's roster was not among
/// what they serve).
const SLOW: &str = "waiting for a peer that serves the roster of the checkpoint's cycle";
/// node-net's words when too few of the peers asked answered.
const ONE_ANSWER: &str = "waiting for two peers to serve the history: 1 of the 2 asked answered";
/// node-net's words when a peer asked did not answer this round (it
/// restarted).
const RESTARTED: &str = "waiting for two peers to serve the history: 1 of the 2 asked answered; 1 did not answer \
                         this round";
/// The note a client's own words make: the reason after the join's words.
fn waiting(words: &str) -> String {
    format!("waiting for the network's history: {words}")
}
/// node-net's typed shortfalls behind [`ONE_ANSWER`] and [`RESTARTED`].
const SHORT: node_api::ports::HistoryShort =
    node_api::ports::HistoryShort { need: 2, answered: 1, asked: 2, silent: 0 };
const SHORT_RESTARTED: node_api::ports::HistoryShort =
    node_api::ports::HistoryShort { need: 2, answered: 1, asked: 2, silent: 1 };

impl HistoryPeers for Gate {
    fn served(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        self.served_or_short(day, peers).map_err(PortError::from)
    }
    fn served_or_short(&self, day: u32, peers: usize) -> Result<Vec<Served>, node_api::ports::HistoryError> {
        use node_api::ports::HistoryError;
        self.calls.fetch_add(1, Ordering::SeqCst);
        if !self.open.load(Ordering::SeqCst) {
            return Err(match self.closed {
                Closed::Words(w) => HistoryError::Port(PortError::Unavailable(w.into())),
                Closed::Short(s) => HistoryError::Short(s),
            });
        }
        self.inner.served(day, peers).map_err(HistoryError::Port)
    }
    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError> {
        self.inner.bundle(history)
    }
}

fn gated_joiner(tag: &str, closed: Closed) -> (Sim, Arc<std::sync::atomic::AtomicBool>, Arc<AtomicU64>) {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    // Two peers at first: node 2 is out of reach.
    sim.bus.set_links(&[3], &[2], false);
    sim.start(3);
    let open = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let calls = Arc::new(AtomicU64::new(0));
    let net = Arc::new(SimNet { i: 3, bus: sim.bus.clone() });
    let inner = node::history::PeersHistory::new(net, Duration::from_secs(5));
    sim.node(3).set_history_peers(Arc::new(Gate { inner, open: open.clone(), calls: calls.clone(), closed }));
    (sim, open, calls)
}

/// Round 2 (round 1's Frankfurt note): an attempt that failed waited ten
/// minutes for its retry, with a stale note, even once another peer had
/// connected; and each attempt walked eight days over the same peers
/// (minutes through Tor). Now an attempt that fails in the client asks once
/// and says the client's own words, and a peer that connects since brings
/// the next attempt at once (B84's waits between attempts:
/// `checkpoint_chain.rs`).
#[test]
fn a_joiner_tries_again_as_soon_as_another_peer_connects() {
    let (mut sim, open, calls) = gated_joiner("join-sooner", Closed::Words(SLOW));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 10, 10);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "one attempt, which asked once and stopped: the same peers answer for every day"
    );
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert_eq!(note, waiting(SLOW), "the client's words");
    assert!(!note.contains("unavailable:"), "{note}");
    // The ladder's retries (30 s, 1 min, 2 min) failed too; the next is
    // ten minutes away.
    sim.run_until(t0 + 240, 30);
    let failed = calls.load(Ordering::SeqCst);
    assert_eq!(failed, 4, "the first attempt and three quick retries");
    // Another node connects: tried again well before the ten-minute retry,
    // and the history is taken.
    open.store(true, Ordering::SeqCst);
    sim.bus.set_links(&[3], &[2], true);
    sim.run_until(t0 + 400, 30);
    assert!(calls.load(Ordering::SeqCst) > failed, "a new peer brings the next attempt before the retry is due");
    sim.run_until(after_final(D0 + 3), 600);
    let r = sim.record(3, D0 + 3);
    assert_eq!(r.keys[0].outcome, Outcome::Signed, "{r:?}");
    assert_eq!(r.cycle_root, sim.record(0, D0 + 3).cycle_root);
}

/// A note that named the last attempt's failure is stale once the peers are
/// gone: the node says it waits for peers, with what to do if it lasts.
#[test]
fn a_joiners_note_follows_its_peers_between_attempts() {
    let (mut sim, _open, _calls) = gated_joiner("join-note", Closed::Words(SLOW));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 120, 30);
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert_eq!(note, waiting(SLOW));
    sim.bus.set_links(&[3], &[1], false);
    sim.run_until(t0 + 240, 30);
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert!(note.starts_with("waiting for two peers to serve the history of a STRONG cycle (1 connected)"), "{note}");
    assert!(note.contains("Settings › Peers"), "what to do if it lasts: {note}");
}

/// The exclusion timeline walks back through up to 45 cycles without a
/// certificate on D130's thread; on a joiner it waits until the history is
/// held, so it never holds up an attempt to take it (through Tor, minutes).
#[test]
fn a_joiner_walks_the_exclusion_timeline_only_once_it_holds_the_history() {
    use node_api::sync::{ObjectQuery, SyncRequest};
    let (mut sim, open, _calls) = gated_joiner("join-timeline", Closed::Words(SLOW));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 3 * 3600, 60);
    let old_certs = |sim: &Sim| {
        sim.bus
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(from, _, r)| {
                *from == 3 && matches!(r, SyncRequest::Objects(ObjectQuery::Certificates(d)) if *d + 9 < D0 + 2)
            })
            .count()
    };
    assert_eq!(old_certs(&sim), 0, "no timeline walk while the history is not held");
    open.store(true, Ordering::SeqCst);
    sim.run_until(after_final(D0 + 3), 600);
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
    assert!(old_certs(&sim) > 0, "the timeline is walked once the history is held");
}

/// Round 2: a joiner's grant book held its own grant alone, so its pages
/// said "1 key, 1 account" for the network and its first certificate could
/// count its own account only. Once its history is held it asks peers for
/// every grant the agreed roster names, through the checks of any synced
/// grant, and its book is the network's.
#[test]
fn a_joiner_takes_the_agreed_rosters_grants_once_it_holds_the_history() {
    use node_api::ports::TopicKind;
    use node_api::sync::{GrantQuery, SyncRequest};
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    specs[3].no_grants = true;
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("join-grants", specs, ids.clone(), grants.clone());
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    {
        // No vote, grant or certificate reaches it by gossip: what it holds
        // of the others' grants, it asked for after its join.
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((3, TopicKind::Votes));
        deaf.insert((3, TopicKind::Grants));
        deaf.insert((3, TopicKind::Certs));
    }
    sim.start(3);
    sim.node(3).import_grant(&grants[3]).unwrap();
    // Two hours into the cycle: long before the vote sync around its close
    // would bring the others' votes and, with them, their grants.
    sim.run_until(boundary(D0 + 2) + 2 * 3600, 300);
    let nv = sim.node(3).status_api().network();
    assert_eq!((nv.next_keys, nv.next_accounts), (Some(4), Some(4)), "the network's roster as soon as it joined");
    let r = sim.record(3, D0 + 2);
    assert_eq!(r.keys[0].outcome, Outcome::Signed, "{r:?}");
    let c = r.certificate.expect("a certificate");
    assert_eq!(c.key_count, 4, "the roster it signs on holds every account's key: {c:?}");
    sim.run_until(after_final(D0 + 3), 600);
    let asked: Vec<Vec<[u8; 32]>> = sim
        .bus
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(from, _, r)| match (*from, r) {
            (3, SyncRequest::Grants(GrantQuery::ByHash(h))) => Some(h.clone()),
            _ => None,
        })
        .collect();
    assert!(asked.iter().any(|h| h.len() >= 3), "the agreed roster's grants were asked for: {asked:?}");
    let nv = sim.node(3).status_api().network();
    assert_eq!((nv.next_keys, nv.next_accounts), (Some(4), Some(4)), "the network's roster, not its own account");
    let r = sim.record(3, D0 + 3);
    assert_eq!(r.keys[0].outcome, Outcome::Signed, "{r:?}");
    let c = r.certificate.expect("a certificate");
    assert_eq!(c.key_count, 4, "its roster holds every account's key: {c:?}");
}

/// The devnet's Tor joiner: an onion circuit to the second peer was still
/// being built, and "1 of the 2 asked answered". With the same peers
/// connected, no new peer brings the next attempt: it comes a minute later,
/// not ten.
#[test]
fn a_joiner_whose_peers_did_not_all_answer_asks_again_within_a_minute() {
    let (mut sim, open, calls) = gated_joiner("join-minute", Closed::Short(SHORT));
    assert_eq!(SHORT.to_string(), ONE_ANSWER);
    let t0 = sim.clock.now();
    sim.run_until(t0 + 30, 30);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert_eq!(note, ONE_ANSWER, "the client's words, which the page maps to its two-peers line");
    sim.run_until(t0 + 150, 30);
    assert!(calls.load(Ordering::SeqCst) >= 2, "asked again within a minute or two, not ten");
    open.store(true, Ordering::SeqCst);
    sim.run_until(after_final(D0 + 3), 600);
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
}

/// rc.2: a bootstrap node restarted during a round, and the next attempt
/// came ten minutes later. Now the note says a peer asked did not answer
/// this round, the next attempt comes within a minute or two with no new
/// peer, and the note changes when that round succeeds.
#[test]
fn a_joiner_whose_bootstrap_node_did_not_answer_asks_again_within_a_minute() {
    let (mut sim, open, calls) = gated_joiner("join-restart", Closed::Short(SHORT_RESTARTED));
    assert_eq!(SHORT_RESTARTED.to_string(), RESTARTED);
    let t0 = sim.clock.now();
    sim.run_until(t0 + 30, 30);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert_eq!(note, RESTARTED, "the client's words");
    assert!(!note.contains("add a peer"), "{note}");
    // The node is back: the next round succeeds and the note says so,
    // well before the ten-minute retry.
    open.store(true, Ordering::SeqCst);
    sim.run_until(t0 + 150, 30);
    assert!(calls.load(Ordering::SeqCst) >= 2, "asked again within a minute or two, not ten");
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert_ne!(note, RESTARTED, "the note follows the round that succeeded");
    sim.run_until(after_final(D0 + 3), 600);
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
}

/// rc.2: a joiner's days before its first start, waiting for the history,
/// showed as "waiting" in `validator status`. Its status gives them
/// BEFORE_START and no wait, and once the history is in, their records say
/// BEFORE_START too.
#[test]
fn a_joiners_days_before_its_start_are_before_start_not_waiting() {
    let (mut sim, open, _calls) = gated_joiner("join-before", Closed::Words(SLOW));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 120, 30);
    let started = sim.node(3).status_api().status();
    let before: Vec<_> = started.cycles.iter().filter(|c| c.window.closes < t0).collect();
    assert!(!before.is_empty(), "{:?}", started.cycles);
    for c in before {
        assert_eq!(c.not_signed.as_deref(), Some(node::BEFORE_START), "cycle {}: {c:?}", c.day);
        assert_eq!(c.waiting, None, "cycle {}: {c:?}", c.day);
    }
    open.store(true, Ordering::SeqCst);
    sim.bus.set_links(&[3], &[2], true);
    sim.run_until(after_final(D0 + 3), 600);
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
    let joined = sim.node(3).status_api().status();
    let before: Vec<_> = joined.cycles.iter().filter(|c| c.window.closes < t0).collect();
    assert!(!before.is_empty(), "{:?}", joined.cycles);
    for c in before {
        assert_eq!(c.not_signed.as_deref(), Some(node::BEFORE_START), "cycle {}: {c:?}", c.day);
    }
}

/// A peer that drops after an attempt and comes back (a restart) brings the
/// next attempt, as a new peer does, though the count of peers is back where
/// the attempt began.
#[test]
fn a_peer_that_drops_and_comes_back_brings_the_next_attempt() {
    let (mut sim, open, calls) = gated_joiner("join-back", Closed::Words(SLOW));
    let t0 = sim.clock.now();
    sim.run_until(t0 + 30, 30);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Node 1 restarts: gone for a minute, then back.
    sim.bus.set_links(&[3], &[1], false);
    sim.run_until(t0 + 120, 30);
    sim.bus.set_links(&[3], &[1], true);
    open.store(true, Ordering::SeqCst);
    sim.run_until(t0 + 300, 30);
    assert!(calls.load(Ordering::SeqCst) >= 2, "the peer that came back brings an attempt before the retry is due");
    sim.run_until(after_final(D0 + 3), 600);
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
}

/// Round 2: every late joiner was told its own first certificate was "the
/// network's first", and its Network page started the network on the day it
/// joined. Once it holds its history it walks the certificates peers hold
/// (the exclusion timeline), and the network's first day it reports is the
/// one the network's own nodes report.
#[test]
fn a_joiner_reports_the_networks_first_day_not_its_own() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-first-day", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 2), 900);
    sim.run_until(boundary(D0 + 3) + 600, 600);
    sim.start(3);
    sim.run_until(after_final(D0 + 4), 600);
    assert_eq!(sim.record(3, D0 + 4).keys[0].outcome, Outcome::Signed);
    let theirs = sim.node(0).status_api().network().first_day;
    assert!(theirs.is_some_and(|d| d <= D0), "the network's own first day: {theirs:?}");
    let mine = sim.node(3).status_api().network().first_day;
    assert_eq!(mine, theirs, "the joiner reports the network's first day, not the day it joined");
}

/// Round 3's release night (subjects and judges: "The network's first day is
/// being signed." for about five protocol hours after day one was final,
/// while the log said "no recent STRONG cycle that two peers agree on yet"):
/// the walk began at yesterday, so a joiner waiting on the network's first
/// day took its history only after the next UTC midnight. Now it takes it
/// from that day as soon as its certificate is final, the same day, and
/// until then its note says what it waits for, and when.
#[test]
fn a_joiner_waiting_on_release_night_takes_the_history_once_day_one_is_final() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-day-one-final", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.start(3);
    sim.run_until(boundary(D0) - 1800, 300);
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert!(note.starts_with("waiting for the network's first certificate"), "before day one: {note}");
    sim.run_until(boundary(D0) + 12 * 3600, 600);
    let data = sim.node(3).status_api().status().data;
    assert_eq!(data.history, "NONE");
    let note = data.history_note.unwrap_or_default();
    assert!(
        note.starts_with(&format!("waiting for the certificate of cycle {D0} to be final at 19:30 UTC")),
        "it says what it waits for, and when: {note}"
    );
    // A wait by design is no alert ("Degraded ... waits for the contracts'
    // history" all evening, round 3).
    let alerts = sim.node(3).status_api().alerts();
    assert!(alerts.iter().all(|a| a.code != "WAITING_HISTORY"), "{alerts:?}");
    // Final at 19:30; held by 20:00, on D0, five hours before the walk of
    // round 3 looked at D0 at all.
    sim.run_until(boundary(D0) + 20 * 3600, 120);
    assert_eq!(*sim.joined[3].lock().unwrap(), Some((D0, true)), "day one's history, confirmed on day one");
    let data = sim.node(3).status_api().status().data;
    assert_eq!((data.history.as_str(), data.history_progress_permille), ("NETWORK_AGREED", Some(1000)), "{data:?}");
    assert_eq!(
        data.history_note.as_deref(),
        Some(format!("history from cycle {D0}'s agreement, reproduced here").as_str()),
        "the last stage is the note, not an earlier one the walk reached after it"
    );
    sim.run_until(after_final(D0 + 1), 600);
    let r = sim.record(3, D0 + 1);
    assert_eq!(r.keys[0].outcome, Outcome::Signed, "{r:?}");
    assert_eq!(r.cycle_root, sim.record(0, D0 + 1).cycle_root);
    assert!(r.keys[0].in_certificate, "its first vote counts");
}

/// A joiner started after today's certificate is final, before the next
/// UTC midnight (S11 and S13's start, F + 1 at 20:30): the agreement is
/// today's, the network's newest STRONG cycle, not yesterday's.
#[test]
fn a_joiner_started_after_todays_final_agrees_on_today() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-today", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0) + 1800, 600);
    sim.start(3);
    sim.run_until(after_final(D0) + 3600, 120);
    assert_eq!(*sim.joined[3].lock().unwrap(), Some((D0, true)), "joined from today's cycle, the same evening");
    sim.run_until(after_final(D0 + 1), 600);
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
}

/// Round 3: a joiner held no certificate of the day it joined from. While
/// the history came, its pages said "No certificate here yet", later "Not
/// held here: this validator wasn't connected that day", and release
/// night's "Day one is agreed" and "Checking the history" never showed. The
/// agreement's FINAL certificate is on that day's record from the agreement
/// on, kept in the store (and so served to peers and exportable), listed on
/// the Network page, and marked its own once the node reproduced its root.
#[test]
fn a_joiner_holds_the_certificate_of_the_day_it_joined_from() {
    use node_api::ports::ObjectKind;
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-agreed-cert", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.start(3);
    sim.run_until(after_final(D0) + 3600, 300);
    let r = sim.record(3, D0);
    let mine = r.certificate.clone().expect("the agreed day's certificate is held");
    let theirs = sim.record(0, D0).certificate.unwrap();
    assert!(mine.flags.iter().any(|f| f == "FINAL"), "{mine:?}");
    assert_eq!((mine.level.as_str(), &mine.cycle_root), ("STRONG", &theirs.cycle_root));
    assert_eq!(mine.signing_accounts, theirs.signing_accounts);
    assert!(mine.verified_here && mine.ours, "verified, and the root this node reproduced: {mine:?}");
    // With the Roster object the walk kept: each account's weight, not a
    // total only (B93).
    assert!(mine.roster_accounts > 0 && mine.roster_accounts == theirs.roster_accounts, "{mine:?}");
    let signed = |v: &node_api::status::CertificateView| v.signer_weights.iter().sum::<u64>() + v.own_signed;
    assert_eq!(signed(&mine), signed(&theirs), "{mine:?}");
    assert_eq!(signed(&mine), mine.signed_weight, "{mine:?}");
    assert!(!matches!(r.state, node_api::types::CycleState::Closed | node_api::types::CycleState::Computing), "{r:?}");
    assert!(!r.keys[0].in_certificate, "its key was not on that day's roster");
    let held = sim.node(3).ports().store.objects(D0, ObjectKind::Certificate).unwrap();
    assert!(!held.is_empty(), "kept in the store");
    let nv = sim.node(3).status_api().network();
    assert!(nv.recent.iter().any(|v| v.cycle_day == D0 && v.flags.iter().any(|f| f == "FINAL")), "{:?}", nv.recent);
    assert_eq!(nv.latest_final_day, Some(D0));
}

// ------------------------------------------------------------ D156 checkpoint

/// Node `i`'s view of cycle `day` as a history checkpoint
/// (`node_api::release::HistoryCheckpoint`'s text): what the release
/// pipeline reads from its own node.
fn checkpoint_of(sim: &Sim, i: usize, day: u32) -> String {
    let r = sim.record(i, day);
    let cert = r.certificate.as_ref().expect("a certificate");
    assert!(cert.flags.iter().any(|f| f == "FINAL"), "{r:?}");
    format!(
        "{day}:{}:{}:{}:{}:{}",
        r.header.as_ref().unwrap().cutoff_number,
        r.history_root.as_ref().unwrap(),
        r.history_count.unwrap(),
        r.cycle_root.as_ref().unwrap(),
        cert.roster_root
    )
}

/// A network whose node 3 joins at `D0 + 2`, with `checkpoint` set as its
/// operator's (`ethereum.history.checkpoints`), and only the peers of
/// `reach` connected.
fn checkpoint_joiner(tag: &str, checkpoint: impl Fn(&Sim) -> String, reach: &[usize]) -> Sim {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    let cp = checkpoint(&sim);
    sim.specs[3].extra = format!("[ethereum.history]\ncheckpoints = [\"{cp}\"]\n");
    for i in (0..3).filter(|i| !reach.contains(i)) {
        sim.bus.set_links(&[3], &[i], false);
    }
    sim.start(3);
    sim
}

/// D156: with a checkpoint, one peer is enough. The joiner reaches node 0
/// alone; the checkpoint is of the day it joins from, so the history is
/// the checkpoint's and the certificate on its roster comes from that peer.
#[test]
fn a_history_that_matches_the_checkpoint_is_taken_from_a_single_peer() {
    let mut sim = checkpoint_joiner("cp-one", |s| checkpoint_of(s, 0, D0 + 1), &[0]);
    sim.run_until(after_final(D0 + 3), 600);
    let r = sim.record(3, D0 + 3);
    let st = sim.node(3).status_api().status();
    assert_eq!(r.keys.first().map(|k| k.outcome), Some(Outcome::Signed), "{:?} {:?} {r:?}", st.data, st.net);
    assert_eq!(r.cycle_root, sim.record(0, D0 + 3).cycle_root);
    assert_eq!(sim.record(3, D0 + 1).history_root, sim.record(0, D0 + 1).history_root);
}

/// D156, AGREE-01 (rc.8): a checkpoint of D0 and a joiner at D0 + 2. The
/// newest final day is D0 + 1, but the history taken is the checkpoint's,
/// of D0, from one peer: a later day's signatures cover its root, never its
/// roster's weights. The joiner computes D0 + 1 and D0 + 2 itself, from its
/// own TDH, and signs.
#[test]
fn a_joiner_takes_its_checkpoint_s_history_and_computes_the_days_after_it() {
    let mut sim = checkpoint_joiner("cp-chain", |s| checkpoint_of(s, 0, D0), &[1]);
    sim.run_until(after_final(D0 + 3), 600);
    let r = sim.record(3, D0 + 3);
    assert_eq!(r.keys[0].outcome, Outcome::Signed, "{r:?}");
    let note = sim.node(3).status_api().status().data.history_note.unwrap_or_default();
    assert_eq!(sim.record(3, D0).history_root, sim.record(1, D0).history_root, "{note}");
    for d in [D0 + 1, D0 + 2] {
        let (own, theirs) = (sim.record(3, d), sim.record(1, d));
        assert_eq!((own.history_root, own.cycle_root), (theirs.history_root, theirs.cycle_root), "cycle {d}");
    }
    let sources = sim.node(3).status_api().status().data.history_sources;
    assert!(!sources.is_empty(), "the machine that served the checkpoint's day");
}

/// D156: every peer serves the network's history, and the joiner's
/// checkpoint names another one (a wrong historyRoot for D0 + 1). Three
/// peers agreeing do not make it the joiner's: it takes nothing and says
/// why.
#[test]
fn a_history_that_does_not_match_the_checkpoint_is_refused_from_many_peers() {
    let wrong = |s: &Sim| {
        let cp = checkpoint_of(s, 0, D0 + 1);
        let mut f: Vec<String> = cp.split(':').map(str::to_string).collect();
        f[2] = format!("0x{}", "7".repeat(64));
        f.join(":")
    };
    let mut sim = checkpoint_joiner("cp-wrong", wrong, &[0, 1, 2]);
    sim.run_until(after_final(D0 + 2) - 3600, 600);
    let r = sim.record(3, D0 + 2);
    assert_ne!(r.keys.first().map(|k| k.outcome), Some(Outcome::Signed), "{r:?}");
    let st = sim.node(3).status_api().status();
    assert_eq!(st.data.history, "NONE", "{:?}", st.data);
    let note = st.data.history_note.unwrap_or_default();
    assert!(note.contains("checkpoint"), "it says the checkpoint refused it: {note}");
}

// ----------------------------------------------- D156 who served the history

/// A network of `ids` and `grants` whose node 3 (`specs[3]`, joining) joins
/// at `D0 + 2` with a checkpoint of `D0 + 1` from node 0, reaching only the
/// peers of `reach`.
fn joiner_of(
    tag: &str,
    mut specs: Vec<Spec>,
    ids: Vec<Identity>,
    grants: Vec<protocol::messages::Grant>,
    reach: &[usize],
) -> Sim {
    specs[3].joining = true;
    let mut sim = Sim::new(tag, specs, ids, grants);
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    let cp = checkpoint_of(&sim, 0, D0 + 1);
    sim.specs[3].extra = format!("[ethereum.history]\ncheckpoints = [\"{cp}\"]\n");
    for i in (0..3).filter(|i| !reach.contains(i)) {
        sim.bus.set_links(&[3], &[i], false);
    }
    sim.start(3);
    sim
}

/// D156: a joiner shows which machines served its history and the account
/// that runs each, checked against the grants it verified; the list stays
/// after a restart. The sim's network has no addresses, so where each is
/// is not known.
#[test]
fn a_joiner_lists_the_machines_that_served_its_history_with_their_accounts() {
    use node_api::status::SOURCE_SIGNER;
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = joiner_of("src-accounts", specs, ids.clone(), grants, &[0, 1]);
    sim.run_until(after_final(D0 + 3), 600);
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
    let data = sim.node(3).status_api().status().data;
    let peers: Vec<&str> = data.history_sources.iter().map(|m| m.peer_id.as_str()).collect();
    assert_eq!(peers, vec![peer(0).0.as_str(), peer(1).0.as_str()], "{data:?}");
    for (m, id) in data.history_sources.iter().zip([&ids[0], &ids[1]]) {
        assert_eq!(m.role, SOURCE_SIGNER, "{m:?}");
        assert_eq!(m.accounts, vec![id.wallet.to_string()], "{m:?}");
        assert_eq!(m.location, node_api::ports::LOCATION_UNKNOWN);
    }
    let note = data.history_sources_note.clone().unwrap_or_default();
    assert!(note.starts_with("This validator checked the history against a record of an agreed day"), "{note}");
    assert!(note.ends_with("so no machine that served it could change it."), "{note}");
    // Kept across a restart.
    sim.kill(3);
    sim.start(3);
    sim.step();
    assert_eq!(sim.node(3).status_api().status().data.history_sources, data.history_sources);
    // The machines that served it hold their own history: they list none.
    assert!(sim.node(0).status_api().status().data.history_sources.is_empty());
}

/// D156: when one account runs every machine that served the history, the
/// note says so plainly, and that the checkpoint keeps that account from
/// changing it.
#[test]
fn when_one_account_runs_every_source_the_note_says_so() {
    let net = devnet();
    let (a, b, c) =
        (Identity::new("one account", 2_000), Identity::new("another", 1_000), Identity::new("joiner", 1_000));
    let keys: Vec<_> = (0..4).map(|i| bls(&format!("one account key {i}"))).collect();
    let at = cutoff_number(D0 - 1);
    let grants = vec![
        grant(&net, &a, 1, at, &[(&keys[0], 1), (&keys[1], 1)]),
        grant(&net, &b, 1, at, &[(&keys[2], 1)]),
        grant(&net, &c, 1, at, &[(&keys[3], 1)]),
    ];
    let specs = keys.iter().map(|k| Spec::keys(vec![k.clone()])).collect();
    let mut sim = joiner_of("src-one", specs, vec![a.clone(), b, c], grants, &[0, 1]);
    sim.run_until(after_final(D0 + 3), 600);
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
    let data = sim.node(3).status_api().status().data;
    assert_eq!(data.history_sources.len(), 2, "{data:?}");
    assert!(data.history_sources.iter().all(|m| m.accounts == vec![a.wallet.to_string()]), "{data:?}");
    let w = a.wallet.to_string();
    let short = format!("{}…{}", &w[..6], &w[w.len() - 4..]);
    assert_eq!(
        data.history_sources_note.as_deref(),
        Some(
            format!(
                "Every machine that served it is run by account {short}. This validator checked the history \
                 against a record of an agreed day that 6529 signed, so that account could not change it."
            )
            .as_str()
        )
    );
}

/// D156: the status names each machine's role: a Signer while one of its
/// keys stands authorized, else the keyless role its operator declared,
/// else a Watcher. A Signer answers the peer-keys question with one
/// statement per authorized key, for its own peer ID; a keyless machine
/// with none.
#[test]
fn every_machine_names_its_role_and_a_signer_its_keys() {
    use node_api::status::{ROLE_BOOTSTRAP, ROLE_SENTRY, ROLE_SIGNER, ROLE_WATCHER};
    use node_api::sync::{ObjectQuery, SyncAnswer, SyncRequest};
    use node_api::SyncServer;
    let (mut specs, ids, keys) = equal(2, 1_000);
    specs.push(Spec::keys(vec![]));
    specs.push(Spec::keys(vec![]));
    specs.push(Spec::keys(vec![]));
    specs[2].extra = "[node]\nrole = \"bootstrap\"\n".into();
    specs[3].extra = "[node]\nrole = \"sentry\"\n".into();
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("roles", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 600, 600);
    let role = |i: usize| sim.node(i).status_api().status().role;
    assert_eq!(
        [role(0), role(1), role(2), role(3), role(4)],
        [ROLE_SIGNER, ROLE_SIGNER, ROLE_BOOTSTRAP, ROLE_SENTRY, ROLE_WATCHER]
    );
    let ask = |i: usize| match sim.node(i).inbound().answer(&peer(4), &SyncRequest::Objects(ObjectQuery::PeerKeys)) {
        SyncAnswer::Objects(o) => o,
        a => panic!("{a:?}"),
    };
    let statements = ask(0);
    assert_eq!(statements.len(), 1);
    let s = protocol::peerkeys::PeerKeyStatement::decode(&statements[0]).unwrap();
    assert_eq!(s.key_id, kid(&keys[0]));
    assert!(keys[0].public_key().verify_peer_key(&devnet().network_id, peer(0).0.as_bytes(), &s.signature));
    assert_eq!(ask(0), statements, "signed once, the same after");
    assert!(ask(2).is_empty() && ask(4).is_empty(), "a keyless machine names no account");
}
