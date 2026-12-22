//! The node tells the truth about its day (stage C, round 1, lane "truth"):
//! one day an authorization counts from, everywhere; a missed window said
//! as what it was, never as a refused second vote; an account lookup that
//! answers before the history arrives and a draft refused for a wallet
//! with no TDH; abandoned drafts gone; and the network's first day from
//! its certificates. The log of the day: `tests/node_log.rs`.

mod common;

use common::*;
use node_api::ports::ControlError;
use node_api::status::Outcome;
use node_api::status::{
    ControlCommand, ControlReply, STANDING_AUTHORIZED, STANDING_LATER, TDH_COUNTED, TDH_UNKNOWN, TDH_ZERO,
};
use protocol::messages::boundary;
use std::sync::Arc;

/// Drafts and signs node `i`'s grant for `id` listing `key`, through the
/// API the page uses; the reply's `effective_from_day`.
fn authorize(sim: &Sim, i: usize, id: &Identity, key: &keys::bls::SecretKey) -> u32 {
    authorize_then(sim, i, id, key, || {})
}

/// [`authorize`], with `between` run after the draft and before the
/// signature is submitted.
fn authorize_then(sim: &Sim, i: usize, id: &Identity, key: &keys::bls::SecretKey, between: impl FnOnce()) -> u32 {
    let api = sim.node(i).status_api();
    let draft = api
        .control(ControlCommand::DraftGrant {
            account: id.wallet.to_string(),
            auth_version: None,
            keys: vec![(node_api::hex::h32(&kid(key)), 1)],
            keep_current: None,
        })
        .unwrap();
    let ControlReply::Draft { digest, .. } = draft else { panic!("{draft:?}") };
    between();
    let sig = keys::eip712::sign(&id.secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let reply = api
        .control(ControlCommand::SubmitGrant {
            account: id.wallet.to_string(),
            auth_version: 1,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap();
    let ControlReply::Grant { effective_from_day, received_unix, .. } = reply else { panic!("{reply:?}") };
    // One instant for the peak and a reload (round 3: 00:04, then 00:00).
    let held = api.keys().grants.into_iter().find(|g| g.account == id.wallet.to_string()).and_then(|g| g.received_unix);
    assert!(received_unix.is_some() && received_unix == held, "{received_unix:?} {held:?}");
    effective_from_day
}

/// The stage-B judges: seconds after "You're a validator." Today said "This
/// key isn't in your authorization today" with Replace, and the peak, the
/// API, History and the CLI each gave another "counts from" day. Now the
/// answer to the submission, the grant's view and the key's standing give
/// one day, the day the authorization was signed is BEFORE_GRANT (not
/// NOT_GRANTED), and the day does not move.
#[test]
fn an_authorization_counts_from_one_day_everywhere() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-day", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    let from = authorize(&sim, 3, &ids[3], &keys[3]);
    assert_eq!(from, D0 + 1, "its refBlock is after B_N");
    sim.run_until(boundary(D0) + 2 * 3600, 600);
    let api = sim.node(3).status_api();
    let check = |want: &str| {
        let st = api.status();
        let k = &st.keys[0];
        assert_eq!((k.standing.as_str(), k.counts_from_day), (want, Some(D0 + 1)), "{k:?}");
        // Settled: the cutoff blocks known here fix the day, so the page
        // says it without "or earlier" (merge, language round 4).
        assert_eq!(k.counts_from_settled, Some(true), "{k:?}");
        assert_eq!(k.authorized_by.as_deref(), Some(ids[3].wallet.to_string().as_str()));
        let g = api.keys().grants.into_iter().find(|g| g.account == ids[3].wallet.to_string()).unwrap();
        assert_eq!(g.effective_from_day, Some(D0 + 1), "{g:?}");
        assert_eq!(g.effective_from_settled, Some(true), "{g:?}");
        g
    };
    assert_eq!(check(STANDING_LATER).state, "SUBMITTED");
    assert_eq!(api.status().keys[0].first_signed_day, None, "it has not signed yet");
    let r = sim.record(3, D0);
    assert_eq!(r.keys[0].reason.as_deref(), Some("BEFORE_GRANT"), "authorized, from tomorrow: {r:?}");
    assert!(sim.node(3).status_api().status().setup_pending.iter().all(|p| p != "GRANT"));
    // The day after: it counts, signs, and the day is the same.
    sim.run_until(boundary(D0 + 1) + 2 * 3600, 600);
    assert_eq!(check(STANDING_AUTHORIZED).state, "EFFECTIVE");
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
    // It never slides with the calendar, and neither does its first vote.
    sim.run_until(after_final(D0 + 2), 900);
    check(STANDING_AUTHORIZED);
    assert_eq!(api.status().keys[0].first_signed_day, Some(D0 + 1));
    assert_eq!(sim.node(0).status_api().status().keys[0].first_signed_day, Some(D0));
    assert_eq!(sim.record(3, D0).keys[0].reason.as_deref(), Some("BEFORE_GRANT"));
    // The note from before the grant expires once the key signs.
    let open: Vec<_> = api.status().alerts.into_iter().filter(|a| a.code == "NOT_GRANTED").collect();
    assert!(open.is_empty(), "{open:?}");
    // No missed day was claimed for the days before the grant.
    assert!(api.alerts().iter().all(|a| a.code != "OFFLINE"));
}

/// rc.5 known issue 12: the note raised before the grant ("Key ... isn't
/// in your authorization for the day") stayed until the key first signed,
/// the next day, and the app's logo said "Needs you" all that time. It
/// clears as soon as the node holds the authorization that lists the key,
/// and isn't raised again for the day the grant was signed (BEFORE_GRANT).
#[test]
fn a_not_granted_note_clears_once_an_authorization_lists_the_key() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-note", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    let api = sim.node(3).status_api();
    let notes = || api.status().alerts.into_iter().filter(|a| a.code == "NOT_GRANTED").collect::<Vec<_>>();
    let before = notes();
    assert_eq!(before.len(), 1, "no grant yet: {before:?}");
    assert_eq!(before[0].cycle_day, Some(D0));
    // It stays while nothing lists the key.
    sim.run_until(boundary(D0) + 3600 + 1800, 600);
    assert_eq!(notes().len(), 1);
    let from = authorize(&sim, 3, &ids[3], &keys[3]);
    assert_eq!(from, D0 + 1);
    sim.run_until(boundary(D0) + 3600 + 1800 + 600, 600);
    assert!(notes().is_empty(), "cleared once the grant is held, before the key signs: {:?}", notes());
    assert_eq!(api.status().keys[0].first_signed_day, None);
    assert_eq!(api.status().keys[0].standing, STANDING_LATER);
    // Not raised again for the rest of the day.
    sim.run_until(boundary(D0) + 12 * 3600, 900);
    assert!(notes().is_empty(), "{:?}", notes());
    assert_eq!(sim.record(3, D0).keys[0].reason.as_deref(), Some("BEFORE_GRANT"));
}

/// The operator's report: a window missed while the node was down said
/// "the key's signer state refused (it would have been a second vote)
/// (SIGNER_STATE)". Now: WINDOW_CLOSED with an OFFLINE alert for a day it
/// could have signed, BEFORE_START and no alert for the days before this
/// validator first ran.
#[test]
fn a_missed_window_is_never_a_second_vote() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].observe = true;
    let mut sim = Sim::new("truth-missed", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 runs a while, then is off through D0's window.
    sim.run_until(boundary(D0) - 1800, 600);
    sim.kill(3);
    sim.run_until(boundary(D0) + 20 * 3600, 900);
    sim.start(3);
    sim.run_until(after_final(D0 + 1), 900);
    let r = sim.record(3, D0);
    assert_eq!(r.not_signed.as_deref(), Some(node::WINDOW_CLOSED));
    assert_eq!(r.keys[0].reason.as_deref(), Some("WINDOW_CLOSED"), "{r:?}");
    let alerts = sim.node(3).status_api().alerts();
    assert!(alerts.iter().any(|a| a.id == format!("OFFLINE:{D0}")), "{alerts:?}");
    // The day before its first start: never one it could have signed.
    let before = sim.record(3, D0 - 1);
    assert_eq!(before.not_signed.as_deref(), Some(node::BEFORE_START), "{before:?}");
    assert_eq!(before.keys.first().and_then(|k| k.reason.as_deref()), Some("BEFORE_START"), "{before:?}");
    assert!(alerts.iter().all(|a| a.id != format!("OFFLINE:{}", D0 - 1)), "{alerts:?}");
    for i in 0..4 {
        for day in [D0 - 1, D0, D0 + 1] {
            for k in sim.record(i, day).keys {
                assert_ne!(k.reason.as_deref(), Some("SIGNER_STATE"), "node {i} cycle {day}: {k:?}");
            }
        }
    }
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
}

/// The judges' late joiner: running, waiting for the history, while the
/// windows closed; History then said "off or asleep". Now BEFORE_HISTORY
/// (it never had the history it needs to sign them), and no OFFLINE alert:
/// it was on.
#[test]
fn a_node_that_ran_but_was_waiting_for_its_history_says_so() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("truth-behind", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    struct NoHistory;
    impl node_api::ports::HistoryPeers for NoHistory {
        fn served(&self, _: u32, _: usize) -> Result<Vec<protocol::reports::Served>, node_api::PortError> {
            Err(node_api::PortError::Unavailable("not yet".into()))
        }
        fn bundle(&self, _: &protocol::messages::History) -> Result<Vec<u8>, node_api::PortError> {
            Err(node_api::PortError::Unavailable("not yet".into()))
        }
    }
    sim.node(3).set_history_peers(Arc::new(NoHistory));
    sim.run_until(boundary(D0 + 2) + 20 * 3600, 900);
    // What it waits for, in plain words; the data source's own text goes to
    // the log only.
    let alerts = sim.node(3).status_api().alerts();
    let waited: Vec<_> = alerts.iter().filter(|a| a.code == "WAITING_HISTORY").collect();
    assert!(!waited.is_empty(), "{alerts:?}");
    assert!(
        waited.iter().all(|a| a.message.contains("Waiting for the history, which a new validator gets and checks")),
        "{waited:?}"
    );
    assert!(waited.iter().all(|a| a.level == node_api::types::AlertLevel::AL4), "a note, not Degraded: {waited:?}");
    assert!(alerts.iter().all(|a| !a.message.contains("waits:")), "{alerts:?}");
    let client = node::history::PeersHistory::new(
        Arc::new(SimNet { i: 3, bus: sim.bus.clone() }),
        std::time::Duration::from_secs(5),
    );
    sim.node(3).set_history_peers(Arc::new(client));
    // Round 2: Network said "The first day is being signed" to a joiner on
    // day 4, which held no certificate of its own yet. The STRONG cycle it
    // took its history from says the network has certificates.
    sim.run_until(boundary(D0 + 2) + 22 * 3600, 900);
    let nv = sim.node(3).status_api().network();
    // Round 3: the day it waited through, signed before it held the
    // history, has the network's final certificate here too, fetched once
    // it could check it.
    assert_eq!(nv.latest_certified_day, Some(D0 + 2), "{nv:?}");
    assert!(sim.record(3, D0 + 2).certificate.is_some_and(|c| c.flags.iter().any(|f| f == "FINAL")));
    assert_eq!(nv.latest_final_day, nv.latest_certified_day, "{nv:?}");
    // Its earliest certificate is not the network's first: no "day one".
    assert!(!nv.first_day_exact, "{nv:?}");
    assert!(sim.node(0).status_api().network().first_day_exact, "node 0 ran before day one");
    sim.run_until(after_final(D0 + 3), 900);
    let r = sim.record(3, D0 + 2);
    assert_eq!(r.keys.first().and_then(|k| k.reason.as_deref()), Some(node::BEFORE_HISTORY), "{r:?}");
    let alerts = sim.node(3).status_api().alerts();
    assert!(alerts.iter().all(|a| a.code != "OFFLINE"), "{alerts:?}");
    assert_eq!(sim.record(3, D0 + 3).keys[0].outcome, Outcome::Signed);
}

/// A node that holds its history, restarted a few minutes before a window
/// closed, still catching up when it closed: BEHIND (it was on), not
/// WINDOW_CLOSED (off or asleep), and no OFFLINE alert.
#[test]
fn a_node_that_ran_but_was_catching_up_says_so() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-behind2", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) - 1800, 900);
    sim.kill(3);
    sim.run_until(boundary(D0) + 3600, 900);
    let closes = sim.record(0, D0).window.closes;
    sim.run_until(closes - 300, 900);
    sim.start(3);
    sim.run_until(after_final(D0 + 1), 900);
    let r = sim.record(3, D0);
    assert_eq!(r.not_signed.as_deref(), Some(node::WINDOW_CLOSED), "{r:?}");
    assert_eq!(r.keys.first().and_then(|k| k.reason.as_deref()), Some(node::BEHIND), "{r:?}");
    assert!(sim.published_votes(&kid(&keys[3]), D0).is_empty(), "no vote for a closed cycle");
    let alerts = sim.node(3).status_api().alerts();
    assert!(alerts.iter().all(|a| a.code != "OFFLINE"), "{alerts:?}");
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
}

/// The node's log showed every devnet cycle computed twice: the input,
/// asked again every 30 protocol seconds (some 30 ms on a devnet), came
/// back while the first computation ran and started a second. On its own
/// threads, with a computation that takes a while and protocol time
/// running fast, each cycle is computed once.
#[test]
fn a_cycle_is_computed_once_while_its_input_is_asked_again() {
    let (mut specs, ids, keys) = equal(1, 1_000);
    specs[0].compute_delay = std::time::Duration::from_millis(1000);
    let mut sim = Sim::new("truth-once", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Ticks a quarter second apart, as a devnet's are: a finished input
    // and a finished computation are drained in one batch.
    sim.bus.wait_ms.store(250, std::sync::atomic::Ordering::SeqCst);
    sim.clock.set(boundary(D0) + 3600);
    let node = sim.nodes[0].take().unwrap();
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|scope| {
        let h = scope.spawn(|| node.run(&stop));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        loop {
            let r = node.status_api().cycle(D0).map(|d| d.record);
            if r.as_ref().is_some_and(|r| r.keys.first().is_some_and(|k| k.outcome == Outcome::Signed)) {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "not signed on the threads: {r:?}");
            sim.clock.advance(60);
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        h.join().unwrap().unwrap();
    });
    let made: Vec<u32> = sim.made.lock().unwrap().iter().map(|(_, d, _)| *d).collect();
    let mut once = made.clone();
    once.dedup();
    assert_eq!(made, once, "a cycle computed twice: {made:?}");
    assert!(made.contains(&D0), "{made:?}");
    sim.nodes[0] = Some(node);
}

/// A paused key says PAUSED (UI-SPEC A10), not SIGNER_STATE.
#[test]
fn a_paused_key_says_paused() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-paused", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.node(0).status_api().control(ControlCommand::PauseSigning).unwrap();
    sim.run_until(after_final(D0), 900);
    assert_eq!(sim.record(0, D0).keys[0].reason.as_deref(), Some("PAUSED"));
}

/// Round 2: after `validator pause`, `validator status` still led with
/// "Signed. In today's certificate so far", and a status right after
/// `grant import` still said "Not authorized yet": the API answered from a
/// cache the driver rebuilds on its next pass. A control command's change
/// now shows in the very next read, with no pass of the driver between.
#[test]
fn a_control_command_shows_in_the_next_status() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants: Vec<_> = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-fresh", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    let api = sim.node(0).status_api();
    let st = api.status();
    assert!(!st.signing_paused && st.paused_unix.is_none());
    api.control(ControlCommand::PauseSigning).unwrap();
    let st = api.status();
    assert!(st.signing_paused, "paused at once");
    let at = st.paused_unix.expect("when it was paused");
    assert!(at >= boundary(D0) + 3600, "{at}");
    api.control(ControlCommand::ResumeSigning).unwrap();
    let st = api.status();
    assert!(!st.signing_paused && st.paused_unix.is_none(), "{:?}", st.paused_unix);
    // The grant: authorized at once, its time and its peers kept.
    let api3 = sim.node(3).status_api();
    assert!(api3.status().setup_pending.iter().any(|p| p == "GRANT"));
    authorize(&sim, 3, &ids[3], &keys[3]);
    let st = api3.status();
    assert!(st.setup_pending.iter().all(|p| p != "GRANT"), "{:?}", st.setup_pending);
    assert_eq!(st.keys[0].counts_from_day, Some(D0 + 1));
    let g = api3.keys().grants.into_iter().find(|g| g.account == ids[3].wallet.to_string()).unwrap();
    assert_eq!(g.seen_by, Some(3), "sent to the three peers connected: {g:?}");
    assert!(g.received_unix.is_some_and(|t| t >= boundary(D0) + 3600), "{g:?}");
}

/// Round 2's operator: a grant signed while the node had no peer was never
/// published (`grant import` still said "published it to its peers"), the
/// network's next accounts stayed short until it was imported again, and
/// zero peers raised no alert. Now the grant is kept as not sent
/// (`seen_by` 0) and sent as soon as a peer connects, and NO_PEERS is
/// raised after ten minutes alone and cleared when a peer comes. (The
/// draft needs a peer's answer, B33: the peers go between the draft and
/// the signature.)
#[test]
fn a_grant_signed_alone_reaches_the_network_once_a_peer_connects() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants: Vec<_> = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-alone", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    sim.bus.publish_needs_peer.lock().unwrap().insert(3);
    authorize_then(&sim, 3, &ids[3], &keys[3], || sim.bus.set_links(&[3], &[0, 1, 2], false));
    let api3 = sim.node(3).status_api();
    let g = api3.keys().grants.into_iter().find(|g| g.account == ids[3].wallet.to_string()).unwrap();
    assert_eq!(g.seen_by, Some(0), "no peer had it: {g:?}");
    let sent = |sim: &Sim| sim.published(node_api::ports::TopicKind::Grants).iter().any(|(i, _)| *i == 3);
    sim.run_until(boundary(D0) + 3600 + 900, 300);
    assert!(!sent(&sim));
    let alerts = api3.alerts();
    assert!(alerts.iter().any(|a| a.code == "NO_PEERS" && a.level == node_api::types::AlertLevel::AL3), "{alerts:?}");
    assert!(sim.node(0).status_api().alerts().iter().all(|a| a.code != "NO_PEERS"));
    let before = sim.node(0).status_api().network().next_keys;
    assert_eq!(before, Some(3), "the network does not have it yet");
    sim.bus.set_links(&[3], &[0, 1, 2], true);
    sim.run_until(boundary(D0) + 3 * 3600, 300);
    assert!(sent(&sim), "sent once a peer connected");
    let g = api3.keys().grants.into_iter().find(|g| g.account == ids[3].wallet.to_string()).unwrap();
    assert_eq!(g.seen_by, Some(3), "{g:?}");
    assert_eq!(sim.node(0).status_api().network().next_keys, Some(4), "node 0 holds it now");
    assert!(api3.status().alerts.iter().all(|a| a.code != "NO_PEERS"), "cleared once a peer connected");
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 900);
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
}

/// While Tor is stuck (no internet, a sign-in page, Tor lost, blocked or
/// failed), NO_PEERS is down: Tor's state speaks for the node, and adding
/// a peer can't help. Before, an offline computer was told after an hour
/// that it needed its holder, to add a validator's address. A raised one
/// is cleared, none comes in two hours stuck, and once Tor gets through
/// the ten minutes start from then.
#[test]
fn no_peers_is_down_while_tor_is_stuck() {
    let (specs, ids, _) = equal(4, 1_000);
    let mut sim = Sim::new("truth-tor-stuck", specs, ids, vec![]);
    sim.run_until(boundary(D0) + 3600, 600);
    sim.bus.set_links(&[3], &[0, 1, 2], false);
    let t = boundary(D0) + 3600;
    sim.run_until(t + 900, 300);
    let api3 = sim.node(3).status_api();
    let raised = || api3.alerts().iter().any(|a| a.code == "NO_PEERS");
    assert!(raised(), "alone for 15 minutes");
    sim.bus.tor_stuck.lock().unwrap().insert(3);
    sim.run_until(t + 900 + 300, 300);
    assert!(!raised(), "cleared once Tor is stuck");
    sim.run_until(t + 900 + 2 * 3600, 300);
    assert!(!raised(), "down for two hours stuck");
    sim.bus.tor_stuck.lock().unwrap().remove(&3);
    sim.run_until(t + 900 + 2 * 3600 + 300, 300);
    assert!(!raised(), "Tor gets through: the ten minutes start now");
    sim.run_until(t + 900 + 2 * 3600 + 1200, 300);
    assert!(raised(), "raised after ten minutes alone with Tor through");
    // A restart: the NO_PEERS saved before it waits, unserved, for the
    // node to raise it again, when it keeps its first time (and so the
    // hour it has been held). Once Tor is stuck it goes: raised again after
    // Tor gets through, it starts a new hour.
    let first = api3.alerts().iter().find(|a| a.code == "NO_PEERS").map(|a| a.raised_unix).unwrap();
    sim.kill(3);
    sim.start(3);
    let t = node_api::Clock::now(&*sim.clock);
    sim.bus.tor_stuck.lock().unwrap().insert(3);
    sim.run_until(t + 120, 30);
    sim.bus.tor_stuck.lock().unwrap().remove(&3);
    sim.run_until(t + 120 + 900, 300);
    let api3 = sim.node(3).status_api();
    let again = api3.alerts().iter().find(|a| a.code == "NO_PEERS").map(|a| a.raised_unix);
    assert!(again.is_some_and(|r| r >= t && r > first), "a new hour after the restart: {again:?}, first {first}");
}

/// Round 2: before this node has computed a cycle it cannot tell which
/// wallets are one account, or which hold TDH, and its release-night count
/// of accounts overstated the network ("one of the first 8 accounts" with
/// 5). It now gives keys only until it has weights. A draft made then for
/// a wallet it later learns holds no TDH is left out as abandoned.
#[test]
fn before_its_weights_the_node_counts_keys_not_accounts() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants: Vec<_> = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-next", specs, ids.clone(), grants);
    // No pass of the driver yet, so no weights: a control command builds
    // the API's cache.
    let api = sim.node(3).status_api();
    api.control(ControlCommand::ResumeSigning).unwrap();
    let nv = api.network();
    assert_eq!((nv.next_keys, nv.next_accounts), (Some(3), None), "{nv:?}");
    assert!(nv.next_members.is_empty(), "no list of accounts before weights: {nv:?}");
    // Before any weights a stranger's wallet cannot be checked: the draft
    // is made.
    let stranger = Identity::new("not a holder", 0);
    api.control(ControlCommand::DraftGrant {
        account: stranger.wallet.to_string(),
        auth_version: None,
        keys: vec![(node_api::hex::h32(&kid(&keys[3])), 1)],
        keep_current: None,
    })
    .unwrap();
    assert!(api.keys().grants.iter().any(|g| g.state == "DRAFT"), "shown at once");
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let nv = sim.node(0).status_api().network();
    assert_eq!(nv.next_accounts, Some(3), "with weights, accounts: {nv:?}");
    // Owner, rc.8: the accounts themselves, their wallets, keys and TDH,
    // heaviest first (equal weights here: by wallet).
    assert_eq!(nv.next_members.len(), 3, "{nv:?}");
    assert!(
        nv.next_members.iter().all(|m| m.keys == 1 && m.tdh > 0 && m.wallet.starts_with("0x") && m.wallet.len() == 42),
        "{nv:?}"
    );
    let order: Vec<(u64, &str)> = nv.next_members.iter().map(|m| (m.tdh, m.wallet.as_str())).collect();
    let mut sorted = order.clone();
    sorted.sort_by(|x, y| y.0.cmp(&x.0).then_with(|| x.1.cmp(y.1)));
    assert_eq!(order, sorted, "heaviest first, then by wallet");
    let drafts: Vec<_> = api.keys().grants.into_iter().filter(|g| g.state == "DRAFT").collect();
    assert!(drafts.is_empty(), "the stranger's draft would not count: {drafts:?}");
}

/// Round 2: a wallet in no account was taken on release night, before the
/// history could check it, and once it could the key read "has no grant".
/// It is told what happened: authorized by a wallet with no TDH, which
/// does not count.
#[test]
fn a_key_authorized_by_a_wallet_without_tdh_is_told_so() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants: Vec<_> = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-notdh", specs, ids.clone(), grants);
    let stranger = Identity::new("not a holder", 0);
    let api = sim.node(3).status_api();
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: stranger.wallet.to_string(),
            auth_version: None,
            keys: vec![(node_api::hex::h32(&kid(&keys[3])), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!()
    };
    let sig = keys::eip712::sign(&stranger.secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    api.control(ControlCommand::SubmitGrant {
        account: stranger.wallet.to_string(),
        auth_version: 1,
        signature: keys::hex::encode0x(&sig),
    })
    .unwrap();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let k = &api.status().keys[0];
    assert_eq!(k.standing, node_api::status::STANDING_NOT_COUNTED, "{k:?}");
    let alerts = api.alerts();
    // rc.11: its own code, which the page and the CLI read (no words parsed).
    let note = alerts.iter().find(|a| a.code == "NO_TDH").expect("a note");
    assert!(note.message.contains("holds no TDH") && note.message.contains("does not count"), "{note:?}");
    // rc.26: it names the key and the wallet, for History's row; the status
    // serves the same.
    let named = vec![node_api::types::AlertKey {
        key_id: node_api::hex::h32(&kid(&keys[3])),
        wallet: stranger.wallet.to_string(),
    }];
    assert_eq!(note.keys, named, "{note:?}");
    let served = api.status().alerts.into_iter().find(|a| a.code == "NO_TDH").expect("served");
    assert_eq!(served.keys, named);
}

/// Three testers on rc.8 were told to sign again when nothing was wrong:
/// the wallet that signed joined its account's consolidation after the
/// cutoff today's list of signers is weighed from (the TDH of the day
/// before), so today's list left it out, while the account page showed the
/// account's TDH from the newest day. Signing again changed nothing. The
/// key now counts from the next list, and says so: BEFORE_GRANT, LATER
/// with that day, no "holds no TDH" or "replaced" note; and it signs then.
#[test]
fn a_wallet_that_joined_its_account_after_the_cutoff_counts_from_the_next_day() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    // A wallet in no account on D0, in ids[3]'s from D0 + 1's TDH.
    let joiner = Identity::new("joins the account", 0);
    ids[3].joined = vec![(D0 + 1, joiner.wallet)];
    let mut grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    // From the joiner, counting from D0 by its block.
    grants.push(grant(&net, &joiner, 1, cutoff_number(D0), &[(&keys[3], 1)]));
    let mut sim = Sim::new("truth-joined", specs, ids.clone(), grants);
    let api = sim.node(3).status_api();
    // D0: the wallet holds no TDH on the newest day this node has (D0's):
    // another wallet must sign, and the note says so.
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let k = &api.status().keys[0];
    assert_eq!(k.standing, node_api::status::STANDING_NOT_COUNTED);
    // rc.10: and why, for the page.
    let n = k.authorization_note.as_ref().expect("a note");
    assert_eq!(n.why, node_api::status::NOTE_NOT_IN_ACCOUNT, "{n:?}");
    assert_eq!(n.wallet, joiner.wallet.to_string());
    assert_eq!((n.counts_from_day, n.cutoff_day), (None, Some(D0 - 1)), "{n:?}");
    let note = api.alerts().into_iter().find(|a| a.code == "NO_TDH").expect("a note");
    assert!(note.message.contains("holds no TDH"), "{note:?}");
    // D0 + 1: its TDH has the wallet in ids[3]'s account.
    sim.run_until(boundary(D0 + 1) + 4 * 3600, 600);
    let st = api.status();
    let k = &st.keys[0];
    // D0 + 1's list is weighed with D0's TDH, which has the wallet in no
    // account; D0 + 1's TDH has it in ids[3]'s.
    assert_eq!(st.today, D0 + 1);
    assert_eq!(k.standing, STANDING_LATER, "not NOT_COUNTED (\"sign again\"): {k:?}");
    assert_eq!(k.counts_from_day, Some(D0 + 2), "{k:?}");
    assert_eq!(k.listed_since_day, Some(D0 + 2), "{k:?}");
    let n = k.authorization_note.as_ref().expect("a note");
    assert_eq!(n.why, node_api::status::NOTE_JOINED_AFTER_CUTOFF, "{n:?}");
    assert_eq!((n.counts_from_day, n.cutoff_day), (Some(D0 + 2), Some(D0)), "{n:?}");
    let a = api.account(&joiner.wallet.to_string()).unwrap();
    assert_eq!((a.tdh_state.as_str(), a.tdh, a.tdh_day), (TDH_COUNTED, Some(1_000), Some(D0 + 1)));
    assert!(
        api.alerts().iter().all(|a| a.code != "NOT_GRANTED" && a.code != "NO_TDH"),
        "D0's note went: {:?}",
        api.alerts()
    );
    let o = sim.record(3, D0 + 1);
    let out = o.keys.iter().find(|o| o.key_id == node_api::hex::h32(&kid(&keys[3]))).expect("an outcome");
    assert_eq!(out.reason.as_deref(), Some("BEFORE_GRANT"), "{out:?}");
    // And it counts then.
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    let k = &api.status().keys[0];
    assert_eq!(k.standing, STANDING_AUTHORIZED, "{k:?}");
    assert!(k.authorization_note.is_none(), "it counts: {k:?}");
    let o = sim.record(3, D0 + 2);
    let out = o.keys.iter().find(|o| o.key_id == node_api::hex::h32(&kid(&keys[3]))).expect("an outcome");
    assert_eq!(out.outcome, Outcome::Signed, "{out:?}");
}

/// The judges: before this node had computed anything, `GET /account`
/// answered 404 and the page went straight to "Open MetaMask to sign", for
/// any wallet. Now it answers UNKNOWN (checkable once the history
/// arrives), then ZERO for a wallet in no account, and a draft for that
/// wallet is refused.
#[test]
fn the_account_lookup_answers_before_the_history_and_guards_the_draft() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-wallet", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let api = sim.node(3).status_api();
    let stranger = Identity::new("not a holder", 0).wallet.to_string();
    let a = api.account(&stranger).expect("an answer, not a 404");
    assert_eq!((a.tdh_state.as_str(), a.tdh), (TDH_UNKNOWN, None));
    sim.run_until(boundary(D0) + 3600, 600);
    let a = api.account(&stranger).unwrap();
    assert_eq!((a.tdh_state.as_str(), a.tdh, a.tdh_source.as_str()), (TDH_ZERO, Some(0), "own"));
    let h = api.account(&ids[3].wallet.to_string()).unwrap();
    assert_eq!((h.tdh_state.as_str(), h.tdh), (TDH_COUNTED, Some(1_000)));
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    match api.control(ControlCommand::DraftGrant {
        account: stranger.clone(),
        auth_version: None,
        keys: vec![(k3, 1)],
        keep_current: None,
    }) {
        Err(ControlError::Refused(m)) => assert!(m.contains("holds no TDH"), "{m}"),
        other => panic!("{other:?}"),
    }
    // A revocation is still drafted.
    let r = api.control(ControlCommand::DraftGrant {
        account: stranger,
        auth_version: None,
        keys: vec![],
        keep_current: None,
    });
    assert!(matches!(r, Ok(ControlReply::Draft { .. })), "{r:?}");
}

/// The judges: a draft made for the wrong wallet stayed in `grant show` as
/// DRAFT after the holder signed with the right one. It is removed when the
/// grant is submitted.
#[test]
fn abandoned_drafts_are_cleaned_up() {
    let (specs, mut ids, keys) = equal(4, 1_000);
    ids.push(Identity::new("another wallet of the holder", 500));
    let net = devnet();
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-drafts", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    let api = sim.node(3).status_api();
    let k3 = node_api::hex::h32(&kid(&keys[3]));
    api.control(ControlCommand::DraftGrant {
        account: ids[4].wallet.to_string(),
        auth_version: None,
        keys: vec![(k3, 1)],
        keep_current: None,
    })
    .unwrap();
    sim.step();
    let wrong = sim.dirs[3].grant_draft(&ids[4].wallet, 1);
    assert!(wrong.exists());
    assert!(api.keys().grants.iter().any(|g| g.state == "DRAFT" && g.account == ids[4].wallet.to_string()));
    authorize(&sim, 3, &ids[3], &keys[3]);
    sim.step();
    let drafts: Vec<_> = api.keys().grants.into_iter().filter(|g| g.state == "DRAFT").collect();
    assert!(drafts.is_empty(), "{drafts:?}");
    assert!(!wrong.exists(), "the abandoned draft's file is gone");
}

/// The judges: Network said "No certificate yet. The network's first day is
/// tomorrow" after certificates existed. The view now names the first day
/// and the latest certified one from the certificates themselves.
#[test]
fn the_network_view_knows_its_first_day_from_certificates() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-first", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let nv = sim.node(0).status_api().network();
    assert_eq!((nv.first_day, nv.latest_certified_day), (None, None), "release night");
    // A partial certificate already ends release night.
    sim.run_until(boundary(D0) + 3 * 3600, 600);
    let nv = sim.node(0).status_api().network();
    assert_eq!(nv.first_day, Some(D0), "{nv:?}");
    assert_eq!(nv.latest_final_day, None, "partial, not final yet: {nv:?}");
    sim.run_until(after_final(D0), 900);
    let nv = sim.node(0).status_api().network();
    assert_eq!(nv.latest_final_day, Some(D0), "{nv:?}");
    sim.run_until(after_final(D0 + 2), 900);
    let nv = sim.node(0).status_api().network();
    assert_eq!((nv.first_day, nv.latest_certified_day), (Some(D0), Some(D0 + 2)));
    assert_eq!(nv.latest_final_day, Some(D0 + 2));
    assert!(nv.first_day_exact, "it ran before day one's window opened: {nv:?}");
}

/// Round 2's operator: a node that starts mid-day with an empty grant book
/// (only its own grant) recorded the day's FINAL certificate with one
/// account while the network's had four: the other accounts' votes were
/// gossiped before it connected, and their grants never came. It catches
/// up through the votes it syncs and the grants they name, and certifies
/// every signer.
#[test]
fn a_node_that_starts_mid_day_without_the_grants_certifies_every_signer() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].no_grants = true;
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("truth-midday", specs, ids.clone(), grants.clone());
    sim.kill(3);
    sim.run_until(boundary(D0) + 6 * 3600, 600);
    assert_eq!(sim.record(0, D0).certificate.map(|c| c.signing_accounts), Some(3));
    sim.start(3);
    sim.node(3).import_grant(&grants[3]).unwrap();
    sim.run_until(after_final(D0), 600);
    let mine = sim.record(3, D0).certificate.expect("a certificate");
    let theirs = sim.record(0, D0).certificate.expect("a certificate");
    assert!(mine.flags.iter().any(|f| f == "FINAL"), "{mine:?}");
    assert_eq!(mine.signing_accounts, 4, "{mine:?}");
    assert_eq!((mine.signing_accounts, mine.cycle_root.clone()), (theirs.signing_accounts, theirs.cycle_root));
}

/// The same node started after the window closed, minutes before the final
/// certificate: what it records must not be a one-account day.
#[test]
fn a_node_that_starts_after_the_close_without_the_grants_records_no_lone_certificate() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].no_grants = true;
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("truth-afterclose", specs, ids.clone(), grants.clone());
    sim.kill(3);
    let closes = {
        sim.run_until(boundary(D0) + 6 * 3600, 600);
        sim.record(0, D0).window.closes
    };
    sim.run_until(closes + 600, 300);
    sim.start(3);
    sim.node(3).import_grant(&grants[3]).unwrap();
    sim.run_until(after_final(D0), 60);
    let r = sim.record(3, D0);
    assert_eq!(r.not_signed.as_deref(), Some(node::BEFORE_START), "{r:?}");
    let network = sim.record(0, D0).certificate.map(|c| c.signing_accounts);
    if let Some(c) = &r.certificate {
        assert_eq!(Some(c.signing_accounts), network, "{c:?}");
    }
}

/// Round 3's judges: every node of a devnet was restarted before day one,
/// then two holders authorized keys. The grants were "published to 5
/// peers", yet the three founders never counted them: day one's
/// certificate had 3 signers on node 0 and 4 on the new nodes, and node
/// 0's log said nothing about a grant. A restarted node had forgotten its
/// latest weights, so it judged every gossiped grant as from a wallet with
/// no TDH and dropped it unseen. It keeps them across a restart now, and
/// day one has the same signers everywhere.
#[test]
fn a_grant_made_after_a_restart_before_day_one_counts_on_every_node() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants: Vec<_> = grants_for(&devnet(), &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-restart-grant", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) - 1800, 300);
    let stranger = Identity::new("not a holder", 0).wallet.to_string();
    assert_eq!(sim.node(0).status_api().account(&stranger).unwrap().tdh_state, TDH_ZERO);
    for i in 0..4 {
        sim.kill(i);
    }
    for i in 0..4 {
        sim.start(i);
    }
    sim.step();
    // The account lookup still knows which wallets hold TDH.
    let api0 = sim.node(0).status_api();
    assert_eq!(api0.account(&stranger).unwrap().tdh_state, TDH_ZERO, "after a restart");
    assert_eq!(api0.account(&ids[3].wallet.to_string()).unwrap().tdh_state, TDH_COUNTED);
    assert_eq!(api0.network().next_accounts, Some(3), "{:?}", api0.network());
    let from = authorize(&sim, 3, &ids[3], &keys[3]);
    assert_eq!(from, D0, "signed before day one's cutoff");
    sim.run_until(boundary(D0) - 600, 300);
    for i in 0..4 {
        let nv = sim.node(i).status_api().network();
        assert_eq!((nv.next_keys, nv.next_accounts), (Some(4), Some(4)), "node {i}: {nv:?}");
    }
    sim.run_until(after_final(D0), 900);
    for i in 0..4 {
        let c = sim.record(i, D0).certificate.expect("a certificate");
        assert_eq!(c.signing_accounts, 4, "node {i}: {c:?}");
    }
}

/// Round 3's pride judge: Settings said "8 certificates in the record"
/// while History, Today and Leave said 12, because each page counted the
/// cycles it had loaded; and after a key replacement History said "none
/// signed yet". The node now keeps the record itself, the final
/// certificates that hold any of its keys' signatures, across restarts,
/// and says whether the network's first day is among them.
#[test]
fn the_record_is_one_count_kept_across_restarts() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-record", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let r = sim.node(0).status_api().status().record.unwrap_or_default();
    assert_eq!((r.certificates, r.first_day), (0, None), "{r:?}");
    sim.run_until(boundary(D0) + 6 * 3600, 900);
    let r = sim.node(0).status_api().status().record.unwrap();
    assert_eq!(r.certificates, 0, "partial, not final: {r:?}");
    sim.run_until(after_final(D0 + 2), 900);
    let check = |sim: &Sim| {
        let st = sim.node(0).status_api().status();
        let r = st.record.unwrap();
        assert_eq!((r.certificates, r.first_day, r.last_day), (3, Some(D0), Some(D0 + 2)), "{r:?}");
        assert!(r.network_first_day, "it signed the network's first day: {r:?}");
        assert_eq!(st.keys[0].certificates, 3, "{:?}", st.keys[0]);
    };
    check(&sim);
    sim.kill(0);
    sim.start(0);
    sim.step();
    check(&sim);
}

/// Round 3's pride judge: after a full revocation Leave said "Thank you for
/// validating." while Today said "This key is no longer in your
/// authorization." with "Add this key back". A revocation in force (the
/// wallet's newest grant lists no keys) is ENDED, not REMOVED, and its
/// record stays.
#[test]
fn a_full_revocation_ends_the_key_and_keeps_its_record() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-ended", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    let api = sim.node(3).status_api();
    assert_eq!(api.status().keys[0].standing, node_api::status::STANDING_AUTHORIZED);
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: ids[3].wallet.to_string(),
            auth_version: None,
            keys: vec![],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!()
    };
    let sig = keys::eip712::sign(&ids[3].secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { effective_from_day, .. } = api
        .control(ControlCommand::SubmitGrant {
            account: ids[3].wallet.to_string(),
            auth_version: 2,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!()
    };
    // Until it counts the key still signs.
    let k = &api.status().keys[0];
    assert_eq!(k.standing, node_api::status::STANDING_AUTHORIZED, "{k:?}");
    sim.run_until(boundary(effective_from_day) + 3600, 900);
    let st = api.status();
    let k = &st.keys[0];
    assert_eq!((k.standing.as_str(), k.counts_from_day), (node_api::status::STANDING_ENDED, Some(effective_from_day)));
    let r = st.record.unwrap();
    assert!(r.certificates >= 1 && r.first_day == Some(D0), "{r:?}");
}

/// Round 3's subjects and judges: on a validator taking its history from
/// the network, Network said "Nothing heard from the network yet ... once
/// it is connected" while Today said "Connected to 3 validators", and of
/// day one "Not held here: this validator wasn't connected that day". The
/// network view now says the history is not held, and for each day it
/// holds no certificate of, why, with what two peers stated of it,
/// unchecked.
#[test]
fn a_joiner_without_its_history_says_why_it_holds_no_certificate() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("truth-unheld", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    struct NoHistory;
    impl node_api::ports::HistoryPeers for NoHistory {
        fn served(&self, _: u32, _: usize) -> Result<Vec<protocol::reports::Served>, node_api::PortError> {
            Err(node_api::PortError::Unavailable("not yet".into()))
        }
        fn bundle(&self, _: &protocol::messages::History) -> Result<Vec<u8>, node_api::PortError> {
            Err(node_api::PortError::Unavailable("not yet".into()))
        }
    }
    sim.node(3).set_history_peers(Arc::new(NoHistory));
    // While the day is signed: what the peers say so far.
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    let nv = sim.node(3).status_api().network();
    assert!(!nv.history_held, "{nv:?}");
    let today = nv.unheld.iter().find(|u| u.cycle_day == D0 + 2).unwrap_or_else(|| panic!("{nv:?}"));
    assert_eq!(today.why, node_api::status::UNHELD_BEFORE_HISTORY);
    assert_eq!((today.heard_accounts, today.heard_final), (Some(3), false), "{today:?}");
    // Round 6: the ring's numbers too, so a joiner draws the signers it
    // hears and the arc (its ring stayed a hollow track all day one).
    assert_eq!((today.heard_keys, today.heard_roster_keys), (Some(3), Some(3)), "{today:?}");
    assert!(today.heard_weight_ppm.is_some_and(|w| w > 666_666), "{today:?}");
    sim.run_until(after_final(D0 + 2) + 600, 600);
    let nv = sim.node(3).status_api().network();
    let day = nv.unheld.iter().find(|u| u.cycle_day == D0 + 2).unwrap_or_else(|| panic!("{nv:?}"));
    assert_eq!((day.heard_accounts, day.heard_final, day.heard_strong), (Some(3), true, true), "{day:?}");
    assert_eq!((day.heard_keys, day.heard_roster_keys), (Some(3), Some(3)), "{day:?}");
    assert_eq!(day.why, node_api::status::UNHELD_BEFORE_HISTORY);
    // A node with its history holds the certificates themselves.
    let nv0 = sim.node(0).status_api().network();
    assert!(nv0.history_held && nv0.unheld.is_empty(), "{nv0:?}");
}

/// B41: connected to two validators, a validator without its history drew
/// "Sun 1 Nov · being signed" for a day its peers had agreed, Strong. The
/// network view keeps what peers report of a day it cannot check, apart
/// from checked certificates: the certificate's own figures, and how many
/// validators sent it. A node with its history weighs each account on its
/// certificates and today's roster, for the page's meter (B40).
#[test]
fn a_joiner_keeps_what_peers_report_and_a_checked_day_weighs_each_account() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("truth-reported", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    struct NoHistory;
    impl node_api::ports::HistoryPeers for NoHistory {
        fn served(&self, _: u32, _: usize) -> Result<Vec<protocol::reports::Served>, node_api::PortError> {
            Err(node_api::PortError::Unavailable("not yet".into()))
        }
        fn bundle(&self, _: &protocol::messages::History) -> Result<Vec<u8>, node_api::PortError> {
            Err(node_api::PortError::Unavailable("not yet".into()))
        }
    }
    sim.node(3).set_history_peers(Arc::new(NoHistory));
    // While the day is signed: one certificate so far, unchecked.
    sim.run_until(boundary(D0 + 2) + 4 * 3600, 600);
    let nv = sim.node(3).status_api().network();
    let r = nv.reported.iter().find(|c| c.cycle_day == D0 + 2).unwrap_or_else(|| panic!("{nv:?}"));
    assert!(!r.verified_here && r.reported_by >= 1, "{r:?}");
    assert_eq!((r.signing_accounts, r.level.as_str()), (3, "STRONG"), "{r:?}");
    assert!(r.signer_weights.is_empty() && r.own_weight.is_none(), "no roster here: {r:?}");
    assert!(nv.recent.iter().all(|c| c.verified_here), "{nv:?}");
    // Final: two validators say so.
    sim.run_until(after_final(D0 + 2) + 600, 600);
    let nv = sim.node(3).status_api().network();
    let r = nv.reported.iter().find(|c| c.cycle_day == D0 + 2).unwrap_or_else(|| panic!("{nv:?}"));
    assert!(r.flags.iter().any(|f| f == "FINAL") && r.reported_by >= 2, "{r:?}");
    // A node with its history: each account's weight adds up to W, its own
    // account apart; it reports nothing it checked.
    let c = sim.record(0, D0 + 2).certificate.expect("node 0's certificate");
    let own = c.own_weight.expect("node 0's account is on the roster");
    assert_eq!(c.signer_weights.iter().sum::<u64>() + c.own_signed, c.signed_weight, "{c:?}");
    assert_eq!(c.signer_weights.iter().chain(&c.unsigned_weights).sum::<u64>() + own, c.w, "{c:?}");
    assert_eq!((c.own_signed, c.signer_weights.len()), (own, 2), "{c:?}");
    // the time the day first reached Strong here, kept by the final
    // certificate, inside the day's window
    let strong = c.strong_unix.expect("a Strong day has the time it became Strong");
    assert!(strong > boundary(D0 + 2) && strong < boundary(D0 + 2) + 19 * 3600, "{c:?}");
    let nv0 = sim.node(0).status_api().network();
    assert!(nv0.reported.is_empty(), "{nv0:?}");
    assert_eq!(nv0.roster_weights.iter().sum::<u64>() + nv0.own_weight.unwrap_or(0), nv0.w, "{nv0:?}");
}

/// Round 3's Mac subject: off through a whole window, the node never took
/// that day's final certificate, still missing 18 protocol hours later;
/// the missed day drew hollow beads for everyone, as if nobody had signed.
/// After a restart it asks peers for the final certificate of a recent
/// day it missed, checks it, and records it, its own key not in it.
#[test]
fn a_day_missed_whole_still_gets_its_final_certificate() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-missed-final", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) - 1800, 600);
    sim.kill(3);
    sim.run_until(after_final(D0) + 3600, 900);
    sim.start(3);
    sim.run_until(after_final(D0) + 3 * 3600, 600);
    let r = sim.record(3, D0);
    assert_eq!(r.keys[0].reason.as_deref(), Some("WINDOW_CLOSED"), "{r:?}");
    let mine = r.certificate.expect("the day's final certificate, from peers");
    let theirs = sim.record(0, D0).certificate.unwrap();
    assert!(mine.flags.iter().any(|f| f == "FINAL"), "{mine:?}");
    assert_eq!((mine.signing_accounts, &mine.cycle_root), (theirs.signing_accounts, &theirs.cycle_root));
    assert_eq!(mine.signing_accounts, 3);
    assert!(!r.keys[0].in_certificate, "its key did not sign");
    // Its record does not count the day.
    let rec = sim.node(3).status_api().status().record.unwrap_or_default();
    assert_eq!(rec.certificates, 0, "{rec:?}");
    // The next day it signs as ever.
    sim.run_until(after_final(D0 + 1), 900);
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
}

/// Round 3's Pi subject: with finality held back on this node alone, Today
/// said "It's Ethereum-wide ... none of the network's validators can sign
/// yet" while the other four had signed. The network view says the day is
/// WAITING here, and what two peers' certificates state so far.
#[test]
fn a_node_waiting_alone_hears_that_others_signed() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].withhold = vec![D0];
    let mut sim = Sim::new("truth-waiting", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert_eq!(sim.record(0, D0).keys[0].outcome, Outcome::Signed);
    let r = sim.record(3, D0);
    assert_eq!(r.state, node_api::types::CycleState::Closed, "{r:?}");
    let nv = sim.node(3).status_api().network();
    let day = nv.unheld.iter().find(|u| u.cycle_day == D0).unwrap_or_else(|| panic!("{nv:?}"));
    assert_eq!(day.why, node_api::status::UNHELD_WAITING, "{day:?}");
    assert_eq!((day.heard_accounts, day.heard_final), (Some(3), false), "{day:?}");
}

/// Round 3's judges: node 0 never counted a grant made just before day one,
/// and its day-one certificate had 3 signers while the new nodes' had 4. A
/// node that judges the day late still counts a vote from a key whose
/// grant it does not hold: such a vote, come before the day is judged, is
/// kept aside (a few per cycle), and its grant asked for.
#[test]
fn a_vote_before_the_day_is_judged_from_an_unknown_key_still_counts() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    // Node 0 sees the day's data three hours after the others.
    specs[0].finality_delay = 3 * 3600;
    specs[0].no_grants = true;
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("truth-early-vote", specs, ids.clone(), grants.clone());
    // Node 0 holds every grant but node 3's.
    for g in &grants[..3] {
        sim.node(0).import_grant(g).unwrap();
    }
    sim.run_until(boundary(D0) + 5 * 3600, 600);
    let c = sim.record(0, D0).certificate.expect("a certificate so far");
    assert_eq!(c.signing_accounts, 4, "node 3's vote and grant: {c:?}");
    sim.run_until(after_final(D0), 900);
    for i in 0..4 {
        assert_eq!(sim.record(i, D0).certificate.unwrap().signing_accounts, 4, "node {i}");
    }
}

/// Round 3's judges, the founders' side: the three founders had all left a
/// new grant (round 3's restart), so when a new node's vote named it, a
/// founder asked two other founders for it, the same two all day, and got
/// nothing. It asks the peer that relayed the vote, which held the grant to
/// pass the vote on.
#[test]
fn a_grant_no_founder_holds_is_asked_of_the_peer_that_relayed_its_vote() {
    // Six nodes, as the judges' devnet: the two peers a founder asks by
    // default are founders, which do not hold the new node's grant.
    let (mut specs, ids, keys) = equal(6, 1_000);
    for s in specs.iter_mut().take(5) {
        s.no_grants = true;
    }
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("truth-relayer", specs, ids.clone(), grants.clone());
    for i in 0..5 {
        for g in &grants[..5] {
            sim.node(i).import_grant(g).unwrap();
        }
    }
    sim.run_until(after_final(D0), 900);
    for i in 0..6 {
        let c = sim.record(i, D0).certificate.expect("a certificate");
        assert_eq!(c.signing_accounts, 6, "node {i}: {c:?}");
    }
}

/// Round 5's delight judge, after a key replace: `validator status` said
/// "key b99009ef: not signed: signing was paused" of a new key whose grant
/// counted from the next day, and raised "key b99009ef has no grant for
/// cycle 20760". A key with no grant for the day says so, paused or not,
/// and a new key beside one that signs, or a retired one, is no alert.
#[test]
fn a_replaced_key_and_its_successor_are_said_as_they_are() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let new = bls("truth-replace-new");
    specs[3].keys.push(new.clone());
    let mut sim = Sim::new("truth-replace", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3 * 3600, 600);
    let api = sim.node(3).status_api();
    let (old_id, new_id) = (node_api::hex::h32(&kid(&keys[3])), node_api::hex::h32(&kid(&new)));
    let outcome = |sim: &Sim, day: u32, id: &str| {
        sim.record(3, day).keys.into_iter().find(|k| k.key_id == id).unwrap_or_else(|| panic!("{id} on {day}"))
    };
    assert_eq!(outcome(&sim, D0, &old_id).outcome, Outcome::Signed);
    assert_eq!(outcome(&sim, D0, &new_id).reason.as_deref(), Some("NOT_GRANTED"));
    let not_granted = |sim: &Sim| {
        sim.node(3).status_api().alerts().into_iter().filter(|a| a.code == "NOT_GRANTED").collect::<Vec<_>>()
    };
    assert!(not_granted(&sim).is_empty(), "the new key's grant is on its way: {:?}", not_granted(&sim));
    // The wallet replaces the old key with the new one, and the holder
    // pauses: the new key's grant counts from tomorrow.
    let ControlReply::Draft { digest, .. } = api
        .control(ControlCommand::DraftGrant {
            account: ids[3].wallet.to_string(),
            auth_version: None,
            keys: vec![(new_id.clone(), 1)],
            keep_current: None,
        })
        .unwrap()
    else {
        panic!()
    };
    let sig = keys::eip712::sign(&ids[3].secret, &node_api::hex::parse32(&digest).unwrap()).unwrap();
    let ControlReply::Grant { effective_from_day, .. } = api
        .control(ControlCommand::SubmitGrant {
            account: ids[3].wallet.to_string(),
            auth_version: 2,
            signature: keys::hex::encode0x(&sig),
        })
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(effective_from_day, D0 + 1);
    api.control(ControlCommand::PauseSigning).unwrap();
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    assert_eq!(outcome(&sim, D0, &new_id).reason.as_deref(), Some("BEFORE_GRANT"), "not PAUSED");
    sim.run_until(boundary(D0 + 1) + 3 * 3600, 600);
    assert_eq!(outcome(&sim, D0 + 1, &new_id).reason.as_deref(), Some("PAUSED"));
    assert_eq!(outcome(&sim, D0 + 1, &old_id).reason.as_deref(), Some("NOT_GRANTED"), "retired, not paused");
    assert!(not_granted(&sim).is_empty(), "a replace is no alert: {:?}", not_granted(&sim));
}

/// Round 5's pride judge: the peak, opened again two days on, recounted
/// "one of the first 6 accounts" from the next day's roster. The counts at
/// the moment the grant was held are kept with it, and the update date is
/// in the status on mainnet only.
#[test]
fn the_moment_a_grant_was_held_reads_the_same_later() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new("truth-moment", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    authorize(&sim, 3, &ids[3], &keys[3]);
    let held = |sim: &Sim| {
        let g = sim.node(3).status_api().keys().grants.into_iter().find(|g| g.account == ids[3].wallet.to_string());
        g.map(|g| (g.keys_when_held, g.accounts_when_held))
    };
    let then = held(&sim).expect("the grant");
    assert_eq!(then, (Some(4), Some(4)), "three founders and this one");
    sim.run_until(after_final(D0 + 2), 900);
    assert_eq!(held(&sim), Some(then), "kept as it was");
    let st = sim.node(3).status_api().status();
    assert_eq!(st.update_by_unix, None, "a test network reads no Ethereum");
}

/// Merge round 5, the page's ask: every certificate says how many accounts
/// its own roster holds, so a past day's certificate page reads "Accounts
/// behind them, N of M" (only the network's current day had an M). Two
/// keys of one account count once.
#[test]
fn a_certificate_counts_the_accounts_on_its_own_roster() {
    let (mut specs, ids, keys) = equal(3, 1_000);
    let second = bls("key 0b");
    specs[0] = Spec::keys(vec![keys[0].clone(), second.clone()]);
    let net = devnet();
    let mut grants = grants_for(&net, &ids, &keys);
    grants[0] = grant(&net, &ids[0], 1, cutoff_number(D0 - 1), &[(&keys[0], 1), (&second, 1)]);
    let mut sim = Sim::new("truth-roster-accounts", specs, ids, grants);
    sim.run_until(after_final(D0), 900);
    for i in 0..3 {
        let c = sim.record(i, D0).certificate.expect("the day's certificate");
        assert_eq!((c.roster_count, c.roster_accounts), (4, 3), "node {i}: four keys, three accounts");
    }
}

/// Round 6's pride judge: Today and Keys said "3 days signed" while
/// Settings and Leave said "2 certificates", the same morning: today's
/// signature joins its certificate only at the final time. The record says
/// which signed days are not final yet, and counts each once it is.
#[test]
fn a_signed_day_waits_beside_the_record_until_its_certificate_is_final() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-not-final", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    let r = sim.node(0).status_api().status().record.unwrap();
    assert_eq!((r.certificates, r.signed_not_final.as_slice()), (1, &[][..]), "{r:?}");
    sim.run_until(boundary(D0 + 1) + 6 * 3600, 600);
    assert_eq!(sim.record(0, D0 + 1).keys[0].outcome, Outcome::Signed);
    let r = sim.node(0).status_api().status().record.unwrap();
    assert_eq!((r.certificates, r.signed_not_final.as_slice()), (1, &[D0 + 1][..]), "{r:?}");
    sim.run_until(after_final(D0 + 1) + 600, 900);
    let r = sim.node(0).status_api().status().record.unwrap();
    assert_eq!((r.certificates, r.signed_not_final.as_slice()), (2, &[][..]), "{r:?}");
}

/// rc.10's Tor report: `GET /api/v1/diagnose/tor` makes one on demand
/// (node-api's `diagnose`), from the status. A node with Tor off says so,
/// and the status carries none by itself.
#[test]
fn the_tor_report_is_made_on_demand() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("truth-tor-report", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3600, 600);
    let api = sim.node(0).status_api();
    let r = api.diagnose_tor().expect("a report");
    assert!(!r.automatic);
    assert!(r.text.starts_with("Tor report, 6529 Validator "), "{}", r.text);
    assert!(r.text.contains("\nTor: off in the settings\n"), "{}", r.text);
    assert!(api.status().tor.report.is_none(), "Tor off: no report by itself");
}

/// rc.10's linked-wallet reasons: a key authorized by a fifth wallet of an
/// account that already has four is told the account is full, not "sign
/// again with a wallet of the account".
#[test]
fn a_key_authorized_by_a_fifth_wallet_is_told_the_account_is_full() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    // ids[3]'s account has four wallets from the start.
    let others: Vec<Identity> = (0..3).map(|i| Identity::new(&format!("account wallet {i}"), 0)).collect();
    ids[3].joined = others.iter().map(|o| (0, o.wallet)).collect();
    // Node 3 has a second key, authorized by a fifth wallet.
    let extra = bls("a fifth wallet's key");
    specs[3].keys.push(extra.clone());
    let fifth = Identity::new("a fifth wallet", 0);
    let mut grants = grants_for(&net, &ids, &keys);
    grants.push(grant(&net, &fifth, 1, cutoff_number(D0 - 1), &[(&extra, 1)]));
    let mut sim = Sim::new("truth-full", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let st = sim.node(3).status_api().status();
    let id = |k: &keys::bls::SecretKey| node_api::hex::h32(&kid(k));
    let k = st.keys.iter().find(|k| k.key.key_id == id(&extra)).expect("the second key");
    assert_eq!(k.standing, node_api::status::STANDING_NOT_COUNTED, "{k:?}");
    let n = k.authorization_note.as_ref().expect("a note");
    assert_eq!((n.why.as_str(), n.account_wallets), (node_api::status::NOTE_ACCOUNT_FULL, Some(4)), "{n:?}");
    // A node with no identity switch groups every day by consolidations of
    // four wallets, and says so.
    assert_eq!((n.by_identity, n.max_wallets), (false, Some(4)), "{n:?}");
    assert_eq!(n.wallet, fifth.wallet.to_string());
    let first = st.keys.iter().find(|k| k.key.key_id == id(&keys[3])).expect("the first key");
    assert!(first.authorization_note.is_none(), "it counts: {first:?}");
}

/// The same fifth wallet on a node whose newest TDH day groups wallets by
/// the 6529 chain's identities (from day 0 here, each identity holding up
/// to 16): an identity of four wallets isn't full, so the note says the
/// wallet isn't counted yet, by identity, with the chain's limit.
#[test]
fn a_fifth_wallet_on_an_identity_day_is_not_told_the_identity_is_full() {
    let (mut specs, mut ids, keys) = equal(4, 1_000);
    let net = devnet();
    let others: Vec<Identity> = (0..3).map(|i| Identity::new(&format!("account wallet {i}"), 0)).collect();
    ids[3].joined = others.iter().map(|o| (0, o.wallet)).collect();
    let extra = bls("a fifth wallet's key");
    specs[3].keys.push(extra.clone());
    let fifth = Identity::new("a fifth wallet", 0);
    let mut grants = grants_for(&net, &ids, &keys);
    grants.push(grant(&net, &fifth, 1, cutoff_number(D0 - 1), &[(&extra, 1)]));
    let mut sim = Sim::new("truth-identity-full", specs, ids.clone(), grants);
    sim.node(3).set_identity_days(node::standing::IdentityDays {
        from: Arc::new(|| Some(0)),
        max_wallets: Arc::new(|_| Some(16)),
    });
    sim.run_until(boundary(D0) + 4 * 3600, 600);
    let st = sim.node(3).status_api().status();
    let id = |k: &keys::bls::SecretKey| node_api::hex::h32(&kid(k));
    let k = st.keys.iter().find(|k| k.key.key_id == id(&extra)).expect("the second key");
    assert_eq!(k.standing, node_api::status::STANDING_NOT_COUNTED, "{k:?}");
    let n = k.authorization_note.as_ref().expect("a note");
    assert_eq!(n.why, node_api::status::NOTE_NOT_IN_ACCOUNT, "{n:?}");
    assert_eq!((n.by_identity, n.max_wallets, n.account_wallets), (true, Some(16), None), "{n:?}");
    assert_eq!(n.wallet, fifth.wallet.to_string());
}
