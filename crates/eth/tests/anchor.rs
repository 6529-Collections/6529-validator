//! The light-client anchor against real mainnet light-client data, offline:
//! lightclient's fixtures (bootstrap at the first checkpoint of period
//! 1881, the best updates of periods 1881-1883, a finality update) served
//! by mock beacon servers.

mod common;

use common::{read_json, Mock, LIGHTCLIENT_FIXTURES};
use eth::anchor::{check_checkpoint, AnchorState, LightClientAnchor, CLOCK_TOLERANCE_SECS};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::{AnchorSource, CheckpointConfig, Error};
use lightclient::config::{MAINNET_GENESIS_TIME, SECONDS_PER_SLOT};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn raw(name: &str) -> String {
    std::fs::read_to_string(format!("{LIGHTCLIENT_FIXTURES}/{name}")).unwrap()
}

struct Setup {
    root: [u8; 32],
    root_hex: String,
    now: u64,
    expected: (u64, String),
}

fn setup() -> Setup {
    let m = read_json(&format!("{LIGHTCLIENT_FIXTURES}/manifest.json"));
    let root_hex = m["trusted_block_root"].as_str().unwrap().to_string();
    let slot = m["wall_clock_slot_at_fetch"].as_u64().unwrap();
    Setup {
        root: lightclient::json::hex_bytes::<32>(&root_hex).unwrap(),
        root_hex,
        now: MAINNET_GENESIS_TIME + slot * SECONDS_PER_SLOT,
        expected: (
            m["expected_finalized_execution"]["block_number"].as_u64().unwrap(),
            m["expected_finalized_execution"]["block_hash"].as_str().unwrap().to_string(),
        ),
    }
}

/// Serves the fixtures at `base`, reporting the checkpoint canonical and finalized.
fn serve_beacon(mock: &Mock, base: &str, s: &Setup) {
    let status =
        json!({"execution_optimistic": false, "finalized": true, "data": {"root": s.root_hex, "canonical": true}});
    mock.serve_get(&format!("{base}/eth/v1/beacon/headers/{}", s.root_hex), 200, status.to_string());
    mock.serve_get(&format!("{base}/eth/v1/beacon/light_client/bootstrap/{}", s.root_hex), 200, raw("bootstrap.json"));
    mock.serve_get(
        &format!("{base}/eth/v1/beacon/light_client/updates?start_period=1881&count=3"),
        200,
        raw("updates.json"),
    );
    mock.serve_get(&format!("{base}/eth/v1/beacon/light_client/finality_update"), 200, raw("finality_update.json"));
}

fn beacon(mock: &Arc<Mock>, bases: &[&str]) -> BeaconClient {
    let endpoints = bases
        .iter()
        .map(|b| {
            let mut e = BeaconEndpoint::new(*b, *b);
            e.min_interval = std::time::Duration::ZERO;
            e
        })
        .collect();
    BeaconClient::new(mock.clone(), endpoints).unwrap()
}

#[test]
fn bootstraps_syncs_and_names_the_finalized_execution_block() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    serve_beacon(&mock, "http://b", &s);
    let beacon = beacon(&mock, &["http://a", "http://b"]);
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 2 };
    let mut lc = LightClientAnchor::bootstrap(&beacon, &cfg, s.now).unwrap();
    assert_eq!(lc.store().finalized_period(), 1881);
    let anchor = lc.sync(&beacon, s.now).unwrap();
    assert_eq!(anchor.number(), s.expected.0);
    assert_eq!(format!("{:#x}", anchor.hash()), s.expected.1);
    assert!(anchor.is_light_client());
    assert!(matches!(anchor.source(), AnchorSource::LightClient { .. }));
    assert_eq!(lc.store().finalized_period(), 1883);

    // The node's own state round-trips as the next checkpoint.
    let dir = std::env::temp_dir().join(format!("eth-anchor-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("anchor.txt");
    let state = lc.state();
    state.save(&path).unwrap();
    assert_eq!(AnchorState::load(&path).unwrap(), Some(state));
    assert_eq!(AnchorState::load(&dir.join("missing")).unwrap(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_checkpoint_needs_confirmations_and_reports_contradictions() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    serve_beacon(&mock, "http://b2", &s);
    // "b" does not know the root; "c" says it is not canonical.
    mock.serve_get(
        &format!("http://c/eth/v1/beacon/headers/{}", s.root_hex),
        200,
        json!({"finalized": false, "data": {"root": s.root_hex, "canonical": false}}).to_string(),
    );
    let ab = beacon(&mock, &["http://a", "http://b"]);
    assert_eq!(check_checkpoint(&ab, &CheckpointConfig { root: s.root, min_confirmations: 1 }).unwrap().confirmed, 1);
    let err = check_checkpoint(&ab, &CheckpointConfig { root: s.root, min_confirmations: 2 }).unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    // Finding 5: one server's "not canonical" does not veto a checkpoint
    // that enough others confirm; it is reported.
    let ac = beacon(&mock, &["http://c", "http://a"]);
    let check = check_checkpoint(&ac, &CheckpointConfig { root: s.root, min_confirmations: 1 }).unwrap();
    assert_eq!(check.confirmed, 1);
    assert_eq!(check.conflicts.len(), 1);
    assert!(check.conflicts[0].contains("not canonical"), "{:?}", check.conflicts);
    let acb = beacon(&mock, &["http://c", "http://a", "http://b2"]);
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 2 };
    let lc = LightClientAnchor::bootstrap(&acb, &cfg, s.now).unwrap();
    assert_eq!(lc.checkpoint_check().unwrap().conflicts.len(), 1);
    // Too few confirmations: the error lists the contradiction too.
    let err = check_checkpoint(&ac, &cfg).unwrap_err();
    assert!(err.to_string().contains("not canonical"), "{err}");
    // An answer about another root is not a confirmation.
    let other = "0x".to_string() + &"11".repeat(32);
    mock.serve_get(
        &format!("http://d/eth/v1/beacon/headers/{}", s.root_hex),
        200,
        json!({"finalized": true, "data": {"root": other, "canonical": true}}).to_string(),
    );
    let d = beacon(&mock, &["http://d"]);
    assert!(check_checkpoint(&d, &CheckpointConfig { root: s.root, min_confirmations: 1 }).is_err());
}

#[test]
fn two_names_for_one_beacon_server_cannot_confirm_a_checkpoint_twice() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    serve_beacon(&mock, "http://b", &s);
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 2 };
    let aliases = beacon(&mock, &["http://a", "http://a/"]);
    let err = LightClientAnchor::bootstrap(&aliases, &cfg, s.now).unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    assert_eq!(mock.requests(&format!("http://a/eth/v1/beacon/headers/{}", s.root_hex)), 1);
    assert_eq!(mock.requests(&format!("http://a/eth/v1/beacon/light_client/bootstrap/{}", s.root_hex)), 0);
    let distinct = beacon(&mock, &["http://a", "http://a/", "http://b"]);
    assert_eq!(check_checkpoint(&distinct, &cfg).unwrap().confirmed, 2);
}

#[test]
fn losing_either_checkpoint_witness_stops_bootstrap_until_another_confirms() {
    let s = setup();
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 2 };
    for (down, up) in [("http://a", "http://b"), ("http://b", "http://a")] {
        let mock = Mock::new();
        serve_beacon(&mock, up, &s);
        let pair = beacon(&mock, &["http://a", "http://b"]);
        assert!(matches!(LightClientAnchor::bootstrap(&pair, &cfg, s.now), Err(Error::Unavailable { .. })));
        assert_eq!(mock.requests(&format!("{up}/eth/v1/beacon/light_client/bootstrap/{}", s.root_hex)), 0);
        let path = format!("{down}/eth/v1/beacon/headers/{}", s.root_hex);
        let status = json!({"finalized": false, "data": {"root": s.root_hex, "canonical": true}});
        mock.serve_get(&path, 200, status.to_string());
        assert!(check_checkpoint(&pair, &cfg).is_err());
        serve_beacon(&mock, "http://replacement", &s);
        let replacement = beacon(&mock, &[up, "http://replacement"]);
        let mut lc = LightClientAnchor::bootstrap(&replacement, &cfg, s.now).unwrap();
        let anchor = lc.sync(&replacement, s.now).unwrap();
        assert_eq!((anchor.number(), format!("{:#x}", anchor.hash())), s.expected);
    }
}

#[test]
fn bad_data_from_one_server_moves_to_the_next() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://good", &s);
    serve_beacon(&mock, "http://bad", &s);
    // "bad" serves a bootstrap whose sync committee is altered, updates
    // with a flipped signature byte, and a finality update with a forged
    // execution block hash.
    let flip = |text: String, needle: &str| {
        let i = text.find(needle).unwrap() + needle.len() + 3;
        let mut b = text.into_bytes();
        b[i] = if b[i] == b'0' { b'1' } else { b'0' };
        String::from_utf8(b).unwrap()
    };
    mock.serve_get(
        &format!("http://bad/eth/v1/beacon/light_client/bootstrap/{}", s.root_hex),
        200,
        flip(raw("bootstrap.json"), "\"aggregate_pubkey\":"),
    );
    mock.serve_get(
        "http://bad/eth/v1/beacon/light_client/updates?start_period=1881&count=3",
        200,
        flip(raw("updates.json"), "\"sync_committee_signature\":"),
    );
    mock.serve_get(
        "http://bad/eth/v1/beacon/light_client/finality_update",
        200,
        flip(raw("finality_update.json"), "\"block_hash\":"),
    );
    let beacon = beacon(&mock, &["http://bad", "http://good"]);
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 2 };
    let mut lc = LightClientAnchor::bootstrap(&beacon, &cfg, s.now).unwrap();
    let anchor = lc.sync(&beacon, s.now).unwrap();
    assert_eq!(anchor.number(), s.expected.0);
    assert_eq!(format!("{:#x}", anchor.hash()), s.expected.1);

    // With only the bad server, nothing verifies: fail closed.
    let only_bad = BeaconClient::new(mock.clone(), vec![BeaconEndpoint::new("bad", "http://bad")]).unwrap();
    let err = LightClientAnchor::bootstrap_unchecked(&only_bad, &s.root, s.now).unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
}

#[test]
fn a_store_past_weak_subjectivity_accepts_nothing() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    let beacon = beacon(&mock, &["http://a"]);
    // About a year later.
    let later = s.now + 365 * 86_400;
    let err = LightClientAnchor::bootstrap_unchecked(&beacon, &s.root, later).unwrap_err();
    assert!(
        matches!(err, Error::LightClient { error: lightclient::Error::WeakSubjectivityExpired { .. }, .. }),
        "{err}"
    );
    let mut lc = LightClientAnchor::bootstrap_unchecked(&beacon, &s.root, s.now).unwrap();
    let err = lc.sync(&beacon, later).unwrap_err();
    assert!(
        matches!(err, Error::LightClient { error: lightclient::Error::WeakSubjectivityExpired { .. }, .. }),
        "{err}"
    );
}

#[test]
fn missing_updates_are_unavailable() {
    let s = setup();
    let mock = Mock::new();
    let status = json!({"finalized": true, "data": {"root": s.root_hex, "canonical": true}});
    mock.serve_get(&format!("http://a/eth/v1/beacon/headers/{}", s.root_hex), 200, status.to_string());
    mock.serve_get(
        &format!("http://a/eth/v1/beacon/light_client/bootstrap/{}", s.root_hex),
        200,
        raw("bootstrap.json"),
    );
    mock.serve_get("http://a/eth/v1/beacon/light_client/updates?start_period=1881&count=3", 200, "[]");
    let beacon = beacon(&mock, &["http://a"]);
    let mut lc =
        LightClientAnchor::bootstrap(&beacon, &CheckpointConfig { root: s.root, min_confirmations: 1 }, s.now).unwrap();
    assert!(matches!(lc.sync(&beacon, s.now), Err(Error::Unavailable { .. })));
}

/// rc.5 known issue 14: just past a sync-committee period's boundary no
/// server can give the update into the new period yet, and every sync
/// failed with "light-client updates from period P to P+1" unavailable.
/// A store whose next committee is known follows finality into the new
/// period without it; without that committee the sync still fails.
#[test]
fn just_past_a_period_boundary_the_known_next_committee_follows_finality() {
    let s = setup();
    let mock = Mock::new();
    let status = json!({"finalized": true, "data": {"root": s.root_hex, "canonical": true}});
    mock.serve_get(&format!("http://a/eth/v1/beacon/headers/{}", s.root_hex), 200, status.to_string());
    mock.serve_get(
        &format!("http://a/eth/v1/beacon/light_client/bootstrap/{}", s.root_hex),
        200,
        raw("bootstrap.json"),
    );
    // Periods 1881 and 1882 only: the store ends in 1882 with 1883's
    // committee as next, and the clock is in 1883, whose update no server
    // has (any later request is unanswered).
    let updates: Vec<serde_json::Value> = serde_json::from_str(&raw("updates.json")).unwrap();
    mock.serve_get(
        "http://a/eth/v1/beacon/light_client/updates?start_period=1881&count=3",
        200,
        serde_json::to_string(&updates[..2]).unwrap(),
    );
    mock.serve_get("http://a/eth/v1/beacon/light_client/finality_update", 200, raw("finality_update.json"));
    let client = beacon(&mock, &["http://a"]);
    let mut lc =
        LightClientAnchor::bootstrap(&client, &CheckpointConfig { root: s.root, min_confirmations: 1 }, s.now).unwrap();
    let anchor = lc.sync(&client, s.now).unwrap();
    assert_eq!((anchor.number(), format!("{:#x}", anchor.hash())), s.expected);
    assert_eq!(lc.store().finalized_period(), 1883);

    // With only period 1881's update the store holds 1882's committee as
    // next, not 1883's: two periods short, nothing it can verify, so the
    // sync is unavailable as before.
    let mock = Mock::new();
    mock.serve_get(&format!("http://a/eth/v1/beacon/headers/{}", s.root_hex), 200, status.to_string());
    mock.serve_get(
        &format!("http://a/eth/v1/beacon/light_client/bootstrap/{}", s.root_hex),
        200,
        raw("bootstrap.json"),
    );
    mock.serve_get(
        "http://a/eth/v1/beacon/light_client/updates?start_period=1881&count=3",
        200,
        serde_json::to_string(&updates[..1]).unwrap(),
    );
    mock.serve_get("http://a/eth/v1/beacon/light_client/finality_update", 200, raw("finality_update.json"));
    let client = beacon(&mock, &["http://a"]);
    let mut lc =
        LightClientAnchor::bootstrap(&client, &CheckpointConfig { root: s.root, min_confirmations: 1 }, s.now).unwrap();
    assert!(matches!(lc.sync(&client, s.now), Err(Error::Unavailable { .. })));
}

/// Finding 5: every beacon server is asked for finality, and the freshest
/// update that verifies wins. A server serving an older (still valid)
/// finality update, first in the list, used to end the search with the
/// light client short of the latest finalized block.
#[test]
fn a_stale_finality_server_does_not_hold_the_anchor_back() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://stale", &s);
    serve_beacon(&mock, "http://fresh", &s);
    // The stale server's finality update is period 1883's best update,
    // which the light client has already applied: valid, but older.
    let updates: serde_json::Value = serde_json::from_str(&raw("updates.json")).unwrap();
    let mut stale = updates[2].clone();
    let data = stale["data"].as_object_mut().unwrap();
    data.remove("next_sync_committee");
    data.remove("next_sync_committee_branch");
    mock.serve_get("http://stale/eth/v1/beacon/light_client/finality_update", 200, stale.to_string());
    let beacon = beacon(&mock, &["http://stale", "http://fresh"]);
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 2 };
    let mut lc = LightClientAnchor::bootstrap(&beacon, &cfg, s.now).unwrap();
    let anchor = lc.sync(&beacon, s.now).unwrap();
    assert_eq!(anchor.number(), s.expected.0);
    assert_eq!(format!("{:#x}", anchor.hash()), s.expected.1);
    let reports = lc.finality_reports();
    assert_eq!(reports.len(), 2);
    assert!(reports[1].contains("15432576 applied"), "{reports:?}");
}

/// Serves `inner`, answering a finality update only after `delay`: a
/// server reached over Tor, or one that answers a slot later.
struct Slow {
    inner: Arc<Mock>,
    delay: std::time::Duration,
}

impl eth::Transport for Slow {
    fn post_json(&self, url: &str, body: &[u8], t: std::time::Duration, max: u64) -> Result<eth::HttpReply, String> {
        self.inner.post_json(url, body, t, max)
    }

    fn get_json(&self, url: &str, t: std::time::Duration, max: u64) -> Result<eth::HttpReply, String> {
        if url.ends_with("/finality_update") {
            std::thread::sleep(self.delay);
        }
        self.inner.get_json(url, t, max)
    }
}

/// B65: each answer is checked against the clock when it arrives. A sync
/// used to read the slot once, before asking every server, and refused a
/// finality update signed after it began (`InvalidSlotOrder`), which could
/// stall the anchor. An update signed later than the clock plus
/// `CLOCK_TOLERANCE_SECS` is still refused.
///
/// The margins hold on any runner: the refusal needs only a sync that
/// takes less than 30 s, and an answer delayed 1.1 s reaches the update's
/// slot however slow the runner is. With a 1 s margin for the refusal, this
/// test failed on macOS CI: the wall clock, read in whole seconds, ticked
/// during the sync answered at once.
#[test]
fn a_finality_update_signed_after_the_sync_began_is_applied() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    let at_once = beacon(&mock, &["http://a"]);
    let slow = BeaconClient::new(
        Arc::new(Slow { inner: mock.clone(), delay: Duration::from_millis(1_100) }),
        vec![BeaconEndpoint::new("http://a", "http://a")],
    )
    .unwrap();
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 1 };
    let lc = LightClientAnchor::bootstrap(&at_once, &cfg, s.now).unwrap();
    let update: serde_json::Value = serde_json::from_str(&raw("finality_update.json")).unwrap();
    let signature_slot: u64 = update["data"]["signature_slot"].as_str().unwrap().parse().unwrap();
    let signed = MAINNET_GENESIS_TIME + signature_slot * SECONDS_PER_SLOT;

    // A sync that starts 30 s before the clock, with its tolerance, reaches
    // the update's slot, answered at once: the update is from the future.
    // Refused, and the anchor does not move.
    let mut early = lc.clone();
    let err = early.sync(&at_once, signed - CLOCK_TOLERANCE_SECS - 30).unwrap_err().to_string();
    assert!(err.contains("slots violate"), "{err}");
    // And says the clock is behind, by how much at least: 90 s less the
    // whole seconds the sync took.
    assert!(err.contains("this computer's clock is at least "), "{err}");
    assert!(err.contains(&format!(" s behind (the answer was signed at slot {signature_slot}, ")), "{err}");

    // A sync that starts 1 s before the clock reaches it, answered 1.1 s
    // later: applied.
    let mut later = lc.clone();
    let anchor = later.sync(&slow, signed - CLOCK_TOLERANCE_SECS - 1).unwrap();
    assert_eq!(anchor.number(), s.expected.0);
    assert_eq!(format!("{:#x}", anchor.hash()), s.expected.1);
    assert!(later.finality_reports()[0].contains("applied"), "{:?}", later.finality_reports());

    // A clock up to the tolerance behind still follows finality.
    let mut behind = lc.clone();
    assert_eq!(behind.sync(&at_once, signed - CLOCK_TOLERANCE_SECS).unwrap().number(), s.expected.0);
}

/// The wall clock of [`a_finality_update_after_the_computer_slept_is_checked_against_the_clock_it_woke_to`],
/// in milliseconds since 1970.
static WALL: AtomicU64 = AtomicU64::new(0);

fn wall() -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(WALL.load(SeqCst))
}

/// Serves `inner`; a finality update comes back with the wall clock `wall`
/// (milliseconds) moved by `jump_ms`, and no later by an `Instant`: the
/// computer slept, or its clock was set.
struct Sleeps {
    inner: Arc<Mock>,
    wall: &'static AtomicU64,
    jump_ms: i64,
}

impl eth::Transport for Sleeps {
    fn post_json(&self, url: &str, body: &[u8], t: std::time::Duration, max: u64) -> Result<eth::HttpReply, String> {
        self.inner.post_json(url, body, t, max)
    }

    fn get_json(&self, url: &str, t: std::time::Duration, max: u64) -> Result<eth::HttpReply, String> {
        if url.ends_with("/finality_update") {
            self.wall.fetch_update(SeqCst, SeqCst, |ms| ms.checked_add_signed(self.jump_ms)).unwrap();
        }
        self.inner.get_json(url, t, max)
    }
}

/// B151 (an Intel Mac, every server's finality update refused as "slots
/// violate current >= signature > attested >= finalized"): a sync read the
/// time an answer arrived as its start plus an `Instant`'s elapsed time,
/// and an `Instant` stops while the computer sleeps (macOS's
/// CLOCK_UPTIME_RAW). An answer that came back after a sleep was taken for
/// one signed in the future. The wall clock's advance counts now; and a
/// refusal for the slots' order names the slots.
#[test]
fn a_finality_update_after_the_computer_slept_is_checked_against_the_clock_it_woke_to() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    let at_once = beacon(&mock, &["http://a"]);
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 1 };
    let lc = LightClientAnchor::bootstrap(&at_once, &cfg, s.now).unwrap();
    let update: serde_json::Value = serde_json::from_str(&raw("finality_update.json")).unwrap();
    let slot = |k: &str| -> u64 { update["data"][k]["beacon"]["slot"].as_str().unwrap().parse().unwrap() };
    let signature_slot: u64 = update["data"]["signature_slot"].as_str().unwrap().parse().unwrap();
    let signed = MAINNET_GENESIS_TIME + signature_slot * SECONDS_PER_SLOT;
    // The sync starts 30 minutes before the update is signed; the computer
    // sleeps an hour while the server answers.
    let start = signed - 1_800;
    let asleep = BeaconClient::new(
        Arc::new(Sleeps { inner: mock.clone(), wall: &WALL, jump_ms: 3_600_000 }),
        vec![BeaconEndpoint::new("http://a", "http://a")],
    )
    .unwrap();

    // Read against the start plus the time awake alone (the system clock
    // here does not jump): refused as from the future, its slots named.
    let mut awake_only = lc.clone();
    let err = awake_only.sync(&asleep, start).unwrap_err().to_string();
    let named = format!(
        "slots violate current >= signature > attested >= finalized (signed at slot {signature_slot}, attested {}, \
         finalized {}; this clock allows up to slot {})",
        slot("attested_header"),
        slot("finalized_header"),
        (start + CLOCK_TOLERANCE_SECS - MAINNET_GENESIS_TIME) / SECONDS_PER_SLOT
    );
    assert!(err.contains(&named), "{err}");
    assert!(awake_only.refused_for_clock(), "the clock, not the server, is why");
    assert_eq!(awake_only.clock_behind_slot(), Some(awake_only.store().finalized_header().beacon.slot));
    // A later sync that ends otherwise (here past the weak-subjectivity
    // period) says nothing of the clock.
    let mut later = awake_only.clone();
    assert!(later.sync(&asleep, start + 400 * 86_400).is_err());
    assert!(!later.refused_for_clock());
    assert_eq!(later.clock_behind_slot(), None);

    // Against the wall clock it woke to: applied.
    WALL.store(start * 1_000, SeqCst);
    let mut woke = lc.clone().with_wall_clock(wall);
    let anchor = woke.sync(&asleep, start).unwrap();
    assert_eq!(anchor.number(), s.expected.0);
    assert!(woke.finality_reports()[0].contains("applied"), "{:?}", woke.finality_reports());
    assert!(!woke.refused_for_clock());
}

/// The wall clock of [`the_wall_clock_counts_only_the_time_that_passed`],
/// in milliseconds since 1970.
static TICKS: AtomicU64 = AtomicU64::new(0);

fn ticks() -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(TICKS.load(SeqCst))
}

/// A sync's clock never runs ahead of the time that passed. It counted
/// the wall clock's advance in whole seconds of Unix time, so a sync that
/// began at x.999 s counted a second after 1 ms: an update signed past the
/// tolerance 30 s after the sync began was applied when it came back
/// 29.002 s later. It is refused now, and applied when it comes back 30 s
/// later. A wall clock set back during a sync counts nothing. The margin
/// holds on any runner: only a sync that took 30 s by its `Instant` would
/// apply the update early.
#[test]
fn the_wall_clock_counts_only_the_time_that_passed() {
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    let at_once = beacon(&mock, &["http://a"]);
    let cfg = CheckpointConfig { root: s.root, min_confirmations: 1 };
    let lc = LightClientAnchor::bootstrap(&at_once, &cfg, s.now).unwrap();
    let update: serde_json::Value = serde_json::from_str(&raw("finality_update.json")).unwrap();
    let signature_slot: u64 = update["data"]["signature_slot"].as_str().unwrap().parse().unwrap();
    let start = MAINNET_GENESIS_TIME + signature_slot * SECONDS_PER_SLOT - CLOCK_TOLERANCE_SECS - 30;
    let after = |jump_ms: i64| {
        BeaconClient::new(
            Arc::new(Sleeps { inner: mock.clone(), wall: &TICKS, jump_ms }),
            vec![BeaconEndpoint::new("http://a", "http://a")],
        )
        .unwrap()
    };

    // From x.999 s to x+30.001 s: 29.002 s passed, not 30.
    TICKS.store(start * 1_000 + 999, SeqCst);
    let mut early = lc.clone().with_wall_clock(ticks);
    let err = early.sync(&after(29_002), start).unwrap_err().to_string();
    assert!(err.contains("this computer's clock is at least 61 s behind"), "{err}");

    // 30 s: the clock reaches the update's slot.
    TICKS.store(start * 1_000 + 999, SeqCst);
    let mut on_time = lc.clone().with_wall_clock(ticks);
    let anchor = on_time.sync(&after(30_000), start).unwrap();
    assert_eq!(anchor.number(), s.expected.0);
    assert!(on_time.finality_reports()[0].contains("applied"), "{:?}", on_time.finality_reports());

    // Set back an hour: no time passed by the wall clock.
    TICKS.store(start * 1_000 + 999, SeqCst);
    let mut set_back = lc.clone().with_wall_clock(ticks);
    let err = set_back.sync(&after(-3_600_000), start).unwrap_err().to_string();
    assert!(err.contains("slots violate"), "{err}");
}

/// An answer signed after this computer's clock, past the tolerance, says
/// the clock is behind and by how much at least; within the tolerance, or
/// signed before the clock, it says nothing of the clock.
#[test]
fn a_clock_behind_is_said() {
    use eth::anchor::clock_behind;
    let slot = 12_000_000;
    let signed = MAINNET_GENESIS_TIME + slot * SECONDS_PER_SLOT;
    assert_eq!(clock_behind(slot, signed), None);
    assert_eq!(clock_behind(slot, signed - CLOCK_TOLERANCE_SECS), None);
    assert_eq!(clock_behind(slot, signed + 3600), None, "signed before the clock");
    let words = |behind: u64| clock_behind(slot, signed - behind).unwrap();
    assert!(
        words(61).starts_with(
            "this computer's clock is at least 61 s behind (the answer was signed at slot 12000000, 61 s after"
        ),
        "{}",
        words(61)
    );
    assert!(words(600).starts_with("this computer's clock is at least 10 min behind"));
    assert!(words(3 * 3600 + 5).starts_with("this computer's clock is at least 3 h behind"));
    assert!(words(9 * 86_400).starts_with("this computer's clock is at least 9 days behind"));
    assert!(words(61).ends_with("; set the computer to set its clock automatically"));
    // A slot no clock can hold says nothing (B109).
    assert_eq!(clock_behind(u64::MAX, 0), None);
}

/// A devnet's beacon chain (`BeaconNetwork`): its own slot clock, and a
/// saved state that starts only a light client of the same network. A
/// mainnet state file stays two lines, as every release before wrote it.
#[test]
fn a_network_of_its_own_counts_its_own_slots_and_keeps_its_own_state() {
    use eth::anchor::{clock_behind_on, slot_at, slot_start};
    use eth::BeaconNetwork;
    use lightclient::config::FAR_FUTURE_EPOCH;
    let main = BeaconNetwork::mainnet();
    assert!(main.is_mainnet());
    // Mainnet at any fork horizon is mainnet, and only its horizon moves:
    // at the fallback date it is mainnet itself.
    assert_eq!(BeaconNetwork::mainnet_until(eth::scan::MAINNET_HORIZON), main);
    for h in [eth::scan::MAINNET_HORIZON - 10 * 86_400, eth::scan::MAINNET_HORIZON + 7 * 86_400] {
        let moved = BeaconNetwork::mainnet_until(h);
        assert!(moved.is_mainnet());
        assert_ne!(moved, main);
        assert_eq!(BeaconNetwork { forks: main.forks, ..moved }, main);
    }
    for t in [0, MAINNET_GENESIS_TIME, MAINNET_GENESIS_TIME + 12 * 1_000_003 + 7] {
        assert_eq!(main.slot_at(t), slot_at(t));
    }
    assert_eq!(main.slot_start(5), slot_start(5));
    assert_eq!(main.slot_start(u64::MAX), None);

    let genesis = 1_795_000_000;
    let versions = [
        [0x10, 0, 0, 0x38],
        [0x20, 0, 0, 0x38],
        [0x30, 0, 0, 0x38],
        [0x40, 0, 0, 0x38],
        [0x50, 0, 0, 0x38],
        [0x60, 0, 0, 0x38],
        [0x70, 0, 0, 0x38],
    ];
    let dev = BeaconNetwork::devnet(genesis, 2, [7; 32], versions, [0; 7], FAR_FUTURE_EPOCH).unwrap();
    assert!(!dev.is_mainnet());
    assert_eq!(dev.slot_at(genesis - 1), 0);
    assert_eq!(dev.slot_at(genesis + 2 * 900 + 1), 900);
    assert_eq!(dev.slot_start(900), Some(genesis + 1_800));
    assert_eq!(dev.forks.forks()[6].version, [0x70, 0, 0, 0x38]);
    // A clock behind on the devnet's 2-second slots.
    let words = clock_behind_on(&dev, 900, genesis + 1_800 - 120).unwrap();
    assert!(words.starts_with("this computer's clock is at least 2 min behind"), "{words}");
    // Refused: a zero slot, fork epochs that decrease.
    assert!(BeaconNetwork::devnet(genesis, 0, [7; 32], versions, [0; 7], FAR_FUTURE_EPOCH).is_err());
    assert!(BeaconNetwork::devnet(genesis, 2, [7; 32], versions, [0, 0, 0, 0, 0, 5, 4], FAR_FUTURE_EPOCH).is_err());

    let dir = std::env::temp_dir().join(format!("eth-anchor-net-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("anchor.txt");
    let m =
        AnchorState { beacon_root: [1; 32], beacon_slot: 99, genesis_validators_root: main.genesis_validators_root };
    m.save(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2, "a mainnet state stays two lines");
    assert_eq!(AnchorState::load(&path).unwrap(), Some(m));
    assert!(m.is_of(&main) && !m.is_of(&dev));
    let d = AnchorState { beacon_root: [1; 32], beacon_slot: 99, genesis_validators_root: [7; 32] };
    d.save(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 3);
    assert_eq!(AnchorState::load(&path).unwrap(), Some(d));
    assert!(d.is_of(&dev) && !d.is_of(&main));
    std::fs::write(&path, "0x01\n99\nnot hex\n").unwrap();
    assert!(AnchorState::load(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The light client checks every sync committee signature under its own
/// network's genesis validators root: mainnet's updates verify on mainnet
/// and on no network of another root, so a light client of a devnet never
/// follows mainnet by mistake (or the other way).
#[test]
fn updates_signed_on_another_network_never_verify() {
    use eth::BeaconNetwork;
    let s = setup();
    let mock = Mock::new();
    serve_beacon(&mock, "http://a", &s);
    let beacon = beacon(&mock, &["http://a"]);
    let main = BeaconNetwork::mainnet();
    let mut lc = LightClientAnchor::bootstrap_unchecked_on(&main, &beacon, &s.root, s.now).unwrap();
    assert!(lc.network().is_mainnet());
    assert_eq!(lc.sync(&beacon, s.now).unwrap().number(), s.expected.0);

    let other = BeaconNetwork { genesis_validators_root: [9; 32], ..main };
    // The bootstrap itself carries no signature: it verifies against the
    // root alone.
    let mut lc = LightClientAnchor::bootstrap_unchecked_on(&other, &beacon, &s.root, s.now).unwrap();
    assert_eq!(lc.network(), &other);
    assert_eq!(lc.state().genesis_validators_root, [9; 32]);
    let err = lc.sync(&beacon, s.now).unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    assert_eq!(lc.store().finalized_period(), 1881, "nothing applied");
}
