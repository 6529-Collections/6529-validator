//! The async ladder's 16 tests (`bridges/ladder/tests.rs`), each played on
//! the machine through [`Sim`]: the same played network, lines and timers,
//! and the same assertions. Where the machine differs on purpose (DESIGN.md
//! section 4.2) the assertion is adapted and a comment says why.
//!
//! Translation: `WaysReport.attempts` is the round's rows, `blocked` is
//! `failed_here` (the view's `BLOCKED`), `network` the view's
//! `network_state`, the `Memory` file is `Sim.memory`, and a new `Ladder`
//! on the same file is [`Sim::with_memory`]. Probe times are whole seconds
//! here: 300 ms and 800 ms become 0 s and 1 s, in the same order.

use node_api::status::TorState;

use super::sim::*;
use crate::bridges::memory::Remembered;
use crate::sm::connect::{Cfg, Mode, Stuck};
use crate::sm::ladder::{Row, RowState};

fn rows(v: &[(&str, RowState)]) -> Vec<(String, RowState)> {
    v.iter().map(|(w, s)| ((*w).to_string(), *s)).collect()
}

fn row<'a>(s: &'a Sim, way: &str) -> &'a Row {
    s.rows().iter().find(|r| r.way == way).unwrap_or_else(|| panic!("no {way} row: {:?}", s.ways()))
}

fn via(s: &Sim) -> bool {
    s.via().is_some()
}

fn next_try(s: &Sim) -> bool {
    s.tor().is_some_and(|t| t.round.next_try.is_some())
}

fn refused() -> Answers {
    Answers::Fails("REFUSED", "refused, or reset during the handshake")
}

fn with_moat(c: Cfg) -> Cfg {
    let mut c = c;
    if let Some(l) = c.ladder.as_mut() {
        l.moat = true;
    }
    c
}

/// B119: while the holder's "Connect without Tor on this network" holds
/// (Tor dormant), the ladder tries nothing on that network: no relays, no
/// bridge, no bridge service, and shows no way. "Use Tor here again" starts
/// it again from the top, with Tor's relays.
///
/// `Door::pause` is the book now. The holder chose network A earlier; the
/// bridges are tried on network B; the computer moves to A, and the second
/// reading there takes it direct (C8-C9: up to 30 s, where the pause took
/// one). "Use Tor here again" is the holder's command (C28, C22).
#[test]
fn the_ladder_waits_while_the_node_connects_without_tor_here() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), reading: net_b(), ..Net::default() };
    for l in [OBFS4_A, OBFS4_B, SNOW] {
        net.lines.insert(l.into(), (Answers::Never, Boots::In(30)));
    }
    let mut s = Sim::with_book(home(), net, vec![CHOICE_A.into()]);
    // Tor's relays have failed, and the bridges are being tried.
    s.run(130);
    assert!(!s.probed.is_empty(), "bridges tried before the choice");
    s.net.reading = net_a();
    assert!(s.until(30, |s| matches!(s.c.mode, Mode::Direct { .. })), "the chosen network, read twice");
    s.run(3);
    let before = (s.probed.len(), s.moats, s.checks, s.using.clone());
    assert!(s.view().attempts.is_empty(), "no way shown while Tor is not used here");
    s.run(3600);
    let after = (s.probed.len(), s.moats, s.checks, s.using.clone());
    assert_eq!(before, after, "an hour without Tor here: nothing tried");
    // Use Tor here again: from the top.
    assert_eq!(s.choose(false), Some(Ok(())));
    s.run(3);
    assert_eq!(s.ways().first(), Some(&("relays".to_string(), RowState::Trying)), "{:?}", s.ways());
    assert_eq!(s.using, None, "Tor's relays, no bridge");
}

#[test]
fn tor_relays_that_work_are_all_it_takes() {
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(20)), ..Net::default() });
    assert!(s.until(3600, via));
    assert_eq!(s.via().as_deref(), Some("relays"));
    assert_eq!(s.ways()[0], ("relays".to_string(), RowState::Connected));
    assert!(s.probed.is_empty(), "no bridge was tried");
    assert_eq!(s.checks, 0, "no internet check needed");
}

/// The owner's laptop: Tor's relays reset, the built-in obfs4 lines do not
/// answer, Snowflake does. Then the next start goes straight to the
/// Snowflake line, and Tor's relays are not tried on that network.
#[test]
fn a_blocked_network_falls_to_the_bridge_that_answers_and_remembers_it() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (refused(), Boots::In(30)));
    net.lines.insert(OBFS4_B.into(), (Answers::Never, Boots::In(30)));
    net.lines.insert(SNOW.into(), (Answers::After(12), Boots::In(90)));
    let lines = net.lines.clone();
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, via));
    assert_eq!(s.via().as_deref(), Some("snowflake"));
    // WebTunnel has no line, so no row; Snowflake comes first in its step,
    // and obfs4 (one line refused, the other not answered yet) stays
    // waiting.
    assert_eq!(
        s.ways(),
        rows(&[("relays", RowState::Failed), ("snowflake", RowState::Connected), ("obfs4", RowState::Waiting)])
    );
    assert_eq!(s.rows()[0].reason.as_deref(), Some("REFUSED"));
    let t = s.now;
    // Relays given up at 75 s, Snowflake answered at 12 s and reached 100%
    // in 90 s.
    assert!((175..=185).contains(&t), "{t} s");
    // Every status while the bridges ran said BLOCKED.
    assert!(s
        .views
        .iter()
        .any(|(_, v)| v.state == TorState::Blocked
            && v.attempts.iter().any(|a| a.state == "trying" && a.way == "snowflake")));
    assert_eq!(s.checks, 1, "the internet checked once, before the bridges");

    // B141: one failed try is a sighting, not a mark.
    let r1 = s.memory[LADDER_A].clone();
    assert_eq!((r1.relays_blocked, r1.block_seen.len(), r1.line.as_deref()), (false, 1, Some(SNOW)));
    // The next start, half an hour later, on the same blocked network: the
    // relays once more, then the line that worked; that second sighting
    // marks the network.
    let mut memory = s.memory.clone();
    memory.insert(LADDER_A.into(), Remembered { block_seen: vec![r1.block_seen[0] - 31 * 60], ..r1 });
    let net2 = Net { relays: Some(Boots::StallsAt(2)), lines: lines.clone(), ..Net::default() };
    let mut s2 = Sim::with_memory(home(), net2, memory);
    assert!(s2.until(3600, via));
    assert_eq!(s2.ways()[..2], rows(&[("relays", RowState::Failed), ("snowflake", RowState::Connected)])[..]);
    assert!(s2.rows()[1].remembered);
    let marked = s2.memory[LADDER_A].clone();
    assert!(marked.relays_blocked && marked.blocked_since.is_some(), "{marked:?}");
    // From then on, the line first and no relays.
    let net3 = Net { relays: Some(Boots::In(10)), lines, ..Net::default() };
    let mut s3 = Sim::with_memory(home(), net3, s2.memory.clone());
    assert!(s3.until(3600, via));
    assert_eq!(s3.via().as_deref(), Some("snowflake"));
    assert_eq!(s3.rows()[0].way, "snowflake");
    assert!(s3.rows()[0].remembered);
    assert!(!s3.rows().iter().any(|a| a.way == "relays"), "relays not tried on a network that blocks them");
    assert_eq!(s3.probed, vec![SNOW.to_string()]);
    // A bridge connection does not move the mark's week.
    assert_eq!(s3.memory[LADDER_A].blocked_since, marked.blocked_since);
    // Another network: relays first.
    let net4 = Net { relays: Some(Boots::In(10)), reading: net_b(), ..Net::default() };
    let mut s4 = Sim::with_memory(home(), net4, s3.memory.clone());
    assert!(s4.until(3600, via));
    assert_eq!(s4.via().as_deref(), Some("relays"));
}

/// B141: a start during a short Tor hiccup (a sentry went READY, BLOCKED,
/// READY on 5 November from guard and microdescriptor failures) fails the
/// relays and connects by a bridge. The next start tries the relays first
/// again, and they connect: the network was never marked. Directory
/// trouble is no sighting at all, and a rack never marks a network.
#[test]
fn a_tor_hiccup_at_a_start_does_not_keep_plain_tor_off_the_network() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), ..Net::default() };
    net.lines.insert(SNOW.into(), (Answers::After(5), Boots::In(30)));
    let lines = net.lines.clone();
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, via));
    assert_eq!(s.via().as_deref(), Some("snowflake"));
    // The hiccup is over at the next start.
    let net2 = Net { relays: Some(Boots::In(10)), lines: lines.clone(), ..Net::default() };
    let mut s2 = Sim::with_memory(home(), net2, s.memory.clone());
    assert!(s2.until(3600, via));
    assert_eq!(s2.ways()[0], ("relays".to_string(), RowState::Connected));
    let after = s2.memory[LADDER_A].clone();
    assert!(!after.relays_blocked && after.block_seen.is_empty() && after.relays_ok_unix.is_some(), "{after:?}");

    // Missing microdescriptors (Arti's "directory did not download") are
    // Tor's trouble: no sighting, however often. A fresh `ways.json`.
    let mut net3 = Net { relays: Some(Boots::StallsAt(40)), lines: lines.clone(), ..Net::default() };
    net3.blockage = Stuck::Other;
    let mut s3 = Sim::new(home(), net3);
    assert!(s3.until(3600, via));
    assert!(s3.memory[LADDER_A].block_seen.is_empty());

    // A rack: two sightings apart, and the relays are still tried first.
    let old = WALL0 - 3600;
    let mut net5 = Net { relays: Some(Boots::StallsAt(2)), lines, ..Net::default() };
    net5.reading.remembered = Some(Remembered {
        relays_blocked: true,
        blocked_since: Some(old),
        block_seen: vec![old - 3600, old],
        ..Remembered::default()
    });
    let mut s5 = Sim::new(rack(), net5);
    assert_eq!(s5.c.wall0, WALL0);
    assert!(s5.until(3600, via));
    assert_eq!(s5.ways()[0], ("relays".to_string(), RowState::Failed), "a rack tries the relays first");
    assert_eq!(s5.memory[LADDER_A].block_seen, vec![old - 3600, old], "and adds no sighting");
}

/// Always use a bridge: Tor's relays are never tried. Snowflake, first in
/// its step, goes to Tor before obfs4 that answered sooner.
#[test]
fn always_a_bridge_never_tries_the_relays() {
    let mut net = Net { relays: Some(Boots::In(5)), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Answers::After(1), Boots::In(40)));
    net.lines.insert(OBFS4_B.into(), (Answers::After(0), Boots::In(40)));
    net.lines.insert(SNOW.into(), (Answers::After(9), Boots::In(40)));
    let mut s = Sim::new(Cfg { ladder: Some(ladder(true)), ..home() }, net);
    assert!(s.until(3600, via));
    assert_eq!(s.via().as_deref(), Some("snowflake"));
    assert!(!s.rows().iter().any(|a| a.way == "relays"));
    assert_eq!(s.checks, 1);
}

/// When Snowflake does not answer, the fastest obfs4 line goes to Tor, with
/// obfs4's shorter stall: a line stuck at 15% is left after 45 s.
#[test]
fn obfs4_goes_when_snowflake_does_not_and_a_stuck_line_is_left_soon() {
    let mut net = Net { relays: Some(Boots::In(5)), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Answers::After(1), Boots::In(40)));
    net.lines.insert(OBFS4_B.into(), (Answers::After(0), Boots::StallsAt(15)));
    net.lines.insert(SNOW.into(), (Answers::Fails("OTHER", "failed"), Boots::In(40)));
    let mut l = ladder(true);
    l.stall_secs.insert("obfs4".into(), 45);
    let mut s = Sim::new(Cfg { ladder: Some(l), ..home() }, net);
    assert!(s.until(3600, via));
    assert_eq!(s.via().as_deref(), Some("obfs4"));
    assert_eq!(s.using.as_deref(), Some(OBFS4_A), "B stalled, then A");
    let t = s.now;
    // B (the fastest) stalls for 45 s; A is asked again and connects in 40 s.
    assert!((85..=100).contains(&t), "{t} s");
}

/// No internet: the status says so, no bridge is tried, and once it is
/// back the round starts again from Tor's relays.
///
/// The async test started a second ladder for the second half; here the
/// same run goes on, and the internet's return starts the round from the
/// relays (L6), as that ladder did.
#[test]
fn no_internet_waits_instead_of_burning_the_bridges() {
    use crate::sm::connect::NetFail;
    let net = Net {
        relays: Some(Boots::StallsAt(0)),
        checks: vec![Err(NetFail::Offline), Err(NetFail::Offline), Err(NetFail::Portal)],
        ..Net::default()
    };
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, |s| s.view().network_state.as_deref() == Some("PORTAL")));
    assert_eq!(s.ways()[0], ("relays".to_string(), RowState::Failed));
    assert!(s.probed.is_empty(), "no bridge tried while offline");
    let saw_offline = s.views.iter().any(|(_, v)| v.network_state.as_deref() == Some("OFFLINE"));
    assert!(saw_offline);
    // Online again: relays first.
    s.net.relays = Some(Boots::In(10));
    assert!(s.until(3600, via));
    assert_eq!(s.via().as_deref(), Some("relays"));
    assert_eq!(s.view().network_state, None);
}

/// A bootstrap that keeps moving is not cut off at the minute: time is
/// added while it moves, up to the cap.
#[test]
fn a_slow_bootstrap_that_keeps_moving_is_given_time() {
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(400)), ..Net::default() });
    assert!(s.until(3600, |s| via(s) || s.tor().is_some_and(|t| t.failed_here)));
    assert_eq!(s.via().as_deref(), Some("relays"), "{:?}", s.ways());
}

/// Every way fails: BLOCKED, each with its reason, and a time to start
/// again.
#[test]
fn when_every_way_fails_the_next_try_is_set() {
    let mut net = Net { relays: Some(Boots::StallsAt(0)), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Answers::Never, Boots::In(1)));
    // It answers lyrebird, then Tor stalls on it.
    net.lines.insert(OBFS4_B.into(), (Answers::After(1), Boots::StallsAt(40)));
    net.lines.insert(SNOW.into(), (Answers::Fails("OTHER", "failed"), Boots::In(1)));
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, next_try));
    assert_eq!(s.view().state, TorState::Blocked);
    assert!(s.rows().iter().all(|a| a.state == RowState::Failed), "{:?}", s.ways());
    // Snowflake failed at once; obfs4: one line timed out, the other
    // reached 40% and stalled, and equal counts say timed out.
    assert_eq!(s.rows()[1].way, "snowflake");
    assert_eq!(s.rows()[1].reason.as_deref(), Some("OTHER"));
    assert_eq!(s.rows()[1].detail.as_deref(), Some("failed"));
    assert_eq!(s.rows()[2].reason.as_deref(), Some("TIMEOUT"));
    assert_eq!(s.probed.iter().filter(|l| l.as_str() == OBFS4_A).count(), 2, "cancelled once, tried again after B");
}

/// Without lyrebird (a build from source), the bridges fail at once with
/// what is missing.
#[test]
fn without_the_bridge_program_the_bridges_say_so() {
    let mut s = Sim::new(home(), Net { relays: Some(Boots::StallsAt(0)), no_lyrebird: true, ..Net::default() });
    assert!(s.until(3600, next_try));
    assert_eq!(s.rows()[1].detail.as_deref(), Some("the bridge program did not start"));
}

/// The built-in bridges fail; the Tor Project's bridge service gives a
/// WebTunnel line that connects (D163). Its row is its own, the way is the
/// line's, and the next start goes straight to it.
#[test]
fn the_bridge_service_comes_after_the_built_in_bridges() {
    let mut net = Net { relays: Some(Boots::StallsAt(0)), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (refused(), Boots::In(1)));
    net.lines.insert(OBFS4_B.into(), (refused(), Boots::In(1)));
    net.lines.insert(SNOW.into(), (Answers::Never, Boots::In(1)));
    net.lines.insert(WT.into(), (Answers::After(2), Boots::In(30)));
    net.moat = Some(Ok(vec![WT.to_string()]));
    let lines = net.lines.clone();
    let mut s = Sim::new(with_moat(home()), net);
    assert!(s.until(3600, |s| via(s) || next_try(s)));
    assert_eq!(s.via().as_deref(), Some("webtunnel"));
    assert_eq!(
        s.ways(),
        rows(&[
            ("relays", RowState::Failed),
            ("snowflake", RowState::Failed),
            ("obfs4", RowState::Failed),
            ("moat", RowState::Connected)
        ])
    );
    assert_eq!(s.moats, 1);
    // The next start: the relays once more (one failed try marks no
    // network, B141), then the WebTunnel line, remembered.
    let mut s2 = Sim::with_memory(with_moat(home()), Net { lines, ..Net::default() }, s.memory.clone());
    assert!(s2.until(3600, via));
    assert_eq!(s2.rows()[0].way, "relays");
    assert_eq!((s2.rows()[1].way.as_str(), s2.rows()[1].remembered), ("webtunnel", true));
    assert_eq!(s2.moats, 0);
}

/// Switched off, the bridge service is never asked and has no row.
#[test]
fn the_bridge_service_switched_off_is_not_asked() {
    let net = Net { relays: Some(Boots::StallsAt(0)), moat: Some(Ok(vec![])), ..Net::default() };
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, next_try));
    assert!(!s.rows().iter().any(|a| a.way == "moat"));
    assert_eq!(s.moats, 0);
}

/// A network whose names do not resolve reads as offline for good; after
/// three minutes the bridges are tried anyway (lines by address need no
/// name).
#[test]
fn offline_for_long_tries_the_bridges_anyway() {
    use crate::sm::connect::NetFail;
    let mut net = Net { relays: Some(Boots::StallsAt(0)), checks: vec![Err(NetFail::Offline); 200], ..Net::default() };
    net.lines.insert(SNOW.into(), (Answers::After(5), Boots::In(20)));
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, via));
    assert_eq!(s.via().as_deref(), Some("snowflake"));
    assert_eq!(s.view().network_state, None);
    let t = s.now;
    assert!((255..=315).contains(&t), "relays 75 s, offline 180 s, then the bridge: {t} s");
}

/// A sign-in page is waited for as long as it shows: no bridge is tried.
#[test]
fn a_sign_in_page_is_waited_for() {
    use crate::sm::connect::NetFail;
    let net = Net { relays: Some(Boots::StallsAt(0)), checks: vec![Err(NetFail::Portal); 1000], ..Net::default() };
    let mut s = Sim::new(home(), net);
    // An hour of it.
    s.run(3600);
    assert_eq!(s.view().network_state.as_deref(), Some("PORTAL"));
    assert!(s.probed.is_empty(), "no bridge behind a sign-in page");
}

/// The Tor report (rc.10): each way says how far it got: for a bridge way
/// the lines tried and how many answered the bridge program, for every way
/// the percentage Tor reached on it and what Arti said held it up.
#[test]
fn each_way_says_how_far_it_got() {
    let mut net =
        Net { relays: Some(Boots::StallsAt(0)), blockage: Stuck::Filtering, reading: unknown(), ..Net::default() };
    net.lines.insert(SNOW.into(), (Answers::Never, Boots::In(10)));
    net.lines.insert(OBFS4_A.into(), (Answers::After(1), Boots::StallsAt(15)));
    net.lines.insert(OBFS4_B.into(), (refused(), Boots::In(10)));
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, |s| !s.rows().is_empty() && s.rows().iter().all(|a| a.state == RowState::Failed)));
    let relays = row(&s, "relays");
    assert_eq!((relays.tried, relays.answered, relays.percent, relays.stuck), (0, 0, 0, Some(Stuck::Filtering)));
    let snow = row(&s, "snowflake");
    assert_eq!((snow.tried, snow.answered, snow.percent), (1, 0, 0), "{snow:?}");
    let obfs4 = row(&s, "obfs4");
    assert_eq!(
        (obfs4.tried, obfs4.answered, obfs4.percent, obfs4.stuck),
        (2, 1, 15, Some(Stuck::Filtering)),
        "{obfs4:?}"
    );
}

/// A way that connects reached 100%.
#[test]
fn a_way_that_connects_reached_a_hundred() {
    let mut net = Net { relays: Some(Boots::StallsAt(0)), reading: unknown(), ..Net::default() };
    net.lines.insert(SNOW.into(), (Answers::After(2), Boots::In(10)));
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, via));
    let snow = row(&s, "snowflake");
    assert_eq!((snow.state, snow.tried, snow.answered, snow.percent), (RowState::Connected, 1, 1, 100), "{snow:?}");
    let relays = row(&s, "relays");
    assert_eq!((relays.percent, relays.stuck), (0, Some(Stuck::Offline)));
}

// Not among the 16: differences from the async ladder found while porting.

/// A way's percentage is its own. The async ladder read Arti's percentage
/// right after the kick (`bridges/ladder.rs:342-344`), which the fake door
/// gives for the new way. The machine starts a boot's `last` at Arti's
/// previous reading (`sm/ladder.rs:490`, `:672`), the way before's: after
/// the relays stalled at 40%, an obfs4 line stuck at 15% says 40%.
#[test]
fn a_bridge_way_says_its_own_percentage() {
    let mut net =
        Net { relays: Some(Boots::StallsAt(40)), blockage: Stuck::Filtering, reading: unknown(), ..Net::default() };
    net.lines.insert(SNOW.into(), (Answers::Fails("OTHER", "failed"), Boots::In(10)));
    net.lines.insert(OBFS4_A.into(), (Answers::After(1), Boots::StallsAt(15)));
    net.lines.insert(OBFS4_B.into(), (refused(), Boots::In(10)));
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, |s| !s.rows().is_empty() && s.rows().iter().all(|a| a.state == RowState::Failed)));
    assert_eq!(row(&s, "relays").percent, 40);
    assert_eq!(row(&s, "obfs4").percent, 15, "{:?}", row(&s, "obfs4"));
}

/// The same start of `last`: a bridge whose bootstrap keeps moving below
/// the percentage the relays reached is given up at the stall (120 s) as
/// if it never moved; the async ladder gave it time while it moved (as
/// `a_slow_bootstrap_that_keeps_moving_is_given_time` does for the relays).
#[test]
fn a_slow_bridge_that_keeps_moving_is_given_time() {
    let mut net = Net { relays: Some(Boots::StallsAt(40)), ..Net::default() };
    // 1% every 4 s: 40% after 160 s, 100% after 400 s.
    net.lines.insert(SNOW.into(), (Answers::After(1), Boots::In(400)));
    let mut s = Sim::new(home(), net);
    assert!(s.until(3600, |s| via(s) || next_try(s)));
    assert_eq!(s.via().as_deref(), Some("snowflake"), "{:?}", s.ways());
}
