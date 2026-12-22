//! What went wrong in getting connected up to rc.10, each played on the
//! machine: BLOCKED that turned back to BOOTSTRAPPING at every new round of
//! the bridge ladder; a loss after READY shown as BOOTSTRAPPING with nothing
//! tried; "Tor could not connect" kept in the warnings after Tor connected
//! (B140); traffic still direct for 15 to 30 s after leaving the network
//! the holder chose; a failed rebuild never tried again; a connection that
//! came after the relays were given up dropped for a bridge.

use node_api::status::TorState;

use super::sim::*;
use crate::sm::connect::{Cfg, Effect, Event, Host, Mode, Reading, Stuck};
use crate::sm::ladder::{Phase, RowState};
use crate::sm::view::LADDER_WARNING;

/// A network that lets nothing through.
fn blocking() -> Net {
    Net { relays: Some(Boots::StallsAt(0)), ..Net::default() }
}

/// C1: on a network where nothing connects, every new round showed about
/// 75 s of BOOTSTRAPPING (the round reset the report), hiding the blocked
/// screens and refusing "Connect without Tor". Once BLOCKED on a network,
/// it stays BLOCKED until a way connects or the network changes.
#[test]
fn blocked_stays_blocked_through_the_next_rounds() {
    let mut s = Sim::new(home(), blocking());
    assert!(s.until(200, |s| s.view().state == TorState::Blocked));
    let first = s.now;
    // Three rounds, 5 minutes apart: never BOOTSTRAPPING again.
    s.run(3 * 400);
    let n = s.tor().unwrap().round.n;
    assert!(n >= 3, "rounds: {n}");
    assert!(
        s.views.iter().filter(|(t, _)| *t >= first).all(|(_, v)| v.state == TorState::Blocked),
        "a later round showed something else than BLOCKED"
    );
    // And the command is accepted in a later round's first seconds.
    assert!(s.until(500, |s| s.tor().unwrap().round.n > n));
    s.run(5);
    assert_eq!(s.view().state, TorState::Blocked);
    assert_eq!(s.choose(true), Some(Ok(())));
    assert!(matches!(s.c.mode, Mode::Direct { .. }));
}

/// C1: a loss after READY (a sentry on 5 November: READY, 7 minutes of
/// guard and microdescriptor trouble, READY) showed BOOTSTRAPPING for as
/// long as it lasted, and nothing tried another way. Now: BOOTSTRAPPING
/// for 90 s, then BLOCKED with `lost_since_unix`; back to READY when Arti
/// is; no round within 10 minutes; nothing remembered.
#[test]
fn a_loss_after_ready_is_told_apart_and_ends_by_itself() {
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    let memory = s.memory.clone();
    let rounds = s.tor().unwrap().round.n;
    s.net.down = true;
    s.second();
    let lost_at = s.now;
    assert_eq!(s.view().state, TorState::Bootstrapping);
    assert_eq!(s.view().lost_since_unix, Some(s.c.unix0 + lost_at));
    s.run(89);
    assert_eq!(s.view().state, TorState::Bootstrapping, "90 s of grace");
    s.run(2);
    let v = s.view();
    assert_eq!(v.state, TorState::Blocked);
    assert_eq!(v.lost_since_unix, Some(s.c.unix0 + lost_at));
    assert!(!v.offer, "the page does not offer Connect without Tor during a loss");
    assert!(v.accepts, "but the holder's command is honoured (coordinator, 7 November)");
    assert!(v.warnings.is_empty(), "no way has failed: no warning");
    s.run(300);
    s.net.down = false;
    s.second();
    assert_eq!(s.view().state, TorState::Ready);
    assert_eq!(s.view().lost_since_unix, None);
    assert_eq!(s.tor().unwrap().round.n, rounds, "no new round within 10 minutes");
    assert_eq!(s.memory, memory, "a loss is no sign of a block");
}

/// C1: a loss that lasts 10 minutes starts a round, whose relays are no
/// sighting; once a way fails after it, the loss is a block.
#[test]
fn a_long_loss_starts_a_round_that_marks_nothing() {
    let mut net = Net { relays: Some(Boots::In(10)), ..Net::default() };
    net.blockage = Stuck::Offline;
    let mut s = Sim::new(home(), net);
    assert!(s.until(30, Sim::ready));
    s.net.down = true;
    s.net.relays = Some(Boots::StallsAt(0));
    assert!(s.until(700, |s| s.tor().unwrap().round.n == 2));
    assert!(s.now >= 600, "not before 10 minutes: {}", s.now);
    assert!(s.view().lost_since_unix.is_some());
    assert!(s.until(200, |s| s.ways()[0].1 == RowState::Failed));
    assert_eq!(s.view().lost_since_unix, None, "a way failed after the loss: a block now");
    assert_eq!(s.view().state, TorState::Blocked);
    assert!(s.view().offer);
    let rec = s.memory.get(LADDER_A).unwrap();
    assert!(rec.block_seen.is_empty(), "a round after a loss is no sighting: {rec:?}");
}

/// B140: "Tor could not connect by any way it tried" stayed in
/// `net.warnings` after Tor was READY again. It is there exactly while
/// every way failed and the state is BLOCKED.
#[test]
fn the_warning_goes_once_tor_connects() {
    let mut s = Sim::new(home(), blocking());
    assert!(s.until(2000, |s| s.view().warnings.contains(&LADDER_WARNING.to_string())));
    // The network lets the relays through now.
    s.net.relays = Some(Boots::In(10));
    assert!(s.until(800, Sim::ready));
    assert!(s.view().warnings.is_empty(), "{:?}", s.view().warnings);
    assert_eq!(s.view().state, TorState::Ready);
}

/// C4: after leaving the network the holder chose, traffic went direct
/// for 15 to 30 s (two readings 15 s apart). Now the first reading of
/// another network turns the switch off, before the host is rebuilt, and
/// while connecting without Tor the network is read every 2 s.
#[test]
fn leaving_the_chosen_network_stops_direct_traffic_at_the_first_reading() {
    let mut s = Sim::with_book(home(), blocking(), vec![CHOICE_A.into()]);
    assert!(s.direct && matches!(s.c.mode, Mode::Direct { .. }), "on the chosen network: direct at once");
    s.run(10);
    s.net.reading = net_b();
    let left = s.now;
    assert!(s.until(5, |s| !s.direct));
    assert!(s.now - left <= 2, "direct for {} s after leaving", s.now - left);
    // The switch first, then the host.
    let off = s.fx.iter().position(|(t, e)| *t > left && *e == Effect::SetDirect(false)).unwrap();
    let rebuild =
        s.fx.iter().position(|(t, e)| *t > left && matches!(e, Effect::Rebuild { host: Host::Tor, .. })).unwrap();
    assert!(off < rebuild);
    assert!(matches!(s.c.mode, Mode::Tor(_)));
    // Back on the chosen network: direct again only after two readings.
    s.net.reading = net_a();
    let back = s.now;
    assert!(s.until(40, |s| s.direct));
    assert!(s.now - back >= 15, "coming back is confirmed: {} s", s.now - back);
}

/// C4: an unknown network (no default route while the Wi-Fi changes) is
/// left at once too: nothing is routed there, and the switch is off before
/// the next network is up.
#[test]
fn an_unknown_network_turns_the_switch_off() {
    let mut s = Sim::with_book(home(), blocking(), vec![CHOICE_A.into()]);
    s.run(3);
    s.net.reading = unknown();
    assert!(s.until(3, |s| !s.direct));
}

/// C4: a rebuild that failed was never tried again until the network
/// changed or the holder acted. Now it is, after 30 s.
#[test]
fn a_failed_rebuild_is_tried_again() {
    let mut s = Sim::with_book(home(), blocking(), vec![CHOICE_A.into()]);
    s.net.rebuild_fails = true;
    s.run(2);
    s.net.reading = net_b();
    assert!(s.until(3, |s| !s.direct));
    let first = s.first(0, |e| matches!(e, Effect::Rebuild { .. })).unwrap();
    s.net.rebuild_fails = false;
    assert!(s.until(40, |s| s.host == Some(Host::Tor)));
    assert!(s.now - first >= 30 && s.now - first <= 32, "{}", s.now - first);
}

/// Inventory C1 (review): Arti ready after the relays were given up (it
/// connected during the internet check) was READY in the status while the
/// ladder went on and handed Arti a bridge, dropping the connection. Now
/// the round stops there, connected.
#[test]
fn a_connection_that_comes_late_is_kept() {
    // The relays reach 100% at 120 s; their row gives up at 75 s.
    let mut net = Net { relays: Some(Boots::In(120)), ..Net::default() };
    net.lines.insert(SNOW.into(), (Answers::Never, Boots::StallsAt(10)));
    net.lines.insert(OBFS4_A.into(), (Answers::Never, Boots::StallsAt(10)));
    net.lines.insert(OBFS4_B.into(), (Answers::Never, Boots::StallsAt(10)));
    // Arti stays on the relays during the probes (no line answers).
    let mut s = Sim::new(home(), net);
    assert!(s.until(200, Sim::ready));
    assert_eq!(s.via().as_deref(), Some("relays"));
    assert!(s.now < 130, "{}", s.now);
    assert_eq!(s.using, None, "no bridge given to Arti");
    assert_eq!(s.ways()[0], ("relays".to_string(), RowState::Connected));
    assert!(matches!(s.tor().unwrap().round.phase, Phase::Ready { .. }));
}

/// Review of the machine: on a move to a network marked as blocking Tor's
/// relays, Arti was still ready from the last network; the round took that
/// for the relays connecting here, and erased the mark and the remembered
/// bridge. A readiness counts only once Arti was seen not ready since it
/// was given its way.
#[test]
fn a_move_to_a_marked_network_keeps_its_mark() {
    let mut net = Net { relays: Some(Boots::In(10)), stale: 30, ..Net::default() };
    net.lines.insert(SNOW.into(), (Answers::After(2), Boots::In(20)));
    let marked = crate::bridges::memory::Remembered {
        relays_blocked: true,
        blocked_since: Some(WALL0 - 3600),
        block_seen: vec![WALL0 - 7200, WALL0 - 3600],
        way: Some("snowflake".into()),
        line: Some(SNOW.into()),
        unix: WALL0 - 3600,
        ..Default::default()
    };
    let mut s = Sim::new(home(), net);
    s.memory.insert(LADDER_B.into(), marked.clone());
    assert!(s.until(30, Sim::ready));
    // To B: two readings 15 s apart.
    s.net.reading = net_b();
    assert!(s.until(40, |s| s.tor().unwrap().net.as_deref() == Some(LADDER_B)));
    assert!(!s.ways().iter().any(|(w, _)| w == "relays"), "no plain Tor on B: {:?}", s.ways());
    assert!(s.until(300, Sim::ready));
    assert_eq!(s.via().as_deref(), Some("snowflake"));
    let rec = s.memory.get(LADDER_B).unwrap();
    assert!(rec.relays_blocked && rec.blocked_since == marked.blocked_since, "{rec:?}");
    assert_eq!(rec.line.as_deref(), Some(SNOW));
}

/// Review of the machine: Arti carries traffic below 100% (the old
/// watcher said READY then). The status says READY, and ways.json waits
/// for 100%.
#[test]
fn ready_below_100_is_ready_and_recorded_at_100() {
    let net = Net { relays: Some(Boots::In(100)), ready_at: 90, ..Net::default() };
    let mut s = Sim::new(home(), net);
    assert!(s.until(95, Sim::ready));
    assert!(s.arti().pct < 100);
    assert_eq!(s.view().state, TorState::Ready);
    assert!(!s.memory.contains_key(LADDER_A), "not recorded below 100%");
    assert!(s.until(20, |s| s.memory.contains_key(LADDER_A)));
    assert!(s.memory.get(LADDER_A).unwrap().relays_ok_unix.is_some());
}

/// The peers lane's suspicion (every dial through a ready Tor timed out
/// for 15 minutes) restarts the Tor client on a doubling clock: at once,
/// then 15, 30, 60, 120 min and every 4 h at most; never while Tor is not
/// ready; never on a node with its own onion service, whose onion watcher
/// owns restarts (the coordinator, 7 November: an outage on 6529's side
/// must not restart a healthy Tor every 15 minutes). A day without a
/// suspicion starts the clock again.
#[test]
fn a_suspicion_restarts_tor_rarely_and_never_where_the_onion_watcher_rules() {
    let restarts = |s: &Sim| s.fx.iter().filter(|(_, e)| matches!(e, Effect::RestartTor { .. })).count();
    // Suspicions every 15 minutes for 8 hours.
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    let mut at = Vec::new();
    for _ in 0..32 {
        let before = restarts(&s);
        s.feed(Event::TorSuspect);
        if restarts(&s) > before {
            at.push(s.now);
        }
        s.run(900);
    }
    let first = at[0];
    let gaps: Vec<u64> = at.windows(2).map(|w| (w[1] - w[0]) / 60).collect();
    assert_eq!(gaps[..4], [15, 30, 60, 120], "{at:?}");
    assert!(gaps[4..].iter().all(|g| *g >= 240), "{gaps:?}");
    assert!(at.len() <= 6, "8 hours of suspicions: {} restarts", at.len());
    assert!(first <= 31);
    // A day without a suspicion: at once again.
    s.run(86_400);
    let before = restarts(&s);
    s.feed(Event::TorSuspect);
    assert_eq!(restarts(&s), before + 1);

    // Not while Tor is not ready.
    let mut s = Sim::new(home(), Net { relays: Some(Boots::StallsAt(0)), ..Net::default() });
    s.run(30);
    s.feed(Event::TorSuspect);
    assert_eq!(restarts(&s), 0);

    // Never on a node with its own onion service (a rack's p2p.onion, a
    // home Bootstrap).
    let cfg = Cfg { onion: true, ..home() };
    let mut s = Sim::new(cfg, Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    for _ in 0..16 {
        s.feed(Event::TorSuspect);
        s.run(900);
    }
    assert_eq!(restarts(&s), 0);
}

/// Re-review: a way given while Arti still had the last way's readiness at
/// 100% took that as its baseline, never saw its own progress, and a slow
/// bridge that kept moving was given up at its stall (120 s) instead of
/// being given time. Its baseline is taken again once that readiness goes.
#[test]
fn a_slow_bridge_given_while_the_last_way_lingers_is_given_its_time() {
    let mut cfg = rack();
    if let Some(l) = cfg.ladder.as_mut() {
        l.always_bridge = true;
    }
    let mut net = Net { relays: Some(Boots::StallsAt(2)), stale: 60, ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Answers::After(2), Boots::In(20)));
    let mut s = Sim::new(cfg, net);
    assert!(s.until(300, Sim::ready), "connected by obfs4 on A");
    s.net.reading = net_b();
    // On B the line is given while Arti still reads the last way's 100%.
    let given = |s: &Sim| {
        s.tor().is_some_and(|t| t.net.as_deref() == Some(LADDER_B))
            && matches!(s.phase(), Phase::Lines(l) if matches!(&l.sub, crate::sm::ladder::Sub::Booting(b) if b.was_ready))
    };
    assert!(s.until(60, given), "{:?}", s.phase());
    // Then it turns out slow, though it keeps moving: 5 minutes to 100%.
    s.net.lines.insert(OBFS4_A.into(), (Answers::After(2), Boots::In(300)));
    let at = s.now;
    assert!(s.until(400, Sim::ready), "given its time: {:?}", s.ways());
    assert!(s.now - at >= 250, "connected by the slow bridge, not the last way's readiness ({} s)", s.now - at);
    assert_eq!(s.via().as_deref(), Some("obfs4"));
    // In the bootstrap it was given, never given up on it first.
    let gave_up = s.first(at, |e| {
        matches!(
            e,
            Effect::Log(crate::sm::connect::Note::BridgeThenFailed { .. } | crate::sm::connect::Note::WayFailed { .. })
        )
    });
    assert_eq!(gave_up, None, "{:?}", s.ways());
}

/// Re-review: leaving Direct made a Tor state whose last Arti reading was
/// "not ready" (Direct throws the readings away), so a readiness from
/// before Direct counted as the relays connecting on the next network,
/// and was written to ways.json there.
#[test]
fn leaving_direct_while_arti_still_reads_ready_records_no_relays() {
    let mut net = Net { relays: Some(Boots::In(10)), stale: 60, ..Net::default() };
    net.reading = net_b();
    let mut s = Sim::with_book(rack(), net, vec![CHOICE_A.into()]);
    assert!(s.until(40, Sim::ready), "READY on B");
    // The booked network A, read twice: Direct, Arti still ready.
    s.net.reading = net_a();
    assert!(s.until(40, |s| matches!(s.c.mode, Mode::Direct { .. })));
    // Then C, whose relays are blocked: Tor again, a round there.
    let c = Reading {
        ladder: Some("cccccccccccccccccccccccccccccccc".into()),
        choice: Some("c3".repeat(32)),
        remembered: None,
    };
    s.net.reading = c;
    s.net.relays = Some(Boots::StallsAt(0));
    s.stale_until = s.now + 60;
    assert!(s.until(10, |s| matches!(s.c.mode, Mode::Tor(_))));
    s.run(30);
    assert!(!s.views.iter().rev().take(30).any(|(_, v)| v.via.as_deref() == Some("relays")), "no READY by the relays");
    assert!(
        s.memory.get("cccccccccccccccccccccccccccccccc").is_none_or(|r| r.relays_ok_unix.is_none()),
        "nothing of the relays written for C"
    );
}

/// Review of slices 1-3: Arti stays ready for a while after it is given
/// another way (the last way's circuits), at 100%. A round that starts
/// with Tor's relays on another network read that as "connected by the
/// relays", wrote it to ways.json for the new network (erasing the bridge
/// remembered there, and keeping its relays from being marked for 30
/// days), then lost it. A readiness Arti had when the way was given now
/// counts only once it was seen to drop, and is never this way's record.
#[test]
fn the_last_ways_readiness_is_not_the_relays_connecting() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), stale: 30, ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Answers::After(2), Boots::In(20)));
    let mut s = Sim::new(rack(), net);
    assert!(s.until(400, Sim::ready), "connected by obfs4 on A");
    assert_eq!(s.via().as_deref(), Some("obfs4"));
    // Another network: a round there, Tor's relays first (a rack marks no
    // network), while Arti still reads ready at 100%.
    s.net.reading = net_b();
    assert!(s.until(40, |s| s.tor().unwrap().net.as_deref() == Some(LADDER_B)));
    assert!(matches!(s.phase(), Phase::Relays(_)), "{:?}", s.phase());
    let at = s.now;
    s.run(25);
    assert!(
        s.views.iter().filter(|(t, _)| *t > at).all(|(_, v)| v.via.as_deref() != Some("relays")),
        "never READY by the relays"
    );
    assert!(
        s.memory.get(LADDER_B).is_none_or(|r| r.relays_ok_unix.is_none() && r.way.as_deref() != Some("relays")),
        "nothing of the relays written for B: {:?}",
        s.memory.get(LADDER_B)
    );
    // Then the relays stall, as they do here, and the bridge connects again.
    assert!(s.until(600, Sim::ready));
    assert_eq!(s.via().as_deref(), Some("obfs4"));
}
