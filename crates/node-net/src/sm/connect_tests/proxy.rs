//! The holder's proxy for Tor (rc.13): one test per row of the proxy table
//! (P1-P11). A proxy goes in only by the holder's command, with Tor's
//! client replaced at once and a fresh round under the proxy's own key in
//! `ways.json`; through it, no Snowflake and no internet check outside
//! it.

use node_api::status::TorState;

use super::sim::*;
use crate::bridges::memory::Remembered;
use crate::sm::connect::{Cfg, Effect, Event, Mode, ProxyChange, NEXT_START, SAVING};
use crate::sm::ladder::{Phase, Stage};

const PROXY: &str = "http://127.0.0.1:7890";
const CMD: u64 = 1_000_001;

/// Tor's relays are blocked here directly, and connect in 20 s through the
/// proxy.
fn firewalled() -> Net {
    Net { relays: Some(Boots::StallsAt(2)), proxy_relays: Some(Boots::In(20)), ..Net::default() }
}

fn blocked() -> Sim {
    let mut s = Sim::new(home(), firewalled());
    assert!(s.until(80, |s| s.view().state == TorState::Blocked));
    s
}

fn acts(fx: &[Effect]) -> Vec<Effect> {
    fx.iter().filter(|e| !matches!(e, Effect::Log(_))).cloned().collect()
}

/// The effects since second `from`, log lines aside.
fn since(s: &Sim, from: usize) -> Vec<Effect> {
    acts(&s.fx[from..].iter().map(|(_, e)| e.clone()).collect::<Vec<_>>())
}

#[test]
fn p1_a_proxy_on_a_blocked_network_replaces_the_client_and_starts_a_fresh_round() {
    let mut s = blocked();
    assert!(s.c.proxy.is_none());
    let mark = s.fx.len();
    let reply = s.set_proxy(Some(PROXY));
    assert_eq!(reply, Some(Ok(())), "answered once the proxy is in place");
    let fx = since(&s, mark);
    let ticket = match fx.first() {
        Some(Effect::UseProxy { ticket, proxy }) if proxy.as_deref() == Some(PROXY) => *ticket,
        other => panic!("{other:?}"),
    };
    assert!(ticket < CMD);
    // Then a fresh round, and the reply last.
    assert_eq!(
        fx[1..].to_vec(),
        vec![Effect::CancelAll, Effect::UseRelays, Effect::Kick, Effect::Reply { ticket: CMD, result: Ok(()) }]
    );
    assert_eq!(s.c.proxy.as_deref(), Some(PROXY));
    assert_eq!(s.c.proxy_change, None);
    let t = s.tor().unwrap();
    assert_eq!(t.net.as_deref(), Some(proxied(LADDER_A, PROXY).as_str()), "its own key in ways.json");
    assert!(!t.failed_here && !t.all_failed_here, "what failed directly says nothing of the proxy");
    assert!(!t.round.counts, "not a sighting: the client was just replaced");
    assert_eq!(s.view().state, TorState::Bootstrapping);
    assert_eq!(s.view().proxy.as_deref(), Some(PROXY));
    // Through the proxy Tor's relays connect, and the way is remembered
    // under the proxy's key only.
    assert!(s.until(40, Sim::ready));
    assert_eq!(s.via().as_deref(), Some("relays"));
    assert!(s.memory.contains_key(&proxied(LADDER_A, PROXY)));
    assert!(s.memory.get(LADDER_A).is_none_or(|r| r.relays_ok_unix.is_none()));
}

#[test]
fn p2_through_a_proxy_no_snowflake_and_no_internet_check() {
    let cfg = Cfg { proxy: Some(PROXY.into()), ..home() };
    let s = Sim::new(cfg, Net { relays: Some(Boots::StallsAt(2)), ..Net::default() });
    let t = s.tor().unwrap();
    assert!(!t.round.rows.iter().any(|r| r.way == "snowflake"), "{:?}", s.ways());
    assert!(t.round.rows.iter().any(|r| r.way == "obfs4"));
    assert!(!t.round.stages.iter().any(|st| matches!(st, Stage::NetCheck)));
    assert_eq!(s.c.proxy.as_deref(), Some(PROXY), "the configured proxy at the start");
    assert_eq!(t.net.as_deref(), Some(proxied(LADDER_A, PROXY).as_str()));
    // Removed: both come back with the next round.
    let mut s = s;
    assert_eq!(s.set_proxy(None), Some(Ok(())));
    let t = s.tor().unwrap();
    assert!(t.round.rows.iter().any(|r| r.way == "snowflake"));
    assert!(t.round.stages.iter().any(|st| matches!(st, Stage::NetCheck)));
    assert_eq!(t.net.as_deref(), Some(LADDER_A));
    assert_eq!(s.view().proxy, None);
}

#[test]
fn p3_a_snowflake_line_remembered_here_is_not_tried_through_a_proxy() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), ..Net::default() };
    let key = proxied(LADDER_A, PROXY);
    let mut memory = std::collections::BTreeMap::new();
    memory.insert(
        key.clone(),
        Remembered { way: Some("snowflake".into()), line: Some(SNOW.into()), unix: WALL0, ..Remembered::default() },
    );
    net.reading.ladder = Some(LADDER_A.into());
    let mut s = Sim::new(Cfg { proxy: Some(PROXY.into()), ..home() }, net);
    s.memory = memory;
    s.set_proxy(None);
    s.set_proxy(Some(PROXY));
    let t = s.tor().unwrap();
    assert_eq!(t.remembered.as_ref().and_then(|r| r.line.as_deref()), Some(SNOW));
    assert_eq!(t.round.first_line, None);
    assert!(!t.round.rows.iter().any(|r| r.remembered));
}

#[test]
fn p4_connecting_without_tor_the_new_client_sleeps_and_the_switch_stays_on() {
    let mut s = Sim::with_book(home(), firewalled(), vec![CHOICE_A.into()]);
    assert!(matches!(s.c.mode, Mode::Direct { .. }) && s.direct);
    let mark = s.fx.len();
    assert_eq!(s.set_proxy(Some(PROXY)), Some(Ok(())));
    let fx = since(&s, mark);
    assert!(matches!(fx.first(), Some(Effect::UseProxy { .. })));
    assert_eq!(fx[1..].to_vec(), vec![Effect::SetDormant(true), Effect::Reply { ticket: CMD, result: Ok(()) }]);
    assert!(matches!(s.c.mode, Mode::Direct { .. }) && s.direct && s.dormant);
    // A tick with the new client's generation asks nothing more.
    s.second();
    assert!(matches!(s.c.mode, Mode::Direct { .. }) && s.direct);
}

/// Tor off in this run: the proxy waits for the next start. A node with an
/// onion service of its own takes it at once (the peer-to-peer release:
/// every home with Tor has one); its onion watcher moves the service to
/// the new client.
#[test]
fn p5_tor_off_takes_it_at_the_next_start_an_onion_service_at_once() {
    let mut s = Sim::new(Cfg { tor: false, book: false, ..home() }, firewalled());
    let mark = s.fx.len();
    assert_eq!(s.set_proxy(Some(PROXY)), Some(Err(NEXT_START.into())));
    assert_eq!(since(&s, mark), vec![Effect::Reply { ticket: CMD, result: Err(NEXT_START.into()) }]);
    assert_eq!(s.c.proxy, None);
    let mut s = Sim::new(Cfg { onion: true, ..home() }, firewalled());
    let mark = s.fx.len();
    s.set_proxy(Some(PROXY));
    assert!(matches!(since(&s, mark).first(), Some(Effect::UseProxy { .. })), "{:?}", since(&s, mark));
}

#[test]
fn p6_a_proxy_tor_refuses_changes_nothing() {
    let mut s = blocked();
    s.net.proxy_fails = true;
    let round = s.tor().unwrap().round.n;
    let reply = s.set_proxy(Some(PROXY));
    assert!(matches!(reply, Some(Err(ref e)) if e.contains("refused")), "{reply:?}");
    assert_eq!((s.c.proxy.clone(), s.c.proxy_change.clone()), (None, None));
    assert_eq!(s.tor().unwrap().round.n, round);
    assert_eq!(s.view().state, TorState::Blocked);
}

#[test]
fn p7_the_same_proxy_again_is_answered_at_once() {
    let mut s = Sim::new(Cfg { proxy: Some(PROXY.into()), ..home() }, firewalled());
    let mark = s.fx.len();
    assert_eq!(s.set_proxy(Some(PROXY)), Some(Ok(())));
    assert_eq!(since(&s, mark), vec![Effect::Reply { ticket: CMD, result: Ok(()) }]);
}

#[test]
fn p8_one_change_at_a_time_and_its_answer_once() {
    let mut s = blocked();
    s.now += 1;
    let fx = s.step_raw(Event::SetProxy { ticket: 5_000_001, proxy: Some(PROXY.into()) });
    let ticket = match acts(&fx).as_slice() {
        [Effect::UseProxy { ticket, .. }] => *ticket,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        s.c.proxy_change,
        Some(ProxyChange { ticket, reply: 5_000_001, proxy: Some(PROXY.into()) }),
        "pending until its answer"
    );
    let fx = s.step_raw(Event::SetProxy { ticket: 5_000_002, proxy: None });
    assert_eq!(fx, vec![Effect::Reply { ticket: 5_000_002, result: Err(SAVING.into()) }]);
    let reading = s.reading();
    let fx = s.step_raw(Event::ProxyUsed { ticket, result: Ok(()), reading: reading.clone() });
    assert!(fx.contains(&Effect::Reply { ticket: 5_000_001, result: Ok(()) }));
    // The same answer again is an old one: nothing.
    let before = s.c.clone();
    let fx = s.step_raw(Event::ProxyUsed { ticket, result: Ok(()), reading: reading.clone() });
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(s.c, before);
    // One never asked for is illegal.
    let fx = s.step_raw(Event::ProxyUsed { ticket: s.c.tickets + 9, result: Ok(()), reading });
    assert_eq!(fx, vec![Effect::Illegal { from: "Tor".into(), event: "ProxyUsed".into() }]);
}

#[test]
fn p9_a_proxy_that_does_not_answer_is_said_until_tor_connects() {
    let mut net = firewalled();
    net.proxy_answers = false;
    net.proxy_relays = Some(Boots::In(60));
    let mut s = Sim::new(Cfg { proxy: Some(PROXY.into()), ..home() }, net);
    s.run(15);
    assert_eq!(s.view().proxy_answers, None, "one miss is not said: a login may start the service first");
    s.run(15);
    assert_eq!(s.view().proxy_answers, Some(false), "two in a row are");
    s.net.proxy_answers = true;
    s.run(15);
    assert_eq!(s.view().proxy_answers, Some(true));
    assert!(s.until(60, Sim::ready));
    assert_eq!(s.view().proxy_answers, None, "only while Tor is not ready");
    // A check of an earlier proxy, answered after the change, says nothing
    // of this one.
    s.net.down = true;
    s.run(2);
    s.step_raw(Event::ProxyChecked { proxy: "socks5://127.0.0.1:1".into(), answers: false });
    s.step_raw(Event::ProxyChecked { proxy: "socks5://127.0.0.1:1".into(), answers: false });
    assert_eq!(s.c.proxy_misses, 0);
    // Without a proxy there is nothing to say.
    let mut s = Sim::new(home(), firewalled());
    s.step_raw(Event::ProxyChecked { proxy: PROXY.into(), answers: false });
    assert_eq!((s.c.proxy_answers, s.view().proxy_answers), (None, None));
}

#[test]
fn p10_its_answer_reading_another_network_leaves_the_chosen_one_first() {
    let mut s = Sim::with_book(home(), firewalled(), vec![CHOICE_A.into()]);
    s.now = 3;
    let fx = s.step_raw(Event::SetProxy { ticket: 5_000_001, proxy: Some(PROXY.into()) });
    let ticket = match acts(&fx).as_slice() {
        [Effect::UseProxy { ticket, .. }] => *ticket,
        other => panic!("{other:?}"),
    };
    let mut b = net_b();
    b.ladder = Some(proxied(LADDER_B, PROXY));
    let fx = acts(&s.step_raw(Event::ProxyUsed { ticket, result: Ok(()), reading: b }));
    assert_eq!(fx.first(), Some(&Effect::SetDirect(false)), "{fx:?}");
    let rounds = fx.iter().filter(|e| **e == Effect::CancelAll).count();
    assert_eq!(rounds, 1, "one round, under the reading after the change: {fx:?}");
    assert_eq!(s.tor().unwrap().net.as_deref(), Some(proxied(LADDER_B, PROXY).as_str()));
    assert_eq!(fx.last(), Some(&Effect::Reply { ticket: 5_000_001, result: Ok(()) }));
}

#[test]
fn p12_a_ready_tick_read_from_the_old_client_does_not_connect_the_new_round() {
    // Ready directly (no proxy needed here), then the holder sets one.
    let mut s =
        Sim::new(home(), Net { relays: Some(Boots::In(10)), proxy_relays: Some(Boots::StallsAt(0)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    let stale = s.tick_now();
    let mark = s.memory.clone();
    assert_eq!(s.set_proxy(Some(PROXY)), Some(Ok(())));
    // The shell read Arti just before the client was replaced: ready.
    s.now += 1;
    let fx = s.step_raw(stale);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Remember { .. })), "{fx:?}");
    assert!(!s.ready(), "a reading of the old client is not the new way connecting");
    assert_eq!(s.memory, mark);
    // The new client isn't ready; the relays through the proxy stall and
    // give up as any way does.
    s.second();
    assert!(matches!(s.phase(), Phase::Relays(_)));
    assert!(s.until(200, |s| s.view().state == TorState::Blocked));
    assert!(
        !s.memory.contains_key(&proxied(LADDER_A, PROXY))
            || s.memory[&proxied(LADDER_A, PROXY)].relays_ok_unix.is_none()
    );
}

#[test]
fn p13_a_command_waits_for_a_proxy_change_under_way() {
    let mut s = blocked();
    s.now += 1;
    s.step_raw(Event::SetProxy { ticket: 5_000_001, proxy: Some(PROXY.into()) });
    let reading = s.reading();
    let fx = s.step_raw(Event::Choose { ticket: 5_000_002, without_tor: true, reading });
    assert_eq!(fx, vec![Effect::Reply { ticket: 5_000_002, result: Err(SAVING.into()) }]);
}

#[test]
fn p11_a_network_marked_as_blocking_the_relays_still_tries_them_through_the_proxy() {
    let marked = Remembered {
        relays_blocked: true,
        blocked_since: Some(WALL0 - 3600),
        block_seen: vec![WALL0 - 7200, WALL0 - 3600],
        unix: WALL0 - 3600,
        ..Remembered::default()
    };
    let mut memory = std::collections::BTreeMap::new();
    memory.insert(LADDER_A.to_string(), marked);
    let s = Sim::with_memory(home(), firewalled(), memory.clone());
    assert!(!s.ways().iter().any(|(w, _)| w == "relays"), "skipped here directly");
    let mut s = s;
    s.set_proxy(Some(PROXY));
    assert_eq!(s.ways().first().map(|(w, _)| w.as_str()), Some("relays"), "tried first through the proxy");
    assert!(matches!(s.phase(), Phase::Relays(_)));
    assert!(s.until(40, Sim::ready));
    assert!(s.memory.get(LADDER_A).is_some_and(|r| r.relays_blocked), "the direct mark stays");
}

#[test]
fn p14_with_the_holders_own_bridges_too_a_ready_tick_from_the_old_client_connects_nothing() {
    let mut s =
        Sim::new(plain(), Net { relays: Some(Boots::In(10)), proxy_relays: Some(Boots::In(40)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    let stale = s.tick_now();
    assert_eq!(s.set_proxy(Some(PROXY)), Some(Ok(())));
    s.now += 1;
    s.step_raw(stale);
    assert!(!s.ready(), "the old client's reading is not the new one connecting");
    // The new client connects through the proxy, and that counts.
    assert!(s.until(120, Sim::ready));
    assert!(s.now >= 30, "{}", s.now);
}
