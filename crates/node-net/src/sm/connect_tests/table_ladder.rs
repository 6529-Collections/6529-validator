//! One test per row of the ladder's table (DESIGN.md section 4.2, L1-L33):
//! a state built by playing a network ([`Sim`]) or by stepping the machine,
//! one event, and the phase and effects the row says.

use node_api::status::TorState;

use super::sim::*;
use crate::bridges::memory::Remembered;
use crate::sm::connect::{Arti, Blockage, Cfg, Effect, Event, Line, NetFail, Stuck};
use crate::sm::ladder::{Boot, Lines, Phase, RowState, Sub, TorS};

const WORDS: &str = "Unable to connect: connection reset";
const REFUSED_WORDS: &str = "refused, or reset during the handshake";

fn arti(pct: u8, ready: bool) -> Arti {
    Arti {
        stale: false,
        pct,
        ready,
        blockage: (!ready).then(|| Blockage { kind: Stuck::Offline, words: WORDS.into() }),
        progress: format!("{pct}%: test"),
    }
}

fn tick(pct: u8, ready: bool) -> Event {
    Event::Tick { arti: arti(pct, ready), transport_alive: true, restarts: 0 }
}

fn t(s: &Sim) -> &TorS {
    s.tor().expect("using Tor")
}

/// Steps `e` at `s.now`; no move the table lacks.
fn go(s: &mut Sim, e: Event) -> Vec<Effect> {
    let fx = s.step_raw(e);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Illegal { .. })), "{fx:?}");
    fx
}

fn remember(fx: &[Effect]) -> Option<Remembered> {
    fx.iter().find_map(|e| match e {
        Effect::Remember { record, .. } => Some(record.clone()),
        _ => None,
    })
}

fn logs(fx: &[Effect], warn: bool) -> bool {
    fx.iter().any(|e| matches!(e, Effect::Log(n) if n.warn() == warn))
}

/// The first effect that is not a log line ("CancelAll first in every new
/// round", DESIGN.md 3.3).
fn first_act(fx: &[Effect]) -> Option<&Effect> {
    fx.iter().find(|e| !matches!(e, Effect::Log(_)))
}

fn probes(fx: &[Effect]) -> Vec<Line> {
    fx.iter()
        .filter_map(|e| match e {
            Effect::Probe { line, .. } => Some(line.clone()),
            _ => None,
        })
        .collect()
}

/// Tor's relays stall at 2%; three lines whose answers each test plays.
fn blocking() -> Net {
    Net { relays: Some(Boots::StallsAt(2)), ..Net::default() }
}

fn with_moat() -> Cfg {
    let mut c = home();
    c.ladder.as_mut().unwrap().moat = true;
    c
}

/// The relays given up at 75 s: the internet check asked, not answered.
fn at_netcheck(cfg: Cfg) -> (Sim, Vec<Effect>) {
    let mut s = Sim::new(cfg, blocking());
    s.run(74);
    assert!(matches!(s.phase(), Phase::Relays(_)), "{:?}", s.phase());
    s.now = 75;
    let e = s.tick_now();
    let fx = go(&mut s, e);
    assert!(matches!(s.phase(), Phase::NetCheck { ticket: Some(_), .. }), "{:?}", s.phase());
    (s, fx)
}

fn netcheck_ticket(s: &Sim) -> u64 {
    match s.phase() {
        Phase::NetCheck { ticket: Some(k), .. } => *k,
        p => panic!("{p:?}"),
    }
}

fn checked(s: &mut Sim, result: Result<(), NetFail>) -> Vec<Effect> {
    let ticket = netcheck_ticket(s);
    go(s, Event::NetChecked { ticket, result })
}

/// Online at 75 s: the bridge program asked, not answered.
fn at_lyrebird(cfg: Cfg) -> Sim {
    let (mut s, _) = at_netcheck(cfg);
    checked(&mut s, Ok(()));
    s
}

fn lyrebird(s: &mut Sim, ok: bool) -> Vec<Effect> {
    let Phase::Lyrebird { ticket } = *s.phase() else { panic!("{:?}", s.phase()) };
    go(s, Event::LyrebirdStarted { ticket, ok })
}

/// The Snowflake and obfs4 step at 75 s: SNOW, OBFS4_A and OBFS4_B probed,
/// none answered.
fn at_probing(cfg: Cfg) -> Sim {
    let mut s = at_lyrebird(cfg);
    lyrebird(&mut s, true);
    s
}

fn lines(s: &Sim) -> &Lines {
    match s.phase() {
        Phase::Lines(l) => l,
        p => panic!("{p:?}"),
    }
}

fn pending(s: &Sim) -> Vec<(u64, Line)> {
    match &lines(s).sub {
        Sub::Probing { pending, .. } => pending.clone(),
        Sub::Booting(_) => vec![],
    }
}

fn best(s: &Sim) -> (Option<(usize, Line)>, Option<u64>) {
    match &lines(s).sub {
        Sub::Probing { best, first_ok, .. } => (best.clone(), *first_ok),
        Sub::Booting(_) => (None, None),
    }
}

fn booting(s: &Sim) -> Boot {
    match &lines(s).sub {
        Sub::Booting(b) => b.clone(),
        p => panic!("{p:?}"),
    }
}

fn probed(s: &mut Sim, line: &str, result: Result<u64, (&str, &str)>) -> Vec<Effect> {
    let ticket = pending(s).into_iter().find(|(_, l)| l == line).unwrap_or_else(|| panic!("{line} not pending")).0;
    let result = result.map_err(|(r, w)| (r.to_string(), w.to_string()));
    go(s, Event::Probed { ticket, line: line.into(), result })
}

/// The bridge service asked, after every line of the step failed at once.
fn at_moat() -> Sim {
    let mut s = at_probing(with_moat());
    fail_all(&mut s);
    assert!(matches!(s.phase(), Phase::Moat { row: 3, .. }), "{:?}", s.phase());
    s
}

fn fail_all(s: &mut Sim) -> Vec<Effect> {
    let mut fx = probed(s, SNOW, Err(("OTHER", "failed")));
    fx.extend(probed(s, OBFS4_A, Err(("REFUSED", REFUSED_WORDS))));
    fx.extend(probed(s, OBFS4_B, Err(("TIMEOUT", "timed out"))));
    fx
}

fn moat_answer(s: &mut Sim, result: Result<Vec<Line>, String>) -> Vec<Effect> {
    let Phase::Moat { ticket, .. } = *s.phase() else { panic!("{:?}", s.phase()) };
    go(s, Event::MoatAnswered { ticket, result })
}

/// Every way failed, played: the round waits for its next try.
fn failed() -> Sim {
    let mut net = blocking();
    for l in [SNOW, OBFS4_A, OBFS4_B] {
        net.lines.insert(l.into(), (Answers::Fails("OTHER", "failed"), Boots::In(10)));
    }
    let mut s = Sim::new(home(), net);
    assert!(s.until(200, |s| matches!(s.phase(), Phase::Failed)));
    s
}

/// Connected by the relays at 10 s, played; Ready at 50 s.
fn ready() -> Sim {
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    s.run(50 - s.now);
    s
}

/// Ready, then Arti lost at 50 s (stepped).
fn lost() -> Sim {
    let mut s = ready();
    let fx = go(&mut s, tick(100, false));
    assert!(matches!(s.phase(), Phase::Lost { since: 50, .. }), "{:?} {fx:?}", s.phase());
    s
}

#[test]
fn l01_arti_ready_is_ready_by_what_it_was_last_given() {
    // In the relays' boot: connected by them, nothing to cancel.
    let mut s = Sim::new(home(), blocking());
    s.now = 10;
    let fx = go(&mut s, tick(100, true));
    assert!(matches!(s.phase(), Phase::Ready { row: 0, via, since: 10 } if via == "relays"), "{:?}", s.phase());
    assert!(!fx.contains(&Effect::CancelAll), "{fx:?}");
    let rec = remember(&fx).expect("remembered");
    assert_eq!((rec.way.as_deref(), rec.relays_ok_unix), (Some("relays"), Some(s.c.wall0 + 10)));
    assert!(logs(&fx, false));

    // Past the relays (the internet check under way): the round stops,
    // connected by the relays, whose given-up row is connected again.
    let (mut s, _) = at_netcheck(home());
    assert!(t(&s).failed_here);
    s.now = 80;
    let fx = go(&mut s, tick(100, true));
    assert_eq!(fx.first(), Some(&Effect::CancelAll), "{fx:?}");
    assert!(matches!(s.phase(), Phase::Ready { row: 0, .. }), "{:?}", s.phase());
    assert_eq!(s.rows()[0].state, RowState::Connected);
    assert!(!t(&s).failed_here);
    assert!(remember(&fx).unwrap().relays_ok_unix.is_some());

    // A line's boot: connected by the line, remembered with its way.
    let mut s = at_probing(home());
    probed(&mut s, SNOW, Ok(1000));
    s.now = 100;
    let fx = go(&mut s, tick(100, true));
    assert!(!fx.contains(&Effect::CancelAll), "{fx:?}");
    assert!(matches!(s.phase(), Phase::Ready { row: 1, via, .. } if via == "snowflake"), "{:?}", s.phase());
    let rec = remember(&fx).unwrap();
    assert_eq!((rec.line.as_deref(), rec.way.as_deref(), rec.relays_ok_unix), (Some(SNOW), Some("snowflake"), None));

    // Between rounds, every way failed: connected, both flags cleared.
    let mut s = failed();
    assert!(t(&s).failed_here && t(&s).all_failed_here);
    s.now += 1;
    let fx = go(&mut s, tick(100, true));
    assert_eq!(fx.first(), Some(&Effect::CancelAll));
    assert!(matches!(s.phase(), Phase::Ready { row: 0, .. }), "{:?}", s.phase());
    assert!(!t(&s).failed_here && !t(&s).all_failed_here);
    assert_eq!(t(&s).round.next_try, None);
}

#[test]
fn l02_a_moving_bootstrap_moves_its_stall_clock() {
    let mut s = Sim::new(home(), blocking());
    // The first reading after the way was given is where it starts from.
    s.now = 4;
    let fx = go(&mut s, tick(8, false));
    assert!(fx.is_empty(), "{fx:?}");
    let Phase::Relays(b) = s.phase().clone() else { panic!() };
    assert_eq!((b.last, b.moved, b.fresh), (8, 0, false));
    s.now = 5;
    let fx = go(&mut s, tick(10, false));
    assert!(fx.is_empty(), "{fx:?}");
    let Phase::Relays(b) = s.phase().clone() else { panic!() };
    assert_eq!((b.last, b.moved), (10, 5));
    // Not moving: the clock stays.
    s.now = 6;
    go(&mut s, tick(10, false));
    let Phase::Relays(b) = s.phase().clone() else { panic!() };
    assert_eq!((b.last, b.moved), (10, 5));
}

#[test]
fn l03_a_stalled_or_capped_bootstrap_is_given_up() {
    // Stalled: 30 s without moving, and the 75 s minimum.
    let mut s = Sim::new(home(), blocking());
    s.now = 1;
    go(&mut s, tick(2, false));
    s.now = 74;
    go(&mut s, tick(2, false));
    assert!(matches!(s.phase(), Phase::Relays(_)), "not before 75 s");
    s.now = 75;
    let fx = go(&mut s, tick(2, false));
    let r = &s.rows()[0];
    assert_eq!(r.state, RowState::Failed);
    assert_eq!(r.reason.as_deref(), Some("REFUSED"));
    assert_eq!(r.detail.as_deref(), Some("refused, or reset during the handshake at 2%"));
    assert_eq!((r.percent, r.stuck, r.ended), (2, Some(Stuck::Offline), Some(75)));
    assert!(logs(&fx, false));

    // Capped: moving all along, given up at 600 s.
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(700)), ..Net::default() });
    s.run(599);
    assert!(matches!(s.phase(), Phase::Relays(_)), "{:?}", s.phase());
    s.second();
    let r = &s.rows()[0];
    assert_eq!((r.state, r.ended, r.percent), (RowState::Failed, Some(600), 85));
    assert_eq!(r.detail.as_deref(), Some("refused, or reset during the handshake at 85%"));
}

#[test]
fn l03a_the_relays_given_up_go_to_the_internet_check() {
    let (s, fx) = at_netcheck(home());
    assert_eq!(s.rows()[0].state, RowState::Failed);
    assert!(fx.iter().any(|e| matches!(e, Effect::NetCheck { within: 30, .. })), "{fx:?}");
    assert!(t(&s).round.sighting, "Offline at 2%, a round that counts, no restart");

    // A Tor client restart during the try: no sighting.
    let mut s = Sim::new(home(), blocking());
    s.run(74);
    s.now = 75;
    let arti = s.arti();
    go(&mut s, Event::Tick { arti, transport_alive: true, restarts: 1 });
    assert!(matches!(s.phase(), Phase::NetCheck { .. }));
    assert!(!t(&s).round.sighting);

    // Directory trouble: no sighting.
    let mut s = Sim::new(home(), Net { blockage: Stuck::Other, ..blocking() });
    s.run(74);
    s.now = 75;
    let e = s.tick_now();
    go(&mut s, e);
    assert!(matches!(s.phase(), Phase::NetCheck { .. }));
    assert!(!t(&s).round.sighting);

    // A round that does not count (after a wake): no sighting recorded.
    let mut s = Sim::new(home(), blocking());
    s.run(1);
    s.feed(Event::Wake { gap: 600 });
    assert!(!t(&s).round.counts);
    s.run(100);
    assert_eq!(s.rows()[0].state, RowState::Failed);
    assert!(s.memory.get(LADDER_A).is_none_or(|r| r.block_seen.is_empty()), "{:?}", s.memory);
}

#[test]
fn l03b_a_line_given_up_hands_tor_the_lines_left() {
    // Snowflake fails at once, obfs4's B answers and goes to Tor; A (as
    // well ranked) is cancelled and kept.
    let mut s = at_probing(home());
    probed(&mut s, SNOW, Err(("OTHER", "failed")));
    probed(&mut s, OBFS4_B, Ok(300));
    let b = booting(&s);
    assert_eq!(b.line.as_deref(), Some(OBFS4_B));
    // 15% a second in, then nothing for the bridge stall (120 s).
    s.now = b.started + 1;
    go(&mut s, tick(15, false));
    s.now = b.started + 121;
    let fx = go(&mut s, tick(15, false));
    assert!(lines(&s).failed.contains_key(OBFS4_B));
    assert_eq!(lines(&s).left, vec![OBFS4_A.to_string()]);
    assert_eq!(probes(&fx), vec![OBFS4_A.to_string()]);
    assert_eq!(s.rows()[2].state, RowState::Trying, "obfs4 has a line left");
    assert_eq!(s.rows()[2].percent, 15);

    // None left: the way failed by its lines' reasons, the next stage (none
    // here: the round failed).
    let mut cfg = home();
    cfg.ladder.as_mut().unwrap().lines.insert("obfs4".into(), vec![OBFS4_B.into()]);
    let mut s = at_probing(cfg);
    probed(&mut s, SNOW, Err(("OTHER", "failed")));
    probed(&mut s, OBFS4_B, Ok(300));
    let b = booting(&s);
    s.now = b.started + 1;
    go(&mut s, tick(15, false));
    s.now = b.started + 121;
    let fx = go(&mut s, tick(15, false));
    let r = &s.rows()[2];
    assert_eq!((r.state, r.reason.as_deref()), (RowState::Failed, Some("REFUSED")));
    assert_eq!(r.detail.as_deref(), Some("refused, or reset during the handshake at 15%"));
    assert!(matches!(s.phase(), Phase::Failed), "{:?}", s.phase());
    assert!(probes(&fx).is_empty());
}

#[test]
fn l04_a_refused_bridge_setting_is_given_up_with_artis_words() {
    let mut s = Sim::new(home(), blocking());
    let Phase::Relays(b) = s.phase().clone() else { panic!() };
    s.now = 3;
    let fx = go(&mut s, Event::UseRefused { ticket: b.ticket, words: "bad settings".into() });
    let r = &s.rows()[0];
    assert_eq!(
        (r.state, r.reason.as_deref(), r.detail.as_deref()),
        (RowState::Failed, Some("OTHER"), Some("bad settings"))
    );
    assert!(!t(&s).round.sighting);
    assert!(fx.iter().any(|e| matches!(e, Effect::NetCheck { .. })), "{fx:?}");

    // A line: into `failed`, its way spent, the lines left probed.
    let mut s = at_probing(home());
    probed(&mut s, SNOW, Ok(1000));
    let b = booting(&s);
    let fx = go(&mut s, Event::UseRefused { ticket: b.ticket, words: "bad bridge".into() });
    assert_eq!(lines(&s).failed.get(SNOW), Some(&("OTHER".to_string(), "bad bridge".to_string())));
    let r = &s.rows()[1];
    assert_eq!(
        (r.state, r.reason.as_deref(), r.detail.as_deref()),
        (RowState::Failed, Some("OTHER"), Some("bad bridge"))
    );
    assert_eq!(probes(&fx), vec![OBFS4_A.to_string(), OBFS4_B.to_string()]);
}

#[test]
fn l05_online_records_the_sighting_and_starts_the_bridge_program() {
    for result in [Ok(()), Err(NetFail::TimedOut)] {
        let (mut s, _) = at_netcheck(home());
        let fx = checked(&mut s, result);
        let rec = remember(&fx).expect("a sighting");
        assert_eq!(rec.block_seen, vec![s.c.wall0 + 75]);
        let at = |f: fn(&Effect) -> bool| fx.iter().position(f);
        assert!(
            at(|e| matches!(e, Effect::Remember { .. })) < at(|e| matches!(e, Effect::StartLyrebird { .. })),
            "{fx:?}"
        );
        assert!(matches!(s.phase(), Phase::Lyrebird { .. }), "{:?}", s.phase());
        assert_eq!(t(&s).round.network, None);
        assert!(!t(&s).round.sighting);
    }
    // A rack records nothing.
    let (mut s, _) = at_netcheck(rack());
    let fx = checked(&mut s, Ok(()));
    assert_eq!(remember(&fx), None);
    assert!(fx.iter().any(|e| matches!(e, Effect::StartLyrebird { .. })));
}

#[test]
fn l06_the_internet_back_starts_a_round_that_marks_nothing() {
    let (mut s, _) = at_netcheck(home());
    checked(&mut s, Err(NetFail::Offline));
    s.now = 90;
    go(&mut s, tick(2, false));
    let fx = checked(&mut s, Ok(()));
    assert_eq!(first_act(&fx), Some(&Effect::CancelAll), "{fx:?}");
    assert!(fx.contains(&Effect::UseRelays) && fx.contains(&Effect::Kick), "{fx:?}");
    assert!(logs(&fx, false));
    assert_eq!(remember(&fx), None);
    let r = &t(&s).round;
    assert_eq!((r.n, r.counts), (2, false));
    assert!(matches!(r.phase, Phase::Relays(_)));
}

#[test]
fn l07_offline_for_three_minutes_tries_the_bridges_anyway() {
    for (at, anyway) in [(254, false), (255, true)] {
        let (mut s, _) = at_netcheck(home());
        checked(&mut s, Err(NetFail::Offline));
        s.now = at;
        go(&mut s, tick(2, false));
        let fx = checked(&mut s, Err(NetFail::Offline));
        if anyway {
            assert!(matches!(s.phase(), Phase::Lyrebird { .. }), "{:?}", s.phase());
            assert_eq!(t(&s).round.network, None);
            assert!(!t(&s).round.sighting);
            assert_eq!(remember(&fx), None);
            assert!(logs(&fx, false) && fx.iter().any(|e| matches!(e, Effect::StartLyrebird { .. })), "{fx:?}");
        } else {
            assert!(matches!(s.phase(), Phase::NetCheck { offline_since: Some(75), .. }), "{:?}", s.phase());
        }
    }
}

#[test]
fn l08_offline_waits_and_says_so() {
    let (mut s, _) = at_netcheck(home());
    let fx = checked(&mut s, Err(NetFail::Offline));
    assert_eq!(*s.phase(), Phase::NetCheck { ticket: None, waited: true, offline_since: Some(75), next_at: Some(90) });
    assert_eq!(t(&s).round.network, Some(NetFail::Offline));
    assert!(logs(&fx, false));
    // Again: the first time kept, nothing new to say.
    s.now = 90;
    go(&mut s, tick(2, false));
    let fx = checked(&mut s, Err(NetFail::Offline));
    assert_eq!(*s.phase(), Phase::NetCheck { ticket: None, waited: true, offline_since: Some(75), next_at: Some(105) });
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(s.view().network_state.as_deref(), Some("OFFLINE"));
}

#[test]
fn l09_a_sign_in_page_waits_and_forgets_the_offline_time() {
    let (mut s, _) = at_netcheck(home());
    checked(&mut s, Err(NetFail::Offline));
    s.now = 90;
    go(&mut s, tick(2, false));
    let fx = checked(&mut s, Err(NetFail::Portal));
    assert_eq!(*s.phase(), Phase::NetCheck { ticket: None, waited: true, offline_since: None, next_at: Some(105) });
    assert_eq!(t(&s).round.network, Some(NetFail::Portal));
    assert!(logs(&fx, false));
    s.now = 105;
    go(&mut s, tick(2, false));
    let fx = checked(&mut s, Err(NetFail::Portal));
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(s.view().network_state.as_deref(), Some("PORTAL"));
}

#[test]
fn l10_a_check_that_times_out_while_waiting_is_made_again() {
    let (mut s, _) = at_netcheck(home());
    checked(&mut s, Err(NetFail::Offline));
    s.now = 90;
    go(&mut s, tick(2, false));
    let fx = checked(&mut s, Err(NetFail::TimedOut));
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(*s.phase(), Phase::NetCheck { ticket: None, waited: true, offline_since: Some(75), next_at: Some(105) });
    assert_eq!(t(&s).round.network, Some(NetFail::Offline));
}

#[test]
fn l11_the_next_check_comes_when_due() {
    let (mut s, _) = at_netcheck(home());
    checked(&mut s, Err(NetFail::Offline));
    s.now = 89;
    let fx = go(&mut s, tick(2, false));
    assert!(fx.is_empty(), "{fx:?}");
    s.now = 90;
    let fx = go(&mut s, tick(2, false));
    let asked: Vec<u64> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::NetCheck { ticket, within: 30 } => Some(*ticket),
            _ => None,
        })
        .collect();
    assert_eq!(asked.len(), 1, "{fx:?}");
    assert_eq!(netcheck_ticket(&s), asked[0]);
}

#[test]
fn l12_the_bridge_program_running_starts_the_first_bridge_stage() {
    let mut s = at_lyrebird(home());
    let fx = lyrebird(&mut s, true);
    assert!(matches!(s.phase(), Phase::Lines(_)), "{:?}", s.phase());
    assert_eq!(probes(&fx), vec![SNOW.to_string(), OBFS4_A.to_string(), OBFS4_B.to_string()]);
    assert!(fx.iter().all(|e| !matches!(e, Effect::Probe { within, .. } if *within != 45)));
    // No bridge stage at all: the round failed (L19).
    let mut cfg = home();
    cfg.ladder.as_mut().unwrap().steps.clear();
    let mut s = at_lyrebird(cfg);
    lyrebird(&mut s, true);
    assert!(matches!(s.phase(), Phase::Failed), "{:?}", s.phase());
    assert_eq!(t(&s).round.next_try, Some(75 + 300));
}

#[test]
fn l13_no_bridge_program_fails_every_bridge_way() {
    let mut s = at_lyrebird(with_moat());
    let fx = lyrebird(&mut s, false);
    assert_eq!(s.rows()[0].reason.as_deref(), Some("REFUSED"), "the relays keep their own reason");
    for r in &s.rows()[1..] {
        assert_eq!(
            (r.state, r.reason.as_deref(), r.detail.as_deref()),
            (RowState::Failed, Some("OTHER"), Some("the bridge program did not start")),
            "{r:?}"
        );
    }
    assert_eq!(s.rows().len(), 4, "relays, snowflake, obfs4, moat");
    assert!(matches!(s.phase(), Phase::Failed));
    assert_eq!(t(&s).round.next_try, Some(75 + 300));
    assert!(logs(&fx, true));
}

#[test]
fn l14_a_bridge_stage_probes_every_line_at_once() {
    let mut s = at_lyrebird(home());
    let fx = lyrebird(&mut s, true);
    assert_eq!((s.rows()[1].state, s.rows()[1].tried), (RowState::Trying, 1));
    assert_eq!((s.rows()[2].state, s.rows()[2].tried), (RowState::Trying, 2));
    assert_eq!(lines(&s).left, vec![SNOW.to_string(), OBFS4_A.to_string(), OBFS4_B.to_string()]);
    assert_eq!(probes(&fx).len(), 3);
    assert_eq!(pending(&s).len(), 3);

    // A stage with no line (Snowflake's only line is the remembered one):
    // it ends at once, its row timed out.
    let mut cfg = home();
    cfg.ladder.as_mut().unwrap().steps = vec![vec!["snowflake".into()]];
    let mut net = blocking();
    net.lines.insert(SNOW.into(), (Answers::Fails("OTHER", "failed"), Boots::In(10)));
    net.reading.remembered =
        Some(Remembered { way: Some("snowflake".into()), line: Some(SNOW.into()), ..Remembered::default() });
    let mut s = Sim::new(cfg, net);
    s.run(80);
    assert_eq!(
        s.ways(),
        vec![
            ("relays".to_string(), RowState::Failed),
            ("snowflake".to_string(), RowState::Failed),
            ("snowflake".to_string(), RowState::Failed)
        ]
    );
    let r = &s.rows()[2];
    assert_eq!((r.tried, r.reason.as_deref()), (0, Some("TIMEOUT")));
    assert!(matches!(s.phase(), Phase::Failed), "{:?}", s.phase());
}

#[test]
fn l15_a_line_that_answers_is_counted_once_and_ranked() {
    let mut s = at_probing(home());
    s.now = 76;
    let fx = probed(&mut s, OBFS4_A, Ok(800));
    assert!(fx.is_empty(), "Snowflake, ranked first, may still answer: {fx:?}");
    assert!(lines(&s).answered.contains(OBFS4_A));
    assert_eq!(s.rows()[2].answered, 1);
    assert_eq!(best(&s), (Some((1, OBFS4_A.to_string())), Some(76)));
    s.now = 77;
    probed(&mut s, OBFS4_B, Ok(300));
    assert_eq!(s.rows()[2].answered, 2);
    assert_eq!(best(&s), (Some((1, OBFS4_A.to_string())), Some(76)), "B is no better ranked than A");
    // Snowflake answers: ranked first, it goes to Tor; its boot fails, and
    // the lines left answer again: each still counted once.
    s.now = 78;
    probed(&mut s, SNOW, Ok(9000));
    assert_eq!(booting(&s).line.as_deref(), Some(SNOW));
    s.now = 78 + 120;
    go(&mut s, tick(0, false));
    probed(&mut s, OBFS4_A, Ok(800));
    assert_eq!(s.rows()[2].answered, 2);
    assert_eq!(s.rows()[1].answered, 1);
}

#[test]
fn l16_a_line_that_fails_is_kept_as_failed() {
    let mut s = at_probing(home());
    let fx = probed(&mut s, OBFS4_A, Err(("REFUSED", REFUSED_WORDS)));
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(lines(&s).failed.get(OBFS4_A), Some(&("REFUSED".to_string(), REFUSED_WORDS.to_string())));
    assert_eq!(pending(&s).into_iter().map(|p| p.1).collect::<Vec<_>>(), vec![SNOW.to_string(), OBFS4_B.to_string()]);
}

#[test]
fn l17_a_pass_with_no_answer_ends_the_stage() {
    let mut s = at_probing(home());
    probed(&mut s, SNOW, Err(("OTHER", "failed")));
    probed(&mut s, OBFS4_A, Err(("REFUSED", REFUSED_WORDS)));
    probed(&mut s, OBFS4_B, Err(("TIMEOUT", "timed out")));
    let r = &s.rows()[1];
    assert_eq!((r.state, r.reason.as_deref(), r.detail.as_deref()), (RowState::Failed, Some("OTHER"), Some("failed")));
    // One refused, one timed out: timeouts first among equals.
    let r = &s.rows()[2];
    assert_eq!((r.state, r.reason.as_deref()), (RowState::Failed, Some("TIMEOUT")));
    assert!(matches!(s.phase(), Phase::Failed), "the next stage (none): {:?}", s.phase());
}

#[test]
fn l18_the_best_line_goes_to_tor() {
    // Ranked first: at once.
    let mut s = at_probing(home());
    let fx = probed(&mut s, SNOW, Ok(9000));
    assert_eq!(fx[0], Effect::CancelAll);
    assert!(matches!(&fx[fx.len() - 2], Effect::UseBridge { line, .. } if line == SNOW), "{fx:?}");
    assert_eq!(fx[fx.len() - 1], Effect::Kick);
    assert_eq!(lines(&s).left, vec![OBFS4_A.to_string(), OBFS4_B.to_string()], "cancelled lines kept");
    assert_eq!(s.rows()[2].state, RowState::Waiting);
    assert_eq!(booting(&s).line.as_deref(), Some(SNOW));

    // Ranked second: after the preference wait.
    let mut s = at_probing(home());
    s.now = 76;
    probed(&mut s, OBFS4_A, Ok(800));
    s.now = 76 + 29;
    let fx = go(&mut s, tick(2, false));
    assert!(fx.is_empty(), "{fx:?}");
    s.now = 76 + 30;
    let fx = go(&mut s, tick(2, false));
    assert_eq!(fx[0], Effect::CancelAll);
    assert!(fx.iter().any(|e| matches!(e, Effect::UseBridge { line, .. } if line == OBFS4_A)), "{fx:?}");
    assert_eq!(lines(&s).left, vec![SNOW.to_string(), OBFS4_B.to_string()], "cancelled and unchosen lines kept");
    assert_eq!(s.rows()[1].state, RowState::Waiting);

    // Nothing better can come (Snowflake failed): at once, and the spent
    // way failed.
    let mut s = at_probing(home());
    probed(&mut s, SNOW, Err(("OTHER", "failed")));
    let fx = probed(&mut s, OBFS4_A, Ok(800));
    assert!(fx.iter().any(|e| matches!(e, Effect::UseBridge { line, .. } if line == OBFS4_A)), "{fx:?}");
    assert_eq!((s.rows()[1].state, s.rows()[1].reason.as_deref()), (RowState::Failed, Some("OTHER")));
}

#[test]
fn l19_the_last_stage_ending_fails_the_round() {
    let mut s = at_probing(home());
    s.now = 80;
    let fx = fail_all(&mut s);
    assert!(matches!(s.phase(), Phase::Failed), "{:?}", s.phase());
    assert_eq!(t(&s).round.next_try, Some(80 + 300));
    assert!(t(&s).all_failed_here);
    assert!(fx.iter().any(|e| matches!(e, Effect::Log(crate::sm::connect::Note::RoundFailed { .. }))));
}

#[test]
fn l20_the_bridge_services_answer_is_used_for_an_hour() {
    let mut s = at_probing(with_moat());
    s.c.moat = Some((10, vec![WT.into()]));
    let fx = fail_all(&mut s);
    assert!(!fx.iter().any(|e| matches!(e, Effect::AskMoat { .. })), "{fx:?}");
    assert_eq!(probes(&fx), vec![WT.to_string()]);
    assert_eq!(lines(&s).rows, vec![3]);
    assert_eq!((s.rows()[3].way.as_str(), s.rows()[3].state, s.rows()[3].tried), ("moat", RowState::Trying, 1));
}

#[test]
fn l20a_otherwise_the_bridge_service_is_asked() {
    for cache in [None, Some((75, vec![])), Some((75, vec![WT.to_string()]))] {
        let stale = cache.as_ref().is_some_and(|c: &(u64, Vec<Line>)| !c.1.is_empty());
        let mut s = at_probing(with_moat());
        s.c.moat = cache;
        if stale {
            s.now = 75 + 3600;
        }
        let fx = fail_all(&mut s);
        assert!(fx.iter().any(|e| matches!(e, Effect::AskMoat { .. })), "{fx:?}");
        assert!(matches!(s.phase(), Phase::Moat { row: 3, .. }), "{:?}", s.phase());
        assert_eq!(s.rows()[3].state, RowState::Trying);
    }
}

#[test]
fn l21_the_bridge_services_lines_are_probed_under_its_row() {
    let mut s = at_moat();
    s.now = 95;
    let fx = moat_answer(&mut s, Ok(vec![WT.into()]));
    assert_eq!(s.c.moat, Some((95, vec![WT.to_string()])));
    assert_eq!(probes(&fx), vec![WT.to_string()]);
    assert_eq!(lines(&s).rows, vec![3]);
    assert_eq!(s.rows()[3].tried, 1);

    // The line that worked here last time is left out.
    let mut net = blocking();
    for l in [SNOW, OBFS4_A, OBFS4_B] {
        net.lines.insert(l.into(), (Answers::Fails("OTHER", "failed"), Boots::In(10)));
    }
    net.reading.remembered =
        Some(Remembered { way: Some("snowflake".into()), line: Some(SNOW.into()), ..Remembered::default() });
    let mut s = Sim::new(with_moat(), net);
    assert!(s.until(200, |s| matches!(s.phase(), Phase::Moat { .. })));
    let fx = moat_answer(&mut s, Ok(vec![SNOW.into(), WT.into()]));
    assert_eq!(probes(&fx), vec![WT.to_string()]);
}

#[test]
fn l22_the_bridge_service_failing_fails_its_row() {
    for (answer, reason, words) in [
        (Err("timed out".to_string()), "TIMEOUT", "timed out"),
        (Err("the service refused".to_string()), "OTHER", "the service refused"),
        (Ok(vec![]), "OTHER", "the bridge service gave no bridge"),
    ] {
        let mut s = at_moat();
        moat_answer(&mut s, answer);
        let r = &s.rows()[3];
        assert_eq!((r.state, r.reason.as_deref(), r.detail.as_deref()), (RowState::Failed, Some(reason), Some(words)));
        assert!(matches!(s.phase(), Phase::Failed), "the next stage (none): {:?}", s.phase());
    }
    // Only the line that worked here last time: none left.
    let mut net = blocking();
    for l in [SNOW, OBFS4_A, OBFS4_B] {
        net.lines.insert(l.into(), (Answers::Fails("OTHER", "failed"), Boots::In(10)));
    }
    net.reading.remembered =
        Some(Remembered { way: Some("snowflake".into()), line: Some(SNOW.into()), ..Remembered::default() });
    let mut s = Sim::new(with_moat(), net);
    assert!(s.until(200, |s| matches!(s.phase(), Phase::Moat { .. })));
    moat_answer(&mut s, Ok(vec![SNOW.into()]));
    let r = s.rows().iter().find(|r| r.way == "moat").unwrap();
    assert_eq!((r.state, r.reason.as_deref()), (RowState::Failed, Some("OTHER")));
}

#[test]
fn l23_the_next_round_after_every_way_failed_keeps_blocked() {
    let mut s = failed();
    let at = t(&s).round.next_try.unwrap();
    s.now = at - 1;
    let fx = go(&mut s, tick(2, false));
    assert!(fx.is_empty() && matches!(s.phase(), Phase::Failed), "{fx:?}");
    s.now = at;
    let fx = go(&mut s, tick(2, false));
    assert_eq!(fx[0], Effect::CancelAll);
    assert!(fx.contains(&Effect::UseRelays) && fx.contains(&Effect::Kick), "{fx:?}");
    let tor = t(&s);
    assert_eq!((tor.round.n, tor.round.counts), (2, true));
    assert!(tor.failed_here, "4.2: still BLOCKED in the next round");
    assert!(matches!(tor.round.phase, Phase::Relays(_)));
    assert_eq!(s.view().state, TorState::Blocked);
}

#[test]
fn l24_ready_then_not_is_a_loss_from_its_start() {
    let mut s = ready();
    let fx = go(&mut s, tick(100, false));
    assert!(matches!(s.phase(), Phase::Lost { row: 0, via, since: 50 } if via == "relays"), "{:?}", s.phase());
    assert_eq!((t(&s).lost, t(&s).since), (Some(50), 50));
    assert!(logs(&fx, false));
    // Ready for 10 s, lost again: the loss keeps its start.
    s.now = 60;
    go(&mut s, tick(100, true));
    assert!(matches!(s.phase(), Phase::Ready { since: 60, .. }));
    s.now = 70;
    go(&mut s, tick(100, false));
    assert!(matches!(s.phase(), Phase::Lost { since: 50, .. }), "{:?}", s.phase());
    assert_eq!(t(&s).lost, Some(50));
}

#[test]
fn l25_ready_again_clears_the_loss_after_a_minute() {
    let mut s = lost();
    s.now = 100;
    let fx = go(&mut s, tick(100, true));
    assert!(matches!(s.phase(), Phase::Ready { row: 0, since: 100, .. }), "{:?}", s.phase());
    assert!(logs(&fx, false));
    assert_eq!(t(&s).lost, Some(50));
    s.now = 159;
    go(&mut s, tick(100, true));
    assert_eq!(t(&s).lost, Some(50));
    s.now = 160;
    go(&mut s, tick(100, true));
    assert_eq!(t(&s).lost, None);
}

#[test]
fn l26_a_dead_bridge_program_starts_a_round() {
    let mut s = ready();
    let fx = go(&mut s, Event::Tick { arti: arti(100, true), transport_alive: false, restarts: 0 });
    assert!(logs(&fx, true));
    assert_eq!(first_act(&fx), Some(&Effect::CancelAll), "{fx:?}");
    assert_eq!((t(&s).round.n, t(&s).round.counts), (2, false));
    // During a loss: the loss's start is kept.
    let mut s = lost();
    s.now = 60;
    go(&mut s, Event::Tick { arti: arti(0, false), transport_alive: false, restarts: 0 });
    assert_eq!((t(&s).round.n, t(&s).round.counts), (2, false));
    assert_eq!(t(&s).lost, Some(50));
}

#[test]
fn l27_a_ten_minute_loss_starts_a_round() {
    let mut s = lost();
    s.now = 649;
    go(&mut s, tick(0, false));
    assert!(matches!(s.phase(), Phase::Lost { .. }));
    s.now = 650;
    let fx = go(&mut s, tick(0, false));
    assert!(logs(&fx, false) && fx.contains(&Effect::CancelAll), "{fx:?}");
    assert_eq!((t(&s).round.n, t(&s).round.counts), (2, false));
    assert_eq!(t(&s).lost, Some(50));
    // A Tor client restart at 600: no round until 900 s after it.
    let mut s = lost();
    s.now = 600;
    go(&mut s, Event::Tick { arti: arti(0, false), transport_alive: true, restarts: 1 });
    for at in [650, 1499] {
        s.now = at;
        go(&mut s, Event::Tick { arti: arti(0, false), transport_alive: true, restarts: 1 });
        assert!(matches!(s.phase(), Phase::Lost { .. }), "at {at}: {:?}", s.phase());
    }
    s.now = 1500;
    go(&mut s, Event::Tick { arti: arti(0, false), transport_alive: true, restarts: 1 });
    assert_eq!(t(&s).round.n, 2);
}

#[test]
fn l28_a_way_failing_after_a_loss_makes_it_a_block() {
    let mut s = lost();
    s.now = 650;
    go(&mut s, tick(0, false));
    assert_eq!(t(&s).lost, Some(50));
    assert_eq!(s.view().lost_since_unix, Some(s.c.unix0 + 50));
    s.now = 650 + 75;
    go(&mut s, tick(0, false));
    assert_eq!(s.rows()[0].state, RowState::Failed);
    assert_eq!(t(&s).lost, None);
    assert_eq!(s.view().lost_since_unix, None);
}

#[test]
fn l29_the_holders_own_bridges_are_kicked_at_once() {
    let s = Sim::new(plain(), blocking());
    assert!(matches!(s.phase(), Phase::Plain { started: 0 }), "{:?}", s.phase());
    assert_eq!(s.ways(), vec![("configured".to_string(), RowState::Trying)]);
    assert_eq!(s.first(0, |e| *e == Effect::Kick), Some(0));
}

#[test]
fn l30_the_holders_own_bridges_fail_their_row_after_ninety_seconds() {
    let mut s = Sim::new(plain(), Net { relays: Some(Boots::StallsAt(0)), ..Net::default() });
    s.run(89);
    assert_eq!(s.rows()[0].state, RowState::Trying);
    s.second();
    let r = &s.rows()[0];
    assert_eq!((r.state, r.reason.as_deref()), (RowState::Failed, Some("REFUSED")));
    assert!(matches!(s.phase(), Phase::Plain { .. }), "Plain goes on: {:?}", s.phase());
    assert_eq!(s.view().state, TorState::Blocked);
}

#[test]
fn l31_the_holders_own_bridges_lost_for_ten_minutes_fail_their_row() {
    let mut s = Sim::new(plain(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    s.net.down = true;
    s.second();
    let Phase::Lost { since, .. } = *s.phase() else { panic!("{:?}", s.phase()) };
    s.run(since + 599 - s.now);
    assert!(matches!(s.phase(), Phase::Lost { .. }));
    s.second();
    assert_eq!(*s.phase(), Phase::Plain { started: since });
    assert_eq!(s.rows()[0].state, RowState::Failed);
}

#[test]
fn l32_a_wake_restarts_a_round_under_way() {
    let relays = {
        let mut s = Sim::new(home(), blocking());
        s.now = 10;
        s
    };
    let netcheck = at_netcheck(home()).0;
    let lyre = at_lyrebird(home());
    let probing = at_probing(home());
    let mut boot = at_probing(home());
    probed(&mut boot, SNOW, Ok(1000));
    let moat = at_moat();
    for (name, mut s) in [
        ("relays", relays),
        ("netcheck", netcheck),
        ("lyrebird", lyre),
        ("probing", probing),
        ("booting", boot),
        ("moat", moat),
    ] {
        let n = t(&s).round.n;
        let fx = go(&mut s, Event::Wake { gap: 600 });
        assert_eq!(fx.first(), Some(&Effect::CancelAll), "{name}: {fx:?}");
        assert_eq!((t(&s).round.n, t(&s).round.counts), (n + 1, false), "{name}");
        assert!(matches!(s.phase(), Phase::Relays(_)), "{name}: {:?}", s.phase());
    }
}

#[test]
fn l33_a_wake_while_waiting_starts_the_next_round_now() {
    let mut s = failed();
    let fx = go(&mut s, Event::Wake { gap: 600 });
    assert_eq!(fx.first(), Some(&Effect::CancelAll), "{fx:?}");
    assert_eq!((t(&s).round.n, t(&s).round.counts), (2, true));
    assert!(matches!(s.phase(), Phase::Relays(_)));
}

/// rc.15's wake rule (`TorS::woke`): kept in Ready with a ladder; a loss;
/// usable from a reading of the same network; no round before the relays'
/// 15 s, a round (no sighting) at them, the wake forgotten.
#[test]
fn w01_a_wake_then_a_loss_is_a_round_once_the_network_is_usable() {
    use crate::sm::connect::Note;
    use crate::sm::ladder::Woke;
    let mut s = ready();
    s.now = 60;
    assert!(go(&mut s, Event::Wake { gap: 3600 }).is_empty());
    assert_eq!(t(&s).woke, Some(Woke { at: 60, usable: None, unread: false }));
    s.now = 61;
    go(&mut s, tick(99, false));
    assert!(matches!(s.phase(), Phase::Lost { .. }), "{:?}", s.phase());
    // No reading yet: no round.
    s.now = 100;
    assert!(!go(&mut s, tick(99, false)).contains(&Effect::CancelAll));
    s.now = 101;
    go(&mut s, Event::Network { reading: net_a() });
    assert_eq!(t(&s).woke.and_then(|w| w.usable), Some(101));
    s.now = 115;
    assert!(!go(&mut s, tick(99, false)).contains(&Effect::CancelAll), "14 s after usable");
    s.now = 116;
    let n = t(&s).round.n;
    let fx = go(&mut s, tick(99, false));
    assert_eq!(first_act(&fx), Some(&Effect::CancelAll), "{fx:?}");
    assert!(fx.iter().any(|e| matches!(e, Effect::Log(Note::LostRound))), "{fx:?}");
    assert_eq!((t(&s).round.n, t(&s).round.counts, t(&s).woke), (n + 1, false, None));
}

/// Back, or the window's end, forgets the wake; without a ladder there is
/// none to keep.
#[test]
fn w02_back_or_the_window_forgets_a_wake_and_no_ladder_keeps_none() {
    let mut s = ready();
    s.now = 60;
    go(&mut s, Event::Wake { gap: 3600 });
    s.now = 61;
    go(&mut s, tick(99, false));
    s.now = 62;
    go(&mut s, Event::Network { reading: net_a() });
    s.now = 70;
    go(&mut s, tick(100, true));
    assert!(matches!(s.phase(), Phase::Ready { .. }), "{:?}", s.phase());
    assert_eq!(t(&s).woke, None, "back");
    // The window: never usable, forgotten after 180 s; a reading then
    // makes nothing usable, and no round comes.
    s.now = 100;
    go(&mut s, Event::Wake { gap: 3600 });
    s.now = 101;
    go(&mut s, tick(99, false));
    s.now = 281;
    go(&mut s, tick(99, false));
    assert_eq!(t(&s).woke, None, "the window's end");
    s.now = 282;
    go(&mut s, Event::Network { reading: net_a() });
    s.now = 300;
    assert!(!go(&mut s, tick(99, false)).contains(&Effect::CancelAll));
    // Without a ladder.
    let mut p = Sim::new(plain(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(p.until(30, Sim::ready));
    p.now += 5;
    go(&mut p, Event::Wake { gap: 3600 });
    assert_eq!(t(&p).woke, None);
}

/// A wake onto another network: the wake rule waits (nothing usable on
/// another key), and the network's own round comes at the second reading,
/// a sighting allowed.
#[test]
fn w03_a_wake_onto_another_network_is_the_network_change_s_round() {
    let mut s = ready();
    s.now = 60;
    go(&mut s, Event::Wake { gap: 3600 });
    s.now = 61;
    go(&mut s, tick(99, false));
    s.now = 62;
    go(&mut s, Event::Network { reading: net_b() });
    assert_eq!(t(&s).woke.and_then(|w| w.usable), None);
    s.now = 76;
    assert!(!go(&mut s, tick(99, false)).contains(&Effect::CancelAll), "the wake rule waits");
    s.now = 77;
    let fx = go(&mut s, Event::Network { reading: net_b() });
    assert_eq!(first_act(&fx), Some(&Effect::CancelAll), "{fx:?}");
    assert!(t(&s).round.counts, "the network's round");
    assert_eq!(t(&s).woke, None);
}

/// The prove window by way: 15 s for the relays, 60 s for a bridge line,
/// at least 60 s from the wake on a network that can't be read.
#[test]
fn w04_the_prove_window_by_way_and_on_a_network_that_can_t_be_read() {
    use crate::sm::ladder::{wake_prove, Woke};
    assert_eq!((wake_prove("relays", false), wake_prove("snowflake", false)), (15, 60));
    assert_eq!((wake_prove("relays", true), wake_prove("obfs4", true)), (60, 60));
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(10)), reading: unknown(), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    s.run(50 - s.now);
    assert_eq!(t(&s).net, None);
    s.now = 60;
    go(&mut s, Event::Wake { gap: 3600 });
    assert_eq!(t(&s).woke, Some(Woke { at: 60, usable: Some(60), unread: true }));
    s.now = 61;
    go(&mut s, tick(99, false));
    s.now = 119;
    assert!(!go(&mut s, tick(99, false)).contains(&Effect::CancelAll), "59 s");
    s.now = 120;
    assert_eq!(first_act(&go(&mut s, tick(99, false))), Some(&Effect::CancelAll), "60 s");
}

/// The bridge line's 60 s through the machine: connected by Snowflake, a
/// wake, the same network usable at once; no round at 59 s, a round at 60.
#[test]
fn w05_a_bridge_line_has_its_60_s_after_a_wake() {
    let mut s = at_probing(home());
    probed(&mut s, SNOW, Ok(1000));
    s.now = 100;
    go(&mut s, tick(100, true));
    assert!(matches!(s.phase(), Phase::Ready { via, .. } if via == "snowflake"), "{:?}", s.phase());
    s.now = 200;
    go(&mut s, Event::Wake { gap: 3600 });
    go(&mut s, Event::Network { reading: net_a() });
    s.now = 201;
    go(&mut s, tick(99, false));
    assert!(matches!(s.phase(), Phase::Lost { via, .. } if via == "snowflake"), "{:?}", s.phase());
    s.now = 259;
    assert!(!go(&mut s, tick(99, false)).contains(&Effect::CancelAll), "59 s");
    s.now = 260;
    assert_eq!(first_act(&go(&mut s, tick(99, false))), Some(&Effect::CancelAll), "60 s");
}

/// A stale reading (rc.15): Arti said ready, and nothing went through Tor
/// for minutes (the carry check's verdict; held up as Offline at 0%).
fn stale_tick() -> Event {
    Event::Tick { arti: stale_arti(), transport_alive: true, restarts: 0 }
}

/// The shell's reading of a stale Tor: Offline at 0%, in the carry
/// check's words.
fn stale_arti() -> Arti {
    Arti {
        stale: true,
        blockage: Some(Blockage {
            kind: Stuck::Offline,
            words: "Tor says it is connected, but nothing has gone through it for 5 minutes".into(),
        }),
        ..arti(0, false)
    }
}

/// A stale Tor: Ready goes to Lost, and the next tick starts a round at
/// once (no sighting, the loss's 10 minutes not waited); a loss that isn't
/// stale keeps its wait.
#[test]
fn s01_a_stale_loss_is_a_round_at_once_and_another_loss_waits() {
    use crate::sm::connect::Note;
    let mut s = ready();
    s.now = 60;
    go(&mut s, stale_tick());
    assert!(matches!(s.phase(), Phase::Lost { since: 60, .. }), "{:?}", s.phase());
    let n = t(&s).round.n;
    s.now = 61;
    let fx = go(&mut s, stale_tick());
    assert_eq!(first_act(&fx), Some(&Effect::CancelAll), "{fx:?}");
    assert!(fx.iter().any(|e| matches!(e, Effect::Log(Note::LostRound))), "{fx:?}");
    assert_eq!((t(&s).round.n, t(&s).round.counts), (n + 1, false));
    // Stale with the bridge program stopped: that check comes first (the
    // same round, its own note).
    let mut s = lost();
    s.now = 51;
    let fx = go(&mut s, Event::Tick { arti: stale_arti(), transport_alive: false, restarts: 0 });
    assert!(fx.iter().any(|e| matches!(e, Effect::Log(Note::BridgeProgramStopped))), "{fx:?}");
    assert!(!fx.iter().any(|e| matches!(e, Effect::Log(Note::LostRound))), "{fx:?}");
    // Arti's own loss: the wait stays.
    let mut s = lost();
    s.now = 600;
    assert!(!go(&mut s, tick(99, false)).contains(&Effect::CancelAll), "550 s into a loss");
    // Stale within the hold after a Tor client restart: still a round (a new
    // client's state is its own; stale is fresh evidence).
    let mut s = lost();
    s.now = 51;
    let fx = go(&mut s, Event::Tick { arti: arti(100, false), transport_alive: true, restarts: 1 });
    assert!(!fx.contains(&Effect::CancelAll), "{fx:?}");
    s.now = 52;
    let fx = go(&mut s, Event::Tick { arti: stale_arti(), transport_alive: true, restarts: 1 });
    assert_eq!(first_act(&fx), Some(&Effect::CancelAll), "{fx:?}");
}

/// The holder's own bridges (no ladder): a stale loss fails the plain row
/// at once (BLOCKED, the shell's new client 5 minutes on), not after the
/// loss's 10 minutes.
#[test]
fn s02_with_the_holder_s_bridges_a_stale_loss_fails_the_row_at_once() {
    let mut p = Sim::new(plain(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(p.until(30, Sim::ready));
    p.now += 5;
    go(&mut p, stale_tick());
    assert!(matches!(p.phase(), Phase::Lost { .. }), "{:?}", p.phase());
    p.now += 1;
    go(&mut p, stale_tick());
    assert!(matches!(p.phase(), Phase::Plain { .. }), "{:?}", p.phase());
    assert_eq!(p.rows()[0].state, RowState::Failed);
    assert_eq!(p.rows()[0].reason.as_deref(), Some("TIMEOUT"));
}
