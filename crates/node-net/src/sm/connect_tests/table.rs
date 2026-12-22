//! One test per row of the connect table (DESIGN.md section 3.4, C1-C38):
//! a state built by playing a network ([`Sim`]) or by stepping the
//! machine, one event, and the mode, the fields and the effects the row
//! says, in the order section 3.3 requires: `SetDirect(false)` before any
//! `Rebuild`, `SetDirect(true)` only at `Start` or after a write whose
//! reading is still the chosen network, `CancelAll` first in a new round
//! (log lines aside).
//!
//! A row the code does not do as the table says is marked
//! `#[ignore = "BUG: ..."]`, with the test written for the table.

use node_api::status::TorState;

use super::sim::*;
use crate::sm::connect::{
    step, tor_of, tor_ref, Arti, Cfg, Connect, Effect, Event, Host, Mode, Reading, CONNECTED, NOT_HERE, SAVING,
    STILL_TRYING, TOR_OFF, UNKNOWN_NETWORK,
};
use crate::sm::ladder::{Phase, Sub, TorS};
use crate::sm::view::view;

/// The holder's command's ticket.
const CMD: u64 = 77;

/// Tor's relays stall at 2%: given up, and `BLOCKED`, at 75 s.
fn blocking() -> Net {
    Net { relays: Some(Boots::StallsAt(2)), ..Net::default() }
}

/// Tor's relays move slowly: still booting for minutes, nothing to do in
/// a tick.
fn slow() -> Net {
    Net { relays: Some(Boots::In(1000)), ..Net::default() }
}

/// `net`, the computer on `reading`.
fn on(reading: Reading, net: Net) -> Net {
    Net { reading, ..net }
}

fn start(book: Vec<String>, reading: Reading) -> Event {
    Event::Start { wall: WALL0, unix: WALL0, book, reading }
}

/// Every effect but the log lines, in order.
fn acts(fx: &[Effect]) -> Vec<Effect> {
    fx.iter().filter(|e| !matches!(e, Effect::Log(_))).cloned().collect()
}

fn warned(fx: &[Effect]) -> bool {
    fx.iter().any(|e| matches!(e, Effect::Log(n) if n.warn()))
}

/// Steps `e` at `s.now`; no move the table lacks.
fn go(s: &mut Sim, e: Event) -> Vec<Effect> {
    let fx = s.step_raw(e);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Illegal { .. })), "{fx:?}");
    fx
}

fn t(s: &Sim) -> &TorS {
    s.tor().expect("using Tor")
}

fn t_mut(s: &mut Sim) -> &mut TorS {
    tor_of(&mut s.c.mode).expect("using Tor")
}

fn network(s: &mut Sim, reading: Reading) -> Vec<Effect> {
    go(s, Event::Network { reading })
}

fn cmd(s: &mut Sim, ticket: u64, without_tor: bool, reading: Reading) -> Vec<Effect> {
    go(s, Event::Choose { ticket, without_tor, reading })
}

fn saving_ticket(s: &Sim) -> u64 {
    match &s.c.mode {
        Mode::Saving { ticket, .. } => *ticket,
        m => panic!("{m:?}"),
    }
}

/// The book's write ends with `result`, the computer on `reading`.
fn saved(s: &mut Sim, result: Result<(), &str>, reading: Reading) -> Vec<Effect> {
    let ticket = saving_ticket(s);
    go(s, Event::Saved { ticket, result: result.map_err(Into::into), reading })
}

fn rebuilt(s: &mut Sim, seq: u64, result: Result<(), &str>) -> Vec<Effect> {
    go(s, Event::Rebuilt { seq, result: result.map_err(Into::into) })
}

fn reply(ticket: u64, result: Result<(), &str>) -> Effect {
    Effect::Reply { ticket, result: result.map_err(Into::into) }
}

/// A tick while connecting without Tor (Arti asleep).
fn quiet(restarts: u64) -> Event {
    Event::Tick { arti: Arti::default(), transport_alive: true, restarts }
}

/// Round(c) with the release's ladder: Tor's relays first.
fn round() -> Vec<Effect> {
    vec![Effect::CancelAll, Effect::UseRelays, Effect::Kick]
}

/// Leave: the switch off, the client awake, the host over Tor (when the
/// network has one), a new round.
fn leave(seq: Option<u64>) -> Vec<Effect> {
    let mut v = vec![Effect::SetDirect(false), Effect::SetDormant(false)];
    v.extend(seq.map(|seq| Effect::Rebuild { seq, host: Host::Tor }));
    v.extend(round());
    v
}

/// Going direct (C8, C20).
fn direct_fx(seq: u64) -> Vec<Effect> {
    vec![
        Effect::CancelAll,
        Effect::SetDormant(true),
        Effect::SetDirect(true),
        Effect::Rebuild { seq, host: Host::Direct },
    ]
}

fn pending(s: &Sim) -> usize {
    match &t(s).round.phase {
        Phase::Lines(l) => match &l.sub {
            Sub::Probing { pending, .. } => pending.len(),
            Sub::Booting(_) => 0,
        },
        _ => 0,
    }
}

fn rebuilds(s: &Sim, host: Host) -> usize {
    s.fx.iter().filter(|(_, e)| matches!(e, Effect::Rebuild { host: h, .. } if *h == host)).count()
}

/// Tor on A, the relays given up at 75 s: `BLOCKED`; the bridges probed.
fn blocked() -> Sim {
    let mut s = Sim::new(home(), blocking());
    assert!(s.until(80, |s| s.view().state == TorState::Blocked));
    assert_eq!(pending(&s), 3);
    s
}

/// Tor on A, 10 s in: `BOOTSTRAPPING`.
fn trying() -> Sim {
    let mut s = Sim::new(home(), blocking());
    s.run(10);
    assert_eq!(s.view().state, TorState::Bootstrapping);
    s
}

/// Connected by Tor's relays on A.
fn ready() -> Sim {
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(s.until(30, Sim::ready));
    s
}

/// Ready, then Arti lost: a loss after READY, its first second.
fn lost() -> Sim {
    let mut s = ready();
    s.net.down = true;
    s.second();
    assert!(matches!(s.phase(), Phase::Lost { .. }), "{:?}", s.phase());
    s
}

/// Connecting without Tor on A, the holder's choice; the network attached,
/// no rebuild asked yet.
fn direct() -> Sim {
    let s = Sim::with_book(home(), blocking(), vec![CHOICE_A.into()]);
    assert!(matches!(s.c.mode, Mode::Direct { .. }));
    assert_eq!(s.c.host.seq, 0);
    s
}

/// Direct on A, then a reading of B at 2 s: back to Tor, rebuild 1 asked.
fn left() -> Sim {
    let mut s = direct();
    s.now = 2;
    network(&mut s, net_b());
    assert_eq!(s.c.host.seq, 1);
    s
}

/// Tor on A, which is in the book, read once (left through an unknown
/// network, then A again): in its debounce.
fn debouncing() -> Sim {
    let mut s = direct();
    s.now = 2;
    network(&mut s, unknown());
    s.now = 4;
    network(&mut s, net_a());
    assert!(matches!(s.c.mode, Mode::Tor(_)));
    assert_eq!((t(&s).chosen_reads, t(&s).net.as_deref()), (1, Some(LADDER_A)));
    s
}

/// The relay fallback taken: asked at 0 s for 180 s, played on `net`.
fn relays_on(net: Net, book: Vec<String>) -> Sim {
    let mut s = Sim::with_book(home(), net, book);
    s.feed(Event::FallbackAsked { within: 180 });
    assert!(s.until(200, |s| matches!(s.c.mode, Mode::Relays { .. })));
    s
}

#[test]
fn c01_tor_off_starts_off() {
    let cfg = Cfg { tor: false, book: false, ..home() };
    let (c, fx) = step(&cfg, Connect::default(), start(vec![CHOICE_A.into()], net_a()), 0);
    assert_eq!(c.mode, Mode::Off);
    assert!(fx.is_empty(), "{fx:?}");
    let v = view(&cfg, &c, 0);
    assert_eq!((v.state, v.host, v.without_tor_here), (TorState::Off, None, None));
}

/// A rack whose host has no Tor still connects Tor, for its Ethereum calls
/// and fetches through it, and the status says OFF: peers never use Tor.
#[test]
fn c01b_a_rack_whose_host_has_no_tor_connects_tor_and_shows_off() {
    let cfg = Cfg { shows: false, book: false, ..rack() };
    let (c, fx) = step(&cfg, Connect::default(), start(vec![], net_a()), 0);
    assert!(matches!(c.mode, Mode::Tor(_)), "{:?}", c.mode);
    assert_eq!(fx.first(), Some(&Effect::CancelAll));
    assert!(!fx.iter().any(|f| matches!(f, Effect::SetDirect(_))), "{fx:?}");
    let v = view(&cfg, &c, 0);
    assert_eq!((v.state, v.without_tor_here, v.attempts.len()), (TorState::Off, None, 0));
}

#[test]
fn c02_start_on_a_chosen_network_goes_direct() {
    let (c, fx) = step(&home(), Connect::default(), start(vec![CHOICE_A.into()], net_a()), 0);
    assert_eq!(c.mode, Mode::Direct { net: CHOICE_A.into(), since: 0, restarts: 0 });
    assert_eq!(acts(&fx), vec![Effect::SetDormant(true), Effect::SetDirect(true)]);
    assert_eq!(c.host.seq, 0, "no rebuild: the attach reads the mode");

    // The book applies only at home with Tor on: a rack never goes direct.
    let cfg = Cfg { book: false, ..rack() };
    let (c, fx) = step(&cfg, Connect::default(), start(vec![CHOICE_A.into()], net_a()), 0);
    assert!(matches!(c.mode, Mode::Tor(_)), "{:?}", c.mode);
    assert!(!fx.contains(&Effect::SetDirect(true)), "{fx:?}");
    assert!(c.book.is_empty());
}

#[test]
fn c03_otherwise_start_uses_tor_with_a_round() {
    let cases = [(vec![], net_a()), (vec![CHOICE_B.to_string()], net_a()), (vec![CHOICE_A.to_string()], unknown())];
    for (book, reading) in cases {
        let (c, fx) = step(&home(), Connect::default(), start(book, reading.clone()), 5);
        let Mode::Tor(t) = &c.mode else { panic!("{:?}", c.mode) };
        assert_eq!((t.since, t.round.n, t.round.counts), (5, 1, true));
        assert_eq!(t.net, reading.ladder);
        assert!(matches!(t.round.phase, Phase::Relays(_)));
        // The round's effects, CancelAll first; at most the switch turned
        // off before them (not in the table: a fail-closed start).
        let a = acts(&fx);
        let at = a.iter().position(|e| *e == Effect::CancelAll).expect("a round");
        assert_eq!(a[at..], round()[..]);
        assert!(a[..at].iter().all(|e| *e == Effect::SetDirect(false)), "{a:?}");
    }
}

#[test]
fn c04_the_network_asks_for_the_relay_fallback() {
    let mut s = trying();
    let fx = go(&mut s, Event::FallbackAsked { within: 180 });
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(s.c.fallback, Some(190));
    assert!(s.view().fallback_pending);
    assert!(matches!(s.c.mode, Mode::Tor(_)));

    // Ready: no row; nothing to wait for.
    let mut s = ready();
    let fx = go(&mut s, Event::FallbackAsked { within: 180 });
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(s.c.fallback, None);
    assert!(!s.view().fallback_pending);
}

#[test]
fn c05_the_fallbacks_deadline_takes_the_relays() {
    for attached in [true, false] {
        let mut s = Sim::new(home(), slow());
        s.c.host.attached = attached;
        s.feed(Event::FallbackAsked { within: 180 });
        s.run(179);
        assert!(matches!(s.c.mode, Mode::Tor(_)), "not before the deadline");
        assert_eq!(s.c.fallback, Some(180));
        let n = t(&s).round.n;
        s.now = 180;
        let e = s.tick_now();
        let fx = go(&mut s, e);
        let want = if attached { vec![Effect::Rebuild { seq: 1, host: Host::Relays }] } else { vec![] };
        assert_eq!(acts(&fx), want, "the attach reads the mode when not attached");
        assert!(fx.contains(&Effect::Log(crate::sm::connect::Note::Relays)), "{fx:?}");
        let Mode::Relays { since, tor } = &s.c.mode else { panic!("{:?}", s.c.mode) };
        assert_eq!((*since, tor.round.n), (180, n), "Tor's state kept");
        assert_eq!(s.c.fallback, None);
        let v = s.view();
        assert_eq!(
            (v.state, v.relays_fallback, v.host, v.fallback_pending),
            (TorState::Blocked, Some(true), Some(Host::Relays), false)
        );
    }

    // Answered: not taken again.
    let mut s = relays_on(slow(), vec![]);
    s.run(120);
    assert_eq!(rebuilds(&s, Host::Relays), 1);
    let fx = go(&mut s, Event::FallbackAsked { within: 1 });
    assert!(fx.is_empty());
    s.run(5);
    assert_eq!(rebuilds(&s, Host::Relays), 1);
    assert!(matches!(s.c.mode, Mode::Relays { .. }));
}

#[test]
fn c05c_a_deadline_passed_while_saving_still_takes_the_relays() {
    let mut s = Sim::new(home(), blocking());
    s.feed(Event::FallbackAsked { within: 180 });
    assert!(s.until(80, |s| s.view().state == TorState::Blocked));
    cmd(&mut s, CMD, true, net_a());
    // C7: the ladder steps under Saving; the deadline is Tor's.
    s.now = 180;
    let e = s.tick_now();
    go(&mut s, e);
    assert_eq!(s.c.fallback, Some(180));
    // C24: the write fails, back to Tor; C5 at the next tick.
    saved(&mut s, Err("disk full"), net_a());
    s.now = 181;
    let e = s.tick_now();
    let fx = go(&mut s, e);
    assert!(matches!(s.c.mode, Mode::Relays { .. }), "{:?}", s.c.mode);
    assert!(acts(&fx).contains(&Effect::Rebuild { seq: 1, host: Host::Relays }), "{fx:?}");
}

#[test]
fn c06_ready_clears_the_fallback() {
    // Played: asked at 0 s, Tor ready at 10 s.
    let mut s = Sim::new(home(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    s.feed(Event::FallbackAsked { within: 180 });
    assert!(s.until(30, Sim::ready));
    assert_eq!(s.c.fallback, None);
    assert!(!s.view().fallback_pending);

    // The row alone: Ready with a deadline, even one passed: cleared, and
    // nothing else.
    s.c.fallback = Some(s.now);
    s.now += 1;
    let e = s.tick_now();
    let fx = go(&mut s, e);
    assert!(fx.is_empty(), "{fx:?}");
    assert_eq!(s.c.fallback, None);
    assert!(matches!(s.c.mode, Mode::Tor(_)));

    // Answered: a loss past the deadline does not take the relays.
    s.net.down = true;
    s.run(300);
    assert!(matches!(s.c.mode, Mode::Tor(_)), "{:?}", s.c.mode);
    assert_eq!(rebuilds(&s, Host::Relays), 0);
}

#[test]
fn c07_the_ladder_steps_under_relays_and_saving() {
    // Relays: Tor connects later by its relays; the host stays on them.
    let mut s = relays_on(Net { relays: Some(Boots::In(250)), ..Net::default() }, vec![]);
    assert!(s.until(100, Sim::ready));
    assert!(matches!(s.c.mode, Mode::Relays { .. }));
    assert_eq!(s.view().state, TorState::Blocked);
    assert_eq!(s.host, Some(Host::Relays));
    assert_eq!(rebuilds(&s, Host::Relays), 1);

    // Saving's Tor: a probe's answer steps the round.
    let mut s = blocked();
    let (_, ticket, line, result) = s.probes[0].clone();
    cmd(&mut s, CMD, true, net_a());
    go(&mut s, Event::Probed { ticket, line, result });
    assert_eq!(pending(&s), 2);
    assert!(matches!(s.c.mode, Mode::Saving { .. }));

    // And Arti ready during the write: connected, still saving.
    s.now += 1;
    let fx = go(
        &mut s,
        Event::Tick { arti: Arti { pct: 100, ready: true, ..Arti::default() }, transport_alive: true, restarts: 0 },
    );
    assert!(matches!(s.c.mode, Mode::Saving { .. }));
    assert!(matches!(t(&s).round.phase, Phase::Ready { .. }));
    assert!(fx.iter().any(|e| matches!(e, Effect::Remember { .. })), "{fx:?}");
}

#[test]
fn c08_a_chosen_network_read_twice_goes_direct() {
    // From Tor: on B, the computer moves to A, which is in the book.
    let mut s = Sim::with_book(home(), on(net_b(), blocking()), vec![CHOICE_A.into()]);
    s.run(5);
    network(&mut s, net_a());
    assert!(matches!(s.c.mode, Mode::Tor(_)));
    s.now += 15;
    let fx = network(&mut s, net_a());
    assert_eq!(acts(&fx), direct_fx(1));
    assert_eq!(s.c.mode, Mode::Direct { net: CHOICE_A.into(), since: s.now, restarts: 0 });

    // From Relays: the same; the fallback is over.
    let mut s = relays_on(on(net_b(), slow()), vec![CHOICE_A.into()]);
    let seq = s.c.host.seq;
    network(&mut s, net_a());
    s.now += 15;
    let fx = network(&mut s, net_a());
    assert_eq!(acts(&fx), direct_fx(seq + 1));
    assert!(matches!(s.c.mode, Mode::Direct { .. }));
    assert_eq!(s.c.fallback, None);
}

#[test]
fn c09_the_first_reading_of_a_chosen_network_counts_one() {
    let from_tor = Sim::with_book(home(), on(net_b(), blocking()), vec![CHOICE_A.into()]);
    let from_relays = relays_on(on(net_b(), slow()), vec![CHOICE_A.into()]);
    for mut s in [from_tor, from_relays] {
        let mode = std::mem::discriminant(&s.c.mode);
        s.now += 1;
        let fx = network(&mut s, net_a());
        assert!(fx.is_empty(), "{fx:?}");
        assert_eq!(t(&s).chosen_reads, 1);
        assert_eq!(std::mem::discriminant(&s.c.mode), mode);
        assert_eq!(s.c.reading, net_a());
    }
}

#[test]
fn c10_any_other_reading_resets_the_count() {
    let mut s = Sim::with_book(home(), on(net_b(), blocking()), vec![CHOICE_A.into()]);
    for other in [net_b(), unknown()] {
        s.now += 15;
        network(&mut s, net_a());
        assert_eq!(t(&s).chosen_reads, 1);
        s.now += 15;
        let fx = network(&mut s, other);
        assert!(fx.is_empty(), "{fx:?}");
        assert_eq!(t(&s).chosen_reads, 0);
    }
    s.now += 15;
    network(&mut s, net_a());
    assert!(matches!(s.c.mode, Mode::Tor(_)), "never two in a row");
}

#[test]
fn c11_another_network_read_twice_starts_a_round_there() {
    let mut s = blocked();
    t_mut(&mut s).all_failed_here = true;
    let n = t(&s).round.n;
    s.now += 1;
    network(&mut s, net_b());
    s.now += 15;
    let fx = network(&mut s, net_b());
    assert_eq!(acts(&fx), round());
    let tor = t(&s);
    assert_eq!((tor.net.as_deref(), tor.moving_to.as_deref()), (Some(LADDER_B), None));
    assert!(!tor.failed_here && !tor.all_failed_here);
    assert_eq!((tor.since, tor.round.n, tor.round.counts), (s.now, n + 1, true));
    assert_eq!(s.view().state, TorState::Bootstrapping);

    // A loss after READY is over on another network.
    let mut s = lost();
    assert!(t(&s).lost.is_some());
    s.now += 1;
    network(&mut s, net_b());
    s.now += 15;
    let fx = network(&mut s, net_b());
    assert_eq!(acts(&fx), round());
    assert_eq!(t(&s).lost, None);
    assert_eq!(s.view().lost_since_unix, None);
}

#[test]
fn c12_another_network_read_once_is_noted() {
    let mut s = blocked();
    let n = t(&s).round.n;
    s.now += 1;
    let fx = network(&mut s, net_b());
    assert!(fx.is_empty(), "{fx:?}");
    let tor = t(&s);
    assert_eq!((tor.net.as_deref(), tor.moving_to.as_deref()), (Some(LADDER_A), Some(LADDER_B)));
    assert_eq!(tor.round.n, n);
    assert!(tor.failed_here);
}

#[test]
fn c13_the_same_or_an_unknown_network_clears_the_move() {
    for back in [net_a(), unknown()] {
        let mut s = trying();
        network(&mut s, net_b());
        assert_eq!(t(&s).moving_to.as_deref(), Some(LADDER_B));
        s.now += 15;
        let fx = network(&mut s, back);
        assert!(fx.is_empty(), "{fx:?}");
        assert_eq!((t(&s).moving_to.as_deref(), t(&s).net.as_deref()), (None, Some(LADDER_A)));
        assert_eq!(t(&s).round.n, 1);
    }
}

#[test]
fn c14_a_gateway_that_became_known_is_the_same_network() {
    let half = Reading { ladder: None, choice: Some(CHOICE_A.into()), remembered: None };
    let mut s = Sim::new(home(), on(half, blocking()));
    s.run(5);
    assert_eq!(t(&s).net, None);
    let fx = network(&mut s, net_a());
    assert!(fx.is_empty(), "{fx:?}");
    let tor = t(&s);
    assert_eq!((tor.net.as_deref(), tor.moving_to.as_deref(), tor.round.n), (Some(LADDER_A), None, 1));
}

/// The Lean lane's finding: a gateway that became known as a network
/// remembered as blocking Tor's relays re-plans a round whose relays are
/// still ahead or under way, without them (D163: no plain-Tor try on a
/// network remembered as blocking).
#[test]
fn c14b_a_gateway_known_as_a_marked_network_replans_without_the_relays() {
    let half = Reading { ladder: None, choice: Some(CHOICE_A.into()), remembered: None };
    let mut s = Sim::new(home(), on(half, blocking()));
    s.run(5);
    assert!(matches!(s.phase(), Phase::Relays(_)), "{:?}", s.phase());
    let marked = crate::bridges::memory::Remembered {
        relays_blocked: true,
        blocked_since: Some(WALL0 - 3600),
        block_seen: vec![WALL0 - 7200, WALL0 - 3600],
        unix: WALL0 - 3600,
        ..Default::default()
    };
    let known = Reading { remembered: Some(marked), ..net_a() };
    let fx = acts(&network(&mut s, known));
    assert_eq!(fx.first(), Some(&Effect::CancelAll), "{fx:?}");
    let tor = t(&s);
    assert_eq!((tor.net.as_deref(), tor.round.n), (Some(LADDER_A), 2));
    assert!(!tor.round.rows.iter().any(|r| r.way == "relays"), "{:?}", s.ways());
    assert!(!fx.contains(&Effect::UseRelays));
    // Not marked: the round goes on as it was (C14).
    let half = Reading { ladder: None, choice: Some(CHOICE_A.into()), remembered: None };
    let mut s = Sim::new(home(), on(half, blocking()));
    s.run(5);
    assert!(network(&mut s, net_a()).is_empty());
    assert_eq!(t(&s).round.n, 1);
    // Connected by the relays, then the network known as marked: the
    // working connection stays, ready or in a loss (the Lean lane's second
    // finding).
    for down in [false, true] {
        let half = Reading { ladder: None, choice: Some(CHOICE_A.into()), remembered: None };
        let mut s = Sim::new(home(), on(half, Net { relays: Some(Boots::In(10)), ..Net::default() }));
        assert!(s.until(30, Sim::ready));
        if down {
            s.net.down = true;
            s.second();
            assert!(matches!(s.phase(), Phase::Lost { .. }), "{:?}", s.phase());
        }
        let before = t(&s).round.clone();
        let known = Reading { remembered: Some(marked_record()), ..net_a() };
        let fx = network(&mut s, known);
        assert!(fx.is_empty(), "down {down}: {fx:?}");
        assert_eq!(t(&s).round, before, "down {down}");
        assert_eq!(t(&s).net.as_deref(), Some(LADDER_A));
    }
}

fn marked_record() -> crate::bridges::memory::Remembered {
    crate::bridges::memory::Remembered {
        relays_blocked: true,
        blocked_since: Some(WALL0 - 3600),
        block_seen: vec![WALL0 - 7200, WALL0 - 3600],
        unix: WALL0 - 3600,
        ..Default::default()
    }
}

#[test]
fn c15_connect_without_tor_accepted_is_written_first() {
    // Blocked, a loss after READY (accepted at once, not offered), the
    // holder's own bridges during a loss, the relay fallback.
    let mut own = Sim::new(plain(), Net { relays: Some(Boots::In(10)), ..Net::default() });
    assert!(own.until(30, Sim::ready));
    own.net.down = true;
    own.second();
    let cases = [(blocked(), true), (lost(), false), (own, false), (relays_on(slow(), vec![]), true)];
    for (mut s, offered) in cases {
        let v = s.view();
        assert!(v.accepts, "{:?}", s.c.mode);
        assert_eq!(v.offer, offered);
        let back = s.c.mode.clone();
        let k = s.c.tickets + 1;
        let fx = cmd(&mut s, CMD, true, net_a());
        assert_eq!(fx, vec![Effect::SaveChoice { ticket: k, net: CHOICE_A.into(), add: true }]);
        let Mode::Saving { net, add: true, ticket, reply: CMD, back: b, .. } = &s.c.mode else {
            panic!("{:?}", s.c.mode)
        };
        assert_eq!((net.as_str(), *ticket), (CHOICE_A, k));
        assert_eq!(std::mem::discriminant(&**b), std::mem::discriminant(&back));
        assert!(s.c.book.is_empty(), "the book changes with the write only");
        assert!(!s.view().accepts);
    }
}

#[test]
fn c16_connect_without_tor_refused_says_why() {
    let cases = [
        (trying(), net_a(), STILL_TRYING),
        (ready(), net_a(), CONNECTED),
        (ready(), unknown(), CONNECTED),
        (blocked(), unknown(), UNKNOWN_NETWORK),
        (lost(), unknown(), UNKNOWN_NETWORK),
        (relays_on(slow(), vec![]), unknown(), UNKNOWN_NETWORK),
    ];
    for (mut s, reading, words) in cases {
        let mode = s.c.mode.clone();
        let fx = cmd(&mut s, CMD, true, reading.clone());
        assert_eq!(fx, vec![reply(CMD, Err(words))], "{words}");
        assert_eq!(s.c.mode, mode);
        assert_eq!(s.c.reading, reading);
        assert!(s.c.book.is_empty());
    }

    // Not at home with Tor on (a rack): either command.
    let mut s = Sim::new(Cfg { book: false, ..rack() }, blocking());
    assert!(s.until(80, |s| t(s).failed_here));
    for without_tor in [true, false] {
        let fx = cmd(&mut s, CMD, without_tor, net_a());
        assert_eq!(fx, vec![reply(CMD, Err(NOT_HERE))]);
        assert!(matches!(s.c.mode, Mode::Tor(_)));
    }
}

#[test]
fn c17_use_tor_here_in_the_debounce_takes_it_out_of_the_book() {
    let mut s = debouncing();
    let k = s.c.tickets + 1;
    let fx = cmd(&mut s, CMD, false, net_a());
    assert_eq!(fx, vec![Effect::SaveChoice { ticket: k, net: CHOICE_A.into(), add: false }]);
    let Mode::Saving { net, add: false, ticket, reply: CMD, back, .. } = &s.c.mode else { panic!("{:?}", s.c.mode) };
    assert_eq!((net.as_str(), *ticket), (CHOICE_A, k));
    let Mode::Tor(tor) = &**back else { panic!("{back:?}") };
    assert_eq!(tor.chosen_reads, 0);
    assert!(!s.c.book.contains(CHOICE_A), "out of the book at the command");
}

#[test]
fn c18_use_tor_here_on_a_network_not_in_the_book_is_done() {
    for mut s in [trying(), blocked(), ready()] {
        let mode = s.c.mode.clone();
        let fx = cmd(&mut s, CMD, false, net_a());
        assert_eq!(fx, vec![reply(CMD, Ok(()))]);
        assert_eq!(s.c.mode, mode);
    }
}

#[test]
fn c18b_a_commands_reading_starts_no_round() {
    let mut s = trying();
    network(&mut s, net_b());
    s.now += 1;
    let n = t(&s).round.n;
    let fx = cmd(&mut s, CMD, false, net_b());
    assert_eq!(fx, vec![reply(CMD, Ok(()))], "C18: the reply, nothing else");
    assert_eq!(t(&s).round.n, n);
    assert_eq!(t(&s).net.as_deref(), Some(LADDER_A));
}

#[test]
fn c19_use_tor_here_on_an_unknown_network_is_refused() {
    // Tor bootstrapping, blocked, in a chosen network's debounce; Relays.
    for mut s in [trying(), blocked(), debouncing(), relays_on(slow(), vec![])] {
        let mode = s.c.mode.clone();
        let fx = cmd(&mut s, CMD, false, unknown());
        assert_eq!(fx, vec![reply(CMD, Err(UNKNOWN_NETWORK))]);
        assert_eq!(std::mem::discriminant(&s.c.mode), std::mem::discriminant(&mode));
        assert_eq!(tor_ref(&s.c.mode).map(|t| t.round.n), tor_ref(&mode).map(|t| t.round.n));
    }
}

/// While direct, a command's reading of an unknown network leaves direct
/// first (C27, nothing goes direct on a network not known), then the
/// command is refused as from Tor.
#[test]
fn c19b_use_tor_here_on_an_unknown_network_while_direct_leaves_first() {
    let mut s = direct();
    s.now = 1;
    let fx = cmd(&mut s, CMD, false, unknown());
    assert_eq!(fx.first(), Some(&Effect::SetDirect(false)));
    assert_eq!(fx.last(), Some(&reply(CMD, Err(UNKNOWN_NETWORK))));
    assert!(matches!(s.c.mode, Mode::Tor(_)), "{:?}", s.c.mode);
}

#[test]
fn c20_saved_on_the_same_network_goes_direct_and_replies_after_the_rebuild() {
    let mut s = blocked();
    cmd(&mut s, CMD, true, net_a());
    s.now += 1;
    let fx = saved(&mut s, Ok(()), net_a());
    assert_eq!(acts(&fx), direct_fx(1));
    assert_eq!(s.c.mode, Mode::Direct { net: CHOICE_A.into(), since: s.now, restarts: 0 });
    assert!(s.c.book.contains(CHOICE_A));
    assert_eq!(s.c.host.reply, Some((CMD, 1)), "the reply waits for the rebuild");
    s.now += 3;
    assert_eq!(rebuilt(&mut s, 1, Ok(())), vec![reply(CMD, Ok(()))]);
    assert_eq!((s.c.host.reply, s.c.host.retry_at), (None, None));
}

#[test]
fn c20b_a_failed_rebuild_answers_the_waiting_reply_with_its_error() {
    let mut s = blocked();
    cmd(&mut s, CMD, true, net_a());
    saved(&mut s, Ok(()), net_a());
    let fx = rebuilt(&mut s, 1, Err("no host"));
    assert_eq!(acts(&fx), vec![reply(CMD, Err("no host"))]);
    assert!(warned(&fx));
    assert_eq!((s.c.host.reply, s.c.host.retry_at), (None, Some(s.now + 30)));
    assert!(matches!(s.c.mode, Mode::Direct { .. }), "the choice holds; the rebuild is tried again");
}

#[test]
fn c20c_with_no_network_attached_the_reply_comes_at_once() {
    let mut s = Sim::new(home(), blocking());
    s.c.host.attached = false;
    assert!(s.until(80, |s| s.view().state == TorState::Blocked));
    cmd(&mut s, CMD, true, net_a());
    let fx = saved(&mut s, Ok(()), net_a());
    assert_eq!(
        acts(&fx),
        vec![Effect::CancelAll, Effect::SetDormant(true), Effect::SetDirect(true), reply(CMD, Ok(()))]
    );
    assert_eq!((s.c.host.seq, s.c.host.reply), (0, None));
}

#[test]
fn c20d_a_reply_waiting_for_a_superseded_rebuild_still_comes() {
    let mut s = blocked();
    cmd(&mut s, CMD, true, net_a());
    let mut fx = saved(&mut s, Ok(()), net_a());
    // The Wi-Fi changes before the host is rebuilt: C27, rebuild 2.
    s.now += 2;
    fx.extend(network(&mut s, net_b()));
    fx.extend(rebuilt(&mut s, 1, Ok(())));
    fx.extend(rebuilt(&mut s, 2, Ok(())));
    assert!(fx.iter().any(|e| matches!(e, Effect::Reply { ticket: CMD, .. })), "the command never answered: {fx:?}");
}

#[test]
fn c21_saved_after_the_computer_moved_keeps_the_choice_for_its_network() {
    let mut s = blocked();
    cmd(&mut s, CMD, true, net_a());
    s.now += 1;
    let fx = saved(&mut s, Ok(()), net_b());
    assert_eq!(fx, vec![reply(CMD, Ok(()))], "nothing goes direct");
    assert!(matches!(s.c.mode, Mode::Tor(_)));
    assert!(s.c.book.contains(CHOICE_A));
    // Back on A, read twice: direct there (C8).
    s.now += 15;
    network(&mut s, net_a());
    s.now += 15;
    let fx = network(&mut s, net_a());
    assert_eq!(acts(&fx), direct_fx(1));
}

/// "Use Tor here" while direct: back to Tor at once (the switch off
/// first), then the book written; the reply comes with the write.
#[test]
fn c22_use_tor_here_from_direct_leaves_at_once() {
    let mut s = direct();
    s.now = 3;
    let k = s.c.tickets + 1;
    let fx = cmd(&mut s, CMD, false, net_a());
    let mut want = leave(Some(1));
    want.push(Effect::SaveChoice { ticket: k + 1, net: CHOICE_A.into(), add: false });
    let got = acts(&fx);
    assert_eq!(got[..2], want[..2], "the switch off first");
    assert_eq!(got.last(), want.last());
    assert!(s.c.book.is_empty());
    let tor = t(&s);
    assert_eq!((tor.since, tor.net.as_deref(), tor.round.counts), (3, Some(LADDER_A), false));
    let fx = saved(&mut s, Ok(()), net_a());
    assert!(fx.is_empty(), "the reply waits for the rebuild: {fx:?}");
    assert!(matches!(s.c.mode, Mode::Tor(_)));
    s.now = 5;
    assert_eq!(acts(&rebuilt(&mut s, 1, Err("no host"))), vec![reply(CMD, Err("no host"))]);

    // The rebuild answered before the write: the reply at the write.
    let mut s = direct();
    cmd(&mut s, CMD, false, net_a());
    assert!(rebuilt(&mut s, 1, Ok(())).is_empty());
    assert_eq!(saved(&mut s, Ok(()), net_a()), vec![reply(CMD, Ok(()))]);
}

#[test]
fn c23_use_tor_here_from_tor_is_done_once_written() {
    let mut s = debouncing();
    cmd(&mut s, CMD, false, net_a());
    let fx = saved(&mut s, Ok(()), net_a());
    assert_eq!(fx, vec![reply(CMD, Ok(()))]);
    assert!(matches!(s.c.mode, Mode::Tor(_)));
    assert_eq!(t(&s).chosen_reads, 0);
    assert!(s.c.book.is_empty());
    // A is not chosen any more: its readings keep Tor.
    for _ in 0..3 {
        s.now += 15;
        assert!(network(&mut s, net_a()).is_empty());
    }
    assert!(matches!(s.c.mode, Mode::Tor(_)));
}

#[test]
fn c24_a_failed_write_goes_back() {
    // Adding, from Tor.
    let mut s = blocked();
    let mode = s.c.mode.clone();
    cmd(&mut s, CMD, true, net_a());
    let fx = saved(&mut s, Err("disk full"), net_a());
    assert_eq!(fx, vec![reply(CMD, Err("disk full"))]);
    assert_eq!(s.c.mode, mode);
    assert!(s.c.book.is_empty());

    // Removing, from Direct: on Tor already, for this run; the reply says
    // the choice was not recorded.
    let mut s = direct();
    cmd(&mut s, CMD, false, net_a());
    let fx = saved(&mut s, Err("disk full"), net_a());
    assert_eq!(fx, vec![reply(CMD, Err("disk full. The validator uses Tor on this network until it restarts."))]);
    assert!(matches!(s.c.mode, Mode::Tor(_)));
    assert!(!s.c.book.contains(CHOICE_A));
}

/// A reading during the write of "use Tor here": the switch is off
/// already; the reading goes to the Tor round as any reading does.
#[test]
fn c25_a_reading_while_use_tor_here_is_written() {
    for other in [net_b(), unknown()] {
        let mut s = direct();
        s.now = 3;
        cmd(&mut s, CMD, false, net_a());
        s.now = 4;
        let fx = network(&mut s, other.clone());
        assert!(!fx.iter().any(|f| matches!(f, Effect::SetDirect(_) | Effect::Rebuild { .. })), "{fx:?}");
        let Mode::Saving { add: false, back, .. } = &s.c.mode else { panic!("{:?}", s.c.mode) };
        assert!(matches!(**back, Mode::Tor(_)));
        let fx = saved(&mut s, Ok(()), other);
        assert!(fx.is_empty(), "{fx:?}");
        assert_eq!(rebuilt(&mut s, 1, Ok(())), vec![reply(CMD, Ok(()))]);
        assert!(matches!(s.c.mode, Mode::Tor(_)));
        assert!(s.c.book.is_empty());
    }
}

#[test]
fn c26_a_command_while_saving_is_refused() {
    for (mut s, first) in [(blocked(), true), (direct(), false)] {
        cmd(&mut s, CMD, first, net_a());
        let mode = s.c.mode.clone();
        for without_tor in [true, false] {
            let fx = cmd(&mut s, CMD + 1, without_tor, net_a());
            assert_eq!(fx, vec![reply(CMD + 1, Err(SAVING))]);
            assert_eq!(s.c.mode, mode);
        }
    }
}

#[test]
fn c27_any_other_reading_leaves_direct_at_once() {
    for other in [net_b(), unknown()] {
        let mut s = direct();
        s.now = 2;
        let fx = network(&mut s, other.clone());
        assert_eq!(fx.first(), Some(&Effect::SetDirect(false)), "the switch before anything else");
        assert_eq!(acts(&fx), leave(Some(1)));
        let Mode::Tor(tor) = &s.c.mode else { panic!("{:?}", s.c.mode) };
        assert_eq!((tor.since, &tor.net, tor.round.counts, tor.round.n), (2, &other.ladder, false, 1));
        assert!(s.c.book.contains(CHOICE_A), "the choice holds for A");
    }
    // The chosen network again: nothing.
    let mut s = direct();
    s.now = 2;
    assert!(network(&mut s, net_a()).is_empty());
    assert!(matches!(s.c.mode, Mode::Direct { .. }));
}

#[test]
fn c28_use_tor_here_while_direct_leaves_then_writes() {
    let mut s = direct();
    let fx = cmd(&mut s, CMD, false, net_a());
    assert_eq!(fx.first(), Some(&Effect::SetDirect(false)));
    assert!(matches!(fx.last(), Some(Effect::SaveChoice { add: false, .. })));
    let Mode::Saving { net, add: false, reply: CMD, back, .. } = &s.c.mode else { panic!("{:?}", s.c.mode) };
    assert_eq!(net.as_str(), CHOICE_A);
    assert!(matches!(**back, Mode::Tor(_)));
    assert!(!s.c.book.contains(CHOICE_A));
    assert_eq!(s.view().without_tor_here, Some(false), "Saving shows as the mode it goes back to");
    assert_eq!(s.view().host, Some(Host::Tor));
}

#[test]
fn c29_connect_without_tor_while_direct_is_done() {
    let mut s = direct();
    let mode = s.c.mode.clone();
    let fx = cmd(&mut s, CMD, true, net_a());
    assert_eq!(fx, vec![reply(CMD, Ok(()))]);
    assert_eq!(s.c.mode, mode);
}

#[test]
fn c30_a_tor_client_restart_while_direct_puts_the_new_client_to_sleep() {
    let mut s = direct();
    s.now = 1;
    assert_eq!(go(&mut s, quiet(1)), vec![Effect::SetDormant(true)]);
    assert!(matches!(s.c.mode, Mode::Direct { restarts: 1, .. }));
    s.now = 2;
    assert!(go(&mut s, quiet(1)).is_empty());
}

#[test]
fn c31_with_tor_off_the_command_is_refused() {
    let mut s = Sim::new(Cfg { tor: false, book: false, ..home() }, blocking());
    assert_eq!(s.c.mode, Mode::Off);
    for without_tor in [true, false] {
        let fx = cmd(&mut s, CMD, without_tor, net_a());
        assert_eq!(fx, vec![reply(CMD, Err(TOR_OFF))]);
        assert_eq!(s.c.mode, Mode::Off);
    }
}

#[test]
fn c32_attached_sends_the_later_rebuilds_to_the_host() {
    let cfg = home();
    let (c, _) = step(&cfg, Connect::default(), start(vec![CHOICE_A.into()], net_a()), 0);
    // Not attached: leaving rebuilds nothing (the attach reads the mode).
    let (gone, fx) = step(&cfg, c.clone(), Event::Network { reading: net_b() }, 2);
    assert_eq!(acts(&fx), leave(None));
    assert_eq!(gone.host.seq, 0);
    // Attached: nothing else changes; later moves rebuild.
    let (attached, fx) = step(&cfg, c.clone(), Event::Attached, 1);
    assert!(fx.is_empty(), "{fx:?}");
    assert!(attached.host.attached);
    assert_eq!(attached.mode, c.mode);
    let (_, fx) = step(&cfg, attached, Event::Network { reading: net_b() }, 2);
    assert_eq!(acts(&fx), leave(Some(1)));
}

#[test]
fn c33_a_failed_rebuild_is_tried_again_in_30_s() {
    let mut s = left();
    s.now = 5;
    let fx = rebuilt(&mut s, 1, Err("no host"));
    assert!(acts(&fx).is_empty(), "no reply waits: {fx:?}");
    assert!(warned(&fx));
    assert_eq!(s.c.host.retry_at, Some(35));
}

#[test]
fn c34_a_rebuild_done() {
    let mut s = left();
    s.now = 5;
    assert!(rebuilt(&mut s, 1, Ok(())).is_empty());
    assert_eq!((s.c.host.retry_at, s.c.host.reply), (None, None));
}

#[test]
fn c34b_a_waiting_command_is_answered_by_the_rebuild_that_replaced_its_own() {
    let mut s = blocked();
    cmd(&mut s, CMD, true, net_a());
    saved(&mut s, Ok(()), net_a());
    assert_eq!(s.c.host.reply, Some((CMD, 1)));
    s.now += 1;
    // "Use Tor here" before the first rebuild answered: rebuild 2.
    cmd(&mut s, CMD + 1, false, net_a());
    assert_eq!(s.c.host.seq, 2);
    let fx = saved(&mut s, Ok(()), net_a());
    assert_eq!(fx, vec![reply(CMD, Ok(()))], "the earlier command, replaced");
    assert_eq!(s.c.host.reply, Some((CMD + 1, 2)));
    assert!(rebuilt(&mut s, 1, Ok(())).is_empty(), "an older rebuild's answer");
    assert_eq!(rebuilt(&mut s, 2, Ok(())), vec![reply(CMD + 1, Ok(()))]);
    assert_eq!(s.c.host.reply, None);
}

#[test]
fn c35_the_retry_rebuilds_the_host_of_the_mode_now() {
    // Tor, after leaving.
    let mut s = left();
    s.now = 5;
    rebuilt(&mut s, 1, Err("no host"));
    s.now = 34;
    let e = s.tick_now();
    assert!(!go(&mut s, e).iter().any(|e| matches!(e, Effect::Rebuild { .. })));
    s.now = 35;
    let e = s.tick_now();
    let fx = go(&mut s, e);
    assert!(fx.contains(&Effect::Rebuild { seq: 2, host: Host::Tor }), "{fx:?}");
    assert_eq!(s.c.host.retry_at, None);

    // Direct, after the holder's command.
    let mut s = blocked();
    cmd(&mut s, CMD, true, net_a());
    saved(&mut s, Ok(()), net_a());
    rebuilt(&mut s, 1, Err("no host"));
    s.now += 30;
    assert_eq!(acts(&go(&mut s, quiet(0))), vec![Effect::Rebuild { seq: 2, host: Host::Direct }]);

    // Relays, played: the first rebuild fails, the second 30 s later.
    let mut s = Sim::new(home(), slow());
    s.net.rebuild_fails = true;
    s.feed(Event::FallbackAsked { within: 180 });
    assert!(s.until(200, |s| matches!(s.c.mode, Mode::Relays { .. })));
    s.net.rebuild_fails = false;
    assert!(s.until(40, |s| s.host == Some(Host::Relays)));
    let at = s.fx.iter().filter(|(_, e)| matches!(e, Effect::Rebuild { .. })).map(|(t, _)| *t).collect::<Vec<_>>();
    assert_eq!(at, vec![180, 210]);
}

#[test]
fn c36_an_answer_to_a_cancelled_or_old_request_changes_nothing() {
    let mut s = blocked();
    let issued = |s: &Sim, f: fn(&Effect) -> Option<u64>| s.fx.iter().find_map(|(_, e)| f(e)).unwrap();
    let netcheck = issued(&s, |e| match e {
        Effect::NetCheck { ticket, .. } => Some(*ticket),
        _ => None,
    });
    let lyrebird = issued(&s, |e| match e {
        Effect::StartLyrebird { ticket } => Some(*ticket),
        _ => None,
    });
    let (_, probe, line, _) = s.probes[0].clone();
    // A wake starts the round again: everything under way is cancelled.
    s.now += 1;
    let fx = go(&mut s, Event::Wake { gap: 600 });
    assert_eq!(acts(&fx).first(), Some(&Effect::CancelAll));
    let before = s.c.clone();
    let stale = [
        Event::NetChecked { ticket: netcheck, result: Ok(()) },
        Event::LyrebirdStarted { ticket: lyrebird, ok: true },
        Event::Probed { ticket: probe, line: line.clone(), result: Ok(100) },
        Event::UseRefused { ticket: lyrebird, words: "bad".into() },
        Event::MoatAnswered { ticket: netcheck, result: Ok(vec![]) },
        Event::TorRestarted { ticket: netcheck, result: Ok(()) },
    ];
    for e in stale {
        let fx = go(&mut s, e.clone());
        assert!(fx.is_empty(), "{e:?}: {fx:?}");
        assert_eq!(s.c, before, "{e:?}");
    }

    // A rebuild's answer older than the last one asked.
    let mut s = left();
    s.now = 3;
    network(&mut s, net_a());
    s.now = 18;
    network(&mut s, net_a());
    assert_eq!(s.c.host.seq, 2);
    let before = s.c.clone();
    assert!(rebuilt(&mut s, 1, Err("no host")).is_empty());
    assert_eq!(s.c, before);

    // The ladder's answers once connecting without Tor.
    let mut s = blocked();
    let (_, probe, line, result) = s.probes[0].clone();
    cmd(&mut s, CMD, true, net_a());
    saved(&mut s, Ok(()), net_a());
    let before = s.c.clone();
    assert!(go(&mut s, Event::Probed { ticket: probe, line, result }).is_empty());
    assert_eq!(s.c, before);
}

#[test]
fn c37_an_answer_never_asked_for_is_illegal() {
    let illegal = |from: &str, event: &str| vec![Effect::Illegal { from: from.into(), event: event.into() }];
    let mut s = blocked();
    let n = s.c.tickets + 1;
    let cases = [
        (Event::NetChecked { ticket: n, result: Ok(()) }, "NetChecked"),
        (Event::NetChecked { ticket: 0, result: Ok(()) }, "NetChecked"),
        (Event::LyrebirdStarted { ticket: n, ok: true }, "LyrebirdStarted"),
        (Event::Probed { ticket: n, line: SNOW.into(), result: Ok(1) }, "Probed"),
        (Event::UseRefused { ticket: n, words: "bad".into() }, "UseRefused"),
        (Event::MoatAnswered { ticket: n, result: Ok(vec![]) }, "MoatAnswered"),
        (Event::TorRestarted { ticket: n, result: Ok(()) }, "TorRestarted"),
        (Event::Saved { ticket: n - 1, result: Ok(()), reading: net_b() }, "Saved"),
        (Event::Rebuilt { seq: 1, result: Ok(()) }, "Rebuilt"),
        (Event::Rebuilt { seq: 0, result: Ok(()) }, "Rebuilt"),
        (start(vec![], net_b()), "Start"),
    ];
    for (e, name) in cases {
        let before = s.c.clone();
        let fx = s.step_raw(e.clone());
        assert_eq!(fx, illegal("Tor", name), "{e:?}");
        assert_eq!(s.c, before, "{e:?}: the state as it was");
    }
    // A probe's ticket with another line.
    let (_, ticket, line, _) = s.probes[0].clone();
    let other = [SNOW, OBFS4_A, OBFS4_B].into_iter().find(|l| *l != line).unwrap();
    let fx = s.step_raw(Event::Probed { ticket, line: other.into(), result: Ok(1) });
    assert_eq!(fx, illegal("Tor", "Probed"));
    // Saving: a write's answer with a ticket never issued.
    cmd(&mut s, CMD, true, net_a());
    let k = saving_ticket(&s);
    let before = s.c.clone();
    let fx = s.step_raw(Event::Saved { ticket: k + 1, result: Ok(()), reading: net_a() });
    assert_eq!(fx, illegal("Saving", "Saved"));
    assert_eq!(s.c, before);
    // Before the start.
    let (c, fx) = step(&home(), Connect::default(), Event::Attached, 0);
    assert_eq!(fx, illegal("Init", "Attached"));
    assert_eq!(c, Connect::default());
}

#[test]
fn c37b_a_restart_answer_with_ticket_0_is_illegal() {
    let mut s = blocked();
    let fx = s.step_raw(Event::TorRestarted { ticket: 0, result: Ok(()) });
    assert_eq!(fx, vec![Effect::Illegal { from: "Tor".into(), event: "TorRestarted".into() }]);
}

#[test]
fn c38_any_other_event_changes_nothing() {
    // Off is terminal; a reading is stored all the same.
    let mut s = Sim::new(Cfg { tor: false, book: false, ..home() }, blocking());
    let events = [
        quiet(1),
        Event::Network { reading: net_b() },
        Event::Wake { gap: 600 },
        Event::TorSuspect,
        Event::FallbackAsked { within: 180 },
    ];
    for e in events {
        let fx = go(&mut s, e.clone());
        assert!(fx.is_empty(), "{e:?}: {fx:?}");
        assert_eq!(s.c.mode, Mode::Off);
    }
    assert_eq!((s.c.reading.clone(), s.c.fallback), (net_b(), None));

    // Direct: nothing for the ladder's events to step.
    let mut s = direct();
    s.now = 1;
    let before = s.c.clone();
    let events = [
        quiet(0),
        Event::Wake { gap: 600 },
        Event::TorSuspect,
        Event::FallbackAsked { within: 180 },
        Event::Network { reading: net_a() },
    ];
    for e in events {
        let fx = go(&mut s, e.clone());
        assert!(fx.is_empty(), "{e:?}: {fx:?}");
    }
    assert_eq!(s.c, before);

    // Ready: a wake starts no round; it is kept (rc.15, `TorS::woke`), not
    // yet usable on a network that was readable.
    let mut s = ready();
    let mut before = s.c.clone();
    assert!(go(&mut s, Event::Wake { gap: 600 }).is_empty());
    let woke = match &mut s.c.mode {
        Mode::Tor(t) => t.woke.take(),
        _ => None,
    };
    assert_eq!(woke, Some(crate::sm::ladder::Woke { at: s.now, usable: None, unread: false }));
    if let Mode::Tor(t) = &mut before.mode {
        t.woke = None;
    }
    assert_eq!(s.c, before);
}
