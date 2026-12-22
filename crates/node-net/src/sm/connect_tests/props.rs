//! Properties over random runs: a played network that changes at random
//! (networks, ways that work or not, losses, commands, wakes, Tor client
//! restarts, failed writes and rebuilds), and after every step the
//! promises of "Connect without Tor on this network" (D163, B119) and the
//! status's rules. A fixed seed per run, so a failure names its run.

use node_api::status::TorState;

use super::sim::*;
use crate::sm::connect::{Cfg, Connect, Effect, Event, Mode, NetFail};
use crate::sm::ladder::Phase;
use crate::sm::view::{view, LADDER_WARNING};

/// xorshift64*: enough randomness for a test, no new crate.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// True one time in `n`.
    fn one_in(&mut self, n: u64) -> bool {
        self.next().is_multiple_of(n)
    }
    fn pick<T: Clone>(&mut self, xs: &[T]) -> T {
        xs[(self.next() % xs.len() as u64) as usize].clone()
    }
}

fn boots(r: &mut Rng) -> Option<Boots> {
    r.pick(&[None, Some(Boots::StallsAt(0)), Some(Boots::StallsAt(40)), Some(Boots::In(20)), Some(Boots::In(130))])
}

fn answers(r: &mut Rng) -> Answers {
    r.pick(&[Answers::After(2), Answers::After(30), Answers::Never, Answers::Fails("REFUSED", "refused")])
}

fn cfgs() -> Vec<Cfg> {
    let mut moat = home();
    if let Some(l) = moat.ladder.as_mut() {
        l.moat = true;
    }
    let mut always = home();
    if let Some(l) = always.ladder.as_mut() {
        l.always_bridge = true;
    }
    let no_book = Cfg { book: false, ..home() };
    vec![home(), plain(), rack(), moat, always, no_book]
}

/// The checks after one step.
fn check(cfg: &Cfg, s: &StepRec, run: u64) {
    let at = format!("run {run}, second {}, event {:?}", s.now, crate::sm::connect::event_name(&s.event));
    let set_direct_on = s.fx.contains(&Effect::SetDirect(true));
    // C-I1, C-I16: connections go direct only in Direct{n}, n in the book,
    // the latest reading n.
    if s.direct {
        let net = match &s.after.mode {
            Mode::Direct { net, .. } => net.clone(),
            Mode::Saving { back, .. } => match &**back {
                Mode::Direct { net, .. } => net.clone(),
                m => panic!("{at}: direct while saving from {m:?}"),
            },
            m => panic!("{at}: direct in {}", crate::sm::connect::mode_name(m)),
        };
        assert_eq!(s.after.reading.choice.as_ref(), Some(&net), "{at}: direct on a network not read now");
        assert!(s.after.book.contains(&net) && s.book.contains(&net), "{at}: direct on a network not in the book");
        assert!(cfg.book, "{at}: direct where the choice does not apply");
    }
    // C-I3: never by itself. The switch goes on only from a write the
    // holder asked for, or a chosen network read twice 15 s apart.
    if set_direct_on {
        match (&s.before.mode, &s.event) {
            (Mode::Saving { add: true, .. }, Event::Saved { result: Ok(()), .. }) => {}
            (Mode::Tor(t), Event::Network { reading }) | (Mode::Relays { tor: t, .. }, Event::Network { reading }) => {
                assert!(t.chosen_reads >= 1, "{at}: direct on the first reading");
                assert!(reading.choice.as_ref().is_some_and(|n| s.before.book.contains(n)), "{at}");
            }
            (m, e) => panic!("{at}: SetDirect(true) from {} on {:?}", crate::sm::connect::mode_name(m), e),
        }
    }
    // The book shrinks only by the holder's "use Tor here".
    if s.after.book.len() < s.before.book.len() || !s.before.book.is_subset(&s.after.book) {
        assert!(matches!(s.event, Event::Choose { without_tor: false, .. }), "{at}: the book shrank by itself");
    }
    // C-I2: the book grows only by the holder's write.
    for n in s.after.book.difference(&s.before.book) {
        assert!(
            matches!((&s.before.mode, &s.event), (Mode::Saving { add: true, net, .. }, Event::Saved { result: Ok(()), .. }) if net == n),
            "{at}: the book grew by itself"
        );
    }
    // The order: the switch off before any rebuild in one step.
    let off = s.fx.iter().position(|f| *f == Effect::SetDirect(false));
    let rebuild = s.fx.iter().position(|f| matches!(f, Effect::Rebuild { .. }));
    if let (Some(o), Some(r)) = (off, rebuild) {
        assert!(o < r, "{at}: rebuilt before the switch went off");
    }
    // C-I7: "Connect without Tor" is accepted exactly as the view says.
    if let Event::Choose { without_tor: true, ticket, reading } = &s.event {
        let saved = s.fx.iter().any(|f| matches!(f, Effect::SaveChoice { add: true, .. }));
        if let Mode::Tor(_) | Mode::Relays { .. } = &s.before.mode {
            let v = view(cfg, &s.before, s.now);
            let known = reading.choice.is_some();
            assert_eq!(
                saved,
                v.accepts && known,
                "{at}: accepted {saved}, the view said {} (known {known})",
                v.accepts
            );
            if !saved {
                assert!(
                    s.fx.iter().any(|f| matches!(f, Effect::Reply { ticket: t, result: Err(_) } if t == ticket)),
                    "{at}"
                );
            }
        }
    }
    // The view.
    let vb = view(cfg, &s.before, s.now);
    let va = view(cfg, &s.after, s.now);
    // C-I11: Tor's warnings only while BLOCKED.
    if !va.warnings.is_empty() {
        assert_eq!(va.state, TorState::Blocked, "{at}: a warning while {:?}", va.state);
    }
    // The page's offer: BLOCKED, and not during a loss.
    if va.offer {
        assert!(va.state == TorState::Blocked && va.lost_since_unix.is_none(), "{at}");
    }
    // READY never with the internet check's word; `via` only when READY.
    if va.state == TorState::Ready {
        assert!(va.network_state.is_none() && va.reason.is_none(), "{at}");
    }
    assert_eq!(
        va.via.is_some(),
        va.state == TorState::Ready && cfg.shows && !matches!(s.after.mode, Mode::Relays { .. }),
        "{at}"
    );
    // C-I6: once BLOCKED on a network, BLOCKED until a connection or
    // another network (or the holder leaves Tor, or sets a proxy: a new way
    // out, tried fresh).
    if let (Mode::Tor(tb), Mode::Tor(ta)) = (&s.before.mode, &s.after.mode) {
        let proxy_set = matches!(s.event, Event::ProxyUsed { result: Ok(()), .. });
        if vb.state == TorState::Blocked
            && tb.net == ta.net
            && !proxy_set
            && !matches!(ta.round.phase, Phase::Ready { .. })
        {
            assert_eq!(va.state, TorState::Blocked, "{at}: BLOCKED went to {:?} on the same network", va.state);
        }
        // C-I10, C-I12: ways.json is written only at a connection or a
        // sighting; a mark only where blocks are marked, from two sightings
        // 30 minutes apart.
        for f in &s.fx {
            if let Effect::Remember { record, .. } = f {
                // At the connection, or once Arti reached 100% after it
                // connected below; always at 100%.
                let connected = (matches!(ta.round.phase, Phase::Ready { .. })
                    && !matches!(tb.round.phase, Phase::Ready { .. }))
                    || (tb.unrecorded.is_some() && ta.unrecorded.is_none());
                if connected {
                    assert_eq!(ta.arti.pct, 100, "{at}: recorded below 100%");
                }
                let sighting = matches!(s.event, Event::NetChecked { .. }) && tb.round.sighting;
                assert!(connected || sighting, "{at}: ways.json written without a connection or a sighting");
                if sighting {
                    let marks = cfg.ladder.as_ref().is_some_and(|l| l.marks_blocks);
                    assert!(marks, "{at}: a sighting where blocks are not marked");
                    assert!(tb.round.counts, "{at}: a sighting from a round that does not count");
                }
                if record.relays_blocked && !tb.remembered.as_ref().is_some_and(|r| r.relays_blocked) {
                    let b = &record.block_seen;
                    assert!(b.len() == 2 && b[1] >= b[0] + 1800, "{at}: marked on {b:?}");
                }
            }
        }
    }
    // C-I13 replaced: during a loss the command is accepted, but the page
    // does not offer it.
    if va.lost_since_unix.is_some() {
        assert!(!va.offer, "{at}");
    }
    // Every warning is one of the known texts.
    for w in &va.warnings {
        assert!(*w == LADDER_WARNING || w.starts_with("Tor c"), "{at}: {w}");
    }
    // rc.13: through a proxy, no Snowflake row and no internet check
    // outside it; a proxy only by the holder's command.
    if s.after.proxy.is_some() {
        if let Some(t) = crate::sm::connect::tor_ref(&s.after.mode) {
            assert!(!t.round.rows.iter().any(|r| r.way == "snowflake"), "{at}: Snowflake through a proxy");
        }
        if s.before.proxy.is_some() {
            assert!(!s.fx.iter().any(|f| matches!(f, Effect::NetCheck { .. })), "{at}: a check outside the proxy");
        }
    }
    if s.after.proxy != s.before.proxy {
        assert!(matches!(s.event, Event::ProxyUsed { result: Ok(()), .. }), "{at}: a proxy not asked for");
    }
}

/// One random run.
fn run(seed: u64, secs: u64) {
    let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let cfgs = cfgs();
    let cfg = cfgs[(r.next() % cfgs.len() as u64) as usize].clone();
    let mut net = Net { relays: boots(&mut r), ..Net::default() };
    for l in [OBFS4_A, OBFS4_B, SNOW] {
        let (a, b) = (answers(&mut r), boots(&mut r).unwrap_or(Boots::StallsAt(0)));
        net.lines.insert(l.into(), (a, b));
    }
    net.moat = Some(Ok(vec![WT.into()]));
    net.lines.insert(WT.into(), (Answers::After(3), Boots::In(30)));
    net.reading = r.pick(&[net_a(), net_b(), unknown()]);
    net.delay = r.pick(&[0, 0, 1, 3]);
    net.ready_at = r.pick(&[100, 100, 90]);
    net.stale = r.pick(&[0, 0, 20]);
    let book: Vec<String> = match r.next() % 4 {
        0 => vec![CHOICE_A.into()],
        1 => vec![CHOICE_B.into()],
        _ => vec![],
    };
    let mut s = Sim::with_book(cfg.clone(), net, book);
    s.record = true;
    if r.one_in(3) {
        s.feed(Event::FallbackAsked { within: 180 });
    }
    // Commands sent and not answered yet: (ticket, without Tor, network, when).
    let mut pending: Vec<(u64, bool, Option<String>, u64)> = Vec::new();
    for _ in 0..secs {
        if r.one_in(150) {
            s.net.reading = r.pick(&[net_a(), net_b(), unknown()]);
        }
        if r.one_in(250) {
            s.net.relays = boots(&mut r);
        }
        if r.one_in(300) {
            let l = r.pick(&[OBFS4_A, OBFS4_B, SNOW]);
            let a = answers(&mut r);
            let b = boots(&mut r).unwrap_or(Boots::StallsAt(0));
            s.net.lines.insert(l.into(), (a, b));
        }
        if r.one_in(300) {
            s.net.down = !s.net.down;
        }
        if r.one_in(400) {
            s.net.carries_not = !s.net.carries_not;
        }
        if r.one_in(600) {
            s.net.alive = !s.net.alive;
        }
        if r.one_in(400) {
            s.net.checks =
                (0..r.next() % 6).map(|_| r.pick(&[Err(NetFail::Offline), Err(NetFail::Portal), Ok(())])).collect();
            s.checks = 0;
        }
        if r.one_in(500) {
            s.net.save_fails = !s.net.save_fails;
        }
        if r.one_in(500) {
            s.net.rebuild_fails = !s.net.rebuild_fails;
        }
        if r.one_in(700) {
            s.restarts += 1;
        }
        if r.one_in(900) {
            s.feed(Event::Wake { gap: 600 });
        }
        if r.one_in(800) {
            s.feed(Event::TorSuspect);
        }
        if r.one_in(400) {
            s.net.proxy_relays = boots(&mut r);
            s.net.proxy_fails = r.one_in(5);
            s.net.proxy_answers = !r.one_in(3);
            let proxy = r.pick(&[None, Some("http://127.0.0.1:7890"), Some("socks5://127.0.0.1:7891")]);
            s.set_proxy(proxy);
            pending.push((1_000_000 + s.commands, false, None, s.now));
        }
        if r.one_in(200) {
            let without = !r.one_in(3);
            let net = s.net.reading.choice.clone();
            s.choose(without);
            pending.push((1_000_000 + s.commands, without, net, s.now));
        }
        s.second();
        for rec in std::mem::take(&mut s.trail) {
            check(&cfg, &rec, seed);
        }
        if s.now.is_multiple_of(500) {
            restart(&cfg, &s, seed);
        }
        // Restart: a reply Ok to "connect without Tor" means the book on
        // disk holds that network, so a start after it finds the choice.
        pending.retain(|(ticket, without, net, at)| match s.replies.get(ticket) {
            Some(Ok(())) if *without => {
                if let Some(n) = net {
                    assert!(s.book.contains(n), "run {seed}: replied Ok before the book held the network");
                }
                false
            }
            Some(_) => false,
            None => {
                // Every command is answered, within the rebuild it waits
                // for (the sim's slowest answers come in seconds).
                assert!(s.now - at <= 120, "run {seed}: command {ticket} of second {at} unanswered at {}", s.now);
                true
            }
        });
    }
    restart(&cfg, &s, seed);
}

/// A restart now, from what the run wrote: direct exactly on a chosen
/// network (the book), and no plain-Tor try on a network ways.json marks
/// within its week (C-I9).
fn restart(cfg: &Cfg, s: &Sim, seed: u64) {
    // The proxy as config.toml keeps it.
    let cfg = &Cfg { proxy: s.c.proxy.clone(), ..cfg.clone() };
    let mut net = s.net.clone();
    net.delay = 0;
    let again = Sim::with_memory(cfg.clone(), net.clone(), s.memory.clone());
    let fresh = Sim::with_book(cfg.clone(), net, s.book.clone());
    let chosen = cfg.tor && cfg.book && s.net.reading.choice.as_ref().is_some_and(|n| s.book.contains(n));
    let at = s.now;
    assert_eq!(
        matches!(fresh.c.mode, Mode::Direct { .. }),
        chosen,
        "run {seed} at {at}: a restart lost or invented a choice"
    );
    let marked =
        s.reading().ladder.as_ref().and_then(|k| s.memory.get(k)).is_some_and(|r| r.skip_relays_at(WALL0 + at));
    let marks =
        cfg.ladder.as_ref().is_some_and(|l| l.marks_blocks) && !cfg.ladder.as_ref().is_some_and(|l| l.always_bridge);
    if marked && marks {
        assert!(!again.ways().iter().any(|(w, _)| w == "relays"), "run {seed} at {at}: plain Tor on a marked network");
    }
    let _ = Connect::default();
}

#[test]
fn random_runs_keep_the_promises() {
    for seed in 1..=160 {
        run(seed, 2500);
    }
}

/// The 5 November hiccup at a start, many times: a start during a short
/// Tor hiccup never marks the network, whatever the timing.
#[test]
fn a_hiccup_at_a_start_never_marks_the_network() {
    for delay in [30u64, 60, 74, 75, 76, 90, 120, 200] {
        let mut net =
            Net { relays: Some(Boots::StallsAt(60)), blockage: crate::sm::connect::Stuck::Other, ..Net::default() };
        net.lines.insert(SNOW.into(), (Answers::After(2), Boots::In(20)));
        let mut s = Sim::new(home(), net);
        s.run(delay);
        s.net.relays = Some(Boots::In(10));
        s.run(600);
        let rec = s.memory.get(LADDER_A).cloned().unwrap_or_default();
        assert!(!rec.relays_blocked && rec.block_seen.is_empty(), "delay {delay}: {rec:?}");
    }
}
