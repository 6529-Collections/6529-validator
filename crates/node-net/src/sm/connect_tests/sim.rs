//! A played network for the connect machine, second by second: Tor's
//! relays and each bridge line do what the test says, as the async
//! ladder's tests' fake `Door` did (`bridges/ladder/tests.rs`), and every
//! effect is answered the way the shell will answer it.

use std::collections::BTreeMap;

use crate::bridges::memory::Remembered;
use crate::sm::connect::{
    step, Arti, Blockage, Cfg, Connect, Effect, Event, Host, LadderCfg, LadderTimers, Line, Mode, NetFail, Reading,
    Stuck,
};
use crate::sm::ladder::{Phase, RowState, TorS};
use crate::sm::view::{view, View};

/// How a way behaves once Tor is given it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boots {
    /// Reaches 100% after this many seconds, steadily.
    In(u64),
    /// Moves to this percentage at once, then never further.
    StallsAt(u8),
}

/// A probe's answer: after this many seconds, or a failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answers {
    /// Answers after this many seconds (a timeout when longer than allowed).
    After(u64),
    /// Never answers: a timeout.
    Never,
    /// Fails at once with this reason and these words.
    Fails(&'static str, &'static str),
}

/// The played network.
#[derive(Clone, Debug)]
pub struct Net {
    /// Tor's relays.
    pub relays: Option<Boots>,
    /// Each line: its probe and how Tor does on it.
    pub lines: BTreeMap<String, (Answers, Boots)>,
    /// The internet check's answers, in turn; then online.
    pub checks: Vec<Result<(), NetFail>>,
    /// The bridge program does not start.
    pub no_lyrebird: bool,
    /// The bridge service's answer; `None`: "timed out".
    pub moat: Option<Result<Vec<String>, String>>,
    /// What Arti says holds it up below 100%.
    pub blockage: Stuck,
    /// Arti stops carrying traffic, whatever it reached (a loss).
    pub down: bool,
    /// The network the computer is on.
    pub reading: Reading,
    /// The bridge program runs.
    pub alive: bool,
    /// The book's writes fail.
    pub save_fails: bool,
    /// The host's rebuilds fail.
    pub rebuild_fails: bool,
    /// The book's writes and the host's rebuilds answer this many seconds
    /// later (0: at once).
    pub delay: u64,
    /// Arti carries traffic from this percentage (100: only at 100%).
    pub ready_at: u8,
    /// Arti stays ready this long after it is given another way, when it
    /// was ready (the last way's circuits).
    pub stale: u64,
    /// Arti says ready and nothing goes through Tor: the shell's stale
    /// reading (rc.15's carry check), whatever way Tor is on.
    pub carries_not: bool,
    /// Tor's relays through the holder's proxy (`None`: as without it).
    pub proxy_relays: Option<Boots>,
    /// Tor refuses the proxy.
    pub proxy_fails: bool,
    /// The proxy answers its check.
    pub proxy_answers: bool,
}

impl Default for Net {
    fn default() -> Self {
        Net {
            relays: None,
            lines: BTreeMap::new(),
            checks: vec![],
            no_lyrebird: false,
            moat: None,
            blockage: Stuck::Offline,
            down: false,
            reading: Reading { ladder: Some(LADDER_A.into()), choice: Some(CHOICE_A.into()), remembered: None },
            alive: true,
            save_fails: false,
            rebuild_fails: false,
            delay: 0,
            ready_at: 100,
            stale: 0,
            carries_not: false,
            proxy_relays: None,
            proxy_fails: false,
            proxy_answers: true,
        }
    }
}

/// Network A's keys, and B's.
pub const LADDER_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The book's key of network A.
pub const CHOICE_A: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
/// The ladder's key of network B.
pub const LADDER_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
/// The book's key of network B.
pub const CHOICE_B: &str = "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

/// Lines on documentation addresses (RFC 5737).
pub const OBFS4_A: &str = "obfs4 192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=a iat-mode=0";
/// A second obfs4 line.
pub const OBFS4_B: &str = "obfs4 192.0.2.11:443 1123456789ABCDEF0123456789ABCDEF01234567 cert=b iat-mode=0";
/// A Snowflake line.
pub const SNOW: &str = "snowflake 192.0.2.3:80 2123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/";
/// A WebTunnel line.
pub const WT: &str =
    "webtunnel 192.0.2.4:443 3123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/abcdefghijklmnop ver=0.0.3";

/// Network A, B or an unknown one.
pub fn net_a() -> Reading {
    Reading { ladder: Some(LADDER_A.into()), choice: Some(CHOICE_A.into()), remembered: None }
}
/// Network B.
pub fn net_b() -> Reading {
    Reading { ladder: Some(LADDER_B.into()), choice: Some(CHOICE_B.into()), remembered: None }
}
/// No network known.
pub fn unknown() -> Reading {
    Reading::default()
}

/// The release's ladder over the test lines: WebTunnel (no line), then
/// Snowflake and obfs4 at once.
pub fn ladder(always_bridge: bool) -> LadderCfg {
    let mut lines = BTreeMap::new();
    lines.insert("webtunnel".to_string(), vec![]);
    lines.insert("obfs4".to_string(), vec![OBFS4_A.to_string(), OBFS4_B.to_string()]);
    lines.insert("snowflake".to_string(), vec![SNOW.to_string()]);
    LadderCfg {
        steps: vec![vec!["webtunnel".into()], vec!["snowflake".into(), "obfs4".into()]],
        lines,
        always_bridge,
        moat: false,
        stall_secs: BTreeMap::new(),
        marks_blocks: true,
        timers: LadderTimers::default(),
    }
}

/// A home node with the ladder.
pub fn home() -> Cfg {
    Cfg { ladder: Some(ladder(false)), ..Cfg::default() }
}

/// A home node with its own bridges (no ladder).
pub fn plain() -> Cfg {
    Cfg::default()
}

/// A probe under way: when it answers, its ticket, its line, its answer.
pub type Probe = (u64, u64, Line, Result<u64, (String, String)>);

/// The played run.
pub struct Sim {
    /// The configuration.
    pub cfg: Cfg,
    /// The machine.
    pub c: Connect,
    /// Seconds now.
    pub now: u64,
    /// The network.
    pub net: Net,
    /// What Arti was given: `None`, Tor's relays.
    pub using: Option<Line>,
    /// When it was kicked since.
    pub kicked: Option<u64>,
    /// Probes under way: (due, ticket, line, answer).
    pub probes: Vec<Probe>,
    /// The internet check under way.
    pub check: Option<(u64, Result<(), NetFail>)>,
    /// The bridge service's question under way.
    pub asking: Option<(u64, u64)>,
    /// Answers due at once, fed after the effects.
    pub queue: Vec<Event>,
    /// Lines probed, in order.
    pub probed: Vec<Line>,
    /// Internet checks made.
    pub checks: usize,
    /// Questions to the bridge service.
    pub moats: usize,
    /// `ways.json`.
    pub memory: BTreeMap<String, Remembered>,
    /// The book on disk.
    pub book: Vec<String>,
    /// The switch.
    pub direct: bool,
    /// The client sleeps.
    pub dormant: bool,
    /// The host the network runs.
    pub host: Option<Host>,
    /// Every effect, with its time.
    pub fx: Vec<(u64, Effect)>,
    /// Replies, by ticket.
    pub replies: BTreeMap<u64, Result<(), String>>,
    /// Commands sent.
    pub commands: u64,
    /// `Tor::restarts()`.
    pub restarts: u64,
    /// The status after each second.
    pub views: Vec<(u64, View)>,
    /// Network readings every this many seconds.
    pub every: u64,
    /// Keep every step in `trail` (the properties read it).
    pub record: bool,
    /// Answers due later.
    pub later: Vec<(u64, Later)>,
    /// Arti stays ready until then (the last way's circuits).
    pub stale_until: u64,
    /// The steps kept.
    pub trail: Vec<StepRec>,
    /// The proxy Tor goes through.
    pub proxy: Option<String>,
}

/// An answer due later.
#[derive(Clone, Debug)]
pub enum Later {
    /// The book's write.
    Saved(u64, Result<(), String>),
    /// The host's rebuild.
    Rebuilt(u64, Host),
}

/// One step as the properties check it.
#[derive(Clone, Debug)]
pub struct StepRec {
    /// When.
    pub now: u64,
    /// The state before.
    pub before: Connect,
    /// The event.
    pub event: Event,
    /// The state after.
    pub after: Connect,
    /// The effects.
    pub fx: Vec<Effect>,
    /// The switch after the effects.
    pub direct: bool,
    /// The book on disk after the effects.
    pub book: Vec<String>,
}

impl Sim {
    /// A run of `cfg` on `net`, started at second 0, its network attached.
    pub fn new(cfg: Cfg, net: Net) -> Self {
        Self::with_book(cfg, net, vec![])
    }

    /// The same, with the book holding `book`.
    pub fn with_book(cfg: Cfg, mut net: Net, book: Vec<String>) -> Self {
        let cfg_proxy = cfg.proxy.clone();
        let mut memory = BTreeMap::new();
        if let (Some(k), Some(r)) = (net.reading.ladder.clone(), net.reading.remembered.clone()) {
            memory.insert(k, r);
        }
        net.reading.remembered = None;
        let mut s = Sim {
            cfg,
            c: Connect::default(),
            now: 0,
            net,
            using: None,
            kicked: None,
            probes: vec![],
            check: None,
            asking: None,
            queue: vec![],
            probed: vec![],
            checks: 0,
            moats: 0,
            memory,
            book: book.clone(),
            direct: false,
            dormant: false,
            host: None,
            fx: vec![],
            replies: BTreeMap::new(),
            commands: 0,
            restarts: 0,
            views: vec![],
            every: 15,
            record: false,
            trail: vec![],
            later: vec![],
            stale_until: 0,
            proxy: cfg_proxy,
        };
        let reading = s.reading();
        s.feed(Event::Start { wall: 1_800_000_000, unix: 1_800_000_000, book, reading });
        s.host = crate::sm::connect::host_of(&s.c.mode);
        s.feed(Event::Attached);
        s
    }

    /// The network now, with `ways.json`'s record. Through a proxy, the
    /// ladder's key names it (the shell's `TorDoor::network`).
    pub fn reading(&self) -> Reading {
        let mut r = self.net.reading.clone();
        if let (Some(k), Some(p)) = (&r.ladder, &self.proxy) {
            r.ladder = Some(proxied(k, p));
        }
        r.remembered = r.ladder.as_ref().and_then(|k| self.memory.get(k).cloned());
        r
    }

    /// Feeds `e`, performs the effects, then the answers due at once.
    pub fn feed(&mut self, e: Event) {
        let mut next = vec![e];
        while !next.is_empty() {
            let e = next.remove(0);
            let before = self.record.then(|| self.c.clone());
            let (c, fx) = step(&self.cfg, std::mem::take(&mut self.c), e.clone(), self.now);
            self.c = c;
            for f in &fx {
                self.perform(f);
                self.fx.push((self.now, f.clone()));
            }
            if let Some(before) = before {
                self.trail.push(StepRec {
                    now: self.now,
                    before,
                    event: e,
                    after: self.c.clone(),
                    fx,
                    direct: self.direct,
                    book: self.book.clone(),
                });
            }
            next.append(&mut self.queue);
        }
    }

    fn perform(&mut self, f: &Effect) {
        match f {
            Effect::UseRelays => {
                self.stale_until = if self.arti().ready { self.now + self.net.stale } else { 0 };
                self.using = None;
                self.kicked = None;
            }
            Effect::UseBridge { line, .. } => {
                self.stale_until = if self.arti().ready { self.now + self.net.stale } else { 0 };
                self.using = Some(line.clone());
                self.kicked = None;
            }
            Effect::Kick => {
                self.kicked.get_or_insert(self.now);
            }
            Effect::SetDormant(b) => self.dormant = *b,
            Effect::StartLyrebird { ticket } => {
                self.queue.push(Event::LyrebirdStarted { ticket: *ticket, ok: !self.net.no_lyrebird });
            }
            Effect::Probe { ticket, line, within } => {
                self.probed.push(line.clone());
                let a = self.net.lines.get(line).map_or(Answers::Never, |x| x.0.clone());
                let (due, r) = match a {
                    Answers::After(d) if d <= *within => (self.now + d, Ok(d * 1000)),
                    Answers::Fails(r, w) => (self.now, Err((r.to_string(), w.to_string()))),
                    _ => (self.now + within, Err(("TIMEOUT".into(), "timed out".into()))),
                };
                if due == self.now {
                    self.queue.push(Event::Probed { ticket: *ticket, line: line.clone(), result: r });
                } else {
                    self.probes.push((due, *ticket, line.clone(), r));
                }
            }
            Effect::NetCheck { ticket, .. } => {
                let r = self.net.checks.get(self.checks).copied().unwrap_or(Ok(()));
                self.checks += 1;
                self.queue.push(Event::NetChecked { ticket: *ticket, result: r });
            }
            Effect::AskMoat { ticket } => {
                self.moats += 1;
                self.asking = Some((self.now + 20, *ticket));
            }
            Effect::CancelAll => {
                self.probes.clear();
                self.check = None;
                self.asking = None;
            }
            Effect::UseProxy { ticket, proxy } => {
                let result = if self.net.proxy_fails {
                    Err("Tor refused the proxy".to_string())
                } else {
                    // A new client: not kicked yet, nothing carried.
                    self.proxy = proxy.clone();
                    self.restarts += 1;
                    self.kicked = None;
                    self.stale_until = 0;
                    Ok(())
                };
                let reading = self.reading();
                self.queue.push(Event::ProxyUsed { ticket: *ticket, result, reading });
            }
            Effect::RestartTor { ticket, .. } => {
                self.restarts += 1;
                self.queue.push(Event::TorRestarted { ticket: *ticket, result: Ok(()) });
            }
            Effect::Remember { key, record } => {
                self.memory.insert(key.clone(), record.clone());
            }
            Effect::SaveChoice { ticket, net, add } => {
                let result = if self.net.save_fails {
                    Err("the choice could not be saved".to_string())
                } else {
                    if *add {
                        if !self.book.contains(net) {
                            self.book.push(net.clone());
                        }
                    } else {
                        self.book.retain(|n| n != net);
                    }
                    Ok(())
                };
                if self.net.delay > 0 {
                    self.later.push((self.now + self.net.delay, Later::Saved(*ticket, result)));
                } else {
                    let reading = self.reading();
                    self.queue.push(Event::Saved { ticket: *ticket, result, reading });
                }
            }
            Effect::SetDirect(b) => self.direct = *b,
            Effect::Rebuild { seq, host } => {
                if self.net.delay > 0 {
                    self.later.push((self.now + self.net.delay, Later::Rebuilt(*seq, *host)));
                } else {
                    let e = self.rebuilt(*seq, *host);
                    self.queue.push(e);
                }
            }
            Effect::Reply { ticket, result } => {
                // Every command is answered once.
                assert!(
                    self.replies.insert(*ticket, result.clone()).is_none(),
                    "a second reply to command {ticket} at {}",
                    self.now
                );
            }
            Effect::Log(_) => {}
            Effect::Illegal { from, event } => panic!("illegal move at {}: {from} + {event}", self.now),
        }
    }

    /// A rebuild's answer, the host updated when it worked.
    fn rebuilt(&mut self, seq: u64, host: Host) -> Event {
        let result = if self.net.rebuild_fails { Err("no host".to_string()) } else { Ok(()) };
        if result.is_ok() {
            self.host = Some(host);
        }
        Event::Rebuilt { seq, result }
    }

    /// Arti now.
    pub fn arti(&self) -> Arti {
        let boots = match &self.using {
            None if self.proxy.is_some() => self.net.proxy_relays.or(self.net.relays),
            None => self.net.relays,
            Some(l) => self.net.lines.get(l).map(|x| x.1),
        };
        // Arti's percentage is one for every way: the last way's circuits
        // keep it at 100 while they last.
        let pct = match (self.kicked, boots) {
            _ if self.now < self.stale_until => 100,
            (Some(k), Some(Boots::In(secs))) => ((self.now - k) * 100 / secs.max(1)).min(100) as u8,
            (Some(_), Some(Boots::StallsAt(p))) => p,
            _ => 0,
        };
        let ready = (pct >= self.net.ready_at.min(100) || self.now < self.stale_until) && !self.net.down;
        if ready && self.net.carries_not {
            return Arti {
                pct: 0,
                ready: false,
                blockage: Some(Blockage {
                    kind: Stuck::Offline,
                    words: "Tor says it is connected, but nothing has gone through it for 5 minutes".into(),
                }),
                progress: "Tor says it is connected, but nothing has gone through it for 5 minutes".into(),
                stale: true,
            };
        }
        Arti {
            pct,
            ready,
            blockage: (!ready)
                .then(|| Blockage { kind: self.net.blockage, words: "Unable to connect: connection reset".into() }),
            progress: format!("{pct}%: test"),
            stale: false,
        }
    }

    /// One second.
    pub fn second(&mut self) {
        self.now += 1;
        let now = self.now;
        // Writes and rebuilds that answer late.
        let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.later).into_iter().partition(|(t, _)| *t <= now);
        self.later = keep;
        for (_, l) in due {
            let e = match l {
                Later::Saved(ticket, result) => Event::Saved { ticket, result, reading: self.reading() },
                Later::Rebuilt(seq, host) => self.rebuilt(seq, host),
            };
            self.feed(e);
        }
        let mut due: Vec<_> = self.probes.iter().filter(|p| p.0 <= now).cloned().collect();
        due.sort_by_key(|p| (p.0, p.1));
        self.probes.retain(|p| p.0 > now);
        for (_, ticket, line, result) in due {
            self.feed(Event::Probed { ticket, line, result });
        }
        if let Some((at, ticket)) = self.asking {
            if at <= now {
                self.asking = None;
                let result = self.net.moat.clone().unwrap_or_else(|| Err("timed out".into()));
                self.feed(Event::MoatAnswered { ticket, result });
            }
        }
        let arti = self.arti();
        let alive = self.net.alive;
        let restarts = self.restarts;
        self.feed(Event::Tick { arti, transport_alive: alive, restarts });
        let every = if matches!(self.c.mode, Mode::Direct { .. }) { 2 } else { self.every };
        if now.is_multiple_of(every) {
            let reading = self.reading();
            self.feed(Event::Network { reading });
            // The shell checks the proxy while Tor is not ready.
            if let (Some(proxy), false) = (self.proxy.clone(), self.ready()) {
                let answers = self.net.proxy_answers;
                self.feed(Event::ProxyChecked { proxy, answers });
            }
        }
        self.views.push((now, view(&self.cfg, &self.c, now)));
    }

    /// Runs until `done` holds, or `max` seconds pass; true when it held.
    pub fn until(&mut self, max: u64, done: impl Fn(&Sim) -> bool) -> bool {
        let end = self.now + max;
        while self.now < end {
            if done(self) {
                return true;
            }
            self.second();
        }
        done(self)
    }

    /// Runs `secs` seconds.
    pub fn run(&mut self, secs: u64) {
        for _ in 0..secs {
            self.second();
        }
    }

    /// The holder's command; its reply, if one came at once or within
    /// `wait` seconds.
    pub fn choose(&mut self, without_tor: bool) -> Option<Result<(), String>> {
        self.commands += 1;
        let ticket = 1_000_000 + self.commands;
        let reading = self.reading();
        self.feed(Event::Choose { ticket, without_tor, reading });
        self.replies.get(&ticket).cloned()
    }

    /// The holder's proxy for Tor; its reply, if one came at once.
    pub fn set_proxy(&mut self, proxy: Option<&str>) -> Option<Result<(), String>> {
        self.commands += 1;
        let ticket = 1_000_000 + self.commands;
        self.feed(Event::SetProxy { ticket, proxy: proxy.map(str::to_string) });
        self.replies.get(&ticket).cloned()
    }

    /// The status now.
    pub fn view(&self) -> View {
        view(&self.cfg, &self.c, self.now)
    }

    /// Tor's state, when using Tor.
    pub fn tor(&self) -> Option<&TorS> {
        crate::sm::connect::tor_ref(&self.c.mode)
    }

    /// The round's rows: (way, state).
    pub fn ways(&self) -> Vec<(String, RowState)> {
        self.tor().map_or_else(Vec::new, |t| t.round.rows.iter().map(|r| (r.way.clone(), r.state)).collect())
    }

    /// Connected.
    pub fn ready(&self) -> bool {
        self.tor().is_some_and(|t| matches!(t.round.phase, Phase::Ready { .. }))
    }

    /// The way it connected by.
    pub fn via(&self) -> Option<String> {
        self.view().via
    }

    /// When the effect `f` first came, at or after `from`.
    pub fn first(&self, from: u64, f: impl Fn(&Effect) -> bool) -> Option<u64> {
        self.fx.iter().find(|(t, e)| *t >= from && f(e)).map(|(t, _)| *t)
    }
}

/// `ways.json`'s key of network `k` through proxy `p`, as the sim plays it.
pub fn proxied(k: &str, p: &str) -> String {
    format!("{k}+{p}")
}

/// Sim's wall clock at its start (`Event::Start.wall`), for records put in
/// `ways.json` before a run.
pub const WALL0: u64 = 1_800_000_000;

/// A rack: the ladder, and no network is ever marked (B141).
pub fn rack() -> Cfg {
    let mut c = home();
    if let Some(l) = c.ladder.as_mut() {
        l.marks_blocks = false;
    }
    c
}

impl Sim {
    /// The node started again on `net`, with `memory` as `ways.json`
    /// (what an earlier run wrote).
    pub fn with_memory(cfg: Cfg, mut net: Net, memory: BTreeMap<String, Remembered>) -> Self {
        net.reading.remembered = net.reading.ladder.as_ref().and_then(|k| memory.get(k).cloned());
        let mut s = Sim::new(cfg, net);
        for (k, r) in memory {
            s.memory.entry(k).or_insert(r);
        }
        s
    }

    /// Steps the machine with `e` at `now` and keeps the new state, without
    /// performing the effects: they are returned.
    pub fn step_raw(&mut self, e: Event) -> Vec<Effect> {
        let (c, fx) = step(&self.cfg, std::mem::take(&mut self.c), e, self.now);
        self.c = c;
        fx
    }

    /// The tick the played network gives now.
    pub fn tick_now(&self) -> Event {
        Event::Tick { arti: self.arti(), transport_alive: self.net.alive, restarts: self.restarts }
    }

    /// The round's rows.
    pub fn rows(&self) -> &[crate::sm::ladder::Row] {
        self.tor().map_or(&[], |t| t.round.rows.as_slice())
    }

    /// The round's phase.
    pub fn phase(&self) -> &Phase {
        &self.tor().expect("using Tor").round.phase
    }
}
