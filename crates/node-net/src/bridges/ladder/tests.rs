//! The ladder over a played network: Tor's relays, bridge lines and the
//! internet check each do what the test says, on tokio's paused clock.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use p2p::tor::carry::{Carry, Carrying};
use p2p::tor::lyrebird::ProbeFail;
use p2p::tor::{AttemptState, Blockage, NetState, WaysReport};
use tokio::time::Instant;

use super::*;
use crate::bridges::memory::Remembered;

/// How a way behaves once Tor is given it.
#[derive(Clone, Copy, Debug)]
enum Boots {
    /// Reaches 100% after this many seconds, steadily.
    In(u64),
    /// Moves to this percentage at once, then never further.
    StallsAt(u8),
}

#[derive(Default)]
struct Net {
    /// Tor's relays.
    relays: Option<Boots>,
    /// Each line: its probe and how Tor does on it.
    lines: BTreeMap<String, (Result<Duration, ProbeFail>, Boots)>,
    /// The internet check's answers, in turn; then online.
    checks: Vec<Result<(), NetState>>,
    network: Option<String>,
    no_lyrebird: bool,
    /// The bridge service's answer.
    moat: Option<Result<Vec<String>, String>>,
    /// What Arti says holds it up below 100%; None: Offline.
    blockage: Option<Blockage>,
    /// Tor's relays carry nothing although Arti says ready (a network
    /// that blocks them, after Arti once connected: its readiness never
    /// expires).
    relays_stale: bool,
    /// Lines on which Arti says ready but nothing goes through.
    dead_lines: Vec<String>,
    /// Arti, once at 100%, stays there across a new way (as Arti does on a
    /// reconfigure): only the carry check tells whether the way works. A
    /// new client starts again from 0%, and on relays that carry nothing
    /// sticks at 5%.
    sticky: bool,
    /// Every known onion is unreachable (6529's machines down).
    onions_down: bool,
    /// On relays that carry nothing, a new client's handshakes still pass
    /// (a network that lets TLS to the relays through and kills circuits):
    /// Arti reaches 100% on its cached directory.
    handshakes_pass: bool,
    /// How long a circuit through an exit takes on a line that carries
    /// (by line; otherwise 3 s).
    exit_secs: BTreeMap<String, u64>,
    /// The first circuits through an exit on Tor's relays that time out
    /// although the relays carry.
    relays_time_out: usize,
    /// No network at all (Wi-Fi not back after a wake): the network can't
    /// be read, the internet check says offline, circuits fail at once.
    offline: bool,
    /// The first Tor client is wedged: Arti says ready, nothing goes
    /// through, whatever the way; a new one ([`Door::fresh`]) is fine.
    wedged: bool,
}

#[derive(Default)]
struct Seen {
    using: Option<String>,
    kicked: Option<Instant>,
    probes: Vec<String>,
    reports: Vec<WaysReport>,
    checks: usize,
    moats: usize,
    /// Arti reached 100% (a sticky Arti stays there).
    reached: bool,
    /// The carry check's probes, each with whether it carried.
    carry_probes: Vec<bool>,
    /// The onions the carry check tried.
    onions_tried: usize,
    /// Tor client restarts asked for.
    restarts: usize,
    /// New clients made at a kick (a ready Tor that carried nothing).
    replaced: u64,
    /// The network's identity read so far.
    network_reads: usize,
}

/// The ladder's door over a played network, with the Tor client's own
/// carry check (`p2p::tor::carry::watch` and `probe_with`) over it: the
/// probe's circuit through an exit is built when the way in use carries,
/// in 3 s, and otherwise fails at its first hop after the probe's whole
/// wait, as a network that lets nothing through does.
#[derive(Clone)]
struct Fake {
    net: Arc<Mutex<Net>>,
    seen: Arc<Mutex<Seen>>,
    carry: Arc<Carry>,
}

impl Fake {
    fn boots(&self) -> Option<Boots> {
        let s = self.seen.lock().unwrap();
        let n = self.net.lock().unwrap();
        match &s.using {
            // A new client on relays that carry nothing gets nowhere,
            // unless its handshakes pass.
            None if n.relays_stale && !n.handshakes_pass => Some(Boots::StallsAt(5)),
            None => n.relays,
            Some(l) => n.lines.get(l).map(|x| x.1),
        }
    }
    fn last(&self) -> WaysReport {
        self.seen.lock().unwrap().reports.last().cloned().unwrap_or_default()
    }
    /// Whether the way in use carries.
    fn way_carries(&self) -> bool {
        let s = self.seen.lock().unwrap();
        let n = self.net.lock().unwrap();
        if n.offline || (n.wedged && s.replaced == 0) {
            return false;
        }
        match &s.using {
            None => !n.relays_stale,
            Some(l) => !n.dead_lines.contains(l),
        }
    }
    /// Another way: as the Tor client's reconfigure, it is unproven; a
    /// stale client first gets a new one (as TorDoor's use_relays and
    /// use_bridge do).
    fn way(&self, line: Option<&str>) {
        if self.carrying() == Carrying::Stale {
            let mut s = self.seen.lock().unwrap();
            s.replaced += 1;
            s.reached = false;
            s.kicked = None;
        }
        let changed = {
            let mut s = self.seen.lock().unwrap();
            let changed = s.using.as_deref() != line;
            s.using = line.map(str::to_string);
            if !self.net.lock().unwrap().sticky {
                s.kicked = None;
                s.reached = false;
            }
            changed
        };
        if changed {
            self.carry.unproven();
        }
    }
}

impl Door for Fake {
    fn use_relays(&self) -> Result<(), String> {
        self.way(None);
        Ok(())
    }
    fn use_bridge(&self, line: &str) -> Result<(), String> {
        self.way(Some(line));
        Ok(())
    }
    fn kick(&self) {
        // As the Tor doors do: a ready Tor that carries nothing gets a new
        // client.
        if self.carrying() == Carrying::Stale {
            let mut s = self.seen.lock().unwrap();
            s.replaced += 1;
            s.reached = false;
            s.kicked = None;
        }
        let mut s = self.seen.lock().unwrap();
        s.kicked.get_or_insert_with(Instant::now);
    }
    fn generation(&self) -> u64 {
        self.seen.lock().unwrap().replaced
    }
    fn fresh(&self) -> Result<(), String> {
        let mut s = self.seen.lock().unwrap();
        s.replaced += 1;
        s.reached = false;
        s.kicked = Some(Instant::now());
        Ok(())
    }
    fn percent(&self) -> u8 {
        let (kicked, reached) = {
            let s = self.seen.lock().unwrap();
            (s.kicked, s.reached)
        };
        if reached {
            return 100;
        }
        let Some(k) = kicked else { return 0 };
        let p = match self.boots() {
            None => 0,
            Some(Boots::In(secs)) => (k.elapsed().as_secs() * 100 / secs.max(1)).min(100) as u8,
            Some(Boots::StallsAt(p)) => p,
        };
        if p >= 100 && self.net.lock().unwrap().sticky {
            self.seen.lock().unwrap().reached = true;
        }
        p
    }
    fn ready(&self) -> bool {
        self.percent() >= 100
    }
    fn carrying(&self) -> Carrying {
        self.carry.carrying(self.ready(), self.generation())
    }
    fn unproven(&self) {
        self.carry.unproven();
    }
    fn blockage(&self) -> Option<(Blockage, String)> {
        let kind = self.net.lock().unwrap().blockage.unwrap_or(Blockage::Offline);
        (self.percent() < 100).then(|| (kind, "Unable to connect: connection reset".into()))
    }
    fn has_bridges(&self) -> bool {
        !self.net.lock().unwrap().no_lyrebird
    }
    fn probe<'a>(&'a self, line: &'a str, within: Duration) -> Fut<'a, Result<Duration, ProbeFail>> {
        Box::pin(async move {
            self.seen.lock().unwrap().probes.push(line.to_string());
            let r = self.net.lock().unwrap().lines.get(line).map(|x| x.0.clone());
            match r {
                Some(Ok(d)) if d <= within => {
                    tokio::time::sleep(d).await;
                    Ok(d)
                }
                // A timeout takes the whole time; other failures come at once.
                Some(Err(e)) if e != ProbeFail::Timeout => Err(e),
                _ => {
                    tokio::time::sleep(within).await;
                    Err(ProbeFail::Timeout)
                }
            }
        })
    }
    fn netcheck(&self) -> Fut<'_, Result<(), NetState>> {
        Box::pin(async move {
            let mut s = self.seen.lock().unwrap();
            let i = s.checks;
            s.checks += 1;
            let n = self.net.lock().unwrap();
            if n.offline {
                return Err(NetState::Offline);
            }
            n.checks.get(i).copied().unwrap_or(Ok(()))
        })
    }
    fn network(&self) -> Option<String> {
        self.seen.lock().unwrap().network_reads += 1;
        let n = self.net.lock().unwrap();
        if n.offline {
            return None;
        }
        n.network.clone()
    }
    fn moat(&self) -> Fut<'_, Result<Vec<String>, String>> {
        Box::pin(async move {
            self.seen.lock().unwrap().moats += 1;
            tokio::time::sleep(Duration::from_secs(20)).await;
            self.net.lock().unwrap().moat.clone().unwrap_or_else(|| Err("timed out".into()))
        })
    }
    fn report(&self, r: &WaysReport) {
        self.seen.lock().unwrap().reports.push(r.clone());
    }
    fn restart(&self, _within: Duration) -> Fut<'_, Result<(), String>> {
        self.seen.lock().unwrap().restarts += 1;
        Box::pin(async { Err("no Tor client to restart here".to_string()) })
    }
}

const OBFS4_A: &str = "obfs4 192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=a iat-mode=0";
const OBFS4_B: &str = "obfs4 192.0.2.11:443 1123456789ABCDEF0123456789ABCDEF01234567 cert=b iat-mode=0";
const SNOW: &str = "snowflake 192.0.2.3:80 2123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/";

fn steps(always_bridge: bool) -> Steps {
    let mut lines = BTreeMap::new();
    lines.insert("webtunnel".to_string(), vec![]);
    lines.insert("obfs4".to_string(), vec![OBFS4_A.to_string(), OBFS4_B.to_string()]);
    lines.insert("snowflake".to_string(), vec![SNOW.to_string()]);
    Steps {
        ladder: vec![vec!["webtunnel".into()], vec!["snowflake".into(), "obfs4".into()]],
        lines,
        always_bridge,
        moat: false,
        stall_secs: BTreeMap::new(),
        marks_blocks: true,
    }
}

fn memory(name: &str) -> Memory {
    let dir = std::env::temp_dir().join(format!("ladder-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    Memory::at(dir.join("ways.json"))
}

/// The door over `net`, its carry check running: a probe takes 3 s when
/// the way carries, and the probe's whole wait when it doesn't.
fn fake(net: Net) -> Fake {
    let f = Fake { net: Arc::new(Mutex::new(net)), seen: Arc::new(Mutex::new(Seen::default())), carry: Arc::default() };
    let (look, probe) = (f.clone(), f.clone());
    tokio::spawn(p2p::tor::carry::watch(
        f.carry.clone(),
        move || p2p::tor::carry::Seen::Awake { ready: look.ready(), generation: look.generation() },
        move |epoch| {
            let f = probe.clone();
            async move {
                use p2p::tor::carry::{exit_tries, probe_with, Exit, EXIT_TRIES, PROBE_WITHIN};
                let using = f.seen.lock().unwrap().using.clone();
                let secs = using.as_ref().and_then(|l| f.net.lock().unwrap().exit_secs.get(l).copied()).unwrap_or(3);
                // As the Tor client: one circuit once proven, staggered
                // tries while unproven.
                let tries = if f.carry.state().proven() { 1 } else { EXIT_TRIES };
                let attempt = || {
                    let f = f.clone();
                    let using = using.clone();
                    // Whether this circuit builds: the way and the network as
                    // they are when it starts.
                    let built = f.way_carries();
                    async move {
                        let timed_out = using.is_none() && {
                            let mut n = f.net.lock().unwrap();
                            let t = n.relays_time_out > 0;
                            n.relays_time_out = n.relays_time_out.saturating_sub(1);
                            t
                        };
                        if built && !timed_out {
                            tokio::time::sleep(Duration::from_secs(secs)).await;
                            Exit::Built
                        } else if f.net.lock().unwrap().offline {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            Exit::NoChannel
                        } else {
                            tokio::time::sleep(PROBE_WITHIN).await;
                            Exit::NoChannel
                        }
                    }
                };
                let failed = {
                    let c = f.carry.clone();
                    move || c.try_failed(epoch)
                };
                let exit = exit_tries(tries, attempt, failed);
                let onions = [("bootstrap.onion".to_string(), 4001u16)];
                let up = !f.net.lock().unwrap().onions_down;
                let seen = f.seen.clone();
                let onion = move |_h: String, _p: u16| {
                    seen.lock().unwrap().onions_tried += 1;
                    async move { up }
                };
                let ok = probe_with(exit, &onions, || false, onion).await;
                f.seen.lock().unwrap().carry_probes.push(ok == Some(true));
                ok
            }
        },
    ));
    f
}

/// Runs the ladder until `done` holds of the last report, or an hour of
/// paused time passes.
async fn until(f: &Fake, steps: Steps, mem: Memory, done: impl Fn(&WaysReport) -> bool) -> WaysReport {
    let ladder = Ladder::new(f.clone(), steps, Timers::default(), mem);
    let task = tokio::spawn(ladder.run());
    let start = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let r = f.last();
        if done(&r) || start.elapsed() > Duration::from_secs(3600) {
            task.abort();
            return r;
        }
    }
}

fn ways(r: &WaysReport) -> Vec<(&str, AttemptState)> {
    r.attempts.iter().map(|a| (a.way.as_str(), a.state)).collect()
}

/// The network the computer is on, for the holder's book.
struct Here;

impl crate::without_tor::NetworkSense for Here {
    fn facts(&self) -> Option<String> {
        Some("gateway-mac 02:00:00:00:00:01".into())
    }
}

/// B119: while the holder's "Connect without Tor on this network" holds
/// (Tor dormant), the ladder tries nothing on that network: no relays, no
/// bridge, no bridge service, and shows no way. "Use Tor here again" starts
/// it again from the top, with Tor's relays. The connect machine with a
/// book, as the node runs it.
#[tokio::test(start_paused = true)]
async fn the_ladder_waits_while_the_node_connects_without_tor_here() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), network: Some("office".into()), ..Net::default() };
    for l in [OBFS4_A, OBFS4_B, SNOW] {
        net.lines.insert(l.into(), (Err(ProbeFail::Timeout), Boots::In(30)));
    }
    let f = fake(net);
    let dir = std::env::temp_dir().join(format!("ladder-paused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let book =
        Arc::new(crate::without_tor::WithoutTorHere::at(&dir.join("without-tor.json"), Box::new(Here), Arc::default()));
    let cfg = crate::sm::connect::Cfg {
        ladder: Some(crate::sm::connect::LadderCfg::of(&steps(false), &Timers::default())),
        plain_way: RELAYS.into(),
        ..crate::sm::connect::Cfg::default()
    };
    let mut setup = crate::connect::Setup::new(cfg, Arc::new(f.clone()), 0);
    setup.memory = Some(Memory::at(dir.join("ways.json")));
    setup.book = Some(book.clone());
    let h = crate::connect::spawn(setup, &tokio::runtime::Handle::current());
    // Tor's relays have failed, and the bridges are being tried.
    tokio::time::sleep(Duration::from_secs(130)).await;
    assert!(!f.seen.lock().unwrap().probes.is_empty(), "bridges tried before the choice");
    assert_eq!(h.choose(true), Ok(()));
    assert!(book.is_on(), "connections go without Tor here");
    tokio::time::sleep(Duration::from_secs(3)).await;
    let before = {
        let s = f.seen.lock().unwrap();
        (s.probes.len(), s.moats, s.checks, s.using.clone())
    };
    assert!(f.last().attempts.is_empty(), "no way shown while Tor is not used here");
    tokio::time::sleep(Duration::from_secs(3600)).await;
    let after = {
        let s = f.seen.lock().unwrap();
        (s.probes.len(), s.moats, s.checks, s.using.clone())
    };
    assert_eq!(before, after, "an hour without Tor here: nothing tried");
    // Use Tor here again: from the top.
    assert_eq!(h.choose(false), Ok(()));
    assert!(!book.is_on());
    tokio::time::sleep(Duration::from_secs(3)).await;
    let r = f.last();
    assert_eq!(ways(&r).first(), Some(&("relays", AttemptState::Trying)), "{:?}", ways(&r));
    assert_eq!(f.seen.lock().unwrap().using, None, "Tor's relays, no bridge");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(start_paused = true)]
async fn tor_relays_that_work_are_all_it_takes() {
    let f = fake(Net { relays: Some(Boots::In(20)), network: Some("home".into()), ..Net::default() });
    let r = until(&f, steps(false), memory("relays"), |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("relays"));
    assert_eq!(ways(&r)[0], ("relays", AttemptState::Connected));
    assert!(f.seen.lock().unwrap().probes.is_empty(), "no bridge was tried");
    assert_eq!(f.seen.lock().unwrap().checks, 0, "no internet check needed");
}

/// The home network, connected by Tor's relays, then `office`: the relays
/// carry nothing there while Arti stays at 100% (sticky). Returns the door,
/// the ladder's task and `ways.json`'s path.
async fn at_home_then(
    name: &str,
    mut net: Net,
    office: Option<&str>,
) -> (Fake, tokio::task::JoinHandle<()>, std::path::PathBuf) {
    net.relays = Some(Boots::In(10));
    net.network = Some("home".into());
    net.sticky = true;
    let f = fake(net);
    let mem = memory(name);
    let path = mem.path().to_path_buf();
    let ladder = Ladder::new(f.clone(), steps(false), Timers::default(), mem);
    let task = tokio::spawn(ladder.run());
    at_home(&f).await;
    {
        let mut n = f.net.lock().unwrap();
        n.relays_stale = true;
        n.network = office.map(str::to_string);
    }
    (f, task, path)
}

/// Connected at home by Tor's relays, long enough for the carry check to
/// have proved them.
async fn at_home(f: &Fake) {
    let start = Instant::now();
    while f.last().via.as_deref() != Some("relays") {
        assert!(start.elapsed() < Duration::from_secs(600), "never connected at home");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(f.carrying(), Carrying::Yes);
    let s = f.seen.lock().unwrap();
    assert!(!s.carry_probes.is_empty() && s.carry_probes.iter().all(|ok| *ok));
}

/// Waits until the ladder connects `via`, at most 40 minutes: how long it
/// took.
async fn until_via(f: &Fake, via: &str, case: &str) -> u64 {
    let moved = Instant::now();
    while f.last().via.as_deref() != Some(via) {
        assert!(
            moved.elapsed() < Duration::from_secs(40 * 60),
            "{case}: still {:?} after 40 minutes: {:?}",
            f.last().via,
            ways(&f.last())
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    moved.elapsed().as_secs()
}

/// The owner's PC at the office (rc.13, 9 November): connected at home by
/// Tor's relays, it woke on a network that blocks them. Arti kept saying
/// ready on its cached directory (its "online" never expires) while every
/// channel failed, and the ladder, which trusted that readiness, never
/// started: an hour and a half with no validator, "Connected" in Settings.
///
/// Now the Tor client's carry check (`p2p::tor::carry`, run here over the
/// played network) finds it out: a loss, a round, the relays' row failed,
/// and Snowflake, connected only once a circuit through it carried. Three
/// ways to the office:
/// - a network read as another: unproven at the second reading, as the
///   machine's round starts; Arti at 100% throughout, no new client, and
///   the relays' row timed out;
/// - one that can't be read: the same, but no round (the machine knows no
///   network), so a loss at once; once Tor is stale (5 minutes of failed
///   probes) a round at once, and the relays' try gets a new Tor client,
///   which says what the network does;
/// - the same network starting to block Tor: stale after 5 minutes of
///   failed probes, then a round at once (rc.15; it waited the loss's 10
///   minutes before) and a new client: about 8 minutes, not 18.
#[tokio::test(start_paused = true)]
async fn a_ready_tor_that_carries_nothing_falls_to_a_bridge() {
    for (case, office, within, fresh) in
        [("seen", Some("office"), 5 * 60, 0), ("unread", None, 9 * 60, 1), ("same", Some("home"), 9 * 60, 1)]
    {
        let mut net = Net::default();
        net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(12)), Boots::In(60)));
        let (f, task, path) = at_home_then(&format!("office-{case}"), net, office).await;
        let took = until_via(&f, "snowflake", case).await;
        assert!(took < within, "{case}: {took} s");
        let r = f.last();
        assert_eq!(ways(&r)[..2], [("relays", AttemptState::Failed), ("snowflake", AttemptState::Connected)], "{case}");
        let reason = if fresh == 0 { "TIMEOUT" } else { "REFUSED" };
        // A new client's own readiness counts, and its first probe (at once)
        // carries.
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert_eq!(r.attempts[0].reason.as_deref(), Some(reason), "{case}: the relays' row");
        {
            let s = f.seen.lock().unwrap();
            assert_eq!((s.replaced, s.restarts), (fresh, 0), "{case}: new clients, restarts");
            assert_eq!(s.carry_probes.last(), Some(&true), "{case}: Snowflake carries");
        }
        let m = Memory::at(&path);
        if let Some(k) = office.and_then(|o| m.key(o)) {
            assert_eq!(m.get(&k).and_then(|r| r.line).as_deref(), Some(SNOW), "{case}");
        }
        task.abort();
    }
}

/// The connect machine and shell over `f`, with the ladder, as the node
/// runs them (`ConnectHandle::wake` is the peers lane's call).
fn shell(f: &Fake, name: &str) -> (crate::connect::ConnectHandle, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("ladder-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cfg = crate::sm::connect::Cfg {
        ladder: Some(crate::sm::connect::LadderCfg::of(&steps(false), &Timers::default())),
        plain_way: RELAYS.into(),
        ..crate::sm::connect::Cfg::default()
    };
    let mut setup = crate::connect::Setup::new(cfg, Arc::new(f.clone()), 0);
    setup.memory = Some(Memory::at(dir.join("ways.json")));
    (crate::connect::spawn(setup, &tokio::runtime::Handle::current()), dir)
}

/// The round the connect machine is on.
fn round_of(h: &crate::connect::ConnectHandle) -> u32 {
    match h.state().mode {
        crate::sm::connect::Mode::Tor(t) => t.round.n,
        _ => 0,
    }
}

/// At home on Tor's relays, a laptop sleeps; it wakes `wifi` seconds
/// before its Wi-Fi is back, on a network that reads as home's and lets
/// Tor through or (`blocks`) blocks it. The wake leaves Tor unproven; a
/// round once the network is usable and Tor isn't back 15 s later
/// (`TorS::woke`). Returns the door, the shell and how long Snowflake took
/// (blocking) or the round before and after (fine).
async fn wake_at(
    name: &str,
    wifi: u64,
    blocks: bool,
) -> (Fake, crate::connect::ConnectHandle, std::path::PathBuf, Instant) {
    let mut net = Net { relays: Some(Boots::In(10)), network: Some("home".into()), sticky: true, ..Net::default() };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(12)), Boots::In(60)));
    let f = fake(net);
    let (h, dir) = shell(&f, name);
    at_home(&f).await;
    {
        let mut n = f.net.lock().unwrap();
        n.relays_stale = blocks;
        n.offline = wifi > 0;
    }
    h.wake(8 * 3600);
    let woke = Instant::now();
    if wifi > 0 {
        tokio::time::sleep(Duration::from_secs(wifi)).await;
        f.net.lock().unwrap().offline = false;
    }
    (f, h, dir, woke)
}

/// The computer slept at home and woke at the office, on a network whose
/// identity reads the same (the owner's case when the system says nothing
/// of a new network). The wake leaves Tor unproven; its probe fails, and
/// 15 s after the wake the round starts: Snowflake in under 150 s, no new
/// Tor client, no sighting (a round after a wake counts none).
#[tokio::test(start_paused = true)]
async fn a_wake_on_a_network_that_blocks_tor_goes_to_a_bridge_at_once() {
    let (f, h, dir, woke) = wake_at("wake-blocks", 0, true).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(f.carrying(), Carrying::Unproven { failed: false }, "a wake: unproven");
    assert_ne!(f.last().via.as_deref(), Some("relays"), "lost at once");
    until_via(&f, "snowflake", "wake").await;
    let since_wake = woke.elapsed().as_secs();
    assert!(since_wake < 150, "Snowflake {since_wake} s after the wake");
    assert_eq!(f.seen.lock().unwrap().replaced, 0, "no new Tor client");
    let m = Memory::at(dir.join("ways.json"));
    let rec = m.get(&m.key("home").unwrap()).unwrap();
    assert!(rec.block_seen.is_empty(), "no sighting");
    drop(h);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A wake on a network that lets Tor through: Tor proves itself in
/// seconds, back to READY, no round.
#[tokio::test(start_paused = true)]
async fn a_wake_on_a_fine_network_is_no_round() {
    let mut net = Net { relays: Some(Boots::In(10)), network: Some("home".into()), sticky: true, ..Net::default() };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(12)), Boots::In(60)));
    let f = fake(net);
    let (h, dir) = shell(&f, "wake-fine");
    at_home(&f).await;
    let n = round_of(&h);
    h.wake(8 * 3600);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(f.carrying(), Carrying::Yes);
    assert_eq!(f.last().via.as_deref(), Some("relays"));
    assert_eq!(round_of(&h), n, "no round");
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!((round_of(&h), f.last().via.as_deref()), (n, Some("relays")), "nor later");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Connected by Snowflake (the relays blocked), a wake on the same, fine
/// network: Snowflake's first circuit after the sleep takes 25 s (a new
/// proxy, a new channel). A bridge line has 60 s to prove itself: no round.
#[tokio::test(start_paused = true)]
async fn a_wake_on_snowflake_that_takes_25_s_is_no_round() {
    let mut net =
        Net { relays: Some(Boots::StallsAt(2)), network: Some("office".into()), sticky: true, ..Net::default() };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(12)), Boots::In(60)));
    let f = fake(net);
    let (h, dir) = shell(&f, "wake-snow");
    until_via(&f, "snowflake", "start").await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    let n = round_of(&h);
    f.net.lock().unwrap().exit_secs.insert(SNOW.into(), 25);
    h.wake(8 * 3600);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!((round_of(&h), f.last().via.as_deref()), (n, Some("snowflake")), "no round");
    assert_eq!(f.carrying(), Carrying::Yes);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A network that can't be read (a full-tunnel VPN), the Wi-Fi back 25 s
/// after a wake, Tor fine: 60 s from the wake to prove itself, no round.
#[tokio::test(start_paused = true)]
async fn wifi_back_25_s_after_a_wake_on_a_network_that_can_t_be_read_is_no_round() {
    let f = fake(Net { relays: Some(Boots::In(10)), network: None, sticky: true, ..Net::default() });
    let (h, dir) = shell(&f, "wake-unread");
    at_home(&f).await;
    let n = round_of(&h);
    f.net.lock().unwrap().offline = true;
    h.wake(8 * 3600);
    tokio::time::sleep(Duration::from_secs(25)).await;
    f.net.lock().unwrap().offline = false;
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!((round_of(&h), f.last().via.as_deref()), (n, Some("relays")), "no round");
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a wake the Wi-Fi takes 25 s to come back. On a network that lets
/// Tor through: back to READY, no round, no sighting (Tor's 15 s count
/// from the network being usable again, not from the wake).
#[tokio::test(start_paused = true)]
async fn wifi_back_25_s_after_a_wake_on_a_fine_network_is_no_round() {
    let (f, h, dir, _) = wake_at("wifi-fine", 25, false).await;
    let n = round_of(&h);
    tokio::time::sleep(Duration::from_secs(90)).await;
    assert_eq!(f.carrying(), Carrying::Yes);
    assert_eq!(f.last().via.as_deref(), Some("relays"));
    assert_eq!(round_of(&h), n, "no round");
    let m = Memory::at(dir.join("ways.json"));
    assert!(m.get(&m.key("home").unwrap()).unwrap().block_seen.is_empty(), "no sighting");
    let _ = std::fs::remove_dir_all(&dir);
}

/// After a wake the Wi-Fi takes 25 s to come back, on a network that
/// blocks Tor: Snowflake carries within about 140 s of the wake.
#[tokio::test(start_paused = true)]
async fn wifi_back_25_s_after_a_wake_on_a_blocking_network_goes_to_a_bridge() {
    let (f, _h, dir, woke) = wake_at("wifi-blocks", 25, true).await;
    until_via(&f, "snowflake", "wifi").await;
    let since_wake = woke.elapsed().as_secs();
    assert!(since_wake <= 150, "Snowflake {since_wake} s after the wake");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A network that lets the handshakes with Tor's relays through and kills
/// every circuit: a new client says ready on Arti's word (one handshake, a
/// cached directory), but nothing goes through, so the relays' row fails
/// (a sighting) and Snowflake connects. ways.json keeps the line and the
/// sighting; the relays never count as connected there.
#[tokio::test(start_paused = true)]
async fn a_new_client_ready_on_handshakes_alone_is_not_connected() {
    let mut net = Net {
        relays: Some(Boots::In(10)),
        relays_stale: true,
        handshakes_pass: true,
        network: Some("office".into()),
        ..Net::default()
    };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(12)), Boots::In(60)));
    let f = fake(net);
    let mem = memory("handshakes-only");
    let path = mem.path().to_path_buf();
    let r = until(&f, steps(false), mem, |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("snowflake"));
    assert_eq!(ways(&r)[..2], [("relays", AttemptState::Failed), ("snowflake", AttemptState::Connected)]);
    assert_eq!(r.attempts[0].reason.as_deref(), Some("TIMEOUT"));
    {
        let s = f.seen.lock().unwrap();
        assert!(!s.reports.iter().any(|r| r.via.as_deref() == Some("relays")), "never connected by the relays");
    }
    let m = Memory::at(&path);
    let rec = m.get(&m.key("office").unwrap()).unwrap();
    assert_eq!((rec.line.as_deref(), rec.block_seen.len()), (Some(SNOW), 1), "the line, and one sighting");
}

/// A working obfs4 line whose circuits take 40 s, and Tor's relays whose
/// first circuit times out: each is given the time to prove itself. The
/// probe starts on the tick Arti says ready, and a way not yet proven gets
/// three circuits, 12 s apart, each its full minute.
#[tokio::test(start_paused = true)]
async fn a_slow_way_is_given_the_time_to_prove_itself() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), network: Some("office".into()), ..Net::default() };
    net.lines.insert(SNOW.into(), (Err(ProbeFail::Timeout), Boots::In(60)));
    net.lines.insert(OBFS4_A.into(), (Ok(Duration::from_secs(5)), Boots::In(30)));
    net.lines.insert(OBFS4_B.into(), (Err(ProbeFail::Refused), Boots::In(30)));
    net.exit_secs.insert(OBFS4_A.into(), 40);
    let f = fake(net);
    // bridges.json's 45 s for obfs4.
    let mut st = steps(false);
    st.stall_secs.insert("obfs4".into(), 45);
    let r = until(&f, st, memory("slow-obfs4"), |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("obfs4"), "{:?}", ways(&r));
    let f =
        fake(Net { relays: Some(Boots::In(10)), network: Some("home".into()), relays_time_out: 1, ..Net::default() });
    let r = until(&f, steps(false), memory("slow-relays"), |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("relays"), "{:?}", ways(&r));
    assert!(f.seen.lock().unwrap().probes.is_empty(), "no bridge tried");
}

/// The holder's own bridges (no ladder) and a wedged Tor client: Arti
/// says ready, nothing goes through. Tor shows BLOCKED; 5 minutes into
/// it the shell starts a new client on the same bridges (not while the
/// node's own vote is due), and Tor connects.
#[tokio::test(start_paused = true)]
async fn own_bridges_and_a_wedged_client_get_a_new_one() {
    use node_api::status::TorState;
    let f = fake(Net { relays: Some(Boots::In(10)), network: Some("home".into()), wedged: true, ..Net::default() });
    let cfg = crate::sm::connect::Cfg {
        plain_way: node_api::status::WAY_CONFIGURED.into(),
        ..crate::sm::connect::Cfg::default()
    };
    let h = crate::connect::spawn(
        crate::connect::Setup::new(cfg, Arc::new(f.clone()), 0),
        &tokio::runtime::Handle::current(),
    );
    let due = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let d = due.clone();
    h.set_vote_due(Arc::new(move || d.load(std::sync::atomic::Ordering::SeqCst)));
    let start = Instant::now();
    while h.view().state != TorState::Blocked {
        assert!(start.elapsed() < Duration::from_secs(600), "never BLOCKED: {:?}", h.view().state);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let blocked = Instant::now();
    // A vote due: no new client, however long.
    tokio::time::sleep(Duration::from_secs(8 * 60)).await;
    assert_eq!(f.seen.lock().unwrap().replaced, 0, "not while a vote is due");
    due.store(false, std::sync::atomic::Ordering::SeqCst);
    while h.view().state != TorState::Ready {
        assert!(blocked.elapsed() < Duration::from_secs(20 * 60), "never READY: {:?}", h.view().state);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_eq!(f.seen.lock().unwrap().replaced, 1, "one new client");
    assert!(blocked.elapsed() < Duration::from_secs(8 * 60 + 60), "{:?}", blocked.elapsed());
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert_eq!((f.seen.lock().unwrap().replaced, h.view().state), (1, TorState::Ready), "and no more");
}

/// The plain row (no ladder) the machine has now, and its state.
fn plain_row(h: &crate::connect::ConnectHandle) -> Option<crate::sm::ladder::RowState> {
    match h.state().mode {
        crate::sm::connect::Mode::Tor(t) => t.round.rows.first().map(|r| r.state),
        _ => None,
    }
}

/// The holder's own bridges (no ladder), connected; then nothing goes
/// through Tor while Arti says ready. Once the carry check calls it stale
/// (5 minutes of failed probes), the way fails at once: BLOCKED with its
/// row failed, about 10 minutes sooner than the loss's wait, and the
/// shell's new client at once (stale is 5 minutes of evidence already).
#[tokio::test(start_paused = true)]
async fn own_bridges_and_a_stale_tor_fail_the_way_at_once() {
    use crate::sm::ladder::RowState;
    use node_api::status::TorState;
    let f = fake(Net { relays: Some(Boots::In(10)), network: Some("home".into()), sticky: true, ..Net::default() });
    let cfg = crate::sm::connect::Cfg {
        plain_way: node_api::status::WAY_CONFIGURED.into(),
        ..crate::sm::connect::Cfg::default()
    };
    let h = crate::connect::spawn(
        crate::connect::Setup::new(cfg, Arc::new(f.clone()), 0),
        &tokio::runtime::Handle::current(),
    );
    let start = Instant::now();
    while h.view().state != TorState::Ready {
        assert!(start.elapsed() < Duration::from_secs(300), "never READY");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(f.carrying(), Carrying::Yes);
    f.net.lock().unwrap().relays_stale = true;
    let stopped = Instant::now();
    while plain_row(&h) != Some(RowState::Failed) {
        assert!(stopped.elapsed() < Duration::from_secs(30 * 60), "the way never failed");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let failed = stopped.elapsed();
    assert_eq!(h.view().state, TorState::Blocked);
    assert!(failed < Duration::from_secs(8 * 60), "the way failed {failed:?} after Tor stopped carrying");
    while f.seen.lock().unwrap().replaced == 0 {
        assert!(stopped.elapsed() < Duration::from_secs(30 * 60), "no new client");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let fresh = stopped.elapsed();
    assert!(fresh < failed + Duration::from_secs(10), "stale: the new client at once ({fresh:?})");
}

/// A flaky network: Tor's relays carry nothing for 4 minutes, then for a
/// minute and a quarter they do, then nothing for 4 minutes again. The
/// success in between clears the count: never stale, no loss, no round.
#[tokio::test(start_paused = true)]
async fn one_success_in_five_minutes_keeps_a_flaky_network_out_of_a_round() {
    let f = fake(Net { relays: Some(Boots::In(10)), network: Some("home".into()), sticky: true, ..Net::default() });
    let (h, dir) = shell(&f, "flaky");
    at_home(&f).await;
    let n = round_of(&h);
    let reports = f.seen.lock().unwrap().reports.len();
    for (stale, secs) in [(true, 240), (false, 75), (true, 240), (false, 120)] {
        f.net.lock().unwrap().relays_stale = stale;
        tokio::time::sleep(Duration::from_secs(secs)).await;
        assert_ne!(f.carrying(), Carrying::Stale);
    }
    assert_eq!(round_of(&h), n, "no round");
    let s = f.seen.lock().unwrap();
    assert!(s.reports[reports..].iter().all(|r| r.via.as_deref() == Some("relays")), "never lost");
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Connected by Snowflake, then the line carries nothing (Arti still
/// ready on it): stale, a round at once, and the round's first try (the
/// relays) gets a new Tor client before the way changes, whatever way Tor
/// was on.
#[tokio::test(start_paused = true)]
async fn a_stale_tor_on_a_bridge_gets_a_new_client_at_the_round() {
    let mut net =
        Net { relays: Some(Boots::StallsAt(2)), network: Some("office".into()), sticky: true, ..Net::default() };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(12)), Boots::In(60)));
    let f = fake(net);
    let (h, dir) = shell(&f, "stale-bridge");
    until_via(&f, "snowflake", "start").await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    let n = round_of(&h);
    f.net.lock().unwrap().dead_lines = vec![SNOW.into()];
    let stopped = Instant::now();
    while f.seen.lock().unwrap().replaced == 0 {
        assert!(stopped.elapsed() < Duration::from_secs(12 * 60), "no new client");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(round_of(&h) > n, "a round");
    assert!(stopped.elapsed() < Duration::from_secs(9 * 60), "{:?}", stopped.elapsed());
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(f.seen.lock().unwrap().replaced, 1, "one new client");
    let _ = std::fs::remove_dir_all(&dir);
}

/// One odd reading of the network (a gateway's address missing from the
/// neighbour table a moment) leaves Tor as it is: no loss, nothing to
/// prove.
#[tokio::test(start_paused = true)]
async fn one_odd_network_reading_changes_nothing() {
    let f = fake(Net { relays: Some(Boots::In(10)), network: Some("home".into()), sticky: true, ..Net::default() });
    let ladder = Ladder::new(f.clone(), steps(false), Timers::default(), memory("odd-reading"));
    let task = tokio::spawn(ladder.run());
    at_home(&f).await;
    let reads = || f.seen.lock().unwrap().network_reads;
    let reports = f.seen.lock().unwrap().reports.len();
    for odd in [None, Some("elsewhere".to_string())] {
        let n = reads();
        while reads() == n {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        f.net.lock().unwrap().network = odd;
        while reads() <= n + 1 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        f.net.lock().unwrap().network = Some("home".into());
        assert_eq!(f.carrying(), Carrying::Yes);
    }
    tokio::time::sleep(Duration::from_secs(60)).await;
    let s = f.seen.lock().unwrap();
    assert!(s.reports[reports..].iter().all(|r| r.via.as_deref() == Some("relays")), "never lost");
    drop(s);
    task.abort();
}

/// Request 5: every bootstrap onion unreachable (6529's machines down)
/// while Tor's circuits build: two hours connected by the relays, no
/// round, no bridge tried, no onion tried.
#[tokio::test(start_paused = true)]
async fn onions_down_with_circuits_building_is_no_round() {
    let f = fake(Net {
        relays: Some(Boots::In(10)),
        network: Some("home".into()),
        sticky: true,
        onions_down: true,
        ..Net::default()
    });
    let ladder = Ladder::new(f.clone(), steps(false), Timers::default(), memory("onions-down"));
    let task = tokio::spawn(ladder.run());
    at_home(&f).await;
    let reports = f.seen.lock().unwrap().reports.len();
    tokio::time::sleep(Duration::from_secs(2 * 3600)).await;
    let r = f.last();
    assert_eq!(r.via.as_deref(), Some("relays"));
    assert_eq!(ways(&r)[0], ("relays", AttemptState::Connected));
    let s = f.seen.lock().unwrap();
    assert!(s.reports[reports..].iter().all(|r| r.via.as_deref() == Some("relays")), "never lost");
    assert!(s.probes.is_empty(), "no bridge tried");
    assert_eq!(s.onions_tried, 0, "circuits built: no onion needed");
    assert!(s.carry_probes.len() > 60 && s.carry_probes.iter().all(|ok| *ok));
    drop(s);
    task.abort();
}

/// A bridge Arti says ready on (it stays at 100% from the relays before)
/// but that carries nothing is no connection: Snowflake's row fails once
/// it never carried, obfs4 connects, and ways.json remembers obfs4's line,
/// never Snowflake's. No report ever says Snowflake connected.
#[tokio::test(start_paused = true)]
async fn a_bridge_that_carries_nothing_is_not_connected_nor_remembered() {
    let mut net = Net::default();
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(5)), Boots::In(60)));
    net.lines.insert(OBFS4_A.into(), (Ok(Duration::from_secs(20)), Boots::In(30)));
    net.lines.insert(OBFS4_B.into(), (Err(ProbeFail::Timeout), Boots::In(30)));
    net.dead_lines = vec![SNOW.into()];
    let (f, task, path) = at_home_then("dead-bridge", net, Some("office")).await;
    until_via(&f, "obfs4", "dead bridge").await;
    let r = f.last();
    assert_eq!(
        ways(&r),
        vec![("relays", AttemptState::Failed), ("snowflake", AttemptState::Failed), ("obfs4", AttemptState::Connected)]
    );
    {
        let seen = f.seen.lock().unwrap();
        assert!(seen.probes.contains(&SNOW.to_string()), "Snowflake was tried");
        assert!(!seen.reports.iter().any(|r| r.via.as_deref() == Some("snowflake")), "never connected by Snowflake");
        assert_eq!((seen.replaced, seen.restarts), (0, 0));
    }
    let m = Memory::at(&path);
    let k = m.key("office").unwrap();
    assert_eq!(m.get(&k).and_then(|r| r.line).as_deref(), Some(OBFS4_A));
    task.abort();
}

/// The owner's laptop: Tor's relays reset, the built-in obfs4 lines do not
/// answer, Snowflake does. Then the next start goes straight to the
/// Snowflake line, and Tor's relays are not tried on that network.
#[tokio::test(start_paused = true)]
async fn a_blocked_network_falls_to_the_bridge_that_answers_and_remembers_it() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), network: Some("office".into()), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Err(ProbeFail::Refused), Boots::In(30)));
    net.lines.insert(OBFS4_B.into(), (Err(ProbeFail::Timeout), Boots::In(30)));
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(12)), Boots::In(90)));
    let f = fake(net);
    let mem = memory("blocked");
    let mem_path = mem.path().to_path_buf();
    let started = Instant::now();
    let r = until(&f, steps(false), mem, |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("snowflake"));
    // WebTunnel has no line, so no row; Snowflake comes first in its step,
    // and obfs4 (one line refused, the other not answered yet) stays
    // waiting.
    assert_eq!(
        ways(&r),
        vec![
            ("relays", AttemptState::Failed),
            ("snowflake", AttemptState::Connected),
            ("obfs4", AttemptState::Waiting)
        ]
    );
    assert_eq!(r.attempts[0].reason.as_deref(), Some("REFUSED"));
    let t = started.elapsed().as_secs();
    // Relays given up at 75 s, Snowflake answered at 12 s and reached 100%
    // in 90 s.
    assert!((175..=185).contains(&t), "{t} s");
    // Every report while the bridges ran said BLOCKED.
    {
        let seen = f.seen.lock().unwrap();
        assert!(seen
            .reports
            .iter()
            .any(|r| r.blocked && r.attempts.iter().any(|a| a.state == AttemptState::Trying && a.way == "snowflake")));
        assert_eq!(seen.checks, 1, "the internet checked once, before the bridges");
    }

    // B141: one failed try is a sighting, not a mark.
    let m = Memory::at(&mem_path);
    let k = m.key("office").unwrap();
    let r1 = m.get(&k).unwrap();
    assert_eq!((r1.relays_blocked, r1.block_seen.len(), r1.line.as_deref()), (false, 1, Some(SNOW)));
    // The next start, half an hour later, on the same blocked network: the
    // relays once more, then the line that worked; that second sighting
    // marks the network.
    m.put(&k, Remembered { block_seen: vec![r1.block_seen[0] - 31 * 60], ..r1 });
    let lines = f.net.lock().unwrap().lines.clone();
    let f2 = fake(Net {
        relays: Some(Boots::StallsAt(2)),
        network: Some("office".into()),
        lines: lines.clone(),
        ..Net::default()
    });
    let r2 = until(&f2, steps(false), Memory::at(&mem_path), |r| r.via.is_some()).await;
    assert_eq!(ways(&r2)[..2], [("relays", AttemptState::Failed), ("snowflake", AttemptState::Connected)]);
    assert!(r2.attempts[1].remembered);
    let marked = m.get(&k).unwrap();
    assert!(marked.relays_blocked && marked.blocked_since.is_some());
    // From then on, the line first and no relays.
    let f3 = fake(Net { relays: Some(Boots::In(10)), network: Some("office".into()), lines, ..Net::default() });
    let r3 = until(&f3, steps(false), Memory::at(&mem_path), |r| r.via.is_some()).await;
    assert_eq!(r3.via.as_deref(), Some("snowflake"));
    assert_eq!(r3.attempts[0].way, "snowflake");
    assert!(r3.attempts[0].remembered);
    assert!(!r3.attempts.iter().any(|a| a.way == "relays"), "relays not tried on a network that blocks them");
    assert_eq!(f3.seen.lock().unwrap().probes, vec![SNOW.to_string()]);
    // A bridge connection does not move the mark's week.
    assert_eq!(m.get(&k).unwrap().blocked_since, marked.blocked_since);
    // Another network: relays first.
    let f4 = fake(Net { relays: Some(Boots::In(10)), network: Some("home".into()), ..Net::default() });
    let r4 = until(&f4, steps(false), Memory::at(&mem_path), |r| r.via.is_some()).await;
    assert_eq!(r4.via.as_deref(), Some("relays"));
}

/// B141: a start during a short Tor hiccup (a sentry went READY, BLOCKED,
/// READY on 5 November from guard and microdescriptor failures) fails the
/// relays and connects by a bridge. The next start tries the relays first
/// again, and they connect: the network was never marked. Directory
/// trouble is no sighting at all, and a rack never marks a network.
#[tokio::test(start_paused = true)]
async fn a_tor_hiccup_at_a_start_does_not_keep_plain_tor_off_the_network() {
    let mut net = Net { relays: Some(Boots::StallsAt(2)), network: Some("home".into()), ..Net::default() };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(5)), Boots::In(30)));
    let f = fake(net);
    let mem = memory("hiccup");
    let path = mem.path().to_path_buf();
    let r = until(&f, steps(false), mem, |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("snowflake"));
    let lines = f.net.lock().unwrap().lines.clone();
    // The hiccup is over at the next start.
    let f2 =
        fake(Net { relays: Some(Boots::In(10)), network: Some("home".into()), lines: lines.clone(), ..Net::default() });
    let r2 = until(&f2, steps(false), Memory::at(&path), |r| r.via.is_some()).await;
    assert_eq!(ways(&r2)[0], ("relays", AttemptState::Connected));
    let m = Memory::at(&path);
    let k = m.key("home").unwrap();
    let after = m.get(&k).unwrap();
    assert!(!after.relays_blocked && after.block_seen.is_empty() && after.relays_ok_unix.is_some());

    // Missing microdescriptors (Arti's "directory did not download") are
    // Tor's trouble: no sighting, however often.
    let mut net =
        Net { relays: Some(Boots::StallsAt(40)), network: Some("cafe".into()), lines: lines.clone(), ..Net::default() };
    net.blockage = Some(Blockage::Other);
    let f3 = fake(net);
    let mem3 = memory("hiccup-dir");
    let p3 = mem3.path().to_path_buf();
    until(&f3, steps(false), mem3, |r| r.via.is_some()).await;
    let m3 = Memory::at(&p3);
    assert!(m3.get(&m3.key("cafe").unwrap()).unwrap().block_seen.is_empty());

    // A rack: two sightings apart, and the relays are still tried first.
    let rack = || Steps { marks_blocks: false, ..steps(false) };
    let net =
        Net { relays: Some(Boots::StallsAt(2)), network: Some("dc".into()), lines: lines.clone(), ..Net::default() };
    let f5 = fake(net);
    let mem5 = memory("hiccup-rack");
    let p5 = mem5.path().to_path_buf();
    let k5 = mem5.key("dc").unwrap();
    let old = super::super::memory::unix_of(std::time::SystemTime::now()) - 3600;
    mem5.put(
        &k5,
        Remembered {
            relays_blocked: true,
            blocked_since: Some(old),
            block_seen: vec![old - 3600, old],
            ..Remembered::default()
        },
    );
    let r5 = until(&f5, rack(), mem5, |r| r.via.is_some()).await;
    assert_eq!(ways(&r5)[0], ("relays", AttemptState::Failed), "a rack tries the relays first");
    let m5 = Memory::at(&p5);
    assert_eq!(m5.get(&k5).unwrap().block_seen, vec![old - 3600, old], "and adds no sighting");
}

/// Always use a bridge: Tor's relays are never tried. Snowflake, first in
/// its step, goes to Tor before obfs4 that answered sooner.
#[tokio::test(start_paused = true)]
async fn always_a_bridge_never_tries_the_relays() {
    let mut net = Net { relays: Some(Boots::In(5)), network: Some("n".into()), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Ok(Duration::from_millis(800)), Boots::In(40)));
    net.lines.insert(OBFS4_B.into(), (Ok(Duration::from_millis(300)), Boots::In(40)));
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(9)), Boots::In(40)));
    let f = fake(net);
    let r = until(&f, steps(true), memory("always"), |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("snowflake"));
    assert!(!r.attempts.iter().any(|a| a.way == "relays"));
    assert_eq!(f.seen.lock().unwrap().checks, 1);
}

/// When Snowflake does not answer, the fastest obfs4 line goes to Tor, with
/// obfs4's shorter stall: a line stuck at 15% is left after 45 s.
#[tokio::test(start_paused = true)]
async fn obfs4_goes_when_snowflake_does_not_and_a_stuck_line_is_left_soon() {
    let mut net = Net { relays: Some(Boots::In(5)), network: Some("n".into()), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Ok(Duration::from_millis(800)), Boots::In(40)));
    net.lines.insert(OBFS4_B.into(), (Ok(Duration::from_millis(300)), Boots::StallsAt(15)));
    net.lines.insert(SNOW.into(), (Err(ProbeFail::Other("failed".into())), Boots::In(40)));
    let f = fake(net);
    let mut s = steps(true);
    s.stall_secs.insert("obfs4".into(), 45);
    let started = Instant::now();
    let r = until(&f, s, memory("obfs4short"), |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("obfs4"));
    assert_eq!(f.seen.lock().unwrap().using.as_deref(), Some(OBFS4_A), "B stalled, then A");
    let t = started.elapsed().as_secs();
    // B (the fastest) stalls for 45 s; A is asked again and connects in 40 s.
    assert!((85..=100).contains(&t), "{t} s");
}

/// No internet: the status says so, no bridge is tried, and once it is
/// back the round starts again from Tor's relays.
#[tokio::test(start_paused = true)]
async fn no_internet_waits_instead_of_burning_the_bridges() {
    let net = Net {
        relays: Some(Boots::StallsAt(0)),
        network: Some("n".into()),
        checks: vec![Err(NetState::Offline), Err(NetState::Offline), Err(NetState::Portal)],
        ..Net::default()
    };
    let f = fake(net);
    let r = until(&f, steps(false), memory("offline"), |r| r.network == Some(NetState::Portal)).await;
    assert_eq!(ways(&r)[0], ("relays", AttemptState::Failed));
    assert!(f.seen.lock().unwrap().probes.is_empty(), "no bridge tried while offline");
    let saw_offline = f.seen.lock().unwrap().reports.iter().any(|r| r.network == Some(NetState::Offline));
    assert!(saw_offline);
    // Online again: relays first, then (still blocked) the bridges.
    f.net.lock().unwrap().relays = Some(Boots::In(10));
    let r = until(&f, steps(false), memory("offline2"), |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("relays"));
    assert_eq!(r.network, None);
}

/// A bootstrap that keeps moving is not cut off at the minute: time is
/// added while it moves, up to the cap.
#[tokio::test(start_paused = true)]
async fn a_slow_bootstrap_that_keeps_moving_is_given_time() {
    let f = fake(Net { relays: Some(Boots::In(400)), network: Some("slow".into()), ..Net::default() });
    let r = until(&f, steps(false), memory("slow"), |r| r.via.is_some() || r.blocked).await;
    assert_eq!(r.via.as_deref(), Some("relays"), "{:?}", ways(&r));
}

/// Every way fails: BLOCKED, each with its reason, and a time to start
/// again.
#[tokio::test(start_paused = true)]
async fn when_every_way_fails_the_next_try_is_set() {
    let mut net = Net { relays: Some(Boots::StallsAt(0)), network: Some("n".into()), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Err(ProbeFail::Timeout), Boots::In(1)));
    // It answers lyrebird, then Tor stalls on it.
    net.lines.insert(OBFS4_B.into(), (Ok(Duration::from_secs(1)), Boots::StallsAt(40)));
    net.lines.insert(SNOW.into(), (Err(ProbeFail::Other("failed".into())), Boots::In(1)));
    let f = fake(net);
    let r = until(&f, steps(false), memory("allfail"), |r| r.next_try.is_some()).await;
    assert!(r.blocked);
    assert!(r.attempts.iter().all(|a| a.state == AttemptState::Failed), "{:?}", ways(&r));
    // Snowflake failed at once; obfs4: one line timed out, the other
    // reached 40% and stalled, and equal counts say timed out.
    assert_eq!(r.attempts[1].way, "snowflake");
    assert_eq!(r.attempts[1].reason.as_deref(), Some("OTHER"));
    assert_eq!(r.attempts[1].detail.as_deref(), Some("failed"));
    assert_eq!(r.attempts[2].reason.as_deref(), Some("TIMEOUT"));
    let tried = f.seen.lock().unwrap().probes.clone();
    assert_eq!(tried.iter().filter(|l| l.as_str() == OBFS4_A).count(), 2, "cancelled once, tried again after B");
}

/// Without lyrebird (a build from source), the bridges fail at once with
/// what is missing.
#[tokio::test(start_paused = true)]
async fn without_the_bridge_program_the_bridges_say_so() {
    let f =
        fake(Net { relays: Some(Boots::StallsAt(0)), network: Some("n".into()), no_lyrebird: true, ..Net::default() });
    let r = until(&f, steps(false), memory("nolyre"), |r| r.next_try.is_some()).await;
    assert_eq!(r.attempts[1].detail.as_deref(), Some("the bridge program did not start"));
}

/// The built-in bridges fail; the Tor Project's bridge service gives a
/// WebTunnel line that connects (D163). Its row is its own, the way is the
/// line's, and the next start goes straight to it.
#[tokio::test(start_paused = true)]
async fn the_bridge_service_comes_after_the_built_in_bridges() {
    const WT: &str =
        "webtunnel [2001:db8::1]:443 3123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/a ver=0.0.1";
    let mut net = Net { relays: Some(Boots::StallsAt(0)), network: Some("n".into()), ..Net::default() };
    net.lines.insert(OBFS4_A.into(), (Err(ProbeFail::Refused), Boots::In(1)));
    net.lines.insert(OBFS4_B.into(), (Err(ProbeFail::Refused), Boots::In(1)));
    net.lines.insert(SNOW.into(), (Err(ProbeFail::Timeout), Boots::In(1)));
    net.lines.insert(WT.into(), (Ok(Duration::from_secs(2)), Boots::In(30)));
    net.moat = Some(Ok(vec![WT.to_string()]));
    let f = fake(net);
    let mut s = steps(false);
    s.moat = true;
    let mem = memory("moat");
    let path = mem.path().to_path_buf();
    let r = until(&f, s.clone(), mem, |r| r.via.is_some() || r.next_try.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("webtunnel"));
    assert_eq!(
        ways(&r),
        vec![
            ("relays", AttemptState::Failed),
            ("snowflake", AttemptState::Failed),
            ("obfs4", AttemptState::Failed),
            ("moat", AttemptState::Connected)
        ]
    );
    assert_eq!(f.seen.lock().unwrap().moats, 1);
    // The next start: the relays once more (one failed try marks no
    // network, B141), then the WebTunnel line, remembered.
    let lines = f.net.lock().unwrap().lines.clone();
    let f2 = fake(Net { lines, network: Some("n".into()), ..Net::default() });
    let r2 = until(&f2, s, Memory::at(&path), |r| r.via.is_some()).await;
    assert_eq!(r2.attempts[0].way, "relays");
    assert_eq!((r2.attempts[1].way.as_str(), r2.attempts[1].remembered), ("webtunnel", true));
    assert_eq!(f2.seen.lock().unwrap().moats, 0);
}

/// Switched off, the bridge service is never asked and has no row.
#[tokio::test(start_paused = true)]
async fn the_bridge_service_switched_off_is_not_asked() {
    let mut net = Net { relays: Some(Boots::StallsAt(0)), network: Some("n".into()), ..Net::default() };
    net.moat = Some(Ok(vec![]));
    let f = fake(net);
    let r = until(&f, steps(false), memory("nomoat"), |r| r.next_try.is_some()).await;
    assert!(!r.attempts.iter().any(|a| a.way == "moat"));
    assert_eq!(f.seen.lock().unwrap().moats, 0);
}

/// A network whose names do not resolve reads as offline for good; after
/// three minutes the bridges are tried anyway (lines by address need no
/// name).
#[tokio::test(start_paused = true)]
async fn offline_for_long_tries_the_bridges_anyway() {
    let mut net = Net {
        relays: Some(Boots::StallsAt(0)),
        network: Some("n".into()),
        checks: vec![Err(NetState::Offline); 200],
        ..Net::default()
    };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(5)), Boots::In(20)));
    let f = fake(net);
    let started = Instant::now();
    let r = until(&f, steps(false), memory("dns"), |r| r.via.is_some()).await;
    assert_eq!(r.via.as_deref(), Some("snowflake"));
    assert_eq!(r.network, None);
    let t = started.elapsed().as_secs();
    assert!((255..=315).contains(&t), "relays 75 s, offline 180 s, then the bridge: {t} s");
}

/// A sign-in page is waited for as long as it shows: no bridge is tried.
#[tokio::test(start_paused = true)]
async fn a_sign_in_page_is_waited_for() {
    let net = Net {
        relays: Some(Boots::StallsAt(0)),
        network: Some("n".into()),
        checks: vec![Err(NetState::Portal); 1000],
        ..Net::default()
    };
    let f = fake(net);
    // An hour of it.
    let r = until(&f, steps(false), memory("portal"), |_| false).await;
    assert_eq!(r.network, Some(NetState::Portal));
    assert!(f.seen.lock().unwrap().probes.is_empty(), "no bridge behind a sign-in page");
}

/// The Tor report (rc.10): each way says how far it got: for a bridge way
/// the lines tried and how many answered the bridge program, for every way
/// the percentage Tor reached on it and what Arti said held it up.
#[tokio::test(start_paused = true)]
async fn each_way_says_how_far_it_got() {
    let mut net = Net { relays: Some(Boots::StallsAt(0)), blockage: Some(Blockage::Filtering), ..Net::default() };
    net.lines.insert(SNOW.into(), (Err(ProbeFail::Timeout), Boots::In(10)));
    net.lines.insert(OBFS4_A.into(), (Ok(Duration::from_secs(1)), Boots::StallsAt(15)));
    net.lines.insert(OBFS4_B.into(), (Err(ProbeFail::Refused), Boots::In(10)));
    let f = fake(net);
    let r = until(&f, steps(false), memory("depth"), |r| {
        !r.attempts.is_empty() && r.attempts.iter().all(|a| a.state == AttemptState::Failed)
    })
    .await;
    let row = |w: &str| r.attempts.iter().find(|a| a.way == w).cloned().unwrap();
    let relays = row("relays");
    assert_eq!((relays.tried, relays.answered, relays.percent, relays.stuck), (0, 0, 0, Some(Blockage::Filtering)));
    let snow = row("snowflake");
    assert_eq!((snow.tried, snow.answered, snow.percent), (1, 0, 0), "{snow:?}");
    let obfs4 = row("obfs4");
    assert_eq!(
        (obfs4.tried, obfs4.answered, obfs4.percent, obfs4.stuck),
        (2, 1, 15, Some(Blockage::Filtering)),
        "{obfs4:?}"
    );
}

/// A way that connects reached 100%.
#[tokio::test(start_paused = true)]
async fn a_way_that_connects_reached_a_hundred() {
    let mut net = Net { relays: Some(Boots::StallsAt(0)), ..Net::default() };
    net.lines.insert(SNOW.into(), (Ok(Duration::from_secs(2)), Boots::In(10)));
    let f = fake(net);
    let r = until(&f, steps(false), memory("depth-ok"), |r| r.via.is_some()).await;
    let snow = r.attempts.iter().find(|a| a.way == "snowflake").cloned().unwrap();
    assert_eq!((snow.state, snow.tried, snow.answered, snow.percent), (AttemptState::Connected, 1, 1, 100), "{snow:?}");
    let relays = r.attempts.iter().find(|a| a.way == "relays").cloned().unwrap();
    assert_eq!((relays.percent, relays.stuck), (0, Some(Blockage::Offline)));
}
