//! B101: a joiner whose first peer stopped answering, with every answer
//! slow, as an rc.6 home joiner through Tor was:
//! the one peer connected 16 s after start stopped answering, three more
//! connected 10 s later, and the walk waited about 7 minutes for the first
//! one; the signers of the eight days before the agreed one then took 12.6
//! minutes.
//!
//! Scaled ten times down: every answer takes 300 ms (a Tor round trip of
//! about 3 s), the silent peer holds each request for the host's timeout
//! (6 s, the host's 60 s), and the other three connect 1 s after the
//! joiner starts. The joiner asks through node-net's client, as `validator
//! run` wires it, with a checkpoint (one peer is enough, as on mainnet) and
//! no grants of its own (it fetches them, as a fresh install does).
//!
//! `cargo test -p node --test join_slow_peer -- --nocapture` prints the
//! times of the walk's stages.

mod common;

use common::*;
use node_api::ports::{HistoryPeers, InboundValidator, NetEvent, NetStatus, Network, PeerRef, SyncServer, TopicKind};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::PortError;
use protocol::messages::{boundary, History};
use protocol::reports::Served;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Every answer takes this long.
const RTT: Duration = Duration::from_millis(300);
/// The silent peer holds a request this long, at most, then fails.
const HOST_TIMEOUT: Duration = Duration::from_secs(6);

/// The joiner's view of the bus: `silent` answers after [`RTT`] until
/// `silent_from` and from then on holds every request and fails, the others
/// answer after [`RTT`], and `late` are neither connected nor announced
/// before `late_from`.
struct SlowNet {
    inner: Arc<dyn Network>,
    made: Instant,
    silent: PeerRef,
    silent_from: Duration,
    late: Vec<PeerRef>,
    late_from: Duration,
    held: Mutex<Vec<NetEvent>>,
    /// The requests the silent peer held go into the walk's trace too.
    trace: Arc<Mutex<Trace>>,
}

impl SlowNet {
    fn arrived(&self) -> bool {
        self.made.elapsed() >= self.late_from
    }
}

impl Network for SlowNet {
    fn start(&self, v: Arc<dyn InboundValidator>, s: Arc<dyn SyncServer>) -> Result<(), PortError> {
        self.inner.start(v, s)
    }
    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        self.inner.publish(topic, ce)
    }
    fn request(&self, p: &PeerRef, r: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
        if *p == self.silent && self.made.elapsed() >= self.silent_from {
            let t = Instant::now();
            std::thread::sleep(timeout.min(HOST_TIMEOUT));
            let kind = format!("{r:?}");
            let kind = kind.split(['(', '{', ' ']).next().unwrap_or_default();
            let mut tr = self.trace.lock().unwrap();
            let at = t.duration_since(tr.first.unwrap_or(self.made)).as_secs_f64();
            tr.calls.push((at, format!("{kind} held by the silent peer"), t.elapsed().as_secs_f64()));
            return Err(PortError::Unavailable("request timed out".into()));
        }
        if self.late.contains(p) && !self.arrived() {
            return Err(PortError::Unavailable("not connected".into()));
        }
        std::thread::sleep(RTT.min(timeout));
        self.inner.request(p, r, timeout)
    }
    fn peers(&self) -> Vec<PeerRef> {
        let arrived = self.arrived();
        self.inner.peers().into_iter().filter(|p| arrived || !self.late.contains(p)).collect()
    }
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        if self.arrived() {
            if let Some(e) = self.held.lock().unwrap().pop() {
                return Some(e);
            }
        }
        match self.inner.next_event(max_wait)? {
            NetEvent::PeerConnected(p) if self.late.contains(&p) && !self.arrived() => {
                self.held.lock().unwrap().push(NetEvent::PeerConnected(p));
                None
            }
            e => Some(e),
        }
    }
    fn status(&self) -> NetStatus {
        let mut s = self.inner.status();
        s.peers = self.peers().len() as u32;
        s
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
}

/// node-net's rounds, as `validator run` wires them; the sim's bundle, in
/// its own encoding, by this crate's pages. The download is not measured:
/// these pages ask one peer after another, where `validator run`'s download
/// takes over from the peers that connected later (node-net's own test).
struct Rounds {
    rounds: node_net::HistoryClient,
    pages: node::history::PeersHistory,
    trace: Arc<Mutex<Trace>>,
}

/// The walk's calls, as they ended, and the requests the silent peer held.
#[derive(Default)]
struct Trace {
    /// When the walk first asked, and when its last call (the machines
    /// that served it, asked once it has everything) ended.
    first: Option<Instant>,
    last: Option<Instant>,
    /// The time the bundle took, left out of the walk's.
    bundle: Duration,
    /// Each call, from the walk's first question: when it began, what it
    /// was and how long it took.
    calls: Vec<(f64, String, f64)>,
}

impl Trace {
    fn calls(&self) -> String {
        self.calls.iter().map(|(at, what, took)| format!("  at {at:.1} s {what}: {took:.2} s\n")).collect()
    }
}

fn timed<T>(trace: &Mutex<Trace>, what: &str, f: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let first = *trace.lock().unwrap().first.get_or_insert(t);
    let out = f();
    let mut tr = trace.lock().unwrap();
    tr.calls.push((t.duration_since(first).as_secs_f64(), what.to_string(), t.elapsed().as_secs_f64()));
    if what == "bundle" {
        tr.bundle += t.elapsed();
    }
    out
}

impl HistoryPeers for Rounds {
    fn served(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        timed(&self.trace, &format!("served({day})"), || self.rounds.served(day, peers))
    }
    fn served_or_short(&self, day: u32, peers: usize) -> Result<Vec<Served>, node_api::ports::HistoryError> {
        timed(&self.trace, &format!("served({day})"), || self.rounds.served_or_short(day, peers))
    }
    fn signers(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        timed(&self.trace, &format!("signers({day})"), || self.rounds.signers(day, peers))
    }
    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError> {
        // As `validator run`'s download: a failed one goes on with the
        // peers connected by then (these pages only try those connected
        // when they start). Without it the walk ran twice on a CI runner
        // whose bundle began before the other peers connected.
        timed(&self.trace, "bundle", || {
            let mut r = self.pages.bundle(history);
            for _ in 0..3 {
                if r.is_ok() {
                    break;
                }
                r = self.pages.bundle(history);
            }
            r
        })
    }
    fn sources(&self, day: u32) -> Vec<node_api::ports::HistorySource> {
        let out = timed(&self.trace, "sources", || self.rounds.sources(day));
        self.trace.lock().unwrap().last = Some(Instant::now());
        out
    }
}

/// Node `i`'s view of cycle `day` as a history checkpoint.
fn checkpoint_of(sim: &Sim, i: usize, day: u32) -> String {
    let r = sim.record(i, day);
    let cert = r.certificate.as_ref().expect("a certificate");
    format!(
        "{day}:{}:{}:{}:{}:{}",
        r.header.as_ref().unwrap().cutoff_number,
        r.history_root.as_ref().unwrap(),
        r.history_count.unwrap(),
        r.cycle_root.as_ref().unwrap(),
        cert.roster_root
    )
}

/// The rc.6 home joiner's walk, scaled: it must take the history and the
/// signers of the days before the agreed one in well under the silent
/// peer's timeouts.
#[test]
fn a_joiner_behind_a_silent_first_peer_takes_its_history_in_seconds() {
    let (walk, calls) = joiner_walk("join-slow", Duration::ZERO, Duration::from_secs(1));
    assert!(walk < Duration::from_secs(25), "the walk took {walk:?}:\n{calls}");
}

/// rc.7's home join through Tor during a rollout: the one peer connected
/// answered, then went silent mid-walk (its sentry restarted), while the
/// others connected later; it waited 19 minutes on that peer. Scaled: the
/// first peer answers for 1 s, the others connect after 2 s.
#[test]
fn a_joiner_whose_peer_goes_silent_mid_walk_takes_the_rest_from_later_peers() {
    let (walk, calls) = joiner_walk("join-restart", Duration::from_secs(1), Duration::from_secs(2));
    assert!(walk < Duration::from_secs(25), "the walk took {walk:?}:\n{calls}");
}

/// The joiner's walk with `peer(0)` silent from `silent_from` and the other
/// three connected from `late_from`: its real time from its first question
/// to its last answer, less the bundle's download, and its calls. It ends
/// holding the history and the signers of the days before the agreed one.
fn joiner_walk(tag: &str, silent_from: Duration, late_from: Duration) -> (Duration, String) {
    // Four nodes and a joiner; the network runs nine days first, so the
    // eight days before the agreed one each have a FINAL certificate.
    let (mut specs, ids, keys) = equal(5, 1_000);
    specs[4].joining = true;
    specs[4].no_grants = true;
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new(tag, specs, ids.clone(), grants);
    let agreed = D0 + 9;
    sim.run_until(after_final(agreed), 900);
    sim.run_until(boundary(agreed + 1) + 600, 600);
    let cp = checkpoint_of(&sim, 0, agreed);
    sim.specs[4].extra = format!("[ethereum.history]\ncheckpoints = [\"{cp}\"]\n");
    let made = Arc::new(Mutex::new(None::<Arc<SlowNet>>));
    let keep = made.clone();
    let trace = Arc::new(Mutex::new(Trace::default()));
    let held_in = trace.clone();
    sim.specs[4].wrap_net = Some(Arc::new(move |inner: Arc<dyn Network>| {
        let n = Arc::new(SlowNet {
            inner,
            made: Instant::now(),
            silent: peer(0),
            silent_from,
            late: vec![peer(1), peer(2), peer(3)],
            late_from,
            held: Mutex::default(),
            trace: held_in.clone(),
        });
        *keep.lock().unwrap() = Some(n.clone());
        n as Arc<dyn Network>
    }));
    let t0 = Instant::now();
    sim.start(4);
    let net: Arc<dyn Network> = made.lock().unwrap().clone().unwrap();
    let rounds = node_net::HistoryClient::new(net.clone(), &[])
        .with_timeout(Duration::from_secs(9))
        .with_first_wait(Duration::from_millis(1_500));
    let pages = node::history::PeersHistory::new(net, Duration::from_secs(9));
    sim.node(4).set_history_peers(Arc::new(Rounds { rounds, pages, trace: trace.clone() }));
    let mut agreed_at = None;
    let mut checked_at = None;
    let mut walked_at = None;
    // Protocol time moves a second per pass, about 100 times real time:
    // the walk's real seconds, not the clock's, are what is measured.
    let mut passes = 0u64;
    let mut last_note = String::new();
    while t0.elapsed() < Duration::from_secs(240) {
        passes += 1;
        sim.clock.advance(1);
        sim.step();
        std::thread::sleep(Duration::from_millis(10));
        let st = sim.node(4).status_api().status();
        let note = st.data.history_note.clone().unwrap_or_default();
        if std::env::var_os("B101_TRACE").is_some() && (passes.is_multiple_of(200) || note != last_note) {
            last_note = note.clone();
            eprintln!(
                "{:>6.1} s {} {:?} {:?} peers {} {note}",
                t0.elapsed().as_secs_f64(),
                st.data.history,
                st.data.history_progress_permille,
                st.data.history_stage,
                st.net.peers
            );
        }
        if agreed_at.is_none() && st.data.history_progress_permille.is_some_and(|p| p >= 100) {
            agreed_at = Some(t0.elapsed());
        }
        if checked_at.is_none() && note.contains("taking the signers") {
            checked_at = Some(t0.elapsed());
        }
        // The walk hands over the machines that served it when it ends.
        if !st.data.history_sources.is_empty() {
            walked_at = Some(t0.elapsed());
            break;
        }
    }
    let _ = (agreed_at, checked_at);
    walked_at.expect("the walk ended");
    // The sim runs a node's jobs one after another in its pass; a node
    // runs them at once. The walk's own time is from its first question
    // to its last answer, less the bundle's download (see `Rounds`).
    let tr = trace.lock().unwrap();
    let (first, last) = (tr.first.expect("the walk asked"), tr.last.expect("the walk ended"));
    let walk = last.duration_since(first).saturating_sub(tr.bundle);
    let calls = tr.calls();
    drop(tr);
    eprintln!(
        "B101 slow-peer walk {tag} (scaled 1:10): first question {:.1} s after start, walk {:.1} s \
         without the bundle's download\n{calls}",
        first.duration_since(t0).as_secs_f64(),
        walk.as_secs_f64()
    );
    // It holds the history and the signers of the days before the agreed
    // one: the next cycles' roots are the others'.
    let target = agreed + 2;
    sim.run_until(after_final(target), 600);
    let st = sim.node(4).status_api().status();
    assert_eq!((st.data.history.as_str(), st.data.history_progress_permille), ("NETWORK_AGREED", Some(1000)));
    assert_eq!(sim.record(4, target).cycle_root, sim.record(1, target).cycle_root);
    (walk, calls)
}
