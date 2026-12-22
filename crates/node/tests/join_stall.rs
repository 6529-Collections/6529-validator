//! A walk that never ends (rc.26; `node::sm::walk_watch`): on 22 Nov a fresh
//! install logged "asking again in 10 minutes" at 12:11 and nothing more
//! about its history for 47 minutes, until a restart took it in 3. The
//! join machine retries on the clock but starts no walk while one runs, and
//! a walk had no end of its own.
//!
//! Here the joiner runs on its own threads, as `validator run` runs it, and
//! its first walk hangs in its first round. After ten minutes with nothing
//! new it is given up, the retry ladder starts the next walk, which waits
//! for the hung one's job; once that job ends its answer is not the new
//! walk's, and the new walk takes the history. A retry that falls due while
//! a slow walk still moves is logged with why.
//!
//! Alone in its test binary: the log is read through a global subscriber.

mod common;

use common::*;
use node_api::ports::HistoryPeers;
use node_api::{Clock, PortError};
use protocol::messages::{boundary, History};
use protocol::reports::Served;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// A writer the test's log subscriber appends to.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Lines {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

/// The node's own client, with two gates: its first round holds until
/// `first` opens (a walk that hangs), and the bundle holds until `bundle`
/// opens, meanwhile showing `leaves` taken (a slow download that moves).
struct Gated {
    inner: node::history::PeersHistory,
    rounds: AtomicU64,
    first: Arc<AtomicBool>,
    bundle: Arc<AtomicBool>,
    leaves: Arc<AtomicU64>,
}

fn wait_for(gate: &AtomicBool) {
    let until = Instant::now() + Duration::from_secs(120);
    while !gate.load(Ordering::SeqCst) && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(20));
    }
}

impl HistoryPeers for Gated {
    fn served(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        if self.rounds.fetch_add(1, Ordering::SeqCst) == 0 {
            wait_for(&self.first);
        }
        self.inner.served(day, peers)
    }
    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError> {
        wait_for(&self.bundle);
        self.inner.bundle(history)
    }
    fn bundle_progress(&self) -> Option<(u64, u64)> {
        (!self.bundle.load(Ordering::SeqCst)).then(|| (self.leaves.load(Ordering::SeqCst), 1_000))
    }
}

/// Opens every gate and stops the joiner when dropped, so a failed
/// assertion ends the test instead of leaving its threads waiting.
struct Release<'a>(Vec<&'a AtomicBool>);

impl Drop for Release<'_> {
    fn drop(&mut self) {
        for flag in &self.0 {
            flag.store(true, Ordering::SeqCst);
        }
    }
}

/// Waits, in real time, for `what` to hold; protocol time stands still
/// meanwhile, and the joiner's passes come about once a second.
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !f() {
        assert!(Instant::now() < deadline, "waited a minute for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_walk_with_nothing_new_for_ten_minutes_is_given_up_and_the_next_takes_the_history() {
    let lines = Lines::default();
    let sink = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    // Four signers, and a joiner that starts once day D0 + 1 is final.
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let mut sim = Sim::new("join-stall", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    sim.start(3);
    // The joiner's first walk starts at once: protocol time stands still
    // until the test moves it.
    let t0 = sim.clock.now();
    let first = Arc::new(AtomicBool::new(false));
    let bundle = Arc::new(AtomicBool::new(false));
    let leaves = Arc::new(AtomicU64::new(0));
    let net = Arc::new(SimNet { i: 3, bus: sim.bus.clone() });
    let gated = Arc::new(Gated {
        inner: node::history::PeersHistory::new(net, Duration::from_secs(5)),
        rounds: AtomicU64::new(0),
        first: first.clone(),
        bundle: bundle.clone(),
        leaves: leaves.clone(),
    });
    sim.node(3).set_history_peers(gated.clone());
    let joiner = sim.nodes[3].take().unwrap();
    let joined = sim.joined[3].clone();
    let stop = AtomicBool::new(false);
    let note = || joiner.status_api().status().data.history_note.unwrap_or_default();
    let has = |s: &str| lines.text().contains(s);
    std::thread::scope(|scope| {
        let _release = Release(vec![&stop, &*first, &*bundle]);
        let running = scope.spawn(|| joiner.run(&stop));
        // Walk 1 hangs in its first round.
        until("walk 1's first round", || gated.rounds.load(Ordering::SeqCst) >= 1);
        std::thread::sleep(Duration::from_secs(2));
        assert!(!has("had nothing new"), "not before ten minutes:\n{}", lines.text());
        // Ten minutes with nothing new: given up, as a failed walk.
        sim.clock.advance(601);
        until("walk 1 given up", || note().contains("had nothing new for 10 minutes, so it was ended"));
        assert!(has("history: the walk that began at "), "{}", lines.text());
        assert!(has("while asking peers for the newest agreed history, so it is ended and asked again"));
        // The ladder's next walk (30 s) waits for walk 1's job.
        sim.clock.advance(31);
        until("walk 2 held", || has("history: the next walk starts once the one given up at "));
        assert_eq!(gated.rounds.load(Ordering::SeqCst), 1, "no second round while walk 1's job runs");
        // Walk 1's round ends: at its next step it stops, and its answer is
        // not walk 2's. Walk 2 goes out, agrees, and its bundle comes slowly.
        first.store(true, Ordering::SeqCst);
        until("walk 1's end", || has("its answer is not used"));
        let agreed = format!("the network agreed on the history of cycle {}", D0 + 1);
        until("walk 2's agreement", || note().contains(&agreed));
        assert!(has("history: the walk given up has stopped; asking peers again"));
        // Its download moves, so it is not given up; its retry falls due at
        // ten minutes and is logged with why.
        sim.clock.advance(400);
        std::thread::sleep(Duration::from_millis(1_500));
        leaves.store(8_192, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(2_500));
        sim.clock.advance(300);
        // Walk 2 began 632 s after walk 1.
        let began = (t0 + 632) % 86_400;
        let skipped = format!(
            "waits: the walk that began at {:02}:{:02} UTC is still taking the history of cycle {} from peers, with \
             nothing new for 5 minutes",
            began / 3600,
            began % 3600 / 60,
            D0 + 1
        );
        until("the skipped retry's line", || has(&skipped));
        assert!(!note().contains("had nothing new"), "a walk that moves is not given up: {}", note());
        // The bundle comes: walk 2 takes the history.
        bundle.store(true, Ordering::SeqCst);
        until("the import", || matches!(*joined.lock().unwrap(), Some((d, _)) if d == D0 + 1));
        until("walk 2's end", || has("history: the network's history of cycle"));
        stop.store(true, Ordering::SeqCst);
        running.join().unwrap().unwrap();
    });
    let text = lines.text();
    assert!(!text.contains("illegal transition: join"), "the machine took every event:\n{text}");
    // In this order.
    let order = [
        "history: the walk that began at ",
        "history: the next walk starts once the one given up at ",
        "its answer is not used",
        "history: the walk given up has stopped; asking peers again",
        "history: the attempt due at ",
    ];
    let mut at = 0;
    for want in order {
        let Some(i) = text[at..].find(want) else { panic!("missing {want:?} after byte {at}:\n{text}") };
        at += i;
    }
}
