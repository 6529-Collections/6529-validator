//! The TDH day bridge on running nodes: each computed day reaches the
//! chain's OwnDays through the feed, derived from the day's records.
//! - The day's TDH_DAILY_APPLY gives the root the daily vote signs under
//!   the daily network's ID (P61 5.3: TdhDay's cycleRoot covers the daily
//!   NETWORK_ID); under another network's ID, a chain's own among them, it
//!   gives another root. The bridge takes no chain ID, so a chain relaunch
//!   (a new chain and its folder, the same grants) leaves the daily
//!   network's ID, its certificates and votes as they were, and the days'
//!   files byte for byte the same.
//! - With the chain halted (its reads blocked for good, or panicking) or
//!   lagging (its applied day far behind), the daily vote is the same
//!   bytes at the same steps as with no bridge.
//!
//! The nodes' computations give headers their records' export gives
//! (`Spec::chain_header`), so the bridge derives real days.

mod common;

use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use chain_node::engine::daily::days::OwnDays;
use chain_node::engine::daily::Daily;
use common::*;
use node::chain_days::Feed;
use node_api::ports::{ChainDays, TopicKind};
use node_api::Clock;

const NODES: usize = 3;
const LAST: u32 = D0 + 2;

type Trace = Vec<(usize, Vec<(usize, TopicKind, Vec<u8>)>)>;
type Days = Vec<(Option<String>, Option<u32>)>;

/// Each node's bridge: its OwnDays and the feed into it.
struct Bridge {
    own: Arc<OwnDays>,
    feed: Arc<Feed>,
    dir: PathBuf,
}

fn bridge(tag: &str, i: usize, genesis: u32) -> Bridge {
    let dir = temp_root(&format!("{tag}-days-{i}"));
    let own = Arc::new(OwnDays::open(dir.clone(), genesis).unwrap());
    // No applied day yet: no file is removed. Tests set their own.
    let feed = Feed::to_own_days(own.clone(), || None).unwrap();
    Bridge { own, feed, dir }
}

/// Three nodes over three days, each with `hooks[i]` as its chain_days: at
/// each step, what was published, then each node's days' roots and
/// certificates.
fn run(tag: &str, hooks: &[Option<Arc<dyn ChainDays>>]) -> (Trace, Days) {
    // On a thread of its own, under a deadline: a hook that blocks the
    // daily path fails the test instead of hanging it.
    let (tag, hooks) = (tag.to_string(), hooks.to_vec());
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(run_now(&tag, &hooks));
    });
    rx.recv_timeout(std::time::Duration::from_secs(300))
        .expect("the run ended within 300 s: the daily path never waited on the bridge")
}

fn run_now(tag: &str, hooks: &[Option<Arc<dyn ChainDays>>]) -> (Trace, Days) {
    let (mut specs, ids, keys) = equal(NODES, 1_000);
    for (i, s) in specs.iter_mut().enumerate() {
        s.chain_days = hooks.get(i).cloned().flatten();
        s.chain_header = true;
    }
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let mut trace = Trace::new();
    let mut seen = 0;
    let end = after_final(LAST);
    let mut step = 0;
    while sim.clock.now() < end {
        sim.run_until((sim.clock.now() + 600).min(end), 600);
        let log = sim.bus.log.lock().unwrap();
        if log.len() > seen {
            trace.push((step, log[seen..].to_vec()));
            seen = log.len();
        }
        drop(log);
        step += 1;
    }
    let mut days = Vec::new();
    for i in 0..NODES {
        for day in D0..=LAST {
            let r = sim.record(i, day);
            days.push((r.cycle_root.clone(), r.certificate.map(|c| c.signing_accounts)));
        }
    }
    for day in D0..=LAST {
        for k in &keys {
            assert!(!sim.published_votes(&kid(k), day).is_empty(), "{tag}: day {day} voted");
        }
    }
    (trace, days)
}

fn hooks(b: &[Bridge]) -> Vec<Option<Arc<dyn ChainDays>>> {
    b.iter().map(|b| Some(b.feed.clone() as Arc<dyn ChainDays>)).collect()
}

/// Waits until each bridge has written `n` days.
fn written(b: &[Bridge], n: u64) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while b.iter().any(|b| b.feed.counts().written < n) {
        let c: Vec<_> = b.iter().map(|b| b.feed.counts()).collect();
        assert!(std::time::Instant::now() < deadline, "{c:?}");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

fn hex32(s: &str) -> [u8; 32] {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..64).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap()
}

/// P61 5.3 and the chain's relaunch on its own NETWORK_ID: the day's item,
/// under the daily network's ID, gives the root each node's daily record
/// and certificate carry; under another network's ID it doesn't. Two
/// relaunches of the chain give the same days, file for file, and the daily
/// path the same bytes as with no bridge.
#[test]
fn the_days_root_is_the_daily_networks_and_a_relaunch_leaves_the_daily_path_alone() {
    let (base, base_days) = run("bridge-off", &[]);
    let first: Vec<Bridge> = (0..NODES).map(|i| bridge("bridge-launch-1", i, D0)).collect();
    let (t1, d1) = run("bridge-launch-1", &hooks(&first));
    assert_eq!(t1, base, "the same bytes at the same steps with the bridge");
    assert_eq!(d1, base_days);
    written(&first, u64::from(LAST - D0 + 1));
    let second: Vec<Bridge> = (0..NODES).map(|i| bridge("bridge-launch-2", i, D0)).collect();
    let (t2, d2) = run("bridge-launch-2", &hooks(&second));
    assert_eq!(t2, base, "a relaunched chain: the daily path's bytes unchanged");
    assert_eq!(d2, base_days, "its roots and certificates unchanged");
    written(&second, u64::from(LAST - D0 + 1));
    // The chain's export root is P53 4.2's cycle root under
    // DAILY_NETWORK_ID, the main daily network's: since the core's cut
    // head it takes no ID, so no caller passes the
    // chain's. A devnet's daily path signs under its own ID, so there the
    // two differ, and on the main network they are one.
    let daily_id = devnet().network_id;
    let on_main = daily_id == chain_tx::ids::DAILY_NETWORK_ID;
    for i in 0..NODES {
        for day in D0..=LAST {
            let own = first[i].own.day(day).unwrap_or_else(|| panic!("node {i} day {day}"));
            let (root, _) = &d1[i * (LAST - D0 + 1) as usize + (day - D0) as usize];
            let signed = hex32(root.as_deref().expect("a root"));
            let export = own.item.daily_cycle_root();
            assert_eq!(
                export == signed,
                on_main,
                "node {i} day {day}: the export root is the daily vote's on the main network alone"
            );
            let a = std::fs::read(first[i].dir.join(format!("{day}.bin"))).unwrap();
            let b = std::fs::read(second[i].dir.join(format!("{day}.bin"))).unwrap();
            assert_eq!(a, b, "node {i} day {day}: a relaunch gives the same day");
        }
    }
}

/// Day 1's condition: with the chain halted or lagging the daily vote is the
/// same bytes at the same steps, and its days are the same.
/// - Halted: the engine reads the bridge makes block for good (the day
///   before from the engine) or panic (the applied day, read before each
///   write). The feed's thread stalls or logs, no day is written (days
///   whose day before isn't held are kept pending, given out to no one),
///   and nothing reaches the daily path.
/// - Lagging: the chain's applied day is 30 days behind. Every day is
///   written and none removed.
#[test]
fn the_daily_vote_is_the_same_with_the_chain_halted_or_lagging() {
    let (base, base_days) = run("bridge-off-2", &[]);

    // Halted. With the genesis day before the first computed one, the
    // first day asks the engine for its day before, and that read never
    // returns; the applied day's read panics.
    let (release, wait) = mpsc::channel::<()>();
    let wait = Arc::new(Mutex::new(wait));
    let halted: Vec<Bridge> = (0..NODES).map(|i| bridge("bridge-halted", i, D0 - 5)).collect();
    for b in &halted {
        let w = wait.clone();
        b.own.set_prev_lists(move |_| {
            let _ = w.lock().unwrap().recv();
            None
        });
        b.own.set_applied(|| panic!("the halted engine's state can't be read"));
    }
    let (t, d) = run("bridge-halted", &hooks(&halted));
    assert_eq!(t, base, "halted: the same bytes at the same steps");
    assert_eq!(d, base_days);
    assert!(halted.iter().all(|b| b.feed.counts().written == 0), "nothing written while the engine is halted");
    drop(release);

    // Halted, the genesis day the first computed one: no day before is
    // asked for, and each write reaches the applied day's read, which
    // panics before anything is written.
    let panicking: Vec<Bridge> = (0..NODES).map(|i| bridge("bridge-halted-0", i, D0)).collect();
    for b in &panicking {
        b.own.set_applied(|| panic!("the halted engine's state can't be read"));
    }
    let (t, d) = run("bridge-halted-0", &hooks(&panicking));
    assert_eq!(t, base, "halted, panicking reads: the same bytes at the same steps");
    assert_eq!(d, base_days);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while panicking.iter().any(|b| b.feed.counts().failed == 0) {
        assert!(std::time::Instant::now() < deadline, "each feed's write reached the applied day's read");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    for b in &panicking {
        assert!(!b.dir.join(format!("{D0}.bin")).exists(), "the read comes first: nothing written");
        // The days after it, whose day before isn't held, are kept pending
        // (their write reads nothing of the engine), and given out to no one.
        assert_eq!(b.feed.counts().written, 0);
        assert_eq!(b.feed.counts().pending, u64::from(LAST - D0));
        assert_eq!(b.own.pending(), (D0 + 1..=LAST).collect::<Vec<_>>());
        assert!((D0..=LAST).all(|d| b.own.day(d).is_none()));
    }

    // Lagging.
    let lagging: Vec<Bridge> = (0..NODES).map(|i| bridge("bridge-lagging", i, D0)).collect();
    for b in &lagging {
        b.own.set_applied(|| Some(D0 - 30));
    }
    let (t, d) = run("bridge-lagging", &hooks(&lagging));
    assert_eq!(t, base, "lagging: the same bytes at the same steps");
    assert_eq!(d, base_days);
    written(&lagging, u64::from(LAST - D0 + 1));
    for b in &lagging {
        for day in D0..=LAST {
            assert!(b.dir.join(format!("{day}.bin")).exists(), "{day} kept while the chain lags");
        }
    }
}
