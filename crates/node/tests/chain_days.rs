//! The 6529 chain's TDH day bridge never touches the daily vote: with the
//! hook on, and with the chain side panicking, refusing every day or
//! stalled for good, every node publishes the same bytes at the same step
//! as with no hook, and its days' roots and certificates are the same.

mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use common::*;
use node::chain_days::{Feed, Job, Made, Write, TRIES};
use node_api::ports::ChainDays;
use node_api::ports::TopicKind;
use node_api::types::ComputedCycle;
use node_api::Clock;

const NODES: usize = 3;
const LAST: u32 = D0 + 2;

/// What one run published: at each step, the bus log's new entries.
type Trace = Vec<(usize, Vec<(usize, TopicKind, Vec<u8>)>)>;
/// Each node's days: the cycle root and the certificate's signing accounts.
type Days = Vec<(Option<String>, Option<u32>)>;

fn run(tag: &str, hook: Option<Arc<dyn ChainDays>>) -> (Trace, Days) {
    // On a thread of its own, under a deadline: a hook that blocks the
    // daily path fails the test instead of hanging it.
    let tag = tag.to_string();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(run_now(&tag, hook));
    });
    rx.recv_timeout(std::time::Duration::from_secs(300))
        .expect("the run ended within 300 s: the daily path never waited on the hook")
}

fn run_now(tag: &str, hook: Option<Arc<dyn ChainDays>>) -> (Trace, Days) {
    let (mut specs, ids, keys) = equal(NODES, 1_000);
    for s in &mut specs {
        s.chain_days = hook.clone();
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

/// A hook that counts each day it is given, then panics.
struct Panics(AtomicU64);

impl ChainDays for Panics {
    fn computed(&self, _: &ComputedCycle, _: commit::tdh::Sinks) {
        self.0.fetch_add(1, Ordering::SeqCst);
        panic!("the chain side panicked");
    }
}

#[test]
fn the_daily_vote_is_the_same_with_the_hook_failing_panicking_or_stalled() {
    let (base, base_days) = run("chain-days-off", None);
    assert!(!base.is_empty());

    // The chain side panics in the driver's own call.
    let panics = Arc::new(Panics(AtomicU64::new(0)));
    let (t, d) = run("chain-days-panic", Some(panics.clone()));
    assert_eq!(t, base, "panicking: the same bytes at the same steps");
    assert_eq!(d, base_days);
    assert!(panics.0.load(Ordering::SeqCst) >= u64::from(LAST - D0 + 1), "the hook ran each day");

    // The chain side refuses every day on its own thread.
    let refusing = Feed::start(|_| Made::Refused("refused".into())).unwrap();
    let (t, d) = run("chain-days-refuse", Some(refusing.clone()));
    assert_eq!(t, base, "refusing: the same bytes at the same steps");
    assert_eq!(d, base_days);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while refusing.counts().failed < u64::from(LAST - D0 + 1) {
        assert!(std::time::Instant::now() < deadline, "the feed's thread refused each day: {:?}", refusing.counts());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }

    // The chain side is stalled for good: its first write never returns.
    let (release, wait) = mpsc::channel::<()>();
    let wait = Arc::new(Mutex::new(wait));
    let stalled = Feed::start(move |_| {
        let wait = wait.clone();
        Made::Write(Box::new(move || {
            let _ = wait.lock().unwrap().recv();
            Ok(())
        }))
    })
    .unwrap();
    let (t, d) = run("chain-days-stall", Some(stalled.clone()));
    assert_eq!(t, base, "stalled: the same bytes at the same steps");
    assert_eq!(d, base_days);
    let c = stalled.counts();
    assert!(c.dropped >= 1, "a full queue dropped days, never waited: {c:?}");
    drop(release);
}

/// A computed day whose records carry delegation events reaches the
/// feed's handler, on the feed's own thread.
#[test]
fn a_computed_day_reaches_the_feed() {
    let taken = Arc::new(AtomicU64::new(0));
    let t = taken.clone();
    let feed = Feed::start(move |_| {
        t.fetch_add(1, Ordering::SeqCst);
        Made::Write(Box::new(|| Ok(())))
    })
    .unwrap();
    let (mut specs, ids, keys) = equal(1, 1_000);
    specs[0].chain_days = Some(feed.clone());
    let mut sim = Sim::new("chain-days-reach", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while feed.counts().written == 0 {
        assert!(std::time::Instant::now() < deadline, "{:?}", feed.counts());
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert_eq!(feed.counts().skipped, 0);
    assert!(taken.load(Ordering::SeqCst) >= 1);
}

fn job(day: u32) -> Job {
    let registry = tdh_core::registry::Registry::v1_0();
    let output = tdh_core::snapshot::compute(&tdh_core::snapshot::CycleInput::default(), &registry).unwrap();
    Job {
        header: header(day, false, 1_000),
        records: Arc::new(node_api::types::ComputedRecords {
            output,
            transfers: vec![],
            registry,
            delegation_events: Some(Arc::new(Vec::new())),
        }),
        events: Arc::new(Vec::new()),
        prev_cutoff: 0,
        sinks: commit::tdh::Sinks::Kept,
    }
}

fn wait_for(feed: &Feed, done: impl Fn(&node::chain_days::Counts) -> bool) -> node::chain_days::Counts {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let c = feed.counts();
        if done(&c) {
            return c;
        }
        assert!(std::time::Instant::now() < deadline, "{c:?}");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

/// A disk error keeps back the day's write, which holds the derived day
/// alone, and runs it again with backoff until it is kept; a refusal is for
/// good, never tried again.
#[test]
fn a_disk_error_is_tried_again_until_the_day_is_kept() {
    let tries = Arc::new(AtomicU64::new(0));
    let t = tries.clone();
    let feed = Feed::start_with(
        move |_| {
            let t = t.clone();
            let write: Write = Box::new(move || match t.fetch_add(1, Ordering::SeqCst) {
                0..=1 => Err("disk full".into()),
                _ => Ok(()),
            });
            Made::Write(write)
        },
        std::time::Duration::from_millis(5),
        std::time::Duration::from_millis(20),
    )
    .unwrap();
    feed.queue(job(D0));
    let c = wait_for(&feed, |c| c.written == 1);
    assert_eq!((c.retries, c.failed), (2, 0), "the first write and two tries again");
    assert_eq!(tries.load(Ordering::SeqCst), 3);

    let refused = Arc::new(AtomicU64::new(0));
    let r = refused.clone();
    let feed = Feed::start_with(
        move |_| {
            r.fetch_add(1, Ordering::SeqCst);
            Made::Refused("no day".into())
        },
        std::time::Duration::from_millis(5),
        std::time::Duration::from_millis(20),
    )
    .unwrap();
    feed.queue(job(D0));
    wait_for(&feed, |c| c.failed == 1);
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!((refused.load(Ordering::SeqCst), feed.counts().retries), (1, 0));
}

/// One day is kept back at most: a second day that fails for now while one
/// waits is let go; a day still failing after TRIES tries is let go too,
/// and the feed takes later days as before.
#[test]
fn one_day_is_kept_back_at_most_and_for_tries_at_most() {
    let feed = Feed::start_with(
        |j: &Job| {
            if j.header.cycle_day < D0 + 2 {
                Made::Write(Box::new(|| Err("disk error".into())))
            } else {
                Made::Write(Box::new(|| Ok(())))
            }
        },
        std::time::Duration::from_millis(1),
        std::time::Duration::from_millis(4),
    )
    .unwrap();
    feed.queue(job(D0));
    // D0 is kept back once it is tried again; then D0 + 1 comes.
    wait_for(&feed, |c| c.retries >= 1);
    feed.queue(job(D0 + 1));
    let c = wait_for(&feed, |c| c.failed == 2);
    assert_eq!(c.retries, u64::from(TRIES) - 1, "D0 tried {TRIES} times in all, D0 + 1 let go at once");
    feed.queue(job(D0 + 2));
    wait_for(&feed, |c| c.written == 1);
}

/// A stalled write holds no day's records. The day's
/// records go before its write runs, and the one queued day behind it is
/// all the feed holds; a day past that is dropped, never waited for.
#[test]
fn a_stalled_write_holds_no_records() {
    let (release, wait) = mpsc::channel::<()>();
    let wait = Arc::new(Mutex::new(wait));
    let written = Arc::new(AtomicU64::new(0));
    let (w, n) = (wait.clone(), written.clone());
    let feed = Feed::start(move |_| {
        let (w, n) = (w.clone(), n.clone());
        Made::Write(Box::new(move || {
            let _ = w.lock().unwrap().recv();
            n.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }))
    })
    .unwrap();
    let (first, second, third) = (job(D0), job(D0 + 1), job(D0 + 2));
    let weak = [Arc::downgrade(&first.records), Arc::downgrade(&second.records), Arc::downgrade(&third.records)];
    feed.queue(first);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while weak[0].upgrade().is_some() {
        assert!(std::time::Instant::now() < deadline, "the first day's records still held");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    // The first write is stalled now: its day's records are gone.
    feed.queue(second);
    feed.queue(third);
    assert!(weak[1].upgrade().is_some(), "the one queued day's records, while it waits");
    assert!(weak[2].upgrade().is_none(), "a day past the queue is dropped at once");
    assert_eq!(feed.counts().dropped, 1);
    assert_eq!(written.load(Ordering::SeqCst), 0, "the write is stalled");
    drop(release);
    wait_for(&feed, |c| c.written == 2);
    assert!(weak[1].upgrade().is_none());
}

/// Day `day` computed the daily path's way from a TDH vector's cycle (as
/// chain-node's daily_days tests do), one event in its own window and the
/// cutoff moved a day's blocks a day, as a feed's job.
fn real_job(genesis: u32, day: u32) -> Job {
    use commit::tdh::{build_export, rule_id, CycleHeader, Sinks};
    use tdh_core::consolidation::{DelegationEvent, EventKind};
    use tdh_core::registry::{Registry, ALL_COLLECTIONS};
    use tdh_core::snapshot::{compute, CycleInput};
    let path = format!("{}/../../vectors/tdh/23-identity-sums.json", env!("CARGO_MANIFEST_DIR"));
    let (reg, mut input): (Registry, CycleInput) =
        tdh_core::vectors::load_cycle(std::path::Path::new(&path)).expect("format").expect("cycle");
    for e in &mut input.delegation_events {
        e.timestamp.get_or_insert(0);
    }
    let shift = u64::from(day + 1 - genesis) * 7_200;
    input.cutoff_block += shift;
    input.cutoff_timestamp += shift * 12;
    let prev_cutoff = input.cutoff_block - 7_200;
    let w = |i: u32| chain_tx::testing::Wallet::from_seed(format!("c1-days-{i}").as_bytes()).address();
    input.delegation_events.push(DelegationEvent {
        position: (prev_cutoff + 1, 0, 0),
        kind: EventKind::Register,
        w1: tdh_core::types::Address(w(day)),
        w2: tdh_core::types::Address(w(day + 1)),
        collection: ALL_COLLECTIONS,
        use_case: reg.consolidation_use_case,
        timestamp: Some(input.cutoff_timestamp - 60),
    });
    let output = compute(&input, &reg).expect("tdh-core");
    let export = build_export(&output, &reg, Sinks::Kept).expect("export");
    let rule = rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
    let header = CycleHeader::new(day, rule, (input.cutoff_block, [3; 32], input.cutoff_timestamp), &export).unwrap();
    let events = Arc::new(input.delegation_events);
    Job {
        header,
        records: Arc::new(node_api::types::ComputedRecords {
            output,
            transfers: vec![],
            registry: reg,
            delegation_events: Some(events.clone()),
        }),
        events,
        prev_cutoff,
        sinks: Sinks::Kept,
    }
}

/// The feed into OwnDays keeps a day whose day before isn't held pending,
/// as a new validator's first days are, and its thread finishes it once the
/// engine has applied the day before: the same day as a node's that
/// computed both. Before, the day was refused for good.
#[test]
fn the_feed_keeps_a_new_validators_first_day_pending_and_finishes_it() {
    use chain_node::engine::daily::days::OwnDays;
    use chain_node::engine::daily::Daily;
    const G: u32 = 20_771;
    let root = TempRoot::new("feed-pending");
    let both = Arc::new(OwnDays::open(root.join("both"), G).unwrap());
    let fed = Feed::to_own_days(both.clone(), || None).unwrap();
    fed.queue(real_job(G, G));
    wait_for(&fed, |c| c.written == 1);
    fed.queue(real_job(G, G + 1));
    wait_for(&fed, |c| c.written == 2);
    let (first, second) = (both.day(G).unwrap(), both.day(G + 1).unwrap());
    let only = Arc::new(OwnDays::open(root.join("only"), G).unwrap());
    let feed = Feed::to_own_days_every(only.clone(), || None, None, std::time::Duration::from_millis(20)).unwrap();
    feed.queue(real_job(G, G + 1));
    let c = wait_for(&feed, |c| c.pending == 1);
    assert_eq!((c.failed, c.written), (0, 0), "not refused, nor given out: kept pending");
    assert_eq!(only.pending(), vec![G + 1]);
    assert_eq!(only.day(G + 1), None);
    let applied = Arc::new(first.lists.leaves.clone());
    only.set_prev_lists(move |d| (d == G).then(|| applied.clone()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    // The day is held before it is unpended (OwnDays::put), on the feed's
    // thread: wait for both.
    while only.day(G + 1).is_none() || !only.pending().is_empty() {
        assert!(std::time::Instant::now() < deadline, "the feed's tick finished nothing");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(only.day(G + 1).as_deref(), Some(&*second));
    assert!(only.pending().is_empty());
}
