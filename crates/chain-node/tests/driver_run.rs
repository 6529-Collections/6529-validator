//! The `chain` thread (ENGINE.md 1 and 2) around a pass the test scripts:
//! a panic turns the engine off with its words and the engine never runs
//! again; the snapshot stays readable while a pass runs; a full inbox drops
//! and counts while the driver is busy; passes come at least every 100 ms
//! and at once after a yield; a stop and an ended run end the thread.
//!
//! The engine's own pass, fork choice and the holding with the store, is
//! `driver_choice`'s; this file tests the thread around any pass.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chain_node::driver::inbox::{Caps, Inboxes, Peer, Pushed, Received, Wake};
use chain_node::driver::run::{OnStart, Pass, Passed, Thread};
use chain_node::driver::snapshot::{Cause, Off, Run, Snapshot};

/// What the scripted pass did, seen from the test.
#[derive(Default)]
struct Seen {
    passes: AtomicU64,
    ended: AtomicBool,
    dropped: AtomicBool,
}

/// What a pass does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Act {
    Run,
    Panic,
    /// Waits for the test to let it go.
    Block,
    /// Yields to a duty due.
    Yield,
    End,
}

struct Script {
    seen: Arc<Seen>,
    act: Box<dyn Fn(u64) -> Act + Send>,
    /// Told when a blocking pass starts; waited on for its release.
    started: mpsc::Sender<()>,
    release: Arc<Mutex<mpsc::Receiver<()>>>,
}

impl Drop for Script {
    fn drop(&mut self) {
        self.seen.dropped.store(true, Ordering::SeqCst);
    }
}

impl Pass for Script {
    fn pass(&mut self) -> Passed {
        let n = self.seen.passes.fetch_add(1, Ordering::SeqCst) + 1;
        let snapshot = Snapshot { run: Run::Running, passes: n, ..Snapshot::default() };
        match (self.act)(n) {
            Act::Run => Passed { snapshot, again: false },
            Act::Yield => Passed { snapshot, again: true },
            Act::Panic => panic!("a pass broke at {n}"),
            Act::Block => {
                self.started.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
                Passed { snapshot, again: false }
            }
            Act::End => {
                let run = Run::TooOld { down_ms: 1, start_ms: None, clock_ms: 2, bound_ms: 1 };
                Passed { snapshot: Snapshot { run, ..snapshot }, again: false }
            }
        }
    }

    fn end(&mut self) {
        self.seen.ended.store(true, Ordering::SeqCst);
    }
}

/// Fields drop in order: the release first, so a test that fails while a
/// pass waits for it lets the pass go (its wait ends in a panic, which the
/// thread catches) before the thread is joined.
struct Rig {
    release: mpsc::Sender<()>,
    seen: Arc<Seen>,
    thread: Thread,
    started: mpsc::Receiver<()>,
}

fn rig(wake: Arc<Wake>, act: impl Fn(u64) -> Act + Send + 'static) -> Rig {
    rig_with(wake, act, Arc::default(), None)
}

fn rig_with(
    wake: Arc<Wake>,
    act: impl Fn(u64) -> Act + Send + 'static,
    seen: Arc<Seen>,
    on_start: Option<OnStart>,
) -> Rig {
    let (started_tx, started) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let script = Script {
        seen: seen.clone(),
        act: Box::new(act),
        started: started_tx,
        release: Arc::new(Mutex::new(release_rx)),
    };
    let thread = Thread::spawn(script, wake, on_start).unwrap();
    Rig { release, seen, thread, started }
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(30), "waited 30 s for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn a_panic_turns_the_engine_off_for_good() {
    let r = rig(Arc::new(Wake::default()), |n| if n == 3 { Act::Panic } else { Act::Run });
    wait_until("the thread to end", || r.thread.is_finished());
    let s = r.thread.snapshot();
    // A panic is the node's own bug: off with INVARIANT (P61 9.3).
    assert_eq!(s.run, Run::Off(Off::halt(Cause::Panic, "a pass broke at 3")));
    assert!(matches!(&s.run, Run::Off(o) if o.code == Some(0xF001)));
    // The last good pass's snapshot, with the run set off.
    assert_eq!(s.passes, 2);
    assert!(r.seen.ended.load(Ordering::SeqCst), "the inboxes closed");
    assert!(r.seen.dropped.load(Ordering::SeqCst), "the engine, and so its store, dropped");
    // Never run again.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(r.seen.passes.load(Ordering::SeqCst), 3);
}

#[test]
fn the_snapshot_is_readable_during_a_pass() {
    let r = rig(Arc::new(Wake::default()), |n| if n == 2 { Act::Block } else { Act::Run });
    r.started.recv_timeout(Duration::from_secs(30)).expect("pass 2 started");
    // Pass 2 holds the driver; a reader gets pass 1's snapshot at once.
    let (tx, rx) = mpsc::channel();
    let reader = {
        let snap = r.thread.snapshot();
        std::thread::spawn(move || tx.send(snap.passes).unwrap())
    };
    assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(1));
    reader.join().unwrap();
    for _ in 0..100 {
        assert_eq!(r.thread.snapshot().passes, 1, "a reader never waits on the pass");
    }
    r.release.send(()).unwrap();
    wait_until("pass 2's snapshot", || r.thread.snapshot().passes >= 2);
    r.thread.stop();
}

#[test]
fn a_full_inbox_drops_and_counts_while_the_driver_is_busy() {
    let ib: Arc<Inboxes<()>> = Arc::new(Inboxes::new(Caps::default()));
    let r = rig(ib.wake().clone(), |n| if n == 1 { Act::Block } else { Act::Run });
    r.started.recv_timeout(Duration::from_secs(30)).unwrap();
    let pushed: Vec<Pushed> = (0..70)
        .map(|i| {
            ib.blocks.push(Peer::Net(format!("p{}", i % 10)), Received { bytes: vec![], received_ms: 0, ticket: None })
        })
        .collect();
    assert_eq!(pushed.iter().filter(|p| **p == Pushed::Queued).count(), 64);
    assert_eq!(ib.blocks.dropped(), 6);
    r.release.send(()).unwrap();
    r.thread.stop();
}

#[test]
fn passes_come_every_100_ms_and_at_once_after_a_yield() {
    // Yielding passes run back to back.
    let r = rig(Arc::new(Wake::default()), |n| if n <= 50 { Act::Yield } else { Act::Block });
    let t = Instant::now();
    r.started.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(t.elapsed() < Duration::from_secs(4), "50 yielding passes took {:?}", t.elapsed());
    r.release.send(()).unwrap();
    r.thread.stop();

    // With nothing to do, a pass every 100 ms: 2 s holds at most 21, and
    // on a busy machine at least a few.
    let r = rig(Arc::new(Wake::default()), |_| Act::Run);
    std::thread::sleep(Duration::from_secs(2));
    let n = r.seen.passes.load(Ordering::SeqCst);
    assert!((3..=22).contains(&n), "{n} passes in 2 s");
    r.thread.stop();
}

#[test]
fn a_stop_ends_the_engine() {
    let r = rig(Arc::new(Wake::default()), |_| Act::Run);
    wait_until("a pass", || r.seen.passes.load(Ordering::SeqCst) >= 1);
    r.thread.stop();
    assert!(r.seen.ended.load(Ordering::SeqCst), "the inboxes closed");
    assert!(r.seen.dropped.load(Ordering::SeqCst), "the engine dropped");
}

#[test]
fn a_pass_that_ends_the_run_ends_the_thread() {
    let r = rig(Arc::new(Wake::default()), |n| if n == 2 { Act::End } else { Act::Run });
    wait_until("the thread to end", || r.thread.is_finished());
    let s = r.thread.snapshot();
    assert!(matches!(s.run, Run::TooOld { .. }), "{:?}", s.run);
    assert_eq!(s.passes, 2, "the ending pass's own snapshot");
    assert!(r.seen.ended.load(Ordering::SeqCst));
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(r.seen.passes.load(Ordering::SeqCst), 2);
}

/// The node's start hook (it lowers the thread's priority, ENGINE.md 1)
/// runs once, on the `chain` thread, before the first pass.
#[test]
fn the_start_hook_runs_on_the_chain_thread_before_the_first_pass() {
    /// Each call: its thread's name, and the passes run before it.
    type Calls = Arc<Mutex<Vec<(Option<String>, u64)>>>;
    let calls: Calls = Arc::default();
    let seen: Arc<Seen> = Arc::default();
    let (c, s) = (calls.clone(), seen.clone());
    let hook: OnStart = Box::new(move || {
        let name = std::thread::current().name().map(str::to_string);
        c.lock().unwrap().push((name, s.passes.load(Ordering::SeqCst)));
    });
    let r = rig_with(Arc::new(Wake::default()), |_| Act::Run, seen, Some(hook));
    wait_until("passes", || r.seen.passes.load(Ordering::SeqCst) >= 2);
    assert_eq!(*calls.lock().unwrap(), vec![(Some("chain".to_string()), 0)], "once, on `chain`, before any pass");
}

/// A hook that panics leaves the engine running as it would without one.
#[test]
fn a_start_hook_that_panics_leaves_the_engine_running() {
    let hook: OnStart = Box::new(|| panic!("the hook broke"));
    let r = rig_with(Arc::new(Wake::default()), |_| Act::Run, Arc::default(), Some(hook));
    wait_until("passes", || r.seen.passes.load(Ordering::SeqCst) >= 3);
    assert_eq!(r.thread.snapshot().run, Run::Running);
}

/// A snapshot reader outlives the thread and never keeps it running: it
/// reads the last snapshot, the engine's end among them.
#[test]
fn a_snapshot_reader_holds_no_thread() {
    let r = rig(Arc::new(Wake::default()), |n| if n == 2 { Act::Panic } else { Act::Run });
    let reader = r.thread.snapshots();
    wait_until("the thread to end", || r.thread.is_finished());
    drop(r);
    assert!(matches!(&reader.read().run, Run::Off(o) if o.cause == Cause::Panic));
}
