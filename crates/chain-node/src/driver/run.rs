//! The `chain` thread (ENGINE.md 1 and 2): one pass at least every
//! [`PASS_EVERY`], sooner when an item arrives, each under `catch_unwind`,
//! and the snapshot published after each.
//!
//! A pass that panics turns the engine off: the snapshot says `Off` with
//! the panic's words, the inboxes close, and the engine is dropped, which
//! closes the store. What the pass wrote before the panic stays as a crash
//! would leave it, each write whole, in order; the engine's order of writes
//! keeps that consistent for the restart (`choice`'s module doc). The
//! thread never runs the engine again: the next start of the validator
//! does.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::inbox::Wake;
use super::snapshot::{Cause, Off, Run, Snapshot};

/// The longest time between two passes' starts, events aside.
pub const PASS_EVERY: Duration = Duration::from_millis(100);

/// What the thread runs.
pub trait Pass: Send + 'static {
    /// One pass: the snapshot after it, and whether it yielded so the
    /// next pass starts at once. A snapshot whose run has ended
    /// ([`Run::ended`]) ends the engine.
    fn pass(&mut self) -> Passed;

    /// The engine ends, by its own pass, a panic or a stop: called once,
    /// before the engine is dropped.
    fn end(&mut self);
}

/// A pass that ran.
#[derive(Clone, Debug)]
pub struct Passed {
    pub snapshot: Snapshot,
    pub again: bool,
}

struct Shared {
    wake: Arc<Wake>,
    stop: AtomicBool,
    snapshot: RwLock<Arc<Snapshot>>,
}

impl Shared {
    /// The new snapshot in, the old one dropped after the lock is let go:
    /// the thread runs below normal priority, so it holds the lock as
    /// briefly as it can (a reader of normal priority may wait on it).
    fn publish(&self, s: Arc<Snapshot>) {
        let old = {
            let mut held = self.snapshot.write().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *held, s)
        };
        drop(old);
    }

    fn read(&self) -> Arc<Snapshot> {
        self.snapshot.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn try_read(&self) -> Option<Arc<Snapshot>> {
        match self.snapshot.try_read() {
            Ok(s) => Some(s.clone()),
            Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner().clone()),
            Err(std::sync::TryLockError::WouldBlock) => None,
        }
    }
}

/// The running thread. Dropping it stops the engine after its pass.
pub struct Thread {
    shared: Arc<Shared>,
    join: Option<JoinHandle<()>>,
}

/// What the thread runs first, before the engine's first pass: the node
/// lowers the thread's priority with it (ENGINE.md 1).
pub type OnStart = Box<dyn FnOnce() + Send>;

/// The thread's snapshot, read without owning the thread: a reader that
/// holds it never keeps the engine running, nor waits for its end.
#[derive(Clone)]
pub struct Snapshots(Arc<Shared>);

impl Snapshots {
    /// The snapshot after the last pass.
    pub fn read(&self) -> Arc<Snapshot> {
        self.0.read()
    }

    /// The snapshot after the last pass, or `None` while the thread is
    /// publishing one: a reader of higher priority than the thread, such
    /// as the daily driver, never waits on it.
    pub fn try_read(&self) -> Option<Arc<Snapshot>> {
        self.0.try_read()
    }
}

impl Thread {
    /// Starts `pass` on a thread named `chain`, woken by `wake`, which runs
    /// `on_start` first, when given.
    pub fn spawn<P: Pass>(pass: P, wake: Arc<Wake>, on_start: Option<OnStart>) -> std::io::Result<Thread> {
        let shared = Arc::new(Shared {
            wake,
            stop: AtomicBool::new(false),
            snapshot: RwLock::new(Arc::new(Snapshot::default())),
        });
        let s = shared.clone();
        let join = std::thread::Builder::new().name("chain".into()).spawn(move || {
            // The node's hook can't stop the engine: a panic in it is the
            // hook's, and the engine runs as it would without it.
            if let Some(f) = on_start {
                let _ = catch_unwind(AssertUnwindSafe(f));
            }
            run(pass, &s)
        })?;
        Ok(Thread { shared, join: Some(join) })
    }

    /// The snapshot after the last pass.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.shared.read()
    }

    /// A reader of the snapshot that doesn't own the thread.
    pub fn snapshots(&self) -> Snapshots {
        Snapshots(self.shared.clone())
    }

    /// Whether the thread has ended.
    pub fn is_finished(&self) -> bool {
        self.join.as_ref().is_none_or(|j| j.is_finished())
    }

    /// Stops the engine after its current pass and waits for the thread.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake.notify();
        if let Some(j) = self.join.take() {
            // The thread catches every panic of the engine's; a join error
            // could only come from the publish, and there is nothing left
            // to stop.
            let _ = j.join();
        }
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        self.halt();
    }
}

/// The words of a panic's payload.
pub fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "a panic without a message".into()
    }
}

fn run<P: Pass>(mut pass: P, s: &Shared) {
    let mut last = s.read();
    let end = loop {
        if s.stop.load(Ordering::Acquire) {
            break Snapshot { run: Run::Off(Off::new(Cause::Shutdown, "")), ..(*last).clone() };
        }
        let started = Instant::now();
        match catch_unwind(AssertUnwindSafe(|| pass.pass())) {
            Ok(p) if p.snapshot.run.ended() => break p.snapshot,
            Ok(p) => {
                last = Arc::new(p.snapshot);
                s.publish(last.clone());
                if !p.again {
                    s.wake.wait(PASS_EVERY.saturating_sub(started.elapsed()));
                }
            }
            Err(payload) => {
                let off = Off::halt(Cause::Panic, panic_message(&*payload));
                break Snapshot { run: Run::Off(off), ..(*last).clone() };
            }
        }
    };
    // Closing the inboxes and dropping the engine, which closes the store,
    // can panic too; the engine is off either way. The last snapshot comes
    // after, so a reader that sees the engine ended sees its store closed.
    let _ = catch_unwind(AssertUnwindSafe(move || {
        pass.end();
        drop(pass);
    }));
    s.publish(Arc::new(end));
}
