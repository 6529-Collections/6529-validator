//! 6.5's node rule for evidence bundle checks, as a pure state machine:
//! which held bundle the node checks next, and when.
//!
//! - **Two queues.** A bundle an outbound peer (one this node dialed)
//!   announced or sent inline goes in the outbound queue, whoever else sent
//!   it too. The rest go in the inbound queue. A bundle first held from an
//!   inbound peer moves to the outbound queue when an outbound peer sends
//!   it as well, keeping its place by first seen.
//! - **Windows.** Each queue's window is the CPU time its checks used in
//!   the last 60 s. A check starts only when nothing is checking and its
//!   queue's window is under its share, 4 s for the outbound queue and 2 s
//!   for the inbound, the outbound queue first. A check runs to its end
//!   past the share, and the overshoot counts. The machine counts a check's
//!   CPU time as the span ending when it ended, so a window empties 60 s
//!   after its last check's end.
//! - **One at a time.** One check runs at a time, and nothing stops it for
//!   another bundle's. Each queue goes by first seen, then by id.
//! - **Duties first.** No check starts while the shell reports duty work
//!   (a block check, proposing or voting) in progress. A running check
//!   yields to duties at least every [`YIELD_MS`], between proofs, or runs
//!   on a core no duty uses; that is the shell's worker, not this machine.
//! - **One bundle a peer.** A peer has one bundle in its fetch or its check
//!   at a time. Another from it, while that one is pending, is answered
//!   with [`Effect::Busy`]: the shell keeps it in the peer's backlog. That
//!   holds for a bundle already waiting too: a peer that sends it again
//!   takes its one slot for it, so one peer can't move many inbound
//!   bundles into the outbound queue. Each peer's slot frees when its own
//!   fetch fails or the bundle's check ends ([`Effect::Free`]).
//! - **Restore's rechecks** (6.5's rechecks) go at the head of the inbound
//!   queue, ahead of its bundles, in the order given, and never use the
//!   outbound share.
//!
//! Pure: time is an input, maps are ordered, and every tie is broken by
//! the bundle's id, so one sequence of events always gives the same
//! effects.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chain_tx::hash::B32;

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "bundle_queue";

/// A queue's window: the CPU time its checks used in this many ms.
pub const WINDOW_MS: u64 = 60_000;

/// The outbound queue's share of its window.
pub const OUTBOUND_SHARE_MS: u64 = 4_000;

/// The inbound queue's share of its window.
pub const INBOUND_SHARE_MS: u64 = 2_000;

/// The longest a running check goes without yielding to a duty.
pub const YIELD_MS: u64 = 50;

/// The outbound peers the bound D counts (P53 8.4's outbound
/// connections).
pub const MAX_OUTBOUND_PEERS: u64 = 32;

/// The two queues.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Queue {
    Outbound,
    Inbound,
}

/// The shares and the window. [`Cfg::default`] is 6.5's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    pub window_ms: u64,
    pub outbound_share_ms: u64,
    pub inbound_share_ms: u64,
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg { window_ms: WINDOW_MS, outbound_share_ms: OUTBOUND_SHARE_MS, inbound_share_ms: INBOUND_SHARE_MS }
    }
}

impl Cfg {
    fn share(&self, q: Queue) -> u64 {
        match q {
            Queue::Outbound => self.outbound_share_ms,
            Queue::Inbound => self.inbound_share_ms,
        }
    }
}

/// 6.5's bound D, without the fetch: the longest a bundle an outbound
/// peer sent waits from being held whole to its check's end, with
/// `check_ms` the longest check and `peers` the outbound peers. At most
/// `peers - 1` others, one a peer, are ahead of it in its queue. Each of
/// them, and then it, starts within `60 s + 2 x check_ms` of the one
/// before: its queue's window is empty 60 s after a check ends, and it
/// then waits behind at most one running check.
pub fn bound_ms(check_ms: u64, peers: u64) -> u64 {
    peers.saturating_mul(WINDOW_MS.saturating_add(check_ms.saturating_mul(2))).saturating_add(check_ms)
}

/// What moves the machine. `P` is the shell's peer identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<P> {
    /// A fetch of bundle `id` from `peer` starts: the peer's one bundle
    /// from now until its check ends or the fetch fails.
    Fetch { id: B32, peer: P },
    /// `peer`'s fetch of `id` failed or was given up: the peer is free.
    FetchEnded { id: B32, peer: P },
    /// Bundle `id` is held whole, from `peer`, first seen at `seen_ms`:
    /// queue it for its check. For an id already queued or running it adds
    /// `peer` as another sender.
    Held { id: B32, peer: P, outbound: bool, seen_ms: u64 },
    /// Restore's full rechecks, in order (6.5's rechecks).
    Recheck { ids: Vec<B32> },
    /// A queued bundle the node no longer needs. A running check is not
    /// stopped.
    Forget { id: B32 },
    /// Whether duty work is in progress.
    Duty { busy: bool },
    /// The clock reads `now_ms`.
    Tick { now_ms: u64 },
    /// The running check of `id` ended at `now_ms`, after `cpu_ms` of CPU.
    Done { id: B32, cpu_ms: u64, now_ms: u64 },
}

/// An event the machine cannot take. It changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    /// A `Done` for a bundle that isn't running.
    NotRunning { id: B32 },
    /// The clock went back.
    ClockBack { now_ms: u64, was_ms: u64 },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect<P> {
    /// Run the check of `id`.
    Start {
        id: B32,
        queue: Queue,
    },
    /// `peer` has another bundle pending; keep `id` in its backlog.
    Busy {
        id: B32,
        peer: P,
    },
    /// Tick again at `at_ms`: a check may start then.
    Wake {
        at_ms: u64,
    },
    /// `peer` has no bundle pending: its backlog may go on.
    Free {
        peer: P,
    },
    Illegal(Illegal),
}

/// A bundle waiting for its check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiting {
    queue: Queue,
    seen_ms: u64,
    /// One of restore's rechecks, which no peer sent.
    recheck: bool,
}

/// The running check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Running {
    id: B32,
    queue: Queue,
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checks<P: Ord> {
    cfg: Cfg,
    now_ms: u64,
    duty: bool,
    /// Each queue by (first seen, id).
    queues: BTreeMap<Queue, BTreeSet<(u64, B32)>>,
    /// Restore's rechecks, ahead of the inbound queue.
    rechecks: VecDeque<B32>,
    waiting: BTreeMap<B32, Waiting>,
    running: Option<Running>,
    /// Each peer's one bundle, fetching or checking.
    peers: BTreeMap<P, B32>,
    /// Each queue's checks that ended within the window, as (start, end).
    runs: BTreeMap<Queue, Vec<(u64, u64)>>,
}

impl<P: Ord + Clone> Checks<P> {
    pub fn new(cfg: Cfg) -> Checks<P> {
        Checks {
            cfg,
            now_ms: 0,
            duty: false,
            queues: BTreeMap::new(),
            rechecks: VecDeque::new(),
            waiting: BTreeMap::new(),
            running: None,
            peers: BTreeMap::new(),
            runs: BTreeMap::new(),
        }
    }

    /// One event.
    pub fn step(mut self, e: Event<P>) -> (Checks<P>, Vec<Effect<P>>) {
        let fx = self.apply(e);
        (self, fx)
    }

    /// One event, in place. After it the machine starts a check if one may
    /// start, or says when one may.
    pub fn apply(&mut self, e: Event<P>) -> Vec<Effect<P>> {
        let mut fx = Vec::new();
        match e {
            Event::Fetch { id, peer } => {
                if self.peers.get(&peer).is_some_and(|o| *o != id) {
                    return vec![Effect::Busy { id, peer }];
                }
                self.peers.insert(peer, id);
            }
            Event::FetchEnded { id, peer } => {
                if self.peers.get(&peer) == Some(&id) {
                    self.peers.remove(&peer);
                    fx.push(Effect::Free { peer });
                }
            }
            Event::Held { id, peer, outbound, seen_ms } => self.held(id, peer, outbound, seen_ms, &mut fx),
            Event::Recheck { ids } => {
                for id in ids {
                    let known = self.waiting.contains_key(&id) || self.running.is_some_and(|r| r.id == id);
                    if !known {
                        self.rechecks.push_back(id);
                        self.waiting.insert(id, Waiting { queue: Queue::Inbound, seen_ms: 0, recheck: true });
                    }
                }
            }
            Event::Forget { id } => {
                if let Some(w) = self.waiting.remove(&id) {
                    self.rechecks.retain(|x| *x != id);
                    self.queues.entry(w.queue).or_default().remove(&(w.seen_ms, id));
                    self.free(&id, &mut fx);
                }
            }
            Event::Duty { busy } => self.duty = busy,
            Event::Tick { now_ms } => {
                if now_ms < self.now_ms {
                    return vec![Effect::Illegal(Illegal::ClockBack { now_ms, was_ms: self.now_ms })];
                }
                self.now_ms = now_ms;
            }
            Event::Done { id, cpu_ms, now_ms } => {
                let Some(r) = self.running.take_if(|r| r.id == id) else {
                    return vec![Effect::Illegal(Illegal::NotRunning { id })];
                };
                if now_ms < self.now_ms {
                    self.running = Some(r);
                    return vec![Effect::Illegal(Illegal::ClockBack { now_ms, was_ms: self.now_ms })];
                }
                self.now_ms = now_ms;
                self.runs.entry(r.queue).or_default().push((now_ms.saturating_sub(cpu_ms), now_ms));
                self.free(&id, &mut fx);
            }
        }
        self.next(&mut fx);
        fx
    }

    fn held(&mut self, id: B32, peer: P, outbound: bool, seen_ms: u64, fx: &mut Vec<Effect<P>>) {
        // The sender takes its one slot for the bundle, queued or not.
        if self.peers.get(&peer).is_some_and(|o| *o != id) {
            fx.push(Effect::Busy { id, peer });
            return;
        }
        self.peers.insert(peer, id);
        if self.running.is_some_and(|r| r.id == id) {
            return;
        }
        let q = if outbound { Queue::Outbound } else { Queue::Inbound };
        if let Some(w) = self.waiting.get_mut(&id) {
            // Another sender of a queued bundle: an outbound one moves it to
            // the outbound queue, at its first-seen place. A recheck stays
            // where restore put it.
            if outbound && w.queue == Queue::Inbound && !w.recheck {
                let key = (w.seen_ms, id);
                w.queue = Queue::Outbound;
                self.queues.entry(Queue::Inbound).or_default().remove(&key);
                self.queues.entry(Queue::Outbound).or_default().insert(key);
            }
            return;
        }
        self.queues.entry(q).or_default().insert((seen_ms, id));
        self.waiting.insert(id, Waiting { queue: q, seen_ms, recheck: false });
    }

    /// Frees every peer whose one bundle `id` is.
    fn free(&mut self, id: &B32, fx: &mut Vec<Effect<P>>) {
        let gone: Vec<P> = self.peers.iter().filter(|(_, x)| *x == id).map(|(p, _)| p.clone()).collect();
        for peer in gone {
            self.peers.remove(&peer);
            fx.push(Effect::Free { peer });
        }
    }

    /// Starts a check if one may start now, else says when one may.
    fn next(&mut self, fx: &mut Vec<Effect<P>>) {
        if self.running.is_some() || self.duty {
            return;
        }
        let now = self.now_ms;
        let window = self.cfg.window_ms;
        for runs in self.runs.values_mut() {
            runs.retain(|(_, end)| end.saturating_add(window) > now);
        }
        for q in [Queue::Outbound, Queue::Inbound] {
            if self.has_waiting(q) && self.used(q, now) < self.cfg.share(q) {
                if let Some(id) = self.take(q) {
                    fx.push(Effect::Start { id, queue: q });
                    return;
                }
            }
        }
        let at =
            [Queue::Outbound, Queue::Inbound].into_iter().filter(|q| self.has_waiting(*q)).map(|q| self.opens(q)).min();
        if let Some(at_ms) = at {
            fx.push(Effect::Wake { at_ms });
        }
    }

    fn has_waiting(&self, q: Queue) -> bool {
        match q {
            Queue::Outbound => self.queues.get(&q).is_some_and(|s| !s.is_empty()),
            Queue::Inbound => !self.rechecks.is_empty() || self.queues.get(&q).is_some_and(|s| !s.is_empty()),
        }
    }

    /// Takes the next bundle of `q` off its queue and runs it.
    fn take(&mut self, q: Queue) -> Option<B32> {
        let id = if q == Queue::Inbound && !self.rechecks.is_empty() {
            self.rechecks.pop_front()
        } else {
            self.queues.get_mut(&q).and_then(|s| s.pop_first()).map(|(_, id)| id)
        }?;
        self.waiting.remove(&id);
        self.running = Some(Running { id, queue: q });
        Some(id)
    }

    /// `q`'s window at `at`: the CPU time its checks used in the window
    /// ending at `at`.
    fn used(&self, q: Queue, at: u64) -> u64 {
        let lo = at.saturating_sub(self.cfg.window_ms);
        self.runs.get(&q).map_or(0, |runs| {
            runs.iter().map(|&(s, e)| e.min(at).saturating_sub(s.max(lo))).fold(0u64, u64::saturating_add)
        })
    }

    /// The first time from now that `q`'s window is under its share. The
    /// window only falls while nothing runs, and is empty a window after
    /// its last check's end.
    fn opens(&self, q: Queue) -> u64 {
        let share = self.cfg.share(q);
        let mut lo = self.now_ms;
        if self.used(q, lo) < share {
            return lo;
        }
        let last = self.runs.get(&q).and_then(|r| r.iter().map(|x| x.1).max()).unwrap_or(lo);
        let mut hi = last.saturating_add(self.cfg.window_ms).max(lo.saturating_add(1));
        while lo + 1 < hi {
            let mid = lo + (hi - lo) / 2;
            if self.used(q, mid) < share {
                hi = mid;
            } else {
                lo = mid;
            }
        }
        hi
    }

    /// The bundle running, if any.
    pub fn running(&self) -> Option<B32> {
        self.running.map(|r| r.id)
    }

    /// Whether `peer` has a bundle in its fetch or its check.
    pub fn busy(&self, peer: &P) -> bool {
        self.peers.contains_key(peer)
    }

    /// The queue a waiting bundle is in.
    pub fn queue_of(&self, id: &B32) -> Option<Queue> {
        self.waiting.get(id).map(|w| w.queue)
    }

    /// The bundles waiting.
    pub fn len(&self) -> usize {
        self.waiting.len()
    }

    pub fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// `q`'s window now.
    pub fn window(&self, q: Queue) -> u64 {
        self.used(q, self.now_ms)
    }
}
