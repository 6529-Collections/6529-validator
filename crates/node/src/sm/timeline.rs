//! The exclusion timeline a validator takes from its peers' final
//! certificates when it did not live through the days before (P53 §13.1,
//! "Joining nodes"), as one value with a pure step.
//!
//! The walk is *owed* after a join that took the lease from peers, or when
//! the saved exclusion book could not be read: until it ran, the node's own
//! lease would otherwise tell it that it needs none. Owed survives a
//! restart (`Settings::timeline_owed`). A node that holds no lease of its
//! own for the days before (back after days away) walks once a process
//! without owing it. A walk that fails, or finds no final certificate,
//! is tried again later; only a walk that found the network's certificates
//! pays what is owed.

use serde::{Deserialize, Serialize};

/// The machine's name in vectors and in the transition log.
pub const MACHINE: &str = "timeline";

/// The waits after a walk that failed: 10 minutes, 30 minutes, then hourly
/// (protocol seconds).
pub const RETRY_SECS: [u64; 3] = [600, 1800, 3600];

/// Walks a node that owes nothing tries in a process before it stops.
pub const UNOWED_TRIES: u8 = 3;

/// The state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// The walk is owed (persisted).
    pub owed: bool,
    /// This process's walk (a restart starts at `Idle`).
    pub run: Run,
}

/// This process's walk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Run {
    /// Not walked yet.
    #[default]
    Idle,
    /// A walk runs.
    Running {
        /// Walks that failed before this one.
        failures: u8,
    },
    /// Walked, or nothing to walk.
    Done,
    /// The last walk failed; the next is due at `at`.
    Retry {
        /// When, protocol time.
        at: u64,
        /// Walks that failed in a row.
        failures: u8,
    },
}

/// What the gate reads each pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gates {
    /// Two peers are connected.
    pub peers_ok: bool,
    /// A join reproduces the agreed cycle.
    pub joining: bool,
    /// The join's walk over peers runs (it shares the history thread).
    pub join_running: bool,
    /// The exclusion book holds a fault: it is this node's own, and a
    /// walk would not replace it.
    pub holds_faults: bool,
    /// The history is not held yet.
    pub history_pending: bool,
    /// The node holds a lease of its own for the days before today.
    pub holds_own_lease: bool,
}

/// What moves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A join took the lease from peers (also at its start: a restart in
    /// the join loses nothing).
    Joined,
    /// The saved exclusion book could not be read at the start.
    BookLost,
    /// A pass.
    Check(Gates),
    /// The walk came back: whether any peer served a final certificate.
    Served {
        /// Some peer served a final certificate.
        any_final: bool,
    },
    /// The walk could not run (too few peers by then).
    Failed,
}

/// What a step asks of the node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Start a walk.
    Walk,
    /// The walk is no longer owed: the book holds faults of its own.
    Forgiven,
    /// Write `owed`.
    Persist,
    /// The table has no row for `event` in `from`; nothing changed.
    Illegal {
        /// The state it was in.
        from: State,
        /// The event refused.
        event: Event,
    },
}

/// One step.
pub fn step(s: State, e: Event, now: u64) -> (State, Vec<Effect>) {
    let mut n = s.clone();
    let mut fx = Vec::new();
    let ok = match &e {
        Event::Joined | Event::BookLost => {
            if !n.owed {
                n.owed = true;
                fx.push(Effect::Persist);
            }
            // A walk already done or given up is due again.
            if matches!(n.run, Run::Done) {
                n.run = Run::Idle;
            }
            true
        }
        Event::Check(g) => {
            let due = match n.run {
                Run::Idle => true,
                Run::Retry { at, .. } => now >= at,
                Run::Running { .. } | Run::Done => false,
            };
            let failures = match n.run {
                Run::Retry { failures, .. } => failures,
                _ => 0,
            };
            if n.owed && g.holds_faults {
                // The book is this node's own now; a walk would not replace
                // it, and it is owed no more.
                n.owed = false;
                n.run = Run::Done;
                fx.extend([Effect::Persist, Effect::Forgiven]);
            } else if due
                && (n.owed || !g.holds_own_lease)
                && g.peers_ok
                && !g.joining
                && !g.join_running
                && !g.holds_faults
                && !g.history_pending
            {
                n.run = Run::Running { failures };
                fx.push(Effect::Walk);
            }
            true
        }
        Event::Served { any_final: true } => match n.run {
            Run::Running { .. } => {
                if n.owed {
                    n.owed = false;
                    fx.push(Effect::Persist);
                }
                n.run = Run::Done;
                true
            }
            _ => false,
        },
        Event::Served { any_final: false } | Event::Failed => match n.run {
            Run::Running { failures } => {
                let failures = failures.saturating_add(1);
                n.run = if !n.owed && failures >= UNOWED_TRIES {
                    Run::Done
                } else {
                    let wait = RETRY_SECS[usize::from(failures - 1).min(RETRY_SECS.len() - 1)];
                    Run::Retry { at: now.saturating_add(wait), failures }
                };
                true
            }
            _ => false,
        },
    };
    if ok {
        (n, fx)
    } else {
        (s.clone(), vec![Effect::Illegal { from: s, event: e }])
    }
}

/// The state at a start: what is owed, and no walk yet.
pub fn restore(owed: bool) -> State {
    State { owed, run: Run::Idle }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPEN: Gates = Gates {
        peers_ok: true,
        joining: false,
        join_running: false,
        holds_faults: false,
        history_pending: false,
        holds_own_lease: true,
    };

    #[test]
    fn a_join_owes_the_walk_and_only_a_walk_with_certificates_pays_it() {
        let (s, fx) = step(State::default(), Event::Joined, 0);
        assert_eq!((s.owed, fx), (true, vec![Effect::Persist]));
        // Its lease came from peers, so it holds one: still owed.
        let (s, fx) = step(s, Event::Check(Gates { history_pending: true, ..OPEN }), 10);
        assert!(fx.is_empty());
        let (s, fx) = step(s, Event::Check(OPEN), 20);
        assert_eq!(fx, vec![Effect::Walk]);
        // No peer served a final certificate: still owed, tried again.
        let (s, _) = step(s, Event::Served { any_final: false }, 30);
        assert_eq!(s, State { owed: true, run: Run::Retry { at: 630, failures: 1 } });
        let (s, fx) = step(s, Event::Check(OPEN), 629);
        assert!(fx.is_empty());
        let (s, fx) = step(s, Event::Check(OPEN), 630);
        assert_eq!(fx, vec![Effect::Walk]);
        let (s, _) = step(s, Event::Failed, 640);
        assert_eq!(s.run, Run::Retry { at: 640 + 1800, failures: 2 });
        let (s, _) = step(s, Event::Check(OPEN), 640 + 1800);
        let (s, fx) = step(s, Event::Served { any_final: true }, 3000);
        assert_eq!((s.owed, s.run, fx), (false, Run::Done, vec![Effect::Persist]));
        // A restart owes nothing more.
        assert_eq!(restore(s.owed), State::default());
    }

    #[test]
    fn a_restart_keeps_what_is_owed_and_walks_again() {
        let (s, _) = step(State::default(), Event::Joined, 0);
        let (s, _) = step(s, Event::Check(OPEN), 10);
        assert!(matches!(s.run, Run::Running { .. }));
        let s = restore(s.owed);
        let (_, fx) = step(s, Event::Check(OPEN), 20);
        assert_eq!(fx, vec![Effect::Walk]);
    }

    #[test]
    fn an_unreadable_book_owes_the_walk() {
        let (s, fx) = step(State::default(), Event::BookLost, 0);
        assert_eq!((s.owed, fx), (true, vec![Effect::Persist]));
        let (_, fx) = step(s, Event::Check(OPEN), 10);
        assert_eq!(fx, vec![Effect::Walk], "a live node's own lease does not skip it");
    }

    #[test]
    fn a_book_with_faults_of_its_own_is_kept_and_owes_nothing() {
        let (s, _) = step(State::default(), Event::Joined, 0);
        let (s, fx) = step(s, Event::Check(Gates { holds_faults: true, ..OPEN }), 10);
        assert_eq!((s.owed, s.run), (false, Run::Done));
        assert_eq!(fx, vec![Effect::Persist, Effect::Forgiven]);
    }

    #[test]
    fn a_node_back_from_days_away_walks_once_a_process_and_gives_up_after_three() {
        let away = Gates { holds_own_lease: false, ..OPEN };
        let (s, fx) = step(State::default(), Event::Check(OPEN), 0);
        assert!(fx.is_empty(), "a node with its own lease does not walk");
        let mut s = s;
        let mut now = 0;
        for i in 1..=UNOWED_TRIES {
            let (n, fx) = step(s, Event::Check(away), now);
            assert_eq!(fx, vec![Effect::Walk], "try {i}");
            let (n, _) = step(n, Event::Failed, now);
            s = n;
            now += 4000;
        }
        assert_eq!(s.run, Run::Done);
        let (_, fx) = step(s, Event::Check(away), now);
        assert!(fx.is_empty());
    }

    #[test]
    fn only_a_running_walk_comes_back() {
        for e in [Event::Served { any_final: true }, Event::Served { any_final: false }, Event::Failed] {
            let (s, fx) = step(State::default(), e.clone(), 0);
            assert_eq!(s, State::default());
            assert_eq!(fx, vec![Effect::Illegal { from: State::default(), event: e }]);
        }
        // A second join while a walk runs keeps the walk.
        let (s, _) = step(State { owed: true, run: Run::Running { failures: 0 } }, Event::Joined, 0);
        assert_eq!(s.run, Run::Running { failures: 0 });
        assert_eq!(
            serde_json::to_value(Event::Check(OPEN)).unwrap()["Check"]["holds_own_lease"],
            serde_json::json!(true)
        );
    }
}
