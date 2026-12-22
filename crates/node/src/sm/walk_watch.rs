//! The shell's watch over D130's walk, beside the join machine
//! ([`crate::sm::join`]), which it leaves as it is:
//!
//! - **A walk with nothing new is given up.** While the node seeks its
//!   history, a walk whose stage, bundle leaves and counted steps (the
//!   node's `walk_steps`) have not moved for [`stall_secs`] is given up: the
//!   driver sends the machine `WalkEnded` with an error, the event any
//!   failed walk sends, so the machine's retry ladder asks again. The walk's
//!   job stops at its next step (the node's `walk_given_up`).
//! - **Each walk has a number.** One walk job runs at a time (the node
//!   dedups them by job key). A walk the machine starts while a given-up
//!   job still runs is held, and its job goes out once that one ends. A
//!   given-up walk that ends later is told apart from the walk after it: its
//!   failure is not the newer walk's, and a history it found is still used.
//! - **A retry that falls due and can't start is logged** with why, when
//!   the reason changes and every [`skip_log_secs`] while it lasts. On
//!   22 Nov a fresh install logged "asking again in 10 minutes" at 12:11
//!   and nothing more about its history for 47 minutes, until a restart.
//!
//! Nothing here is saved: a restart starts with no walk.

use crate::sm::join::Walk;

/// Protocol seconds with nothing new before a walk is given up
/// ([`stall_secs`]).
pub const STALL_SECS: u64 = 600;

/// A retry that can't start is logged again after this long while its
/// reason holds ([`skip_log_secs`]).
pub const SKIP_LOG_SECS: u64 = 600;

/// The words a given-up walk's own job ends with, at its next step.
pub const GIVEN_UP: &str = "it stopped at its next step";

/// [`STALL_SECS`] on a clock running `scale` times real time: at least ten
/// real minutes (a devnet's walk takes real seconds whatever its clock).
pub fn stall_secs(scale: u32) -> u64 {
    STALL_SECS.saturating_mul(u64::from(scale.max(1)))
}

/// [`SKIP_LOG_SECS`], and at least a real minute on a faster clock.
pub fn skip_log_secs(scale: u32) -> u64 {
    SKIP_LOG_SECS.max(60 * u64::from(scale))
}

/// What shows a walk moving.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The machine's stage of the walk.
    pub stage: Walk,
    /// The bundle's leaves taken, while it downloads.
    pub leaves: Option<u64>,
    /// The steps the walk has counted.
    pub steps: u64,
}

/// The walk the machine runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
    pub seq: u64,
    /// When the machine started it (protocol time).
    pub since: u64,
    /// Its progress as last seen; `None` before the first pass after its start.
    pub progress: Option<Progress>,
    /// When its progress last moved (protocol time).
    pub moved_at: u64,
}

/// A walk the watch gave up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GivenUp {
    pub seq: u64,
    /// When (protocol time).
    pub at: u64,
}

/// Why a retry that fell due did not start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
    /// The walk that began at `since` still runs, at `stage`; nothing new
    /// for `quiet` protocol seconds.
    Running { since: u64, stage: Walk, quiet: u64 },
    /// The machine's walk waits for the job of the walk given up at `at`.
    Held { at: u64 },
    /// The data source's own check of the history runs.
    Checking,
    /// The data source's store is not open.
    NotReady,
    /// Too few peers.
    Peers { connected: u32, need: u32 },
}

impl Skip {
    /// The same reason, for the log's repeats: of the same walk, for a walk.
    fn key(&self) -> (u8, u64) {
        match self {
            Skip::Running { since, .. } => (0, *since),
            Skip::Held { at } => (1, *at),
            Skip::Checking => (2, 0),
            Skip::NotReady => (3, 0),
            Skip::Peers { .. } => (4, 0),
        }
    }

    /// The reason in words, minutes on a clock running `scale` times real
    /// time.
    pub fn words(&self, scale: u32) -> String {
        match self {
            Skip::Running { since, stage, quiet } => {
                let m = minutes(*quiet, scale);
                let new = if m == 0 {
                    "and it moved within the last minute".to_string()
                } else {
                    format!("with nothing new for {m} minute{}", if m == 1 { "" } else { "s" })
                };
                format!("the walk that began at {} is still {}, {new}", hhmm(*since), stage_words(stage))
            }
            Skip::Held { at } => {
                format!("the walk given up at {} has not stopped yet, and the next one starts when it does", hhmm(*at))
            }
            Skip::Checking => "this validator's own check of the Ethereum history runs first".to_string(),
            Skip::NotReady => "the store of Ethereum data is not open yet".to_string(),
            Skip::Peers { connected, need } => {
                format!("{connected} peer{} connected, {need} needed", if *connected == 1 { "" } else { "s" })
            }
        }
    }
}

/// The shell's state beside the join machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Watch {
    /// The last walk number given out (walks count from 1).
    pub seq: u64,
    /// The machine's walk, while it runs one.
    pub current: Option<Current>,
    /// The walk whose job is out (sent and not ended).
    pub out: Option<u64>,
    /// The last walk given up.
    pub given_up: Option<GivenUp>,
    /// The day of the machine's walk held while a given-up job runs.
    pub held: Option<u32>,
    /// The last retry skip logged, and when.
    pub skip: Option<((u8, u64), u64)>,
}

/// A walk job that ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended {
    /// It is the machine's walk; else a given-up one.
    pub current: bool,
}

impl Watch {
    /// The machine started a walk for `today`: its number, when its job may
    /// go out now; `None` when a given-up job still runs, and the walk is
    /// held until [`Watch::release`].
    pub fn start(&mut self, today: u32, now: u64) -> Option<u64> {
        self.seq += 1;
        self.current = Some(Current { seq: self.seq, since: now, progress: None, moved_at: now });
        if self.out.is_some() {
            self.held = Some(today);
            return None;
        }
        self.out = Some(self.seq);
        Some(self.seq)
    }

    /// A pass's look at the machine's walk: `None` when it runs none.
    pub fn observe(&mut self, now: u64, progress: Option<Progress>) {
        let Some(p) = progress else {
            // Ended by any event: nothing to watch, and a held job is for a
            // walk that is over.
            self.current = None;
            self.held = None;
            return;
        };
        let Some(c) = self.current.as_mut() else { return };
        match &c.progress {
            None => c.progress = Some(p),
            Some(seen) if *seen != p => {
                c.progress = Some(p);
                c.moved_at = now;
            }
            Some(_) => {}
        }
    }

    /// The machine's walk, when nothing new came of it for [`stall_secs`].
    /// Never a held walk: no job of its own is out yet, and the retry's skip
    /// line says it waits for the given-up one ([`Skip::Held`]). Never at the
    /// Checking stage: the import, which nothing can stop, and a long one on
    /// a slow disk is no stall.
    pub fn stalled(&self, now: u64, scale: u32) -> Option<&Current> {
        if self.held.is_some() {
            return None;
        }
        let importing = |c: &&Current| c.progress.as_ref().is_some_and(|p| matches!(p.stage, Walk::Checking { .. }));
        self.current.as_ref().filter(|c| !importing(c) && now >= c.moved_at.saturating_add(stall_secs(scale)))
    }

    /// Gives up the machine's walk: its number, for the walk's job to read.
    pub fn give_up(&mut self, now: u64) -> Option<u64> {
        let c = self.current.take()?;
        self.given_up = Some(GivenUp { seq: c.seq, at: now });
        if self.out != Some(c.seq) {
            // Held: its job never goes out.
            self.held = None;
        }
        Some(c.seq)
    }

    /// Walk `seq`'s job ended, with a result or a panic.
    pub fn ended(&mut self, seq: u64) -> Ended {
        if self.out == Some(seq) {
            self.out = None;
        }
        let current = self.current.as_ref().is_some_and(|c| c.seq == seq);
        if current {
            self.current = None;
        }
        Ended { current }
    }

    /// The job out panicked or could not start: which walk it was.
    pub fn lost(&mut self) -> Ended {
        match self.out {
            Some(seq) => self.ended(seq),
            None => Ended { current: self.current.is_some() },
        }
    }

    /// A given-up walk's history ended the machine's held walk.
    pub fn supersede(&mut self) {
        self.current = None;
        self.held = None;
    }

    /// The held walk's job, (day it was held on, number), once no job is
    /// out; its watch starts at `now`, when its job goes out.
    pub fn release(&mut self, now: u64) -> Option<(u32, u64)> {
        if self.out.is_some() {
            return None;
        }
        let seq = self.current.as_ref()?.seq;
        let day = self.held.take()?;
        self.out = Some(seq);
        if let Some(c) = self.current.as_mut() {
            c.moved_at = now;
        }
        Some((day, seq))
    }

    /// Whether `skip` is logged now: a new reason, or `gap` after its last
    /// line. `said`: the machine's own note just said it (a shortfall of
    /// peers), so only its repeats are logged. `None` ends the reason.
    pub fn skip_line(&mut self, now: u64, skip: Option<&Skip>, gap: u64, said: bool) -> bool {
        let Some(s) = skip else {
            self.skip = None;
            return false;
        };
        let key = s.key();
        match self.skip {
            Some((k, at)) if k == key && now < at.saturating_add(gap) => false,
            Some((k, _)) if k == key => {
                self.skip = Some((key, now));
                true
            }
            _ => {
                self.skip = Some((key, now));
                !said
            }
        }
    }
}

/// Protocol time `unix` as `HH:MM UTC`.
pub fn hhmm(unix: u64) -> String {
    let s = unix % 86_400;
    format!("{:02}:{:02} UTC", s / 3600, s % 3600 / 60)
}

/// Real minutes in `secs` protocol seconds on a clock running `scale` times
/// real time.
fn minutes(secs: u64, scale: u32) -> u64 {
    secs / u64::from(scale.max(1)) / 60
}

/// What the walk does at `stage`, for the log.
pub fn stage_words(stage: &Walk) -> String {
    match stage {
        Walk::Asking => "asking peers for the newest agreed history".to_string(),
        Walk::Agreed { day, .. } => format!("taking the history of cycle {day} from peers"),
        Walk::Checking { day, .. } => format!("checking the history of cycle {day}"),
        Walk::Signers { day } => format!("taking the signers of the cycles before cycle {day}"),
    }
}

/// The machine's reason for a given-up walk (`Why::Unavailable`), which the
/// status note shows.
pub fn given_up_detail(c: &Current, scale: u32, now: u64) -> String {
    let m = minutes(now.saturating_sub(c.moved_at), scale).max(1);
    format!(
        "the walk that began at {} had nothing new for {m} minute{}, so it was ended",
        hhmm(c.since),
        if m == 1 { "" } else { "s" }
    )
}

/// The log line when a walk is given up.
pub fn given_up_line(c: &Current, scale: u32, now: u64) -> String {
    let stage = c.progress.as_ref().map_or(Walk::Asking, |p| p.stage.clone());
    let m = minutes(now.saturating_sub(c.moved_at), scale).max(1);
    format!(
        "history: the walk that began at {} had nothing new for {m} minute{} while {}, so it is ended and \
         asked again",
        hhmm(c.since),
        if m == 1 { "" } else { "s" },
        stage_words(&stage)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_795_349_460; // 22 Nov 2026 12:11 UTC

    fn progress(steps: u64) -> Option<Progress> {
        Some(Progress { stage: Walk::Asking, leaves: None, steps })
    }

    #[test]
    fn a_walk_with_nothing_new_for_ten_minutes_is_given_up() {
        let mut w = Watch::default();
        assert_eq!(w.start(20_778, T), Some(1));
        w.observe(T + 1, progress(0));
        assert!(w.stalled(T + 599, 1).is_none());
        let c = w.stalled(T + 600, 1).expect("stalled at ten minutes").clone();
        assert_eq!(
            given_up_detail(&c, 1, T + 600),
            "the walk that began at 12:11 UTC had nothing new for 10 minutes, so it was ended"
        );
        assert_eq!(w.give_up(T + 600), Some(1));
        assert_eq!(w.given_up, Some(GivenUp { seq: 1, at: T + 600 }));
        assert!(w.current.is_none() && w.stalled(T + 2_000, 1).is_none());
        // Its job is still out until it ends.
        assert_eq!(w.out, Some(1));
    }

    #[test]
    fn a_walk_that_moves_is_not_given_up() {
        let mut w = Watch::default();
        w.start(20_778, T);
        w.observe(T + 1, progress(0));
        // A step every five minutes: never ten minutes with nothing new.
        for k in 1..=6u64 {
            w.observe(T + 300 * k, progress(k));
            assert!(w.stalled(T + 300 * k + 299, 1).is_none(), "step {k}");
        }
        // The bundle's leaves and the stage count as moving too.
        let mut p = progress(6).unwrap();
        p.leaves = Some(8_192);
        w.observe(T + 2_000, Some(p.clone()));
        assert!(w.stalled(T + 2_599, 1).is_none());
        p.stage = Walk::Signers { day: 20_778 };
        w.observe(T + 2_500, Some(p));
        assert!(w.stalled(T + 3_099, 1).is_none());
        assert!(w.stalled(T + 3_100, 1).is_some());
    }

    #[test]
    fn on_a_faster_clock_a_walk_has_ten_real_minutes() {
        let mut w = Watch::default();
        w.start(1, T);
        w.observe(T, progress(0));
        assert!(w.stalled(T + 600 * 120 - 1, 120).is_none());
        assert!(w.stalled(T + 600 * 120, 120).is_some());
        assert_eq!(skip_log_secs(1), 600);
        assert_eq!(skip_log_secs(120), 7_200);
    }

    #[test]
    fn a_walk_started_while_a_given_up_job_runs_is_held_until_it_ends() {
        let mut w = Watch::default();
        w.start(20_778, T);
        w.give_up(T + 600);
        // The ladder starts the next walk: its job waits for walk 1's.
        assert_eq!(w.start(20_778, T + 630), None);
        assert_eq!(w.held, Some(20_778));
        assert_eq!(w.release(T + 640), None, "walk 1's job is still out");
        // Walk 1's job ends: it was given up, so its answer is not walk 2's.
        assert_eq!(w.ended(1), Ended { current: false });
        assert_eq!(w.current.as_ref().map(|c| c.seq), Some(2), "walk 2 still runs");
        assert_eq!(w.release(T + 700), Some((20_778, 2)));
        assert_eq!(w.out, Some(2));
        assert_eq!(w.ended(2), Ended { current: true });
        assert!(w.current.is_none() && w.out.is_none());
    }

    /// A held walk has no job of its own out: it is never given up, however
    /// long the given-up job takes (its skip line says it waits), and it
    /// goes out once that job ends.
    #[test]
    fn a_held_walk_is_never_given_up_and_goes_out_when_the_job_before_it_ends() {
        let mut w = Watch::default();
        w.start(1, T);
        w.give_up(T + 600);
        w.start(1, T + 630);
        w.observe(T + 631, progress(0));
        assert!(w.stalled(T + 631 + 6_000, 1).is_none(), "held for an hour and more");
        assert_eq!(w.ended(1), Ended { current: false });
        assert_eq!(w.release(T + 7_000), Some((1, 2)));
        // Out now, it is watched as any walk, from when its job went out.
        assert!(w.stalled(T + 7_599, 1).is_none());
        assert!(w.stalled(T + 7_600, 1).is_some());
    }

    /// At the Checking stage the walk imports the history, which nothing
    /// can stop: a long import on a slow disk is not given up.
    #[test]
    fn a_walk_importing_its_history_is_not_given_up() {
        let mut w = Watch::default();
        w.start(1, T);
        let checking = Progress { stage: Walk::Checking { day: 1, bytes: 131_500_000 }, leaves: None, steps: 9 };
        w.observe(T + 1, Some(checking));
        assert!(w.stalled(T + 3_600, 1).is_none());
        // Past the import, a walk with nothing new is given up again.
        w.observe(T + 3_601, Some(Progress { stage: Walk::Signers { day: 1 }, leaves: None, steps: 10 }));
        assert!(w.stalled(T + 4_201, 1).is_some());
    }

    #[test]
    fn a_walk_the_machine_ended_drops_its_held_job() {
        let mut w = Watch::default();
        w.start(1, T);
        w.give_up(T + 600);
        w.start(1, T + 630);
        // The machine ended walk 2 another way (a history found by walk 1).
        w.observe(T + 640, None);
        assert_eq!((w.current.clone(), w.held), (None, None));
        w.ended(1);
        assert_eq!(w.release(T + 700), None);
    }

    #[test]
    fn a_panicked_job_is_the_walk_it_was() {
        let mut w = Watch::default();
        w.start(1, T);
        assert_eq!(w.lost(), Ended { current: true });
        w.start(1, T + 30);
        w.give_up(T + 630);
        w.start(1, T + 660);
        assert_eq!(w.lost(), Ended { current: false }, "the given-up walk's job panicked");
        assert_eq!(w.release(T + 700), Some((1, 3)));
    }

    #[test]
    fn a_skipped_retry_is_logged_when_its_reason_changes_and_every_ten_minutes() {
        let mut w = Watch::default();
        let running = Skip::Running { since: T, stage: Walk::Asking, quiet: 120 };
        assert!(w.skip_line(T + 600, Some(&running), 600, false));
        assert!(!w.skip_line(T + 601, Some(&running), 600, false));
        assert!(!w.skip_line(T + 1_199, Some(&running), 600, false));
        assert!(w.skip_line(T + 1_200, Some(&running), 600, false));
        // Another reason: at once.
        assert!(w.skip_line(T + 1_201, Some(&Skip::Held { at: T + 1_200 }), 600, false));
        // No reason any more, then one again: at once.
        assert!(!w.skip_line(T + 1_300, None, 600, false));
        assert!(w.skip_line(T + 1_301, Some(&Skip::Checking), 600, false));
        // A shortfall of peers the machine's note just said: its repeats only.
        let peers = Skip::Peers { connected: 0, need: 1 };
        assert!(!w.skip_line(T + 1_400, Some(&peers), 600, true));
        assert!(w.skip_line(T + 2_000, Some(&peers), 600, true));
    }

    #[test]
    fn the_skip_words() {
        let how = crate::sm::join::Agreed { agreed: 1, asked: 8, checkpoint: true };
        let running = Skip::Running { since: T, stage: Walk::Agreed { day: 20_778, how }, quiet: 420 };
        assert_eq!(
            running.words(1),
            "the walk that began at 12:11 UTC is still taking the history of cycle 20778 from peers, with nothing \
             new for 7 minutes"
        );
        let moving = Skip::Running { since: T, stage: Walk::Asking, quiet: 20 };
        assert_eq!(
            moving.words(1),
            "the walk that began at 12:11 UTC is still asking peers for the newest agreed history, and it moved \
             within the last minute"
        );
        assert_eq!(
            Skip::Held { at: T + 600 }.words(1),
            "the walk given up at 12:21 UTC has not stopped yet, and the next one starts when it does"
        );
        assert_eq!(Skip::Peers { connected: 1, need: 2 }.words(1), "1 peer connected, 2 needed");
        let c = Current {
            seq: 1,
            since: T,
            progress: Some(Progress { stage: Walk::Asking, leaves: None, steps: 3 }),
            moved_at: T + 60,
        };
        assert_eq!(
            given_up_line(&c, 1, T + 660),
            "history: the walk that began at 12:11 UTC had nothing new for 10 minutes while asking peers for the \
             newest agreed history, so it is ended and asked again"
        );
    }
}
