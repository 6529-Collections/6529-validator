//! A cycle's state (P53 §2) as one value, with a pure step function.
//!
//! The node keeps one [`Cycle`] per cycle in memory and writes it with the
//! cycle's record, in the same file, so a restart takes up the day where it
//! stood. The record's `state`, `waiting`, `not_signed` and `window` are
//! [`view`]s of it, written beside it and never set on their own.
//!
//! ```text
//! CLOSED     --B_N + 1 final here (Input)--------------------> COMPUTING
//! COMPUTING  --a key signed (Signed)------------------------> SIGNED
//! COMPUTING  --no result, a refused root, no key signed----> NOT_SIGNED (reason)
//! NOT_SIGNED --a key signs once the cause clears-----------> SIGNED (window open)
//! SIGNED     --close + 30 min (Final)-----------------------> CERTIFIED
//! NOT_SIGNED --close + 30 min, a certificate held (Final)--> CERTIFIED
//! CERTIFIED or NOT_SIGNED --t_N + 7 days (Freeze)----------> FROZEN
//! ```
//!
//! Time only moves forward. [`Phase`] is how far the cycle's time has come
//! by this node's clock, and never goes back, so a clock set back reopens
//! nothing: the final certificate and freezing follow it. They are the
//! network's, and a clock this node can't check never holds them back.
//! What is this node's own waits for a trusted clock: its window ends
//! ([`Cycle::window_over`]) only on a trusted [`Event::Tick`], and with it
//! the close of the window and the last time a key may sign. A clock that
//! jumps ahead without a reference can't end the window; while the end is
//! due and the clock isn't trusted, the record says `waiting: CLOCK`.
//!
//! An event the table does not allow leaves the state as it was and
//! returns [`Effect::Illegal`]; the node logs it and raises an alert.

use crate::status::WindowView;
use crate::types::{reason_code, reason_of_code, CycleState, Reason, WaitReason};
use protocol::messages::{boundary, NotSignedReason};
use protocol::window::Window;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The machine's name in vectors and in the transition log.
pub const MACHINE: &str = "cycle";

/// Votes received this long after the close still count (P53 §10.1).
const TOLERANCE_SECS: u64 = keys::provisional::WINDOW_TOLERANCE_SECS;

/// What the machine is configured with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// A cycle is LATE when B_N + 1 was not final by `t_N` plus this
    /// (P53 §10.2: 18 hours).
    pub late_after_secs: u64,
    /// A "not final" this long before that time still counts as seen at it
    /// (inputs are asked every 30 s).
    pub unfinal_margin_secs: u64,
    /// Computations started without a result before the node says so.
    pub stuck_after: u8,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            late_after_secs: keys::provisional::LATE_IF_NOT_FINAL_BY_SECS,
            unfinal_margin_secs: 5 * 60,
            stuck_after: 3,
        }
    }
}

/// One cycle's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cycle {
    /// N.
    pub day: u32,
    /// Where the day stands.
    pub stage: Stage,
    /// The window the node applies: N's own, or a later day's for a LATE
    /// cycle. Chosen when the input is ready.
    pub window: Win,
    /// How far the cycle's time has come by this node's clock; never back.
    pub phase: Phase,
    /// The window ended on a trusted clock: no key signs any more, and the
    /// close may run. Never unset. (A state saved before this field reads
    /// as `false`: the next trusted pass sets it.)
    #[serde(default)]
    pub window_over: bool,
    /// The close-time steps ran: the NOT_SIGNED reports and the votes asked
    /// around the close.
    pub closed_done: bool,
    /// The computation handed out.
    pub compute: Compute,
    /// The first root this node computed for the day (`0x` hex).
    pub root: Option<String>,
    /// A later computation gave another root: no key signs again that day.
    pub halted: bool,
    /// Keys the signer refused for good this cycle (`0x` keyId): its record
    /// says the key signed another result.
    pub refused: BTreeSet<String>,
    /// Keys the signer did not know this cycle: tried again after a restart,
    /// which may bring the key back.
    pub unknown_keys: BTreeSet<String>,
    /// Keys the comparison with 6529.io didn't wait for (`0x` keyId): no
    /// authorization listed them when it ran. They never sign this day, a
    /// day whose comparison they have seen. Kept across restarts; left out
    /// of the JSON while empty, so states written before it read the same.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unwaited: BTreeSet<String>,
    /// The comparison with 6529.io went out for this day: from then no key
    /// signs it, one added to this node afterwards included (the review of
    /// rc.15's comparison rules). A key that could still sign holds the
    /// comparison, so this refuses only keys that came later. Kept across
    /// restarts; left out of the JSON while false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub compare_sent: bool,
    /// The day's votes asked of peers before the first key signs, by a
    /// process that started after the window opened.
    pub ask: Ask,
    /// The first time, from a few minutes before the late time on
    /// ([`Cfg::late_after_secs`], [`Cfg::unfinal_margin_secs`]), that the
    /// data source said B_N + 1 is not final, on a trusted clock: what the
    /// LATE judgement reads.
    pub unfinal_seen: Option<u64>,
    /// Since when the window's end has been due on a clock that isn't
    /// trusted.
    pub held_since: Option<u64>,
}

/// The P53 state with what belongs to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    /// Waiting for the input: B_N + 1's finality, the source, the history.
    Closed {
        /// What it waits for, while the data source says.
        wait: Option<Wait>,
    },
    /// Computing, or computed and about to sign.
    Computing {
        /// The cycle before gave no weights here yet.
        weights_missing: bool,
        /// The computation came back after the window closed by this
        /// node's clock while that clock wasn't trusted: the reason the
        /// close records, unless a key signs once the clock is put right.
        #[serde(with = "opt_reason")]
        missed: Option<Reason>,
    },
    /// At least one key signed.
    Signed,
    /// No key signed. `None`: each key's record says why.
    NotSigned {
        /// The day's own reason, if it has one.
        #[serde(with = "opt_reason")]
        reason: Option<Reason>,
    },
    /// The final certificate's time passed with a certificate held. The
    /// NOT_SIGNED reason, if the day had one, stays.
    Certified {
        /// The NOT_SIGNED reason it had, if any.
        #[serde(with = "opt_reason")]
        reason: Option<Reason>,
    },
    /// `t_N + 7 days`: nothing changes any more.
    Frozen {
        /// The NOT_SIGNED reason it had, if any.
        #[serde(with = "opt_reason")]
        reason: Option<Reason>,
    },
}

/// What a CLOSED cycle waits for, and since when.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wait {
    /// What for.
    pub reason: WaitReason,
    /// Since when, protocol time.
    pub since: u64,
}

/// A cycle's window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Win {
    /// N, or the later day whose window a LATE cycle uses.
    pub window_day: u32,
    /// `t_N`.
    pub opens: u64,
    /// `close_D`.
    pub closes: u64,
}

impl Win {
    /// The protocol's window of cycle `day`.
    pub fn window(&self, day: u32) -> Window {
        Window { cycle_day: day, window_day: self.window_day, opens: self.opens, closes: self.closes }
    }

    /// The machine's form of a protocol window.
    pub fn of(w: &Window) -> Self {
        Win { window_day: w.window_day, opens: w.opens, closes: w.closes }
    }
}

/// How far a cycle's time has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Phase {
    /// Up to the close: a key may sign.
    Open,
    /// The five minutes after the close: votes received still count.
    Tolerance,
    /// Until the final certificate, 30 minutes after the close.
    Closed,
    /// Until the certificates freeze.
    Final,
    /// `t_N + 7 days`.
    Frozen,
}

/// The phase of `day`'s window `w` at `now`. Where a late window's final
/// time comes after `t_N + 7 days`, the cycle freezes first.
pub fn phase_at(day: u32, w: &Win, now: u64) -> Phase {
    let window = w.window(day);
    if now >= window.frozen_at() {
        Phase::Frozen
    } else if now >= window.final_at() {
        Phase::Final
    } else if now > w.closes.saturating_add(TOLERANCE_SECS) {
        Phase::Closed
    } else if now > w.closes {
        Phase::Tolerance
    } else {
        Phase::Open
    }
}

/// The computation handed out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Compute {
    /// One is out and has not come back. A restart clears it: the job died
    /// with the process.
    pub pending: bool,
    /// Started since the last result, across restarts.
    pub attempts: u8,
}

/// The day's votes asked of peers before the first key signs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ask {
    /// Not asked in this process. A restart comes back here: a process that
    /// started late asks again.
    #[default]
    Owed,
    /// Asked: the peers whose answer has not come, and those whose answer
    /// failed, with when.
    Asking {
        /// Peers asked whose answer has not come.
        pending: BTreeSet<String>,
        /// Peers whose answer failed, with when.
        failed: BTreeMap<String, u64>,
    },
    /// A peer answered in full.
    Heard,
}

/// What the gate said about the root this node computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Gate {
    /// The root may be signed.
    Signable,
    /// No vote, for a reason of the cycle's own.
    Refused(#[serde(with = "p53_code")] NotSignedReason),
    /// An unchecked history: recorded, never signed.
    Unchecked,
}

/// What moves a cycle. Every guard the node knows is in the event.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// The data source waits for `reason`.
    Wait {
        /// What for.
        reason: WaitReason,
        /// The clock is trusted: a "not final" counts for the LATE
        /// judgement only then.
        trusted: bool,
    },
    /// B_N + 1 is final here and the input is ready: when it finalized, and
    /// the timestamp of B_N + 1.
    Input {
        /// When B_N + 1 finalized here, as the data source dated it.
        finalized_unix: u64,
        /// The timestamp of B_N + 1.
        next_timestamp: u64,
    },
    /// A computation was handed out.
    ComputeStarted,
    /// The computation died (a panic).
    ComputeLost,
    /// No result from the data source or the computation.
    NoResult {
        /// Why.
        #[serde(with = "p53_code")]
        reason: NotSignedReason,
    },
    /// The computation came back. `weights_held`: the weights of the day
    /// before are here. `before_start`, `before_history`: the window closed
    /// before this data directory first ran, or before it held its history.
    Computed {
        /// The root computed, `0x` hex.
        root: String,
        /// What the gate said of it.
        gate: Gate,
        /// The weights of the day before are here.
        weights_held: bool,
        /// The window closed before this data directory first ran.
        before_start: bool,
        /// The window closed before this node held its history.
        before_history: bool,
    },
    /// A joining node closes the days before the one whose history it took.
    BeforeHistory {
        /// The window closed before this data directory first ran.
        before_start: bool,
    },
    /// A node with no keys computed the day: nothing to sign.
    NoKeys,
    /// At least one key signed.
    Signed,
    /// Keys were tried, while a key could sign, and none signed.
    NoneSigned,
    /// The comparison with 6529.io ran without waiting for `keys` (no
    /// authorization listed them then): they never sign this day.
    Unwaited {
        /// The keys, `0x` keyId.
        keys: BTreeSet<String>,
    },
    /// The comparison with 6529.io went out for this day: no key signs it
    /// from then.
    CompareSent,
    /// The signer refused `key` for good this cycle.
    Refused {
        /// The key, `0x` keyId.
        key: String,
        /// The signer's record says the key signed another result (kept
        /// across restarts); else the signer did not know the key (tried
        /// again after one).
        double_vote: bool,
    },
    /// The day's votes were asked of `peer`.
    AskSent {
        /// The peer asked.
        peer: String,
    },
    /// `peer` answered; `full` once its last page is in.
    AskAnswered {
        /// The peer.
        peer: String,
        /// Its last page is in.
        full: bool,
    },
    /// `peer`'s answer failed.
    AskFailed {
        /// The peer.
        peer: String,
    },
    /// A pass, with whether the clock is trusted.
    Tick {
        /// The clock is trusted (`ClockHealth::Synchronized`).
        trusted: bool,
    },
    /// The close-time steps ran. `weights_held`: the day before's weights
    /// are here.
    Close {
        /// The day before's weights are here.
        weights_held: bool,
    },
    /// The final certificate's time passed. `holds_cert`: the node holds a
    /// certificate of the day.
    Final {
        /// The node holds a certificate of the day.
        holds_cert: bool,
    },
    /// The certificates froze.
    Freeze,
}

/// What a step asks of the node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// The table does not allow `event` at `from`; nothing changed.
    Illegal {
        /// The stage it was at.
        from: Stage,
        /// The event refused.
        event: Event,
    },
    /// A second computation gave another root: the day signs nothing more.
    Nondeterminism {
        /// The first root, `0x` hex.
        first: String,
        /// The root that differs.
        second: String,
    },
    /// This many computations started without a result.
    ComputeStuck {
        /// Computations started.
        attempts: u8,
    },
}

/// The fields of the record, and the node's guards, as the state gives them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    /// `CycleRecord.state`.
    pub state: CycleState,
    /// `CycleRecord.waiting`.
    pub waiting: Option<WaitReason>,
    /// `CycleRecord.not_signed`.
    pub not_signed: Option<String>,
    /// `CycleRecord.window`.
    pub window: WindowView,
    /// Since when the cycle waits for `waiting`.
    pub waiting_since: Option<u64>,
    /// How far the cycle's time has come.
    pub phase: Phase,
    /// The window ended on a trusted clock.
    pub window_over: bool,
    /// The close-time steps ran.
    pub closed_done: bool,
    /// No key signs again this day.
    pub halted: bool,
    /// A key may sign at `now`.
    pub may_sign: bool,
    /// The close-time steps are due.
    pub close_due: bool,
    /// The final step is due.
    pub final_due: bool,
    /// Freezing is due.
    pub freeze_due: bool,
    /// No key of this node can still change the day: a reason for the cycle,
    /// or the window closed.
    pub settled: bool,
    /// The window closed before the node could sign: it was off, behind,
    /// before it first ran or before it held its history.
    pub missed: bool,
}

impl Cycle {
    /// A new CLOSED cycle with its normal window.
    pub fn new(day: u32) -> Self {
        Cycle {
            day,
            stage: Stage::Closed { wait: None },
            window: Win::of(&Window::normal(day)),
            phase: Phase::Open,
            window_over: false,
            closed_done: false,
            compute: Compute::default(),
            root: None,
            halted: false,
            refused: BTreeSet::new(),
            unknown_keys: BTreeSet::new(),
            unwaited: BTreeSet::new(),
            compare_sent: false,
            ask: Ask::Owed,
            unfinal_seen: None,
            held_since: None,
        }
    }

    /// The reason the day did not sign, if it has one of its own.
    pub fn reason(&self) -> Option<Reason> {
        match &self.stage {
            Stage::NotSigned { reason } | Stage::Certified { reason } | Stage::Frozen { reason } => *reason,
            _ => None,
        }
    }

    /// Whether a key may sign at `now`: computed, not halted, before the
    /// close, inside the window, and the day not settled without a vote.
    pub fn may_sign(&self, now: u64) -> bool {
        self.root.is_some()
            && !self.halted
            && !self.closed_done
            && !self.window_over
            && self.window.opens <= now
            && now <= self.window.closes
            && matches!(self.stage, Stage::Computing { .. } | Stage::NotSigned { reason: None } | Stage::Signed)
    }

    /// Whether the close-time steps are due.
    pub fn close_due(&self) -> bool {
        self.window_over && !self.closed_done && !matches!(self.stage, Stage::Closed { .. } | Stage::Frozen { .. })
    }

    /// Whether the final step is due.
    pub fn final_due(&self) -> bool {
        self.phase >= Phase::Final && matches!(self.stage, Stage::Signed | Stage::NotSigned { .. })
    }

    /// Whether freezing is due.
    pub fn freeze_due(&self) -> bool {
        self.phase == Phase::Frozen && matches!(self.stage, Stage::Certified { .. } | Stage::NotSigned { .. })
    }

    /// Whether a peer's full answer to the day's votes is in.
    pub fn ask_heard(&self) -> bool {
        self.ask == Ask::Heard
    }

    /// Whether `key` (`0x` keyId) may not sign this cycle: the signer
    /// refused it, for good or as a key it did not know; the comparison
    /// didn't wait for it; or the comparison went out, after which no key
    /// signs. A key that signed is unaffected: it signed before.
    pub fn is_refused(&self, key: &str) -> bool {
        self.compare_sent
            || self.refused.contains(key)
            || self.unknown_keys.contains(key)
            || self.unwaited.contains(key)
    }

    /// Whether the window's end, and with it the close, would be due at
    /// phase `p`: what an untrusted clock holds.
    fn end_held_at(&self, p: Phase) -> bool {
        p >= Phase::Tolerance && Cycle { window_over: true, ..self.clone() }.close_due()
    }
}

/// One step. The state comes back unchanged, with [`Effect::Illegal`] only,
/// when the table does not allow `e`.
pub fn step(cfg: &Cfg, s: Cycle, e: Event, now: u64) -> (Cycle, Vec<Effect>) {
    let mut next = s.clone();
    let mut fx = Vec::new();
    match apply(cfg, &mut next, &e, now, &mut fx) {
        Ok(()) => (next, fx),
        Err(Refused) => {
            let from = s.stage.clone();
            (s, vec![Effect::Illegal { from, event: e }])
        }
    }
}

/// A pair the table does not allow.
struct Refused;

fn apply(cfg: &Cfg, s: &mut Cycle, e: &Event, now: u64, fx: &mut Vec<Effect>) -> Result<(), Refused> {
    use Stage as S;
    match e {
        Event::Wait { reason, trusted } => {
            if let S::Closed { wait } = &mut s.stage {
                let since = wait.map_or(now, |w| w.since);
                *wait = Some(Wait { reason: *reason, since });
                // Only a "not final" from a few minutes before the late time
                // on counts (choose_window); the first one is kept, so the
                // record is written once for it, not on every ask.
                let late_by = boundary(s.day).saturating_add(cfg.late_after_secs);
                let counts = |t: u64| t.saturating_add(cfg.unfinal_margin_secs) >= late_by;
                if *reason == WaitReason::WaitingFinality
                    && *trusted
                    && counts(now)
                    && !s.unfinal_seen.is_some_and(counts)
                {
                    s.unfinal_seen = Some(now);
                }
            }
        }
        Event::Input { finalized_unix, next_timestamp } => {
            // Computed on any clock: the day's votes are judged by it, for
            // the network. A LATE window needs proof the clock does not give
            // alone: the chain's own time, or a "not final" seen on a
            // trusted clock.
            if matches!(s.stage, S::Closed { .. }) {
                s.window = choose_window(cfg, s.day, s.unfinal_seen, *finalized_unix, *next_timestamp);
                s.stage = S::Computing { weights_missing: false, missed: None };
            }
        }
        Event::ComputeStarted => {
            if s.compute.pending || matches!(s.stage, S::Closed { .. }) {
                return Err(Refused);
            }
            s.compute.pending = true;
            s.compute.attempts = s.compute.attempts.saturating_add(1);
            // Said at the limit and at every start after it, so an alert
            // dropped at a restart rises again.
            if s.compute.attempts >= cfg.stuck_after {
                fx.push(Effect::ComputeStuck { attempts: s.compute.attempts });
            }
        }
        Event::ComputeLost => {
            if !s.compute.pending {
                return Err(Refused);
            }
            s.compute.pending = false;
        }
        Event::NoResult { reason } => {
            s.compute = Compute::default();
            if matches!(s.stage, S::Closed { .. } | S::Computing { .. }) {
                s.stage = S::NotSigned { reason: Some(Reason::P53(*reason)) };
            }
        }
        Event::Computed { root, gate, weights_held, before_start, before_history } => {
            if matches!(s.stage, S::Closed { .. }) {
                return Err(Refused);
            }
            s.compute = Compute::default();
            match &s.root {
                None => s.root = Some(root.clone()),
                Some(first) if first != root => {
                    if !s.halted {
                        fx.push(Effect::Nondeterminism { first: first.clone(), second: root.clone() });
                    }
                    s.halted = true;
                }
                Some(_) => {}
            }
            let missed = if *before_start {
                Reason::BeforeStart
            } else if *before_history {
                Reason::BeforeHistory
            } else {
                Reason::WindowClosed
            };
            if s.halted {
                // "It signs nothing more that day": a day no key signed yet
                // says why.
                let mismatch = Some(Reason::P53(NotSignedReason::DualRunMismatch));
                if matches!(s.stage, S::Computing { .. } | S::NotSigned { reason: None }) {
                    s.stage = S::NotSigned { reason: mismatch };
                }
            } else if matches!(s.stage, S::Computing { .. }) {
                let after_close = s.window_over;
                // Past the close by the day's own time (the phase, which a
                // clock running ahead can't move on), on a clock not trusted
                // yet: the close says so, unless the clock is put right in
                // time.
                let late = (s.phase >= Phase::Tolerance).then_some(missed);
                s.stage = match gate {
                    Gate::Refused(r) => S::NotSigned { reason: Some(Reason::P53(*r)) },
                    Gate::Unchecked => S::NotSigned {
                        reason: Some(if *before_history { Reason::BeforeHistory } else { Reason::Unchecked }),
                    },
                    Gate::Signable if after_close => S::NotSigned { reason: Some(missed) },
                    Gate::Signable => S::Computing { weights_missing: !weights_held, missed: late },
                };
            }
        }
        Event::BeforeHistory { before_start } => {
            if !matches!(s.stage, S::Closed { .. } | S::Computing { .. }) {
                return Err(Refused);
            }
            let r = if *before_start { Reason::BeforeStart } else { Reason::BeforeHistory };
            s.stage = S::NotSigned { reason: Some(r) };
        }
        Event::NoKeys => {
            if !matches!(s.stage, S::Computing { .. }) {
                return Err(Refused);
            }
            s.stage = S::NotSigned { reason: None };
        }
        Event::Signed => {
            if !s.may_sign(now) {
                return Err(Refused);
            }
            s.stage = S::Signed;
        }
        Event::NoneSigned => {
            // Keys are tried only while a key may sign.
            if !s.may_sign(now) {
                return Err(Refused);
            }
            if let S::Computing { .. } = s.stage {
                s.stage = S::NotSigned { reason: None };
            }
        }
        Event::Unwaited { keys } => {
            if matches!(s.stage, S::Frozen { .. }) {
                return Err(Refused);
            }
            s.unwaited.extend(keys.iter().cloned());
        }
        Event::CompareSent => {
            if matches!(s.stage, S::Frozen { .. }) {
                return Err(Refused);
            }
            s.compare_sent = true;
        }
        Event::Refused { key, double_vote } => {
            if matches!(s.stage, S::Frozen { .. }) {
                return Err(Refused);
            }
            if *double_vote {
                s.refused.insert(key.clone());
            } else {
                s.unknown_keys.insert(key.clone());
            }
        }
        Event::AskSent { peer } => match &mut s.ask {
            Ask::Heard => return Err(Refused),
            Ask::Owed => {
                s.ask = Ask::Asking { pending: BTreeSet::from([peer.clone()]), failed: BTreeMap::new() };
            }
            Ask::Asking { pending, .. } => {
                pending.insert(peer.clone());
            }
        },
        Event::AskAnswered { peer, full } => {
            if let Ask::Asking { pending, .. } = &mut s.ask {
                if *full {
                    pending.remove(peer);
                }
            }
            if *full {
                s.ask = Ask::Heard;
            }
        }
        Event::AskFailed { peer } => match &mut s.ask {
            Ask::Heard => {}
            Ask::Owed => {
                s.ask = Ask::Asking { pending: BTreeSet::new(), failed: BTreeMap::from([(peer.clone(), now)]) };
            }
            Ask::Asking { pending, failed } => {
                pending.remove(peer);
                failed.insert(peer.clone(), now);
            }
        },
        Event::Tick { trusted } => {
            if matches!(s.stage, S::Closed { .. }) {
                // The window is chosen at the input: time does not move a
                // cycle that has none yet.
                s.held_since = None;
            } else {
                // The day's time moves by any clock, never back: the final
                // certificate and freezing are the network's.
                let at = phase_at(s.day, &s.window, now);
                s.phase = s.phase.max(at);
                if *trusted {
                    s.window_over |= at >= Phase::Tolerance;
                    s.held_since = None;
                } else if !s.window_over && s.end_held_at(at) {
                    s.held_since.get_or_insert(now);
                }
            }
        }
        Event::Close { weights_held } => {
            if !s.close_due() {
                return Err(Refused);
            }
            if let S::Computing { missed, .. } = s.stage {
                let reason = missed.or((!weights_held).then_some(Reason::WaitingWeights));
                s.stage = S::NotSigned { reason };
            }
            s.closed_done = true;
        }
        Event::Final { holds_cert } => {
            if !s.final_due() {
                return Err(Refused);
            }
            match s.stage {
                S::Signed => s.stage = S::Certified { reason: None },
                S::NotSigned { reason } if *holds_cert => s.stage = S::Certified { reason },
                _ => {}
            }
        }
        Event::Freeze => {
            if !s.freeze_due() {
                return Err(Refused);
            }
            s.stage = S::Frozen { reason: s.reason() };
        }
    }
    Ok(())
}

/// P53 §10.2: LATE when B_N + 1 was not final by `t_N + 18 h`, judged from
/// this node's own data source and by chain time, never by when this node
/// first looked. Two things prove it: B_N + 1 itself is stamped after that
/// time, or the source said "not final" at it, a few minutes before it, or
/// any time after it. A node with neither takes the normal window.
pub fn choose_window(cfg: &Cfg, day: u32, unfinal_seen: Option<u64>, finalized_unix: u64, next_timestamp: u64) -> Win {
    let late_by = boundary(day).saturating_add(cfg.late_after_secs);
    let saw_it_waiting = unfinal_seen.is_some_and(|s| s.saturating_add(cfg.unfinal_margin_secs) >= late_by);
    let chain_late = next_timestamp > late_by;
    let w = if finalized_unix > late_by && (saw_it_waiting || chain_late) {
        Window::for_cycle(day, finalized_unix)
    } else {
        Window::normal(day)
    };
    Win::of(&w)
}

/// What the state shows.
pub fn view(_cfg: &Cfg, s: &Cycle, now: u64) -> View {
    let (state, mut waiting, mut since) = match &s.stage {
        Stage::Closed { wait } => (CycleState::Closed, wait.map(|w| w.reason), wait.map(|w| w.since)),
        Stage::Computing { weights_missing, .. } => {
            (CycleState::Computing, weights_missing.then_some(WaitReason::WaitingWeights), None)
        }
        Stage::Signed => (CycleState::Signed, None, None),
        Stage::NotSigned { .. } => (CycleState::NotSigned, None, None),
        Stage::Certified { .. } => (CycleState::Certified, None, None),
        Stage::Frozen { .. } => (CycleState::Frozen, None, None),
    };
    if let Some(t) = s.held_since {
        waiting = Some(WaitReason::Clock);
        since = Some(t);
    }
    let reason = s.reason();
    let w = s.window.window(s.day);
    View {
        state,
        waiting,
        not_signed: reason.map(|r| r.code().to_string()),
        window: WindowView {
            opens: w.opens,
            closes: w.closes,
            final_at: w.final_at(),
            frozen_at: w.frozen_at(),
            late: w.is_late(),
        },
        waiting_since: since,
        phase: s.phase,
        window_over: s.window_over,
        closed_done: s.closed_done,
        halted: s.halted,
        may_sign: s.may_sign(now),
        close_due: s.close_due(),
        final_due: s.final_due(),
        freeze_due: s.freeze_due(),
        settled: reason.is_some() || s.window_over,
        missed: matches!(reason, Some(Reason::WindowClosed | Reason::BeforeStart | Reason::BeforeHistory)),
    }
}

/// The form written with the record: what lives only as long as the
/// process (a computation handed out, the votes asked, keys the signer
/// did not know) is left out.
pub fn persist(s: &Cycle) -> Cycle {
    let mut saved = s.clone();
    saved.compute.pending = false;
    saved.ask = Ask::Owed;
    saved.unknown_keys.clear();
    saved
}

/// The state from what [`persist`] wrote.
pub fn restore(saved: Cycle) -> Cycle {
    persist(&saved)
}

/// The record fields a build before this machine wrote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Legacy<'a> {
    /// `day`.
    pub day: u32,
    /// `state`.
    pub state: CycleState,
    /// `waiting`.
    pub waiting: Option<WaitReason>,
    /// `not_signed`.
    pub not_signed: Option<&'a str>,
    /// `window`.
    pub window: &'a WindowView,
    /// `cycle_root`.
    pub cycle_root: Option<&'a str>,
    /// `updated_unix`.
    pub updated_unix: u64,
}

/// The state of a record written before this machine existed: the only
/// place a reason code is read back. An unknown code reads as BEHIND (it
/// fails closed and claims nothing on the wire), and `unknown` says so.
pub fn from_legacy(r: &Legacy<'_>) -> (Cycle, bool) {
    let mut unknown = false;
    let mut reason = || {
        let parsed = r.not_signed.and_then(Reason::of_code);
        unknown |= r.not_signed.is_some() && parsed.is_none();
        // A code this build doesn't know is still a reason the day was not
        // signed: it fails closed, never open to signing. BEHIND (this build
        // couldn't follow the day) claims nothing on the wire: the close
        // sends no report for it and raises no OFFLINE.
        if r.not_signed.is_some() && parsed.is_none() {
            return Some(Reason::Behind);
        }
        parsed
    };
    let stage = match r.state {
        CycleState::Open | CycleState::Closed => {
            Stage::Closed { wait: r.waiting.map(|reason| Wait { reason, since: r.updated_unix }) }
        }
        CycleState::Computing => {
            Stage::Computing { weights_missing: r.waiting == Some(WaitReason::WaitingWeights), missed: None }
        }
        CycleState::Signed => Stage::Signed,
        CycleState::NotSigned => Stage::NotSigned { reason: reason() },
        CycleState::Certified => Stage::Certified { reason: reason() },
        CycleState::Frozen => Stage::Frozen { reason: reason() },
    };
    // The day whose close the window ends on: N, or a LATE cycle's later day.
    let window_day = u32::try_from(r.window.closes.saturating_sub(keys::provisional::WINDOW_CLOSE_SECS) / 86_400)
        .unwrap_or(u32::MAX)
        .max(r.day);
    let closed_done = matches!(stage, Stage::Certified { .. } | Stage::Frozen { .. });
    // A certified day is past its final time, a frozen one past its freeze:
    // the record says so, and no tick may be needed to know it (the days'
    // time holds at a start until the clock has a reference).
    let phase = match stage {
        Stage::Certified { .. } => Phase::Final,
        Stage::Frozen { .. } => Phase::Frozen,
        _ => Phase::Open,
    };
    let c = Cycle {
        day: r.day,
        stage,
        window: Win { window_day, opens: r.window.opens, closes: r.window.closes },
        phase,
        window_over: closed_done,
        closed_done,
        compute: Compute::default(),
        root: r.cycle_root.map(str::to_string),
        halted: false,
        refused: BTreeSet::new(),
        unknown_keys: BTreeSet::new(),
        unwaited: BTreeSet::new(),
        compare_sent: false,
        ask: Ask::Owed,
        unfinal_seen: None,
        held_since: None,
    };
    (c, unknown)
}

/// `Option<Reason>` as its code string, or null.
mod opt_reason {
    use crate::types::Reason;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(r: &Option<Reason>, s: S) -> Result<S::Ok, S::Error> {
        match r {
            Some(r) => s.serialize_some(r.code()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Reason>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(None),
            Some(code) => Reason::of_code(&code)
                .map(Some)
                .ok_or_else(|| serde::de::Error::custom(format!("unknown reason {code:?}"))),
        }
    }
}

/// A P53 reason as its code string.
mod p53_code {
    use super::{reason_code, reason_of_code};
    use protocol::messages::NotSignedReason;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(r: &NotSignedReason, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(reason_code(*r))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<NotSignedReason, D::Error> {
        let code = String::deserialize(d)?;
        reason_of_code(&code).ok_or_else(|| serde::de::Error::custom(format!("unknown P53 reason {code:?}")))
    }
}

#[cfg(test)]
mod tests;
