//! Whether this node follows the chain (P61 3.3 and 8.7; ENGINE.md 7), as a
//! pure state machine. Duties, voting and proposing, sign only while it
//! follows ([`Follow::may_sign`]); the daily path is never touched.
//!
//! Three states, as node-api's chain state shows them:
//! - **Catching up.** Sync says duties pause ([`Event::Sync`]): the
//!   release chain isn't whole, the start's grace for a first status that
//!   claims a head ahead, or catch-up moving the head (`sm::sync`, three
//!   cases only: no claim alone pauses anything). A node also starts
//!   here: until it has heard a trusted peer's status (accepted, not
//!   resting, not unproven) it hasn't compared its head with anyone's.
//!   With no trusted peer for [`Cfg::alone_ms`] it follows alone, so a
//!   one-node devnet proposes, and a lone refused liar keeps no node
//!   waiting; with one it waits for its status.
//! - **Following.** Otherwise.
//! - **Stopped** (8.7). When votes for a target this node doesn't hold as
//!   valid pass 8.7's threshold ([`Event::Unfollowable`]), the node first
//!   fetches the newest release list ([`Effect::FetchReleases`]) and keeps
//!   its state meanwhile. A list that names a newer release settles it: the
//!   update is coming, and the node stops until it restarts on it. A list
//!   with none, or no list within [`Cfg::release_ms`], leaves it stopped,
//!   saying its release may need an update; a list that comes later and
//!   names a newer release still says the update is coming. Holding the
//!   target's block as valid ends the stop ([`Event::Held`]).
//! - **Stopped by the rules' start** ([`Stop::Rules`]). The newest verified
//!   release list starts a rule version this release can't run, and the
//!   clock reached its first slot ([`Event::RulesDue`], `sync::rules`): the
//!   node stops at once, whatever 8.7's count says and whether or not a
//!   block exists at that slot. The list in hand says why: an update is
//!   coming when it names a newer release. It ends only when a newer list
//!   (a higher sequence than the one that stopped it) gives this chain's
//!   starts and none this release can't run by now ([`Event::RulesLifted`]),
//!   or when an update that runs the rule version starts afresh. While both
//!   stops hold, the rules' is the one shown; holding 8.7's target ends
//!   8.7's alone.
//!
//! **The clock.** A head more than [`Cfg::lag_slots`] behind the clock
//! makes the node ask every peer's status and raise an alert
//! ([`Effect::Lagging`]), at most once every [`Cfg::ask_ms`]. The lag alone
//! stops no signing: when no peer has newer blocks, slots went empty for
//! everyone, and the chain recovers only if nodes go on voting and
//! proposing on the head they hold. Signing on an old head is safe, since
//! the chain signer's records refuse a double or surround vote. A node
//! behind its peers is caught by their statuses.
//!
//! **The bounds**, each a [`Cfg`] field: a node with no trusted peer follows
//! [`Cfg::alone_ms`] after it starts (60 s); a head [`Cfg::lag_slots`]
//! behind the clock (32 slots, an epoch) asks and alerts; the release list
//! is waited for [`Cfg::release_ms`] (5 minutes). The peer bound, a head
//! more than 2 slots ahead, is sync's `follow_slots`.
//!
//! Pure: time is an input, and an event the machine can't take is
//! reported ([`Effect::Illegal`]) and changes nothing.

use chain_tx::hash::B32;

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "follow";

/// The timing. [`Cfg::default`] is the lane's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    /// A node with no trusted peer follows this long after it starts, so a node
    /// alone, as on a one-node devnet, still proposes.
    pub alone_ms: u64,
    /// A head this many slots behind the clock asks every peer's status:
    /// an epoch at the launch values.
    pub lag_slots: u64,
    /// At most one such ask in this long.
    pub ask_ms: u64,
    /// The release list's answer is waited for this long.
    pub release_ms: u64,
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg { alone_ms: 60_000, lag_slots: 32, ask_ms: 30_000, release_ms: 300_000 }
    }
}

/// A checkpoint: an epoch and its block's root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Target {
    pub epoch: u64,
    pub root: B32,
}

/// What stopped the node, and so what ends the stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// 8.7: votes for this target, whose block this node doesn't hold as
    /// valid, passed the threshold. Holding the block as valid ends it.
    Votes(Target),
    /// The release list of sequence `sequence` starts rule version
    /// `rule_version`, which this release can't run, at slot `slot` of its
    /// clock, and the clock reached it. A newer list that no longer starts
    /// a rule version this release can't run by now ends it, or an update
    /// that runs the rule version.
    Rules { rule_version: u32, slot: u64, sequence: u64 },
}

/// Why the node stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The newest release list names a newer release: the update is
    /// coming.
    UpdateComing,
    /// It names none, or didn't come: this release may need an update.
    ReleaseMayNeedUpdate,
}

/// The state, as node-api's chain state shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    CatchingUp,
    Following,
    Stopped { stop: Stop, why: Why },
}

/// What moves the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// Sync's word: whether it is catching up, whether it has heard a
    /// trusted peer's status yet, and whether a trusted peer is up.
    Sync { catching_up: bool, heard: bool, peers: bool },
    /// The head's slot and the clock's, each pass.
    Head { head_slot: u64, now_slot: u64 },
    /// 8.7: votes for `target` pass the threshold, and this node doesn't
    /// hold its block as valid.
    Unfollowable { target: Target },
    /// The newest release list came: whether it names a newer release.
    ReleaseList { newer: bool },
    /// The engine holds the block of `root` as valid.
    Held { root: B32 },
    /// The clock is at or past `slot`, where the release list of sequence
    /// `sequence` starts rule version `rule_version`, which this release
    /// can't run (`sync::rules`); `newer`, the list names a newer release.
    /// Given every pass while it holds.
    RulesDue { rule_version: u32, slot: u64, sequence: u64, newer: bool },
    /// The release list of sequence `sequence` gives this chain's rule
    /// starts, and none this release can't run is due. Given every pass
    /// while it holds; a list with no word on this chain gives neither.
    RulesLifted { sequence: u64 },
    /// Time passed.
    Tick,
}

/// An event the machine cannot take. It changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    /// The clock went back.
    ClockBack { now_ms: u64, was_ms: u64 },
    /// A release list nobody asked for.
    UnaskedList,
}

/// What the shell does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// The state changed: the API's chain state, and the duties' gate.
    State(State),
    /// Fetch the newest release list now.
    FetchReleases,
    /// The head is `behind` slots behind the clock: ask every peer's
    /// status now (sync's statuses), and raise the alert.
    Lagging {
        behind: u64,
    },
    Illegal(Illegal),
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Follow {
    cfg: Cfg,
    now_ms: u64,
    started_ms: u64,
    catching_up: bool,
    heard: bool,
    has_peers: bool,
    /// A release list asked for this target, since then.
    checking: Option<(Target, u64)>,
    /// The list's answer for a stop it timed out: it can still say the
    /// update is coming.
    late: Option<Target>,
    stopped: Option<(Target, Why)>,
    /// The rules' stop, apart from 8.7's: each ends its own way.
    rules: Option<(Stop, Why)>,
    last_ask_ms: Option<u64>,
    state: State,
}

impl Follow {
    /// A machine started at `now_ms`, catching up until it has compared.
    pub fn new(cfg: Cfg, now_ms: u64) -> Follow {
        Follow {
            cfg,
            now_ms,
            started_ms: now_ms,
            catching_up: false,
            heard: false,
            has_peers: false,
            checking: None,
            late: None,
            stopped: None,
            rules: None,
            last_ask_ms: None,
            state: State::CatchingUp,
        }
    }

    /// A machine started at `now_ms` already stopped by each of `kept`
    /// (8.7's, the rules', or both, as [`Follow::stops`] gave them): stops
    /// kept across a restart, so a node that stopped doesn't go back to
    /// signing on blocks the network left. Each ends as ever: 8.7's once
    /// the target's block is held as valid ([`Event::Held`]), the rules' by
    /// a newer list ([`Event::RulesLifted`]). With none, [`Follow::new`].
    pub fn new_stopped(cfg: Cfg, now_ms: u64, kept: &[(Stop, Why)]) -> Follow {
        let mut f = Follow::new(cfg, now_ms);
        for &(stop, why) in kept {
            match stop {
                Stop::Votes(target) => f.stopped = Some((target, why)),
                Stop::Rules { .. } => f.rules = Some((stop, why)),
            }
        }
        f.state = f.decide();
        f
    }

    /// The stops that hold, each with why: 8.7's first, then the rules'.
    /// Both can hold at once; the state shows the rules'. What the kept
    /// file keeps.
    pub fn stops(&self) -> Vec<(Stop, Why)> {
        let votes = self.stopped.map(|(t, why)| (Stop::Votes(t), why));
        votes.into_iter().chain(self.rules).collect()
    }

    /// One event at `now_ms`.
    pub fn step(mut self, now_ms: u64, e: Event) -> (Follow, Vec<Effect>) {
        let fx = self.apply(now_ms, e);
        (self, fx)
    }

    /// One event at `now_ms`, in place.
    pub fn apply(&mut self, now_ms: u64, e: Event) -> Vec<Effect> {
        if now_ms < self.now_ms {
            return vec![Effect::Illegal(Illegal::ClockBack { now_ms, was_ms: self.now_ms })];
        }
        if matches!(e, Event::ReleaseList { .. }) && self.checking.is_none() && self.late.is_none() {
            return vec![Effect::Illegal(Illegal::UnaskedList)];
        }
        self.now_ms = now_ms;
        let mut fx = Vec::new();
        match e {
            Event::Sync { catching_up, heard, peers } => {
                self.catching_up = catching_up;
                self.heard |= heard;
                self.has_peers = peers;
            }
            Event::Head { head_slot, now_slot } => {
                let lagging = now_slot > head_slot.saturating_add(self.cfg.lag_slots);
                let due = self.last_ask_ms.is_none_or(|t| t.saturating_add(self.cfg.ask_ms) <= now_ms);
                if lagging && due {
                    self.last_ask_ms = Some(now_ms);
                    fx.push(Effect::Lagging { behind: now_slot - head_slot });
                }
            }
            Event::Unfollowable { target } => {
                if self.stopped.is_none() && self.rules.is_none() && self.checking.is_none() {
                    self.checking = Some((target, now_ms));
                    fx.push(Effect::FetchReleases);
                }
            }
            Event::ReleaseList { newer } => {
                if let Some((target, _)) = self.checking.take() {
                    let why = if newer { Why::UpdateComing } else { Why::ReleaseMayNeedUpdate };
                    self.stopped = Some((target, why));
                } else if let Some(target) = self.late.take() {
                    if newer && self.stopped.is_some_and(|(t, _)| t == target) {
                        self.stopped = Some((target, Why::UpdateComing));
                    }
                }
            }
            Event::Held { root } => {
                if self.stopped.is_some_and(|(t, _)| t.root == root) {
                    self.stopped = None;
                    self.late = None;
                }
                if self.checking.is_some_and(|(t, _)| t.root == root) {
                    self.checking = None;
                }
            }
            Event::RulesDue { rule_version, slot, sequence, newer } => {
                let why = if newer { Why::UpdateComing } else { Why::ReleaseMayNeedUpdate };
                self.rules = Some((Stop::Rules { rule_version, slot, sequence }, why));
            }
            Event::RulesLifted { sequence } => {
                if self.rules.is_some_and(|(s, _)| matches!(s, Stop::Rules { sequence: was, .. } if sequence > was)) {
                    self.rules = None;
                }
            }
            Event::Tick => {
                if let Some((target, since)) = self.checking {
                    if since.saturating_add(self.cfg.release_ms) <= now_ms {
                        self.checking = None;
                        self.late = Some(target);
                        self.stopped = Some((target, Why::ReleaseMayNeedUpdate));
                    }
                }
            }
        }
        let next = self.decide();
        if next != self.state {
            self.state = next;
            fx.push(Effect::State(next));
        }
        fx
    }

    fn decide(&self) -> State {
        if let Some((stop, why)) = self.rules {
            return State::Stopped { stop, why };
        }
        if let Some((target, why)) = self.stopped {
            return State::Stopped { stop: Stop::Votes(target), why };
        }
        let alone = !self.has_peers && self.started_ms.saturating_add(self.cfg.alone_ms) <= self.now_ms;
        let compared = self.heard || alone;
        if self.catching_up || !compared {
            State::CatchingUp
        } else {
            State::Following
        }
    }

    /// The state now.
    pub fn state(&self) -> State {
        self.state
    }

    /// Whether duties may sign: only while following.
    pub fn may_sign(&self) -> bool {
        self.state == State::Following
    }

    /// Whether a release list is being fetched for 8.7, or awaited after
    /// its time ran out.
    pub fn checking(&self) -> bool {
        self.checking.is_some() || self.late.is_some()
    }
}
