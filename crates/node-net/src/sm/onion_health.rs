//! The health of the node's own onion service, as one machine: its
//! self-tests, the rebuilds and Tor restarts they call for, and the
//! `ONION_UNREACHABLE` alert.
//!
//! Arti's onion service can decay over hours while Arti still says it runs
//! ("Too many preemptive onion service circuits failed", descriptors that
//! clients cannot fetch). A rebuild with the same keys has ended it each
//! time. So the node tests its own address from outside, as a peer would
//! reach it (descriptor lookup, introduction, rendezvous, on a circuit of
//! its own), and acts on what the tests say:
//!
//! - **Self-tests.** The first [`FIRST_PROBE`] after a start, a rebuild or
//!   a Tor restart (a new descriptor takes that long to reach the
//!   directories), then every [`PROBE_EVERY`], [`PROBE_AFTER_FAIL`] after
//!   one that failed; while in trouble, every [`PROBE_IN_TROUBLE`], or
//!   [`PROBE_AFTER_FAIL`] after a good one, to confirm it. When
//!   Arti starts saying the service is unreachable, one test comes at once
//!   to check it. A test that fails within [`GRACE`] of a launch while Arti
//!   says the service is still starting doesn't count, nor one that fails
//!   while Tor itself is not connected.
//! - **Trouble** starts at [`FAILS_IN_A_ROW`] failed tests in a row, or
//!   [`FAILS_IN_WINDOW`] failed of the last [`WINDOW`]: a service that
//!   fails every other test is out of reach for half its peers' tries. On
//!   the night of 6 November one of 6529's Bootstraps failed 47 tests in 15
//!   hours, with good ones between, and the rule before this one (15
//!   minutes of unbroken failure, ended by one good test) never rebuilt it.
//!   Trouble ends at [`OKS_TO_END`] good tests in a row. Trouble that comes
//!   back within [`SPELL_MEMORY`] of its end carries on with its actions
//!   (the next is a Tor restart, not another rebuild); the alert counts
//!   from the new start.
//! - **Actions**, while Tor is connected: a rebuild as soon as trouble
//!   starts; if the trouble lasts, a restart of the Tor client
//!   [`ACTION_EVERY`] later (the self-test, the descriptor uploads and the
//!   service's circuits share that client), then restarts at doubling waits
//!   up to [`ACTION_MAX`]. Each action needs a failed test since the one
//!   before. While Tor is not connected nothing is rebuilt: that is Tor's
//!   state, shown as such.
//! - **The alert** is raised after [`ALERT_AFTER`] of trouble, so a rebuild
//!   that works at once leaves none, and cleared when the trouble ends or
//!   the service is closed. After [`TOR_DOWN_CLEARS`] without Tor itself
//!   connected it is down: Tor's state speaks for the node. Once Tor is,
//!   it comes back only after a test fails again.
//! - **A service not launched yet** (version 3: before Tor's first READY,
//!   or while the last service under its name still holds its state) is
//!   launched once Tor is ready ([`Action::Launch`]), as a stopped one is
//!   relaunched; its first test comes as after any launch.
//! - **A service that stopped by itself** is launched again, once a minute
//!   at most; a launch that fails counts as a failed test, so a service
//!   that won't come back is rebuilt, then Tor restarted. **A closed one**
//!   (its host was shut down or rebuilt) ends the watcher.
//! - **A new Tor client** (the holder's new proxy replaced it, version 3):
//!   the service still runs on the old one, so it is launched again on the
//!   new one, with the same keys and address ([`Action::Move`]), as soon as
//!   nothing else is under way, once a minute at most. It is no repair: no
//!   trouble starts or ends with it.
//!
//! **At home** (the peer-to-peer release, version 3), where the onion
//! service is how other validators reach a holder's computer and the same
//! Tor client carries the node's own votes:
//! - The ladder stops at rebuilds while the node's own connections through
//!   Tor work (peers connected): the client is fine, and a restart would
//!   cut them. A Tor restart comes only when they don't, and at most once in
//!   [`HOME_RESTART_EVERY`]. (The connect machine restarts a Tor whose
//!   every dial times out sooner: [`crate::hosts::onion_owns_tor_restarts`].)
//! - The first self-test after a launch comes as soon as Arti says the
//!   service runs (its descriptor is up), [`FIRST_PROBE_EARLIEST`] after the
//!   launch at the soonest, not [`FIRST_PROBE`] later: other validators
//!   learn the address only once a test passed ([`reach`]).
//! - At home a node's own connections through Tor make the difference
//!   between a service in trouble and a Tor in trouble; on a rack the
//!   ladder is version 2's.
//!
//! On every node (version 3), after the computer slept ([`Event::Woke`]),
//! failed tests and failed relaunches don't count for [`WAKE_GRACE`], which
//! a good test ends early: Arti can say a service runs while its
//! introduction points died in the sleep. The next test is due at once
//! (the next look starts it, unless something else is under way), and
//! [`reach`] holds what it said when the computer woke, over anything but a
//! closed service. A second sleep in the grace starts it again, holding the
//! same value.
//!
//! [`reach`] says, for the address book, whether other validators can be
//! given the address: up only once a test passed since the service was
//! last launched, down with a reason (starting, descriptors not uploaded,
//! failing tests, relaunching, Tor down, closed). The network gives it out
//! as `OnionReach` (`Relaunching` as `Rebuilding`, `Closed` as `Off`).
//! [`step`] decides from times and observations only; the network's
//! watcher task does the testing and the actions. Times are milliseconds on
//! the watcher's own monotonic clock.

use p2p::tor::OnionState;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::Duration;

/// The alert raised while the node's onion address is unreachable.
pub const ONION_ALERT: &str = "ONION_UNREACHABLE";
/// How often the watcher looks at the service (a [`Event::Tick`]).
pub const CHECK_EVERY: Duration = Duration::from_secs(30);
/// How long one self-test may take.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(120);
/// The first self-test after a launch.
pub const FIRST_PROBE: Duration = Duration::from_secs(5 * 60);
/// Self-tests while all is well.
pub const PROBE_EVERY: Duration = Duration::from_secs(5 * 60);
/// The self-test after one that failed.
pub const PROBE_AFTER_FAIL: Duration = Duration::from_secs(60);
/// Self-tests while in trouble.
pub const PROBE_IN_TROUBLE: Duration = Duration::from_secs(2 * 60);
/// After a launch, failed tests don't count while Arti says the service is
/// still starting, for this long.
pub const GRACE: Duration = Duration::from_secs(10 * 60);
/// Failed self-tests in a row that start trouble.
pub const FAILS_IN_A_ROW: u32 = 3;
/// The self-tests [`FAILS_IN_WINDOW`] counts over.
pub const WINDOW: usize = 8;
/// Failed self-tests among the last [`WINDOW`] that start trouble.
pub const FAILS_IN_WINDOW: usize = 4;
/// Good self-tests in a row that end trouble.
pub const OKS_TO_END: u32 = 2;
/// Trouble that comes back this soon after it ended carries on.
pub const SPELL_MEMORY: Duration = Duration::from_secs(3600);
/// Trouble this long raises [`ONION_ALERT`].
pub const ALERT_AFTER: Duration = Duration::from_secs(15 * 60);
/// How long Tor itself is not connected before the alert gives way to
/// Tor's state: a blip of a look or two clears nothing.
pub const TOR_DOWN_CLEARS: Duration = Duration::from_secs(60);
/// The wait after the first action before the second; it doubles after
/// each.
pub const ACTION_EVERY: Duration = Duration::from_secs(15 * 60);
/// The longest wait between two actions.
pub const ACTION_MAX: Duration = Duration::from_secs(4 * 3600);
/// The shortest wait between two launches of a service that stopped by
/// itself.
pub const RELAUNCH_EVERY: Duration = Duration::from_secs(60);

/// At home, the shortest wait between two Tor restarts.
pub const HOME_RESTART_EVERY: Duration = Duration::from_secs(6 * 3600);
/// At home, the soonest the first self-test after a launch comes, once
/// Arti says the service runs.
pub const FIRST_PROBE_EARLIEST: Duration = Duration::from_secs(30);
/// After the computer slept, how long failed self-tests don't count unless
/// a good one ends it first.
pub const WAKE_GRACE: Duration = Duration::from_secs(5 * 60);
/// The version of this machine in the transition log and the vectors.
pub const VERSION: u32 = 3;

/// Arti's state in the transition log and the vectors: its status name
/// (`RUNNING`, `BROKEN` ...).
mod state_name {
    use p2p::tor::OnionState;
    use serde::{Deserialize, Deserializer, Serializer};

    const ALL: [OnionState; 9] = [
        OnionState::Shutdown,
        OnionState::Rebuilding,
        OnionState::Bootstrapping,
        OnionState::Running,
        OnionState::DegradedReachable,
        OnionState::DegradedUnreachable,
        OnionState::Recovering,
        OnionState::Broken,
        OnionState::Unknown,
    ];

    pub(super) fn serialize<S: Serializer>(s: &OnionState, out: S) -> Result<S::Ok, S::Error> {
        out.serialize_str(s.as_str())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<OnionState, D::Error> {
        let name = String::deserialize(d)?;
        ALL.into_iter()
            .find(|s| s.as_str() == name)
            .ok_or_else(|| serde::de::Error::custom(format!("not an onion service state: {name}")))
    }
}

const fn ms(d: Duration) -> u64 {
    d.as_millis() as u64
}

/// What the service's slot says.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Slot {
    /// Launched, or a rebuild under way.
    Running,
    /// Down with nothing under way to bring it back.
    Stopped,
    /// Shut down for good with its host.
    Closed,
    /// Not launched yet in this run: it waits for Tor's first READY (or for
    /// the last service under its name to let go of its state).
    Waiting,
}

/// What to do about the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// Launch it again on the same Tor client, with the same keys.
    Rebuild,
    /// Restart the Tor client, then launch it on the new one.
    RestartTor,
    /// Launch again a service that stopped by itself.
    Relaunch,
    /// Launch it on the node's current Tor client, which replaced the one it
    /// runs on (a new proxy), with the same keys.
    Move,
    /// Its first launch in this run, once Tor is ready.
    Launch,
}

impl Action {
    fn as_str(self) -> &'static str {
        match self {
            Action::Rebuild => "rebuild",
            Action::RestartTor => "Tor restart",
            Action::Relaunch => "relaunch",
            Action::Move => "move to the new Tor client",
            Action::Launch => "launch",
        }
    }
}

/// How an action went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// Done: the service runs again.
    Ok,
    /// Tor restarted, the service could not be launched on it.
    RestartedNotRebuilt,
    /// Not done.
    Failed,
}

/// An observation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// Every [`CHECK_EVERY`].
    Tick {
        /// Arti's state of the service.
        #[serde(with = "state_name")]
        arti: OnionState,
        /// Its problem in words.
        problem: Option<String>,
        /// Whether Tor can carry traffic.
        tor_ready: bool,
        /// The service's slot.
        slot: Slot,
        /// The service runs on the node's current Tor client (a new proxy
        /// replaces the client).
        #[serde(default = "yes")]
        on_current_client: bool,
        /// The node's own connections through Tor work: peers connected.
        #[serde(default)]
        outbound_ok: bool,
        /// Arti says the service's descriptor uploads fail.
        #[serde(default)]
        upload_failing: bool,
    },
    /// A self-test asked for by [`Effect::Probe`] ended: how long it took,
    /// or why it failed.
    Probed(Result<u64, String>),
    /// The computer slept for `gap` milliseconds and woke.
    Woke {
        /// How long it slept.
        gap: u64,
    },
    /// An action asked for ended.
    Done {
        /// The action.
        action: Action,
        /// How it went.
        outcome: Outcome,
        /// Its words for the status.
        words: String,
    },
}

fn yes() -> bool {
    true
}

impl Event {
    /// A tick on the node's current Tor client, with nothing more known of
    /// the node.
    pub fn tick(arti: OnionState, problem: Option<String>, tor_ready: bool, slot: Slot) -> Self {
        Event::Tick {
            arti,
            problem,
            tor_ready,
            slot,
            on_current_client: true,
            outbound_ok: false,
            upload_failing: false,
        }
    }
}

/// What the watcher does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Test the address now ([`PROBE_TIMEOUT`]), then send [`Event::Probed`].
    Probe,
    /// Take the action, then send [`Event::Done`].
    Act(Action),
    /// Raise [`ONION_ALERT`] with these words, or change its words.
    Raise(String),
    /// Clear [`ONION_ALERT`].
    Clear,
    /// A line for the log.
    Log(Line),
    /// The service is closed: the watcher ends.
    Stop,
    /// An event this state has no row for: the state is unchanged, and the
    /// shell reports it ([`node_api::sm::illegal`]).
    Illegal {
        /// The state, by name.
        from: String,
        /// The event, by name.
        event: String,
    },
}

/// The machine's lines in the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Line {
    /// A self-test failed: INFO when it counts and Tor is connected, else
    /// DEBUG.
    ProbeFailed {
        /// Why.
        error: String,
        /// Whether it counts towards trouble.
        counted: bool,
        /// Whether Tor was connected.
        tor_ready: bool,
    },
    /// Trouble started (INFO).
    Trouble {
        /// Failed self-tests among the last `of`.
        fails: usize,
        /// The self-tests counted.
        of: usize,
        /// Actions already taken, when it carries on from trouble that just
        /// ended.
        carried: u32,
    },
    /// An action ended (INFO when done, else WARN).
    Acted {
        /// The action.
        action: Action,
        /// How it went.
        outcome: Outcome,
        /// Its words.
        words: String,
    },
    /// Trouble ended: the address answers again (INFO).
    Answers {
        /// How long the trouble lasted.
        minutes: u64,
        /// The last action taken in it.
        after: Option<Action>,
    },
    /// The computer slept (INFO).
    Woke {
        /// For how many minutes.
        minutes: u64,
    },
}

impl Line {
    /// Whether the line goes to the log at INFO or WARN (else DEBUG).
    pub fn shown(&self) -> bool {
        match self {
            Line::ProbeFailed { counted, tor_ready, .. } => *counted && *tor_ready,
            _ => true,
        }
    }

    /// Whether it is a warning.
    pub fn warns(&self) -> bool {
        matches!(self, Line::Acted { outcome, .. } if *outcome != Outcome::Ok)
    }

    /// The words, for the log.
    pub fn words(&self) -> String {
        match self {
            Line::ProbeFailed { error, .. } => {
                format!("onion: a test connection to this validator's own onion address failed: {error}")
            }
            Line::Trouble { fails, of, carried: 0 } => format!(
                "onion: {fails} of the last {of} test connections to this validator's own onion address failed; \
                 peers can't count on reaching it"
            ),
            Line::Trouble { fails, of, carried } => format!(
                "onion: {fails} of the last {of} test connections to this validator's own onion address failed, \
                 within the hour after the last trouble ended; it goes on from the {carried} actions taken then, \
                 with a Tor restart next"
            ),
            Line::Acted { action, outcome: Outcome::Ok, words } => {
                format!("onion: {} done: {words}; the address is the same", action.as_str())
            }
            Line::Acted { words, .. } => format!("onion: {words}"),
            Line::Answers { minutes, after: Some(a) } => {
                format!("onion: the address answers again, after {minutes} minutes of trouble and a {}", a.as_str())
            }
            Line::Answers { minutes, after: None } => {
                format!("onion: the address answers again, after {minutes} minutes of trouble")
            }
            Line::Woke { minutes } => format!(
                "onion: the computer slept for {minutes} minutes; the address is tested at once, and failed tests \
                 don't count for 5 minutes unless one passes first"
            ),
        }
    }
}

/// Whether other validators can be given the address ([`reach`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reach {
    /// No self-test has passed yet since the service was last launched.
    Starting,
    /// A self-test passed and no trouble since.
    Up,
    /// No self-test has passed yet since the last launch, and Arti says the
    /// descriptor uploads fail.
    NotUploaded,
    /// In trouble: self-tests fail.
    FailingTests,
    /// Stopped by itself, being launched again.
    Relaunching,
    /// Tor itself has not been connected for [`TOR_DOWN_CLEARS`].
    TorDown,
    /// Closed with its host.
    Closed,
}

/// Where the service stands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// Watched, no trouble.
    Watching,
    /// In trouble.
    Trouble {
        /// Since when.
        since: u64,
        /// Actions taken in this spell.
        actions: u32,
        /// When the next one is due.
        next_action: u64,
    },
    /// Closed: the watcher has ended.
    Stopped,
}

/// One self-test.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Probe {
    /// When it ended.
    pub at: u64,
    /// How long it took, or why it failed.
    pub result: Result<u64, String>,
}

/// Trouble that ended: what it carries over if it comes back soon.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spell {
    /// When it started.
    pub since: u64,
    /// When it ended.
    pub ended: u64,
    /// Actions taken in it.
    pub actions: u32,
    /// The last action and when it ended.
    pub last: Option<(Action, u64)>,
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnionHealth {
    /// Where it stands.
    pub phase: Phase,
    /// The last [`WINDOW`] counted self-tests, oldest first (cleared when
    /// trouble ends).
    pub window: VecDeque<bool>,
    /// Counted failed self-tests in a row.
    pub fails_in_a_row: u32,
    /// Good self-tests in a row.
    pub oks_in_a_row: u32,
    /// A counted self-test failed since the last action.
    pub failed_since_action: bool,
    /// The last launch: the start, a rebuild or a Tor restart.
    pub launched: u64,
    /// When the next self-test is due.
    pub next_probe: u64,
    /// A self-test is under way.
    pub probing: bool,
    /// An action is under way.
    pub acting: Option<Action>,
    /// The last relaunch of a service that stopped by itself.
    pub relaunched: Option<u64>,
    /// Since when Arti says the service is unreachable.
    pub arti_bad_since: Option<u64>,
    /// The alert is raised.
    pub alerted: bool,
    /// A counted self-test failed since Tor itself was last not connected:
    /// the alert, down while Tor is, waits for one before it comes back.
    #[serde(default)]
    pub failed_since_tor_back: bool,
    /// Since when Tor itself is not connected, at the ticks.
    #[serde(default)]
    pub tor_down_since: Option<u64>,
    /// The last self-test.
    pub last_probe: Option<Probe>,
    /// The last action's words and when it ended.
    pub last_action: Option<(String, u64)>,
    /// The last action of this spell, and when it ended.
    pub spell_last: Option<(Action, u64)>,
    /// The last spell that ended.
    pub last_spell: Option<Spell>,
    /// Launches of the service after the first: rebuilds, relaunches and
    /// moves to a new Tor client.
    pub rebuilds: u32,
    /// Restarts of the Tor client.
    pub tor_restarts: u32,
    /// Arti's state at the last tick.
    #[serde(with = "state_name")]
    pub arti: OnionState,
    /// Arti's problem in words.
    pub problem: Option<String>,
    /// Tor could carry traffic at the last tick.
    pub tor_ready: bool,
    /// At home: the home rules (the module's).
    #[serde(default)]
    pub home: bool,
    /// A counted self-test has passed since the service was last launched
    /// (by the watcher's start or an action that launched it).
    #[serde(default)]
    pub confirmed: bool,
    /// The slot was [`Slot::Stopped`] at the last tick.
    #[serde(default)]
    pub stopped: bool,
    /// The slot was [`Slot::Waiting`] at the last tick.
    #[serde(default)]
    pub waiting: bool,
    /// The service ran on the node's current Tor client at the last tick.
    #[serde(default = "yes")]
    pub on_current_client: bool,
    /// The node's own connections through Tor worked at the last tick.
    #[serde(default)]
    pub outbound_ok: bool,
    /// Arti said the descriptor uploads fail at the last tick.
    #[serde(default)]
    pub upload_failing: bool,
    /// The last [`Action::Move`] asked for.
    #[serde(default)]
    pub moved: Option<u64>,
    /// When the last Tor restart ended (one that restarted the client).
    #[serde(default)]
    pub last_restart: Option<u64>,
    /// The wake grace ends then ([`WAKE_GRACE`]).
    #[serde(default)]
    pub wake_until: Option<u64>,
    /// What [`reach`] said when the computer woke, held through the grace.
    #[serde(default)]
    pub held: Option<Reach>,
}

impl OnionHealth {
    /// A rack's service started at `now`.
    pub fn new(now: u64) -> Self {
        Self::started(now, false)
    }

    /// A service started at `now`, at home (`home`) or on a rack.
    pub fn started(now: u64, home: bool) -> Self {
        Self {
            phase: Phase::Watching,
            window: VecDeque::with_capacity(WINDOW),
            fails_in_a_row: 0,
            oks_in_a_row: 0,
            failed_since_action: false,
            launched: now,
            next_probe: now + ms(FIRST_PROBE),
            probing: false,
            acting: None,
            relaunched: None,
            arti_bad_since: None,
            alerted: false,
            failed_since_tor_back: false,
            tor_down_since: None,
            last_probe: None,
            last_action: None,
            spell_last: None,
            last_spell: None,
            rebuilds: 0,
            tor_restarts: 0,
            arti: OnionState::Bootstrapping,
            problem: None,
            tor_ready: false,
            home,
            confirmed: false,
            stopped: false,
            waiting: false,
            on_current_client: true,
            outbound_ok: false,
            upload_failing: false,
            moved: None,
            last_restart: None,
            wake_until: None,
            held: None,
        }
    }

    /// In the wake grace at `now`.
    fn in_grace(&self, now: u64) -> bool {
        self.wake_until.is_some_and(|w| now < w)
    }

    /// When the trouble started, if in trouble.
    pub fn trouble_since(&self) -> Option<u64> {
        match self.phase {
            Phase::Trouble { since, .. } => Some(since),
            _ => None,
        }
    }

    /// Counted failed self-tests in the window.
    pub fn window_fails(&self) -> usize {
        self.window.iter().filter(|ok| !**ok).count()
    }

    /// Records a counted self-test (or a failed relaunch) at `now`, and
    /// starts or ends trouble.
    fn count(&mut self, ok: bool, now: u64, fx: &mut Vec<Effect>) {
        if self.window.len() == WINDOW {
            self.window.pop_front();
        }
        self.window.push_back(ok);
        if ok {
            self.oks_in_a_row += 1;
            self.fails_in_a_row = 0;
            self.confirmed = true;
        } else {
            self.fails_in_a_row += 1;
            self.oks_in_a_row = 0;
            self.failed_since_action = true;
            self.failed_since_tor_back = true;
        }
        match self.phase {
            Phase::Watching => {
                let fails = self.window_fails();
                if self.fails_in_a_row >= FAILS_IN_A_ROW || fails >= FAILS_IN_WINDOW {
                    self.start_trouble(now, fails, fx);
                } else {
                    self.next_probe = now + ms(if ok { PROBE_EVERY } else { PROBE_AFTER_FAIL });
                }
            }
            Phase::Trouble { since, .. } => {
                if self.oks_in_a_row >= OKS_TO_END {
                    self.end_trouble(since, now, fx);
                } else {
                    self.next_probe = now + ms(if ok { PROBE_AFTER_FAIL } else { PROBE_IN_TROUBLE });
                }
            }
            Phase::Stopped => {}
        }
    }

    fn start_trouble(&mut self, now: u64, fails: usize, fx: &mut Vec<Effect>) {
        let carried = self.last_spell.take().filter(|s| now < s.ended + ms(SPELL_MEMORY));
        let (since, actions, next_action) = match &carried {
            // Back soon after it ended: it carries on.
            Some(s) => {
                let due = s.last.map_or(now, |(_, at)| at + wait_after(s.actions));
                (now, s.actions, due.max(now))
            }
            // The first action is due at once.
            None => (now, 0, now),
        };
        self.spell_last = carried.and_then(|s| s.last);
        self.phase = Phase::Trouble { since, actions, next_action };
        fx.push(Effect::Log(Line::Trouble { fails, of: self.window.len(), carried: actions }));
        self.next_probe = now + ms(PROBE_IN_TROUBLE);
    }

    fn end_trouble(&mut self, since: u64, now: u64, fx: &mut Vec<Effect>) {
        let actions = match self.phase {
            Phase::Trouble { actions, .. } => actions,
            _ => 0,
        };
        let after = self.spell_last.map(|(a, _)| a);
        self.last_spell = Some(Spell { since, ended: now, actions, last: self.spell_last.take() });
        self.phase = Phase::Watching;
        self.window.clear();
        self.fails_in_a_row = 0;
        fx.push(Effect::Log(Line::Answers { minutes: now.saturating_sub(since) / 60_000, after }));
        if std::mem::take(&mut self.alerted) {
            fx.push(Effect::Clear);
        }
        self.next_probe = now + ms(PROBE_EVERY);
    }
}

/// The wait after the `done`-th action of a spell (1 for the first) before
/// the next: [`ACTION_EVERY`], doubling, at most [`ACTION_MAX`].
fn wait_after(done: u32) -> u64 {
    let doubling = 1u64 << done.saturating_sub(1).min(16);
    ms(ACTION_EVERY).saturating_mul(doubling).min(ms(ACTION_MAX))
}

/// The action that comes after `done` actions of a spell: a rebuild, then
/// Tor restarts. At home a restart only while the node's own connections
/// through Tor fail (no peer connected: a restart cuts nothing, and may get
/// its vote out), and none in the last [`HOME_RESTART_EVERY`]; else a
/// rebuild again.
fn action_after(s: &OnionHealth, done: u32, now: u64) -> Action {
    if done == 0 {
        return Action::Rebuild;
    }
    let held_back = s.home && (s.outbound_ok || s.last_restart.is_some_and(|t| now < t + ms(HOME_RESTART_EVERY)));
    if held_back {
        Action::Rebuild
    } else {
        Action::RestartTor
    }
}

/// Whether other validators can be given the address at `now`: up once a
/// self-test passed and while no trouble, else down with why. Through the
/// wake grace, what it said when the computer woke.
pub fn reach(s: &OnionHealth, now: u64) -> Reach {
    if s.phase == Phase::Stopped {
        return Reach::Closed;
    }
    if let (true, Some(held)) = (s.in_grace(now), s.held) {
        return held;
    }
    if s.tor_down_since.is_some_and(|d| now >= d + ms(TOR_DOWN_CLEARS)) {
        return Reach::TorDown;
    }
    if s.waiting || s.acting == Some(Action::Launch) {
        return Reach::Starting;
    }
    if s.stopped || s.acting == Some(Action::Relaunch) {
        return Reach::Relaunching;
    }
    if s.trouble_since().is_some() {
        return Reach::FailingTests;
    }
    match (s.confirmed, s.upload_failing) {
        (true, _) => Reach::Up,
        (false, true) => Reach::NotUploaded,
        (false, false) => Reach::Starting,
    }
}

/// What the alert says, from the state at `now`.
pub fn alert_words(s: &OnionHealth, now: u64) -> String {
    let minutes = s.trouble_since().map_or(0, |t| now.saturating_sub(t) / 60_000);
    let arti = match &s.problem {
        Some(p) => format!("Tor reports the onion service {} ({p})", s.arti.as_str()),
        None => format!("Tor reports the onion service {}", s.arti.as_str()),
    };
    let fails = s.window_fails();
    let seen = format!(
        "{fails} of its last {} test connections to the address failed, in trouble for {minutes} minutes; {arti}",
        s.window.len()
    );
    let done = match s.phase {
        Phase::Trouble { actions, .. } => actions,
        _ => 0,
    };
    if s.home {
        let next = if done == 0 {
            "The validator rebuilds the service with the same keys."
        } else {
            "The validator rebuilds the service at growing intervals while this lasts, and restarts Tor only when \
             Tor carries none of its connections."
        };
        return format!(
            "Other validators cannot count on reaching this validator through its Tor address: {seen}. {next} Its \
             own connections to other validators are not affected; nothing to do unless this lasts for hours."
        );
    }
    let next = if done == 0 {
        "The validator rebuilds the service with the same keys, then restarts Tor if that does not help."
    } else {
        "The validator has rebuilt the service, and restarts Tor at growing intervals while this lasts."
    };
    format!(
        "Peers cannot count on reaching this validator's onion address: {seen}. {next} Peers that reach it by \
         another address are not affected; nothing to do unless this lasts for hours."
    )
}

/// The name of the state, for the report of an illegal move.
fn state_name(s: &OnionHealth) -> String {
    let phase = match s.phase {
        Phase::Watching => "Watching",
        Phase::Trouble { .. } => "Trouble",
        Phase::Stopped => "Stopped",
    };
    match (s.probing, s.acting) {
        (true, _) => format!("{phase}, testing"),
        (false, Some(a)) => format!("{phase}, {}", a.as_str()),
        (false, None) => phase.to_string(),
    }
}

fn illegal(s: &OnionHealth, event: &str) -> Effect {
    Effect::Illegal { from: state_name(s), event: event.to_string() }
}

/// One step of the machine: `event` at `now`.
pub fn step(mut s: OnionHealth, event: Event, now: u64) -> (OnionHealth, Vec<Effect>) {
    let mut fx = Vec::new();
    if s.phase == Phase::Stopped {
        return (s, fx);
    }
    match event {
        Event::Tick { arti, problem, tor_ready, slot, on_current_client, outbound_ok, upload_failing } => {
            s.arti = arti;
            s.problem = problem;
            s.tor_ready = tor_ready;
            s.stopped = slot == Slot::Stopped;
            s.waiting = slot == Slot::Waiting;
            s.on_current_client = on_current_client;
            s.outbound_ok = outbound_ok;
            s.upload_failing = upload_failing;
            if !s.in_grace(now) {
                s.held = None;
            }
            if slot == Slot::Closed {
                s.phase = Phase::Stopped;
                if std::mem::take(&mut s.alerted) {
                    fx.push(Effect::Clear);
                }
                fx.push(Effect::Stop);
                return (s, fx);
            }
            if arti.reachable() {
                s.arti_bad_since = None;
            } else if s.arti_bad_since.is_none() {
                s.arti_bad_since = Some(now);
            }
            if tor_ready {
                s.tor_down_since = None;
            } else {
                // Tor itself not connected for a while: its state speaks
                // for the node. The alert waits for Tor and a test that
                // fails again.
                let down = *s.tor_down_since.get_or_insert(now);
                if now >= down + ms(TOR_DOWN_CLEARS) {
                    s.failed_since_tor_back = false;
                    if std::mem::take(&mut s.alerted) {
                        fx.push(Effect::Clear);
                    }
                }
            }
            if let Phase::Trouble { since, .. } = s.phase {
                if tor_ready && s.failed_since_tor_back && !s.alerted && now >= since + ms(ALERT_AFTER) {
                    s.alerted = true;
                    fx.push(Effect::Raise(alert_words(&s, now)));
                }
            }
            if s.acting.is_some() || s.probing {
                return (s, fx);
            }
            // A new Tor client: the service moves to it first; tests of it
            // on the old client say little.
            if !on_current_client
                && slot == Slot::Running
                && tor_ready
                && s.moved.is_none_or(|t| now >= t + ms(RELAUNCH_EVERY))
            {
                s.moved = Some(now);
                s.acting = Some(Action::Move);
                fx.push(Effect::Act(Action::Move));
                return (s, fx);
            }
            if let Phase::Trouble { since, actions, next_action } = s.phase {
                if tor_ready && now >= next_action && s.failed_since_action {
                    let action = action_after(&s, actions, now);
                    s.acting = Some(action);
                    s.phase =
                        Phase::Trouble { since, actions: actions + 1, next_action: now + wait_after(actions + 1) };
                    fx.push(Effect::Act(action));
                    return (s, fx);
                }
            }
            if matches!(slot, Slot::Stopped | Slot::Waiting)
                && tor_ready
                && s.relaunched.is_none_or(|t| now >= t + ms(RELAUNCH_EVERY))
            {
                let action = if slot == Slot::Waiting { Action::Launch } else { Action::Relaunch };
                s.relaunched = Some(now);
                s.acting = Some(action);
                fx.push(Effect::Act(action));
                return (s, fx);
            }
            // Not launched yet: nothing to test.
            if slot == Slot::Waiting {
                return (s, fx);
            }
            // Arti started saying the service is unreachable while the
            // tests said all is well: one test now to check, unless a new
            // descriptor is still on its way.
            let checked = s.last_probe.as_ref().is_some_and(|p| s.arti_bad_since.is_some_and(|b| p.at >= b));
            if s.arti_bad_since.is_some()
                && !checked
                && s.phase == Phase::Watching
                && now >= s.launched + ms(FIRST_PROBE)
            {
                s.next_probe = s.next_probe.min(now);
            }
            // At home the first test after a launch comes once Arti says the
            // service runs: its descriptor is up.
            let tested_since_launch = s.last_probe.as_ref().is_some_and(|p| p.at >= s.launched);
            if s.home
                && arti == OnionState::Running
                && !tested_since_launch
                && now >= s.launched + ms(FIRST_PROBE_EARLIEST)
            {
                s.next_probe = s.next_probe.min(now);
            }
            if now >= s.next_probe {
                s.probing = true;
                fx.push(Effect::Probe);
            }
        }
        Event::Probed(result) => {
            if !s.probing {
                fx.push(illegal(&s, "Probed"));
                return (s, fx);
            }
            s.probing = false;
            let ok = result.is_ok();
            // Still starting after a launch: a failure is not news yet.
            let starting = now < s.launched + ms(GRACE)
                && matches!(s.arti, OnionState::Bootstrapping | OnionState::Rebuilding | OnionState::Shutdown);
            // While Tor itself is down, a failed test says nothing of the
            // service: it uses the same client. Nor does one in the wake
            // grace, which a good one ends.
            let grace = s.in_grace(now);
            let counted = ok || (!starting && s.tor_ready && !grace);
            if let Err(e) = &result {
                fx.push(Effect::Log(Line::ProbeFailed { error: e.clone(), counted, tor_ready: s.tor_ready }));
            }
            s.last_probe = Some(Probe { at: now, result });
            if ok && grace {
                s.wake_until = None;
                s.held = None;
            }
            if counted {
                s.count(ok, now, &mut fx);
            } else {
                // Starting or just awake: test again soon. Tor down: now and
                // then, not every minute.
                s.next_probe = now + ms(if s.tor_ready { PROBE_AFTER_FAIL } else { PROBE_EVERY });
            }
        }
        Event::Woke { gap } => {
            s.held = Some(reach(&s, now));
            s.wake_until = Some(now + ms(WAKE_GRACE));
            s.next_probe = s.next_probe.min(now);
            fx.push(Effect::Log(Line::Woke { minutes: gap / 60_000 }));
        }
        Event::Done { action, outcome, words } => {
            if s.acting != Some(action) {
                fx.push(illegal(&s, &format!("Done({action:?})")));
                return (s, fx);
            }
            s.acting = None;
            match (action, outcome) {
                (Action::RestartTor, Outcome::Ok) => {
                    s.tor_restarts += 1;
                    s.rebuilds += 1;
                }
                (Action::RestartTor, Outcome::RestartedNotRebuilt) => s.tor_restarts += 1,
                (Action::Launch, _) => {}
                (_, Outcome::Ok) => s.rebuilds += 1,
                _ => {}
            }
            if action == Action::RestartTor && outcome != Outcome::Failed {
                s.last_restart = Some(now);
            }
            // A service launched anew: given out again only once a test
            // passes on it.
            if outcome == Outcome::Ok {
                s.confirmed = false;
            }
            fx.push(Effect::Log(Line::Acted { action, outcome, words: words.clone() }));
            s.last_action = Some((words, now));
            if action == Action::Move {
                // No repair: the trouble, its actions and the test window
                // go on as they were. A launch on the new client needs a new
                // descriptor: the first test after it. One that failed is
                // tried again on a later tick.
                if outcome == Outcome::Ok {
                    s.launched = now;
                    s.next_probe = now + ms(FIRST_PROBE);
                }
            } else if action == Action::Launch && outcome == Outcome::Ok {
                // Its first launch: a new descriptor takes a while.
                s.launched = now;
                s.next_probe = now + ms(FIRST_PROBE);
            } else if matches!(action, Action::Relaunch | Action::Launch) {
                // The test clock goes on: a service that keeps stopping is
                // still tested, and a launch that failed counts as a test
                // that failed, but not in the wake grace, as a failed test
                // doesn't.
                if outcome != Outcome::Ok && !s.in_grace(now) {
                    s.count(false, now, &mut fx);
                }
            } else {
                s.spell_last = Some((action, now));
                s.failed_since_action = false;
                if outcome != Outcome::Failed {
                    // A new descriptor takes a while: the first test after it.
                    s.launched = now;
                    s.next_probe = now + ms(FIRST_PROBE);
                } else {
                    s.next_probe = now + ms(PROBE_IN_TROUBLE);
                }
            }
        }
    }
    (s, fx)
}

/// The status's view of the machine: `tor.onion` but its address, with
/// times as the watcher's milliseconds (the glue turns them into Unix
/// seconds).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    /// Arti's state (`OnionState::as_str`).
    pub state: String,
    /// Arti's problem in words.
    pub problem: Option<String>,
    /// Not in trouble.
    pub reachable: bool,
    /// When the trouble started.
    pub unreachable_since: Option<u64>,
    /// When the last self-test ended.
    pub last_probe_at: Option<u64>,
    /// Whether it connected.
    pub last_probe_ok: Option<bool>,
    /// How long it took, when it connected.
    pub last_probe_ms: Option<u64>,
    /// Why it failed.
    pub last_probe_error: Option<String>,
    /// Rebuilds and relaunches.
    pub rebuilds: u32,
    /// Tor restarts.
    pub tor_restarts: u32,
    /// The last action's words.
    pub last_action: Option<String>,
    /// When it ended.
    pub last_action_at: Option<u64>,
}

/// The view of `s`.
pub fn view(s: &OnionHealth) -> View {
    View {
        state: s.arti.as_str().to_string(),
        problem: s.problem.clone(),
        reachable: s.trouble_since().is_none(),
        unreachable_since: s.trouble_since(),
        last_probe_at: s.last_probe.as_ref().map(|p| p.at),
        last_probe_ok: s.last_probe.as_ref().map(|p| p.result.is_ok()),
        last_probe_ms: s.last_probe.as_ref().and_then(|p| p.result.as_ref().ok().copied()),
        last_probe_error: s.last_probe.as_ref().and_then(|p| p.result.as_ref().err().cloned()),
        rebuilds: s.rebuilds,
        tor_restarts: s.tor_restarts,
        last_action: s.last_action.as_ref().map(|(w, _)| w.clone()),
        last_action_at: s.last_action.as_ref().map(|(_, t)| *t),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEC: u64 = 1000;
    const MIN: u64 = 60 * SEC;

    fn tick(arti: OnionState, tor_ready: bool) -> Event {
        Event::tick(arti, None, tor_ready, Slot::Running)
    }

    type ProbeFn<'a> = &'a dyn Fn(u64, u32) -> Result<u64, String>;

    /// A run: a tick every 30 s; every self-test answers `probe(minute, n)`
    /// (n counts the tests), every action answers `outcome`. Records each
    /// action's minute and each alert change's.
    struct Run {
        s: OnionHealth,
        tests: u32,
        outcome: Outcome,
        slot: Slot,
        actions: Vec<(u64, Action)>,
        alerts: Vec<(u64, bool)>,
        lines: Vec<Line>,
        illegal: usize,
        stopped: bool,
    }

    impl Run {
        fn new() -> Self {
            Run {
                s: OnionHealth::new(0),
                tests: 0,
                outcome: Outcome::Ok,
                slot: Slot::Running,
                actions: vec![],
                alerts: vec![],
                lines: vec![],
                illegal: 0,
                stopped: false,
            }
        }

        fn go(&mut self, from_min: u64, minutes: u64, arti: OnionState, tor_ready: bool, probe: ProbeFn) {
            let mut now = from_min * MIN;
            while now < (from_min + minutes) * MIN {
                let e = Event::tick(arti, None, tor_ready, self.slot);
                self.feed(e, now, probe);
                now += 30 * SEC;
            }
        }

        fn feed(&mut self, e: Event, now: u64, probe: ProbeFn) {
            let mut queue = vec![e];
            while let Some(e) = queue.pop() {
                let (s, fx) = step(self.s.clone(), e, now);
                self.s = s;
                for f in fx {
                    match f {
                        Effect::Probe => {
                            self.tests += 1;
                            queue.push(Event::Probed(probe(now / MIN, self.tests)));
                        }
                        Effect::Act(a) => {
                            self.actions.push((now / MIN, a));
                            let outcome = if a == Action::Relaunch && self.slot == Slot::Stopped {
                                Outcome::Failed
                            } else {
                                self.outcome
                            };
                            queue.push(Event::Done { action: a, outcome, words: "done".into() });
                        }
                        Effect::Raise(_) => self.alerts.push((now / MIN, true)),
                        Effect::Clear => self.alerts.push((now / MIN, false)),
                        Effect::Illegal { .. } => self.illegal += 1,
                        Effect::Log(l) => self.lines.push(l),
                        Effect::Stop => self.stopped = true,
                    }
                }
            }
        }

        fn kinds(&self) -> Vec<Action> {
            self.actions.iter().map(|a| a.1).collect()
        }
    }

    fn ok(_: u64, _: u32) -> Result<u64, String> {
        Ok(4000)
    }

    fn failed(_: u64, _: u32) -> Result<u64, String> {
        Err("Failed to obtain hidden service circuit".into())
    }

    fn home_run() -> Run {
        Run { s: OnionHealth::started(0, true), ..Run::new() }
    }

    fn tick_with(arti: OnionState, f: impl FnOnce(&mut Event)) -> Event {
        let mut e = Event::tick(arti, None, true, Slot::Running);
        f(&mut e);
        e
    }

    /// Version 3: a new Tor client (a new proxy) moves the service to it at
    /// once, with no trouble started or ended; a move that failed is tried
    /// again a minute later at the soonest.
    #[test]
    fn a_new_tor_client_moves_the_service_to_it() {
        let s = OnionHealth::new(0);
        let moved = tick_with(OnionState::Running, |e| {
            if let Event::Tick { on_current_client, .. } = e {
                *on_current_client = false;
            }
        });
        let (s, fx) = step(s, moved.clone(), 2 * MIN);
        assert_eq!(fx, vec![Effect::Act(Action::Move)]);
        let failed = Event::Done { action: Action::Move, outcome: Outcome::Failed, words: "no".into() };
        let (s, fx) = step(s, failed, 2 * MIN);
        assert!(matches!(&fx[..], [Effect::Log(Line::Acted { outcome: Outcome::Failed, .. })]), "{fx:?}");
        assert_eq!(s.phase, Phase::Watching, "no trouble from a move");
        let (s, fx) = step(s, moved.clone(), 2 * MIN + 30 * SEC);
        assert!(fx.is_empty(), "a minute between moves: {fx:?}");
        let (s, fx) = step(s, moved, 3 * MIN);
        assert_eq!(fx, vec![Effect::Act(Action::Move)]);
        let ok = Event::Done { action: Action::Move, outcome: Outcome::Ok, words: "moved".into() };
        let (s, _) = step(s, ok, 3 * MIN);
        assert_eq!((s.launched, s.next_probe), (3 * MIN, 3 * MIN + ms(FIRST_PROBE)));
        assert!(s.spell_last.is_none() && !s.failed_since_action, "no repair");
        assert_eq!(reach(&s, 3 * MIN), Reach::Starting, "given out again once a test passes on the new client");
    }

    /// Version 3, at home: while the node's own connections through Tor
    /// work, the ladder stops at rebuilds; a Tor restart comes when they
    /// don't, and at most once in 6 hours.
    #[test]
    fn at_home_tor_is_restarted_only_when_it_carries_nothing() {
        let at = |outbound_ok: bool| {
            let mut s = OnionHealth::started(0, true);
            s.outbound_ok = outbound_ok;
            s
        };
        assert_eq!(action_after(&at(true), 0, 0), Action::Rebuild);
        assert_eq!(action_after(&at(false), 0, 0), Action::Rebuild, "a rebuild first");
        assert_eq!(action_after(&at(true), 1, 0), Action::Rebuild, "outbound works");
        assert_eq!(action_after(&at(false), 1, 0), Action::RestartTor);
        let mut s = at(false);
        s.last_restart = Some(10 * MIN);
        assert_eq!(action_after(&s, 2, 10 * MIN + ms(HOME_RESTART_EVERY) - 1), Action::Rebuild);
        assert_eq!(action_after(&s, 2, 10 * MIN + ms(HOME_RESTART_EVERY)), Action::RestartTor);
        // A rack's ladder is as before.
        let mut rack = OnionHealth::new(0);
        rack.outbound_ok = true;
        assert_eq!(action_after(&rack, 1, 0), Action::RestartTor);
        // End to end: a home whose tests fail all day while its peers stay
        // connected only rebuilds.
        let mut r = home_run();
        let mut now = 0;
        while now < 600 * MIN {
            let e = tick_with(OnionState::DegradedUnreachable, |e| {
                if let Event::Tick { outbound_ok, .. } = e {
                    *outbound_ok = true;
                }
            });
            r.feed(e, now, &failed);
            now += 30 * SEC;
        }
        assert!(r.kinds().len() >= 4, "{:?}", r.kinds());
        assert!(r.kinds().iter().all(|a| *a == Action::Rebuild), "{:?}", r.kinds());
    }

    /// Version 3, at home: the first test after a launch comes once Arti
    /// says the service runs, 30 s after the launch at the soonest; on a
    /// rack, 5 minutes after.
    #[test]
    fn at_home_the_first_test_comes_once_the_descriptor_is_up() {
        let running = Event::tick(OnionState::Running, None, true, Slot::Running);
        let (_, fx) = step(OnionHealth::started(0, true), running.clone(), 20 * SEC);
        assert!(fx.is_empty(), "not before 30 s");
        let (_, fx) = step(OnionHealth::started(0, true), running.clone(), 30 * SEC);
        assert_eq!(fx, vec![Effect::Probe]);
        let starting = Event::tick(OnionState::Bootstrapping, None, true, Slot::Running);
        let (_, fx) = step(OnionHealth::started(0, true), starting, MIN);
        assert!(fx.is_empty(), "not before Arti says it runs");
        let (_, fx) = step(OnionHealth::new(0), running.clone(), MIN);
        assert!(fx.is_empty(), "a rack waits");
        // Once tested since the launch, the usual schedule.
        let mut r = home_run();
        r.feed(running.clone(), 30 * SEC, &ok);
        assert_eq!(r.tests, 1);
        r.feed(running, MIN, &ok);
        assert_eq!(r.tests, 1, "no second test at once");
    }

    /// Version 3: after a sleep the address is tested at once; failed tests
    /// don't count for 5 minutes unless one passes first, and the reach
    /// holds what it said before the sleep.
    #[test]
    fn a_sleep_brings_a_test_at_once_and_a_grace_a_good_test_ends() {
        let mut r = home_run();
        r.go(0, 10, OnionState::Running, true, &ok);
        assert_eq!(reach(&r.s, 10 * MIN), Reach::Up);
        let before = r.tests;
        r.feed(Event::Woke { gap: 30 * MIN }, 10 * MIN, &failed);
        assert!(r.lines.iter().any(|l| matches!(l, Line::Woke { minutes: 30 })));
        let tick = Event::tick(OnionState::Running, None, true, Slot::Running);
        r.feed(tick.clone(), 10 * MIN, &failed);
        assert_eq!(r.tests, before + 1, "a test at once");
        assert_eq!(r.s.fails_in_a_row, 0, "not counted in the grace");
        assert_eq!(reach(&r.s, 10 * MIN), Reach::Up, "held");
        // Failing through the grace: none counted; after it, they count.
        r.go(10, 5, OnionState::Running, true, &failed);
        assert_eq!(r.s.phase, Phase::Watching);
        r.go(15, 6, OnionState::Running, true, &failed);
        assert!(r.s.trouble_since().is_some(), "counted after the grace");
        assert_eq!(reach(&r.s, 21 * MIN), Reach::FailingTests);
        // A good test ends a grace at once.
        let mut r = home_run();
        r.go(0, 10, OnionState::Running, true, &ok);
        r.feed(Event::Woke { gap: MIN }, 10 * MIN, &ok);
        r.feed(tick, 10 * MIN, &ok);
        assert!(r.s.wake_until.is_none() && r.s.held.is_none());
    }

    /// Version 3: a service that starts down waits for Tor, is launched once
    /// it is ready (no rebuild, no relaunch), and its first test comes as
    /// after any launch; the address book hears Starting meanwhile.
    #[test]
    fn a_service_waiting_for_tor_is_launched_once_tor_is_ready() {
        let waiting = |ready: bool| Event::tick(OnionState::Shutdown, None, ready, Slot::Waiting);
        let (s, fx) = step(OnionHealth::started(0, true), waiting(false), 30 * MIN);
        assert!(fx.is_empty(), "not before Tor is ready: {fx:?}");
        assert_eq!(reach(&s, 30 * MIN), Reach::Starting);
        let (s, fx) = step(s, waiting(true), 31 * MIN);
        assert_eq!(fx, vec![Effect::Act(Action::Launch)]);
        assert_eq!(reach(&s, 31 * MIN), Reach::Starting);
        let done = Event::Done { action: Action::Launch, outcome: Outcome::Ok, words: "launched".into() };
        let (s, _) = step(s, done, 31 * MIN);
        assert_eq!((s.launched, s.next_probe, s.rebuilds), (31 * MIN, 31 * MIN + ms(FIRST_PROBE), 0));
        assert_eq!(s.phase, Phase::Watching);
        // At home the first test then comes once Arti says it runs.
        let running = Event::tick(OnionState::Running, None, true, Slot::Running);
        let (_, fx) = step(s, running, 31 * MIN + 30 * SEC);
        assert_eq!(fx, vec![Effect::Probe]);
        // A launch that failed is tried again a minute later.
        let (s, _) = step(OnionHealth::started(0, true), waiting(true), MIN);
        let failed = Event::Done { action: Action::Launch, outcome: Outcome::Failed, words: "no".into() };
        let (s, _) = step(s, failed, MIN);
        let (s, fx) = step(s, waiting(true), MIN + 30 * SEC);
        assert!(fx.is_empty());
        let (_, fx) = step(s, waiting(true), 2 * MIN);
        assert_eq!(fx, vec![Effect::Act(Action::Launch)]);
    }

    /// Version 3: what the address book is told.
    #[test]
    fn the_reach_says_why_the_address_is_down() {
        let mut s = OnionHealth::started(0, true);
        assert_eq!(reach(&s, 0), Reach::Starting);
        s.upload_failing = true;
        assert_eq!(reach(&s, 0), Reach::NotUploaded);
        s.confirmed = true;
        assert_eq!(reach(&s, 0), Reach::Up, "uploads failing after a passed test: the tests decide");
        s.phase = Phase::Trouble { since: 0, actions: 0, next_action: 0 };
        assert_eq!(reach(&s, 0), Reach::FailingTests);
        s.stopped = true;
        assert_eq!(reach(&s, 0), Reach::Relaunching);
        s.tor_down_since = Some(0);
        assert_eq!(reach(&s, ms(TOR_DOWN_CLEARS) - 1), Reach::Relaunching);
        assert_eq!(reach(&s, ms(TOR_DOWN_CLEARS)), Reach::TorDown);
        s.phase = Phase::Stopped;
        assert_eq!(reach(&s, 0), Reach::Closed);
    }

    /// The state, events and effects go through JSON and back unchanged:
    /// the transition log and the vectors use that form.
    #[test]
    fn the_machine_goes_through_json() {
        let mut r = Run::new();
        r.go(0, 30, OnionState::DegradedUnreachable, true, &failed);
        let back: OnionHealth = serde_json::from_str(&serde_json::to_string(&r.s).unwrap()).unwrap();
        assert_eq!(back, r.s);
        let e = tick(OnionState::Broken, true);
        let back: Event = serde_json::from_str(&serde_json::to_string(&e).unwrap()).unwrap();
        assert_eq!(back, e);
        assert!(serde_json::to_string(&e).unwrap().contains("\"BROKEN\""));
    }

    #[test]
    fn a_healthy_service_is_left_alone() {
        let mut r = Run::new();
        r.go(0, 600, OnionState::Running, true, &ok);
        assert!(r.actions.is_empty() && r.alerts.is_empty() && r.illegal == 0);
        assert_eq!(r.s.phase, Phase::Watching);
        // A self-test every five minutes after the first at five.
        assert_eq!(r.tests, 119);
    }

    /// A Bootstrap on 6 November: every other self-test failed for fifteen
    /// hours. The rule before this one (fifteen minutes of unbroken
    /// failure, ended by one good test) never rebuilt it; this one does
    /// within the first half hour, and goes on to restart Tor.
    #[test]
    fn a_service_failing_every_other_self_test_is_rebuilt() {
        let mut r = Run::new();
        let flaky =
            |_: u64, n: u32| if n.is_multiple_of(2) { Err("tor operation timed out".to_string()) } else { Ok(5000) };
        r.go(0, 900, OnionState::Running, true, &flaky);
        let first = r.actions.first().expect("rebuilt");
        assert_eq!(first.1, Action::Rebuild);
        assert!(first.0 <= 30, "{:?}", r.actions);
        assert!(r.kinds().contains(&Action::RestartTor), "{:?}", r.actions);
    }

    #[test]
    fn three_failed_self_tests_in_a_row_rebuild_at_once() {
        let mut r = Run::new();
        // Tests at 5, 6, 7 fail: the rebuild comes at the next look.
        r.go(0, 8, OnionState::Running, true, &failed);
        assert_eq!(r.actions, vec![(7, Action::Rebuild)]);
        assert!(r.alerts.is_empty(), "no alert before fifteen minutes of trouble");
    }

    #[test]
    fn three_failures_out_of_eight_are_not_trouble_and_old_ones_slide_out() {
        let mut r = Run::new();
        // Tests 1, 4, 7 fail (never two in a row): three in any eight.
        let sparse = |_: u64, n: u32| if n % 3 == 1 { Err("x".to_string()) } else { Ok(1) };
        r.go(0, 300, OnionState::Running, true, &sparse);
        assert!(r.actions.is_empty(), "{:?}", r.actions);
        assert!(r.s.window_fails() <= 3);
        assert_eq!(r.s.window.len(), WINDOW);
    }

    /// The spell's ladder: a rebuild at once, a Tor restart 15 minutes
    /// later, then restarts at 30, 60, 120 ... minutes, up to four hours.
    #[test]
    fn a_lasting_spell_rebuilds_then_restarts_tor_with_doubling_waits() {
        let mut r = Run::new();
        r.go(0, 900, OnionState::Running, true, &failed);
        let kinds = r.kinds();
        assert_eq!(&kinds[..3], &[Action::Rebuild, Action::RestartTor, Action::RestartTor]);
        let at: Vec<u64> = r.actions.iter().map(|a| a.0).collect();
        let gaps: Vec<u64> = at.windows(2).map(|w| w[1] - w[0]).collect();
        assert_eq!(&gaps[..5], &[15, 30, 60, 120, 240], "{at:?}");
        assert!(gaps.iter().all(|g| *g <= 240));
        assert_eq!(r.alerts, vec![(22, true)], "15 minutes after the trouble started at 7");
        assert_eq!(r.s.tor_restarts as usize, kinds.iter().filter(|k| **k == Action::RestartTor).count());
    }

    #[test]
    fn two_good_self_tests_end_the_trouble_and_clear_the_alert() {
        let mut r = Run::new();
        r.go(0, 25, OnionState::Running, true, &failed);
        assert_eq!(r.alerts, vec![(22, true)]);
        // The Tor restart at 22.5 works: tests at 27.5 and 28.5 connect.
        r.go(25, 60, OnionState::Running, true, &ok);
        assert_eq!(r.alerts, vec![(22, true), (28, false)]);
        assert_eq!(r.s.phase, Phase::Watching);
        assert_eq!(r.s.window_fails(), 0, "the spell's failures are forgotten");
        assert!(r.lines.contains(&Line::Answers { minutes: 21, after: Some(Action::RestartTor) }), "{:?}", r.lines);
    }

    #[test]
    fn one_good_self_test_between_failures_does_not_end_the_trouble() {
        let mut r = Run::new();
        r.go(0, 8, OnionState::Running, true, &failed);
        assert!(r.s.trouble_since().is_some());
        let mut s = r.s.clone();
        s.probing = true;
        let (s, _) = step(s, Event::Probed(Ok(1000)), 20 * MIN);
        assert!(s.trouble_since().is_some(), "one good test");
        let mut s2 = s.clone();
        s2.probing = true;
        let (s2, fx) = step(s2, Event::Probed(Ok(1000)), 22 * MIN);
        assert_eq!(s2.phase, Phase::Watching);
        assert!(fx.iter().any(|f| matches!(f, Effect::Log(Line::Answers { .. }))));
    }

    /// Trouble that ends quickly and comes back carries on: no fresh
    /// rebuild every twenty minutes, but a Tor restart.
    #[test]
    fn trouble_that_comes_back_within_the_hour_carries_on() {
        let mut r = Run::new();
        r.go(0, 8, OnionState::Running, true, &failed);
        assert_eq!(r.actions, vec![(7, Action::Rebuild)]);
        // Good again after the rebuild: the trouble ends at 13.5.
        r.go(8, 7, OnionState::Running, true, &ok);
        assert_eq!(r.s.phase, Phase::Watching);
        assert!(r.alerts.is_empty());
        // Back at 15: trouble starts again, and the next action is a Tor
        // restart, due 15 minutes after the rebuild.
        r.go(15, 15, OnionState::Running, true, &failed);
        assert_eq!(r.kinds(), vec![Action::Rebuild, Action::RestartTor], "{:?}", r.actions);
        assert!(r.lines.iter().any(|l| matches!(l, Line::Trouble { carried: 1, .. })), "{:?}", r.lines);
        assert!(r.s.trouble_since().is_some_and(|t| t >= 15 * MIN), "the alert counts from the new start");
        assert!(r.alerts.is_empty(), "{:?}", r.alerts);
        // Trouble an hour after the last ended starts afresh.
        let mut r = Run::new();
        r.go(0, 8, OnionState::Running, true, &failed);
        r.go(8, 70, OnionState::Running, true, &ok);
        r.go(78, 8, OnionState::Running, true, &failed);
        assert_eq!(r.kinds(), vec![Action::Rebuild, Action::Rebuild]);
    }

    /// While Tor itself is down a failed test says nothing of the service
    /// (it uses the same client): no trouble, no rebuild, no alert. Once Tor
    /// is back, the tests count again.
    #[test]
    fn nothing_is_rebuilt_while_tor_is_down() {
        let mut r = Run::new();
        r.go(0, 60, OnionState::Recovering, false, &failed);
        assert!(r.actions.is_empty() && r.alerts.is_empty(), "{:?} {:?}", r.actions, r.alerts);
        assert_eq!(r.s.phase, Phase::Watching);
        assert!(r.tests <= 12, "{} tests while Tor was down", r.tests);
        assert!(r.lines.iter().all(|l| !matches!(l, Line::ProbeFailed { .. }) || !l.shown()));
        // Tor back: three counted failures, then the rebuild.
        r.go(60, 12, OnionState::Recovering, true, &failed);
        assert_eq!(r.kinds(), vec![Action::Rebuild], "{:?}", r.actions);
        assert!(r.actions[0].0 <= 70, "{:?}", r.actions);
    }

    #[test]
    fn tor_going_down_mid_spell_holds_the_next_action() {
        let mut r = Run::new();
        r.go(0, 8, OnionState::Running, true, &failed);
        r.go(8, 60, OnionState::Running, false, &failed);
        assert_eq!(r.kinds(), vec![Action::Rebuild]);
        r.go(68, 10, OnionState::Running, true, &failed);
        assert_eq!(r.kinds(), vec![Action::Rebuild, Action::RestartTor]);
    }

    #[test]
    fn an_action_needs_a_failed_test_since_the_last() {
        let mut r = Run::new();
        r.go(0, 8, OnionState::Running, true, &failed);
        assert!(!r.s.failed_since_action);
        // Due at 22.5, but no test has failed since the rebuild: none.
        let mut s = r.s.clone();
        s.next_probe = u64::MAX;
        let (s, fx) = step(s, tick(OnionState::Running, true), 30 * MIN);
        assert!(!fx.iter().any(|f| matches!(f, Effect::Act(_))), "{fx:?}");
        let mut s = s;
        s.probing = true;
        let (s, _) = step(s, Event::Probed(Err("x".into())), 31 * MIN);
        let (_, fx) = step(s, tick(OnionState::Running, true), 31 * MIN + 30 * SEC);
        assert!(fx.contains(&Effect::Act(Action::RestartTor)), "{fx:?}");
    }

    #[test]
    fn failures_while_a_new_service_starts_do_not_count() {
        let mut r = Run::new();
        // Arti says it is still bootstrapping: tests at 5, 6, 7, 8, 9 fail
        // and don't count; from 10 they do.
        r.go(0, 10, OnionState::Bootstrapping, true, &failed);
        assert!(r.actions.is_empty() && r.s.phase == Phase::Watching, "{:?}", r.actions);
        r.go(10, 3, OnionState::Bootstrapping, true, &failed);
        assert_eq!(r.kinds(), vec![Action::Rebuild]);
    }

    #[test]
    fn arti_saying_unreachable_brings_one_test_forward() {
        let mut r = Run::new();
        r.go(0, 6, OnionState::Running, true, &ok);
        assert_eq!(r.tests, 1, "the test at 5");
        // Arti turns at 7: one test at once, then every five minutes again
        // while the tests pass.
        r.go(7, 20, OnionState::DegradedUnreachable, true, &ok);
        assert_eq!(r.tests, 5, "at 7, 12, 17, 22");
        // Right after a launch, a new descriptor is on its way: no test.
        let s = OnionHealth::new(0);
        let (_, fx) = step(s, tick(OnionState::Broken, true), 2 * MIN);
        assert!(fx.is_empty());
    }

    #[test]
    fn a_stopped_service_is_launched_again_once_a_minute_at_most() {
        let s = OnionHealth::new(0);
        let stopped = Event::tick(OnionState::Shutdown, None, true, Slot::Stopped);
        let (s, fx) = step(s, stopped.clone(), MIN);
        assert_eq!(fx, vec![Effect::Act(Action::Relaunch)]);
        let (s, fx) = step(s, Event::Done { action: Action::Relaunch, outcome: Outcome::Ok, words: "up".into() }, MIN);
        assert!(matches!(&fx[..], [Effect::Log(Line::Acted { outcome: Outcome::Ok, .. })]));
        let (s, fx) = step(s, stopped.clone(), MIN + 30 * SEC);
        assert!(fx.is_empty(), "{fx:?}");
        let (s, fx) = step(s, stopped, 2 * MIN);
        assert_eq!(fx, vec![Effect::Act(Action::Relaunch)]);
        assert_eq!(s.next_probe, 5 * MIN, "a relaunch leaves the test clock alone");
        assert_eq!(s.rebuilds, 1);
    }

    /// A service that won't come back: each failed relaunch counts as a
    /// failed test, so trouble starts and the ladder runs, where the
    /// relaunches alone would go on forever.
    #[test]
    fn a_service_that_keeps_stopping_is_rebuilt_then_tor_restarted() {
        let mut r = Run::new();
        r.slot = Slot::Stopped;
        r.outcome = Outcome::RestartedNotRebuilt;
        r.go(0, 60, OnionState::Shutdown, true, &failed);
        let kinds = r.kinds();
        assert_eq!(kinds[..3], [Action::Relaunch, Action::Relaunch, Action::Relaunch]);
        assert!(kinds.contains(&Action::Rebuild) && kinds.contains(&Action::RestartTor), "{kinds:?}");
        assert!(r.s.trouble_since().is_some());
        assert_eq!(r.alerts.first(), Some(&(17, true)), "{:?}", r.alerts);
        assert!(r
            .lines
            .iter()
            .any(|l| matches!(l, Line::Acted { outcome: Outcome::RestartedNotRebuilt, .. }) && l.warns()));
    }

    #[test]
    fn a_failed_action_is_logged_and_the_ladder_goes_on() {
        let mut r = Run::new();
        r.outcome = Outcome::Failed;
        r.go(0, 40, OnionState::Running, true, &failed);
        assert_eq!(r.kinds(), vec![Action::Rebuild, Action::RestartTor]);
        assert_eq!((r.s.rebuilds, r.s.tor_restarts), (0, 0));
        assert!(r.lines.iter().filter(|l| l.warns()).count() == 2);
    }

    #[test]
    fn a_closed_service_ends_the_watcher_and_clears_its_alert() {
        let mut r = Run::new();
        r.go(0, 25, OnionState::Running, true, &failed);
        assert_eq!(r.alerts, vec![(22, true)]);
        r.slot = Slot::Closed;
        r.go(25, 1, OnionState::Shutdown, true, &failed);
        assert!(r.stopped);
        assert_eq!(r.alerts, vec![(22, true), (25, false)]);
        assert_eq!(r.s.phase, Phase::Stopped);
        // Nothing after that, not even an illegal move.
        let (_, fx) = step(r.s.clone(), Event::Probed(Ok(1)), 30 * MIN);
        assert!(fx.is_empty());
        // Closed while a test or an action is under way: it stops too.
        for busy in [true, false] {
            let mut s = OnionHealth::new(0);
            if busy {
                s.probing = true;
            } else {
                s.acting = Some(Action::Rebuild);
            }
            let closed = Event::tick(OnionState::Shutdown, None, true, Slot::Closed);
            let (_, fx) = step(s, closed, MIN);
            assert_eq!(fx, vec![Effect::Stop]);
        }
    }

    #[test]
    fn results_not_asked_for_are_illegal_and_change_nothing() {
        let s = OnionHealth::new(0);
        let (s2, fx) = step(s.clone(), Event::Probed(Ok(1)), MIN);
        assert!(matches!(&fx[..], [Effect::Illegal { .. }]), "{fx:?}");
        assert_eq!(s2, s);
        let (s3, fx) =
            step(s.clone(), Event::Done { action: Action::Rebuild, outcome: Outcome::Ok, words: "x".into() }, MIN);
        assert!(matches!(&fx[..], [Effect::Illegal { .. }]));
        assert_eq!(s3, s);
        // Another action's end while one is under way.
        let mut busy = s.clone();
        busy.acting = Some(Action::Rebuild);
        let (s4, fx) = step(
            busy.clone(),
            Event::Done { action: Action::RestartTor, outcome: Outcome::Ok, words: "x".into() },
            MIN,
        );
        assert_eq!(fx, vec![Effect::Illegal { from: "Watching, rebuild".into(), event: "Done(RestartTor)".into() }]);
        assert_eq!(s4, busy);
    }

    #[test]
    fn the_view_follows_the_state() {
        let mut r = Run::new();
        r.go(0, 8, OnionState::Running, true, &failed);
        let v = view(&r.s);
        assert!(!v.reachable);
        assert_eq!(v.unreachable_since, Some(7 * MIN));
        assert_eq!(v.last_probe_ok, Some(false));
        assert_eq!(v.rebuilds, 1);
        assert_eq!(v.last_action.as_deref(), Some("done"));
        assert_eq!(v.state, "RUNNING");
    }

    #[test]
    fn the_words_say_what_was_seen_and_what_comes_next() {
        let mut r = Run::new();
        r.go(0, 25, OnionState::DegradedUnreachable, true, &failed);
        let w = alert_words(&r.s, 25 * MIN);
        assert!(w.contains("in trouble for 18 minutes"), "{w}");
        assert!(w.contains("restarts Tor"), "{w}");
    }

    /// While Tor itself is not connected the alert is down: Tor's state
    /// speaks for the node. Once Tor is back it comes again only after a
    /// test fails again, never at Tor's return.
    #[test]
    fn the_alert_is_down_while_tor_is_not_connected() {
        let mut r = Run::new();
        r.go(0, 25, OnionState::Running, true, &failed);
        assert_eq!(r.alerts, vec![(22, true)]);
        // A blip of one look clears nothing.
        let mut blip = Run { s: r.s.clone(), ..Run::new() };
        blip.go(25, 1, OnionState::Running, false, &failed);
        blip.go(26, 5, OnionState::Running, true, &failed);
        assert!(blip.alerts.is_empty(), "{:?}", blip.alerts);
        r.go(25, 60, OnionState::Running, false, &failed);
        assert_eq!(r.alerts, vec![(22, true), (26, false)], "down after a minute without Tor");
        assert!(!r.s.alerted);
        // Tor back and the service answers: no alert, and the spell ends.
        let mut back = Run { s: r.s.clone(), ..Run::new() };
        back.go(85, 20, OnionState::Running, true, &ok);
        assert!(back.alerts.is_empty(), "{:?}", back.alerts);
        assert_eq!(back.s.phase, Phase::Watching);
        // Tor back and the tests still fail: raised after the first.
        r.go(85, 10, OnionState::Running, true, &failed);
        assert_eq!(r.alerts.len(), 3, "{:?}", r.alerts);
        assert!(r.alerts[2].1 && r.alerts[2].0 >= 85, "{:?}", r.alerts);
    }

    /// Random observations: never a second test or action while one is
    /// under way; never an action while Tor is down or without a failed
    /// test since the last; the window holds at most [`WINDOW`]; trouble
    /// starts only on the rule; an illegal move changes nothing; and while
    /// the service is open and nothing is under way, a test comes within
    /// ten minutes of the last test or launch.
    #[test]
    fn random_runs_keep_the_rules() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let states = [
            OnionState::Running,
            OnionState::Broken,
            OnionState::Recovering,
            OnionState::Bootstrapping,
            OnionState::DegradedReachable,
            OnionState::Shutdown,
        ];
        let outcomes = [Outcome::Ok, Outcome::Failed, Outcome::RestartedNotRebuilt];
        for run in 0..300 {
            let mut s = OnionHealth::started(0, run % 2 == 1);
            let mut now = 0;
            let mut pending: Option<Event> = None;
            let mut last_busy = 0u64;
            for _ in 0..600 {
                now += 1 + rnd() % (40 * SEC);
                let e = match pending.take() {
                    // Now and then an end nobody asked for: illegal.
                    p if rnd() % 40 == 0 => {
                        pending = p;
                        match rnd() % 3 {
                            0 => Event::Probed(Ok(1)),
                            1 => Event::Done { action: Action::RestartTor, outcome: Outcome::Ok, words: "w".into() },
                            // A sleep: legal at any time.
                            _ => Event::Woke { gap: rnd() % (60 * MIN) },
                        }
                    }
                    Some(e) if rnd() % 4 != 0 => e,
                    p => {
                        pending = p;
                        let slot = match rnd() % 200 {
                            0 => Slot::Closed,
                            1..=8 => Slot::Stopped,
                            9..=12 => Slot::Waiting,
                            _ => Slot::Running,
                        };
                        Event::Tick {
                            arti: states[(rnd() % states.len() as u64) as usize],
                            problem: None,
                            tor_ready: rnd() % 5 != 0,
                            slot,
                            on_current_client: rnd() % 50 != 0,
                            outbound_ok: rnd() % 2 == 0,
                            upload_failing: rnd() % 9 == 0,
                        }
                    }
                };
                let before = s.clone();
                let (after, fx) = step(s, e.clone(), now);
                // The alert's effects follow its flag: raised when it goes
                // up (or its words change), cleared when it goes down.
                let raised = fx.iter().any(|f| matches!(f, Effect::Raise(_)));
                let cleared = fx.iter().any(|f| matches!(f, Effect::Clear));
                assert_eq!(!before.alerted && after.alerted, raised);
                assert_eq!(before.alerted && !after.alerted, cleared);
                if after.alerted && matches!(e, Event::Tick { .. }) {
                    let down_a_minute = after.tor_down_since.is_some_and(|d| now >= d + ms(TOR_DOWN_CLEARS));
                    assert!(!down_a_minute, "the alert up after a minute without Tor");
                }
                for f in &fx {
                    match f {
                        Effect::Probe => {
                            assert!(!before.probing && before.acting.is_none(), "a test while busy");
                            pending = Some(Event::Probed(if rnd() % 3 == 0 { Err("e".into()) } else { Ok(1) }));
                        }
                        Effect::Act(a) => {
                            assert!(before.acting.is_none() && !before.probing, "an action while busy");
                            assert!(after.tor_ready, "an action while Tor is down");
                            if !matches!(a, Action::Relaunch | Action::Move | Action::Launch) {
                                assert!(before.failed_since_action, "an action with no failed test since the last");
                            }
                            if *a == Action::Move {
                                assert!(!after.on_current_client, "a move with the service on the current client");
                            }
                            // At home a Tor restart only while the node's own
                            // connections fail, its vote isn't due, and none
                            // in the last 6 hours.
                            if *a == Action::RestartTor && after.home {
                                assert!(!after.outbound_ok, "a restart at home while Tor carries its peers");
                                assert!(
                                    before.last_restart.is_none_or(|t| now >= t + ms(HOME_RESTART_EVERY)),
                                    "two restarts at home within 6 hours"
                                );
                            }
                            let outcome = outcomes[(rnd() % 3) as usize];
                            pending = Some(Event::Done { action: *a, outcome, words: "w".into() });
                        }
                        Effect::Illegal { .. } => assert_eq!(after, before, "an illegal move changes nothing"),
                        _ => {}
                    }
                }
                assert!(after.window.len() <= WINDOW);
                if before.trouble_since().is_none() && after.trouble_since().is_some() {
                    assert!(
                        after.fails_in_a_row >= FAILS_IN_A_ROW || after.window_fails() >= FAILS_IN_WINDOW,
                        "trouble without the rule"
                    );
                }
                if after.alerted {
                    assert!(after.trouble_since().is_some_and(|t| now >= t + ms(ALERT_AFTER)));
                }
                // And raised by the first look after 15 minutes of trouble,
                // with Tor connected and a test failed since it came back.
                if matches!(e, Event::Tick { .. }) && after.phase != Phase::Stopped {
                    if let Some(t) = after.trouble_since() {
                        let due = now >= t + ms(ALERT_AFTER) && after.tor_ready && after.failed_since_tor_back;
                        assert!(!due || after.alerted, "no alert after 15 minutes");
                    }
                }
                if after.phase == Phase::Stopped {
                    assert!(!after.alerted);
                    assert_eq!(reach(&after, now), Reach::Closed);
                    break;
                }
                // Up only once a counted test passed since the last launch,
                // and never in trouble (outside a wake grace's held value).
                if reach(&after, now) == Reach::Up && !after.in_grace(now) {
                    assert!(after.confirmed && after.trouble_since().is_none(), "up without a passed test");
                }
                if let Event::Done { action, outcome: Outcome::Ok, .. } = &e {
                    if before.acting == Some(*action) {
                        assert!(!after.confirmed, "given out again before a test passed on the new launch");
                    }
                }
                if after.probing || after.acting.is_some() || fx.iter().any(|f| matches!(f, Effect::Act(_))) {
                    last_busy = now;
                } else {
                    let since = after.last_probe.as_ref().map_or(0, |p| p.at).max(after.launched).max(last_busy);
                    assert!(now <= since + ms(Duration::from_secs(10 * 60)) + 41 * SEC, "no test for too long");
                }
                s = after;
            }
        }
    }
}
