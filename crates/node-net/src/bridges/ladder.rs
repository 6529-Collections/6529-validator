//! The bridge ladder's ports and plan: the [`Door`] (the Tor client and
//! lyrebird as the ladder sees them, so the tests can play a network
//! without either), the [`Steps`] and [`Timers`], and [`Ladder`], which runs
//! the connect machine's round ([`crate::sm::ladder`]) over a door.
//!
//! A round (the machine's table, `sm::ladder`):
//! 1. Tor's relays, unless the holder chose Always use a bridge or this
//!    network is remembered as blocking them. Given up when the bootstrap
//!    stops moving ([`Limits`]); time is added while it moves.
//! 2. Is there an internet connection at all? No internet, or a sign-in
//!    page: the status says so and the ladder waits for it, trying no
//!    bridge.
//! 3. The line that connected on this network last time, if any.
//! 4. Each step of the list's `ladder`: every line of the step's transports
//!    tried at once through lyrebird. The step's transports are in order of
//!    preference: a line of an earlier one that answers within
//!    [`Timers::prefer`] goes to Tor before a later one that answered first
//!    (Snowflake before obfs4, whose busy bridges answer at once and then
//!    send the directory in pieces). Then the next, until one connects.
//!    A transport can have a shorter stall (`bridges.json` `stall_secs`).
//! 5. The Tor Project's bridge service (D163), unless the holder switched
//!    it off: unlisted bridges for the country, tried as a step is.
//! 6. Nothing connected: `BLOCKED`, and the round starts again after
//!    [`Timers::retry`].
//!
//! Once connected, the line is remembered for this network (only at 100%).
//! A failed way keeps the status `BLOCKED` through later rounds on the same
//! network; a loss after READY waits 10 minutes before a new round (none
//! when Tor is stale or the computer just woke, rc.15); another
//! network starts a fresh round.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use p2p::tor::lyrebird::ProbeFail;
use p2p::tor::{Blockage, NetState, WaysReport};

use super::memory::Memory;

/// A boxed future, for [`Door`]'s async methods.
pub type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// [`p2p::tor::WayAttempt::way`] of Tor's ordinary relays.
pub const RELAYS: &str = "relays";
/// [`p2p::tor::WayAttempt::way`] of the Tor Project's bridge service and the bridges
/// it gave.
pub const MOAT: &str = "moat";

/// What the ladder needs of Tor and lyrebird.
pub trait Door: Send + Sync {
    /// Use Tor's relays, no bridge.
    fn use_relays(&self) -> Result<(), String>;
    /// Use this one bridge line.
    fn use_bridge(&self, line: &str) -> Result<(), String>;
    /// Start (or go on with) the bootstrap.
    fn kick(&self);
    /// Arti's bootstrap, 0 to 100.
    fn percent(&self) -> u8;
    /// Arti can carry traffic.
    fn ready(&self) -> bool;
    /// Whether Tor carries, asked only once [`Door::ready`] said yes, and
    /// taking that as Arti's readiness (`p2p::tor::carry`: Arti's "ready"
    /// never expires once a channel has ever worked, stays across a new
    /// way, and comes after one handshake): not until something goes
    /// through on the client and way, nor once probes have failed for
    /// minutes.
    fn carrying(&self) -> p2p::tor::carry::Carrying {
        p2p::tor::carry::Carrying::Yes
    }
    /// The network changed or the computer woke: Arti's readiness says
    /// nothing of where it is now until something carries.
    fn unproven(&self) {}
    /// A new Tor client on the same settings, bootstrapping
    /// ([`p2p::tor::Tor::replace`]): for a wedged one.
    fn fresh(&self) -> Result<(), String> {
        Err("no Tor client here".to_string())
    }
    /// What Arti says holds it up.
    fn blockage(&self) -> Option<(Blockage, String)>;
    /// Whether lyrebird runs (it starts on first use).
    fn has_bridges(&self) -> bool;
    /// Tries a line through lyrebird.
    fn probe<'a>(&'a self, line: &'a str, within: Duration) -> Fut<'a, Result<Duration, ProbeFail>>;
    /// Is there an internet connection?
    fn netcheck(&self) -> Fut<'_, Result<(), NetState>>;
    /// Asks the Tor Project's bridge service for bridges: their lines.
    fn moat(&self) -> Fut<'_, Result<Vec<String>, String>>;
    /// The network's identity now.
    fn network(&self) -> Option<String>;
    /// The ladder's report, for the status.
    fn report(&self, r: &WaysReport);
    /// Whether the bridge program Tor goes through, if any, still runs.
    fn transport_alive(&self) -> bool {
        true
    }
    /// How many times the Tor client was replaced ([`p2p::tor::Tor::restarts`]):
    /// a try of the relays during which it was is no sign of a block.
    fn generation(&self) -> u64 {
        0
    }
    /// Arti's progress text, for the status.
    fn progress(&self) -> String {
        String::new()
    }
    /// The Tor client sleeps (connecting without Tor on this network) or
    /// wakes.
    fn set_dormant(&self, _dormant: bool) {}
    /// Replaces the Tor client ([`p2p::tor::Tor::restart`]).
    fn restart(&self, _within: Duration) -> Fut<'_, Result<(), String>> {
        Box::pin(async { Err("no Tor client to restart".to_string()) })
    }
    /// Tor through `proxy` from now on (`None`: directly): a new client at
    /// once ([`p2p::tor::Tor::replace`]), and the bridge program stopped,
    /// to start again through it when next needed. Its network's identity
    /// ([`Door::network`]) names the proxy from then on.
    fn use_proxy(&self, _proxy: Option<&str>) -> Result<(), String> {
        Err("no Tor client here".to_string())
    }
}

/// How long one way may take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// It is never given up sooner.
    pub min: Duration,
    /// Given up after this long without the bootstrap moving (once `min`
    /// is past).
    pub stall: Duration,
    /// Given up after this long whatever happens.
    pub cap: Duration,
}

/// The ladder's timers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timers {
    /// Tor's relays: blocked after about a minute and a half without
    /// progress (B118's `BLOCKED`).
    pub relays: Limits,
    /// A bridge line, once it answered.
    pub bridge: Limits,
    /// A line's answer through lyrebird (Snowflake's broker and WebRTC take
    /// longest).
    pub probe: Duration,
    /// How long a step waits, after a later transport's line answered, for
    /// one of an earlier transport's (its preference).
    pub prefer: Duration,
    /// The internet check, each step.
    pub netcheck: Duration,
    /// While offline: how often it checks again.
    pub offline_every: Duration,
    /// After the check said offline this long, the bridges are tried
    /// anyway: a network whose names do not resolve (internal-only or
    /// blocked DNS) reads as offline, and bridges by IP address need no
    /// name.
    pub offline_for: Duration,
    /// After every way failed: when it starts again.
    pub retry: Duration,
    /// Once connected: how often it looks for another network.
    pub watch_every: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Timers {
            // Arti judges its connection attempts (Filtering, refused, timed
            // out) only from 60 s after its start and six attempts
            // (tor-chanmgr's conn_status_at): read a little after that, so
            // the row says what the network did.
            relays: Limits {
                min: Duration::from_secs(75),
                stall: Duration::from_secs(30),
                cap: Duration::from_secs(600),
            },
            // Arti's percentage jumps: the consensus comes whole, and a busy
            // bridge sends it in pieces ("Partial response"); from here, on 4
            // November, the line that connected took 20 s to 2 min, and the
            // ones that did not sat at 15% with nothing moving.
            bridge: Limits {
                min: Duration::from_secs(90),
                stall: Duration::from_secs(120),
                cap: Duration::from_secs(900),
            },
            probe: Duration::from_secs(45),
            prefer: Duration::from_secs(30),
            netcheck: Duration::from_secs(10),
            offline_every: Duration::from_secs(15),
            offline_for: Duration::from_secs(180),
            retry: Duration::from_secs(300),
            watch_every: Duration::from_secs(30),
        }
    }
}

/// What the ladder works from.
#[derive(Clone, Debug, Default)]
pub struct Steps {
    /// Each step's transports, tried at once.
    pub ladder: Vec<Vec<String>>,
    /// The lines of each transport.
    pub lines: BTreeMap<String, Vec<String>>,
    /// Always use a bridge: never Tor's relays.
    pub always_bridge: bool,
    /// Ask the Tor Project's bridge service once the built-in bridges
    /// failed (on by default, D163).
    pub moat: bool,
    /// A shorter stall for a transport's lines, seconds (no progress for
    /// that long, and no sooner): `bridges.json` `stall_secs`.
    pub stall_secs: BTreeMap<String, u64>,
    /// A network may be remembered as blocking Tor's relays, which are then
    /// skipped there (D163: a try shows the network that this computer uses
    /// Tor): at home only. A rack always tries the relays first (B141).
    pub marks_blocks: bool,
}

/// The transport of a bridge line: its first word.
pub fn way_of(line: &str) -> String {
    line.split_whitespace().next().unwrap_or_default().to_string()
}

/// The ladder over `door` as the connect machine runs it with no book
/// (tests and tools): its rounds, each way's try and result on `door`'s
/// report ([`Door::report`]). The node runs the same machine with the
/// holder's book ([`crate::connect`]).
pub struct Ladder<D: Door> {
    door: D,
    steps: Steps,
    timers: Timers,
    memory: Memory,
}

impl<D: Door + 'static> Ladder<D> {
    /// A ladder over `door`.
    pub fn new(door: D, steps: Steps, timers: Timers, memory: Memory) -> Self {
        Self { door, steps, timers, memory }
    }

    /// Runs rounds for as long as this future runs.
    pub async fn run(self) {
        let cfg = crate::sm::connect::Cfg {
            book: false,
            ladder: Some(crate::sm::connect::LadderCfg::of(&self.steps, &self.timers)),
            plain_way: RELAYS.into(),
            ..crate::sm::connect::Cfg::default()
        };
        let mut setup = crate::connect::Setup::new(cfg, Arc::new(self.door), 0);
        setup.memory = Some(self.memory);
        let _running = crate::connect::spawn(setup, &tokio::runtime::Handle::current());
        std::future::pending::<()>().await;
    }
}

/// A way in words, for the log.
pub fn label(way: &str) -> &str {
    match way {
        RELAYS => "Tor's relays",
        "webtunnel" => "WebTunnel",
        "snowflake" => "Snowflake",
        MOAT => "the Tor Project's bridge service",
        other => other,
    }
}

#[cfg(test)]
mod tests;
