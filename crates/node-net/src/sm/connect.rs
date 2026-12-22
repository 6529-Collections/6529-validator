//! Getting connected, as one machine: whether this validator uses Tor,
//! connects without it on a network its holder chose, or runs through its
//! configured relays; and, while it uses Tor, the bridge ladder's round
//! ([`super::ladder`]).
//!
//! [`step`] is pure: no I/O, no clock, no lock. `now` is whole seconds of a
//! monotonic clock since the shell started (Arti's timers are real ones).
//! The shell ([`crate::connect`]) turns timers, Arti's readings, the
//! answers to its requests and the holder's commands into [`Event`]s,
//! performs the [`Effect`]s in order, and publishes [`super::view::view`].
//!
//! The promises it keeps (D163, B119):
//! - Connections go out without Tor only in [`Mode::Direct`], on a network
//!   in the holder's book that the latest reading saw; the first reading of
//!   any other network turns the switch off, before anything else.
//! - The book grows only by the holder's command, accepted while Tor is
//!   blocked or lost, and written before anything goes direct.
//! - Never by itself: no timer, reading or failure goes direct, except a
//!   network already in the book, read twice in a row.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::ladder::{self, TorS};
use crate::bridges::memory::Remembered;

/// A bridge line, as `bridges.json` or the bridge service gives it.
pub type Line = String;

/// What Arti says holds it up (`p2p::tor::Blockage`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stuck {
    /// No connection to a relay or bridge got through (refused or reset
    /// included).
    Offline,
    /// Connections opened, then their handshakes failed.
    Filtering,
    /// The relays say the computer's clock is far off.
    Clock,
    /// Anything else (the directory did not download).
    Other,
}

/// Arti's blockage: the kind and its words.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blockage {
    /// The kind.
    pub kind: Stuck,
    /// Arti's words (no address in them; the view cleans nothing).
    pub words: String,
}

/// One reading of the Tor client, every second.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Arti {
    /// The bootstrap, 0 to 100.
    pub pct: u8,
    /// It can carry traffic.
    pub ready: bool,
    /// What holds it up, when it says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blockage: Option<Blockage>,
    /// Its progress text (`Tor::progress`).
    #[serde(default)]
    pub progress: String,
    /// Arti says ready, and nothing has gone through Tor for minutes: the
    /// carry check's probes have failed for `p2p::tor::carry::STALE_AFTER`
    /// (rc.15). Not ready then, and a loss needs no wait.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stale: bool,
}

/// The internet check's failures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetFail {
    /// No internet connection.
    Offline,
    /// The network shows its own page first (a sign-in page).
    Portal,
    /// No answer within the check's time.
    TimedOut,
}

/// The host the network runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Host {
    /// Over Tor (at home), or clearnet and an onion service (a rack).
    Tor,
    /// Without Tor, on the holder's choice for this network.
    Direct,
    /// Through the configured `p2p.relays`.
    Relays,
}

/// One reading of the network the computer is on: the ladder's key and the
/// book's key of the same facts, and `ways.json`'s record for the first.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reading {
    /// `ways.json`'s key (16 bytes, hex); `None` when the network is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ladder: Option<String>,
    /// `without-tor.json`'s key (32 bytes, hex); `None` when unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub choice: Option<String>,
    /// What worked on the network `ladder` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remembered: Option<Remembered>,
}

/// How long one way may take (`bridges::Limits`), seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    /// Never given up sooner.
    pub min: u64,
    /// Given up after this long without the bootstrap moving, once `min`
    /// is past.
    pub stall: u64,
    /// Given up after this long whatever happens.
    pub cap: u64,
}

/// The ladder's timers (`bridges::Timers`), seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LadderTimers {
    /// Tor's relays.
    pub relays: Limits,
    /// A bridge line, once it answered.
    pub bridge: Limits,
    /// A line's answer through lyrebird.
    pub probe: u64,
    /// How long a step waits for an earlier transport's line.
    pub prefer: u64,
    /// The internet check (the request gets three times this).
    pub netcheck: u64,
    /// While offline: how often it checks again.
    pub offline_every: u64,
    /// Offline this long: the bridges anyway.
    pub offline_for: u64,
    /// After every way failed: when it starts again.
    pub retry: u64,
    /// How long the bridge service's answer is used.
    pub moat_for: u64,
}

impl Default for LadderTimers {
    fn default() -> Self {
        let t = crate::bridges::Timers::default();
        Self::from(&t)
    }
}

impl From<&crate::bridges::Timers> for LadderTimers {
    fn from(t: &crate::bridges::Timers) -> Self {
        let l =
            |l: crate::bridges::Limits| Limits { min: l.min.as_secs(), stall: l.stall.as_secs(), cap: l.cap.as_secs() };
        LadderTimers {
            relays: l(t.relays),
            bridge: l(t.bridge),
            probe: t.probe.as_secs(),
            prefer: t.prefer.as_secs(),
            netcheck: t.netcheck.as_secs(),
            offline_every: t.offline_every.as_secs(),
            offline_for: t.offline_for.as_secs(),
            retry: t.retry.as_secs(),
            moat_for: 3600,
        }
    }
}

/// The bridge ladder's plan (`bridges::Steps` and its timers).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LadderCfg {
    /// Each step's transports, tried at once.
    pub steps: Vec<Vec<String>>,
    /// The lines of each transport.
    pub lines: std::collections::BTreeMap<String, Vec<Line>>,
    /// Always use a bridge: never Tor's relays.
    pub always_bridge: bool,
    /// Ask the Tor Project's bridge service once the built-in bridges failed.
    pub moat: bool,
    /// A shorter stall for a transport's lines, seconds.
    #[serde(default)]
    pub stall_secs: std::collections::BTreeMap<String, u64>,
    /// A network may be remembered as blocking Tor's relays (home only).
    pub marks_blocks: bool,
    /// The timers.
    pub timers: LadderTimers,
}

impl LadderCfg {
    /// The plan of `steps` under `timers`.
    pub fn of(steps: &crate::bridges::Steps, timers: &crate::bridges::Timers) -> Self {
        LadderCfg {
            steps: steps.ladder.clone(),
            lines: steps.lines.clone(),
            always_bridge: steps.always_bridge,
            moat: steps.moat,
            stall_secs: steps.stall_secs.clone(),
            marks_blocks: steps.marks_blocks,
            timers: LadderTimers::from(timers),
        }
    }
}

/// The connect machine's own timers, seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timers {
    /// Without a ladder (the holder's own bridges), and during a loss after
    /// READY: `BLOCKED` after this long without a connection (B118, 90 s).
    pub blocked_after: u64,
    /// A loss after READY: a new round after this long (10 minutes), or at
    /// once when Tor is stale or the computer just woke (rc.15).
    pub lost_round_after: u64,
    /// No round after a loss within this long of a Tor client restart (15
    /// minutes).
    pub restart_quiet: u64,
    /// A loss within this long of becoming ready again keeps its start.
    pub ready_settle: u64,
    /// A failed rebuild is tried again after this long.
    pub rebuild_retry: u64,
    /// How long a restarted Tor client may take to connect.
    pub restart_within: u64,
}

impl Default for Timers {
    fn default() -> Self {
        Timers {
            blocked_after: node_api::status::TOR_BLOCKED_AFTER_SECS,
            lost_round_after: 600,
            restart_quiet: 900,
            ready_settle: 60,
            rebuild_retry: 30,
            restart_within: 180,
        }
    }
}

/// What is fixed for the run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// Tor is on in the settings: the machine connects it.
    pub tor: bool,
    /// The status shows Tor's state: the host goes over Tor (at home, or a
    /// rack's onion service). A rack whose host has no Tor shows `OFF`.
    pub shows: bool,
    /// "Connect without Tor on this network" applies: at home with Tor on,
    /// the host planned from the configuration.
    pub book: bool,
    /// The bridge ladder; `None`: the holder's own bridges, one row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ladder: Option<LadderCfg>,
    /// The one row's way without a ladder: `configured` or `relays`.
    pub plain_way: String,
    /// The node runs an onion service of its own (`p2p.onion`, a home
    /// Bootstrap): its onion watcher owns Tor client restarts, and a
    /// suspicion from the peers never restarts Tor here.
    #[serde(default)]
    pub onion: bool,
    /// The proxy Tor goes through at the start (`[tor] proxy`); the
    /// holder's changes come as [`Event::SetProxy`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// The timers.
    pub timers: Timers,
}

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            tor: true,
            shows: true,
            book: true,
            ladder: None,
            plain_way: node_api::status::WAY_CONFIGURED.into(),
            onion: false,
            proxy: None,
            timers: Timers::default(),
        }
    }
}

/// The rebuilds asked of the network's host.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostTrack {
    /// The network has built its first host: rebuilds go to it from now on.
    pub attached: bool,
    /// The last rebuild asked.
    pub seq: u64,
    /// After a failed rebuild: when to try again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_at: Option<u64>,
    /// A holder's command answered once rebuild `seq` is: (ticket, seq).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<(u64, u64)>,
    /// The last rebuild answered, and how.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub done: Option<(u64, Result<(), String>)>,
}

/// Where the machine is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    /// Before [`Event::Start`].
    Init,
    /// Tor off in the settings: `OFF`, terminal.
    Off,
    /// Connecting without Tor on `net`, the holder's choice. The switch is
    /// on and the Tor client dormant.
    Direct {
        /// The book's key of the network.
        net: String,
        /// Since when.
        since: u64,
        /// `Tor::restarts()` seen: a restart makes a client that is awake.
        restarts: u64,
    },
    /// The holder's command is being written to the book.
    Saving {
        /// The network the command was made on.
        net: String,
        /// Added (connect without Tor) or removed (use Tor here).
        add: bool,
        /// The write's ticket.
        ticket: u64,
        /// The command's ticket, answered at the end.
        reply: u64,
        /// Where it goes back to if the write fails.
        back: Box<Mode>,
        /// A reading of another network came during the write.
        #[serde(default)]
        moved: bool,
        /// "Use Tor here": the rebuild over Tor the reply waits for.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rebuild: Option<u64>,
    },
    /// The host runs through `p2p.relays` until a restart; Tor goes on for
    /// the outbound calls.
    Relays {
        /// Since when.
        since: u64,
        /// Tor, still connecting.
        tor: Box<TorS>,
    },
    /// Using Tor.
    Tor(Box<TorS>),
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connect {
    /// Wall-clock seconds at `now == 0` (for `ways.json`'s days).
    pub wall0: u64,
    /// Protocol seconds at `now == 0` (for the status's times).
    pub unix0: u64,
    /// The holder's networks (`without-tor.json`), mirrored; changed only by
    /// a command's write.
    pub book: BTreeSet<String>,
    /// The latest network reading.
    pub reading: Reading,
    /// Where it is.
    pub mode: Mode,
    /// The host's rebuilds.
    pub host: HostTrack,
    /// While the network waits for the relay fallback's answer: its deadline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<u64>,
    /// The bridge service's last answer and when, kept across modes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moat: Option<(u64, Vec<Line>)>,
    /// The proxy Tor goes through now: [`Cfg::proxy`] at the start, then
    /// the holder's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// The holder's change of proxy, while it is put in place.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_change: Option<ProxyChange>,
    /// The proxy's last checks: it answered, or not twice in a row (one
    /// miss is said only once it repeats: at a login the service may start
    /// before the proxy program).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_answers: Option<bool>,
    /// Checks in a row the proxy did not answer.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub proxy_misses: u8,
    /// While connecting without Tor: Arti's last reading, which a Tor state
    /// made on leaving starts from (Arti may still read ready from before).
    /// Using Tor, the Tor state holds it, and this is empty.
    #[serde(default, skip_serializing_if = "is_default")]
    pub arti: Arti,
    /// The last ticket issued.
    pub tickets: u64,
}

/// [`Connect::proxy_change`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyChange {
    /// [`Effect::UseProxy`]'s ticket.
    pub ticket: u64,
    /// The command's ticket, answered once it is in place.
    pub reply: u64,
    /// The new proxy; `None`: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
}

impl Default for Connect {
    fn default() -> Self {
        Connect {
            wall0: 0,
            unix0: 0,
            book: BTreeSet::new(),
            reading: Reading::default(),
            mode: Mode::Init,
            host: HostTrack::default(),
            fallback: None,
            moat: None,
            proxy: None,
            proxy_change: None,
            proxy_answers: None,
            proxy_misses: 0,
            arti: Arti::default(),
            tickets: 0,
        }
    }
}

/// What happens to the machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// At start: the clocks, the book and the first reading.
    Start {
        /// Wall-clock seconds now.
        wall: u64,
        /// Protocol seconds now.
        unix: u64,
        /// The book's keys.
        book: Vec<String>,
        /// The network now.
        reading: Reading,
    },
    /// Every second: Arti's reading, whether the bridge program Tor goes
    /// through still runs, and how many times the client was replaced.
    Tick {
        /// Arti now.
        arti: Arti,
        /// The bridge program runs (or none is used).
        transport_alive: bool,
        /// `Tor::restarts()`.
        restarts: u64,
    },
    /// Every 15 s (every 2 s while connecting without Tor): the network.
    Network {
        /// The network now.
        reading: Reading,
    },
    /// The holder's command, with the network read when it came.
    Choose {
        /// Its ticket, for the reply.
        ticket: u64,
        /// Connect without Tor here (true) or use Tor here again (false).
        without_tor: bool,
        /// The network now.
        reading: Reading,
    },
    /// The book's write ended; the network read after it.
    Saved {
        /// The write's ticket.
        ticket: u64,
        /// Its result.
        result: Result<(), String>,
        /// The network now.
        reading: Reading,
    },
    /// The network built its first host: rebuilds go to it from now on.
    Attached,
    /// The network waits up to `within` for Tor before it runs through its
    /// relays.
    FallbackAsked {
        /// Seconds.
        within: u64,
    },
    /// A rebuild ended.
    Rebuilt {
        /// The rebuild's sequence number.
        seq: u64,
        /// Its result.
        result: Result<(), String>,
    },
    /// The computer slept for `gap` seconds.
    Wake {
        /// Seconds.
        gap: u64,
    },
    /// The redial plan suspects the Tor client: every dial through a ready
    /// Tor has timed out for 15 minutes, or every known validator's onion
    /// address fails through a working Tor (the redial plan's two arms).
    TorSuspect,
    /// A Tor client restart ended.
    TorRestarted {
        /// The restart's ticket.
        ticket: u64,
        /// Its result.
        result: Result<(), String>,
    },
    /// The internet check's answer.
    NetChecked {
        /// The check's ticket.
        ticket: u64,
        /// Online, or not.
        result: Result<(), NetFail>,
    },
    /// The bridge program started (or not).
    LyrebirdStarted {
        /// The request's ticket.
        ticket: u64,
        /// It runs.
        ok: bool,
    },
    /// A line's probe through the bridge program.
    Probed {
        /// The probe's ticket.
        ticket: u64,
        /// The line.
        line: Line,
        /// Milliseconds to answer, or the failure's reason and words.
        result: Result<u64, (String, String)>,
    },
    /// Arti refused a bridge's settings.
    UseRefused {
        /// The bootstrap's ticket.
        ticket: u64,
        /// Arti's words.
        words: String,
    },
    /// The bridge service's answer.
    MoatAnswered {
        /// The request's ticket.
        ticket: u64,
        /// Its lines, or why not.
        result: Result<Vec<Line>, String>,
    },
    /// The holder's proxy for Tor (`[tor] proxy`, saved already); `None`
    /// removes it.
    SetProxy {
        /// The command's ticket, for the reply.
        ticket: u64,
        /// The proxy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<String>,
    },
    /// The proxy is in place (a new Tor client; the bridge program starts
    /// again with it when next needed), or not; the network read after it.
    ProxyUsed {
        /// [`Effect::UseProxy`]'s ticket.
        ticket: u64,
        /// Its result.
        result: Result<(), String>,
        /// The network now (`ways.json`'s key names the proxy).
        reading: Reading,
    },
    /// While Tor goes through a proxy and is not ready, every 15 s: the
    /// proxy answered a connection, or not within 5 s.
    ProxyChecked {
        /// The proxy checked (a check of an earlier proxy is dropped).
        proxy: String,
        /// It answered.
        answers: bool,
    },
}

/// What the shell does, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Arti: use Tor's relays, no bridge.
    UseRelays,
    /// Arti: use this bridge line (refused: [`Event::UseRefused`]).
    UseBridge {
        /// The bootstrap's ticket.
        ticket: u64,
        /// The line.
        line: Line,
    },
    /// Arti: start (or go on with) the bootstrap.
    Kick,
    /// The Tor client sleeps (true) or wakes.
    SetDormant(bool),
    /// Start the bridge program; answer [`Event::LyrebirdStarted`].
    StartLyrebird {
        /// Its ticket.
        ticket: u64,
    },
    /// Probe a line through the bridge program; answer [`Event::Probed`].
    Probe {
        /// Its ticket.
        ticket: u64,
        /// The line.
        line: Line,
        /// Seconds it may take.
        within: u64,
    },
    /// The internet check; answer [`Event::NetChecked`].
    NetCheck {
        /// Its ticket.
        ticket: u64,
        /// Seconds it may take.
        within: u64,
    },
    /// Ask the bridge service; answer [`Event::MoatAnswered`].
    AskMoat {
        /// Its ticket.
        ticket: u64,
    },
    /// Drop every probe, check and question under way.
    CancelAll,
    /// Replace the Tor client; answer [`Event::TorRestarted`].
    RestartTor {
        /// Its ticket.
        ticket: u64,
        /// Seconds the new client may take to connect.
        within: u64,
    },
    /// Tor through `proxy` from now on (`None`: directly): a new Tor
    /// client, and the bridge program stopped, to start again with it;
    /// answer [`Event::ProxyUsed`].
    UseProxy {
        /// Its ticket.
        ticket: u64,
        /// The proxy.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<String>,
    },
    /// Write `record` for network `key` in `ways.json`.
    Remember {
        /// The network's key.
        key: String,
        /// The whole record.
        record: Remembered,
    },
    /// Add `net` to the book, or remove it; answer [`Event::Saved`].
    SaveChoice {
        /// Its ticket.
        ticket: u64,
        /// The network.
        net: String,
        /// Add (true) or remove.
        add: bool,
    },
    /// The switch every outbound call reads: without Tor (true) or not.
    SetDirect(bool),
    /// Rebuild the network's host; answer [`Event::Rebuilt`].
    Rebuild {
        /// Its sequence number.
        seq: u64,
        /// The host.
        host: Host,
    },
    /// Answer the holder's command.
    Reply {
        /// The command's ticket.
        ticket: u64,
        /// Done, or why not.
        result: Result<(), String>,
    },
    /// A line for the log.
    Log(Note),
    /// A move the table has no row for: logged and alerted
    /// (`node_api::sm::illegal`).
    Illegal {
        /// The state's name.
        from: String,
        /// The event's name.
        event: String,
    },
}

/// A line for the log, as a code with its values: the shell writes its
/// words ([`Note::words`]), so the vectors hold no wording.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Note {
    /// A way failed, with what happened.
    WayFailed {
        /// The way.
        way: String,
        /// What happened.
        words: String,
    },
    /// The bridge service is asked.
    AskingMoat,
    /// Every way failed this round; the next in `retry` seconds.
    RoundFailed {
        /// Seconds.
        retry: u64,
    },
    /// None of a way's `tried` lines connected.
    NoneConnected {
        /// The way.
        way: String,
        /// Its lines tried.
        tried: u32,
    },
    /// The bridge service gave `n` lines.
    MoatGave {
        /// How many.
        n: u32,
    },
    /// A line answered, then Tor gave up on it.
    BridgeThenFailed {
        /// The line's way.
        way: String,
        /// What happened.
        words: String,
    },
    /// Connected by `via`.
    Connected {
        /// The way.
        via: String,
    },
    /// The network is marked as blocking Tor's relays.
    Marked,
    /// The bridge program Tor went through stopped.
    BridgeProgramStopped,
    /// Tor stopped carrying traffic after it was connected.
    Lost,
    /// Tor carries traffic again.
    Back,
    /// A loss lasted: a new round.
    LostRound,
    /// The computer is on another network.
    OtherNetwork,
    /// The peers lane's suspicion: the Tor client is restarted.
    Restarting,
    /// A Tor client restart ended.
    Restarted {
        /// Why it failed, when it did.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// No bridge program beside the validator.
    NoBridgeProgram,
    /// The internet came back.
    NetworkBack,
    /// Offline for `minutes`: the bridges anyway.
    BridgesAnyway {
        /// Minutes.
        minutes: u64,
    },
    /// No internet, or a sign-in page: waiting for it.
    Waiting {
        /// Which.
        why: NetFail,
    },
    /// Connecting without Tor on this network, the holder's choice.
    Direct,
    /// Another network: back to Tor.
    BackToTor,
    /// A rebuild of the host failed; again after `retry` seconds.
    RebuildFailed {
        /// What failed.
        error: String,
        /// Seconds.
        retry: u64,
    },
    /// The host runs through the configured relays.
    Relays,
    /// Tor goes through the proxy at `proxy` from now on, or directly
    /// (`None`), as the holder chose.
    Proxy {
        /// `IP:port`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        proxy: Option<String>,
    },
}

impl Note {
    /// At warn rather than info.
    pub fn warn(&self) -> bool {
        matches!(
            self,
            Note::BridgeProgramStopped
                | Note::NoBridgeProgram
                | Note::RebuildFailed { .. }
                | Note::Relays
                | Note::Restarted { error: Some(_) }
        )
    }

    /// The log's words.
    pub fn words(&self) -> String {
        use crate::bridges::ladder::label;
        match self {
            Note::WayFailed { way, words } => format!("Tor, {}: {words}", label(way)),
            Note::AskingMoat => "Tor: asking the Tor Project's bridge service for other bridges".into(),
            Note::RoundFailed { retry } => format!("Tor: no way in connected; trying again in {} min", retry / 60),
            Note::NoneConnected { way, tried } => format!("Tor, {}: none of {tried} bridges connected", label(way)),
            Note::MoatGave { n } => format!("Tor: the Tor Project's bridge service gave {n} bridges"),
            Note::BridgeThenFailed { way, words } => {
                format!("Tor, {}: a bridge answered, then Tor {words}", label(way))
            }
            Note::Connected { via } => format!("Tor is connected, by {}", label(via)),
            Note::Marked => "Tor: this network blocked Tor's relays twice, so they are skipped here for a week".into(),
            Note::BridgeProgramStopped => "Tor: the bridge program stopped; trying the ways in again".into(),
            Note::Lost => "Tor stopped carrying traffic on this network; waiting for it to come back".into(),
            Note::Back => "Tor carries traffic again".into(),
            Note::LostRound => "Tor has not come back; trying the ways in again".into(),
            Note::OtherNetwork => "Tor: this computer is on another network; trying the ways in again".into(),
            Note::Restarting => "Tor: no validator answers through it; restarting the Tor client".into(),
            Note::Restarted { error: None } => "Tor: the client was restarted".into(),
            Note::Restarted { error: Some(e) } => format!("Tor: the client could not be restarted: {e}"),
            Note::NoBridgeProgram => "Tor: no bridge program beside the validator, so no bridge can be tried".into(),
            Note::NetworkBack => "Tor: the network is back".into(),
            Note::BridgesAnyway { minutes } => {
                format!("Tor: the internet check reached nothing for {minutes} min; trying the bridges anyway")
            }
            Note::Waiting { why } => format!(
                "Tor: {}; waiting for it before trying bridges",
                if *why == NetFail::Portal {
                    "this network shows its own page first (a sign-in page)"
                } else {
                    "no internet connection"
                }
            ),
            Note::Direct => WITHOUT_TOR_LOG.into(),
            Note::BackToTor => "this computer is on another network now: back to Tor".into(),
            Note::RebuildFailed { error, retry } => {
                format!(
                    "the network could not be rebuilt for the change of network: {error}; trying again in {retry} s"
                )
            }
            Note::Relays => relays_warning(),
            Note::Proxy { proxy: Some(p) } => {
                format!("Tor goes through the proxy at {p} from now on, as the holder chose; trying the ways in again")
            }
            Note::Proxy { proxy: None } => {
                "Tor no longer goes through a proxy, as the holder chose; trying the ways in again".into()
            }
        }
    }
}

/// The log's line when the node starts connecting without Tor (B119).
pub const WITHOUT_TOR_LOG: &str = "connecting without Tor on this network, as the holder chose: peers and Ethereum \
                                   servers see this network's IP address. On any other network the validator uses Tor";

/// The command refused: not at home with Tor on.
pub const NOT_HERE: &str = "This validator connects without Tor on one network only at home with Tor on.";
/// The command refused: Tor is off.
pub const TOR_OFF: &str = "Tor is off in this validator's settings already.";
/// The command refused: Tor is connected.
pub const CONNECTED: &str = "Tor is connected on this network, so the validator keeps using it.";
/// The command refused: Tor is still trying.
pub const STILL_TRYING: &str = "Tor is still trying to connect. Connecting without it is possible once Tor is blocked.";
/// The command refused: the network is not known.
pub const UNKNOWN_NETWORK: &str = "This validator can't tell which network this computer is on, so it can't keep \
                                   the choice to this network. It keeps using Tor.";
/// The command refused: the last one is being written.
pub const SAVING: &str = "The last choice is still being saved. Try again in a moment.";
/// For serde: a field left out at its default.
fn is_default<T: Default + PartialEq>(x: &T) -> bool {
    *x == T::default()
}

/// For serde: a count left out at zero.
fn is_zero(x: &u8) -> bool {
    *x == 0
}

/// Checks in a row a proxy must miss before the status says it isn't
/// answering.
pub const PROXY_MISSES: u8 = 2;

/// A proxy that takes effect at the next start: Tor is off in this run. (Up
/// to rc.14 an onion service of the node's own waited for the next start
/// too; its watcher now moves it to the new client.)
pub const NEXT_START: &str = "Saved. Tor goes through it from the validator's next start.";

/// What one step works with.
pub struct Cx<'a> {
    /// The configuration.
    pub cfg: &'a Cfg,
    /// Seconds now.
    pub now: u64,
    /// Wall-clock seconds now.
    pub wall: u64,
    /// Tor goes through a proxy: no Snowflake (it needs UDP) and no
    /// internet check outside it.
    pub proxy: bool,
    /// The last ticket issued.
    pub tickets: &'a mut u64,
    /// The bridge service's cache.
    pub moat: &'a mut Option<(u64, Vec<Line>)>,
    /// The effects, in order.
    pub fx: &'a mut Vec<Effect>,
}

impl Cx<'_> {
    /// A new ticket.
    pub fn ticket(&mut self) -> u64 {
        *self.tickets += 1;
        *self.tickets
    }

    /// A line for the log.
    pub fn note(&mut self, n: Note) {
        self.fx.push(Effect::Log(n));
    }
}

/// A short name of the mode, for the log and [`Effect::Illegal`].
pub fn mode_name(m: &Mode) -> &'static str {
    match m {
        Mode::Init => "Init",
        Mode::Off => "Off",
        Mode::Direct { .. } => "Direct",
        Mode::Saving { .. } => "Saving",
        Mode::Relays { .. } => "Relays",
        Mode::Tor(_) => "Tor",
    }
}

/// A short name of the event.
pub fn event_name(e: &Event) -> &'static str {
    match e {
        Event::Start { .. } => "Start",
        Event::Tick { .. } => "Tick",
        Event::Network { .. } => "Network",
        Event::Choose { .. } => "Choose",
        Event::Saved { .. } => "Saved",
        Event::Attached => "Attached",
        Event::FallbackAsked { .. } => "FallbackAsked",
        Event::Rebuilt { .. } => "Rebuilt",
        Event::Wake { .. } => "Wake",
        Event::TorSuspect => "TorSuspect",
        Event::TorRestarted { .. } => "TorRestarted",
        Event::NetChecked { .. } => "NetChecked",
        Event::LyrebirdStarted { .. } => "LyrebirdStarted",
        Event::Probed { .. } => "Probed",
        Event::UseRefused { .. } => "UseRefused",
        Event::MoatAnswered { .. } => "MoatAnswered",
        Event::SetProxy { .. } => "SetProxy",
        Event::ProxyUsed { .. } => "ProxyUsed",
        Event::ProxyChecked { .. } => "ProxyChecked",
    }
}

/// The host the mode runs; `None` before the start and with Tor off.
pub fn host_of(m: &Mode) -> Option<Host> {
    match m {
        Mode::Init | Mode::Off => None,
        Mode::Direct { .. } => Some(Host::Direct),
        Mode::Saving { back, .. } => host_of(back),
        Mode::Relays { .. } => Some(Host::Relays),
        Mode::Tor(_) => Some(Host::Tor),
    }
}

/// The Tor state that steps with the ladder's events: Tor's, the relay
/// fallback's, or the one a write goes back to.
pub fn tor_of(m: &mut Mode) -> Option<&mut TorS> {
    match m {
        Mode::Tor(t) => Some(t),
        Mode::Relays { tor, .. } => Some(tor),
        Mode::Saving { back, .. } => tor_of(back),
        _ => None,
    }
}

/// [`tor_of`], read only.
pub fn tor_ref(m: &Mode) -> Option<&TorS> {
    match m {
        Mode::Tor(t) => Some(t),
        Mode::Relays { tor, .. } => Some(tor),
        Mode::Saving { back, .. } => tor_ref(back),
        _ => None,
    }
}

/// One move of the machine.
pub fn step(cfg: &Cfg, s: Connect, e: Event, now: u64) -> (Connect, Vec<Effect>) {
    let mut c = s;
    let mut fx = Vec::new();
    let name = event_name(&e);
    let ok = apply(cfg, &mut c, e, now, &mut fx);
    if !ok {
        fx.push(Effect::Illegal { from: mode_name(&c.mode).into(), event: name.into() });
    }
    (c, fx)
}

/// Applies `e`; false when the table has no row for it (the state is left
/// as it was).
fn apply(cfg: &Cfg, c: &mut Connect, e: Event, now: u64, fx: &mut Vec<Effect>) -> bool {
    let issued = c.tickets;
    let wall = c.wall0.saturating_add(now);
    match e {
        Event::Start { wall: w, unix, book, reading } => {
            if c.mode != Mode::Init {
                return false;
            }
            c.wall0 = w.saturating_sub(now);
            c.unix0 = unix.saturating_sub(now);
            c.book = if cfg.book { book.into_iter().collect() } else { BTreeSet::new() };
            c.reading = reading.clone();
            c.proxy = cfg.proxy.clone();
            let wall = c.wall0.saturating_add(now);
            let mut cx =
                Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
            if !cfg.tor {
                c.mode = Mode::Off;
            } else if let Some(net) = reading.choice.clone().filter(|n| c.book.contains(n)) {
                cx.note(Note::Direct);
                cx.fx.push(Effect::SetDormant(true));
                cx.fx.push(Effect::SetDirect(true));
                c.mode = Mode::Direct { net, since: now, restarts: 0 };
            } else {
                if cfg.book {
                    cx.fx.push(Effect::SetDirect(false));
                }
                let mut t = TorS::new(now, &reading);
                ladder::start_round(&mut t, &mut cx, true);
                c.mode = Mode::Tor(Box::new(t));
            }
            true
        }
        _ if c.mode == Mode::Init => false,
        Event::Tick { arti, transport_alive, restarts } => {
            on_tick(cfg, c, now, wall, arti, transport_alive, restarts, fx);
            true
        }
        Event::Network { reading } => {
            on_reading(cfg, c, now, wall, reading, true, fx);
            true
        }
        Event::Choose { ticket, without_tor, reading } => {
            on_reading(cfg, c, now, wall, reading, false, fx);
            on_choose(cfg, c, now, wall, ticket, without_tor, fx);
            true
        }
        Event::Saved { ticket, result, reading } => {
            let Mode::Saving { ticket: want, .. } = &c.mode else { return false };
            if *want != ticket {
                return false;
            }
            on_reading(cfg, c, now, wall, reading, false, fx);
            on_saved(c, now, result, fx);
            true
        }
        Event::Attached => {
            c.host.attached = true;
            true
        }
        Event::FallbackAsked { within } => {
            match &c.mode {
                Mode::Tor(t) if !matches!(t.round.phase, ladder::Phase::Ready { .. }) => {
                    c.fallback = Some(now.saturating_add(within));
                }
                _ => c.fallback = None,
            }
            true
        }
        Event::Rebuilt { seq, result } => {
            if seq == 0 || seq > c.host.seq {
                return false;
            }
            if seq < c.host.seq {
                return true;
            }
            // A command waiting for an earlier rebuild is answered by this
            // one, which replaced it.
            let reply = c.host.reply.take();
            c.host.done = Some((seq, result.clone()));
            match &result {
                Ok(()) => c.host.retry_at = None,
                Err(e) => {
                    c.host.retry_at = Some(now.saturating_add(cfg.timers.rebuild_retry));
                    fx.push(Effect::Log(Note::RebuildFailed { error: e.clone(), retry: cfg.timers.rebuild_retry }));
                }
            }
            if let Some((ticket, _)) = reply {
                fx.push(Effect::Reply { ticket, result });
            }
            true
        }
        Event::Wake { .. } => {
            if let Some(t) = tor_of(&mut c.mode) {
                let mut cx =
                    Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
                ladder::on_wake(t, &mut cx);
            }
            true
        }
        Event::TorSuspect => {
            if let Some(t) = tor_of(&mut c.mode) {
                let mut cx =
                    Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
                ladder::on_suspect(t, &mut cx);
            }
            true
        }
        Event::TorRestarted { ticket, result } => {
            if ticket == 0 || ticket > issued {
                return false;
            }
            if let Some(t) = tor_of(&mut c.mode) {
                let mut cx =
                    Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
                ladder::on_restarted(t, &mut cx, ticket, result);
            }
            true
        }
        Event::SetProxy { ticket, proxy } => {
            on_set_proxy(cfg, c, ticket, proxy, fx);
            true
        }
        Event::ProxyUsed { ticket, result, reading } => {
            let Some(ch) = c.proxy_change.clone().filter(|ch| ch.ticket == ticket) else {
                // A change the shell answers twice is not one; a ticket never
                // issued is.
                return ticket != 0 && ticket <= issued;
            };
            c.proxy_change = None;
            match result {
                Ok(()) => on_proxy_used(cfg, c, now, wall, ch, reading, fx),
                Err(e) => fx.push(Effect::Reply { ticket: ch.reply, result: Err(e) }),
            }
            true
        }
        Event::ProxyChecked { proxy, answers } => {
            if c.proxy.as_ref() == Some(&proxy) {
                c.proxy_misses = if answers { 0 } else { c.proxy_misses.saturating_add(1) };
                c.proxy_answers = if answers {
                    Some(true)
                } else if c.proxy_misses >= PROXY_MISSES {
                    Some(false)
                } else {
                    c.proxy_answers
                };
            }
            true
        }
        answer @ (Event::NetChecked { .. }
        | Event::LyrebirdStarted { .. }
        | Event::Probed { .. }
        | Event::UseRefused { .. }
        | Event::MoatAnswered { .. }) => {
            let ticket = match &answer {
                Event::NetChecked { ticket, .. }
                | Event::LyrebirdStarted { ticket, .. }
                | Event::Probed { ticket, .. }
                | Event::UseRefused { ticket, .. }
                | Event::MoatAnswered { ticket, .. } => *ticket,
                _ => 0,
            };
            if ticket == 0 || ticket > issued {
                return false;
            }
            let Some(t) = tor_of(&mut c.mode) else { return true };
            let mut cx =
                Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
            ladder::on_answer(t, &mut cx, answer)
        }
    }
}

/// Every second.
#[allow(clippy::too_many_arguments)]
fn on_tick(
    cfg: &Cfg,
    c: &mut Connect,
    now: u64,
    wall: u64,
    arti: Arti,
    alive: bool,
    restarts: u64,
    fx: &mut Vec<Effect>,
) {
    // Kept while Direct (or writing the book from it); the Tor state holds
    // it otherwise.
    let direct = match &c.mode {
        Mode::Direct { .. } => true,
        Mode::Saving { back, .. } => matches!(**back, Mode::Direct { .. }),
        _ => false,
    };
    c.arti = if direct { arti.clone() } else { Arti::default() };
    if let Mode::Direct { restarts: seen, .. } = &mut c.mode {
        // A Tor client restart makes a new client, which is awake.
        if restarts != *seen {
            *seen = restarts;
            fx.push(Effect::SetDormant(true));
        }
    }
    if let Some(t) = tor_of(&mut c.mode) {
        let mut cx = Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
        ladder::on_tick(t, &mut cx, arti, alive, restarts);
    }
    // Connected: the proxy's checks stop, and what they said goes.
    if tor_ref(&c.mode).is_some_and(|t| matches!(t.round.phase, ladder::Phase::Ready { .. })) {
        c.proxy_answers = None;
        c.proxy_misses = 0;
    }
    // The relay fallback: the network waits for Tor at its start.
    if let Some(deadline) = c.fallback {
        match &c.mode {
            Mode::Tor(t) if matches!(t.round.phase, ladder::Phase::Ready { .. }) => c.fallback = None,
            Mode::Tor(_) if now >= deadline => {
                c.fallback = None;
                if let Mode::Tor(t) = std::mem::replace(&mut c.mode, Mode::Off) {
                    fx.push(Effect::Log(Note::Relays));
                    c.mode = Mode::Relays { since: now, tor: t };
                    rebuild(c, Host::Relays, fx);
                }
            }
            Mode::Tor(_) => {}
            // A write that may go back to Tor keeps the deadline.
            Mode::Saving { back, .. } if matches!(**back, Mode::Tor(_)) => {}
            _ => c.fallback = None,
        }
    }
    // A failed rebuild, again.
    if c.host.retry_at.is_some_and(|t| t <= now) {
        c.host.retry_at = None;
        if let Some(h) = host_of(&c.mode) {
            rebuild(c, h, fx);
        }
    }
}

/// The relay fallback's words (the log and `net.warnings`).
pub fn relays_warning() -> String {
    "Tor could not connect (no connection within the time allowed); using the configured relays, which see this \
     machine's IP address"
        .into()
}

/// Asks the network for `host`, when it has one: `None` before it attached
/// (it builds what the mode says then).
fn rebuild(c: &mut Connect, host: Host, fx: &mut Vec<Effect>) -> Option<u64> {
    if !c.host.attached {
        return None;
    }
    c.host.seq += 1;
    c.host.retry_at = None;
    fx.push(Effect::Rebuild { seq: c.host.seq, host });
    Some(c.host.seq)
}

/// Answers command `ticket` once the rebuild `seq` is done, or at once when
/// the network has no host yet.
fn reply_after(c: &mut Connect, ticket: u64, seq: Option<u64>, fx: &mut Vec<Effect>) {
    match seq {
        Some(s) if c.host.done.as_ref().is_some_and(|(d, _)| *d == s) => {
            let result = c.host.done.as_ref().map_or(Ok(()), |(_, r)| r.clone());
            fx.push(Effect::Reply { ticket, result });
        }
        Some(s) => {
            // An earlier command still waiting gets its answer now.
            if let Some((t, _)) = c.host.reply.take() {
                fx.push(Effect::Reply { ticket: t, result: Ok(()) });
            }
            c.host.reply = Some((ticket, s));
        }
        None => fx.push(Effect::Reply { ticket, result: Ok(()) }),
    }
}

/// Goes back to Tor from connecting without it: the switch off first, then
/// the client awake, the host rebuilt over Tor, a new round.
fn leave(cfg: &Cfg, c: &mut Connect, now: u64, wall: u64, fx: &mut Vec<Effect>) -> Option<u64> {
    fx.push(Effect::SetDirect(false));
    fx.push(Effect::SetDormant(false));
    fx.push(Effect::Log(Note::BackToTor));
    let seq = rebuild(c, Host::Tor, fx);
    // The Tor client's generation as Direct last saw it: not a restart.
    let seen = match &c.mode {
        Mode::Direct { restarts, .. } => *restarts,
        Mode::Saving { back, .. } => match &**back {
            Mode::Direct { restarts, .. } => *restarts,
            _ => 0,
        },
        _ => 0,
    };
    let mut t = TorS::new(now, &c.reading);
    t.restarts = seen;
    // What Arti reads now: a readiness from before Direct is not a way
    // connecting.
    t.arti = c.arti.clone();
    let mut cx = Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
    ladder::start_round(&mut t, &mut cx, false);
    let back = Mode::Tor(Box::new(t));
    match &mut c.mode {
        Mode::Saving { back: b, .. } => **b = back,
        m => *m = back,
    }
    seq
}

/// Goes direct on `net` (in the book, the latest reading).
fn go_direct(c: &mut Connect, net: String, now: u64, fx: &mut Vec<Effect>) -> Option<u64> {
    let restarts = tor_ref(&c.mode).map_or(0, |t| t.restarts);
    fx.push(Effect::CancelAll);
    fx.push(Effect::SetDormant(true));
    fx.push(Effect::SetDirect(true));
    fx.push(Effect::Log(Note::Direct));
    c.fallback = None;
    c.mode = Mode::Direct { net, since: now, restarts };
    rebuild(c, Host::Direct, fx)
}

/// A reading of the network: the book's rules (leaving at once, coming back
/// on the second reading), then the ladder's (another network).
fn on_reading(cfg: &Cfg, c: &mut Connect, now: u64, wall: u64, reading: Reading, counts: bool, fx: &mut Vec<Effect>) {
    c.reading = reading.clone();
    let chosen = reading.choice.clone().filter(|n| c.book.contains(n));
    match &mut c.mode {
        Mode::Init | Mode::Off => {}
        Mode::Direct { net, .. } => {
            // C27: any other network, or an unknown one: back to Tor at once.
            if reading.choice.as_ref() != Some(net) {
                leave(cfg, c, now, wall, fx);
            }
        }
        Mode::Saving { net, back, moved, add, .. } => {
            if counts && *add && reading.choice.as_ref() != Some(net) {
                *moved = true;
            }
            let net = net.clone();
            if matches!(**back, Mode::Direct { .. }) {
                // C25: leaving while "use Tor here" is written.
                if reading.choice.as_ref() != Some(&net) {
                    leave(cfg, c, now, wall, fx);
                }
            } else if let (Some(t), true) = (tor_of(&mut c.mode), counts) {
                let mut cx =
                    Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
                ladder::on_network(t, &mut cx, &reading);
            }
        }
        // A command's own reading leaves a chosen network (above), and
        // counts towards nothing else: only the readings 15 s apart do.
        Mode::Tor(_) | Mode::Relays { .. } if !counts => {}
        Mode::Tor(_) | Mode::Relays { .. } => {
            let Some(t) = tor_of(&mut c.mode) else { return };
            match chosen {
                // C8-C9: a chosen network, read twice in a row.
                Some(net) => {
                    if t.chosen_net.as_ref() == Some(&net) {
                        t.chosen_reads = t.chosen_reads.saturating_add(1);
                    } else {
                        t.chosen_net = Some(net.clone());
                        t.chosen_reads = 1;
                    }
                    if t.chosen_reads >= 2 {
                        go_direct(c, net, now, fx);
                        return;
                    }
                }
                None => {
                    t.chosen_reads = 0;
                    t.chosen_net = None;
                }
            }
            let Some(t) = tor_of(&mut c.mode) else { return };
            let mut cx =
                Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
            ladder::on_network(t, &mut cx, &reading);
        }
    }
}

/// The holder's command.
fn on_choose(cfg: &Cfg, c: &mut Connect, now: u64, wall: u64, ticket: u64, without_tor: bool, fx: &mut Vec<Effect>) {
    let refuse = |fx: &mut Vec<Effect>, words: &str| fx.push(Effect::Reply { ticket, result: Err(words.into()) });
    if !cfg.book {
        refuse(fx, if cfg.tor { NOT_HERE } else { TOR_OFF });
        return;
    }
    let here = c.reading.choice.clone();
    if c.proxy_change.is_some() {
        refuse(fx, SAVING);
        return;
    }
    match &c.mode {
        Mode::Init | Mode::Off => refuse(fx, TOR_OFF),
        Mode::Saving { .. } => refuse(fx, SAVING),
        Mode::Direct { net, .. } => {
            if without_tor {
                fx.push(Effect::Reply { ticket, result: Ok(()) });
            } else {
                // C28: "use Tor here": back to Tor at once (the switch off
                // first), then the book written.
                let net = net.clone();
                c.book.remove(&net);
                let seq = leave(cfg, c, now, wall, fx);
                save(c, net, false, ticket, fx);
                if let Mode::Saving { rebuild, .. } = &mut c.mode {
                    *rebuild = seq;
                }
            }
        }
        Mode::Tor(_) | Mode::Relays { .. } => {
            if without_tor {
                let accept = match &c.mode {
                    Mode::Relays { .. } => true,
                    Mode::Tor(t) => super::view::accepts(cfg, t, now),
                    _ => false,
                };
                if !accept {
                    let ready = tor_ref(&c.mode).is_some_and(|t| matches!(t.round.phase, ladder::Phase::Ready { .. }));
                    refuse(fx, if ready { CONNECTED } else { STILL_TRYING });
                    return;
                }
                let Some(net) = here else {
                    refuse(fx, UNKNOWN_NETWORK);
                    return;
                };
                save(c, net, true, ticket, fx);
            } else {
                match here {
                    None => refuse(fx, UNKNOWN_NETWORK),
                    // In its debounce: taken out of the book.
                    Some(net) if c.book.contains(&net) => {
                        c.book.remove(&net);
                        if let Some(t) = tor_of(&mut c.mode) {
                            t.chosen_reads = 0;
                        }
                        save(c, net, false, ticket, fx);
                    }
                    Some(_) => fx.push(Effect::Reply { ticket, result: Ok(()) }),
                }
            }
        }
    }
}

/// The holder's proxy for Tor, saved already: put in place at once, unless
/// it takes effect at the next start.
fn on_set_proxy(_cfg: &Cfg, c: &mut Connect, ticket: u64, proxy: Option<String>, fx: &mut Vec<Effect>) {
    let reply = |fx: &mut Vec<Effect>, result: Result<(), String>| fx.push(Effect::Reply { ticket, result });
    // Tor off in this run: the saved file has it for the next start. An
    // onion service of the node's own moves to the new client by itself
    // (its watcher, `onion_health` version 3: the peer-to-peer release).
    if matches!(c.mode, Mode::Init | Mode::Off) {
        reply(fx, Err(NEXT_START.into()));
        return;
    }
    if c.proxy_change.is_some() || matches!(c.mode, Mode::Saving { .. }) {
        reply(fx, Err(SAVING.into()));
        return;
    }
    if c.proxy == proxy {
        reply(fx, Ok(()));
        return;
    }
    c.tickets += 1;
    let t = c.tickets;
    c.proxy_change = Some(ProxyChange { ticket: t, reply: ticket, proxy: proxy.clone() });
    fx.push(Effect::UseProxy { ticket: t, proxy });
}

/// The proxy is in place: the network read after it first (a reading of
/// another network leaves a chosen one, as any does); then, using Tor, a
/// fresh round under the proxy's own key in `ways.json`.
#[allow(clippy::too_many_arguments)]
fn on_proxy_used(
    cfg: &Cfg,
    c: &mut Connect,
    now: u64,
    wall: u64,
    ch: ProxyChange,
    reading: Reading,
    fx: &mut Vec<Effect>,
) {
    c.proxy = ch.proxy.clone();
    c.proxy_answers = None;
    c.proxy_misses = 0;
    let shown = ch.proxy.as_deref().and_then(node_api::proxy::socket_addr).map(|a| a.to_string());
    fx.push(Effect::Log(Note::Proxy { proxy: shown }));
    let direct = matches!(c.mode, Mode::Direct { .. });
    on_reading(cfg, c, now, wall, reading.clone(), false, fx);
    if matches!(c.mode, Mode::Direct { .. }) {
        // The new client is awake; connecting without Tor, it sleeps.
        fx.push(Effect::SetDormant(true));
    } else if !direct && matches!(c.mode, Mode::Tor(_) | Mode::Relays { .. }) {
        // (Having left the chosen network, the round started already,
        // under the reading after the change.)
        let mut cx = Cx { cfg, now, wall, proxy: c.proxy.is_some(), tickets: &mut c.tickets, moat: &mut c.moat, fx };
        if let Some(t) = tor_of(&mut c.mode) {
            ladder::on_proxy(t, &mut cx, &reading);
        }
    }
    fx.push(Effect::Reply { ticket: ch.reply, result: Ok(()) });
}

/// Starts writing the book.
fn save(c: &mut Connect, net: String, add: bool, reply: u64, fx: &mut Vec<Effect>) {
    c.tickets += 1;
    let ticket = c.tickets;
    fx.push(Effect::SaveChoice { ticket, net: net.clone(), add });
    let mut back = std::mem::replace(&mut c.mode, Mode::Off);
    if let Some(t) = tor_of(&mut back) {
        t.chosen_reads = 0;
        t.chosen_net = None;
    }
    c.mode = Mode::Saving { net, add, ticket, reply, back: Box::new(back), moved: false, rebuild: None };
}

/// The book's write ended.
fn on_saved(c: &mut Connect, now: u64, result: Result<(), String>, fx: &mut Vec<Effect>) {
    let Mode::Saving { net, add, reply, back, moved, rebuild, .. } = std::mem::replace(&mut c.mode, Mode::Off) else {
        return;
    };
    if let Err(e) = result {
        c.mode = *back;
        // "Use Tor here" took effect already; only its record failed.
        let e = if add { e } else { format!("{e}. The validator uses Tor on this network until it restarts.") };
        fx.push(Effect::Reply { ticket: reply, result: Err(e) });
        return;
    }
    if add {
        c.book.insert(net.clone());
        c.mode = *back;
        if !moved && c.reading.choice.as_ref() == Some(&net) {
            // C20: still on that network: direct, once the book holds it.
            let seq = go_direct(c, net, now, fx);
            reply_after(c, reply, seq, fx);
        } else {
            // C21: the computer moved meanwhile; the choice holds there.
            fx.push(Effect::Reply { ticket: reply, result: Ok(()) });
        }
    } else {
        // C22-C23: the book was taken from at the command, and the switch
        // went off then; the reply waits for that rebuild.
        c.mode = *back;
        reply_after(c, reply, rebuild, fx);
    }
}

#[cfg(test)]
#[path = "connect_tests/mod.rs"]
mod tests;
