//! How the bridge ladder gets into Tor, as the status shows it: each way it
//! tried this round, in order, and how each went. The ladder itself is the
//! node's (node-net `bridges`); this is the report it leaves on the [`Tor`]
//! handle ([`Tor::set_ways`]) for the status to read.
//!
//! [`Tor`]: super::Tor
//! [`Tor::set_ways`]: super::Tor::set_ways

use std::time::SystemTime;

/// Where a way stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AttemptState {
    /// Not tried yet this round.
    #[default]
    Waiting,
    /// Being tried now.
    Trying,
    /// Tried, and it did not connect.
    Failed,
    /// Tor connected through it.
    Connected,
}

impl AttemptState {
    /// The status's word: `waiting`, `trying`, `failed`, `connected`.
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptState::Waiting => "waiting",
            AttemptState::Trying => "trying",
            AttemptState::Failed => "failed",
            AttemptState::Connected => "connected",
        }
    }
}

/// One way into Tor and how it went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WayAttempt {
    /// `relays` (Tor's ordinary relays), `webtunnel`, `obfs4`, `snowflake`,
    /// or `configured` (the holder's own bridges).
    pub way: String,
    /// Where it stands.
    pub state: AttemptState,
    /// Once failed, what the validator saw: `TIMEOUT`, `REFUSED`, `TLS` or
    /// `OTHER`.
    pub reason: Option<String>,
    /// What happened, in a few words, for the log and the How? fold
    /// ("timed out", "connection reset during the handshake"). Never a
    /// guessed cause.
    pub detail: Option<String>,
    /// When it began.
    pub since: Option<SystemTime>,
    /// When it connected or was given up.
    pub ended: Option<SystemTime>,
    /// It worked on this network last time, so it is tried first.
    pub remembered: bool,
    /// A bridge way: its bridge lines tried this round, through the bridge
    /// program.
    pub tried: u32,
    /// Of those, the lines that answered: the bridge program reached the
    /// bridge and finished the transport's handshake.
    pub answered: u32,
    /// The highest bootstrap percentage Tor reached through this way.
    pub percent: u8,
    /// What Arti said held it up when it was given up.
    pub stuck: Option<super::Blockage>,
}

/// No internet, or a network that wants a sign-in in a browser first: the
/// ladder waits instead of trying bridges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetState {
    /// Neither a plain web page nor an encrypted one could be reached.
    Offline,
    /// A plain web page came back changed: the network shows its own page
    /// first (a captive portal).
    Portal,
}

impl NetState {
    /// The status's word: `OFFLINE`, `PORTAL`.
    pub fn as_str(self) -> &'static str {
        match self {
            NetState::Offline => "OFFLINE",
            NetState::Portal => "PORTAL",
        }
    }
}

/// The ladder's account of this round.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WaysReport {
    /// Each way, in the order the ladder takes them this round.
    pub attempts: Vec<WayAttempt>,
    /// Once connected: the way it connected by.
    pub via: Option<String>,
    /// No internet, or a sign-in page, while the ladder waits for it.
    pub network: Option<NetState>,
    /// Once every way failed: when the ladder starts again.
    pub next_try: Option<SystemTime>,
    /// A way failed this round and none connected yet: the status says
    /// `BLOCKED` while the ladder goes on.
    pub blocked: bool,
}

impl WaysReport {
    /// The first failed way's reason: what Tor's relays (or the first way
    /// tried) ran into.
    pub fn reason(&self) -> Option<&str> {
        self.attempts.iter().find(|a| a.state == AttemptState::Failed).and_then(|a| a.reason.as_deref())
    }
}
