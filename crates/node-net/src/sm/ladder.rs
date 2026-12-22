//! The bridge ladder's round as data (inventory C2, D163, B119): the `Tor`
//! arm of [`super::connect::step`]. A round:
//! 1. Tor's relays, unless the holder chose Always use a bridge or this
//!    network is remembered as blocking them. Given up when the bootstrap
//!    stops moving ([`Limits`]); time is added while it moves.
//! 2. Is there an internet connection at all? No internet, or a sign-in
//!    page: the status says so and the round waits, trying no bridge.
//!    Not through a proxy: where the proxy is the only way out, a check
//!    outside it fails.
//! 3. The bridge program.
//! 4. The line that connected on this network last time, if any.
//! 5. Each step of `bridges.json`'s ladder: every line of the step's
//!    transports probed at once through the bridge program; the best ranked
//!    that answers goes to Tor (an earlier transport's line within the
//!    preference wait before a later one's), then the lines left.
//! 6. The Tor Project's bridge service, unless switched off.
//! 7. Nothing connected: every way failed, and a new round after
//!    [`LadderTimers::retry`].
//!
//! Once connected, the line is remembered for this network (only at 100%).
//! Through a proxy (`[tor] proxy`), Snowflake is left out (it needs a proxy
//! that carries UDP), and `ways.json`'s key names the proxy too.
//! What changed from the async ladder it replaces (`bridges/ladder.rs` up
//! to rc.10), each from inventory C1-C2: a failed way keeps the status
//! `BLOCKED` through later rounds on the same network; a loss after READY
//! is its own phase, with a new round after 10 minutes (at once when Tor
//! is stale or the computer just woke, rc.15); Arti ready while
//! the round has moved on stops the round, connected; another network is
//! noticed in every phase, read twice; a wake from sleep starts the round
//! again.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::connect::{Arti, Blockage, Cx, Effect, Event, Limits, Line, NetFail, Note, Reading, Stuck};
use crate::bridges::ladder::{way_of, MOAT, RELAYS};

/// Snowflake's way, left out through a proxy.
const SNOWFLAKE: &str = "snowflake";
use crate::bridges::memory::Remembered;

/// Where a way stands (`p2p::tor::AttemptState`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RowState {
    /// Not tried yet this round.
    #[default]
    Waiting,
    /// Being tried.
    Trying,
    /// Tried, and it did not connect.
    Failed,
    /// Tor connected through it.
    Connected,
}

impl RowState {
    /// The status's word.
    pub fn as_str(self) -> &'static str {
        match self {
            RowState::Waiting => "waiting",
            RowState::Trying => "trying",
            RowState::Failed => "failed",
            RowState::Connected => "connected",
        }
    }
}

/// One way into Tor this round (`p2p::tor::WayAttempt`), times in the
/// machine's seconds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// `relays`, `configured`, `webtunnel`, `obfs4`, `snowflake`, `moat`.
    pub way: String,
    /// Where it stands.
    pub state: RowState,
    /// Once failed: `TIMEOUT`, `REFUSED`, `TLS` or `OTHER`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What happened, in a few words.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// When it began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// When it connected or was given up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<u64>,
    /// It worked on this network last time.
    #[serde(default)]
    pub remembered: bool,
    /// A bridge way: its lines tried this round.
    #[serde(default)]
    pub tried: u32,
    /// Of those, the lines that answered.
    #[serde(default)]
    pub answered: u32,
    /// The highest bootstrap percentage Tor reached through it.
    #[serde(default)]
    pub percent: u8,
    /// What Arti said held it up when it was given up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stuck: Option<Stuck>,
}

/// A round's stages, in order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Stage {
    /// Tor's relays, on row `row`.
    Relays {
        /// The row.
        row: usize,
    },
    /// The internet check.
    NetCheck,
    /// The bridge program.
    Lyrebird,
    /// These lines, of these rows' ways, probed at once.
    Lines {
        /// The rows, in order of preference.
        rows: Vec<usize>,
        /// The lines.
        lines: Vec<Line>,
    },
    /// The bridge service, on row `row`.
    Moat {
        /// The row.
        row: usize,
    },
}

/// A bootstrap Arti is given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Boot {
    /// Its row.
    pub row: usize,
    /// The line; `None`: Tor's relays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<Line>,
    /// When it began.
    pub started: u64,
    /// When the percentage last moved.
    pub moved: u64,
    /// The highest percentage seen.
    pub last: u8,
    /// No reading yet since the way was given: the first is the baseline
    /// (the async ladder read the percentage right after the kick).
    #[serde(default)]
    pub fresh: bool,
    /// Its limits.
    pub limits: Limits,
    /// `Tor::restarts()` when it began.
    pub restarts: u64,
    /// Its ticket (a refused bridge answers with it).
    pub ticket: u64,
    /// Arti was ready when this way was given: that readiness may be the
    /// last way's circuits (Arti keeps them, and its percentage is one for
    /// all ways). It counts only once Arti was seen not ready since, or
    /// after [`Limits::min`] of it unbroken, and is never written to
    /// `ways.json` as this way's.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub was_ready: bool,
}

/// A `Lines` stage at work.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lines {
    /// Its rows, in order of preference.
    pub rows: Vec<usize>,
    /// The lines still to try.
    pub left: Vec<Line>,
    /// Each line that failed: its reason and words.
    pub failed: BTreeMap<Line, (String, String)>,
    /// The lines that answered once (each counted once).
    pub answered: BTreeSet<Line>,
    /// Probing, or Tor bootstrapping on one line.
    pub sub: Sub,
}

/// Inside a `Lines` stage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Sub {
    /// The lines left probed at once.
    Probing {
        /// The probes under way: ticket and line.
        pending: Vec<(u64, Line)>,
        /// The best ranked line that answered: its rank and the line.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        best: Option<(usize, Line)>,
        /// When the first answered.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first_ok: Option<u64>,
    },
    /// Tor given one line.
    Booting(Boot),
}

/// Where the round is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Phase {
    /// Tor's relays bootstrap.
    Relays(Boot),
    /// The internet check.
    NetCheck {
        /// The check under way.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ticket: Option<u64>,
        /// It said offline or a sign-in page before.
        waited: bool,
        /// Offline since.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        offline_since: Option<u64>,
        /// The next check, while waiting.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        next_at: Option<u64>,
    },
    /// The bridge program starts.
    Lyrebird {
        /// The request.
        ticket: u64,
    },
    /// Lines probed and tried.
    Lines(Lines),
    /// The bridge service asked.
    Moat {
        /// Its row.
        row: usize,
        /// The request.
        ticket: u64,
    },
    /// The holder's own bridges: no ladder, Arti tries them by itself.
    Plain {
        /// Since when.
        started: u64,
    },
    /// Every way failed this round; `next_try` set.
    #[default]
    Failed,
    /// Connected by `via` on row `row`.
    Ready {
        /// The row.
        row: usize,
        /// The way.
        via: String,
        /// Since when.
        since: u64,
    },
    /// Was connected by `via`, and Arti stopped carrying traffic.
    Lost {
        /// The row.
        row: usize,
        /// The way.
        via: String,
        /// The loss's start.
        since: u64,
    },
}

/// One round.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Round {
    /// Its number in this run.
    pub n: u32,
    /// Arti read ready when the round started (the last client's or way's
    /// readiness): the holder's own bridges count it only once it dropped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub was_ready: bool,
    /// Its ways.
    pub rows: Vec<Row>,
    /// Its stages.
    pub stages: Vec<Stage>,
    /// The stage it is at.
    pub at: usize,
    /// Its relays may count as a sighting of a block (B141): not a round
    /// after a loss, a wake, the internet's return or the bridge program's
    /// loss.
    pub counts: bool,
    /// The relays gave up as a block does; recorded once the internet
    /// check passes.
    pub sighting: bool,
    /// No internet (`Offline`) or a sign-in page (`Portal`) while it waits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetFail>,
    /// Once every way failed: when it starts again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_try: Option<u64>,
    /// The line that worked here last time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_line: Option<Line>,
    /// Where it is.
    pub phase: Phase,
}

/// The peers lane's `TorSuspect`: Tor client restarts asked.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suspect {
    /// Asked so far.
    pub asked: u32,
    /// The next one not before.
    pub next_at: u64,
    /// One under way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<u64>,
    /// The last suspicion: a day without one starts the clock again.
    #[serde(default)]
    pub last_at: u64,
}

/// A day without a suspicion: the next restart comes at once again.
pub const SUSPECT_FORGET: u64 = 86_400;

/// The wait after the `asked`-th Tor client restart (1 for the first): 15
/// minutes, doubling, at most 4 hours.
pub fn suspect_gap(asked: u32) -> u64 {
    900u64.saturating_mul(1 << asked.saturating_sub(1).min(10)).min(4 * 3600)
}

/// Using Tor: the round, and what holds across rounds on one network.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorS {
    /// The start of this spell without a connection on this network.
    pub since: u64,
    /// The network (`ways.json`'s key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub net: Option<String>,
    /// Another network, read once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moving_to: Option<String>,
    /// `ways.json`'s record for `net`, kept current by this machine's
    /// writes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remembered: Option<Remembered>,
    /// A way failed on this network since Tor was last connected here.
    pub failed_here: bool,
    /// A whole round failed here since then.
    pub all_failed_here: bool,
    /// A loss after READY: when it began. Kept until READY for
    /// `ready_settle`, another network, or a way failing after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost: Option<u64>,
    /// Readings in a row of `chosen_net`, a network in the holder's book.
    pub chosen_reads: u8,
    /// The chosen network those readings saw.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chosen_net: Option<String>,
    /// Arti was seen not ready since it was last given a way: a readiness
    /// before that is the last way's, not this one's.
    #[serde(default)]
    pub unready_since_use: bool,
    /// A connection not yet in `ways.json` (Arti carried traffic below
    /// 100%): the line (`None`: Tor's relays), recorded once it reaches
    /// 100%. In JSON: absent when there is none, `null` for the relays.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present")]
    pub unrecorded: Option<Option<Line>>,
    /// `Tor::restarts()` seen.
    pub restarts: u64,
    /// When it last moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restarted_at: Option<u64>,
    /// Arti's last reading.
    pub arti: Arti,
    /// What Arti was last given: `None`, Tor's relays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub using: Option<Line>,
    /// Tor client restarts asked for the peers lane's suspicion.
    pub suspect: Suspect,
    /// The computer woke while Tor was connected or lost, with a ladder
    /// (rc.15): when, and when a reading after it showed the network usable
    /// again (the same one; [`on_wake`], [`on_network`]). A loss within
    /// [`WAKE_WINDOW`] of the wake that isn't back [`wake_prove`] after the
    /// network is usable (15 s on the relays, 60 s on a bridge line, at
    /// least 60 s from the wake on a network that can't be read) starts a
    /// round at once, not after `lost_round_after`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub woke: Option<Woke>,
    /// The round.
    pub round: Round,
}

/// [`TorS::woke`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Woke {
    /// When the computer woke.
    pub at: u64,
    /// When a reading after it showed the same network, readable (Wi-Fi
    /// back); at the wake itself when the network was never readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable: Option<u64>,
    /// The network was never readable (a full-tunnel VPN, no gateway
    /// known): nothing says when it is usable, so the wake gets longer
    /// ([`wake_prove`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unread: bool,
}

/// How long after a wake a loss starts a round at once ([`TorS::woke`]).
pub const WAKE_WINDOW: u64 = 180;
/// How long Tor's relays have to prove themselves once the network is
/// usable after a wake (the probe's first circuit takes seconds on a
/// network that lets Tor through).
pub const WAKE_PROVE: u64 = 15;
/// The same for a bridge line: after a sleep Snowflake finds a new proxy
/// and Arti a new channel, often 10 to 30 s.
pub const WAKE_PROVE_BRIDGE: u64 = 60;
/// The least on a network that can't be read, counted from the wake (a
/// VPN or Wi-Fi rejoining takes up to 30 s).
pub const WAKE_PROVE_UNREAD: u64 = 60;

/// How long Tor connected by `via` has to prove itself after a wake, once
/// the network is usable ([`TorS::woke`]).
pub fn wake_prove(via: &str, unread: bool) -> u64 {
    let way = if via == RELAYS { WAKE_PROVE } else { WAKE_PROVE_BRIDGE };
    if unread {
        way.max(WAKE_PROVE_UNREAD)
    } else {
        way
    }
}

/// A field that is there, `null` included: `Some` (serde reads a `null`
/// as `None` otherwise, and [`TorS::unrecorded`]'s `Some(None)`, the relays
/// not yet recorded, would read back as nothing to record).
fn present<'de, D, T>(d: D) -> Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

impl TorS {
    /// Tor from `now` on the network `reading` names.
    pub fn new(now: u64, reading: &Reading) -> Self {
        TorS { since: now, net: reading.ladder.clone(), remembered: reading.remembered.clone(), ..TorS::default() }
    }
}

/// The reason and words for a way Arti gave up on.
pub fn reason_of(b: Option<&Blockage>) -> (&'static str, &'static str) {
    match b {
        None => ("TIMEOUT", "timed out"),
        Some(Blockage { kind: Stuck::Offline, words }) => {
            let w = words.to_ascii_lowercase();
            if w.contains("refused") || w.contains("reset") {
                ("REFUSED", "refused, or reset during the handshake")
            } else {
                ("TIMEOUT", "timed out")
            }
        }
        Some(Blockage { kind: Stuck::Filtering, .. }) => ("TLS", "the handshake failed"),
        Some(Blockage { kind: Stuck::Clock, .. }) => ("OTHER", "the computer's clock is far off"),
        Some(Blockage { kind: Stuck::Other, .. }) => ("OTHER", "the directory did not download"),
    }
}

/// Whether a try that gave up looks like a network's block (B141): no
/// connection to a relay got through, or handshakes fail, or nothing said
/// at 0%.
pub fn is_block(b: Option<&Blockage>, pct: u8) -> bool {
    match b {
        Some(Blockage { kind: Stuck::Offline | Stuck::Filtering, .. }) => true,
        None => pct == 0,
        Some(_) => false,
    }
}

/// The commonest failure, timeouts first among equals.
pub fn commonest<'a>(fails: impl Iterator<Item = &'a (String, String)>) -> (String, String) {
    let mut counts: Vec<(usize, &String, &String)> = Vec::new();
    for (reason, words) in fails {
        match counts.iter_mut().find(|(_, r, _)| *r == reason) {
            Some(c) => c.0 += 1,
            None => counts.push((1, reason, words)),
        }
    }
    counts.sort_by_key(|(n, r, _)| (std::cmp::Reverse(*n), r.as_str() != "TIMEOUT"));
    counts.first().map_or(("TIMEOUT".into(), "timed out".into()), |(_, r, w)| ((*r).clone(), (*w).clone()))
}

/// A way Tor gave up on.
struct Gave {
    reason: String,
    words: String,
    percent: u8,
    stuck: Option<Stuck>,
    block: bool,
}

fn set_trying(t: &mut TorS, i: usize, now: u64) {
    let r = &mut t.round.rows[i];
    r.state = RowState::Trying;
    r.since.get_or_insert(now);
}

/// A row failed: the status says `BLOCKED` from now on this network.
fn fail_row(t: &mut TorS, cx: &mut Cx<'_>, i: usize, reason: &str, words: &str) {
    let r = &mut t.round.rows[i];
    r.reason = Some(reason.into());
    r.detail = Some(words.into());
    r.state = RowState::Failed;
    r.ended = Some(cx.now);
    let way = r.way.clone();
    cx.note(Note::WayFailed { way, words: words.into() });
    t.failed_here = true;
    // A way failed after a loss: the loss is a block now.
    if !matches!(t.round.phase, Phase::Lost { .. }) {
        t.lost = None;
    }
}

/// Starts a round: `counts` says whether its relays may be a sighting.
pub fn start_round(t: &mut TorS, cx: &mut Cx<'_>, counts: bool) {
    cx.fx.push(Effect::CancelAll);
    t.unrecorded = None;
    t.woke = None;
    // A readiness from before the round is the last way's or network's.
    t.unready_since_use = false;
    let n = t.round.n + 1;
    let now = cx.now;
    let Some(lc) = cx.cfg.ladder.clone() else {
        // The holder's own bridges: Arti tries them by itself.
        t.round = Round {
            n,
            rows: vec![Row {
                way: cx.cfg.plain_way.clone(),
                state: RowState::Trying,
                since: Some(now),
                ..Row::default()
            }],
            counts,
            phase: Phase::Plain { started: now },
            was_ready: t.arti.ready,
            ..Round::default()
        };
        cx.fx.push(Effect::Kick);
        return;
    };
    let rem = t.remembered.clone().filter(|_| t.net.is_some());
    let skip = lc.always_bridge || (lc.marks_blocks && rem.as_ref().is_some_and(|r| r.skip_relays_at(cx.wall)));
    // Through a proxy, no Snowflake: it needs a proxy that carries UDP,
    // and the bridge program does not start with one that does not.
    let usable = |way: &str| !(cx.proxy && way == SNOWFLAKE);
    let first_line = rem.as_ref().and_then(|r| r.line.clone()).filter(|l| usable(&way_of(l)));
    let mut rows: Vec<Row> = Vec::new();
    let mut stages: Vec<Stage> = Vec::new();
    if !skip {
        rows.push(Row { way: RELAYS.into(), ..Row::default() });
        stages.push(Stage::Relays { row: 0 });
    }
    // Through a proxy, the internet check outside it says nothing: where
    // the proxy is the only way out, it fails.
    if !cx.proxy {
        stages.push(Stage::NetCheck);
    }
    stages.push(Stage::Lyrebird);
    if let Some(l) = &first_line {
        rows.push(Row { way: way_of(l), remembered: true, ..Row::default() });
        stages.push(Stage::Lines { rows: vec![rows.len() - 1], lines: vec![l.clone()] });
    }
    for step in &lc.steps {
        let mut ix = Vec::new();
        for way in step {
            if usable(way)
                && lc.lines.get(way).is_some_and(|l| !l.is_empty())
                && !rows.iter().any(|a| &a.way == way && !a.remembered)
            {
                ix.push(rows.len());
                rows.push(Row { way: way.clone(), ..Row::default() });
            }
        }
        if ix.is_empty() {
            continue;
        }
        let lines: Vec<Line> = ix
            .iter()
            .flat_map(|&r| lc.lines.get(&rows[r].way).cloned().unwrap_or_default())
            .filter(|l| Some(l) != first_line.as_ref())
            .collect();
        stages.push(Stage::Lines { rows: ix, lines });
    }
    if lc.moat {
        rows.push(Row { way: MOAT.into(), ..Row::default() });
        stages.push(Stage::Moat { row: rows.len() - 1 });
    }
    t.round = Round { n, rows, stages, at: 0, counts, first_line, ..Round::default() };
    enter(t, cx);
}

/// Enters the stage the round is at.
fn enter(t: &mut TorS, cx: &mut Cx<'_>) {
    let Some(stage) = t.round.stages.get(t.round.at).cloned() else {
        round_failed(t, cx);
        return;
    };
    let lc = cx.cfg.ladder.clone().unwrap_or_default();
    let now = cx.now;
    match stage {
        Stage::Relays { row } => {
            set_trying(t, row, now);
            t.using = None;
            t.unready_since_use = false;
            let ticket = cx.ticket();
            t.round.phase = Phase::Relays(Boot {
                row,
                line: None,
                started: now,
                moved: now,
                last: 0,
                fresh: true,
                limits: lc.timers.relays,
                restarts: t.restarts,
                ticket,
                was_ready: t.arti.ready,
            });
            cx.fx.push(Effect::UseRelays);
            cx.fx.push(Effect::Kick);
        }
        Stage::NetCheck => {
            let ticket = cx.ticket();
            t.round.phase = Phase::NetCheck { ticket: Some(ticket), waited: false, offline_since: None, next_at: None };
            cx.fx.push(Effect::NetCheck { ticket, within: lc.timers.netcheck * 3 });
        }
        Stage::Lyrebird => {
            let ticket = cx.ticket();
            t.round.phase = Phase::Lyrebird { ticket };
            cx.fx.push(Effect::StartLyrebird { ticket });
        }
        Stage::Lines { rows, lines } => begin_lines(t, cx, rows, lines),
        Stage::Moat { row } => {
            set_trying(t, row, now);
            let cached =
                cx.moat.as_ref().filter(|(at, l)| now.saturating_sub(*at) < lc.timers.moat_for && !l.is_empty());
            if let Some((_, lines)) = cached.cloned() {
                moat_lines(t, cx, row, lines);
            } else {
                let ticket = cx.ticket();
                cx.note(Note::AskingMoat);
                t.round.phase = Phase::Moat { row, ticket };
                cx.fx.push(Effect::AskMoat { ticket });
            }
        }
    }
}

/// The next stage.
fn next(t: &mut TorS, cx: &mut Cx<'_>) {
    t.round.at += 1;
    enter(t, cx);
}

/// Every way failed this round.
fn round_failed(t: &mut TorS, cx: &mut Cx<'_>) {
    let retry = cx.cfg.ladder.as_ref().map_or(300, |l| l.timers.retry);
    t.round.phase = Phase::Failed;
    t.round.next_try = Some(cx.now + retry);
    t.all_failed_here = true;
    cx.note(Note::RoundFailed { retry });
}

/// The row of `rows` a line belongs to: its transport's, else the bridge
/// service's.
fn owner(t: &TorS, rows: &[usize], line: &str) -> Option<usize> {
    let way = way_of(line);
    rows.iter()
        .copied()
        .find(|&r| t.round.rows[r].way == way)
        .or_else(|| rows.iter().copied().find(|&r| t.round.rows[r].way == MOAT))
}

/// A line's rank: its row's place in the stage.
fn rank(t: &TorS, rows: &[usize], line: &str) -> usize {
    owner(t, rows, line).and_then(|r| rows.iter().position(|&x| x == r)).unwrap_or(0)
}

fn begin_lines(t: &mut TorS, cx: &mut Cx<'_>, rows: Vec<usize>, lines: Vec<Line>) {
    for &r in &rows {
        set_trying(t, r, cx.now);
    }
    for l in &lines {
        if let Some(r) = owner(t, &rows, l) {
            t.round.rows[r].tried = t.round.rows[r].tried.saturating_add(1);
        }
    }
    t.round.phase = Phase::Lines(Lines {
        rows,
        left: lines,
        failed: BTreeMap::new(),
        answered: BTreeSet::new(),
        sub: Sub::Probing { pending: vec![], best: None, first_ok: None },
    });
    probe_pass(t, cx);
}

/// Probes every line left at once; none left: the stage ends.
fn probe_pass(t: &mut TorS, cx: &mut Cx<'_>) {
    let within = cx.cfg.ladder.as_ref().map_or(45, |l| l.timers.probe);
    let Phase::Lines(ls) = &mut t.round.phase else { return };
    if ls.left.is_empty() {
        end_lines(t, cx);
        return;
    }
    let mut pending = Vec::new();
    for l in ls.left.clone() {
        let ticket = cx.ticket();
        cx.fx.push(Effect::Probe { ticket, line: l.clone(), within });
        pending.push((ticket, l));
    }
    ls.sub = Sub::Probing { pending, best: None, first_ok: None };
}

/// The stage ends: its rows still open failed, then the next stage.
fn end_lines(t: &mut TorS, cx: &mut Cx<'_>) {
    let Phase::Lines(ls) = &t.round.phase else { return };
    for r in ls.rows.clone() {
        if t.round.rows[r].state != RowState::Failed {
            fail_row(t, cx, r, "TIMEOUT", "timed out");
        }
    }
    next(t, cx);
}

/// Fails each way of the stage none of whose lines is left to try.
fn fail_spent(t: &mut TorS, cx: &mut Cx<'_>, winner: Option<&str>) {
    let Phase::Lines(ls) = &t.round.phase else { return };
    let (rows, left, failed) = (ls.rows.clone(), ls.left.clone(), ls.failed.clone());
    for &r in &rows {
        if t.round.rows[r].state == RowState::Failed
            || left.iter().any(|l| owner(t, &rows, l) == Some(r))
            || winner.is_some_and(|w| owner(t, &rows, w) == Some(r))
        {
            continue;
        }
        let fails: Vec<&(String, String)> =
            failed.iter().filter(|(l, _)| owner(t, &rows, l) == Some(r)).map(|(_, f)| f).collect();
        let way = t.round.rows[r].way.clone();
        cx.note(Note::NoneConnected { way, tried: t.round.rows[r].tried });
        let (reason, words) = commonest(fails.into_iter());
        fail_row(t, cx, r, &reason, &words);
    }
}

/// After a probe's answer, or a tick: the best line goes to Tor once
/// nothing better ranked can still come (or the preference wait ran out);
/// with nothing pending and nothing answered, the pass ends.
fn check_pass(t: &mut TorS, cx: &mut Cx<'_>, prefer_over: bool) {
    let Phase::Lines(ls) = &t.round.phase else { return };
    let Sub::Probing { pending, best, .. } = &ls.sub else { return };
    let rows = ls.rows.clone();
    if let Some((k, line)) = best.clone() {
        let better = pending.iter().any(|(_, p)| rank(t, &rows, p) < k);
        if !better || prefer_over {
            choose(t, cx, line);
        }
        return;
    }
    if pending.is_empty() {
        if let Phase::Lines(ls) = &mut t.round.phase {
            let failed = ls.failed.clone();
            ls.left.retain(|l| !failed.contains_key(l));
        }
        fail_spent(t, cx, None);
        end_lines(t, cx);
    }
}

/// Gives Tor `line`; the others wait.
fn choose(t: &mut TorS, cx: &mut Cx<'_>, line: Line) {
    cx.fx.push(Effect::CancelAll);
    let lc = cx.cfg.ladder.clone().unwrap_or_default();
    let Phase::Lines(ls) = &mut t.round.phase else { return };
    let failed = ls.failed.clone();
    ls.left.retain(|l| !failed.contains_key(l) && *l != line);
    ls.sub = Sub::Probing { pending: vec![], best: None, first_ok: None };
    let rows = ls.rows.clone();
    fail_spent(t, cx, Some(&line));
    let Some(r) = owner(t, &rows, &line) else {
        probe_pass(t, cx);
        return;
    };
    for &o in &rows {
        if o != r && t.round.rows[o].state == RowState::Trying {
            t.round.rows[o].state = RowState::Waiting;
        }
    }
    set_trying(t, r, cx.now);
    let limits = match lc.stall_secs.get(&way_of(&line)) {
        Some(&s) => Limits { min: s, stall: s, cap: lc.timers.bridge.cap },
        None => lc.timers.bridge,
    };
    let ticket = cx.ticket();
    t.using = Some(line.clone());
    t.unready_since_use = false;
    let boot = Boot {
        row: r,
        line: Some(line.clone()),
        started: cx.now,
        moved: cx.now,
        last: 0,
        fresh: true,
        limits,
        restarts: t.restarts,
        ticket,
        was_ready: t.arti.ready,
    };
    if let Phase::Lines(ls) = &mut t.round.phase {
        ls.sub = Sub::Booting(boot);
    }
    cx.fx.push(Effect::UseBridge { ticket, line });
    cx.fx.push(Effect::Kick);
}

/// The bridge service's lines for row `row`.
fn moat_lines(t: &mut TorS, cx: &mut Cx<'_>, row: usize, lines: Vec<Line>) {
    let first = t.round.first_line.clone();
    let lines: Vec<Line> = lines.into_iter().filter(|l| Some(l) != first.as_ref()).collect();
    if lines.is_empty() {
        fail_row(t, cx, row, "OTHER", "the bridge service gave no bridge");
        next(t, cx);
        return;
    }
    cx.note(Note::MoatGave { n: u32::try_from(lines.len()).unwrap_or(u32::MAX) });
    begin_lines(t, cx, vec![row], lines);
}

/// A bootstrap Tor gave up on.
fn gave_up(t: &mut TorS, cx: &mut Cx<'_>, boot: Boot, g: Gave) {
    match &boot.line {
        None => {
            {
                let r = &mut t.round.rows[boot.row];
                r.percent = r.percent.max(g.percent);
                r.stuck = g.stuck;
            }
            fail_row(t, cx, boot.row, &g.reason, &g.words);
            t.round.sighting = g.block && t.round.counts && t.restarts == boot.restarts;
            next(t, cx);
        }
        Some(line) => {
            cx.note(Note::BridgeThenFailed { way: way_of(line), words: g.words.clone() });
            {
                let r = &mut t.round.rows[boot.row];
                r.percent = r.percent.max(g.percent);
                r.stuck = g.stuck.or(r.stuck);
            }
            let Phase::Lines(ls) = &mut t.round.phase else { return };
            ls.failed.insert(line.clone(), (g.reason, g.words));
            ls.sub = Sub::Probing { pending: vec![], best: None, first_ok: None };
            fail_spent(t, cx, None);
            let Phase::Lines(ls) = &t.round.phase else { return };
            for r in ls.rows.clone() {
                if t.round.rows[r].state == RowState::Waiting {
                    t.round.rows[r].state = RowState::Trying;
                }
            }
            probe_pass(t, cx);
        }
    }
}

/// Connected by row `row` (and `line`, a bridge); `ways.json` gets it
/// unless `recorded` is false (a readiness that may be the last way's).
fn connected(t: &mut TorS, cx: &mut Cx<'_>, row: usize, line: Option<Line>, booting: bool, recorded: bool) {
    if !booting {
        cx.fx.push(Effect::CancelAll);
    }
    for (i, r) in t.round.rows.iter_mut().enumerate() {
        if i != row && r.state == RowState::Trying {
            r.state = RowState::Waiting;
        }
    }
    let via = line.as_deref().map_or_else(|| t.round.rows[row].way.clone(), way_of);
    {
        let r = &mut t.round.rows[row];
        r.percent = 100;
        r.state = RowState::Connected;
        r.since.get_or_insert(cx.now);
        r.ended = Some(cx.now);
    }
    t.failed_here = false;
    t.all_failed_here = false;
    t.round.next_try = None;
    t.round.network = None;
    cx.note(Note::Connected { via: via.clone() });
    // What worked here is recorded only at 100% (it may come later).
    t.unrecorded = recorded.then_some(line);
    record(t, cx);
    t.round.phase = Phase::Ready { row, via, since: cx.now };
}

/// Writes the connection to `ways.json` once Arti reached 100%.
fn record(t: &mut TorS, cx: &mut Cx<'_>) {
    if t.arti.pct < 100 {
        return;
    }
    let Some(line) = t.unrecorded.take() else { return };
    let (Some(key), true) = (t.net.clone(), cx.cfg.ladder.is_some()) else { return };
    let via = line.as_deref().map_or_else(|| RELAYS.to_string(), way_of);
    let mut rec = t.remembered.clone().unwrap_or_default();
    if line.is_none() {
        rec.relays_connected(cx.wall);
    }
    rec.way = Some(via);
    rec.line = line;
    rec.unix = cx.wall;
    t.remembered = Some(rec.clone());
    cx.fx.push(Effect::Remember { key, record: rec });
}

/// Arti is ready while the round is past the bootstrap it was given: the
/// round stops, connected by what Arti was last given.
fn connected_by_using(t: &mut TorS, cx: &mut Cx<'_>) {
    // A readiness Arti had before this way was given, never seen to drop:
    // connected, but not this way's to remember.
    let own = |b: &Boot| !b.was_ready || t.unready_since_use;
    match &t.round.phase {
        Phase::Relays(b) => {
            let (row, rec) = (b.row, own(b));
            connected(t, cx, row, None, true, rec);
        }
        Phase::Lines(Lines { sub: Sub::Booting(b), .. }) => {
            let (row, line, rec) = (b.row, b.line.clone(), own(b));
            connected(t, cx, row, line, true, rec);
        }
        Phase::Plain { .. } => connected(t, cx, 0, None, true, true),
        _ => {
            let using = t.using.clone();
            let way = using.as_deref().map_or_else(|| RELAYS.to_string(), way_of);
            let rows = &t.round.rows;
            let found = match &using {
                None => rows.iter().position(|r| r.way == RELAYS),
                Some(l) => rows
                    .iter()
                    .position(|r| r.remembered && t.round.first_line.as_ref() == Some(l))
                    .or_else(|| rows.iter().position(|r| r.way == way && !r.remembered))
                    .or_else(|| rows.iter().position(|r| r.way == MOAT)),
            };
            let row = found.unwrap_or_else(|| {
                t.round.rows.push(Row { way: way.clone(), ..Row::default() });
                t.round.rows.len() - 1
            });
            connected(t, cx, row, using, false, true);
        }
    }
}

/// The relays gave up here as a block does (B141): a sighting, which sets
/// the mark only as [`Remembered::block_seen_at`] says.
fn block_seen(t: &mut TorS, cx: &mut Cx<'_>) {
    let Some(key) = t.net.clone() else { return };
    let mut rec = t.remembered.clone().unwrap_or_default();
    rec.block_seen_at(cx.wall);
    rec.unix = cx.wall;
    if rec.relays_blocked {
        cx.note(Note::Marked);
    }
    t.remembered = Some(rec.clone());
    cx.fx.push(Effect::Remember { key, record: rec });
}

/// Every second.
pub fn on_tick(t: &mut TorS, cx: &mut Cx<'_>, arti: Arti, alive: bool, restarts: u64) {
    let now = cx.now;
    if restarts != t.restarts {
        t.restarts = restarts;
        t.restarted_at = Some(now);
    }
    t.arti = arti;
    let ladder = cx.cfg.ladder.is_some();
    let ready = t.arti.ready;
    if !ready {
        t.unready_since_use = true;
    }
    // Ready is connected (the status said READY then, as it does now);
    // outside a bootstrap, only once Arti was seen not ready since its
    // last way was given (a readiness from before is that way's).
    // During a bootstrap, a readiness Arti already had when the way was
    // given counts only once Arti was seen not ready since, or after the
    // way's `min` (a Tick read before a new client, or the last way's
    // circuits, is not this way connecting).
    let connected_now = match &t.round.phase {
        Phase::Ready { .. } | Phase::Lost { .. } => false,
        Phase::Plain { started } => {
            ready
                && (!t.round.was_ready
                    || t.unready_since_use
                    || now >= started.saturating_add(cx.cfg.timers.blocked_after))
        }
        Phase::Relays(b) | Phase::Lines(Lines { sub: Sub::Booting(b), .. }) => {
            ready && (!b.was_ready || t.unready_since_use || now >= b.started.saturating_add(b.limits.min))
        }
        _ => ready && t.unready_since_use,
    };
    if connected_now {
        connected_by_using(t, cx);
        return;
    }
    match t.round.phase.clone() {
        Phase::Relays(b) => boot_tick(t, cx, b),
        Phase::Lines(Lines { sub: Sub::Booting(b), .. }) => boot_tick(t, cx, b),
        Phase::Lines(Lines { sub: Sub::Probing { best: Some(_), first_ok: Some(at), .. }, .. }) => {
            let prefer = cx.cfg.ladder.as_ref().map_or(30, |l| l.timers.prefer);
            if now >= at + prefer {
                check_pass(t, cx, true);
            }
        }
        Phase::NetCheck { ticket: None, next_at: Some(at), waited, offline_since } if now >= at => {
            let ticket = cx.ticket();
            let within = cx.cfg.ladder.as_ref().map_or(30, |l| l.timers.netcheck * 3);
            t.round.phase = Phase::NetCheck { ticket: Some(ticket), waited, offline_since, next_at: None };
            cx.fx.push(Effect::NetCheck { ticket, within });
        }
        Phase::Failed => {
            if t.round.next_try.is_some_and(|n| now >= n) {
                start_round(t, cx, true);
            }
        }
        Phase::Plain { started } => {
            let failed = t.round.rows.first().is_some_and(|r| r.state == RowState::Failed);
            if !ready && !failed && now.saturating_sub(started) >= cx.cfg.timers.blocked_after {
                let (reason, words) = judge(t.arti.blockage.as_ref());
                fail_row(t, cx, 0, reason, words);
            }
        }
        Phase::Ready { row, via, since } => {
            record(t, cx);
            if t.woke.is_some_and(|w| now.saturating_sub(w.at) > WAKE_WINDOW) {
                t.woke = None;
            }
            if ladder && !alive {
                cx.note(Note::BridgeProgramStopped);
                t.since = now;
                start_round(t, cx, false);
            } else if !ready {
                // A loss within `ready_settle` of the last keeps its start.
                let start = t.lost.unwrap_or(now);
                t.lost = Some(start);
                t.since = start;
                cx.note(Note::Lost);
                t.round.phase = Phase::Lost { row, via, since: start };
            } else if t.lost.is_some() && now.saturating_sub(since) >= cx.cfg.timers.ready_settle {
                t.lost = None;
            }
        }
        Phase::Lost { row, via, since } => {
            if t.woke.is_some_and(|w| now.saturating_sub(w.at) > WAKE_WINDOW) {
                t.woke = None;
            }
            let woke_lost =
                ladder && t.woke.is_some_and(|w| w.usable.is_some_and(|u| now >= u + wake_prove(&via, w.unread)));
            if ready {
                t.woke = None;
                cx.note(Note::Back);
                t.round.phase = Phase::Ready { row, via, since: now };
            } else if ladder && !alive {
                cx.note(Note::BridgeProgramStopped);
                start_round(t, cx, false);
            } else if woke_lost {
                // Woken and not back once the network was usable: a round
                // now, not after the loss's wait (rc.15; no sighting).
                cx.note(Note::LostRound);
                start_round(t, cx, false);
            } else if t.arti.stale {
                // Tor says ready and nothing has gone through it for minutes
                // (rc.15): no wait for Arti to mend what it can't see. With
                // a ladder a round now (no sighting); with the holder's own
                // bridges, the way failed now.
                if ladder {
                    cx.note(Note::LostRound);
                    start_round(t, cx, false);
                } else {
                    t.round.phase = Phase::Plain { started: since };
                    let (reason, words) = judge(t.arti.blockage.as_ref());
                    fail_row(t, cx, 0, reason, words);
                }
            } else if now.saturating_sub(since) >= cx.cfg.timers.lost_round_after
                && t.restarted_at.is_none_or(|r| now.saturating_sub(r) >= cx.cfg.timers.restart_quiet)
            {
                if ladder {
                    cx.note(Note::LostRound);
                    start_round(t, cx, false);
                } else {
                    // The holder's bridges did not come back: the way failed.
                    t.round.phase = Phase::Plain { started: since };
                    let (reason, words) = judge(t.arti.blockage.as_ref());
                    fail_row(t, cx, 0, reason, words);
                }
            }
        }
        _ => {}
    }
}

/// The status's reason, and words, for Arti's blockage now (B118's
/// judgement).
pub fn judge(b: Option<&Blockage>) -> (&'static str, &'static str) {
    reason_of(b)
}

fn boot_tick(t: &mut TorS, cx: &mut Cx<'_>, mut b: Boot) {
    let now = cx.now;
    let p = t.arti.pct;
    if b.fresh {
        // The first reading of this way: where it starts from.
        b.fresh = false;
        b.last = p;
    } else if b.was_ready && !t.arti.ready {
        // The last way's readiness is gone: this way starts from here, and
        // its own progress is measured from now (a baseline of the old 100%
        // would never see it move).
        b.was_ready = false;
        b.last = p;
        b.moved = now;
    } else if p > b.last {
        b.last = p;
        b.moved = now;
    }
    let stalled = now.saturating_sub(b.moved) >= b.limits.stall && now.saturating_sub(b.started) >= b.limits.min;
    let capped = now.saturating_sub(b.started) >= b.limits.cap;
    if stalled || capped {
        let blockage = t.arti.blockage.clone();
        let (reason, words) = reason_of(blockage.as_ref());
        let words = if p > 0 { format!("{words} at {p}%") } else { words.to_string() };
        let g = Gave {
            reason: reason.into(),
            words,
            percent: b.last.max(p),
            stuck: blockage.as_ref().map(|x| x.kind),
            block: is_block(blockage.as_ref(), p),
        };
        gave_up(t, cx, b, g);
        return;
    }
    match &mut t.round.phase {
        Phase::Relays(x) => *x = b,
        Phase::Lines(Lines { sub: Sub::Booting(x), .. }) => *x = b,
        _ => {}
    }
}

/// A reading of the network (the ladder's side): another network read
/// twice in a row starts a fresh round there.
pub fn on_network(t: &mut TorS, cx: &mut Cx<'_>, reading: &Reading) {
    match (&reading.ladder, &t.net) {
        (Some(k), Some(n)) if k != n => {
            if t.moving_to.as_ref() == Some(k) {
                t.net = Some(k.clone());
                t.remembered = reading.remembered.clone();
                t.moving_to = None;
                t.failed_here = false;
                t.all_failed_here = false;
                t.lost = None;
                t.since = cx.now;
                cx.note(Note::OtherNetwork);
                start_round(t, cx, true);
            } else {
                t.moving_to = Some(k.clone());
            }
        }
        (Some(k), None) => {
            // A gateway whose address only became known: the same network.
            t.net = Some(k.clone());
            t.remembered = reading.remembered.clone();
            t.moving_to = None;
            // Remembered as blocking Tor's relays (D163): a round planned
            // before it was known, trying its relays now, is planned again
            // without them (the Lean lane's finding). Never a round they
            // connected, ready or in a loss: a working connection stays
            // (the Lean lane's second finding), and a loss's next round is
            // planned with the mark.
            let marked = cx.cfg.ladder.as_ref().is_some_and(|l| l.marks_blocks)
                && t.remembered.as_ref().is_some_and(|r| r.skip_relays_at(cx.wall));
            let relays_now = matches!(t.round.phase, Phase::Relays(_));
            if marked && relays_now {
                let counts = t.round.counts;
                start_round(t, cx, counts);
            }
        }
        _ => {
            t.moving_to = None;
            // The same network, readable again after a wake: usable from now.
            if let Some(w) = &mut t.woke {
                if w.usable.is_none() && reading.ladder.is_some() && reading.ladder == t.net {
                    w.usable = Some(cx.now);
                }
            }
        }
    }
}

/// The holder changed Tor's proxy: what worked or failed here directly
/// says nothing of the way through the proxy (`ways.json`'s key names the
/// proxy), so a fresh round, as on another network. Not a sighting of a
/// block: the Tor client was just replaced.
pub fn on_proxy(t: &mut TorS, cx: &mut Cx<'_>, reading: &Reading) {
    t.net = reading.ladder.clone();
    t.remembered = reading.remembered.clone();
    t.moving_to = None;
    t.failed_here = false;
    t.all_failed_here = false;
    t.lost = None;
    t.since = cx.now;
    start_round(t, cx, false);
}

/// The computer slept: a round under way starts again (its timers
/// measured the sleep); a wait between rounds ends. Connected or lost,
/// with a ladder: the wake is kept ([`TorS::woke`]), usable at once when
/// this network was never readable.
pub fn on_wake(t: &mut TorS, cx: &mut Cx<'_>) {
    match t.round.phase {
        Phase::Relays(_) | Phase::NetCheck { .. } | Phase::Lyrebird { .. } | Phase::Lines(_) | Phase::Moat { .. } => {
            start_round(t, cx, false);
        }
        Phase::Failed => start_round(t, cx, true),
        Phase::Ready { .. } | Phase::Lost { .. } if cx.cfg.ladder.is_some() => {
            let unread = t.net.is_none();
            t.woke = Some(Woke { at: cx.now, usable: unread.then_some(cx.now), unread });
        }
        Phase::Plain { .. } | Phase::Ready { .. } | Phase::Lost { .. } => {}
    }
}

/// The redial plan's suspicion: every dial through a ready Tor has timed
/// out for 15 minutes, or every known validator's onion address fails
/// through a working Tor. A Tor client restart, on a doubling clock.
pub fn on_suspect(t: &mut TorS, cx: &mut Cx<'_>) {
    // A node with its own onion service: its onion watcher restarts Tor.
    if cx.cfg.onion {
        return;
    }
    if t.suspect.asked > 0 && cx.now.saturating_sub(t.suspect.last_at) >= SUSPECT_FORGET {
        t.suspect.asked = 0;
        t.suspect.next_at = 0;
    }
    t.suspect.last_at = cx.now;
    if !matches!(t.round.phase, Phase::Ready { .. }) || t.suspect.ticket.is_some() || cx.now < t.suspect.next_at {
        return;
    }
    t.suspect.asked += 1;
    t.suspect.next_at = cx.now + suspect_gap(t.suspect.asked);
    let ticket = cx.ticket();
    t.suspect.ticket = Some(ticket);
    cx.note(Note::Restarting);
    cx.fx.push(Effect::RestartTor { ticket, within: cx.cfg.timers.restart_within });
}

/// A Tor client restart ended.
pub fn on_restarted(t: &mut TorS, cx: &mut Cx<'_>, ticket: u64, result: Result<(), String>) {
    if t.suspect.ticket != Some(ticket) {
        return;
    }
    t.suspect.ticket = None;
    match result {
        Ok(()) => cx.note(Note::Restarted { error: None }),
        Err(e) => cx.note(Note::Restarted { error: Some(e) }),
    }
}

/// The answer to one of the round's requests. False: an answer the table
/// has no row for (a probe's ticket with another line).
pub fn on_answer(t: &mut TorS, cx: &mut Cx<'_>, e: Event) -> bool {
    match e {
        Event::NetChecked { ticket, result } => {
            let Phase::NetCheck { ticket: Some(want), waited, offline_since, .. } = t.round.phase.clone() else {
                return true;
            };
            if want != ticket {
                return true;
            }
            on_netchecked(t, cx, waited, offline_since, result);
            true
        }
        Event::LyrebirdStarted { ticket, ok } => {
            if t.round.phase != (Phase::Lyrebird { ticket }) {
                return true;
            }
            if ok {
                next(t, cx);
            } else {
                cx.note(Note::NoBridgeProgram);
                let from = usize::from(matches!(t.round.stages.first(), Some(Stage::Relays { .. })));
                for r in from..t.round.rows.len() {
                    fail_row(t, cx, r, "OTHER", "the bridge program did not start");
                }
                round_failed(t, cx);
            }
            true
        }
        Event::Probed { ticket, line, result } => {
            let Phase::Lines(ls) = &mut t.round.phase else { return true };
            let rows = ls.rows.clone();
            let Sub::Probing { pending, .. } = &mut ls.sub else { return true };
            let Some(i) = pending.iter().position(|(k, _)| *k == ticket) else { return true };
            if pending[i].1 != line {
                return false;
            }
            pending.remove(i);
            match result {
                Ok(_) => {
                    let new = ls.answered.insert(line.clone());
                    if new {
                        if let Some(r) = owner(t, &rows, &line) {
                            t.round.rows[r].answered += 1;
                        }
                    }
                    let k = rank(t, &rows, &line);
                    if let Phase::Lines(Lines { sub: Sub::Probing { best, first_ok, .. }, .. }) = &mut t.round.phase {
                        if best.as_ref().is_none_or(|(b, _)| k < *b) {
                            *best = Some((k, line));
                        }
                        first_ok.get_or_insert(cx.now);
                    }
                }
                Err(f) => {
                    ls.failed.insert(line, f);
                }
            }
            check_pass(t, cx, false);
            true
        }
        Event::UseRefused { ticket, words } => {
            let boot = match &t.round.phase {
                Phase::Relays(b) if b.ticket == ticket => b.clone(),
                Phase::Lines(Lines { sub: Sub::Booting(b), .. }) if b.ticket == ticket => b.clone(),
                _ => return true,
            };
            gave_up(t, cx, boot, Gave { reason: "OTHER".into(), words, percent: 0, stuck: None, block: false });
            true
        }
        Event::MoatAnswered { ticket, result } => {
            let Phase::Moat { row, ticket: want } = t.round.phase else { return true };
            if want != ticket {
                return true;
            }
            match result {
                Err(words) => {
                    let reason = if words == "timed out" { "TIMEOUT" } else { "OTHER" };
                    fail_row(t, cx, row, reason, &words);
                    next(t, cx);
                }
                Ok(lines) => {
                    *cx.moat = Some((cx.now, lines.clone()));
                    moat_lines(t, cx, row, lines);
                }
            }
            true
        }
        _ => true,
    }
}

fn on_netchecked(t: &mut TorS, cx: &mut Cx<'_>, waited: bool, offline_since: Option<u64>, result: Result<(), NetFail>) {
    let now = cx.now;
    let (every, offline_for) =
        cx.cfg.ladder.as_ref().map_or((15, 180), |l| (l.timers.offline_every, l.timers.offline_for));
    let online = matches!(result, Ok(())) || (!waited && result == Err(NetFail::TimedOut));
    match result {
        _ if online && !waited => {
            t.round.network = None;
            let marks = cx.cfg.ladder.as_ref().is_some_and(|l| l.marks_blocks);
            if t.round.sighting && marks {
                block_seen(t, cx);
            }
            t.round.sighting = false;
            next(t, cx);
        }
        Ok(()) => {
            t.round.network = None;
            cx.note(Note::NetworkBack);
            start_round(t, cx, false);
        }
        Err(NetFail::Offline) if offline_since.is_some_and(|s| now.saturating_sub(s) >= offline_for) => {
            t.round.network = None;
            cx.note(Note::BridgesAnyway { minutes: offline_for / 60 });
            t.round.sighting = false;
            next(t, cx);
        }
        Err(s @ (NetFail::Offline | NetFail::Portal)) => {
            let since = if s == NetFail::Offline { Some(offline_since.unwrap_or(now)) } else { None };
            if t.round.network != Some(s) {
                cx.note(Note::Waiting { why: s });
                t.round.network = Some(s);
            }
            t.round.phase =
                Phase::NetCheck { ticket: None, waited: true, offline_since: since, next_at: Some(now + every) };
        }
        Err(NetFail::TimedOut) => {
            t.round.phase = Phase::NetCheck { ticket: None, waited, offline_since, next_at: Some(now + every) };
        }
    }
}

#[cfg(test)]
mod gap_tests {
    /// The Tor restart schedule on_suspect keeps: 15, 30, 60,
    /// 120 minutes, then 4 hours.
    #[test]
    fn the_restart_gaps_double_to_four_hours() {
        let gaps: Vec<u64> = (1..=7).map(super::suspect_gap).collect();
        assert_eq!(gaps, vec![900, 1800, 3600, 7200, 14_400, 14_400, 14_400]);
    }
}
