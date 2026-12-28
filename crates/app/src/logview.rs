//! The app's Log view: the validator service's own log in the app's
//! window, as it grows, with filters, a search, and copies of a range with
//! the addresses taken out.
//!
//! Owner, rc.7: "why not have a log in the app with all events, will be
//! great for debugging".
//!
//! It reads, in `<data>/logs/`:
//!
//! | File | What | How much |
//! | --- | --- | --- |
//! | `validator.old.log`, then `validator.log` | The validator's log, in the text format or `--log-format json`. Past 8 MiB the install lane renames validator.log over validator.old.log | The last 2 MiB of the two together ([`TAIL_BYTES`]); for a range, further back, up to [`RANGE_LINES`] |
//! | `service.log` | The Windows service wrapper's lines, `unix 1793800000 started validator run (pid 1234)` | The last 64 KiB, merged by time |
//!
//! Each read opens a file and closes it again: the validator service keeps
//! writing and renaming them. A tail that starts inside a line drops that
//! line, and the lines that continue it.
//!
//! The screen shows three levels ([`Show`]): Important, what a holder acts
//! on; Warnings, every warning and error; and Everything. It shows a range
//! of time ([`Range`]): the last 5,000 lines, the last hour, since the
//! last restart, today, or a start and end. Lines that repeat, as that view
//! shows them, fold into one row ([`fold`]). The screen rounds durations
//! and leaves out codes ([`display`]); copies keep the words as written.
//!
//! The screen ([`page`], or [`body`] with [`CSS`] and [`JS`]) asks the app
//! for `/log/data?v=<version>` every 2 s, and for `/log/data?from=<when>`
//! when a range starts before the lines it holds. Copy this range asks for
//! `/log/copy?<filter>&<range>&open=<rows>`; [`answer`] serves both. In the
//! app, the copy goes through the app (`copy-range`), which puts the text
//! on the clipboard. Its other buttons post `open-logs` and `back`
//! ([`is_word`]).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom};
use std::path::{Path, PathBuf};

/// The validator's log.
pub const LOG_FILE: &str = "validator.log";
/// The validator's log before the last rename.
pub const OLD_LOG_FILE: &str = "validator.old.log";
/// The Windows service wrapper's own lines.
pub const SERVICE_LOG_FILE: &str = "service.log";
/// How much of the two validator logs a read takes, from their end.
pub const TAIL_BYTES: u64 = 2 * 1024 * 1024;
/// How much of `service.log` a read takes, from its end.
pub const SERVICE_TAIL_BYTES: u64 = 64 * 1024;
/// The most lines the screen holds: the last ones.
pub const MAX_LINES: usize = 5000;
/// The most lines a range reads, from its end: about 10 MB of a log.
pub const RANGE_LINES: usize = 50_000;
/// How far back a range reads at most: both validator logs, whole.
pub const RANGE_BYTES: u64 = 32 * 1024 * 1024;
/// How much of `service.log` a range reads.
pub const SERVICE_RANGE_BYTES: u64 = 1024 * 1024;
/// The target of `service.log`'s lines.
pub const SERVICE_TARGET: &str = "service";

/// A line's level, as tracing names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Level {
    /// `ERROR`.
    Error,
    /// `WARN`.
    Warn,
    /// `INFO`.
    Info,
    /// `DEBUG`.
    Debug,
    /// `TRACE`.
    Trace,
}

impl Level {
    /// `ERROR`, `warn`, … in any case.
    pub fn parse(s: &str) -> Option<Level> {
        let s = s.trim();
        [Level::Error, Level::Warn, Level::Info, Level::Debug, Level::Trace]
            .into_iter()
            .find(|l| s.eq_ignore_ascii_case(l.tag()))
            .or_else(|| s.eq_ignore_ascii_case("WARNING").then_some(Level::Warn))
    }

    /// The word the screen's data carries: `error`, `warn`, `info`, `debug`, `trace`.
    pub fn word(self) -> &'static str {
        match self {
            Level::Error => "error",
            Level::Warn => "warn",
            Level::Info => "info",
            Level::Debug => "debug",
            Level::Trace => "trace",
        }
    }

    /// As the log writes it.
    pub fn tag(self) -> &'static str {
        match self {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        }
    }
}

/// The part of the validator a line is about ([`PARTS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Part {
    /// Everything not below.
    Validator,
    /// Arti, the onion service, the Tor transport.
    Tor,
    /// libp2p, the validator's network, the history from peers.
    Peers,
    /// The Ethereum reads and their checks.
    Ethereum,
    /// The release check.
    Updates,
}

impl Part {
    /// Every part, in the screen's order.
    pub const ALL: [Part; 5] = [Part::Validator, Part::Tor, Part::Peers, Part::Ethereum, Part::Updates];

    /// The word in the screen's data and its query: `validator`, `tor`, …
    pub fn word(self) -> &'static str {
        match self {
            Part::Validator => "validator",
            Part::Tor => "tor",
            Part::Peers => "peers",
            Part::Ethereum => "ethereum",
            Part::Updates => "updates",
        }
    }

    /// The name on the screen.
    pub fn label(self) -> &'static str {
        match self {
            Part::Validator => "Validator",
            Part::Tor => "Tor",
            Part::Peers => "Peers",
            Part::Ethereum => "Ethereum",
            Part::Updates => "Updates",
        }
    }

    /// The part a [`Part::word`] names.
    pub fn from_word(w: &str) -> Option<Part> {
        Part::ALL.into_iter().find(|p| w.eq_ignore_ascii_case(p.word()))
    }

    /// The part of a line with this target and these words: [`PARTS`]'s
    /// first row that matches, else the validator.
    pub fn of(target: &str, words: &str) -> Part {
        PARTS.iter().find(|(t, w, _)| target_matches(t, target) && words.contains(w)).map_or(Part::Validator, |r| r.2)
    }
}

/// Which part a line is about, from its tracing target and, for the
/// validator's own modules, from its words: the first row that matches,
/// else [`Part::Validator`]. A target pattern `x` matches `x` and `x::…`;
/// `x*` matches every target that starts with `x`. The words match when
/// the line's words contain them; `""` always does.
pub const PARTS: &[(&str, &str, Part)] = &[
    // Tor: Arti's crates, the p2p crate's Tor transport and onion service,
    // and the node's lines about Tor and its onion address.
    ("arti*", "", Part::Tor),
    ("tor_*", "", Part::Tor),
    ("p2p::tor", "", Part::Tor),
    ("p2p::onion", "", Part::Tor),
    ("node_net", "onion", Part::Tor),
    ("node_net", "Tor ", Part::Tor),
    ("validator::run", "Tor ", Part::Tor),
    // Updates: the release check and the signed release list.
    ("validator::update", "", Part::Updates),
    ("releases", "", Part::Updates),
    ("updater_6529", "", Part::Updates),
    ("node::updates", "", Part::Updates),
    // Ethereum: the clients and their checks, the computation from what
    // they read, the transport that reaches the servers (node-outbound,
    // whose comparison with 6529.io and Arweave fetches are the
    // validator's), and the node's lines about its Ethereum servers.
    ("eth", "", Part::Ethereum),
    ("lightclient", "", Part::Ethereum),
    ("ethverify*", "", Part::Ethereum),
    ("node_compute", "", Part::Ethereum),
    ("node_outbound::comparator", "", Part::Validator),
    ("node_outbound::fetcher", "", Part::Validator),
    ("node_outbound", "", Part::Ethereum),
    ("node", "Ethereum", Part::Ethereum),
    ("node", "the data source", Part::Ethereum),
    // Peers: libp2p and the crates under it, the p2p crate, the node's
    // network, what peers send, the peer settings, and the history from
    // peers.
    ("libp2p*", "", Part::Peers),
    ("multistream_select", "", Part::Peers),
    ("yamux", "", Part::Peers),
    ("quinn*", "", Part::Peers),
    ("hickory_*", "", Part::Peers),
    ("if_watch", "", Part::Peers),
    ("igd_next", "", Part::Peers),
    ("p2p", "", Part::Peers),
    ("node_net", "", Part::Peers),
    ("node::inbound", "", Part::Peers),
    ("validator::peers", "", Part::Peers),
    ("node", "history:", Part::Peers),
    ("node", " peer", Part::Peers),
];

/// The lines Important shows besides warnings and errors: the validator
/// starting and stopped, one line each (target pattern as in [`PARTS`], and
/// how the words start). A restart is the two together. The other lines of
/// a start, such as "the local UI and API are up", and `service.log`'s own
/// "started validator run" and "stopped by the service manager", say the
/// same again; Everything shows them. A stop that went wrong is an error
/// ("the validator stops: …", a program error, a run that exited with a
/// code), which Important shows anyway.
pub const LIFECYCLE: &[(&str, &str)] =
    &[("validator::run", "starting the 6529 validator"), ("validator::run", "stopped")];

/// The validator's own warnings that need nothing from the holder, as
/// target pattern and how the words start: the network's churn, which the
/// validator handles by itself. Warnings and Everything show them;
/// Important does not. Each is a `warn!` in the validator's code.
pub const ROUTINE: &[(&str, &str)] = &[
    // One peer's request for the history failed; the peer asks again.
    ("node_net", "sync server failed"),
    // The network's last connection was slow to close; it was stopped and
    // a new one opens. When that fails too, the next line asks for a restart.
    ("node_net", "The previous network connection did not close within"),
    // The Tor speed test runs again later.
    ("node_net", "Tor speed test: it ended without a result"),
    // A round of messages over the peers then connected waits for the next.
    ("node", "the round over connected peers could not start"),
    // A message from the network came while the validator was busy.
    ("p2p::host", "event dropped"),
    // The page's port is taken, so it moves to another by itself and says
    // which; or the port it moved to is not kept for the next start.
    ("validator::run", "the page's port "),
];

/// The validator's own targets, as in [`PARTS`]: its crates (`crates/*`,
/// with `-` as `_`), the state machines' lines, and the service wrapper's.
/// Important shows their warnings and errors.
///
/// Every other target is a library the validator runs: Arti, libp2p and the
/// crates under them. Their warnings repeat while they retry by themselves
/// ("Could not connect to guard [scrubbed]. Retrying in 29s 999ms 990us
/// 600ns.", dozens an hour on a network that blocks some relays), and the
/// validator's own lines say when Tor or the peers stay out of reach. So
/// Important leaves them out but for [`TOR_LINES`]; Warnings and Everything
/// show them.
pub const OWN: &[&str] = &[
    "chain_api",
    "chain_block",
    "chain_econ",
    "chain_exec",
    "chain_node",
    "chain_state",
    "chain_tx",
    "champion_keys",
    "commit",
    "compare",
    "eth",
    "ethverify",
    "ethverify_b",
    "geo",
    "keys",
    "lightclient",
    "node",
    "node_api",
    "node_compute",
    "node_net",
    "node_outbound",
    "node_ui",
    "p2p",
    "protocol",
    "releases",
    "service_sm",
    "tdh_b",
    "tdh_core",
    "updater_6529",
    "validator",
    "validator_app",
    "wave_events",
    "wave_net",
    "wave_relay",
    // The state machines' lines (node-api's `sm::TARGET`).
    "sm",
    // lyrebird, the bridge program the validator runs (p2p::tor::lyrebird).
    "lyrebird",
    SERVICE_TARGET,
];

/// Arti's warnings and errors that Important keeps, as target pattern and
/// how the words start. Each asks for something only the holder can do,
/// and no line of the validator's own says it. Tor being blocked, a guard
/// out of reach and the onion address not answering are the validator's
/// own lines (`node_net`), so Arti's lines about them stay out.
pub const TOR_LINES: &[(&str, &str)] = &[
    // The Tor network requires a protocol this release of Arti lacks: the
    // holder updates the validator.
    ("arti_client", "At least one protocol not implemented by this version of Arti"),
    // Another program holds Tor's state files in the validator's data folder.
    ("tor_circmgr", "Problem with state lock file"),
];

fn target_matches(pattern: &str, target: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => target.starts_with(prefix),
        None => target.strip_prefix(pattern).is_some_and(|rest| rest.is_empty() || rest.starts_with("::")),
    }
}

/// One entry of the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// When, in Unix milliseconds (UTC); `None` when the line had no time.
    pub unix_ms: Option<u64>,
    /// Its level.
    pub level: Level,
    /// What it is about.
    pub part: Part,
    /// Whether Important shows it: a warning or an error of the validator's
    /// own but for [`ROUTINE`] and notes, one of [`TOR_LINES`], or a
    /// [`LIFECYCLE`] line.
    pub important: bool,
    /// The tracing target (`node::driver`), or [`SERVICE_TARGET`].
    pub target: String,
    /// Its words and fields; the lines that continue it after a newline.
    pub text: String,
}

impl Line {
    /// A line, with its part and importance worked out.
    pub fn new(unix_ms: Option<u64>, level: Level, target: &str, text: String) -> Line {
        let matches =
            |rows: &[(&str, &str)]| rows.iter().any(|(t, w)| target_matches(t, target) && text.starts_with(w));
        // A line without a target is the validator's: words before its first entry.
        let own = target.is_empty() || OWN.iter().any(|t| target_matches(t, target));
        // An alert at its lowest level is a note: earlier releases wrote
        // notes as warnings, with the field `level=AL4` (`level_code` in
        // `--log-format json`).
        let note = text.split([' ', '\n']).any(|w| w == "level=AL4" || w == "level_code=AL4");
        let acts = (own && !note && !matches(ROUTINE)) || matches(TOR_LINES);
        let important = (Line::warns(level) && acts) || matches(LIFECYCLE);
        Line { unix_ms, level, part: Part::of(target, &text), important, target: target.to_string(), text }
    }

    fn warns(level: Level) -> bool {
        matches!(level, Level::Error | Level::Warn)
    }

    /// Whether `show` shows it.
    pub fn shows(&self, show: Show) -> bool {
        match show {
            Show::Important => self.important,
            Show::Warnings => Line::warns(self.level),
            Show::Everything => true,
        }
    }
}

/// The screen's three levels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Show {
    /// What a holder acts on, and the service's starts and stops
    /// ([`Line::important`]). The default.
    Important,
    /// Every warning and error, the libraries' too.
    Warnings,
    /// Every line.
    Everything,
}

impl Show {
    /// The word in the screen's query: `important`, `warnings`, `all`.
    pub fn word(self) -> &'static str {
        match self {
            Show::Important => "important",
            Show::Warnings => "warnings",
            Show::Everything => "all",
        }
    }
}

/// What the screen shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Filter {
    /// Important (the default), Warnings or Everything.
    pub show: Show,
    /// One part, or all of them.
    pub part: Option<Part>,
    /// Words the line must contain, in any case; empty for every line.
    pub query: String,
}

impl Default for Filter {
    fn default() -> Filter {
        Filter { show: Show::Important, part: None, query: String::new() }
    }
}

/// Where a range starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Since {
    /// A time, in Unix milliseconds.
    Ms(u64),
    /// The last restart ([`run_starts`]).
    Restart,
}

/// The lines a copy takes, by time: `from` (none: the lines the screen
/// holds) up to `to_ms`, both included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    /// Where it starts.
    pub from: Option<Since>,
    /// Where it ends, in Unix milliseconds; none for the log's end.
    pub to_ms: Option<u64>,
}

/// Why the log could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unreadable {
    /// No log file yet.
    Missing,
    /// This user may not read the log folder (the folder).
    Forbidden(PathBuf),
    /// Anything else, in the system's words.
    Other(String),
}

// ------------------------------------------------------------------ read --

struct Tail {
    text: String,
    /// The tail starts after the file's start: its first lines may continue
    /// one it did not read.
    mid: bool,
    /// The file's length when it was opened.
    len: u64,
}

/// The last `max` bytes of `path`, from the first line that starts in them.
fn tail(path: &Path, max: u64) -> std::io::Result<Tail> {
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let from = len.saturating_sub(max);
    // One byte before the tail too: whether the tail starts a line.
    let at = from.saturating_sub(1);
    f.seek(SeekFrom::Start(at))?;
    let mut bytes = Vec::new();
    f.take(max + (from - at)).read_to_end(&mut bytes)?;
    let start = if from == 0 { 0 } else { bytes.iter().position(|&b| b == b'\n').map_or(bytes.len(), |i| i + 1) };
    Ok(Tail { text: String::from_utf8_lossy(&bytes[start..]).into_owned(), mid: from > 0, len })
}

/// What an error opening a log file says about the folder.
fn unreadable(logs_dir: &Path, path: &Path, e: &std::io::Error) -> Unreadable {
    match e.kind() {
        ErrorKind::NotFound => Unreadable::Missing,
        ErrorKind::PermissionDenied => Unreadable::Forbidden(logs_dir.to_path_buf()),
        _ => Unreadable::Other(format!("{}: {e}", path.display())),
    }
}

/// The log's last lines: the last `max_bytes` of `validator.old.log` and
/// `validator.log` together (old first), and the last 64 KiB of
/// `service.log`, merged by time. Each file is opened, read and closed.
///
/// # Errors
///
/// No log file at all ([`Unreadable::Missing`]); a file this user may
/// not read ([`Unreadable::Forbidden`]); any other failure to read one.
pub fn read_tail(logs_dir: &Path, max_bytes: u64) -> Result<Vec<Line>, Unreadable> {
    read(logs_dir, max_bytes, SERVICE_TAIL_BYTES).map(|h| h.lines)
}

/// Lines read from the log, and whether they reach back to its start.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// Oldest first.
    pub lines: Vec<Line>,
    /// The first line is the log's first: nothing older is left in the files.
    pub whole: bool,
}

impl Held {
    /// The last `max` lines; no longer whole when that leaves some out.
    fn last(mut self, max: usize) -> Held {
        if self.lines.len() > max {
            self.lines.drain(..self.lines.len() - max);
            self.whole = false;
        }
        self
    }
}

/// [`read_tail`], and whether the lines reach back to the log's start.
/// `service.log`'s lines from before the validator's first are left out
/// unless they do: nothing of the validator's from then is held.
fn read(logs_dir: &Path, max_bytes: u64, service_bytes: u64) -> Result<Held, Unreadable> {
    let read = |name: &str, max: u64| -> Result<Option<Tail>, Unreadable> {
        let path = logs_dir.join(name);
        match tail(&path, max) {
            Ok(t) => Ok(Some(t)),
            Err(e) => match unreadable(logs_dir, &path, &e) {
                Unreadable::Missing => Ok(None),
                other => Err(other),
            },
        }
    };
    let current = read(LOG_FILE, max_bytes)?;
    let left = match &current {
        Some(t) if t.mid => 0,
        Some(t) => max_bytes.saturating_sub(t.len),
        None => max_bytes,
    };
    let old = if left > 0 { read(OLD_LOG_FILE, left)? } else { None };
    let service = match read(SERVICE_LOG_FILE, service_bytes) {
        Ok(s) => s,
        Err(e) if current.is_none() && old.is_none() => return Err(e),
        // The validator's own log is what counts.
        Err(_) => None,
    };
    if current.is_none() && old.is_none() && service.is_none() {
        return Err(Unreadable::Missing);
    }
    let whole = match (&current, &old) {
        (Some(c), _) if c.mid => false,
        (_, Some(o)) => !o.mid,
        // validator.log filled the bytes exactly: the old file is unread.
        (Some(_), None) if left == 0 => !logs_dir.join(OLD_LOG_FILE).exists(),
        _ => true,
    };
    let mut lines = Vec::new();
    for t in [&old, &current].into_iter().flatten() {
        lines.extend(parse_log(&t.text, t.mid));
    }
    let mut service = service.map(|t| parse_service(&t.text)).unwrap_or_default();
    if !whole {
        if let Some(first) = lines.iter().find_map(|l| l.unix_ms) {
            service.retain(|s| s.unix_ms.is_some_and(|ms| ms / 1000 >= first / 1000));
        }
    }
    Ok(Held { lines: merge(lines, service), whole })
}

/// The lines for a range: [`TAIL_BYTES`] and [`MAX_LINES`] without a start,
/// as the screen holds them; with one, read further back until the lines
/// reach it, the log's start or [`RANGE_LINES`].
///
/// # Errors
///
/// As [`read_tail`].
pub fn read_range(logs_dir: &Path, range: &Range) -> Result<Held, Unreadable> {
    read_back(logs_dir, range, TAIL_BYTES, RANGE_BYTES, RANGE_LINES)
}

/// [`read_range`] from the last `bytes` of the validator's logs, four
/// times more each time, up to `max_bytes` and `max_lines`.
fn read_back(
    logs_dir: &Path,
    range: &Range,
    mut bytes: u64,
    max_bytes: u64,
    max_lines: usize,
) -> Result<Held, Unreadable> {
    let Some(since) = range.from else {
        return Ok(read(logs_dir, bytes, SERVICE_TAIL_BYTES)?.last(MAX_LINES));
    };
    loop {
        let held = read(logs_dir, bytes, SERVICE_RANGE_BYTES)?;
        let reached = match since {
            Since::Ms(ms) => first_ms(&held.lines).is_some_and(|first| first <= ms),
            Since::Restart => last_start(&held.lines).is_some(),
        };
        if reached || held.whole || held.lines.len() >= max_lines || bytes >= max_bytes {
            return Ok(held.last(max_lines));
        }
        bytes = (bytes * 4).min(max_bytes);
    }
}

/// `starting the 6529 validator`, the validator's first line in a run.
fn starts_validator(l: &Line) -> bool {
    l.target == "validator::run" && l.text.starts_with("starting the 6529 validator")
}

/// `started validator run (pid 1234)`, the service wrapper's line before it.
fn starts_service(l: &Line) -> bool {
    l.target == SERVICE_TARGET && l.text.starts_with("started validator run")
}

/// Which lines start a run of the validator service: the service
/// wrapper's start line, or the validator's own when no wrapper's start
/// came in the minute before it (a run from a terminal, or a
/// `service.log` older than what is held).
pub fn run_starts<'a>(lines: impl IntoIterator<Item = &'a Line>) -> Vec<bool> {
    let mut wrapper: Option<u64> = None;
    lines
        .into_iter()
        .map(|l| {
            if starts_service(l) {
                wrapper = Some(l.unix_ms.unwrap_or(0));
                true
            } else if starts_validator(l) {
                let paired = wrapper.take().is_some_and(|w| l.unix_ms.unwrap_or(0).saturating_sub(w) <= 60_000);
                !paired
            } else {
                false
            }
        })
        .collect()
}

/// Where the last restart starts ([`run_starts`]).
pub fn last_start(lines: &[Line]) -> Option<usize> {
    run_starts(lines).iter().rposition(|&s| s)
}

/// The lines in `range`: from the last restart, or by time. A line
/// without a time is in a range only when the range has no start or end.
pub fn in_range<'a>(lines: &'a [Line], range: &Range) -> Vec<&'a Line> {
    let from = match range.from {
        Some(Since::Restart) => last_start(lines).unwrap_or(0),
        _ => 0,
    };
    let after = match range.from {
        Some(Since::Ms(ms)) => Some(ms),
        _ => None,
    };
    lines[from..]
        .iter()
        .filter(|l| match (l.unix_ms, after, range.to_ms) {
            (_, None, None) => true,
            (None, _, _) => false,
            (Some(t), a, b) => a.is_none_or(|a| t >= a) && b.is_none_or(|b| t <= b),
        })
        .collect()
}

/// A number that changes when any of the three files changes (its length
/// or its time), and fits a JavaScript number. Cheap: three `stat`s.
pub fn version(logs_dir: &Path) -> u64 {
    let mut h = FNV;
    for name in [OLD_LOG_FILE, LOG_FILE, SERVICE_LOG_FILE] {
        match std::fs::metadata(logs_dir.join(name)) {
            Ok(m) => {
                let t = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
                h = fnv(h, &m.len().to_le_bytes());
                h = fnv(h, &t.to_le_bytes());
            }
            Err(e) => h = fnv(h, &[0xff, u8::from(e.kind() == ErrorKind::NotFound)]),
        }
    }
    h & ((1 << 53) - 1)
}

const FNV: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a, 64 bits.
fn fnv(mut h: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

// ----------------------------------------------------------------- parse --

/// The lines of a validator log's text. `mid`: the text starts after the
/// file's start, so lines before the first entry continue one it lacks.
fn parse_log(text: &str, mid: bool) -> Vec<Line> {
    let mut out: Vec<Line> = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if raw.trim().is_empty() {
            continue;
        }
        if let Some(l) = parse_line(raw) {
            out.push(l);
        } else if let Some(prev) = out.last_mut() {
            prev.text.push('\n');
            prev.text.push_str(raw);
        } else if !mid {
            out.push(Line::new(None, Level::Info, "", raw.to_string()));
        }
    }
    out
}

/// One entry's first line, in either format.
fn parse_line(raw: &str) -> Option<Line> {
    if raw.starts_with('{') {
        parse_json(raw)
    } else {
        parse_text(raw)
    }
}

/// tracing-subscriber's text format, without colours:
/// `2026-11-01T11:56:35.634570Z  WARN span{a=1}:node::core: words k=v`.
fn parse_text(raw: &str) -> Option<Line> {
    let (ts, rest) = raw.split_once(' ')?;
    let ms = unix_ms(ts)?;
    let rest = rest.trim_start();
    let (lv, rest) = rest.split_once(' ').unwrap_or((rest, ""));
    let level = Level::parse(lv)?;
    let (target, words) = split_target(rest.trim_start());
    Some(Line::new(Some(ms), level, target, words.to_string()))
}

/// The target and the words after the spans, if any:
/// `conn{peer=x}:poll: libp2p_swarm::connection: words`.
fn split_target(rest: &str) -> (&str, &str) {
    let Some((first, after)) = head(rest) else {
        return match rest.strip_suffix(':') {
            Some(t) if is_target(t) => (t, ""),
            _ => ("", rest),
        };
    };
    // A span context has braces, single colons or capitals (libp2p's
    // `Connection::poll`); a single plain name followed by a module path
    // is a span too. Anything else is the target.
    let next = head(after);
    let spans =
        !is_target(first) || (!first.contains("::") && next.is_some_and(|(t, _)| is_target(t) && t.contains("::")));
    match (spans, next) {
        (false, _) => (first, after),
        (true, Some((t, words))) if is_target(t) => (t, words),
        (true, _) if is_target(first) => (first, after),
        _ => ("", rest),
    }
}

/// The text before the first `": "` outside braces, and the text after it.
fn head(s: &str) -> Option<(&str, &str)> {
    let b = s.as_bytes();
    let mut depth = 0u32;
    for (i, &c) in b.iter().enumerate() {
        match c {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b':' if depth == 0 && b.get(i + 1) == Some(&b' ') => return Some((&s[..i], &s[i + 2..])),
            _ => {}
        }
    }
    None
}

/// A module path: `node`, `node::driver`, `tor_memquota::mtracker`.
fn is_target(s: &str) -> bool {
    !s.is_empty()
        && s.split("::").all(|seg| {
            !seg.is_empty() && seg.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
        })
}

/// `--log-format json` (crates/validator/src/run.rs, `JsonLayer`): `ts`,
/// `level`, `target`, `message`, and the event's other fields.
fn parse_json(raw: &str) -> Option<Line> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let o = v.as_object()?;
    let level = Level::parse(o.get("level")?.as_str()?)?;
    let ms = o.get("ts").and_then(serde_json::Value::as_str).and_then(unix_ms);
    let target = o.get("target").and_then(serde_json::Value::as_str).unwrap_or("");
    let mut text = match o.get("message") {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
        None => String::new(),
    };
    for (k, v) in o {
        if matches!(k.as_str(), "ts" | "level" | "target" | "message") {
            continue;
        }
        if !text.is_empty() {
            text.push(' ');
        }
        text.push_str(k);
        text.push('=');
        match v {
            serde_json::Value::String(s)
                if s.is_empty() || (s.contains(char::is_whitespace) && !s.starts_with('"')) =>
            {
                text.push_str(&format!("{s:?}"));
            }
            serde_json::Value::String(s) => text.push_str(s),
            other => text.push_str(&other.to_string()),
        }
    }
    Some(Line::new(ms, level, target, text))
}

/// `service.log`'s lines: `unix <seconds> <words>`.
fn parse_service(text: &str) -> Vec<Line> {
    text.lines()
        .filter_map(|raw| {
            let (secs, words) = raw.trim_end_matches('\r').strip_prefix("unix ")?.split_once(' ')?;
            let secs = secs.parse::<u64>().ok().filter(|&s| s > 0 && secs.bytes().all(|c| c.is_ascii_digit()));
            let failed = words.starts_with("could not start")
                || words.starts_with("the service wrapper failed")
                || words.strip_prefix("validator run exited with code ").is_some_and(|c| c.trim() != "0");
            let level = if failed { Level::Error } else { Level::Info };
            Some(Line::new(secs.and_then(|s| s.checked_mul(1000)), level, SERVICE_TARGET, words.to_string()))
        })
        .collect()
}

/// The validator's lines with the service's in time order. The service
/// writes whole seconds: a start goes before the validator's lines of that
/// second, an end after them.
fn merge(log: Vec<Line>, service: Vec<Line>) -> Vec<Line> {
    if service.is_empty() {
        return log;
    }
    let key = |l: &Line| l.unix_ms.unwrap_or(0) + if l.text.starts_with("started") { 0 } else { 999 };
    let mut out = Vec::with_capacity(log.len() + service.len());
    let mut service = service.into_iter().peekable();
    let mut at = 0;
    for l in log {
        at = l.unix_ms.unwrap_or(at);
        while let Some(s) = service.next_if(|s| key(s) <= at) {
            out.push(s);
        }
        out.push(l);
    }
    out.extend(service);
    out
}

/// `2026-11-01T11:56:35.634570Z` (or `+00:00`) in Unix milliseconds.
fn unix_ms(ts: &str) -> Option<u64> {
    let b = ts.as_bytes();
    let num = |from: usize, to: usize| -> Option<u64> {
        let d = b.get(from..to)?;
        d.iter().all(u8::is_ascii_digit).then(|| d.iter().fold(0, |n, &c| n * 10 + u64::from(c - b'0')))
    };
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let (y, mo, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
    let (h, mi, s) = (num(11, 13)?, num(14, 16)?, num(17, 19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let mut rest = &b[19..];
    let mut ms = 0;
    if let Some(frac) = rest.strip_prefix(b".") {
        let n = frac.iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 {
            return None;
        }
        ms = frac[..n.min(3)].iter().fold(0, |a, &c| a * 10 + u64::from(c - b'0')) * 10u64.pow(3 - n.min(3) as u32);
        rest = &frac[n..];
    }
    if !matches!(rest, b"Z" | b"z" | b"+00:00") {
        return None;
    }
    let days = days_from_civil(y, mo, d)?;
    Some((days * 86_400 + h * 3600 + mi * 60 + s) * 1000 + ms)
}

/// Days from 1970-01-01 to a date on or after it (Howard Hinnant's
/// `days_from_civil`).
fn days_from_civil(y: u64, m: u64, d: u64) -> Option<u64> {
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe).checked_sub(719_468)
}

/// `2026-11-01T11:56:35.634Z`.
fn utc_ms(ms: u64) -> String {
    let s = crate::applog::utc(ms / 1000);
    format!("{}.{:03}Z", s.trim_end_matches('Z'), ms % 1000)
}

// ---------------------------------------------------------------- filter --

/// The filter in the query the screen sends: `level=important|warnings|all`,
/// `part=validator|tor|peers|ethereum|updates|all`, `q=<words>`. Anything
/// missing or unknown keeps the default (Important, every part).
pub fn parse_query(query: &str) -> Filter {
    let mut f = Filter::default();
    for (k, v) in pairs(query) {
        match k {
            "level" if v.eq_ignore_ascii_case("all") => f.show = Show::Everything,
            "level" if v.eq_ignore_ascii_case("warnings") => f.show = Show::Warnings,
            "part" => f.part = Part::from_word(&v),
            "q" => f.query = v,
            _ => {}
        }
    }
    f
}

/// The range in the query: `from=<Unix ms>|restart` and `to=<Unix ms>`.
/// None of them: the lines the screen holds.
pub fn parse_range(query: &str) -> Range {
    let mut r = Range::default();
    for (k, v) in pairs(query) {
        match k {
            "from" if v == "restart" => r.from = Some(Since::Restart),
            "from" => r.from = v.parse().ok().map(Since::Ms),
            "to" => r.to_ms = v.parse().ok(),
            _ => {}
        }
    }
    r
}

/// The rows the screen has open, by their first line's key as the data
/// gives it ([`line_key`]): `open=<key>,<key>`. A copy writes each line of
/// them.
pub fn parse_open(query: &str) -> HashSet<String> {
    pairs(query)
        .filter(|(k, _)| *k == "open")
        .flat_map(|(_, v)| v.split(',').map(|k| k.split('-').next().unwrap_or("").to_string()).collect::<Vec<_>>())
        .filter(|k| !k.is_empty())
        .collect()
}

/// The query's pairs, the values decoded.
fn pairs(query: &str) -> impl Iterator<Item = (&str, String)> {
    query.trim_start_matches('?').split('&').map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k, decode(v))
    })
}

/// `%XX` and `+` decoded.
fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match b[i] {
            b'+' => out.push(b' '),
            b'%' => match (b.get(i + 1).and_then(|&c| hex(c)), b.get(i + 2).and_then(|&c| hex(c))) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 2;
                }
                _ => out.push(b'%'),
            },
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The lines the filter keeps. The screen's script keeps the same ones.
/// The search finds a duration as written or as the screen shows it.
pub fn filter<'a>(lines: impl IntoIterator<Item = &'a Line>, f: &Filter) -> Vec<&'a Line> {
    let q = f.query.trim().to_lowercase();
    lines
        .into_iter()
        .filter(|l| {
            l.shows(f.show)
                && f.part.is_none_or(|p| l.part == p)
                && (q.is_empty()
                    || l.text.to_lowercase().contains(&q)
                    || display(&l.text).is_some_and(|d| d.to_lowercase().contains(&q)))
        })
        .collect()
}

// ------------------------------------------------------------------ fold --

/// Lines that repeat, as one row ([`fold`]): the first, how many, the last
/// one's time, and all of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row<'a> {
    /// The first line, shown and copied in full.
    pub line: &'a Line,
    /// How many lines the row holds; 1 when nothing repeated.
    pub count: usize,
    /// The last line's time.
    pub last_ms: Option<u64>,
    /// The row's lines, the first among them.
    pub lines: Vec<&'a Line>,
}

impl<'a> Row<'a> {
    /// One line, alone.
    pub fn one(line: &'a Line) -> Row<'a> {
        Row { line, count: 1, last_ms: line.unix_ms, lines: vec![line] }
    }

    /// What a copy writes after the first line: ` (repeated 40 times until
    /// 14:58:10 UTC)`, with the date when that is another day; nothing for
    /// one line. The screen's script writes the same.
    pub fn repeated(&self) -> String {
        if self.count < 2 {
            return String::new();
        }
        let until = match (self.line.unix_ms, self.last_ms) {
            (_, None) => String::new(),
            (Some(a), Some(b)) if a / 86_400_000 == b / 86_400_000 => format!(" until {} UTC", &utc_ms(b)[11..19]),
            (_, Some(b)) => format!(" until {} UTC", utc_ms(b)[..19].replace('T', " ")),
        };
        format!(" (repeated {} times{until})", self.count)
    }
}

/// The lines as rows, in the order of each row's first line. A line joins
/// the earlier row with its [`fold_key`] when every line between them is a
/// repeat of some row: only a line new to these lines ends the rows a line
/// may join. So two warnings that take turns, Arti's guard retry and a
/// peer's, are two rows, and a line that never came before starts the rows
/// after it afresh. Fold the lines a view shows, never all of them.
pub fn fold<'a>(lines: &[&'a Line]) -> Vec<Row<'a>> {
    let mut rows: Vec<Row<'a>> = Vec::new();
    // The rows a line may join: since the last line new to these lines.
    let mut open: HashMap<u64, usize> = HashMap::new();
    let mut seen: HashSet<u64> = HashSet::new();
    for &l in lines {
        let key = fold_key(l);
        if let Some(&i) = open.get(&key) {
            let r = &mut rows[i];
            r.count += 1;
            r.last_ms = l.unix_ms.or(r.last_ms);
            r.lines.push(l);
            continue;
        }
        if seen.insert(key) {
            open.clear();
        }
        open.insert(key, rows.len());
        rows.push(Row::one(l));
    }
    rows
}

/// What makes two lines repeats: the level, the target and the first line
/// of words, with the addresses [`scrub`]bed and what varies made the same
/// ([`neutral`]). It fits a JavaScript number.
pub fn fold_key(l: &Line) -> u64 {
    let first = l.text.split('\n').next().unwrap_or("");
    let mut h = fnv(FNV, l.level.tag().as_bytes());
    for part in [l.target.as_str(), &neutral(&scrub(first))] {
        h = fnv(h, &[0]);
        h = fnv(h, part.as_bytes());
    }
    h & ((1 << 53) - 1)
}

/// The words with what varies from one repeat to the next made the same:
/// each word with a digit in it (a number, a time, a duration's part, an
/// ID) becomes `#`, and `#`s with only spaces between them become one, so
/// `Retrying in 29s 999ms 990us` and `Retrying in 1m 2s` match.
fn neutral(text: &str) -> String {
    let in_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '-');
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        if !in_word(c) {
            out.push(c);
            rest = &rest[c.len_utf8()..];
            continue;
        }
        let n = rest.find(|c: char| !in_word(c)).unwrap_or(rest.len());
        let word = &rest[..n];
        if word.bytes().any(|b| b.is_ascii_digit()) {
            let spaced = out.trim_end_matches(' ').len();
            if spaced < out.len() && out[..spaced].ends_with('#') {
                out.truncate(spaced);
            } else {
                out.push('#');
            }
        } else {
            out.push_str(word);
        }
        rest = &rest[n..];
    }
    out
}

// ------------------------------------------------------------- durations --

const NS_PER_S: u128 = 1_000_000_000;

/// The units a duration is written in, as humantime (`29s 999ms 990us
/// 600ns`, `1day 2h`) and Rust's `{:?}` (`1.5s`, `150ms`) write them.
const UNITS: &[(&str, u128)] = &[
    ("years", 31_557_600 * NS_PER_S),
    ("year", 31_557_600 * NS_PER_S),
    ("months", 2_630_016 * NS_PER_S),
    ("month", 2_630_016 * NS_PER_S),
    ("days", 86_400 * NS_PER_S),
    ("day", 86_400 * NS_PER_S),
    ("h", 3_600 * NS_PER_S),
    ("m", 60 * NS_PER_S),
    ("s", NS_PER_S),
    ("ms", 1_000_000),
    ("us", 1_000),
    ("\u{b5}s", 1_000),
    ("ns", 1),
];

/// The words as the screen shows them, when they differ from the log's:
/// durations rounded (`Retrying in 29s 999ms 990us 600ns.` shows as
/// `Retrying in 30 s.`), and the codes a holder has no use for taken out:
/// an alert's level and name before its words (`alert AL2 DATA_SOURCE: `),
/// the fields `level=AL4` and `code=…`, and backticks. Only the screen
/// shows them so; copies keep the words as written.
pub fn display(text: &str) -> Option<String> {
    let out = uncoded(&rounded(text));
    (out != text).then_some(out)
}

/// The words as a copy writes them (owner, 10 Nov 2026): as written, each
/// duration the screen rounds followed by the screen's figure in brackets,
/// `Retrying in 29s 999ms 990us 600ns (30 s).` A duration the screen shows
/// as written (`30s`, `30 s`) gets none. Report a problem's report keeps
/// the words as written.
pub fn copied(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::new();
    let (mut i, mut kept) = (0, 0);
    while i < b.len() {
        match duration_at(text, i) {
            Some((end, ns)) => {
                let words = duration_words(ns);
                out.push_str(&text[kept..end]);
                if words.replace(' ', "") != text[i..end].replace(' ', "") {
                    out.push_str(&format!(" ({words})"));
                }
                (i, kept) = (end, end);
            }
            None => i += 1,
        }
    }
    out.push_str(&text[kept..]);
    out
}

/// `text` with its durations rounded ([`duration_words`]).
fn rounded(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::new();
    let (mut i, mut kept) = (0, 0);
    while i < b.len() {
        match duration_at(text, i) {
            Some((end, ns)) => {
                out.push_str(&text[kept..i]);
                out.push_str(&duration_words(ns));
                (i, kept) = (end, end);
            }
            None => i += 1,
        }
    }
    out.push_str(&text[kept..]);
    out
}

/// `text` without the codes [`display`] takes out.
fn uncoded(text: &str) -> String {
    let t = alert_words(text).unwrap_or(text);
    let lines: Vec<String> =
        t.split('\n').map(|l| l.split(' ').filter(|w| !is_code(w)).collect::<Vec<_>>().join(" ")).collect();
    lines.join("\n").replace('`', "")
}

/// A field that holds a code, as tracing writes it: `level=AL4`,
/// `code=LOCATION`, `code="LOCATION"`.
fn is_code(word: &str) -> bool {
    let level = word.strip_prefix("level=AL").is_some_and(|d| d.len() == 1 && d.as_bytes()[0].is_ascii_digit());
    level || word.strip_prefix("code=").is_some_and(|v| !v.is_empty())
}

/// An alert's words without its level and name: `alert AL2 DATA_SOURCE:
/// the data source does not answer` is `the data source does not answer`.
fn alert_words(text: &str) -> Option<&str> {
    let rest = text.strip_prefix("alert AL")?;
    let rest = rest.strip_prefix(|c: char| c.is_ascii_digit())?.strip_prefix(' ')?;
    let (name, words) = rest.split_once(": ")?;
    let named = !name.is_empty() && name.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
    named.then_some(words)
}

/// A duration at byte `i` of `text`: where it ends, and how long it is in
/// nanoseconds. Its parts follow one space apart, each unit shorter than
/// the one before. A lone minute, hour or day count (`5m`, `2h`) reads
/// well as it is and stays.
fn duration_at(text: &str, i: usize) -> Option<(usize, u128)> {
    let b = text.as_bytes();
    if !b[i].is_ascii_digit() || (i > 0 && (wordy(b[i - 1]) || b[i - 1] == b'.')) {
        return None;
    }
    let (mut at, mut end, mut total, mut parts) = (i, i, 0u128, 0);
    let mut shortest = u128::MAX;
    while let Some((e, ns, unit, fraction)) = part_at(text, at) {
        // `1.5s` is a duration alone; a fraction ends one of many parts.
        if unit >= shortest || (fraction && parts > 0) {
            break;
        }
        (end, total, shortest, parts) = (e, total + ns, unit, parts + 1);
        if fraction || b.get(e) != Some(&b' ') || !b.get(e + 1).is_some_and(u8::is_ascii_digit) {
            break;
        }
        at = e + 1;
    }
    (parts > 1 || (parts == 1 && shortest <= NS_PER_S)).then_some((end, total))
}

/// One part of a duration at byte `at`: `29s`, `600ns`, `1.5s`. Where it
/// ends, how long, its unit, and whether it had a fraction.
fn part_at(text: &str, at: usize) -> Option<(usize, u128, u128, bool)> {
    let b = text.as_bytes();
    let n = b[at..].iter().take_while(|c| c.is_ascii_digit()).count();
    if n == 0 || n > 18 {
        return None;
    }
    let mut k = at + n;
    let mut frac = "";
    if b.get(k) == Some(&b'.') {
        let m = b[k + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        if m == 0 || m > 9 {
            return None;
        }
        frac = &text[k + 1..k + 1 + m];
        k += 1 + m;
    }
    let letters: usize =
        text[k..].chars().take_while(|&c| c.is_ascii_alphabetic() || c == '\u{b5}').map(char::len_utf8).sum();
    let unit = UNITS.iter().find(|(u, _)| *u == &text[k..k + letters])?.1;
    let end = k + letters;
    if b.get(end).is_some_and(|&c| wordy(c)) || (!frac.is_empty() && unit > NS_PER_S) {
        return None;
    }
    let mut ns = text[at..at + n].parse::<u128>().ok()? * unit;
    if !frac.is_empty() {
        ns += frac.parse::<u128>().ok()? * unit / 10u128.pow(frac.len() as u32);
    }
    Some((end, ns, unit, !frac.is_empty()))
}

/// A duration as the screen shows it, rounded to its two largest units:
/// `30 s`, `2 min 5 s`, `1 h 4 min`, `3 days 2 h`, `1.5 s`, `12 ms`. The app's
/// other screens write `30 s` and `3 min` the same way.
pub fn duration_words(ns: u128) -> String {
    const S: u128 = NS_PER_S;
    if ns == 0 {
        return "0 s".into();
    }
    if ns < 1_000 {
        return format!("{ns} ns");
    }
    let us = (ns + 500) / 1_000;
    if us < 1_000 {
        return format!("{us} \u{b5}s");
    }
    let ms = (ns + 500_000) / 1_000_000;
    if ms < 1_000 {
        return format!("{ms} ms");
    }
    // Under 10 s, tenths: `1.5 s`; `2 s` when they are none.
    let tenths = (ns + S / 20) / (S / 10);
    if tenths < 100 {
        return match tenths % 10 {
            0 => format!("{} s", tenths / 10),
            t => format!("{}.{t} s", tenths / 10),
        };
    }
    let s = (ns + S / 2) / S;
    if s < 60 {
        return format!("{s} s");
    }
    if s < 3_600 {
        return match (s / 60, s % 60) {
            (m, 0) => format!("{m} min"),
            (m, r) => format!("{m} min {r} s"),
        };
    }
    let m = (s + 30) / 60;
    if m < 24 * 60 {
        return match (m / 60, m % 60) {
            (h, 0) => format!("{h} h"),
            (h, r) => format!("{h} h {r} min"),
        };
    }
    let h = (m + 30) / 60;
    let days = |d: u128| if d == 1 { "1 day".to_string() } else { format!("{d} days") };
    match h % 24 {
        0 => days(h / 24),
        r => format!("{} {r} h", days(h / 24)),
    }
}

// ----------------------------------------------------------------- scrub --

/// The text with what could tell who or where someone is taken out:
/// account addresses (`0x` and exactly 40 hex digits) become `0x<account>`;
/// IPv4 and IPv6 addresses, bare, in brackets or in a multiaddr, become
/// `<ip>`, and a port after one stays; v3 onion addresses become
/// `<onion>.onion` (`/onion3/<onion>:4001` in a multiaddr); libp2p peer
/// IDs become `<peer>`; the user name in a home folder (`C:\Users\<user>`,
/// `/Users/<user>`, `/home/<user>`) and a login token (`token=<token>`) go
/// too. Report a problem's report, Copy this range and a copied selection
/// of rows all take them out here. Loopback and unspecified
/// addresses (127.0.0.1, 0.0.0.0, ::1, ::) tell nothing and stay. Hashes,
/// times, versions and durations stay as they are.
pub fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let (mut i, mut kept) = (0, 0);
    while i < text.len() {
        match scrub_at(text, i) {
            Some((end, with)) => {
                out.push_str(&text[kept..i]);
                out.push_str(&with);
                i = end;
                kept = end;
            }
            None => i += 1,
        }
    }
    out.push_str(&text[kept..]);
    out
}

type Found = Option<(usize, Cow<'static, str>)>;

fn wordy(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// What to replace from byte `i` on, and up to where.
fn scrub_at(s: &str, i: usize) -> Found {
    let b = s.as_bytes();
    let c = b[i];
    // Only ASCII starts a match, so `i` is a character boundary.
    if !c.is_ascii() {
        return None;
    }
    let prev = if i == 0 { b' ' } else { b[i - 1] };
    if wordy(prev) || prev == b'.' {
        return None;
    }
    if c == b'\\' || c == b'/' {
        return home_at(s, i);
    }
    onion_at(s, i)
        .or_else(|| peer_at(b, i))
        .or_else(|| account_at(b, i))
        .or_else(|| token_at(s, i))
        .or_else(|| if prev == b':' { None } else { v6_at(s, i) })
        .or_else(|| v4_at(s, i))
}

fn is_base32(c: u8) -> bool {
    c.is_ascii_alphabetic() || (b'2'..=b'7').contains(&c)
}

/// 56 base32 characters before `.onion`, or after `/onion3/`.
fn onion_at(s: &str, i: usize) -> Found {
    let b = s.as_bytes();
    if b[i..].iter().take_while(|&&c| is_base32(c)).count() != 56 {
        return None;
    }
    let end = i + 56;
    let rest = &b[end..];
    let dot_onion =
        rest.len() >= 6 && rest[..6].eq_ignore_ascii_case(b".onion") && !rest.get(6).is_some_and(|&c| wordy(c));
    let onion3 = s[..i].ends_with("/onion3/") && !rest.first().is_some_and(|&c| wordy(c));
    (dot_onion || onion3).then_some((end, Cow::Borrowed("<onion>")))
}

/// A libp2p peer ID: `12D3KooW…` (Ed25519) or `Qm…` (older), 44 base58
/// letters and digits or more.
fn peer_at(b: &[u8], i: usize) -> Found {
    let rest = &b[i..];
    if !(rest.starts_with(b"12D3KooW") || rest.starts_with(b"Qm")) {
        return None;
    }
    let n = rest.iter().take_while(|&&c| c.is_ascii_alphanumeric() && !matches!(c, b'0' | b'O' | b'I' | b'l')).count();
    (n >= 44).then_some((i + n, Cow::Borrowed("<peer>")))
}

/// `0x` and exactly 40 hex digits: an account (a 64-digit hash is not one).
fn account_at(b: &[u8], i: usize) -> Found {
    if b[i] != b'0' || !matches!(b.get(i + 1), Some(b'x' | b'X')) {
        return None;
    }
    let n = b[i + 2..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
    let end = i + 2 + n;
    (n == 40 && !b.get(end).is_some_and(|&c| wordy(c))).then_some((end, Cow::Borrowed("0x<account>")))
}

/// `token=` and 16 or more letters or digits: the page's login.
fn token_at(s: &str, i: usize) -> Found {
    let rest = s[i..].strip_prefix("token=")?;
    let n = rest.bytes().take_while(|&c| wordy(c) || c == b'-').count();
    (n >= 16).then_some((i + 6 + n, Cow::Borrowed("token=<token>")))
}

/// An IPv6 address: the longest run of hex digits, colons and dots that
/// std parses, less a full stop or colon after it, with its zone.
fn v6_at(s: &str, i: usize) -> Found {
    let b = s.as_bytes();
    let n = b[i..].iter().take_while(|&&c| c.is_ascii_hexdigit() || c == b':' || c == b'.').count();
    let mut end = i + n;
    // `11:56:35.634570Z`, `2001:db8::1g`: part of a word.
    if n == 0 || b.get(end).is_some_and(|&c| wordy(c)) {
        return None;
    }
    while end > i {
        let cand = &s[i..end];
        // Two colons at least, and a digit: `node::core` is no address.
        if cand.bytes().filter(|&c| c == b':').count() >= 2 && cand.bytes().any(|c| c.is_ascii_digit()) {
            if let Ok(a) = cand.parse::<std::net::Ipv6Addr>() {
                if a.is_loopback() || a.is_unspecified() {
                    return None;
                }
                let zone = if b.get(end) == Some(&b'%') {
                    b[end + 1..].iter().take_while(|&&c| wordy(c) || c == b'-').count()
                } else {
                    0
                };
                return Some((if zone > 0 { end + 1 + zone } else { end }, Cow::Borrowed("<ip>")));
            }
        }
        if matches!(b[end - 1], b'.' | b':') {
            end -= 1;
        } else {
            return None;
        }
    }
    None
}

/// A dotted IPv4 address: four numbers up to 255, not part of a longer run
/// (`1.2.3.4.5`) or a word.
fn v4_at(s: &str, i: usize) -> Found {
    let b = s.as_bytes();
    if !b[i].is_ascii_digit() {
        return None;
    }
    let full = i + b[i..].iter().take_while(|&&c| c.is_ascii_digit() || c == b'.').count();
    if b.get(full).is_some_and(|&c| wordy(c)) {
        return None;
    }
    let mut end = full;
    while b[end - 1] == b'.' {
        end -= 1;
    }
    let parts: Vec<&str> = s[i..end].split('.').collect();
    let octet = |p: &&str| (1..=3).contains(&p.len()) && p.parse::<u16>().is_ok_and(|v| v <= 255);
    if parts.len() != 4 || !parts.iter().all(octet) {
        return None;
    }
    let quiet = parts[0].parse::<u16>() == Ok(127) || parts.iter().all(|p| p.bytes().all(|c| c == b'0'));
    (!quiet).then_some((end, Cow::Borrowed("<ip>")))
}

/// The user name in `\Users\<name>`, `/Users/<name>`, `/home/<name>` (or
/// with doubled backslashes, as Rust's `{:?}` writes a path).
fn home_at(s: &str, i: usize) -> Found {
    let b = s.as_bytes();
    let sep = b[i];
    let seps = b[i..].iter().take(2).take_while(|&&c| c == sep).count();
    let mut k = i + seps;
    let rest = &b[k..];
    if rest.len() >= 5 && rest[..5].eq_ignore_ascii_case(b"users") {
        k += 5;
    } else if sep == b'/' && rest.starts_with(b"home") {
        k += 4;
    } else {
        return None;
    }
    if b[k..].iter().take(seps + 1).take_while(|&&c| c == sep).count() != seps {
        return None;
    }
    k += seps;
    // A name with spaces ("Jane Doe") when the folder's separator follows
    // it; else the name ends at a space.
    let hard =
        |c: char| c.is_control() || matches!(c, '"' | '\'' | ':' | ';' | ',' | ')' | '<' | '>' | '|' | '\\' | '/');
    let to_sep = s[k..].find(hard).filter(|&e| e <= 64 && b.get(k + e) == Some(&sep)).map(|e| k + e);
    let end = to_sep.unwrap_or_else(|| s[k..].find(|c: char| hard(c) || c.is_whitespace()).map_or(s.len(), |e| k + e));
    (end > k && !s[k..end].starts_with(' ')).then(|| (end, Cow::Owned(format!("{}<user>", &s[i..k]))))
}

// ------------------------------------------------------------------ data --

#[derive(serde::Serialize)]
struct DataOut<'a> {
    /// A string: a JavaScript number would round a large one.
    version: String,
    summary: &'a str,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<&'a str>,
    /// More lines were read than the screen holds.
    more: bool,
    /// The lines read reach back to the log's first.
    whole: bool,
    /// The time of the oldest line read, for "The log starts at …".
    #[serde(skip_serializing_if = "Option::is_none")]
    first: Option<u64>,
    lines: Vec<LineOut<'a>>,
}

#[derive(serde::Serialize)]
struct LineOut<'a> {
    /// The line's key, the same on the next read: the script appends what
    /// comes after the last key it has.
    k: String,
    ms: Option<u64>,
    l: &'static str,
    p: &'static str,
    i: bool,
    g: &'a str,
    t: &'a str,
    /// The words as the screen shows them ([`display`]), when they differ.
    #[serde(skip_serializing_if = "Option::is_none")]
    d: Option<String>,
    /// The words with the addresses taken out ([`scrub`]), when they
    /// differ: what a selection of rows copies, and whether the line holds
    /// an address.
    #[serde(skip_serializing_if = "Option::is_none")]
    c: Option<String>,
    /// The words as a copy writes them, durations with their rounded
    /// figure ([`copied`]) and addresses taken out, when durations make
    /// them differ from `c`: what a selection of rows copies then.
    #[serde(skip_serializing_if = "Option::is_none")]
    y: Option<String>,
    /// The line's [`fold_key`]: the script folds lines as [`fold`] does.
    f: u64,
    /// The line starts a run of the validator service ([`run_starts`]).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    s: bool,
}

/// A line's key: a hash of its time, level, target and first line of
/// words. [`keys`] adds a count to the second and later of equal lines.
pub fn line_key(l: &Line) -> String {
    format!("{:016x}", line_hash(l))
}

fn line_hash(l: &Line) -> u64 {
    let first = l.text.split('\n').next().unwrap_or("");
    let mut h = fnv(FNV, &l.unix_ms.unwrap_or(u64::MAX).to_le_bytes());
    for part in [l.level.tag(), &l.target, "\n", first] {
        h = fnv(h, part.as_bytes());
    }
    h
}

/// Keys for the lines: each line's [`line_key`], and a count when one
/// repeats.
fn keys(lines: &[&Line]) -> Vec<String> {
    let mut seen: HashMap<u64, u32> = HashMap::new();
    lines
        .iter()
        .map(|l| {
            let h = line_hash(l);
            let n = seen.entry(h).or_insert(0);
            *n += 1;
            if *n == 1 {
                format!("{h:016x}")
            } else {
                format!("{h:016x}-{n}")
            }
        })
        .collect()
}

fn lines_out<'a>(lines: &[&'a Line]) -> Vec<LineOut<'a>> {
    lines
        .iter()
        .zip(keys(lines))
        .zip(run_starts(lines.iter().copied()))
        .map(|((l, k), s)| LineOut {
            k,
            ms: l.unix_ms,
            l: l.level.word(),
            p: l.part.word(),
            i: l.important,
            g: &l.target,
            t: &l.text,
            d: display(&l.text),
            c: Some(scrub(&l.text)).filter(|c| *c != l.text),
            y: Some(copied(&l.text)).filter(|y| *y != l.text).map(|y| scrub(&y)),
            f: fold_key(l),
            s,
        })
        .collect()
}

fn first_ms<'a>(lines: impl IntoIterator<Item = &'a Line>) -> Option<u64> {
    lines.into_iter().find_map(|l| l.unix_ms)
}

/// What `GET /log/data` answers: the last [`MAX_LINES`] lines read, the
/// summary (from `run/progress.json`, shown when not empty), the version
/// (sent back as `v`), whether the lines reach back to the log's start,
/// and the state: `ok`, `missing`, `forbidden` or `other` (with `why`).
pub fn data_json(held: &Held, summary: &str, version: u64, unreadable: Option<&Unreadable>) -> String {
    let (state, why) = match unreadable {
        None => ("ok", None),
        Some(Unreadable::Missing) => ("missing", None),
        Some(Unreadable::Forbidden(_)) => ("forbidden", None),
        Some(Unreadable::Other(why)) => ("other", Some(why.as_str())),
    };
    let all = if unreadable.is_some() { &[][..] } else { &held.lines[..] };
    let shown: Vec<&Line> = all[all.len().saturating_sub(MAX_LINES)..].iter().collect();
    let more = shown.len() < all.len();
    let out = DataOut {
        version: version.to_string(),
        summary,
        state,
        why,
        more,
        whole: held.whole && !more && unreadable.is_none(),
        first: first_ms(shown.iter().copied()),
        lines: lines_out(&shown),
    };
    serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string())
}

/// What `GET /log/data?from=<when>` answers: the lines in `range`, read as
/// far back as it needs ([`read_range`]); whether what was read reaches
/// back to the log's start; and the time of the oldest line read.
pub fn range_json(held: &Held, range: &Range, summary: &str, version: u64) -> String {
    let shown = in_range(&held.lines, range);
    let out = DataOut {
        version: version.to_string(),
        summary,
        state: "ok",
        why: None,
        more: false,
        whole: held.whole,
        first: first_ms(&held.lines),
        lines: lines_out(&shown),
    };
    serde_json::to_string(&out).unwrap_or_else(|_| "{}".to_string())
}

/// What `GET /log/data?v=<version>` answers while the files are unchanged:
/// `{"same":true}`, and the summary, which changes on its own.
pub fn same_json(summary: &str) -> String {
    serde_json::json!({ "same": true, "summary": summary }).to_string()
}

/// The `v` the screen sent: the version it has.
pub fn asked_version(query: &str) -> Option<u64> {
    query.trim_start_matches('?').split('&').find_map(|p| p.strip_prefix("v=")).and_then(|v| v.parse().ok())
}

/// One line as a copy writes it, its words as written, each duration's
/// rounded figure beside it ([`copied`]):
/// `2026-11-01T11:56:35.634Z WARN  node::core: words`. The screen's script
/// writes a selection's rows the same way, from the words [`scrub`]bed.
fn entry(l: &Line) -> String {
    let time = l.unix_ms.map_or_else(|| "-".to_string(), utc_ms);
    let target = if l.target.is_empty() { "-" } else { &l.target };
    format!("{time} {:<5} {target}: {}", l.level.tag(), copied(&l.text))
}

/// What the filter keeps, in words: `warnings and errors from Tor with "guard"`.
fn filter_words(f: &Filter) -> String {
    let mut what = String::from(match f.show {
        Show::Important => "important lines",
        Show::Warnings => "warnings and errors",
        Show::Everything => "every line",
    });
    if let Some(p) = f.part {
        what.push_str(" from ");
        what.push_str(p.label());
    }
    let q = f.query.trim();
    if !q.is_empty() {
        what.push_str(&format!(" with \"{q}\""));
    }
    what
}

/// `2026-11-01 11:56:35`, in UTC.
fn utc_words(ms: u64) -> String {
    utc_ms(ms)[..19].replace('T', " ")
}

const LEFT_OUT: &str = "IP, onion and account addresses, peer IDs and user names are left out.\n";

/// What `GET /log/copy?<filter>&from=…&to=…&open=…` answers, for Copy this
/// range: the lines in the range that the filter keeps, as plain text with
/// each line's time in UTC, after the lines that say what they are, in the
/// screen's rows ([`fold`]). A row of repeats is its first line and
/// ` (repeated 40 times until 14:58:10 UTC)`; a row the screen has open
/// (`open`, [`parse_open`]) is each of its lines. All of it [`scrub`]bed,
/// as Report a problem's report is.
pub fn copy(held: &Held, f: &Filter, range: &Range, open: &HashSet<String>) -> String {
    let shown = filter(in_range(&held.lines, range), f);
    let rows = fold(&shown);
    let mut when = String::new();
    match range.from {
        Some(Since::Restart) => when.push_str(" since the last restart"),
        Some(Since::Ms(ms)) => when.push_str(&format!(" from {}", utc_words(ms))),
        None => {}
    }
    if let Some(ms) = range.to_ms {
        when.push_str(&format!(" to {}", utc_words(ms)));
    }
    let n = shown.len();
    let mut out = format!(
        "The validator service's log, {}{when}: {n} {}",
        filter_words(f),
        if n == 1 { "line" } else { "lines" }
    );
    out.push_str(", times in UTC.\n");
    out.push_str(LEFT_OUT);
    // The range starts before the oldest line read: say where the lines start.
    if let Some(first) = first_ms(&held.lines) {
        let before = match range.from {
            Some(Since::Ms(ms)) => ms < first,
            Some(Since::Restart) => last_start(&held.lines).is_none(),
            None => false,
        };
        if before && held.whole {
            out.push_str(&format!("The log starts at {} UTC.\n", utc_words(first)));
        } else if before {
            out.push_str(&format!("The app read the log's last 50,000 lines, back to {} UTC.\n", utc_words(first)));
        }
    }
    out.push('\n');
    for r in rows {
        if r.count > 1 && open.contains(&line_key(r.line)) {
            for l in &r.lines {
                out.push_str(&entry(l));
                out.push('\n');
            }
        } else {
            out.push_str(&entry(r.line));
            out.push_str(&r.repeated());
            out.push('\n');
        }
    }
    scrub(&out)
}

/// `s`, the line at the top of the Log screen, as a sentence: with its
/// full stop, which the tray's line has none of (judges, 10 Nov).
pub fn sentence(s: &str) -> String {
    let s = s.trim_end();
    if s.is_empty() || s.ends_with(['.', '!', '?']) {
        s.to_string()
    } else {
        format!("{s}.")
    }
}

/// The app's answer on the Log screen's addresses, as `(type, body)`:
/// `/log/data` (`{"same":true}` while `v` is the files' version; with
/// `from`, the lines of a range read further back) and `/log/copy`, with
/// the screen's filter and range in the query. `None` for any other path.
/// `summary` is the line from `run/progress.json`.
pub fn answer(path: &str, query: &str, logs_dir: &Path, summary: &str) -> Option<(&'static str, String)> {
    let range = parse_range(query);
    match path {
        "/log/data" if range.from.is_some() => {
            let v = version(logs_dir);
            let body = match read_range(logs_dir, &range) {
                Ok(held) => range_json(&held, &range, summary, v),
                Err(e) => data_json(&Held::default(), summary, v, Some(&e)),
            };
            Some((JSON, body))
        }
        "/log/data" => {
            let v = version(logs_dir);
            if asked_version(query) == Some(v) {
                return Some((JSON, same_json(summary)));
            }
            let body = match read(logs_dir, TAIL_BYTES, SERVICE_TAIL_BYTES) {
                Ok(held) => data_json(&held, summary, v, None),
                Err(e) => data_json(&Held::default(), summary, v, Some(&e)),
            };
            Some((JSON, body))
        }
        "/log/copy" => {
            let held = read_range(logs_dir, &range).unwrap_or_default();
            Some((TEXT, copy(&held, &parse_query(query), &range, &parse_open(query))))
        }
        _ => None,
    }
}

const JSON: &str = "application/json";
const TEXT: &str = "text/plain; charset=utf-8";

/// The words the Log screen's buttons post: open the log folder, and go
/// back to the page.
pub fn is_word(w: &str) -> bool {
    matches!(w, "open-logs" | "back")
}

/// The screen's monospace font (the page's "Validator Mono", Source Code
/// Pro; node-ui's `assets/fonts`), at `/fonts/SourceCodePro-Regular.woff2`.
pub fn asset(path: &str) -> Option<(&'static str, &'static [u8])> {
    match path {
        "/fonts/SourceCodePro-Regular.woff2" => {
            Some(("font/woff2", include_bytes!("../../node-ui/assets/fonts/SourceCodePro-Regular.woff2")))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------- screen --

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The headline.
pub const HEADLINE: &str = "The validator service's log.";

/// The screen's three levels, as `data-level` and label: [`Show::word`].
pub const LEVELS: [(Show, &str); 3] =
    [(Show::Important, "Important"), (Show::Warnings, "Warnings"), (Show::Everything, "Everything")];

/// How many days Choose times offers: today and the 13 before. A start
/// before the log's first line reads as far back as the log goes.
pub const CHOOSE_DAYS: u32 = 14;

/// The screen's ranges, as `data-when` and label, the first the default.
/// The script works out each one's start and end in the holder's time.
pub const WHENS: [(&str, &str); 5] = [
    ("latest", "Last 5,000 lines"),
    ("hour", "Last hour"),
    ("restart", "Since the last restart"),
    ("today", "Today"),
    ("times", "Choose times"),
];

/// A segmented control: one button per `(value, label)`, the first pressed.
/// Its class names it: `seg-level`, `seg-part`, `seg-when`.
fn seg(attr: &str, label: &str, items: &[(&str, &str)]) -> String {
    let name = attr.trim_start_matches("data-");
    let mut out = format!(r#"<div class="seg seg-{name}" role="group" aria-label="{label}">"#);
    for (n, (value, text)) in items.iter().enumerate() {
        out.push_str(&format!(r#"<button type="button" {attr}="{value}" aria-pressed="{}">{text}</button>"#, n == 0));
    }
    out.push_str("</div>");
    out
}

/// The same choice as a list, for narrow windows: `log-pick-<name>`.
fn pick(name: &str, id: &str, label: &str, items: &[(&str, &str)]) -> String {
    let options: String = items.iter().map(|(v, text)| format!(r#"<option value="{v}">{text}</option>"#)).collect();
    format!(r#"<select class="log-pick log-pick-{name}" id="{id}" aria-label="{label}">{options}</select>"#)
}

/// A start or an end of Choose times: a day, from a list the script fills
/// with the last [`CHOOSE_DAYS`] as the app writes a day ("Tue 10 Nov"), and a
/// time on the 24-hour clock.
fn moment(id: &str, label: &str) -> String {
    format!(
        r#"<span class="log-at" role="group" aria-label="{label}"><span aria-hidden="true">{label}</span><select id="log-{id}-day" aria-label="{label}, day"></select><input id="log-{id}-time" type="text" inputmode="numeric" maxlength="5" placeholder="00:00" aria-label="{label}, time, 24-hour" autocomplete="off" spellcheck="false"></span>"#
    )
}

/// The Log screen's content, inside `<main>`: the headline, the summary,
/// its two buttons, the filters, the range, what the lines are and their
/// copies, the lines, and what it says when there are none. `logs_dir` is
/// the folder it names. Report a problem is in the bar's ≡ and the footer.
pub fn body(logs_dir: &str) -> String {
    let dir = esc(logs_dir);
    let levels = seg("data-level", "Which lines", &LEVELS.map(|(s, label)| (s.word(), label)));
    let mut parts = vec![("", "All")];
    parts.extend(Part::ALL.map(|p| (p.word(), p.label())));
    let (part_seg, part_pick) =
        (seg("data-part", "Which part", &parts), pick("part", "log-part", "Which part", &parts));
    let (whens, when_pick) = (seg("data-when", "Which time", &WHENS), pick("when", "log-pick", "Which time", &WHENS));
    let (from, to) = (moment("from", "From"), moment("to", "To"));
    format!(
        r#"<div class="logview">
<div class="log-top"><div class="log-title"><h1>{HEADLINE}</h1><p class="log-summary" id="log-summary" hidden></p></div>
<div class="log-actions"><button type="button" class="btn btn-ghost" data-say="open-logs">Open the log folder</button><button type="button" class="btn btn-ghost" data-say="back">Back</button></div></div>
<div class="log-bar" id="log-bar">{levels}
{part_seg}{part_pick}
<label class="log-find"><input id="log-search" type="search" placeholder="Search" aria-label="Search the log" autocomplete="off" spellcheck="false"></label>
<span class="log-break" aria-hidden="true"></span>{whens}{when_pick}
<span class="log-times" id="log-times" hidden>{from}{to}</span></div>
<div class="log-head" id="log-head"><p class="log-said"><span id="log-count"></span> <span>Times are your computer's; copies use UTC.</span> <span class="log-starts" id="log-starts" role="status" hidden></span></p>
<button type="button" class="btn btn-ghost log-copy" id="log-copy-range" title="The lines shown, each with its time in UTC. A repeated line is copied once, and every line of a row you opened.">Copy this range</button></div>
<div class="log-box"><div class="log-list" id="log-list" role="log" aria-label="The log" tabindex="0"></div>
<div class="log-note" id="log-note" hidden>
<p data-note="missing" hidden>There is no log file yet. The validator service writes it in <code>{dir}</code> when it runs.</p>
<p data-note="forbidden" hidden>This user on this computer can't read the log folder, <code>{dir}</code>. The installer lets the Windows user it was installed for read it, and Add this Windows user on the app's first screen adds another.</p>
<p data-note="other" hidden>The app could not read the log: <span data-why></span></p>
<p data-note="empty" hidden>The log is empty so far.</p>
<p data-note="calm" hidden>Nothing in these lines needs you. Warnings shows every warning, and Everything shows every line.</p>
<p data-note="out" hidden>The log has no lines in this range.</p>
<p data-note="order" hidden>The end is before the start.</p>
<p data-note="none" hidden>No line matches.</p>
</div></div></div>"#
    )
}

/// The whole Log screen: the screens' bar and footer
/// ([`crate::pages::header`], with the release and whether the page
/// answers from `ctx`), [`body`], the screens' CSS and this one's, and
/// [`JS`].
pub fn page(logs_dir: &str, ctx: &crate::pages::Ctx) -> String {
    let here = crate::pages::Screen::Log;
    format!(
        "{}<body>{}<main>{}</main>{}<script>{JS}</script></body></html>",
        crate::pages::head(ctx, CSS),
        crate::pages::header(&here, ctx),
        body(logs_dir),
        crate::pages::footer(&here)
    )
}

/// The Log screen's style, after the screens' own (`pages`): their tokens,
/// an amber for warnings that passes 4.5:1 in both themes, and a panel for
/// the lines.
pub const CSS: &str = r##"
@font-face { font-family: "Validator Mono"; src: url("/fonts/SourceCodePro-Regular.woff2") format("woff2"); font-weight: 400; font-display: swap; }
.log-screen body { height: 100vh; min-height: 0; overflow: hidden; }
/* the page's column (node-ui app.css .wrap, 1,200 px and a 48 px gutter, 20 px on a phone), so
   nothing moves from the bar's left edge between the page and this screen (judges, 10 Nov) */
.log-screen main { position: relative; display: flex; flex-direction: column; min-height: 0; max-width: 1200px; padding: 20px 48px 24px; }
.log-screen main > * { max-width: none; }
.logview { --warn: #f5b544; --warn-tint: rgba(245, 181, 68, 0.08); --fails-tint: rgba(249, 112, 102, 0.08); --panel: #141417;
  --mono: "Validator Mono", ui-monospace, "Cascadia Mono", "SF Mono", Menlo, Consolas, monospace;
  display: flex; flex: 1; flex-direction: column; min-height: 0; }
@media (prefers-color-scheme: light) { .logview { --warn: #8a5300; --warn-tint: rgba(138, 83, 0, 0.07); --fails-tint: rgba(200, 56, 46, 0.05);
  --panel: #fff; } }
.log-top { display: flex; flex-wrap: wrap; align-items: flex-start; justify-content: space-between; gap: 12px 24px; margin: 0 0 18px; }
.log-title { min-width: 0; flex: 1 1 320px; }
.log-top h1 { margin: 0; font-size: 28px; line-height: 36px; }
.log-summary { margin: 4px 0 0; color: var(--ink-2); font-size: 15px; line-height: 24px; overflow-wrap: anywhere; }
.log-actions { display: flex; flex-wrap: wrap; gap: 8px; }
.log-actions .btn { height: 40px; padding: 0 18px; font-size: 14px; }
.log-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 10px 12px; margin: 0 0 12px; }
.log-bar[hidden] { display: none; }
.seg { display: inline-flex; flex-wrap: wrap; gap: 2px; padding: 3px; border: 1px solid var(--line-2); border-radius: 999px; }
.seg button { height: 30px; padding: 0 13px; border: 0; border-radius: 999px; background: none; color: var(--ink-3); font: inherit; font-size: 13px;
  font-weight: 600; line-height: 30px; cursor: pointer; transition: background 160ms var(--ease), color 160ms var(--ease); }
.seg button:hover { color: var(--ink-1); }
.seg button[aria-pressed="true"] { background: var(--cta); color: var(--cta-ink); }
.log-find { position: relative; display: flex; flex: 1 1 160px; max-width: 280px; }
.log-find::before { content: ""; position: absolute; left: 14px; top: 50%; width: 14px; height: 14px; margin-top: -7px; background: var(--ink-3);
  -webkit-mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Ccircle cx='6.75' cy='6.75' r='4.75' fill='none' stroke='%23000' stroke-width='1.75'/%3E%3Cpath d='M10.5 10.5l4 4' stroke='%23000' stroke-width='1.75' stroke-linecap='round'/%3E%3C/svg%3E") center / contain no-repeat;
  mask: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Ccircle cx='6.75' cy='6.75' r='4.75' fill='none' stroke='%23000' stroke-width='1.75'/%3E%3Cpath d='M10.5 10.5l4 4' stroke='%23000' stroke-width='1.75' stroke-linecap='round'/%3E%3C/svg%3E") center / contain no-repeat; }
.log-find input, .log-times input, .log-times select, .log-pick { height: 38px; border: 1px solid var(--line-2); border-radius: 999px; background: transparent;
  color: var(--ink-1); font: inherit; font-size: 14px; }
.log-find input { width: 100%; padding: 0 14px 0 36px; }
.log-find input::placeholder { color: var(--ink-3); }
.log-find input:focus, .log-times input:focus, .log-times select:focus, .log-pick:focus { outline: none; border-color: var(--ink-3); }
.seg button:focus-visible, .log-find input:focus-visible, .log-times input:focus-visible, .log-times select:focus-visible, .log-pick:focus-visible, .log-list:focus-visible,
  .log-n:focus-visible { outline: 2px solid var(--you); outline-offset: 2px; }
/* The filters, then on a line of its own the range: which time, and
   Choose times' start and end. Below 640 px lists take the part's and the
   range's buttons' place, and the search sits beside the range. */
.log-break { flex-basis: 100%; height: 0; }
.log-pick { display: none; padding: 0 14px; font-size: 13px; font-weight: 600; }
.log-times { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; color: var(--ink-3); font-size: 13px; font-weight: 600; }
.log-times[hidden], .log-starts[hidden] { display: none; }
.log-at { display: inline-flex; align-items: center; gap: 6px; }
.log-at > span { min-width: 34px; }
.log-times input, .log-times select { padding: 0 12px; font-size: 13px; font-variant-numeric: tabular-nums; }
.log-times input[type="text"] { width: 72px; text-align: center; }
.log-times input[aria-invalid="true"] { border-color: var(--fails); }
/* What the lines are, their times, how far back the log goes, and the
   copies, just above the lines. */
.log-head { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 6px 16px; margin: 0 0 10px; }
.log-head[hidden] { display: none; }
.log-said { flex: 1 1 320px; margin: 0; color: var(--ink-3); font-size: 13px; line-height: 20px; font-variant-numeric: tabular-nums; }
.log-said #log-count, .log-starts { color: var(--ink-2); }
.log-head .log-copy { height: 38px; padding: 0 18px; font-size: 14px; }
/* As tall as its rows, up to the window's height; then its lines scroll. A
   note in place of lines gets room to read. */
.log-box { position: relative; display: flex; flex: 0 1 auto; min-height: 0; border: 1px solid var(--line-2); border-radius: 12px;
  background: var(--panel); overflow: hidden; }
.log-box:has(> .log-note:not([hidden])) { min-height: 180px; }
.log-list { position: relative; flex: 1; min-width: 0; overflow-y: auto; padding: 0 0 8px; color: var(--ink-2); font-family: var(--mono);
  font-size: 12.5px; line-height: 20px; font-variant-ligatures: none; }
.log-list:focus-visible { outline-offset: -2px; border-radius: 12px; }
.log-row { display: grid; grid-template-columns: 64px 70px minmax(0, 1fr) auto; gap: 0 14px; padding: 2px 18px 2px 15px; border-left: 3px solid transparent; }
.log-row:first-child { margin-top: 8px; }
.log-t { color: var(--ink-3); font-variant-numeric: tabular-nums; }
.log-p { color: var(--ink-3); font-family: "Montserrat", system-ui, sans-serif; font-size: 12px; font-weight: 600; white-space: nowrap; overflow: hidden;
  text-overflow: ellipsis; }
.log-w { min-width: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
.log-lv { font-family: "Montserrat", system-ui, sans-serif; font-size: 12px; font-weight: 700; }
.log-row.is-warn { border-left-color: var(--warn); background: var(--warn-tint); }
.log-row.is-warn .log-lv { color: var(--warn); }
.log-row.is-error { border-left-color: var(--fails); background: var(--fails-tint); }
.log-row.is-error .log-lv { color: var(--fails); }
.log-row.is-error .log-w, .log-row.is-warn .log-w { color: var(--ink-1); }
.log-row.is-quiet .log-w { color: var(--ink-3); }
/* A folded row: the first line, then how many and when, as a button that
   shows the other lines under it. */
.log-row.is-folded { cursor: pointer; }
.log-n { display: inline-flex; align-items: center; gap: 8px; align-self: start; height: 20px; padding: 0 8px 0 9px; border: 1px solid var(--line-2);
  border-radius: 999px; background: var(--raised); color: var(--ink-1); font: 600 12px/18px "Montserrat", system-ui, sans-serif; white-space: nowrap;
  cursor: pointer; font-variant-numeric: tabular-nums; }
.log-n::after { content: ""; width: 5px; height: 5px; margin: -3px 1px 0 0; border: solid var(--ink-3); border-width: 0 1.5px 1.5px 0; transform: rotate(45deg); }
.log-row.is-open .log-n::after { margin-top: 3px; transform: rotate(-135deg); }
.log-n:hover { border-color: var(--ink-3); }
.log-span { color: var(--ink-3); font-weight: 500; }
.log-more { margin: 0 0 4px 15px; border-left: 1px dashed var(--line-2); }
.log-more .log-row { padding-left: 14px; border-left: 0; background: none; }
.log-more .log-row .log-w { color: var(--ink-2); }
/* The day stays at the top while its lines scroll; they fade out under it. */
.log-day { position: sticky; top: 0; z-index: 1; display: flex; align-items: center; gap: 12px; padding: 10px 18px 10px;
  background: linear-gradient(var(--panel) 72%, transparent); color: var(--ink-1); font-family: "Montserrat", system-ui, sans-serif; font-size: 12px;
  font-weight: 600; line-height: 16px; }
.log-day::after { content: ""; flex: 1; border-top: 1px solid var(--line-2); }
.log-note { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 32px;
  text-align: center; }
.log-note[hidden] { display: none; }
.log-note p { max-width: 520px; margin: 0; color: var(--ink-2); font-size: 16px; line-height: 26px; }
.log-note code { display: inline-block; max-width: 100%; color: var(--ink-1); font-family: var(--mono); font-size: 14px; overflow-wrap: anywhere; }
@media (max-width: 900px) {
  .log-screen main { padding: 16px 48px 16px; }
  .log-top { margin-bottom: 14px; }
  .log-top h1 { font-size: 24px; line-height: 32px; }
  .log-actions .btn { height: 36px; padding: 0 14px; font-size: 13px; white-space: nowrap; }
  .log-bar { gap: 8px; }
  .log-row { grid-template-columns: 60px 62px minmax(0, 1fr) auto; gap: 0 10px; padding: 2px 14px 2px 11px; }
  .log-day { padding: 10px 14px 10px; }
}
@media (max-width: 760px) {
  .log-screen main { padding: 12px 20px 12px; }
}
@media (max-width: 640px) {
  /* The part's column goes: its name is in the filter. */
  .log-top { gap: 10px; margin-bottom: 12px; }
  .log-bar { margin-bottom: 10px; }
  .log-break, .seg-part, .seg-when { display: none; }
  .log-pick { display: inline-block; }
  .seg-level { order: 1; }
  .log-pick-part { order: 2; }
  .log-find { order: 3; flex: 1 1 140px; max-width: none; }
  .log-pick-when { order: 4; }
  .log-times { order: 5; flex-basis: 100%; }
  /* A control that wraps to two lines keeps round corners, not a pill. */
  .seg { border-radius: 19px; }
  .log-row { grid-template-columns: 58px minmax(0, 1fr); gap: 0 10px; padding: 2px 12px 2px 9px; }
  .log-p { display: none; }
  .log-n { grid-column: 2; justify-self: start; margin: 2px 0 4px; }
  .log-more { margin-left: 9px; }
  .log-more .log-row { padding-left: 10px; }
}
@media (prefers-reduced-motion: reduce) { .seg button { transition: none; } }
"##;

/// The Log screen's script. It asks the app for the lines every 2 s and
/// appends the new ones (it follows the end while the reader is there). It
/// keeps the lines of the range ([`in_range`]) that the filter keeps
/// ([`filter`]), folds repeats as [`fold`] does with the lines' `f`, and
/// asks for `/log/data?from=…` when the range starts before the lines it
/// holds. Its two copies are the app's (`/log/copy`); a selection of rows
/// it writes itself, as [`entry`] and [`Row::repeated`] do, from the words
/// [`scrub`]bed.
pub const JS: &str = r##"
(() => {
  document.documentElement.classList.add("log-screen");
  const $ = (id) => document.getElementById(id);
  const list = $("log-list"), note = $("log-note"), count = $("log-count"), summary = $("log-summary"), bar = $("log-bar");
  const head = $("log-head"), search = $("log-search"), copyRange = $("log-copy-range");
  const times = $("log-times"), pick = $("log-pick"), partPick = $("log-part"), starts = $("log-starts");
  const fromDay = $("log-from-day"), fromTime = $("log-from-time"), toDay = $("log-to-day"), toTime = $("log-to-time");
  const PARTS = { validator: "Validator", tor: "Tor", peers: "Peers", ethereum: "Ethereum", updates: "Updates" };
  const LEVELS = { error: "Error", warn: "Warning" };
  const TAGS = { error: "ERROR", warn: "WARN", info: "INFO", debug: "DEBUG", trace: "TRACE" };
  const DAYS = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
  // The most lines the screen holds, and the most a range reads (MAX_LINES, RANGE_LINES).
  const HOLD = 5000, READS = 50000, HOUR = 3600000;
  // The days Choose times offers (CHOOSE_DAYS).
  const CHOOSE_DAYS = 14;
  const st = {
    all: [], v: null, more: false, whole: false, state: "", why: "", fails: 0,
    show: "important", part: "", q: "", when: "latest", b: { from: null, to: null }, drawn: 0,
    deep: null, asking: null, asked: 0, open: new Set(),
    today: 0, last: null, shown: 0, lines: 0, rows: [], joins: new Map(), seen: new Set(),
  };
  const rowOf = new WeakMap(), lineOf = new WeakMap();
  const two = (n) => (n < 10 ? "0" : "") + n;
  const dayOf = (d) => d.getFullYear() * 10000 + (d.getMonth() + 1) * 100 + d.getDate();
  const fmt = (n) => n.toLocaleString("en-US");
  const hm = (ms) => { const d = new Date(ms); return two(d.getHours()) + ":" + two(d.getMinutes()); };
  function dayWords(d) {
    const now = new Date();
    if (dayOf(d) === dayOf(now)) return "Today";
    if (dayOf(d) === dayOf(new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1))) return "Yesterday";
    const y = d.getFullYear() === now.getFullYear() ? "" : " " + d.getFullYear();
    return DAYS[d.getDay()] + " " + d.getDate() + " " + MONTHS[d.getMonth()] + y;
  }
  // "06:12 today", "18:40 yesterday", "14:02 on Sat 7 Nov".
  function when(ms) {
    const w = dayWords(new Date(ms));
    return hm(ms) + (w === "Today" ? " today" : w === "Yesterday" ? " yesterday" : " on " + w);
  }
  const firstMs = (ls) => { for (const l of ls) if (l.ms != null) return l.ms; return null; };
  const lastMs = (ls) => { for (let i = ls.length - 1; i >= 0; i--) if (ls[i].ms != null) return ls[i].ms; return null; };
  const shows = (l) => st.show === "all" || (st.show === "warnings" ? l.l === "warn" || l.l === "error" : l.i);
  const finds = (l) => !st.q || l.t.toLowerCase().includes(st.q) || (l.d != null && l.d.toLowerCase().includes(st.q));
  const keep = (l) => shows(l) && (!st.part || l.p === st.part) && finds(l);

  // The range: its start (Unix ms, or "restart") and end (the last ms of
  // the chosen minute), in the holder's time. Choose times takes a day and
  // a time on the 24-hour clock: "14:05", "1405" or "9:05".
  function clock(input) {
    const m = /^\s*(\d{1,2}):?(\d{2})\s*$/.exec(input.value);
    const ok = !!m && +m[1] < 24 && +m[2] < 60;
    input.setAttribute("aria-invalid", String(!ok && input.value.trim() !== ""));
    if (ok) input.value = two(+m[1]) + ":" + m[2];
    return ok ? [+m[1], +m[2]] : null;
  }
  function moment(day, time) {
    const d = /^(\d{4})-(\d\d)-(\d\d)$/.exec(day.value), t = clock(time);
    return d && t ? new Date(+d[1], d[2] - 1, +d[3], t[0], t[1]).getTime() : null;
  }
  const iso = (d) => d.getFullYear() + "-" + two(d.getMonth() + 1) + "-" + two(d.getDate());
  function setMoment(day, time, ms) {
    day.value = iso(new Date(ms));
    time.value = hm(ms);
  }
  // The days to choose from, newest first, as the app writes a day: "Tue 10 Nov".
  function fillDays() {
    const now = new Date();
    for (const sel of [fromDay, toDay]) {
      const kept = sel.value;
      sel.replaceChildren();
      for (let n = 0; n < CHOOSE_DAYS; n++) {
        const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() - n), o = document.createElement("option");
        o.value = iso(d);
        o.textContent = DAYS[d.getDay()] + " " + d.getDate() + " " + MONTHS[d.getMonth()] + (d.getFullYear() === now.getFullYear() ? "" : " " + d.getFullYear());
        sel.append(o);
      }
      if (kept) sel.value = kept;
    }
  }
  function bounds() {
    const now = new Date();
    if (st.when === "hour") return { from: now.getTime() - HOUR, to: null };
    if (st.when === "today") return { from: new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime(), to: null };
    if (st.when === "restart") return { from: "restart", to: null };
    if (st.when === "times") {
      const a = moment(fromDay, fromTime), z = moment(toDay, toTime);
      return { from: a, to: z == null ? null : z + 59999 };
    }
    return { from: null, to: null };
  }
  const covers = (from, want) => from != null && (want === "restart" ? from === "restart" : typeof from === "number" && from <= want);
  // Where the app must read from, when the range starts before the lines held.
  function further(b) {
    if (b.from == null || st.whole || st.state !== "ok") return null;
    if (b.from === "restart") return st.all.some((l) => l.s) ? null : "restart";
    const first = firstMs(st.all);
    return first != null && b.from < first ? b.from : null;
  }
  async function deepen(from) {
    const n = ++st.asked;
    st.asking = from;
    let deep = { from, lines: [], whole: false, first: null, failed: true };
    try {
      const r = await fetch("/log/data?from=" + encodeURIComponent(from), { cache: "no-store" });
      if (!r.ok) throw new Error("the app answered " + r.status);
      const d = await r.json();
      if (d.state === "ok") deep = { from, lines: d.lines || [], whole: !!d.whole, first: d.first == null ? null : d.first, failed: false };
    } catch (_) {}
    if (n !== st.asked) return;
    st.asking = null;
    st.deep = deep;
    draw(true);
  }
  // The lines read further back, then the newer lines of the tail.
  function source() {
    const d = st.deep && !st.deep.failed ? st.deep.lines : null;
    if (!d || !d.length) return st.all;
    const last = d[d.length - 1];
    let j = -1;
    for (let i = st.all.length - 1; i >= 0; i--) if (st.all[i].k === last.k) { j = i; break; }
    const newer = j >= 0 ? st.all.slice(j + 1) : st.all.filter((l) => l.ms != null && last.ms != null && l.ms > last.ms);
    return newer.length ? d.concat(newer) : d;
  }
  // As in_range(): a line without a time is in only when the range has no
  // start time and no end.
  function timed(l, b) {
    const a = typeof b.from === "number" ? b.from : null;
    if (a == null && b.to == null) return true;
    return l.ms != null && (a == null || l.ms >= a) && (b.to == null || l.ms <= b.to);
  }
  function inRange(lines, b) {
    let from = 0;
    if (b.from === "restart") for (let i = lines.length - 1; i >= 0; i--) if (lines[i].s) { from = i; break; }
    const out = [];
    for (let i = from; i < lines.length; i++) if (timed(lines[i], b)) out.push(lines[i]);
    return out;
  }

  // The rows.
  function cell(cls, text) {
    const s = document.createElement("span");
    s.className = cls;
    s.textContent = text;
    return s;
  }
  function words(w, l) {
    w.textContent = "";
    const lv = LEVELS[l.l];
    if (lv) {
      const b = document.createElement("b");
      b.className = "log-lv";
      b.textContent = lv;
      w.append(b, " ");
    }
    w.append(l.d != null ? l.d : l.t);
  }
  const kind = (l) => (l.l === "error" ? " is-error" : l.l === "warn" ? " is-warn" : l.l === "debug" || l.l === "trace" ? " is-quiet" : "");
  function lineEl(l, sub) {
    const r = document.createElement("div");
    r.className = "log-row" + kind(l);
    r.dataset.k = l.k;
    let t = "";
    if (l.ms != null) { const d = new Date(l.ms); t = two(d.getHours()) + ":" + two(d.getMinutes()) + ":" + two(d.getSeconds()); }
    const p = cell("log-p", sub ? "" : PARTS[l.p] || l.p);
    if (l.g && !sub) p.title = l.g;
    const w = cell("log-w", "");
    words(w, l);
    r.append(cell("log-t", t), p, w);
    return r;
  }
  function day(into, l) {
    if (l.ms == null) return;
    const d = new Date(l.ms), k = dayOf(d);
    if (k !== st.last && !(st.last === null && k === st.today)) {
      const s = document.createElement("div");
      s.className = "log-day";
      s.textContent = dayWords(d);
      into.append(s);
    }
    st.last = k;
  }
  // A folded row's button: "× 40" and "14:02–14:58".
  function badge(row) {
    const n = row.lines.length;
    let b = row.el.querySelector(".log-n");
    if (!b) {
      b = document.createElement("button");
      b.type = "button";
      b.className = "log-n";
      row.el.classList.add("is-folded");
      row.el.append(b);
    }
    const a = firstMs(row.lines), z = lastMs(row.lines);
    const span = a == null ? "" : hm(a) === hm(z) ? hm(a) : hm(a) + "–" + hm(z);
    b.replaceChildren("× " + fmt(n));
    if (span) b.append(cell("log-span", span));
    b.setAttribute("aria-expanded", String(st.open.has(row.lines[0].k)));
    b.setAttribute("aria-label", "The same line " + fmt(n) + " times" + (span ? ", " + span.replace("–", " to ") : ""));
  }
  // An open folded row's other lines, under it.
  function unfold(row) {
    const open = st.open.has(row.lines[0].k);
    row.el.classList.toggle("is-open", open);
    if (!open) {
      if (row.more) row.more.remove();
      row.more = null;
      return;
    }
    if (!row.more) {
      row.more = document.createElement("div");
      row.more.className = "log-more";
      row.el.after(row.more);
    }
    for (let i = row.more.childElementCount + 1; i < row.lines.length; i++) {
      const el = lineEl(row.lines[i], true);
      lineOf.set(el, row.lines[i]);
      row.more.append(el);
    }
  }
  // As fold(): a line joins the earlier row with its fold key while every
  // line since was a repeat of some row. A line new to the view starts the
  // rows a line may join afresh. Rows stay where their first line came.
  function put(into, l, grown) {
    st.shown++;
    const r = st.joins.get(l.f);
    if (r) {
      r.lines.push(l);
      grown.add(r);
      return;
    }
    if (!st.seen.has(l.f)) {
      st.seen.add(l.f);
      st.joins.clear();
    }
    day(into, l);
    const row = { f: l.f, lines: [l], el: lineEl(l, false), more: null };
    rowOf.set(row.el, row);
    st.joins.set(l.f, row);
    st.rows.push(row);
    into.append(row.el);
  }
  function finish(grown) {
    for (const r of grown) {
      badge(r);
      unfold(r);
    }
  }
  const atEnd = () => list.scrollHeight - list.scrollTop - list.clientHeight < 8;
  function place() {
    const top = list.scrollTop;
    for (const el of list.children) if (el.dataset.k && el.offsetTop + el.offsetHeight > top) return { k: el.dataset.k, at: el.offsetTop - top };
    return null;
  }
  function reach() {
    const b = st.b;
    if (b.from == null || st.state !== "ok") return "";
    if (st.asking != null) return "Reading the log further back…";
    const d = st.deep;
    if (d && d.failed) return "The app could not read the log further back.";
    const first = d ? d.first : firstMs(st.all), whole = d ? d.whole : st.whole;
    if (first == null) return "";
    const before = b.from === "restart" ? !source().some((l) => l.s) : b.from < first;
    if (!before) return "";
    return whole ? "The log starts at " + when(first) + "." : "The app reads the last " + fmt(READS) + " lines, back to " + when(first) + ".";
  }
  function tell() {
    const b = st.b, ok = st.state === "ok";
    let which = "";
    if (st.state && !ok) which = st.state;
    else if (ok && !st.all.length) which = "empty";
    else if (ok && typeof b.from === "number" && b.to != null && b.to < b.from) which = "order";
    else if (ok && st.asking == null && !st.lines) which = "out";
    else if (ok && st.asking == null && !st.shown) which = st.show === "important" && !st.part && !st.q ? "calm" : "none";
    for (const p of note.querySelectorAll("[data-note]")) p.hidden = p.dataset.note !== which;
    note.hidden = !which;
    // Nothing to filter without a log.
    bar.hidden = head.hidden = !!st.state && !ok;
    const why = note.querySelector("[data-why]");
    if (why) why.textContent = st.why;
    // "16 of the last 5,000 lines, 5 of them repeats."
    const n = st.lines, latest = st.when === "latest" && st.more, repeats = st.shown - st.rows.length;
    count.textContent = ok && st.all.length
      ? fmt(st.shown) + " of " + (latest ? "the last " : "") + fmt(n) + (n === 1 ? " line" : " lines") +
        (repeats === 1 ? ", 1 of them a repeat." : repeats > 1 ? ", " + fmt(repeats) + " of them repeats." : ".")
      : "";
    const r = reach();
    starts.textContent = r;
    starts.hidden = !r;
    copyRange.disabled = !st.shown;
  }
  function draw(hold) {
    const b = (st.b = bounds()), far = further(b);
    if (far == null) {
      st.deep = null;
      st.asking = null;
      st.asked++;
    } else if (!(st.deep && covers(st.deep.from, far)) && !covers(st.asking, far)) {
      st.deep = null;
      deepen(far);
    }
    const mark = hold && !atEnd() ? place() : null;
    st.today = dayOf(new Date());
    st.last = null;
    st.shown = 0;
    st.rows = [];
    st.joins = new Map();
    st.seen = new Set();
    st.drawn = Date.now();
    const lines = inRange(source(), b), f = document.createDocumentFragment(), grown = new Set();
    st.lines = lines.length;
    for (const l of lines) if (keep(l)) put(f, l, grown);
    finish(grown);
    list.replaceChildren(f);
    if (!mark) list.scrollTop = list.scrollHeight;
    else {
      const el = list.querySelector('[data-k="' + CSS.escape(mark.k) + '"]');
      if (el) list.scrollTop = el.offsetTop - mark.at;
    }
    tell();
  }
  function more(added) {
    const b = st.b;
    // A new run moves the last restart.
    if (b.from === "restart" && added.some((l) => l.s)) return draw(true);
    const end = atEnd(), before = st.shown, grown = new Set(), f = document.createDocumentFragment();
    for (const l of added) if (timed(l, b)) { st.lines++; if (keep(l)) put(f, l, grown); }
    if (st.shown !== before) {
      finish(grown);
      list.append(f);
      if (end) list.scrollTop = list.scrollHeight;
    }
    tell();
  }
  function take(d) {
    if (typeof d.summary === "string") {
      summary.textContent = d.summary;
      summary.title = d.summary;
      summary.hidden = !d.summary;
    }
    if (d.same) return;
    st.v = d.version;
    st.more = !!d.more;
    st.whole = !!d.whole;
    st.why = d.why || "";
    if (d.state !== "ok") {
      st.state = d.state;
      st.all = [];
      return draw(false);
    }
    const was = st.state;
    st.state = "ok";
    const n = d.lines || [], last = st.all[st.all.length - 1];
    let p = -1;
    if (last && was === "ok") for (let j = n.length - 1; j >= 0; j--) if (n[j].k === last.k) { p = j; break; }
    // The last line grew by a continuation, the day changed, or the last
    // hour moved on by a minute: draw it all again.
    const stale = st.today !== dayOf(new Date()) || (st.when === "hour" && Date.now() - st.drawn > 60000);
    if (p < 0 || stale || n[p].t !== last.t) {
      st.all = n;
      return draw(true);
    }
    const added = n.slice(p + 1);
    if (!added.length) return;
    for (const l of added) st.all.push(l);
    if (st.all.length > HOLD * 1.5) {
      st.all = st.all.slice(-HOLD);
      draw(true);
    } else more(added);
  }
  async function poll() {
    try {
      const r = await fetch("/log/data" + (st.v == null ? "" : "?v=" + encodeURIComponent(st.v)), { cache: "no-store" });
      if (!r.ok) throw new Error("the app answered " + r.status);
      take(await r.json());
      st.fails = 0;
    } catch (e) {
      if (++st.fails >= 2 && !st.all.length) {
        st.state = "other";
        st.why = String((e && e.message) || e);
        tell();
      }
    }
    setTimeout(poll, 2000);
  }

  // The controls.
  const press = (sel, b) => { for (const x of document.querySelectorAll(sel)) x.setAttribute("aria-pressed", String(x === b)); };
  for (const b of document.querySelectorAll("[data-level]")) b.addEventListener("click", () => {
    st.show = b.dataset.level;
    press("[data-level]", b);
    draw(false);
  });
  // The part, from its buttons or, below 640 px, its list.
  function choosePart(p) {
    st.part = p;
    press("[data-part]", document.querySelector('[data-part="' + p + '"]'));
    partPick.value = p;
    draw(false);
  }
  for (const b of document.querySelectorAll("[data-part]")) b.addEventListener("click", () => choosePart(b.dataset.part));
  partPick.addEventListener("change", () => choosePart(partPick.value));
  // The range, from its buttons or, below 640 px, its list.
  function choose(w) {
    st.when = w;
    press("[data-when]", document.querySelector('[data-when="' + w + '"]'));
    pick.value = w;
    times.hidden = w !== "times";
    if (w === "times") fillDays();
    if (w === "times" && !fromTime.value && !toTime.value) {
      const now = Date.now();
      setMoment(fromDay, fromTime, now - HOUR);
      setMoment(toDay, toTime, now);
    }
    // Choosing again asks again after a failed read.
    if (st.deep && st.deep.failed) st.deep = null;
    draw(false);
  }
  for (const b of document.querySelectorAll("[data-when]")) b.addEventListener("click", () => choose(b.dataset.when));
  pick.addEventListener("change", () => choose(pick.value));
  for (const i of [fromDay, fromTime, toDay, toTime]) i.addEventListener("change", () => {
    if (st.deep && st.deep.failed) st.deep = null;
    draw(false);
  });
  let typing = 0;
  search.addEventListener("input", () => {
    clearTimeout(typing);
    typing = setTimeout(() => { st.q = search.value.trim().toLowerCase(); draw(false); }, 120);
  });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === "f") {
      e.preventDefault();
      search.focus();
      search.select();
    } else if (e.key === "Escape" && document.activeElement === search && search.value) {
      search.value = "";
      st.q = "";
      draw(false);
    }
  });
  // A folded row opens and closes on a click, but not at the end of a
  // drag that selects its words.
  list.addEventListener("click", (e) => {
    const el = e.target.closest(".log-row.is-folded"), row = el && rowOf.get(el);
    if (!row || (!e.target.closest(".log-n") && !getSelection().isCollapsed)) return;
    const k = row.lines[0].k;
    if (st.open.has(k)) st.open.delete(k);
    else st.open.add(k);
    badge(row);
    unfold(row);
  });
  for (const b of document.querySelectorAll("[data-say]")) b.addEventListener("click", () => { if (window.ipc) window.ipc.postMessage(b.dataset.say); });

  // Copies. A selection of rows copies them as the app's copies write
  // them (entry()): each with its time in UTC, its words as written with
  // each duration's rounded figure (the line's y, copied()), and the
  // addresses taken out (its c, scrub()). A selection inside the
  // words of one line copies what it shows, unless that line holds an
  // address: then the line, as a row.
  const entry = (l) =>
    (l.ms == null ? "-" : new Date(l.ms).toISOString()) + " " + (TAGS[l.l] || "INFO").padEnd(5) + " " + (l.g || "-") + ": " + (l.y != null ? l.y : l.c != null ? l.c : l.t);
  function repeated(lines) {
    if (lines.length < 2) return "";
    const a = lines[0].ms, z = lastMs(lines);
    let until = "";
    if (z != null) {
      const iso = new Date(z).toISOString(), same = a != null && Math.floor(a / 86400000) === Math.floor(z / 86400000);
      until = " until " + (same ? iso.slice(11, 19) : iso.slice(0, 19).replace("T", " ")) + " UTC";
    }
    return " (repeated " + lines.length + " times" + until + ")";
  }
  const lineAt = (el) => { const row = rowOf.get(el); return row ? row.lines[0] : lineOf.get(el); };
  // On the document: a selection that starts above the lines copies them too.
  document.addEventListener("copy", (e) => {
    const sel = getSelection();
    if (!sel || sel.isCollapsed || !sel.rangeCount || !e.clipboardData) return;
    const rg = sel.getRangeAt(0), picked = [];
    if (!rg.intersectsNode(list)) return;
    for (const el of list.querySelectorAll(".log-row")) if (rg.intersectsNode(el)) picked.push(el);
    if (!picked.length) return;
    const one = picked.length === 1 && !rg.intersectsNode(picked[0].firstChild);
    if (one && lineAt(picked[0]) && lineAt(picked[0]).c == null) return;
    const out = [];
    for (const el of picked) {
      const row = rowOf.get(el), l = row ? row.lines[0] : lineOf.get(el);
      if (l) out.push(entry(l) + (row && !st.open.has(l.k) ? repeated(row.lines) : ""));
    }
    e.clipboardData.setData("text/plain", out.join("\n") + "\n");
    e.preventDefault();
  });
  const labels = new Map(), backs = new Map();
  let copying = copyRange;
  function said(btn, w) {
    if (!labels.has(btn)) labels.set(btn, btn.textContent);
    btn.style.minWidth = btn.offsetWidth + "px";
    btn.textContent = w;
    clearTimeout(backs.get(btn));
    backs.set(btn, setTimeout(() => { btn.textContent = labels.get(btn); }, 2000));
  }
  const filterQuery = () => "level=" + st.show + "&part=" + (st.part || "all") + "&q=" + encodeURIComponent(search.value.trim());
  const rangeQuery = () => (st.b.from == null ? "" : "&from=" + st.b.from) + (st.b.to == null ? "" : "&to=" + st.b.to);
  function byHand(text, btn) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.cssText = "position:fixed;top:0;left:0;opacity:0";
    document.body.append(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (_) {}
    ta.remove();
    btn.focus();
    return ok;
  }
  // In the app, the app copies (no web permission prompt) and says how
  // it went through window.logCopied; elsewhere, the page's own clipboard.
  window.logCopied = (ok) => said(copying, ok ? "Copied" : "Could not copy");
  async function copyFrom(btn, word, path, query) {
    copying = btn;
    if (window.ipc && window.ipc.postMessage) return window.ipc.postMessage(word + "\n" + query);
    const get = () => fetch(path + "?" + query, { cache: "no-store" }).then((r) => { if (!r.ok) throw new Error(String(r.status)); return r.text(); });
    let ok = false;
    if (window.ClipboardItem && navigator.clipboard && navigator.clipboard.write) {
      try {
        const blob = get().then((t) => new Blob([t], { type: "text/plain" }));
        await navigator.clipboard.write([new ClipboardItem({ "text/plain": blob })]);
        ok = true;
      } catch (_) {}
    }
    if (!ok) {
      try {
        const t = await get();
        try { await navigator.clipboard.writeText(t); ok = true; } catch (_) { ok = byHand(t, btn); }
      } catch (_) {}
    }
    said(btn, ok ? "Copied" : "Could not copy");
  }
  // The rows open on the screen, by their first line's key: the copy
  // writes each of their lines.
  const openQuery = () => {
    const keys = st.rows.filter((r) => r.lines.length > 1 && st.open.has(r.lines[0].k)).map((r) => r.lines[0].k.split("-")[0]);
    return keys.length ? "&open=" + keys.join(",") : "";
  };
  copyRange.addEventListener("click", () => copyFrom(copyRange, "copy-range", "/log/copy", filterQuery() + rangeQuery() + openQuery()));
  poll();
})();
"##;

#[cfg(test)]
mod fixture;

#[cfg(test)]
mod tests {
    use super::*;

    /// The line at the top ends as a sentence, once.
    #[test]
    fn the_summary_is_a_sentence() {
        assert_eq!(sentence("The validator service is stopped"), "The validator service is stopped.");
        assert_eq!(sentence("Running for 2 h. Tor is connected."), "Running for 2 h. Tor is connected.");
        assert_eq!(sentence(""), "");
    }

    const NOV1: &str = "2026-11-01T11:56:35.634570Z";
    /// 2026-11-01T11:56:35.634Z in Unix milliseconds.
    const NOV1_MS: u64 = 1_793_534_195_634;

    fn text(raw: &str) -> Line {
        parse_line(raw).unwrap_or_else(|| panic!("no line in {raw:?}"))
    }

    /// A fresh folder under the system's temp folder.
    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("logview-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn times() {
        assert_eq!(unix_ms(NOV1), Some(NOV1_MS));
        assert_eq!(crate::applog::utc(NOV1_MS / 1000), "2026-11-01T11:56:35Z");
        assert_eq!(utc_ms(NOV1_MS), "2026-11-01T11:56:35.634Z");
        assert_eq!(unix_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_ms("2026-11-01T11:56:35.6Z"), Some(NOV1_MS - 34));
        assert_eq!(unix_ms("2026-11-01T11:56:35Z"), Some(NOV1_MS - 634));
        assert_eq!(unix_ms("2026-11-01T11:56:35.634+00:00"), Some(NOV1_MS));
        assert_eq!(unix_ms("2024-02-29T00:00:00Z"), Some(1_709_164_800_000));
        for bad in [
            "",
            "2026-11-01",
            "2026-13-01T00:00:00Z",
            "2026-11-01T24:00:00Z",
            "2026-11-01T11:56:35.Z",
            "2026-11-01T11:56:35+01:00",
            "x026-11-01T11:56:35Z",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(unix_ms(bad), None, "{bad}");
        }
        // Every second of a few days, against the app log's own clock.
        for secs in [0, 86_399, 951_782_400, 1_793_534_195, 4_102_444_800] {
            assert_eq!(unix_ms(&crate::applog::utc(secs)), Some(secs * 1000), "{secs}");
        }
    }

    #[test]
    fn the_text_format() {
        // Lines as real validators wrote them, from two test machines' logs.
        let l = text("2026-11-01T11:56:35.634570Z  WARN node::core: This validator could not find its country. That's fine: it publishes none. level=AL4 code=\"LOCATION\"");
        // A note, as an earlier release wrote one: a warning that needs nothing.
        assert_eq!(
            (l.unix_ms, l.level, l.target.as_str(), l.part, l.important),
            (Some(NOV1_MS), Level::Warn, "node::core", Part::Validator, false)
        );
        assert_eq!(
            l.text,
            "This validator could not find its country. That's fine: it publishes none. level=AL4 code=\"LOCATION\""
        );
        let l = text(
            "2026-11-01T11:56:37.632030Z  INFO validator::run: the local UI and API are up address=127.0.0.1:6539",
        );
        assert_eq!((l.level, l.target.as_str(), l.important), (Level::Info, "validator::run", false));
        assert_eq!(l.text, "the local UI and API are up address=127.0.0.1:6539");
        let l = text("2026-11-01T11:56:35.336145Z  INFO tor_memquota::mtracker: Memory quota tracking initialised max=8.00 GiB low_water=6.00 GiB");
        assert_eq!((l.part, l.important), (Part::Tor, false));
        let l = text("2026-10-31T14:09:29.808532Z  WARN libp2p_gossipsub::behaviour: Not publishing a message that has already been published message_id=c703c3d4052d17e45c8d199e803051fce61ea340");
        assert_eq!((l.part, l.important, l.target.as_str()), (Part::Peers, false, "libp2p_gossipsub::behaviour"));
        assert!(l.shows(Show::Warnings) && l.shows(Show::Everything) && !l.shows(Show::Important));
        let l = text("2026-11-01T11:56:51.586608Z  INFO node::driver: history: waiting for two peers to serve the history of a STRONG cycle (0 connected)");
        assert_eq!((l.part, l.important), (Part::Peers, false));
        assert!(l.text.starts_with("history: waiting"));
        let l = text("2026-11-01T11:56:54.814482Z  INFO node::driver: cycle 20757 waits for an Ethereum server that answers and passes the checks");
        assert_eq!(l.part, Part::Ethereum);
        let l = text(
            "2026-11-01T11:56:35.307209Z ERROR validator::run: the validator stops: Tor could not connect exit_code=3",
        );
        assert_eq!((l.level, l.part, l.important), (Level::Error, Part::Tor, true));
        let l = text("2026-11-01T11:56:35.307209Z DEBUG p2p::tor::transport: connected through tor");
        assert_eq!((l.level, l.part, l.important), (Level::Debug, Part::Tor, false));
        // A target with no words, and no target at all.
        assert_eq!(text("2026-11-01T11:56:35Z  INFO node::driver:").text, "");
        assert_eq!(text("2026-11-01T11:56:35Z  INFO node::driver:").target, "node::driver");
        assert_eq!(text("2026-11-01T11:56:35Z  INFO just words").target, "");
        // Not a line's start: no time, or no level.
        assert!(parse_line("    at src/main.rs:12").is_none());
        assert!(parse_line("2026-11-01T11:56:35Z  LOUD node::x: y").is_none());
        assert!(parse_line("2026-11-01 was a Sunday").is_none());
    }

    #[test]
    fn span_prefixes_before_the_target() {
        let cases = [
            ("conn{peer=12D3Koo id=3}:poll: libp2p_swarm::connection: closed", "libp2p_swarm::connection", "closed"),
            ("new_established_connection{remote_addr=/ip4/198.51.100.7/tcp/4001 id=1}:Connection::poll: libp2p_gossipsub::handler: queue full", "libp2p_gossipsub::handler", "queue full"),
            ("handshake: libp2p_noise::io: frame: too big", "libp2p_noise::io", "frame: too big"),
            ("a{x=\"b: c\"}:b: node::driver: history: waits", "node::driver", "history: waits"),
            ("node::driver: history: waits for peers", "node::driver", "history: waits for peers"),
            ("p2p: history: a crate's root", "p2p", "history: a crate's root"),
            ("Weird Span{}: words: and more", "words", "and more"),
        ];
        for (rest, target, words) in cases {
            let l = text(&format!("{NOV1}  WARN {rest}"));
            assert_eq!((l.target.as_str(), l.text.as_str()), (target, words), "{rest}");
        }
    }

    #[test]
    fn continuation_lines() {
        let log = "partial end of a line before\n  its second line\n2026-11-01T11:56:35Z ERROR validator::run: a program error (panic): oh no\nsecond line\r\n\n   third line\n2026-11-01T11:56:36Z  INFO validator::run: stopped\n";
        let lines = parse_log(log, true);
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].text, "a program error (panic): oh no\nsecond line\n   third line");
        assert!(lines[0].important && lines[1].important);
        // From the file's start, a first line without a time is a line.
        let lines = parse_log("hello\n  more\n2026-11-01T11:56:36Z  INFO x: y", false);
        assert_eq!(lines.len(), 2);
        assert_eq!((lines[0].unix_ms, lines[0].text.as_str(), lines[0].target.as_str()), (None, "hello\n  more", ""));
    }

    #[test]
    fn the_json_format() {
        let l = text(
            r#"{"ts":"2026-11-01T11:56:35.634Z","level":"WARN","target":"node::core","message":"This validator could not find its country.","level_code":"AL4","code":"\"LOCATION\"","n":3,"on":true}"#,
        );
        assert_eq!(
            (l.unix_ms, l.level, l.target.as_str(), l.important),
            (Some(NOV1_MS), Level::Warn, "node::core", false)
        );
        assert!(l.text.starts_with("This validator could not find its country. "), "{}", l.text);
        for field in ["level_code=AL4", "code=\"LOCATION\"", "n=3", "on=true"] {
            assert!(l.text.contains(field), "{field} in {}", l.text);
        }
        let l = text(
            r#"{"ts":"2026-11-01T11:56:37.632Z","level":"INFO","target":"validator::run","message":"the local UI and API are up","address":"127.0.0.1:6539"}"#,
        );
        assert_eq!(l.text, "the local UI and API are up address=127.0.0.1:6539");
        assert!(!l.important);
        let l = text(
            r#"{"ts":"2026-11-01T11:56:37.632Z","level":"INFO","target":"validator::run","message":"configuration","execution":"publicnode, drpc"}"#,
        );
        assert_eq!(l.text, "configuration execution=\"publicnode, drpc\"");
        assert!(parse_line(r#"{"level":"LOUD","message":"x"}"#).is_none());
        assert!(parse_line("{not json").is_none());
        assert_eq!(text(r#"{"level":"info","message":"no time"}"#).unix_ms, None);
    }

    #[test]
    fn the_parts_table() {
        let cases: &[(&str, &str, Part)] = &[
            ("arti_client::client", "", Part::Tor),
            ("tor_guardmgr::guard", "", Part::Tor),
            ("tor_memquota::mtracker", "", Part::Tor),
            ("p2p::tor::service", "the onion service stopped", Part::Tor),
            ("p2p::tor::transport", "connected through tor", Part::Tor),
            ("node_net::network", "onion: the address answers again", Part::Tor),
            ("node_net::network", "Tor bootstrap: timed out", Part::Tor),
            ("validator::run", "Tor is connected", Part::Tor),
            ("validator::run", "Tor could not connect yet (x); it keeps trying", Part::Tor),
            ("validator::update", "release list 12: 0.1.0-rc.7 is available (this is 0.1.0-rc.6)", Part::Updates),
            ("validator::update", "couldn't check for updates: timed out", Part::Updates),
            ("releases::feed", "", Part::Updates),
            ("updater_6529::appimage", "", Part::Updates),
            ("eth::rpc", "", Part::Ethereum),
            ("lightclient::sync", "", Part::Ethereum),
            ("ethverify::chain", "", Part::Ethereum),
            ("ethverify_b::proof", "", Part::Ethereum),
            ("node_compute::dual", "", Part::Ethereum),
            ("node_outbound::tor_http", "", Part::Ethereum),
            ("node_outbound::comparator", "", Part::Validator),
            (
                "node::driver",
                "cycle 20757 waits for an Ethereum server that answers and passes the checks",
                Part::Ethereum,
            ),
            ("node::driver", "the data source does not answer: timed out", Part::Ethereum),
            ("node::books", "alert AL2 SOURCE: No Ethereum server answered", Part::Ethereum),
            ("libp2p_gossipsub::behaviour", "", Part::Peers),
            ("libp2p_swarm", "", Part::Peers),
            ("multistream_select::dialer_select", "", Part::Peers),
            ("yamux::connection", "", Part::Peers),
            ("p2p::host", "incoming connection failed: x", Part::Peers),
            ("node_net::network", "3 pings in a row failed", Part::Peers),
            ("node::inbound", "grant x taken from a peer", Part::Peers),
            ("validator::peers", "peers: added a bootstrap peer to config.toml", Part::Peers),
            ("node::driver", "history: waiting for two peers", Part::Peers),
            ("node::driver", "grant x sent to 3 peers, now that this validator has some", Part::Peers),
            ("node::node", "the round over connected peers could not start: x", Part::Peers),
            ("node::driver", "cycle 20757: key validator-1 signed root 0xab", Part::Validator),
            ("node::core", "This validator could not find its country.", Part::Validator),
            ("validator::run", "starting the 6529 validator release=\"0.1.0-rc.7\"", Part::Validator),
            ("validator::run", "configuration tor=true tor_ethereum=true", Part::Validator),
            (SERVICE_TARGET, "started validator run (pid 4242)", Part::Validator),
            ("", "a line without a target", Part::Validator),
            // Patterns match whole path segments.
            ("ethernet", "", Part::Validator),
            ("p2pish::x", "", Part::Validator),
            ("node_netx", "", Part::Validator),
        ];
        for &(target, words, part) in cases {
            assert_eq!(Part::of(target, words), part, "{target}: {words}");
        }
        for p in Part::ALL {
            assert_eq!(Part::from_word(p.word()), Some(p));
            assert!(PARTS.iter().any(|r| r.2 == p) || p == Part::Validator);
        }
        // Each pattern is a module path, with at most a trailing `*`.
        for t in PARTS.iter().map(|r| r.0).chain(LIFECYCLE.iter().map(|r| r.0)) {
            assert!(is_target(t.trim_end_matches('*').trim_end_matches('_')), "{t}");
        }
    }

    #[test]
    fn important_lines() {
        let yes = [
            ("validator::run", Level::Info, "starting the 6529 validator release=\"0.1.0-rc.7\" rule=\"tdh-v1.4\""),
            ("validator::run", Level::Info, "stopped"),
            ("validator::run", Level::Error, "the validator stops: no Ethereum server"),
            ("validator::run", Level::Error, "a program error (panic): x"),
            ("validator::run", Level::Warn, "the previous run (process 9, started x) did not stop cleanly."),
            ("node::driver", Level::Warn, "cycle 1: the two TDH programs disagree: x"),
            ("node::alerts", Level::Warn, "alert AL2 DATA_SOURCE: the data source does not answer: x"),
            (SERVICE_TARGET, Level::Error, "validator run exited with code 3"),
        ];
        for (t, l, w) in yes {
            assert!(Line::new(None, l, t, w.into()).important, "{t}: {w}");
        }
        let no = [
            // The other lines of a start and a stop say the same again.
            ("validator::run", Level::Info, "the local UI and API are up address=127.0.0.1:6539"),
            ("validator::run", Level::Info, "the validator is running; Ctrl-C stops it"),
            ("validator::run", Level::Info, "stopping (Ctrl-C)"),
            ("node_net::connect", Level::Info, "Tor is connected, by Tor's relays"),
            (SERVICE_TARGET, Level::Info, "started validator run (pid 9)"),
            (SERVICE_TARGET, Level::Info, "stopped by the service manager"),
            ("node_net::network", Level::Info, "onion: still unreachable after a rebuild; restarting the Tor client"),
            // A note, and the network's churn.
            (
                "node::core",
                Level::Warn,
                "This validator could not find its country. That's fine. level=AL4 code=\"LOCATION\"",
            ),
            ("p2p::host", Level::Info, "3 pings in a row failed on a connection to this peer (timeout); closing it"),
            ("node_net::network", Level::Warn, "sync server failed: the peer closed the stream peer=x"),
            ("validator::run", Level::Info, "configuration tor=true"),
            ("validator::run", Level::Info, "a development build (no release.json)"),
            ("node::driver", Level::Info, "cycle 1: stopped waiting"),
            ("node::driver", Level::Info, "starting the 6529 validator, said someone else"),
            ("p2p::host", Level::Debug, "host stopped"),
            ("node::driver", Level::Info, "history: waiting for two peers"),
        ];
        for (t, l, w) in no {
            assert!(!Line::new(None, l, t, w.into()).important, "{t}: {w}");
        }
    }

    #[test]
    fn the_service_log() {
        let s = parse_service("unix 1793800000 started validator run (pid 1234)\nunix 1793800100 validator run exited with code 1\nunix 1793800200 validator run exited with code 0\r\nunix 1793800300 stopped by the service manager\nunix 1793800400 could not start validator run: denied\nnot a line\nunix 0 the service wrapper failed: x\n");
        assert_eq!(s.len(), 6);
        assert_eq!(s[0].unix_ms, Some(1_793_800_000_000));
        assert_eq!(s[0].text, "started validator run (pid 1234)");
        let levels: Vec<Level> = s.iter().map(|l| l.level).collect();
        assert_eq!(levels, [Level::Info, Level::Error, Level::Info, Level::Info, Level::Error, Level::Error]);
        assert!(s.iter().all(|l| l.important == (l.level == Level::Error)));
        assert!(s.iter().all(|l| l.part == Part::Validator && l.target == SERVICE_TARGET));
        assert_eq!(s[5].unix_ms, None);
    }

    #[test]
    fn the_service_lines_merge_by_time() {
        let at =
            |secs: u64, ms: u64, w: &str| Line::new(Some(secs * 1000 + ms), Level::Info, "validator::run", w.into());
        let log = vec![at(100, 500, "a"), at(200, 300, "b"), at(200, 700, "c"), at(300, 0, "d")];
        let svc = parse_service("unix 50 started validator run (pid 1)\nunix 200 started validator run (pid 2)\nunix 200 validator run exited with code 1\nunix 400 stopped by the service manager\n");
        let merged: Vec<String> = merge(log, svc).into_iter().map(|l| l.text).collect();
        assert_eq!(
            merged,
            [
                "started validator run (pid 1)",
                "a",
                "started validator run (pid 2)",
                "b",
                "c",
                "validator run exited with code 1",
                "d",
                "stopped by the service manager"
            ]
        );
    }

    #[test]
    fn reading_the_tail() {
        let dir = temp("tail");
        assert_eq!(read_tail(&dir, TAIL_BYTES), Err(Unreadable::Missing));
        assert_eq!(read_tail(&dir.join("nope"), TAIL_BYTES), Err(Unreadable::Missing));
        let line = |n: u32| format!("2026-11-01T11:56:{:02}.000000Z  INFO validator::run: line {n:02}\n", n % 60);
        let old: String = (0..10).map(line).collect();
        let current: String = (10..20).map(line).collect();
        std::fs::write(dir.join(OLD_LOG_FILE), &old).unwrap();
        std::fs::write(dir.join(LOG_FILE), &current).unwrap();
        let words = |lines: &[Line]| lines.iter().map(|l| l.text.clone()).collect::<Vec<_>>();
        let all = read_tail(&dir, TAIL_BYTES).unwrap();
        assert_eq!(words(&all), (0..20).map(|n| format!("line {n:02}")).collect::<Vec<_>>());
        // Three lines and a bit of the current file, then none of the old one.
        let n = line(0).len() as u64;
        let some = read_tail(&dir, n * 3 + 10).unwrap();
        assert_eq!(words(&some), ["line 17", "line 18", "line 19"]);
        // A tail that starts exactly at a line's start keeps that line.
        assert_eq!(words(&read_tail(&dir, n * 3).unwrap()), ["line 17", "line 18", "line 19"]);
        // The whole current file and part of the old one.
        let more = read_tail(&dir, n * 12 + 5).unwrap();
        assert_eq!(more.len(), 12);
        assert_eq!(more[0].text, "line 08");
        // A partial line at the very end (being written) is kept.
        std::fs::write(dir.join(LOG_FILE), format!("{current}2026-11-01T11:57:00Z  WARN node::core: half")).unwrap();
        assert_eq!(read_tail(&dir, TAIL_BYTES).unwrap().last().unwrap().text, "half");
        // Only a service log.
        let svc = temp("tail-svc");
        std::fs::write(svc.join(SERVICE_LOG_FILE), "unix 1793800000 started validator run (pid 1234)\n").unwrap();
        assert_eq!(read_tail(&svc, TAIL_BYTES).unwrap().len(), 1);
        // A folder that is a file.
        std::fs::write(svc.join("file"), "x").unwrap();
        assert!(matches!(read_tail(&svc.join("file"), TAIL_BYTES), Err(Unreadable::Missing | Unreadable::Other(_))));
        let _ = std::fs::remove_dir_all(dir);
        let _ = std::fs::remove_dir_all(svc);
    }

    #[test]
    fn what_an_error_says() {
        let dir = Path::new("/data/logs");
        let path = dir.join(LOG_FILE);
        let e = |k: ErrorKind| std::io::Error::new(k, "x");
        assert_eq!(unreadable(dir, &path, &e(ErrorKind::NotFound)), Unreadable::Missing);
        assert_eq!(unreadable(dir, &path, &e(ErrorKind::PermissionDenied)), Unreadable::Forbidden(dir.to_path_buf()));
        assert!(
            matches!(unreadable(dir, &path, &e(ErrorKind::InvalidData)), Unreadable::Other(s) if s.contains("validator.log"))
        );
    }

    #[test]
    fn the_version_follows_the_files() {
        let dir = temp("version");
        let none = version(&dir);
        assert_eq!(version(&dir), none);
        std::fs::write(dir.join(LOG_FILE), "a\n").unwrap();
        let one = version(&dir);
        assert_ne!(one, none);
        assert_eq!(version(&dir), one);
        std::fs::write(dir.join(LOG_FILE), "ab\n").unwrap();
        assert_ne!(version(&dir), one);
        let two = version(&dir);
        std::fs::write(dir.join(SERVICE_LOG_FILE), "unix 1 x\n").unwrap();
        assert_ne!(version(&dir), two);
        assert!(version(&dir) < 1 << 53);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_query() {
        assert_eq!(parse_query(""), Filter::default());
        assert_eq!(Filter::default().show, Show::Important);
        assert_eq!(
            parse_query("level=all&part=tor&q=bootstrap"),
            Filter { show: Show::Everything, part: Some(Part::Tor), query: "bootstrap".into() }
        );
        assert_eq!(parse_query("?level=important&part=all").part, None);
        // The words before Warnings mean what they meant; an unknown one is Important.
        assert_eq!(parse_query("level=important").show, Show::Important);
        assert_eq!(parse_query("level=ALL").show, Show::Everything);
        assert_eq!(parse_query("level=warnings").show, Show::Warnings);
        assert_eq!(parse_query("level=whatever").show, Show::Important);
        for (show, _) in LEVELS {
            assert_eq!(parse_query(&format!("level={}", show.word())).show, show);
        }
        assert_eq!(parse_query("part=Ethereum").part, Some(Part::Ethereum));
        assert_eq!(parse_query("part=moon").part, None);
        assert_eq!(parse_query("q=two%20peers%3A+x%2Bz").query, "two peers: x+z");
        assert_eq!(parse_query("q=%E2%80%A6%zz%4").query, "\u{2026}%zz%4");
        assert_eq!(parse_query("q=a=b").query, "a=b");
        assert_eq!(asked_version("v=123"), Some(123));
        assert_eq!(asked_version("?x=1&v=9007199254740991"), Some(9_007_199_254_740_991));
        assert_eq!(asked_version("v=abc"), None);
        assert_eq!(asked_version(""), None);
    }

    #[test]
    fn filtering() {
        let lines = vec![
            Line::new(Some(1), Level::Info, "validator::run", "starting the 6529 validator".into()),
            Line::new(Some(2), Level::Info, "node::driver", "history: waiting for two peers".into()),
            Line::new(Some(3), Level::Warn, "tor_guardmgr", "Guard looks Unusable".into()),
            Line::new(Some(4), Level::Info, "validator::run", "Tor is connected".into()),
            Line::new(Some(5), Level::Error, "node::driver", "the data source does not answer".into()),
        ];
        let texts = |f: Filter| filter(&lines, &f).iter().map(|l| l.unix_ms.unwrap()).collect::<Vec<_>>();
        let all = |part, query: &str| Filter { show: Show::Everything, part, query: query.into() };
        // Arti's warning is a library's: Warnings and Everything show it.
        assert_eq!(texts(Filter::default()), [1, 5]);
        assert_eq!(texts(Filter { show: Show::Warnings, ..Filter::default() }), [3, 5]);
        assert_eq!(texts(Filter { show: Show::Everything, ..Filter::default() }), [1, 2, 3, 4, 5]);
        assert!(texts(Filter { part: Some(Part::Tor), ..Filter::default() }).is_empty());
        assert_eq!(texts(Filter { show: Show::Warnings, part: Some(Part::Tor), query: String::new() }), [3]);
        assert_eq!(texts(all(Some(Part::Peers), "")), [2]);
        assert_eq!(texts(all(None, " UNUSABLE ")), [3]);
        assert_eq!(texts(all(None, "TOR IS")), [4]);
        // "tor" is in "validator" and "history" too.
        assert_eq!(texts(all(None, "tor")), [1, 2, 4]);
        assert_eq!(texts(Filter { show: Show::Important, part: Some(Part::Ethereum), query: "answer".into() }), [5]);
        assert!(texts(Filter { show: Show::Important, part: Some(Part::Updates), query: String::new() }).is_empty());
        // The search finds a duration as written and as the screen shows it.
        let waits =
            [Line::new(Some(9), Level::Warn, "tor_guardmgr::guard", "Retrying in 29s 999ms 990us 600ns.".into())];
        for q in ["29s 999ms", "30 s", "RETRYING IN 30"] {
            assert_eq!(filter(&waits, &all(None, q)).len(), 1, "{q}");
        }
        assert!(filter(&waits, &all(None, "31 s")).is_empty());
    }

    #[test]
    fn scrubbing_takes_out_addresses() {
        let account = format!("0x{}", "ab12".repeat(10));
        let onion = "abcdefgh234567".repeat(4);
        assert_eq!(onion.len(), 56);
        let cases: Vec<(String, String)> = vec![
            (format!("signing for {account} since Mon"), "signing for 0x<account> since Mon".into()),
            (format!("account={account}."), "account=0x<account>.".into()),
            (format!("({})", account.to_uppercase().replace("0X", "0x")), "(0x<account>)".into()),
            ("peer 198.51.100.7 left".into(), "peer <ip> left".into()),
            ("dialing 203.0.113.250:4001 now".into(), "dialing <ip>:4001 now".into()),
            ("addr=192.0.2.1, next".into(), "addr=<ip>, next".into()),
            ("from 192.0.2.1.".into(), "from <ip>.".into()),
            ("/ip4/198.51.100.7/tcp/4001/p2p/12D3KooWx".into(), "/ip4/<ip>/tcp/4001/p2p/12D3KooWx".into()),
            ("/ip6/2001:db8::7/tcp/4001".into(), "/ip6/<ip>/tcp/4001".into()),
            ("peer at [2001:db8::7]:4001 closed".into(), "peer at [<ip>]:4001 closed".into()),
            ("bare 2001:db8:0:1:2:3:4:5 here".into(), "bare <ip> here".into()),
            ("zone fe80::1%eth0 link".into(), "zone <ip> link".into()),
            ("mapped ::ffff:192.0.2.1 v4".into(), "mapped <ip> v4".into()),
            ("answered 2001:db8::7: refused".into(), "answered <ip>: refused".into()),
            (format!("onion {onion}.onion:4001 up"), "onion <onion>.onion:4001 up".into()),
            (format!("/onion3/{onion}:4001"), "/onion3/<onion>:4001".into()),
            (format!("http://{}.onion/", onion.to_uppercase()), "http://<onion>.onion/".into()),
            (r"data=C:\Users\Jane Doe\AppData".into(), r"data=C:\Users\<user>\AppData".into()),
            (r"in C:\Users\jane is a file".into(), r"in C:\Users\<user> is a file".into()),
            (r"data=C:\Users\jane\AppData".into(), r"data=C:\Users\<user>\AppData".into()),
            (r#"path "C:\\Users\\jane\\x""#.into(), r#"path "C:\\Users\\<user>\\x""#.into()),
            (
                "data=/Users/jane/Library/Application Support/6529-validator".into(),
                "data=/Users/<user>/Library/Application Support/6529-validator".into(),
            ),
            ("home /home/jane".into(), "home /home/<user>".into()),
            (
                // The page's login, 64 hex digits, made here.
                format!("open /login?token={} now", "5e".repeat(32)),
                "open /login?token=<token> now".into(),
            ),
        ];
        for (input, want) in &cases {
            assert_eq!(&scrub(input), want, "{input}");
        }
    }

    #[test]
    fn scrubbing_leaves_the_rest() {
        let hash = format!("0x{}", "12a99f8f".repeat(8));
        let unchanged = [
            "2026-11-01T11:56:35.634570Z  WARN node::core: words",
            "at 11:56:35, 12:00 and 23:59:59.999",
            "release 0.1.0-rc.7 rule tdh-v1.4, v1.2.3.4",
            "took 41.2 s, 1:02:03 in all, 76.4% of the TDH, 8.00 GiB",
            "Windows 10.0.26100.1 and WebView2 142.0.3595.53",
            "message_id=c703c3d4052d17e45c8d199e803051fce61ea340",
            "node::core and libp2p_swarm::connection and Connection::poll",
            "1.2.3.4.5 and 999.1.1.1 and 256.0.0.1",
            "the local UI and API are up address=127.0.0.1:6539",
            "listening on 0.0.0.0:4001 and [::1]:6539 and [::]:4001",
            "a MAC 00:1a:2b:3c:4d:5e and cafe::beef",
            "short 0x7a3f…c91e and 0xabc",
            "x192.0.2.1 and 192.0.2.1x",
            "tokens=5 token=short",
            "C:\\ProgramData\\6529-validator\\logs and src/home/page",
            "",
            "plain words, \u{e9}t\u{e9} \u{2026} 192\u{2026}",
        ];
        for s in unchanged {
            assert_eq!(scrub(s), s, "{s}");
        }
        let with_hash = format!("software_id={hash} commit=\"1cdc76e9604d9b16c7051959011dfbd70526e158\"");
        assert_eq!(scrub(&with_hash), with_hash);
        // A 41-digit run is no account either.
        let long = format!("0x{}", "a".repeat(41));
        assert_eq!(scrub(&long), long);
        // Two in a row, and non-ASCII around them.
        assert_eq!(scrub("\u{2192}198.51.100.1 198.51.100.2\u{2190}"), "\u{2192}<ip> <ip>\u{2190}");
    }

    fn sample() -> Vec<Line> {
        let l = |ms, level, target: &str, words: &str| Line::new(Some(ms), level, target, words.to_string());
        vec![
            l(NOV1_MS, Level::Info, "validator::run", "starting the 6529 validator release=\"0.1.0-rc.7\""),
            l(
                NOV1_MS + 1,
                Level::Info,
                "node::driver",
                "history: waiting for two peers (1 connected) peer=/ip4/198.51.100.7/tcp/4001",
            ),
            l(NOV1_MS + 2, Level::Warn, "tor_guardmgr::guard", "guard 203.0.113.9:443 is down"),
            l(NOV1_MS + 2, Level::Warn, "tor_guardmgr::guard", "guard 203.0.113.9:443 is down"),
            l(
                NOV1_MS + 3,
                Level::Info,
                "node::driver",
                "cycle 20757: key x signed for 0xabababababababababababababababababababab\nand a second line",
            ),
        ]
    }

    #[test]
    fn the_data() {
        let lines = sample();
        let held = |lines: &[Line], whole| Held { lines: lines.to_vec(), whole };
        let v: serde_json::Value =
            serde_json::from_str(&data_json(&held(&lines, true), "Connecting to Tor: 40%", 42, None)).unwrap();
        assert_eq!(v["version"], "42");
        assert_eq!(v["summary"], "Connecting to Tor: 40%");
        assert_eq!(v["state"], "ok");
        assert_eq!((v["more"].as_bool(), v["whole"].as_bool()), (Some(false), Some(true)));
        assert_eq!(v["first"], NOV1_MS);
        assert!(v.get("why").is_none());
        let rows = v["lines"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[2]["l"], "warn");
        assert_eq!(rows[2]["p"], "tor");
        assert_eq!(rows[2]["i"], false);
        assert_eq!(rows[2]["g"], "tor_guardmgr::guard");
        assert_eq!(rows[0]["ms"], NOV1_MS);
        // The fold key, the same for the two guard lines; the run's start;
        // the words as shown only where they differ.
        for (row, line) in rows.iter().zip(&lines) {
            assert_eq!(row["f"], fold_key(line));
            assert!(row.get("d").is_none());
        }
        assert_eq!(rows[2]["f"], rows[3]["f"]);
        assert_ne!(rows[1]["f"], rows[2]["f"]);
        assert_eq!(rows[0]["s"], true);
        assert!(rows[1..].iter().all(|r| r.get("s").is_none()));
        let waits = [Line::new(Some(1), Level::Warn, "tor_guardmgr::guard", "Retrying in 1m 59s 999ms 990us.".into())];
        let w: serde_json::Value = serde_json::from_str(&data_json(&held(&waits, false), "", 1, None)).unwrap();
        assert_eq!(w["lines"][0]["t"], "Retrying in 1m 59s 999ms 990us.");
        assert_eq!(w["lines"][0]["d"], "Retrying in 2 min.");
        assert_eq!(w["whole"], false);
        // The screen shows the words as they are; only the report scrubs.
        assert!(rows[2]["t"].as_str().unwrap().contains("203.0.113.9"));
        // Keys are unique, and the same on the next read.
        let ks: Vec<&str> = rows.iter().map(|r| r["k"].as_str().unwrap()).collect();
        let mut unique = ks.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), ks.len());
        assert!(ks[3].ends_with("-2") && ks[3].starts_with(ks[2]));
        let again: serde_json::Value =
            serde_json::from_str(&data_json(&held(&lines[1..], false), "", 43, None)).unwrap();
        assert_eq!(again["lines"][0]["k"], rows[1]["k"]);
        // A line that grows by a continuation keeps its key.
        let mut grown = lines.clone();
        grown[4].text.push_str("\nand a third");
        let (a, b): (Vec<&Line>, Vec<&Line>) = (grown.iter().collect(), lines.iter().collect());
        assert_eq!(keys(&a)[4], keys(&b)[4]);

        // At most the last MAX_LINES.
        let many: Vec<Line> =
            (0..MAX_LINES as u64 + 7).map(|n| Line::new(Some(n), Level::Info, "x", format!("n{n}"))).collect();
        let v: serde_json::Value = serde_json::from_str(&data_json(&held(&many, true), "", 1, None)).unwrap();
        assert_eq!(v["more"], true);
        // Not whole: the screen holds less than was read.
        assert_eq!(v["whole"], false);
        assert_eq!(v["lines"].as_array().unwrap().len(), MAX_LINES);
        assert_eq!(v["lines"][0]["t"], "n7");

        for (u, state) in [
            (Unreadable::Missing, "missing"),
            (Unreadable::Forbidden(PathBuf::from(r"C:\ProgramData\6529-validator\logs")), "forbidden"),
            (Unreadable::Other("disk on fire".into()), "other"),
        ] {
            let v: serde_json::Value = serde_json::from_str(&data_json(&held(&lines, true), "", 7, Some(&u))).unwrap();
            assert_eq!(v["state"], state);
            assert_eq!(v["lines"].as_array().unwrap().len(), 0);
            assert_eq!((v["more"].as_bool(), v["whole"].as_bool()), (Some(false), Some(false)));
        }
        let v: serde_json::Value =
            serde_json::from_str(&data_json(&Held::default(), "", 7, Some(&Unreadable::Other("disk on fire".into()))))
                .unwrap();
        assert_eq!(v["why"], "disk on fire");
        let same: serde_json::Value = serde_json::from_str(&same_json("Tor: 60%")).unwrap();
        assert_eq!(same, serde_json::json!({ "same": true, "summary": "Tor: 60%" }));
    }

    #[test]
    fn the_answers() {
        let dir = temp("answer");
        let (mime, body) = answer("/log/data", "", &dir, "S").unwrap();
        assert_eq!(mime, "application/json");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v["state"].as_str(), v["summary"].as_str()), (Some("missing"), Some("S")));
        std::fs::write(dir.join(LOG_FILE), "2026-11-01T11:56:35Z  WARN node::core: from 192.0.2.1\n").unwrap();
        let (_, body) = answer("/log/data", "", &dir, "").unwrap();
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["state"], "ok");
        assert_eq!(v["lines"].as_array().unwrap().len(), 1);
        let version = v["version"].as_str().unwrap().to_string();
        let (_, same) = answer("/log/data", &format!("v={version}"), &dir, "S2").unwrap();
        assert_eq!(same, same_json("S2"));
        let (_, other) = answer("/log/data", "v=1", &dir, "").unwrap();
        assert!(other.contains("\"lines\""));
        let (mime, text) = answer("/log/copy", "level=all&part=all&q=", &dir, "").unwrap();
        assert!(mime.starts_with("text/plain"));
        assert!(
            text.starts_with("The validator service's log, every line: 1 line,")
                && text.contains("WARN  node::core: from <ip>"),
            "{text}"
        );
        for gone in ["/log/report", "/log", "/screen"] {
            assert!(answer(gone, "", &dir, "").is_none(), "{gone}");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_screen() {
        let html = page(
            r#"C:\ProgramData\6529-validator\logs<&>"#,
            &crate::pages::Ctx::new(crate::pages::Os::Windows, String::new()),
        );
        assert!(html.starts_with("<!doctype html>"));
        assert!(html.contains(r"<code>C:\ProgramData\6529-validator\logs&lt;&amp;&gt;</code>"));
        // The headline: 8 words at most, ending with a full stop.
        assert!(HEADLINE.ends_with('.') && HEADLINE.split_whitespace().count() <= 8);
        assert!(html.contains(&format!("<h1>{HEADLINE}</h1>")));
        // The buttons and their words.
        for label in [
            "Open the log folder",
            "Back",
            "Important",
            "Warnings",
            "Everything",
            "Last 5,000 lines",
            "Last hour",
            "Since the last restart",
            "Today",
            "Choose times",
            "Copy this range",
            "All",
            "Validator",
            "Tor",
            "Peers",
            "Ethereum",
            "Updates",
        ] {
            assert!(html.contains(&format!(">{label}</button>")), "{label}");
        }
        for word in html.split("data-say=\"").skip(1) {
            assert!(is_word(word.split('"').next().unwrap()));
        }
        assert!(!is_word("start") && crate::pages::is_word("open-logs"), "the screens open the log folder too");
        for word in body("x").split("data-part=\"").skip(1) {
            let w = word.split('"').next().unwrap();
            assert!(w.is_empty() || Part::from_word(w).is_some(), "{w}");
        }
        // Every element the script asks for is on the screen, and every note it shows.
        for id in JS.split("$(\"").skip(1).map(|s| s.split('"').next().unwrap()) {
            assert!(html.contains(&format!("id=\"{id}\"")), "{id}");
        }
        for note in ["missing", "forbidden", "other", "empty", "calm", "out", "order", "none"] {
            assert!(html.contains(&format!("data-note=\"{note}\"")), "{note}");
            assert!(JS.contains(&format!("\"{note}\"")) || ["missing", "forbidden", "other"].contains(&note), "{note}");
        }
        // Report a problem is in the bar's ≡ and the footer, and its report is
        // the bug report: neither shows twice here.
        assert!(!body("x").contains("report-problem") && !body("x").contains("bug report"));
        // The action buttons: 4 words at most, starting with a verb.
        // One copy (owner: one Copy button for exactly that range).
        assert_eq!(body("x").matches(">Copy this range</button>").count(), 1);
        assert_eq!(body("x").matches(">Copy").count(), 1);
        assert!(JS.contains(&format!("CHOOSE_DAYS = {CHOOSE_DAYS};")));
        for label in ["Open the log folder", "Copy this range"] {
            assert!(
                label.split_whitespace().count() <= 4
                    && ["Copy", "Open", "Report"].iter().any(|v| label.starts_with(v))
            );
        }
        // The levels and ranges the script knows are the screen's, and its
        // limits and level tags are the app's.
        for (show, _) in LEVELS {
            assert!(html.contains(&format!("data-level=\"{}\"", show.word())));
        }
        assert!(
            JS.contains("st.show === \"all\"")
                && JS.contains("st.show === \"warnings\"")
                && JS.contains("st.show === \"important\"")
        );
        for (w, label) in &WHENS[1..] {
            assert!(
                html.contains(&format!("data-when=\"{w}\"")) && JS.contains(&format!("st.when === \"{w}\"")),
                "{w}"
            );
            assert!(html.contains(&format!("<option value=\"{w}\">{label}</option>")), "{w}");
        }
        // The time zone, said once above the lines; and a selection copies
        // the words with the addresses taken out, durations with their
        // rounded figure.
        assert_eq!(html.matches("Times are your computer's; copies use UTC.").count(), 1);
        assert!(JS.contains("(l.y != null ? l.y : l.c != null ? l.c : l.t)"));
        assert!(JS.contains(&format!("HOLD = {MAX_LINES}, READS = {RANGE_LINES}")));
        for l in [Level::Error, Level::Warn, Level::Info, Level::Debug, Level::Trace] {
            assert!(JS.contains(&format!("{}: \"{}\"", l.word(), l.tag())), "{l:?}");
        }
        // The script's names for parts and levels are the data's.
        for p in Part::ALL {
            assert!(JS.contains(&format!("{}: \"{}\"", p.word(), p.label())), "{p:?}");
        }
        for l in [Level::Error, Level::Warn] {
            assert!(JS.contains(&format!("{}: ", l.word())));
        }
        // Words: no filler, the owner's name for the background part.
        let words = format!("{}{JS}", body("x")).to_lowercase();
        for banned in [
            "seamless",
            "robust",
            "leverage",
            "delve",
            "crucial",
            "essential",
            "comprehensive",
            "effortless",
            "empower",
            "streamline",
            "ensure",
            "simply",
            "just ",
        ] {
            assert!(!words.contains(banned), "{banned}");
        }
        assert!(html.contains("The validator service writes it in"));
        // Nothing the screen loads from elsewhere: its own font and inline
        // data only (the app's CSP).
        assert!(html.match_indices("http").all(|(i, _)| html[i..].starts_with("http://www.w3.org/")));
        assert!(asset("/fonts/SourceCodePro-Regular.woff2").is_some_and(|(_, b)| b.starts_with(b"wOF2")));
        assert!(asset("/fonts/x").is_none());
    }

    /// Writes the Log screen with sample lines to `$LOGVIEW_RENDERS`, one
    /// HTML file per state, for headless Chrome to draw:
    /// `LOGVIEW_RENDERS=renders/log cargo test -p validator-app --lib logview::tests::renders -- --ignored`.
    #[test]
    #[ignore = "writes HTML files for renders"]
    fn renders() {
        let Some(out) = std::env::var_os("LOGVIEW_RENDERS").map(PathBuf::from) else { return };
        std::fs::create_dir_all(&out).unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        // A day that starts at 08:00 UTC today, after yesterday's run.
        let today = now / 86_400_000 * 86_400_000;
        let ts = |ms: u64| format!("{}417Z", &utc_ms(ms)[..23]);
        let onion = format!("{}{}", "pq7a4mzwtk3xbn5vcl2hge6dj4ry", "fusq3ozk7a2xbnmw5vtl4ehgcyqd");
        let peer = |n: u32| format!("/ip4/198.51.100.{n}/tcp/4001");
        let mut old = String::new();
        let mut cur = String::new();
        let mut svc = String::new();
        let put = |into: &mut String, at: u64, rest: &str| into.push_str(&format!("{}  {rest}\n", ts(at)));
        let y = today - 86_400_000 + 9 * 3_600_000;
        svc.push_str(&format!("unix {} started validator run (pid 4100)\n", y / 1000));
        put(&mut old, y + 307, "INFO validator::run: starting the 6529 validator release=\"0.1.0-rc.7\" rule=\"tdh-v1.4\" network=6529-validator-1 mode=Home data=C:\\ProgramData\\6529-validator");
        put(&mut old, y + 309, "INFO validator::run: configuration tor=true tor_ethereum=true tor_fetches=true execution=publicnode, drpc, blast, flashbots beacon=publicnode-beacon, lodestar own_node=false history=Network ui=true");
        put(
            &mut old,
            y + 336,
            "INFO tor_memquota::mtracker: Memory quota tracking initialised max=8.00 GiB low_water=6.00 GiB",
        );
        put(&mut old, y + 2_632, "INFO validator::run: the local UI and API are up address=127.0.0.1:27183");
        put(&mut old, y + 2_633, "INFO validator::run: the validator is running; Ctrl-C stops it");
        put(&mut old, y + 600_000, "WARN node_net::network: Tor bootstrap: no usable guard after 10 minutes");
        put(&mut old, y + 600_400, "ERROR validator::run: the validator stops: Tor could not connect within 10 minutes. Check this network allows Tor, or add bridges in Settings exit_code=3");
        svc.push_str(&format!("unix {} validator run exited with code 3\n", (y + 601_000) / 1000));
        let y2 = y + 660_000;
        svc.push_str(&format!("unix {} started validator run (pid 4242)\n", y2 / 1000));
        put(&mut old, y2 + 210, "INFO validator::run: starting the 6529 validator release=\"0.1.0-rc.7\" rule=\"tdh-v1.4\" network=6529-validator-1 mode=Home data=C:\\ProgramData\\6529-validator");
        put(&mut old, y2 + 2_400, "INFO validator::run: the local UI and API are up address=127.0.0.1:27183");
        put(&mut old, y2 + 2_401, "INFO validator::run: the validator is running; Ctrl-C stops it");
        put(&mut old, y2 + 41_000, "INFO validator::run: Tor is connected");
        put(
            &mut old,
            y2 + 52_000,
            &format!("INFO node_net::network: onion: the address answers again onion={onion}.onion"),
        );
        for (n, at) in (0..14u32).zip((0..).map(|k: u64| y2 + 60_000 + k * 47_000)) {
            put(&mut old, at, &format!("INFO node::driver: history: waiting for two peers to serve the history of a STRONG cycle ({} connected); if it stays this way, add the address of a validator someone else runs", n.min(1)));
        }
        put(
            &mut old,
            y2 + 800_000,
            "INFO node::driver: cycle 20757 waits for an Ethereum server that answers and passes the checks",
        );
        put(&mut old, y2 + 1_400_000, &format!("WARN node_net::network: 3 pings in a row failed on a connection to this peer (timeout); closing it peer={}", peer(23)));
        put(
            &mut old,
            y2 + 1_500_000,
            "INFO node::driver: cycle 20757 computed: root 0x5e1f…a04c, 4210 identities, total TDH 91828301, 41.2 s",
        );
        put(
            &mut old,
            y2 + 1_500_100,
            "INFO node::driver: cycle 20757: the two TDH programs agree (core 18211 ms, program B 20977 ms)",
        );
        put(&mut old, y2 + 1_500_200, "INFO node::driver: cycle 20757: key validator-1 signed root 0x5e1f…a04c");
        put(
            &mut old,
            y2 + 3_600_000,
            "INFO validator::update: release list 12: 0.1.0-rc.7 is the newest release for this build",
        );
        put(&mut old, y2 + 30_000_000, "INFO validator::run: stopping (Windows is shutting down)");
        put(&mut old, y2 + 30_001_200, "INFO validator::run: stopped");
        svc.push_str(&format!("unix {} stopped by the service manager\n", (y2 + 30_002_000) / 1000));
        let t = today + 8 * 3_600_000;
        svc.push_str(&format!("unix {} started validator run (pid 5120)\n", t / 1000));
        put(&mut cur, t + 307, "INFO validator::run: starting the 6529 validator release=\"0.1.0-rc.7\" rule=\"tdh-v1.4\" network=6529-validator-1 mode=Home data=C:\\ProgramData\\6529-validator");
        put(&mut cur, t + 309, "INFO validator::run: configuration tor=true tor_ethereum=true tor_fetches=true execution=publicnode, drpc, blast, flashbots beacon=publicnode-beacon, lodestar own_node=false history=Network ui=true");
        put(&mut cur, t + 1_634, "WARN node::core: This validator could not find its country. That's fine: it publishes none. To publish one, add `country = \"US\"` (your two-letter code) under `[location]` in config.toml, set `publish_country = true` there, and restart. level=AL4 code=\"LOCATION\"");
        put(&mut cur, t + 2_632, "INFO validator::run: the local UI and API are up address=127.0.0.1:27183");
        put(&mut cur, t + 2_633, "INFO validator::run: the validator is running; Ctrl-C stops it");
        put(&mut cur, t + 21_000, "INFO validator::run: Tor is connected");
        for k in 0..9u64 {
            put(&mut cur, t + 30_000 + k * 31_000, &format!("INFO node::driver: history: waiting for two peers to serve the history of a STRONG cycle ({} connected)", k.min(1)));
            if k % 3 == 1 {
                put(
                    &mut cur,
                    t + 30_500 + k * 31_000,
                    &format!("INFO node::inbound: grant 0x9c1d…{k}e2 taken from a peer"),
                );
            }
        }
        put(&mut cur, t + 400_000, "WARN libp2p_gossipsub::behaviour: Not publishing a message that has already been published message_id=c703c3d4052d17e45c8d199e803051fce61ea340");
        put(
            &mut cur,
            t + 460_000,
            "INFO node::driver: the data source does not answer: no Ethereum server answered through Tor within 60 s",
        );
        put(&mut cur, t + 470_000, "WARN node::books: alert AL2 SOURCE: No Ethereum server answered through Tor for 10 minutes. The validator keeps trying.");
        put(&mut cur, t + 520_000, "INFO node::driver: the data source answers again");
        put(
            &mut cur,
            t + 600_000,
            "INFO validator::update: release list 12: 0.1.0-rc.7 is the newest release for this build",
        );
        put(
            &mut cur,
            t + 700_000,
            &format!(
                "INFO node::driver: cycle 20758: key validator-1 signed root 0x7c2e…9b1d for 0x{}",
                "ab12".repeat(10)
            ),
        );
        let data_dir = temp("renders");
        std::fs::write(data_dir.join(OLD_LOG_FILE), &old).unwrap();
        std::fs::write(data_dir.join(LOG_FILE), &cur).unwrap();
        std::fs::write(data_dir.join(SERVICE_LOG_FILE), &svc).unwrap();
        let lines = read_tail(&data_dir, TAIL_BYTES).unwrap();
        let _ = std::fs::remove_dir_all(&data_dir);
        let held = |lines: &[Line]| Held { lines: lines.to_vec(), whole: true };
        let summary = "Running since 08:00. Tor is connected; 1 peer of the 2 the history needs.";
        let font = |path: &str| {
            let (_, bytes) = crate::pages::asset(path).or_else(|| asset(path)).unwrap();
            base64(bytes)
        };
        let fonts = format!(
            "<style>@font-face {{ font-family: \"Montserrat\"; src: url(data:font/woff2;base64,{}) format(\"woff2\"); font-weight: 100 900; }}\
@font-face {{ font-family: \"Validator Mono\"; src: url(data:font/woff2;base64,{}) format(\"woff2\"); font-weight: 400; }}</style></head>",
            font("/fonts/Montserrat-Variable.woff2"),
            font("/fonts/SourceCodePro-Regular.woff2")
        );
        let dir = r"C:\ProgramData\6529-validator\logs";
        let shots: [(&str, String, &str); 5] = [
            ("important", data_json(&held(&lines), summary, 1, None), ""),
            ("everything", data_json(&held(&lines), summary, 1, None), "document.querySelector('[data-level=all]').click();"),
            ("ethereum", data_json(&held(&lines), summary, 1, None), "document.querySelector('[data-level=all]').click(); document.querySelector('[data-part=ethereum]').click();"),
            ("forbidden", data_json(&Held::default(), "", 1, Some(&Unreadable::Forbidden(PathBuf::from(dir)))), ""),
            ("missing", data_json(&Held::default(), "", 1, Some(&Unreadable::Missing)), ""),
        ];
        for (name, data, then) in shots {
            let stub = format!(
                "<script>const SAMPLE = {data}; window.fetch = async (u) => ({{ ok: true, json: async () => (String(u).includes(\"v=\") ? {{ same: true, summary: SAMPLE.summary }} : SAMPLE), text: async () => \"\" }});\
window.addEventListener(\"load\", () => setTimeout(() => {{ {then} }}, 50));</script><script>"
            );
            let html = page(dir, &crate::pages::Ctx::new(crate::pages::Os::Windows, String::new()))
                .replacen("</head>", &fonts, 1)
                .replacen("<script>", &stub, 1);
            std::fs::write(out.join(format!("log-{name}.html")), html).unwrap();
        }
        // The live check (`--dump-dom`): the log grows by 3 lines, then 2.
        // The reader scrolls up before the first growth and must stay
        // there, then goes to the end and must follow it.
        let n = lines.len();
        let (a, b, c) = (
            data_json(&held(&lines[..n - 5]), "S1", 1, None),
            data_json(&held(&lines[..n - 2]), "S3", 3, None),
            data_json(&held(&lines), "S4", 4, None),
        );
        let stub = format!(
            "<script>const A = {a}, B = {b}, C = {c}; let polls = 0, asked = []; window.__report = \"\";\
window.fetch = async (u) => {{ u = String(u); asked.push(u); if (u.startsWith(\"/log/copy\")) {{ window.__report = u; return {{ ok: true, text: async () => \"REPORT\" }}; }}\
polls++; const d = polls === 1 ? A : polls === 2 ? {{ same: true, summary: \"S2\" }} : polls === 3 ? B : C; return {{ ok: true, json: async () => d }}; }};\
const out = {{}}; const L = () => document.getElementById(\"log-list\");\
const end = () => {{ const l = L(); return l.scrollHeight - l.scrollTop - l.clientHeight < 8; }};\
const rows = () => L().querySelectorAll(\".log-row\").length;\
window.addEventListener(\"load\", () => {{\
setTimeout(() => {{ document.querySelector('[data-level=all]').click(); }}, 50);\
setTimeout(() => {{ out.first = rows(); out.firstEnd = end(); out.summary1 = document.getElementById(\"log-summary\").textContent; L().scrollTop = 0; }}, 1000);\
setTimeout(() => {{ out.summary2 = document.getElementById(\"log-summary\").textContent; out.same = rows(); }}, 3000);\
setTimeout(() => {{ out.grown = rows(); out.stayed = L().scrollTop; out.summary3 = document.getElementById(\"log-summary\").textContent; L().scrollTop = L().scrollHeight; }}, 5000);\
setTimeout(() => {{ out.grownAgain = rows(); out.followed = end(); out.polls = polls; document.getElementById(\"log-search\").value = \"history\"; document.getElementById(\"log-search\").dispatchEvent(new Event(\"input\")); }}, 7000);\
setTimeout(() => {{ out.searched = rows(); out.count = document.getElementById(\"log-count\").textContent; document.getElementById(\"log-copy-range\").click(); }}, 7500);\
setTimeout(() => {{ out.copy = document.getElementById(\"log-copy-range\").textContent; out.report = window.__report; }}, 8000);\
setTimeout(() => {{ out.copyAfter = document.getElementById(\"log-copy-range\").textContent; out.rows = {n}; const p = document.createElement(\"pre\"); p.id = \"result\"; p.textContent = JSON.stringify(out); document.body.append(p); }}, 10500);\
}});</script><script>"
        );
        let html =
            page(dir, &crate::pages::Ctx::new(crate::pages::Os::Windows, String::new())).replacen("<script>", &stub, 1);
        std::fs::write(out.join("log-live.html"), html).unwrap();
    }

    #[test]
    fn important_is_what_a_holder_acts_on() {
        let w = |target: &str, words: &str| Line::new(None, Level::Warn, target, words.into());
        // Arti's and libp2p's own retries: Warnings and Everything only.
        for l in [
            w("tor_guardmgr::guard", "Could not connect to guard [scrubbed]. Retrying in 29s 999ms 990us 600ns."),
            w("tor_guardmgr::guard", "Could not connect to guard [scrubbed]. Next retry time unknown."),
            w("tor_guardmgr::guard", "Questionable guard: 32.5% of circuits died under mysterious circumstances."),
            w("tor_circmgr::mgr", "All tunnel attempts failed due to timeout"),
            w("tor_dirmgr", "We failed 6 times to bootstrap a directory. We're going to give up."),
            w(
                "arti_client::client",
                "Attempted a reconfigure, but failed. The client will continue to run in an inconsistent state.",
            ),
            w("libp2p_swarm", "Connection attempt to peer failed"),
            Line::new(None, Level::Error, "libp2p_kad::behaviour", "Bootstrap failed".into()),
        ] {
            assert!(!l.important && l.shows(Show::Warnings) && l.shows(Show::Everything), "{}", l.text);
        }
        // The Arti lines that ask for the holder.
        for l in [
            Line::new(None, Level::Error, "arti_client::protostatus", "At least one protocol not implemented by this version of Arti (Relay=5) is listed as required for clients, as of 2026-11-01T00:00:00Z.\nThis version of Arti may not work correctly on the Tor network; please upgrade.".into()),
            Line::new(None, Level::Error, "tor_circmgr", "Problem with state lock file: the lock is held by another process".into()),
        ] {
            assert!(l.important, "{}", l.text);
        }
        // An info line with the same words is no warning.
        let recommended = Line::new(
            None,
            Level::Info,
            "arti_client::protostatus",
            "At least one protocol not implemented by this version of Arti (x) is listed as recommended for clients"
                .into(),
        );
        assert!(!recommended.important && !recommended.shows(Show::Warnings));
        // The validator's own routine warnings, and a note as earlier releases
        // wrote one: Warnings and Everything only.
        for l in [
            w("node_net::network", "sync server failed: the peer closed the stream peer=x protocol=/6529/history/1"),
            w("node_net::torspeed", "Tor speed test: it ended without a result"),
            w("validator::run", "the page's port 6539 is in use; trying another"),
            w("node::core", "This validator could not find its country. level=AL4 code=\"LOCATION\""),
        ] {
            assert!(!l.important && l.shows(Show::Warnings), "{}: {}", l.target, l.text);
        }
        // The validator's own warnings: its crates, its state machines, words
        // without a target.
        for l in [
            w("node_net::network", "Tor bootstrap: no usable guard after 10 minutes"),
            w("p2p::tor", "Tor can't read its saved state (x), and there is no record to set aside"),
            w("sm", "illegal transition machine=cycle from=Signed event=Sign"),
            w("node_outbound::comparator", "6529.io disagrees with this validator on 3 accounts"),
            w("", "a line without a target"),
        ] {
            assert!(l.important, "{}: {}", l.target, l.text);
        }
    }

    #[test]
    fn own_targets_are_the_workspace_crates() {
        let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut names = Vec::new();
        for e in std::fs::read_dir(&crates).unwrap() {
            let Ok(toml) = std::fs::read_to_string(e.unwrap().path().join("Cargo.toml")) else { continue };
            let package = toml.split("[package]").nth(1).unwrap_or("");
            let name =
                package.lines().find_map(|l| l.trim().strip_prefix("name = \"")).and_then(|n| n.strip_suffix('"'));
            names.push(name.unwrap().replace('-', "_"));
        }
        assert!(names.len() >= 20, "{names:?}");
        for n in &names {
            assert!(OWN.contains(&n.as_str()), "{n} is a crate of the validator's: add it to OWN");
        }
        assert!(OWN.contains(&node_api::sm::TARGET), "the state machines' target");
        // No pattern takes in a library's target.
        for lib in ["arti_client", "tor_guardmgr::guard", "libp2p_swarm", "nodex", "p2pd", "hyper_util"] {
            assert!(!OWN.iter().any(|t| target_matches(t, lib)), "{lib}");
        }
        for (t, _) in TOR_LINES {
            assert!(is_target(t) && !OWN.iter().any(|o| target_matches(o, t)), "{t}");
        }
    }

    #[test]
    fn ranges_in_the_query() {
        assert_eq!(parse_range(""), Range::default());
        assert_eq!(parse_range("level=all&from=restart").from, Some(Since::Restart));
        assert_eq!(
            parse_range("?from=1793534195634&to=1793537795634"),
            Range { from: Some(Since::Ms(1_793_534_195_634)), to_ms: Some(1_793_537_795_634) }
        );
        assert_eq!(parse_range("from=yesterday&to=x"), Range::default());
        assert!(parse_open("").is_empty() && parse_open("open=").is_empty());
        let open = parse_open("level=all&open=00ab12cd34ef5678,1111222233334444-2&open=aaaabbbbccccdddd");
        let mut open: Vec<String> = open.into_iter().collect();
        open.sort();
        assert_eq!(open, ["00ab12cd34ef5678", "1111222233334444", "aaaabbbbccccdddd"]);
    }

    fn at(ms: u64, target: &str, words: &str) -> Line {
        Line::new(Some(ms), Level::Info, target, words.into())
    }

    #[test]
    fn runs_and_ranges() {
        let lines = vec![
            at(1_000, SERVICE_TARGET, "started validator run (pid 1)"),
            at(1_300, "validator::run", "starting the 6529 validator"),
            at(5_000, "node::driver", "a"),
            Line::new(None, Level::Info, "node::driver", "no time".into()),
            // A run from a terminal: no wrapper line before it.
            at(200_000, "validator::run", "starting the 6529 validator"),
            at(210_000, "node::driver", "b"),
            at(300_000, SERVICE_TARGET, "started validator run (pid 2)"),
            // More than a minute after the wrapper's line: a start of its own.
            at(400_000, "validator::run", "starting the 6529 validator"),
            at(500_000, "node::driver", "c"),
        ];
        assert_eq!(run_starts(&lines), [true, false, false, false, true, false, true, true, false]);
        assert_eq!(last_start(&lines), Some(7));
        let texts = |r: Range| in_range(&lines, &r).iter().map(|l| l.text.as_str()).collect::<Vec<_>>();
        assert_eq!(texts(Range::default()).len(), lines.len());
        assert_eq!(texts(Range { from: Some(Since::Restart), to_ms: None }), ["starting the 6529 validator", "c"]);
        assert_eq!(
            texts(Range { from: Some(Since::Ms(5_000)), to_ms: Some(210_000) }),
            ["a", "starting the 6529 validator", "b"]
        );
        // A line without a time is in a range only without a start time or an end.
        assert!(texts(Range { from: None, to_ms: Some(6_000) }).iter().all(|t| *t != "no time"));
        assert!(texts(Range { from: Some(Since::Ms(0)), to_ms: None }).iter().all(|t| *t != "no time"));
        let earlier = &lines[..4];
        assert!(in_range(earlier, &Range { from: Some(Since::Restart), to_ms: None })
            .iter()
            .any(|l| l.text == "no time"));
        // No start held: the range is every line.
        let none = &lines[2..4];
        assert_eq!(last_start(none), None);
        assert_eq!(in_range(none, &Range { from: Some(Since::Restart), to_ms: None }).len(), 2);
    }

    fn guard(ms: u64, retry: &str) -> Line {
        Line::new(
            Some(ms),
            Level::Warn,
            "tor_guardmgr::guard",
            format!("Could not connect to guard [scrubbed]. Retrying in {retry}."),
        )
    }

    #[test]
    fn repeats_fold() {
        let lines = [
            guard(NOV1_MS, "29s 999ms 990us 600ns"),
            guard(NOV1_MS + 45_000, "59s 999ms 991us 200ns"),
            guard(NOV1_MS + 90_000, "1m 59s 999ms 990us"),
            Line::new(
                Some(NOV1_MS + 91_000),
                Level::Warn,
                "tor_guardmgr::guard",
                "We have found that guard [scrubbed] is usable.".into(),
            ),
            guard(NOV1_MS + 135_000, "29s 999ms 990us 600ns"),
            Line::new(
                Some(NOV1_MS + 136_000),
                Level::Info,
                "tor_guardmgr::guard",
                "Could not connect to guard [scrubbed]. Retrying in 29s.".into(),
            ),
            Line::new(
                Some(NOV1_MS + 137_000),
                Level::Warn,
                "tor_circmgr::mgr",
                "Could not connect to guard [scrubbed]. Retrying in 29s.".into(),
            ),
        ];
        let all: Vec<&Line> = lines.iter().collect();
        let rows = fold(&all);
        assert_eq!(rows.iter().map(|r| r.count).collect::<Vec<_>>(), [3, 1, 1, 1, 1]);
        assert_eq!((rows[0].line.unix_ms, rows[0].last_ms), (Some(NOV1_MS), Some(NOV1_MS + 90_000)));
        assert_eq!(rows[0].repeated(), " (repeated 3 times until 11:58:05 UTC)");
        assert_eq!(rows[1].repeated(), "");
        // Two lines that take turns are two rows, each where it first came.
        // Only a line new to these lines ends the rows a line may join.
        let k = |words: &str, at: u64| Line::new(Some(NOV1_MS + at * 1000), Level::Warn, "x", words.into());
        let turns = [k("a", 0), k("b", 1), k("a", 2), k("b", 3), k("a", 4), k("c", 5), k("a", 6), k("b", 7), k("a", 8)];
        let turns: Vec<&Line> = turns.iter().collect();
        let got: Vec<(&str, usize)> = fold(&turns).iter().map(|r| (r.line.text.as_str(), r.count)).collect();
        assert_eq!(got, [("a", 1), ("b", 2), ("a", 2), ("c", 1), ("a", 2), ("b", 1)]);
        let after: Vec<Option<u64>> = fold(&turns).iter().map(|r| r.last_ms).collect();
        assert_eq!(after[2], Some(NOV1_MS + 4_000));
        // Fold what the view shows: without the line between them, the
        // four guard warnings are one row.
        let warns: Vec<&Line> = lines
            .iter()
            .filter(|l| l.text.contains("Retrying") && l.level == Level::Warn && l.target.starts_with("tor_guardmgr"))
            .collect();
        assert_eq!(fold(&warns).len(), 1);
        assert_eq!(fold(&warns)[0].count, 4);
        // A row that runs into the next day says the date.
        let late = [guard(NOV1_MS, "29s"), guard(NOV1_MS + 86_400_000, "29s")];
        let late: Vec<&Line> = late.iter().collect();
        assert_eq!(fold(&late)[0].repeated(), " (repeated 2 times until 2026-11-02 11:56:35 UTC)");
        let untimed =
            [Line::new(None, Level::Info, "x", "a 1".into()), Line::new(None, Level::Info, "x", "a 2".into())];
        let untimed: Vec<&Line> = untimed.iter().collect();
        assert_eq!(fold(&untimed)[0].repeated(), " (repeated 2 times)");
        // What varies: numbers, durations, scrubbed addresses, peer IDs.
        let same = [
            (
                "3 pings failed peer=/ip4/198.51.100.7/tcp/4001/p2p/12D3KooWA1",
                "3 pings failed peer=/ip4/203.0.113.9/tcp/4001/p2p/12D3KooWB2",
            ),
            ("cycle 20757 waits for peers (0 connected)", "cycle 20758 waits for peers (1 connected)"),
            ("took 41.2 s", "took 9 s"),
            ("grant 0x9c1d…1e2 taken", "grant 0x7a3f…c91e taken"),
        ];
        for (a, b) in same {
            let (a, b) = (at(1, "node", a), at(2, "node", b));
            assert_eq!(fold_key(&a), fold_key(&b), "{} / {}", a.text, b.text);
        }
        let differ = [
            ("history: waiting for two peers", "history: waiting for one peer"),
            ("cycle 1 signed", "cycle 1 computed"),
        ];
        for (a, b) in differ {
            assert_ne!(fold_key(&at(1, "node", a)), fold_key(&at(2, "node", b)), "{a} / {b}");
        }
        assert_ne!(fold_key(&at(1, "node", "x")), fold_key(&at(1, "node::driver", "x")));
        // Only the first line of words counts.
        assert_eq!(fold_key(&at(1, "node", "panic\nat a")), fold_key(&at(2, "node", "panic\nat b")));
        assert!(lines.iter().all(|l| fold_key(l) < 1 << 53));
    }

    #[test]
    fn durations_show_rounded() {
        let ns = |s: f64| (s * 1e9).round() as u128;
        for (n, words) in [
            (0, "0 s"),
            (600, "600 ns"),
            (999, "999 ns"),
            (1_000, "1 \u{b5}s"),
            (990_600, "991 \u{b5}s"),
            (999_499, "999 \u{b5}s"),
            (12_000_000, "12 ms"),
            (999_400_000, "999 ms"),
            (ns(1.0), "1 s"),
            (ns(1.54), "1.5 s"),
            (ns(9.94), "9.9 s"),
            (ns(9.96), "10 s"),
            (ns(29.999_990_6), "30 s"),
            (ns(59.4), "59 s"),
            (ns(60.0), "1 min"),
            (ns(125.012), "2 min 5 s"),
            (ns(3_599.0), "59 min 59 s"),
            (ns(3_600.0), "1 h"),
            (ns(3_870.0), "1 h 5 min"),
            (ns(86_399.0), "1 day"),
            (ns(86_400.0), "1 day"),
            (ns(93_600.0), "1 day 2 h"),
            (ns(3.0 * 86_400.0 + 5.0 * 3_600.0), "3 days 5 h"),
        ] {
            assert_eq!(duration_words(n), words, "{n} ns");
        }
        for (raw, shown) in [
            ("Retrying in 29s 999ms 990us 600ns.", "Retrying in 30 s."),
            ("after 2m 5s 12ms", "after 2 min 5 s"),
            ("in 1m 59s 999ms 990us 100ns", "in 2 min"),
            ("took 1h 4m 30s", "took 1 h 5 min"),
            ("for 1day 2h 3m", "for 1 day 2 h"),
            ("for 3days 5h", "for 3 days 5 h"),
            ("in 1.5s", "in 1.5 s"),
            ("in 150ms", "in 150 ms"),
            ("in 250\u{b5}s and 90ns", "in 250 \u{b5}s and 90 ns"),
            ("(in 29s 999ms)", "(in 30 s)"),
            ("a=1s,b=2s", "a=1 s,b=2 s"),
            ("2 tries: 29s 999ms 990us 600ns, then 59s 999ms 991us 200ns", "2 tries: 30 s, then 1 min"),
        ] {
            assert_eq!(display(raw).as_deref(), Some(shown), "{raw}");
        }
        // Nothing to round: no display text.
        for same in [
            "took 41.2 s, 18211 ms in all",
            "max=8.00 GiB low_water=6.00 GiB",
            "release 0.1.0-rc.7 rule tdh-v1.4",
            "peer 12D3KooWQx3Fh7 at /ip4/192.0.2.1/tcp/4001",
            "waits 5m, then 2h",
            "x29s and 29sx and 1.5.2s",
            "cycle 20757 at 11:56:35",
            "",
        ] {
            assert_eq!(display(same), None, "{same}");
        }
    }

    /// Copies keep each duration as written and add the screen's rounded
    /// figure in brackets (owner, 10 Nov 2026); the report keeps the words
    /// as written.
    #[test]
    fn copies_keep_durations_with_the_screens_figure() {
        for (raw, copy) in [
            ("Retrying in 29s 999ms 990us 600ns.", "Retrying in 29s 999ms 990us 600ns (30 s)."),
            (
                "2 tries: 29s 999ms 990us 600ns, then 59s 999ms 991us 200ns",
                "2 tries: 29s 999ms 990us 600ns (30 s), then 59s 999ms 991us 200ns (1 min)",
            ),
            ("after 2m 5s 12ms", "after 2m 5s 12ms (2 min 5 s)"),
            ("in 250\u{b5}s and 90ns", "in 250\u{b5}s and 90ns"),
            ("in 1.5s", "in 1.5s"),
            ("waits 5m, then 2h", "waits 5m, then 2h"),
            ("cycle 20757 at 11:56:35", "cycle 20757 at 11:56:35"),
        ] {
            assert_eq!(copied(raw), copy, "{raw}");
        }
        // What a selection of rows copies (the line's y), addresses taken
        // out too; the report's words as written.
        let data = data_json(&held_sample(), "", 1, None);
        assert!(
            data.contains(r#""y":"Could not connect to guard [scrubbed]. Retrying in 29s 999ms 990us 600ns (30 s).""#),
            "{data}"
        );
        assert!(!data.contains(r#""y":"3 pings"#), "no duration, no y");
        assert_eq!(scrub("Retrying in 29s 999ms 990us 600ns."), "Retrying in 29s 999ms 990us 600ns.");
    }

    /// `n` lines a minute apart from `from`, in the text format.
    fn minutes(from: u64, n: u64, words: &str) -> String {
        (0..n).map(|k| format!("{}  INFO node::driver: {words} {k}\n", utc_ms(from + k * 60_000))).collect()
    }

    #[test]
    fn a_range_reads_further_back() {
        let dir = temp("range");
        let t0 = NOV1_MS / 1000 * 1000;
        let old = format!(
            "{}  INFO validator::run: starting the 6529 validator\n{}",
            utc_ms(t0),
            minutes(t0 + 60_000, 99, "old")
        );
        let current = minutes(t0 + 100 * 60_000, 100, "new");
        std::fs::write(dir.join(OLD_LOG_FILE), &old).unwrap();
        std::fs::write(dir.join(LOG_FILE), &current).unwrap();
        // The tail: the last 20 lines, which are all as long as the last.
        let line = current.lines().last().unwrap().len() as u64 + 1;
        let tail = 20 * line;
        let read = |r: Range, max_lines| read_back(&dir, &r, tail, 64 * tail, max_lines).unwrap();
        // No start: the tail.
        let h = read(Range::default(), 1000);
        assert_eq!((h.lines.len(), h.whole), (20, false));
        // A start inside the tail reads no further.
        let h = read(Range { from: Some(Since::Ms(t0 + 190 * 60_000)), to_ms: None }, 1000);
        assert_eq!(h.lines.len(), 20);
        // A start before it reads back into validator.old.log, to the start.
        let h = read(Range { from: Some(Since::Ms(t0 + 50 * 60_000)), to_ms: None }, 1000);
        assert!(h.lines.len() > 150 && h.lines.iter().any(|l| l.text == "old 49"), "{}", h.lines.len());
        let h = read(Range { from: Some(Since::Ms(t0 - 60_000)), to_ms: None }, 1000);
        assert_eq!((h.lines.len(), h.whole), (200, true));
        assert_eq!(h.lines[0].text, "starting the 6529 validator");
        // The last restart is in the old file.
        let r = Range { from: Some(Since::Restart), to_ms: None };
        let h = read(r, 1000);
        assert_eq!(in_range(&h.lines, &r).len(), 200);
        // At most max_lines, and then not whole.
        let h = read(Range { from: Some(Since::Ms(t0 - 60_000)), to_ms: None }, 150);
        assert_eq!((h.lines.len(), h.whole, h.lines[0].text.as_str()), (150, false, "old 49"));
        // read_range itself: both files are under its first read.
        let h = read_range(&dir, &Range { from: Some(Since::Ms(t0)), to_ms: None }).unwrap();
        assert_eq!((h.lines.len(), h.whole), (200, true));
        // service.log's lines older than what is held stay out.
        std::fs::write(
            dir.join(SERVICE_LOG_FILE),
            format!("unix {} started validator run (pid 1)\n", t0 / 1000 - 3600),
        )
        .unwrap();
        assert!(read(Range::default(), 1000).lines.iter().all(|l| l.target != SERVICE_TARGET));
        assert!(read_range(&dir, &Range::default()).unwrap().lines[0].target == SERVICE_TARGET);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn held_sample() -> Held {
        let mut lines = vec![
            Line::new(Some(NOV1_MS - 1_000), Level::Info, SERVICE_TARGET, "started validator run (pid 7)".into()),
            Line::new(Some(NOV1_MS), Level::Info, "validator::run", "starting the 6529 validator".into()),
        ];
        for k in 0..3 {
            lines.push(guard(NOV1_MS + 60_000 + k * 45_000, "29s 999ms 990us 600ns"));
        }
        lines.push(Line::new(
            Some(NOV1_MS + 200_000),
            Level::Warn,
            "node_net::network",
            "3 pings in a row failed peer=/ip4/198.51.100.7/tcp/4001".into(),
        ));
        lines.push(guard(NOV1_MS + 250_000, "59s 999ms 991us 200ns"));
        Held { lines, whole: true }
    }

    #[test]
    fn the_copy() {
        let held = held_sample();
        let warnings = Filter { show: Show::Warnings, ..Filter::default() };
        let c = copy(&held, &warnings, &Range::default(), &HashSet::new());
        let mut it = c.lines();
        assert_eq!(it.next(), Some("The validator service's log, warnings and errors: 5 lines, times in UTC."));
        assert_eq!(it.next(), Some("IP, onion and account addresses, peer IDs and user names are left out."));
        assert_eq!(it.next(), Some(""));
        assert_eq!(it.next(), Some("2026-11-01T11:57:35.634Z WARN  tor_guardmgr::guard: Could not connect to guard [scrubbed]. Retrying in 29s 999ms 990us 600ns (30 s). (repeated 3 times until 11:59:05 UTC)"));
        assert_eq!(
            it.next(),
            Some("2026-11-01T11:59:55.634Z WARN  node_net::network: 3 pings in a row failed peer=/ip4/<ip>/tcp/4001")
        );
        assert_eq!(it.next(), Some("2026-11-01T12:00:45.634Z WARN  tor_guardmgr::guard: Could not connect to guard [scrubbed]. Retrying in 59s 999ms 991us 200ns (1 min)."));
        assert_eq!(it.next(), None);
        // A row open on the screen copies each of its lines, as written,
        // each duration's figure beside it.
        let open: HashSet<String> = [line_key(&held.lines[2])].into();
        let c = copy(&held, &warnings, &Range::default(), &open);
        assert!(c.starts_with("The validator service's log, warnings and errors: 5 lines, times in UTC.\n"), "{c}");
        assert_eq!(c.lines().filter(|l| l.ends_with("Retrying in 29s 999ms 990us 600ns (30 s).")).count(), 3);
        assert!(!c.contains("repeated"));
        // A key the rows don't start with opens nothing.
        let other: HashSet<String> = [line_key(&held.lines[3])].into();
        assert!(copy(&held, &warnings, &Range::default(), &other).contains("(repeated 3 times"));
        // A range by time, from before the log's first line.
        let r = Range { from: Some(Since::Ms(NOV1_MS - 3_600_000)), to_ms: Some(NOV1_MS + 120_000) };
        let c = copy(&held, &Filter { show: Show::Everything, ..Filter::default() }, &r, &HashSet::new());
        let mut it = c.lines();
        assert_eq!(it.next(), Some("The validator service's log, every line from 2026-11-01 10:56:35 to 2026-11-01 11:58:35: 4 lines, times in UTC."));
        it.next();
        assert_eq!(it.next(), Some("The log starts at 2026-11-01 11:56:34 UTC."));
        assert!(c.ends_with("(repeated 2 times until 11:58:20 UTC)\n"), "{c}");
        // Not the whole log: how far back the app read.
        let part = Held { whole: false, ..held.clone() };
        let c = copy(&part, &Filter::default(), &r, &HashSet::new());
        assert_eq!(RANGE_LINES, 50_000, "the copy says 50,000");
        assert!(c.contains("The app read the log's last 50,000 lines, back to 2026-11-01 11:56:34 UTC.\n"), "{c}");
        // Since the last restart, with a filter and a search.
        let tor = Filter { show: Show::Warnings, part: Some(Part::Tor), query: "guard".into() };
        let c = copy(&held, &tor, &Range { from: Some(Since::Restart), to_ms: None }, &HashSet::new());
        assert!(c.starts_with("The validator service's log, warnings and errors from Tor with \"guard\" since the last restart: 4 lines, times in UTC.\n"), "{c}");
        assert!(c.contains("(repeated 4 times until 12:00:45 UTC)"), "{c}");
        assert!(!c.contains("The log starts"));
    }

    #[test]
    fn the_range_data() {
        let held = held_sample();
        let r = Range { from: Some(Since::Ms(NOV1_MS + 100_000)), to_ms: None };
        let v: serde_json::Value = serde_json::from_str(&range_json(&held, &r, "S", 9)).unwrap();
        assert_eq!(
            (v["state"].as_str(), v["whole"].as_bool(), v["more"].as_bool()),
            (Some("ok"), Some(true), Some(false))
        );
        assert_eq!(v["first"], NOV1_MS - 1_000);
        let rows = v["lines"].as_array().unwrap();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["ms"], NOV1_MS + 105_000);
        assert_eq!(rows[0]["d"], "Could not connect to guard [scrubbed]. Retrying in 30 s.");
        // The same keys as the tail's, so the screen joins the two.
        let tail: serde_json::Value = serde_json::from_str(&data_json(&held, "", 9, None)).unwrap();
        assert_eq!(rows[3]["k"], tail["lines"][6]["k"]);
    }

    #[test]
    fn the_range_answers() {
        let dir = temp("range-answer");
        let t0 = NOV1_MS / 1000 * 1000;
        std::fs::write(dir.join(LOG_FILE), minutes(t0, 30, "words from 192.0.2.1")).unwrap();
        let (mime, body) = answer("/log/data", &format!("from={}", t0 + 25 * 60_000), &dir, "S").unwrap();
        assert_eq!(mime, "application/json");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!((v["lines"].as_array().unwrap().len(), v["whole"].as_bool()), (5, Some(true)));
        assert_eq!(v["first"], t0);
        // With a start, the version does not stand for the lines.
        let (_, body) = answer("/log/data", &format!("v={}&from=restart", version(&dir)), &dir, "").unwrap();
        assert!(body.contains("\"lines\""));
        // The two lines fold into one row; open, it copies both.
        let first = &read_tail(&dir, TAIL_BYTES).unwrap()[1];
        let q = format!("level=all&part=all&q=&from={}&to={}", t0 + 60_000, t0 + 120_000);
        let (mime, text) = answer("/log/copy", &q, &dir, "").unwrap();
        assert!(mime.starts_with("text/plain"));
        assert!(text.starts_with("The validator service's log, every line from 2026-11-01 11:57:35 to 2026-11-01 11:58:35: 2 lines, times in UTC.\n"), "{text}");
        assert!(text.contains("words from <ip> 1 (repeated 2 times until 11:58:35 UTC)\n"), "{text}");
        let (_, text) = answer("/log/copy", &format!("{q}&open={}", line_key(first)), &dir, "").unwrap();
        assert!(text.contains("words from <ip> 1\n") && text.contains("words from <ip> 2\n"), "{text}");
        assert!(!text.contains("192.0.2.1"), "{text}");
        let (_, text) = answer("/log/copy", "level=all", &dir, "").unwrap();
        assert!(text.contains(": 30 lines,") && text.contains("(repeated 30 times until 12:25:35 UTC)"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The `.rs` files under `crates/<name>/src`.
    fn sources(name: &str) -> Vec<(PathBuf, String)> {
        let mut out = Vec::new();
        let mut dirs = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(name).join("src")];
        while let Some(d) = dirs.pop() {
            for e in std::fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    out.push((p.clone(), std::fs::read_to_string(&p).unwrap()));
                }
            }
        }
        out
    }

    /// Whether `words` start a message of the `kind` (`warn!`, `info!`) in
    /// `crate_name`'s code: the macro within the ten lines before them, as
    /// a call with fields before its message spans.
    fn logged(crate_name: &str, kind: &str, words: &str) -> bool {
        sources(crate_name).iter().any(|(_, text)| {
            let lines: Vec<&str> = text.lines().collect();
            lines.iter().enumerate().any(|(i, l)| {
                l.contains(&format!("\"{words}"))
                    && lines[i.saturating_sub(10)..=i].iter().any(|m| m.contains(&format!("{kind}!(")))
            })
        })
    }

    /// The named lists hold: each line they name is one the validator
    /// writes, at that level, from that crate.
    #[test]
    fn the_lists_name_real_lines() {
        let crate_of = |target: &str| target.split("::").next().unwrap().replace('_', "-");
        for (target, words) in ROUTINE {
            assert!(logged(&crate_of(target), "warn", words), "ROUTINE {target}: {words} is no warn! there");
        }
        for (target, words) in LIFECYCLE {
            assert!(logged(&crate_of(target), "info", words), "LIFECYCLE {target}: {words} is no info! there");
        }
        // The lines the old lifecycle took in that Important leaves now:
        // each a line of the validator's, so the test above would catch a
        // rename of the ones it keeps.
        assert!(logged("validator", "info", "the local UI and API are up"));
        assert!(logged("validator", "info", "the validator is running; Ctrl-C stops it"));
        assert!(logged("p2p", "info", "{n} pings in a row failed"));
    }

    #[test]
    fn codes_stay_off_the_screen() {
        for (raw, shown) in [
            (
                "alert AL2 DATA_SOURCE: the data source does not answer: no Ethereum server answered",
                "the data source does not answer: no Ethereum server answered",
            ),
            (
                "This validator could not find its country. That's fine: it publishes none. To publish one, add `country = \"US\"` under `[location]` in config.toml. level=AL4 code=\"LOCATION\"",
                "This validator could not find its country. That's fine: it publishes none. To publish one, add country = \"US\" under [location] in config.toml.",
            ),
            ("alert AL1 PANIC: the validator stopped after 29s 999ms", "the validator stopped after 30 s"),
            ("note level=AL4\nsecond line code=X", "note\nsecond line"),
        ] {
            assert_eq!(display(raw).as_deref(), Some(shown), "{raw}");
        }
        // What only looks like a code stays.
        for same in [
            "alert AL2 cleared",
            "alerts AL2 X: y",
            "alert ALx X: y",
            "alert AL2 lower: y",
            "level=AL40 and code= and my_code=x",
            "levels=AL4",
        ] {
            assert_eq!(display(same), None, "{same}");
        }
        // The copies keep the codes.
        let line = Line::new(Some(NOV1_MS), Level::Warn, "node::alerts", "alert AL2 DATA_SOURCE: no answer".into());
        let held = Held { lines: vec![line], whole: true };
        let c =
            copy(&held, &Filter { show: Show::Everything, ..Filter::default() }, &Range::default(), &HashSet::new());
        assert!(c.ends_with("node::alerts: alert AL2 DATA_SOURCE: no answer\n"), "{c}");
    }

    /// A selection of rows copies the words with the addresses taken out,
    /// as Copy this range does: the data carries them for it (`c`).
    /// A made-up Ed25519 peer ID, as libp2p writes one: `12D3KooW` and 44
    /// more base58 letters and digits.
    fn made_up_peer() -> String {
        format!("12D3KooW{}", &"Qx7Fh2cTzN4e".repeat(4)[..44])
    }

    #[test]
    fn peer_ids_are_left_out() {
        let peer = made_up_peer();
        assert_eq!(peer.len(), 52);
        let old = format!("Qm{}", &"Yy7Fh2cTzN4e".repeat(4)[..44]);
        for (raw, want) in [
            (
                format!("sync server failed: closed peer={peer} protocol=/6529/history/1"),
                "sync server failed: closed peer=<peer> protocol=/6529/history/1".to_string(),
            ),
            (format!("/ip4/198.51.100.7/tcp/4001/p2p/{peer}"), "/ip4/<ip>/tcp/4001/p2p/<peer>".to_string()),
            (format!("{peer}, then {old}."), "<peer>, then <peer>.".to_string()),
        ] {
            assert_eq!(scrub(&raw), want, "{raw}");
        }
        // Too short for a peer ID, or inside a word: it stays.
        let (inside, zeros) = (format!("x{peer}"), format!("Qmx{}", "0".repeat(50)));
        for same in ["12D3KooWx", "peer Qm12", inside.as_str(), zeros.as_str()] {
            assert_eq!(scrub(same), same, "{same}");
        }
    }

    #[test]
    fn a_selection_copies_no_address() {
        let peer = made_up_peer();
        let lines = [
            Line::new(Some(1), Level::Info, "p2p::host", "a peer connected peer=/ip4/192.0.2.7/tcp/4001".into()),
            Line::new(Some(2), Level::Info, "validator::run", r"data=C:\Users\jane\AppData".into()),
            Line::new(Some(3), Level::Info, "node::driver", "nothing to take out".into()),
            Line::new(Some(4), Level::Warn, "node_net::network", format!("sync server failed: closed peer={peer}")),
        ];
        let held = Held { lines: lines.to_vec(), whole: true };
        let v: serde_json::Value = serde_json::from_str(&data_json(&held, "", 1, None)).unwrap();
        let rows = v["lines"].as_array().unwrap();
        assert_eq!(rows[0]["c"], "a peer connected peer=/ip4/<ip>/tcp/4001");
        assert_eq!(rows[1]["c"], r"data=C:\Users\<user>\AppData");
        assert!(rows[2].get("c").is_none());
        // The screen shows the peer ID; a selection and Copy this range don't.
        assert!(rows[3]["t"].as_str().unwrap().contains(&peer));
        assert_eq!(rows[3]["c"], "sync server failed: closed peer=<peer>");
        let c =
            copy(&held, &Filter { show: Show::Everything, ..Filter::default() }, &Range::default(), &HashSet::new());
        assert!(c.contains("peer=<peer>") && !c.contains("12D3KooW"), "{c}");
        // The words as the copies write them, line for line.
        for (row, line) in rows.iter().zip(&lines) {
            let c = row["c"].as_str().unwrap_or(row["t"].as_str().unwrap());
            assert_eq!(c, scrub(&line.text));
        }
    }

    #[test]
    fn the_office_log() {
        let dir = temp("office");
        let end = NOV1_MS + 6 * 3_600_000;
        fixture::write(&dir, end);
        let held = read_range(&dir, &Range { from: Some(Since::Ms(0)), to_ms: None }).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(held.whole);
        let lines = &held.lines;
        // In time order, service.log's whole seconds and all.
        assert!(lines.windows(2).all(|w| w[0].unix_ms.unwrap() / 1000 <= w[1].unix_ms.unwrap() / 1000));
        let guards: Vec<&Line> = lines.iter().filter(|l| l.text.starts_with(fixture::GUARD)).collect();
        assert!((5_000..5_500).contains(&lines.len()), "{}", lines.len());
        assert!(guards.len() >= 500, "{}", guards.len());
        // Before (0.1.0-rc.14): every warning and error, every line of
        // service.log, and the validator's lines of each start and stop.
        let was = [
            "starting the 6529 validator",
            "the local UI and API are up",
            "the validator is running",
            "Tor is connected",
            "stopping (",
            "stopped",
        ];
        let before = lines
            .iter()
            .filter(|l| {
                Line::warns(l.level)
                    || l.target == SERVICE_TARGET
                    || (l.target == "validator::run" && was.iter().any(|w| l.text.starts_with(w)))
            })
            .count();
        // Now: two starts and a stop, Tor taking the relays, and the alert
        // twice. Not Arti's retries, the peers' failed requests, or the
        // other lines of a start.
        let important = filter(lines, &Filter::default());
        let words: Vec<&str> = important.iter().map(|l| l.text.split(' ').next().unwrap()).collect();
        assert_eq!(words, ["starting", "Tor", "stopped", "starting", "alert", "alert"]);
        // The alert, twice with nothing new between, is one row.
        let rows: Vec<usize> = fold(&important).iter().map(|r| r.count).collect();
        assert_eq!(rows, [1, 1, 1, 1, 2]);
        // Warnings: Arti's timeouts, Tor taking the relays, then the guard
        // warning and the failed history requests, which take turns: two
        // rows, not a row for each turn. The alert ends both; it and the
        // guard warning go on as two rows again.
        let warnings = filter(lines, &Filter { show: Show::Warnings, ..Filter::default() });
        let rows = fold(&warnings);
        let counts: Vec<usize> = rows.iter().map(|r| r.count).collect();
        let first: Vec<&str> = rows.iter().map(|r| r.line.text.split(' ').next().unwrap()).collect();
        assert_eq!(first, ["All", "Tor", "Could", "sync", "Could", "alert", "Could"]);
        assert_eq!((counts[0], counts[1], counts[3], counts[5]), (3, 1, 6, 2));
        assert_eq!(counts[2] + counts[4] + counts[6], guards.len());
        // Warnings from Tor: the guard warning is one row, its count and span.
        let tor = filter(lines, &Filter { show: Show::Warnings, part: Some(Part::Tor), query: String::new() });
        let rows = fold(&tor);
        assert_eq!(rows.iter().map(|r| r.count).collect::<Vec<_>>(), [3, 1, guards.len()]);
        let g = &rows[2];
        assert_eq!((g.line.unix_ms, g.last_ms), (guards[0].unix_ms, guards.last().unwrap().unix_ms));
        assert!(g.repeated().starts_with(&format!(" (repeated {} times until ", guards.len())), "{}", g.repeated());
        // Every guard line shows its duration rounded, and the alert its words.
        assert!(guards.iter().all(|l| display(&l.text).is_some_and(|d| d.ends_with(" s.") || d.ends_with(" min."))));
        let alert = important.last().unwrap();
        assert_eq!(
            display(&alert.text).as_deref(),
            Some("the data source does not answer: no Ethereum server answered through Tor")
        );
        eprintln!(
            "office log: {} lines, {} guard warnings; Important {before} before, {} now; Warnings {} lines, folds {counts:?}",
            lines.len(),
            guards.len(),
            important.len(),
            warnings.len(),
        );
    }

    fn base64(bytes: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for c in bytes.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for k in 0..4 {
                s.push(if k <= c.len() { A[((n >> (18 - 6 * k)) & 63) as usize] as char } else { '=' });
            }
        }
        s
    }
}
