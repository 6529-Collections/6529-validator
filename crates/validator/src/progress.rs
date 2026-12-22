//! `run/progress.json` (node-api's `progress`): where this run is in its
//! start, what it is doing now, how the run before it ended, and its last
//! events in plain words, for the desktop app's Starting screen and the
//! page (B117). The owner, on rc.6's Starting screen: "is it possible to
//! show a progress indicator here?"; then, watching it loop for 20 minutes
//! while Tor could not connect: "we really need to give people a view in
//! rc7 of what the app is doing".
//!
//! `validator run` opens the file as soon as it holds the data folder's
//! lock ([`open`]) and rewrites it on every change, atomically (a temporary
//! file, then a rename), so a reader never sees half of it. The calls are
//! one line each beside the code they mark, so they move with it:
//!
//! | Call | Where (run.rs) |
//! | --- | --- |
//! | [`open`] with the plan | `run_node`, after the lock and the logs; the data step begins |
//! | [`begin`]/[`done`] `Tor` | the Tor client is made; its bootstrap task when it connects ([`watch_tor`] gives its percentage) |
//! | [`done`] `Data` | before `Node::start` |
//! | [`begin`]/[`done`] `Ethereum` | around `Node::start`, whose data source asks the beacon servers first ([`watch_transport`] counts them) |
//! | [`begin`]/[`done`] `Page` | around node-ui's `start` |
//! | [`skip`] | a step this run does not take (Tor off, no page) |
//! | [`failed`]/[`close`] | `run_node`'s end: a failure stays in the file, a clean stop removes it |
//!
//! | [`begin`] `Peers` | before the network starts (`Node::start`, after the page) |
//! | [`done`] `Peers` | `run.rs`'s `watch_peers`, once the first peer connects, with an event that says how: through Tor, without Tor on this network (B119), or directly |
//!
//! The file is written at most once a second ([`MIN_WRITE_GAP_MS`]): a
//! burst of warnings or of failing servers changes it many times a second
//! (rc.7: 5 writes in one second when four servers refused at once), and
//! each write is a new file and a rename that a virus scanner may read. A
//! change within the second waits for the writer's flusher, which writes
//! the latest state; a failure is written at once.
//!
//! No secret and no address goes in: servers are counted, never named; an
//! event's words pass [`scrub`] (no URL, IP, onion or account address) and
//! are cut at 200 characters. A clean stop removes the file; a run that
//! fails leaves it, with `failed`; the Windows service wrapper removes it
//! when it ends a run itself. The next run reads what was left to say how
//! the one before ended (`previous`, `restarts`) and keeps its last events.

use node_api::progress::{Ending, Event, Progress, StepRow, StepState, MAX_EVENTS, MAX_TEXT, VERSION};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A step of the start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The configuration, the store, the key, the node.
    Data,
    /// The Tor client connects (in the background; the others go on).
    Tor,
    /// The peer-to-peer network starts, until the first peer connects.
    Peers,
    /// The data source starts: the beacon servers confirm the checkpoint
    /// and serve the light client's bootstrap.
    Ethereum,
    /// The local page and API (`run/api.json`).
    Page,
}

impl Step {
    /// The file's name for it.
    pub fn id(self) -> &'static str {
        match self {
            Step::Data => "data",
            Step::Tor => "tor",
            Step::Peers => "peers",
            Step::Ethereum => "ethereum",
            Step::Page => "page",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Step::Data => "Read its key and history",
            Step::Tor => "Connect to Tor",
            Step::Peers => "Connect to other validators",
            Step::Ethereum => "Reach Ethereum servers",
            Step::Page => "Open its page",
        }
    }

    fn doing(self, eth_through_tor: bool) -> &'static str {
        match self {
            Step::Data => "Reading its key and history",
            Step::Tor => "Connecting to Tor",
            Step::Peers => "Connecting to other validators",
            Step::Ethereum if eth_through_tor => "Asking Ethereum servers through Tor",
            Step::Ethereum => "Asking Ethereum servers",
            Step::Page => "Opening its page",
        }
    }

    fn part(self) -> &'static str {
        match self {
            Step::Data | Step::Page => "validator",
            Step::Tor => "tor",
            Step::Peers => "peers",
            Step::Ethereum => "ethereum",
        }
    }
}

/// What one beacon server did in the Ethereum step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Seen {
    tried: bool,
    answered: bool,
    failed: bool,
}

/// The least time between two writes of the file, in ms.
pub const MIN_WRITE_GAP_MS: u64 = 1_000;

/// The file's contents and the writer's own notes; pure, so it is tested
/// with a fixed clock. The process's one writer is behind [`open`].
#[derive(Debug)]
pub struct Writer {
    path: PathBuf,
    p: Progress,
    eth_through_tor: bool,
    servers: Vec<Seen>,
    /// When the file was last written.
    last_write_ms: u64,
    /// A change not written yet.
    dirty: bool,
    /// How many times the file was written (the rate's tests and checks).
    writes: u64,
}

fn row(step: Step, eth_through_tor: bool) -> StepRow {
    StepRow {
        step: step.id().into(),
        label: step.label().into(),
        doing: step.doing(eth_through_tor).into(),
        state: StepState::Waiting,
        ..StepRow::default()
    }
}

impl Writer {
    /// A new run's file at `path`, with what the run before left there.
    /// `servers` is the number of beacon servers configured.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        path: PathBuf,
        pid: u32,
        now_ms: u64,
        plan: &[Step],
        left: Option<Progress>,
        under_service: bool,
        eth_through_tor: bool,
        servers: usize,
    ) -> Writer {
        let mut p = Progress {
            version: VERSION,
            pid,
            release: node_api::RELEASE.into(),
            started_unix_ms: now_ms,
            written_unix_ms: now_ms,
            under_service,
            steps: plan.iter().map(|s| row(*s, eth_through_tor)).collect(),
            ..Progress::default()
        };
        // A file with no steps is a run that waited for Start ([`waiting`]),
        // never begun: not a run that ended.
        if let Some(before) = left.filter(|b| !b.steps.is_empty()) {
            let ending = before.failed.clone().unwrap_or_else(|| Ending {
                ended: "unclean".into(),
                unix_ms: before.written_unix_ms,
                step: before.now_step().map(|s| s.step.clone()),
                text: "It ended without saying why.".into(),
            });
            p.restarts = before.restarts.saturating_add(1);
            p.previous = Some(ending);
            p.events = before.events;
        }
        let mut w = Writer {
            path,
            p,
            eth_through_tor,
            servers: vec![Seen::default(); servers],
            last_write_ms: 0,
            dirty: true,
            writes: 0,
        };
        let again = if w.p.restarts > 0 { "Started again." } else { "Started." };
        w.event("validator", "info", again, now_ms);
        w.begin(Step::Data, now_ms);
        w
    }

    /// B145: the run before stopped on purpose at `unix_ms` (no file of
    /// its own was left): this run says it was stopped and started again.
    pub fn stopped_before(&mut self, stopped: node_api::progress::Stopped) {
        if self.p.previous.is_none() {
            self.p.previous = Some(Ending {
                ended: node_api::progress::ENDED_STOPPED.into(),
                unix_ms: stopped.unix_ms,
                step: None,
                text: clip(&scrub(&stopped.text)),
            });
        }
    }

    fn row_mut(&mut self, step: Step) -> &mut StepRow {
        let id = step.id();
        if let Some(i) = self.p.steps.iter().position(|r| r.step == id) {
            return &mut self.p.steps[i];
        }
        let r = row(step, self.eth_through_tor);
        self.p.steps.push(r);
        self.p.steps.last_mut().expect("pushed")
    }

    fn state(&self, step: Step) -> Option<StepState> {
        self.p.step(step.id()).map(|r| r.state)
    }

    /// `step` begins.
    pub fn begin(&mut self, step: Step, now_ms: u64) {
        let eth = self.eth_through_tor;
        let r = self.row_mut(step);
        r.state = StepState::Running;
        r.since_unix_ms = Some(now_ms);
        r.took_ms = None;
        r.detail = None;
        let text = format!("{}.", step.doing(eth));
        self.event(step.part(), "info", &text, now_ms);
    }

    /// `step` is done.
    pub fn done(&mut self, step: Step, now_ms: u64) {
        if self.state(step) == Some(StepState::Done) {
            return;
        }
        let r = self.row_mut(step);
        let since = r.since_unix_ms.unwrap_or(now_ms);
        r.state = StepState::Done;
        r.took_ms = Some(now_ms.saturating_sub(since));
        r.detail = None;
        let took = node_api::progress::elapsed_words(now_ms.saturating_sub(since));
        let text = match step {
            Step::Data => format!("Read its key and history ({took})."),
            Step::Tor => format!("Connected to Tor ({took})."),
            Step::Peers => format!("Connected to other validators ({took})."),
            Step::Ethereum => format!("Reached Ethereum servers ({took})."),
            Step::Page => "Its page is open.".to_string(),
        };
        self.event(step.part(), "info", &text, now_ms);
    }

    /// This run does not take `step`.
    pub fn skip(&mut self, step: Step) {
        self.p.steps.retain(|r| r.step != step.id());
    }

    /// `step`'s live measure ("40%"), while it runs.
    pub fn detail(&mut self, step: Step, text: &str) {
        if self.state(step) == Some(StepState::Running) {
            self.row_mut(step).detail = Some(clip(&scrub(text)));
        }
    }

    /// An event, in plain words.
    pub fn event(&mut self, part: &str, level: &str, text: &str, now_ms: u64) {
        let text = clip(&scrub(text));
        if self.p.events.last().is_some_and(|e| e.text == text && e.part == part) {
            return;
        }
        self.p.events.push(Event { unix_ms: now_ms, part: part.into(), level: level.into(), text });
        let over = self.p.events.len().saturating_sub(MAX_EVENTS);
        self.p.events.drain(..over);
    }

    /// Beacon server `i` (of the configured ones) is asked, in the
    /// Ethereum step.
    pub fn server_asked(&mut self, i: usize, now_ms: u64) {
        let _ = now_ms;
        if self.state(Step::Ethereum) != Some(StepState::Running) || i >= self.servers.len() {
            return;
        }
        self.servers[i].tried = true;
        let tried = self.servers.iter().filter(|s| s.tried).count();
        let of = self.servers.len();
        self.row_mut(Step::Ethereum).detail = Some(format!("{tried} of {of} tried"));
    }

    /// Beacon server `i` answered (an HTTP status), or could not be
    /// reached (`Err` with the transport's words, never shown as they are:
    /// they may name the server).
    pub fn server_result(&mut self, i: usize, result: Result<u16, &str>, now_ms: u64) {
        if self.state(Step::Ethereum) != Some(StepState::Running) || i >= self.servers.len() {
            return;
        }
        let (n, of) = (i + 1, self.servers.len());
        let tor = if self.eth_through_tor { " through Tor" } else { "" };
        let seen = self.servers[i];
        match result {
            Ok(status) if (200..300).contains(&status) => {
                if !seen.answered {
                    self.servers[i].answered = true;
                    self.event("ethereum", "info", &format!("Server {n} of {of} answered{tor}."), now_ms);
                }
            }
            Ok(status) => {
                self.servers[i].failed = true;
                self.event(
                    "ethereum",
                    "warn",
                    &format!("Server {n} of {of} answered with an error ({status})."),
                    now_ms,
                );
            }
            Err(e) => {
                self.servers[i].failed = true;
                let text = match stream_timeout(e) {
                    Some(secs) => format!("Server {n} of {of} did not answer{tor} within {secs} s."),
                    None => format!("Server {n} of {of} could not be reached{tor}."),
                };
                self.event("ethereum", "warn", &text, now_ms);
            }
        }
    }

    /// This program's software ID, and why it is a development build when
    /// it is one.
    pub fn software(&mut self, id: &str, development: Option<&str>, build_kind: &str) {
        self.p.software_id = Some(id.to_string());
        self.p.development = development.map(|d| clip(&scrub(d)));
        self.p.build_kind = Some(build_kind.to_string());
    }

    /// The run ends with `msg`: the step under way failed.
    pub fn fail(&mut self, msg: &str, now_ms: u64) {
        let eth = self.eth_through_tor;
        let step = self
            .p
            .steps
            .iter()
            .filter(|r| r.state == StepState::Running && r.step != Step::Tor.id())
            .max_by_key(|r| r.since_unix_ms.unwrap_or(0))
            .or_else(|| self.p.now_step())
            .map(|r| r.step.clone());
        let none_answered = self.servers.iter().any(|s| s.tried) && !self.servers.iter().any(|s| s.answered);
        let text = match step.as_deref() {
            Some("ethereum") if none_answered => {
                if eth {
                    "No Ethereum server answered through Tor.".to_string()
                } else {
                    "No Ethereum server answered.".to_string()
                }
            }
            Some(id) => {
                let doing = self.p.step(id).map(|r| r.doing.to_lowercase()).unwrap_or_default();
                format!("It stopped while {doing}: {}", short(msg))
            }
            None => format!("It stopped: {}", short(msg)),
        };
        let text = clip(&scrub(&text));
        if let Some(id) = &step {
            if let Some(r) = self.p.steps.iter_mut().find(|r| &r.step == id) {
                r.state = StepState::Failed;
            }
        }
        self.event("validator", "error", &text, now_ms);
        self.p.failed = Some(Ending { ended: "failed".into(), unix_ms: now_ms, step, text });
    }

    /// The file's text.
    pub fn json(&mut self, now_ms: u64) -> String {
        self.p.written_unix_ms = now_ms;
        serde_json::to_string_pretty(&self.p).unwrap_or_default()
    }

    /// After a change at `now_ms`: whether to write it now, a second or
    /// more since the last write; otherwise the flusher writes it.
    pub fn changed(&mut self, now_ms: u64) -> bool {
        self.dirty = true;
        self.due(now_ms)
    }

    /// Whether a change waits and its second has passed.
    pub fn due(&self, now_ms: u64) -> bool {
        self.dirty && now_ms.saturating_sub(self.last_write_ms) >= MIN_WRITE_GAP_MS
    }

    /// Writes the file: a temporary file beside it, then a rename.
    fn write(&mut self, now_ms: u64) {
        let text = self.json(now_ms);
        self.last_write_ms = now_ms;
        self.dirty = false;
        self.writes += 1;
        let tmp = self.path.with_extension("json.tmp");
        if std::fs::write(&tmp, text).is_ok() {
            let _ = std::fs::rename(&tmp, &self.path);
        }
    }
}

/// "no stream within 60 s" in a transport's error: its seconds.
fn stream_timeout(e: &str) -> Option<u64> {
    let rest = &e[e.find("no stream within ")? + "no stream within ".len()..];
    rest.split_whitespace().next()?.parse().ok()
}

/// The first clause of an error, short.
fn short(msg: &str) -> String {
    let one = msg.lines().next().unwrap_or("").trim();
    let cut: String = one.chars().take(140).collect();
    if cut.len() < one.len() {
        format!("{cut}…")
    } else {
        cut
    }
}

fn clip(text: &str) -> String {
    let t = text.trim();
    if t.chars().count() <= MAX_TEXT {
        return t.to_string();
    }
    let mut s: String = t.chars().take(MAX_TEXT - 1).collect();
    s.push('…');
    s
}

/// The words with no address in them: a URL becomes "a server", an IP
/// address (v4 or v6), an onion address and an account address `<hidden>`.
pub fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (i, word) in text.split(' ').enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&scrub_word(word));
    }
    out
}

fn scrub_word(word: &str) -> String {
    let core = word.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '<' | '>'));
    let core = core.strip_suffix('.').unwrap_or(core);
    if core.is_empty() {
        return word.to_string();
    }
    let lower = core.to_ascii_lowercase();
    let hidden = if lower.contains("://") {
        Some("a server")
    } else if lower.contains(".onion")
        || is_ip(core)
        || is_account(core)
        || lower.starts_with("/ip4/")
        || lower.starts_with("/ip6/")
    {
        Some("<hidden>")
    } else {
        None
    };
    match hidden {
        Some(h) => word.replacen(core, h, 1),
        None => word.to_string(),
    }
}

fn is_account(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// An IPv4 address (with a port), or an IPv6 one (bare, bracketed, with a
/// port).
fn is_ip(s: &str) -> bool {
    let host = s.trim_start_matches('[');
    let host = host.split_once(']').map_or(host, |(h, _)| h);
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    let v4 = host.rsplit_once(':').filter(|(_, p)| p.parse::<u16>().is_ok()).map(|(h, _)| h).unwrap_or(host);
    v4.parse::<std::net::Ipv4Addr>().is_ok()
}

// ------------------------------------------------- the process's writer --

static CURRENT: Mutex<Option<Writer>> = Mutex::new(None);

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// Runs `f` on the process's writer, and writes the file when it changed
/// and its last write is a second old (the Ethereum transport calls this on
/// every request, long after the start); a later change waits for the
/// flusher ([`open`]).
fn with(f: impl FnOnce(&mut Writer, u64)) {
    let mut g = CURRENT.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(w) = g.as_mut() {
        let now = now_ms();
        let before = w.p.clone();
        f(w, now);
        if w.p != before && w.changed(now) {
            w.write(now);
        }
    }
}

/// Writes a change that waits, at once (a failure, before the process
/// ends).
fn flush() {
    let mut g = CURRENT.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(w) = g.as_mut() {
        if w.dirty {
            w.write(now_ms());
        }
    }
}

/// The flusher: every 200 ms, the change that waited for its second; it
/// ends with the writer ([`close`]).
fn flusher() {
    let _ = std::thread::Builder::new().name("progress".into()).spawn(|| loop {
        std::thread::sleep(Duration::from_millis(200));
        let mut g = CURRENT.lock().unwrap_or_else(|p| p.into_inner());
        let Some(w) = g.as_mut() else { return };
        let now = now_ms();
        if w.due(now) {
            w.write(now);
        }
    });
}

/// Whether a service manager started this run: the Windows service's
/// wrapper sets `VALIDATOR_UNDER_SERVICE`, systemd sets `INVOCATION_ID`,
/// launchd `XPC_SERVICE_NAME` (to the job's label).
pub fn under_service() -> bool {
    let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
    set("VALIDATOR_UNDER_SERVICE")
        || set("INVOCATION_ID")
        || std::env::var("XPC_SERVICE_NAME").is_ok_and(|v| v.starts_with("io.6529.validator"))
}

/// Whether the Mac app's own agent started this run (launchd names the job
/// in `XPC_SERVICE_NAME`).
pub fn under_mac_agent() -> bool {
    std::env::var("XPC_SERVICE_NAME").is_ok_and(|v| v == "io.6529.validator.agent")
}

/// Whether one of the validator's own services started this run: the
/// Windows service's wrapper (`VALIDATOR_UNDER_SERVICE`), its launchd jobs
/// (`XPC_SERVICE_NAME`, the job's label), or its systemd unit (the
/// process's control group). Narrower than [`under_service`], which also
/// counts any systemd-started shell (`INVOCATION_ID`): it gates the wait
/// for Start, and `validator run` typed in a terminal never waits.
pub fn started_by_own_service() -> bool {
    own_service(
        std::env::var("VALIDATOR_UNDER_SERVICE").ok().as_deref(),
        std::env::var("XPC_SERVICE_NAME").ok().as_deref(),
        std::fs::read_to_string("/proc/self/cgroup").ok().as_deref(),
    )
}

/// [`started_by_own_service`] from what it reads. The Mac app's own agent
/// (`io.6529.validator.agent`) is one of them since slice 2a: the app's
/// Start and Restart take the record off before they start it, so a run
/// that waits is started by Start; and an agent launchd starts at login on
/// a Mac a stopped folder was copied to waits instead of signing.
fn own_service(under_service: Option<&str>, xpc_service: Option<&str>, cgroup: Option<&str>) -> bool {
    under_service.is_some_and(|v| !v.is_empty())
        || matches!(xpc_service, Some("io.6529.validator" | "io.6529.validator.agent"))
        || cgroup.is_some_and(|c| c.lines().any(|l| l.ends_with("/6529-validator.service")))
}

/// While the holder's Stop is on file, a run a service manager started
/// waits without starting the node, and its file says why: no steps, one
/// event ([`waited`] removes it before the run goes on, so the next file is
/// not taken for a run that ended).
pub fn waiting(data: &node_api::DataDir, words: &str) {
    let path = data.progress_file();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let now = now_ms();
    let p = Progress {
        version: VERSION,
        pid: std::process::id(),
        release: node_api::RELEASE.into(),
        started_unix_ms: now,
        written_unix_ms: now,
        under_service: true,
        events: vec![Event { unix_ms: now, part: "validator".into(), level: "warn".into(), text: clip(words) }],
        ..Progress::default()
    };
    if let Ok(json) = serde_json::to_vec_pretty(&p) {
        let _ = std::fs::write(&path, json);
    }
}

/// The wait of [`waiting`] is over: its file goes.
pub fn waited(data: &node_api::DataDir) {
    let _ = std::fs::remove_file(data.progress_file());
}

/// Opens this run's file in `data`'s `run/` with the steps of `plan`; the
/// data step begins. `eth_through_tor`: the Ethereum servers are reached
/// through Tor; `servers`: how many beacon servers are configured.
pub fn open(data: &node_api::DataDir, plan: &[Step], eth_through_tor: bool, servers: usize) {
    let path = data.progress_file();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let left = std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str::<Progress>(&t).ok());
    // B145: a stop on purpose left only its time.
    let stopped_file = node_api::progress::stopped_path(&path);
    let stopped = std::fs::read_to_string(&stopped_file)
        .ok()
        .and_then(|t| serde_json::from_str::<node_api::progress::Stopped>(&t).ok());
    let _ = std::fs::remove_file(&stopped_file);
    let now = now_ms();
    let mut w = Writer::new(path, std::process::id(), now, plan, left, under_service(), eth_through_tor, servers);
    if let Some(s) = stopped {
        w.stopped_before(s);
    }
    w.write(now);
    *CURRENT.lock().unwrap_or_else(|p| p.into_inner()) = Some(w);
    flusher();
}

/// `step` begins.
pub fn begin(step: Step) {
    with(|w, now| w.begin(step, now));
}

/// `step` is done.
pub fn done(step: Step) {
    with(|w, now| w.done(step, now));
}

/// This run does not take `step`.
pub fn skip(step: Step) {
    with(|w, _| w.skip(step));
}

/// `step`'s live measure, in words ready to show.
pub fn detail(step: Step, text: &str) {
    with(|w, _| w.detail(step, text));
}

/// An event in plain words (`part`: validator, tor, peers, ethereum,
/// updates; `level`: info, warn, error).
pub fn event(part: &str, level: &str, text: &str) {
    with(|w, now| w.event(part, level, text, now));
}

/// This program's software ID, why it is a development build when it is
/// one (for the app's Report a problem), and its kind
/// ([`crate::software::build_kind`]).
pub fn software(id: &str, development: Option<&str>, build_kind: &str) {
    with(|w, _| w.software(id, development, build_kind));
}

/// The run ends with an error: kept in the file, written at once.
pub fn failed(msg: &str) {
    with(|w, now| w.fail(msg, now));
    flush();
}

/// The run stopped cleanly: the file goes, and `run/stopped.json` says
/// when, for the next run (B145).
pub fn close() {
    if let Some(w) = CURRENT.lock().unwrap_or_else(|p| p.into_inner()).take() {
        let _ = std::fs::remove_file(&w.path);
        node_api::progress::write_stopped(&w.path, now_ms(), "");
    }
}

/// The Tor client's percentage on the Tor step, every two seconds, until
/// it connects (Arti ready, and something has gone through it: Arti's word
/// alone is one handshake); then the step is done.
pub async fn watch_tor(tor: p2p::tor::Tor) {
    let mut said_stuck = false;
    let mut said_clock = false;
    let mut said_failed: Vec<String> = Vec::new();
    loop {
        if tor.is_ready() && tor.carry_now() == p2p::tor::carry::Carrying::Yes {
            done(Step::Tor);
            return;
        }
        let words = tor.progress();
        // Arti's 100% while Tor is still being checked: 99 at most.
        let checking = tor.is_ready() && tor.carry_now() != p2p::tor::carry::Carrying::Yes;
        let pct = percent(&words).map(|p| if checking { p.min(99) } else { p });
        // The bridge ladder's way now (B119), when it runs: one detail per
        // way, and an event for each way that did not connect.
        let ways = tor.ways();
        let now = ways.as_ref().and_then(ways_now);
        match (now, pct) {
            (Some(w), Some(p)) if w.ends_with("bridge") => detail(Step::Tor, &format!("{w}, {p}%")),
            (Some(w), _) => detail(Step::Tor, &w),
            (None, Some(p)) => detail(Step::Tor, &format!("{p}%")),
            (None, None) => {}
        }
        for a in ways.iter().flat_map(|w| w.attempts.iter()) {
            if a.state == p2p::tor::AttemptState::Failed && !said_failed.contains(&a.way) {
                said_failed.push(a.way.clone());
                let what = a.detail.clone().unwrap_or_else(|| "did not connect".into());
                event("tor", "info", &format!("{}: {what}.", way_name(&a.way)));
            }
        }
        if words.starts_with("Stuck") && !said_stuck {
            said_stuck = true;
            event("tor", "warn", &format!("Tor is stuck at {}%.", percent(&words).unwrap_or(0)));
        }
        if words.contains("Clock is") && !said_clock {
            said_clock = true;
            event("tor", "warn", "Tor says this computer's clock is off.");
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

/// What the bridge ladder does now, in the start step's words: "Trying an
/// obfs4 bridge", or that it waits for the network.
fn ways_now(w: &p2p::tor::WaysReport) -> Option<String> {
    match w.network {
        Some(p2p::tor::NetState::Offline) => return Some("No internet connection".into()),
        Some(p2p::tor::NetState::Portal) => return Some("This network may need you to sign in in a browser".into()),
        None => {}
    }
    let a = w.attempts.iter().find(|a| a.state == p2p::tor::AttemptState::Trying && a.way != "relays")?;
    Some(match a.way.as_str() {
        "obfs4" => "Trying an obfs4 bridge".into(),
        "snowflake" => "Trying a Snowflake bridge".into(),
        "webtunnel" => "Trying a WebTunnel bridge".into(),
        "moat" => "Asking the Tor Project for bridges".into(),
        other => format!("Trying {other}"),
    })
}

/// A way into Tor in words.
fn way_name(way: &str) -> &str {
    match way {
        "relays" => "Tor's relays",
        "snowflake" => "Snowflake",
        "webtunnel" => "WebTunnel",
        "moat" => "The Tor Project's bridge service",
        other => other,
    }
}

/// Arti's "40%: ..." or "Stuck at 40%: ...": 40.
fn percent(words: &str) -> Option<u32> {
    let w = words.strip_prefix("Stuck at ").unwrap_or(words);
    w.split('%').next()?.trim().parse().ok()
}

/// The Ethereum transport, counting the beacon servers asked and how each
/// answered, for the Ethereum step. `beacons` are the beacon servers' URLs,
/// in the configuration's order; nothing of them leaves this wrapper.
pub struct Watched {
    inner: Arc<dyn eth::Transport>,
    beacons: Vec<String>,
}

/// Wraps `inner`.
pub fn watch_transport(inner: Arc<dyn eth::Transport>, beacons: Vec<String>) -> Arc<dyn eth::Transport> {
    let beacons = beacons.into_iter().map(|b| b.trim_end_matches('/').to_string()).collect();
    Arc::new(Watched { inner, beacons })
}

impl Watched {
    fn index(&self, url: &str) -> Option<usize> {
        self.beacons.iter().position(|b| {
            !b.is_empty()
                && url.starts_with(b.as_str())
                && matches!(url[b.len()..].chars().next(), None | Some('/' | '?'))
        })
    }

    fn call(&self, url: &str, f: impl FnOnce() -> Result<eth::HttpReply, String>) -> Result<eth::HttpReply, String> {
        let Some(i) = self.index(url) else { return f() };
        with(|w, now| w.server_asked(i, now));
        let r = f();
        let seen = r.as_ref().map(|x| x.status).map_err(String::as_str);
        with(|w, now| w.server_result(i, seen, now));
        r
    }
}

impl eth::Transport for Watched {
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        self.call(url, || self.inner.post_json(url, body, timeout, max_body))
    }

    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        self.call(url, || self.inner.get_json(url, timeout, max_body))
    }

    fn via_tor(&self, url: &str) -> Option<bool> {
        self.inner.via_tor(url)
    }
}

/// Warnings and errors of the validator's own parts, as events (Arti's and
/// libp2p's own are left to the log).
pub struct Layer;

struct Message(String);

impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_string();
        }
    }
}

/// The part of a log line's target.
pub fn part_of(target: &str) -> &'static str {
    let first = target.split("::").next().unwrap_or("");
    match first {
        "p2p" if target.starts_with("p2p::tor") => "tor",
        "p2p" | "node_net" => "peers",
        "eth" | "lightclient" | "ethverify" | "ethverify_b" | "node_compute" => "ethereum",
        "releases" => "updates",
        _ if target.starts_with("validator::update") => "updates",
        _ => "validator",
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Layer {
    fn on_event(&self, e: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let m = e.metadata();
        let level = match *m.level() {
            tracing::Level::ERROR => "error",
            tracing::Level::WARN => "warn",
            _ => return,
        };
        let t = m.target();
        if t.starts_with("arti") || t.starts_with("tor_") || t.starts_with("libp2p") {
            return;
        }
        let mut msg = Message(String::new());
        e.record(&mut msg);
        if !msg.0.is_empty() {
            event(part_of(t), level, &msg.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: [Step; 4] = [Step::Data, Step::Tor, Step::Ethereum, Step::Page];

    fn writer(left: Option<Progress>) -> Writer {
        Writer::new(PathBuf::from("progress.json"), 42, 1_000, &PLAN, left, true, true, 4)
    }

    #[test]
    fn a_start_step_by_step() {
        let mut w = writer(None);
        assert_eq!(w.p.steps.iter().map(|r| r.step.as_str()).collect::<Vec<_>>(), ["data", "tor", "ethereum", "page"]);
        assert_eq!(w.p.steps[0].state, StepState::Running);
        assert_eq!(w.p.restarts, 0);
        w.begin(Step::Tor, 1_500);
        w.detail(Step::Tor, "40%");
        w.done(Step::Data, 2_830);
        w.begin(Step::Ethereum, 3_000);
        w.server_asked(0, 3_000);
        w.server_result(0, Err("over Tor to a: no stream within 60 s"), 63_000);
        w.server_asked(1, 63_000);
        let p = &w.p;
        assert_eq!(p.steps[0].took_ms, Some(1_830));
        assert_eq!(p.step("tor").unwrap().detail.as_deref(), Some("40%"));
        assert_eq!(p.step("ethereum").unwrap().detail.as_deref(), Some("2 of 4 tried"));
        assert_eq!(p.step("ethereum").unwrap().doing, "Asking Ethereum servers through Tor");
        assert_eq!(p.now_step().unwrap().step, "ethereum");
        let texts: Vec<&str> = p.events.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(
            texts,
            [
                "Started.",
                "Reading its key and history.",
                "Connecting to Tor.",
                "Read its key and history (1 s).",
                "Asking Ethereum servers through Tor.",
                "Server 1 of 4 did not answer through Tor within 60 s.",
            ]
        );
        w.server_result(1, Ok(200), 64_000);
        w.done(Step::Ethereum, 65_000);
        w.done(Step::Tor, 66_000);
        w.begin(Step::Page, 66_000);
        w.done(Step::Page, 66_100);
        assert!(w.p.steps.iter().all(|r| r.state == StepState::Done && r.detail.is_none()));
        assert!(w.p.events.iter().any(|e| e.text == "Server 2 of 4 answered through Tor."));
        assert_eq!(w.p.events.last().unwrap().text, "Its page is open.");
        w.software("0xab", Some("release.json lists another binary"), "MIXED");
        assert_eq!(w.p.development.as_deref(), Some("release.json lists another binary"));
        let json = w.json(70_000);
        assert!(json.contains("\"build_kind\": \"MIXED\""), "{json}");
        let back: Progress = serde_json::from_str(&json).unwrap();
        assert_eq!(back.software_id.as_deref(), Some("0xab"));
        assert_eq!(back.build_kind.as_deref(), Some("MIXED"));
        assert_eq!(back.written_unix_ms, 70_000);
        assert_eq!(back.steps, w.p.steps);
    }

    /// The owner's laptop on rc.6: Tor never connected, four beacon servers
    /// gave "no stream within 60 s", the run stopped, and Windows started it
    /// again. The next run says so, and keeps the events.
    #[test]
    fn a_failed_run_and_the_restart_after_it() {
        let mut w = writer(None);
        w.begin(Step::Tor, 1_000);
        w.done(Step::Data, 2_000);
        w.begin(Step::Ethereum, 2_000);
        for i in 0..4 {
            w.server_asked(i, 2_000);
            w.server_result(i, Err("no stream within 60 s"), 62_000);
        }
        w.fail(
            "the node: unavailable: checkpoint 0xab: 0 of the required 1 servers confirmed it; no stream within 60 s",
            250_000,
        );
        let failed = w.p.failed.clone().unwrap();
        assert_eq!(failed.text, "No Ethereum server answered through Tor.");
        assert_eq!(failed.step.as_deref(), Some("ethereum"));
        assert_eq!(w.p.step("ethereum").unwrap().state, StepState::Failed);
        assert_eq!(w.p.step("tor").unwrap().state, StepState::Running, "Tor was still connecting");
        let left: Progress = serde_json::from_str(&w.json(250_000)).unwrap();
        let next = writer(Some(left.clone()));
        assert_eq!(next.p.restarts, 1);
        assert_eq!(next.p.previous.as_ref().unwrap().text, "No Ethereum server answered through Tor.");
        assert!(next.p.failed.is_none());
        assert!(next.p.events.iter().any(|e| e.text.starts_with("Server 4 of 4")));
        assert_eq!(next.p.events.iter().rev().nth(1).unwrap().text, "Started again.");
        // Twice in a row.
        let mut again = writer(Some(left));
        again.fail("the node store: denied", 9_000);
        let third = writer(serde_json::from_str(&again.json(9_000)).ok());
        assert_eq!(third.p.restarts, 2);
        assert_eq!(
            third.p.previous.unwrap().text,
            "It stopped while reading its key and history: the node store: denied"
        );
    }

    /// Only the validator's own services wait for Start: a shell of a
    /// systemd user session, or a terminal on a Mac, never does.
    #[test]
    fn only_the_validators_own_services_wait() {
        assert!(own_service(Some("1"), None, None), "the Windows service's wrapper");
        assert!(own_service(None, Some("io.6529.validator"), None), "the Mac's system service");
        assert!(own_service(None, None, Some("0::/system.slice/6529-validator.service\n")), "the systemd unit");
        assert!(
            !own_service(None, None, Some("0::/system.slice/6529-validator-update.service\n")),
            "the automatic updater's unit (rc.14) is no validator service"
        );
        assert!(!own_service(Some(""), None, None));
        assert!(own_service(None, Some("io.6529.validator.agent"), None), "the Mac app's agent (slice 2a)");
        assert!(!own_service(None, Some("io.6529.validator.agent.other"), None));
        // The Mac updater's agent (`update install-ready`) is never the validator.
        assert!(!own_service(None, Some("io.6529.validator.updater"), None));
        assert!(!own_service(None, Some("com.apple.Terminal"), None));
        let shell = "0::/user.slice/user-1000.slice/session-2.scope\n";
        assert!(!own_service(None, None, Some(shell)), "a terminal in a systemd user session");
        assert!(!own_service(None, None, None));
    }

    /// A run that waited for Start and was stopped while it waited left a
    /// file with no steps: the next start is no restart and reports no
    /// unclean end.
    #[test]
    fn a_wait_for_start_is_not_a_run_that_ended() {
        let dir = std::env::temp_dir().join(format!("rc11-service-waiting-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = node_api::DataDir::new(dir.clone());
        waiting(&data, "Stopped by you.");
        let left: Progress = serde_json::from_str(&std::fs::read_to_string(data.progress_file()).unwrap()).unwrap();
        assert!(left.steps.is_empty() && left.events.len() == 1 && left.events[0].text == "Stopped by you.");
        let w = Writer::new(PathBuf::from("progress.json"), 42, 1_000, &PLAN, Some(left), true, true, 4);
        assert_eq!((w.p.restarts, w.p.previous.clone()), (0, None));
        waited(&data);
        assert!(!data.progress_file().exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_run_killed_from_outside_is_unclean() {
        let mut w = writer(None);
        w.begin(Step::Tor, 1_100);
        let left: Progress = serde_json::from_str(&w.json(5_000)).unwrap();
        let next = writer(Some(left));
        let prev = next.p.previous.unwrap();
        assert_eq!((prev.ended.as_str(), prev.unix_ms, prev.step.as_deref()), ("unclean", 5_000, Some("tor")));
    }

    /// At most one write a second, the latest state always: rc.7 wrote 5
    /// times in one second when four servers refused at once.
    #[test]
    fn a_burst_is_written_once_a_second() {
        let dir = std::env::temp_dir().join(format!("progress-rate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("progress.json");
        let mut w = Writer::new(path.clone(), 1, 10_000, &PLAN, None, false, true, 4);
        w.write(10_000);
        w.begin(Step::Ethereum, 10_000);
        let mut now = 10_000;
        // 1,000 changes in 3 s: servers failing and distinct warnings.
        for i in 0..1_000u64 {
            now = 10_001 + i * 3;
            w.event("ethereum", "warn", &format!("Server {} of 4 did not answer ({i}).", i % 4 + 1), now);
            if w.changed(now) {
                w.write(now);
            }
        }
        assert!(w.writes <= 4, "{} writes for 1,000 changes in 3 s", w.writes);
        // The last change waits; the flusher writes it once its second is up.
        if w.dirty {
            assert!(!w.due(now) || now - w.last_write_ms >= MIN_WRITE_GAP_MS);
            assert!(w.due(w.last_write_ms + MIN_WRITE_GAP_MS));
            w.write(w.last_write_ms + MIN_WRITE_GAP_MS);
        }
        let back: Progress = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back.events.last().unwrap().text, "Server 4 of 4 did not answer (999).");
        assert_eq!(back.events.len(), MAX_EVENTS, "the list stays bounded");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skipped_steps_bounded_events_and_tor_off() {
        let mut w = Writer::new(PathBuf::from("p.json"), 1, 0, &PLAN, None, false, false, 2);
        w.skip(Step::Tor);
        assert!(w.p.step("tor").is_none());
        w.begin(Step::Ethereum, 10);
        assert_eq!(w.p.step("ethereum").unwrap().doing, "Asking Ethereum servers");
        for i in 0..100 {
            w.event("validator", "info", &format!("event {i}"), i);
        }
        assert_eq!(w.p.events.len(), MAX_EVENTS);
        assert_eq!(w.p.events.last().unwrap().text, "event 99");
        w.event("validator", "info", "event 99", 200);
        assert_eq!(w.p.events.len(), MAX_EVENTS, "a repeat is not written again");
        w.event("validator", "warn", &"x".repeat(500), 300);
        assert_eq!(w.p.events.last().unwrap().text.chars().count(), MAX_TEXT);
        // Not in the Ethereum step: nothing is counted.
        w.done(Step::Ethereum, 20);
        w.server_asked(0, 30);
        assert!(w.p.step("ethereum").unwrap().detail.is_none());
    }

    #[test]
    fn no_address_gets_into_the_file() {
        for (raw, want) in [
            ("asking https://beacon.example/eth/v1?key=abc now", "asking a server now"),
            ("from 192.0.2.7:4001, then [2001:db8::1]:9000.", "from <hidden>, then <hidden>."),
            ("peer 2001:db8::5 and x.onion", "peer <hidden> and <hidden>"),
            ("grant for 0x7a3f00000000000000000000000000000000c91e.", "grant for <hidden>."),
            ("/ip4/198.51.100.2/tcp/4001", "<hidden>"),
            ("cycle 20761 at 01:16, 0.1.0-rc.7, 76.4%", "cycle 20761 at 01:16, 0.1.0-rc.7, 76.4%"),
            (
                "root 0x12a99f8f29210c2993e1d66a4c6c9183e5c7d0f2617432d3f75ff12bf59434b3",
                "root 0x12a99f8f29210c2993e1d66a4c6c9183e5c7d0f2617432d3f75ff12bf59434b3",
            ),
        ] {
            assert_eq!(scrub(raw), want, "{raw}");
        }
        let mut w = writer(None);
        w.event("peers", "warn", "dial 203.0.113.9:4001 failed", 5);
        assert_eq!(w.p.events.last().unwrap().text, "dial <hidden> failed");
    }

    #[test]
    fn parts_tor_words_and_the_watched_servers() {
        assert_eq!(part_of("p2p::tor::service"), "tor");
        assert_eq!(part_of("node_net::network"), "peers");
        assert_eq!(part_of("node_compute::source"), "ethereum");
        assert_eq!(part_of("validator::update"), "updates");
        assert_eq!(part_of("node::driver"), "validator");
        assert_eq!(percent("40%: connecting; dir"), Some(40));
        assert_eq!(percent("Stuck at 5%: no route"), Some(5));
        assert_eq!(stream_timeout("over Tor to x: no stream within 60 s"), Some(60));
        struct Never;
        impl eth::Transport for Never {
            fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
                Err("no".into())
            }
            fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
                Err("no".into())
            }
            fn via_tor(&self, url: &str) -> Option<bool> {
                Some(url.contains("tor"))
            }
        }
        // The route is the inner transport's, as the status shows it.
        let routed = watch_transport(Arc::new(Never), vec![]);
        assert_eq!(
            (routed.via_tor("https://tor.example/"), routed.via_tor("https://x.example/")),
            (Some(true), Some(false))
        );
        let w = Watched {
            inner: Arc::new(Never),
            beacons: vec!["https://a.example".into(), "https://b.example/key".into()],
        };
        assert_eq!(w.index("https://a.example/eth/v1/beacon/headers/x"), Some(0));
        assert_eq!(w.index("https://b.example/key/eth/v1"), Some(1));
        assert_eq!(w.index("https://a.example.evil/eth"), None);
        assert_eq!(w.index("https://rpc.example/"), None);
    }

    /// The files the app's screens are checked with (packaging/QA-desktop.md):
    /// each state as this writer leaves it, timed from now, into the folder
    /// `VALIDATOR_PROGRESS_FIXTURES` names (`<state>/run/progress.json`).
    #[test]
    #[ignore = "writes files for the app's screens: VALIDATOR_PROGRESS_FIXTURES=DIR"]
    fn fixtures_for_the_apps_screens() {
        let Some(dir) = std::env::var_os("VALIDATOR_PROGRESS_FIXTURES").map(PathBuf::from) else { return };
        let now = now_ms();
        let at = |secs_ago: u64| now - secs_ago * 1000;
        let save = |name: &str, w: &mut Writer| {
            let p = dir.join(name).join("run");
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("progress.json"), w.json(now)).unwrap();
        };
        let start = |secs_ago: u64, left: Option<Progress>| {
            Writer::new(PathBuf::from("progress.json"), 4242, at(secs_ago), &PLAN, left, true, true, 4)
        };
        // Connecting to Tor, the servers asked through it.
        let mut w = start(100, None);
        w.begin(Step::Tor, at(99));
        w.detail(Step::Tor, "45%");
        w.done(Step::Data, at(98));
        w.begin(Step::Ethereum, at(98));
        w.server_asked(0, at(98));
        w.server_result(0, Err("no stream within 60 s"), at(38));
        w.server_asked(1, at(38));
        save("starting", &mut w);
        // The run before stopped: no server answered through Tor, twice.
        let mut failed = start(900, None);
        failed.begin(Step::Tor, at(899));
        failed.done(Step::Data, at(898));
        failed.begin(Step::Ethereum, at(898));
        for i in 0..4 {
            failed.server_asked(i, at(898 - 60 * i as u64));
            failed.server_result(i, Err("no stream within 60 s"), at(838 - 60 * i as u64));
        }
        failed.fail("the node: unavailable: 0 of the required 1 servers confirmed it", at(600));
        let left: Progress = serde_json::from_str(&failed.json(at(600))).unwrap();
        let mut once = start(400, Some(left));
        once.begin(Step::Tor, at(399));
        once.done(Step::Data, at(398));
        once.begin(Step::Ethereum, at(398));
        for i in 0..4 {
            once.server_asked(i, at(398 - 15 * i as u64));
            once.server_result(i, Err("no stream within 15 s"), at(383 - 15 * i as u64));
        }
        once.fail("the node: unavailable: 0 of the required 1 servers confirmed it", at(330));
        let left: Progress = serde_json::from_str(&once.json(at(330))).unwrap();
        save("failed", &mut once);
        let mut w = start(50, Some(left));
        w.begin(Step::Tor, at(49));
        w.detail(Step::Tor, "20%");
        w.done(Step::Data, at(48));
        w.begin(Step::Ethereum, at(48));
        w.server_asked(0, at(48));
        save("restarted", &mut w);
        // Tor for 6 minutes.
        let mut w = start(370, None);
        w.begin(Step::Tor, at(369));
        w.detail(Step::Tor, "10%");
        w.done(Step::Data, at(368));
        w.begin(Step::Ethereum, at(368));
        for i in 0..3 {
            w.server_asked(i, at(368 - 70 * i as u64));
            w.server_result(i, Err("no stream within 60 s"), at(308 - 70 * i as u64));
        }
        w.server_asked(3, at(158));
        save("stuck", &mut w);
        // The page came up, then stopped answering.
        let mut w = start(600, None);
        w.skip(Step::Tor);
        w.done(Step::Data, at(598));
        w.begin(Step::Ethereum, at(598));
        w.done(Step::Ethereum, at(590));
        w.begin(Step::Page, at(590));
        w.done(Step::Page, at(590));
        save("page-up", &mut w);
    }
}
