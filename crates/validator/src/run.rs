//! `validator run`: the wiring of ARCHITECTURE.md, section 2 and the run
//! order below. Lane cli.
//!
//! 1. Data directory and `config.toml` (or `--config`); `Config::validate`;
//!    on a devnet the genesis and its clock, else `SystemClock`.
//! 2. A probe of `node.lock`: a second node on the same directory stops at
//!    once with a plain message. `Node::new` takes the lock for the whole
//!    process (node-core); the probe releases it before then.
//! 3. The logs: text or JSON lines on stderr and in `logs/validator.log`,
//!    which past 8 MiB becomes `logs/validator.old.log` (crate::logfile).
//!    No secret is logged: servers by name or origin only, never a URL that
//!    may hold an access key; no password, no key.
//! 4. One tokio runtime for the process, and in it Tor (when on):
//!    `p2p::tor::Tor` over `<data>/tor/`, bootstrapping in the background,
//!    shared by the p2p host and the outbound HTTP.
//! 5. node-outbound: `RoutePolicy`, `TorHttp`, `OutboundTransport` and `OutboundFetcher`.
//! 6. node-compute: `EthSource` (mainnet) or `ReplaySource` (devnet), and
//!    `DualCompute`.
//! 7. node: `FileStore`, `KeystoreSigner`; node-net: `P2pNetwork`.
//! 8. `Node::new` and the data source's own start (`Node::start_data`: its
//!    store and checks, no server asked), then node-ui's `start_at` with
//!    `Node::status_api` (on `ui.bind`, or this install's own port, B130;
//!    it writes `run/api.json` with the address it got) and the bootstrap list's
//!    keeper (Settings › Peers, `validator peers`), then the network
//!    (`Node::start`), a thread that hands the node the grants imported
//!    while it was stopped, then `Node::run` until Ctrl-C, SIGTERM or the
//!    service manager's stop. The page comes up before Tor, the network and
//!    Ethereum's servers (B118: with Tor blocked the page never came up,
//!    and the run stopped and was restarted for an hour); the light client
//!    starts in the data source's polls, which try again until a server
//!    answers.

use crate::cli::{self, Parsed};
use crate::common::{self, Fail, Loaded, Res};
use node::{FileStore, KeystoreSigner, Node, NodeParams, Ports};
use node_api::config::{LogFormat, Validated};
use node_api::ports::{Compute, DataSource};
use node_api::{Clock, PortError};
use node_compute::{CycleData, DualCompute, EthParams, EthSource, ReplaySource};
use node_net::{NetParams, P2pNetwork};
use node_outbound::{OutboundFetcher, OutboundTransport, RoutePolicy, TorHttp, TorHttpSettings, WithoutTor};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Runs `validator run ...`.
pub fn run(args: &[String]) -> ExitCode {
    common::main_of(&cli::RUN, args, run_node)
}

fn port_fail(e: PortError, what: &str) -> Fail {
    match e {
        PortError::NotYet(w) => Fail::not_yet(format!("{what} is not in this build yet ({w})")),
        other => Fail::failed(format!("{what}: {other}")),
    }
}

/// The run's choices beyond the configuration file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunFlags {
    /// Serve the UI and the local API.
    pub ui: bool,
    /// Open the browser at start.
    pub browser: bool,
    /// The log format.
    pub log_format: LogFormat,
    /// The log level.
    pub log_level: String,
}

/// The flags over the configuration.
///
/// # Errors
///
/// A bad `--log-format` or `--log-level`.
pub fn run_flags(p: &Parsed, v: &Validated) -> Res<RunFlags> {
    let c = &v.config;
    let log_format = match p.get("--log-format") {
        None => c.log.format,
        Some("text") => LogFormat::Text,
        Some("json") => LogFormat::Json,
        Some(other) => return Err(Fail::usage(format!("--log-format {other:?}: text or json"))),
    };
    let log_level = p.get("--log-level").unwrap_or(&c.log.level).to_string();
    if !["error", "warn", "info", "debug", "trace"].contains(&log_level.as_str()) {
        return Err(Fail::usage(format!("--log-level {log_level:?}: error, warn, info, debug or trace")));
    }
    Ok(RunFlags {
        ui: c.ui.enabled && !p.has("--no-ui"),
        browser: c.ui.open_browser && !p.has("--no-browser"),
        log_format,
        log_level,
    })
}

/// Fails at once when another process holds the data directory's lock.
///
/// # Errors
///
/// Another node runs on the directory, or the lock file cannot be opened.
pub fn probe_lock(data: &node_api::DataDir) -> Res<()> {
    let path = data.lock();
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| Fail::failed(format!("{}: {e}", path.display())))?;
    match f.try_lock() {
        Ok(()) => {
            let _ = f.unlock();
            Ok(())
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            let pid = std::fs::read_to_string(data.api_file())
                .ok()
                .and_then(|t| serde_json::from_str::<node_api::paths::ApiFile>(&t).ok())
                .map(|a| format!(" (process {})", a.pid))
                .unwrap_or_default();
            Err(Fail::failed(format!(
                "another validator is running on {}{pid}: one node per data directory",
                data.root().display()
            )))
        }
        Err(std::fs::TryLockError::Error(e)) => Err(Fail::failed(format!("{}: {e}", path.display()))),
    }
}

// ------------------------------------------------------------------ logs --

/// Where log lines go: stderr, and the log file when on
/// (`logs/validator.log`, bounded: crate::logfile).
#[derive(Clone)]
struct Tee {
    file: Option<Arc<Mutex<crate::logfile::LogFile>>>,
}

impl Write for Tee {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(buf);
        if let Some(f) = &self.file {
            f.lock().unwrap_or_else(|p| p.into_inner()).write_line(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let _ = std::io::stderr().flush();
        if let Some(f) = &self.file {
            f.lock().unwrap_or_else(|p| p.into_inner()).flush();
        }
        Ok(())
    }
}

/// The log file's health, once the logs are set up: what its writes met.
static LOG_HEALTH: std::sync::OnceLock<(std::path::PathBuf, Arc<crate::logfile::Health>)> = std::sync::OnceLock::new();

/// The log file's problem in plain words, while its writes fail.
pub fn log_problem() -> Option<String> {
    LOG_HEALTH.get().and_then(|(dir, h)| h.words(dir))
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Tee {
    type Writer = Tee;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// One JSON object per line: `ts`, `level`, `target`, `message` and the
/// event's fields.
struct JsonLayer {
    out: Tee,
}

struct Fields(serde_json::Map<String, serde_json::Value>);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_string(), serde_json::Value::String(format!("{value:?}")));
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.insert(field.name().to_string(), serde_json::Value::String(value.to_string()));
    }
    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.0.insert(field.name().to_string(), value.into());
    }
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.0.insert(field.name().to_string(), value.into());
    }
    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.0.insert(field.name().to_string(), value.into());
    }
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ` of now.
fn rfc3339_now() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let s = d.as_secs();
    let t = s % 86_400;
    format!(
        "{}T{:02}:{:02}:{:02}.{:03}Z",
        common::date_of(s / 86_400),
        t / 3600,
        (t / 60) % 60,
        t % 60,
        d.subsec_millis()
    )
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for JsonLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let mut f = Fields(serde_json::Map::new());
        event.record(&mut f);
        let mut line = serde_json::Map::new();
        line.insert("ts".into(), rfc3339_now().into());
        line.insert("level".into(), event.metadata().level().as_str().into());
        line.insert("target".into(), event.metadata().target().into());
        for (k, v) in f.0 {
            line.insert(k, v);
        }
        if let Ok(mut s) = serde_json::to_string(&serde_json::Value::Object(line)) {
            s.push('\n');
            let _ = self.out.clone().write_all(s.as_bytes());
        }
    }
}

/// What to do when a devnet node's peer-to-peer settings fail: copy the
/// slot's identity when the identity is wrong; turn Tor on (or the onion
/// off) when `p2p.onion` has no Tor client. Round 5's subject: the
/// identity hint followed "p2p.onion needs the Tor client".
fn devnet_hint(config: &Path, slot: Option<&str>, identity: &Path, error: &str) -> String {
    if error.contains("needs the Tor client") {
        return format!(". Turn Tor on in {} ([tor] enabled = true), or set p2p.onion = false", config.display());
    }
    match slot {
        Some(name) if error.contains("identity") => format!(
            ". This data directory is the devnet's {name}: copy {name}'s p2p/identity.key from the devnet's folder \
             (made by validator devnet init) to {}, or run validator init again beside that folder",
            identity.display()
        ),
        _ => String::new(),
    }
}

/// The filter: the level for the validator's own crates; Arti and libp2p
/// one step quieter at info. `VALIDATOR_LOG` overrides it.
pub fn log_filter(level: &str) -> String {
    if let Ok(f) = std::env::var("VALIDATOR_LOG") {
        if !f.trim().is_empty() {
            return f;
        }
    }
    match level {
        "info" => {
            "info,arti_client=warn,tor_chanmgr=warn,tor_circmgr=warn,tor_dirmgr=warn,tor_guardmgr=warn,libp2p=warn"
                .into()
        }
        other => other.to_string(),
    }
}

fn init_logs(l: &Loaded, f: &RunFlags) -> Res<()> {
    use tracing_subscriber::filter::{filter_fn, FilterExt};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    use tracing_subscriber::Layer as _;
    // The state machines' transition log, beside validator.log (crate::smlog).
    let transitions = if l.config.config.log.file {
        let dir = l.data.logs();
        let layer = crate::smlog::Layer::open(&dir)
            .map_err(|e| Fail::failed(format!("{}: {e}", dir.join(crate::smlog::FILE).display())))?;
        Some(layer.with_filter(filter_fn(crate::smlog::is_transition).with_max_level_hint(tracing::Level::DEBUG)))
    } else {
        None
    };
    let file = if l.config.config.log.file {
        let dir = l.data.logs();
        common::make_dir(&dir, false).map_err(|e| Fail::failed(format!("{}: {e}", dir.display())))?;
        let file = crate::logfile::LogFile::open(&dir, crate::logfile::CAP)
            .map_err(|e| Fail::failed(format!("{}: {e}", dir.join(crate::logfile::FILE).display())))?;
        let _ = LOG_HEALTH.set((dir, file.health()));
        Some(Arc::new(Mutex::new(file)))
    } else {
        None
    };
    let out = Tee { file };
    let filter = tracing_subscriber::EnvFilter::try_new(log_filter(&f.log_level))
        .map_err(|e| Fail::usage(format!("the log filter: {e}")))?;
    // validator.log and the progress file take the log level, and never the
    // transition log's lines, whatever the level.
    let keep = filter.and(filter_fn(|m| !crate::smlog::is_transition(m)));
    let result = match f.log_format {
        LogFormat::Text => tracing_subscriber::registry()
            .with(transitions)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(out)
                    .and_then(crate::progress::Layer)
                    .with_filter(keep),
            )
            .try_init(),
        LogFormat::Json => tracing_subscriber::registry()
            .with(transitions)
            .with(JsonLayer { out }.and_then(crate::progress::Layer).with_filter(keep))
            .try_init(),
    };
    result.map_err(|e| Fail::failed(format!("logs: {e}")))
}

// ------------------------------------------------------------------ Tor --

/// Arti's settings from `[tor]`: state and cache under `<data>/tor/`,
/// `proxy`, the holder's bridge lines that Tor can use here, and the
/// pluggable transport they name (`pluggable_transport`, else the lyrebird
/// beside the validator): [`node_net::bridges::held`], so a line Arti
/// can't read never reaches it (B139). Without bridges of the holder's,
/// the bridge ladder chooses ([`node_net::bridges`]).
/// Arti's permission check starts at the data folder: the folders above it
/// are the holder's (a Mac's world-writable `~/Library` stopped rc.8 at
/// every start), and the validator takes others' write off its own at
/// start ([`p2p::tor::storage::tighten`]).
///
/// At home, full vanguards (the peer-to-peer release; the owner: "IP
/// protection wins"): a home that accepts connections through Tor has an
/// onion service, which makes looking for its guard worth an attacker's
/// while, and full vanguards pin its onion circuits through two layers of
/// chosen relays. The mode is fixed as the client is made, so it holds for
/// the whole run, with or without the service. Arti's vanguard manager
/// keeps them across the client's restarts only with the patch in
/// vendor/tor-guardmgr. A rack keeps Arti's default, lite.
pub fn tor_settings(l: &Loaded) -> p2p::tor::TorSettings {
    let t = &l.config.config.tor;
    let mut s = p2p::tor::TorSettings::in_dir(l.data.root().join("tor")).checked_from(l.data.root());
    s.full_vanguards = l.config.config.mode == node_api::config::Mode::Home;
    let held = node_net::bridges::held::held(t);
    s.bridges = held.lines;
    s.outbound_proxy = t.proxy.clone();
    if let Some(path) = held.program {
        s.pluggable_transports =
            vec![p2p::tor::PluggableTransport { protocols: held.protocols, path, arguments: vec![] }];
    }
    s
}

/// TOR_PROXY's words (rc.13).
pub const PROXY_DOWN_WORDS: &str = "The proxy for Tor isn't answering. Open the program that runs it, or stop using \
                                    it in Settings › Privacy or with validator tor proxy --off.";

/// The Tor client's problems for the page and `validator status`: a folder
/// Arti refused when a bootstrap met it (`TOR_FOLDER`; the words name the
/// folder and the command, and Tor needs a restart after the fix), and for
/// the rest of the run, the unreadable state it set aside and started
/// fresh from (`TOR_STATE`, a notice: [`node::local_level`]).
pub fn tor_problems(tor: Option<p2p::tor::Tor>) -> impl Fn() -> Vec<(&'static str, String)> + Send + Sync {
    move || {
        let Some(t) = &tor else { return Vec::new() };
        let mut v = Vec::new();
        if let Some(w) = t.refused() {
            v.push(("TOR_FOLDER", format!("{w}. Then restart the validator service.")));
        }
        if let Some(a) = t.state_set_aside() {
            v.push((
                "TOR_STATE",
                format!(
                    "Tor's saved state on this computer couldn't be read, so the validator moved it to {} and \
                     started Tor fresh. You don't need to do anything.",
                    a.folder.display()
                ),
            ));
        }
        v
    }
}

/// Why Tor could not start, as the run's stop reason: a folder Arti refused
/// in its own words (which folder, what is wrong, the command that fixes
/// it; rc.8 said only "problem with filesystem permissions"), else Arti's.
pub fn tor_failed(e: &p2p::tor::TorError) -> String {
    match e {
        p2p::tor::TorError::Folder(_) => e.to_string(),
        e => format!("Tor: {e}"),
    }
}

/// B139: the holder's bridge lines that Tor can't use here left out of the
/// run, each in the log (an alert names them while `config.toml` still
/// lists them: [`bridge_problem`]). On rc.7 one such line, the bridge
/// page's own address, stopped every start. A configuration whose lines
/// all fail runs as one with none, so the bridge ladder chooses; a
/// `pluggable_transport` that isn't there gives way to the lyrebird beside
/// the validator.
pub fn hold_usable_bridges(mut l: Loaded) -> Loaded {
    let held = node_net::bridges::held::held(&l.config.config.tor);
    for s in &held.skipped {
        tracing::warn!(
            "Tor skips the bridge line \"{}\" because {}; the validator runs without it",
            p2p::tor::lines::shorten(&s.line),
            s.problem.words()
        );
        if let p2p::tor::lines::LineProblem::Unreadable(arti) = &s.problem {
            tracing::debug!("Arti on that line: {arti}");
        }
    }
    if let Some(p) = &held.missing_program {
        tracing::warn!(
            "tor.pluggable_transport {} isn't there; Tor uses the validator's own bridge program",
            p.display()
        );
        l.config.config.tor.pluggable_transport = None;
    }
    l.config.config.tor.bridges = held.lines;
    l
}

/// The alert for bridge lines Tor can't use (B139, `BRIDGE_LINE`): what
/// [`node_net::bridges::held`] leaves out of `config.toml` as it is now, so
/// the alert goes as soon as Settings removed them. The file is read again
/// only when it changed.
struct BridgeAlert {
    config: std::path::PathBuf,
    /// The file's time and length when it was read, and what it said.
    seen: Mutex<Option<(FileMark, Option<String>)>>,
}

/// A file's modification time and length.
type FileMark = (std::time::SystemTime, u64);

impl BridgeAlert {
    fn words(&self) -> Option<String> {
        let changed = std::fs::metadata(&self.config).and_then(|m| Ok((m.modified()?, m.len()))).ok();
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if let (Some(t), Some((at, words))) = (changed, seen.as_ref()) {
            if *at == t {
                return words.clone();
            }
        }
        let words = node_api::Config::load(&self.config)
            .ok()
            .and_then(|c| c.tor.enabled.unwrap_or(c.mode == node_api::Mode::Home).then_some(c))
            .and_then(|c| node_net::bridges::held::held(&c.tor).words());
        if let Some(t) = changed {
            *seen = Some((t, words.clone()));
        }
        words
    }
}

/// [`BridgeAlert`] over `config_path`: the alert's words while the file
/// lists bridge lines Tor can't use.
pub fn bridge_problem(config_path: &Path) -> impl Fn() -> Option<String> + Send + Sync {
    let a = BridgeAlert { config: config_path.to_path_buf(), seen: Mutex::new(None) };
    move || a.words()
}

/// The bridge ladder's plan (B119), when it runs: Tor on, and no bridges
/// of the holder's that Tor can use (`[tor] bridges` take precedence).
pub fn bridge_plan(l: &Loaded) -> Option<node_net::bridges::Plan> {
    let t = &l.config.config.tor;
    if !l.config.tor || !node_net::bridges::held::held(t).lines.is_empty() {
        return None;
    }
    let mut plan = node_net::bridges::Plan::release(&l.data.root().join("tor"), t.always_bridge, t.bridge_service);
    // B141: only a home node remembers a network as blocking Tor's relays;
    // a rack always tries them first.
    plan.steps.marks_blocks = l.config.config.mode == node_api::config::Mode::Home;
    // Behind a proxy lyrebird runs without Snowflake, which needs one that
    // carries UDP: the connect machine leaves its row out while one is set.
    plan.proxy = t.proxy.clone();
    // The bridge service is told the country only when the holder set it.
    plan.country = l.config.config.location.country.clone().filter(|c| c != "SPACE" && c != "XS");
    Some(plan)
}

/// The connect machine's configuration (node-net `sm::connect`): Tor on,
/// whether the status shows Tor's state (a host over Tor), whether the
/// holder's book applies, and the bridge ladder when one runs.
pub fn connect_cfg(l: &Loaded, plan: Option<&node_net::bridges::Plan>, book: bool) -> node_net::sm::connect::Cfg {
    use node_api::status::{WAY_CONFIGURED, WAY_RELAYS};
    node_net::sm::connect::Cfg {
        tor: l.config.tor,
        shows: node_net::hosts::host_uses_tor(&l.config),
        book,
        ladder: plan.map(|p| node_net::sm::connect::LadderCfg::of(&p.steps, &p.timers)),
        plain_way: if l.config.config.tor.bridges.is_empty() { WAY_RELAYS } else { WAY_CONFIGURED }.into(),
        // A Bootstrap's or a rack's onion service: its onion watcher owns
        // Tor client restarts (an ordinary home's leaves a stuck Tor to
        // this machine).
        onion: node_net::hosts::onion_owns_tor_restarts(&l.config),
        // The proxy at the start; Settings › Privacy changes it at once.
        proxy: l.config.config.tor.proxy.clone(),
        timers: node_net::sm::connect::Timers::default(),
    }
}

/// The outbound route policy of the configuration.
pub fn route_policy(v: &Validated) -> RoutePolicy {
    RoutePolicy { tor_ethereum: v.tor_ethereum, tor_fetches: v.tor_fetches, direct: v.config.tor.direct.clone() }
}

/// The fetcher of identities' documents and pictures from IPFS gateways
/// (`[content]`): the node's route policy, so through Tor when
/// `tor.fetches` is on, and at most [`node_api::content::GATEWAY_TIMEOUT`]
/// a request.
fn content_fetcher(policy: RoutePolicy, tor: Option<TorHttp>, without_tor: WithoutTor) -> OutboundFetcher {
    let f = OutboundFetcher::new(policy).with_timeout(node_api::content::GATEWAY_TIMEOUT).with_without_tor(without_tor);
    match tor {
        Some(t) => f.with_tor(t),
        None => f,
    }
}

/// [`content_fetcher`] as node-api's content takes it: a GET's body, at most
/// so many bytes, or why not in words.
fn content_fetch(f: &Arc<OutboundFetcher>) -> node_api::content::Fetch {
    use compare::transport::{Fetcher, Method, Request, GENERIC_USER_AGENT};
    let f = Arc::clone(f);
    Box::new(move |url: &str, max_bytes: u64| {
        let r = Request { method: Method::Get, url: url.into(), user_agent: GENERIC_USER_AGENT.into(), max_bytes };
        f.fetch(&r).map_err(|e| e.to_string())
    })
}

/// The release check (docs/releases-feed.md): the list at `[update] url`
/// through the node's route policy, so a home validator fetches it through
/// Tor and a rack directly; the key built into this release; the list kept
/// in `<data>/update/`. It reports newer releases; it installs nothing.
fn update_checker(
    l: &Loaded,
    policy: RoutePolicy,
    tor: Option<TorHttp>,
    without_tor: WithoutTor,
    clock: Arc<dyn Clock>,
) -> crate::update::UpdateChecker {
    crate::update::say_local_feed(&l.config.update_url);
    let fetcher_with = |timeout| {
        let f = OutboundFetcher::new(policy.clone()).with_timeout(timeout).with_without_tor(without_tor.clone());
        let f = crate::update::feed_fetcher(f);
        match &tor {
            Some(t) => f.with_tor(t.clone()),
            None => f,
        }
    };
    let (software_id, kind) = crate::software::software_id();
    let release = kind == crate::software::Kind::Release;
    let checker = crate::update::UpdateChecker::new(crate::update::Params {
        fetcher: Box::new(fetcher_with(crate::update::FETCH_TIMEOUT)),
        url: l.config.update_url.clone(),
        dir: l.data.update(),
        trust: releases::TRUSTED,
        software_id: release.then_some(software_id),
        version: node_api::RELEASE.to_string(),
        clock,
        mainnet: l.genesis.is_none(),
        check: l.config.update_check,
        auto: l.config.update_auto,
    });
    // "Update now" (node_api::install): a release build installed by the
    // .msi, the Mac app or the .deb downloads its next release on the
    // holder's press. An AppImage can replace its outer file for next time.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if release && node_api::install::UPDATE_NOW {
        if let Some(app) = crate::update::appimage::path() {
            return checker.with_appimage(
                app,
                l.data.clone(),
                l.config_path.clone(),
                Box::new(fetcher_with(crate::download::ATTEMPT_TIMEOUT)),
            );
        }
    }
    let exe = std::env::current_exe().ok();
    // node_api::install::UPDATE_NOW false: no Update now at all, so the
    // status and the Update page are rc.9's.
    let install = exe
        .as_deref()
        .filter(|_| release && node_api::install::UPDATE_NOW)
        .and_then(|p| node_api::install::Install::of(std::env::consts::OS, std::env::consts::ARCH, p));
    match install {
        Some(i) => checker.with_downloader(
            i,
            node_api::install::dir(l.data.root()),
            Box::new(fetcher_with(crate::download::ATTEMPT_TIMEOUT)),
        ),
        None => checker,
    }
}

// --------------------------------------------------------------- wiring --

/// What `run` built before the node: shared by every data source.
struct Common {
    l: Loaded,
    flags: RunFlags,
    clock: Arc<dyn Clock>,
    tor: Option<p2p::tor::Tor>,
    updates: Arc<crate::update::UpdateChecker>,
    /// "Connect without Tor on this network" (B119), at home with Tor on.
    without_tor: Option<Arc<node_net::WithoutTorHere>>,
    /// How this validator reaches the network: the connect machine, with
    /// Tor on.
    connect: Option<node_net::connect::ConnectHandle>,
    /// The addresses of the peers the run on the chain before had when it
    /// ended (D168), dialed at once on this one.
    carry: Vec<p2p::Multiaddr>,
    /// Each TDH day's consolidation source (P26 §6.0), given to the data
    /// source when it is made and set once the 6529 chain's genesis is read
    /// (`run_with`): until then a day waits.
    consolidations: Arc<node_compute::LateConsolidations>,
    /// The Ethereum fork horizon in force, given to the data source when it
    /// is made and set once the 6529 chain's genesis is read (`run_with`):
    /// until then this release's date.
    eth_horizon: node_api::EthHorizon,
    /// The 6529 chain's Ethereum reading when it is not the node's data
    /// source: a devnet's own Ethereum ([`devnet_eth_reading`]).
    eth_reading: Option<Arc<dyn chain_node::driver::eth_attest::EthReading>>,
    /// The prove route's reads from that devnet Ethereum, with it.
    eth_proofs: Option<node_api::ports::EthProofReads>,
    /// Identities' documents and pictures from IPFS, fetched by the node's
    /// route policy ([`content_fetch`]).
    content_fetch: Arc<OutboundFetcher>,
}

/// A Windows console event a run hears on its console (a hidden one under
/// the service).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg(any(windows, test))]
pub enum ConsoleEvent {
    /// Ctrl-Break.
    Break,
    /// The console window closing.
    Close,
    /// Windows shutting down.
    Shutdown,
    /// A user signing out (any user's, under a service).
    Logoff,
}

/// Whether `e` ends the run. Live bug 6: a run the validator's own service
/// started heard every user's sign-out and stopped cleanly, and Windows
/// started it again only at the next boot. Under its own service, only
/// Ctrl-Break ends it; the service manager ends it otherwise.
#[cfg(any(windows, test))]
pub fn stops_on(e: ConsoleEvent, under_service: bool) -> bool {
    match e {
        ConsoleEvent::Break => true,
        ConsoleEvent::Close | ConsoleEvent::Shutdown | ConsoleEvent::Logoff => !under_service,
    }
}

/// A console event heard: the stop flag set when it ends the run (true),
/// else a line in the log and the run goes on.
#[cfg(any(windows, test))]
fn heard(e: ConsoleEvent, under_service: bool, stop: &AtomicBool) -> bool {
    let what = match e {
        ConsoleEvent::Break => "Ctrl-Break",
        ConsoleEvent::Close => "the console window is closing",
        ConsoleEvent::Shutdown => "Windows is shutting down",
        ConsoleEvent::Logoff => "a user is signing out",
    };
    if stops_on(e, under_service) {
        tracing::info!("stopping ({what})");
        stop.store(true, Ordering::SeqCst);
        true
    } else {
        tracing::info!("{what}; the service's validator keeps running, and the service manager ends it");
        false
    }
}

/// Stops on Ctrl-C, and on SIGTERM where there is one.
fn stop_on_signals(rt: &tokio::runtime::Runtime, stop: Arc<AtomicBool>) {
    let s = stop.clone();
    rt.spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::info!("stopping (Ctrl-C)");
            s.store(true, Ordering::SeqCst);
        }
    });
    #[cfg(unix)]
    rt.spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            term.recv().await;
            tracing::info!("stopping (SIGTERM)");
            stop.store(true, Ordering::SeqCst);
        }
    });
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        // Live bug 6: a run the validator's own service started hears every
        // user's sign-out (and the shutdown and close events) on its hidden
        // console; it is the machine's validator, not that user's, and the
        // service manager ends it when it should. Elsewhere they stop it.
        let under_service = crate::progress::started_by_own_service();
        let s = stop.clone();
        rt.spawn(async move {
            if let Ok(mut c) = windows::ctrl_break() {
                while c.recv().await.is_some() {
                    if heard(ConsoleEvent::Break, under_service, &s) {
                        break;
                    }
                }
            }
        });
        let s = stop.clone();
        rt.spawn(async move {
            if let Ok(mut c) = windows::ctrl_close() {
                while c.recv().await.is_some() {
                    if heard(ConsoleEvent::Close, under_service, &s) {
                        break;
                    }
                }
            }
        });
        let s = stop.clone();
        rt.spawn(async move {
            if let Ok(mut c) = windows::ctrl_shutdown() {
                while c.recv().await.is_some() {
                    if heard(ConsoleEvent::Shutdown, under_service, &s) {
                        break;
                    }
                }
            }
        });
        // The listener stays while the run lasts: with one, the handler
        // tells Windows the event was handled, and the run goes on.
        rt.spawn(async move {
            if let Ok(mut c) = windows::ctrl_logoff() {
                while c.recv().await.is_some() {
                    if heard(ConsoleEvent::Logoff, under_service, &stop) {
                        break;
                    }
                }
            }
        });
    }
    #[cfg(not(any(unix, windows)))]
    let _ = stop;
}

/// The data source of a node on Ethereum mainnet, over `params`: it reads
/// by the Ethereum fork horizon in `horizon`, the cell [`wire_eth_horizon`]
/// sets once the 6529 chain's genesis is read.
fn mainnet_source(params: EthParams, horizon: &node_api::EthHorizon) -> EthSource {
    EthSource::new(params).with_eth_horizon(horizon.clone())
}

/// Gives the Ethereum fork horizon in force on the 6529 chain to the
/// node's two readers of it: the data source, through `source` (the cell a
/// mainnet one reads by, [`mainnet_source`]), and the node's alerts, status
/// and page. `at` is the chain's (`ChainRun::eth_horizon`, from its
/// genesis's schedule); with no genesis both keep this release's date.
fn wire_eth_horizon<D, C>(at: Option<node_api::HorizonAt>, source: &node_api::EthHorizon, node: &Node<D, C>)
where
    D: DataSource<Input = CycleData> + 'static,
    C: Compute<Input = CycleData> + 'static,
{
    if let Some(at) = at {
        source.set(at.clone());
        node.set_eth_horizon(at);
    }
}

fn run_with<D, C>(c: Common, data_source: D, compute: C, stop: Arc<AtomicBool>) -> Res<Ended>
where
    D: DataSource<Input = CycleData> + 'static,
    C: Compute<Input = CycleData> + 'static,
{
    let l = &c.l;
    let store = FileStore::open(&l.data.store()).map_err(|e| port_fail(e, "the node store"))?;
    crate::keygen::check_password_file(l)?;
    let signer =
        Arc::new(KeystoreSigner::open(&l.data, &l.config.config.keys, &l.network).map_err(crate::keygen::signer_fail)?);
    let net_params = NetParams {
        network: l.network.clone(),
        config: l.config.clone(),
        data: l.data.clone(),
        clock: c.clock.clone(),
        tor: c.tor.clone(),
    };
    // A devnet node's identity must be its genesis slot's: said before the
    // UI comes up and "the validator is running" is logged (round 3: both
    // came first, then the run failed with no hint).
    if let Some(g) = &l.genesis {
        if let Err(e) = node_net::host_config(&net_params) {
            let slot = l.config.config.devnet.as_ref().and_then(|d| g.nodes.get(d.node_index as usize));
            let hint =
                devnet_hint(&l.config_path, slot.map(|n| n.name.as_str()), &l.data.p2p_identity(), &e.to_string());
            return Err(Fail::failed(format!("the peer-to-peer network: {e}{hint}")));
        }
    }
    let net = Arc::new(P2pNetwork::new(net_params.clone()).map_err(|e| port_fail(e, "the peer-to-peer network"))?);
    let net_for_switch = net.clone();
    // Signed release lists from peers go to the release check, which also
    // passes on the lists it verifies (docs/releases-feed.md).
    net.set_release_feed(c.updates.clone());
    if let Some(h) = &c.without_tor {
        net.set_without_tor(h.clone());
    }
    if let Some(h) = &c.connect {
        net.set_connect(h.clone());
    }
    // The 6529 chain beside the daily path, given to the network before it
    // starts (crate::chain): its genesis and TDH days only. Its store and
    // engine open after the node starts, below.
    let chain = crate::chain::open(l, c.clock.clone(), &signer, &net, c.updates.clone());
    // The TDH days' consolidation source (P26 §6.0): this chain's identity
    // switch and the membership its engine keeps; with no chain here, the
    // events up to B_N every day.
    c.consolidations.set(chain.run.consolidations());
    // 0.28.0: the cycles a release before the identity switch computed
    // under tdh-v1.4 from the switch's first tdh-v1.5 day on are set aside,
    // kept, and computed again (node::stale_rule), before the node opens
    // its store. A store whose cycles can't be listed is said, and the node
    // starts as it is.
    if let Some(from) = chain.run.membership.as_ref().and_then(|d| d.v15_from()) {
        let rule = node::stale_rule::rule_v15();
        if let Err(e) = node::stale_rule::set_aside_cycles(&store, from, &rule, c.clock.now()) {
            tracing::warn!("the cycles computed before the identity switch couldn't be looked at: {e}");
        }
    }
    // 0.28.1: the data folder kept out of backups at every start, whatever
    // made it (crate::backups); a failure is a warning.
    for w in crate::backups::keep_out(l.data.root()) {
        tracing::warn!("{w}");
    }
    c.updates.set_network(net.clone());
    // D130's queries through node-net's client: an answer counts only when
    // the peers that answered include bootstrap nodes of two operators
    // (P53 §11.4; security review H7).
    // B101: a round asks more peers when its first answers are slow, after
    // 15 s through Tor, 3 s without.
    let first_wait = if l.config.tor { node_net::history::FIRST_WAIT } else { std::time::Duration::from_secs(3) };
    let history = Arc::new(
        node_net::HistoryClient::for_node(net.clone(), &net_params)
            .map_err(|e| port_fail(e, "the bootstrap list"))?
            .with_first_wait(first_wait),
    );
    // Where each machine that serves the history is (D156), by the IP data
    // the release ships when it is there; else the address's network.
    if let Some(place) = node::labels::ip_place(&node::labels::geo_dirs(l.data.geo())) {
        node_net::location::set_ip_place(place);
    }
    // Settings › Peers and `validator peers`: config.toml's p2p.bootstrap;
    // a peer added while the node runs is dialed at once, and its operator
    // counts for the history check at once.
    let peers = Arc::new(
        crate::peers::NodePeers::new(l.config_path.clone(), net_params.clone(), net.clone())
            .with_history(history.clone()),
    );
    let ports = Ports {
        clock: c.clock.clone(),
        store: Arc::new(store),
        signer: signer.clone(),
        data: data_source,
        compute,
        network: net,
        comparator: None,
        chain_days: chain.run.feed.clone().map(|f| f as Arc<dyn node_api::ports::ChainDays>),
    };
    let node = Node::new(
        NodeParams {
            network: l.network.clone(),
            config: l.config.clone(),
            data: l.data.clone(),
            devnet: l.genesis.clone(),
        },
        ports,
    )
    .map_err(|e| port_fail(e, "the node"))?;
    node.set_history_peers(history);
    // The Ethereum fork horizon in force: the chain's rule set's
    // ethKnownUntil, read by the light client and the scan (the data
    // source) and by the node's alerts and status.
    wire_eth_horizon(chain.run.eth_horizon(), &c.eth_horizon, &node);
    if let Some(resume) = chain.run.resume() {
        node.set_chain_resume(resume);
    }
    // CHAIN_OFF while the chain is stopped on this computer (review M3).
    node.set_chain_stop(chain.stopped());
    // CHAIN_UNPLANNED while an epoch's chain duties can't be worked out.
    node.set_chain_unplanned(chain.unplanned());
    // CHAIN_TURNS_MISSED while own chain turns in a row made no block, and
    // CHAIN_KEY_ELSEWHERE once another computer signed with a chain key.
    node.set_chain_turn_alerts(chain.turn_alerts());
    // TDH_DISAGREE, ATTEST_MISSED, TDH_DAY_LATE and TDH_LISTS_WAIT under
    // rule version 5, and the daily certificate's alerts quiet then.
    node.set_chain_tdh(chain.tdh());
    node.set_grant_views(chain.run.grant_views());
    // 0.31.1: while the chain stopped as this release is too old to follow
    // it, the update comes first: it installs and downloads at once, not
    // after the day's vote.
    let too_old = chain.run.release_too_old_fn();
    node.set_release_too_old(too_old.clone());
    c.updates.set_release_too_old(too_old);
    // The days TDH groups wallets by the chain's identities, and the most
    // wallets an identity holds then: a key's authorization note says so.
    if let Some(days) = chain.run.identity_days() {
        node.set_identity_days(days);
    }
    // Under rule version 2's join rules the chain's joiner sends this
    // computer's daily grant, so its account joins the chain with nothing
    // to sign, and after a lapse its own key's rejoin.
    chain.run.set_join_grants(node.chain_join_grants());
    // A key the holder retired never signs on the chain: kept out of the
    // chain's key ring at its start and dropped from the chain duties when
    // retired while running.
    chain.run.set_retired(node.chain_retired());
    // Under rule version 13 the chain's Ethereum head attester signs from
    // this computer's own checked reading of finalized Ethereum: the data
    // source's, or on a devnet with its own Ethereum, that one's.
    chain.run.set_eth_reading(c.eth_reading.clone().unwrap_or_else(|| node.chain_eth_reading()));
    // The prove route reads the same source's proofs, under
    // `[chain.eth_prove]`, and how far below its finalized block it keeps
    // state (`[ethereum] state_keep_blocks`).
    chain.run.set_eth_proofs(
        c.eth_proofs.clone().unwrap_or_else(|| node.chain_eth_proofs()),
        c.l.config.config.chain.eth_prove.as_ref(),
        c.l.config.config.ethereum.state_keep_blocks(),
    );
    // The chain's backup duty (P61 8.2) while the newest verified release
    // list leaves it on (`backup_duty`).
    chain.run.set_backup_duty(node.chain_backup_duty());
    // The 6529 chain stops following at the first slot of a rule version
    // this release can't run, as the newest verified release list held
    // dates it (`rule_starts`), and signs nothing there.
    chain.run.set_rule_starts(node.chain_rule_starts());
    node.set_updates(c.updates.clone());
    // Tor's carry check tries no onion while the node's own vote is due
    // (the status's rule, as the Tor speed test's).
    let status = node.status_api();
    let vote_due: Arc<dyn Fn() -> bool + Send + Sync> =
        Arc::new(move || node_api::torspeed::vote_due(&status.status()));
    net_for_switch.set_vote_due(vote_due.clone());
    // The connect machine's shell starts no new Tor client while it is.
    if let Some(h) = &c.connect {
        h.set_vote_due(vote_due);
    }
    // The answer reads the node, which holds the network: cleared however
    // this run ends, so both are freed before a next chain's.
    let _vote_due = ClearVoteDue(net_for_switch.clone(), c.connect.clone());
    // Settings and the status check bridge lines with Arti's parser, as the
    // start did (B139).
    node.set_bridge_check(node_net::bridges::held::check());
    // A log file that can't be written is an AL2 alert, LOG, until it can;
    // bridge lines Tor can't use are BRIDGE_LINE while config.toml lists
    // them (B139).
    // Tor's: a folder it refused (TOR_FOLDER), its unreadable state set
    // aside in this run (TOR_STATE, a notice).
    let bridges = bridge_problem(&l.config_path);
    let tor = tor_problems(c.tor.clone());
    // The proxy Tor goes through doesn't answer while Tor isn't connected:
    // TOR_PROXY, from the connect machine's view, while it holds (tor.use
    // PROXY_DOWN, or under the relay fallback, where Tor still carries the
    // Ethereum calls).
    let connect = c.connect.clone();
    node.set_local_problems(Arc::new(move || {
        let log = log_problem().map(|w| ("LOG", w));
        let proxy = connect
            .as_ref()
            .filter(|h| h.view().proxy_answers == Some(false))
            .map(|_| ("TOR_PROXY", PROXY_DOWN_WORDS.to_string()));
        log.into_iter().chain(bridges().map(|w| ("BRIDGE_LINE", w))).chain(tor()).chain(proxy).collect()
    }));
    // The Network page names a validator's release from the list held, and
    // the release's built-in peers as 6529's (B96).
    let names = c.updates.clone();
    node.set_release_names(Arc::new(move |id: &[u8; 32]| names.release_named(id)));
    if l.network.kind == node_api::NetworkKind::Mainnet {
        node.set_built_in_peers(node_net::RELEASE_BOOTSTRAP);
    }
    // What the page's "Check it yourself" adds to `validator cert export`.
    // One separator throughout (round 6: a forward-slash folder given,
    // then a backslash before the node's own folder).
    let shown = common::shown(&common::strip_verbatim(l.data.root().to_path_buf()));
    node.set_cli_data_dir((!crate::open::found_without_flag(&l.data)).then_some(shown));
    // softwareId: the release manifest beside the binary, else this
    // development build's version and commit (P53 §7.5).
    let (software_id, kind) = crate::software::software_id();
    node.set_software_id(software_id);
    crate::progress::software(
        &node_api::hex::h32(&software_id),
        match &kind {
            crate::software::Kind::Release => None,
            crate::software::Kind::Development(why) => Some(why.as_str()),
        },
        crate::software::build_kind(&kind),
    );
    match kind {
        crate::software::Kind::Release => {
            tracing::info!(software_id = %node_api::hex::h32(&software_id), "a release build")
        }
        crate::software::Kind::Development(why) => tracing::info!(
            software_id = %node_api::hex::h32(&software_id),
            commit = crate::software::code_commit(),
            "this program reports itself as a development build of {}: {why}",
            node_api::RELEASE
        ),
    }
    // What the daily computation frees goes back to the system every 10
    // minutes (glibc keeps it otherwise), with a line an hour; and after
    // each computation, so a new validator working out days back to back
    // doesn't hold every day's freed memory at once.
    crate::memtrim::start();
    node.set_after_compute(std::sync::Arc::new(crate::memtrim::after_compute));
    // rc.27: the day's memory peaks, the validator's and the machine's, read
    // once a minute (every second while a day is worked out) and kept in
    // run/memory.json, for the page's Hardware row (node memory).
    node::memory::start(&l.data);
    // Keep this computer awake while plugged in ([node] keep_awake, rc.27):
    // on a Mac or a Windows PC, held from here until the validator stops,
    // the switch read again from config.toml as Settings writes it.
    let awake = crate::keepawake::start(l.config_path.clone(), stop.clone());
    if let Some(a) = &awake {
        node.set_power(a.source());
    }
    // Where this node runs (D126), worked out on this machine; never on a
    // devnet, whose nodes share one.
    if l.genesis.is_none() {
        node.detect_location(node::labels::geo_dirs(l.data.geo()));
    }
    // The data source's own start (its store, no server asked) comes
    // before the page and the API answer, so the first status already
    // holds what it kept (a restarted joiner's history). Tor, the network
    // and Ethereum's servers come after the page (B118).
    node.start_data().map_err(|e| port_fail(e, "the node"))?;
    // The devnet gate's restart check reads this line, the network's and
    // the chain store's: the daily path starts before the chain opens.
    tracing::info!("the daily node started");
    crate::progress::done(crate::progress::Step::Data);
    // A process that didn't run for seconds on end is logged: the app's
    // "not answering" can then be told apart from a page that didn't
    // answer.
    crate::stall::start();
    crate::progress::begin(crate::progress::Step::Ethereum);
    watch_ethereum(node.status_api(), stop.clone());
    // The IPFS content's threads, ended with the page at the run's end, so
    // the next chain's run opens docs/ipfs/ with none of them left.
    let mut ipfs: Option<Arc<node_api::content::Content>> = None;
    let ui = if c.flags.ui {
        crate::progress::begin(crate::progress::Step::Page);
        // With ui.lan on, every interface (Settings › Access writes ui.lan
        // alone and leaves ui.bind on loopback). With no ui.bind, this
        // install's own port, drawn at random once (B130).
        let listen = l.config.config.ui.listen().map_err(Fail::usage)?;
        match node_ui::start_at(listen, l.config.config.ui.lan, l.data.clone(), node.status_api()) {
            Ok(started) => {
                let h = started.handle;
                page_moved(&started.passed, h.local_addr.port(), started.drawn.as_ref(), &l.data);
                crate::progress::done(crate::progress::Step::Page);
                h.set_peers(peers);
                let fetch = Some(content_fetch(&c.content_fetch));
                let updates: Arc<dyn node_api::ports::Updates> = c.updates.clone();
                let content = crate::chain::content(&chain, l, fetch, Some(updates));
                ipfs.clone_from(&content);
                h.set_chain(crate::chain::api(&chain, node.status_api(), &l.data, content));
                // The one-time login link holds a token. It goes to a terminal
                // only: under a service manager stdout is the journal, which
                // other users and log shippers read (security review, Low).
                // Otherwise it goes to run/login-url (0600) and the log says
                // where; `validator open --print` mints a fresh one any time.
                use std::io::IsTerminal;
                let shown = if std::io::stdout().is_terminal() {
                    // With Access on, a second link for another device on
                    // the home network (0.30): 127.0.0.1 on a phone is the
                    // phone itself.
                    let other = if l.config.config.ui.lan { h.new_network_login_url() } else { None };
                    for line in startup_lines(&h.login_url, l.config.config.ui.lan, other.as_deref()) {
                        println!("{line}");
                    }
                    true
                } else {
                    match node_ui::write_login_file(&l.data, &h.login_url) {
                        Ok(p) => println!("{}", file_line(&h.local_addr, &common::shown(&p), l.config.config.ui.lan)),
                        Err(e) => {
                            println!("The UI is at http://{}; run validator open for a login link ({e})", h.local_addr)
                        }
                    }
                    false
                };
                if !l.config.config.ui.lan && c.flags.browser && shown && !crate::grant::open_browser(&h.login_url) {
                    tracing::info!("could not open a browser; open the address above");
                }
                tracing::info!(address = %h.local_addr, "the local UI and API are up");
                Some(h)
            }
            Err(node_ui::NotStarted::Port(PortError::NotYet(w))) => {
                crate::progress::skip(crate::progress::Step::Page);
                tracing::warn!("the UI is not in this build yet ({w}); running without it");
                None
            }
            Err(e) => return Err(Fail::failed(ui_start_failed(&e, &l.data))),
        }
    } else {
        crate::progress::skip(crate::progress::Step::Page);
        None
    };
    // The network, with the page up: a home node with p2p.relays waits for
    // Tor here, up to three minutes, and the page shows it connecting.
    // `run` does not start it again.
    crate::progress::begin(crate::progress::Step::Peers);
    watch_peers(node.status_api(), stop.clone());
    if let Err(e) = node.start() {
        if let Some(h) = ui {
            h.stop();
        }
        if let Some(n) = ipfs {
            n.stop();
        }
        let _ = std::fs::remove_file(l.data.api_file());
        return Err(port_fail(e, "the node"));
    }
    tracing::info!("the network is up");
    // API mode ([chain.api]), before the open so its taps go on the
    // driver's ports: held for the run, refused beside a validator key.
    let _api_mode = crate::chain::api_mode(&chain, l);
    // The daily node and the network run: now the chain's store, index and
    // engine open, on the chain's own thread (the node review's H1).
    chain.begin();
    submit_pending_grants(node.status_api(), l.data.clone(), stop.clone());
    c.updates.spawn(stop.clone(), node.status_api());
    // The peers of the chain before, dialed at once (D168).
    if !c.carry.is_empty() {
        net_for_switch.carry(c.carry.clone());
    }
    let switched = Arc::new(Mutex::new(None));
    if let Some(t) = l.network.switch_unix() {
        stop_at_next_chain(c.clock.clone(), t, stop.clone(), net_for_switch.clone(), switched.clone());
    }
    tracing::info!(chain = %l.network.chain_id, "the validator is running; Ctrl-C stops it");
    let result = node.run(&stop);
    // The computer may sleep again (caffeinate ends with the process too).
    if let Some(a) = awake {
        a.finish();
    }
    if let Some(h) = ui {
        h.stop();
    }
    if let Some(n) = ipfs {
        n.stop();
    }
    let _ = std::fs::remove_file(l.data.api_file());
    let switched = switched.lock().unwrap_or_else(|e| e.into_inner()).take();
    match result {
        Ok(()) if switched.is_some() => {
            // The next chain's run opens the same store of Ethereum data at
            // once, while this run's threads may still hold this node: its
            // data source lets go of the store first. If it can't, the
            // process ends and the service manager starts it on the next
            // chain.
            node.close_data().map_err(|e| port_fail(e, "the move to the next chain"))?;
            let peers = switched.unwrap_or_default();
            tracing::info!(chain = %l.network.chain_id, peers = peers.len(), "stopped at the end of the chain");
            Ok(Ended::NextChain(peers))
        }
        Ok(()) => {
            tracing::info!("stopped");
            Ok(Ended::Stopped)
        }
        Err(e) => Err(port_fail(e, "the node")),
    }
}

/// Grants `validator grant import` kept while no node ran (`SUBMITTED`, not
/// published): the running node checks, keeps and publishes each one
/// through `SubmitGrant`, once its network is up. A grant whose reference
/// block cannot be checked yet is tried again every 15 seconds for an hour.
/// Why the page did not start, and what to do (B130; round 6's operator:
/// the raw "Only one usage of each socket address … (os error 10048)" and
/// no hint). The first line is what the app's start screen shows
/// (`run/progress.json` keeps it, without addresses): what the system said
/// about each port tried, and no guess at which program it is. The lines
/// after it, for the log and the terminal, name the addresses and what to
/// do.
fn ui_start_failed(e: &node_ui::NotStarted, data: &node_api::DataDir) -> String {
    use node_ui::Refused;
    let node_ui::NotStarted::Refused { own, tried } = e else {
        return format!("the page did not start: {e}");
    };
    let ports: Vec<String> = tried.iter().map(|(a, _)| a.port().to_string()).collect();
    let ports = match ports.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
        _ => ports.join(""),
    };
    let addrs: Vec<String> = tried.iter().map(|(a, r)| format!("{a} ({})", refused_words(r))).collect();
    let in_use = tried.iter().all(|(_, r)| *r == Refused::InUse);
    let kept = tried.iter().all(|(_, r)| *r == Refused::NotAllowed);
    let either = tried.iter().all(|(_, r)| matches!(r, Refused::InUse | Refused::NotAllowed));
    let config = common::shown(&data.config());
    if *own {
        let first = if in_use {
            format!("another program on this computer is using port {ports}, which ui.bind in config.toml sets")
        } else if kept {
            format!("this computer does not let it use port {ports}, which ui.bind in config.toml sets")
        } else {
            format!("its page could not use port {ports}, which ui.bind in config.toml sets")
        };
        return format!(
            "{first}\nIt tried {}. Stop the program that holds it, or change bind under [ui] in {config}. Without \
             a bind line, the validator picks a free port of its own.",
            addrs.join(", ")
        );
    }
    let first = if in_use {
        format!("another program on this computer is using every port it tried: {ports}")
    } else if kept {
        format!("this computer does not let it use any port it tried: {ports}")
    } else if either {
        format!("every port it tried is in use by another program on this computer, or not allowed: {ports}")
    } else {
        format!("its page could not listen on any port it tried: {ports}")
    };
    format!("{first}\nIt tried {}.", addrs.join(", "))
}

/// A refusal in the log's words.
fn refused_words(r: &node_ui::Refused) -> String {
    match r {
        node_ui::Refused::InUse => "in use by another program".into(),
        node_ui::Refused::NotAllowed => "not allowed by this computer".into(),
        node_ui::Refused::Other(e) => e.clone(),
    }
}

/// The page came up on a port other than the one this install kept
/// (B130): the log and the start's events say which ports were refused
/// and where the page is now. `run/api.json` names the new address, and
/// the app finds it there.
fn page_moved(
    passed: &[(u16, node_ui::Refused)],
    port: u16,
    drawn: Option<&Result<u16, String>>,
    data: &node_api::DataDir,
) {
    for (p, why) in passed {
        tracing::warn!(port = p, "the page's port {p} is {}; trying another", refused_words(why));
    }
    match drawn {
        Some(Ok(p)) => {
            tracing::info!(port = p, "the page's port is now {p}, kept in {}", common::shown(&data.ui_port()))
        }
        Some(Err(e)) => tracing::warn!(port, "the page's port {port} could not be kept for the next start: {e}"),
        None => {}
    }
    if let Some((first, _)) = passed.first() {
        let words = if passed.len() == 1 {
            format!("Port {first} was taken, so the page moved to port {port}.")
        } else {
            format!("Ports {first} and {} more were taken, so the page moved to port {port}.", passed.len() - 1)
        };
        crate::progress::event("validator", "warn", &words);
    }
}

/// A round of the light client's start that ended without a start, in the
/// Starting screen's words: the step's detail and the event. A round that
/// asked no server is said as such, and one whose servers answered too
/// (auth lane, rc.8: "No Ethereum server answered" with every server "not
/// asked yet").
fn eth_round_words(
    c: &node_api::status::ConnectingView,
    servers: &[node_api::status::ServerView],
    rounds: u32,
    wait: &str,
) -> (String, String) {
    use node_api::status::{SERVER_NOT_ASKED, SERVER_OK};
    // Why the round ended, in the node's word (ConnectingView.why, the eth
    // lane's), as the page says it (views.js ethState); worked out from the
    // servers only when it doesn't say.
    let why = c.why.as_deref().unwrap_or_else(|| {
        let asked = c.tried > 0 || servers.iter().any(|x| !x.state.is_empty() && x.state != SERVER_NOT_ASKED);
        if !asked {
            "NOT_ASKED"
        } else if servers.iter().any(|x| x.state == SERVER_OK) {
            "REFUSED"
        } else {
            "NO_ANSWER"
        }
    });
    if why == "CHECKPOINT" {
        return (
            "its starting point no longer works, update the validator".to_string(),
            "The starting point this release has for Ethereum no longer works. Update the validator.".to_string(),
        );
    }
    if why == "NOT_ASKED" {
        return (
            format!("not started, next try in {wait}"),
            format!("The validator couldn't start asking Ethereum servers (try {rounds}). It tries again in {wait}."),
        );
    }
    if !matches!(why, "NO_ANSWER" | "REFUSED") {
        return (
            format!("not started yet, next try in {wait}"),
            format!(
                "The validator couldn't start from Ethereum's servers yet (try {rounds}). It tries again in {wait}."
            ),
        );
    }
    if why == "REFUSED" {
        return (
            format!("servers answered, not started yet, next try in {wait}"),
            format!(
                "Ethereum servers answered, but the validator couldn't start from their answers (try {rounds}). It tries again in {wait}."
            ),
        );
    }
    (
        format!("no answer yet, next try in {wait}"),
        format!("No Ethereum server answered (try {rounds}). The validator tries again in {wait}."),
    )
}

/// The Ethereum step of `run/progress.json` (the app's Starting screen):
/// done once the light client started, which happens in the data source's
/// polls (B118); each round that ends without an answer says when the next
/// one starts, in plain words and without a server's name.
fn watch_ethereum(api: Arc<dyn node_api::StatusApi>, stop: Arc<AtomicBool>) {
    use crate::progress::{self, Step};
    let spawned = std::thread::Builder::new().name("validator-eth-progress".into()).spawn(move || {
        let mut rounds = 0;
        while !stop.load(Ordering::SeqCst) {
            let s = api.status();
            let Some(c) = s.data.connecting else {
                progress::done(Step::Ethereum);
                return;
            };
            if c.rounds > rounds {
                rounds = c.rounds;
                let wait = node_compute::light_retry_pause(rounds).as_secs();
                let wait = if wait >= 60 { format!("{} min", wait / 60) } else { format!("{wait} s") };
                let (detail, event) = eth_round_words(&c, &s.data.servers, rounds, &wait);
                progress::detail(Step::Ethereum, &detail);
                progress::event("ethereum", "warn", &event);
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("the start's Ethereum step is not followed: {e}");
    }
}

/// The Peers step of `run/progress.json` (the app's Starting screen): what
/// it waits on while no peer is connected, then done at the first one,
/// with an event that says how the node reaches them (through Tor, without
/// Tor on this network as the holder chose, or directly). Peers are
/// counted, never named.
fn watch_peers(api: Arc<dyn node_api::StatusApi>, stop: Arc<AtomicBool>) {
    use crate::progress::{self, Step};
    let spawned = std::thread::Builder::new().name("validator-peers-progress".into()).spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            let s = api.status();
            let (peers, way) = peers_words(&s);
            if peers > 0 {
                progress::event("peers", "info", &way);
                progress::done(Step::Peers);
                return;
            }
            progress::detail(Step::Peers, &way);
            std::thread::sleep(Duration::from_secs(1));
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("the start's peers step is not followed: {e}");
    }
}

/// How many peers are connected, and the Peers step's words for it: with
/// none, what it waits on; with some, how it reached them.
fn peers_words(s: &node_api::status::StatusSnapshot) -> (u32, String) {
    use node_api::display::TorUse;
    let n = s.net.peers;
    // The node's one answer for what Tor is doing (tor.use).
    let u = s.tor_use();
    if n == 0 {
        let wait = if u == TorUse::OffHere {
            "Without Tor on this network, as you chose"
        } else if u.is_the_way() && !u.carries() {
            "Waiting for Tor"
        } else {
            "Asking the validators it knows"
        };
        return (0, wait.to_string());
    }
    let them = if n == 1 { "1 validator".to_string() } else { format!("{n} validators") };
    let how = match u {
        TorUse::OffHere => " without Tor on this network",
        TorUse::Relays => " through your relays",
        // Connected while Tor is the way out here: through it, even during
        // a loss that hasn't closed them yet.
        // Not in a data center, whose Tor serves its onion service while
        // it reaches peers over the open internet.
        _ if u.is_the_way() && s.mode != "rack" => " through Tor",
        _ => " directly",
    };
    (n, format!("Connected to {them}{how}."))
}

fn submit_pending_grants(api: Arc<dyn node_api::StatusApi>, data: node_api::DataDir, stop: Arc<AtomicBool>) {
    let spawned = std::thread::Builder::new().name("validator-grants".into()).spawn(move || {
        let mut settled = std::collections::BTreeSet::new();
        let mut warned = std::collections::BTreeSet::new();
        let mut left = 0;
        for _ in 0..240 {
            // The network starts with `Node::run`; publish after it.
            for _ in 0..15 {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            left = crate::grant::submit_pending(&data, &*api, &mut settled, &mut warned);
            if left == 0 {
                return;
            }
        }
        // An hour of tries: said, not dropped without a word.
        let words = grants_left_words(left);
        tracing::warn!("{words}");
        crate::progress::event("data", "warn", &words);
    });
    if let Err(e) = spawned {
        tracing::warn!("grants imported while the node was stopped are not published: {e}");
    }
}

/// What the grant retry says when it gives up after an hour with `left`
/// grants still waiting for their reference block.
fn grants_left_words(left: usize) -> String {
    let (n, are) = if left == 1 { ("1 grant".to_string(), "is") } else { (format!("{left} grants"), "are") };
    format!("{n} imported while the validator was stopped {are} not published yet. Restart the validator to try again.")
}

/// The startup summary: what this node is and how it reaches the world.
/// Server names only; a URL may hold an access key.
fn log_summary(l: &Loaded, f: &RunFlags) {
    let v = &l.config;
    tracing::info!(
        release = node_api::RELEASE,
        rule = node_api::RULE_VERSION,
        network = %l.network.chain_id,
        mode = ?v.config.mode,
        data = %common::shown(l.data.root()),
        config = %common::shown(&l.config_path),
        "starting the 6529 validator"
    );
    // A test network replays its recorded history and asks no Ethereum
    // server (round 3: the log listed public servers on a devnet).
    let replay = l.genesis.is_some();
    let names = |s: &[node_api::config::ServerSpec]| {
        if replay {
            "none (a test network uses a practice history)".to_string()
        } else {
            s.iter().map(|x| x.name.clone()).collect::<Vec<_>>().join(", ")
        }
    };
    tracing::info!(
        tor = v.tor,
        tor_ethereum = v.tor_ethereum,
        tor_fetches = v.tor_fetches,
        execution = %names(&v.execution),
        beacon = %names(&v.beacon),
        own_node = v.config.ethereum.own_node.is_some(),
        history = ?v.config.ethereum.history.mode,
        ui = f.ui,
        "configuration"
    );
    for w in &v.warnings {
        tracing::warn!("{w}");
    }
}

fn run_node(p: &Parsed) -> Res<()> {
    if p.has("--api-frozen-snapshot") {
        return run_frozen(p);
    }
    let data = common::data_dir(p);
    // Before anything else: a stopped validator's configuration is read
    // only once Start has run, and a configuration that can't be read
    // doesn't end in a restart every 30 s while the Stop is on file.
    wait_while_stopped(&data);
    let l = common::load(&data, p.get("--config").map(Path::new))?;
    let flags = run_flags(p, &l.config)?;
    probe_lock(&l.data)?;
    init_logs(&l, &flags)?;
    if let Some(given) = crate::REPLACED_GO_MEMORY_LIMIT.get() {
        tracing::warn!(
            "GOMEMLIMIT={given:?} in the validator's environment is empty or malformed; the Go programs it \
             starts, such as lyrebird, run with GOMEMLIMIT={}",
            p2p::tor::lyrebird::GO_MEMORY_LIMIT
        );
    }
    log_summary(&l, &flags);
    // Before Tor or anything else reads them (B139).
    let l = hold_usable_bridges(l);
    // From here every way out is in the log: a failure (below), a program
    // error on any thread (the panic hook), a stop (Ctrl-C, SIGTERM, the
    // console closing). A process killed from outside cannot log; the next
    // start says the run before it ended that way (round 1: a node "exited
    // silently, 0xffffffff", which is what TerminateProcess(-1) leaves).
    log_panics();
    let marker = RunMarker::begin(&l.data);
    // run/progress.json for the app's Starting screen (crate::progress):
    // the steps in the order this run takes them.
    use crate::progress::{self, Step};
    progress::open(
        &l.data,
        &[Step::Data, Step::Page, Step::Tor, Step::Peers, Step::Ethereum],
        l.config.tor && l.config.tor_ethereum,
        l.config.beacon.len(),
    );
    let result = run_chains(l, flags);
    match &result {
        Err(f) => {
            tracing::error!(exit_code = f.code, "the validator stops: {}", f.msg);
            progress::failed(&f.msg);
        }
        Ok(()) => progress::close(),
    }
    marker.end();
    result
}

/// `validator run --api-frozen-snapshot`, only for recordings: no
/// validator runs. The chain's API serves DIR's chain as it stood when its
/// node stopped, frozen at its finalized block, from a private copy, until
/// Ctrl-C (`node::chain_engine::frozen`). DIR is only read: no lock, no log
/// file, no run file; its lines go to the terminal. A key in DIR or a peer
/// in its configuration refuses it, in one line naming each, and so do the
/// node's own flags, which it has no use for.
fn run_frozen(p: &Parsed) -> Res<()> {
    use node::chain_engine::frozen;
    for f in ["--no-ui", "--no-browser", "--log-format", "--log-level"] {
        if p.has(f) || p.get(f).is_some() {
            return Err(Fail::usage(format!(
                "--api-frozen-snapshot runs no validator and takes only --data-dir and --config, not {f}"
            )));
        }
    }
    let data = common::data_dir(p);
    let l = common::load(&data, p.get("--config").map(Path::new))?;
    let why = frozen::refusals(&l.config.config, &l.data);
    if !why.is_empty() {
        return Err(Fail::usage(format!("--api-frozen-snapshot refused: {}", why.join("; "))));
    }
    let api = l.config.config.chain.api.clone().unwrap_or_default();
    let listen = api.listen_addr().map_err(Fail::usage)?;
    if let Some(warning) = node_api::config::ChainApiSection::listen_warning(listen) {
        eprintln!("validator: warning: {warning}");
    }
    // Ctrl-C and SIGTERM from here on, registered before the copy: a copy
    // under way stops and its folder goes.
    let (rt, stop) = frozen_stop()?;
    let parent = std::env::temp_dir();
    let say = |line: &str| println!("{line}");
    let served = frozen::serve(frozen::Setup {
        network: &l.network,
        data: &l.data,
        parent: &parent,
        listen,
        free_bytes: &free_bytes,
        stop: &stop,
        say: &say,
        bls: None,
    });
    // A stop asked during the copy is the holder's: it ends cleanly.
    let served = match served {
        Err(_) if stop.load(Ordering::SeqCst) => {
            println!("Stopped (Ctrl-C) while copying; the copy is removed.");
            return Ok(());
        }
        r => r.map_err(Fail::failed)?,
    };
    println!(
        "Frozen snapshot, for recordings: the chain's API serves {} at height {} on {}, from a copy in {}. Every \
         answer carries X-6529-Frozen; it takes no transaction, and its drafts read the snapshot's block time. \
         Ctrl-C (or Ctrl-Break) stops it and removes the copy.",
        l.data.root().display(),
        served.height,
        served.server.addr(),
        served.copy().display()
    );
    rt.block_on(async {
        while !stop.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    drop(served);
    println!("Stopped; the copy is removed.");
    Ok(())
}

/// The frozen run's stop: a runtime with a worker of its own, so its
/// handlers run while the copy runs on this thread, and Ctrl-C registered
/// before it returns (and on Unix SIGTERM, on Windows Ctrl-Break, when the
/// system lets them register), so none takes the process down with the
/// default action. The flag is set when one comes. Closing the console
/// window still ends the process at once; its copy goes at the next start.
fn frozen_stop() -> Res<(tokio::runtime::Runtime, Arc<AtomicBool>)> {
    frozen_stop_on(true)
}

/// [`frozen_stop`], with Ctrl-C (`interrupt`) or, on Unix, SIGTERM alone:
/// a test sends SIGTERM and leaves Ctrl-C to the developer's terminal.
fn frozen_stop_on(interrupt: bool) -> Res<(tokio::runtime::Runtime, Arc<AtomicBool>)> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .thread_name("frozen-stop")
        .build()
        .map_err(|e| Fail::failed(format!("the stop signal's runtime: {e}")))?;
    let stop = Arc::new(AtomicBool::new(false));
    let fail = |e: std::io::Error| Fail::failed(format!("the stop signal: {e}"));
    let entered = rt.enter();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        // Ctrl-C must register; SIGTERM should, and is required only when
        // it is the one asked.
        let mut int = if interrupt { Some(signal(SignalKind::interrupt()).map_err(fail)?) } else { None };
        let mut term = match signal(SignalKind::terminate()) {
            Ok(t) => Some(t),
            Err(e) if !interrupt => return Err(fail(e)),
            Err(_) => None,
        };
        let s = stop.clone();
        rt.spawn(async move {
            tokio::select! {
                _ = async { match int.as_mut() { Some(i) => { i.recv().await; } None => std::future::pending().await } } => {}
                _ = async { match term.as_mut() { Some(t) => { t.recv().await; } None => std::future::pending().await } } => {}
            }
            s.store(true, Ordering::SeqCst);
        });
    }
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let _ = interrupt;
        let mut c = windows::ctrl_c().map_err(fail)?;
        let mut b = windows::ctrl_break().ok();
        let s = stop.clone();
        rt.spawn(async move {
            tokio::select! {
                _ = c.recv() => {}
                _ = async { match b.as_mut() { Some(b) => { b.recv().await; } None => std::future::pending().await } } => {}
            }
            s.store(true, Ordering::SeqCst);
        });
    }
    drop(entered);
    Ok((rt, stop))
}

/// The bytes free for this user on the volume that holds `dir` (the
/// folder itself, so a temporary folder on its own file system, such as a
/// tmpfs, counts as its own); `None` when the system doesn't say.
#[cfg(unix)]
#[allow(unsafe_code)] // the system's own call; nothing else reads a volume's free space
#[allow(clippy::unnecessary_cast)] // u64 on Linux, u32 fields on macOS
fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: an all-zero statvfs is a valid value of the plain C struct.
    let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a NUL-terminated path and `s` a writable statvfs.
    if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
        return None;
    }
    Some((s.f_bavail as u64).saturating_mul(s.f_frsize as u64))
}

/// The bytes free for this user on the volume that holds `dir`; `None`
/// when the system doesn't say.
#[cfg(windows)]
#[allow(unsafe_code)] // the system's own call; nothing else reads a volume's free space
fn free_bytes(dir: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut avail = 0u64;
    // SAFETY: `wide` is NUL-terminated and `avail` a writable u64; the two
    // other outputs may be null.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(avail)
}

/// While the holder's Stop is on file, a run that a service manager started
/// (systemd, launchd, the Windows service) waits without starting the node,
/// and says why: nothing but Start runs a stopped validator, whatever
/// started the process (`systemctl start`, `launchctl kickstart`, a Mac
/// agent copied with its data folder to another Mac, which starts at the
/// next login). It does not exit: the app's agent would start it again every
/// 30 s. Start removes the file, and the run goes on. A stop signal ends
/// the wait as it ends any run. By hand (`validator run`), nothing waits.
fn wait_while_stopped(data: &node_api::DataDir) {
    if !crate::progress::started_by_own_service() || !crate::service::holder_stop_on_file(data.root()) {
        return;
    }
    // No log file yet (the configuration is read after the wait): stderr,
    // which the service manager keeps, and the start file the app shows.
    let words = crate::service::holder_stopped_words(crate::progress::under_mac_agent(), cfg!(windows));
    eprintln!("validator: not starting: {words}");
    crate::progress::waiting(data, words);
    while crate::service::holder_stop_on_file(data.root()) {
        std::thread::sleep(Duration::from_secs(10));
    }
    crate::progress::waited(data);
    eprintln!("validator: the holder's Stop was taken off file (Start); starting");
}

/// Logs every panic, on any thread, before the default hook prints it: a
/// program error that ends the process is then in `logs/validator.log`, not
/// only on a stderr nobody kept (a service's, a closed console's).
fn log_panics() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        tracing::error!(thread = thread.name().unwrap_or("unnamed"), "a program error (panic): {info}");
        default(info);
    }));
}

/// `run/running.json` while a run lasts: the process and when it started.
/// Every way out that the process controls removes it, so one found at
/// start means the run before ended without a word: killed from outside
/// (Task Manager, Stop-Process, `kill -9`, an out-of-memory killer), the
/// machine losing power, or a crash past the panic hook. That is logged.
struct RunMarker {
    path: std::path::PathBuf,
}

/// The marker's file under the data directory.
pub fn run_marker_path(data: &node_api::DataDir) -> std::path::PathBuf {
    data.root().join("run").join("running.json")
}

impl RunMarker {
    /// What a marker left by the run before says, if one was left.
    fn previous(path: &Path) -> Option<String> {
        let text = std::fs::read_to_string(path).ok()?;
        let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
        let pid = v.get("pid").and_then(serde_json::Value::as_u64).unwrap_or(0);
        let started = v.get("started").and_then(serde_json::Value::as_str).unwrap_or("at an unknown time");
        Some(format!(
            "the previous run (process {pid}, started {started}) did not stop cleanly. It was killed from \
             outside (Task Manager, Stop-Process, kill -9, an out-of-memory killer), the machine lost power, or it \
             crashed. The log lines before this one are the last it wrote"
        ))
    }

    fn begin(data: &node_api::DataDir) -> RunMarker {
        let path = run_marker_path(data);
        if let Some(said) = Self::previous(&path) {
            tracing::warn!("{said}");
        }
        let started = humantime_utc(std::time::SystemTime::now());
        let text = serde_json::json!({ "pid": std::process::id(), "started": started }).to_string();
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        if let Err(e) = std::fs::write(&path, text) {
            tracing::warn!(
                "{}: {e}; an unclean end of this run will not be reported at the next start",
                path.display()
            );
        }
        RunMarker { path }
    }

    fn end(self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// `2026-11-01T00:00:00Z` for a time (whole seconds, UTC).
fn humantime_utc(t: std::time::SystemTime) -> String {
    let secs = t.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3_600, rem % 3_600 / 60, rem % 60)
}

/// Runs the chain whose time it is, and at `t_20765` (a devnet's switch
/// day) the next one, in the same process (the network D168): the run on
/// chain 1 stops as a stop would, everything it started is taken down, and
/// a run on chain 2 starts with the next chain's network. Chain 1 has
/// nothing open then: its last cycle is final at 19:30 UTC the day before.
/// If the second run cannot start, the process ends with its error and the
/// service manager starts it again, now on chain 2.
fn run_chains(mut l: Loaded, flags: RunFlags) -> Res<()> {
    let mut carry = Vec::new();
    loop {
        match run_started(l.clone(), flags.clone(), std::mem::take(&mut carry))? {
            Ended::Stopped => return Ok(()),
            Ended::NextChain(peers) => {
                carry = peers;
                let Some(next) = l.network.next_chain() else { return Ok(()) };
                tracing::info!(
                    from = %l.network.chain_id,
                    to = %next.chain_id,
                    first_day = next.first_signed_day,
                    "the network's next chain starts now: signed TDH starts again on {}",
                    next.chain_id
                );
                l.network = next;
            }
        }
    }
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ended {
    /// Ctrl-C, SIGTERM, the service manager's stop.
    Stopped,
    /// The clock reached the next chain's first day; the addresses of the
    /// peers connected then.
    NextChain(Vec<p2p::Multiaddr>),
}

/// Clears the answer to "is the node's own vote due?" when the run ends,
/// however it ends: the network's ([`P2pNetwork::clear_vote_due`]) and the
/// connect machine's ([`node_net::connect::ConnectHandle::clear_vote_due`]).
struct ClearVoteDue(Arc<P2pNetwork>, Option<node_net::connect::ConnectHandle>);

impl Drop for ClearVoteDue {
    fn drop(&mut self) {
        self.0.clear_vote_due();
        if let Some(h) = &self.1 {
            h.clear_vote_due();
        }
    }
}

/// 0.1.0-rc.18: a home over Tor gives its onion host a new peer ID and a
/// new onion address when its old ones could tie it to the account,
/// before the Tor client starts (`node_net::hosts::retire_linked_identity`).
/// Said in the log. A failure is warned about and the run goes on with the
/// identity it has, moved back whole; the next start tries again.
fn retire_linked_identity(l: &Loaded, tor_state: &Path) {
    use node_net::hosts::Retired;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    match node_net::hosts::retire_linked_identity(&l.config, &l.data, tor_state, now) {
        Ok(Retired::Now { folder: Some(folder), .. }) => tracing::info!(
            "this validator's onion address and its peer ID are new: the old ones carried, or could carry, its own \
             blocks and votes, which tie them to its account. Their keys are kept in {}",
            folder.display()
        ),
        Ok(_) => {}
        Err(e) => tracing::warn!(
            "this validator's onion address couldn't be made new ({e}); it keeps the old one for now, and the \
             next start tries again"
        ),
    }
}

/// rc.26: a start in home mode removes the record of data-center mode
/// chosen by itself (`DataDir::mode_auto`), which a config.toml changed by
/// hand can leave behind (the page and `validator init` remove it as they
/// save), so the page never says a later data-center mode was chosen by
/// itself. One that can't be removed is warned about; the page reads it
/// only in data-center mode.
fn forget_mode_auto(l: &Loaded) {
    if l.config.config.mode != node_api::config::Mode::Home {
        return;
    }
    let record = l.data.mode_auto();
    match std::fs::remove_file(&record) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            tracing::warn!("{} can't be removed ({e}); it is read only in data-center mode", record.display())
        }
        _ => {}
    }
}

/// Stops the run at `t` (protocol time), the next chain's first boundary,
/// with the addresses of the peers connected then in `switched`. Ends with
/// the run.
fn stop_at_next_chain(
    clock: Arc<dyn Clock>,
    t: u64,
    stop: Arc<AtomicBool>,
    net: Arc<P2pNetwork>,
    switched: Arc<Mutex<Option<Vec<p2p::Multiaddr>>>>,
) {
    let spawned = std::thread::Builder::new().name("next-chain".into()).spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            if clock.now() >= t {
                let peers = net.connected_addrs();
                *switched.lock().unwrap_or_else(|e| e.into_inner()) = Some(peers);
                stop.store(true, Ordering::SeqCst);
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("the next chain's start is not watched ({e}); a restart after it starts the next chain");
    }
}

/// `validator run` once its logs are up, on one chain; `carry` the peers of
/// the chain before.
fn run_started(l: Loaded, flags: RunFlags, carry: Vec<p2p::Multiaddr>) -> Res<Ended> {
    let clock: Arc<dyn Clock> = match &l.genesis {
        Some(g) => Arc::new(g.clock().map_err(Fail::usage)?),
        None => Arc::new(node_api::SystemClock::new()),
    };
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("validator-rt")
        .build()
        .map_err(|e| Fail::failed(format!("the runtime: {e}")))?;
    let stop = Arc::new(AtomicBool::new(false));
    stop_on_signals(&rt, stop.clone());
    // B119: "Connect without Tor on this network", at home with Tor on.
    // On a network where the holder chose it, Tor is not asked at all.
    let without_tor = (l.config.tor && l.config.config.mode == node_api::config::Mode::Home)
        .then(|| Arc::new(node_net::WithoutTorHere::open(&l.data, Box::new(node_net::SystemSense), Arc::default())));
    let mut connect = None;
    // 0.1.0-rc.18: at every start, Tor on or off, before the Tor client: a
    // start that carries own items under the stable identity removes the
    // note, so the next start with two hosts retires that identity.
    retire_linked_identity(&l, &tor_settings(&l).state_dir);
    forget_mode_auto(&l);
    let tor = if l.config.tor {
        let _enter = rt.enter();
        crate::progress::begin(crate::progress::Step::Tor);
        let settings = tor_settings(&l);
        // The spare directory caches an earlier run's proxy changes left,
        // and a Tor speed test's services' keys (rc.13) and folder (its
        // bridge passes' state, rc.15) a crash left.
        p2p::tor::clear_spare_caches(&settings.cache_dir);
        p2p::tor::speed::remove_test_services(&settings.state_dir);
        p2p::tor::speed::remove_test_folder(&settings.state_dir);
        let t = p2p::tor::Tor::new(&settings).map_err(|e| Fail::failed(tor_failed(&e)))?;
        // Whether Tor carries (Arti's own readiness never expires), watched
        // with the client whatever goes over it: the network, once up, adds
        // the bootstrap list's onions.
        t.watch_carrying(p2p::tor::carry::CarryCheck { onions: Vec::new(), quiet: Arc::new(|| false) });
        // How this validator reaches the network: the connect machine
        // (node-net `sm::connect`). Tor's relays, then the bridges, each try
        // in the status (B119); without Tor only on a network the holder
        // chose, and Tor's client asleep there.
        let plan = bridge_plan(&l);
        let cfg = connect_cfg(&l, plan.as_ref(), without_tor.is_some());
        let door: Arc<dyn node_net::bridges::Door> = match plan.clone() {
            Some(p) => Arc::new(node_net::bridges::TorDoor::new(t.clone(), p)),
            None => Arc::new(node_net::connect::PlainDoor::new(t.clone())),
        };
        let mut setup = node_net::connect::Setup::new(cfg, door, clock.now());
        setup.memory = plan.map(|p| node_net::bridges::Memory::at(p.memory));
        setup.book = without_tor.clone();
        let h = node_net::connect::spawn(setup, rt.handle());
        if h.host() == Some(node_net::sm::connect::Host::Direct) {
            crate::progress::skip(crate::progress::Step::Tor);
            crate::progress::event("tor", "info", "Connecting without Tor on this network, as you chose.");
        } else {
            rt.spawn(crate::progress::watch_tor(t.clone()));
        }
        connect = Some(h);
        Some(t)
    } else {
        crate::progress::skip(crate::progress::Step::Tor);
        None
    };
    let policy = route_policy(&l.config);
    let tor_http = tor.clone().map(|t| TorHttp::new(t, TorHttpSettings::from_config(&l.config.config.tor)));
    // Every outbound call reads the same switch as the network.
    let switch = without_tor.as_ref().map(|h| WithoutTor::from_switch(h.switch())).unwrap_or_default();
    let transport: Arc<dyn eth::Transport> =
        Arc::new(OutboundTransport::new(policy.clone(), tor_http.clone()).with_without_tor(switch.clone()));
    // The beacon servers asked and how each answered, on the Ethereum step
    // of run/progress.json (counted, never named).
    let transport =
        crate::progress::watch_transport(transport, l.config.beacon.iter().map(|s| s.url.clone()).collect());
    let updates = Arc::new(update_checker(&l, policy.clone(), tor_http.clone(), switch.clone(), clock.clone()));
    let content_fetch = Arc::new(content_fetcher(policy, tor_http, switch));
    let mut common = Common {
        l: l.clone(),
        flags,
        clock: clock.clone(),
        tor,
        updates,
        without_tor,
        connect,
        carry,
        consolidations: Arc::default(),
        eth_horizon: node_api::EthHorizon::default(),
        eth_reading: None,
        eth_proofs: None,
        content_fetch,
    };
    let result = match &l.genesis {
        Some(g) => {
            // The node's own faults (a late window: withhold_finality_days),
            // and a relative `bundles.dir` read from the genesis file's
            // directory.
            let d = l.config.config.devnet.as_ref();
            let faults = d.map(|d| d.faults.clone()).unwrap_or_default();
            let base = l.config_path.parent().unwrap_or_else(|| Path::new("."));
            let genesis_dir = d
                .map(|d| if d.genesis.is_absolute() { d.genesis.clone() } else { base.join(&d.genesis) })
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .unwrap_or_else(|| base.to_path_buf());
            let late = d.is_some_and(|d| d.history_from_network);
            // rc.25: a fork horizon for the replay, as a mainnet build has
            // one (honoured on a devnet only).
            let horizon = d.and_then(|d| d.eth_horizon_ms);
            let mut src = ReplaySource::new(g.clone(), clock)
                .with_consolidations(common.consolidations.clone())
                .with_faults(faults)
                .with_base(genesis_dir)
                .with_network_history(late)
                .with_eth_horizon_ms(horizon)
                .with_state_dir(l.data.eth());
            if let Some(h) = src.eth_horizon_ms() {
                tracing::info!(
                    "devnet: the replay serves no cycle whose block B_N + 1 is stamped at or after {h} \
                     ([devnet] eth_horizon_ms, Unix ms)"
                );
            }
            // The devnet knob that holds every cycle (rule version 5's
            // activation devnet), on a devnet's network only.
            if crate::chain::devnet_knobs_on(&l) {
                let knobs = chain_node::devnet_knobs::knobs_dir(l.data.root());
                src = src.with_compute_block(knobs.join(chain_node::devnet_knobs::BLOCK_COMPUTE));
            }
            // Rule version 13 on a devnet with its own proof-of-stake
            // Ethereum: the chain's Ethereum input reads it, while the replay
            // serves the TDH days.
            if let Some((reading, proofs)) = devnet_eth_reading(&l, transport.clone(), stop.clone()) {
                common.eth_reading = Some(reading);
                common.eth_proofs = Some(proofs);
            }
            run_with(common, src, DualCompute, stop)
        }
        None => {
            // B8: a light client with no state of its own may start from the
            // signed list's checkpoint, when it is newer than the release's.
            let held = common.updates.clone();
            let params = EthParams { config: l.config.clone(), data: l.data.clone(), clock, transport };
            let src = mainnet_source(params, &common.eth_horizon)
                .with_list_checkpoint(Arc::new(move || held.beacon_checkpoint()))
                .with_consolidations(common.consolidations.clone());
            run_with(common, src, DualCompute, stop)
        }
    };
    rt.shutdown_timeout(Duration::from_secs(5));
    result
}

/// A devnet's own Ethereum for the 6529 chain's Ethereum input (rule
/// version 13, `[devnet.ethereum]`): an [`EthSource`] that reads finalized
/// Ethereum alone ([`EthSource::reading_only`]): its light client on the
/// devnet's beacon chain from `[ethereum]`'s checkpoint and servers, the
/// execution chain id checked, finalized heads linked to the anchor. Its
/// files go in `eth-input/` of the data directory, and it keeps the real
/// clock: that Ethereum runs on real time, not on the devnet's. Polled on
/// a thread of its own until `stop`. None without the section, and
/// refused on a network whose NETWORK_ID is a live one's.
fn devnet_eth_reading(
    l: &Loaded,
    transport: Arc<dyn eth::Transport>,
    stop: Arc<AtomicBool>,
) -> Option<(Arc<dyn chain_node::driver::eth_attest::EthReading>, node_api::ports::EthProofReads)> {
    let e = l.config.config.devnet.as_ref()?.ethereum.as_ref()?;
    if !crate::chain::devnet_knobs_on(l) {
        tracing::error!("[devnet.ethereum] is refused here: this node's network is not a devnet's own");
        return None;
    }
    let data = node_api::DataDir::new(l.data.root().join("eth-input"));
    if let Err(err) = std::fs::create_dir_all(data.eth()) {
        tracing::error!("devnet Ethereum input: {}: {err}", data.eth().display());
        return None;
    }
    let clock: Arc<dyn Clock> = Arc::new(node_api::SystemClock::new());
    let src = Arc::new(EthSource::new(EthParams { config: l.config.clone(), data, clock, transport }).reading_only());
    if let Err(err) = src.start() {
        tracing::error!("devnet Ethereum input: {err}");
        return None;
    }
    tracing::info!(
        "devnet: the 6529 chain's Ethereum input reads Ethereum chain {} through its own light client ({}-second \
         slots)",
        e.chain_id,
        e.seconds_per_slot
    );
    let every = Duration::from_secs((e.seconds_per_slot * 3).clamp(3, 36));
    let poller = src.clone();
    let spawned = std::thread::Builder::new().name("eth-input-reading".into()).spawn(move || {
        let mut said = String::new();
        while !stop.load(Ordering::Relaxed) {
            let words = match poller.poll(0) {
                Ok(_) => String::new(),
                Err(err) => err.to_string(),
            };
            // Each new failure once, and its end.
            if words != said {
                if words.is_empty() {
                    tracing::info!("devnet Ethereum input: following finalized Ethereum again");
                } else {
                    tracing::warn!("devnet Ethereum input: {words}");
                }
                said = words;
            }
            let until = std::time::Instant::now() + every;
            while !stop.load(Ordering::Relaxed) && std::time::Instant::now() < until {
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    });
    if let Err(err) = spawned {
        tracing::error!("devnet Ethereum input: its thread: {err}");
        return None;
    }
    Some((node::eth_reading_of(src.clone()), node::eth_proofs_of(src)))
}

/// What `validator run` prints in a terminal once the page is up: this
/// computer's one-time link, and with Access on (`lan`) another device's
/// at the home-network address, when one was found (`other`).
fn startup_lines(this: &str, lan: bool, other: Option<&str>) -> Vec<String> {
    if !lan {
        return vec![format!("The UI is at {this}")];
    }
    let mut lines = vec![format!("The UI is at {this} (this computer; it works once, within 24 hours)")];
    if let Some(o) = other {
        lines.push(format!("{ANOTHER_DEVICE} {o} (it works once, within 24 hours)"));
    }
    lines
}

/// What `validator run` prints with no terminal, where the link goes to a
/// file (`run/login-url`) and not to the journal; with Access on (`lan`),
/// where another device's comes from.
fn file_line(at: &std::net::SocketAddr, file: &str, lan: bool) -> String {
    let more = if lan { ", or validator open --print for another device" } else { "" };
    format!("The UI is at http://{at}; its one-time login link is in {file} (or run validator open{more})")
}

/// What names another device's link at the start, as `validator open
/// --print` names it.
const ANOTHER_DEVICE: &str = crate::open::ANOTHER_DEVICE;

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.30: with Access on, `validator run` names this computer's link
    /// and prints another device's at the home-network address under it,
    /// never a second 127.0.0.1 link for the home network.
    #[test]
    fn the_startup_lines_name_each_link() {
        let this = "http://127.0.0.1:41234/login?token=ab";
        let other = "http://192.168.1.20:41234/login?token=cd";
        assert_eq!(startup_lines(this, false, None), [format!("The UI is at {this}")]);
        assert_eq!(
            startup_lines(this, true, Some(other)),
            [
                format!("The UI is at {this} (this computer; it works once, within 24 hours)"),
                format!(
                    "Another device on your home network, such as a phone: {other} (it works once, within 24 hours)"
                ),
            ]
        );
        let none = startup_lines(this, true, None);
        assert_eq!(none.len(), 1, "no home-network address found: this computer's alone");
        assert!(!none[0].contains("local network"), "never 127.0.0.1 said to be for the network");
        // with no terminal the link goes to a file; with Access on, where
        // another device's comes from
        let at: std::net::SocketAddr = "0.0.0.0:41234".parse().unwrap();
        assert_eq!(
            file_line(&at, "/var/lib/6529-validator/run/login-url", false),
            "The UI is at http://0.0.0.0:41234; its one-time login link is in /var/lib/6529-validator/run/login-url \
             (or run validator open)"
        );
        let lan = file_line(&at, "run/login-url", true);
        assert!(lan.ends_with("(or run validator open, or validator open --print for another device)"), "{lan}");
    }

    /// The frozen run's stop is registered before its copy, on a worker
    /// of its own: a real SIGTERM, sent from outside the way a service
    /// manager or `kill` sends it, sets the flag the copy checks rather
    /// than ending the process.
    #[cfg(unix)]
    #[test]
    fn the_frozen_runs_stop_takes_a_real_signal_before_its_copy() {
        // SIGTERM alone: the developer's Ctrl-C keeps stopping the tests.
        let (_rt, stop) = frozen_stop_on(false).unwrap();
        let sent =
            std::process::Command::new("kill").args(["-TERM", &std::process::id().to_string()]).status().unwrap();
        assert!(sent.success());
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !stop.load(Ordering::SeqCst) && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(stop.load(Ordering::SeqCst), "the signal set the stop");
    }

    /// Live bug 6: under its own service, a run ends on no sign-out,
    /// shutdown or console close, and the Windows handlers decide by
    /// `heard` (a revert of either fails here).
    #[test]
    fn a_service_run_outlasts_a_sign_out() {
        for e in [ConsoleEvent::Close, ConsoleEvent::Shutdown, ConsoleEvent::Logoff] {
            assert!(!stops_on(e, true), "{e:?} under the service");
            assert!(stops_on(e, false), "{e:?} in a terminal");
            let flag = AtomicBool::new(false);
            assert!(!heard(e, true, &flag) && !flag.load(Ordering::SeqCst), "{e:?}: the run goes on");
            assert!(heard(e, false, &flag) && flag.load(Ordering::SeqCst), "{e:?}: a terminal's run stops");
        }
        assert!(stops_on(ConsoleEvent::Break, true) && stops_on(ConsoleEvent::Break, false));
        let src = include_str!("run.rs");
        for e in ["Break", "Close", "Shutdown", "Logoff"] {
            assert!(
                src.contains(&format!("if heard(ConsoleEvent::{e}, under_service, &")),
                "{e}'s handler decides by heard"
            );
        }
        assert!(include_str!("service.rs").contains("let reported = super::unasked_exit_code(exit.code());"));
    }

    /// The grant retry's give-up, in words (the service lane's slice 2a).
    #[test]
    fn the_grant_retry_says_when_it_gives_up() {
        assert_eq!(
            grants_left_words(1),
            "1 grant imported while the validator was stopped is not published yet. Restart the validator to try again."
        );
        assert!(grants_left_words(3).starts_with("3 grants imported while the validator was stopped are not published"));
    }

    /// rc.9 (auth lane, rc.8): a round that asked no Ethereum server said
    /// "No Ethereum server answered". Each kind of round in its own words.
    #[test]
    fn a_round_that_asked_no_server_says_so() {
        use node_api::status::{ConnectingView, ServerView, SERVER_FAILING, SERVER_NOT_ASKED, SERVER_OK};
        let server = |state: &str| ServerView {
            name: "a beacon server".into(),
            role: "beacon".into(),
            healthy: state == SERVER_OK,
            via_tor: true,
            last_error: None,
            state: state.into(),
        };
        let c = |tried| ConnectingView {
            since_unix: 0,
            tried,
            of: 4,
            rounds: 1,
            next_try_unix: Some(30),
            last_error: None,
            why: None,
        };
        let none = eth_round_words(&c(0), &[server(SERVER_NOT_ASKED), server(SERVER_NOT_ASKED)], 1, "30 s");
        assert_eq!(none.0, "not started, next try in 30 s");
        assert_eq!(none.1, "The validator couldn't start asking Ethereum servers (try 1). It tries again in 30 s.");
        assert!(!none.1.contains("answered"));
        let silent = eth_round_words(&c(4), &[server(SERVER_FAILING), server(SERVER_FAILING)], 2, "1 min");
        assert_eq!(silent.1, "No Ethereum server answered (try 2). The validator tries again in 1 min.");
        let answered = eth_round_words(&c(4), &[server(SERVER_OK), server(SERVER_FAILING)], 3, "2 min");
        assert!(answered.1.starts_with("Ethereum servers answered, but"), "{}", answered.1);
        // an older node's servers carry no state: the count says it
        let old = eth_round_words(&c(0), &[server("")], 1, "30 s");
        assert!(old.1.starts_with("The validator couldn't start"), "{}", old.1);
        // The node's own word wins over the servers' states (the eth lane's
        // ConnectingView.why), as on the page.
        let said = |why: &str| ConnectingView { why: Some(why.into()), ..c(4) };
        let refused = eth_round_words(&said("REFUSED"), &[server(SERVER_FAILING)], 2, "1 min");
        assert!(refused.1.starts_with("Ethereum servers answered, but"), "{}", refused.1);
        let none = eth_round_words(&said("NO_ANSWER"), &[server(SERVER_OK)], 2, "1 min");
        assert!(none.1.starts_with("No Ethereum server answered"), "{}", none.1);
        let stale = eth_round_words(&said("CHECKPOINT"), &[server(SERVER_OK)], 2, "1 min");
        assert_eq!(stale.1, "The starting point this release has for Ethereum no longer works. Update the validator.");
        assert!(!stale.1.contains("tries again"), "{}", stale.1);
        // A word this build doesn't know: neutral words, never a cause it
        // can't name (the page's "It couldn't start from Ethereum's servers yet").
        let new = eth_round_words(&said("SOMETHING_NEW"), &[server(SERVER_OK)], 2, "1 min");
        assert_eq!(new.1, "The validator couldn't start from Ethereum's servers yet (try 2). It tries again in 1 min.");
        assert_eq!(new.0, "not started yet, next try in 1 min");
    }
    use node_api::{Config, DataDir, ManualClock, NetworkParams, PortError};

    /// 0.1.0-rc.18: the onion host's identity is settled at every start, Tor
    /// on or off, before the Tor client starts. A rack (Tor off) removes the
    /// note, so the home start with two hosts after it retires the identity
    /// the rack carried. (Must-fail with the call back in the Tor branch.)
    #[test]
    fn every_start_settles_the_onion_hosts_identity_before_tor() {
        let src = include_str!("run.rs");
        let body = &src[src.find("fn run_started(").expect("run_started")..];
        let call =
            body.find("retire_linked_identity(&l, &tor_settings(&l).state_dir);").expect("called in run_started");
        let tor = body.find("let tor = if l.config.tor {").expect("the Tor branch");
        assert!(call < tor, "before the Tor branch, so a start with Tor off runs it too");
        let dir = std::env::temp_dir().join(format!("validator-retire-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = DataDir::new(&dir);
        let marker = node_net::hosts::retired_marker(&data);
        std::fs::create_dir_all(marker.parent().unwrap()).unwrap();
        std::fs::write(&marker, "0.1.0-rc.18\n").unwrap();
        let rack = Config::parse("mode = \"rack\"").unwrap().validate().unwrap();
        assert!(!rack.tor, "a rack's Tor is off");
        let l = Loaded {
            data: data.clone(),
            config_path: dir.join("config.toml"),
            config: rack,
            network: NetworkParams::mainnet(),
            genesis: None,
        };
        retire_linked_identity(&l, &tor_settings(&l).state_dir);
        assert!(!marker.exists(), "the rack carried its own items under the identity");
        let home = Config::parse("").unwrap().validate().unwrap();
        let l = Loaded { config: home, ..l };
        std::fs::write(data.p2p_identity(), b"the rack's identity").unwrap();
        retire_linked_identity(&l, &tor_settings(&l).state_dir);
        assert!(!data.p2p_identity().exists() && marker.is_file(), "the home retired it");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// rc.26: a start in home mode removes a record of data-center mode
    /// chosen by itself (a config.toml changed by hand); a start in
    /// data-center mode keeps it, for the page. Called at every start,
    /// before the Tor branch.
    #[test]
    fn a_start_at_home_forgets_a_data_center_chosen_by_itself() {
        let src = include_str!("run.rs");
        let body = &src[src.find("fn run_started(").expect("run_started")..];
        let call = body.find("forget_mode_auto(&l);").expect("called in run_started");
        assert!(call < body.find("let tor = if l.config.tor {").expect("the Tor branch"));
        let dir = std::env::temp_dir().join(format!("validator-mode-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = DataDir::new(&dir);
        std::fs::write(data.mode_auto(), "Amazon EC2\n").unwrap();
        let l = Loaded {
            data: data.clone(),
            config_path: dir.join("config.toml"),
            config: Config::parse("mode = \"rack\"").unwrap().validate().unwrap(),
            network: NetworkParams::mainnet(),
            genesis: None,
        };
        forget_mode_auto(&l);
        assert!(data.mode_auto().exists(), "kept in data-center mode");
        let l = Loaded { config: Config::parse("").unwrap().validate().unwrap(), ..l };
        forget_mode_auto(&l);
        assert!(!data.mode_auto().exists(), "gone at home");
        forget_mode_auto(&l);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 6's operator: a port another validator held gave the OS's raw
    /// words, with no hint of what to do.
    ///
    /// B130: the first line is what the start screen shows, in plain words
    /// with the ports tried and no guess at the program; the address and
    /// what to do follow for the log.
    #[test]
    fn a_taken_page_port_says_what_to_do() {
        use node_ui::{NotStarted, Refused};
        let data = DataDir::new(std::env::temp_dir().join(format!("validator-run-port-{}", std::process::id())));
        let at = |p: u16| std::net::SocketAddr::from(([127, 0, 0, 1], p));
        let own = NotStarted::Refused { own: true, tried: vec![(at(7000), Refused::InUse)] };
        let m = ui_start_failed(&own, &data);
        let first = m.lines().next().unwrap();
        assert_eq!(first, "another program on this computer is using port 7000, which ui.bind in config.toml sets");
        assert!(m.contains("It tried 127.0.0.1:7000 (in use by another program)."), "{m}");
        assert!(m.contains("change bind under [ui] in"), "{m}");
        let ports = [23_817, 31_402, 27_760, 20_511, 36_093, 25_120, 38_822, 22_314];
        let all = NotStarted::Refused { own: false, tried: ports.iter().map(|p| (at(*p), Refused::InUse)).collect() };
        let m = ui_start_failed(&all, &data);
        let first = m.lines().next().unwrap();
        assert_eq!(
            first,
            "another program on this computer is using every port it tried: 23817, 31402, 27760, 20511, 36093, \
             25120, 38822 and 22314"
        );
        assert!(first.chars().count() <= 140, "the start screen keeps 140: {first}");
        assert!(!first.contains("127.0.0.1"), "{first}");
        let mixed = NotStarted::Refused {
            own: false,
            tried: vec![(at(23_817), Refused::InUse), (at(31_402), Refused::NotAllowed)],
        };
        assert!(ui_start_failed(&mixed, &data).starts_with("every port it tried is in use by another program"));
        let kept = NotStarted::Refused { own: false, tried: vec![(at(23_817), Refused::NotAllowed)] };
        assert!(ui_start_failed(&kept, &data).starts_with("this computer does not let it use any port it tried: 23817"));
        let other = NotStarted::Port(PortError::Io("denied".into()));
        assert_eq!(ui_start_failed(&other, &data), "the page did not start: i/o: denied");
        for m in [ui_start_failed(&own, &data), ui_start_failed(&all, &data)] {
            let low = m.to_lowercase();
            assert!(!low.contains("desktop") && !low.contains("another validator"), "no guesses: {m}");
        }
    }

    /// The app lane's Starting screen: the Peers step says what it waits on,
    /// then how the node reached its peers (B119: without Tor on this
    /// network, as the holder chose).
    #[test]
    fn the_peers_step_says_how_peers_are_reached() {
        let mut s = crate::status::tests::sample();
        s.tor.enabled = true;
        s.tor.state = "BOOTSTRAPPING".into();
        s.net.peers = 0;
        assert_eq!(peers_words(&s), (0, "Waiting for Tor".to_string()));
        s.tor.state = "READY".into();
        s.net.peers = 3;
        assert_eq!(peers_words(&s), (3, "Connected to 3 validators through Tor.".to_string()));
        s.tor.state = "OFF".into();
        s.tor.without_tor_here = Some(true);
        assert_eq!(peers_words(&s).1, "Connected to 3 validators without Tor on this network.");
        s.net.peers = 0;
        assert_eq!(peers_words(&s).1, "Without Tor on this network, as you chose");
        s.tor.enabled = false;
        s.tor.without_tor_here = None;
        s.net.peers = 1;
        assert_eq!(peers_words(&s).1, "Connected to 1 validator directly.");
    }

    #[test]
    fn times_are_written_in_utc() {
        let t = |secs: u64| humantime_utc(std::time::UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(t(0), "1970-01-01T00:00:00Z");
        assert_eq!(t(1_793_491_200), "2026-11-01T00:00:00Z");
        assert_eq!(t(951_825_599), "2000-02-29T11:59:59Z");
        assert_eq!(t(4_107_542_400), "2100-03-01T00:00:00Z");
    }

    /// Round 1: a node "exited silently" (exit 0xffffffff, nothing logged),
    /// which is what a kill from outside leaves. A run marks itself while it
    /// lasts and clears the mark on every way out it controls, so the next
    /// start can say the run before ended without stopping.
    #[test]
    fn a_run_that_ended_without_stopping_is_reported_at_the_next_start() {
        let dir = std::env::temp_dir().join(format!("validator-run-marker-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = DataDir::new(dir.clone());
        let path = run_marker_path(&data);
        assert_eq!(RunMarker::previous(&path), None, "a first start reports nothing");
        let m = RunMarker::begin(&data);
        let left = RunMarker::previous(&path).expect("the mark is there while the run lasts");
        assert!(left.contains(&format!("process {}", std::process::id())), "{left}");
        assert!(left.contains("did not stop cleanly"), "{left}");
        m.end();
        assert_eq!(RunMarker::previous(&path), None, "a run that stops clears its mark");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The skeleton's parts fit together as `validator run` wires them on
    /// a devnet; the node answers "not yet" until node-core builds it.
    /// A devnet node wired as `run_with` wires one, over a data folder of
    /// its own named by `name`.
    fn wiring_node(name: &str) -> Node<ReplaySource, DualCompute> {
        let genesis = node_api::DevnetGenesis::parse(
            r#"
format = 1
name = "wiring"
epoch_real_unix_ms = 0
first_day = 20740
last_day = 20741
cycle_seconds = 720
[bundles]
kind = "synthetic"
seed = 1
[[identities]]
wallets = ["0x1111111111111111111111111111111111111111"]
rank = 1
[[nodes]]
name = "node-0"
listen = "/ip4/127.0.0.1/tcp/47000"
peer_id = "x"
ui_bind = "127.0.0.1:46000"
bootstrap = true
"#,
        )
        .unwrap();
        genesis.validate().unwrap();
        let network = genesis.network().unwrap();
        let config = Config::parse(
            "network = \"devnet\"\nmode = \"rack\"\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = 0\n",
        )
        .unwrap()
        .validate()
        .unwrap();
        let data = DataDir::new(std::env::temp_dir().join(format!("validator-{name}-test-{}", std::process::id())));
        let clock: Arc<dyn Clock> = Arc::new(ManualClock::at(20_740 * 86_400));
        let net = P2pNetwork::new(NetParams {
            network: network.clone(),
            config: config.clone(),
            data: data.clone(),
            clock: clock.clone(),
            tor: None,
        })
        .unwrap();
        let ports = Ports {
            clock: clock.clone(),
            store: Arc::new(FileStore::open(&data.store()).unwrap()),
            signer: Arc::new(KeystoreSigner::open(&data, &config.config.keys, &network).unwrap()),
            data: ReplaySource::new(genesis.clone(), clock),
            compute: DualCompute,
            network: Arc::new(net),
            comparator: None,
            chain_days: None,
        };
        Node::new(NodeParams { network, config, data, devnet: Some(genesis) }, ports).unwrap()
    }

    #[test]
    fn the_ports_fit_together() {
        let node = wiring_node("wiring");
        if let Err(e) = node.tick() {
            assert!(matches!(e, PortError::NotYet(_)) || e.is_transient(), "{e}");
        }
        assert_ne!(node.params().network.network_id, NetworkParams::mainnet().network_id);
        assert_eq!(node.status_api().status().network.chain_id, "6529-validator-devnet-wiring");
    }

    /// A transport that reaches no server: the source below never starts.
    struct NoServer;

    impl eth::Transport for NoServer {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no server".into())
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no server".into())
        }
    }

    /// The Ethereum fork horizon in force on the 6529 chain reaches both of
    /// the node's readers: a mainnet data source, through the cell it was
    /// made with, and the node's alerts, status and page. With no genesis
    /// both keep this release's date. Must fail: the source made without
    /// the cell, or either reader not given the chain's horizon.
    #[test]
    fn the_chains_horizon_reaches_the_data_source_and_the_node() {
        let node = wiring_node("horizon");
        let cell = node_api::EthHorizon::default();
        let params = EthParams {
            config: Config::parse("").unwrap().validate().unwrap(),
            data: DataDir::new(std::env::temp_dir().join("validator-horizon-source-unopened")),
            clock: Arc::new(ManualClock::at(20_740 * 86_400)),
            transport: Arc::new(NoServer),
        };
        let src = mainnet_source(params, &cell);
        let date = node_api::UPDATE_BY_UNIX;
        wire_eth_horizon(None, &cell, &node);
        assert_eq!((src.horizon(), node.eth_horizon_in_force(0)), (date, date), "no genesis: this release's date");
        let h = date - 10 * 86_400;
        let at: node_api::HorizonAt = Arc::new(move |_| h);
        wire_eth_horizon(Some(at), &cell, &node);
        assert_eq!(src.horizon(), h, "the data source");
        assert_eq!(node.eth_horizon_in_force(0), h, "the node's alerts, status and page");
    }

    fn parsed(s: &str) -> Parsed {
        cli::parse(&cli::RUN, &s.split_whitespace().map(str::to_string).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn flags_override_the_configuration() {
        let v = Config::parse("[ui]\nopen_browser = true\n[log]\nlevel = \"warn\"").unwrap().validate().unwrap();
        let f = run_flags(&parsed(""), &v).unwrap();
        assert_eq!((f.ui, f.browser, f.log_level.as_str(), f.log_format), (true, true, "warn", LogFormat::Text));
        let f = run_flags(&parsed("--no-ui --no-browser --log-format json --log-level debug"), &v).unwrap();
        assert_eq!((f.ui, f.browser, f.log_level.as_str(), f.log_format), (false, false, "debug", LogFormat::Json));
        assert!(run_flags(&parsed("--log-level loud"), &v).is_err());
        assert!(run_flags(&parsed("--log-format xml"), &v).is_err());
    }

    #[test]
    fn a_second_node_on_one_directory_stops_at_once() {
        let d = std::env::temp_dir().join(format!("validator-run-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let data = DataDir::new(&d);
        probe_lock(&data).unwrap();
        // The probe released the lock: it can be taken again.
        probe_lock(&data).unwrap();
        let held = std::fs::OpenOptions::new().read(true).write(true).open(data.lock()).unwrap();
        held.lock().unwrap();
        let e = probe_lock(&data).unwrap_err();
        assert!(e.msg.contains("another validator is running"), "{}", e.msg);
        drop(held);
        probe_lock(&data).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tor_and_routes_follow_the_configuration() {
        // A pluggable transport that is there: this test's own file.
        let program = std::env::current_exe().unwrap().display().to_string().replace('\\', "/");
        let v = Config::parse(&format!(
            "[tor]\nbridges = [\"obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0\"]\n\
             pluggable_transport = \"{program}\"\ndirect = [\"198.51.100.0/24\"]\n",
        ))
        .unwrap()
        .validate()
        .unwrap();
        let l = Loaded {
            data: DataDir::new("/data"),
            config_path: "/data/config.toml".into(),
            config: v.clone(),
            network: NetworkParams::mainnet(),
            genesis: None,
        };
        let s = tor_settings(&l);
        assert_eq!(s.state_dir, Path::new("/data/tor/state"));
        assert_eq!(s.cache_dir, l.data.tor_cache());
        assert_eq!(s.pluggable_transports[0].protocols, vec!["obfs4".to_string()]);
        // Full vanguards at home, lite on a rack.
        assert_eq!(v.config.mode, node_api::config::Mode::Home);
        assert!(s.full_vanguards, "a home's onion circuits through full vanguards");
        let mut rack = v.clone();
        rack.config.mode = node_api::config::Mode::Rack;
        assert!(!tor_settings(&Loaded { config: rack, ..l.clone() }).full_vanguards);
        let p = route_policy(&v);
        assert!(p.tor_ethereum && p.tor_fetches);
        assert_eq!(p.route("http://198.51.100.7:8545", node_outbound::Purpose::Ethereum), node_outbound::Route::Direct);
        assert_eq!(p.route("https://rpc.example", node_outbound::Purpose::Ethereum), node_outbound::Route::Tor);
    }

    /// A Windows tester's damaged guard file stopped every rc.8 start
    /// ("corrupted data in persistent state: Error setting up the guard
    /// manager"). The first bootstrap sets the state aside and starts Tor
    /// fresh, and the page gets a notice (TOR_STATE, AL4) for the rest of
    /// the run.
    #[test]
    fn tor_state_it_cannot_read_is_a_notice_for_the_run() {
        let d = std::env::temp_dir().join(format!("validator-tor-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let records = d.join("tor").join("state").join("state");
        std::fs::create_dir_all(&records).unwrap();
        std::fs::write(records.join("guards.json"), [0u8; 256]).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut s = p2p::tor::TorSettings::in_dir(d.join("tor")).checked_from(&d);
        // Offline: the only bridge is a closed loopback port.
        s.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        s.trust_all_file_permissions = true;
        let tor = {
            let _enter = rt.enter();
            p2p::tor::Tor::new(&s).unwrap()
        };
        let problems = tor_problems(Some(tor.clone()));
        assert!(problems().is_empty(), "nothing before Tor reads its state");
        let _ = rt.block_on(async { tokio::time::timeout(Duration::from_secs(2), tor.bootstrap()).await });
        let now = problems();
        assert_eq!(now.len(), 1, "{now:?}");
        assert_eq!(now[0].0, "TOR_STATE");
        assert!(now[0].1.starts_with("Tor's saved state on this computer couldn't be read"), "{}", now[0].1);
        assert!(now[0].1.contains("state-unreadable-"), "it names where: {}", now[0].1);
        assert!(now[0].1.ends_with(" and started Tor fresh. You don't need to do anything."), "{}", now[0].1);
        assert!(node::LOCAL_CODES.contains(&"TOR_STATE") && node::LOCAL_CODES.contains(&"TOR_FOLDER"));
        assert_eq!(node::local_level("TOR_STATE"), node_api::types::AlertLevel::AL4, "a notice");
        assert_eq!(node::local_level("TOR_FOLDER"), node_api::types::AlertLevel::AL2, "needs the holder");
        assert!(tor_problems(None)().is_empty());
        drop(tor);
        rt.shutdown_background();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The stop reason names the folder Arti refused, not only "problem
    /// with filesystem permissions" (a Mac tester on rc.8).
    #[test]
    fn a_refused_folder_is_the_stop_reason() {
        // An Arti error to carry (only Arti makes them): its state folder
        // is a file.
        let d = std::env::temp_dir().join(format!("validator-tor-refused-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("state"), "a file").unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        let mut s = p2p::tor::TorSettings::in_dir(&d);
        s.trust_all_file_permissions = true;
        let made = {
            let _enter = rt.enter();
            p2p::tor::Tor::new(&s).map(|_| ())
        };
        let arti = match made {
            Err(p2p::tor::TorError::Arti(e)) => e,
            Err(p2p::tor::TorError::Folder(r)) => r.arti,
            other => panic!("{other:?}"),
        };
        let e = p2p::tor::TorError::Folder(Box::new(p2p::tor::Refused {
            refusals: vec![p2p::tor::Refusal {
                path: "/srv/validator/tor/state".into(),
                problem: p2p::tor::storage::Problem::GroupWritable,
            }],
            arti,
        }));
        let why = tor_failed(&e);
        assert!(why.starts_with("Tor can't use /srv/validator/tor/state: its group can change it."), "{why}");
        assert!(why.ends_with("chmod go-w /srv/validator/tor/state"), "{why}");
        assert_eq!(tor_failed(&p2p::tor::TorError::Config("x".into())), "Tor: tor configuration: x");
        rt.shutdown_background();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// B139: rc.7 saved the bridge page's address as a bridge line, and
    /// every start then stopped at Tor ("bridge line: Cannot parse ... as PT
    /// name"). The start leaves the line out: Tor's client is made, the
    /// bridge ladder runs (no line of the holder's is left), the alert names
    /// the line while config.toml lists it, and goes once it is removed.
    #[test]
    fn a_start_with_the_bridge_page_address_saved_as_a_line_comes_up() {
        const PAGE: &str = "bridges.torproject.org/bridges?transport=vanilla";
        let d = std::env::temp_dir().join(format!("validator-b139-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let data = DataDir::new(&d);
        // config.toml as rc.7's Settings wrote it (node api.rs configure):
        // the file's header, then Config::to_toml (toml::to_string_pretty),
        // with the line in [tor] bridges as typed.
        let mut saved = node_api::Config::defaults(node_api::Mode::Home);
        saved.format = node_api::config::CONFIG_FORMAT;
        saved.tor.bridges = vec![PAGE.into()];
        let text = format!("{}\n{}", node_api::config::CONFIG_HEADER, saved.to_toml());
        assert!(text.contains("[tor]") && text.contains(&format!("\"{PAGE}\"")), "{text}");
        std::fs::write(data.config(), text).unwrap();
        let l = common::load(&data, None).expect("the configuration loads as rc.7 left it");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
        let _enter = rt.enter();
        // rc.7's start: the line as saved went to Arti, which refused it.
        let mut rc7 = p2p::tor::TorSettings::in_dir(d.join("tor"));
        rc7.bridges = l.config.config.tor.bridges.clone();
        rc7.trust_all_file_permissions = true;
        let e = p2p::tor::Tor::new(&rc7).unwrap_err().to_string();
        assert!(e.contains(&format!("Cannot parse \"{PAGE}\" as PT name")), "{e}");
        // This start: without it.
        let l = hold_usable_bridges(l);
        assert!(l.config.config.tor.bridges.is_empty());
        let mut s = tor_settings(&l);
        assert!(s.bridges.is_empty() && s.pluggable_transports.is_empty());
        s.trust_all_file_permissions = true;
        p2p::tor::Tor::new(&s).expect("Tor's client starts without the line");
        assert!(bridge_plan(&l).is_some(), "the ladder chooses, as with no bridges");
        // The alert, while config.toml lists the line: an AL2 BRIDGE_LINE
        // the node raises from the process's own problems.
        assert!(node::LOCAL_CODES.contains(&"BRIDGE_LINE"));
        let alert = bridge_problem(&l.config_path);
        let words = alert().expect("an alert names the line");
        assert!(words.starts_with("Tor skipped the bridge line \"bridges.torproject.org/bridg…\" because it's the address of the page that gives bridge lines"), "{words}");
        // Settings' one click removes it, and the alert goes.
        let patch = node::api::ConfigPatch { remove_bad_bridges: Some(true), ..node::api::ConfigPatch::default() };
        node::api::configure_with(&data.config(), &patch, &node_net::bridges::held::check()).unwrap();
        assert!(node_api::Config::load(&data.config()).unwrap().tor.bridges.is_empty());
        // A fresh reader (the running one reads the file again once its
        // time changes, which a coarse clock may not show within a test).
        assert_eq!(bridge_problem(&l.config_path)(), None);
        drop(_enter);
        rt.shutdown_background();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn upgrading_an_opted_in_node_cannot_reactivate_external_comparisons() {
        let v =
            Config::parse("[compare]\nenabled = true\napi_opt_in = true\ngateways = [\"https://gateway.example\"]\n")
                .unwrap()
                .validate()
                .unwrap();
        assert!(!v.config.compare.enabled);
        assert!(!v.config.compare.api_opt_in);
        assert!(v.config.compare.gateways.is_empty());
    }

    /// Round 5: a devnet node with p2p.onion and Tor off stopped with "needs
    /// the Tor client", then a hint to copy p2p/identity.key.
    #[test]
    fn a_devnet_nodes_p2p_error_gets_its_own_hint() {
        let (config, id) = (Path::new("node-3/config.toml"), Path::new("node-3/p2p/identity.key"));
        let tor = devnet_hint(config, Some("node-3"), id, "p2p.onion needs the Tor client, and none was started");
        assert!(tor.contains("Turn Tor on in node-3") && !tor.contains("identity.key"), "{tor}");
        let wrong = "devnet node node-3: the identity in node-3/p2p/identity.key is not the genesis's peer ID";
        assert!(devnet_hint(config, Some("node-3"), id, wrong).contains("copy node-3's p2p/identity.key"));
        assert_eq!(devnet_hint(config, Some("node-3"), id, "p2p.listen \"x\": invalid"), "");
    }

    #[test]
    fn the_log_filter_quiets_arti_and_libp2p_at_info() {
        if std::env::var("VALIDATOR_LOG").is_err() {
            assert!(log_filter("info").contains("libp2p=warn"));
            assert_eq!(log_filter("debug"), "debug");
            assert!(tracing_subscriber::EnvFilter::try_new(log_filter("info")).is_ok());
        }
        assert_eq!(rfc3339_now().len(), 24);
    }

    /// The run's end stops the IPFS content's threads with the page, on
    /// both ways out, so the next chain's run opens docs/ipfs/ with none of
    /// them left (`Content::stop` waits until they have ended). Must fail
    /// with either call taken out.
    #[test]
    fn the_runs_end_stops_the_ipfs_content_with_the_page() {
        let src = include_str!("run.rs");
        let body = &src[src.find("fn run_with<").expect("run_with")..];
        let body = &body[..body.find("\nfn ").expect("the function after it")];
        assert!(body.contains("ipfs.clone_from(&content);"), "the run keeps the content it gives the page");
        let pages: Vec<usize> = body.match_indices("h.stop();").map(|(at, _)| at).collect();
        assert_eq!(pages.len(), 2, "the page stops on two ways out");
        for at in pages {
            let next = &body[at..(at + 120).min(body.len())];
            assert!(next.contains("if let Some(n) = ipfs {") && next.contains("n.stop();"), "{next}");
        }
    }
}
