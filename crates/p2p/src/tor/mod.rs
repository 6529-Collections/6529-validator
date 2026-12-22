//! The built-in Tor client (P53 section 8.1, VA19): Arti, embedded.
//!
//! [`Tor`] owns an Arti client. [`TorTransport`] is a libp2p transport over
//! it: it dials TCP targets as Tor streams (through an exit relay, or to an
//! onion service) and listens on onion services hosted by the same client.
//! Over Tor the libp2p stack is TCP with Noise and yamux; QUIC is clearnet
//! only.
//!
//! The pattern is `libp2p-community-tor` 0.4.1, which targets libp2p 0.53
//! and Arti 0.24 and is too old to use; none of its code is used here.
//!
//! [`OnionService`] is a hosted onion service as a handle: its state, a
//! probe of it from outside, and a rebuild in place. [`Tor::restart`]
//! replaces the Arti client itself, for when rebuilding the service is not
//! enough.

pub mod carry;
pub mod lines;
pub mod lyrebird;
pub mod netcheck;
mod service;
pub mod speed;
pub mod storage;
mod transport;
pub mod ways;

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime};

use arti_client::config::pt::TransportConfigBuilder;
use arti_client::config::{BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
use arti_client::{BootstrapBehavior, TorClient};

pub use service::{OnionService, OnionState, OnionStatus};
pub use storage::{Refusal, Refused, SetAside};
pub use transport::{DialPolicy, TorTransport};
pub use ways::{AttemptState, NetState, WayAttempt, WaysReport};

/// The async runtime Arti runs on: tokio with rustls.
pub type TorRuntime = tor_rtcompat::tokio::TokioRustlsRuntime;

/// Errors of the Tor client and transport.
#[derive(Debug)]
pub enum TorError {
    /// Arti failed (bootstrap, circuit, stream).
    Arti(arti_client::Error),
    /// The settings could not be turned into an Arti configuration.
    Config(String),
    /// An onion service could not be launched or a stream not accepted.
    OnionService(String),
    /// An onion service could not be launched yet: the last one under its
    /// name still holds its state ([`storage::service_state_held`]).
    OnionServiceHeld(String),
    /// The multiaddr cannot be reached through Tor.
    Address(String),
    /// I/O outside Arti (no tokio runtime, for instance).
    Io(std::io::Error),
    /// Arti refused its state or cache folder, or one above it: which, why,
    /// and the command that fixes it ([`storage::Refused`]).
    Folder(Box<storage::Refused>),
}

impl fmt::Display for TorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TorError::Arti(e) => write!(f, "tor: {e}"),
            TorError::Config(e) => write!(f, "tor configuration: {e}"),
            TorError::OnionService(e) | TorError::OnionServiceHeld(e) => write!(f, "onion service: {e}"),
            TorError::Address(e) => write!(f, "address not reachable over tor: {e}"),
            TorError::Io(e) => write!(f, "tor i/o: {e}"),
            TorError::Folder(r) => write!(f, "{r}"),
        }
    }
}

impl std::error::Error for TorError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TorError::Arti(e) => Some(e),
            TorError::Io(e) => Some(e),
            TorError::Folder(r) => Some(&r.arti),
            _ => None,
        }
    }
}

impl From<arti_client::Error> for TorError {
    fn from(e: arti_client::Error) -> Self {
        TorError::Arti(e)
    }
}

/// A pluggable transport binary for bridges (obfs4, snowflake, ...), used
/// where Tor is blocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PluggableTransport {
    /// Transport names the binary provides, such as `obfs4`.
    pub protocols: Vec<String>,
    /// Path of the binary.
    pub path: PathBuf,
    /// Its command-line arguments.
    pub arguments: Vec<String>,
}

/// A pluggable transport another part of this program runs: Arti speaks
/// SOCKS5 to it at `addr` (an "unmanaged" transport). The bridge ladder
/// runs lyrebird this way ([`lyrebird::Lyrebird`]), so it can try bridge
/// lines itself before Arti uses one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxiedTransport {
    /// Transport names it provides, such as `obfs4`.
    pub protocols: Vec<String>,
    /// Its SOCKS5 address on loopback.
    pub addr: SocketAddr,
}

/// Where Arti keeps its state, and how it reaches the network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorSettings {
    /// Persistent state: guards, onion service keys. Kept between runs, so
    /// later starts skip most of the bootstrap.
    pub state_dir: PathBuf,
    /// Directory cache.
    pub cache_dir: PathBuf,
    /// Bridge lines, in Tor's `Bridge` line format. Empty: connect directly.
    /// One line Arti can't read fails the whole configuration, so lines from
    /// people go through [`lines::check_line`] first (B139).
    pub bridges: Vec<String>,
    /// Pluggable transports the bridges need, started by Arti.
    pub pluggable_transports: Vec<PluggableTransport>,
    /// Pluggable transports already running ([`ProxiedTransport`]).
    pub proxied_transports: Vec<ProxiedTransport>,
    /// A proxy for every connection Arti makes to the network
    /// (`socks5://127.0.0.1:1080`, `http://...`), which Arti also hands to
    /// the transports it starts. None: connect directly.
    pub outbound_proxy: Option<String>,
    /// Skip Arti's file-permission checks on the directories. Only for
    /// tests on shared temporary directories.
    pub trust_all_file_permissions: bool,
    /// Full vanguards (Arti's `vanguards.mode = "full"`): onion-service
    /// circuits pinned through two layers of chosen relays, against an
    /// attacker who looks for the service's guard. Arti's default is lite.
    pub full_vanguards: bool,
    /// The folder Arti's permission check starts at (the validator's data
    /// folder): it and everything below it must be the validator's own and
    /// closed to other users; the folders above it are not checked. None:
    /// every folder up to the root is (Arti's default). A Mac whose
    /// `~/Library` was world-writable stopped the validator at every start
    /// (rc.8); the data folder below it was private.
    pub checked_from: Option<PathBuf>,
}

impl TorSettings {
    /// Settings with state and cache under `dir`, no bridges.
    pub fn in_dir(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        Self {
            state_dir: dir.join("state"),
            cache_dir: dir.join("cache"),
            bridges: Vec::new(),
            pluggable_transports: Vec::new(),
            proxied_transports: Vec::new(),
            outbound_proxy: None,
            trust_all_file_permissions: false,
            full_vanguards: false,
            checked_from: None,
        }
    }

    /// The same settings, with Arti's permission check starting at
    /// `data_dir` ([`TorSettings::checked_from`]).
    #[must_use]
    pub fn checked_from(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.checked_from = Some(data_dir.into());
        self
    }

    /// The same directories and proxy, with these bridges and transports
    /// instead (none: Tor's ordinary relays).
    pub fn with_bridges(&self, bridges: Vec<String>, proxied: Vec<ProxiedTransport>) -> Self {
        Self { bridges, pluggable_transports: Vec::new(), proxied_transports: proxied, ..self.clone() }
    }

    /// Whether Arti takes these settings: the bridge lines, the transports,
    /// the proxy.
    ///
    /// # Errors
    ///
    /// What Arti refuses.
    pub fn check(&self) -> Result<(), TorError> {
        self.arti_config().map(|_| ())
    }

    fn arti_config(&self) -> Result<arti_client::TorClientConfig, TorError> {
        let mut b = TorClientConfigBuilder::from_directories(&self.state_dir, &self.cache_dir);
        for line in &self.bridges {
            let bridge: BridgeConfigBuilder =
                line.parse().map_err(|e| TorError::Config(format!("bridge line: {e}")))?;
            b.bridges().bridges().push(bridge);
        }
        for pt in &self.pluggable_transports {
            let protocols = pt
                .protocols
                .iter()
                .map(|p| p.parse())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TorError::Config(format!("transport name: {e}")))?;
            let mut t = TransportConfigBuilder::default();
            t.protocols(protocols)
                .path(CfgPath::new_literal(pt.path.clone()))
                .arguments(pt.arguments.clone())
                .run_on_startup(true);
            b.bridges().transports().push(t);
        }
        for pt in &self.proxied_transports {
            let protocols = pt
                .protocols
                .iter()
                .map(|p| p.parse())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TorError::Config(format!("transport name: {e}")))?;
            let mut t = TransportConfigBuilder::default();
            t.protocols(protocols).proxy_addr(pt.addr);
            b.bridges().transports().push(t);
        }
        if let Some(proxy) = &self.outbound_proxy {
            let p: tor_chanmgr::ProxyProtocol =
                proxy.parse().map_err(|e| TorError::Config(format!("outbound proxy: {e}")))?;
            b.channel().outbound_proxy(Some(p));
        }
        if self.full_vanguards {
            b.vanguards().mode(tor_config::ExplicitOrAuto::Explicit(tor_guardmgr::VanguardMode::Full));
        }
        if self.trust_all_file_permissions {
            b.storage().permissions().dangerously_trust_everyone();
        } else if let Some(above) = self.checked_from.as_deref().and_then(storage::unchecked_above) {
            b.storage().permissions().ignore_prefix(above);
        }
        b.build().map_err(|e| TorError::Config(e.to_string()))
    }
}

type Client = Arc<TorClient<TorRuntime>>;
/// An isolated handle's client and the generation it was derived from.
type IsolatedCache = Arc<Mutex<Option<(u64, Client)>>>;

/// The Arti client every clone of a [`Tor`] uses, and how many times it was
/// replaced.
struct Current {
    /// The settings the client runs with now ([`Tor::reconfigure`] changes
    /// them; [`Tor::restart`] starts from them).
    settings: RwLock<TorSettings>,
    client: RwLock<(u64, Client)>,
    /// How the bridge ladder gets in, when one runs ([`Tor::set_ways`]).
    ways: Mutex<Option<WaysReport>>,
    /// Set by [`Tor::set_dormant`]: the node connects without Tor on this
    /// network, and nothing should wake the client.
    dormant: std::sync::atomic::AtomicBool,
    /// [`Tor::recover_state`]'s one try in this run, and what Arti refused.
    storage: Mutex<StorageNotes>,
    /// The directory cache the first client was given: a new client
    /// ([`Tor::restart`], [`Tor::replace`], [`Tor::recover_state`]) takes
    /// one beside it that no client holds ([`free_cache`]).
    base_cache: PathBuf,
    /// The caches given to a client that is or may become the current one:
    /// passed over even before a lock shows it. Each leaves the list when
    /// its client stops being current, or never became it; its lock then
    /// keeps it from being given again while the old client lives.
    caches: Mutex<Vec<PathBuf>>,
    /// What the client has carried ([`Tor::carry_now`]), shared with its
    /// watch ([`Tor::watch_carrying`]).
    carry: Arc<carry::Carry>,
    /// What the carry watch probes, once started ([`Tor::watch_carrying`]).
    carry_check: Mutex<Option<Arc<carry::CarryCheck>>>,
}

/// What happened to Arti's folders in this run.
#[derive(Default)]
struct StorageNotes {
    /// [`Tor::recover_state`] ran (it runs once a run).
    tried: bool,
    /// The onion services [`Tor::recover_service_state`] ran for (once a
    /// run each).
    services_tried: Vec<String>,
    /// What it and [`Tor::recover_state`] set aside, in this run's folder.
    set_aside: Option<SetAside>,
    /// The last folders Arti refused ([`Tor::refused`]).
    refused: Option<String>,
}

/// What holds a client up that cannot connect ([`Tor::blockage`]), in
/// Arti's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blockage {
    /// No connection to any relay got through.
    Offline,
    /// Connections open, then their handshakes fail: something on the
    /// network filters them.
    Filtering,
    /// The machine's clock looks wrong to the relays.
    ClockSkewed,
    /// Anything else (the directory would not download).
    Other,
}

/// The embedded Tor client. Cheap to clone; clones share circuits unless
/// made with [`Tor::isolated`]. [`Tor::restart`] replaces the Arti client
/// underneath: every clone, isolated or not, uses the new one from then on.
#[derive(Clone)]
pub struct Tor {
    current: Arc<Current>,
    /// For a handle made by [`Tor::isolated`]: its isolated client, derived
    /// from the current one (and again after a restart).
    isolated: Option<IsolatedCache>,
}

impl fmt::Debug for Tor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tor").field("restarts", &self.restarts()).finish_non_exhaustive()
    }
}

fn create(settings: &TorSettings) -> Result<Client, TorError> {
    install_crypto_provider();
    let config = settings.arti_config()?;
    let runtime = TorRuntime::current().map_err(TorError::Io)?;
    TorClient::with_runtime(runtime)
        .config(config)
        .bootstrap_behavior(BootstrapBehavior::OnDemand)
        .create_unbootstrapped()
        .map_err(|e| storage::explain(e, settings))
}

impl Tor {
    /// Create the client without connecting. It bootstraps on first use, or
    /// when [`Tor::bootstrap`] is called. Must run inside a tokio runtime.
    ///
    /// Arti's TLS needs a process-level rustls crypto provider. If the
    /// application has not installed one, this installs aws-lc-rs, Arti's
    /// recommendation.
    ///
    /// With [`TorSettings::checked_from`], it first takes group and world
    /// write off the folders the validator owns there and below
    /// ([`storage::tighten`]; each change is logged).
    ///
    /// # Errors
    ///
    /// The settings are not a valid Arti configuration; Arti refused a
    /// folder ([`TorError::Folder`] names it and the fix); no tokio runtime.
    pub fn new(settings: &TorSettings) -> Result<Self, TorError> {
        for t in storage::tighten(settings) {
            tracing::info!(
                "{}: mode {:o} changed to {:o}: Tor refuses what other users can change or open",
                t.path.display(),
                t.from,
                t.to
            );
        }
        let client = create(settings)?;
        Ok(Self {
            current: Arc::new(Current {
                settings: RwLock::new(settings.clone()),
                client: RwLock::new((0, client)),
                ways: Mutex::new(None),
                dormant: std::sync::atomic::AtomicBool::new(false),
                storage: Mutex::new(StorageNotes::default()),
                base_cache: settings.cache_dir.clone(),
                caches: Mutex::new(vec![settings.cache_dir.clone()]),
                carry: Arc::default(),
                carry_check: Mutex::new(None),
            }),
            isolated: None,
        })
    }

    fn base(&self) -> (u64, Client) {
        self.current.client.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Connect to the Tor network: download the directory (tens of seconds
    /// on a first start, much less with a warm cache) and build circuits.
    ///
    /// Arti reads its saved state on the first bootstrap. When it can't
    /// ([`storage::state_unreadable`]), the client starts fresh once
    /// ([`Tor::recover_state`]) and this bootstrap goes on with it.
    ///
    /// Connected, it removes the folders older runs set an unreadable state
    /// aside in, but the newest ([`storage::prune_set_asides`]).
    ///
    /// # Errors
    ///
    /// Arti's; [`TorError::Folder`] when it refused a folder.
    pub async fn bootstrap(&self) -> Result<(), TorError> {
        let generation = self.restarts();
        let first = self.client().bootstrap().await;
        let result = match first {
            Err(e) if self.recover_state(generation, &e) => self.client().bootstrap().await,
            r => r,
        };
        if result.is_ok() {
            let this_run = self.state_set_aside().map(|a| a.folder);
            self.prune_set_asides(this_run.as_deref());
        }
        result.map_err(|e| self.note_refusal(storage::explain(e, &self.settings())))
    }

    /// Removes the set-aside folders but `this_run`'s (the page's notice
    /// names it), or the newest when this run made none: a validator that
    /// keeps meeting an unreadable state fills no disk with them.
    fn prune_set_asides(&self, this_run: Option<&Path>) {
        let removed = storage::prune_set_asides(&self.settings().state_dir, this_run);
        if !removed.is_empty() {
            tracing::info!("removed {} older folder(s) of Tor's unreadable saved state", removed.len());
        }
    }

    /// Arti could not read its saved state (`e`, of the class
    /// [`storage::state_unreadable`]; a Windows PC's damaged guard file
    /// stopped the validator at every start on rc.8): sets the state
    /// manager's records aside ([`storage::set_aside`], kept in a folder
    /// named with the time; the onion-service keys stay) and replaces the
    /// client with a fresh one over the same folders. Once a run: a second
    /// unreadable state is returned as it is. Whether a client made after
    /// `generation` is current now (this call's, or another caller's), so
    /// the caller tries again with it.
    ///
    /// Not for an onion service's own failure ([`storage::service_failed`]):
    /// the guard records have nothing to do with it, and a fresh client
    /// would fail the same way ([`Tor::recover_service_state`]).
    pub fn recover_state(&self, generation: u64, e: &arti_client::Error) -> bool {
        if !storage::state_unreadable(e) || storage::service_failed(e) {
            return false;
        }
        let mut notes = self.current.storage.lock().unwrap_or_else(|p| p.into_inner());
        if self.restarts() != generation {
            return true;
        }
        if notes.tried {
            return false;
        }
        notes.tried = true;
        let settings = self.settings();
        let before = notes.set_aside.clone();
        let into = before.as_ref().map(|a| a.folder.as_path());
        let aside = match storage::set_aside(&settings.state_dir, into, SystemTime::now()) {
            Ok(a) if a.files > 0 => SetAside { files: a.files + before.map_or(0, |b| b.files), ..a },
            Ok(_) => {
                tracing::warn!(
                    "Tor can't read its saved state ({}), and there is no record to set aside",
                    storage::chain(e)
                );
                return false;
            }
            Err(io) => {
                tracing::warn!(
                    "Tor can't read its saved state ({}), and setting it aside failed: {io}",
                    storage::chain(e)
                );
                return false;
            }
        };
        self.prune_set_asides(Some(&aside.folder));
        // A cache of its own: the client set aside still holds its own. It
        // takes over as a restart's does: not when the client was replaced
        // meanwhile (the holder's proxy), and with bridges changed meanwhile.
        let fresh_settings = TorSettings { cache_dir: self.spare_cache(), ..settings.clone() };
        let taken = create(&fresh_settings).and_then(|fresh| self.commit_restart(generation, &fresh_settings, fresh));
        let folder = aside.folder.clone();
        notes.set_aside = Some(aside);
        match taken {
            Ok(()) => {
                self.retake_state_lock();
                tracing::warn!(
                    "Tor couldn't read its saved state ({}), so it was moved to {} and Tor starts fresh. The \
                     first connection may take a little longer.",
                    storage::chain(e),
                    folder.display()
                );
                true
            }
            Err(err) => {
                self.release_cache(&fresh_settings.cache_dir);
                // Replaced meanwhile (the holder's proxy): that client reads
                // the state as it is now, so the caller tries again with it.
                if self.restarts() != generation {
                    tracing::debug!(
                        "Tor's saved state was moved to {}; a new client took over meanwhile",
                        folder.display()
                    );
                    return true;
                }
                tracing::warn!(
                    "Tor's saved state was moved to {}; a fresh client failed: {}",
                    folder.display(),
                    storage::chain(&err)
                );
                false
            }
        }
    }

    /// Arti takes the state lock only as a client is made. A client made
    /// without it is read-only: it saves no guards, and Arti refuses it
    /// bridges ("another instance of Arti has the lock: bridges
    /// configured"), so on rc.8 to rc.13 a holder with bridges and a damaged
    /// guard file stopped once more after it was set aside. [`Tor::recover_state`]'s
    /// fresh client is one such: made while the client set aside still held
    /// the lock. Once that one is gone and the lock is free, a client made
    /// now takes it, and takes over. Nothing when the lock is held (by the
    /// current client, or by a client still alive elsewhere: an isolated
    /// handle's, another process's).
    fn retake_state_lock(&self) {
        let settings = self.settings();
        if !state_lock_free(&settings.state_dir) {
            return;
        }
        let generation = self.restarts();
        let again = TorSettings { cache_dir: self.spare_cache(), ..settings };
        if let Err(e) = create(&again).and_then(|fresh| self.commit_restart(generation, &again, fresh)) {
            self.release_cache(&again.cache_dir);
            if self.restarts() == generation {
                tracing::warn!("Tor couldn't make a client to take over its saved state: {}", storage::chain(&e));
            } else {
                tracing::debug!("a new Tor client took over meanwhile; it takes the saved state over in its time");
            }
        }
    }

    /// The onion service `nickname` could not read its own records (`e`,
    /// of the class [`storage::service_state_unreadable`]; a Windows
    /// tester's rc.12 stopped at every start on one, set the guard records
    /// aside instead each time, and stopped again): sets them aside
    /// ([`storage::set_service_aside`], in this run's set-aside folder when
    /// there is one), for the caller to launch the service again on the
    /// same client. Its key stays, and so does its address. Once a run for
    /// each service. Whether the caller should try again.
    pub fn recover_service_state(&self, nickname: &str, e: &arti_client::Error) -> bool {
        if !storage::service_state_unreadable(e) {
            return false;
        }
        let mut notes = self.current.storage.lock().unwrap_or_else(|p| p.into_inner());
        if notes.services_tried.iter().any(|n| n == nickname) {
            return false;
        }
        notes.services_tried.push(nickname.to_string());
        let before = notes.set_aside.clone();
        let into = before.as_ref().map(|a| a.folder.as_path());
        match storage::set_service_aside(&self.settings().state_dir, nickname, into, SystemTime::now()) {
            Ok(aside) => {
                tracing::warn!(
                    "Tor couldn't read the saved records of the onion service {nickname} ({}), so they were moved to {} \
                     and the service starts fresh under the same address.",
                    storage::chain(e),
                    aside.folder.join("hss").join(nickname).display()
                );
                let files = aside.files + before.map_or(0, |a| a.files);
                let folder = aside.folder.clone();
                notes.set_aside = Some(SetAside { folder: aside.folder, files });
                drop(notes);
                self.prune_set_asides(Some(&folder));
                true
            }
            Err(io) => {
                tracing::warn!(
                    "Tor couldn't read the saved records of the onion service {nickname} ({}), and setting them aside \
                     failed: {io}",
                    storage::chain(e)
                );
                false
            }
        }
    }

    /// Where [`Tor::recover_state`] or [`Tor::recover_service_state`] set
    /// Arti's unreadable state aside in this run, if they did (the page's
    /// notice).
    pub fn state_set_aside(&self) -> Option<SetAside> {
        self.current.storage.lock().unwrap_or_else(|p| p.into_inner()).set_aside.clone()
    }

    /// The words of the last folder refusal a bootstrap met, if any (the
    /// page's alert while Tor can't start).
    pub fn refused(&self) -> Option<String> {
        self.current.storage.lock().unwrap_or_else(|p| p.into_inner()).refused.clone()
    }

    fn note_refusal(&self, e: TorError) -> TorError {
        if let TorError::Folder(r) = &e {
            for x in &r.refusals {
                tracing::warn!("Tor refused {}: {:?}", x.path.display(), x.problem);
            }
            self.current.storage.lock().unwrap_or_else(|p| p.into_inner()).refused = Some(r.words());
        }
        e
    }

    /// Whether the client has enough directory information to build
    /// circuits.
    pub fn is_ready(&self) -> bool {
        self.client().bootstrap_status().ready_for_traffic()
    }

    /// Bootstrap progress for people: a percentage, what Arti is doing, and
    /// what blocks it if anything (no relay or address in it).
    pub fn progress(&self) -> String {
        self.client().bootstrap_status().to_string()
    }

    /// Suspends the client's background work (`dormant`) or resumes it.
    /// A home node on a network where its holder chose to connect without
    /// Tor keeps the client dormant, so it does not keep reaching for the
    /// Tor network there; any use of the client wakes it.
    pub fn set_dormant(&self, dormant: bool) {
        use arti_client::DormantMode;
        let was = self.current.dormant.swap(dormant, std::sync::atomic::Ordering::SeqCst);
        // Asleep: the carry check's probe under way stops, before it wakes
        // the client again.
        if dormant {
            self.carry_sleeps();
        }
        self.client().set_dormant(if dormant { DormantMode::Soft } else { DormantMode::Normal });
        // Awake again: Arti still says ready from before it slept, which
        // says nothing of the network now.
        if was && !dormant {
            self.carry_unproven();
        }
    }

    /// Puts Arti back to sleep if the node keeps the client asleep
    /// ([`Tor::is_dormant`]), without changing that choice: after a use
    /// (which wakes Arti) the node didn't mean. If the node wakes the
    /// client at the same moment, the next use wakes Arti again.
    pub fn resleep_if_dormant(&self) {
        if self.is_dormant() {
            self.client().set_dormant(arti_client::DormantMode::Soft);
        }
    }

    /// Whether [`Tor::set_dormant`] put the client to sleep: whatever would
    /// try Tor (a bridge ladder, a probe) waits while it is.
    pub fn is_dormant(&self) -> bool {
        self.current.dormant.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Arti's bootstrap as a whole percentage, 0 to 100.
    pub fn percent(&self) -> u8 {
        let f = self.client().bootstrap_status().as_frac();
        if f.is_finite() {
            (f.clamp(0.0, 1.0) * 100.0).round() as u8
        } else {
            0
        }
    }

    /// What Arti thinks holds it up, if it thinks something does: the kind,
    /// and Arti's words.
    pub fn blockage(&self) -> Option<(Blockage, String)> {
        use arti_client::status::BlockageKind;
        let b = self.client().bootstrap_status().blocked()?;
        let kind = match b.kind() {
            BlockageKind::Offline => Blockage::Offline,
            BlockageKind::Filtering => Blockage::Filtering,
            BlockageKind::ClockSkewed => Blockage::ClockSkewed,
            _ => Blockage::Other,
        };
        Some((kind, b.to_string()))
    }

    /// A handle that shares this client's directory and guards but never its
    /// circuits. A home validator takes one per session, with its fresh peer
    /// identity, so sessions are not linkable by circuit.
    pub fn isolated(&self) -> Self {
        Self { current: self.current.clone(), isolated: Some(Arc::new(Mutex::new(None))) }
    }

    /// The Arti client as it is now, for other outbound connections a home
    /// validator makes through Tor (provider calls, Arweave fetches). Take it
    /// again for each connection: [`Tor::restart`] replaces it.
    pub fn client(&self) -> Client {
        let (generation, base) = self.base();
        let Some(cache) = &self.isolated else { return base };
        let mut cache = cache.lock().unwrap_or_else(|e| e.into_inner());
        match &*cache {
            Some((g, c)) if *g == generation => c.clone(),
            _ => {
                let c = base.isolated_client();
                *cache = Some((generation, c.clone()));
                c
            }
        }
    }

    /// The settings the client runs with now.
    pub fn settings(&self) -> TorSettings {
        self.current.settings.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Run on `settings` from now on, in place: the same client, its
    /// onion services and directory, with other bridges and transports
    /// (Arti reconfigures its guards, channels and transports; circuits
    /// already built are kept). Only the bridges and transports of
    /// `settings` are taken: the directories and the proxy stay the running
    /// client's, for a caller's copy may be from before a restart or a
    /// replacement gave the client a cache of its own (Arti refuses a
    /// change of directory). Every clone follows, and a later
    /// [`Tor::restart`] starts from these settings.
    ///
    /// # Errors
    ///
    /// The settings are not a valid Arti configuration, or Arti refused the
    /// change; then nothing changed.
    pub fn reconfigure(&self, settings: &TorSettings) -> Result<(), TorError> {
        let mut cur = self.current.settings.write().unwrap_or_else(|e| e.into_inner());
        let next = TorSettings {
            bridges: settings.bridges.clone(),
            pluggable_transports: settings.pluggable_transports.clone(),
            proxied_transports: settings.proxied_transports.clone(),
            ..cur.clone()
        };
        let config = next.arti_config()?;
        self.base().1.reconfigure(&config, arti_client::config::Reconfigure::AllOrNothing)?;
        let changed = next != *cur;
        *cur = next;
        drop(cur);
        // Another way in: Arti stays ready across it, and what went through
        // before says nothing of it.
        if changed {
            self.carry_unproven();
        }
        Ok(())
    }

    /// The bridge ladder's account of how it gets in: each way tried and
    /// how it went. Set by whoever runs the ladder; read by the status.
    pub fn set_ways(&self, report: WaysReport) {
        *self.current.ways.lock().unwrap_or_else(|e| e.into_inner()) = Some(report);
    }

    /// The latest [`Tor::set_ways`]; None when no ladder runs (Tor's relays
    /// only, or the holder's own bridges).
    pub fn ways(&self) -> Option<WaysReport> {
        self.current.ways.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// How many times [`Tor::restart`] replaced the Arti client.
    pub fn restarts(&self) -> u64 {
        self.base().0
    }

    /// Replace the Arti client with a new one over the same directories and
    /// settings: new channels, circuits, guards and onion-service circuit
    /// pool, from the cached directory. It bootstraps first, within
    /// `bootstrap_within`; the old one is kept if it cannot, and when the
    /// client was replaced meanwhile ([`Tor::replace`]). Connections
    /// already up keep their circuits; onion services run on the client
    /// that launched them until rebuilt ([`OnionService::rebuild`]). While
    /// the old client is still held somewhere, the new one cannot write
    /// Arti's state files and runs from what they hold.
    ///
    /// The new client gets a directory cache of its own ([`free_cache`]),
    /// as after [`Tor::replace`], and fetches the directory itself. On the
    /// old client's cache, whose lock the old client holds, it could only
    /// read what the old client fetched, and waited for that: 57 to 354 s
    /// at its start in live runs on 8 November, past the 180 s a restart is
    /// given. Bridges changed while it connected ([`Tor::reconfigure`]) are
    /// applied to it before it takes over.
    ///
    /// # Errors
    ///
    /// The new client could not be created, did not bootstrap in time, or
    /// did not take the bridges changed meanwhile.
    pub async fn restart(&self, bootstrap_within: Duration) -> Result<(), TorError> {
        let generation = self.restarts();
        let cache = self.spare_cache();
        tracing::debug!(cache = %cache.display(), "Tor restart: a new client on a directory cache of its own");
        let used = TorSettings { cache_dir: cache.clone(), ..self.settings() };
        // The cache goes back unless the new client took over, also when
        // this restart is dropped before it ends.
        let mut give_back = GiveBack { tor: self, cache: Some(cache) };
        let restarted = async {
            let fresh = create(&used)?;
            match tokio::time::timeout(bootstrap_within, fresh.bootstrap()).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e.into()),
                Err(_) => {
                    return Err(TorError::Config(format!(
                        "the new Tor client did not connect within {} s",
                        bootstrap_within.as_secs()
                    )))
                }
            }
            self.commit_restart(generation, &used, fresh)
        }
        .await;
        if restarted.is_ok() {
            give_back.cache = None;
        }
        restarted
    }

    /// The new client of a [`Tor::restart`], made on `used` and connected,
    /// takes over, unless the client was replaced since `generation`.
    /// Bridges changed meanwhile ([`Tor::reconfigure`]) are applied to it
    /// first.
    fn commit_restart(&self, generation: u64, used: &TorSettings, fresh: Client) -> Result<(), TorError> {
        // The settings' lock, then the client's: the order of
        // [`Tor::replace`] and [`Tor::reconfigure`].
        let mut settings = self.current.settings.write().unwrap_or_else(|e| e.into_inner());
        let mut cur = self.current.client.write().unwrap_or_else(|e| e.into_inner());
        // Replaced meanwhile ([`Tor::replace`]: the holder's proxy): this
        // client has the settings from before, so it goes.
        if cur.0 != generation {
            return Err(TorError::Config(
                "the Tor client was replaced while this restart connected; the restart is dropped".into(),
            ));
        }
        // Reconfigured meanwhile (other bridges): the new client takes them.
        let wanted = TorSettings { cache_dir: used.cache_dir.clone(), ..settings.clone() };
        if wanted != *used {
            fresh.reconfigure(&wanted.arti_config()?, arti_client::config::Reconfigure::AllOrNothing)?;
        }
        let previous = std::mem::replace(&mut *settings, wanted).cache_dir;
        *cur = (cur.0 + 1, fresh);
        drop(cur);
        drop(settings);
        self.release_cache(&previous);
        Ok(())
    }

    /// Run on `settings` from now on with a new Arti client, at once and
    /// without waiting for it to connect: for a change Arti applies only to
    /// a new client, the proxy ([`TorSettings::outbound_proxy`]). The new
    /// client connects on first use or [`Tor::bootstrap`]; connections up
    /// keep their circuits on the old one. The directories cannot change.
    ///
    /// # Errors
    ///
    /// The settings are not a valid Arti configuration, or the client could
    /// not be created; then nothing changed.
    ///
    /// The new client gets a directory cache no client holds now
    /// ([`free_cache`]): Arti's directory waits, without trying anything,
    /// while another client holds its cache's lock, and the old client goes
    /// only once nothing holds it (a dial under way, an idle isolated
    /// handle). The state folder is shared: the new client reads it, and
    /// writes it once the old one is gone.
    pub fn replace(&self, settings: &TorSettings) -> Result<(), TorError> {
        let settings = TorSettings { cache_dir: self.spare_cache(), ..settings.clone() };
        let fresh = match create(&settings) {
            Ok(f) => f,
            Err(e) => {
                self.release_cache(&settings.cache_dir);
                return Err(e);
            }
        };
        let old = self.take_over(fresh, settings);
        // The old client lives on while anything holds it (a dial under
        // way): asleep, so its directory downloads don't go out without the
        // new proxy.
        old.set_dormant(arti_client::DormantMode::Soft);
        Ok(())
    }

    /// `fresh`, made on `settings`, becomes the current client, and the one
    /// it replaces is returned; the cache of that one can be given again
    /// once nothing holds it.
    fn take_over(&self, fresh: Client, settings: TorSettings) -> Client {
        let mut cur = self.current.settings.write().unwrap_or_else(|e| e.into_inner());
        let old = self.swap(fresh);
        let previous = std::mem::replace(&mut *cur, settings).cache_dir;
        drop(cur);
        self.release_cache(&previous);
        old
    }

    /// A directory cache no client holds now and none given to a client
    /// that is or may become current ([`free_cache`]), noted as given.
    fn spare_cache(&self) -> PathBuf {
        let mut given = self.current.caches.lock().unwrap_or_else(|e| e.into_inner());
        let c = free_cache(&self.current.base_cache, &given);
        given.push(c.clone());
        c
    }

    /// A short-lived Arti client beside this one: the same settings and
    /// state folder (the state read only, as the running client holds it),
    /// on a cache of its own, with [`TorSettings::full_vanguards`] as
    /// asked. It never becomes the current client; dropped, it sleeps and
    /// its cache can be given again once Arti lets go of it. rc.13's Tor
    /// speed test ran its second half on one; rc.15's gives each bridge
    /// pass a client with its own state ([`speed::own_settings`]), and only
    /// the tests use this.
    ///
    /// # Errors
    ///
    /// Arti refused the settings.
    pub fn sibling(&self, full_vanguards: bool) -> Result<Sibling, TorError> {
        let cache = self.spare_cache();
        let settings = TorSettings { cache_dir: cache.clone(), full_vanguards, ..self.settings() };
        match create(&settings) {
            Ok(client) => Ok(Sibling { client, tor: self.clone(), cache }),
            Err(e) => {
                self.release_cache(&cache);
                Err(e)
            }
        }
    }

    /// `dir`'s client is not or never became the current one: the cache can
    /// be given again once no client holds its lock.
    fn release_cache(&self, dir: &Path) {
        self.current.caches.lock().unwrap_or_else(|e| e.into_inner()).retain(|c| c != dir);
    }

    /// `fresh` becomes the current client; the one it replaces.
    fn swap(&self, fresh: Client) -> Client {
        let mut cur = self.current.client.write().unwrap_or_else(|e| e.into_inner());
        let next = cur.0 + 1;
        std::mem::replace(&mut *cur, (next, fresh)).1
    }

    /// [`Tor::restart`] without the bootstrap (tests, offline): a new
    /// client on a cache of its own takes over.
    #[doc(hidden)]
    pub fn replace_unbootstrapped(&self) -> Result<(), TorError> {
        let settings = TorSettings { cache_dir: self.spare_cache(), ..self.settings() };
        match create(&settings) {
            Ok(fresh) => {
                drop(self.take_over(fresh, settings));
                Ok(())
            }
            Err(e) => {
                self.release_cache(&settings.cache_dir);
                Err(e)
            }
        }
    }
}

/// A short-lived client beside the running one ([`Tor::sibling`]).
pub struct Sibling {
    client: Client,
    tor: Tor,
    cache: PathBuf,
}

impl Sibling {
    /// Its Arti client.
    pub fn client(&self) -> &Arc<TorClient<TorRuntime>> {
        &self.client
    }
}

impl std::fmt::Debug for Sibling {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sibling").finish_non_exhaustive()
    }
}

impl Drop for Sibling {
    fn drop(&mut self) {
        self.client.set_dormant(arti_client::DormantMode::Soft);
        self.tor.release_cache(&self.cache);
    }
}

/// A cache taken for a [`Tor::restart`]'s new client, given back when
/// dropped unless the new client took over.
struct GiveBack<'a> {
    tor: &'a Tor,
    cache: Option<PathBuf>,
}

impl Drop for GiveBack<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.cache.take() {
            self.tor.release_cache(&c);
        }
    }
}

/// `base`, or its `i`th spare.
fn cache_named(base: &Path, i: u32) -> PathBuf {
    if i == 0 {
        return base.to_path_buf();
    }
    let name = base.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "cache".into());
    base.with_file_name(format!("{name}-{i}"))
}

/// No client holds the cache in `dir` now (Arti's `dir.lock`, an advisory
/// lock on the file): one this process takes and leaves at once.
fn cache_free(dir: &Path) -> bool {
    match std::fs::OpenOptions::new().read(true).write(true).open(dir.join("dir.lock")) {
        Ok(f) => f.try_lock().is_ok(),
        // No lock file: no client has used it yet.
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// No client holds Arti's state in `state_dir` now (`state/state.lock`, an
/// advisory lock on the file): one this process takes and leaves at once.
fn state_lock_free(state_dir: &Path) -> bool {
    match std::fs::OpenOptions::new().read(true).write(true).open(state_dir.join("state").join("state.lock")) {
        Ok(f) => f.try_lock().is_ok(),
        // No lock file: no client has taken it yet.
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

/// The first of `base`, `base-1`, `base-2` ... that is not in `given` (the
/// caches of clients that are or may become current) and that no client
/// holds now. One past every cache in use is always free, so there is
/// always one.
pub fn free_cache(base: &Path, given: &[PathBuf]) -> PathBuf {
    (0..=u32::MAX)
        .map(|i| cache_named(base, i))
        .find(|d| !given.contains(d) && cache_free(d))
        .unwrap_or_else(|| cache_named(base, u32::MAX))
}

/// Whether `name` is a spare's beside a cache named `base_name`:
/// `<base_name>-<number>`.
fn spare_of(base_name: &str, name: &str) -> bool {
    name.strip_prefix(base_name)
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Removes the spare caches beside `base` that no client holds: the ones
/// earlier runs' restarts and replacements left. The validator's own start
/// calls it, never another command beside a running validator.
pub fn clear_spare_caches(base: &Path) {
    let (Some(parent), Some(base_name)) = (base.parent(), base.file_name()) else { return };
    let base_name = base_name.to_string_lossy();
    let Ok(entries) = std::fs::read_dir(parent) else { return };
    for entry in entries.flatten() {
        let d = entry.path();
        if spare_of(&base_name, &entry.file_name().to_string_lossy()) && d.is_dir() && cache_free(&d) {
            if let Err(e) = std::fs::remove_dir_all(&d) {
                tracing::debug!("{}: {e}", d.display());
            }
        }
    }
}

/// Install aws-lc-rs as rustls' process-level crypto provider unless one is
/// installed already. rustls picks a provider by itself only when exactly one
/// of its provider features is enabled; a build that also enables `ring` (as
/// other crates of this workspace do) leaves the choice to the application.
fn install_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        // Losing a race to another installer is fine: one is installed.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

/// An onion service to listen on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionListen {
    /// Arti's nickname for the service; its key is kept under this name in
    /// the state directory, so the onion address survives restarts.
    pub nickname: String,
    /// The virtual port peers dial.
    pub port: u16,
    /// Restricted discovery (P53 section 8.1): when not empty, the service's
    /// descriptor is encrypted to these clients, and no one else can find
    /// it, let alone reach its introduction points. A home onion service
    /// meant only for the paired app (section 14) lists the app's key here
    /// ([`OnionListen::for_paired_app`]). Empty: anyone who knows the
    /// address can connect, as peers must to a reachable home validator.
    pub authorized_clients: Vec<OnionClient>,
    /// Introductions a second each of the service's introduction points
    /// passes on (Arti keeps 3); each costs the service a rendezvous
    /// circuit. A rack's ([`crate::provisional::ONION_INTRO_RATE`]) by
    /// default; a home's ([`crate::HostConfig::with_onion`]) is lower. Above
    /// 0, or the service is refused.
    pub intro_rate: u32,
    /// Introductions each point passes on at once before
    /// [`OnionListen::intro_rate`] applies: a rack's
    /// ([`crate::provisional::ONION_INTRO_BURST`]) by default, a home's
    /// lower. At least the rate, or the service is refused.
    pub intro_burst: u32,
}

impl OnionListen {
    /// A service anyone who knows its address can reach.
    pub fn open(nickname: impl Into<String>, port: u16) -> Self {
        Self {
            nickname: nickname.into(),
            port,
            authorized_clients: Vec::new(),
            intro_rate: crate::provisional::ONION_INTRO_RATE,
            intro_burst: crate::provisional::ONION_INTRO_BURST,
        }
    }

    /// A service only the paired app can find: restricted discovery with
    /// the app's key alone.
    pub fn for_paired_app(nickname: impl Into<String>, port: u16, app: OnionClient) -> Self {
        Self { authorized_clients: vec![app], ..Self::open(nickname, port) }
    }
}

/// A client allowed to discover a restricted onion service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionClient {
    /// A local name for the client, such as `paired-app` (letters, digits,
    /// `-` and `_`).
    pub nickname: String,
    /// The client's service discovery key, in Tor's
    /// `descriptor:x25519:<base32 public key>` form. The client keeps the
    /// secret half.
    pub key: String,
}

#[cfg(test)]
mod replace_tests {
    use super::*;

    /// A held directory cache is passed over, a free one is taken, and one
    /// never used is free.
    #[test]
    fn a_replacement_gets_a_cache_no_client_holds() {
        let dir = std::env::temp_dir().join(format!("tor-free-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let base = dir.join("cache");
        assert_eq!(free_cache(&base, &[]), base, "never used");
        std::fs::create_dir_all(&base).unwrap();
        let held = std::fs::File::create(base.join("dir.lock")).unwrap();
        held.lock().unwrap();
        assert_eq!(free_cache(&base, &[]), dir.join("cache-1"));
        std::fs::create_dir_all(dir.join("cache-1")).unwrap();
        let held1 = std::fs::File::create(dir.join("cache-1").join("dir.lock")).unwrap();
        held1.lock().unwrap();
        assert_eq!(free_cache(&base, &[]), dir.join("cache-2"));
        drop(held);
        assert_eq!(free_cache(&base, &[]), base, "the first client let it go");
        // A cache given to a client of this run that holds no lock yet (it
        // hasn't bootstrapped) is passed over all the same.
        let given = vec![base.clone(), dir.join("cache-2")];
        assert_eq!(free_cache(&base, &given), dir.join("cache-3"));
        drop(held1);
        // At a start, the spares no client holds go, however far they go;
        // nothing else beside them does.
        for d in ["cache-3", "cache-130", "cache-x", "cachez-1", "cache-"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        clear_spare_caches(&base);
        assert!(base.is_dir());
        for d in ["cache-1", "cache-3", "cache-130"] {
            assert!(!dir.join(d).exists(), "{d}");
        }
        for d in ["cache-x", "cachez-1", "cache-"] {
            assert!(dir.join(d).is_dir(), "{d}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn spares_are_named_after_the_cache() {
        assert!(spare_of("cache", "cache-1") && spare_of("cache", "cache-130"));
        for name in ["cache", "cache-", "cache-x", "cache-1x", "cachez-1", "other-1"] {
            assert!(!spare_of("cache", name), "{name}");
        }
    }

    fn offline(name: &str) -> (TorSettings, PathBuf) {
        let dir = std::env::temp_dir().join(format!("tor-restart-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = TorSettings::in_dir(&dir);
        // A closed loopback port: nothing leaves this machine.
        s.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        s.trust_all_file_permissions = true;
        (s, dir)
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
    }

    fn given(tor: &Tor) -> Vec<PathBuf> {
        tor.current.caches.lock().unwrap().clone()
    }

    /// A client made while the one it replaces held the state lock is
    /// read-only, and Arti refuses it bridges. Once the old one is gone, a
    /// client made then takes the lock, and takes over; with the lock held,
    /// nothing changes.
    #[test]
    fn a_client_made_while_the_old_one_held_the_state_takes_it_over() {
        use arti_client::HasKind;
        let (s, dir) = offline("retake");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            assert!(!state_lock_free(&s.state_dir), "a client takes the lock as it is made");
            let used = TorSettings { cache_dir: tor.spare_cache(), ..tor.settings() };
            let fresh = create(&used).unwrap();
            drop(tor.take_over(fresh, used));
            assert!(state_lock_free(&s.state_dir), "the old client is gone, and the fresh one never had it");
            tor.retake_state_lock();
            assert_eq!(tor.restarts(), 2, "a client that took the lock took over");
            assert!(!state_lock_free(&s.state_dir));
            tor.retake_state_lock();
            assert_eq!(tor.restarts(), 2, "nothing while the current client holds it");
            // With the lock, Arti takes the bridge: offline, the bootstrap
            // times out or fails to connect, never on its own setup.
            if let Ok(Err(e)) = tokio::time::timeout(Duration::from_secs(2), tor.client().bootstrap()).await {
                assert_ne!(e.kind(), arti_client::ErrorKind::NotImplemented, "{e}");
            }
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Other bridges, and the end of a sleep, leave what Tor carried saying
    /// nothing of the way now (Arti stays ready across both): streams open
    /// before carry nothing for it. The same bridges again, and falling
    /// asleep, change nothing. A stale Tor's kick gets a new client; any
    /// other doesn't.
    #[test]
    fn a_new_way_or_the_end_of_a_sleep_is_unproven() {
        let (s, dir) = offline("unproven");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            let way = |t: &Tor| t.current.carry.way();
            let w0 = way(&tor);
            tor.reconfigure(&tor.settings()).unwrap();
            assert_eq!(way(&tor), w0, "the same bridges");
            let other = s.with_bridges(vec!["127.0.0.1:2 89ABCDEF0123456789ABCDEF0123456789ABCDEF".into()], vec![]);
            tor.reconfigure(&other).unwrap();
            assert_eq!(way(&tor), w0 + 1, "other bridges");
            tor.set_dormant(true);
            assert_eq!(way(&tor), w0 + 1, "falling asleep");
            tor.set_dormant(false);
            assert_eq!(way(&tor), w0 + 2, "waking");
            tor.set_dormant(false);
            assert_eq!(way(&tor), w0 + 2, "awake already");
            // Offline Arti is never ready: nothing is stale, no new client.
            assert!(!tor.fresh_if_stale());
            assert_eq!(tor.restarts(), 0);
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Arti takes a client's cache lock as the client is made, before any
    /// bootstrap: a cache in use is never given again.
    #[test]
    fn a_client_holds_its_cache_from_the_start() {
        let (s, dir) = offline("lock");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            assert!(!cache_free(&tor.settings().cache_dir));
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A restart's client takes over on its cache, and the cache before can
    /// be given again; bridges changed while it connected go to it; one
    /// that lost to a replacement changes nothing.
    #[test]
    fn a_restart_takes_over_on_a_cache_of_its_own() {
        let (s, dir) = offline("commit");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            let cache = tor.spare_cache();
            let used = TorSettings { cache_dir: cache.clone(), ..tor.settings() };
            tor.commit_restart(0, &used, create(&used).unwrap()).unwrap();
            assert_eq!(tor.restarts(), 1);
            assert_eq!(tor.settings().cache_dir, cache);
            assert_eq!(given(&tor), vec![cache.clone()], "the first cache can be given again once free");

            let next = tor.spare_cache();
            assert_ne!(next, cache, "the running client's");
            let used = TorSettings { cache_dir: next.clone(), ..tor.settings() };
            let fresh = create(&used).unwrap();
            let other = "127.0.0.1:2 89ABCDEF0123456789ABCDEF0123456789ABCDEF".to_string();
            tor.reconfigure(&tor.settings().with_bridges(vec![other.clone()], vec![])).unwrap();
            tor.commit_restart(1, &used, fresh).unwrap();
            assert_eq!(tor.restarts(), 2);
            assert_eq!(tor.settings().bridges, vec![other], "the bridges changed meanwhile");
            assert_eq!(tor.settings().cache_dir, next);

            let used = TorSettings { cache_dir: tor.spare_cache(), ..tor.settings() };
            let fresh = create(&used).unwrap();
            tor.replace_unbootstrapped().unwrap();
            let now = tor.settings();
            assert!(tor.commit_restart(2, &used, fresh).is_err(), "replaced meanwhile");
            assert_eq!(tor.restarts(), 3);
            assert_eq!(tor.settings(), now);
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A restart that doesn't connect gives its cache back: restarts that
    /// fail for days don't use up caches.
    #[test]
    fn a_failed_restart_gives_its_cache_back() {
        let (s, dir) = offline("failed");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            for _ in 0..3 {
                tor.restart(Duration::from_millis(300)).await.unwrap_err();
            }
            assert_eq!(given(&tor), vec![tor.settings().cache_dir]);
            assert_eq!(tor.restarts(), 0);
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A restart dropped while its client connects (its task cancelled)
    /// gives its cache back too: what [`Tor::restart`] holds it by.
    #[test]
    fn a_dropped_restart_gives_its_cache_back() {
        let (s, dir) = offline("dropped");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            let base = tor.settings().cache_dir;
            drop(GiveBack { tor: &tor, cache: Some(tor.spare_cache()) });
            assert_eq!(given(&tor), vec![base.clone()]);
            let mut kept = GiveBack { tor: &tor, cache: Some(tor.spare_cache()) };
            let taken = kept.cache.clone().unwrap();
            kept.cache = None;
            drop(kept);
            assert_eq!(given(&tor), vec![base, taken], "a cache whose client took over stays given");
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Bridges from a copy of the settings taken before a restart gave the
    /// client a cache of its own: taken, with the client's directories
    /// kept (Arti refuses a change of directory).
    #[test]
    fn bridges_from_settings_older_than_the_client_are_taken() {
        let (s, dir) = offline("stale");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            let before = tor.settings();
            tor.replace_unbootstrapped().unwrap();
            let cache = tor.settings().cache_dir;
            assert_ne!(cache, before.cache_dir);
            let other = "127.0.0.1:2 89ABCDEF0123456789ABCDEF0123456789ABCDEF".to_string();
            tor.reconfigure(&before.with_bridges(vec![other.clone()], vec![])).unwrap();
            assert_eq!(tor.settings().bridges, vec![other]);
            assert_eq!(tor.settings().cache_dir, cache);
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
