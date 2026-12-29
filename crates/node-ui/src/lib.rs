//! The built-in UI and the local API server (`docs/node/ARCHITECTURE.md`,
//! "Local API" and "UI"): lane ui.
//!
//! - Serves `node_api::status`'s routes from a [`node_api::StatusApi`], and
//!   the UI's assets compiled into the binary (nothing loaded remotely).
//! - Loopback by default; a LAN bind only with `ui.lan` and the one-time
//!   login link printed at start. Off loopback it serves only peers on a
//!   private or local network and this computer itself, and closes any
//!   other connection unanswered ([`lan`]).
//! - Refuses a `Host` header that is not the bind address or `localhost`
//!   (DNS rebinding); every POST needs the session's CSRF token and the
//!   page's own `Origin` (or the CLI's bearer token); a strict Content
//!   Security Policy (`default-src 'self'`, no inline script or style).
//! - The grant page: the node drafts the EIP-712 typed data, the browser's
//!   wallet signs it (`eth_signTypedData_v4` through EIP-1193, wallets
//!   found by EIP-6963), the page posts the signature back.
//!
//! | Route | Answer |
//! | --- | --- |
//! | `GET /`, `/setup/...`, `/certificate[/{day}]`, `/card/{day}`, `/network`, `/keys[/...]`, `/grant`, `/history`, `/alerts`, `/settings[/access]`, `/update`, `/leave[/uninstall]`, `/help` | The page (the script picks the screen; UI-SPEC §3) |
//! | `GET /assets/...` | Its compiled-in files, with `ETag` |
//! | `GET /login?token=...` | A one-time link: sets the session cookie, back to `/` |
//! | `GET /api/v1/session` | What this browser may do: `{authenticated, csrf, admin, reads, lan, here, mode, bind}`; `here`: it was opened on this computer |
//! | `POST /api/v1/session/logout` | Ends the session |
//! | `POST /api/v1/session/login-url` | The bearer, or a session with its CSRF token and `Origin`: a fresh one-time link, `{url}`; `{"next": path}` opens that page, `"local": true` makes it work only from this computer, for 5 minutes (B131); `"device": "other"`, a link for another device on the home network at `lan_at`'s address, for 5 minutes (`"day": true`, the bearer's only: 24 hours), 409 with Access off |
//! | `GET /api/v1/status`, `/cycles`, `/cycles/{day}`, `/certificates/{day}`, `/keys`, `/network`, `/alerts`, `/setup`, `/account/{address}`, `/diagnose/tor`, `/releases` | `node_api::status`'s bodies |
//! | `POST /api/v1/control` | A `ControlCommand`; ADMIN |
//! | `GET /api/v1/peers`, `POST /api/v1/peers` | The bootstrap list (Settings › Peers, [`peers`]): read as WATCH, changed as ADMIN |
//! | `GET /api/v1/progress` | `run/progress.json`, the validator service's start, as written; `null` when there is none |
//! | `GET /api/v1/identity?challenge=...` | `{proof}`: this run's answer that only it can give ([`identity`], B130); open to any caller |
//!
//! Reads are WATCH: open on a loopback bind, a session on a LAN bind. A
//! vote's signing and sending times appear only to a logged-in operator.
//!
//! The port is this install's own, drawn at random once ([`port`], B130),
//! unless the holder gave `ui.bind`; [`start_at`] tries it and, when it is
//! taken, others. `run/api.json` names the address it got.

// One unsafe call, Windows' SO_EXCLUSIVEADDRUSE (alone.rs, B130).
#![deny(unsafe_code)]

mod alone;
pub mod assets;
pub mod auth;
mod chain_routes;
pub mod fake;
pub mod hold;
pub mod http;
pub mod identity;
pub mod lan;
pub mod memory;
pub mod nav;
pub mod peers;
pub mod port;
pub mod routes;
mod server;

/// Connections served at once; one more is answered 503 at once.
pub use server::MAX_ACTIVE;

use node_api::config::UiListen;
use node_api::paths::ApiFile;
use node_api::{DataDir, PortError, StatusApi};
use routes::{Ctx, Mode};
use server::Server;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

/// What the server is started with.
#[derive(Clone, Debug)]
pub struct UiParams {
    /// `ui.bind`.
    pub bind: SocketAddr,
    /// `ui.lan`.
    pub lan: bool,
    /// Where `run/api.json` is written (0600): the URL and the CLI's admin
    /// token.
    pub data: DataDir,
}

/// A running server. Dropping it stops the server (as [`UiHandle::stop`]
/// does) and removes `run/api.json`.
#[derive(Debug)]
pub struct UiHandle {
    /// The address bound (the port may have been 0).
    pub local_addr: SocketAddr,
    /// The one-time login URL to open (loopback) or print (LAN).
    pub login_url: String,
    ctx: Arc<Ctx>,
    server: Server,
    api_file: Option<PathBuf>,
    /// The port's other hold on Windows (alone.rs), for as long as the
    /// server runs.
    _held: alone::Held,
}

impl UiHandle {
    /// Stops the server.
    pub fn stop(self) {}

    /// A fresh one-time login URL (each works once, for 24 hours).
    pub fn new_login_url(&self) -> String {
        login_url(&self.local_addr, &self.ctx.auth.mint_login(Instant::now()))
    }

    /// A fresh one-time login URL for another device on the home network
    /// (0.30: `validator run`'s second line), at [`network_address`]; it
    /// works once, for 24 hours, as the first. None with Access off or no
    /// home-network address, and then no token is made.
    pub fn new_network_login_url(&self) -> Option<String> {
        let at = network_address(self.ctx.lan, &self.ctx.bind)?;
        Some(link_at(at, &self.ctx.auth.mint_login(Instant::now())))
    }

    /// The CLI's bearer token, as written to `run/api.json`.
    pub fn admin_token(&self) -> &str {
        self.ctx.auth.admin_token()
    }

    /// Hands the server the bootstrap list's keeper (Settings › Peers,
    /// `/api/v1/peers`). Once: false when one was set already.
    pub fn set_peers(&self, desk: Arc<dyn peers::PeersDesk>) -> bool {
        self.ctx.peers.set(desk).is_ok()
    }

    /// Hands the server the 6529 chain's API (`node_api::chain`): the
    /// chain engine, or the fake node's chain for demos. Once: false when
    /// one was set already. Until then every chain route answers 404,
    /// which the page reads as no chain on this computer.
    pub fn set_chain(&self, chain: Arc<dyn node_api::chain::ChainApi>) -> bool {
        self.ctx.chain.set(chain).is_ok()
    }
}

impl Drop for UiHandle {
    fn drop(&mut self) {
        // Said before it happens: from here the desktop app's checks find
        // no page, and once run/api.json goes, no validator running.
        tracing::info!(address = %self.local_addr, "the page and its API stop taking connections");
        self.server.stop();
        if let Some(p) = &self.api_file {
            let ours = std::fs::read(p)
                .ok()
                .and_then(|b| serde_json::from_slice::<ApiFile>(&b).ok())
                .is_some_and(|f| auth::same(&f.token, self.ctx.auth.admin_token()));
            if ours {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

/// Starts the server on its own threads, and writes `run/api.json`.
///
/// # Errors
///
/// A bind off loopback without `lan`; the address in use; the data
/// directory not writable.
pub fn start(params: UiParams, api: Arc<dyn StatusApi>) -> Result<UiHandle, PortError> {
    if !params.bind.ip().is_loopback() && !params.lan {
        return Err(PortError::Invalid(format!("ui: {} is off loopback; that needs ui.lan = true", params.bind)));
    }
    start_as(params, api, false)
}

/// [`start`] over made-up data (the fake node's demos and screenshots):
/// the page tags every day after release night "Example day".
///
/// # Errors
///
/// As [`start`].
pub fn start_demo(params: UiParams, api: Arc<dyn StatusApi>) -> Result<UiHandle, PortError> {
    // The demo's peer list follows the fake's status (Tor blocked: none).
    let h = start_as(params, api.clone(), true)?;
    h.set_peers(Arc::new(peers::FakePeers::following(api)));
    Ok(h)
}

/// [`start`] with the 6529 chain's API: the chain routes answer from
/// `chain` ([`UiHandle::set_chain`]).
///
/// # Errors
///
/// As [`start`].
pub fn start_with_chain(
    params: UiParams,
    api: Arc<dyn StatusApi>,
    chain: Arc<dyn node_api::chain::ChainApi>,
) -> Result<UiHandle, PortError> {
    let h = start(params, api)?;
    h.set_chain(chain);
    Ok(h)
}

/// [`start_demo`] with a chain: the fake node's chain stories.
///
/// # Errors
///
/// As [`start`].
pub fn start_demo_with_chain(
    params: UiParams,
    api: Arc<dyn StatusApi>,
    chain: Arc<dyn node_api::chain::ChainApi>,
) -> Result<UiHandle, PortError> {
    let h = start_demo(params, api)?;
    h.set_chain(chain);
    Ok(h)
}

fn start_as(params: UiParams, api: Arc<dyn StatusApi>, demo: bool) -> Result<UiHandle, PortError> {
    if !params.bind.ip().is_loopback() && !params.lan {
        return Err(PortError::Invalid(format!("ui: {} is off loopback; that needs ui.lan = true", params.bind)));
    }
    let addr = params.bind;
    let listener =
        alone::listen(addr, false).map_err(|e| PortError::Io(format!("ui: cannot listen on {addr}: {e}")))?;
    start_on(listener, &params.data, api, demo)
}

fn start_on(
    (listener, held): (TcpListener, alone::Held),
    data: &DataDir,
    api: Arc<dyn StatusApi>,
    demo: bool,
) -> Result<UiHandle, PortError> {
    let memory = memory::UiMemory::open(Some(data.root().join("ui").join("state.json")));
    let ctx = context(listener.local_addr()?, api, Mode::Node, demo, memory, Some(data));
    let api_file = write_api_file(data, &ctx.bind, ctx.auth.admin_token())?;
    finish((listener, held), ctx, Some(api_file))
}

/// Why the page could not listen on an address (B130).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Another program on this computer is using it.
    InUse,
    /// This computer does not let the validator use it: Windows keeps
    /// blocks of ports for itself, and a rule can forbid one.
    NotAllowed,
    /// Anything else, in the system's words.
    Other(String),
}

impl Refused {
    fn of(e: &std::io::Error) -> Refused {
        match e.kind() {
            std::io::ErrorKind::AddrInUse => Refused::InUse,
            std::io::ErrorKind::PermissionDenied => Refused::NotAllowed,
            _ => Refused::Other(e.to_string()),
        }
    }
}

/// The page is up ([`start_at`]).
#[derive(Debug)]
pub struct Started {
    /// The server.
    pub handle: UiHandle,
    /// The ports tried before the one it listens on, each with why it was
    /// refused.
    pub passed: Vec<(u16, Refused)>,
    /// A port drawn at this start (the first, or one after the kept one
    /// was refused): kept in `ui/port.json`, or why it could not be.
    pub drawn: Option<Result<u16, String>>,
}

/// Why the page did not start ([`start_at`]).
#[derive(Debug)]
pub enum NotStarted {
    /// Every address tried was refused, each with why: the holder's own
    /// (`own`, tried alone), or this install's ports.
    Refused {
        /// The address was `ui.bind`'s.
        own: bool,
        /// Each address tried, in order, and why it was refused.
        tried: Vec<(SocketAddr, Refused)>,
    },
    /// Anything else: an address off loopback without `ui.lan`, a data
    /// folder that is not writable.
    Port(PortError),
}

impl std::fmt::Display for NotStarted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotStarted::Refused { tried, .. } => {
                let each: Vec<String> = tried.iter().map(|(a, r)| format!("{a}: {r:?}")).collect();
                write!(f, "ui: no address to listen on ({})", each.join(", "))
            }
            NotStarted::Port(e) => write!(f, "{e}"),
        }
    }
}

/// Starts the page where `listen` says, and writes `run/api.json` with the
/// address it got (B130): the holder's own `ui.bind`, that one alone; or
/// this install's own port: the one kept in `ui/port.json`, else (none
/// kept yet, or another program holds it, or the system keeps it) a port
/// drawn at random ([`port`]), up to [`port::TRIES`] in all. A port drawn
/// is kept for the next start.
///
/// # Errors
///
/// Every address refused, with why; an address off loopback without
/// `lan`; the data directory not writable.
pub fn start_at(listen: UiListen, lan: bool, data: DataDir, api: Arc<dyn StatusApi>) -> Result<Started, NotStarted> {
    let (own, addrs) = match listen {
        UiListen::Own(a) => (true, vec![a]),
        UiListen::Install(ip) => {
            (false, port::plan(port::kept(&data), port::draw).into_iter().map(|p| SocketAddr::new(ip, p)).collect())
        }
    };
    let mut tried: Vec<(SocketAddr, Refused)> = Vec::new();
    for addr in addrs {
        if !addr.ip().is_loopback() && !lan {
            return Err(NotStarted::Port(PortError::Invalid(format!(
                "ui: {addr} is off loopback; that needs ui.lan = true"
            ))));
        }
        let listener = match alone::listen(addr, !own) {
            Ok(l) => l,
            Err(e) => {
                tried.push((addr, Refused::of(&e)));
                continue;
            }
        };
        let handle = start_on(listener, &data, api, false).map_err(NotStarted::Port)?;
        let got = handle.local_addr.port();
        let drawn = (!own && port::kept(&data) != Some(got))
            .then(|| port::keep(&data, got).map(|()| got).map_err(|e| e.to_string()));
        let passed = tried.into_iter().map(|(a, r)| (a.port(), r)).collect();
        return Ok(Started { handle, passed, drawn });
    }
    Err(NotStarted::Refused { own, tried })
}

/// Writes a login link where only this machine's owner reads it,
/// `run/login-url` (0600), for a `validator run` whose output is not a
/// terminal: under a service manager stdout goes to the journal, which
/// other users and log shippers read (security review, Low). Returns the
/// file's path to print instead of the link.
///
/// # Errors
///
/// The data directory is not writable.
pub fn write_login_file(data: &DataDir, url: &str) -> Result<PathBuf, PortError> {
    let path = data.api_file().with_file_name("login-url");
    write_private(&path, format!("{url}\n").as_bytes())?;
    Ok(path)
}

/// Writes `bytes` to `path` through a temporary file, 0600 on Unix (the
/// data directory is the validator's own on Windows).
pub(crate) fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<(), PortError> {
    let dir = path.parent().map(PathBuf::from).unwrap_or_default();
    std::fs::create_dir_all(&dir)?;
    let mut nonce = [0; 16];
    getrandom::getrandom(&mut nonce).map_err(|e| PortError::Io(e.to_string()))?;
    let tmp = dir.join(format!(".ui-{:032x}.tmp", u128::from_le_bytes(nonce)));
    write_private_via(path, &tmp, bytes).map_err(PortError::from)
}

fn write_private_via(path: &std::path::Path, tmp: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // Only a successful exclusive open gives us a file to clean up.
    let mut file = opts.open(tmp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| std::fs::rename(tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

/// Serves only the grant page, for `validator grant sign-page` without a
/// running node: drafts come from `api`.
///
/// # Errors
///
/// The address in use.
pub fn start_sign_page(bind: SocketAddr, api: Arc<dyn StatusApi>) -> Result<UiHandle, PortError> {
    // No data directory here.
    let listener =
        alone::listen(bind, false).map_err(|e| PortError::Io(format!("ui: cannot listen on {bind}: {e}")))?;
    let ctx = context(listener.0.local_addr()?, api, Mode::SignPage, false, memory::UiMemory::open(None), None);
    finish(listener, ctx, None)
}

fn context(
    local: SocketAddr,
    api: Arc<dyn StatusApi>,
    mode: Mode,
    demo: bool,
    memory: memory::UiMemory,
    data: Option<&DataDir>,
) -> Arc<Ctx> {
    // The data folder, for the certificate page's commands on a test
    // network (SessionInfo::data_dir); never a demo's temporary one. Its
    // run/progress.json, a demo's too (the fake writes one).
    let data_dir = data.filter(|_| !demo).map(|d| d.root().display().to_string());
    let progress_file = data.map(|d| d.root().join("run").join("progress.json"));
    let firewall_file = data.map(|d| d.root().join(lan::FIREWALL_FILE));
    Arc::new(Ctx {
        api,
        auth: auth::Auth::new(),
        bind: local,
        lan: !local.ip().is_loopback(),
        mode,
        demo,
        peers: std::sync::OnceLock::new(),
        chain: std::sync::OnceLock::new(),
        // The txIds held cancelled or sent, kept across a restart in the
        // data folder (a demo's temporary one too).
        holds: Arc::new(
            data.map_or_else(hold::Holds::new, |d| {
                hold::Holds::with_file(d.root().join(hold::PAST_FILE), hold::now_ms())
            }),
        ),
        memory,
        data_dir,
        progress_file,
        firewall_file,
    })
}

fn finish(
    (listener, held): (TcpListener, alone::Held),
    ctx: Arc<Ctx>,
    api_file: Option<PathBuf>,
) -> Result<UiHandle, PortError> {
    let local = ctx.bind;
    let login = login_url(&local, &ctx.auth.mint_login(Instant::now()));
    let server = Server::spawn(listener, ctx.clone()).map_err(|e| PortError::Io(format!("ui: {e}")))?;
    Ok(UiHandle { local_addr: local, login_url: login, ctx, server, api_file, _held: held })
}

/// The one-time login link for a server bound to `bind`, for this computer:
/// an unspecified bind is reached on loopback ([`server::reach`]).
pub fn login_url(bind: &SocketAddr, token: &str) -> String {
    link_at(server::reach(bind), token)
}

/// Where another device on the home network opens the page (0.30): the
/// address Settings › Access shows (`lan_at`, [`lan::address`]), never
/// loopback, which on a phone is the phone itself, nor an IPv6 link-local
/// address, which a link can't carry without its zone. None while the page
/// doesn't answer on the home network (`lan`, Access off), or no such
/// address is found.
pub fn network_address(lan: bool, bind: &SocketAddr) -> Option<SocketAddr> {
    let link_local_v6 = |a: &SocketAddr| match a.ip() {
        std::net::IpAddr::V6(v) => v.segments()[0] & 0xffc0 == 0xfe80,
        std::net::IpAddr::V4(_) => false,
    };
    lan.then_some(*bind).and_then(lan::address).filter(|a| !link_local_v6(a))
}

/// The one-time login link for another device on the home network, at
/// [`network_address`].
pub fn network_login_url(lan: bool, bind: &SocketAddr, token: &str) -> Option<String> {
    network_address(lan, bind).map(|at| link_at(at, token))
}

/// A one-time login link at `at`.
pub fn link_at(at: SocketAddr, token: &str) -> String {
    format!("http://{at}/login?token={token}")
}

fn write_api_file(data: &DataDir, bind: &SocketAddr, token: &str) -> Result<PathBuf, PortError> {
    let path = data.api_file();
    let body =
        ApiFile { url: format!("http://{}", server::reach(bind)), token: token.to_string(), pid: std::process::id() };
    let bytes = serde_json::to_vec_pretty(&body).map_err(|e| PortError::Io(e.to_string()))?;
    write_private(&path, &bytes)?;
    Ok(path)
}

/// Whether a request's `Host` header is acceptable for a server bound to
/// `bind` (DNS-rebinding defence): the bind address itself, `localhost` or
/// `127.0.0.1` / `[::1]` with the bound port; on a LAN bind, also the
/// bind's IP with the port. A bind on every interface (`0.0.0.0`) takes any
/// IP address with its port, never a name: rebinding needs a name.
pub fn host_allowed(host_header: &str, bind: &SocketAddr) -> bool {
    let host = host_header.trim();
    let port = bind.port();
    let allowed = [
        format!("localhost:{port}"),
        format!("127.0.0.1:{port}"),
        format!("[::1]:{port}"),
        match bind {
            SocketAddr::V4(a) => format!("{}:{port}", a.ip()),
            SocketAddr::V6(a) => format!("[{}]:{port}", a.ip()),
        },
    ];
    if allowed.iter().any(|a| a.eq_ignore_ascii_case(host)) {
        return true;
    }
    if bind.ip().is_unspecified() {
        if let Some(ip) = host.strip_suffix(&format!(":{port}")) {
            return match ip.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
                Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
                None => ip.parse::<std::net::Ipv4Addr>().is_ok(),
            };
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_bound_names_pass_the_host_check() {
        let b: SocketAddr = "127.0.0.1:27183".parse().unwrap();
        for ok in ["127.0.0.1:27183", "localhost:27183", "LOCALHOST:27183", "[::1]:27183"] {
            assert!(host_allowed(ok, &b), "{ok}");
        }
        for bad in ["evil.example:27183", "127.0.0.1:80", "localhost", "127.0.0.1.nip.io:27183", "", "192.0.2.5:27183"]
        {
            assert!(!host_allowed(bad, &b), "{bad}");
        }
        let lan: SocketAddr = "192.0.2.5:27183".parse().unwrap();
        assert!(host_allowed("192.0.2.5:27183", &lan));
        assert!(!host_allowed("198.51.100.7:27183", &lan));
        let any: SocketAddr = "0.0.0.0:27183".parse().unwrap();
        assert!(host_allowed("192.0.2.5:27183", &any));
        assert!(host_allowed("[2001:db8::5]:27183", &any));
        assert!(!host_allowed("closet-pi.example:27183", &any), "a name can be rebound");
        assert!(!host_allowed("192.0.2.5:80", &any));
        assert!(!host_allowed("2001:db8::5:27183", &any), "IPv6 needs brackets");
    }

    #[test]
    fn the_login_file_is_the_users_alone() {
        let dir = std::env::temp_dir().join(format!("node-ui-login-{}", std::process::id()));
        let data = DataDir::new(&dir);
        let f = write_login_file(&data, "http://127.0.0.1:27183/login?token=ab").unwrap();
        assert_eq!(std::fs::read_to_string(&f).unwrap().trim(), "http://127.0.0.1:27183/login?token=ab");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn temp(name: &str) -> DataDir {
        let dir = std::env::temp_dir().join(format!("node-ui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        DataDir::new(dir)
    }

    #[test]
    fn private_write_leaves_an_existing_temporary_file_alone() {
        let data = temp("private-collision");
        let path = data.root().join("sample");
        let tmp = data.root().join("other.tmp");
        write_private(&path, b"original").unwrap();
        std::fs::write(&tmp, b"other").unwrap();
        let err = write_private_via(&path, &tmp, b"replacement").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&tmp).unwrap(), b"other");
        assert_eq!(std::fs::read(&path).unwrap(), b"original");
        std::fs::remove_dir_all(data.root()).unwrap();
    }

    #[test]
    fn private_write_cleans_up_after_a_failed_rename() {
        let data = temp("private-rename");
        let path = data.root().join("directory");
        std::fs::create_dir_all(&path).unwrap();
        assert!(write_private(&path, b"sample").is_err());
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(data.root()).unwrap().count(), 1);
        std::fs::remove_dir_all(data.root()).unwrap();
    }

    #[test]
    fn private_write_replaces_only_the_destination() {
        let data = temp("private-replace");
        let path = data.root().join("sample");
        write_private(&path, b"first").unwrap();
        write_private(&path, b"next").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"next");
        assert_eq!(std::fs::read_dir(data.root()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        std::fs::remove_dir_all(data.root()).unwrap();
    }

    fn fake() -> Arc<dyn StatusApi> {
        Arc::new(fake::FakeNode::new(fake::Scenario::Window))
    }

    fn loopback() -> UiListen {
        UiListen::Install(std::net::Ipv4Addr::LOCALHOST.into())
    }

    /// B130: a new install draws its own port and keeps it; the next start
    /// takes the same one; when another program holds it, the page draws
    /// another, keeps that, and `run/api.json` names where it is.
    #[test]
    fn the_install_keeps_its_own_port_and_moves_when_it_is_taken() {
        let data = temp("own-port");
        let first = start_at(loopback(), false, data.clone(), fake()).unwrap();
        let port = first.handle.local_addr.port();
        assert!(port::allowed(port), "{port}");
        assert_eq!(first.drawn, Some(Ok(port)), "drawn and kept");
        assert!(first.passed.is_empty());
        assert_eq!(port::kept(&data), Some(port));
        drop(first);
        let again = start_at(loopback(), false, data.clone(), fake()).unwrap();
        assert_eq!(again.handle.local_addr.port(), port, "the same port after a restart");
        assert_eq!(again.drawn, None);
        drop(again);
        // Another program takes it while the validator is stopped.
        let other = TcpListener::bind(("127.0.0.1", port)).unwrap();
        let moved = start_at(loopback(), false, data.clone(), fake()).unwrap();
        let now = moved.handle.local_addr.port();
        assert_ne!(now, port);
        assert!(port::allowed(now), "{now}");
        assert_eq!(moved.passed.first(), Some(&(port, Refused::InUse)), "{:?}", moved.passed);
        assert_eq!(moved.drawn, Some(Ok(now)));
        assert_eq!(port::kept(&data), Some(now), "the new one is kept");
        let file: ApiFile = serde_json::from_slice(&std::fs::read(data.api_file()).unwrap()).unwrap();
        assert_eq!(file.url, format!("http://127.0.0.1:{now}"));
        drop(moved);
        drop(other);
        let _ = std::fs::remove_dir_all(data.root());
    }

    /// B130: the holder's own address is used as it is; taken, the page
    /// does not move, and says which address it was.
    #[test]
    fn the_holders_own_address_never_moves() {
        let data = temp("holder-port");
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let held = other.local_addr().unwrap();
        match start_at(UiListen::Own(held), false, data.clone(), fake()) {
            Err(NotStarted::Refused { own: true, tried }) => assert_eq!(tried, [(held, Refused::InUse)]),
            got => panic!("{got:?}"),
        }
        assert!(!data.api_file().exists() && port::kept(&data).is_none());
        drop(other);
        let ok = start_at(UiListen::Own(held), false, data.clone(), fake()).unwrap();
        assert_eq!(ok.handle.local_addr, held);
        assert_eq!(ok.drawn, None, "nothing kept for the holder's own address");
        drop(ok);
        let lan = start_at(UiListen::Own("0.0.0.0:0".parse().unwrap()), false, data.clone(), fake());
        assert!(matches!(lan, Err(NotStarted::Port(PortError::Invalid(_)))), "{lan:?}");
        let _ = std::fs::remove_dir_all(data.root());
    }

    /// B130: the identity answer is the run's own, to any caller, with no
    /// token.
    #[test]
    fn the_page_proves_it_is_this_run() {
        use std::io::{Read, Write};
        let data = temp("identity");
        let h =
            start(UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data: data.clone() }, fake()).unwrap();
        let get = |path: &str| {
            let mut s = std::net::TcpStream::connect(h.local_addr).unwrap();
            write!(s, "GET {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", h.local_addr).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        let c = identity::new_challenge();
        let answer = get(&format!("{}?challenge={c}", identity::PATH));
        let (head, body) = answer.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(identity::check(200, body.as_bytes(), h.admin_token(), &c).is_ok(), "{body}");
        assert!(identity::check(200, body.as_bytes(), "another run's token", &c).is_err());
        assert!(get(&format!("{}?challenge=xyz", identity::PATH)).starts_with("HTTP/1.1 400"));
        drop(h);
        let _ = std::fs::remove_dir_all(data.root());
    }

    /// This computer's link: an unspecified bind is reached on loopback.
    #[test]
    fn a_loopback_url_for_an_unspecified_bind() {
        let any: SocketAddr = "0.0.0.0:27183".parse().unwrap();
        assert_eq!(login_url(&any, "ab"), "http://127.0.0.1:27183/login?token=ab");
        let v6: SocketAddr = "[::1]:7000".parse().unwrap();
        assert_eq!(login_url(&v6, "ab"), "http://[::1]:7000/login?token=ab");
    }

    /// 0.30: another device's link is at the home-network address Settings ›
    /// Access shows, only while the page answers there, and never on
    /// loopback, which on a phone is the phone.
    #[test]
    fn another_devices_link_is_at_the_home_network_address() {
        let home: SocketAddr = "192.168.1.20:27183".parse().unwrap();
        assert_eq!(
            network_login_url(true, &home, "ab").as_deref(),
            Some("http://192.168.1.20:27183/login?token=ab"),
            "a bind on the home network: that address"
        );
        assert_eq!(network_login_url(true, &home, "ab"), lan::address(home).map(|a| link_at(a, "ab")), "lan_at's");
        assert_eq!(network_login_url(false, &home, "ab"), None, "Access off: no link for another device");
        let lo: SocketAddr = "127.0.0.1:27183".parse().unwrap();
        assert_eq!(network_login_url(true, &lo, "ab"), None, "never loopback");
        let public: SocketAddr = "203.0.113.9:27183".parse().unwrap();
        assert_eq!(network_login_url(true, &public, "ab"), None, "only a private or local address");
        let link_local: SocketAddr = "[fe80::1c2b:3aff:fe4d:5e6f]:27183".parse().unwrap();
        assert!(lan::address(link_local).is_some(), "the page answers there");
        assert_eq!(network_login_url(true, &link_local, "ab"), None, "but a link can't carry its zone");
        let ula: SocketAddr = "[fd00::20]:27183".parse().unwrap();
        assert_eq!(network_login_url(true, &ula, "ab").as_deref(), Some("http://[fd00::20]:27183/login?token=ab"));
        for bind in [home, lo, "0.0.0.0:27183".parse().unwrap()] {
            if let Some(url) = network_login_url(true, &bind, "ab") {
                assert!(!url.starts_with("http://127.") && !url.starts_with("http://[::1]"), "{url}");
            }
        }
    }
}
