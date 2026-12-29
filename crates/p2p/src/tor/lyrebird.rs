//! lyrebird, Tor's bridge program (obfs4, WebTunnel, Snowflake), run by the
//! validator itself.
//!
//! Every release ships `lyrebird` beside the validator (packaging/README.md,
//! "Bridge programs"). The bridge ladder starts it once, through Tor's
//! managed-transport protocol (pt-spec: environment in, `CMETHOD` lines
//! out), and hands its SOCKS5 ports to Arti as unmanaged transports
//! ([`super::ProxiedTransport`]). Running it here, not through Arti, lets the
//! ladder try a bridge line itself first: a SOCKS5 CONNECT through lyrebird
//! succeeds only once the transport's own handshake with that bridge did
//! ([`Lyrebird::probe`]), in seconds, so Arti is given one line that answers
//! and the ladder knows which line worked.
//!
//! On Windows it starts with no window (`CREATE_NO_WINDOW`). It exits when
//! this handle is dropped: its stdin closes (`TOR_PT_EXIT_ON_STDIN_CLOSE`),
//! and it is killed.
//!
//! Its memory: on every platform it runs with the Go runtime's soft limit
//! [`GO_MEMORY_LIMIT`] (`GOMEMLIMIT`), unless the validator was started with
//! a `GOMEMLIMIT` of its own that Go accepts, which lyrebird then inherits;
//! an empty or malformed one is replaced, with a warning. The validator's
//! main sets the same in its own environment ([`go_memory_limit_to_set`]),
//! so lyrebird started by Arti for the holder's own bridge lines, and the
//! holder's own transport program, inherit a limit too; start's own setting
//! still covers a program that uses this crate without that main.
//!
//! On Linux, lyrebird from start is also the first process the kernel
//! kills under memory pressure (`oom_score_adj` 1000), before the
//! validator, which starts it again when a bridge is next needed. Under
//! the packaged systemd unit that holds because the unit sets
//! `OOMPolicy=continue`: without it, systemd stops the whole service when
//! the kernel kills any of its processes. lyrebird started by Arti does
//! not get that place yet.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::ProxiedTransport;

/// The file name of the program beside the validator.
pub const PROGRAM: &str = if cfg!(windows) { "lyrebird.exe" } else { "lyrebird" };

/// The transports of bridge lines the ladder tries.
pub const TRANSPORTS: [&str; 3] = ["obfs4", "webtunnel", "snowflake"];

/// What the ladder asks lyrebird to run: [`TRANSPORTS`], and meek_lite,
/// which carries the request to the Tor Project's bridge service (domain
/// fronting, as Tor Browser reaches it).
pub const STARTED: [&str; 4] = ["obfs4", "webtunnel", "snowflake", "meek_lite"];

/// How long lyrebird may take to say which ports it listens on: a few
/// seconds on an idle machine, much longer on a loaded one.
const START_WITHIN: Duration = Duration::from_secs(60);

/// The Go runtime's soft memory limit lyrebird runs with (`GOMEMLIMIT`),
/// unless the validator has a `GOMEMLIMIT` of its own that Go accepts. Go's
/// garbage collector frees garbage either way, by default once the heap has
/// grown to twice what is still in use (`GOGC=100`). The limit lowers that
/// point as the total nears it, and gives freed memory back to the system
/// sooner, so garbage that a hostile server (a Snowflake broker, a bridge)
/// makes lyrebird allocate does not take its total much past the limit. It
/// is soft: memory still in use may go past it.
pub const GO_MEMORY_LIMIT: &str = "256MiB";

/// lyrebird's `oom_score_adj` on Linux, the highest the kernel allows: under
/// memory pressure the kernel's OOM killer picks lyrebird before the
/// validator.
#[cfg(target_os = "linux")]
const OOM_SCORE_ADJ: &str = "1000";

/// `lyrebird[.exe]` in the folder of this program, links resolved: where
/// every package puts it. None when it is not there (a build from source,
/// or macOS 11, which the release's lyrebird does not run on).
pub fn beside_this_program() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let p = exe.parent()?.join(PROGRAM);
    p.is_file().then_some(p)
}

/// One bridge line, as Tor writes them: `[transport] address:port
/// [fingerprint] [key=value ...]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeLine {
    /// `obfs4`, `webtunnel`, `snowflake`; None for a plain bridge.
    pub transport: Option<String>,
    /// The address, as written (`192.0.2.1:443`, `[2001:db8::1]:443`).
    pub addr: SocketAddr,
    /// The relay's RSA fingerprint, 40 hex digits, when given.
    pub fingerprint: Option<String>,
    /// The transport's arguments, in order.
    pub args: Vec<(String, String)>,
    /// The line itself.
    pub line: String,
}

impl BridgeLine {
    /// Parses a line.
    ///
    /// # Errors
    ///
    /// Not a bridge line: no address, a bad fingerprint, an argument without
    /// `=`.
    pub fn parse(line: &str) -> Result<Self, String> {
        let mut words = line.split_whitespace().peekable();
        let first = words.next().ok_or("an empty bridge line")?;
        let (transport, addr_word) = if first.parse::<SocketAddr>().is_ok() {
            (None, first)
        } else {
            if !first.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(format!("bridge line: {first:?} is neither a transport name nor an address"));
            }
            (Some(first.to_string()), words.next().ok_or("bridge line: no address")?)
        };
        let addr: SocketAddr =
            addr_word.parse().map_err(|_| format!("bridge line: {addr_word:?} is not an address"))?;
        let fingerprint = match words.peek() {
            Some(w) if !w.contains('=') => {
                let w = words.next().unwrap_or_default();
                if w.len() != 40 || !w.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("bridge line: the fingerprint is not 40 hex digits".into());
                }
                Some(w.to_ascii_uppercase())
            }
            _ => None,
        };
        let mut args = Vec::new();
        for w in words {
            let (k, v) = w.split_once('=').ok_or_else(|| format!("bridge line: {w:?} is not key=value"))?;
            args.push((k.to_string(), v.to_string()));
        }
        Ok(Self { transport, addr, fingerprint, args, line: line.trim().to_string() })
    }

    /// The arguments as pt-spec puts them in SOCKS5's user name and
    /// password.
    fn socks_args(&self) -> Vec<u8> {
        socks_args(&self.args)
    }
}

/// Arguments as pt-spec puts them in SOCKS5's user name and password:
/// `k=v;k=v`, with `\`, `;` and `=` escaped.
fn socks_args(args: &[(String, String)]) -> Vec<u8> {
    let esc = |s: &str| {
        let mut o = String::with_capacity(s.len());
        for c in s.chars() {
            if matches!(c, '\\' | ';' | '=') {
                o.push('\\');
            }
            o.push(c);
        }
        o
    };
    args.iter().map(|(k, v)| format!("{}={}", esc(k), esc(v))).collect::<Vec<_>>().join(";").into_bytes()
}

/// A SOCKS5 user name and password (RFC 1929).
type UserPass = (Vec<u8>, Vec<u8>);

/// The SOCKS5 user name and password that carry `args` (up to 510 bytes;
/// none at all when there are no arguments).
fn socks_auth(args: &[u8]) -> Result<Option<UserPass>, String> {
    if args.is_empty() {
        return Ok(None);
    }
    if args.len() > 510 {
        return Err("the transport's arguments are too long".into());
    }
    Ok(Some(if args.len() <= 255 { (args.to_vec(), vec![0]) } else { (args[..255].to_vec(), args[255..].to_vec()) }))
}

/// Why a bridge line did not answer, in the words of what happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProbeFail {
    /// No answer in time.
    Timeout,
    /// The connection was refused, or reset during the transport's
    /// handshake.
    Refused,
    /// Anything else, in lyrebird's terms ("network unreachable",
    /// "failed").
    Other(String),
}

impl ProbeFail {
    /// The status's reason: `TIMEOUT`, `REFUSED`, `OTHER`.
    pub fn reason(&self) -> &'static str {
        match self {
            ProbeFail::Timeout => "TIMEOUT",
            ProbeFail::Refused => "REFUSED",
            ProbeFail::Other(_) => "OTHER",
        }
    }

    /// What happened, in a few words.
    pub fn words(&self) -> String {
        match self {
            ProbeFail::Timeout => "timed out".into(),
            ProbeFail::Refused => "refused, or reset during the handshake".into(),
            ProbeFail::Other(w) => w.clone(),
        }
    }
}

trait ChildProcess {
    fn terminate(&mut self) -> std::io::Result<()>;
    fn reap(&mut self) -> std::io::Result<()>;
}

impl ChildProcess for Child {
    fn terminate(&mut self) -> std::io::Result<()> {
        self.kill()
    }

    fn reap(&mut self) -> std::io::Result<()> {
        self.wait().map(|_| ())
    }
}

/// Own the child throughout startup, including pipe setup and reader creation.
/// On success the same guard lives until the running transport is dropped.
struct ManagedChild<C: ChildProcess>(C);

impl<C: ChildProcess> ManagedChild<C> {
    fn initialize<T>(child: C, setup: impl FnOnce(&mut C) -> Result<T, String>) -> Result<(Self, T), String> {
        let mut owned = Self(child);
        let ready = setup(&mut owned.0)?;
        Ok((owned, ready))
    }
}

impl<C: ChildProcess> Drop for ManagedChild<C> {
    fn drop(&mut self) {
        // Even if the child already exited, collect its status.
        let _ = self.0.terminate();
        let _ = self.0.reap();
    }
}

/// A running lyrebird.
pub struct Lyrebird {
    child: Mutex<ManagedChild<Child>>,
    methods: BTreeMap<String, SocketAddr>,
    path: PathBuf,
}

impl std::fmt::Debug for Lyrebird {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lyrebird").field("methods", &self.methods).finish_non_exhaustive()
    }
}

impl Lyrebird {
    /// Starts `path` for `transports`, its state in `state_dir`, through
    /// `proxy` when given (`TOR_PT_PROXY`: `socks5://...`, `http://...`).
    /// Returns once it has said where each transport listens.
    ///
    /// # Errors
    ///
    /// It would not start, said none of the transports, or took longer than
    /// a minute.
    pub fn start(path: &Path, state_dir: &Path, transports: &[&str], proxy: Option<&str>) -> Result<Self, String> {
        std::fs::create_dir_all(state_dir).map_err(|e| format!("{}: {e}", state_dir.display()))?;
        let own_limit = inherits_go_memory_limit(std::env::var_os("GOMEMLIMIT").as_deref());
        let mut cmd = command(path, state_dir, transports, proxy, own_limit);
        let child = cmd.spawn().map_err(|e| format!("{}: {e}", path.display()))?;
        let (child, methods) = ManagedChild::initialize(child, Self::start_transports)?;
        Ok(Self { child: Mutex::new(child), methods, path: path.to_path_buf() })
    }

    fn start_transports(child: &mut Child) -> Result<BTreeMap<String, SocketAddr>, String> {
        #[cfg(target_os = "linux")]
        oom_first(child.id());
        // Keep stdin open in Child until wait closes it.
        child.stdin.as_ref().ok_or("lyrebird: no stdin")?;
        let stdout = child.stdout.take().ok_or("lyrebird: no stdout")?;
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        // Its stdout is read to the end, or a full pipe would stop it.
        std::thread::Builder::new()
            .name("lyrebird-out".into())
            .spawn(move || {
                for line in BufReader::new(stdout).lines() {
                    let Ok(line) = line else { break };
                    if tx.send(line.clone()).is_err() {
                        tracing::trace!(target: "lyrebird", "{line}");
                    }
                }
            })
            .map_err(|e| format!("lyrebird: {e}"))?;
        let mut methods = BTreeMap::new();
        let mut errors = Vec::new();
        let deadline = Instant::now() + START_WITHIN;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = match rx.recv_timeout(left) {
                Ok(line) => line,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(format!("lyrebird stopped at start: {}", errors.join("; ")));
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    return Err(format!("lyrebird did not list its transports within {} s", START_WITHIN.as_secs()));
                }
            };
            let mut w = line.split_whitespace();
            match w.next() {
                Some("CMETHOD") => {
                    let (name, _socks, addr) = (w.next(), w.next(), w.next());
                    if let (Some(name), Some(addr)) = (name, addr.and_then(|a| a.parse::<SocketAddr>().ok())) {
                        methods.insert(name.to_string(), addr);
                    }
                }
                Some("CMETHOD-ERROR") => errors.push(line.clone()),
                Some("CMETHODS") => break,
                Some("ENV-ERROR" | "VERSION-ERROR" | "PROXY-ERROR") => return Err(format!("lyrebird: {line}")),
                _ => {}
            }
        }
        drop(rx);
        if methods.is_empty() {
            return Err(format!("lyrebird offered no transport: {}", errors.join("; ")));
        }
        Ok(methods)
    }

    /// The program it runs.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Where `transport` listens, if lyrebird offers it.
    pub fn addr(&self, transport: &str) -> Option<SocketAddr> {
        self.methods.get(transport).copied()
    }

    /// The transports it offers, for Arti ([`super::TorSettings::with_bridges`]).
    pub fn proxied(&self) -> Vec<ProxiedTransport> {
        self.methods
            .iter()
            .map(|(name, addr)| ProxiedTransport { protocols: vec![name.clone()], addr: *addr })
            .collect()
    }

    /// Whether it is still running.
    pub fn running(&self) -> bool {
        matches!(self.child.lock().unwrap_or_else(|e| e.into_inner()).0.try_wait(), Ok(None))
    }

    /// Tries `line` through lyrebird: a SOCKS5 CONNECT to the bridge, which
    /// lyrebird answers once its transport's handshake with the bridge is
    /// done. Returns how long that took; the connection is then closed. The
    /// bridge sees a transport handshake and nothing after it.
    ///
    /// # Errors
    ///
    /// [`ProbeFail`]: no answer within `within`, refused or reset, or
    /// anything else lyrebird reported.
    pub async fn probe(&self, line: &BridgeLine, within: Duration) -> Result<Duration, ProbeFail> {
        let transport = line.transport.as_deref().ok_or_else(|| ProbeFail::Other("a plain bridge".into()))?;
        let at = self.addr(transport).ok_or_else(|| ProbeFail::Other(format!("lyrebird has no {transport}")))?;
        let started = Instant::now();
        match tokio::time::timeout(within, socks_connect(at, line)).await {
            Err(_) => Err(ProbeFail::Timeout),
            Ok(Err(e)) => Err(e),
            Ok(Ok(())) => Ok(started.elapsed()),
        }
    }

    /// A connection through `transport` with `args`, to `host:port` (named,
    /// for the transport to reach as it does), for a request of the
    /// ladder's own: the bridge service through meek_lite. Blocking, each
    /// read and write within `within`.
    ///
    /// # Errors
    ///
    /// lyrebird does not run `transport`, or refused or failed the
    /// connection.
    pub fn connect_blocking(
        &self,
        transport: &str,
        args: &[(String, String)],
        host: &str,
        port: u16,
        within: Duration,
    ) -> std::io::Result<std::net::TcpStream> {
        use std::io::Error;
        let at = self.addr(transport).ok_or_else(|| Error::other(format!("lyrebird has no {transport}")))?;
        let mut s = std::net::TcpStream::connect_timeout(&at, within)?;
        s.set_read_timeout(Some(within))?;
        s.set_write_timeout(Some(within))?;
        Self::negotiate(&mut s, transport, args, host, port)?;
        Ok(s)
    }

    /// Like [`Self::connect_blocking`], with one deadline for the TCP
    /// connection, SOCKS negotiation and every operation on the stream.
    /// Each operation also keeps the shorter limit `within`.
    ///
    /// # Errors
    ///
    /// As for [`Self::connect_blocking`], or a timeout when the deadline passes.
    pub fn connect_blocking_until(
        &self,
        transport: &str,
        args: &[(String, String)],
        host: &str,
        port: u16,
        within: Duration,
        deadline: Instant,
    ) -> std::io::Result<impl Read + Write> {
        let at = self.addr(transport).ok_or_else(|| std::io::Error::other(format!("lyrebird has no {transport}")))?;
        let tcp = std::net::TcpStream::connect_timeout(&at, io_timeout(within, deadline, Instant::now())?)?;
        let mut s = DeadlineStream { tcp, within, deadline };
        Self::negotiate(&mut s, transport, args, host, port)?;
        Ok(s)
    }

    fn negotiate(
        s: &mut (impl Read + Write),
        transport: &str,
        args: &[(String, String)],
        host: &str,
        port: u16,
    ) -> std::io::Result<()> {
        use std::io::Error;
        let auth = socks_auth(&socks_args(args)).map_err(Error::other)?;
        s.write_all(&[5, 1, if auth.is_some() { 2 } else { 0 }])?;
        let mut two = [0u8; 2];
        s.read_exact(&mut two)?;
        if let Some((user, pass)) = &auth {
            if two != [5, 2] {
                return Err(Error::other("lyrebird refused the arguments"));
            }
            let mut m = vec![1, user.len() as u8];
            m.extend_from_slice(user);
            m.push(pass.len() as u8);
            m.extend_from_slice(pass);
            s.write_all(&m)?;
            s.read_exact(&mut two)?;
            if two[1] != 0 {
                return Err(Error::other("lyrebird refused the arguments"));
            }
        } else if two != [5, 0] {
            return Err(Error::other("lyrebird refused the connection"));
        }
        let name = host.as_bytes();
        let mut m = vec![5, 1, 0, 3, name.len() as u8];
        m.extend_from_slice(name);
        m.extend_from_slice(&port.to_be_bytes());
        s.write_all(&m)?;
        let mut head = [0u8; 4];
        s.read_exact(&mut head)?;
        if head[1] != 0 {
            return Err(Error::other(format!("{transport} failed (SOCKS reply {})", head[1])));
        }
        let rest = match head[3] {
            1 => 4 + 2,
            4 => 16 + 2,
            3 => {
                let mut n = [0u8; 1];
                s.read_exact(&mut n)?;
                usize::from(n[0]) + 2
            }
            _ => return Err(Error::other("lyrebird's reply has no address")),
        };
        let mut skip = vec![0u8; rest];
        s.read_exact(&mut skip)
    }
}

// Check at the socket so that partial reads, write_all and TLS handshakes
// all spend the same time budget. A zero socket timeout is not portable.
struct DeadlineStream {
    tcp: std::net::TcpStream,
    within: Duration,
    deadline: Instant,
}

fn io_timeout(within: Duration, deadline: Instant, now: Instant) -> std::io::Result<Duration> {
    let left = within.min(deadline.saturating_duration_since(now));
    if left.is_zero() {
        return Err(std::io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

impl Read for DeadlineStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.tcp.set_read_timeout(Some(io_timeout(self.within, self.deadline, Instant::now())?))?;
        self.tcp.read(buf)
    }
}

impl Write for DeadlineStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tcp.set_write_timeout(Some(io_timeout(self.within, self.deadline, Instant::now())?))?;
        self.tcp.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        io_timeout(self.within, self.deadline, Instant::now())?;
        self.tcp.flush()
    }
}

/// The `GOMEMLIMIT` the validator puts in its own environment at the top of
/// its main, so that every Go program it starts inherits a limit: lyrebird
/// from [`Lyrebird::start`] and from Arti (for the holder's own bridge
/// lines), and the holder's own transport program. `value` is the one it
/// was started with, None when it has none. Some([`GO_MEMORY_LIMIT`]) when
/// that is not a value Go accepts, by the same rule [`Lyrebird::start`]
/// uses; None, nothing to set, when it is.
pub fn go_memory_limit_to_set(value: Option<&std::ffi::OsStr>) -> Option<&'static str> {
    let accepted = value.and_then(std::ffi::OsStr::to_str).is_some_and(go_accepts_memory_limit);
    (!accepted).then_some(GO_MEMORY_LIMIT)
}

/// Whether lyrebird inherits the validator's `GOMEMLIMIT`, `value` (None
/// when the validator has none), instead of getting [`GO_MEMORY_LIMIT`]:
/// only when Go accepts it ([`go_accepts_memory_limit`]). An empty one
/// would leave lyrebird with no limit, and a malformed one stops it at
/// start, so either is replaced, with one warning per validator process.
fn inherits_go_memory_limit(value: Option<&std::ffi::OsStr>) -> bool {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    let Some(value) = value else { return false };
    let accepted = value.to_str().is_some_and(go_accepts_memory_limit);
    if !accepted && !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            target: "lyrebird",
            "GOMEMLIMIT={value:?} in the validator's environment is empty or malformed; lyrebird runs with \
             GOMEMLIMIT={GO_MEMORY_LIMIT} instead"
        );
    }
    accepted
}

/// Whether Go takes `s` as a `GOMEMLIMIT`, read as Go 1.26 reads it
/// (runtime.readGOMEMLIMIT and parseByteCount): "off", or a count of bytes
/// that Go's strconv.ParseInt reads in base 10 (an optional sign, then
/// digits), not negative, followed by nothing, B, KiB, MiB, GiB or TiB,
/// and at most 2^63 - 1 bytes in all. Go reads an empty value as no limit;
/// it is not taken here.
fn go_accepts_memory_limit(s: &str) -> bool {
    if s == "off" {
        return true;
    }
    let count = |digits: &str| digits.parse::<i64>().ok().filter(|n| *n >= 0);
    let b = s.as_bytes();
    let Some(&last) = b.last() else { return false };
    if last.is_ascii_digit() {
        return count(s).is_some();
    }
    if last != b'B' || b.len() < 2 {
        return false;
    }
    let before = b[b.len() - 2];
    if before.is_ascii_digit() {
        return count(&s[..s.len() - 1]).is_some();
    }
    if before != b'i' || b.len() < 4 {
        return false;
    }
    let power = match b[b.len() - 3] {
        b'K' => 1,
        b'M' => 2,
        b'G' => 3,
        b'T' => 4,
        _ => return false,
    };
    let unit = 1024_u64.pow(power);
    count(&s[..s.len() - 3]).is_some_and(|n| (n as u64).checked_mul(unit).is_some_and(|total| total <= i64::MAX as u64))
}

/// The command [`Lyrebird::start`] runs: `path` for `transports`, its state
/// in `state_dir`, through `proxy` when given. `own_go_memory_limit` says
/// whether lyrebird inherits the validator's `GOMEMLIMIT`
/// ([`inherits_go_memory_limit`]); otherwise it gets [`GO_MEMORY_LIMIT`].
fn command(
    path: &Path,
    state_dir: &Path,
    transports: &[&str],
    proxy: Option<&str>,
    own_go_memory_limit: bool,
) -> Command {
    let mut cmd = Command::new(path);
    cmd.env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_CLIENT_TRANSPORTS", transports.join(","))
        .env("TOR_PT_STATE_LOCATION", state_dir)
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if !own_go_memory_limit {
        cmd.env("GOMEMLIMIT", GO_MEMORY_LIMIT);
    }
    if let Some(p) = proxy {
        // The pluggable-transport spec names SOCKS 4 `socks4a`; to a
        // SOCKS 4 proxy, an address is asked for the same way.
        let p = p.strip_prefix("socks4://").map_or_else(|| p.to_string(), |rest| format!("socks4a://{rest}"));
        cmd.env("TOR_PT_PROXY", p);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    cmd
}

/// Puts the process `pid`, lyrebird, first in line for the Linux kernel's
/// OOM killer ([`OOM_SCORE_ADJ`]). A failure is logged once, at warn, and
/// otherwise ignored: lyrebird then keeps the kernel's default.
#[cfg(target_os = "linux")]
fn oom_first(pid: u32) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    let path = PathBuf::from(format!("/proc/{pid}/oom_score_adj"));
    let Err(e) = set_oom_score_adj(&path) else { return };
    if !WARNED.swap(true, Ordering::Relaxed) {
        tracing::warn!(target: "lyrebird", "{}: {e}; lyrebird keeps the kernel's default OOM order", path.display());
    }
}

/// Writes [`OOM_SCORE_ADJ`] to `path`, a process's `oom_score_adj`.
#[cfg(target_os = "linux")]
fn set_oom_score_adj(path: &Path) -> std::io::Result<()> {
    std::fs::write(path, OOM_SCORE_ADJ)
}

/// SOCKS5 to lyrebird at `at` (RFC 1928, user name and password RFC 1929
/// carrying the arguments), CONNECT to the bridge.
async fn socks_connect(at: SocketAddr, line: &BridgeLine) -> Result<(), ProbeFail> {
    let io = |e: std::io::Error| ProbeFail::Other(format!("lyrebird: {e}"));
    let mut s = TcpStream::connect(at).await.map_err(io)?;
    let args = line.socks_args();
    let auth = !args.is_empty();
    s.write_all(&[5, 1, if auth { 2 } else { 0 }]).await.map_err(io)?;
    let mut two = [0u8; 2];
    s.read_exact(&mut two).await.map_err(io)?;
    if two != [5, if auth { 2 } else { 0 }] {
        return Err(ProbeFail::Other("lyrebird refused the arguments".into()));
    }
    if auth {
        let (user, pass) = socks_auth(&args).map_err(ProbeFail::Other)?.unwrap_or_default();
        let mut m = vec![1, user.len() as u8];
        m.extend_from_slice(&user);
        m.push(pass.len() as u8);
        m.extend_from_slice(&pass);
        s.write_all(&m).await.map_err(io)?;
        s.read_exact(&mut two).await.map_err(io)?;
        if two[1] != 0 {
            return Err(ProbeFail::Other("lyrebird refused the arguments".into()));
        }
    }
    let mut m = vec![5, 1, 0];
    match line.addr.ip() {
        IpAddr::V4(ip) => {
            m.push(1);
            m.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            m.push(4);
            m.extend_from_slice(&ip.octets());
        }
    }
    m.extend_from_slice(&line.addr.port().to_be_bytes());
    s.write_all(&m).await.map_err(io)?;
    let mut head = [0u8; 4];
    match s.read_exact(&mut head).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(ProbeFail::Other("lyrebird closed the connection".into()))
        }
        Err(e) => return Err(io(e)),
    }
    match head[1] {
        0 => Ok(()),
        5 => Err(ProbeFail::Refused),
        6 => Err(ProbeFail::Timeout),
        3 => Err(ProbeFail::Other("network unreachable".into())),
        4 => Err(ProbeFail::Other("host unreachable".into())),
        _ => Err(ProbeFail::Other("failed".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestChild<'a> {
        events: &'a std::cell::RefCell<Vec<&'static str>>,
        exited: bool,
    }

    impl ChildProcess for TestChild<'_> {
        fn terminate(&mut self) -> std::io::Result<()> {
            self.events.borrow_mut().push("terminate");
            if self.exited {
                return Err(std::io::Error::other("already exited"));
            }
            Ok(())
        }

        fn reap(&mut self) -> std::io::Result<()> {
            self.events.borrow_mut().push("reap");
            Ok(())
        }
    }

    #[test]
    fn managed_child_reaps_on_startup_error_and_preserves_the_error() {
        for (message, exited) in [("missing pipe", false), ("output thread unavailable", false), ("stopped", true)] {
            let events = std::cell::RefCell::new(Vec::new());
            let child = TestChild { events: &events, exited };
            let result = ManagedChild::initialize(child, |_| Err::<(), _>(message.to_string()));
            assert_eq!(result.err().as_deref(), Some(message));
            assert_eq!(*events.borrow(), ["terminate", "reap"]);
        }
    }

    #[test]
    fn managed_child_stays_alive_after_startup_until_dropped() {
        let events = std::cell::RefCell::new(Vec::new());
        let child = TestChild { events: &events, exited: false };
        let (owned, ready) = ManagedChild::initialize(child, |_| Ok("ready")).unwrap();
        assert_eq!(ready, "ready");
        assert!(events.borrow().is_empty());
        drop(owned);
        assert_eq!(*events.borrow(), ["terminate", "reap"]);
    }

    #[test]
    fn repeated_io_keeps_the_request_deadline_and_each_operation_limit() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(60);
        let within = Duration::from_secs(15);
        let timeout = |secs| io_timeout(within, deadline, start + Duration::from_secs(secs));
        assert_eq!(timeout(0).unwrap(), within);
        assert_eq!(timeout(46).unwrap(), Duration::from_secs(14));
        assert_eq!(timeout(59).unwrap(), Duration::from_secs(1));
        for elapsed in [60, 61] {
            assert_eq!(timeout(elapsed).unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        }
    }

    #[test]
    fn bridge_lines_parse_as_tor_writes_them() {
        let l =
            BridgeLine::parse("obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=a+b/c== iat-mode=0")
                .unwrap();
        assert_eq!(l.transport.as_deref(), Some("obfs4"));
        assert_eq!(l.addr, "192.0.2.7:443".parse().unwrap());
        assert_eq!(l.fingerprint.as_deref(), Some("0123456789ABCDEF0123456789ABCDEF01234567"));
        assert_eq!(l.args, vec![("cert".into(), "a+b/c==".into()), ("iat-mode".into(), "0".into())]);
        // The '=' inside a value is escaped for SOCKS.
        assert_eq!(l.socks_args(), b"cert=a+b/c\\=\\=;iat-mode=0".to_vec());
        let w = BridgeLine::parse(
            "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/x ver=0.0.1",
        )
        .unwrap();
        assert_eq!(w.addr, "[2001:db8::1]:443".parse().unwrap());
        assert_eq!(w.args[0], ("url".into(), "https://example.com/x".into()));
        let plain = BridgeLine::parse("198.51.100.3:9001 0123456789ABCDEF0123456789ABCDEF01234567").unwrap();
        assert!(plain.transport.is_none() && plain.args.is_empty());
        assert!(BridgeLine::parse("").is_err());
        assert!(BridgeLine::parse("obfs4 nowhere cert=x").is_err());
        assert!(BridgeLine::parse("obfs4 192.0.2.7:443 ABC cert=x").is_err(), "a short fingerprint");
        assert!(BridgeLine::parse("obfs4 192.0.2.7:443 0123456789ABCDEF0123456789ABCDEF01234567 junk").is_err());
    }

    /// The command start runs gives lyrebird GOMEMLIMIT=256MiB, and leaves
    /// GOMEMLIMIT alone when the validator has its own, so lyrebird inherits
    /// that.
    #[test]
    fn lyrebird_gets_a_go_memory_limit_unless_the_validator_has_its_own() {
        use std::ffi::{OsStr, OsString};
        let gomemlimit = |own: bool| {
            let cmd = command(Path::new("lyrebird"), Path::new("state"), &STARTED, None, own);
            cmd.get_envs().find(|(k, _)| *k == "GOMEMLIMIT").map(|(_, v)| v.map(OsStr::to_os_string))
        };
        assert_eq!(gomemlimit(false), Some(Some(OsString::from("256MiB"))));
        assert_eq!(gomemlimit(true), None, "the validator's own GOMEMLIMIT is inherited, not replaced");
    }

    /// The validator's own GOMEMLIMIT is inherited only when Go takes it, as
    /// Go 1.26 reads it (runtime.readGOMEMLIMIT, parseByteCount). An empty
    /// value, one Go would refuse at start, and none at all give lyrebird
    /// 256MiB.
    #[test]
    fn only_a_gomemlimit_go_takes_is_inherited() {
        use std::ffi::OsStr;
        let valid = [
            "off",
            "0",
            "256",
            "+256",
            "-0",
            "256B",
            "1KiB",
            "256MiB",
            "2GiB",
            "1TiB",
            "8388607TiB",
            "9223372036854775807",
        ];
        for v in valid {
            assert!(go_accepts_memory_limit(v), "{v}");
            assert!(inherits_go_memory_limit(Some(OsStr::new(v))), "{v}");
        }
        let malformed = [
            "",
            "256M",
            "256MB",
            "256mib",
            "256 MiB",
            " 256MiB",
            "256MiB ",
            "MiB",
            "iB",
            "B",
            "-1",
            "-1MiB",
            "1.5B",
            "1.5GiB",
            "1KxB",
            "1_000",
            "OFF",
            "256PiB",
            "9223372036854775808",
            "8388608TiB",
        ];
        for m in malformed {
            assert!(!go_accepts_memory_limit(m), "{m:?}");
            assert!(!inherits_go_memory_limit(Some(OsStr::new(m))), "{m:?}");
        }
        assert!(!inherits_go_memory_limit(None), "no GOMEMLIMIT: lyrebird gets 256MiB");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert!(!inherits_go_memory_limit(Some(OsStr::from_bytes(b"256Mi\xffB"))), "not UTF-8");
        }
    }

    /// The validator's main keeps its own GOMEMLIMIT when Go takes it, by
    /// the same rule, and otherwise sets 256MiB: none, an empty one, a
    /// malformed one and one that is not UTF-8 get 256MiB.
    #[test]
    fn the_validator_keeps_only_a_gomemlimit_go_takes() {
        use std::ffi::OsStr;
        assert_eq!(go_memory_limit_to_set(None), Some("256MiB"), "none");
        for m in ["", "256M", "-1", "OFF", "256PiB"] {
            assert_eq!(go_memory_limit_to_set(Some(OsStr::new(m))), Some("256MiB"), "{m:?}");
        }
        for v in ["off", "0", "256MiB", "2GiB"] {
            assert_eq!(go_memory_limit_to_set(Some(OsStr::new(v))), None, "{v}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let not_utf8 = OsStr::from_bytes(b"256Mi\xffB");
            assert_eq!(go_memory_limit_to_set(Some(not_utf8)), Some("256MiB"), "not UTF-8");
        }
    }

    /// The OOM helper writes 1000 to the path it is given: a file here, then
    /// a child process's own `oom_score_adj`, as start does for lyrebird.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_oom_helper_writes_1000_where_it_is_told() {
        let file = std::env::temp_dir().join(format!("lyrebird-oom-score-adj-{}", std::process::id()));
        std::fs::write(&file, "0").unwrap();
        let wrote = set_oom_score_adj(&file);
        let got = std::fs::read_to_string(&file);
        let _ = std::fs::remove_file(&file);
        wrote.unwrap();
        assert_eq!(got.unwrap(), "1000");
        let mut child = Command::new("sleep").arg("30").spawn().unwrap();
        let adj = PathBuf::from(format!("/proc/{}/oom_score_adj", child.id()));
        let wrote = set_oom_score_adj(&adj);
        let got = std::fs::read_to_string(&adj);
        let _ = child.kill();
        let _ = child.wait();
        wrote.unwrap();
        assert_eq!(got.unwrap().trim(), "1000");
        assert!(set_oom_score_adj(Path::new("/proc/0/oom_score_adj")).is_err(), "no process 0");
    }

    /// start itself on Linux, with a stand-in for lyrebird: a shell script
    /// that lists one transport, then waits on its stdin with the shell's
    /// own read. It does not exec, because a process's environ reads as
    /// empty while it execs. The process start returns has GOMEMLIMIT=256MiB
    /// in its environment (or the validator's own value, when Go accepts
    /// it) and an oom_score_adj of 1000.
    #[cfg(target_os = "linux")]
    #[test]
    fn start_gives_lyrebird_its_memory_limit_and_its_oom_place() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("lyrebird-start-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("lyrebird");
        let script = "#!/bin/sh\necho 'CMETHOD obfs4 socks5 127.0.0.1:9'\necho 'CMETHODS DONE'\nread -r line\n";
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        // A program just written can be busy for a moment (os error 26) while
        // another test's fork still holds it open.
        let started = (0..50)
            .find_map(|_| match Lyrebird::start(&program, &dir.join("state"), &["obfs4"], None) {
                Err(e) if e.contains("os error 26") => {
                    std::thread::sleep(Duration::from_millis(20));
                    None
                }
                started => Some(started),
            })
            .unwrap_or_else(|| Err("text file busy (os error 26) on each of 50 tries".into()));
        let lyrebird = match started {
            Ok(lyrebird) => lyrebird,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&dir);
                panic!("start: {e}");
            }
        };
        let pid = lyrebird.child.lock().unwrap().0.id();
        let environ = std::fs::read(format!("/proc/{pid}/environ"));
        let adj = std::fs::read_to_string(format!("/proc/{pid}/oom_score_adj"));
        drop(lyrebird);
        let _ = std::fs::remove_dir_all(&dir);
        let (environ, adj) = (environ.unwrap(), adj.unwrap());
        let want = match std::env::var("GOMEMLIMIT") {
            Ok(own) if go_accepts_memory_limit(&own) => format!("GOMEMLIMIT={own}"),
            _ => "GOMEMLIMIT=256MiB".to_string(),
        };
        assert!(environ.split(|b| *b == 0).any(|kv| kv == want.as_bytes()), "no {want} in lyrebird's environment");
        assert_eq!(adj.trim(), "1000");
    }
}
