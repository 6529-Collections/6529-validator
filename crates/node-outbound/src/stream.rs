//! HTTP/1.1 over a stream some carrier opens (ARCHITECTURE.md §8.2): ureq's
//! connector API over a blocking adapter of an async byte stream.
//!
//! - [`Dial`] opens a byte stream to a host *name* and port. The production
//!   carrier is [`ArtiDial`]: a stream through the process's Arti client,
//!   whose exit relay resolves the name. Nothing here looks a name up.
//! - [`NoLocalLookup`] is the ureq resolver of every Tor agent: it answers a
//!   placeholder address without asking DNS, and [`DialConnector`] ignores
//!   addresses and hands the name to the carrier.
//! - [`PumpedStream`] is a blocking ureq `Transport` over the async stream.
//!   Two tasks on the carrier's runtime own the stream's halves; the
//!   blocking side talks to them through channels with timeouts, so it
//!   works from any thread and never needs a runtime context of its own.
//!   Reads are credit-limited (at most [`READ_AHEAD`] chunks queued), and
//!   dropping the transport aborts both tasks, which closes the stream.
//! - The agents' only connectors are [`DialConnector`] and ureq's
//!   `RustlsConnector`: there is no TCP connector in the chain, so an agent
//!   of this module cannot open a socket of its own.

use arti_client::IsolationToken;
use futures::future::{AbortHandle, BoxFuture};
use futures::{FutureExt, StreamExt};
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{Buffers, ConnectionDetails, Connector, LazyBuffers, NextTimeout, Transport};

/// Chunks the reader task may queue before the blocking side takes them.
pub(crate) const READ_AHEAD: usize = 4;

/// The largest chunk the reader task reads at once.
const CHUNK: usize = 16 * 1024;

/// Where a request goes: what the carrier is asked to reach.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Target {
    /// `http` or `https`.
    pub scheme: &'static str,
    /// Lower case, without brackets: a name, an IP literal, or an onion
    /// address. Never resolved here.
    pub host: String,
    /// The port, explicit or the scheme's.
    pub port: u16,
}

impl Target {
    /// The target of `uri`.
    pub(crate) fn of_uri(uri: &Uri) -> Result<Self, String> {
        let scheme = match uri.scheme_str() {
            Some(s) if s.eq_ignore_ascii_case("https") => "https",
            Some(s) if s.eq_ignore_ascii_case("http") => "http",
            _ => return Err("only http:// and https:// URLs".into()),
        };
        let host = uri.host().ok_or("a URL without a host")?;
        let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Err("a URL without a host".into());
        }
        let port = uri.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
        Ok(Target { scheme, host, port })
    }

    /// The target of `url`.
    pub(crate) fn of_url(url: &str) -> Result<Self, String> {
        let uri: Uri = url.parse().map_err(|_| "not a URL".to_string())?;
        Self::of_uri(&uri)
    }

    /// `scheme://host:port`: the server, for isolation and logs. It never
    /// holds a path, a query or user info, where access keys live.
    pub(crate) fn origin(&self) -> String {
        if self.host.contains(':') {
            format!("{}://[{}]:{}", self.scheme, self.host, self.port)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }

    /// `host:port`, for errors.
    pub(crate) fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// An onion service.
    pub(crate) fn is_onion(&self) -> bool {
        crate::route::is_onion(&self.host)
    }
}

/// Why a carrier could not open a stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DialError {
    /// No stream within the time given.
    Timeout(Duration),
    /// The carrier refused or failed (Tor: circuit, exit, onion service).
    Failed(String),
    /// The carrier's runtime is gone.
    Stopped,
}

impl fmt::Display for DialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DialError::Timeout(d) => write!(f, "no stream within {} s", d.as_secs_f64().ceil() as u64),
            DialError::Failed(e) => f.write_str(e),
            DialError::Stopped => f.write_str("the Tor client's runtime has stopped"),
        }
    }
}

/// An async byte stream.
pub(crate) trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> AsyncStream for T {}

/// A boxed [`AsyncStream`].
pub(crate) type BoxedStream = Box<dyn AsyncStream>;

/// Runs futures on the carrier's runtime.
pub(crate) trait Spawn: Send + Sync + 'static {
    /// Spawns `task`, detached.
    fn spawn_task(&self, task: BoxFuture<'static, ()>) -> Result<(), DialError>;
}

/// Opens streams. Implementations never resolve a name themselves.
pub(crate) trait Dial: Spawn + fmt::Debug {
    /// A stream to `target`, on a circuit shared only by streams with the
    /// same `isolation`, within `timeout`. Blocking.
    fn open(&self, target: &Target, isolation: IsolationToken, timeout: Duration) -> Result<BoxedStream, DialError>;
}

/// Runs `fut` on `spawner` and waits at most `timeout` for its output; on a
/// timeout the task is aborted.
pub(crate) fn run_for<T: Send + 'static>(
    spawner: &dyn Spawn,
    fut: impl std::future::Future<Output = T> + Send + 'static,
    timeout: Duration,
) -> Result<T, DialError> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let (task, abort) = futures::future::abortable(async move {
        let _ = tx.send(fut.await);
    });
    spawner.spawn_task(task.map(drop).boxed())?;
    match rx.recv_timeout(timeout) {
        Ok(v) => Ok(v),
        Err(RecvTimeoutError::Timeout) => {
            abort.abort();
            Err(DialError::Timeout(timeout))
        }
        Err(RecvTimeoutError::Disconnected) => Err(DialError::Stopped),
    }
}

/// The process's Arti client as a carrier: the client as it is at each
/// call ([`p2p::tor::Tor::restart`] can replace it).
pub(crate) struct ArtiDial {
    tor: p2p::tor::Tor,
}

impl fmt::Debug for ArtiDial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ArtiDial").finish_non_exhaustive()
    }
}

impl ArtiDial {
    pub(crate) fn new(tor: p2p::tor::Tor) -> Self {
        ArtiDial { tor }
    }
}

impl Spawn for ArtiDial {
    fn spawn_task(&self, task: BoxFuture<'static, ()>) -> Result<(), DialError> {
        use futures::task::SpawnExt;
        self.tor.client().runtime().spawn(task).map_err(|_| DialError::Stopped)
    }
}

impl Dial for ArtiDial {
    fn open(&self, target: &Target, isolation: IsolationToken, timeout: Duration) -> Result<BoxedStream, DialError> {
        let mut prefs = arti_client::StreamPrefs::new();
        prefs.set_isolation(isolation);
        if target.is_onion() {
            prefs.connect_to_onion_services(arti_client::config::BoolOrAuto::Explicit(true));
        }
        let client = self.tor.client();
        let (host, port) = (target.host.clone(), target.port);
        // `(name, port)`: Arti sends the name to the exit, which resolves
        // it. An IP literal goes as is; a local address is refused by Arti.
        let opened =
            run_for(self, async move { client.connect_with_prefs((host.as_str(), port), &prefs).await }, timeout)?;
        match opened {
            Ok(stream) => Ok(Box::new(stream)),
            Err(e) => {
                use arti_client::HasKind;
                Err(DialError::Failed(format!("{} ({})", e, e.kind())))
            }
        }
    }
}

/// ureq's resolver for agents whose carrier resolves names: it answers a
/// placeholder without asking DNS. [`DialConnector`] never reads it.
#[derive(Debug, Default)]
pub(crate) struct NoLocalLookup;

impl Resolver for NoLocalLookup {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &ureq::config::Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let target = Target::of_uri(uri).map_err(ureq::Error::BadUri)?;
        let mut addrs = self.empty();
        addrs.push(SocketAddr::from((Ipv4Addr::UNSPECIFIED, target.port)));
        Ok(addrs)
    }
}

/// The ureq connector of a carrier, on one isolation token.
#[derive(Debug)]
pub(crate) struct DialConnector {
    pub dial: Arc<dyn Dial>,
    pub isolation: IsolationToken,
    pub connect_timeout: Duration,
}

/// The message of a carrier failure inside a ureq I/O error, so that the
/// caller can tell it from other I/O errors.
#[derive(Debug)]
pub(crate) struct CarrierError {
    pub authority: String,
    pub error: DialError,
}

impl fmt::Display for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "over Tor to {}: {}", self.authority, self.error)
    }
}

impl std::error::Error for CarrierError {}

impl Connector<()> for DialConnector {
    type Out = PumpedStream;

    fn connect(&self, details: &ConnectionDetails, _chained: Option<()>) -> Result<Option<Self::Out>, ureq::Error> {
        let target = Target::of_uri(details.uri).map_err(ureq::Error::BadUri)?;
        let budget = details.timeout.not_zero().map_or(self.connect_timeout, |d| (*d).min(self.connect_timeout));
        let stream = self.dial.open(&target, self.isolation, budget).map_err(|error| {
            let kind = match error {
                DialError::Timeout(_) => io::ErrorKind::TimedOut,
                _ => io::ErrorKind::ConnectionRefused,
            };
            ureq::Error::Io(io::Error::new(kind, CarrierError { authority: target.authority(), error }))
        })?;
        let buffers = LazyBuffers::new(details.config.input_buffer_size(), details.config.output_buffer_size());
        PumpedStream::start(stream, self.dial.as_ref(), buffers, target.authority())
            .map(Some)
            .map_err(|error| ureq::Error::Io(io::Error::other(CarrierError { authority: target.authority(), error })))
    }
}

/// What the reader task hands over.
enum ReadEvent {
    Data(Vec<u8>),
    Eof,
    Failed(io::Error),
}

/// A blocking ureq transport over an async stream pumped by two tasks.
pub(crate) struct PumpedStream {
    label: String,
    buffers: LazyBuffers,
    writes: futures::channel::mpsc::UnboundedSender<Vec<u8>>,
    // Receivers are not `Sync`; `Transport` must be. Only `&mut self`
    // methods touch them, through `Mutex::get_mut`, so nothing ever locks.
    acks: Mutex<Receiver<io::Result<()>>>,
    reads: Mutex<Receiver<ReadEvent>>,
    credits: Arc<Semaphore>,
    pending: Vec<u8>,
    pos: usize,
    open: bool,
    aborts: [AbortHandle; 2],
}

impl fmt::Debug for PumpedStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PumpedStream").field("to", &self.label).field("open", &self.open).finish()
    }
}

impl PumpedStream {
    /// Starts the reader and writer tasks of `stream` on `spawner`.
    pub(crate) fn start(
        stream: BoxedStream,
        spawner: &dyn Spawn,
        buffers: LazyBuffers,
        label: String,
    ) -> Result<Self, DialError> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let credits = Arc::new(Semaphore::new(READ_AHEAD));
        let (read_tx, read_rx) = std::sync::mpsc::channel();
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let (write_tx, mut write_rx) = futures::channel::mpsc::unbounded::<Vec<u8>>();

        let reader_credits = credits.clone();
        let (read_task, read_abort) = futures::future::abortable(async move {
            let mut buf = vec![0u8; CHUNK];
            loop {
                match reader_credits.acquire().await {
                    Ok(permit) => permit.forget(),
                    Err(_) => return,
                }
                let event = match reader.read(&mut buf).await {
                    Ok(0) => ReadEvent::Eof,
                    Ok(n) => ReadEvent::Data(buf[..n].to_vec()),
                    Err(e) => ReadEvent::Failed(e),
                };
                let last = !matches!(event, ReadEvent::Data(_));
                if read_tx.send(event).is_err() || last {
                    return;
                }
            }
        });
        let (write_task, write_abort) = futures::future::abortable(async move {
            while let Some(bytes) = write_rx.next().await {
                let result = async {
                    writer.write_all(&bytes).await?;
                    writer.flush().await
                }
                .await;
                let failed = result.is_err();
                if ack_tx.send(result).is_err() || failed {
                    return;
                }
            }
            let _ = writer.shutdown().await;
        });
        spawner.spawn_task(read_task.map(drop).boxed())?;
        if let Err(e) = spawner.spawn_task(write_task.map(drop).boxed()) {
            read_abort.abort();
            return Err(e);
        }
        Ok(PumpedStream {
            label,
            buffers,
            writes: write_tx,
            acks: Mutex::new(ack_rx),
            reads: Mutex::new(read_rx),
            credits,
            pending: Vec::new(),
            pos: 0,
            open: true,
            aborts: [read_abort, write_abort],
        })
    }

    fn broken(&mut self, kind: io::ErrorKind, what: &str) -> ureq::Error {
        self.open = false;
        ureq::Error::Io(io::Error::new(kind, format!("{what} ({})", self.label)))
    }
}

fn wait<T>(rx: &Receiver<T>, timeout: NextTimeout) -> Result<T, RecvTimeoutError> {
    match timeout.not_zero() {
        Some(d) => rx.recv_timeout(*d),
        None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
    }
}

impl Transport for PumpedStream {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        if !self.open {
            return Err(self.broken(io::ErrorKind::BrokenPipe, "the stream is closed"));
        }
        let bytes = self.buffers.output()[..amount].to_vec();
        if self.writes.unbounded_send(bytes).is_err() {
            return Err(self.broken(io::ErrorKind::BrokenPipe, "the stream is closed"));
        }
        let ack = wait(self.acks.get_mut().unwrap_or_else(|p| p.into_inner()), timeout);
        match ack {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                self.open = false;
                Err(ureq::Error::Io(e))
            }
            Err(RecvTimeoutError::Timeout) => {
                self.open = false;
                Err(ureq::Error::Timeout(timeout.reason))
            }
            Err(RecvTimeoutError::Disconnected) => Err(self.broken(io::ErrorKind::BrokenPipe, "the stream closed")),
        }
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        if self.pos >= self.pending.len() {
            if !self.open {
                return Ok(false);
            }
            let event = wait(self.reads.get_mut().unwrap_or_else(|p| p.into_inner()), timeout);
            match event {
                Ok(ReadEvent::Data(chunk)) => {
                    self.credits.add_permits(1);
                    self.pending = chunk;
                    self.pos = 0;
                }
                Ok(ReadEvent::Eof) => {
                    self.open = false;
                    return Ok(false);
                }
                Ok(ReadEvent::Failed(e)) => {
                    self.open = false;
                    return Err(ureq::Error::Io(e));
                }
                Err(RecvTimeoutError::Timeout) => {
                    self.open = false;
                    return Err(ureq::Error::Timeout(timeout.reason));
                }
                Err(RecvTimeoutError::Disconnected) => {
                    self.open = false;
                    return Ok(false);
                }
            }
        }
        let input = self.buffers.input_append_buf();
        let n = input.len().min(self.pending.len() - self.pos);
        input[..n].copy_from_slice(&self.pending[self.pos..self.pos + n]);
        self.buffers.input_appended(n);
        self.pos += n;
        Ok(n > 0)
    }

    fn is_open(&mut self) -> bool {
        if !self.open || self.pos < self.pending.len() {
            return false;
        }
        // Like ureq's probe of a pooled TCP socket: nothing may be waiting.
        // Bytes nobody asked for, an end or an error all retire the stream.
        match self.reads.get_mut().unwrap_or_else(|p| p.into_inner()).try_recv() {
            Err(TryRecvError::Empty) => true,
            _ => {
                self.open = false;
                false
            }
        }
    }
}

impl Drop for PumpedStream {
    fn drop(&mut self) {
        for a in &self.aborts {
            a.abort();
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A carrier over loopback TCP for tests: every name maps to a local
    //! test server, and every dial is recorded with its isolation token.

    use super::*;
    use std::collections::HashMap;

    /// Maps targets to loopback ports and records each dial.
    pub(crate) struct LoopbackDial {
        pub handle: tokio::runtime::Handle,
        /// `host` (any port) to a loopback port.
        pub routes: Mutex<HashMap<String, u16>>,
        /// Every dial: the target and its isolation token.
        pub dials: Mutex<Vec<(Target, IsolationToken)>>,
        /// Targets (by host) whose dials fail this many more times.
        pub fail: Mutex<HashMap<String, usize>>,
        /// Hosts whose dials never answer.
        pub hang: Mutex<Vec<String>>,
    }

    impl fmt::Debug for LoopbackDial {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.debug_struct("LoopbackDial").finish_non_exhaustive()
        }
    }

    impl LoopbackDial {
        pub(crate) fn new(handle: tokio::runtime::Handle) -> Arc<Self> {
            Arc::new(LoopbackDial {
                handle,
                routes: Mutex::new(HashMap::new()),
                dials: Mutex::new(Vec::new()),
                fail: Mutex::new(HashMap::new()),
                hang: Mutex::new(Vec::new()),
            })
        }

        pub(crate) fn route(&self, host: &str, port: u16) {
            self.routes.lock().unwrap().insert(host.to_string(), port);
        }

        pub(crate) fn dials(&self) -> Vec<(Target, IsolationToken)> {
            self.dials.lock().unwrap().clone()
        }
    }

    impl Spawn for LoopbackDial {
        fn spawn_task(&self, task: BoxFuture<'static, ()>) -> Result<(), DialError> {
            self.handle.spawn(task);
            Ok(())
        }
    }

    impl Dial for LoopbackDial {
        fn open(
            &self,
            target: &Target,
            isolation: IsolationToken,
            timeout: Duration,
        ) -> Result<BoxedStream, DialError> {
            self.dials.lock().unwrap().push((target.clone(), isolation));
            if let Some(n) = self.fail.lock().unwrap().get_mut(&target.host) {
                if *n > 0 {
                    *n -= 1;
                    return Err(DialError::Failed("exit refused the stream (test)".into()));
                }
            }
            if self.hang.lock().unwrap().contains(&target.host) {
                std::thread::sleep(timeout);
                return Err(DialError::Timeout(timeout));
            }
            let port = self
                .routes
                .lock()
                .unwrap()
                .get(&target.host)
                .copied()
                .ok_or_else(|| DialError::Failed(format!("no route to {} (test)", target.host)))?;
            let opened =
                run_for(self, async move { tokio::net::TcpStream::connect(("127.0.0.1", port)).await }, timeout)?;
            opened.map(|s| Box::new(s) as BoxedStream).map_err(|e| DialError::Failed(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_carry_names_unresolved_with_default_ports() {
        let t = Target::of_url("https://User:Key@Eth.Example./rpc?key=secret").unwrap();
        assert_eq!(t, Target { scheme: "https", host: "eth.example".into(), port: 443 });
        assert_eq!(t.origin(), "https://eth.example:443");
        assert!(!t.origin().contains("secret") && !t.origin().contains("Key"));
        let t = Target::of_url("http://[2001:db8::1]:8545/").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("2001:db8::1", 8545));
        assert_eq!(t.origin(), "http://[2001:db8::1]:8545");
        assert_eq!(t.authority(), "[2001:db8::1]:8545");
        assert_eq!(Target::of_url("http://203.0.113.5").unwrap().port, 80);
        assert!(Target::of_url("ftp://eth.example/").is_err());
        assert!(Target::of_url("not a url").is_err());
        assert!(Target::of_url("abc.onion").is_err());
        assert!(Target::of_url("http://exampleexampleexample.onion/").unwrap().is_onion());
    }

    /// The resolver of every Tor agent never asks DNS: a name under
    /// `.invalid` (RFC 2606), which no resolver can answer, still gets the
    /// placeholder, at once.
    #[test]
    fn the_resolver_never_looks_a_name_up() {
        let config = ureq::config::Config::default();
        let t0 = std::time::Instant::now();
        for url in ["https://leak-canary.invalid/", "http://leak-canary.invalid:8545/x", "https://203.0.113.9:8443/"] {
            let uri: Uri = url.parse().unwrap();
            let addrs = NoLocalLookup
                .resolve(
                    &uri,
                    &config,
                    NextTimeout { after: Duration::from_secs(5).into(), reason: ureq::Timeout::Resolve },
                )
                .expect("a placeholder, not a lookup");
            assert_eq!(addrs.len(), 1);
            assert!(addrs[0].ip().is_unspecified(), "{url}");
        }
        assert!(t0.elapsed() < Duration::from_millis(500));
    }
}
