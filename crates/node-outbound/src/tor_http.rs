//! HTTP over the built-in Tor client (ARCHITECTURE.md §8.2).
//!
//! [`TorHttp`] holds one ureq agent per isolation key, each with its own
//! keep-alive pool and an Arti isolation token:
//!
//! - **per-server** (default): the key is the server's origin
//!   (`scheme://host:port`) and the UTC day of protocol time. No circuit
//!   carries two servers' streams, so no exit sees two servers' traffic, and
//!   a server cannot link one day's requests to the next by circuit. At the
//!   day boundary every agent is dropped, and with it every open stream.
//! - **per-request**: a fresh token and agent per call; nothing is pooled.
//!
//! The process's Tor client is shared with the p2p host, but this module
//! takes an isolated handle of it ([`p2p::tor::Tor::isolated`]): the same
//! directory and guards, never a circuit shared with peer traffic.
//!
//! **Failures.** A call that fails before a reply (no circuit, an exit that
//! cannot reach the server, a broken TLS handshake, a reset) is tried again
//! on a new circuit, at most [`ATTEMPTS`] times in all, while the time the
//! caller gave lasts. Every call this transport carries is a read (the eth
//! crate's JSON-RPC and beacon reads, content and release downloads), so sending
//! one again is safe. After any failure, and after a 403 or 429 (an exit the
//! server refuses or throttles), the server's key moves to a new token, so
//! the caller's own retry also gets a new circuit. Reply timeouts are not
//! tried again here: the time is spent, and the eth crate moves to its next
//! server. Nothing ever falls back to a direct connection.
//!
//! **Redirects** are followed here, not by ureq, so that each hop gets the
//! isolation of its own server: at most three; a GET follows 301, 302, 303,
//! 307 and 308, a POST only 307 and 308 (a JSON-RPC body is never turned
//! into a GET). A redirect from `https` to `http` is refused.

use crate::stream::{ArtiDial, Dial, DialConnector, NoLocalLookup, Target};
use arti_client::IsolationToken;
pub(crate) use eth::transport::resolve_location;
use node_api::config::{Isolation, TorSection};
use node_api::Clock;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use ureq::unversioned::transport::{Connector, RustlsConnector};

/// Tries of one call before it fails: the first and two on new circuits.
pub const ATTEMPTS: u32 = 3;

/// Redirects followed for one call.
pub const MAX_REDIRECTS: u32 = 3;

/// A retry is not started with less time than this left.
const MIN_RETRY_TIME: Duration = Duration::from_secs(2);

/// The longest wait for the first byte of a reply by default
/// ([`TorHttpSettings::first_byte`]). A server answers in about a second
/// through Tor; a circuit that went dead holds every request on it until
/// this, then the call goes again on a new circuit (rc.8 join speed: one
/// dead circuit held 14 receipt requests for 90 s each).
pub const FIRST_BYTE: Duration = Duration::from_secs(30);

/// Idle keep-alive streams per agent, and how long one may idle.
const IDLE_PER_SERVER: usize = 4;
const IDLE_AGE: Duration = Duration::from_secs(60);

/// Settings of [`TorHttp`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TorHttpSettings {
    /// `tor.isolation`.
    pub isolation: Isolation,
    /// Circuit and stream.
    pub connect_timeout: Duration,
    /// The whole call of the eth crate's transport: the smaller of this and
    /// the caller's time. (A fetch has the fetcher's own time: an upload is
    /// tens of megabytes.)
    pub request_timeout: Duration,
    /// The longest wait for a reply's first byte; then the call goes again
    /// on a new circuit ([`FIRST_BYTE`]).
    pub first_byte: Duration,
}

impl TorHttpSettings {
    /// The settings of `[tor]`.
    pub fn from_config(tor: &TorSection) -> Self {
        TorHttpSettings {
            isolation: tor.isolation,
            connect_timeout: Duration::from_secs(tor.connect_timeout_secs.max(1)),
            request_timeout: Duration::from_secs(tor.request_timeout_secs.max(1)),
            first_byte: FIRST_BYTE,
        }
    }
}

impl Default for TorHttpSettings {
    fn default() -> Self {
        Self::from_config(&TorSection::default())
    }
}

/// Traffic counters of a [`TorHttp`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TorHttpStats {
    /// Calls made.
    pub calls: u64,
    /// HTTP exchanges tried, retries and redirect hops included.
    pub attempts: u64,
    /// Exchanges tried again on a new circuit.
    pub retries: u64,
    /// Servers moved to a new isolation token.
    pub rotations: u64,
    /// Redirects followed.
    pub redirects: u64,
    /// Calls that ended without a reply.
    pub failures: u64,
    /// Reply bytes read (after content decoding).
    pub bytes: u64,
}

/// How a call follows redirects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Redirects {
    /// Hops followed at most.
    pub max: u32,
    /// Every URL must be `https://` (the compare crate's fetcher).
    pub https_only: bool,
    /// One more redirect than `max` is an error; otherwise the redirect is
    /// the reply.
    pub error_past_max: bool,
}

impl Redirects {
    /// The eth crate's: like `eth::HttpTransport`'s ureq, which follows
    /// redirects, but each hop on its own server's circuit.
    pub(crate) const ETH: Redirects = Redirects { max: MAX_REDIRECTS, https_only: false, error_past_max: false };
}

/// The method and its body.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Method<'a> {
    Get,
    Post { content_type: &'a str, body: &'a [u8] },
}

/// One call.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Ask<'a> {
    pub method: Method<'a>,
    pub url: &'a str,
    /// `Accept: application/json`.
    pub accept_json: bool,
    /// Otherwise ureq's generic one, as `eth::HttpTransport` sends.
    pub user_agent: Option<&'a str>,
    /// For the whole call, retries and redirects included.
    pub timeout: Duration,
    pub max_body: u64,
    pub redirects: Redirects,
}

/// A whole reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answer {
    pub status: u16,
    pub body: Vec<u8>,
    pub retry_after: Option<Duration>,
}

/// Why a call ended without a reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CallError {
    /// Not an `http(s)://` URL with a host, or a bad redirect target.
    BadUrl(String),
    /// Not `https://` where it must be, or a redirect from `https` to
    /// `http`.
    NotHttps(String),
    /// The body was longer than the caller's limit.
    TooLarge { limit: u64 },
    /// More redirects than allowed.
    TooManyRedirects(u32),
    /// The time ran out.
    Timeout(String),
    /// Tor, TLS, or the connection failed.
    Transport(String),
}

impl fmt::Display for CallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CallError::BadUrl(e) => write!(f, "bad URL: {e}"),
            CallError::NotHttps(origin) => write!(f, "refused: {origin} is not https://"),
            CallError::TooLarge { limit } => write!(f, "the body is longer than {limit} bytes"),
            CallError::TooManyRedirects(n) => write!(f, "more than {n} redirects"),
            CallError::Timeout(e) | CallError::Transport(e) => f.write_str(e),
        }
    }
}

/// One isolation key's agent.
struct Lane {
    token: IsolationToken,
    generation: u64,
    agent: ureq::Agent,
}

#[derive(Default)]
struct Circuits {
    day: u64,
    lanes: HashMap<String, Lane>,
}

/// A lease of a lane for one exchange.
#[derive(Clone)]
struct Lease {
    origin: String,
    /// The day and generation of the lane; none per request.
    lane: Option<(u64, u64)>,
    agent: ureq::Agent,
    /// The lane's isolation token: a streamed call's own agent uses it too.
    token: IsolationToken,
}

/// The HTTP engine over any carrier ([`Dial`]); [`TorHttp`] puts it over
/// Arti.
pub(crate) struct Engine {
    dial: Arc<dyn Dial>,
    settings: TorHttpSettings,
    clock: Arc<dyn Clock>,
    circuits: Mutex<Circuits>,
    stats: Mutex<TorHttpStats>,
}

impl Engine {
    pub(crate) fn new(dial: Arc<dyn Dial>, settings: TorHttpSettings, clock: Arc<dyn Clock>) -> Self {
        Engine {
            dial,
            settings,
            clock,
            circuits: Mutex::new(Circuits::default()),
            stats: Mutex::new(Default::default()),
        }
    }

    pub(crate) fn settings(&self) -> &TorHttpSettings {
        &self.settings
    }

    pub(crate) fn stats(&self) -> TorHttpStats {
        self.stats.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    fn count(&self, f: impl FnOnce(&mut TorHttpStats)) {
        f(&mut self.stats.lock().unwrap_or_else(|p| p.into_inner()));
    }

    /// An agent whose every stream uses `token`.
    fn agent(&self, token: IsolationToken) -> ureq::Agent {
        self.agent_with(token, None)
    }

    /// The same, and with `stall` each wait for data on its streams ends
    /// within that time ([`crate::pour::Stall`]: a streamed call's own
    /// agent).
    fn agent_with(&self, token: IsolationToken, stall: Option<Duration>) -> ureq::Agent {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            // Redirects are followed by `call`, each hop on its own lane.
            .max_redirects(0)
            // Never a proxy from the environment: the carrier is the route.
            .proxy(None)
            .timeout_connect(Some(self.settings.connect_timeout))
            .timeout_recv_response(Some(self.settings.first_byte))
            .max_idle_connections(IDLE_PER_SERVER)
            .max_idle_connections_per_host(IDLE_PER_SERVER)
            .max_idle_age(IDLE_AGE)
            .build();
        let connector =
            DialConnector { dial: self.dial.clone(), isolation: token, connect_timeout: self.settings.connect_timeout }
                .chain(RustlsConnector::default());
        match stall {
            None => ureq::Agent::with_parts(config, connector, NoLocalLookup),
            Some(d) => ureq::Agent::with_parts(config, connector.chain(crate::pour::Stall(d)), NoLocalLookup),
        }
    }

    fn day(&self) -> u64 {
        self.clock.now() / 86_400
    }

    /// The agent for `origin` now.
    fn lease(&self, origin: &str) -> Lease {
        if self.settings.isolation == Isolation::PerRequest {
            let token = IsolationToken::new();
            return Lease { origin: origin.to_string(), lane: None, agent: self.agent(token), token };
        }
        let day = self.day();
        let mut c = self.circuits.lock().unwrap_or_else(|p| p.into_inner());
        if c.day != day {
            // A new day: every server gets a new circuit family.
            c.lanes.clear();
            c.day = day;
        }
        let lane = c.lanes.entry(origin.to_string()).or_insert_with(|| {
            let token = IsolationToken::new();
            Lane { token, generation: 0, agent: self.agent(token) }
        });
        Lease {
            origin: origin.to_string(),
            lane: Some((day, lane.generation)),
            agent: lane.agent.clone(),
            token: lane.token,
        }
    }

    /// Moves `lease`'s server to a new token, unless another call did since
    /// or the day changed (the new day's lane is fresh already).
    fn rotate(&self, lease: &Lease) {
        let Some((day, generation)) = lease.lane else { return };
        let mut c = self.circuits.lock().unwrap_or_else(|p| p.into_inner());
        if c.day != day {
            return;
        }
        let Some(lane) = c.lanes.get(&lease.origin) else { return };
        if lane.generation != generation {
            return;
        }
        let token = IsolationToken::new();
        let fresh = Lane { token, generation: generation + 1, agent: self.agent(token) };
        c.lanes.insert(lease.origin.clone(), fresh);
        drop(c);
        self.count(|s| s.rotations += 1);
    }

    /// The token `origin` uses now (tests).
    #[cfg(test)]
    pub(crate) fn token_of(&self, origin: &str) -> Option<IsolationToken> {
        self.circuits.lock().unwrap().lanes.get(origin).map(|l| l.token)
    }

    /// Makes the call: redirects, retries on new circuits, the caller's
    /// time for all of it.
    pub(crate) fn call(&self, ask: &Ask<'_>) -> Result<Answer, CallError> {
        self.count(|s| s.calls += 1);
        let result =
            self.call_inner(ask, |lease, url, method, remaining| once(&lease.agent, ask, url, method, remaining));
        match &result {
            Ok(a) => self.count(|s| s.bytes += a.body.len() as u64),
            Err(_) => self.count(|s| s.failures += 1),
        }
        result
    }

    /// A streamed call ([`TorHttp::fetch_into`]): the reply as
    /// [`Engine::open`] gets it, its body poured into `sink`
    /// ([`crate::pour::pour`]). A body that stalls or breaks moves the
    /// server to a new circuit, so the attempt that resumes it goes on
    /// another.
    pub(crate) fn pour_into(
        &self,
        ask: &Ask<'_>,
        from: u64,
        stall: Duration,
        sink: &mut dyn compare::transport::Sink,
    ) -> Result<(), compare::transport::FetchError> {
        use compare::transport::FetchError;
        let mut opened = self.open(ask, from, stall).map_err(|e| fetch_error(e, ask.max_body))?;
        let poured = crate::pour::pour(&mut opened.reply, from, ask.max_body, stall, sink);
        match &poured {
            Ok(n) => self.count(|s| s.bytes += n),
            Err(e) => {
                self.count(|s| s.failures += 1);
                if matches!(e, FetchError::Stalled { .. } | FetchError::Transport(_)) {
                    self.rotate(&opened.lease);
                }
            }
        }
        poured.map(|_| ())
    }

    /// The head of a streamed call: redirects and retries as
    /// [`Engine::call`], each hop on an agent of its server's lane with a
    /// `stall` on every wait for data. The reply comes back with its body
    /// unread; a GET asks for the body from byte `from` on.
    fn open(&self, ask: &Ask<'_>, from: u64, stall: Duration) -> Result<Opened, CallError> {
        self.count(|s| s.calls += 1);
        let result = self.call_inner(ask, |lease, url, method, remaining| {
            let agent = self.agent_with(lease.token, Some(stall));
            let reply = send(&agent, ask, url, method, remaining, Some(from))?;
            let location = location(&reply);
            Ok((Opened { reply, lease: lease.clone() }, location))
        });
        if result.is_err() {
            self.count(|s| s.failures += 1);
        }
        result
    }

    fn call_inner<T: Hop>(
        &self,
        ask: &Ask<'_>,
        hop: impl Fn(&Lease, &str, Method<'_>, Duration) -> Result<(T, Option<String>), ureq::Error>,
    ) -> Result<T, CallError> {
        let timeout = ask.timeout;
        let deadline = Instant::now() + timeout;
        let mut url = ask.url.to_string();
        let mut method = ask.method;
        let mut hops = 0u32;
        loop {
            let target = Target::of_url(&url).map_err(CallError::BadUrl)?;
            if ask.redirects.https_only && target.scheme != "https" {
                return Err(CallError::NotHttps(target.origin()));
            }
            let (answer, location) =
                self.exchange(&target, deadline, timeout, |lease, remaining| hop(lease, &url, method, remaining))?;
            let status = answer.status_code();
            let Some(next) = location.filter(|_| follows(method, status)) else { return Ok(answer) };
            if hops >= ask.redirects.max {
                if ask.redirects.error_past_max {
                    return Err(CallError::TooManyRedirects(ask.redirects.max));
                }
                return Ok(answer);
            }
            let next = resolve_location(&url, &next).map_err(CallError::BadUrl)?;
            let next_target = Target::of_url(&next).map_err(CallError::BadUrl)?;
            if target.scheme == "https" && next_target.scheme != "https" {
                return Err(CallError::NotHttps(next_target.origin()));
            }
            if matches!(status, 301..=303) {
                method = Method::Get;
            }
            hops += 1;
            self.count(|s| s.redirects += 1);
            url = next;
        }
    }

    /// One hop: tries on new circuits while the failure is the carrier's or
    /// the connection's and time is left.
    fn exchange<T: Hop>(
        &self,
        target: &Target,
        deadline: Instant,
        timeout: Duration,
        try_once: impl Fn(&Lease, Duration) -> Result<(T, Option<String>), ureq::Error>,
    ) -> Result<(T, Option<String>), CallError> {
        let origin = target.origin();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(CallError::Timeout(format!(
                    "over Tor to {}: no reply within {} s",
                    target.authority(),
                    timeout.as_secs()
                )));
            }
            let lease = self.lease(&origin);
            self.count(|s| s.attempts += 1);
            match try_once(&lease, remaining) {
                Ok(reply) => {
                    if matches!(reply.0.status_code(), 403 | 429) {
                        self.rotate(&lease);
                    }
                    return Ok(reply);
                }
                Err(e) => {
                    let (error, retry) = classify(e, target, timeout);
                    if retry {
                        self.rotate(&lease);
                    }
                    let left = deadline.saturating_duration_since(Instant::now());
                    if !retry || attempt >= ATTEMPTS || left < MIN_RETRY_TIME {
                        return Err(error);
                    }
                    self.count(|s| s.retries += 1);
                }
            }
        }
    }
}

/// Whether `method` follows a redirect of `status`
/// ([`eth::transport::follows_redirect`]).
pub(crate) fn follows(method: Method<'_>, status: u16) -> bool {
    eth::transport::follows_redirect(matches!(method, Method::Post { .. }), status)
}

/// What one hop of a call brings back: a whole [`Answer`], or a reply
/// whose body is still to read (a streamed call).
pub(crate) trait Hop {
    /// The HTTP status.
    fn status_code(&self) -> u16;
}

impl Hop for Answer {
    fn status_code(&self) -> u16 {
        self.status
    }
}

/// A streamed call's reply, its body unread, and the lane it came on.
struct Opened {
    reply: ureq::http::Response<ureq::Body>,
    lease: Lease,
}

impl Hop for Opened {
    fn status_code(&self) -> u16 {
        self.reply.status().as_u16()
    }
}

/// Sends one request on `agent` and reads the reply's head. `streamed`: a
/// GET's body is wanted as the server holds it (no content coding), from
/// that byte on (`Range` when above 0).
pub(crate) fn send(
    agent: &ureq::Agent,
    ask: &Ask<'_>,
    url: &str,
    method: Method<'_>,
    remaining: Duration,
    streamed: Option<u64>,
) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
    match method {
        Method::Get => {
            let mut rb = agent.get(url).config().timeout_global(Some(remaining)).build();
            if ask.accept_json {
                rb = rb.header("Accept", "application/json");
            }
            if let Some(ua) = ask.user_agent {
                rb = rb.header("User-Agent", ua);
            }
            if let Some(from) = streamed {
                rb = rb.header("Accept-Encoding", "identity");
                if from > 0 {
                    rb = rb.header("Range", format!("bytes={from}-"));
                }
            }
            rb.call()
        }
        Method::Post { content_type, body } => {
            let mut rb =
                agent.post(url).config().timeout_global(Some(remaining)).build().header("Content-Type", content_type);
            if ask.accept_json {
                rb = rb.header("Accept", "application/json");
            }
            if let Some(ua) = ask.user_agent {
                rb = rb.header("User-Agent", ua);
            }
            rb.send(body)
        }
    }
}

fn header(reply: &ureq::http::Response<ureq::Body>, name: &str) -> Option<String> {
    reply.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

/// A redirect's `Location`, if the reply is one.
pub(crate) fn location(reply: &ureq::http::Response<ureq::Body>) -> Option<String> {
    if eth::transport::advised_redirect(reply).is_some() {
        return None;
    }
    header(reply, "location").filter(|_| (300..400).contains(&reply.status().as_u16()))
}

/// One exchange on `agent`; a redirect's body is not read, and any other
/// body is read up to the caller's limit counted after content decoding
/// (`eth::read_capped`: security review H1).
pub(crate) fn once(
    agent: &ureq::Agent,
    ask: &Ask<'_>,
    url: &str,
    method: Method<'_>,
    remaining: Duration,
) -> Result<(Answer, Option<String>), ureq::Error> {
    let mut reply = send(agent, ask, url, method, remaining, None)?;
    let status = reply.status().as_u16();
    if let Some(delay) = eth::transport::advised_redirect(&reply) {
        return Ok((Answer { status, body: Vec::new(), retry_after: Some(delay) }, None));
    }
    let location = location(&reply);
    if location.is_some() && follows(method, status) {
        let retry_after =
            header(&reply, "retry-after").and_then(|v| v.trim().parse::<u64>().ok()).map(Duration::from_secs);
        return Ok((Answer { status, body: Vec::new(), retry_after }, location));
    }
    let eth::HttpReply { status, body, retry_after } = eth::transport::read_reply(&mut reply, ask.max_body)?;
    Ok((Answer { status, body, retry_after }, location))
}

/// The compare crate's error for a call's.
pub(crate) fn fetch_error(e: CallError, limit: u64) -> compare::transport::FetchError {
    use compare::transport::FetchError;
    match e {
        CallError::NotHttps(u) => FetchError::NotHttps(u),
        CallError::TooLarge { .. } => FetchError::TooLarge { limit },
        CallError::TooManyRedirects(n) => FetchError::Transport(format!("more than {n} redirects")),
        other => FetchError::Transport(other.to_string()),
    }
}

/// The caller's error, and whether a new circuit may help. URLs are never
/// quoted: they may hold access keys.
fn classify(e: ureq::Error, target: &Target, timeout: Duration) -> (CallError, bool) {
    let at = target.authority();
    match e {
        ureq::Error::BodyExceedsLimit(limit) => (CallError::TooLarge { limit }, false),
        ureq::Error::Timeout(ureq::Timeout::Connect) => {
            (CallError::Timeout(format!("over Tor to {at}: no stream within the connect timeout")), true)
        }
        // A dead circuit, most likely: the call goes again on a new one.
        ureq::Error::Timeout(ureq::Timeout::RecvResponse) => {
            (CallError::Timeout(format!("over Tor to {at}: no reply to the request in time")), true)
        }
        ureq::Error::Timeout(t) => (
            CallError::Timeout(format!("over Tor to {at}: timed out ({t:?}; {} s for the call)", timeout.as_secs())),
            false,
        ),
        ureq::Error::Io(io) => {
            let carrier = io.get_ref().and_then(|e| e.downcast_ref::<crate::stream::CarrierError>());
            let message = match carrier {
                Some(c) => c.to_string(),
                None => format!("over Tor to {at}: {io}"),
            };
            if io.kind() == std::io::ErrorKind::TimedOut {
                return (CallError::Timeout(message), true);
            }
            (CallError::Transport(message), true)
        }
        ureq::Error::Rustls(e) => (CallError::Transport(format!("over Tor to {at}: TLS: {e}")), true),
        ureq::Error::Tls(e) => (CallError::Transport(format!("over Tor to {at}: TLS: {e}")), true),
        ureq::Error::Protocol(e) => (CallError::Transport(format!("over Tor to {at}: HTTP: {e}")), true),
        ureq::Error::ConnectionFailed => (CallError::Transport(format!("over Tor to {at}: connection failed")), true),
        ureq::Error::BadUri(_) | ureq::Error::Http(_) => {
            (CallError::BadUrl(format!("a request to {at} that is not valid HTTP")), false)
        }
        other => (CallError::Transport(format!("over Tor to {at}: {other}")), false),
    }
}

/// HTTP over the built-in Tor client. Cheap to clone: clones share the
/// circuits and the counters.
#[derive(Clone)]
pub struct TorHttp {
    tor: p2p::tor::Tor,
    engine: Arc<Engine>,
}

impl fmt::Debug for TorHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TorHttp").field("settings", self.engine.settings()).finish_non_exhaustive()
    }
}

impl TorHttp {
    /// Over `tor` (shared with the p2p host: one bootstrap, one state
    /// directory). Calls use an isolated handle of it, so they never share
    /// a circuit with peer traffic. Days are those of the system clock;
    /// [`TorHttp::with_clock`] sets protocol time.
    pub fn new(tor: p2p::tor::Tor, settings: TorHttpSettings) -> Self {
        Self::assemble(tor.isolated(), settings, Arc::new(node_api::SystemClock::new()))
    }

    /// Over `tor`, an isolated handle already.
    fn assemble(tor: p2p::tor::Tor, settings: TorHttpSettings, clock: Arc<dyn Clock>) -> Self {
        let dial = Arc::new(ArtiDial::new(tor.clone()));
        TorHttp { tor, engine: Arc::new(Engine::new(dial, settings, clock)) }
    }

    /// The same, with the per-server isolation's days read from `clock`
    /// (protocol time: a devnet's days are minutes). Call before use: the
    /// circuits start afresh.
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
        let settings = self.engine.settings().clone();
        Self::assemble(self.tor, settings, clock)
    }

    /// The settings.
    pub fn settings(&self) -> &TorHttpSettings {
        self.engine.settings()
    }

    /// The Tor client (the isolated handle the calls use).
    pub fn tor(&self) -> &p2p::tor::Tor {
        &self.tor
    }

    /// Whether Tor can carry calls now; until it can, calls wait for the
    /// bootstrap within their connect timeout.
    pub fn is_ready(&self) -> bool {
        self.tor.is_ready()
    }

    /// The traffic counters.
    pub fn stats(&self) -> TorHttpStats {
        self.engine.stats()
    }

    /// A GET or POST with the compare crate's fetch semantics: `https://`
    /// only, at most `redirects` redirects, each `https://`.
    pub(crate) fn fetch(
        &self,
        request: &compare::transport::Request,
        timeout: Duration,
        redirects: u32,
    ) -> Result<Answer, CallError> {
        let method = match &request.method {
            compare::transport::Method::Get => Method::Get,
            compare::transport::Method::Post { content_type, body } => {
                Method::Post { content_type: content_type.as_str(), body: body.as_slice() }
            }
        };
        self.engine.call(&Ask {
            method,
            url: &request.url,
            accept_json: false,
            user_agent: Some(&request.user_agent),
            timeout,
            max_body: request.max_bytes,
            redirects: Redirects { max: redirects, https_only: true, error_past_max: true },
        })
    }

    /// A GET with the compare crate's streamed semantics
    /// (`Fetcher::fetch_into`): the body from byte `from` on, into `sink`
    /// as it arrives; no byte for `stall` ends it. `timeout` bounds the
    /// whole attempt, as [`TorHttp::fetch`]'s.
    pub(crate) fn fetch_into(
        &self,
        request: &compare::transport::Request,
        timeout: Duration,
        redirects: u32,
        from: u64,
        stall: Duration,
        sink: &mut dyn compare::transport::Sink,
    ) -> Result<(), compare::transport::FetchError> {
        let ask = Ask {
            method: Method::Get,
            url: &request.url,
            accept_json: false,
            user_agent: Some(&request.user_agent),
            timeout,
            max_body: request.max_bytes,
            redirects: Redirects { max: redirects, https_only: true, error_past_max: true },
        };
        self.engine.pour_into(&ask, from, stall, sink)
    }
}

/// The eth crate's semantics: the time is the smaller of the caller's and
/// `tor.request_timeout_secs`; a reply with any status is `Ok`.
impl eth::Transport for Engine {
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        let ask = Ask {
            method: Method::Post { content_type: "application/json", body },
            url,
            accept_json: true,
            user_agent: None,
            timeout: timeout.min(self.settings.request_timeout),
            max_body,
            redirects: Redirects::ETH,
        };
        eth_reply(self.call(&ask), max_body)
    }

    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        let ask = Ask {
            method: Method::Get,
            url,
            accept_json: true,
            user_agent: None,
            timeout: timeout.min(self.settings.request_timeout),
            max_body,
            redirects: Redirects::ETH,
        };
        eth_reply(self.call(&ask), max_body)
    }
}

impl eth::Transport for TorHttp {
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        self.engine.post_json(url, body, timeout, max_body)
    }

    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        self.engine.get_json(url, timeout, max_body)
    }
}

fn eth_reply(result: Result<Answer, CallError>, max_body: u64) -> Result<eth::HttpReply, String> {
    match result {
        Ok(a) => Ok(eth::HttpReply { status: a.status, body: a.body, retry_after: a.retry_after }),
        Err(CallError::TooLarge { .. }) => Err(format!("reading the body (at most {max_body} bytes): over the limit")),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
pub(crate) mod tests;
