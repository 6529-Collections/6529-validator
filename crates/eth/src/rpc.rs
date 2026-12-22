//! A JSON-RPC 2.0 client over any [`Transport`]: batching, retries with
//! backoff, a rate limit per server, a random mix of the healthy servers,
//! and failover across them.
//!
//! Servers supply data, never evidence (P27 §3.1, §3.3): agreement between
//! them proves nothing, so failover exists for availability only. Every
//! answer the scan uses is checked against an authenticated header before
//! it counts, and an answer that fails a check moves the request to the
//! next server ([`RpcClient::first_ok`]).
//!
//! # The mix
//!
//! Each request goes to a server drawn at random from the healthy ones
//! ([`RpcClient::order`], D154), each with a chance in proportion to its
//! rate, so the traffic, and what any one provider learns about the
//! validator (P53 §11.1), is spread across all of them. A server marked
//! [`Endpoint::primary`] (the operator's own node) is asked first while
//! it is healthy. A server that fails a request or a check rests for a
//! while ([`BACKOFF_BASE`], doubling up to [`BACKOFF_MAX`]) and is asked
//! only after the healthy ones; one success makes it healthy again. Calls
//! that belong together need no single server: a block's header and its
//! receipts may come from two servers, since each answer is checked on its
//! own. Each server keeps its own rate limit.
//!
//! # Retries
//!
//! What is retried on the same server: a transport failure (timeout,
//! connection), HTTP 429 and 5xx, and JSON-RPC errors that say the server
//! is busy (rate limits, timeouts), unless the failure took longer than
//! [`RetryPolicy::slow_failure`]. What is not: such a slow failure (a
//! timeout, a 504 after a minute), any other HTTP status, a malformed
//! answer, and any other JSON-RPC error, which the caller sees and may
//! take to the next server. A method a server reports missing
//! (-32601) is remembered, and later calls skip that server for it.
//!
//! # Batch sizes
//!
//! A server may refuse a batch for its size, with any HTTP status or a
//! JSON-RPC error ("Batch of more than 3 requests are not allowed on free
//! plan", "too many RPC calls in batch request"). That is not a busy
//! server, so it is not retried as one: the batch is halved and sent
//! again, down to single calls, and the size that worked is kept for the
//! server ([`RpcClient::batch_size`]). A single call is sent as a plain
//! request, not a batch of one; a refusal then is a real failure.
//!
//! # Retry-After
//!
//! A worker waits out a server's Retry-After up to
//! [`RetryPolicy::max_retry_after`] (60 seconds by default). Other workers
//! for this endpoint respect the same deadline, including those already
//! queued for the rate limit. During the full requested wait
//! [`RpcClient::order`] puts the endpoint last. Unreadable advice
//! keeps it out of use for this client's lifetime.
//!
//! # Accepted data
//!
//! Each server's share ([`RpcClient::share`]) counts its traffic, errors
//! and retries included, for diagnostics, and apart from it the calls
//! whose answers passed the checks of the read that asked for them
//! ([`ServerShare::accepted`]): those of a [`RpcClient::first_ok`] whose
//! `f` succeeded on that server, and those a caller checked itself
//! ([`RpcClient::note_accepted`]). A server that answered only errors, or
//! answers that failed a check, has none; the data source names the server
//! with the most (D159, B113/ETH-02).
//!
//! # Response sizes
//!
//! Every exchange reads at most the endpoint's
//! [`Endpoint::max_response_bytes`] (by default
//! [`crate::transport::MAX_BODY_BYTES`]), counted after content decoding; a
//! batch whose calls each have a cap ([`RpcClient::batch_on_capped`]) reads
//! at most the sum of them. Sizes are counted from the bodies as received,
//! per method ([`RpcStats`]). An answer within its limit is still refused
//! when its parsed form would take more than [`PARSE_MEMORY_FACTOR`] times
//! its size in memory ([`parse_answer`]), and a call's result is moved out
//! of the answer, never copied.

use crate::error::{Error, Result};
use crate::mix::{weighted_order, Rng};
use crate::transport::{Transport, MAX_BODY_BYTES};
use serde_json::{json, Map, Value};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// One JSON-RPC server.
#[derive(Debug, Clone, PartialEq)]
pub struct Endpoint {
    /// A short name for logs and errors.
    pub name: String,
    /// The URL calls are POSTed to.
    pub url: String,
    /// The most calls a second this client sends the server; a batch of n
    /// calls counts n. It is also the server's weight in the mix.
    pub calls_per_second: f64,
    /// The most calls in one batch, before any refusal shrinks it.
    pub max_batch: usize,
    /// The timeout of one HTTP exchange.
    pub timeout: Duration,
    /// Whether to fetch headers with `eth_getHeaderByNumber` rather than
    /// `eth_getBlockByNumber(n, false)` ([`crate::api::headers`]).
    pub header_method: bool,
    /// The most bytes one answer may have.
    pub max_response_bytes: u64,
    /// Asked before the mix while healthy, in the configured order: the
    /// operator's own node, whose answers stay on the operator's machines.
    pub primary: bool,
}

impl Endpoint {
    /// A server with conservative defaults: 10 calls a second, batches of
    /// at most 25, a 60-second timeout, headers by `eth_getBlockByNumber`,
    /// answers of at most [`MAX_BODY_BYTES`], in the mix.
    #[must_use]
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        Endpoint {
            name: name.into(),
            url: url.into(),
            calls_per_second: 10.0,
            max_batch: 25,
            timeout: Duration::from_secs(60),
            header_method: false,
            max_response_bytes: MAX_BODY_BYTES,
            primary: false,
        }
    }

    /// Fetches headers with `eth_getHeaderByNumber`.
    #[must_use]
    pub fn with_header_method(mut self) -> Self {
        self.header_method = true;
        self
    }

    /// Sets the rate limit, in calls a second.
    #[must_use]
    pub fn with_rate(mut self, calls_per_second: f64) -> Self {
        self.calls_per_second = calls_per_second;
        self
    }

    /// Sets the largest batch.
    #[must_use]
    pub fn with_batch(mut self, max_batch: usize) -> Self {
        self.max_batch = max_batch.max(1);
        self
    }

    /// Sets the timeout of one exchange.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the largest answer.
    #[must_use]
    pub fn with_max_response(mut self, bytes: u64) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// Asks this server before the mix while it is healthy
    /// ([`Endpoint::primary`]).
    #[must_use]
    pub fn as_primary(mut self) -> Self {
        self.primary = true;
        self
    }
}

/// Retries of transient failures on one server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Tries per request, the first included.
    pub attempts: u32,
    /// The delay before the first retry; it doubles each time.
    pub base_delay: Duration,
    /// The longest delay.
    pub max_delay: Duration,
    /// The longest `Retry-After` a worker waits out; a longer one puts the
    /// server in a cooldown and the request fails over.
    pub max_retry_after: Duration,
    /// A transient failure that took longer than this is not tried again
    /// on the same server: the caller fails over (a server that timed out,
    /// or answered 504 after a minute, would cost the scan that again).
    pub slow_failure: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        RetryPolicy {
            attempts: 4,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(8),
            max_retry_after: Duration::from_secs(60),
            slow_failure: Duration::from_secs(10),
        }
    }
}

/// Legacy one-hour cooldown constant retained for API compatibility.
/// Provider advice is now respected for the full requested interval.
pub const MAX_COOLDOWN: Duration = Duration::from_secs(3_600);

/// How long a server rests after its first failure: it is asked only after
/// the healthy servers until then. Each further failure doubles it, up to
/// [`BACKOFF_MAX`]; a success ends it.
pub const BACKOFF_BASE: Duration = Duration::from_secs(10);

/// The longest rest a server's failures give it.
pub const BACKOFF_MAX: Duration = Duration::from_secs(600);

/// One call of a batch.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    /// The method.
    pub method: String,
    /// Its parameters, a JSON array.
    pub params: Value,
}

impl Call {
    /// A call of `method` with `params`.
    #[must_use]
    pub fn new(method: &str, params: Value) -> Self {
        Call { method: method.to_string(), params }
    }
}

/// Traffic counters, for the measurements of P53 §11.2.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpcStats {
    /// HTTP exchanges, retries included.
    pub requests: u64,
    /// JSON-RPC calls answered.
    pub calls: u64,
    /// Response body bytes after content decoding.
    pub bytes: u64,
    /// Exchanges or calls sent again after a transient failure.
    pub retries: u64,
    /// Calls refused at once because their server was cooling down.
    pub cooled: u64,
    /// Batches a server refused for their size, sent again smaller.
    pub shrunk: u64,
    /// Per method: calls and the body bytes of batches holding only that
    /// method (mixed batches are counted under `"(mixed)"`).
    pub per_method: BTreeMap<String, (u64, u64)>,
}

/// One server's share of the traffic ([`RpcClient::share`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ServerShare {
    /// HTTP exchanges sent to it, retries included.
    pub requests: u64,
    /// JSON-RPC calls it answered with JSON, errors and retries included:
    /// traffic, for diagnostics.
    pub calls: u64,
    /// Calls whose answers passed the checks of the read that asked for
    /// them, since the client was built: the data it supplied.
    pub accepted: u64,
    /// Requests or checks it failed ([`RpcClient::note_failure`]).
    pub failures: u64,
    /// The largest batch it takes now ([`RpcClient::batch_size`]).
    pub batch: usize,
}

struct EndpointState {
    endpoint: Endpoint,
    next_free: Mutex<Instant>,
    cooldown_until: Arc<crate::transport::ProviderWait>,
    /// The end of the rest its failures gave it.
    backoff_until: Mutex<Option<Instant>>,
    unsupported: Mutex<BTreeSet<String>>,
    /// Failures since its last success.
    failures: AtomicU32,
    /// The largest batch it has not refused.
    batch: AtomicUsize,
    requests: AtomicU64,
    answered: AtomicU64,
    accepted: AtomicU64,
    failed: AtomicU64,
    /// The last request's outcome: `None` before the first, else `Ok` or
    /// the failure in words.
    last: Mutex<Option<core::result::Result<(), String>>>,
}

/// What a client knows of one server's recent answers, for a status page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointHealth {
    /// It was asked at least once.
    pub asked: bool,
    /// The last request failed, in these words (the transport's, the HTTP
    /// status and body, or the server's own error).
    pub last_error: Option<String>,
    /// Requests or checks failed in a row since its last good answer.
    pub failures: u32,
    /// It is cooling down after a `Retry-After`.
    pub cooling: bool,
}

/// A JSON-RPC client over several servers.
pub struct RpcClient {
    transport: Arc<dyn Transport>,
    endpoints: Vec<EndpointState>,
    retry: RetryPolicy,
    stats: Mutex<RpcStats>,
    rng: Rng,
    /// [`RpcClient::with_rpc_errors_as_answers`].
    errors_answer: bool,
}

thread_local! {
    /// The [`RpcClient::first_ok`] reads under way on this thread,
    /// innermost last: the client's address, the endpoint, and the calls
    /// it has answered for the read so far.
    static OPEN_READS: RefCell<Vec<(usize, usize, u64)>> = const { RefCell::new(Vec::new()) };
}

/// One [`RpcClient::first_ok`] read of one endpoint, open on this thread
/// while its `f` runs: it counts the calls the endpoint answers for it, so
/// that only those of the read that passed are accepted. Other threads'
/// calls to the same endpoint count for their own reads.
struct OpenRead;

impl OpenRead {
    fn new(client: &RpcClient, ep: usize) -> OpenRead {
        OPEN_READS.with(|r| r.borrow_mut().push((std::ptr::from_ref(client) as usize, ep, 0)));
        OpenRead
    }

    /// Counts `calls` answered by `client`'s endpoint `ep` for the
    /// innermost open read of it on this thread, if there is one.
    fn count(client: &RpcClient, ep: usize, calls: u64) {
        let me = std::ptr::from_ref(client) as usize;
        OPEN_READS.with(|r| {
            if let Some(e) = r.borrow_mut().iter_mut().rev().find(|e| e.0 == me && e.1 == ep) {
                e.2 = e.2.saturating_add(calls);
            }
        });
    }

    /// The calls answered for this read so far.
    fn answered(&self) -> u64 {
        OPEN_READS.with(|r| r.borrow().last().map_or(0, |e| e.2))
    }
}

impl Drop for OpenRead {
    fn drop(&mut self) {
        OPEN_READS.with(|r| r.borrow_mut().pop());
    }
}

/// What one exchange gave.
enum Exchanged {
    /// The answer, parsed (HTTP 200).
    Answer(Value),
    /// The server refused a batch for its size (with any HTTP status).
    TooLarge(Error),
}

/// What one batch exchange gave.
enum BatchReply {
    /// One answer per call, in the calls' order.
    Answers(Vec<Result<Value>>),
    /// The server refused the whole batch for its size.
    TooLarge(Error),
}

/// JSON-RPC error codes and messages that mean "busy, try again".
fn is_transient(code: i64, message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    matches!(code, -32005 | 429)
        || m.contains("rate limit")
        || m.contains("too many requests")
        || m.contains("timed out")
        || m.contains("timeout")
        || m.contains("try again")
        || m.contains("temporarily")
        || m.contains("capacity")
}

/// Whether a server's message refuses a batch for its size, as public
/// servers word it: "Batch of more than 3 requests are not allowed on free
/// plan" (dRPC, with HTTP 500), "too many RPC calls in batch request"
/// (Flashbots), "Batch too large: maximum allowed is 10 requests per batch"
/// (Nodies), "batch size exceeds the limit". A rate limit that mentions
/// batches is a busy server, not this.
#[must_use]
pub fn is_batch_refusal(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("batch")
        && !m.contains("rate limit")
        && [
            "too large",
            "too big",
            "too many",
            "more than",
            "exceed",
            "maximum",
            "max ",
            "limit",
            "not allowed",
            "not supported",
            "size",
        ]
        .iter()
        .any(|w| m.contains(w))
}

/// The server's words in a refusal of a batch for its size, found in a
/// reply body of any status: the error of an object or of a batch's items,
/// or the start of a body that is not JSON.
fn batch_refusal_in(body: &[u8]) -> Option<String> {
    let message = |v: &Value| v.pointer("/error/message").and_then(Value::as_str).map(str::to_string);
    let messages: Vec<String> = match parse_answer(body) {
        Ok(Value::Array(items)) => items.iter().take(8).filter_map(message).collect(),
        Ok(v) => message(&v).into_iter().collect(),
        Err(_) => vec![String::from_utf8_lossy(&body[..body.len().min(512)]).into_owned()],
    };
    messages.into_iter().find(|m| is_batch_refusal(m))
}

const METHOD_NOT_FOUND: i64 = -32601;
/// Bytes a batch answer adds around each result: the JSON-RPC envelope.
const ENVELOPE_BYTES: u64 = 256;

impl RpcClient {
    /// A client over `endpoints`, mixed at random while healthy
    /// ([`RpcClient::order`]).
    ///
    /// # Errors
    ///
    /// [`Error::Config`] if there is no endpoint or a rate is not positive.
    pub fn new(transport: Arc<dyn Transport>, endpoints: Vec<Endpoint>, retry: RetryPolicy) -> Result<Self> {
        Self::new_with_waits(transport, endpoints, retry, &mut crate::transport::ProviderWaits::default())
    }

    /// Build a client sharing the source's provider advice for identical URLs.
    /// This does not transfer the calling profile or transport between clients.
    ///
    /// # Errors
    ///
    /// As for [`Self::new`].
    pub fn new_with_waits(
        transport: Arc<dyn Transport>,
        endpoints: Vec<Endpoint>,
        retry: RetryPolicy,
        waits: &mut crate::transport::ProviderWaits,
    ) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(Error::Config("no JSON-RPC endpoint".into()));
        }
        if let Some(e) =
            endpoints.iter().find(|e| e.calls_per_second.partial_cmp(&0.0) != Some(core::cmp::Ordering::Greater))
        {
            return Err(Error::Config(format!("{}: the rate must be positive", e.name)));
        }
        let now = Instant::now();
        Ok(RpcClient {
            transport,
            endpoints: endpoints
                .into_iter()
                .map(|endpoint| EndpointState {
                    batch: AtomicUsize::new(endpoint.max_batch.max(1)),
                    cooldown_until: waits.endpoint(&endpoint.url),
                    endpoint,
                    next_free: Mutex::new(now),
                    backoff_until: Mutex::new(None),
                    unsupported: Mutex::new(BTreeSet::new()),
                    failures: AtomicU32::new(0),
                    requests: AtomicU64::new(0),
                    answered: AtomicU64::new(0),
                    accepted: AtomicU64::new(0),
                    failed: AtomicU64::new(0),
                    last: Mutex::new(None),
                })
                .collect(),
            retry,
            stats: Mutex::new(RpcStats::default()),
            rng: Rng::new(),
            errors_answer: false,
        })
    }

    /// This client with a server's JSON-RPC error reply taken as an answer
    /// in [`RpcClient::first_ok`]: the read goes on to the next server, but
    /// only a transport failure (a timeout, a refused connection, an HTTP
    /// status that isn't 200) makes a server rest. For calls whose errors
    /// the caller chose, as a node's prove routes do for whoever asks: a
    /// pruning node's "missing trie node" for an old block's `eth_getProof`
    /// says nothing of the server's health. A client for the node's own
    /// reads keeps the default, in which an error reply rests the server
    /// too.
    #[must_use]
    pub fn with_rpc_errors_as_answers(mut self) -> RpcClient {
        self.errors_answer = true;
        self
    }

    /// The number of endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Always false: a client has at least one endpoint.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }

    /// The endpoint at `index`.
    #[must_use]
    pub fn endpoint(&self, index: usize) -> &Endpoint {
        &self.endpoints[index].endpoint
    }

    /// The traffic so far.
    #[must_use]
    pub fn stats(&self) -> RpcStats {
        self.stats.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Endpoint `ep`'s share of the traffic so far.
    #[must_use]
    pub fn share(&self, ep: usize) -> ServerShare {
        let s = &self.endpoints[ep];
        ServerShare {
            requests: s.requests.load(Ordering::Relaxed),
            calls: s.answered.load(Ordering::Relaxed),
            accepted: s.accepted.load(Ordering::Relaxed),
            failures: s.failed.load(Ordering::Relaxed),
            batch: self.batch_size(ep),
        }
    }

    /// The body bytes received so far for batches of `method` alone.
    #[must_use]
    pub fn method_bytes(&self, method: &str) -> u64 {
        self.stats.lock().ok().and_then(|s| s.per_method.get(method).map(|m| m.1)).unwrap_or(0)
    }

    /// Whether `method` is still believed available on endpoint `ep`.
    #[must_use]
    pub fn supports(&self, ep: usize, method: &str) -> bool {
        self.endpoints[ep].unsupported.lock().map(|u| !u.contains(method)).unwrap_or(true)
    }

    /// The largest batch endpoint `ep` takes: its configured
    /// [`Endpoint::max_batch`] until it refuses one for its size, then the
    /// size that worked.
    #[must_use]
    pub fn batch_size(&self, ep: usize) -> usize {
        self.endpoints[ep].batch.load(Ordering::Relaxed).max(1)
    }

    /// How long endpoint `ep` still cools down after a Retry-After.
    #[must_use]
    pub fn cooldown(&self, ep: usize) -> Option<Duration> {
        self.endpoints[ep].cooldown_until.remaining()
    }

    /// How long endpoint `ep` still rests after its failures.
    #[must_use]
    pub fn backoff(&self, ep: usize) -> Option<Duration> {
        let until = (*self.endpoints[ep].backoff_until.lock().ok()?)?;
        until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
    }

    /// Endpoint indexes in the order the next request tries them: the
    /// healthy [`Endpoint::primary`] servers in the configured order, then
    /// the other healthy ones in a fresh random order, each drawn with a
    /// chance in proportion to its rate (D154); then those resting after a
    /// failure, fewest failures first; then those cooling down after a
    /// `Retry-After`.
    #[must_use]
    pub fn order(&self) -> Vec<usize> {
        let (mut primary, mut mixed, mut resting, mut cooling) = (vec![], vec![], vec![], vec![]);
        for (i, s) in self.endpoints.iter().enumerate() {
            if self.cooldown(i).is_some() {
                cooling.push(i);
            } else if self.backoff(i).is_some() {
                resting.push(i);
            } else if s.endpoint.primary {
                primary.push(i);
            } else {
                mixed.push((i, s.endpoint.calls_per_second));
            }
        }
        resting.sort_by_key(|&i| (self.endpoints[i].failures.load(Ordering::Relaxed), i));
        primary.extend(weighted_order(&self.rng, &mixed));
        primary.extend(resting);
        primary.extend(cooling);
        primary
    }

    /// The servers to share out work of `method` among now: a healthy
    /// primary one (the operator's own node) alone while there is one, else
    /// every healthy server that has it, in [`RpcClient::order`]'s order;
    /// without any, the first of that order.
    #[must_use]
    pub fn healthy(&self, method: &str) -> Vec<usize> {
        let ok: Vec<usize> = self
            .order()
            .into_iter()
            .filter(|&i| self.supports(i, method) && self.cooldown(i).is_none() && self.backoff(i).is_none())
            .collect();
        let primary: Vec<usize> = ok.iter().copied().filter(|&i| self.endpoints[i].endpoint.primary).take(1).collect();
        match (primary.is_empty(), ok.is_empty()) {
            (false, _) => primary,
            (true, false) => ok,
            (true, true) => vec![self.pick(method)],
        }
    }

    /// The server for the next request of `method`: the first of
    /// [`RpcClient::order`] that has it.
    #[must_use]
    pub fn pick(&self, method: &str) -> usize {
        self.order().into_iter().find(|&ep| self.supports(ep, method)).unwrap_or(0)
    }

    /// What this client knows of endpoint `ep`'s recent answers.
    #[must_use]
    pub fn health(&self, ep: usize) -> EndpointHealth {
        let state = &self.endpoints[ep];
        let last = state.last.lock().map(|l| l.clone()).unwrap_or(None);
        EndpointHealth {
            asked: last.is_some(),
            last_error: last.and_then(core::result::Result::err),
            failures: state.failures.load(Ordering::Relaxed),
            cooling: self.cooldown(ep).is_some(),
        }
    }

    /// Records that endpoint `ep` failed a request or a check: it rests,
    /// [`BACKOFF_BASE`] after a first failure, twice as long after each
    /// further one, at most [`BACKOFF_MAX`].
    pub fn note_failure(&self, ep: usize) {
        let s = &self.endpoints[ep];
        s.failed.fetch_add(1, Ordering::Relaxed);
        let n = s.failures.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        let rest = BACKOFF_BASE.saturating_mul(1u32 << (n - 1).min(16)).min(BACKOFF_MAX);
        if let Ok(mut until) = s.backoff_until.lock() {
            *until = Some(Instant::now() + rest);
        }
    }

    /// Records that `calls` calls endpoint `ep` answered passed the checks
    /// of the read that asked for them ([`ServerShare::accepted`]), for a
    /// caller that checks answers outside [`RpcClient::first_ok`].
    pub fn note_accepted(&self, ep: usize, calls: u64) {
        self.endpoints[ep].accepted.fetch_add(calls, Ordering::Relaxed);
    }

    /// Records that endpoint `ep` served a request that passed its checks:
    /// it is healthy again.
    pub fn note_success(&self, ep: usize) {
        let s = &self.endpoints[ep];
        s.failures.store(0, Ordering::Relaxed);
        if let Ok(mut until) = s.backoff_until.lock() {
            *until = None;
        }
    }

    /// Runs `f` on each endpoint in [`RpcClient::order`] that supports
    /// `method`, until one returns `Ok`: the failover for reads whose
    /// answer is checked inside `f`. A schema pause or an invalid input
    /// stops at once, since no other server can change it. The calls `f`
    /// had answered on the endpoint it returned `Ok` for are accepted
    /// ([`ServerShare::accepted`]); those of the endpoints that failed are
    /// not.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`] with every endpoint's failure.
    pub fn first_ok<T>(&self, what: &str, method: &str, mut f: impl FnMut(usize) -> Result<T>) -> Result<T> {
        let mut attempts = Vec::new();
        for ep in self.order() {
            if !self.supports(ep, method) {
                attempts.push(format!("{}: no {method}", self.endpoints[ep].endpoint.name));
                continue;
            }
            let (result, answered) = {
                let read = OpenRead::new(self, ep);
                let result = f(ep);
                (result, read.answered())
            };
            match result {
                Ok(v) => {
                    self.note_success(ep);
                    self.note_accepted(ep, answered);
                    return Ok(v);
                }
                Err(e) if e.is_schema_pause() || matches!(e, Error::InputInvalid(_) | Error::Config(_)) => {
                    return Err(e)
                }
                Err(e) => {
                    if !self.errors_answer || matches!(e, Error::Transport { .. }) {
                        self.note_failure(ep);
                    }
                    attempts.push(e.to_string());
                }
            }
        }
        Err(Error::Unavailable { what: what.to_string(), attempts })
    }

    /// One call on endpoint `ep`, with retries of transient failures.
    ///
    /// # Errors
    ///
    /// [`Error::Transport`], [`Error::Rpc`] or [`Error::BadAnswer`].
    pub fn call_on(&self, ep: usize, method: &str, params: Value) -> Result<Value> {
        let name = self.endpoints[ep].endpoint.name.clone();
        let limit = self.endpoints[ep].endpoint.max_response_bytes;
        let mut attempt = 0;
        loop {
            let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
            let reply = match self.exchange(ep, &body, 1, method, limit)? {
                Exchanged::Answer(v) => v,
                Exchanged::TooLarge(e) => return Err(e),
            };
            match parse_single(&name, method, reply) {
                Err(Error::Rpc { code, ref message, .. })
                    if is_transient(code, message) && attempt + 1 < self.retry.attempts =>
                {
                    attempt += 1;
                    self.count_retry();
                    self.sleep_backoff(attempt, None);
                }
                Err(Error::Rpc { code: METHOD_NOT_FOUND, message, .. }) => {
                    self.mark_unsupported(ep, method);
                    return Err(Error::Rpc {
                        endpoint: name,
                        method: method.to_string(),
                        code: METHOD_NOT_FOUND,
                        message,
                    });
                }
                other => return other,
            }
        }
    }

    /// A batch on endpoint `ep`, split into the endpoint's largest batches
    /// ([`RpcClient::batch_size`]) and sent in order. Calls that fail with a
    /// transient error are sent again, up to the retry policy's attempts. A
    /// batch the server refuses for its size is halved and sent again, down
    /// to single calls, and the smaller size is kept. The result has one
    /// entry per call, in the calls' order.
    ///
    /// # Errors
    ///
    /// An error for the whole batch when an exchange fails or its answer is
    /// not a well-formed batch answer.
    pub fn batch_on(&self, ep: usize, calls: &[Call]) -> Result<Vec<Result<Value>>> {
        let caps = vec![self.endpoints[ep].endpoint.max_response_bytes; calls.len()];
        self.batch_on_capped(ep, calls, &caps)
    }

    /// [`RpcClient::batch_on`] where each call's result may take at most
    /// `caps[i]` bytes: each exchange reads at most the sum of its calls'
    /// caps and their envelopes. An exchange of several calls never reads
    /// more than the endpoint's [`Endpoint::max_response_bytes`]; an
    /// exchange of one call reads up to that call's own cap, even above it,
    /// since the caller derives the cap from authenticated data (a block's
    /// gas use, [`crate::api::receipts_cap`]): a block whose honest receipts
    /// outgrow the endpoint's limit can still be read, alone.
    ///
    /// # Errors
    ///
    /// As [`RpcClient::batch_on`]; [`Error::Config`] if `caps` and `calls`
    /// differ in length.
    pub fn batch_on_capped(&self, ep: usize, calls: &[Call], caps: &[u64]) -> Result<Vec<Result<Value>>> {
        if caps.len() != calls.len() {
            return Err(Error::Config("one cap per call".into()));
        }
        let ceiling = self.endpoints[ep].endpoint.max_response_bytes;
        let mut out: Vec<Option<Result<Value>>> = (0..calls.len()).map(|_| None).collect();
        let mut pending: Vec<usize> = (0..calls.len()).collect();
        let mut attempt = 0;
        while !pending.is_empty() {
            let mut retry = Vec::new();
            let mut pos = 0;
            while pos < pending.len() {
                let end = pending.len().min(pos + self.batch_size(ep));
                let chunk: Vec<usize> = pending[pos..end].to_vec();
                let limit = chunk
                    .iter()
                    .map(|&i| caps[i].saturating_add(ENVELOPE_BYTES))
                    .fold(ENVELOPE_BYTES, u64::saturating_add);
                let limit = if chunk.len() == 1 { limit } else { limit.min(ceiling) };
                let answers = match self.batch_exchange(ep, calls, &chunk, limit)? {
                    BatchReply::Answers(a) => a,
                    BatchReply::TooLarge(e) => {
                        // The same calls go again, in smaller batches.
                        self.shrink_batch(ep, chunk.len(), e)?;
                        continue;
                    }
                };
                pos = end;
                let mut again = Vec::new();
                for (&i, answer) in chunk.iter().zip(answers) {
                    match answer {
                        // Some servers answer the calls past their limit
                        // with a refusal each.
                        Err(Error::Rpc { ref message, .. }) if chunk.len() > 1 && is_batch_refusal(message) => {
                            again.push(i);
                        }
                        Err(Error::Rpc { code, ref message, .. })
                            if is_transient(code, message) && attempt + 1 < self.retry.attempts =>
                        {
                            retry.push(i);
                        }
                        Err(Error::Rpc { code: METHOD_NOT_FOUND, .. }) => {
                            self.mark_unsupported(ep, &calls[i].method);
                            out[i] = Some(answer);
                        }
                        a => out[i] = Some(a),
                    }
                }
                if !again.is_empty() {
                    let e = Error::Rpc {
                        endpoint: self.endpoints[ep].endpoint.name.clone(),
                        method: calls[again[0]].method.clone(),
                        code: 0,
                        message: "calls of a batch refused for its size".into(),
                    };
                    self.shrink_batch(ep, chunk.len(), e)?;
                    pending.splice(pos..pos, again);
                }
            }
            if retry.is_empty() {
                break;
            }
            attempt += 1;
            self.count_retry();
            self.sleep_backoff(attempt, None);
            pending = retry;
        }
        Ok(out.into_iter().map(|a| a.expect("every call answered or retried")).collect())
    }

    /// Endpoint `ep` refused a batch of `size` calls for its size: its
    /// batches are halved from now on. A refusal of a single call is the
    /// failure `e`.
    fn shrink_batch(&self, ep: usize, size: usize, e: Error) -> Result<()> {
        if size <= 1 {
            return Err(e);
        }
        let half = (size / 2).max(1);
        let _ = self.endpoints[ep].batch.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| Some(b.min(half)));
        if let Ok(mut s) = self.stats.lock() {
            s.shrunk += 1;
        }
        Ok(())
    }

    /// [`RpcClient::call_on`] with failover: the first endpoint whose
    /// answer is not an error. Only for calls whose answer is checked by
    /// the caller or is a hint.
    ///
    /// # Errors
    ///
    /// [`Error::Unavailable`].
    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.first_ok(method, method, |ep| self.call_on(ep, method, params.clone()))
    }

    fn mark_unsupported(&self, ep: usize, method: &str) {
        if let Ok(mut u) = self.endpoints[ep].unsupported.lock() {
            u.insert(method.to_string());
        }
    }

    fn count_retry(&self) {
        if let Ok(mut s) = self.stats.lock() {
            s.retries += 1;
        }
    }

    /// One exchange for the calls at `indexes`: a plain call for one, a
    /// batch with ids 0..n for several.
    fn batch_exchange(&self, ep: usize, calls: &[Call], indexes: &[usize], limit: u64) -> Result<BatchReply> {
        let name = self.endpoints[ep].endpoint.name.clone();
        if let [i] = indexes {
            let call = &calls[*i];
            let body = json!({"jsonrpc": "2.0", "id": 0, "method": call.method, "params": call.params});
            return Ok(match self.exchange(ep, &body, 1, &call.method, limit)? {
                Exchanged::Answer(v) => BatchReply::Answers(vec![parse_single(&name, &call.method, v)]),
                Exchanged::TooLarge(e) => BatchReply::TooLarge(e),
            });
        }
        let body: Vec<Value> = indexes
            .iter()
            .enumerate()
            .map(|(id, &i)| json!({"jsonrpc": "2.0", "id": id, "method": calls[i].method, "params": calls[i].params}))
            .collect();
        let first = &calls[indexes[0]].method;
        let label = if indexes.iter().all(|&i| &calls[i].method == first) { first.as_str() } else { "(mixed)" };
        let reply = match self.exchange(ep, &Value::Array(body), indexes.len(), label, limit)? {
            Exchanged::Answer(v) => v,
            Exchanged::TooLarge(e) => return Ok(BatchReply::TooLarge(e)),
        };
        let items = match reply {
            Value::Array(items) => items,
            Value::Object(m) => {
                // A server that refuses the whole batch answers with one error.
                return match rpc_error(&name, label, &m) {
                    Some(e) if matches!(&e, Error::Rpc { message, .. } if is_batch_refusal(message)) => {
                        Ok(BatchReply::TooLarge(e))
                    }
                    Some(e) => Err(e),
                    None => Err(Error::bad(&name, "a batch answered by an object")),
                };
            }
            _ => return Err(Error::bad(&name, "a batch answer that is not an array")),
        };
        if items.len() != indexes.len() {
            return Err(Error::bad(&name, format!("{} answers to a batch of {}", items.len(), indexes.len())));
        }
        let mut by_id: Vec<Option<Result<Value>>> = (0..indexes.len()).map(|_| None).collect();
        for item in items {
            let Value::Object(mut m) = item else {
                return Err(Error::bad(&name, "a batch answer item is not an object"));
            };
            let id = m
                .get("id")
                .and_then(Value::as_u64)
                .filter(|&id| (id as usize) < indexes.len())
                .ok_or_else(|| Error::bad(&name, "a batch answer item with a missing or unknown id"))?
                as usize;
            if by_id[id].is_some() {
                return Err(Error::bad(&name, format!("two answers with id {id}")));
            }
            let method = &calls[indexes[id]].method;
            by_id[id] = Some(match rpc_error(&name, method, &m) {
                Some(e) => Err(e),
                // Moved out, not copied: the answers are the bulk of the
                // body.
                None => m.remove("result").ok_or_else(|| Error::bad(&name, format!("{method}: no result"))),
            });
        }
        let answers: Vec<Result<Value>> =
            by_id.into_iter().map(|a| a.expect("ids are distinct and in range")).collect();
        // Every call refused for the batch's size: the batch was.
        let refused = |a: &Result<Value>| matches!(a, Err(Error::Rpc { message, .. }) if is_batch_refusal(message));
        if let Some(Err(e)) = answers.first() {
            if answers.iter().all(refused) {
                return Ok(BatchReply::TooLarge(e.clone()));
            }
        }
        Ok(BatchReply::Answers(answers))
    }

    /// [`RpcClient::exchange_once`], its outcome kept for
    /// [`RpcClient::health`]. A server cooling down is not asked, so that
    /// refusal is not its outcome.
    fn exchange(&self, ep: usize, body: &Value, calls: usize, label: &str, limit: u64) -> Result<Exchanged> {
        let mut asked = false;
        let r = self.exchange_once(ep, body, calls, label, limit, &mut asked);
        if asked {
            if let Ok(mut last) = self.endpoints[ep].last.lock() {
                *last = Some(r.as_ref().map(|_| ()).map_err(ToString::to_string));
            }
        }
        r
    }

    fn ready_to_send(&self, ep: usize, pace: impl FnOnce()) -> Result<()> {
        let check = || {
            if let Some(left) = self.cooldown(ep) {
                if let Ok(mut s) = self.stats.lock() {
                    s.cooled += 1;
                }
                return Err(Error::Transport {
                    endpoint: self.endpoints[ep].endpoint.name.clone(),
                    reason: crate::transport::ProviderWait::reason(left),
                });
            }
            Ok(())
        };
        check()?;
        pace();
        // Another worker can receive a refusal while this one waits.
        check()
    }

    /// Sends one JSON body of `calls` calls, waiting for the rate limit and
    /// retrying transport failures, 429 and 5xx; returns the parsed answer.
    /// A server cooling down is not asked at all. A batch refused for its
    /// size, with any status, is not retried.
    fn exchange_once(
        &self,
        ep: usize,
        body: &Value,
        calls: usize,
        label: &str,
        limit: u64,
        asked: &mut bool,
    ) -> Result<Exchanged> {
        let state = &self.endpoints[ep];
        let name = &state.endpoint.name;
        let bytes = serde_json::to_vec(body).map_err(|e| Error::Config(format!("encoding a request: {e}")))?;
        let mut attempt = 0;
        loop {
            self.ready_to_send(ep, || self.wait_turn(ep, calls))?;
            *asked = true;
            let sent = Instant::now();
            let result = self.transport.post_json(&state.endpoint.url, &bytes, state.endpoint.timeout, limit);
            if let Ok(reply) = &result {
                // Publish before any early return, including a batch refusal.
                state.cooldown_until.observe(reply.retry_after);
            }
            let slow = sent.elapsed() > self.retry.slow_failure;
            if let Ok(mut s) = self.stats.lock() {
                s.requests += 1;
            }
            state.requests.fetch_add(1, Ordering::Relaxed);
            let (transient, error, retry_after) = match result {
                Err(e) => (true, Error::Transport { endpoint: name.clone(), reason: e }, None),
                Ok(reply) if reply.body.len() as u64 > limit => (
                    false,
                    Error::bad(name, format!("an answer of {} bytes, more than the {limit} allowed", reply.body.len())),
                    None,
                ),
                Ok(reply) if reply.status == 200 => match parse_answer(&reply.body) {
                    Ok(v) => {
                        if let Ok(mut s) = self.stats.lock() {
                            s.calls += calls as u64;
                            s.bytes += reply.body.len() as u64;
                            let e = s.per_method.entry(label.to_string()).or_default();
                            e.0 += calls as u64;
                            e.1 += reply.body.len() as u64;
                        }
                        state.answered.fetch_add(calls as u64, Ordering::Relaxed);
                        OpenRead::count(self, ep, calls as u64);
                        return Ok(Exchanged::Answer(v));
                    }
                    // A truncated body is worth one more try; a member named
                    // twice, or values too dense to read, is not.
                    Err(e) => (!e.is_data(), Error::bad(name, format!("not JSON: {e}")), None),
                },
                Ok(reply) => {
                    if calls > 1 {
                        let words = batch_refusal_in(&reply.body)
                            .or_else(|| (reply.status == 413).then(|| "the request is too large".to_string()));
                        if let Some(words) = words {
                            return Ok(Exchanged::TooLarge(Error::Transport {
                                endpoint: name.clone(),
                                reason: format!("HTTP {}: a batch of {calls} refused: {words}", reply.status),
                            }));
                        }
                    }
                    let transient = reply.status == 429 || reply.status >= 500;
                    let text = String::from_utf8_lossy(&reply.body[..reply.body.len().min(200)]).into_owned();
                    let error =
                        Error::Transport { endpoint: name.clone(), reason: format!("HTTP {}: {text}", reply.status) };
                    (transient, error, reply.retry_after)
                }
            };
            if retry_after == Some(Duration::MAX) {
                return Err(Error::Transport {
                    endpoint: name.clone(),
                    reason: format!("{error}, invalid Retry-After, endpoint held"),
                });
            }
            if let Some(wait) = retry_after.filter(|w| *w > self.retry.max_retry_after) {
                // Not waited out here: the server cools down, and the
                // caller's failover moves the request elsewhere.
                return Err(Error::Transport {
                    endpoint: name.clone(),
                    reason: format!(
                        "{error}; Retry-After {} s, longer than the {} s this client waits",
                        wait.as_secs(),
                        self.retry.max_retry_after.as_secs()
                    ),
                });
            }
            attempt += 1;
            // A slow failure is not sent to the same server again: the
            // caller's failover tries another one first.
            if !transient || slow || attempt >= self.retry.attempts {
                return Err(error);
            }
            self.count_retry();
            self.sleep_backoff(attempt, retry_after);
        }
    }

    /// Reserves `calls` calls of the endpoint's rate and sleeps until they
    /// may be sent.
    fn wait_turn(&self, ep: usize, calls: usize) {
        let state = &self.endpoints[ep];
        let cost = Duration::from_secs_f64(calls as f64 / state.endpoint.calls_per_second);
        let start = {
            let mut next = match state.next_free.lock() {
                Ok(n) => n,
                Err(p) => p.into_inner(),
            };
            let now = Instant::now();
            let start = (*next).max(now);
            *next = start + cost;
            start
        };
        let now = Instant::now();
        if start > now {
            std::thread::sleep(start - now);
        }
    }

    /// Exponential backoff with jitter, at least `floor` (a `Retry-After`
    /// no longer than the policy's maximum).
    fn sleep_backoff(&self, attempt: u32, floor: Option<Duration>) {
        let exp = self.retry.base_delay.saturating_mul(1u32 << attempt.min(16).saturating_sub(1));
        let capped = exp.min(self.retry.max_delay);
        // Jitter of up to a quarter of the delay.
        let jitter = capped.mul_f64(self.rng.unit() / 4.0);
        let floor = floor.unwrap_or_default().min(self.retry.max_retry_after);
        std::thread::sleep((capped + jitter).max(floor));
    }
}

/// The JSON-RPC error of an answer object, if it has one.
fn rpc_error(endpoint: &str, method: &str, m: &Map<String, Value>) -> Option<Error> {
    let e = m.get("error")?;
    let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
    let message = e.get("message").and_then(Value::as_str).unwrap_or("").to_string();
    Some(Error::Rpc { endpoint: endpoint.to_string(), method: method.to_string(), code, message })
}

/// The result of a single call's answer, moved out of it, not copied: an
/// answer may be tens of megabytes.
fn parse_single(endpoint: &str, method: &str, reply: Value) -> Result<Value> {
    let Value::Object(mut m) = reply else {
        return Err(Error::bad(endpoint, format!("{method}: the answer is not an object")));
    };
    if let Some(e) = rpc_error(endpoint, method, &m) {
        return Err(e);
    }
    m.remove("result").ok_or_else(|| Error::bad(endpoint, format!("{method}: no result")))
}

/// A JSON-RPC QUANTITY for a block number.
#[must_use]
pub fn quantity(n: u64) -> Value {
    Value::String(format!("0x{n:x}"))
}

/// Bytes of memory a parsed answer may take for each byte of its text
/// (security review M8). Reading JSON into a `serde_json::Value` costs a
/// 32-byte slot per value, a map entry per member and the text of every
/// string. An honest answer is hex strings in objects: the estimate of the
/// recorded mainnet answers is 1.9 to 4.4 times their size (headers are
/// the densest), and what they take, measured, about 2.4 times
/// (`tests/parse_memory.rs`); `[0,0,0,â€¦]` would take 32 times. An answer
/// whose estimate is above this factor is refused before any `Value` is
/// built.
pub const PARSE_MEMORY_FACTOR: u64 = 6;

/// The memory any answer may take regardless of its size: small answers
/// are never refused for their shape.
pub const PARSE_MEMORY_FLOOR: u64 = 1024 * 1024;

/// What the estimate charges: a value's slot in its array (a `Vec` that
/// may have doubled), and a member's map entry with its key's text.
const SLOT_COST: u64 = 64;
const MEMBER_COST: u64 = 128;
/// The key under which `serde_json` (feature `arbitrary_precision`, which
/// the workspace enables) hands a number to a visitor.
const NUMBER_TOKEN: &str = "$serde_json::private::Number";

/// The memory budget of parsing `len` bytes of JSON.
#[must_use]
pub fn parse_budget(len: usize) -> u64 {
    (len as u64).saturating_mul(PARSE_MEMORY_FACTOR).max(PARSE_MEMORY_FLOOR)
}

/// An answer's body as JSON, read as `serde_json` reads it except that an
/// object naming one member twice is refused, and so is a body whose
/// parsed form would take more than [`parse_budget`] bytes of memory.
///
/// P26 Â§3.2 writes each value of a JSON input, such as
/// an `eth_getLogs` answer, one way: a document with a member named twice
/// is no input at all, and keeping either copy would let two readers see
/// different logs. So it is a malformed answer here, as any text that is
/// not JSON. The members and the memory are checked in a pass of their own
/// ([`check_answer`]), which keeps nothing and stops as soon as the budget
/// is spent, before `serde_json` reads the body as it always has.
///
/// # Errors
///
/// `serde_json`'s error for a text that is not JSON, names a member twice
/// or would take too much memory (a data error: `is_data()`).
pub fn parse_answer(body: &[u8]) -> core::result::Result<Value, serde_json::Error> {
    check_answer(body, true)?;
    serde_json::from_slice::<Value>(body)
}

/// The pass of [`parse_answer`] alone: `body` is one JSON value, its
/// parsed form fits [`parse_budget`], and with `unique_members` no object
/// names a member twice. Nothing is kept. For callers that hand the text
/// to another parser, such as the light client's.
///
/// # Errors
///
/// As [`parse_answer`].
pub fn check_answer(body: &[u8], unique_members: bool) -> core::result::Result<(), serde_json::Error> {
    let budget = std::cell::Cell::new(parse_budget(body.len()));
    let mut de = serde_json::Deserializer::from_slice(body);
    let check = Check { budget: &budget, unique_members };
    serde::de::DeserializeSeed::deserialize(check, &mut de)?;
    de.end()
}

/// One JSON value, checked and charged to the budget; nothing is kept but
/// the keys of the object being read.
#[derive(Clone, Copy)]
struct Check<'b> {
    budget: &'b std::cell::Cell<u64>,
    unique_members: bool,
}

impl Check<'_> {
    fn charge<E: serde::de::Error>(&self, bytes: u64) -> core::result::Result<(), E> {
        match self.budget.get().checked_sub(bytes) {
            Some(left) => {
                self.budget.set(left);
                Ok(())
            }
            None => Err(E::custom("the answer would take too much memory to read: its values are too dense")),
        }
    }
}

impl<'de> serde::de::DeserializeSeed<'de> for Check<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> core::result::Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for Check<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a JSON value whose objects name each member once")
    }

    fn visit_bool<E>(self, _: bool) -> core::result::Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> core::result::Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> core::result::Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> core::result::Result<(), E> {
        Ok(())
    }

    fn visit_str<E: serde::de::Error>(self, s: &str) -> core::result::Result<(), E> {
        self.charge(s.len() as u64)
    }

    fn visit_unit<E>(self) -> core::result::Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> core::result::Result<(), A::Error> {
        loop {
            self.charge(SLOT_COST)?;
            if seq.next_element_seed(self)?.is_none() {
                return Ok(());
            }
        }
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> core::result::Result<(), A::Error> {
        let mut seen = BTreeSet::new();
        let mut first = true;
        while let Some(key) = map.next_key::<String>()? {
            if std::mem::take(&mut first) && key == NUMBER_TOKEN {
                // A number: its digits are kept as text.
                map.next_value_seed(self)?;
                continue;
            }
            self.charge(MEMBER_COST + key.len() as u64)?;
            map.next_value_seed(self)?;
            if !self.unique_members {
                continue;
            }
            if seen.contains(&key) {
                return Err(serde::de::Error::custom(format!("the member {key:?} is named twice")));
            }
            seen.insert(key);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_wait_keeps_advertised_time_beyond_one_hour_without_sleep() {
        for wait in [Duration::from_secs(3700), Duration::from_secs(10801), Duration::MAX] {
            let client = wait_client(429, Some(wait));
            assert!(client.call_on(0, "test", json!([])).is_err());
            assert!(client.cooldown(0).unwrap() > Duration::from_secs(3600));
            assert!(client.call_on(0, "test", json!([])).is_err());
            assert_eq!(client.stats().requests, 1);
            assert_eq!(client.call_on(1, "test", json!([])).unwrap(), json!(7));
        }
    }

    // A deterministic direct or relay carrier. Every invocation is counted.
    struct ScopedRoute {
        relay: bool,
        calls: AtomicUsize,
    }

    impl Transport for ScopedRoute {
        fn post_json(&self, url: &str, _: &[u8], _: Duration, _: u64) -> std::result::Result<crate::HttpReply, String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            if url == "https://same.example/one" {
                return Ok(crate::HttpReply {
                    status: 429,
                    body: Vec::new(),
                    retry_after: Some(Duration::from_secs(86400)),
                });
            }
            Ok(crate::HttpReply {
                status: 200,
                body: br#"{"jsonrpc":"2.0","id":1,"result":7}"#.to_vec(),
                retry_after: None,
            })
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> std::result::Result<crate::HttpReply, String> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            Ok(crate::HttpReply { status: 503, body: Vec::new(), retry_after: Some(Duration::MAX) })
        }
        fn via_tor(&self, _: &str) -> Option<bool> {
            Some(self.relay)
        }
    }

    fn scoped_route(relay: bool) -> Arc<ScopedRoute> {
        Arc::new(ScopedRoute { relay, calls: AtomicUsize::new(0) })
    }

    #[test]
    fn provider_wait_shares_aliases_in_both_directions_and_rechecks_queued_work() {
        for relay in [false, true] {
            let mut waits = crate::transport::ProviderWaits::default();
            let first = scoped_route(relay);
            let second = scoped_route(!relay);
            let connect = |route: Arc<ScopedRoute>, name: &str, s: &mut crate::transport::ProviderWaits| {
                RpcClient::new_with_waits(
                    route,
                    vec![
                        Endpoint::new(name, "https://same.example/one"),
                        Endpoint::new("second", "https://same.example/two"),
                    ],
                    RetryPolicy { attempts: 1, ..RetryPolicy::default() },
                    s,
                )
                .unwrap()
            };
            let calling = connect(first.clone(), "execution", &mut waits);
            let queued = connect(second.clone(), "logs", &mut waits);
            let personal = connect(second.clone(), "execution", &mut crate::transport::ProviderWaits::default());
            drop(waits);
            assert_eq!(first.via_tor(""), Some(relay));
            assert_eq!(second.via_tor(""), Some(!relay));
            assert!(queued
                .ready_to_send(0, || {
                    assert!(calling.call_on(0, "test", json!([])).is_err());
                })
                .is_err());
            assert!(queued.call_on(0, "test", json!([])).is_err());
            assert_eq!(first.calls.load(Ordering::Relaxed), 1);
            assert_eq!(second.calls.load(Ordering::Relaxed), 0);
            assert!(queued.health(0).cooling);
            assert!(!queued.health(0).asked);
            assert!(queued.cooldown(0).unwrap() > Duration::from_secs(10800));
            assert_eq!(queued.call_on(1, "test", json!([])).unwrap(), json!(7));
            assert!(!personal.health(0).cooling);
            assert!(personal.call_on(0, "test", json!([])).is_err());
            assert_eq!(second.calls.load(Ordering::Relaxed), 2);
        }
    }

    #[test]
    fn provider_wait_checkpoint_subset_keeps_the_source_wait_in_both_directions() {
        use crate::beacon::{BeaconClient, BeaconEndpoint};
        for asks_first in [false, true] {
            let a = scoped_route(false);
            let b = scoped_route(true);
            let ep = || BeaconEndpoint::new("second", "https://same.example/one");
            let main =
                BeaconClient::new(a.clone(), vec![BeaconEndpoint::new("first", "https://same.example/two"), ep()])
                    .unwrap();
            let other = BeaconClient::new_with_waits(b.clone(), vec![ep()], &mut main.provider_waits()).unwrap();
            let (sender, blocked, id, j) = if asks_first { (&main, &other, 1, 0) } else { (&other, &main, 0, 1) };
            assert!(sender.get(id, "/health").is_err());
            assert!(blocked.get(j, "/head").is_err());
            assert!(blocked.health(j).cooling && !blocked.health(j).asked);
            assert!(!main.health(0).cooling);
            let fresh = BeaconClient::new_with_waits(a.clone(), vec![ep()], &mut main.provider_waits()).unwrap();
            assert!(fresh.get(0, "/status").is_err());
            assert_eq!(a.calls.load(Ordering::Relaxed) + b.calls.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn provider_wait_cross_role_exact_url_only() {
        use crate::beacon::{BeaconClient, BeaconEndpoint};
        let mut waits = crate::transport::ProviderWaits::default();
        let direct = scoped_route(false);
        let relay = scoped_route(true);
        let b = BeaconClient::new_with_waits(
            direct.clone(),
            vec![BeaconEndpoint::new("beacon", "https://same.example/one")],
            &mut waits,
        )
        .unwrap();
        let r = RpcClient::new_with_waits(
            relay.clone(),
            vec![Endpoint::new("rpc", "https://same.example/one"), Endpoint::new("rpc2", "https://other.example/one")],
            RetryPolicy::default(),
            &mut waits,
        )
        .unwrap();
        assert!(b.get(0, "/status").is_err());
        assert_eq!(r.cooldown(0), Some(Duration::MAX));
        assert!(r.call_on(0, "test", json!([])).is_err());
        assert_eq!(relay.calls.load(Ordering::Relaxed), 0);
        assert_eq!(r.call_on(1, "test", json!([])).unwrap(), json!(7));
        assert_eq!(relay.calls.load(Ordering::Relaxed), 1);
    }

    struct Refusal(u16, Option<Duration>);

    impl Transport for Refusal {
        fn post_json(&self, url: &str, _: &[u8], _: Duration, _: u64) -> std::result::Result<crate::HttpReply, String> {
            let (status, body, retry_after) = if url.ends_with("/busy") {
                (self.0, b"batch size exceeded".to_vec(), self.1)
            } else {
                (200, br#"{"jsonrpc":"2.0","id":1,"result":7}"#.to_vec(), None)
            };
            Ok(crate::HttpReply { status, body, retry_after })
        }

        fn get_json(&self, _: &str, _: Duration, _: u64) -> std::result::Result<crate::HttpReply, String> {
            panic!("unexpected GET")
        }
    }

    fn wait_client(status: u16, delay: Option<Duration>) -> RpcClient {
        let endpoints = vec![
            Endpoint::new("busy", "https://one.example/busy"),
            Endpoint::new("other", "https://two.example/other"),
        ];
        let policy = RetryPolicy { attempts: 1, ..RetryPolicy::default() };
        RpcClient::new(Arc::new(Refusal(status, delay)), endpoints, policy).unwrap()
    }

    #[test]
    fn provider_wait_rechecks_a_queued_call_and_preserves_the_actual_refusal() {
        let client = wait_client(429, Some(Duration::from_secs(30)));
        let queued = client.ready_to_send(0, || {
            assert!(client.call_on(0, "test", json!([])).is_err());
        });
        assert!(queued.is_err());
        assert!(client.call_on(0, "test", json!([])).is_err());
        assert!(client.health(0).last_error.unwrap().contains("HTTP 429"));
        assert!(client.health(0).cooling);
        assert_eq!(client.stats().requests, 1);
        assert_eq!(client.stats().cooled, 2);
        assert_eq!(client.call_on(1, "test", json!([])).unwrap(), json!(7));
        assert!(!client.health(1).cooling);
        assert_eq!(client.stats().requests, 2);
    }

    #[test]
    fn provider_wait_blocks_smaller_batches_until_the_wait_ends() {
        let client = wait_client(413, Some(Duration::from_secs(121)));
        let calls = vec![Call::new("test", json!([])); 2];
        assert!(client.batch_on(0, &calls).is_err());
        assert_eq!(client.stats().requests, 1);
        assert_eq!(client.stats().shrunk, 1);
        assert_eq!(client.stats().cooled, 1);
        assert!(client.cooldown(0).is_some());
    }

    #[test]
    fn provider_wait_does_not_invent_a_delay_when_the_field_is_absent() {
        let client = wait_client(503, None);
        assert!(client.call_on(0, "test", json!([])).is_err());
        assert_eq!(client.cooldown(0), None);
        assert_eq!(client.stats().cooled, 0);
    }

    /// P26 Â§3.2 (vector format, "Types"): an object that names a member
    /// twice is no input document; every other answer reads as serde_json
    /// reads it.
    #[test]
    fn an_answer_naming_a_member_twice_is_refused() {
        let ok = br#"{"jsonrpc":"2.0","id":1,"result":[{"logIndex":"0x1","topics":["0xab"],"removed":false,"n":-7,"f":1.5,"x":null}]}"#;
        assert_eq!(parse_answer(ok).unwrap(), serde_json::from_slice::<Value>(ok).unwrap());
        for twice in [
            &br#"{"jsonrpc":"2.0","id":1,"result":[{"logIndex":"0x1","logIndex":"0x2"}]}"#[..],
            br#"{"result":1,"result":2}"#,
            br#"[{"a":{"b":1,"b":1}}]"#,
        ] {
            let err = parse_answer(twice).unwrap_err().to_string();
            assert!(err.contains("named twice"), "{err}");
        }
        assert!(parse_answer(b"{\"a\":1,}").is_err());
        assert!(parse_answer(b"NaN").is_err());
    }

    /// The estimate of `body`'s parsed size, with no budget.
    fn estimate(body: &[u8]) -> u64 {
        let budget = std::cell::Cell::new(u64::MAX);
        let mut de = serde_json::Deserializer::from_slice(body);
        serde::de::DeserializeSeed::deserialize(Check { budget: &budget, unique_members: true }, &mut de).unwrap();
        u64::MAX - budget.get()
    }

    /// The recorded mainnet answers (receipts, blocks with transactions,
    /// headers) as JSON-RPC answers.
    fn honest_answers() -> Vec<(String, Vec<u8>)> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        let mut out = Vec::new();
        for f in ["block-19185167", "block-26066231", "block-26192078", "block-26193736"] {
            let text = std::fs::read(dir.join(format!("{f}.json"))).unwrap();
            let v: Value = serde_json::from_slice(&text).unwrap();
            for part in ["receipts", "block", "header"] {
                let answer = json!({"jsonrpc": "2.0", "id": 1, "result": v[part]});
                out.push((format!("{f} {part}"), serde_json::to_vec(&answer).unwrap()));
            }
            // The receipts' logs as an `eth_getLogs` answer.
            let logs: Vec<Value> = v["receipts"]
                .as_array()
                .unwrap()
                .iter()
                .flat_map(|r| r["logs"].as_array().cloned().unwrap_or_default())
                .collect();
            let answer = json!({"jsonrpc": "2.0", "id": 1, "result": logs});
            out.push((format!("{f} logs"), serde_json::to_vec(&answer).unwrap()));
        }
        for f in ["floors-26165481", "floors-26194440"] {
            let text = std::fs::read(dir.join(format!("{f}.json"))).unwrap();
            let v: Value = serde_json::from_slice(&text).unwrap();
            for part in ["claim_proof", "instance_proof", "calls"] {
                let answer = json!({"jsonrpc": "2.0", "id": 1, "result": v[part]});
                out.push((format!("{f} {part}"), serde_json::to_vec(&answer).unwrap()));
            }
        }
        out
    }

    /// Security review M8: honest answers are estimated well inside the
    /// budget (about 2 to 4 times their size), so the factor refuses only
    /// dense shapes, never real data.
    #[test]
    fn honest_answers_fit_the_memory_budget_with_room() {
        for (name, body) in honest_answers() {
            let ratio = estimate(&body) as f64 / body.len() as f64;
            eprintln!("{name}: {} bytes, estimated {ratio:.2}x", body.len());
            assert!(ratio < PARSE_MEMORY_FACTOR as f64 * 0.75, "{name}: estimated {ratio:.2}x its size");
            // Above the floor too: the factor alone admits it.
            let budget = std::cell::Cell::new(body.len() as u64 * PARSE_MEMORY_FACTOR);
            let mut de = serde_json::Deserializer::from_slice(&body);
            serde::de::DeserializeSeed::deserialize(Check { budget: &budget, unique_members: true }, &mut de)
                .unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(parse_answer(&body).is_ok(), "{name}");
        }
    }

    /// Security review M8 (PoC `value_parse_amplifies_32x`): answers of
    /// dense small values, which a `Value` makes 20 to 40 times larger, are
    /// refused, as data errors (not worth a retry).
    #[test]
    fn dense_answers_are_refused() {
        let n = 2_000_000;
        let wrap = |inner: &str| {
            let items = vec![inner; n].join(",");
            format!(r#"{{"jsonrpc":"2.0","id":1,"result":[{items}]}}"#).into_bytes()
        };
        for inner in ["0", "[]", "{}", "\"\"", "null", "true", "[0]"] {
            let body = wrap(inner);
            let e = parse_answer(&body).unwrap_err();
            assert!(e.is_data() && e.to_string().contains("too much memory"), "{inner}: {e}");
            assert!(check_answer(&body, false).is_err(), "{inner}");
        }
        let members: Vec<String> = (0..n / 4).map(|i| format!("\"{i}\":0")).collect();
        let body = format!("{{{}}}", members.join(",")).into_bytes();
        assert!(parse_answer(&body).unwrap_err().to_string().contains("too much memory"));
        // Small answers of any shape are within the floor.
        assert!(parse_answer(&wrap("0")[..64]).is_err(), "truncated, not refused for memory");
        assert_eq!(parse_answer(br#"{"result":[0,0,0,0,0,0,0,0]}"#).unwrap()["result"].as_array().unwrap().len(), 8);
    }

    /// B66: how public servers word a refusal of a batch for its size, and
    /// what is not one.
    #[test]
    fn batch_refusals_are_told_from_other_errors() {
        for m in [
            "Batch of more than 3 requests are not allowed on free plan, to use this feature register paid account at drpc.org",
            "too many RPC calls in batch request",
            "Batch too large: maximum allowed is 10 requests per batch on your current plan. Split the batch",
            "batch size exceeds the limit",
            "Batch requests are not supported",
        ] {
            assert!(is_batch_refusal(m), "{m}");
        }
        for m in [
            "rate limit exceeded for batch requests",
            "header not found",
            "Too Many Requests",
            "execution reverted",
            "",
        ] {
            assert!(!is_batch_refusal(m), "{m}");
        }
        let drpc = br#"[{"id":0,"jsonrpc":"2.0","error":{"message":"Batch of more than 3 requests are not allowed on free plan","code":31}}]"#;
        assert!(batch_refusal_in(drpc).is_some());
        assert!(batch_refusal_in(br#"{"error":{"code":-32600,"message":"batch too large"}}"#).is_some());
        assert!(batch_refusal_in(b"<html>Batch size too large</html>").is_some());
        assert!(batch_refusal_in(b"busy").is_none());
        assert!(batch_refusal_in(br#"{"error":{"code":-32000,"message":"header not found"}}"#).is_none());
    }

    /// A result is moved out of its answer.
    #[test]
    fn results_are_moved_out_of_answers() {
        let v = json!({"jsonrpc": "2.0", "id": 1, "result": [1, 2, 3]});
        assert_eq!(parse_single("e", "m", v).unwrap(), json!([1, 2, 3]));
        let err = json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "x"}});
        assert!(matches!(parse_single("e", "m", err), Err(Error::Rpc { code: -32000, .. })));
        assert!(parse_single("e", "m", json!([1])).is_err());
        assert!(parse_single("e", "m", json!({"id": 1})).is_err());
    }
}
