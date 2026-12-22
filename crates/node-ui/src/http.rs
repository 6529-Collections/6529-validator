//! A small HTTP/1.1 layer: one request per connection, read with limits,
//! answered, closed. Enough for a page and an API on the operator's own
//! machine; nothing here is meant for the open internet (D120).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// The longest request head read (request line and headers).
pub const MAX_HEAD: usize = 16 * 1024;
/// The largest request body read (a control command; a grant's signature).
pub const MAX_BODY: usize = 64 * 1024;
/// The largest body of a document write (`POST /api/v1/chain/id/docs/...`,
/// [`body_limit`]): a document of up to 2 MiB in base64, and the JSON
/// around it.
pub const MAX_DOC_BODY: usize = 3 * 1024 * 1024;
/// The path every document write starts with.
const DOC_WRITES: &str = "/api/v1/chain/id/docs/";

/// The most body bytes a request may send: [`MAX_DOC_BODY`] for a POST
/// under the document routes, as its request line names it, [`MAX_BODY`]
/// for anything else. Who may write is checked once the request is read.
pub fn body_limit(method: &str, target: &str) -> usize {
    if method == "POST" && target.starts_with(DOC_WRITES) {
        MAX_DOC_BODY
    } else {
        MAX_BODY
    }
}
/// How long a client may take to send its whole request, however its bytes
/// trickle (conformance audit, C15.6: 64 trickling connections held every
/// thread for hours and the CLI's API answered 503).
pub const IO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long reading the request and writing the answer may take together,
/// the handler's time left out: a client that trickles its request, or reads
/// the answer a byte at a time, holds a thread no longer than this.
pub const ANSWER_DEADLINE: Duration = Duration::from_secs(20);
/// How long the handler may take before the client is answered 504 in
/// words. The handler's time counts toward no other limit: a grant
/// submitted under load (peers asked, the core's lock, writes to disk, a
/// publish) answers when it is done (the devnet's S10 H3 got zero bytes
/// when one budget of 20 seconds covered the whole connection). Longer than
/// any handler's own waits: a release check's two fetches of 60 seconds,
/// Tor's 60 for a new proxy, the peers' 30 for an account's grants. The
/// handler goes on past it; its answer is then logged as dropped.
pub const HANDLER_LIMIT: Duration = Duration::from_secs(180);
/// How long a refused request's remaining bytes are read away.
pub const DRAIN_DEADLINE: Duration = Duration::from_secs(2);
/// The two reads the desktop app checks the service by, identity and then
/// status, every 4 s while its window is open (app src/api.rs). A handler
/// of either that takes longer than [`SLOW_CHECK`] is logged, at most once
/// a minute ([`Throttle`]), so a holder's "not answering" can be told apart
/// from a validator that didn't run.
pub const CHECKED_BY_THE_APP: [&str; 2] = [crate::identity::PATH, "/api/v1/status"];
/// See [`CHECKED_BY_THE_APP`].
pub const SLOW_CHECK: Duration = Duration::from_secs(2);
/// The slow checks seen ([`slow_check`], [`flush_slow_checks`]).
static SLOW_CHECKS: std::sync::Mutex<Throttle> = std::sync::Mutex::new(Throttle::new());
const MAX_HEADERS: usize = 48;

/// One connection's limits. The server runs with [`Limits::SHIPPED`];
/// tests shorten them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Reading the whole request.
    pub read: Duration,
    /// The handler, before the client is answered 504.
    pub handler: Duration,
    /// Reading the request and writing the answer together: the read's time
    /// is taken off the write's.
    pub write: Duration,
}

impl Limits {
    /// [`IO_TIMEOUT`], [`HANDLER_LIMIT`] and [`ANSWER_DEADLINE`].
    pub const SHIPPED: Limits = Limits { read: IO_TIMEOUT, handler: HANDLER_LIMIT, write: ANSWER_DEADLINE };
}

/// The Content Security Policy of every answer (ARCHITECTURE.md §7.2).
pub const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; \
connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

/// A parsed request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// `GET`, `POST`, ...
    pub method: String,
    /// The path, percent-decoded, without the query.
    pub path: String,
    /// The query's pairs, percent-decoded, in order.
    pub query: Vec<(String, String)>,
    /// Headers with lower-case names, in order.
    pub headers: Vec<(String, String)>,
    /// The body (empty without `Content-Length`).
    pub body: Vec<u8>,
    /// The peer.
    pub peer: Option<SocketAddr>,
}

impl Request {
    /// The first header named `name` (lower case).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// The first query value named `name`.
    pub fn query(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// A cookie's value from the `Cookie` headers.
    pub fn cookie(&self, name: &str) -> Option<&str> {
        self.headers.iter().filter(|(k, _)| k == "cookie").flat_map(|(_, v)| v.split(';')).find_map(|pair| {
            let (k, v) = pair.trim().split_once('=')?;
            (k == name).then_some(v)
        })
    }
}

/// Why a request could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    /// The peer closed or timed out before a whole request arrived.
    Closed,
    /// The head is larger than [`MAX_HEAD`].
    HeadTooLarge,
    /// The body is larger than [`body_limit`] allows.
    BodyTooLarge,
    /// Malformed, or a feature this server refuses (chunked bodies).
    Bad(&'static str),
}

impl ReadError {
    /// The answer for it, if one is worth sending.
    pub fn response(&self) -> Option<Response> {
        match self {
            ReadError::Closed => None,
            ReadError::HeadTooLarge => Some(Response::text(431, "request head too large")),
            ReadError::BodyTooLarge => Some(Response::text(413, "request body too large")),
            ReadError::Bad(why) => Some(Response::text(400, why)),
        }
    }
}

/// Reads one request from `r`.
///
/// # Errors
///
/// [`ReadError`].
pub fn read_request(r: &mut impl Read, peer: Option<SocketAddr>) -> Result<Request, ReadError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(end) = find_head_end(&buf) {
            break end;
        }
        if buf.len() >= MAX_HEAD {
            return Err(ReadError::HeadTooLarge);
        }
        let n = match r.read(&mut chunk) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ReadError::Closed),
        };
        buf.extend_from_slice(&chunk[..n]);
    };
    if head_end > MAX_HEAD {
        return Err(ReadError::HeadTooLarge);
    }
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(&buf[..head_end]) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => return Err(ReadError::Bad("incomplete request head")),
        Err(httparse::Error::TooManyHeaders) => return Err(ReadError::HeadTooLarge),
        Err(_) => return Err(ReadError::Bad("malformed request")),
    }
    let method = parsed.method.ok_or(ReadError::Bad("no method"))?.to_string();
    let target = parsed.path.ok_or(ReadError::Bad("no path"))?;
    let mut hs = Vec::with_capacity(parsed.headers.len());
    for h in parsed.headers.iter() {
        let v = std::str::from_utf8(h.value).map_err(|_| ReadError::Bad("header is not UTF-8"))?;
        hs.push((h.name.to_ascii_lowercase(), v.trim().to_string()));
    }
    if hs.iter().any(|(k, _)| k == "transfer-encoding") {
        return Err(ReadError::Bad("chunked bodies are not accepted; send Content-Length"));
    }
    let lengths: Vec<&str> = hs.iter().filter(|(k, _)| k == "content-length").map(|(_, v)| v.as_str()).collect();
    let length = match lengths.as_slice() {
        [] => 0,
        [one] => one.parse::<usize>().map_err(|_| ReadError::Bad("bad Content-Length"))?,
        _ => return Err(ReadError::Bad("more than one Content-Length")),
    };
    if length > body_limit(&method, target) {
        return Err(ReadError::BodyTooLarge);
    }
    let mut body = buf[head_end..].to_vec();
    if body.len() > length {
        // A pipelined second request: this server answers one per connection.
        body.truncate(length);
    }
    while body.len() < length {
        let want = (length - body.len()).min(chunk.len());
        match r.read(&mut chunk[..want]) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ReadError::Closed),
        }
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if !path.starts_with('/') {
        return Err(ReadError::Bad("the path must start with /"));
    }
    let path = percent_decode(path).ok_or(ReadError::Bad("bad percent-encoding in the path"))?;
    if path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(ReadError::Bad("dot segments are not accepted"));
    }
    let query = parse_query(query).ok_or(ReadError::Bad("bad percent-encoding in the query"))?;
    Ok(Request { method, path, query, headers: hs, body, peer })
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// Percent-decodes `s` (and `+` stays `+`); `None` when malformed or not
/// UTF-8.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hi = (*b.get(i + 1)? as char).to_digit(16)?;
            let lo = (*b.get(i + 2)? as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn parse_query(q: &str) -> Option<Vec<(String, String)>> {
    let mut out = vec![];
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((percent_decode(&k.replace('+', " "))?, percent_decode(&v.replace('+', " "))?));
    }
    Some(out)
}

/// An answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// The status code.
    pub status: u16,
    /// `Content-Type`.
    pub content_type: &'static str,
    /// Headers beyond the ones every answer carries.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl Response {
    /// A plain-text answer.
    pub fn text(status: u16, body: &str) -> Self {
        Response {
            status,
            content_type: "text/plain; charset=utf-8",
            headers: vec![("Cache-Control".into(), "no-store".into())],
            body: body.as_bytes().to_vec(),
        }
    }

    /// A JSON answer, never cached.
    pub fn json<T: serde::Serialize>(status: u16, value: &T) -> Self {
        match serde_json::to_vec(value) {
            Ok(body) => Response {
                status,
                content_type: "application/json",
                headers: vec![("Cache-Control".into(), "no-store".into())],
                body,
            },
            Err(_) => Response::text(500, "could not encode the answer"),
        }
    }

    /// `{"error": message}` with `status`.
    pub fn error(status: u16, message: &str) -> Self {
        Response::json(status, &serde_json::json!({ "error": message }))
    }

    /// A redirect (303 See Other) to a path on this server.
    pub fn see_other(location: &str) -> Self {
        let mut r = Response::text(303, "");
        r.headers.push(("Location".into(), location.into()));
        r
    }

    /// Adds a header.
    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// The whole answer as bytes: the status line, the headers every answer
    /// carries, this one's own, and the body (none for `HEAD`).
    pub fn to_bytes(&self, head_only: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 768);
        out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status)).as_bytes());
        let fixed = [
            ("Content-Type", self.content_type),
            ("Content-Security-Policy", CSP),
            ("X-Content-Type-Options", "nosniff"),
            ("X-Frame-Options", "DENY"),
            ("Referrer-Policy", "no-referrer"),
            ("Cross-Origin-Opener-Policy", "same-origin"),
            ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
            // No DNS lookup of a link's host before it is pressed (release
            // notes name other sites): a lookup would leave Tor.
            ("X-DNS-Prefetch-Control", "off"),
            ("Connection", "close"),
        ];
        for (k, v) in fixed {
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        for (k, v) in &self.headers {
            // A header value never carries a line break (no response splitting).
            let v: String = v.chars().filter(|c| *c != '\r' && *c != '\n').collect();
            out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
        }
        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", self.body.len()).as_bytes());
        if !head_only {
            out.extend_from_slice(&self.body);
        }
        out
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        303 => "See Other",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// A reader that gives up once a deadline passes, whatever the pace of the
/// bytes: a client sending one byte every few seconds cannot hold a thread.
struct Deadline<'a> {
    inner: &'a mut TcpStream,
    until: Instant,
}

impl Read for Deadline<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "request deadline"));
        }
        let _ = self.inner.set_read_timeout(Some(left));
        self.inner.read(buf)
    }
}

/// Writes all of `bytes` before `until`, in pieces, so a client that reads
/// slowly cannot stretch one answer past its deadline.
fn write_until(stream: &mut TcpStream, bytes: &[u8], until: Instant) -> io::Result<()> {
    for chunk in bytes.chunks(16 * 1024) {
        let mut rest = chunk;
        while !rest.is_empty() {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "answer deadline"));
            }
            stream.set_write_timeout(Some(left.min(IO_TIMEOUT)))?;
            match stream.write(rest) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "closed")),
                Ok(n) => rest = &rest[n..],
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    stream.flush()
}

/// Reads one request from `stream`, answers it with `handle`, and closes,
/// within [`Limits::SHIPPED`].
pub fn serve_connection(stream: TcpStream, handle: impl FnOnce(&Request) -> Response + Send) {
    serve_connection_with(stream, Limits::SHIPPED, handle);
}

/// [`serve_connection`] within `limits`. The request is read within
/// `limits.read`, and the answer written within what is left of
/// `limits.write` once it is ready. The handler runs on a thread of its own,
/// and its time counts toward neither: past `limits.handler` the client is answered 504 in
/// words while the handler goes on, and a handler that panics is answered
/// 500. After a whole request the client never reads zero bytes.
///
/// Each answer not written, and each handler's answer dropped, is logged as
/// a warning with the method, the path and the handler's time. Never the
/// query, the headers or the body: a login link's token is in the query,
/// the CLI's in a header, and a grant's signature in the body.
pub fn serve_connection_with(mut stream: TcpStream, limits: Limits, handle: impl FnOnce(&Request) -> Response + Send) {
    let start = Instant::now();
    let _ = stream.set_read_timeout(Some(limits.read));
    let _ = stream.set_write_timeout(Some(limits.write.min(IO_TIMEOUT)));
    let _ = stream.set_nodelay(true);
    let peer = stream.peer_addr().ok();
    let read = read_request(&mut Deadline { inner: &mut stream, until: start + limits.read }, peer);
    // What the read took comes off the write.
    let write = limits.write.saturating_sub(start.elapsed());
    match read {
        Ok(req) => {
            answer(&mut stream, &req, Limits { write, ..limits }, handle);
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
        Err(e) => {
            if let Some(resp) = e.response() {
                if let Err(w) = write_until(&mut stream, &resp.to_bytes(false), Instant::now() + write) {
                    tracing::warn!("the refusal {} {} was not written: {w}", resp.status, reason(resp.status));
                }
            }
            let _ = stream.shutdown(std::net::Shutdown::Write);
            // The client may still be sending what was refused: read it away
            // (briefly, boundedly, under one deadline) so closing does not
            // reset the connection before the answer is read.
            let mut sink = [0u8; 4096];
            let mut left = 4 * MAX_BODY;
            let mut r = Deadline { inner: &mut stream, until: Instant::now() + DRAIN_DEADLINE };
            while left > 0 {
                match r.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => left = left.saturating_sub(n),
                }
            }
        }
    }
}

/// Runs `handle` on a thread of its own and writes what comes of it: its
/// answer, a 500 if it panicked, or a 504 once `limits.handler` passes. The
/// connection's thread waits for the handler to end in every case, so a
/// handler that never ends holds one of the server's connections
/// (`MAX_ACTIVE`), as it did on the connection's own thread.
fn answer(stream: &mut TcpStream, req: &Request, limits: Limits, handle: impl FnOnce(&Request) -> Response + Send) {
    let head_only = req.method == "HEAD";
    let began = Instant::now();
    let send = |stream: &mut TcpStream, resp: &Response, took: Duration| {
        if let Err(e) = write_until(stream, &resp.to_bytes(head_only), Instant::now() + limits.write) {
            tracing::warn!(
                "the answer {} to {} was not written: {e}; its handler took {}",
                resp.status,
                shown(req),
                secs(took)
            );
        }
    };
    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<std::thread::Result<Response>>(1);
        let spawned = std::thread::Builder::new().name("node-ui handler".into()).spawn_scoped(scope, move || {
            let _ = tx.send(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(req))));
        });
        if let Err(e) = spawned {
            // Nothing was done, so the client may send it again.
            tracing::warn!("{}: no thread could start for its handler ({e}); answered 503", shown(req));
            send(stream, &Response::text(503, "busy; try again").with_header("Retry-After", "5"), Duration::ZERO);
            return;
        }
        match rx.recv_timeout(limits.handler) {
            Ok(Ok(resp)) => {
                let took = began.elapsed();
                // The shared lock only for a slow check by the app.
                if took > SLOW_CHECK && CHECKED_BY_THE_APP.contains(&req.path.as_str()) {
                    let line = slow_check(
                        &mut SLOW_CHECKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
                        req,
                        resp.status,
                        took,
                        Instant::now(),
                    );
                    if let Some(line) = line {
                        tracing::warn!("{line}");
                    }
                }
                send(stream, &resp, took);
            }
            Ok(Err(_)) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                let took = began.elapsed();
                tracing::warn!("{}: its handler failed after {}; answered 500", shown(req), secs(took));
                send(stream, &in_words(req, 500, FAILED.into()), took);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                tracing::warn!(
                    "{}: its handler has run for {} without an answer; answered 504, and the handler goes on",
                    shown(req),
                    secs(began.elapsed())
                );
                send(stream, &in_words(req, 504, overrun(limits.handler)), began.elapsed());
                // The client has its answer now, not when the handler ends.
                let _ = stream.shutdown(std::net::Shutdown::Write);
                let late = rx.recv();
                let took = secs(began.elapsed());
                let limit = secs(limits.handler);
                match late {
                    Ok(Ok(resp)) => tracing::warn!(
                        "the answer {} to {} was dropped: its handler took {took}, past the limit of {limit}, and \
                         the client had been answered 504",
                        resp.status,
                        shown(req)
                    ),
                    _ => tracing::warn!(
                        "{}: its handler failed after {took}, past the limit of {limit}; the client had been \
                         answered 504",
                        shown(req)
                    ),
                }
            }
        }
    });
}

/// A log line for something that can come many times a second: the first
/// at once, then at most one a [`Throttle::EVERY`], with how many came
/// since the last line and the slowest; what came within the minute is
/// said once it has passed, even when nothing more comes
/// ([`Throttle::flush`]).
#[derive(Debug, Default)]
pub(crate) struct Throttle {
    said: Option<Instant>,
    held: u64,
    slowest: Duration,
}

/// What a [`Throttle`] line says: how many came since the last line, this
/// one included, and the slowest of them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Held {
    pub count: u64,
    pub slowest: Duration,
}

impl Throttle {
    /// At most one line this often.
    pub(crate) const EVERY: Duration = Duration::from_secs(60);

    pub(crate) const fn new() -> Throttle {
        Throttle { said: None, held: 0, slowest: Duration::ZERO }
    }

    /// Whether a line was said before.
    pub(crate) fn said_before(&self) -> bool {
        self.said.is_some()
    }

    /// One more at `now`, that took `took`: what to say now, if a line is
    /// due.
    pub(crate) fn hit(&mut self, now: Instant, took: Duration) -> Option<Held> {
        self.held += 1;
        self.slowest = self.slowest.max(took);
        if self.said.is_some_and(|t| now.saturating_duration_since(t) < Self::EVERY) {
            return None;
        }
        Some(self.take(now))
    }

    /// What came since the last line, once the minute after it has passed.
    pub(crate) fn flush(&mut self, now: Instant) -> Option<Held> {
        let due = self.held > 0 && self.said.is_some_and(|t| now.saturating_duration_since(t) >= Self::EVERY);
        due.then(|| self.take(now))
    }

    fn take(&mut self, now: Instant) -> Held {
        self.said = Some(now);
        let h = Held { count: self.held, slowest: self.slowest };
        self.held = 0;
        self.slowest = Duration::ZERO;
        h
    }
}

/// The log line for one of the app's checks ([`CHECKED_BY_THE_APP`]) that
/// took longer than [`SLOW_CHECK`], when `seen` lets one be said now;
/// `None` for any other request, or a quick one.
fn slow_check(seen: &mut Throttle, req: &Request, status: u16, took: Duration, now: Instant) -> Option<String> {
    if took <= SLOW_CHECK || !CHECKED_BY_THE_APP.contains(&req.path.as_str()) {
        return None;
    }
    let held = seen.hit(now, took)?;
    let mut line = format!("{}: answered {status} after {}, more than {}", shown(req), secs(took), secs(SLOW_CHECK));
    if held.count > 1 {
        line.push_str(&format!(
            "; {} more of the app's checks (identity, status) took that long since the last such line (the \
             slowest of all, {})",
            held.count - 1,
            secs(held.slowest)
        ));
    }
    Some(line)
}

/// The slow checks held since the last line, once the minute after it has
/// passed: the server's accept loop asks every second.
pub(crate) fn flush_slow_checks(now: Instant) -> Option<String> {
    let held = SLOW_CHECKS.lock().unwrap_or_else(std::sync::PoisonError::into_inner).flush(now)?;
    Some(format!(
        "{} more of the app's checks (identity, status) took more than {} since the last such line, the slowest {}",
        held.count,
        secs(SLOW_CHECK),
        secs(held.slowest)
    ))
}

/// A 500's words: the handler panicked.
const FAILED: &str = "The validator failed while answering this. Its log has the details.";

/// A 504's words: the handler ran past `limit` and goes on, so what was
/// asked can still happen.
fn overrun(limit: Duration) -> String {
    format!(
        "The validator worked on this for {} without finishing, and it goes on by itself. It may have gone \
         through. Look again in a minute.",
        span(limit)
    )
}

/// `words` as the route's clients read an error: `{"error": words}` under
/// `/api/`, plain text for the page itself.
fn in_words(req: &Request, status: u16, words: String) -> Response {
    if req.path.starts_with("/api/") {
        Response::error(status, &words)
    } else {
        Response::text(status, &words)
    }
}

/// `3 minutes`, `90 seconds`, `1 second`.
fn span(d: Duration) -> String {
    let s = d.as_secs().max(1);
    match (s % 60, s / 60) {
        (0, 1) => "1 minute".into(),
        (0, m) => format!("{m} minutes"),
        _ if s == 1 => "1 second".into(),
        _ => format!("{s} seconds"),
    }
}

/// `21.0 s`.
fn secs(d: Duration) -> String {
    format!("{:.1} s", d.as_secs_f64())
}

/// `POST /api/v1/control` for the log: the method and the path, without the
/// query, cut to 120 characters, with no control character (the path is
/// percent-decoded, so `%0A` would start a line of its own).
fn shown(req: &Request) -> String {
    let path: String = req.path.chars().filter(|c| !c.is_control()).take(120).collect();
    format!("{} {path}", req.method)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> Result<Request, ReadError> {
        read_request(&mut raw.as_bytes(), None)
    }

    #[test]
    fn a_get_with_a_query_and_cookies() {
        let r = parse(
            "GET /api/v1/cycles?from=20730&to=20740&x=a%20b HTTP/1.1\r\nHost: 127.0.0.1:27183\r\n\
             Cookie: a=1; validator_session_27183=abc\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/api/v1/cycles");
        assert_eq!(r.query("from"), Some("20730"));
        assert_eq!(r.query("x"), Some("a b"));
        assert_eq!(r.header("host"), Some("127.0.0.1:27183"));
        assert_eq!(r.cookie("validator_session_27183"), Some("abc"));
        assert_eq!(r.cookie("missing"), None);
    }

    /// The log names a request by its method and path only: a one-time
    /// link's token, in the query, never reaches it (0.30's check).
    #[test]
    fn the_log_never_holds_a_links_token() {
        let r = parse("GET /login?token=0f3a9c&next=/awards/send HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(r.query("token"), Some("0f3a9c"));
        assert_eq!(shown(&r), "GET /login");
    }

    #[test]
    fn a_post_body_is_read_to_its_length() {
        let body = r#"{"command":"pause_signing"}"#;
        let raw = format!("POST /api/v1/control HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let r = parse(&raw).unwrap();
        assert_eq!(r.body, body.as_bytes());
    }

    /// A document write may send up to 3 MiB; every other request, a
    /// document read among them, 64 KiB.
    #[test]
    fn a_document_write_may_send_a_larger_body() {
        assert_eq!(body_limit("POST", "/api/v1/chain/id/docs/statement"), MAX_DOC_BODY);
        assert_eq!(body_limit("POST", "/api/v1/chain/id/docs/profile"), MAX_DOC_BODY);
        assert_eq!(body_limit("DELETE", "/api/v1/chain/id/docs/statement"), MAX_BODY);
        assert_eq!(body_limit("POST", "/api/v1/chain/id/draft"), MAX_BODY);
        assert_eq!(body_limit("POST", "/api/v1/control"), MAX_BODY);
        let head = "POST /api/v1/chain/id/docs/profile HTTP/1.1\r\nContent-Length:";
        assert_eq!(parse(&format!("{head} {}\r\n\r\n", MAX_DOC_BODY + 1)), Err(ReadError::BodyTooLarge));
        let body = "x".repeat(MAX_BODY + 1);
        assert_eq!(parse(&format!("{head} {}\r\n\r\n{body}", body.len())).unwrap().body.len(), MAX_BODY + 1);
        let other = format!("POST /api/v1/chain/id/draft HTTP/1.1\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        assert_eq!(parse(&other), Err(ReadError::BodyTooLarge));
    }

    #[test]
    fn limits_and_refusals() {
        assert_eq!(parse("GET / HTTP/1.1\r\nHost: x\r\n"), Err(ReadError::Closed));
        let big = format!("GET / HTTP/1.1\r\nX: {}\r\n\r\n", "a".repeat(MAX_HEAD));
        assert_eq!(parse(&big), Err(ReadError::HeadTooLarge));
        let long = format!("POST / HTTP/1.1\r\nContent-Length: {}\r\n\r\n", MAX_BODY + 1);
        assert_eq!(parse(&long), Err(ReadError::BodyTooLarge));
        assert!(matches!(
            parse("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            Err(ReadError::Bad(_))
        ));
        assert!(matches!(
            parse("POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"),
            Err(ReadError::Bad(_))
        ));
        assert!(matches!(parse("GET /assets/../secret HTTP/1.1\r\n\r\n"), Err(ReadError::Bad(_))));
        assert!(matches!(parse("GET /%2e%2e/x HTTP/1.1\r\n\r\n"), Err(ReadError::Bad(_))));
        assert!(matches!(parse("GET /%zz HTTP/1.1\r\n\r\n"), Err(ReadError::Bad(_))));
        assert!(matches!(parse("GET http://evil/ HTTP/1.1\r\n\r\n"), Err(ReadError::Bad(_))));
        assert!(matches!(parse("NOT HTTP\r\n\r\n"), Err(ReadError::Bad(_))));
    }

    #[test]
    fn every_answer_carries_the_security_headers() {
        let r = Response::text(200, "hi").with_header("X-Test", "a\r\nInjected: yes");
        let s = String::from_utf8(r.to_bytes(false)).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.contains(&format!("Content-Security-Policy: {CSP}\r\n")));
        assert!(s.contains("X-Frame-Options: DENY\r\n"));
        assert!(s.contains("X-DNS-Prefetch-Control: off\r\n"));
        assert!(s.contains("X-Content-Type-Options: nosniff\r\n"));
        assert!(s.contains("X-Test: aInjected: yes\r\n"), "no line break survives in a header value");
        assert!(s.ends_with("Content-Length: 2\r\n\r\nhi"));
        let head = String::from_utf8(r.to_bytes(true)).unwrap();
        assert!(head.ends_with("\r\n\r\n"));
    }

    #[test]
    fn the_csp_is_the_architecture_s() {
        assert_eq!(
            CSP,
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        );
    }

    /// The app's two checks of the service, when slower than 2 s, are
    /// logged with their time, at most once a minute with how many more
    /// there were; other reads, and quick checks, are not.
    #[test]
    fn a_slow_check_by_the_app_is_logged_at_most_once_a_minute() {
        let get = |path: &str| parse(&format!("GET {path}?t=secret HTTP/1.1\r\nHost: x\r\n\r\n")).unwrap();
        let ms = Duration::from_millis;
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut seen = Throttle::new();
        assert_eq!(slow_check(&mut seen, &get("/api/v1/identity"), 200, ms(1_900), at(0)), None);
        assert_eq!(slow_check(&mut seen, &get("/api/v1/cycles"), 200, ms(20_000), at(0)), None, "not the app's");
        assert_eq!(
            slow_check(&mut seen, &get("/api/v1/status"), 200, ms(3_400), at(0)).as_deref(),
            Some("GET /api/v1/status: answered 200 after 3.4 s, more than 2.0 s")
        );
        // Within the minute: held, and said once it has passed.
        assert_eq!(slow_check(&mut seen, &get("/api/v1/identity"), 200, ms(4_800), at(4)), None);
        assert_eq!(slow_check(&mut seen, &get("/api/v1/status"), 200, ms(2_100), at(8)), None);
        assert_eq!(seen.flush(at(59)), None, "the minute isn't over");
        assert_eq!(seen.flush(at(60)), Some(Held { count: 2, slowest: ms(4_800) }));
        assert_eq!(seen.flush(at(90)), None, "nothing held");
        // The next one after a quiet minute is said at once, with any held.
        assert_eq!(slow_check(&mut seen, &get("/api/v1/status"), 200, ms(2_500), at(100)), None, "within a minute");
        let line = slow_check(&mut seen, &get("/api/v1/identity"), 503, ms(6_000), at(161)).unwrap();
        assert_eq!(
            line,
            "GET /api/v1/identity: answered 503 after 6.0 s, more than 2.0 s; 1 more of the app's checks (identity, \
             status) took that long since the last such line (the slowest of all, 6.0 s)"
        );
        // Never the query: a login link's token is there.
        assert!(!line.contains("secret"));
    }
}
