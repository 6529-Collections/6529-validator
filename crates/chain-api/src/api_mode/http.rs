//! API mode's HTTP/1.1: one request per connection, read within limits,
//! answered and closed. Each connection runs on a thread of its own, at
//! most `max_active` at once; past that a connection is answered 503 at
//! once. The gateway's proxy in front keeps its own connections to the
//! node, so closing after each answer costs it a local handshake only.
//!
//! Every answer carries CORS headers open for GET (`*`), never for POST:
//! a browser reads any GET route; the two POSTs are for the gateway's
//! backends, whose requests carry no browser's origin.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// The longest request head.
pub const MAX_HEAD: usize = 16 * 1024;
const MAX_HEADERS: usize = 64;
const POLL: Duration = Duration::from_millis(20);

/// One server's limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_active: usize,
    pub max_body: usize,
    pub max_response: usize,
    /// Reading the whole request.
    pub read: Duration,
    /// Writing the whole answer.
    pub write: Duration,
    /// A frozen snapshot's height: every answer written carries
    /// [`super::FROZEN_HEADER`] with it ([`super::Config::frozen`]).
    pub frozen: Option<u64>,
}

impl Limits {
    pub fn of(cfg: &super::Config) -> Limits {
        Limits {
            max_active: cfg.max_active.max(1),
            max_body: cfg.max_body,
            max_response: cfg.max_response,
            read: Duration::from_secs(10),
            write: Duration::from_secs(30),
            frozen: cfg.frozen,
        }
    }
}

/// A parsed request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The path, percent-decoded, without the query.
    pub path: String,
    /// The query's pairs, percent-decoded, in order.
    pub query: Vec<(String, String)>,
    /// Header names lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The connection's address; `None` for a request made in the process.
    pub peer: Option<std::net::IpAddr>,
}

impl Request {
    pub fn query(&self, name: &str) -> Option<&str> {
        self.query.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    /// A GET for `path` with `query`, for tests and the load check.
    pub fn get(path_and_query: &str) -> Request {
        let (path, query) = split_target(path_and_query);
        Request { method: "GET".into(), path, query, ..Request::default() }
    }

    /// A POST of a JSON body.
    pub fn post(path: &str, body: &[u8]) -> Request {
        Request { method: "POST".into(), path: path.into(), body: body.to_vec(), ..Request::default() }
    }

    /// The client a rate counts this request against ([`client_key`]): on
    /// a connection from one of `trusted` (`[chain.api] trusted_proxies`,
    /// the gateway's proxy), the last address of the last `X-Forwarded-For`
    /// line, the one that proxy added, whether it appended to the client's
    /// line or added a line of its own; else, or when that isn't an
    /// address, the connection's own, whatever headers it sent: a loopback
    /// or private peer (an onion service's, a proxy nobody listed) is one
    /// client, and so is a connection whose address couldn't be read
    /// ([`UNKNOWN_PEER`], never a proxy). A request made in the process with
    /// no forwarded address is `local`.
    pub fn client(&self, trusted: &[std::net::IpAddr]) -> String {
        let forwarded = self
            .headers
            .iter()
            .rev()
            .find(|(k, _)| k == "x-forwarded-for")
            .and_then(|(_, v)| v.rsplit(',').next())
            .and_then(forwarded_ip);
        let listed = |p: std::net::IpAddr| !p.is_unspecified() && trusted.iter().any(|t| same_ip(*t, p));
        match (self.peer, forwarded) {
            (Some(p), Some(f)) if listed(p) => client_key(f),
            (Some(p), _) => client_key(p),
            (None, Some(f)) => client_key(f),
            (None, None) => "local".into(),
        }
    }
}

/// An `X-Forwarded-For` entry as an address: bare, with a port
/// (`198.51.100.7:4711`, as some gateways send it, or `[2001:db8::7]:4711`),
/// or in brackets (`[2001:db8::7]`).
fn forwarded_ip(entry: &str) -> Option<std::net::IpAddr> {
    let s = entry.trim();
    s.parse::<std::net::IpAddr>()
        .ok()
        .or_else(|| s.parse::<std::net::SocketAddr>().ok().map(|a| a.ip()))
        .or_else(|| s.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

/// The peer of a connection whose address couldn't be read: one client,
/// never a listed proxy.
pub const UNKNOWN_PEER: std::net::IpAddr = std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);

/// A client's rate key: an IPv4 address as itself, and so an IPv4-mapped
/// one and a NAT64 one (`64:ff9b::/96`, RFC 6052's well-known prefix) by
/// the IPv4 address it carries; any other IPv6 address by its /64, the
/// prefix one host or one site is given, so a host can't take a new key
/// for each of its 2^64 addresses.
pub fn client_key(ip: std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v) => v.to_string(),
        std::net::IpAddr::V6(v) => {
            let s = v.segments();
            match v.to_ipv4_mapped() {
                Some(m) => m.to_string(),
                None if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] => {
                    let o = v.octets();
                    std::net::Ipv4Addr::new(o[12], o[13], o[14], o[15]).to_string()
                }
                None => format!("{}/64", std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0)),
            }
        }
    }
}

/// The same address, an IPv4 one and its IPv4-mapped IPv6 form alike.
fn same_ip(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    let v4 = |ip: std::net::IpAddr| match ip {
        std::net::IpAddr::V6(v) => v.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    };
    v4(a) == v4(b)
}

/// A loopback, private or link-local address, IPv4 or IPv6 (unique local
/// `fc00::/7`, link-local `fe80::/10`, or an IPv4-mapped one of those).
pub fn behind_proxy(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v) => v.is_loopback() || v.is_private() || v.is_link_local(),
        std::net::IpAddr::V6(v) => match v.to_ipv4_mapped() {
            Some(m) => behind_proxy(std::net::IpAddr::V4(m)),
            None => {
                let s0 = v.segments()[0];
                v.is_loopback() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
            }
        },
    }
}

/// An answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json_bytes(status: u16, body: Vec<u8>) -> Response {
        Response { status, content_type: "application/json", headers: Vec::new(), body }
    }

    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Response {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// The answer's JSON, for tests.
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or(serde_json::Value::Null)
    }

    fn to_bytes(&self, head_only: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.body.len() + 512);
        out.extend_from_slice(format!("HTTP/1.1 {} {}\r\n", self.status, reason(self.status)).as_bytes());
        let mut put = |k: &str, v: &str| {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        };
        put("Content-Type", self.content_type);
        put("Content-Length", &self.body.len().to_string());
        put("Connection", "close");
        put("X-Content-Type-Options", "nosniff");
        for (k, v) in &self.headers {
            put(k, v);
        }
        out.extend_from_slice(b"\r\n");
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
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// The routes: one call per request.
pub type Handler = Arc<dyn Fn(&Request) -> Response + Send + Sync>;

/// A running listener; dropping it stops accepting.
#[derive(Debug)]
pub struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    addr: std::net::SocketAddr,
}

impl Server {
    /// Serves `listener` with `handler` within `limits`.
    ///
    /// # Errors
    ///
    /// The listener can't be made non-blocking, or no thread starts.
    pub fn spawn(listener: TcpListener, handler: Handler, limits: Limits) -> io::Result<Server> {
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name(format!("api-mode {addr}"))
            .spawn(move || accept_loop(&listener, &handler, limits, &s2))?;
        Ok(Server { stop, thread: Some(thread), addr })
    }

    /// The address it listens on.
    pub fn addr(&self) -> std::net::SocketAddr {
        self.addr
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Active(Arc<AtomicUsize>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept_loop(listener: &TcpListener, handler: &Handler, limits: Limits, stop: &AtomicBool) {
    let active = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                if active.fetch_add(1, Ordering::SeqCst) >= limits.max_active {
                    active.fetch_sub(1, Ordering::SeqCst);
                    busy(stream, &limits);
                    continue;
                }
                let guard = Active(active.clone());
                let h = handler.clone();
                let spawned = std::thread::Builder::new().name("api-mode conn".into()).spawn(move || {
                    let _guard = guard;
                    serve(stream, &h, &limits);
                });
                // No thread: the connection, moved into the closure, is
                // dropped, and its client retries.
                let _ = spawned;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(POLL),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => std::thread::sleep(POLL),
        }
    }
}

fn busy(mut stream: TcpStream, limits: &Limits) {
    let _ = stream.set_write_timeout(Some(limits.write));
    let r = super::routes::error_response(503, "busy", "too many requests at once; try again");
    let _ = stream.write_all(&stamped(r.with_header("Retry-After", "1"), limits).to_bytes(false));
    let _ = stream.shutdown(std::net::Shutdown::Both);
}

/// `r` with the frozen snapshot's header when the server serves one
/// ([`super::Config::frozen`]): the routes' answers (`routes::handle`), and
/// every answer the listener writes itself, a refusal's or a busy one.
/// A frozen snapshot's answers are never cached: an intermediary must not
/// serve one where a live node's is asked.
pub fn stamped(mut r: Response, limits: &Limits) -> Response {
    match limits.frozen {
        Some(h) => {
            r.headers.retain(|(k, _)| !k.eq_ignore_ascii_case("Cache-Control"));
            r.with_header("Cache-Control", "no-store").with_header(super::FROZEN_HEADER, h.to_string())
        }
        None => r,
    }
}

/// One connection: read, answer, close.
pub fn serve(mut stream: TcpStream, handler: &Handler, limits: &Limits) {
    let _ = stream.set_read_timeout(Some(limits.read));
    let _ = stream.set_write_timeout(Some(limits.write));
    let _ = stream.set_nodelay(true);
    let until = Instant::now() + limits.read;
    let resp = match read_request(&mut stream, until, limits.max_body) {
        Ok(mut req) => {
            // A connection whose address can't be read is one client, and
            // never a proxy whose X-Forwarded-For is taken.
            req.peer = Some(stream.peer_addr().map_or(UNKNOWN_PEER, |a| a.ip()));
            let head = req.method == "HEAD";
            // The handler stamps its own answers (`routes::handle`).
            let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handler(&req))).unwrap_or_else(|_| {
                stamped(super::routes::error_response(500, "internal", "the route failed"), limits)
            });
            let _ = stream.write_all(&resp.to_bytes(head));
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
            drain(&mut stream);
            return;
        }
        Err(ReadError::Closed) => return,
        Err(ReadError::HeadTooLarge) => super::routes::error_response(431, "head_too_large", "request head too large"),
        Err(ReadError::BodyTooLarge) => super::routes::error_response(413, "body_too_large", "request body too large"),
        Err(ReadError::Bad(why)) => super::routes::error_response(400, "bad_request", why),
    };
    let _ = stream.write_all(&stamped(resp, limits).to_bytes(false));
    let _ = stream.shutdown(std::net::Shutdown::Write);
    drain(&mut stream);
}

/// Reads what the client still sends, briefly, so closing doesn't reset
/// the connection before it reads the answer.
fn drain(stream: &mut TcpStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut sink = [0u8; 4096];
    for _ in 0..64 {
        match stream.read(&mut sink) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    Closed,
    HeadTooLarge,
    BodyTooLarge,
    Bad(&'static str),
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn content_length(headers: &[(String, String)]) -> Result<usize, ReadError> {
    let mut lengths = headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("content-length"));
    let Some((_, value)) = lengths.next() else {
        return Ok(0);
    };
    if lengths.next().is_some() {
        return Err(ReadError::Bad("duplicate Content-Length"));
    }
    value.parse().map_err(|_| ReadError::Bad("a Content-Length that isn't a number"))
}

/// Reads one request: a head of at most [`MAX_HEAD`], a body of at most
/// `max_body` by `Content-Length` (no chunked bodies).
pub fn read_request(r: &mut impl Read, until: Instant, max_body: usize) -> Result<Request, ReadError> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(end) = find_head_end(&buf) {
            break end;
        }
        if buf.len() >= MAX_HEAD {
            return Err(ReadError::HeadTooLarge);
        }
        if Instant::now() > until {
            return Err(ReadError::Closed);
        }
        match r.read(&mut chunk) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(ReadError::Closed),
        }
    };
    if head_end > MAX_HEAD {
        return Err(ReadError::HeadTooLarge);
    }
    let head = std::str::from_utf8(&buf[..head_end]).map_err(|_| ReadError::Bad("a request head that isn't UTF-8"))?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or(ReadError::Bad("no request line"))?;
    let mut parts = first.split(' ');
    let method = parts.next().filter(|m| !m.is_empty()).ok_or(ReadError::Bad("no method"))?.to_string();
    let target = parts.next().ok_or(ReadError::Bad("no target"))?;
    let version = parts.next().ok_or(ReadError::Bad("no version"))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ReadError::Bad("HTTP/1.x only"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADERS {
            return Err(ReadError::HeadTooLarge);
        }
        let (k, v) = line.split_once(':').ok_or(ReadError::Bad("a header without a colon"))?;
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
    if headers.iter().any(|(k, v)| k == "transfer-encoding" && !v.eq_ignore_ascii_case("identity")) {
        return Err(ReadError::Bad("chunked bodies are refused; send Content-Length"));
    }
    let len = content_length(&headers)?;
    if len > max_body {
        return Err(ReadError::BodyTooLarge);
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        if Instant::now() > until {
            return Err(ReadError::Closed);
        }
        match r.read(&mut chunk) {
            Ok(0) => return Err(ReadError::Closed),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return Err(ReadError::Closed),
        }
    }
    body.truncate(len);
    let (path, query) = split_target(target);
    Ok(Request { method, path, query, headers, body, peer: None })
}

fn split_target(target: &str) -> (String, Vec<(String, String)>) {
    let (p, q) = target.split_once('?').unwrap_or((target, ""));
    let path = percent_decode(p).unwrap_or_else(|| p.to_string());
    let query = q
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let dec = |s: &str| percent_decode(&s.replace('+', " ")).unwrap_or_else(|| s.to_string());
            (dec(k), dec(v))
        })
        .collect();
    (path, query)
}

/// `%XX` escapes decoded; `None` for a bad escape or bytes that aren't
/// UTF-8.
pub fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::{content_length, ReadError};

    #[test]
    fn content_length_accepts_missing_or_single_field() {
        assert_eq!(content_length(&[]), Ok(0));
        assert_eq!(content_length(&[("content-length".into(), "0".into())]), Ok(0));
        assert_eq!(content_length(&[("content-length".into(), "12".into())]), Ok(12));
        let invalid = [("content-length".into(), "invalid".into())];
        assert!(matches!(content_length(&invalid), Err(ReadError::Bad(_))));
    }

    #[test]
    fn content_length_rejects_repeated_fields() {
        for second in ["0", "12"] {
            let fields = [
                ("content-length".into(), "0".into()),
                ("accept".into(), "text/plain".into()),
                ("Content-Length".into(), second.into()),
            ];
            assert_eq!(content_length(&fields), Err(ReadError::Bad("duplicate Content-Length")));
        }
    }
}
