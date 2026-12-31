//! The CLI's client of a running node's local API (ARCHITECTURE.md, "The
//! local API and the UI"): `run/api.json` names the address and the admin
//! bearer token; requests are plain HTTP/1.1 on this machine.
//!
//! The token is sent only to the address `run/api.json` names, and only
//! over plain HTTP to an IP address (the node writes `127.0.0.1:PORT`, or
//! its LAN address with `ui.lan`): never to a host name another program
//! could answer for. Before the first request it checks that the page at
//! that address is the validator that wrote the file (node-ui's
//! `identity`, B130): another program that took the port after the
//! validator stopped gets no token, and its answers are not read as the
//! validator's.

use node_api::paths::ApiFile;
use node_api::status::{ControlCommand, ControlReply, CycleDetail, KeysView, NetworkView, StatusSnapshot};
use node_api::DataDir;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// How long the CLI waits for the node.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// The largest answer body read by default (a status snapshot is a few
/// tens of KB).
pub const MAX_BODY: usize = 16 * 1024 * 1024;

/// How long one request may take in all, by default: connecting, sending,
/// and reading the whole answer, however slowly it comes. Twice the
/// timeout, when that is longer (a command the node answers when it is
/// done, such as a check for updates).
pub const DEADLINE: Duration = Duration::from_secs(60);

/// The longest status line, and the longest header line, of an answer.
const MAX_LINE: usize = 8 * 1024;

/// The most header lines an answer may carry.
const MAX_HEADERS: usize = 64;

/// The most the answer's body grows by at a time: its bytes as they come,
/// never the length it claims.
const GROW: usize = 64 * 1024;

/// A running node's API.
#[derive(Clone, Debug)]
pub struct Api {
    addr: SocketAddr,
    host: String,
    token: String,
    timeout: Duration,
    /// The largest body read.
    max_body: usize,
    /// How long one request may take in all; `None`: [`DEADLINE`], or
    /// twice the timeout.
    deadline: Option<Duration>,
}

/// Why the API could not be used.
#[derive(Debug, PartialEq, Eq)]
pub enum ApiError {
    /// No node: no `run/api.json`, or nothing answers at its address.
    NotRunning(String),
    /// The node answered with an error status.
    Status(u16, String),
    /// The answer could not be read.
    Bad(String),
    /// A control command went out whole and its answer didn't arrive: the
    /// connection closed, the wait ran out, or the answer came cut short
    /// ([`Api::control`]). What was asked may have happened.
    Lost(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // The page's word for it, never "node" (fewer words lane:
            // the same words as the screens).
            ApiError::NotRunning(m) => write!(f, "the validator isn't running ({m})"),
            ApiError::Status(code, m) => write!(f, "the validator answered {code}: {m}"),
            ApiError::Bad(m) => write!(f, "the validator's answer: {m}"),
            ApiError::Lost(m) => write!(f, "the validator's answer didn't arrive ({m})"),
        }
    }
}

impl Api {
    /// The API `run/api.json` names, if the file exists, its address is
    /// `http://IP:PORT`, and the page there proves it is the validator that
    /// wrote the file ([`Api::check_identity`]).
    ///
    /// # Errors
    ///
    /// [`ApiError::NotRunning`] without the file, or when the page there is
    /// not that validator's; [`ApiError::Bad`] for a file that does not
    /// name an IP address and port.
    pub fn from_data_dir(data: &DataDir) -> Result<Self, ApiError> {
        Self::from_file(data, false)
    }

    /// Like [`Api::from_data_dir`] for a loopback-only read. Check the
    /// address before opening a connection, even for the challenge.
    pub fn from_loopback(data: &DataDir) -> Result<Self, ApiError> {
        Self::from_file(data, true)
    }

    fn from_file(data: &DataDir, loopback_only: bool) -> Result<Self, ApiError> {
        let path = data.api_file();
        let text =
            std::fs::read_to_string(&path).map_err(|_| ApiError::NotRunning(format!("no {}", path.display())))?;
        let f: ApiFile = serde_json::from_str(&text).map_err(|e| ApiError::Bad(format!("{}: {e}", path.display())))?;
        let api = Api::new(&f.url, &f.token)?;
        if loopback_only && !api.addr.ip().is_loopback() {
            return Err(ApiError::Bad("this read requires a loopback address".into()));
        }
        api.check_identity()?;
        Ok(api)
    }

    /// Checks that the page at this address is the validator that holds
    /// this token (node-ui `identity`, B130): a fresh challenge, asked
    /// without the token.
    ///
    /// # Errors
    ///
    /// [`ApiError::NotRunning`] when nothing answers, or something that is
    /// not that validator does; [`ApiError::Bad`] for an answer that is not
    /// HTTP.
    pub fn check_identity(&self) -> Result<(), ApiError> {
        let c = node_ui::identity::new_challenge();
        let path = format!("{}?challenge={c}", node_ui::identity::PATH);
        // An answer that is not HTTP, or none in time, is an error as any
        // request's is: the token is not sent either way.
        let (status, body) = self.send("GET", &path, None, false)?;
        node_ui::identity::check(status, &body, &self.token, &c).map_err(|why| {
            ApiError::NotRunning(format!(
                "another program answers at {}, not the validator that wrote run/api.json: {why}",
                self.addr
            ))
        })
    }

    /// The API at `url` (`http://IP:PORT`) with `token`.
    ///
    /// # Errors
    ///
    /// Not `http://IP:PORT`.
    pub fn new(url: &str, token: &str) -> Result<Self, ApiError> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| ApiError::Bad(format!("{url:?}: the local API is plain http://")))?;
        let authority = rest.split('/').next().unwrap_or("");
        let addr: SocketAddr =
            authority.parse().map_err(|_| ApiError::Bad(format!("{url:?}: not an IP address and port")))?;
        Ok(Api {
            addr,
            host: authority.to_string(),
            token: token.to_string(),
            timeout: TIMEOUT,
            max_body: MAX_BODY,
            deadline: None,
        })
    }

    /// With another timeout: the longest wait for each connect, write and
    /// read.
    pub fn with_timeout(mut self, t: Duration) -> Self {
        self.timeout = t;
        self
    }

    /// With other limits: the largest body read, and how long one request
    /// may take in all (the updater's, which runs as root, are small).
    pub fn with_limits(mut self, max_body: usize, deadline: Duration) -> Self {
        self.max_body = max_body;
        self.deadline = Some(deadline);
        self
    }

    /// One request: (status, body).
    ///
    /// # Errors
    ///
    /// [`ApiError::NotRunning`] when nothing answers; [`ApiError::Bad`] for
    /// an answer that is not HTTP.
    pub fn request(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), ApiError> {
        self.send(method, path, body, true)
    }

    fn send(&self, method: &str, path: &str, body: Option<&[u8]>, token: bool) -> Result<(u16, Vec<u8>), ApiError> {
        let until = Instant::now() + self.deadline.unwrap_or_else(|| DEADLINE.max(self.timeout * 2));
        let left = || until.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout.min(Duration::from_secs(3)).min(left()))
            .map_err(|e| ApiError::NotRunning(format!("{}: {e}", self.addr)))?;
        s.set_write_timeout(Some(self.timeout.min(left()))).map_err(|e| ApiError::Bad(e.to_string()))?;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{}Accept: application/json\r\nConnection: close\r\nUser-Agent: validator-cli/{}\r\n",
            self.host,
            if token { format!("Authorization: Bearer {}\r\n", self.token) } else { String::new() },
            env!("CARGO_PKG_VERSION")
        );
        if let Some(b) = body {
            req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        let mut bytes = req.into_bytes();
        if let Some(b) = body {
            bytes.extend_from_slice(b);
        }
        s.write_all(&bytes).map_err(|e| ApiError::NotRunning(e.to_string()))?;
        read_response(Timed { s, each: self.timeout, until }, self.max_body)
    }

    /// GET a JSON body.
    ///
    /// # Errors
    ///
    /// As [`Api::request`], an error status, or JSON of another shape.
    pub fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T, ApiError> {
        let (status, body) = self.request("GET", path, None)?;
        decode(status, &body)
    }

    /// `GET /api/v1/status`.
    ///
    /// # Errors
    ///
    /// As [`Api::get_json`].
    pub fn status(&self) -> Result<StatusSnapshot, ApiError> {
        self.get_json("/api/v1/status")
    }

    /// `GET /api/v1/cycles/{day}`.
    ///
    /// # Errors
    ///
    /// As [`Api::get_json`].
    pub fn cycle(&self, day: u32) -> Result<CycleDetail, ApiError> {
        self.get_json(&format!("/api/v1/cycles/{day}"))
    }

    /// `GET /api/v1/keys`.
    ///
    /// # Errors
    ///
    /// As [`Api::get_json`].
    pub fn keys(&self) -> Result<KeysView, ApiError> {
        self.get_json("/api/v1/keys")
    }

    /// `GET /api/v1/setup`: among others, the settings this node writes.
    ///
    /// # Errors
    ///
    /// As [`Api::get_json`].
    pub fn setup(&self) -> Result<node_api::status::SetupView, ApiError> {
        self.get_json("/api/v1/setup")
    }

    /// `GET /api/v1/network`.
    ///
    /// # Errors
    ///
    /// As [`Api::get_json`].
    pub fn network(&self) -> Result<NetworkView, ApiError> {
        self.get_json("/api/v1/network")
    }

    /// GET a JSON body that may be missing: the chain's routes answer 404
    /// when there is nothing to show (no chain on this computer, no account
    /// for its keys) and 503 while the chain engine hasn't read it yet
    /// (node-ui `chain_routes`). The body comes back as the node sent it
    /// too, for `--json` to print unchanged.
    ///
    /// # Errors
    ///
    /// As [`Api::request`], any other error status, or JSON of another
    /// shape.
    pub fn get_maybe<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Maybe<T>, ApiError> {
        let (status, body) = self.request("GET", path, None)?;
        match status {
            404 => Ok(Maybe::None),
            503 => Ok(Maybe::NotYet),
            _ => {
                let value = decode(status, &body)?;
                Ok(Maybe::Here { value, body })
            }
        }
    }

    /// `POST /api/v1/control`. An answer that didn't arrive after the
    /// command went out ([`ApiError::Lost`]) or node-ui's 504 (the validator
    /// is still at it) can hide a command that went through. A 2xx answer
    /// whose body this build can't read ([`ApiError::Bad`]) is no such case. Every command
    /// but `GenerateKey` is then sent once more, after [`CHECKING`] on
    /// stderr, and that answer is the one returned: a second send changes
    /// nothing more (docs/node/ARCHITECTURE.md section 7.5).
    ///
    /// # Errors
    ///
    /// As [`Api::request`]; a refused command is [`ApiError::Status`] with
    /// the node's words.
    pub fn control(&self, command: &ControlCommand) -> Result<ControlReply, ApiError> {
        let body = serde_json::to_vec(command).map_err(|e| ApiError::Bad(e.to_string()))?;
        let send = || {
            let (status, answer) = self.request("POST", "/api/v1/control", Some(&body)).map_err(|e| match e {
                // Read after the command went out: never a refusal.
                ApiError::Bad(m) => ApiError::Lost(m),
                other => other,
            })?;
            decode(status, &answer)
        };
        match send() {
            Err(e) if lost(&e) && !matches!(command, ControlCommand::GenerateKey { .. }) => {
                eprintln!("{CHECKING}");
                send()
            }
            other => other,
        }
    }
}

/// The answer of [`Api::get_maybe`].
#[derive(Debug, PartialEq, Eq)]
pub enum Maybe<T> {
    /// 2xx: what the body says, and the body as the node sent it.
    Here { value: T, body: Vec<u8> },
    /// 404: nothing to show.
    None,
    /// 503: not read yet; asking again later may give it.
    NotYet,
}

/// What a command prints while it asks again after an answer that didn't
/// arrive ([`Api::control`]).
pub const CHECKING: &str = "The validator's answer didn't arrive. It may have gone through; checking.";

/// A control command's answer that didn't arrive, or node-ui's 504: what
/// was asked may have happened.
pub fn lost(e: &ApiError) -> bool {
    matches!(e, ApiError::Lost(_) | ApiError::Status(504, _))
}

/// How long a command that changes something waits for its answer: past
/// node-ui's limit for a handler (`HANDLER_LIMIT`), so the answer comes from
/// the validator, a 504 in words at worst, before the command stops
/// waiting. A validator under load can take more than a minute.
pub const COMMAND_WAIT: Duration = Duration::from_secs(node_ui::http::HANDLER_LIMIT.as_secs() + 20);

fn decode<T: serde::de::DeserializeOwned>(status: u16, body: &[u8]) -> Result<T, ApiError> {
    if !(200..300).contains(&status) {
        return Err(ApiError::Status(status, error_text(body)));
    }
    serde_json::from_slice(body).map_err(|e| ApiError::Bad(e.to_string()))
}

/// The words of an error answer: its JSON `error` or `message`, else its
/// text, cut short.
pub fn error_text(body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        for k in ["error", "message", "reason"] {
            if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
                return s.to_string();
            }
        }
    }
    let t = String::from_utf8_lossy(body);
    let t = t.trim();
    if t.chars().count() > 300 {
        format!("{}…", t.chars().take(300).collect::<String>())
    } else {
        t.to_string()
    }
}

/// A stream read until a deadline: each read waits at most `each`, and
/// none starts after `until`, so a reader of an answer that trickles ends by
/// itself.
struct Timed {
    s: TcpStream,
    each: Duration,
    until: Instant,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the answer took too long"));
        }
        self.s.set_read_timeout(Some(self.each.min(left)))?;
        match self.s.read(buf) {
            Err(e)
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
                    && Instant::now() >= self.until =>
            {
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "the answer took too long"))
            }
            r => r,
        }
    }
}

fn bad(e: std::io::Error) -> ApiError {
    ApiError::Bad(e.to_string())
}

/// One line of the answer's head, at most [`MAX_LINE`] bytes with its end.
fn head_line(r: &mut impl BufRead, what: &str) -> Result<String, ApiError> {
    let mut line = Vec::new();
    loop {
        let buf = r.fill_buf().map_err(bad)?;
        if buf.is_empty() {
            break;
        }
        let (n, end) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if line.len() + n > MAX_LINE {
            return Err(ApiError::Bad(format!("{what} longer than {MAX_LINE} bytes")));
        }
        line.extend_from_slice(&buf[..n]);
        r.consume(n);
        if end {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// `n` more bytes of the body onto `body`, which grows as they come.
fn body_part(r: &mut impl Read, n: usize, body: &mut Vec<u8>) -> Result<(), ApiError> {
    let start = body.len();
    body.reserve(n.min(GROW));
    Read::take(Read::by_ref(r), n as u64).read_to_end(body).map_err(bad)?;
    if body.len() - start != n {
        return Err(ApiError::Bad("the answer was cut short".into()));
    }
    Ok(())
}

/// Reads an HTTP/1.1 response: the status line, the headers, then a body of
/// at most `max_body` bytes by `Content-Length`, chunked, or until the
/// connection closes. Each line of the head is at most [`MAX_LINE`] bytes,
/// and there are at most [`MAX_HEADERS`] headers. All of it, chunk lines
/// included, is at most a quarter more than `max_body` and the head, and the
/// read ends by the stream's deadline ([`Timed`]).
fn read_response(s: impl Read, max_body: usize) -> Result<(u16, Vec<u8>), ApiError> {
    let max_all = (max_body + max_body / 4 + MAX_LINE * (MAX_HEADERS + 2)) as u64;
    let mut r = BufReader::new(Read::take(s, max_all));
    let line = head_line(&mut r, "the status line")?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(ApiError::Bad(format!("not HTTP: {:?}", line.trim())));
    }
    let status: u16 = parts.next().and_then(|c| c.parse().ok()).ok_or_else(|| ApiError::Bad("no status".into()))?;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    let mut headers = 0;
    loop {
        let h = head_line(&mut r, "a header")?;
        if h.is_empty() || h == "\r\n" || h == "\n" {
            break;
        }
        headers += 1;
        if headers > MAX_HEADERS {
            return Err(ApiError::Bad(format!("more than {MAX_HEADERS} headers")));
        }
        if let Some((k, v)) = h.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            if k == "content-length" {
                length = Some(v.parse().map_err(|_| ApiError::Bad("Content-Length".into()))?);
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let too_large = || ApiError::Bad("answer too large".into());
    let mut body = Vec::new();
    if chunked {
        loop {
            let size = head_line(&mut r, "a chunk's size")?;
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| ApiError::Bad("chunk size".into()))?;
            if n == 0 {
                break;
            }
            if n > max_body - body.len() {
                return Err(too_large());
            }
            body_part(&mut r, n, &mut body)?;
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf).map_err(bad)?;
        }
    } else if let Some(n) = length {
        if n > max_body {
            return Err(too_large());
        }
        body_part(&mut r, n, &mut body)?;
    } else {
        Read::take(&mut r, max_body as u64 + 1).read_to_end(&mut body).map_err(bad)?;
        if body.len() > max_body {
            return Err(too_large());
        }
    }
    Ok((status, body))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::mpsc;

    /// One request off `s`, headers and body.
    fn read_request(s: &mut TcpStream) -> String {
        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
        let mut buf = vec![0u8; 65_536];
        let mut req = Vec::new();
        loop {
            let n = s.read(&mut buf).unwrap_or(0);
            req.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&req).to_string();
            if let Some(end) = text.find("\r\n\r\n") {
                let len = text
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                    })
                    .unwrap_or(0);
                if req.len() >= end + 4 + len {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        String::from_utf8_lossy(&req).to_string()
    }

    /// A one-request server: answers `response` and hands back the request.
    pub fn serve_once(response: Vec<u8>) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = tx.send(read_request(&mut s));
                let _ = s.write_all(&response);
            }
        });
        (url, rx)
    }

    /// The validator that holds `token`, as far as a client sees it: it
    /// answers the identity check (node-ui `identity`, B130), then one more
    /// request with `response`, and hands that request back.
    pub fn serve_checked(token: &str, response: Vec<u8>) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let token = token.to_string();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut s) = conn else { return };
                let req = read_request(&mut s);
                let line = req.lines().next().unwrap_or("").to_string();
                if let Some(rest) = line.strip_prefix(&format!("GET {}?challenge=", node_ui::identity::PATH)) {
                    assert!(!req.contains("Authorization"), "no token before the check: {req}");
                    let c = rest.split(' ').next().unwrap_or("");
                    let body = serde_json::json!({ "proof": node_ui::identity::proof(&token, c) }).to_string();
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    continue;
                }
                let _ = tx.send(req);
                let _ = s.write_all(&response);
                return;
            }
        });
        (url, rx)
    }

    /// The validator that holds `token`, answering by path: the identity
    /// check, then each request with the answer `routes` gives its path and
    /// query (a 404 for any other). Hands back each request line it
    /// answers, and serves until the test ends.
    pub fn serve_routes(token: &str, routes: Vec<(String, Vec<u8>)>) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let token = token.to_string();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut s) = conn else { return };
                let req = read_request(&mut s);
                let line = req.lines().next().unwrap_or("").to_string();
                if let Some(rest) = line.strip_prefix(&format!("GET {}?challenge=", node_ui::identity::PATH)) {
                    let c = rest.split(' ').next().unwrap_or("");
                    let body = serde_json::json!({ "proof": node_ui::identity::proof(&token, c) }).to_string();
                    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    continue;
                }
                assert!(req.contains(&format!("Authorization: Bearer {token}\r\n")), "{req}");
                let path = line.split(' ').nth(1).unwrap_or("");
                let answer = routes.iter().find(|(p, _)| p == path).map(|(_, a)| a.clone()).unwrap_or_else(|| {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 21\r\n\r\n{\"error\":\"not found\"}".to_vec()
                });
                let _ = tx.send(line);
                let _ = s.write_all(&answer);
            }
        });
        (url, rx)
    }

    /// An HTTP answer with a JSON body.
    pub fn answer(status: u16, body: &str) -> Vec<u8> {
        format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len())
            .into_bytes()
    }

    /// B130: the token goes only to the validator that wrote run/api.json.
    /// Another program on its port gets the challenge alone, and the
    /// client says it is not the validator.
    #[test]
    fn the_token_goes_only_to_the_validator_that_wrote_the_file() {
        let d = std::env::temp_dir().join(format!("validator-api-identity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let data = DataDir::new(&d);
        let write = |url: &str| {
            let f = ApiFile { url: url.to_string(), token: "the-runs-token".into(), pid: 1 };
            std::fs::create_dir_all(d.join("run")).unwrap();
            std::fs::write(data.api_file(), serde_json::to_vec(&f).unwrap()).unwrap();
        };
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"reply\":\"ok\"}".to_vec();
        let (url, rx) = serve_checked("the-runs-token", ok.clone());
        write(&url);
        let api = Api::from_data_dir(&data).unwrap();
        assert_eq!(api.control(&ControlCommand::PauseSigning).unwrap(), ControlReply::Ok);
        assert!(rx.recv().unwrap().contains("Authorization: Bearer the-runs-token\r\n"));
        // Another program on the port: a page of its own.
        let (url, rx) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nsomething".to_vec());
        write(&url);
        let e = Api::from_data_dir(&data).unwrap_err();
        assert!(matches!(&e, ApiError::NotRunning(m) if m.contains("another program answers at")), "{e:?}");
        let asked = rx.recv().unwrap();
        assert!(asked.starts_with("GET /api/v1/identity?challenge="), "{asked}");
        assert!(!asked.contains("the-runs-token"), "the token was not sent: {asked}");
        // Another program that answers like a validator, with another key.
        let (url, rx) = serve_checked("another-token", ok);
        write(&url);
        assert!(matches!(Api::from_data_dir(&data), Err(ApiError::NotRunning(_))));
        assert!(rx.try_recv().is_err(), "nothing after the check");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A server that answers its connections in turn with `answers`: `None`
    /// reads the request and closes with no answer. Hands back each request.
    pub fn serve_in_turn(answers: Vec<Option<Vec<u8>>>) -> (String, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for answer in answers {
                let Ok((mut s, _)) = l.accept() else { return };
                let _ = tx.send(read_request(&mut s));
                if let Some(a) = answer {
                    let _ = s.write_all(&a);
                }
            }
        });
        (url, rx)
    }

    /// The devnet's S10 H3: the command went out and no answer came. The
    /// CLI says it may have gone through and sends it once more, and the
    /// second answer is the one it reports. GenerateKey is never sent twice:
    /// a second one makes a second key.
    #[test]
    fn a_lost_answer_is_asked_again_except_for_a_new_key() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"reply\":\"ok\"}".to_vec();
        for first in [None, Some(b"HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 2\r\n\r\n{}".to_vec())] {
            let (url, rx) = serve_in_turn(vec![first, Some(ok.clone())]);
            let api = Api::new(&url, "t").unwrap();
            assert_eq!(api.control(&ControlCommand::PauseSigning), Ok(ControlReply::Ok));
            let asked: Vec<String> = rx.iter().take(2).collect();
            assert!(asked.iter().all(|r| r.ends_with("{\"command\":\"pause_signing\"}")), "{asked:?}");
        }
        let (url, rx) = serve_in_turn(vec![None]);
        let e = Api::new(&url, "t")
            .unwrap()
            .control(&ControlCommand::GenerateKey { label: None, account: None })
            .unwrap_err();
        assert!(lost(&e), "{e:?}");
        assert_eq!(rx.iter().count(), 1, "sent once");
        // A whole 2xx answer this build can't read: no lost answer, and
        // never sent again.
        let odd = b"HTTP/1.1 200 OK\r\nContent-Length: 22\r\n\r\n{\"reply\":\"from_later\"}".to_vec();
        let (url, rx) = serve_in_turn(vec![Some(odd)]);
        let e = Api::new(&url, "t").unwrap().control(&ControlCommand::PauseSigning).unwrap_err();
        assert!(matches!(&e, ApiError::Bad(_)) && !lost(&e), "{e:?}");
        assert_eq!(rx.iter().count(), 1, "sent once");
        // A refusal is a refusal: never sent again.
        let (url, rx) = serve_in_turn(vec![Some(
            b"HTTP/1.1 409 Conflict\r\nContent-Length: 14\r\n\r\n{\"error\":\"no\"}".to_vec(),
        )]);
        assert_eq!(
            Api::new(&url, "t").unwrap().control(&ControlCommand::PauseSigning),
            Err(ApiError::Status(409, "no".into()))
        );
        assert_eq!(rx.iter().count(), 1);
    }

    #[test]
    fn requests_carry_the_token_and_read_both_body_forms() {
        let (url, rx) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"reply\":\"ok\"}".to_vec());
        let api = Api::new(&url, "secret-token").unwrap();
        let reply = api.control(&ControlCommand::PauseSigning).unwrap();
        assert_eq!(reply, ControlReply::Ok);
        let req = rx.recv().unwrap();
        assert!(req.starts_with("POST /api/v1/control HTTP/1.1\r\n"));
        assert!(req.contains("Authorization: Bearer secret-token\r\n"));
        assert!(req.ends_with("{\"command\":\"pause_signing\"}"));

        let (url, _rx) = serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"a\":1\r\n1\r\n}\r\n0\r\n\r\n".to_vec(),
        );
        let v: serde_json::Value = Api::new(&url, "t").unwrap().get_json("/x").unwrap();
        assert_eq!(v["a"], 1);
    }

    /// An answer is read within limits: each line of its head, the number
    /// of its headers, its body, and in all. A length it claims allocates
    /// nothing up front.
    #[test]
    fn an_answer_is_read_within_its_limits() {
        let get = |response: Vec<u8>, max_body: usize| {
            let (url, _rx) = serve_once(response);
            let api = Api::new(&url, "t").unwrap().with_limits(max_body, Duration::from_secs(10));
            api.request("GET", "/x", None)
        };
        let said = |r: Result<(u16, Vec<u8>), ApiError>, words: &str| match r {
            Err(ApiError::Bad(m)) => assert!(m.contains(words), "{m}"),
            other => panic!("{other:?}, not {words}"),
        };
        let long = format!("HTTP/1.1 200 OK{}\r\n\r\n", " ".repeat(MAX_LINE));
        said(get(long.into_bytes(), MAX_BODY), "the status line longer than 8192 bytes");
        let header = format!("HTTP/1.1 200 OK\r\nX-A: {}\r\nContent-Length: 0\r\n\r\n", "a".repeat(MAX_LINE));
        said(get(header.into_bytes(), MAX_BODY), "a header longer than 8192 bytes");
        let many = format!("HTTP/1.1 200 OK\r\n{}Content-Length: 0\r\n\r\n", "X-A: 1\r\n".repeat(MAX_HEADERS));
        said(get(many.into_bytes(), MAX_BODY), "more than 64 headers");
        // Just within: the head's limits are not the body's.
        let fits = format!("HTTP/1.1 200 OK\r\n{}Content-Length: 2\r\n\r\n{{}}", "X-A: 1\r\n".repeat(MAX_HEADERS - 1));
        assert_eq!(get(fits.into_bytes(), MAX_BODY).unwrap(), (200, b"{}".to_vec()));
        // A length it claims and doesn't send: cut short, with no buffer of
        // that size made first.
        said(get(b"HTTP/1.1 200 OK\r\nContent-Length: 16000000\r\n\r\nabc".to_vec(), MAX_BODY), "cut short");
        let mut body = Vec::new();
        assert!(body_part(&mut &b"abc"[..], 16_000_000, &mut body).is_err());
        assert!(body.capacity() <= 2 * GROW, "{}", body.capacity());
        // The updater's smaller limit, by length, chunked, and to the close.
        let body = "a".repeat(2048);
        let by_length = format!("HTTP/1.1 200 OK\r\nContent-Length: 2048\r\n\r\n{body}");
        said(get(by_length.clone().into_bytes(), 1024), "answer too large");
        assert_eq!(get(by_length.into_bytes(), 2048).unwrap().1.len(), 2048);
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n{0}\r\n400\r\n{0}\r\n0\r\n\r\n",
            &body[..1024]
        );
        said(get(chunked.into_bytes(), 1500), "answer too large");
        said(get(format!("HTTP/1.1 200 OK\r\n\r\n{body}").into_bytes(), 1024), "answer too large");
    }

    /// An answer that trickles a byte at a time ends by the request's
    /// deadline, however short each wait: the reader's thread ends by
    /// itself.
    #[test]
    fn an_answer_that_trickles_ends_by_its_deadline() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = read_request(&mut s);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
                for _ in 0..100 {
                    if s.write_all(b"a").is_err() {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        });
        let api = Api::new(&url, "t")
            .unwrap()
            .with_timeout(Duration::from_secs(1))
            .with_limits(MAX_BODY, Duration::from_secs(1));
        let t = Instant::now();
        let e = api.request("GET", "/x", None).unwrap_err();
        assert!(matches!(&e, ApiError::Bad(m) if m.contains("too long")), "{e:?}");
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    }

    #[test]
    fn errors_say_what_happened() {
        let (url, _rx) = serve_once(
            b"HTTP/1.1 409 Conflict\r\nContent-Length: 30\r\n\r\n{\"error\":\"grant does not fit\"}".to_vec(),
        );
        let e = Api::new(&url, "t").unwrap().control(&ControlCommand::ResumeSigning).unwrap_err();
        assert_eq!(e, ApiError::Status(409, "grant does not fit".into()));
        // Nothing listening: not running.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        let e = Api::new(&format!("http://{addr}"), "t").unwrap().status().unwrap_err();
        assert!(matches!(e, ApiError::NotRunning(_)));
        // Only http://IP:PORT.
        assert!(Api::new("https://127.0.0.1:27183", "t").is_err());
        assert!(Api::new("http://localhost:27183", "t").is_err(), "a name could be answered by another program");
    }
}
