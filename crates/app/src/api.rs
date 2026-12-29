//! The running validator's local API, as the app reaches it: `run/api.json`
//! in the validator's data folder names the address and the admin bearer
//! token (node-api's `ApiFile`); requests are plain HTTP/1.1 on this
//! machine, as `validator`'s own client sends them (crates/validator,
//! `api_client.rs`).
//!
//! The token goes only to the address the file names, and only when that
//! address is an IP address and port (`http://127.0.0.1:PORT`, a port of
//! this install's own): never to a host name another program could answer
//! for. Before the token goes out, the window opens the page, or an answer
//! is believed, the page must prove it is the validator that wrote the
//! file ([`Api::check_identity`], node-ui's `identity`, B130): another
//! program that took the port after the validator stopped gets the
//! challenge alone. Login tokens come back only as a link on that same
//! address (`validator open`'s check).

use serde::Deserialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The largest answer body read (a status snapshot is a few tens of KB).
const MAX_BODY: usize = 16 * 1024 * 1024;

// Match the validator CLI's local API reader. Count line endings and allow
// another quarter of the body limit for chunk framing, in addition to the head.
const MAX_LINE: usize = 8 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_ANSWER: usize = MAX_BODY + MAX_BODY / 4 + MAX_LINE * (MAX_HEADERS + 2);

/// `run/api.json` (node-api's `ApiFile`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ApiFile {
    /// `http://127.0.0.1:PORT`.
    pub url: String,
    /// The admin bearer token.
    pub token: String,
    /// The process that wrote it, when it says (B156: whether an answer
    /// without an identity comes from this app's own, older validator).
    #[serde(default)]
    pub pid: Option<u32>,
}

/// Why the API could not be reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Miss {
    /// No `run/api.json`, or nothing answers at its address.
    NotRunning(String),
    /// `run/api.json` exists, but this user may not read it: the
    /// validator belongs to another user of this computer, or to a service
    /// whose folder only it may read.
    Forbidden(PathBuf),
    /// The node answered with an error, or something unexpected.
    Failed(String),
    /// Something answers at the address `run/api.json` names, but not the
    /// validator that wrote it (B130): another program took the port.
    NotTheValidator(String),
    /// The request went out whole and its answer didn't arrive: the
    /// connection closed or the wait ran out first, or the validator
    /// answered 504 (still working on it). What was asked may have
    /// happened, so a command is checked against the state, never taken
    /// as refused ([`Api::set_paused`]).
    Lost(String),
}

impl std::fmt::Display for Miss {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Miss::NotRunning(m) => write!(f, "not running ({m})"),
            Miss::Forbidden(p) => write!(f, "this user may not read {}", p.display()),
            Miss::Failed(m) => f.write_str(m),
            Miss::NotTheValidator(m) => write!(f, "another program answers at the validator's address ({m})"),
            Miss::Lost(m) => write!(f, "the validator's answer didn't arrive ({m})"),
        }
    }
}

/// `<data dir>/run/api.json`.
pub fn api_file(data_dir: &Path) -> PathBuf {
    data_dir.join("run").join("api.json")
}

/// Reads `run/api.json`.
///
/// # Errors
///
/// [`Miss::NotRunning`] without the file, [`Miss::Forbidden`] when this
/// account may not read it (or its folder), [`Miss::Failed`] for a file
/// that is not one.
pub fn read_api_file(data_dir: &Path) -> Result<ApiFile, Miss> {
    let path = api_file(data_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| Miss::Failed(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err(Miss::Forbidden(path)),
        Err(_) if forbidden(data_dir) || forbidden(&data_dir.join("run")) => Err(Miss::Forbidden(path)),
        Err(_) => Err(Miss::NotRunning(format!("no {}", path.display()))),
    }
}

/// Whether `dir` exists but this user may not list it.
fn forbidden(dir: &Path) -> bool {
    matches!(std::fs::read_dir(dir), Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied)
}

/// A running node's API.
#[derive(Clone, Debug)]
pub struct Api {
    addr: SocketAddr,
    /// `http://IP:PORT`, the page's own origin.
    base: String,
    token: String,
    timeout: Duration,
}

impl Api {
    /// The API at `url` (`http://IP:PORT`) with `token`.
    ///
    /// # Errors
    ///
    /// Not `http://IP:PORT`.
    pub fn new(url: &str, token: &str) -> Result<Api, Miss> {
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| Miss::Failed(format!("{url:?}: the local API is plain http://")))?;
        let authority = rest.trim_end_matches('/');
        let addr: SocketAddr =
            authority.parse().map_err(|_| Miss::Failed(format!("{url:?}: not an IP address and port")))?;
        Ok(Api {
            addr,
            base: format!("http://{authority}"),
            token: token.to_string(),
            timeout: Duration::from_secs(10),
        })
    }

    /// The API `run/api.json` in `data_dir` names, once its page has shown
    /// it is the validator that wrote the file.
    ///
    /// # Errors
    ///
    /// As [`read_api_file`], [`Api::new`] and [`Api::check_identity`].
    pub fn from_data_dir(data_dir: &Path) -> Result<Api, Miss> {
        let f = read_api_file(data_dir)?;
        let api = Api::new(&f.url, &f.token)?;
        api.check_identity()?;
        Ok(api)
    }

    /// Checks that the page at this address is the validator that holds
    /// this token (node-ui `identity`, B130): `GET /api/v1/identity` with a
    /// fresh random challenge and without the token; the answer must be
    /// the challenge's HMAC-SHA256 keyed with the token.
    ///
    /// # Errors
    ///
    /// [`Miss::NotRunning`] when nothing answers, [`Miss::NotTheValidator`]
    /// when something else does, [`Miss::Lost`] for an answer that didn't
    /// arrive whole, [`Miss::Failed`] for an answer that is not HTTP.
    pub fn check_identity(&self) -> Result<(), Miss> {
        let challenge = challenge();
        let path = format!("{IDENTITY_PATH}?challenge={challenge}");
        // An answer that is not HTTP, or none in time, is a miss as any
        // request's is: the token is not sent either way.
        let (status, body) = self.send("GET", &path, None, false)?;
        // A server error says the server is in trouble, not who it is: the
        // validator's own page answers 503 "busy; try again" while it serves
        // as many connections as it may (node-ui server.rs MAX_ACTIVE).
        // That is a page not answering, never "Another program has the
        // page's address".
        if (500..600).contains(&status) {
            return Err(Miss::Failed(format!("{}: the page answered {status}{}", self.addr, said(&body))));
        }
        let given = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("proof").and_then(|p| p.as_str()).map(str::to_string));
        match given {
            Some(p) if status == 200 && same(&p, &proof(&self.token, &challenge)) => Ok(()),
            Some(_) if status == 200 => {
                Err(Miss::NotTheValidator(format!("{}: its proof is another run's or another program's", self.addr)))
            }
            _ => Err(Miss::NotTheValidator(format!(
                "{}: its answer is not this validator's (HTTP {status}{})",
                self.addr,
                said(&body)
            ))),
        }
    }

    /// With another timeout.
    pub fn with_timeout(mut self, t: Duration) -> Api {
        self.timeout = t;
        self
    }

    /// `http://IP:PORT`: the page's origin.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// One request: (status, body).
    ///
    /// # Errors
    ///
    /// [`Miss::NotRunning`] when nothing answers, [`Miss::Lost`] when the
    /// request went out and its answer didn't arrive whole, [`Miss::Failed`]
    /// for an answer that is not HTTP.
    pub fn request(&self, method: &str, path: &str, body: Option<&[u8]>) -> Result<(u16, Vec<u8>), Miss> {
        self.send(method, path, body, true)
    }

    fn send(&self, method: &str, path: &str, body: Option<&[u8]>, token: bool) -> Result<(u16, Vec<u8>), Miss> {
        let mut s = TcpStream::connect_timeout(&self.addr, self.timeout.min(Duration::from_secs(3)))
            .map_err(|e| Miss::NotRunning(format!("{}: {e}", self.addr)))?;
        s.set_read_timeout(Some(self.timeout)).map_err(|e| Miss::Failed(e.to_string()))?;
        s.set_write_timeout(Some(self.timeout)).map_err(|e| Miss::Failed(e.to_string()))?;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n{}Accept: application/json\r\nConnection: close\r\nUser-Agent: validator-app/{}\r\n",
            self.addr,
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
        s.write_all(&bytes).map_err(|e| Miss::NotRunning(e.to_string()))?;
        // From here the validator may have acted on it.
        read_response(s)
    }

    /// `GET /api/v1/status`, as JSON.
    ///
    /// # Errors
    ///
    /// As [`Api::request`], or an error status.
    pub fn status(&self) -> Result<serde_json::Value, Miss> {
        let (status, body) = self.request("GET", "/api/v1/status", None)?;
        ok_json(status, &body)
    }

    /// `GET /api/v1/chain/days`, as JSON: the TDH days the 6529 chain
    /// agrees on (rc.25). `None` from a validator without the route or the
    /// chain, and on any failure: the tray then says what it did before.
    pub fn chain_days(&self) -> Option<serde_json::Value> {
        let (status, body) = self.request("GET", "/api/v1/chain/days", None).ok()?;
        ok_json(status, &body).ok()
    }

    /// `POST /api/v1/control {"command": <command>}` (`pause_signing`,
    /// `resume_signing`).
    ///
    /// # Errors
    ///
    /// As [`Api::request`], or the node's refusal; [`Miss::Lost`] when its
    /// answer didn't arrive.
    pub fn control(&self, command: &str) -> Result<(), Miss> {
        let body = serde_json::json!({ "command": command }).to_string();
        let (status, answer) = self.request("POST", "/api/v1/control", Some(body.as_bytes()))?;
        let v = ok_json(status, &answer)?;
        match v.get("reply").and_then(|r| r.as_str()) {
            Some("ok") => Ok(()),
            _ => Err(Miss::Failed(format!("the validator answered {v}"))),
        }
    }

    /// Windows, across a version drop: asks the automatic updater to go
    /// back to `to` (`POST /api/v1/control {"command":
    /// "go_back_by_updater"}`, node-api's `ControlCommand::GoBackByUpdater`),
    /// with this app's admin token, which a page's session doesn't have.
    /// When it was asked (Unix seconds).
    ///
    /// # Errors
    ///
    /// As [`Api::request`], or the validator's refusal in its words.
    pub fn ask_back(&self, to: &str) -> Result<u64, Miss> {
        let body = serde_json::json!({ "command": "go_back_by_updater", "to": to }).to_string();
        let (status, answer) = self.request("POST", "/api/v1/control", Some(body.as_bytes()))?;
        // The validator's refusal is the page's line, in its own words.
        if status == 409 {
            return Err(Miss::Failed(error_text(&answer)));
        }
        let v = ok_json(status, &answer)?;
        match (v.get("reply").and_then(|r| r.as_str()), v.get("asked_unix").and_then(serde_json::Value::as_u64)) {
            (Some("go_back_asked"), Some(at)) => Ok(at),
            _ => Err(Miss::Failed(format!("the validator answered {v}"))),
        }
    }

    /// Pause signing (`pause`) or resume it. When the validator's answer
    /// doesn't arrive ([`Miss::Lost`]) the command may have gone through:
    /// `checking` is called, then the status is read again until it shows
    /// signing as asked, [`CHECK_TRIES`] times [`CHECK_EVERY`] apart.
    ///
    /// # Errors
    ///
    /// The validator's refusal, a miss before the command went out, or,
    /// after a lost answer, a status that shows signing the other way, or
    /// none: each in words for the app's error screen.
    pub fn set_paused(&self, pause: bool, checking: impl FnOnce()) -> Result<Paused, Miss> {
        self.set_paused_every(pause, CHECK_EVERY, checking)
    }

    /// [`Api::set_paused`], reading the status `every` apart.
    fn set_paused_every(&self, pause: bool, every: Duration, checking: impl FnOnce()) -> Result<Paused, Miss> {
        match self.control(if pause { "pause_signing" } else { "resume_signing" }) {
            Ok(()) => Ok(Paused::Answered),
            Err(Miss::Lost(_)) => {
                checking();
                let mut answered = false;
                for i in 0..CHECK_TRIES {
                    if i > 0 {
                        std::thread::sleep(every);
                    }
                    match self.clone().with_timeout(self.timeout.min(Duration::from_secs(5))).status() {
                        Ok(st) if st["signing_paused"] == pause => return Ok(Paused::Found),
                        Ok(_) => answered = true,
                        Err(_) => {}
                    }
                }
                Err(Miss::Failed(not_found_words(pause, answered)))
            }
            Err(m) => Err(m),
        }
    }

    /// `POST /api/v1/control {"command": "system_proxy", "proxy_server":
    /// ...}` (rc.13): the proxy of this Windows user's Internet Options
    /// (`ProxyServer` while `ProxyEnable` is 1; `None` while it is off),
    /// which the service, under its own account, can't read. The validator
    /// offers it to the holder for Tor; it never uses it by itself. A
    /// validator before rc.13 refuses the command.
    ///
    /// # Errors
    ///
    /// As [`Api::request`], or the node's refusal.
    pub fn system_proxy(&self, proxy_server: Option<&str>) -> Result<(), Miss> {
        let body = serde_json::json!({ "command": "system_proxy", "proxy_server": proxy_server }).to_string();
        let (status, answer) = self.request("POST", "/api/v1/control", Some(body.as_bytes()))?;
        let v = ok_json(status, &answer)?;
        match v.get("reply").and_then(|r| r.as_str()) {
            Some("ok") => Ok(()),
            _ => Err(Miss::Failed(format!("the validator answered {v}"))),
        }
    }

    /// A one-time login token for this page, from `POST
    /// /api/v1/session/login-url` (the link must be on this API's own
    /// address, as `validator open` checks).
    ///
    /// # Errors
    ///
    /// As [`Api::request`], or a link elsewhere.
    pub fn login_token(&self) -> Result<String, Miss> {
        let (status, body) = self.request("POST", "/api/v1/session/login-url", Some(b"{}"))?;
        let v = ok_json(status, &body)?;
        let link = v.get("url").and_then(|u| u.as_str()).unwrap_or_default();
        login_token_of(&self.base, link).map_err(Miss::Failed)
    }

    /// A one-time link that signs the default browser in to this page
    /// (`<base>/login?token=...`, the link `validator open` opens): the
    /// window's Open in your browser.
    ///
    /// # Errors
    ///
    /// As [`Api::login_token`].
    pub fn login_link(&self) -> Result<String, Miss> {
        Ok(format!("{}/login?token={}", self.base, self.login_token()?))
    }
}

/// What came of Pause or Resume ([`Api::set_paused`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paused {
    /// The validator answered that it did it.
    Answered,
    /// Its answer didn't arrive, and its status, read again, shows signing
    /// as asked: it went through.
    Found,
}

/// After a lost answer, how many times the status is read.
pub const CHECK_TRIES: u32 = 5;

/// And how far apart: a validator under load takes its lock, and writes
/// its settings to disk, before the status shows the change.
pub const CHECK_EVERY: Duration = Duration::from_secs(2);

/// What the error screen says when Pause or Resume's answer was lost and
/// the status doesn't show it done: `answered`, the validator answered
/// with signing the other way; else it didn't answer at all.
fn not_found_words(pause: bool, answered: bool) -> String {
    let (press, still) = if pause { ("Pause signing", "on") } else { ("Resume signing", "paused") };
    if answered {
        format!(
            "The validator's answer to {press} didn't arrive, and its status still shows signing {still}. Press \
             {press} again."
        )
    } else {
        let now = if pause { "paused" } else { "on" };
        format!(
            "The validator's answer to {press} didn't arrive, and it isn't answering now, so the app can't tell \
             whether signing is {now}. Look again once it answers."
        )
    }
}

/// How often the app tells the validator this computer's proxy when it
/// hasn't changed: the validator forgets the app's word after 10 minutes
/// without one.
pub const PROXY_EVERY: Duration = Duration::from_secs(300);

/// After a refusal or no answer, the app tries again this much later.
pub const PROXY_RETRY: Duration = Duration::from_secs(60);

/// What the app last told the validator of this Windows user's proxy, and
/// when ([`Api::system_proxy`]): for one run of the validator (its API
/// token), which forgets it when it restarts.
#[derive(Debug, Default)]
pub struct ProxyWord {
    sent: Option<(Option<String>, std::time::Instant)>,
    failed: Option<std::time::Instant>,
    token: Option<String>,
}

impl ProxyWord {
    /// The validator's run now, by its API token: another run hears it
    /// again at once.
    pub fn run(&mut self, token: Option<&str>) {
        if self.token.as_deref() != token {
            *self = ProxyWord { token: token.map(str::to_string), ..ProxyWord::default() };
        }
    }

    /// Whether to tell it `value` at `now`: at once when it changed, else
    /// every [`PROXY_EVERY`]; after a failure, not before [`PROXY_RETRY`].
    pub fn due(&self, value: &Option<String>, now: std::time::Instant) -> bool {
        if self.failed.is_some_and(|f| now.duration_since(f) < PROXY_RETRY) {
            return false;
        }
        match &self.sent {
            None => true,
            Some((v, at)) => v != value || now.duration_since(*at) >= PROXY_EVERY,
        }
    }

    /// The validator took `value` at `now`.
    pub fn sent(&mut self, value: Option<String>, now: std::time::Instant) {
        self.sent = Some((value, now));
        self.failed = None;
    }

    /// It refused, or didn't answer (an older validator, a busy start).
    pub fn failed(&mut self, now: std::time::Instant) {
        self.failed = Some(now);
    }
}

/// node-ui's `identity::PATH`.
const IDENTITY_PATH: &str = "/api/v1/identity";

/// What node-ui's HMAC covers before the challenge.
const IDENTITY_DOMAIN: &[u8] = b"6529 validator identity v1\n";

/// A fresh challenge: 32 random bytes as 64 hex digits.
fn challenge() -> String {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).expect("the operating system's random source");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// node-ui's `identity::proof`: HMAC-SHA256 of the challenge keyed with the
/// token, as 64 hex digits (the tests check it against node-ui's own).
fn proof(token: &str, challenge: &str) -> String {
    use hmac::{Hmac, Mac};
    let mut mac =
        <Hmac<sha2::Sha256> as Mac>::new_from_slice(token.as_bytes()).expect("HMAC takes a key of any length");
    mac.update(IDENTITY_DOMAIN);
    mac.update(challenge.as_bytes());
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Equality in time independent of where two strings first differ.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The token of `link` when it is `<base>/login?token=<hex or base64url>`.
///
/// # Errors
///
/// Any other link: it is not used.
pub fn login_token_of(base: &str, link: &str) -> Result<String, String> {
    let prefix = format!("{}/login?token=", base.trim_end_matches('/'));
    let token = link
        .strip_prefix(&prefix)
        .ok_or_else(|| format!("the validator's link {link:?} is not on its own address {base}: not used"))?;
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(format!("the validator's link {link:?} has an unexpected token: not used"));
    }
    Ok(token.to_string())
}

fn ok_json(status: u16, body: &[u8]) -> Result<serde_json::Value, Miss> {
    // node-ui's 504: the validator is still working on it, and goes on.
    if status == 504 {
        return Err(Miss::Lost(format!("504: {}", error_text(body))));
    }
    if !(200..300).contains(&status) {
        return Err(Miss::Failed(format!("the validator answered {status}: {}", error_text(body))));
    }
    serde_json::from_slice(body).map_err(|e| Miss::Failed(format!("the validator's answer: {e}")))
}

/// The words of an error answer: its JSON `error` or `message`, else its
/// text, cut short.
fn error_text(body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        for k in ["error", "message", "reason"] {
            if let Some(s) = v.get(k).and_then(|x| x.as_str()) {
                return s.to_string();
            }
        }
    }
    String::from_utf8_lossy(body).trim().chars().take(300).collect()
}

/// The first words of an answer's body, for the log: `: "busy; try again"`,
/// one line, at most 60 characters; nothing for an empty body.
fn said(body: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(body).split_whitespace().collect::<Vec<_>>().join(" ");
    let text: String = text.chars().filter(|c| !c.is_control()).take(60).collect();
    if text.is_empty() {
        String::new()
    } else {
        format!(": {text:?}")
    }
}

/// Read at most one byte beyond the line limit to distinguish a full line from a longer one.
fn response_line(r: &mut impl BufRead) -> Result<String, Miss> {
    let mut line = String::new();
    let n = r.take(MAX_LINE as u64 + 1).read_line(&mut line).map_err(|e| Miss::Lost(e.to_string()))?;
    if n > MAX_LINE {
        return Err(Miss::Failed("answer line too long".into()));
    }
    Ok(line)
}

fn chunk_end(start: usize, size: usize) -> Result<usize, Miss> {
    start.checked_add(size).filter(|&end| end <= MAX_BODY).ok_or_else(|| Miss::Failed("answer too large".into()))
}

/// Reads an HTTP/1.1 response: the status line, the headers, then a body by
/// `Content-Length`, chunked, or until the connection closes. The request
/// went out whole before this: an answer that stops short, or none at all,
/// is [`Miss::Lost`].
fn read_response(s: impl Read) -> Result<(u16, Vec<u8>), Miss> {
    let bad = |e: std::io::Error| Miss::Lost(e.to_string());
    let mut r = BufReader::new(s.take(MAX_ANSWER as u64));
    let line = response_line(&mut r)?;
    if line.is_empty() {
        return Err(Miss::Lost("the connection closed with no answer".into()));
    }
    let mut parts = line.split_whitespace();
    if !parts.next().unwrap_or("").starts_with("HTTP/1.") {
        return Err(Miss::Failed(format!("not HTTP: {:?}", line.trim())));
    }
    let status: u16 = parts.next().and_then(|c| c.parse().ok()).ok_or_else(|| Miss::Failed("no status".into()))?;
    let mut length: Option<usize> = None;
    let mut chunked = false;
    let mut headers = 0;
    loop {
        let h = response_line(&mut r)?;
        if h.is_empty() || h == "\r\n" || h == "\n" {
            break;
        }
        headers += 1;
        if headers > MAX_HEADERS {
            return Err(Miss::Failed("too many answer headers".into()));
        }
        if let Some((k, v)) = h.split_once(':') {
            let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
            if k == "content-length" {
                length = Some(v.parse().map_err(|_| Miss::Failed("Content-Length".into()))?);
            } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }
    let mut body = Vec::new();
    if chunked {
        loop {
            let size = response_line(&mut r)?;
            let n = usize::from_str_radix(size.trim().split(';').next().unwrap_or(""), 16)
                .map_err(|_| Miss::Failed("chunk size".into()))?;
            if n == 0 {
                break;
            }
            let start = body.len();
            body.resize(chunk_end(start, n)?, 0);
            r.read_exact(&mut body[start..]).map_err(bad)?;
            let mut crlf = [0u8; 2];
            r.read_exact(&mut crlf).map_err(bad)?;
        }
    } else if let Some(n) = length {
        if n > MAX_BODY {
            return Err(Miss::Failed("answer too large".into()));
        }
        body.resize(n, 0);
        r.read_exact(&mut body).map_err(bad)?;
    } else {
        r.take(MAX_BODY as u64 + 1).read_to_end(&mut body).map_err(bad)?;
        if body.len() > MAX_BODY {
            return Err(Miss::Failed("answer too large".into()));
        }
    }
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_body_framing() {
        for answer in [
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.0 200 OK\r\n\r\nok",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;a=b\r\no\r\n1\r\nk\r\n0\r\n\r\n",
        ] {
            assert_eq!(read_response(answer.as_bytes()).unwrap(), (200, b"ok".to_vec()));
        }
        assert!(matches!(read_response(&b""[..]), Err(Miss::Lost(_))));
    }

    #[test]
    fn response_line_and_header_limits() {
        let line = format!("{}\r\n", "a".repeat(MAX_LINE - 2));
        let mut reader = BufReader::with_capacity(19, line.as_bytes());
        assert_eq!(response_line(&mut reader).unwrap(), line);
        let longer = format!("a{line}");
        assert!(matches!(response_line(&mut longer.as_bytes()), Err(Miss::Failed(_))));

        let headers = "X-Test: ok\r\n".repeat(MAX_HEADERS);
        let answer = format!("HTTP/1.1 200 OK\r\n{headers}\r\nok");
        assert_eq!(read_response(answer.as_bytes()).unwrap(), (200, b"ok".to_vec()));
        let extra = format!("HTTP/1.1 200 OK\r\n{headers}X-Last: ok\r\n\r\nok");
        assert!(matches!(read_response(extra.as_bytes()), Err(Miss::Failed(_))));
    }

    #[test]
    fn response_chunk_total_counts_prior_body_bytes() {
        assert_eq!(chunk_end(MAX_BODY - 2, 2), Ok(MAX_BODY));
        assert!(matches!(chunk_end(MAX_BODY - 2, 3), Err(Miss::Failed(_))));
    }

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-app-api-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("run")).unwrap();
        d
    }

    /// node-api's `ApiFile`, as the node writes it, reads here.
    #[test]
    fn reads_the_nodes_api_file() {
        let d = temp("file");
        let f = node_api::paths::ApiFile { url: "http://127.0.0.1:27183".into(), token: "abc".into(), pid: 7 };
        std::fs::write(api_file(&d), serde_json::to_vec(&f).unwrap()).unwrap();
        assert_eq!(read_api_file(&d).unwrap(), ApiFile { url: f.url, token: f.token, pid: Some(7) });
        assert_eq!(api_file(&d), node_api::DataDir::new(&d).api_file());
        let e = read_api_file(&d.join("nowhere")).unwrap_err();
        assert!(matches!(e, Miss::NotRunning(_)), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn only_an_ip_address_and_port() {
        assert_eq!(Api::new("http://127.0.0.1:27183", "t").unwrap().base(), "http://127.0.0.1:27183");
        assert_eq!(Api::new("http://127.0.0.1:27183/", "t").unwrap().base(), "http://127.0.0.1:27183");
        for bad in ["https://127.0.0.1:27183", "http://localhost:27183", "http://evil.example:80", "127.0.0.1:27183"] {
            assert!(Api::new(bad, "t").is_err(), "{bad}");
        }
    }

    #[test]
    fn a_login_link_must_be_on_the_apis_own_address() {
        let base = "http://127.0.0.1:27183";
        assert_eq!(login_token_of(base, "http://127.0.0.1:27183/login?token=ab12_-Z").unwrap(), "ab12_-Z");
        for bad in [
            "http://127.0.0.1:27184/login?token=ab",
            "http://evil.example/login?token=ab",
            "http://127.0.0.1:27183/login?token=",
            "http://127.0.0.1:27183/login?token=ab&next=http://evil.example",
            "http://127.0.0.1:27183.evil.example/login?token=ab",
        ] {
            assert!(login_token_of(base, bad).is_err(), "{bad}");
        }
    }

    /// End to end against node-ui with its fake node: status, a login token
    /// that signs in once, pause and resume.
    #[test]
    fn talks_to_the_real_local_api() {
        let d = temp("real");
        let data = node_api::DataDir::new(&d);
        let params = node_ui::UiParams { bind: "127.0.0.1:0".parse().unwrap(), lan: false, data };
        let fake = std::sync::Arc::new(node_ui::fake::FakeNode::new(node_ui::fake::Scenario::Window));
        let fake_node = fake.clone();
        let h = node_ui::start(params, fake).unwrap();
        let api = Api::from_data_dir(&d).unwrap();
        assert_eq!(api.base(), format!("http://{}", h.local_addr));
        let st = api.status().unwrap();
        assert!(st.get("today").and_then(|t| t.as_u64()).is_some(), "{st}");
        let token = api.login_token().unwrap();
        assert_eq!(token.len(), 64);
        assert_ne!(api.login_token().unwrap(), token, "a fresh token each time");
        // Open in your browser, after the page stopped (crate::mend).
        let link = api.login_link().unwrap();
        let prefix = format!("http://{}/login?token=", h.local_addr);
        assert!(link.starts_with(&prefix) && link.len() == prefix.len() + 64, "{link}");
        api.control("pause_signing").unwrap();
        assert_eq!(api.status().unwrap()["signing_paused"], true);
        // rc.13: this Windows user's proxy, for the validator to offer.
        api.system_proxy(Some("127.0.0.1:7890")).unwrap();
        api.system_proxy(None).unwrap();
        let sent: Vec<_> = fake_node
            .commands()
            .into_iter()
            .filter_map(|c| match c {
                node_api::status::ControlCommand::SystemProxy { proxy_server } => Some(proxy_server),
                _ => None,
            })
            .collect();
        assert_eq!(sent, vec![Some("127.0.0.1:7890".to_string()), None]);
        api.control("resume_signing").unwrap();
        assert_eq!(api.status().unwrap()["signing_paused"], false);
        // The updater's Go back, with this app's admin token: the fake has no
        // updater, and says so.
        let refused = api.ask_back("0.1.0-rc.26").unwrap_err();
        assert_eq!(refused.to_string(), "This validator can't go back to 0.1.0-rc.26 through the updater.");
        let back = node_api::status::ControlCommand::GoBackByUpdater { to: "0.1.0-rc.26".into() };
        assert!(fake_node.commands().contains(&back));
        drop(h);
        // The page's listener is closed by now, but a child another test
        // thread forked while it was open holds a copy until it starts its
        // own program: the kernel still takes the connection, then resets
        // it or lets it time out (rc.14's pin CI on Ubuntu). Another test
        // may also take the freed port. So it asks again, for up to 10
        // seconds, until nothing answers.
        let until = std::time::Instant::now() + Duration::from_secs(10);
        let e = loop {
            let e = api.clone().with_timeout(Duration::from_secs(1)).status().unwrap_err();
            if matches!(e, Miss::NotRunning(_)) || std::time::Instant::now() >= until {
                break e;
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(matches!(e, Miss::NotRunning(_)), "{e:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The app tells the validator this computer's proxy at once when it
    /// changes, and again before the validator would forget it.
    #[test]
    fn the_proxy_is_told_when_it_changes_and_before_it_is_forgotten() {
        let t0 = std::time::Instant::now();
        let mut w = ProxyWord::default();
        let p = Some("127.0.0.1:7890".to_string());
        assert!(w.due(&p, t0));
        w.sent(p.clone(), t0);
        assert!(!w.due(&p, t0 + Duration::from_secs(60)));
        assert!(w.due(&None, t0 + Duration::from_secs(60)), "turned off");
        assert!(w.due(&p, t0 + PROXY_EVERY));
        assert!(PROXY_EVERY < Duration::from_secs(600), "within the validator's 10 minutes");
        // A failure: again after a minute, not at every poll.
        w.failed(t0 + Duration::from_secs(60));
        assert!(!w.due(&None, t0 + Duration::from_secs(70)));
        assert!(w.due(&None, t0 + Duration::from_secs(60) + PROXY_RETRY));
        // A restarted validator (another token) hears it at once.
        let mut w = ProxyWord::default();
        w.run(Some("a"));
        w.sent(p.clone(), t0);
        w.run(Some("a"));
        assert!(!w.due(&p, t0 + Duration::from_secs(1)));
        w.run(Some("b"));
        assert!(w.due(&p, t0 + Duration::from_secs(1)));
    }

    /// The app's copy of the identity proof is node-ui's.
    #[test]
    fn the_proof_is_node_uis() {
        for _ in 0..4 {
            let c = challenge();
            assert!(node_ui::identity::challenge_ok(&c), "{c}");
            assert_eq!(proof("a-token", &c), node_ui::identity::proof("a-token", &c));
        }
        assert_eq!(IDENTITY_PATH, node_ui::identity::PATH);
        assert!(same("abc", "abc") && !same("abc", "abd") && !same("abc", "ab"));
    }

    fn fake() -> std::sync::Arc<node_ui::fake::FakeNode> {
        std::sync::Arc::new(node_ui::fake::FakeNode::new(node_ui::fake::Scenario::Window))
    }

    /// B130, as testers met it: another program holds 127.0.0.1:6529 (the
    /// address every validator's page had, which config.toml still names
    /// after an upgrade), and another holds the port this install kept.
    /// The validator starts its page on a port of its own, run/api.json
    /// names it, and the app finds it there and passes the identity check.
    #[test]
    fn the_page_moves_off_taken_ports_and_the_app_finds_it() {
        let d = temp("moved");
        let data = node_api::DataDir::new(&d);
        // The old port: held here unless something on this computer holds
        // it already, which is the case under test either way.
        let _old = std::net::TcpListener::bind("127.0.0.1:6529");
        let kept = loop {
            let p = node_ui::port::draw();
            if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", p)) {
                break (p, l);
            }
        };
        node_ui::port::keep(&data, kept.0).unwrap();
        let config = node_api::Config::parse("[ui]\nenabled = true\nbind = \"127.0.0.1:6529\"\n").unwrap();
        let listen = config.ui.listen().unwrap();
        let started = node_ui::start_at(listen, false, data.clone(), fake()).unwrap();
        let port = started.handle.local_addr.port();
        assert_ne!(port, 6529, "never the old port");
        assert_ne!(port, kept.0, "not the port another program holds");
        assert_eq!(started.passed.first(), Some(&(kept.0, node_ui::Refused::InUse)));
        assert_eq!(node_ui::port::kept(&data), Some(port), "the new port is kept for the next start");
        let api = Api::from_data_dir(&d).unwrap();
        assert_eq!(api.base(), format!("http://127.0.0.1:{port}"));
        assert!(api.status().unwrap().get("today").is_some());
        assert_eq!(api.login_token().unwrap().len(), 64);
        drop(started);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// B130, the tester's case: another program binds the page's port on
    /// every interface, beside the page, as Node's servers do. On Windows
    /// the page's port is its own (SO_EXCLUSIVEADDRUSE) and that bind
    /// fails. Where it can succeed (macOS lets a wildcard bind sit beside a
    /// specific one), the app still talks to this validator alone: its
    /// identity check passes against the page, and the other program is
    /// never reached.
    #[test]
    fn a_wildcard_bind_beside_the_page_never_gets_the_app() {
        let d = temp("wildcard");
        let data = node_api::DataDir::new(&d);
        let loopback = node_api::config::UiListen::Install(std::net::Ipv4Addr::LOCALHOST.into());
        let started = node_ui::start_at(loopback, false, data.clone(), fake()).unwrap();
        let port = started.handle.local_addr.port();
        let others: Vec<std::net::TcpListener> =
            ["0.0.0.0", "::"].iter().filter_map(|ip| std::net::TcpListener::bind((*ip, port)).ok()).collect();
        if cfg!(windows) {
            assert!(others.is_empty(), "no other program binds the page's port on Windows");
        }
        for o in &others {
            o.set_nonblocking(true).unwrap();
        }
        let api = Api::from_data_dir(&d).unwrap();
        for _ in 0..5 {
            assert!(api.status().unwrap().get("today").is_some());
        }
        for o in &others {
            assert!(o.accept().is_err(), "the other program was never reached");
        }
        drop(started);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A server on `l` that answers every request with `answer` and hands
    /// back each request it read.
    fn another_program(l: std::net::TcpListener, answer: String) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut s) = conn else { return };
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                while !String::from_utf8_lossy(&req).contains("\r\n\r\n") {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                let _ = s.write_all(answer.as_bytes());
                if tx.send(String::from_utf8_lossy(&req).to_string()).is_err() {
                    return;
                }
            }
        });
        rx
    }

    /// B130: the validator stopped and another program took its port. The
    /// app asks it the challenge, without the token, and refuses it: no
    /// status, no login, no page.
    #[test]
    fn another_program_on_the_port_is_refused() {
        let d = temp("impostor");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let f = node_api::paths::ApiFile { url: format!("http://{addr}"), token: "the-runs-token".into(), pid: 7 };
        std::fs::write(api_file(&d), serde_json::to_vec(&f).unwrap()).unwrap();
        let page = "<html>another program's page</html>";
        let seen = another_program(l, format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{page}", page.len()));
        let e = Api::from_data_dir(&d).unwrap_err();
        assert!(matches!(&e, Miss::NotTheValidator(m) if m.contains(&addr.to_string())), "{e:?}");
        let asked = seen.recv().unwrap();
        assert!(asked.starts_with("GET /api/v1/identity?challenge="), "{asked}");
        assert!(!asked.contains("the-runs-token") && !asked.contains("Authorization"), "{asked}");
        assert!(seen.try_recv().is_err(), "nothing more was asked");
        // One that answers like a validator, with another run's key.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let f = node_api::paths::ApiFile { url: format!("http://{addr}"), token: "the-runs-token".into(), pid: 7 };
        std::fs::write(api_file(&d), serde_json::to_vec(&f).unwrap()).unwrap();
        let body = serde_json::json!({ "proof": proof("another-token", &challenge()) }).to_string();
        let seen = another_program(l, format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
        assert!(matches!(Api::from_data_dir(&d), Err(Miss::NotTheValidator(_))));
        assert!(!seen.recv().unwrap().contains("the-runs-token"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A server on `l` that answers its requests in turn with `answers`:
    /// `None` reads the request whole and closes with no answer, as a
    /// validator did when a handler ran past its connection's deadline
    /// (the devnet's S10 H3). Hands back each request's first line.
    fn scripted(l: std::net::TcpListener, answers: Vec<Option<String>>) -> std::sync::mpsc::Receiver<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for (conn, answer) in l.incoming().zip(answers) {
                let Ok(mut s) = conn else { return };
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut req = Vec::new();
                let mut buf = [0u8; 4096];
                // The head, then the body by its length.
                loop {
                    let text = String::from_utf8_lossy(&req).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("Content-Length: "))
                            .and_then(|n| n.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= len {
                            break;
                        }
                    }
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => req.extend_from_slice(&buf[..n]),
                    }
                }
                if let Some(a) = answer {
                    let _ = s.write_all(a.as_bytes());
                }
                let _ = s.shutdown(std::net::Shutdown::Both);
                let first = String::from_utf8_lossy(&req).lines().next().unwrap_or_default().to_string();
                if tx.send(first).is_err() {
                    return;
                }
            }
        });
        rx
    }

    fn json_answer(status: &str, body: &str) -> Option<String> {
        Some(format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }

    /// Pause signing whose answer didn't arrive: the app says it may have
    /// gone through, reads the status, and finds signing paused, so no
    /// error. The same after node-ui's 504, which says the validator is
    /// still at it.
    #[test]
    fn a_lost_answer_to_pause_is_checked_against_the_status() {
        for first in
            [None, json_answer("504 Gateway Timeout", r#"{"error":"The validator worked on this for 3 minutes"}"#)]
        {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let api = Api::new(&format!("http://{}", l.local_addr().unwrap()), "t").unwrap();
            let seen = scripted(
                l,
                vec![
                    first.clone(),
                    json_answer("200 OK", r#"{"signing_paused":false}"#),
                    json_answer("200 OK", r#"{"signing_paused":true}"#),
                ],
            );
            let mut said = 0;
            let r = api.set_paused_every(true, Duration::from_millis(10), || said += 1);
            assert_eq!(r, Ok(Paused::Found), "{first:?}");
            assert_eq!(said, 1, "it said it was checking, once");
            let asked: Vec<String> = (0..3).map(|_| seen.recv().unwrap()).collect();
            assert_eq!(
                asked,
                ["POST /api/v1/control HTTP/1.1", "GET /api/v1/status HTTP/1.1", "GET /api/v1/status HTTP/1.1"],
                "the command once, then the status: never the command again"
            );
        }
    }

    /// Resume whose answer didn't arrive, and the status still shows
    /// signing paused: the error screen says so and what to press. With no
    /// answer at all, it says it can't tell.
    #[test]
    fn a_lost_answer_to_resume_that_did_not_go_through_says_so() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api = Api::new(&format!("http://{}", l.local_addr().unwrap()), "t").unwrap();
        let paused = json_answer("200 OK", r#"{"signing_paused":true}"#);
        let mut answers = vec![None];
        answers.extend(std::iter::repeat_n(paused, CHECK_TRIES as usize));
        let _seen = scripted(l, answers);
        let e = api.set_paused_every(false, Duration::from_millis(10), || {}).unwrap_err();
        assert_eq!(
            e,
            Miss::Failed(
                "The validator's answer to Resume signing didn't arrive, and its status still shows signing paused. \
                 Press Resume signing again."
                    .into()
            )
        );
        // Nothing answers the status either.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api = Api::new(&format!("http://{}", l.local_addr().unwrap()), "t").unwrap();
        let _seen = scripted(l, vec![None; 1 + CHECK_TRIES as usize]);
        let e = api.set_paused_every(true, Duration::from_millis(10), || {}).unwrap_err();
        assert_eq!(
            e.to_string(),
            "The validator's answer to Pause signing didn't arrive, and it isn't answering now, so the app can't \
             tell whether signing is paused. Look again once it answers."
        );
    }

    /// An answer that arrives: no check, and a refusal stays a refusal.
    #[test]
    fn an_answer_that_arrives_is_taken_as_it_is() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api = Api::new(&format!("http://{}", l.local_addr().unwrap()), "t").unwrap();
        let _seen = scripted(
            l,
            vec![json_answer("200 OK", r#"{"reply":"ok"}"#), json_answer("409 Conflict", r#"{"error":"not now"}"#)],
        );
        let mut said = 0;
        assert_eq!(api.set_paused_every(true, Duration::from_millis(10), || said += 1), Ok(Paused::Answered));
        let e = api.set_paused_every(true, Duration::from_millis(10), || said += 1).unwrap_err();
        assert_eq!(e, Miss::Failed("the validator answered 409: not now".into()));
        assert_eq!(said, 0);
    }

    /// The validator's own page, serving as many connections as it may,
    /// answers 503 "busy; try again" (node-ui server.rs): a page that does
    /// not answer for now, never "another program" (a tester behind the
    /// Great Firewall saw that screen again and again, rc.8). Another
    /// program's 404 is still another program, with its words in the log.
    #[test]
    fn a_busy_page_is_not_another_program() {
        let d = temp("busy");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let f = node_api::paths::ApiFile { url: format!("http://{addr}"), token: "the-runs-token".into(), pid: 7 };
        std::fs::write(api_file(&d), serde_json::to_vec(&f).unwrap()).unwrap();
        let busy = "busy; try again";
        let _seen = another_program(
            l,
            format!(
                "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: {}\r\n\r\n{busy}",
                busy.len()
            ),
        );
        let e = Api::from_data_dir(&d).unwrap_err();
        assert!(matches!(&e, Miss::Failed(m) if m.ends_with("the page answered 503: \"busy; try again\"")), "{e:?}");
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let f = node_api::paths::ApiFile { url: format!("http://{addr}"), token: "the-runs-token".into(), pid: 7 };
        std::fs::write(api_file(&d), serde_json::to_vec(&f).unwrap()).unwrap();
        let _seen = another_program(l, "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found".into());
        let e = Api::from_data_dir(&d).unwrap_err();
        assert!(matches!(&e, Miss::NotTheValidator(m) if m.ends_with("(HTTP 404: \"not found\")")), "{e:?}");
        assert_eq!(said(b""), "");
        assert_eq!(said("a\r\n  b\u{7}".as_bytes()), ": \"a b\"");
        assert_eq!(said(&[b'x'; 200]).len(), ": \"\"".len() + 60);
        let _ = std::fs::remove_dir_all(&d);
    }
}
