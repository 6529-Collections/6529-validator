//! Fetching the live files (P53 §12 item 2, P38 §2.6).
//!
//! The crate does no network I/O itself. Every request goes through a
//! [`Fetcher`], which the binary supplies (its built-in Tor client, P53
//! §8.1); with the `http` feature, `http::UreqFetcher` is a plain HTTPS
//! implementation for the opt-in API path, the manual run and live tests.
//! Every URL is `https://`; a fetcher must refuse anything else and follow
//! at most a few redirects, all of them HTTPS.
//!
//! - **Arweave by default.** [`ArweaveSource`] fetches an upload by its
//!   Arweave id from a configurable gateway list, in a random order. It
//!   verifies the data against the transaction ([`crate::arweave`]): the
//!   header's signature by the uploader's known address and the data's
//!   `data_root`. A body is accepted when it verifies; peers' reported
//!   hashes are then compared with it, and any that differ are reported as
//!   a conflict ([`LiveSource::peer_conflicts`]). When no gateway serves a
//!   header that verifies, a body is accepted only if peers reported hashes
//!   and every one of them names that body; with no reported hash, or with
//!   reported hashes that disagree, nothing unverified is accepted. Ids come
//!   from peers' CompareReports, or from a gateway's index of the uploader's
//!   address ([`ArweaveSource::find_uploads`]).
//! - **The 6529.io API only when opted in.** [`ApiSource`] cannot be built
//!   unless [`ApiConfig::enabled`] is set, and has no default base URL.
//! - **Politeness.** Every request carries a generic browser User-Agent
//!   (opt-in nodes may name the project instead, as P38 §2.6 asked) and is
//!   preceded by a random delay. No credentials, no authenticated endpoint.
//! - **Blind.** Every fetch of live data takes a [`BlindToken`]. A fetched
//!   file's bytes are neither parsed nor handed out until
//!   [`FetchedFile::open`] has checked the file's own date column against
//!   the token, before anything else in the file is parsed, so that no
//!   parse error ever quotes another cycle's data; an [`OpenedFile`] hands
//!   its raw bytes to storage only under the token too. The API's current
//!   values need a token signed in today's window and today's cycle closed
//!   by every key ([`BlindToken::check_current`]).
//! - **Provenance.** A [`LiveSource`] (where a file came from, its hashes,
//!   whether it was checked against its Arweave transaction, what peers
//!   reported) is made only by this module's fetching and verification
//!   code: its fields are private, and a [`FetchedFile`]'s source cannot be
//!   replaced or edited, so a report's sources say only what was checked.

use crate::api;
use crate::arweave::{ArweaveAddress, ArweaveError, TxHeader, VerifiedTx};
use crate::blind::{BlindError, BlindToken};
use crate::hash::{FileDigest, ReportedHash};
use crate::upload::{self, ParseError, Upload, UploadKind};
use std::fmt;
use std::time::Duration;

/// The User-Agent of an ordinary browser (Tor Browser's), so that a
/// request does not single out a validator (P53 §12 item 2).
pub const GENERIC_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";

/// The User-Agent that names the project, for opt-in nodes (P38 §2.6).
pub const PROJECT_USER_AGENT: &str = "6529validator-compare/0.1 (+https://github.com/6529-Collections/6529validator)";

/// Public Arweave gateways that served the uploads by id on 2026-10-14.
/// The list is configuration: [`Gateways::new`] takes any list.
pub const DEFAULT_GATEWAYS: [&str; 4] =
    ["https://arweave.net", "https://ar-io.dev", "https://ardrive.net", "https://turbo-gateway.com"];

/// Uploads were about 46 MB in October 2026; refuse anything far larger.
pub const DEFAULT_MAX_BYTES: u64 = 256 << 20;

/// A transaction header is under 4 KB; refuse anything far larger.
pub const MAX_HEADER_BYTES: u64 = 64 << 10;

/// Redirects a fetcher may follow, all HTTPS.
pub const MAX_REDIRECTS: u32 = 3;

/// An HTTP method with its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post { content_type: String, body: Vec<u8> },
}

/// One request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub method: Method,
    /// Always `https://`.
    pub url: String,
    pub user_agent: String,
    /// A response body longer than this is refused.
    pub max_bytes: u64,
}

/// Why a fetch failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// Connection, TLS, timeout or read failure.
    Transport(String),
    /// A response other than 2xx.
    Status(u16),
    /// The body exceeded the request's `max_bytes`.
    TooLarge { limit: u64 },
    /// A URL that is not `https://`, or a redirect to one.
    NotHttps(String),
    /// The 6529.io API was asked for without opting in (P53 §12 item 2).
    NotOptedIn,
    /// Not a valid Arweave id or URL.
    BadId(String),
    /// Configuration error (gateway list, base URL).
    Config(String),
    /// No gateway returned an acceptable body; one line per attempt.
    NoMatchingBody { id: String, attempts: Vec<String> },
    /// A transaction signed by another key than the uploader's.
    Arweave(ArweaveError),
    /// The blind gate refused.
    Blind(BlindError),
    /// A response that does not parse.
    Parse(String),
    /// No byte of the body came for this many seconds
    /// ([`Fetcher::fetch_into`]).
    Stalled { secs: u64 },
    /// The sink refused the bytes: a full disk, or a download no longer
    /// wanted ([`Sink::write`]).
    Sink(String),
    /// A partial answer (206) that doesn't start where the request asked.
    Range(String),
}

impl fmt::Display for FetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FetchError::Transport(e) => write!(f, "transport error: {}", e),
            FetchError::Status(s) => write!(f, "HTTP status {}", s),
            FetchError::TooLarge { limit } => write!(f, "body larger than {} bytes", limit),
            FetchError::NotHttps(u) => write!(f, "{:?} is not an https:// URL", u),
            FetchError::NotOptedIn => write!(f, "the 6529.io API is used only by nodes that opt in"),
            FetchError::BadId(e) => write!(f, "bad Arweave id: {}", e),
            FetchError::Config(e) => write!(f, "configuration: {}", e),
            FetchError::NoMatchingBody { id, attempts } => {
                write!(f, "no gateway returned an acceptable body for {}: {}", id, attempts.join("; "))
            }
            FetchError::Arweave(e) => write!(f, "{}", e),
            FetchError::Blind(e) => write!(f, "{}", e),
            FetchError::Parse(e) => write!(f, "response does not parse: {}", e),
            FetchError::Stalled { secs } => write!(f, "no data came for {} s", secs),
            FetchError::Sink(e) => write!(f, "the body could not be kept: {}", e),
            FetchError::Range(e) => write!(f, "a partial answer that doesn't match the request: {}", e),
        }
    }
}

impl FetchError {
    /// A [`Sink`]'s refusal.
    pub fn sink(e: std::io::Error) -> Self {
        FetchError::Sink(e.to_string())
    }
}

impl std::error::Error for FetchError {}

impl From<BlindError> for FetchError {
    fn from(e: BlindError) -> Self {
        FetchError::Blind(e)
    }
}

/// Where [`Fetcher::fetch_into`] puts a body as it arrives.
pub trait Sink {
    /// The body starts at byte `at` of the file: the `from` asked for when
    /// the server sends the rest, 0 when it sends the whole file again.
    /// Called once, before the first [`Sink::write`]; the sink drops what
    /// it holds from `at` on.
    fn begin(&mut self, at: u64) -> std::io::Result<()>;
    /// The next bytes. An error ends the fetch with [`FetchError::Sink`].
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()>;
}

/// Gets bytes by URL. The binary's implementation routes through Tor.
/// Implementations refuse URLs that are not `https://` and follow at most
/// [`MAX_REDIRECTS`] redirects, each to an `https://` URL.
pub trait Fetcher {
    fn fetch(&self, request: &Request) -> Result<Vec<u8>, FetchError>;

    /// A GET's body into `sink` as it arrives, from byte `from` of the
    /// file on, for a download that resumes. With `from` above 0 the
    /// request asks for the rest (`Range: bytes=<from>-`). A 206 must say
    /// that it starts at `from` (its `Content-Range`); a 200 is the whole
    /// file, and `sink` begins again at 0. `max_bytes` bounds the whole
    /// file, `from` included. No byte for `stall` ends the fetch with
    /// [`FetchError::Stalled`]; bytes keep it going. What reached `sink`
    /// before an error stays there, to resume from.
    ///
    /// The default fetches the whole body with [`Fetcher::fetch`] and hands
    /// it over from 0, as a server that ignores ranges would.
    fn fetch_into(&self, request: &Request, from: u64, stall: Duration, sink: &mut dyn Sink) -> Result<(), FetchError> {
        let _ = (from, stall);
        let body = self.fetch(request)?;
        sink.begin(0).map_err(FetchError::sink)?;
        sink.write(&body).map_err(FetchError::sink)
    }
}

/// `url` is `https://` with a host.
pub fn require_https(url: &str) -> Result<(), FetchError> {
    match url.strip_prefix("https://") {
        Some(rest) if !rest.is_empty() && !rest.starts_with('/') => Ok(()),
        _ => Err(FetchError::NotHttps(url.to_string())),
    }
}

fn fetch_https(fetcher: &dyn Fetcher, req: &Request) -> Result<Vec<u8>, FetchError> {
    require_https(&req.url)?;
    fetcher.fetch(req)
}

/// Waits between requests. [`ThreadPause`] sleeps; tests record.
pub trait Pause {
    fn pause(&mut self, d: Duration);
}

/// Sleeps the current thread.
pub struct ThreadPause;

impl Pause for ThreadPause {
    fn pause(&mut self, d: Duration) {
        std::thread::sleep(d)
    }
}

/// A source of random numbers for delays and gateway order. Nothing here
/// needs cryptographic randomness, only unpredictability between nodes.
pub trait RandomSource {
    fn next_u64(&mut self) -> u64;
}

/// SplitMix64 seeded from the standard library's per-process random hash
/// keys and the clock.
pub struct ProcessRandom {
    state: u64,
}

impl ProcessRandom {
    pub fn new() -> Self {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        h.write_u128(now);
        ProcessRandom { state: h.finish() }
    }

    /// A fixed seed, for tests.
    pub fn seeded(seed: u64) -> Self {
        ProcessRandom { state: seed }
    }
}

impl Default for ProcessRandom {
    fn default() -> Self {
        Self::new()
    }
}

impl RandomSource for ProcessRandom {
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// User-Agent and delay for every request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Politeness {
    pub user_agent: String,
    /// Each request waits a uniformly random delay in `[min_delay, max_delay]`.
    pub min_delay: Duration,
    pub max_delay: Duration,
}

impl Politeness {
    /// The default: a generic User-Agent and 2 to 30 seconds before each
    /// request. The bounds are an engineering estimate, not a spec value.
    pub fn generic() -> Self {
        Politeness {
            user_agent: GENERIC_USER_AGENT.into(),
            min_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(30),
        }
    }

    /// Opt-in nodes: the project's User-Agent and P38 §2.6's pace of about
    /// one request a second.
    pub fn opt_in() -> Self {
        Politeness {
            user_agent: PROJECT_USER_AGENT.into(),
            min_delay: Duration::from_millis(1100),
            max_delay: Duration::from_millis(3000),
        }
    }

    /// A random delay within the bounds.
    pub fn delay(&self, rng: &mut dyn RandomSource) -> Duration {
        let lo = self.min_delay.as_millis() as u64;
        let hi = self.max_delay.as_millis() as u64;
        if hi <= lo {
            return Duration::from_millis(lo);
        }
        Duration::from_millis(lo + rng.next_u64() % (hi - lo + 1))
    }
}

/// An Arweave transaction id: 43 characters of base64url.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ArweaveId(String);

impl ArweaveId {
    pub fn parse(s: &str) -> Result<ArweaveId, FetchError> {
        let ok = s.len() == 43 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
        if ok {
            Ok(ArweaveId(s.to_string()))
        } else {
            Err(FetchError::BadId(format!("{:?} is not 43 base64url characters", s)))
        }
    }

    /// The id at the end of a gateway URL such as the listing's
    /// `https://arweave.net/<id>`.
    pub fn from_url(url: &str) -> Result<ArweaveId, FetchError> {
        let path = url.split(['?', '#']).next().unwrap_or("");
        let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
        ArweaveId::parse(last)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ArweaveId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A list of gateway base URLs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Gateways(Vec<String>);

impl Gateways {
    /// Each entry is an `https://` base URL without a path; at least one.
    pub fn new<S: AsRef<str>>(list: &[S]) -> Result<Gateways, FetchError> {
        if list.is_empty() {
            return Err(FetchError::Config("no Arweave gateway configured".into()));
        }
        let mut out = Vec::new();
        for g in list {
            let g = g.as_ref().trim_end_matches('/');
            let host = g.strip_prefix("https://").unwrap_or("");
            if host.is_empty() || host.contains('/') || host.contains('?') {
                return Err(FetchError::Config(format!("gateway {:?} is not an https:// base URL", g)));
            }
            out.push(g.to_string());
        }
        Ok(Gateways(out))
    }

    pub fn default_list() -> Gateways {
        Gateways::new(&DEFAULT_GATEWAYS).expect("default gateways are valid")
    }

    pub fn list(&self) -> &[String] {
        &self.0
    }

    /// The URL of `id` on every gateway, in list order.
    pub fn urls(&self, id: &ArweaveId) -> Vec<String> {
        self.0.iter().map(|g| format!("{}/{}", g, id)).collect()
    }

    /// The gateway's GraphQL endpoint.
    pub fn graphql_url(&self, index: usize) -> Option<String> {
        self.0.get(index).map(|g| format!("{}/graphql", g))
    }
}

/// Where a live file came from and what it hashed to: P53 §7.5's "live
/// sources used". Made only by this module, when it fetches or reads the
/// bytes, so every claim in it (above all [`LiveSource::arweave_verified`])
/// was checked here; the fields are read-only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveSource {
    what: SourceKind,
    arweave_id: Option<ArweaveId>,
    served_by: String,
    digest: FileDigest,
    arweave_verified: bool,
    peer_reports: usize,
    peer_reports_matched: usize,
    peer_conflicts: Vec<ReportedHash>,
}

impl LiveSource {
    /// A source with only a digest: bytes the node already held, or an API
    /// response. Nothing about it was verified.
    pub(crate) fn local(what: SourceKind, served_by: &str, digest: FileDigest) -> LiveSource {
        LiveSource {
            what,
            arweave_id: None,
            served_by: served_by.into(),
            digest,
            arweave_verified: false,
            peer_reports: 0,
            peer_reports_matched: 0,
            peer_conflicts: vec![],
        }
    }

    /// What the source is: an upload once opened, or an API path.
    pub fn what(&self) -> &SourceKind {
        &self.what
    }

    /// The Arweave id, for an upload: the id fetched, or the id the caller
    /// named for bytes it already held (unverified unless
    /// [`LiveSource::arweave_verified`]).
    pub fn arweave_id(&self) -> Option<&ArweaveId> {
        self.arweave_id.as_ref()
    }

    /// The gateway or API base that served it, or the caller's label for
    /// bytes it already held.
    pub fn served_by(&self) -> &str {
        &self.served_by
    }

    /// SHA-256 and Keccak-256 of the bytes.
    pub fn digest(&self) -> &FileDigest {
        &self.digest
    }

    /// The body was checked here against its Arweave transaction: signed by
    /// the expected uploader, `data_root` and size as signed.
    pub fn arweave_verified(&self) -> bool {
        self.arweave_verified
    }

    /// Peer-reported hashes offered.
    pub fn peer_reports(&self) -> usize {
        self.peer_reports
    }

    /// Peer-reported hashes that name these bytes.
    pub fn peer_reports_matched(&self) -> usize {
        self.peer_reports_matched
    }

    /// Reported hashes that name another file than the accepted one: a
    /// conflict among peers (AL2).
    pub fn peer_conflicts(&self) -> &[ReportedHash] {
        &self.peer_conflicts
    }
}

/// What a live source is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SourceKind {
    /// A file fetched but not yet opened: its kind is not known.
    Unopened,
    Upload(UploadKind),
    /// An API response, by path (for example `/tdh/consolidated_metrics`).
    Api(String),
}

/// A file fetched for cycle `cycle_day`, not yet admitted. Its bytes are
/// not readable: [`FetchedFile::open`] is the only way in. Its source is
/// set by the code that fetched and verified it, and is read-only.
pub struct FetchedFile {
    cycle_day: u32,
    bytes: Vec<u8>,
    source: LiveSource,
}

impl fmt::Debug for FetchedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FetchedFile")
            .field("cycle_day", &self.cycle_day)
            .field("bytes", &self.bytes.len())
            .field("source", &self.source)
            .finish()
    }
}

impl FetchedFile {
    /// Build from bytes the node already holds (its content-addressed
    /// store, a peer, a test), with their provenance. Needs the token of
    /// the cycle they are meant for.
    pub fn from_bytes(
        token: &BlindToken<'_>,
        bytes: Vec<u8>,
        arweave_id: Option<ArweaveId>,
        served_by: &str,
    ) -> Result<FetchedFile, BlindError> {
        token.recheck()?;
        let mut source = LiveSource::local(SourceKind::Unopened, served_by, FileDigest::of(&bytes));
        source.arweave_id = arweave_id;
        Ok(FetchedFile { cycle_day: token.cycle_day(), bytes, source })
    }

    /// Where the file came from, as the fetching code recorded it.
    pub fn source(&self) -> &LiveSource {
        &self.source
    }

    /// Parse the upload and admit it for the token's cycle: the token must
    /// be the one the file was fetched with, and the file's own `date` must
    /// name that cycle.
    ///
    /// The order is the gate's: first the token against the cycle the file
    /// was fetched for, then the header and the `date` column of every row
    /// against the token (a file of another cycle is refused with
    /// [`BlindError::CycleMismatch`] as soon as its first row is read), and
    /// only then the full parse. So a [`ParseError`] is about a file whose
    /// every row is of the token's cycle, and the date check itself quotes
    /// no value.
    pub fn open(self, token: &BlindToken<'_>) -> Result<OpenedFile, OpenError> {
        self.open_inner(token, None)
    }

    /// [`FetchedFile::open`], refusing an upload of the other kind.
    pub fn open_as(self, token: &BlindToken<'_>, kind: UploadKind) -> Result<OpenedFile, OpenError> {
        self.open_inner(token, Some(kind))
    }

    fn open_inner(mut self, token: &BlindToken<'_>, kind: Option<UploadKind>) -> Result<OpenedFile, OpenError> {
        token.check(self.cycle_day).map_err(OpenError::Blind)?;
        match upload::check_dates(&self.bytes, token.cycle_day()) {
            Ok(()) => {}
            Err(upload::DateGate::OtherCycle(data)) => {
                return Err(OpenError::Blind(BlindError::CycleMismatch { token: token.cycle_day(), data }))
            }
            Err(upload::DateGate::Parse(e)) => return Err(OpenError::Parse(e)),
        }
        // Every row's date is the token's cycle: the parse below reads the
        // same date column and gives the same cycle day.
        let upload = match kind {
            Some(k) => upload::parse_kind(&self.bytes, k),
            None => upload::parse_upload(&self.bytes),
        }
        .map_err(OpenError::Parse)?;
        self.source.what = SourceKind::Upload(upload.kind());
        Ok(OpenedFile { upload, source: self.source, bytes: self.bytes })
    }
}

/// An upload admitted for its own cycle.
#[derive(Clone, Debug)]
pub struct OpenedFile {
    upload: Upload,
    source: LiveSource,
    bytes: Vec<u8>,
}

impl OpenedFile {
    pub fn upload(&self) -> &Upload {
        &self.upload
    }

    pub fn source(&self) -> &LiveSource {
        &self.source
    }

    /// The raw bytes, for the node's evidence store: only with the token of
    /// the file's own cycle.
    pub fn raw_for_storage(&self, token: &BlindToken<'_>) -> Result<&[u8], BlindError> {
        token.check(self.upload.cycle_day())?;
        Ok(&self.bytes)
    }

    pub fn into_parts(self) -> (Upload, LiveSource) {
        (self.upload, self.source)
    }
}

/// Why a fetched file was not admitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    Blind(BlindError),
    Parse(ParseError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::Blind(e) => write!(f, "{}", e),
            OpenError::Parse(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for OpenError {}

/// Fetches uploads by Arweave id across gateways.
pub struct ArweaveSource<'a> {
    fetcher: &'a dyn Fetcher,
    gateways: Gateways,
    uploader: ArweaveAddress,
    politeness: Politeness,
    pause: Box<dyn Pause + 'a>,
    rng: Box<dyn RandomSource + 'a>,
    pub max_bytes: u64,
}

/// The transaction behind an id, as far as the gateways let us check it.
enum TxCheck {
    Verified(VerifiedTx),
    /// No gateway served a header that verifies; one line per attempt.
    Unavailable(Vec<String>),
}

impl<'a> ArweaveSource<'a> {
    /// `uploader` is the address whose signature every upload must carry
    /// ([`ArweaveAddress::known_uploader`] for 6529.io's).
    pub fn new(
        fetcher: &'a dyn Fetcher,
        gateways: Gateways,
        uploader: ArweaveAddress,
        politeness: Politeness,
        pause: Box<dyn Pause + 'a>,
        rng: Box<dyn RandomSource + 'a>,
    ) -> Self {
        ArweaveSource { fetcher, gateways, uploader, politeness, pause, rng, max_bytes: DEFAULT_MAX_BYTES }
    }

    /// Gateways in a fresh random order (Fisher-Yates).
    fn order(&mut self) -> Vec<String> {
        let mut g = self.gateways.list().to_vec();
        for i in (1..g.len()).rev() {
            let j = (self.rng.next_u64() % (i as u64 + 1)) as usize;
            g.swap(i, j);
        }
        g
    }

    fn get(&mut self, url: String, method: Method, max_bytes: u64) -> Result<Vec<u8>, FetchError> {
        let d = self.politeness.delay(self.rng.as_mut());
        self.pause.pause(d);
        let req = Request { method, url, user_agent: self.politeness.user_agent.clone(), max_bytes };
        fetch_https(self.fetcher, &req)
    }

    /// The header of `id` from the first gateway that serves one that
    /// verifies. A valid signature by another key is final: the id is not
    /// an upload.
    fn check_tx(&mut self, id: &ArweaveId) -> Result<TxCheck, FetchError> {
        let mut attempts = Vec::new();
        for gateway in self.order() {
            let url = format!("{}/tx/{}", gateway, id);
            match self.get(url, Method::Get, MAX_HEADER_BYTES) {
                Err(e) => attempts.push(format!("{} header: {}", gateway, e)),
                Ok(bytes) => match TxHeader::parse(&bytes).and_then(|h| h.verify(id, &self.uploader)) {
                    Ok(v) => return Ok(TxCheck::Verified(v)),
                    Err(e @ ArweaveError::NotUploader { .. }) => return Err(FetchError::Arweave(e)),
                    Err(e) => attempts.push(format!("{} header: {}", gateway, e)),
                },
            }
        }
        Ok(TxCheck::Unavailable(attempts))
    }

    /// Fetch upload `id` for the token's cycle. `reported` are the hashes
    /// the caller trusts from peers. The rules are in the module
    /// documentation: a body that verifies against the uploader's signed
    /// transaction is accepted, and reported hashes that differ from it are
    /// returned as conflicts; without a verified transaction a body is
    /// accepted only if every reported hash names it, and never with no
    /// reported hash at all.
    pub fn fetch(
        &mut self,
        token: &BlindToken<'_>,
        id: &ArweaveId,
        reported: &[ReportedHash],
    ) -> Result<FetchedFile, FetchError> {
        token.recheck()?;
        let tx = self.check_tx(id)?;
        let mut attempts = match &tx {
            TxCheck::Verified(_) => vec![],
            TxCheck::Unavailable(a) => a.clone(),
        };
        if let TxCheck::Unavailable(_) = tx {
            if reported.is_empty() {
                attempts.push("no verified transaction and no reported hash: nothing can be accepted".into());
                return Err(FetchError::NoMatchingBody { id: id.to_string(), attempts });
            }
        }
        for gateway in self.order() {
            let url = format!("{}/{}", gateway, id);
            let bytes = match self.get(url, Method::Get, self.max_bytes) {
                Err(e) => {
                    attempts.push(format!("{}: {}", gateway, e));
                    continue;
                }
                Ok(b) => b,
            };
            let digest = FileDigest::of(&bytes);
            let matched = reported.iter().filter(|r| digest.matches(r)).count();
            let conflicts: Vec<ReportedHash> = reported.iter().filter(|r| !digest.matches(r)).copied().collect();
            let verified = match &tx {
                TxCheck::Verified(v) => match v.check_data(&bytes) {
                    Ok(()) => true,
                    Err(e) => {
                        attempts.push(format!("{}: {}", gateway, e));
                        continue;
                    }
                },
                TxCheck::Unavailable(_) => {
                    if !conflicts.is_empty() {
                        attempts.push(format!(
                            "{}: unverified, and {} of {} reported hashes name another file",
                            gateway,
                            conflicts.len(),
                            reported.len()
                        ));
                        continue;
                    }
                    false
                }
            };
            return Ok(FetchedFile {
                cycle_day: token.cycle_day(),
                bytes,
                source: LiveSource {
                    what: SourceKind::Unopened,
                    arweave_id: Some(id.clone()),
                    served_by: gateway,
                    digest,
                    arweave_verified: verified,
                    peer_reports: reported.len(),
                    peer_reports_matched: matched,
                    peer_conflicts: conflicts,
                },
            });
        }
        Err(FetchError::NoMatchingBody { id: id.to_string(), attempts })
    }

    /// Ask a gateway's GraphQL index for the uploader's recent CSV
    /// transactions (P53 §12 item 2, "an Arweave gateway's index of the
    /// uploader's address"). Ids and times reveal no TDH value, and a
    /// file fetched by id opens only for its own cycle; a token is still
    /// required, so that a node that has closed no cycle reads nothing.
    pub fn find_uploads(&mut self, token: &BlindToken<'_>, first: u32) -> Result<Vec<api::ArweaveTx>, FetchError> {
        token.recheck()?;
        let body = api::graphql_uploads_query(self.uploader.as_str(), first)?;
        let mut last = FetchError::Config("no gateway".into());
        for i in 0..self.gateways.list().len() {
            let url = self.gateways.graphql_url(i).expect("index in range");
            let method = Method::Post { content_type: "application/json".into(), body: body.clone().into_bytes() };
            match self.get(url, method, self.max_bytes) {
                Ok(bytes) => return api::parse_graphql_uploads(&bytes),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

/// The opt-in switch for 6529.io's API (P53 §12 item 2). Off by default;
/// the base URL has no default and comes from the node's configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ApiConfig {
    pub enabled: bool,
    /// For example the API root that P38 §2.6 names, ending in `/api`.
    pub base_url: String,
}

/// Unix time, for the API's current-day check.
pub trait Clock {
    fn now_unix(&self) -> u64;
}

/// The system clock.
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }
}

/// Reads 6529.io's public API. Exists only for nodes that opted in.
///
/// The API serves current values with no cycle of their own (the upload
/// listing's newest rows, live TDH, today's totals and rules): read on day
/// `D`, they are cycle `D`'s live values. So every request, before it is
/// sent, needs a token whose cycle was signed in today's window, and every
/// key must have closed today's cycle ([`BlindToken::check_current`]). For
/// today's own token that is its cycle. A token of an earlier cycle signed
/// LATE in today's window (P53 §10.2) reads only once today's cycle is
/// closed too; until then its requests fail with
/// [`BlindError::CurrentDayOpen`] and that cycle is compared without L4
/// ([`crate::engine::LiveInput::with_l4_unavailable`]). A token kept from an
/// earlier day cannot read today's values ([`BlindError::StaleToken`]).
/// The raw responses are not handed out; each reader returns only the typed
/// values it parsed.
pub struct ApiSource<'a> {
    fetcher: &'a dyn Fetcher,
    base: String,
    politeness: Politeness,
    pause: Box<dyn Pause + 'a>,
    rng: Box<dyn RandomSource + 'a>,
    clock: Box<dyn Clock + 'a>,
    pub max_bytes: u64,
}

impl<'a> ApiSource<'a> {
    /// Refuses unless `config.enabled`.
    pub fn new(
        config: &ApiConfig,
        fetcher: &'a dyn Fetcher,
        politeness: Politeness,
        pause: Box<dyn Pause + 'a>,
        rng: Box<dyn RandomSource + 'a>,
        clock: Box<dyn Clock + 'a>,
    ) -> Result<Self, FetchError> {
        if !config.enabled {
            return Err(FetchError::NotOptedIn);
        }
        let base = config.base_url.trim_end_matches('/');
        if !base.starts_with("https://") || base.len() <= "https://".len() {
            return Err(FetchError::Config(format!("API base {:?} is not an https:// URL", base)));
        }
        Ok(ApiSource { fetcher, base: base.to_string(), politeness, pause, rng, clock, max_bytes: DEFAULT_MAX_BYTES })
    }

    /// GET `path_and_query` (starting with `/`) under the base URL, with
    /// its digest for the report.
    fn get(&mut self, token: &BlindToken<'_>, path_and_query: &str) -> Result<(Vec<u8>, LiveSource), FetchError> {
        let today = (self.clock.now_unix() / 86_400) as u32;
        token.check_current(today)?;
        if !path_and_query.starts_with('/') {
            return Err(FetchError::Config(format!("API path {:?} does not start with /", path_and_query)));
        }
        let d = self.politeness.delay(self.rng.as_mut());
        self.pause.pause(d);
        let req = Request {
            method: Method::Get,
            url: format!("{}{}", self.base, path_and_query),
            user_agent: self.politeness.user_agent.clone(),
            max_bytes: self.max_bytes,
        };
        let bytes = fetch_https(self.fetcher, &req)?;
        let path = path_and_query.split('?').next().unwrap_or("").to_string();
        let source = LiveSource::local(SourceKind::Api(path), &self.base, FileDigest::of(&bytes));
        Ok((bytes, source))
    }

    /// One page of `/consolidated_uploads` or `/uploads`, newest first.
    pub fn upload_listing(
        &mut self,
        token: &BlindToken<'_>,
        kind: UploadKind,
        page: u32,
        page_size: u32,
    ) -> Result<api::ListingPage, FetchError> {
        let path = match kind {
            UploadKind::Consolidated => "/consolidated_uploads",
            UploadKind::Wallet => "/uploads",
        };
        let (bytes, _) = self.get(token, &format!("{}?page_size={}&page={}", path, page_size, page))?;
        api::parse_listing(&bytes)
    }

    /// The listed upload of `kind` for the token's cycle, searching up to
    /// `max_pages` pages of 50.
    pub fn find_upload(
        &mut self,
        token: &BlindToken<'_>,
        kind: UploadKind,
        max_pages: u32,
    ) -> Result<Option<api::ListingEntry>, FetchError> {
        for page in 1..=max_pages {
            let p = self.upload_listing(token, kind, page, 50)?;
            if let Some(e) = p.entries.iter().find(|e| e.cycle_day == token.cycle_day()) {
                return Ok(Some(e.clone()));
            }
            if p.next.is_none() || p.entries.iter().all(|e| e.cycle_day < token.cycle_day()) {
                break;
            }
        }
        Ok(None)
    }

    /// `/tdh_global_history`: the totals row of the token's cycle, if listed
    /// on the first `max_pages` pages.
    pub fn totals(
        &mut self,
        token: &BlindToken<'_>,
        max_pages: u32,
    ) -> Result<Option<(api::ApiTotals, LiveSource)>, FetchError> {
        for page in 1..=max_pages {
            let (bytes, source) = self.get(token, &format!("/tdh_global_history?page_size=50&page={}", page))?;
            let (rows, next) = api::parse_global_history(&bytes)?;
            if let Some(r) = rows.iter().find(|r| r.cycle_day() == token.cycle_day()) {
                return Ok(Some((r.clone(), source)));
            }
            if !next || rows.iter().all(|r| r.cycle_day() < token.cycle_day()) {
                break;
            }
        }
        Ok(None)
    }

    /// `/tdh/rules`: the Rules level of P38 §2.4, for the token's cycle.
    pub fn rules(&mut self, token: &BlindToken<'_>) -> Result<(api::ApiRules, LiveSource), FetchError> {
        let (bytes, source) = self.get(token, "/tdh/rules")?;
        let r = api::parse_rules(&bytes)?;
        token.check(r.cycle_day())?;
        Ok((r, source))
    }

    /// Capture `/tdh/consolidated_metrics` in pages of `page_size` for L4
    /// (P38 §3.3.3: at `t_N + 2 h` and `t_N + 12 h`). Only keys and TDH
    /// values are kept.
    pub fn capture_metrics(
        &mut self,
        token: &BlindToken<'_>,
        page_size: u32,
        max_pages: u32,
    ) -> Result<(api::ApiCapture, Vec<LiveSource>), FetchError> {
        let captured_at = self.clock.now_unix();
        let mut capture = api::ApiCapture::new(token.cycle_day(), captured_at);
        let mut sources = Vec::new();
        for page in 1..=max_pages {
            let (bytes, source) =
                self.get(token, &format!("/tdh/consolidated_metrics?page_size={}&page={}", page_size, page))?;
            let p = api::parse_metrics_page(&bytes)?;
            let next = p.next;
            capture.add_page(p);
            sources.push(source);
            if !next {
                return Ok((capture, sources));
            }
        }
        Err(FetchError::Parse(format!("consolidated_metrics has more than {} pages", max_pages)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::blind::tests::{closed_view, MemoryView};
    use crate::blind::KeyCycleState;
    use crate::hash::sha256;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    /// A fetcher that serves canned bodies by URL and records requests.
    #[derive(Default)]
    pub struct MockFetcher {
        pub bodies: BTreeMap<String, Result<Vec<u8>, FetchError>>,
        pub log: RefCell<Vec<Request>>,
    }

    impl Fetcher for MockFetcher {
        fn fetch(&self, request: &Request) -> Result<Vec<u8>, FetchError> {
            self.log.borrow_mut().push(request.clone());
            self.bodies.get(&request.url).cloned().unwrap_or(Err(FetchError::Status(404)))
        }
    }

    pub struct RecordPause(pub Rc<RefCell<Vec<Duration>>>);

    impl Pause for RecordPause {
        fn pause(&mut self, d: Duration) {
            self.0.borrow_mut().push(d)
        }
    }

    const ID: &str = "250Amm_PGfsFZ_79ZX0_FcV7B6IR7xlwcsG7KRyXank";

    #[test]
    fn ids_and_gateways() {
        let id = ArweaveId::parse(ID).unwrap();
        assert_eq!(ArweaveId::from_url(&format!("https://arweave.net/{}", ID)).unwrap(), id);
        assert_eq!(ArweaveId::from_url(&format!("https://arweave.net/{}/?x=1", ID)).unwrap(), id);
        assert!(ArweaveId::parse("short").is_err());
        assert!(ArweaveId::parse(&ID.replace('_', "+")).is_err());
        let g = Gateways::new(&["https://a.example/", "https://b.example"]).unwrap();
        assert_eq!(g.urls(&id), vec![format!("https://a.example/{}", ID), format!("https://b.example/{}", ID)]);
        assert!(Gateways::new(&["http://a.example"]).is_err());
        assert!(Gateways::new(&["https://a.example/path"]).is_err());
        assert!(Gateways::new::<&str>(&[]).is_err());
        assert_eq!(Gateways::default_list().list().len(), 4);
    }

    #[test]
    fn https_only() {
        assert!(require_https("https://a.example/x").is_ok());
        for bad in ["http://a.example/x", "https:///x", "ftp://a", "HTTPS://a.example", "https://"] {
            assert!(matches!(require_https(bad), Err(FetchError::NotHttps(_))), "{}", bad);
        }
    }

    #[test]
    fn delays_are_random_and_bounded() {
        let p = Politeness::generic();
        let mut rng = ProcessRandom::seeded(7);
        let ds: Vec<Duration> = (0..200).map(|_| p.delay(&mut rng)).collect();
        assert!(ds.iter().all(|d| *d >= p.min_delay && *d <= p.max_delay));
        assert!(ds.iter().any(|d| *d != ds[0]));
        assert_eq!(p.user_agent, GENERIC_USER_AGENT);
        assert!(!GENERIC_USER_AGENT.contains("6529"));
    }

    fn source<'a>(f: &'a MockFetcher, pauses: Rc<RefCell<Vec<Duration>>>) -> ArweaveSource<'a> {
        ArweaveSource::new(
            f,
            Gateways::new(&["https://a.example", "https://b.example"]).unwrap(),
            ArweaveAddress::known_uploader(),
            Politeness::generic(),
            Box::new(RecordPause(pauses)),
            Box::new(ProcessRandom::seeded(1)),
        )
    }

    /// Without a header that verifies (none is served here), only reported
    /// hashes that all name one body make it acceptable.
    #[test]
    fn unverified_bodies_need_agreeing_reports() {
        let v = closed_view(20_740);
        let token = BlindToken::issue(&v, 20_740).unwrap();
        let id = ArweaveId::parse(ID).unwrap();
        let mut f = MockFetcher::default();
        f.bodies.insert(format!("https://a.example/{}", ID), Ok(b"tampered".to_vec()));
        f.bodies.insert(format!("https://b.example/{}", ID), Ok(b"genuine".to_vec()));
        let pauses = Rc::new(RefCell::new(Vec::new()));
        let mut s = source(&f, pauses.clone());
        let got = s.fetch(&token, &id, &[ReportedHash::Sha256(sha256(b"genuine"))]).unwrap();
        assert_eq!(got.source().served_by(), "https://b.example");
        assert!(!got.source().arweave_verified());
        assert_eq!((got.source().peer_reports(), got.source().peer_reports_matched()), (1, 1));
        assert!(got.source().peer_conflicts().is_empty());
        // Every request waited first and used the generic User-Agent.
        let log = f.log.borrow();
        assert_eq!(pauses.borrow().len(), log.len());
        assert!(log.iter().all(|r| r.user_agent == GENERIC_USER_AGENT && r.method == Method::Get));
        drop(log);
        // No gateway serves a matching body.
        let e = s.fetch(&token, &id, &[ReportedHash::Sha256(sha256(b"other"))]).unwrap_err();
        assert!(matches!(e, FetchError::NoMatchingBody { .. }), "{}", e);
        // Review finding: with no reported hash the first body was taken.
        // Unverified, nothing is accepted now.
        let e = s.fetch(&token, &id, &[]).unwrap_err();
        assert!(e.to_string().contains("no reported hash"), "{}", e);
        // Reports that disagree: no unverified body satisfies them all.
        let both = [ReportedHash::Sha256(sha256(b"genuine")), ReportedHash::Sha256(sha256(b"tampered"))];
        assert!(matches!(s.fetch(&token, &id, &both), Err(FetchError::NoMatchingBody { .. })));
    }

    #[test]
    fn transport_errors_fall_through_to_the_next_gateway() {
        let v = closed_view(3);
        let token = BlindToken::issue(&v, 3).unwrap();
        let id = ArweaveId::parse(ID).unwrap();
        let mut f = MockFetcher::default();
        f.bodies.insert(format!("https://a.example/{}", ID), Err(FetchError::Transport("reset".into())));
        f.bodies.insert(format!("https://b.example/{}", ID), Err(FetchError::Status(503)));
        let mut s = source(&f, Rc::new(RefCell::new(Vec::new())));
        let e = s.fetch(&token, &id, &[ReportedHash::Sha256([0; 32])]).unwrap_err();
        assert!(e.to_string().contains("reset") && e.to_string().contains("503"), "{}", e);
    }

    pub struct FixedClock(pub u64);

    impl Clock for FixedClock {
        fn now_unix(&self) -> u64 {
            self.0
        }
    }

    fn api<'a>(config: &ApiConfig, f: &'a MockFetcher, now: u64) -> Result<ApiSource<'a>, FetchError> {
        ApiSource::new(
            config,
            f,
            Politeness::opt_in(),
            Box::new(RecordPause(Rc::new(RefCell::new(Vec::new())))),
            Box::new(ProcessRandom::seeded(2)),
            Box::new(FixedClock(now)),
        )
    }

    /// Two hours into 2026-10-14, cycle 20,740.
    const NOW: u64 = 20_740 * 86_400 + 7_200;

    #[test]
    fn the_api_needs_an_opt_in() {
        let f = MockFetcher::default();
        let off = ApiConfig { enabled: false, base_url: "https://api.example/api".into() };
        assert_eq!(api(&off, &f, NOW).err(), Some(FetchError::NotOptedIn));
        assert_eq!(api(&ApiConfig::default(), &f, NOW).err(), Some(FetchError::NotOptedIn));
        let bad = ApiConfig { enabled: true, base_url: "http://api.example".into() };
        assert!(matches!(api(&bad, &f, NOW).err(), Some(FetchError::Config(_))));
        assert!(f.log.borrow().is_empty());
    }

    #[test]
    fn api_listing_finds_the_cycle() {
        let v = closed_view(20_740);
        let token = BlindToken::issue(&v, 20_740).unwrap();
        let mut f = MockFetcher::default();
        let body = format!(
            r#"{{"count":2,"page":1,"next":null,"data":[{{"date":"20261014","block":26187014,"url":"https://arweave.net/{}"}},{{"date":"20261013","block":26179841,"url":"https://arweave.net/{}"}}]}}"#,
            ID, ID
        );
        f.bodies
            .insert("https://api.example/api/consolidated_uploads?page_size=50&page=1".into(), Ok(body.into_bytes()));
        f.bodies.insert("https://api.example/api/tdh/rules".into(), Ok(crate::api::tests::RULES_20261014.to_vec()));
        let on = ApiConfig { enabled: true, base_url: "https://api.example/api/".into() };
        let mut a = api(&on, &f, NOW).unwrap();
        let e = a.find_upload(&token, UploadKind::Consolidated, 3).unwrap().unwrap();
        assert_eq!((e.block, e.cycle_day), (26_187_014, 20_740));
        assert_eq!(e.arweave_id.as_ref().map(|i| i.as_str()), Some(ID));
        assert_eq!(f.log.borrow()[0].user_agent, PROJECT_USER_AGENT);
        let (rules, src) = a.rules(&token).unwrap();
        assert_eq!((rules.eligible_memes_count(), src.what()), (560, &SourceKind::Api("/tdh/rules".into())));
    }

    /// Verifier mutant `X API rules cycle unchecked`: `/tdh/rules` serves the
    /// current snapshot, which need not be the token's cycle (the day's job
    /// has not run yet, or a LATE token reads it a day later). Rules of
    /// another cycle are refused, not labelled as the token's.
    #[test]
    fn api_rules_of_another_cycle_are_refused() {
        let v = closed_view(20_740);
        let token = BlindToken::issue(&v, 20_740).unwrap();
        let mut f = MockFetcher::default();
        let yesterdays = String::from_utf8(crate::api::tests::RULES_20261014.to_vec())
            .unwrap()
            .replace("2026-10-13T23:59:59.000Z", "2026-10-12T23:59:59.000Z");
        f.bodies.insert("https://api.example/api/tdh/rules".into(), Ok(yesterdays.into_bytes()));
        let on = ApiConfig { enabled: true, base_url: "https://api.example/api".into() };
        let mut a = api(&on, &f, NOW).unwrap();
        assert_eq!(
            a.rules(&token).unwrap_err(),
            FetchError::Blind(BlindError::CycleMismatch { token: 20_740, data: 20_739 })
        );
        assert_eq!(f.log.borrow().len(), 1, "read on the token's own day, then refused by its snapshot");
    }

    #[test]
    fn the_api_needs_a_token_signed_in_todays_window() {
        // Yesterday's token cannot read today's values before today's vote.
        let v = closed_view(20_739);
        let yesterday = BlindToken::issue(&v, 20_739).unwrap();
        let f = MockFetcher::default();
        let on = ApiConfig { enabled: true, base_url: "https://api.example/api".into() };
        let mut a = api(&on, &f, NOW).unwrap();
        let e = a.capture_metrics(&yesterday, 100, 10).unwrap_err();
        assert_eq!(e, FetchError::Blind(BlindError::StaleToken { token: 20_739, current: 20_740 }));
        assert!(f.log.borrow().is_empty());
        // Review finding: a cycle signed LATE in today's window (P53 §10.2)
        // could not read at all. It reads in that window, and only there,
        // once today's own cycle is closed too.
        let late = MemoryView { keys: RefCell::new(vec![[1u8; 32]]), ..Default::default() };
        late.states.borrow_mut().insert(([1u8; 32], 20_738), KeyCycleState::VotedLate { window_day: 20_740 });
        late.states.borrow_mut().insert(([1u8; 32], 20_740), KeyCycleState::Voted);
        let t = BlindToken::issue(&late, 20_738).unwrap();
        let mut f = MockFetcher::default();
        f.bodies.insert(
            "https://api.example/api/tdh/consolidated_metrics?page_size=100&page=1".into(),
            Ok(br#"{"count":0,"page":1,"next":null,"data":[]}"#.to_vec()),
        );
        let mut a = api(&on, &f, NOW).unwrap();
        let (c, sources) = a.capture_metrics(&t, 100, 10).unwrap();
        assert_eq!((c.cycle_day(), sources.len()), (20_738, 1));
        let mut a = api(&on, &f, NOW + 86_400).unwrap();
        assert!(matches!(a.capture_metrics(&t, 100, 10), Err(FetchError::Blind(BlindError::StaleToken { .. }))));
    }

    /// A signer state where the key voted for 20,740 LATE, in the window of
    /// 20,741, and has not closed 20,741: the verifier's probes `n1` and
    /// `n1b`.
    pub struct LateFor20740;

    impl crate::blind::SignerStateView for LateFor20740 {
        fn node_keys(&self) -> Result<Vec<crate::blind::KeyId>, String> {
            Ok(vec![[9; 32]])
        }

        fn key_state(&self, _key: &crate::blind::KeyId, day: u32) -> Result<KeyCycleState, String> {
            Ok(match day {
                20_740 => KeyCycleState::VotedLate { window_day: 20_741 },
                d if d < 20_740 => KeyCycleState::Voted,
                _ => KeyCycleState::Open,
            })
        }
    }

    /// Verifier probe `n1` (blind rule): on day 20,741 the API serves cycle
    /// 20,741's live values. A token for 20,740, signed LATE in 20,741's
    /// window, read them while 20,741 was still open for the key, and they
    /// were labelled 20,740. No request is sent now: the cycle has no L4.
    #[test]
    fn a_late_token_does_not_read_the_open_cycles_api_values() {
        let v = LateFor20740;
        assert!(matches!(BlindToken::issue(&v, 20_741), Err(BlindError::StillOpen { .. })), "20,741 is open");
        let t40 = BlindToken::issue(&v, 20_740).unwrap();
        let mut f = MockFetcher::default();
        f.bodies.insert(
            "https://api.example/api/tdh/consolidated_metrics?page_size=100&page=1".into(),
            Ok(br#"{"count":1,"page":1,"next":null,"data":[{"consolidation_key":"0x00000000000000000000000000000000000000a1","boosted_tdh":123,"unboosted_tdh":100}]}"#.to_vec()),
        );
        let on = ApiConfig { enabled: true, base_url: "https://api.example/api".into() };
        let now = 20_741u64 * 86_400 + 7_200; // two hours into day 20,741
        let refused = FetchError::Blind(BlindError::CurrentDayOpen { token: 20_740, current: 20_741, key: [9; 32] });
        let mut a = api(&on, &f, now).unwrap();
        assert_eq!(a.capture_metrics(&t40, 100, 10).unwrap_err(), refused);
        // Every other current read of the day is refused the same way.
        assert_eq!(a.totals(&t40, 3).unwrap_err(), refused);
        assert_eq!(a.find_upload(&t40, UploadKind::Wallet, 3).unwrap_err(), refused);
        assert_eq!(a.rules(&t40).unwrap_err(), refused);
        assert!(f.log.borrow().is_empty(), "no request was sent");
        assert!(refused.to_string().contains("L4 unavailable for cycle 20740"), "{}", refused);
    }

    #[test]
    fn opening_checks_the_file_date_against_the_token() {
        let v40 = closed_view(20_740);
        let v41 = closed_view(20_741);
        let t40 = BlindToken::issue(&v40, 20_740).unwrap();
        let t41 = BlindToken::issue(&v41, 20_741).unwrap();
        let text = format!(
            "{}\n{}",
            crate::upload::tests::header(UploadKind::Wallet),
            crate::upload::tests::wallet_line(crate::upload::tests::A1, "[]")
        );
        let f = FetchedFile::from_bytes(&t40, text.clone().into_bytes(), None, "store").unwrap();
        assert!(!format!("{:?}", f).contains("block"), "Debug does not show the bytes");
        let opened = f.open(&t40).unwrap();
        assert_eq!(opened.upload().cycle_day(), 20_740);
        assert_eq!(opened.source().what(), &SourceKind::Upload(UploadKind::Wallet));
        // Raw bytes for storage only under the file's own cycle.
        assert_eq!(opened.raw_for_storage(&t40).unwrap(), text.as_bytes());
        assert!(matches!(opened.raw_for_storage(&t41), Err(BlindError::CycleMismatch { .. })));
        // Fetched under one token, opened with another.
        let f = FetchedFile::from_bytes(&t40, text.clone().into_bytes(), None, "store").unwrap();
        assert!(matches!(f.open(&t41), Err(OpenError::Blind(BlindError::CycleMismatch { .. }))));
        // A file of another day, fetched and opened under the same token.
        let f = FetchedFile::from_bytes(&t41, text.clone().into_bytes(), None, "store").unwrap();
        assert!(matches!(
            f.open(&t41),
            Err(OpenError::Blind(BlindError::CycleMismatch { token: 20_741, data: 20_740 }))
        ));
        // Verifier mutant `X open: no fetch-token check`: a file fetched for
        // 20,740 that is 20,741's, opened with 20,741's token. Its date and
        // the token agree, but it was fetched (its id, its gateway, its
        // peers' hashes) as 20,740's: refused.
        let text41 = text.replace("20261014", "20261015");
        let f = FetchedFile::from_bytes(&t40, text41.clone().into_bytes(), None, "store").unwrap();
        assert_eq!(
            f.open(&t41).unwrap_err(),
            OpenError::Blind(BlindError::CycleMismatch { token: 20_741, data: 20_740 })
        );
        let f = FetchedFile::from_bytes(&t41, text41.into_bytes(), None, "store").unwrap();
        assert_eq!(f.open(&t41).unwrap().upload().cycle_day(), 20_741);
        // The kind is checked when asked for.
        let f = FetchedFile::from_bytes(&t40, text.into_bytes(), None, "store").unwrap();
        assert!(matches!(f.open_as(&t40, UploadKind::Consolidated), Err(OpenError::Parse(_))));
    }

    /// Verifier probe `n9` (gate order): an open cycle's file with a
    /// malformed row, opened under the previous cycle's token, was parsed
    /// before its date was checked, so the caller got a parse error quoting
    /// the open cycle's values. The date column is checked first now.
    #[test]
    fn the_date_column_is_checked_before_the_parse() {
        use crate::upload::tests::{header, wallet_line, A1, A2};
        let v40 = closed_view(20_740);
        let v41 = closed_view(20_741);
        let (t40, t41) = (BlindToken::issue(&v40, 20_740).unwrap(), BlindToken::issue(&v41, 20_741).unwrap());
        let h = header(UploadKind::Wallet);
        let good = wallet_line(A1, "[]").replace("20261014", "20261015");
        // A second row with an amount JavaScript never prints, and one with
        // another block: both quote their values when parsed.
        let bad_number = wallet_line(A2, "[]").replace("20261014", "20261015").replacen(",433,", ",4.33e2,", 1);
        let bad_block = wallet_line(A2, "[]").replace("20261014", "20261015").replace("26187014", "26187015");
        for second in [&bad_number, &bad_block] {
            let text = format!("{}\n{}\n{}", h, good, second);
            let f = FetchedFile::from_bytes(&t40, text.clone().into_bytes(), None, "gateway").unwrap();
            assert_eq!(
                f.open(&t40).unwrap_err(),
                OpenError::Blind(BlindError::CycleMismatch { token: 20_740, data: 20_741 })
            );
            // Under its own cycle's token the same file is a parse error.
            let f = FetchedFile::from_bytes(&t41, text.into_bytes(), None, "gateway").unwrap();
            assert!(matches!(f.open(&t41), Err(OpenError::Parse(_))));
        }
        // Rows of the token's cycle followed by a row of another day: a
        // parse error that quotes neither date nor any value of that row.
        let other = wallet_line(A2, "[]").replace("20261014", "20261015").replacen(",433,", ",9876543,", 1);
        let text = format!("{}\n{}\n{}", h, wallet_line(A1, "[]"), other);
        let f = FetchedFile::from_bytes(&t40, text.into_bytes(), None, "gateway").unwrap();
        let e = match f.open(&t40) {
            Err(OpenError::Parse(e)) => e,
            other => panic!("{:?}", other.map(|o| o.upload().rows().len())),
        };
        assert_eq!((e.kind, e.line, e.column.as_deref()), (crate::upload::ParseErrorKind::Cycle, 3, Some("date")));
        let shown = e.to_string();
        for secret in ["20261015", "9876543", A2] {
            assert!(!shown.contains(secret), "{} quotes {}", shown, secret);
        }
    }
}
