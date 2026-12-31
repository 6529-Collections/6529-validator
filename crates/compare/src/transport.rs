//! HTTPS primitives shared by the validator and standalone analysis tools.
//! The validator uses these interfaces without enabling upload or API readers.

#[cfg(feature = "analysis")]
use crate::arweave::ArweaveError;
use crate::blind::BlindError;
use std::fmt;
use std::time::Duration;

/// The User-Agent of an ordinary browser (Tor Browser's), so that a
/// request does not single out a validator (P53 §12 item 2).
pub const GENERIC_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";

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
    #[cfg(feature = "analysis")]
    /// The operator has not enabled the external source.
    NotOptedIn,
    #[cfg(feature = "analysis")]
    /// Not a valid Arweave id or URL.
    BadId(String),
    /// Configuration error (gateway list, base URL).
    Config(String),
    #[cfg(feature = "analysis")]
    /// No gateway returned an acceptable body; one line per attempt.
    NoMatchingBody { id: String, attempts: Vec<String> },
    #[cfg(feature = "analysis")]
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
            #[cfg(feature = "analysis")]
            FetchError::NotOptedIn => write!(f, "external analysis requires explicit opt-in"),
            #[cfg(feature = "analysis")]
            FetchError::BadId(e) => write!(f, "bad Arweave id: {}", e),
            FetchError::Config(e) => write!(f, "configuration: {}", e),
            #[cfg(feature = "analysis")]
            FetchError::NoMatchingBody { id, attempts } => {
                write!(f, "no gateway returned an acceptable body for {}: {}", id, attempts.join("; "))
            }
            #[cfg(feature = "analysis")]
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
