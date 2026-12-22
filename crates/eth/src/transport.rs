//! The byte transport under the JSON-RPC and beacon clients.
//!
//! The clients speak HTTP semantics (a POST of a JSON body, a GET, a status
//! and a body) through [`Transport`], so the binary can route every call
//! through another carrier, such as the built-in Tor client of P53 §8.1
//! and VA19 (Arti), without touching the clients. [`HttpTransport`]
//! (feature `http`) is the direct carrier: ureq over rustls, with the
//! system's root certificates and HTTPS proxy ([`crate::direct`]).
//!
//! A transport never interprets what it carries: authenticity comes from
//! the checks above it, so a transport, like a server, can withhold or
//! delay data but not make a node accept a forgery. It must, however, stop
//! reading a body at the limit the caller gives, counted after content
//! decoding (`read_capped`, feature `http`), so a server cannot make a node
//! buffer more than an honest answer could hold: a gzip body of 200 KB can
//! decode to 200 MB.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Delays shared by the clients of a single configured Ethereum source.
/// Only identical endpoint URLs share advice. Names, route choices,
/// request rates and health counters remain local to their clients.
///
/// Create a fresh scope per source. Clients retain their own handles,
/// so this table can be dropped when construction is complete.
#[derive(Default)]
pub struct ProviderWaits(pub(crate) std::collections::BTreeMap<String, std::sync::Arc<ProviderWait>>);

impl ProviderWaits {
    pub(crate) fn endpoint(&mut self, url: &str) -> std::sync::Arc<ProviderWait> {
        self.0.entry(url.to_owned()).or_default().clone()
    }
}

/// Requests already in flight can finish out of order. Store elapsed time
/// rather than adding an unbounded wire value to an Instant.
#[derive(Default)]
pub(crate) struct ProviderWait(Mutex<Option<(Instant, Duration)>>);

impl ProviderWait {
    pub(crate) fn observe(&self, delay: Option<Duration>) {
        self.observe_at(Instant::now(), delay);
    }

    fn left(now: Instant, started: Instant, delay: Duration) -> Duration {
        if delay == Duration::MAX {
            return Duration::MAX;
        }
        delay.saturating_sub(now.saturating_duration_since(started))
    }

    fn observe_at(&self, now: Instant, delay: Option<Duration>) {
        let Some(delay) = delay.filter(|d| !d.is_zero()) else { return };
        let mut saved = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((start, prior)) = *saved {
            let at = now.max(start);
            if Self::left(at, start, prior) >= Self::left(at, now, delay) {
                return;
            }
        }
        *saved = Some((now, delay));
    }

    pub(crate) fn remaining(&self) -> Option<Duration> {
        self.remaining_at(Instant::now())
    }

    fn remaining_at(&self, now: Instant) -> Option<Duration> {
        let (start, delay) = (*self.0.lock().unwrap_or_else(|e| e.into_inner()))?;
        let left = Self::left(now, start, delay);
        (!left.is_zero()).then_some(left)
    }

    pub(crate) fn reason(left: Duration) -> String {
        if left == Duration::MAX {
            return "invalid Retry-After, endpoint held".into();
        }
        let secs = left.as_secs().saturating_add(u64::from(left.subsec_nanos() != 0));
        format!("cooling down for {secs} s more after Retry-After")
    }
}

/// One HTTP exchange's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReply {
    /// The HTTP status code.
    pub status: u16,
    /// The body, decoded from any content encoding.
    pub body: Vec<u8>,
    /// The longest Retry-After, or Duration::MAX for an unreadable field.
    /// A missing header is distinct from either answer.
    pub retry_after: Option<Duration>,
}

/// Carries HTTP requests. Implementations must be safe to share between
/// threads: the scan fetches several blocks at once.
pub trait Transport: Send + Sync {
    /// POSTs `body` as `application/json` to `url`, reading at most
    /// `max_body` bytes of the (decoded) answer.
    ///
    /// # Errors
    ///
    /// A description of the failure when no whole HTTP reply arrived (DNS,
    /// TLS, connection, timeout, a body over `max_body`). If a server asks
    /// us to wait and its error body breaks off, the status and delay still
    /// arrive with an empty body.
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<HttpReply, String>;

    /// GETs `url`, accepting JSON, reading at most `max_body` bytes.
    ///
    /// # Errors
    ///
    /// As [`Transport::post_json`].
    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<HttpReply, String>;

    /// Whether a call to `url` goes through Tor, when this transport routes
    /// calls and knows; `None` otherwise.
    fn via_tor(&self, _url: &str) -> Option<bool> {
        None
    }
}

/// The largest body a client reads by default, after content decoding.
/// Parsing JSON takes several times a body's size in memory (bounded by
/// [`crate::rpc::parse_answer`]), so the default stays well below what a
/// machine can hold. An answer whose size follows from authenticated data
/// has its own limit: a block's receipts are capped by its gas use
/// ([`crate::api::receipts_cap`]), and one block's receipts are read up to
/// that cap even above this default
/// ([`crate::rpc::RpcClient::batch_on_capped`]).
pub const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024;

/// Redirects `HttpTransport` follows for one call, each to the host of the
/// call's URL; the reply after the last is the answer.
pub const MAX_REDIRECTS: u32 = 3;

/// The longest wait for the first byte of a reply, the body aside: a
/// server that holds a request this long without answering is failed over
/// (the call's timeout still bounds the whole exchange).
pub const FIRST_BYTE: Duration = Duration::from_secs(30);

/// `location` against `base`: absolute, scheme-relative or path-absolute.
/// A relative path is resolved against the base's directory.
///
/// # Errors
///
/// An empty `location`, or a `base` without a scheme.
pub fn resolve_location(base: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.is_empty() {
        return Err("an empty Location".into());
    }
    if location.contains("://") {
        return Ok(location.to_string());
    }
    let (scheme, rest) = base.split_once("://").ok_or("a base URL without a scheme")?;
    if let Some(net) = location.strip_prefix("//") {
        return Ok(format!("{scheme}://{net}"));
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{authority}{location}"));
    }
    let path = rest[authority_end..].split(['?', '#']).next().unwrap_or("");
    let dir = path.rfind('/').map_or("/", |i| &path[..=i]);
    Ok(format!("{scheme}://{authority}{dir}{location}"))
}

/// Whether a request follows a redirect of `status`: a GET follows 301,
/// 302, 303, 307 and 308; a POST (`post`) only 307 and 308, which keep the
/// method and the body, so a JSON-RPC call is never turned into a GET.
#[must_use]
pub fn follows_redirect(post: bool, status: u16) -> bool {
    if post {
        matches!(status, 307 | 308)
    } else {
        matches!(status, 301 | 302 | 303 | 307 | 308)
    }
}

/// Reads `body` whole, at most `max` bytes after content decoding.
///
/// ureq's own limit (`BodyWithConfig::limit`) counts the bytes on the
/// wire, before gzip decoding, so a small compressed body could decode to
/// any size. Here the decoded stream is read through `take(max + 1)`, and a
/// body of more than `max` bytes is [`ureq::Error::BodyExceedsLimit`]
/// without reading further. The wire bytes have a limit too, a little
/// above `max`, so a compressed stream that decodes to nothing cannot run
/// on either.
///
/// # Errors
///
/// [`ureq::Error::BodyExceedsLimit`] with `max` for a body over the limit;
/// ureq's error for a failed read.
#[cfg(feature = "http")]
pub fn read_capped(body: &mut ureq::Body, max: u64) -> Result<Vec<u8>, ureq::Error> {
    use std::io::Read;
    let wire = max.saturating_add(max / 8).saturating_add(64 * 1024);
    let mut out = Vec::new();
    if let Some(n) = body.content_length().filter(|&n| n <= max) {
        // Not compressed, and within the limit: the length is the body's.
        out.reserve_exact(usize::try_from(n).unwrap_or(0));
    }
    body.with_config().limit(wire).reader().take(max.saturating_add(1)).read_to_end(&mut out).map_err(|e| {
        match ureq::Error::from(e) {
            ureq::Error::BodyExceedsLimit(_) => ureq::Error::BodyExceedsLimit(max),
            other => other,
        }
    })?;
    if out.len() as u64 > max {
        return Err(ureq::Error::BodyExceedsLimit(max));
    }
    Ok(out)
}

/// A damaged error page must not turn a refusal into an immediate retry.
/// Successful responses still require the entire body within both limits.
///
/// # Errors
///
/// As [`read_capped`] unless the response is an HTTP refusal as above.
#[cfg(feature = "http")]
pub fn read_reply(reply: &mut ureq::http::Response<ureq::Body>, max: u64) -> Result<HttpReply, ureq::Error> {
    let status = reply.status().as_u16();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    let fields = reply.headers().get_all("retry-after");
    let retry_after = provider_delay(fields.iter().map(|v| v.to_str().ok()), now);
    let body = match read_capped(reply.body_mut(), max) {
        Err(_) if matches!(status, 429 | 503) || (status >= 300 && retry_after.is_some()) => Vec::new(),
        other => other?,
    };
    Ok(HttpReply { status, body, retry_after })
}

/// The longest Retry-After delay in received fields at Unix second `now`.
/// Unreadable advice holds this endpoint for this client.
#[cfg(feature = "http")]
pub fn provider_delay<'a>(values: impl Iterator<Item = Option<&'a str>>, now: u64) -> Option<Duration> {
    values
        .map(|value| {
            let Some(s) = value.map(str::trim) else { return Duration::MAX };
            let seconds = if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
                s.parse::<u64>().ok()
            } else {
                date_seconds(s, now).map(|end| end.saturating_sub(now))
            };
            seconds.map(Duration::from_secs).unwrap_or(Duration::MAX)
        })
        .max()
}

/// HTTP-date in all three RFC 9110 section 5.6.7 forms. Validate the
/// calendar, weekday and exact field syntax before using a timestamp.
#[cfg(feature = "http")]
fn date_seconds(s: &str, now: u64) -> Option<u64> {
    fn days_before(year: u64) -> u64 {
        let n = year - 1;
        n * 365 + n / 4 - n / 100 + n / 400
    }

    fn months(year: u64) -> [u64; 12] {
        let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
        [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    }

    // Largest date with this year suffix no later than the exact
    // fifty-year anniversary. Clamp February 29 in a non-leap year.
    fn expand(yy: u64, month: usize, day: u64, seconds: u64, now: u64) -> Option<u64> {
        let ordinal = days_before(1970) + now / 86400;
        if ordinal >= days_before(10000) {
            return None;
        }
        let (mut lo, mut hi) = (1970, 10000);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if days_before(mid) <= ordinal {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        let mut remaining = ordinal - days_before(lo);
        let mut current = 0;
        for len in months(lo) {
            if remaining < len {
                break;
            }
            current += 1;
            remaining -= len;
        }
        let bound = lo + 50;
        let limit_day = (remaining + 1).min(months(bound)[current]);
        let mut year = bound - (bound - yy) % 100;
        if year == bound && (month, day, seconds) > (current, limit_day, now % 86400) {
            year -= 100;
        }
        Some(year)
    }

    if !s.is_ascii() || !matches!(s.len(), 24 | 29..=33) {
        return None;
    }
    let fields: Vec<_> = s.split_ascii_whitespace().collect();
    let (day, month, year, clock, short) = match fields.as_slice() {
        [_, d, m, y, t, "GMT"] => (*d, *m, *y, *t, false),
        [_, m, d, t, y] => (*d, *m, *y, *t, false),
        [_, date, t, "GMT"] => {
            let (d, rest) = date.split_once('-')?;
            let (m, y) = rest.split_once('-')?;
            if y.len() != 2 || !y.bytes().all(|x| x.is_ascii_digit()) {
                return None;
            }
            (d, m, y, *t, true)
        }
        _ => return None,
    };
    let m = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        .iter()
        .position(|&v| v == month)?;
    let d = day.parse::<u64>().ok()?;
    let t = clock.split(':').map(str::parse::<u64>).collect::<Result<Vec<_>, _>>().ok()?;
    if t.len() != 3 || t[0] >= 24 || t[1] >= 60 || t[2] >= 60 {
        return None;
    }
    let seconds = t[0] * 3600 + t[1] * 60 + t[2];
    let year = year.parse::<u64>().ok()?;
    let year = if short { expand(year, m, d, seconds, now)? } else { year };
    if !(1..=9999).contains(&year) {
        return None;
    }
    let days = months(year);
    if d == 0 || d > days[m] {
        return None;
    }
    let ordinal = days_before(year) + days[..m].iter().sum::<u64>() + d - 1;
    let name = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"][(ordinal % 7) as usize];
    let weekday = &name[..3];
    let time = format!("{:02}:{:02}:{:02}", t[0], t[1], t[2]);
    if short {
        if s != format!("{name}, {d:02}-{month}-{:02} {time} GMT", year % 100) {
            return None;
        }
    } else if s != format!("{weekday}, {d:02} {month} {year:04} {time} GMT")
        && s != format!("{weekday} {month} {d:2} {time} {year:04}")
    {
        return None;
    }
    Some((ordinal * 86400 + seconds).saturating_sub(days_before(1970) * 86400))
}

/// An advised redirect must not trigger a second request before its deadline.
#[cfg(feature = "http")]
#[must_use]
pub fn advised_redirect(reply: &ureq::http::Response<ureq::Body>) -> Option<Duration> {
    if !reply.status().is_redirection() {
        return None;
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    provider_delay(reply.headers().get_all("retry-after").iter().map(|v| v.to_str().ok()), now).filter(|d| !d.is_zero())
}

#[cfg(feature = "http")]
use crate::direct::host_of;

/// A TLS failure for want of a trusted root, with what to do about it:
/// the firewall's root belongs in the system's store (B119).
#[cfg(feature = "http")]
fn with_hint(e: &str) -> String {
    if e.contains("UnknownIssuer") {
        format!(
            "{e}: no trusted root signed this server's certificate. On a network that inspects TLS, add the              network's root certificate to this computer's certificate store and restart the validator"
        )
    } else {
        e.to_string()
    }
}

#[cfg(feature = "http")]
fn is_https(url: &str) -> bool {
    url.get(..8).is_some_and(|s| s.eq_ignore_ascii_case("https://"))
}

/// Direct HTTPS through ureq 3 and rustls with the ring provider; gzip
/// bodies are decoded, and the caller's limit counts the decoded bytes
/// ([`read_capped`]).
///
/// **Roots and proxy** ([`crate::direct`], B119): Mozilla's roots and the
/// operating system's, so a firewall that inspects TLS with a root its IT
/// department installed does not break the calls, and the system's HTTPS
/// proxy, except for local hosts and the proxy's exceptions. What comes
/// back is checked as from any server.
///
/// **Redirects** stay on the host of the call's URL: at most
/// [`MAX_REDIRECTS`]; a GET follows 301, 302, 303, 307 and 308, a POST only
/// 307 and 308 ([`follows_redirect`]); `https` to `http`, and a redirect to
/// any other host, are errors. The node routes each call by its URL's host
/// (direct for the operator's own node, Tor for the rest), so a server
/// reached directly must not send this machine, from its own address and
/// through its own resolver, to a host the route would have kept behind
/// Tor.
///
/// Its User-Agent is ureq's generic one: nothing in a request names the
/// validator (P53 VA19).
#[cfg(feature = "http")]
#[derive(Clone)]
pub struct HttpTransport {
    agents: crate::direct::DirectAgents,
}

#[cfg(feature = "http")]
impl Default for HttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "http")]
impl HttpTransport {
    /// A transport with its own connection pool, over this machine's
    /// roots and proxy ([`crate::direct::DirectSettings::system`]).
    #[must_use]
    pub fn new() -> Self {
        Self::with_settings(&crate::direct::DirectSettings::system())
    }

    /// A transport over these roots and this proxy.
    #[must_use]
    pub fn with_settings(settings: &crate::direct::DirectSettings) -> Self {
        let agents = crate::direct::DirectAgents::new(settings, |c| {
            c.http_status_as_error(false)
                // Redirects are followed by `call`, each one checked.
                .max_redirects(0)
                .max_idle_connections_per_host(16)
                .timeout_connect(Some(Duration::from_secs(15)))
                // A reply's first byte within FIRST_BYTE, or the call fails
                // over (rc.8 join speed).
                .timeout_recv_response(Some(FIRST_BYTE))
        });
        HttpTransport { agents }
    }

    fn finish(mut reply: ureq::http::Response<ureq::Body>, max_body: u64) -> Result<HttpReply, String> {
        read_reply(&mut reply, max_body).map_err(|e| match e {
            ureq::Error::BodyExceedsLimit(_) => format!("reading the body (at most {max_body} bytes): over the limit"),
            other => format!("reading the body (at most {max_body} bytes): {other}"),
        })
    }

    /// One exchange, without redirects: a POST of `post`, or a GET.
    fn send(
        &self,
        url: &str,
        post: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<ureq::http::Response<ureq::Body>, String> {
        let agent = self.agents.agent(url);
        let result = match post {
            Some(body) => agent
                .post(url)
                .config()
                .timeout_global(Some(timeout))
                .build()
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .send(body),
            None => agent
                .get(url)
                .config()
                .timeout_global(Some(timeout))
                .build()
                .header("Accept", "application/json")
                .call(),
        };
        result.map_err(|e| with_hint(&e.to_string()))
    }

    /// The call and its redirects on the same host, all within `timeout`.
    /// Errors name hosts, never URLs: a URL may hold an access key.
    fn call(&self, url: &str, post: Option<&[u8]>, timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        let deadline = std::time::Instant::now() + timeout;
        let host = host_of(url);
        let mut url = url.to_string();
        let mut post = post;
        let mut hops = 0u32;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(format!("timed out: no reply within {} s, redirects included", timeout.as_secs()));
            }
            let reply = self.send(&url, post, left)?;
            let status = reply.status().as_u16();
            if let Some(delay) = advised_redirect(&reply) {
                return Ok(HttpReply { status, body: Vec::new(), retry_after: Some(delay) });
            }
            let location = reply.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_string);
            let Some(location) = location.filter(|_| follows_redirect(post.is_some(), status)) else {
                return Self::finish(reply, max_body);
            };
            if hops >= MAX_REDIRECTS {
                return Self::finish(reply, max_body);
            }
            let next = resolve_location(&url, &location)?;
            let next_host = host_of(&next);
            if next_host.is_none() || next_host != host {
                return Err(format!(
                    "refused a redirect from {} to another host ({}): a direct call stays on its server",
                    host.as_deref().unwrap_or("?"),
                    next_host.as_deref().unwrap_or("not a URL")
                ));
            }
            if is_https(&url) && !is_https(&next) {
                return Err(format!("refused a redirect from https to http on {}", host.as_deref().unwrap_or("?")));
            }
            if matches!(status, 301..=303) {
                post = None;
            }
            hops += 1;
            url = next;
        }
    }
}

#[cfg(feature = "http")]
impl Transport for HttpTransport {
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.call(url, Some(body), timeout, max_body)
    }

    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.call(url, None, timeout, max_body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_wait_expires_at_the_longest_bounded_deadline() {
        let w = ProviderWait::default();
        let start = Instant::now();
        let secs = Duration::from_secs;
        w.observe_at(start, None);
        w.observe_at(start, Some(Duration::ZERO));
        assert_eq!(w.remaining_at(start), None);
        w.observe_at(start, Some(secs(20)));
        w.observe_at(start + secs(5), Some(secs(2)));
        w.observe_at(start + secs(10), None);
        assert_eq!(w.remaining_at(start + secs(19)), Some(secs(1)));
        assert_eq!(w.remaining_at(start + secs(20)), None);
        w.observe_at(start + secs(30), Some(crate::rpc::MAX_COOLDOWN));
        assert_eq!(w.remaining_at(start + secs(30)), Some(crate::rpc::MAX_COOLDOWN));
        assert_eq!(w.remaining_at(start + secs(30) + crate::rpc::MAX_COOLDOWN), None);
    }

    #[cfg(feature = "http")]
    #[test]
    fn provider_wait_distinguishes_missing_invalid_dates_and_duplicates() {
        let delay = |values: &[Option<&str>]| provider_delay(values.iter().copied(), 60);
        assert_eq!(delay(&[]), None);
        assert_eq!(delay(&[Some("0")]), Some(Duration::ZERO));
        assert_eq!(delay(&[Some("7"), Some("121"), Some("6")]), Some(Duration::from_secs(121)));
        for field in [
            None,
            Some(""),
            Some("-1"),
            Some("+1"),
            Some("18446744073709551616"),
            Some("later"),
            Some("Fri, 01 Jan 1970 00:02:00 GMT"),
            Some("Thu, 31 Feb 1970 00:02:00 GMT"),
        ] {
            assert_eq!(delay(&[Some("7"), field]), Some(Duration::MAX));
        }
        assert_eq!(delay(&[Some("Thu, 01 Jan 1970 00:02:00 GMT")]), Some(Duration::from_secs(60)));
        assert_eq!(delay(&[Some("Thu Jan  1 00:02:00 1970")]), Some(Duration::from_secs(60)));
        assert_eq!(delay(&[Some("Thu, 01 Jan 1970 00:00:00 GMT")]), Some(Duration::ZERO));
        assert_eq!(date_seconds("Sun, 06 Nov 1994 08:49:37 GMT", 60), Some(784111777));
    }

    #[test]
    fn provider_wait_keeps_long_advice_without_overflow_or_shortening() {
        let start = Instant::now();
        let s = Duration::from_secs;
        for n in [3601u64, 10800, 10801, 86400, u64::MAX] {
            let w = ProviderWait::default();
            w.observe_at(start, Some(s(n)));
            w.observe_at(start + s(120), Some(s(10)));
            w.observe_at(start, Some(s(30)));
            assert_eq!(w.remaining_at(start + s(3600)), Some(s(n - 3600)));
            if n != u64::MAX {
                assert_eq!(w.remaining_at(start + s(n)), None);
            }
        }
        let queued = ProviderWait::default();
        queued.observe_at(start + s(300), Some(s(3600)));
        queued.observe_at(start, Some(s(3800)));
        assert_eq!(queued.remaining_at(start + s(3899)), Some(s(1)));
        queued.observe_at(start, Some(Duration::MAX));
        queued.observe_at(start + s(20000), Some(s(100)));
        assert_eq!(queued.remaining_at(start + s(30000)), Some(Duration::MAX));
        assert!(ProviderWait::reason(Duration::MAX).contains("invalid"));
    }

    #[cfg(feature = "http")]
    #[test]
    fn provider_wait_accepts_rfc850_at_the_exact_calendar_boundary() {
        let now = 1_797_760_800;
        let sec = Duration::from_secs;
        let delay = |values: &[&str]| provider_delay(values.iter().copied().map(Some), now);
        assert_eq!(delay(&["Sunday, 20-Dec-26 11:00:01 GMT"]), Some(sec(3601)));
        assert_eq!(delay(&["Sunday, 20-Dec-26 13:00:01 GMT", "30"]), Some(sec(10801)));
        assert_eq!(delay(&["Sunday, 20-Dec-76 10:00:00 GMT"]), Some(sec(3_375_684_000 - now)));
        assert_eq!(delay(&["Monday, 20-Dec-76 10:00:01 GMT"]), Some(Duration::ZERO));
        assert_eq!(date_seconds("Friday, 01-Jan-00 00:00:00 GMT", 4_102_444_799), Some(4_102_444_800));
        assert_eq!(date_seconds("Wednesday, 28-Feb-74 12:00:00 GMT", 1_709_208_000), Some(3_287_044_800));
        assert_eq!(date_seconds("Thursday, 28-Feb-74 12:00:01 GMT", 1_709_208_000), Some(131_284_801));
        assert_eq!(date_seconds("Sunday, 06-Nov-94 08:49:37 GMT", now), Some(784111777));
        for bad in [
            "Sunday, 20-Dec-76 10:00:01 GMT",
            "Sun, 20-Dec-26 13:00:01 GMT",
            "Sunday, 20-Dec-26 13:00:01 UTC",
            "Sunday, 20-Dec-026 13:00:01 GMT",
            "Sunday, 29-Feb-26 13:00:01 GMT",
            "Sunday, 20-Dec-26 24:00:01 GMT",
            "Sunday, 20-DEC-26 13:00:01 GMT",
            "Sunday, 20-Dec-26 13:00:1 GMT",
        ] {
            assert_eq!(delay(&["1", bad]), Some(Duration::MAX));
        }
    }

    #[test]
    fn locations_resolve_against_the_request() {
        let base = "http://a.example:8545/x/y?k=1";
        assert_eq!(resolve_location(base, "https://b.example/z").unwrap(), "https://b.example/z");
        assert_eq!(resolve_location(base, "//c.example/z").unwrap(), "http://c.example/z");
        assert_eq!(resolve_location(base, "/z?q").unwrap(), "http://a.example:8545/z?q");
        assert_eq!(resolve_location(base, "z").unwrap(), "http://a.example:8545/x/z");
        assert!(resolve_location(base, " ").is_err());
        assert!(resolve_location("no scheme", "z").is_err());
    }

    #[test]
    fn a_post_follows_only_the_redirects_that_keep_its_body() {
        for s in [301, 302, 303, 307, 308] {
            assert!(follows_redirect(false, s), "{s}");
        }
        assert!(!follows_redirect(true, 301) && !follows_redirect(true, 302) && !follows_redirect(true, 303));
        assert!(follows_redirect(true, 307) && follows_redirect(true, 308));
        assert!(!follows_redirect(false, 304) && !follows_redirect(false, 200));
    }

    #[cfg(feature = "http")]
    #[test]
    fn hosts_are_read_as_ureq_reads_them() {
        assert_eq!(host_of("https://User:Pw@Eth.Example.:8443/p?q#f").as_deref(), Some("eth.example"));
        assert_eq!(host_of("http://[2001:DB8::1]:80/").as_deref(), Some("2001:db8::1"));
        // The host ureq connects to: the one after the last `@`.
        assert_eq!(host_of("http://127.0.0.1:8545@evil.example/").as_deref(), Some("evil.example"));
        assert_eq!(host_of("not a url"), None);
    }
}
