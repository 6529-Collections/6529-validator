//! HTTPS downloads for releases and operator-selected files. The node uses
//! Tor for remote requests when `tor.fetches` is on (ARCHITECTURE.md §8.3).

use crate::route::{self, Purpose, Route, RoutePolicy, WithoutTor};
use crate::stream::Target;
use crate::tor_http::{self, Answer, Ask, Redirects, TorHttp};
use compare::transport::{require_https, FetchError, Fetcher, Method, Request, Sink, MAX_REDIRECTS};
use eth::direct::{is_local_host, DirectAgents, DirectSettings};
use std::time::{Duration, Instant};

/// The default time for one fetch, including redirects and retries.
pub const DEFAULT_FETCH_TIMEOUT: Duration = Duration::from_secs(600);

/// A direct agent's configuration: statuses are answers, and redirects are
/// followed by [`OutboundFetcher`], each hop routed again. Each fetch's own
/// deadline bounds it; the agent has none.
fn direct_config(
    c: ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    c.http_status_as_error(false).max_redirects(0)
}

/// The route selects the carrier. Only a local server may redirect a
/// direct fetch to another local destination. Check the current hop,
/// since a fetch that starts locally can later reach a remote gateway.
fn check_direct_redirect(from: &str, target: &Target, selected: Route) -> Result<(), FetchError> {
    if selected != Route::Direct {
        return Err(FetchError::Transport(format!(
            "refused a redirect to {}, which goes through Tor, from a server reached directly",
            target.authority()
        )));
    }
    if is_local_host(&target.host) && !route::host_of(from).is_some_and(|host| is_local_host(&host)) {
        return Err(FetchError::Transport("refused a redirect from a remote server to a local destination".into()));
    }
    Ok(())
}

/// The node's HTTPS client.
///
/// HTTPS only: a URL that is not `https://` is refused before any
/// connection; at most [`MAX_REDIRECTS`] redirects are followed, each to an
/// `https://` URL, and one more is an error. A GET follows 301, 302, 303,
/// 307 and 308, a POST only 307 and 308. A reply other than 2xx is
/// [`FetchError::Status`]; a body over the request's limit, counted after
/// content decoding, is [`FetchError::TooLarge`]. Tor routes fail closed
/// without a Tor client.
///
/// A direct fetch routes each redirect again: it follows one only to a
/// host the policy also sends direct (with `tor.fetches` off, any host but
/// an onion service; with it on, only local and `tor.direct` hosts).
/// Remote hosts cannot redirect to local names or addresses. A
/// redirect to a host the policy keeps behind Tor is an error, never a
/// connection from this machine's address. A direct fetch trusts the
/// system's root certificates beside Mozilla's and goes through the
/// system's HTTPS proxy, as the direct Ethereum reads do
/// (`eth::direct`, B119); a Tor fetch uses neither.
///
/// A streamed fetch ([`Fetcher::fetch_into`], a download that resumes)
/// keeps every rule above. Its time is a limit on each wait for data, and
/// the fetcher's timeout bounds one attempt.
pub struct OutboundFetcher {
    policy: RoutePolicy,
    tor: Option<TorHttp>,
    direct: DirectAgents,
    /// The roots and proxy of `direct`, for a streamed fetch's own agents.
    direct_settings: DirectSettings,
    timeout: Duration,
    /// The holder's "Connect without Tor on this network" (B119).
    without_tor: WithoutTor,
    /// Unit tests only: lets the direct path reach plain-HTTP loopback
    /// servers. Every public constructor sets it false.
    allow_http: bool,
    /// A test-feed build's release check only
    /// ([`OutboundFetcher::with_plain_http`]): the URLs it may fetch over
    /// plain http. A release build has no such field.
    #[cfg(feature = "test-feed")]
    plain_http: Option<fn(&str) -> bool>,
}

impl OutboundFetcher {
    /// Over the policy, with no Tor client yet: Tor routes fail until
    /// [`OutboundFetcher::with_tor`].
    pub fn new(policy: RoutePolicy) -> Self {
        Self::build(policy, None, DEFAULT_FETCH_TIMEOUT)
    }

    fn build(policy: RoutePolicy, tor: Option<TorHttp>, timeout: Duration) -> Self {
        let direct_settings = DirectSettings::system();
        let direct = DirectAgents::new(&direct_settings, direct_config);
        OutboundFetcher {
            policy,
            tor,
            direct,
            direct_settings,
            timeout,
            without_tor: WithoutTor::default(),
            allow_http: false,
            #[cfg(feature = "test-feed")]
            plain_http: None,
        }
    }

    /// Tor routes through `tor` (a clone of the node's one [`TorHttp`]).
    pub fn with_tor(self, tor: TorHttp) -> Self {
        OutboundFetcher { tor: Some(tor), ..self }
    }

    /// Each fetch ends within `timeout`, redirects and retries included.
    pub fn with_timeout(self, timeout: Duration) -> Self {
        OutboundFetcher {
            without_tor: self.without_tor.clone(),
            #[cfg(feature = "test-feed")]
            plain_http: self.plain_http,
            ..Self::build(self.policy, self.tor, timeout)
        }
    }

    /// A test-feed build's release check (crates/releases, `test-feed`):
    /// plain http to each URL `allow` takes, a redirect included, and
    /// https as before. The validator gives `releases::local_feed`, so only
    /// this computer's own server is reached that way. A release build has
    /// no such method.
    #[cfg(feature = "test-feed")]
    pub fn with_plain_http(self, allow: fn(&str) -> bool) -> Self {
        OutboundFetcher { plain_http: Some(allow), ..self }
    }

    /// Fetches go direct while `switch` is on: the holder chose to connect
    /// without Tor on the network the computer is on (B119).
    pub fn with_without_tor(self, switch: WithoutTor) -> Self {
        OutboundFetcher { without_tor: switch, ..self }
    }

    /// The policy.
    pub fn policy(&self) -> &RoutePolicy {
        &self.policy
    }

    /// The route a fetch of `url` takes.
    pub fn route(&self, url: &str) -> Route {
        self.without_tor.apply(url, self.policy.route(url, Purpose::Fetch))
    }

    /// Refuses `url` unless it is `https://` (or the unit tests' plain
    /// loopback, or a test-feed build's local feed).
    fn https(&self, url: &str) -> Result<(), FetchError> {
        if self.allow_http {
            return Ok(());
        }
        #[cfg(feature = "test-feed")]
        if self.plain_http.is_some_and(|allow| allow(url)) {
            return Ok(());
        }
        require_https(url)
    }

    /// Whether a redirect from `from` may go to `to`: `to` passes
    /// [`OutboundFetcher::https`], and in a test-feed build a plain-http `to`
    /// only from a `from` that is plain http itself, so an https server
    /// can't send a fetch to this computer's plain-http one.
    fn redirect_ok(&self, from: &str, to: &str) -> bool {
        #[cfg(feature = "test-feed")]
        if let Some(allow) = self.plain_http {
            if !self.allow_http && require_https(to).is_err() {
                return allow(to) && allow(from);
            }
        }
        #[cfg(not(feature = "test-feed"))]
        let _ = from;
        self.https(to).is_ok()
    }

    /// A direct fetch: each hop on this machine's own connection, each
    /// redirect checked against the policy before it is followed.
    fn direct(&self, request: &Request) -> Result<Answer, FetchError> {
        self.direct_hops(request, |ask, url, method, left| {
            let (answer, location) = tor_http::once(self.direct.agent(url), ask, url, method, left)?;
            let status = answer.status;
            Ok((answer, location, status))
        })
    }

    /// A streamed direct fetch ([`Fetcher::fetch_into`]): the hops of
    /// [`OutboundFetcher::direct`], on agents with `stall` on every wait
    /// for data, then the body into `sink`.
    fn direct_into(
        &self,
        request: &Request,
        from: u64,
        stall: Duration,
        sink: &mut dyn Sink,
    ) -> Result<(), FetchError> {
        let agents = DirectAgents::layered(&self.direct_settings, direct_config, crate::pour::Stall(stall));
        let mut reply = self.direct_hops(request, |ask, url, method, left| {
            let reply = tor_http::send(agents.agent(url), ask, url, method, left, Some(from))?;
            let (location, status) = (tor_http::location(&reply), reply.status().as_u16());
            Ok((reply, location, status))
        })?;
        crate::pour::pour(&mut reply, from, request.max_bytes, stall, sink).map(|_| ())
    }

    /// The hops of a direct fetch: `hop` makes each exchange and gives its
    /// reply, `Location` and status; a redirect is followed only to a host
    /// the policy sends direct, within the fetcher's time for them all.
    fn direct_hops<T>(
        &self,
        request: &Request,
        hop: impl Fn(&Ask<'_>, &str, tor_http::Method<'_>, Duration) -> Result<(T, Option<String>, u16), ureq::Error>,
    ) -> Result<T, FetchError> {
        let deadline = Instant::now() + self.timeout;
        let mut method = match &request.method {
            Method::Get => tor_http::Method::Get,
            Method::Post { content_type, body } => {
                tor_http::Method::Post { content_type: content_type.as_str(), body: body.as_slice() }
            }
        };
        let ask = Ask {
            method,
            url: &request.url,
            accept_json: false,
            user_agent: Some(&request.user_agent),
            timeout: self.timeout,
            max_body: request.max_bytes,
            redirects: Redirects { max: MAX_REDIRECTS, https_only: true, error_past_max: true },
        };
        let mut url = request.url.clone();
        let mut hops = 0u32;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(FetchError::Transport(format!("no reply within {} s", self.timeout.as_secs())));
            }
            let (answer, location, status) = hop(&ask, &url, method, left).map_err(|e| match e {
                ureq::Error::BodyExceedsLimit(_) => FetchError::TooLarge { limit: request.max_bytes },
                other => FetchError::Transport(other.to_string()),
            })?;
            let Some(next) = location.filter(|_| tor_http::follows(method, status)) else {
                return Ok(answer);
            };
            if hops >= MAX_REDIRECTS {
                return Err(FetchError::Transport(format!("more than {MAX_REDIRECTS} redirects")));
            }
            let next = tor_http::resolve_location(&url, &next).map_err(FetchError::Transport)?;
            let target = Target::of_url(&next).map_err(FetchError::Transport)?;
            if !self.redirect_ok(&url, &next) {
                return Err(FetchError::NotHttps(target.origin()));
            }
            check_direct_redirect(&url, &target, self.route(&next))?;
            if matches!(status, 301..=303) {
                method = tor_http::Method::Get;
            }
            hops += 1;
            url = next;
        }
    }

    /// The checks every fetch passes first, and its carrier: `https://`
    /// only; a Tor route never to a local name, and never without a Tor
    /// client. `None`: direct.
    fn tor_for(&self, url: &str) -> Result<Option<&TorHttp>, FetchError> {
        self.https(url)?;
        match self.route(url) {
            Route::Direct => Ok(None),
            Route::Tor => {
                if let Some(host) = route::host_of(url).filter(|h| route::local_name(h)) {
                    return Err(FetchError::Transport(route::local_name_refusal(&host)));
                }
                let tor = self.tor.as_ref().ok_or_else(|| {
                    FetchError::Transport(
                        "Tor is on for fetches but the Tor client is not running: not fetching directly".into(),
                    )
                })?;
                Ok(Some(tor))
            }
        }
    }

    /// Carries the HTTP status, body and Retry-After through the same route
    /// as [`Fetcher::fetch`], including when the server refuses the request.
    ///
    /// # Errors
    ///
    /// A route, connection or body error as for [`Fetcher::fetch`]. The
    /// caller must check the status before using the body.
    pub fn fetch_reply(&self, request: &Request) -> Result<eth::HttpReply, FetchError> {
        let answer = match self.tor_for(&request.url)? {
            None => self.direct(request)?,
            Some(tor) => tor
                .fetch(request, self.timeout, MAX_REDIRECTS)
                .map_err(|e| tor_http::fetch_error(e, request.max_bytes))?,
        };
        Ok(eth::HttpReply { status: answer.status, body: answer.body, retry_after: answer.retry_after })
    }
}

/// The body of a 2xx answer; any other status is an error.
fn ok_body(answer: eth::HttpReply) -> Result<Vec<u8>, FetchError> {
    if !(200..300).contains(&answer.status) {
        return Err(FetchError::Status(answer.status));
    }
    Ok(answer.body)
}

impl Fetcher for OutboundFetcher {
    fn fetch(&self, request: &Request) -> Result<Vec<u8>, FetchError> {
        ok_body(self.fetch_reply(request)?)
    }

    /// A streamed GET on the route [`OutboundFetcher::fetch`] takes: no
    /// byte for `stall` ends it, and the fetcher's timeout bounds the
    /// attempt.
    fn fetch_into(&self, request: &Request, from: u64, stall: Duration, sink: &mut dyn Sink) -> Result<(), FetchError> {
        if request.method != Method::Get {
            return Err(FetchError::Config("only a GET is streamed".into()));
        }
        match self.tor_for(&request.url)? {
            None => self.direct_into(request, from, stall, sink),
            Some(tor) => tor.fetch_into(request, self.timeout, MAX_REDIRECTS, from, stall, sink),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::mpsc;

    fn get(url: &str) -> Request {
        Request { method: Method::Get, url: url.into(), user_agent: "t".into(), max_bytes: 10 }
    }

    fn home() -> RoutePolicy {
        RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] }
    }

    #[test]
    fn direct_redirects_check_local_destinations_on_each_hop() {
        let policy = RoutePolicy { tor_fetches: false, ..home() };
        let gateway = "https://gateway.example/";
        let local = "https://gateway.local/";
        let check = |from: &str, to: &str| {
            check_direct_redirect(from, &Target::of_url(to).unwrap(), policy.route(to, Purpose::Fetch))
        };
        assert!(check(local, local).is_ok());
        assert!(check(local, gateway).is_ok());
        assert!(check(gateway, "https://cdn.example/").is_ok());
        for to in [
            local,
            "https://localhost/",
            "https://gateway.localhost/",
            "https://127.0.0.1/",
            "https://192.168.1.10/",
            "https://169.254.1.1/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
        ] {
            assert!(matches!(check(gateway, to), Err(FetchError::Transport(_))), "{to}");
        }
    }

    #[test]
    fn direct_redirects_still_respect_the_selected_route() {
        let gateway = "https://gateway.example/";
        let policy = RoutePolicy { direct: vec!["gateway.example".into(), "gateway.local".into()], ..home() };
        let check =
            |to: &str| check_direct_redirect(gateway, &Target::of_url(to).unwrap(), policy.route(to, Purpose::Fetch));
        assert!(check(gateway).is_ok());
        assert!(check("https://gateway.local/").is_err());
        assert!(check("https://other.example/").is_err());
    }

    #[test]
    fn plain_http_is_refused_before_any_route() {
        let f = OutboundFetcher::new(home());
        assert_eq!(
            f.fetch(&get("http://arweave.example/x")),
            Err(FetchError::NotHttps("http://arweave.example/x".into()))
        );
        assert_eq!(f.fetch(&get("http://127.0.0.1:9/x")), Err(FetchError::NotHttps("http://127.0.0.1:9/x".into())));
    }

    /// A test-feed build's release check fetches plain http only where
    /// it's allowed, a redirect included, and over the direct path.
    #[cfg(feature = "test-feed")]
    #[test]
    fn a_test_feed_fetcher_takes_plain_http_only_where_allowed() {
        fn only_here(url: &str) -> bool {
            url.starts_with("http://127.0.0.1:")
        }
        let (port, _rx) = server(|line| {
            if line.contains("/away") {
                (302, vec![("Location".into(), "http://arweave.example/x".into())], vec![])
            } else if line.contains("/next") {
                (302, vec![("Location".into(), "/list".into())], vec![])
            } else {
                (200, vec![], b"the list".to_vec())
            }
        });
        let f = OutboundFetcher::new(home()).with_plain_http(only_here).with_timeout(Duration::from_secs(10));
        assert_eq!(f.route(&format!("http://127.0.0.1:{port}/list")), Route::Direct, "home: loopback goes direct");
        assert_eq!(f.fetch(&get(&format!("http://127.0.0.1:{port}/list"))), Ok(b"the list".to_vec()));
        assert_eq!(f.fetch(&get(&format!("http://127.0.0.1:{port}/next"))), Ok(b"the list".to_vec()));
        assert_eq!(
            f.fetch(&get(&format!("http://127.0.0.1:{port}/away"))),
            Err(FetchError::NotHttps("http://arweave.example:80".into()))
        );
        assert_eq!(
            f.fetch(&get("http://arweave.example/x")),
            Err(FetchError::NotHttps("http://arweave.example/x".into()))
        );
        // Without it, as in every other fetcher: none.
        let plain = OutboundFetcher::new(home()).with_timeout(Duration::from_secs(10));
        let url = format!("http://127.0.0.1:{port}/list");
        assert_eq!(plain.fetch(&get(&url)), Err(FetchError::NotHttps(url.clone())));
    }

    /// A redirect reaches a test-feed build's plain http only from a URL
    /// that is plain http itself: an https server can't send a fetch to
    /// this computer's plain-http one.
    #[cfg(feature = "test-feed")]
    #[test]
    fn plain_http_on_a_redirect_only_from_plain_http() {
        fn only_here(url: &str) -> bool {
            url.starts_with("http://127.0.0.1:")
        }
        let f = OutboundFetcher::new(home()).with_plain_http(only_here);
        assert!(f.redirect_ok("http://127.0.0.1:8080/releases.json", "http://127.0.0.1:8080/download/x"));
        assert!(f.redirect_ok("http://127.0.0.1:8080/releases.json", "https://example.com/x"));
        assert!(f.redirect_ok("https://example.com/x", "https://example.com/y"));
        assert!(!f.redirect_ok("https://example.com/x", "http://127.0.0.1:8080/releases.json"));
        assert!(!f.redirect_ok("http://127.0.0.1:8080/releases.json", "http://example.com/x"));
        // Without the setting: https only, as in a release build.
        let plain = OutboundFetcher::new(home());
        assert!(!plain.redirect_ok("http://127.0.0.1:8080/a", "http://127.0.0.1:8080/b"));
        assert!(plain.redirect_ok("https://example.com/x", "https://example.com/y"));
    }

    #[test]
    fn tor_fetches_fail_closed_without_a_tor_client() {
        let f = OutboundFetcher::new(home());
        assert_eq!(f.route("https://arweave.example/x"), Route::Tor);
        match f.fetch(&get("https://arweave.example/x")) {
            Err(FetchError::Transport(e)) => assert!(e.contains("not fetching directly"), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn fetches_route_by_tor_fetches_not_tor_ethereum() {
        let p = RoutePolicy { tor_ethereum: true, tor_fetches: false, direct: vec![] };
        let f = OutboundFetcher::new(p).with_timeout(Duration::from_secs(5));
        assert_eq!(f.route("https://arweave.example/x"), Route::Direct);
        assert_eq!(f.route("https://exampleexampleexample.onion/x"), Route::Tor);
    }

    /// A Tor route to a local name is refused before any carrier: no exit
    /// can resolve it, and none is shown it.
    #[test]
    fn local_names_are_never_handed_to_tor() {
        let f = OutboundFetcher::new(home());
        assert_eq!(f.route("https://gateway.local/x"), Route::Tor);
        match f.fetch(&get("https://gateway.local/x")) {
            Err(FetchError::Transport(e)) => assert!(e.contains("local name") && e.contains("tor.direct"), "{e}"),
            other => panic!("{other:?}"),
        }
        let listed = OutboundFetcher::new(RoutePolicy { direct: vec!["gateway.local".into()], ..home() });
        assert_eq!(listed.route("https://gateway.local/x"), Route::Direct);
    }

    /// `n` spaces, gzipped.
    fn gzip_of_spaces(n: usize) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let chunk = vec![b' '; 64 * 1024];
        let mut left = n;
        while left > 0 {
            let k = left.min(chunk.len());
            enc.write_all(&chunk[..k]).unwrap();
            left -= k;
        }
        enc.finish().unwrap()
    }

    /// Reads one whole request, its head and then the body its
    /// Content-Length gives, and returns its first line. A server that
    /// answers and closes with part of a POST's body unread resets the
    /// connection instead (Windows: os error 10053, "an established
    /// connection was aborted"), and the client sees no answer at all.
    fn read_request(s: &mut TcpStream) -> String {
        read_head(s).lines().next().unwrap_or("").to_string()
    }

    /// [`read_request`], returning the whole head.
    fn read_head(s: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break Some(i + 4);
            }
            match s.read(&mut chunk) {
                Ok(0) | Err(_) => break None,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end.unwrap_or(buf.len())]).to_string();
        if let Some(end) = head_end {
            let length = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while buf.len() < end + length {
                match s.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        }
        head
    }

    /// A loopback server: each request's first line goes to `answer`,
    /// which gives the status, extra headers and body; the first lines are
    /// reported on the channel. It reads each request whole before it
    /// answers ([`read_request`]).
    fn server(
        answer: impl Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + 'static,
    ) -> (u16, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let line = read_request(&mut s);
                let (status, headers, body) = answer(&line);
                let _ = tx.send(line);
                let mut head =
                    format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
                for (k, v) in headers {
                    head.push_str(&format!("{k}: {v}\r\n"));
                }
                head.push_str("\r\n");
                let _ = s.write_all(head.as_bytes()).and_then(|_| s.write_all(&body));
                let _ = s.shutdown(Shutdown::Write);
                // Close only after the client has closed (it reads the whole
                // answer first): on Windows a socket closed with data still
                // unread, or before the peer read the answer, is reset (os
                // error 10053), and the client then sees no answer at all.
                let mut sink = [0u8; 512];
                while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
            }
        });
        (port, rx)
    }

    /// The direct path over plain-HTTP loopback servers.
    fn direct_fetcher(policy: RoutePolicy) -> OutboundFetcher {
        OutboundFetcher { allow_http: true, ..OutboundFetcher::new(policy).with_timeout(Duration::from_secs(10)) }
    }

    fn get_max(url: &str, max_bytes: u64) -> Request {
        Request { max_bytes, ..get(url) }
    }

    #[test]
    fn provider_wait_stops_direct_redirects_before_the_next_hop() {
        for (value, expected) in [("10801", Duration::from_secs(10801)), ("unknown", Duration::MAX)] {
            let (port, seen) = server(move |_| {
                (302, vec![("Location".into(), "/other".into()), ("Retry-After".into(), value.into())], Vec::new())
            });
            let f = direct_fetcher(home());
            let request = get_max(&format!("http://127.0.0.1:{port}/start"), 100);
            let reply = f.fetch_reply(&request).unwrap();
            assert_eq!((reply.status, reply.retry_after), (302, Some(expected)));
            assert_eq!(seen.try_iter().count(), 1);
            let http = eth::transport::HttpTransport::with_settings(&DirectSettings::builtin());
            let url = format!("http://127.0.0.1:{port}/get");
            let reply = eth::transport::Transport::get_json(&http, &url, Duration::from_secs(5), 100).unwrap();
            assert_eq!((reply.status, reply.retry_after), (302, Some(expected)));
            assert_eq!(seen.try_iter().count(), 1);
        }
    }

    #[test]
    fn provider_wait_reaches_the_caller_without_changing_fetch_status_errors() {
        let (port, _) = server(|_| (429, vec![("Retry-After".into(), "121".into())], b"busy".to_vec()));
        let f = direct_fetcher(home());
        let request = get_max(&format!("http://127.0.0.1:{port}/tx"), 100);
        let answer = f.fetch_reply(&request).unwrap();
        assert_eq!(answer.status, 429);
        assert_eq!(answer.body, b"busy");
        assert_eq!(answer.retry_after, Some(Duration::from_secs(121)));
        assert_eq!(f.fetch(&request), Err(FetchError::Status(429)));
    }

    #[test]
    fn provider_wait_keeps_the_selected_carrier_when_tor_is_not_running() {
        let f = OutboundFetcher::new(home());
        let request = get("https://arweave.example/x");
        assert_eq!(f.route(&request.url), Route::Tor);
        assert!(
            matches!(f.fetch_reply(&request), Err(FetchError::Transport(e)) if e.contains("not fetching directly"))
        );
    }

    /// Security review H1, the direct fetch path: a gzip body of a few
    /// kilobytes that decodes to 8 MiB stops at the request's limit.
    #[test]
    fn a_direct_gzip_bomb_stops_at_the_limit_after_decoding() {
        let gz = gzip_of_spaces(8 << 20);
        assert!(gz.len() < 16 * 1024);
        let (port, _) = server(move |_| (200, vec![("Content-Encoding".into(), "gzip".into())], gz.clone()));
        let f = direct_fetcher(home());
        let url = format!("http://127.0.0.1:{port}/tx");
        assert_eq!(f.fetch(&get_max(&url, 64 * 1024)), Err(FetchError::TooLarge { limit: 64 * 1024 }));
        let small = gzip_of_spaces(1000);
        let (port, _) = server(move |_| (200, vec![("Content-Encoding".into(), "gzip".into())], small.clone()));
        assert_eq!(f.fetch(&get_max(&format!("http://127.0.0.1:{port}/tx"), 1000)), Ok(vec![b' '; 1000]));
    }

    /// Security review, Low "direct routes": with `tor.fetches` on, a
    /// gateway reached directly (loopback here) cannot send the fetch to a
    /// host the policy keeps behind Tor; the redirect is refused without a
    /// connection. Redirects on direct hosts are followed.
    #[test]
    fn a_direct_fetch_follows_redirects_only_to_direct_hosts() {
        let (port, seen) = server(|line| {
            if line.starts_with("GET /away ") {
                (302, vec![("Location".into(), "http://arweave.example/x".into())], vec![])
            } else if line.starts_with("GET /here ") {
                (302, vec![("Location".into(), "/there".into())], vec![])
            } else {
                (200, vec![], b"data".to_vec())
            }
        });
        let f = direct_fetcher(home());
        match f.fetch(&get_max(&format!("http://127.0.0.1:{port}/away"), 100)) {
            Err(FetchError::Transport(e)) => assert!(e.contains("arweave.example:80") && e.contains("Tor"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(f.fetch(&get_max(&format!("http://127.0.0.1:{port}/here"), 100)), Ok(b"data".to_vec()));
        let lines: Vec<String> = seen.try_iter().collect();
        assert_eq!(lines, ["GET /away HTTP/1.1", "GET /here HTTP/1.1", "GET /there HTTP/1.1"]);
    }

    /// With `tor.fetches` off every host is direct, so a gateway's
    /// redirect to another host is followed (Arweave sends a fetch to a
    /// sandbox subdomain); chains stop after [`MAX_REDIRECTS`].
    #[test]
    fn with_tor_off_redirects_to_other_hosts_are_followed_up_to_the_limit() {
        let (target, _) = server(|_| (200, vec![], b"sandboxed".to_vec()));
        let (port, _) = server(move |line| {
            if line.starts_with("GET /tx ") {
                (302, vec![("Location".into(), format!("http://localhost:{target}/tx"))], vec![])
            } else {
                let n: u32 =
                    line.split_whitespace().nth(1).and_then(|p| p.trim_start_matches('/').parse().ok()).unwrap_or(0);
                (302, vec![("Location".into(), format!("/{}", n + 1))], vec![])
            }
        });
        let off = RoutePolicy { tor_ethereum: false, tor_fetches: false, direct: vec![] };
        let f = direct_fetcher(off);
        assert_eq!(f.fetch(&get_max(&format!("http://127.0.0.1:{port}/tx"), 100)), Ok(b"sandboxed".to_vec()));
        match f.fetch(&get_max(&format!("http://127.0.0.1:{port}/0"), 100)) {
            Err(FetchError::Transport(e)) => assert!(e.contains("more than 3 redirects"), "{e}"),
            other => panic!("{other:?}"),
        }
    }

    /// A POST follows only 307 and 308; a 302 is its status.
    #[test]
    fn a_direct_post_is_never_turned_into_a_get() {
        let (port, seen) = server(|line| {
            if line.starts_with("POST /graphql ") {
                (302, vec![("Location".into(), "/elsewhere".into())], vec![])
            } else {
                (200, vec![], b"{}".to_vec())
            }
        });
        let f = direct_fetcher(home());
        let req = Request {
            method: Method::Post { content_type: "application/json".into(), body: b"{}".to_vec() },
            ..get_max(&format!("http://127.0.0.1:{port}/graphql"), 100)
        };
        assert_eq!(f.fetch(&req), Err(FetchError::Status(302)));
        assert_eq!(seen.try_iter().count(), 1);
    }

    /// The test server reads a request's body before it answers, however
    /// the client's writes split it: a body larger than one read, sent
    /// after the head, is read to its end before the answer (the race
    /// behind os error 10053 on Windows).
    #[test]
    fn the_test_server_reads_a_whole_post_before_answering() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let body = vec![b'x'; 20_000];
            let head = format!("POST /graphql HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len());
            c.write_all(head.as_bytes()).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            c.write_all(&body).unwrap();
            c.shutdown(Shutdown::Write).unwrap();
            let mut answer = Vec::new();
            c.read_to_end(&mut answer).unwrap();
            answer
        });
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!(read_request(&mut s), "POST /graphql HTTP/1.1");
        // Nothing of the body is left: the next read sees the client's end.
        let mut more = [0u8; 16];
        assert_eq!(s.read(&mut more).unwrap(), 0);
        s.write_all(b"HTTP/1.1 302 X\r\nContent-Length: 0\r\n\r\n").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        assert!(String::from_utf8_lossy(&client.join().unwrap()).starts_with("HTTP/1.1 302"));
    }

    // ------------------------------------------------------ streamed --

    /// What a streamed fetch poured.
    #[derive(Default)]
    struct Poured {
        begins: Vec<u64>,
        bytes: Vec<u8>,
    }

    impl Sink for Poured {
        fn begin(&mut self, at: u64) -> std::io::Result<()> {
            self.begins.push(at);
            self.bytes.truncate(at as usize);
            Ok(())
        }

        fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
            self.bytes.extend_from_slice(bytes);
            Ok(())
        }
    }

    /// A loopback server of `file`, one request a connection: a
    /// `Range: bytes=N-` gets a 206; the `n`th request (from 0) in `cut`
    /// gets its first bytes only, then the connection waits that long and
    /// closes. The requests' heads are reported on the channel.
    fn file_server(file: Vec<u8>, cut: Vec<(usize, usize, Duration)>) -> (u16, mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for (i, s) in l.incoming().enumerate() {
                let Ok(mut s) = s else { return };
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let head = read_head(&mut s);
                let range = head
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.trim().eq_ignore_ascii_case("range"))
                    .and_then(|(_, v)| v.trim().strip_prefix("bytes=")?.strip_suffix('-')?.parse::<usize>().ok());
                let _ = tx.send(head);
                let (status, extra, body) = match range {
                    Some(n) => {
                        (206, format!("Content-Range: bytes {n}-{}/{}\r\n", file.len() - 1, file.len()), &file[n..])
                    }
                    None => (200, String::new(), &file[..]),
                };
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",
                    body.len()
                );
                let _ = s.write_all(reply.as_bytes());
                match cut.iter().find(|c| c.0 == i) {
                    Some(&(_, n, hold)) => {
                        let _ = s.write_all(&body[..n]).and_then(|_| s.flush());
                        std::thread::sleep(hold);
                    }
                    None => {
                        let _ = s.write_all(body);
                        let _ = s.shutdown(Shutdown::Write);
                        let mut sink = [0u8; 512];
                        while matches!(s.read(&mut sink), Ok(n) if n > 0) {}
                    }
                }
            }
        });
        (port, rx)
    }

    /// The direct route streams too: a body that breaks off resumes with a
    /// range and a 206; one that stops ends at the stall.
    #[test]
    fn a_direct_streamed_fetch_resumes_and_stalls() {
        let file: Vec<u8> = (0..300_000u32).map(|i| (i % 253) as u8).collect();
        let (port, seen) =
            file_server(file.clone(), vec![(0, 100_000, Duration::ZERO), (2, 10_000, Duration::from_secs(6))]);
        let f = direct_fetcher(home());
        let url = format!("http://127.0.0.1:{port}/file");
        let req = get_max(&url, file.len() as u64);
        let stall = Duration::from_secs(1);
        let mut sink = Poured::default();
        match f.fetch_into(&req, 0, stall, &mut sink) {
            Err(FetchError::Transport(e)) => assert!(e.starts_with("reading the body"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(sink.bytes.len(), 100_000);
        f.fetch_into(&req, 100_000, stall, &mut sink).unwrap();
        assert_eq!(sink.begins, [0, 100_000]);
        assert!(sink.bytes == file);
        let heads: Vec<String> = seen.try_iter().collect();
        assert!(!heads[0].to_ascii_lowercase().contains("range:"), "{}", heads[0]);
        assert!(heads[1].contains("bytes=100000-"), "{}", heads[1]);
        assert!(heads.iter().all(|h| h.to_ascii_lowercase().contains("accept-encoding: identity")));
        // The third request stops after 10 kB.
        let started = Instant::now();
        let mut sink = Poured::default();
        assert_eq!(f.fetch_into(&req, 0, stall, &mut sink), Err(FetchError::Stalled { secs: 1 }));
        assert!(started.elapsed() < Duration::from_secs(4), "{:?}", started.elapsed());
        assert_eq!(sink.bytes.len(), 10_000);
        // A POST isn't streamed; the route checks come first.
        let post = Request { method: Method::Post { content_type: "a".into(), body: vec![] }, ..req.clone() };
        assert!(matches!(f.fetch_into(&post, 0, stall, &mut Poured::default()), Err(FetchError::Config(_))));
        let tor = OutboundFetcher::new(home());
        assert!(matches!(
            tor.fetch_into(&get("https://arweave.example/x"), 0, stall, &mut Poured::default()),
            Err(FetchError::Transport(e)) if e.contains("not fetching directly")
        ));
    }
}
