//! Every outbound HTTP call of the node (`docs/node/ARCHITECTURE.md`, "Tor
//! for Ethereum"): lane tor-eth.
//!
//! | Item | Does |
//! | --- | --- |
//! | [`RoutePolicy`] | Direct or Tor, per URL and purpose: loopback, private, `localhost` and valid `tor.direct` hosts direct; `.onion` always Tor; everything else through Tor when on |
//! | [`TorHttp`] | HTTP/1.1 over TLS over Arti streams: the name resolved by the exit, isolation per server per day (or per request), retries on new circuits, connect and request timeouts, body limits after decoding, redirects hop by hop |
//! | [`OutboundTransport`] | `eth::Transport` over the policy: `HttpTransport` (redirects on the same host only) or [`TorHttp`] |
//! | [`OutboundFetcher`] | HTTPS downloads under the routing policy. A direct request may follow a redirect only to a host the policy also sends direct. |
//!
//! **Fail closed.** A call the policy sends through Tor goes through Tor or
//! fails: with no Tor client it is an error, never a direct call, and a
//! Tor client that cannot reach the network makes it wait and then fail.
//! Only the operator's `tor.ethereum = false` or `tor.fetches = false` (with
//! the configuration's warning) sends remote calls from the machine's own
//! address. A direct call never follows a redirect to a host the policy
//! keeps behind Tor, and a Tor route to a local name (`*.local`,
//! `*.localhost`) is refused rather than handed to an exit.
//!
//! **Bodies.** Every path reads at most the caller's limit counted after
//! gzip decoding (`eth::read_capped`): a 200 KB gzip body that decodes to
//! 200 MB stops at the limit (security review H1).

#![forbid(unsafe_code)]

// Retain offline coverage of pre-upgrade reports without linking a live source.
#[cfg(test)]
#[path = "../tests/legacy_comparison/mod.rs"]
mod comparator;
mod fetcher;
mod pour;
mod route;
mod stream;
mod tor_http;

pub use fetcher::{OutboundFetcher, DEFAULT_FETCH_TIMEOUT};

/// Whether this build has the `test-feed` feature: the release check's
/// plain http (`OutboundFetcher::with_plain_http`). The validator refuses
/// to compile with it unless the validator itself is a test-feed build, so
/// a release never carries that code.
pub const PLAIN_HTTP: bool = cfg!(feature = "test-feed");
pub use route::{always_direct, is_onion, local_name, Purpose, Route, RoutePolicy, WithoutTor};
pub use tor_http::{TorHttp, TorHttpSettings, TorHttpStats, ATTEMPTS, MAX_REDIRECTS};

use std::time::Duration;

/// The eth crate's transport for the node: each call routed by the policy.
pub struct OutboundTransport {
    policy: RoutePolicy,
    direct: eth::HttpTransport,
    tor: Option<TorHttp>,
    without_tor: WithoutTor,
}

impl OutboundTransport {
    /// Direct calls through `eth::HttpTransport`; Tor calls through `tor`.
    /// With Tor routes in the policy and no `tor`, Tor calls fail closed:
    /// they never fall back to direct.
    pub fn new(policy: RoutePolicy, tor: Option<TorHttp>) -> Self {
        OutboundTransport { policy, direct: eth::HttpTransport::new(), tor, without_tor: WithoutTor::default() }
    }

    /// Calls go direct while `switch` is on: the holder chose to connect
    /// without Tor on the network the computer is on (B119).
    pub fn with_without_tor(self, switch: WithoutTor) -> Self {
        OutboundTransport { without_tor: switch, ..self }
    }

    /// The policy.
    pub fn policy(&self) -> &RoutePolicy {
        &self.policy
    }

    /// The Tor transport, when there is one.
    pub fn tor(&self) -> Option<&TorHttp> {
        self.tor.as_ref()
    }

    /// The route a call to `url` takes.
    pub fn route(&self, url: &str) -> Route {
        self.without_tor.apply(url, self.policy.route(url, Purpose::Ethereum))
    }

    /// The carrier of a call to `url`. A Tor route to a [`local_name`] is
    /// refused: no exit can resolve it.
    fn pick(&self, url: &str) -> Result<&dyn eth::Transport, String> {
        match self.route(url) {
            Route::Direct => Ok(&self.direct),
            Route::Tor => {
                let host = route::host_of(url);
                if let Some(h) = host.as_deref().filter(|h| local_name(h)) {
                    return Err(route::local_name_refusal(h));
                }
                self.tor.as_ref().map(|t| t as &dyn eth::Transport).ok_or_else(|| {
                    if host.as_deref().is_some_and(is_onion) {
                        "an onion service is reachable only through Tor, and the Tor client is not running".to_string()
                    } else {
                        "Tor is on for Ethereum servers but the Tor client is not running: not calling directly"
                            .to_string()
                    }
                })
            }
        }
    }
}

impl eth::Transport for OutboundTransport {
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        self.pick(url)?.post_json(url, body, timeout, max_body)
    }

    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        self.pick(url)?.get_json(url, timeout, max_body)
    }

    /// The route's own answer: the policy, its direct list and the holder's
    /// "without Tor" switch.
    fn via_tor(&self, url: &str) -> Option<bool> {
        Some(self.route(url) == Route::Tor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The status's "through Tor" is the route a call takes: Tor for a
    /// server, direct for one on the direct list, and direct for every
    /// server while the holder connects without Tor here; an onion service
    /// always through Tor.
    #[test]
    fn via_tor_is_the_route() {
        use eth::Transport;
        let t = OutboundTransport::new(policy(), None);
        let (eth_url, listed, onion) =
            ("https://rpc.example/", "https://node.example/", "http://exampleexampleexample.onion/x");
        assert_eq!(t.via_tor(eth_url), Some(true));
        assert_eq!(t.via_tor(listed), Some(false));
        let switch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let t = t.with_without_tor(WithoutTor::from_switch(switch));
        assert_eq!(t.via_tor(eth_url), Some(false));
        assert_eq!(t.via_tor(onion), Some(true));
    }

    fn policy() -> RoutePolicy {
        RoutePolicy {
            tor_ethereum: true,
            tor_fetches: true,
            direct: vec!["198.51.100.0/24".into(), "node.example".into()],
        }
    }

    /// B119: while the holder's "Connect without Tor on this network" is
    /// on, Ethereum servers and fetches go direct, onion services still
    /// only through Tor; off again, Tor again.
    #[test]
    fn without_tor_on_this_network_calls_go_direct_but_onion_services() {
        let switch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let w = WithoutTor::from_switch(switch.clone());
        let t = OutboundTransport::new(policy(), None).with_without_tor(w.clone());
        let f = OutboundFetcher::new(policy()).with_without_tor(w).with_timeout(Duration::from_secs(5));
        let (eth_url, onion) = ("https://eth.example/rpc", "http://exampleexampleexample.onion/x");
        assert_eq!(t.route(eth_url), Route::Tor);
        assert_eq!(f.route("https://arweave.example/x"), Route::Tor);
        switch.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(t.route(eth_url), Route::Direct);
        assert_eq!(f.route("https://arweave.example/x"), Route::Direct, "kept through with_timeout");
        assert_eq!(t.route(onion), Route::Tor);
        assert_eq!(f.route(onion), Route::Tor);
        assert_eq!(t.route("not a url"), Route::Tor, "no host: nothing to call directly");
        switch.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(t.route(eth_url), Route::Tor);
    }

    #[test]
    fn tor_routes_fail_closed_without_a_tor_client() {
        use eth::Transport;
        let t = OutboundTransport::new(policy(), None);
        let e = t.get_json("https://eth.example", Duration::from_secs(1), 10).unwrap_err();
        assert!(e.contains("not calling directly"), "{e}");
        let e = t.post_json("not a url", b"{}", Duration::from_secs(1), 10).unwrap_err();
        assert!(e.contains("not calling directly"), "{e}");
    }

    #[test]
    fn onion_services_fail_plainly_without_tor_even_with_tor_off() {
        use eth::Transport;
        let off = RoutePolicy { tor_ethereum: false, tor_fetches: false, direct: vec![] };
        let t = OutboundTransport::new(off, None);
        let e = t
            .get_json("http://exampleexampleexample.onion/eth/v1/node/version", Duration::from_secs(1), 10)
            .unwrap_err();
        assert!(e.contains("onion service is reachable only through Tor"), "{e}");
    }

    /// The operator's own node on loopback is reached directly, also with
    /// Tor on and no Tor client: own-node calls never wait for Tor.
    #[test]
    fn loopback_goes_direct_with_tor_on() {
        use eth::Transport;
        let (port, server) = one_reply_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        let t = OutboundTransport::new(policy(), None);
        assert_eq!(t.route(&format!("http://127.0.0.1:{port}/")), Route::Direct);
        let r = t.get_json(&format!("http://127.0.0.1:{port}/"), Duration::from_secs(5), 100).unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, b"{}".as_slice()));
        server.join().unwrap();
    }

    /// A Tor route to a local name is refused with the fix, before any
    /// carrier: no exit could resolve it.
    #[test]
    fn local_names_through_tor_are_refused_with_the_fix() {
        use eth::Transport;
        let t = OutboundTransport::new(policy(), None);
        let e = t.get_json("http://beacon.local:5052/eth/v1/node/version", Duration::from_secs(1), 10).unwrap_err();
        assert!(e.contains("beacon.local is a local name") && e.contains("tor.direct"), "{e}");
        let listed = RoutePolicy { direct: vec!["beacon.local".into()], ..policy() };
        assert_eq!(OutboundTransport::new(listed, None).route("http://beacon.local:5052/"), Route::Direct);
    }

    /// Security review, Low "direct routes" (PoC
    /// `beacon_get_is_redirected_to_another_host`): the own node, reached
    /// directly, cannot send a call to another host from this machine.
    #[test]
    fn the_own_node_cannot_redirect_a_call_elsewhere() {
        use eth::Transport;
        let elsewhere = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        elsewhere.set_nonblocking(true).unwrap();
        let reply = format!(
            "HTTP/1.1 307 Moved\r\nLocation: http://localhost:{}/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            elsewhere.local_addr().unwrap().port()
        );
        let (port, server) = one_reply_server(Box::leak(reply.into_bytes().into_boxed_slice()));
        let t = OutboundTransport::new(policy(), None);
        let e = t.get_json(&format!("http://127.0.0.1:{port}/"), Duration::from_secs(5), 100).unwrap_err();
        assert!(e.contains("another host (localhost)"), "{e}");
        server.join().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert!(elsewhere.accept().is_err(), "the other host was contacted");
    }

    /// A loopback server that answers one request with `reply`.
    fn one_reply_server(reply: &'static [u8]) -> (u16, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            s.write_all(reply).unwrap();
        });
        (port, h)
    }
}
