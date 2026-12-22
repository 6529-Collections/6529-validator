//! The HTTP engine over a loopback carrier: every name maps to a local test
//! server, and every dial is recorded with its isolation token. What these
//! tests show for the loopback carrier holds for Arti's, which differs only
//! in how [`Dial::open`] opens the stream.

use super::*;
use crate::stream::testing::LoopbackDial;
use node_api::ManualClock;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A request as the test server saw it.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// What the test server answers.
pub(crate) struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Close the connection after this reply (without saying so).
    pub close: bool,
    /// Wait this long before answering.
    pub delay: Duration,
    /// Send only this many bytes of the body, wait this long, then close
    /// the connection: a body that breaks off, or stops.
    pub cut: Option<(usize, Duration)>,
    /// Send the body this many bytes at a time, this long apart.
    pub pace: Option<(usize, Duration)>,
}

impl Reply {
    pub(crate) fn ok(body: &[u8]) -> Self {
        Reply {
            status: 200,
            headers: vec![],
            body: body.to_vec(),
            close: false,
            delay: Duration::ZERO,
            cut: None,
            pace: None,
        }
    }

    fn status(status: u16) -> Self {
        Reply { status, ..Reply::ok(b"") }
    }

    fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

/// A keep-alive HTTP/1.1 test server.
pub(crate) struct Server {
    pub port: u16,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub connections: Arc<AtomicUsize>,
}

type Handler = dyn Fn(&Seen) -> Reply + Send + Sync;

impl Server {
    pub(crate) fn start(handler: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> Server {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let connections = Arc::new(AtomicUsize::new(0));
        let handler: Arc<Handler> = Arc::new(handler);
        let (s, c) = (seen.clone(), connections.clone());
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(conn) = conn else { return };
                c.fetch_add(1, Ordering::SeqCst);
                let (s, h) = (s.clone(), handler.clone());
                std::thread::spawn(move || serve(conn, &s, &*h));
            }
        });
        Server { port, seen, connections }
    }

    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

fn serve(conn: std::net::TcpStream, seen: &Mutex<Vec<Seen>>, handler: &Handler) {
    let mut reader = BufReader::new(conn.try_clone().unwrap());
    let mut out = conn;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }
        let mut parts = line.split_whitespace();
        let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
        let mut headers = Vec::new();
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).unwrap_or(0) == 0 {
                return;
            }
            let h = h.trim_end();
            if h.is_empty() {
                break;
            }
            if let Some((n, v)) = h.split_once(':') {
                headers.push((n.trim().to_string(), v.trim().to_string()));
            }
        }
        let len = headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let req = Seen { method, path, headers, body };
        seen.lock().unwrap().push(req.clone());
        let reply = handler(&req);
        std::thread::sleep(reply.delay);
        let mut head = format!("HTTP/1.1 {} X\r\nContent-Length: {}\r\n", reply.status, reply.body.len());
        for (n, v) in &reply.headers {
            head.push_str(&format!("{n}: {v}\r\n"));
        }
        head.push_str("\r\n");
        if out.write_all(head.as_bytes()).is_err() {
            return;
        }
        if let Some((n, hold)) = reply.cut {
            let _ = out.write_all(&reply.body[..n.min(reply.body.len())]).and_then(|_| out.flush());
            std::thread::sleep(hold);
            return;
        }
        let (step, gap) = reply.pace.unwrap_or((reply.body.len().max(1), Duration::ZERO));
        for (i, piece) in reply.body.chunks(step).enumerate() {
            if i > 0 {
                std::thread::sleep(gap);
            }
            if out.write_all(piece).and_then(|_| out.flush()).is_err() {
                return;
            }
        }
        if reply.close {
            return;
        }
    }
}

/// A runtime, a loopback carrier and an engine over it.
pub(crate) struct Rig {
    /// Runs the carrier's tasks; dropped last.
    pub _rt: tokio::runtime::Runtime,
    pub dial: Arc<LoopbackDial>,
    pub clock: Arc<ManualClock>,
    pub engine: Engine,
}

pub(crate) fn rig(isolation: Isolation) -> Rig {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let dial = LoopbackDial::new(rt.handle().clone());
    let clock = Arc::new(ManualClock::at(1_790_000_000));
    let settings = TorHttpSettings {
        isolation,
        connect_timeout: Duration::from_secs(5),
        request_timeout: Duration::from_secs(20),
        first_byte: crate::tor_http::FIRST_BYTE,
    };
    let engine = Engine::new(dial.clone(), settings, clock.clone());
    Rig { _rt: rt, dial, clock, engine }
}

fn get<'a>(url: &'a str, timeout: Duration, max_body: u64) -> Ask<'a> {
    Ask { method: Method::Get, url, accept_json: true, user_agent: None, timeout, max_body, redirects: Redirects::ETH }
}

fn post<'a>(url: &'a str, body: &'a [u8]) -> Ask<'a> {
    Ask {
        method: Method::Post { content_type: "application/json", body },
        url,
        accept_json: true,
        user_agent: None,
        timeout: Duration::from_secs(10),
        max_body: 1 << 20,
        redirects: Redirects::ETH,
    }
}

const SEC10: Duration = Duration::from_secs(10);

#[test]
fn names_reach_the_carrier_unresolved_and_requests_carry_json() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|req| Reply::ok(format!("{{\"echo\":{}}}", req.body.len()).as_bytes()));
    r.dial.route("eth.example", s.port);
    let a = r.engine.call(&get("http://eth.example:8545/eth/v1/node/version?key=secret", SEC10, 1000)).unwrap();
    assert_eq!((a.status, a.body.as_slice()), (200, b"{\"echo\":0}".as_slice()));
    let a = r.engine.call(&post("http://eth.example:8545/rpc/key", b"{\"id\":1}")).unwrap();
    assert_eq!(a.body, b"{\"echo\":8}");

    // The carrier was asked for the name, never an address.
    let dials = r.dial.dials();
    assert_eq!(dials[0].0, Target { scheme: "http", host: "eth.example".into(), port: 8545 });
    let seen = s.seen();
    assert_eq!((seen[0].method.as_str(), seen[0].path.as_str()), ("GET", "/eth/v1/node/version?key=secret"));
    assert_eq!(seen[0].header("host"), Some("eth.example:8545"));
    assert_eq!(seen[0].header("accept"), Some("application/json"));
    assert!(
        seen[0].header("user-agent").is_some_and(|ua| ua.starts_with("ureq/")),
        "{:?}",
        seen[0].header("user-agent")
    );
    assert_eq!((seen[1].method.as_str(), seen[1].header("content-type")), ("POST", Some("application/json")));
    assert_eq!(seen[1].body, b"{\"id\":1}");
}

#[test]
fn a_server_keeps_one_stream_and_its_own_token_and_days_renew_tokens() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|_| Reply::ok(b"{}"));
    r.dial.route("a.example", s.port);
    r.dial.route("b.example", s.port);
    for _ in 0..3 {
        r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    }
    r.engine.call(&get("http://b.example/x", SEC10, 100)).unwrap();
    let dials = r.dial.dials();
    assert_eq!(dials.len(), 2, "keep-alive: one stream per server");
    assert_ne!(dials[0].1, dials[1].1, "no circuit carries two servers");
    assert_eq!(s.connections.load(Ordering::SeqCst), 2);
    let a_today = r.engine.token_of("http://a.example:80").unwrap();
    assert_eq!(a_today, dials[0].1);
    // Execution and beacon servers on one host but another port are two
    // servers.
    r.dial.route("a.example", s.port);
    r.engine.call(&get("http://a.example:5052/x", SEC10, 100)).unwrap();
    assert_ne!(r.dial.dials()[2].1, a_today);

    // The next UTC day of protocol time: a new circuit family.
    r.clock.advance(86_400);
    r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    let a_tomorrow = r.engine.token_of("http://a.example:80").unwrap();
    assert_ne!(a_today, a_tomorrow);
    assert_eq!(r.dial.dials().last().unwrap().1, a_tomorrow);
}

#[test]
fn per_request_isolation_takes_a_new_token_every_call() {
    let r = rig(Isolation::PerRequest);
    let s = Server::start(|_| Reply::ok(b"{}"));
    r.dial.route("a.example", s.port);
    for _ in 0..3 {
        r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    }
    let tokens: Vec<_> = r.dial.dials().into_iter().map(|d| d.1).collect();
    assert_eq!(tokens.len(), 3);
    assert!(tokens[0] != tokens[1] && tokens[1] != tokens[2] && tokens[0] != tokens[2]);
    assert_eq!(r.engine.token_of("http://a.example:80"), None, "nothing is kept");
}

#[test]
fn failed_streams_are_tried_again_on_new_circuits() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|_| Reply::ok(b"{}"));
    r.dial.route("a.example", s.port);
    r.dial.fail.lock().unwrap().insert("a.example".into(), 2);
    let a = r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    assert_eq!(a.status, 200);
    let tokens: Vec<_> = r.dial.dials().into_iter().map(|d| d.1).collect();
    assert_eq!(tokens.len(), 3);
    assert!(tokens[0] != tokens[1] && tokens[1] != tokens[2], "each try on a new circuit");
    let st = r.engine.stats();
    assert_eq!((st.calls, st.attempts, st.retries, st.rotations, st.failures), (1, 3, 2, 2, 0));
}

#[test]
fn a_call_gives_up_after_its_attempts_and_never_quotes_the_url() {
    let r = rig(Isolation::PerServer);
    r.dial.fail.lock().unwrap().insert("a.example".into(), 10);
    let e = r.engine.call(&get("http://a.example:8545/path/SECRETKEY?apikey=SECRET2", SEC10, 100)).unwrap_err();
    assert_eq!(r.dial.dials().len(), ATTEMPTS as usize);
    let m = e.to_string();
    assert!(m.contains("over Tor to a.example:8545") && m.contains("exit refused"), "{m}");
    assert!(!m.contains("SECRET"), "{m}");
    assert_eq!(r.engine.stats().failures, 1);
}

#[test]
fn a_stream_that_never_opens_ends_at_the_connect_timeout_and_is_not_retried_without_time() {
    let mut r = rig(Isolation::PerServer);
    r.engine.settings.connect_timeout = Duration::from_millis(600);
    r.dial.hang.lock().unwrap().push("a.example".into());
    let t0 = Instant::now();
    let e = r.engine.call(&get("http://a.example/x", Duration::from_millis(1500), 100)).unwrap_err();
    let took = t0.elapsed();
    assert!(matches!(e, CallError::Timeout(_)), "{e:?}");
    assert!(took < Duration::from_millis(2500), "{took:?}");
    assert!(r.dial.dials().len() <= 2, "no try starts without {MIN_RETRY_TIME:?} left");
}

#[test]
fn a_server_that_never_answers_ends_at_the_callers_timeout() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|_| Reply { delay: Duration::from_secs(30), ..Reply::ok(b"{}") });
    r.dial.route("a.example", s.port);
    let t0 = Instant::now();
    let e = r.engine.call(&get("http://a.example/x", Duration::from_secs(1), 100)).unwrap_err();
    assert!(matches!(e, CallError::Timeout(_)), "{e:?}");
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert_eq!(r.dial.dials().len(), 1, "a reply timeout is not tried again here");
}

/// rc.8 join speed: a circuit that went dead holds a request until the
/// first-byte timeout, and the call then goes again on a new circuit,
/// well within the caller's time.
#[test]
fn a_reply_that_does_not_start_in_time_is_asked_again_on_a_new_circuit() {
    let mut r = rig(Isolation::PerServer);
    r.engine.settings.first_byte = Duration::from_millis(300);
    let first = std::sync::atomic::AtomicBool::new(true);
    let s = Server::start(move |_| {
        let delay = if first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            Duration::from_secs(3)
        } else {
            Duration::ZERO
        };
        Reply { delay, ..Reply::ok(b"{}") }
    });
    r.dial.route("a.example", s.port);
    let t0 = Instant::now();
    let a = r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    assert_eq!(a.status, 200);
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    let tokens: Vec<_> = r.dial.dials().into_iter().map(|d| d.1).collect();
    assert_eq!(tokens.len(), 2);
    assert_ne!(tokens[0], tokens[1], "the second try on a new circuit");
    let st = r.engine.stats();
    assert_eq!((st.attempts, st.retries, st.rotations), (2, 1, 1));
}

#[test]
fn the_request_timeout_caps_the_eth_crates_time_but_not_a_fetchs() {
    use eth::Transport;
    let mut r = rig(Isolation::PerServer);
    r.engine.settings.request_timeout = Duration::from_millis(800);
    let s = Server::start(|_| Reply { delay: Duration::from_millis(1500), ..Reply::ok(b"{}") });
    r.dial.route("a.example", s.port);
    let t0 = Instant::now();
    let e = r.engine.get_json("http://a.example/x", Duration::from_secs(60), 100).unwrap_err();
    assert!(e.contains("timed out"), "{e}");
    assert!(t0.elapsed() < Duration::from_secs(3));
    // A fetch (an upload of tens of megabytes) has the fetcher's own time.
    assert_eq!(r.engine.call(&get("http://a.example/x", Duration::from_secs(10), 100)).unwrap().status, 200);
}

#[test]
fn bodies_stop_at_the_callers_limit() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|_| Reply::ok(&[b'x'; 5000]));
    r.dial.route("a.example", s.port);
    assert_eq!(r.engine.call(&get("http://a.example/x", SEC10, 100_000)).unwrap().body.len(), 5000);
    assert_eq!(
        r.engine.call(&get("http://a.example/x", SEC10, 4999)).unwrap_err(),
        CallError::TooLarge { limit: 4999 }
    );
    let reply = eth::Transport::get_json(&r.engine, "http://a.example/x", SEC10, 10).unwrap_err();
    assert!(reply.contains("at most 10 bytes"), "{reply}");
}

/// `n` spaces, gzipped: about a thousand times smaller.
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

/// Security review H1 (`tor_http.rs` `once`): the limit counted the bytes
/// on the wire, so a Tor exit on a plain-http:// server (or the server)
/// could answer a few kilobytes of gzip that decode to any size. Now the
/// read stops one byte past the limit, after decoding, and is not retried.
#[test]
fn a_gzip_bomb_stops_at_the_limit_after_decoding() {
    let r = rig(Isolation::PerServer);
    let gz = gzip_of_spaces(8 << 20);
    assert!(gz.len() < 16 * 1024, "{}", gz.len());
    let s = Server::start(move |_| Reply::ok(&gz).header("Content-Encoding", "gzip"));
    r.dial.route("a.example", s.port);
    assert_eq!(
        r.engine.call(&get("http://a.example/x", SEC10, 64 * 1024)).unwrap_err(),
        CallError::TooLarge { limit: 64 * 1024 }
    );
    let e = eth::Transport::get_json(&r.engine, "http://a.example/x", SEC10, 64 * 1024).unwrap_err();
    assert!(e.contains("at most 65536 bytes"), "{e}");
    assert_eq!(r.engine.stats().retries, 0);

    let small = gzip_of_spaces(1000);
    let s = Server::start(move |_| Reply::ok(&small).header("Content-Encoding", "gzip"));
    r.dial.route("b.example", s.port);
    let a = r.engine.call(&get("http://b.example/x", SEC10, 1000)).unwrap();
    assert_eq!(a.body, vec![b' '; 1000]);
    assert_eq!(r.engine.stats().bytes, 1000, "bytes are counted after decoding");
}

#[test]
fn large_bodies_cross_the_pump_whole() {
    let r = rig(Isolation::PerServer);
    let big: Vec<u8> = (0..3_000_000u32).map(|i| (i % 251) as u8).collect();
    let b2 = big.clone();
    let s = Server::start(move |_| Reply::ok(&b2));
    r.dial.route("a.example", s.port);
    let a = r.engine.call(&get("http://a.example/x", SEC10, 1 << 30)).unwrap();
    assert!(a.body == big);
}

#[test]
fn throttled_and_refused_replies_return_and_move_the_server_to_a_new_circuit() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|_| Reply::status(429).header("Retry-After", "7"));
    r.dial.route("a.example", s.port);
    let a = r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    assert_eq!((a.status, a.retry_after), (429, Some(Duration::from_secs(7))));
    let first = r.dial.dials()[0].1;
    assert_ne!(r.engine.token_of("http://a.example:80"), Some(first), "the caller's retry gets a new exit");
    assert_eq!(r.engine.stats().rotations, 1);
}

#[test]
fn provider_wait_keeps_duplicate_missing_and_invalid_delays_on_the_tor_path() {
    for (headers, expected) in [
        (vec!["8", "121", "5"], Some(Duration::from_secs(121))),
        (vec!["8", "not a delay"], Some(Duration::MAX)),
        (vec![], None),
    ] {
        let r = rig(Isolation::PerServer);
        let s = Server::start(move |_| {
            headers.iter().fold(Reply::status(503), |reply, val| reply.header("Retry-After", val))
        });
        r.dial.route("a.example", s.port);
        let answer = r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
        assert_eq!((answer.status, answer.retry_after), (503, expected));
        assert_eq!(s.seen.lock().unwrap().len(), 1);
    }
}

#[test]
fn provider_wait_keeps_a_refusal_when_its_error_page_breaks_off() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|_| Reply {
        status: 429,
        cut: Some((1, Duration::ZERO)),
        ..Reply::ok(b"busy").header("Retry-After", "127")
    });
    r.dial.route("a.example", s.port);
    let answer = r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    assert_eq!((answer.status, answer.retry_after), (429, Some(Duration::from_secs(127))));
    assert!(answer.body.is_empty());
    assert_eq!(s.seen.lock().unwrap().len(), 1);
}

#[test]
fn a_stream_the_server_closed_is_not_reused() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|_| Reply { close: true, ..Reply::ok(b"{}") });
    r.dial.route("a.example", s.port);
    r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    r.engine.call(&get("http://a.example/x", SEC10, 100)).unwrap();
    assert_eq!(s.connections.load(Ordering::SeqCst), 2);
    assert_eq!(r.engine.stats().retries, 0, "the closed stream was seen before it was used");
}

#[test]
fn provider_wait_stops_tor_redirects_before_the_next_hop() {
    for (field, expected) in [("10801", Duration::from_secs(10801)), ("unknown", Duration::MAX)] {
        let r = rig(Isolation::PerServer);
        let s = Server::start(move |_| Reply::status(307).header("Location", "/other").header("Retry-After", field));
        r.dial.route("a.example", s.port);
        let a = r.engine.call(&post("http://a.example/start", b"{}")).unwrap();
        assert_eq!((a.status, a.retry_after), (307, Some(expected)));
        assert_eq!(s.seen().len(), 1);
        assert_eq!(r.engine.stats().redirects, 0);
    }
}

#[test]
fn redirects_are_followed_hop_by_hop_each_on_its_servers_circuit() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|req| match req.path.as_str() {
        "/start" => Reply::status(302).header("Location", "http://b.example/next?k=1"),
        "/next?k=1" => Reply::status(308).header("Location", "/end"),
        "/end" => Reply::ok(b"done"),
        _ => Reply::status(404),
    });
    r.dial.route("a.example", s.port);
    r.dial.route("b.example", s.port);
    let a = r.engine.call(&get("http://a.example/start", SEC10, 100)).unwrap();
    assert_eq!((a.status, a.body.as_slice()), (200, b"done".as_slice()));
    let dials = r.dial.dials();
    let hosts: Vec<_> = dials.iter().map(|d| d.0.host.as_str()).collect();
    assert_eq!(hosts, ["a.example", "b.example"], "b's two hops share b's stream");
    assert_ne!(dials[0].1, dials[1].1);
    let seen = s.seen();
    assert_eq!(seen[2].header("host"), Some("b.example"));
    assert_eq!(r.engine.stats().redirects, 2);
}

#[test]
fn a_post_follows_only_307_and_308_with_its_body() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|req| match req.path.as_str() {
        "/moved" => Reply::status(302).header("Location", "/elsewhere"),
        "/temp" => Reply::status(307).header("Location", "/rpc"),
        "/rpc" => Reply::ok(format!("{}:{}", req.method, String::from_utf8_lossy(&req.body)).as_bytes()),
        _ => Reply::status(404),
    });
    r.dial.route("a.example", s.port);
    let a = r.engine.call(&post("http://a.example/moved", b"{\"id\":2}")).unwrap();
    assert_eq!(a.status, 302, "never turned into a GET");
    let a = r.engine.call(&post("http://a.example/temp", b"{\"id\":2}")).unwrap();
    assert_eq!((a.status, a.body.as_slice()), (200, b"POST:{\"id\":2}".as_slice()));
}

#[test]
fn redirect_chains_stop_at_the_limit() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|req| {
        let n: u32 = req.path.trim_start_matches('/').parse().unwrap_or(0);
        Reply::status(302).header("Location", &format!("/{}", n + 1))
    });
    r.dial.route("a.example", s.port);
    let a = r.engine.call(&get("http://a.example/0", SEC10, 100)).unwrap();
    assert_eq!(a.status, 302, "the eth crate gets the last redirect as the reply");
    assert_eq!(s.seen().len() as u32, MAX_REDIRECTS + 1);
    let strict = Ask {
        redirects: Redirects { max: 2, https_only: false, error_past_max: true },
        ..get("http://a.example/0", SEC10, 100)
    };
    assert_eq!(r.engine.call(&strict).unwrap_err(), CallError::TooManyRedirects(2));
}

#[test]
fn https_only_calls_refuse_plain_http_before_dialing() {
    let r = rig(Isolation::PerServer);
    let ask = Ask {
        redirects: Redirects { max: 3, https_only: true, error_past_max: true },
        ..get("http://a.example/x", SEC10, 100)
    };
    assert_eq!(r.engine.call(&ask).unwrap_err(), CallError::NotHttps("http://a.example:80".into()));
    assert!(r.dial.dials().is_empty());
}

#[test]
fn bad_urls_fail_without_dialing() {
    let r = rig(Isolation::PerServer);
    for url in ["not a url", "ftp://a.example/", "http:///x"] {
        assert!(matches!(r.engine.call(&get(url, SEC10, 100)), Err(CallError::BadUrl(_))), "{url}");
    }
    assert!(r.dial.dials().is_empty());
}

#[test]
fn concurrent_calls_share_a_servers_circuit_and_all_finish() {
    let r = rig(Isolation::PerServer);
    let s = Server::start(|req| Reply { delay: Duration::from_millis(50), ..Reply::ok(&req.body) });
    r.dial.route("a.example", s.port);
    let engine = &r.engine;
    std::thread::scope(|scope| {
        for i in 0..8 {
            scope.spawn(move || {
                let body = format!("{{\"id\":{i}}}");
                let a = engine.call(&post("http://a.example/rpc", body.as_bytes())).unwrap();
                assert_eq!(a.body, body.as_bytes());
            });
        }
    });
    let tokens: std::collections::BTreeSet<_> = r.dial.dials().iter().map(|d| format!("{:?}", d.1)).collect();
    assert_eq!(tokens.len(), 1, "one server, one circuit family");
}

#[test]
fn locations_resolve_against_the_request() {
    let base = "https://a.example:8443/dir/page?q=1";
    assert_eq!(resolve_location(base, "https://b.example/x").unwrap(), "https://b.example/x");
    assert_eq!(resolve_location(base, "//c.example/y").unwrap(), "https://c.example/y");
    assert_eq!(resolve_location(base, "/root").unwrap(), "https://a.example:8443/root");
    assert_eq!(resolve_location(base, "sib").unwrap(), "https://a.example:8443/dir/sib");
    assert_eq!(resolve_location("http://a.example", "x").unwrap(), "http://a.example/x");
    assert!(resolve_location(base, "  ").is_err());
}

#[test]
fn settings_come_from_the_tor_section() {
    let mut t = TorSection::default();
    assert_eq!(
        TorHttpSettings::from_config(&t),
        TorHttpSettings {
            isolation: Isolation::PerServer,
            connect_timeout: Duration::from_secs(60),
            request_timeout: Duration::from_secs(180),
            first_byte: crate::tor_http::FIRST_BYTE,
        }
    );
    t.isolation = Isolation::PerRequest;
    t.connect_timeout_secs = 5;
    t.request_timeout_secs = 9;
    let s = TorHttpSettings::from_config(&t);
    assert_eq!((s.isolation, s.connect_timeout.as_secs(), s.request_timeout.as_secs()), (Isolation::PerRequest, 5, 9));
}

// ---------------------------------------------------------- streamed --

/// What a streamed call poured: where each body began, and the bytes.
#[derive(Default)]
struct Poured {
    begins: Vec<u64>,
    bytes: Vec<u8>,
}

impl compare::fetch::Sink for Poured {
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

/// A file of `n` bytes.
fn file(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// A server of `file` that honors `Range: bytes=N-` with a 206.
fn ranged(file: &[u8], req: &Seen) -> Reply {
    let from = req.header("range").and_then(|r| r.strip_prefix("bytes=")?.strip_suffix('-')?.parse::<usize>().ok());
    match from {
        Some(n) if n < file.len() => Reply { status: 206, ..Reply::ok(&file[n..]) }
            .header("Content-Range", &format!("bytes {n}-{}/{}", file.len() - 1, file.len())),
        Some(_) => Reply::status(416),
        None => Reply::ok(file),
    }
}

fn stream(url: &str, max_body: u64) -> Ask<'_> {
    Ask {
        method: Method::Get,
        url,
        accept_json: false,
        user_agent: Some("t"),
        timeout: SEC10,
        max_body,
        redirects: Redirects { max: MAX_REDIRECTS, https_only: false, error_past_max: true },
    }
}

/// A body that breaks off keeps what came; the next call asks for the
/// rest (through the redirect too), on a new circuit, and gets it as a 206.
#[test]
fn a_streamed_body_resumes_after_a_dropped_connection() {
    use compare::fetch::FetchError;
    let r = rig(Isolation::PerServer);
    let f = file(200_000);
    let (f2, calls) = (f.clone(), Arc::new(AtomicUsize::new(0)));
    let c2 = calls.clone();
    let s = Server::start(move |req| match req.path.as_str() {
        "/release" => Reply::status(302).header("Location", "/store/file"),
        _ if c2.fetch_add(1, Ordering::SeqCst) == 0 => {
            Reply { cut: Some((70_000, Duration::ZERO)), ..ranged(&f2, req) }
        }
        _ => ranged(&f2, req),
    });
    r.dial.route("a.example", s.port);
    let max = f.len() as u64;
    let mut sink = Poured::default();
    match r.engine.pour_into(&stream("http://a.example/release", max), 0, SEC10, &mut sink) {
        Err(FetchError::Transport(e)) => assert!(e.starts_with("reading the body"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert_eq!((sink.begins.as_slice(), sink.bytes.len()), ([0].as_slice(), 70_000));
    assert_eq!(r.engine.stats().rotations, 1, "the resume goes on a new circuit");
    let from = sink.bytes.len() as u64;
    r.engine.pour_into(&stream("http://a.example/release", max), from, SEC10, &mut sink).unwrap();
    assert_eq!(sink.begins, [0, 70_000]);
    assert!(sink.bytes == f, "the file, whole");
    let seen = s.seen();
    let files: Vec<&Seen> = seen.iter().filter(|q| q.path == "/store/file").collect();
    assert_eq!(files[0].header("range"), None, "the first call asks for the whole file");
    assert_eq!(files[1].header("range"), Some("bytes=70000-"));
    assert!(seen.iter().all(|q| q.header("accept-encoding") == Some("identity")), "the bytes as stored");
    assert_eq!(r.engine.stats().bytes, 200_000 - 70_000);
}

/// A server that ignores the range sends the whole file: the sink begins
/// again at 0. A 206 that starts elsewhere than asked is refused before
/// the sink sees a byte.
#[test]
fn a_200_to_a_range_starts_again_and_a_wrong_206_is_refused() {
    use compare::fetch::FetchError;
    let r = rig(Isolation::PerServer);
    let f = file(5_000);
    let f2 = f.clone();
    let s = Server::start(move |req| match req.path.as_str() {
        "/whole" => Reply::ok(&f2),
        _ => Reply { status: 206, ..Reply::ok(&f2[..100]) }.header("Content-Range", "bytes 0-99/5000"),
    });
    r.dial.route("a.example", s.port);
    let mut sink = Poured { begins: vec![], bytes: f[..1_000].to_vec() };
    r.engine.pour_into(&stream("http://a.example/whole", 5_000), 1_000, SEC10, &mut sink).unwrap();
    assert_eq!(sink.begins, [0]);
    assert!(sink.bytes == f);
    let mut sink = Poured { begins: vec![], bytes: f[..1_000].to_vec() };
    match r.engine.pour_into(&stream("http://a.example/wrong", 5_000), 1_000, SEC10, &mut sink) {
        Err(FetchError::Range(e)) => assert!(e.contains("from byte 1000") && e.contains("at byte 0"), "{e}"),
        other => panic!("{other:?}"),
    }
    assert!(sink.begins.is_empty() && sink.bytes.len() == 1_000);
    // A status other than 2xx: its own error, nothing poured.
    let s404 = Server::start(|_| Reply::status(404));
    r.dial.route("b.example", s404.port);
    assert_eq!(
        r.engine.pour_into(&stream("http://b.example/x", 5_000), 0, SEC10, &mut Poured::default()),
        Err(FetchError::Status(404))
    );
}

/// `max_body` bounds the whole file: a 206 whose file is larger, or a
/// whole body over it, is refused.
#[test]
fn a_streamed_file_stops_at_the_limit() {
    use compare::fetch::FetchError;
    let r = rig(Isolation::PerServer);
    let f = file(10_000);
    let f2 = f.clone();
    let s = Server::start(move |req| ranged(&f2, req));
    r.dial.route("a.example", s.port);
    let too_large = Err(FetchError::TooLarge { limit: 9_999 });
    let mut sink = Poured { begins: vec![], bytes: f[..4_000].to_vec() };
    assert_eq!(r.engine.pour_into(&stream("http://a.example/f", 9_999), 4_000, SEC10, &mut sink), too_large);
    assert!(sink.begins.is_empty(), "refused on its Content-Range, before a byte");
    let mut sink = Poured::default();
    assert_eq!(r.engine.pour_into(&stream("http://a.example/f", 9_999), 0, SEC10, &mut sink), too_large);
    assert!(sink.bytes.len() <= 9_999);
}

/// A body that stops ends at the stall, however long the call's own time;
/// a slow one that keeps coming never does.
#[test]
fn a_stalled_body_ends_at_the_stall_and_a_slow_one_finishes() {
    use compare::fetch::FetchError;
    let r = rig(Isolation::PerServer);
    let f = file(4_000);
    let f2 = f.clone();
    let s = Server::start(move |req| match req.path.as_str() {
        "/stops" => Reply { cut: Some((1_000, Duration::from_secs(8))), ..Reply::ok(&f2) },
        _ => Reply { pace: Some((500, Duration::from_millis(400))), ..Reply::ok(&f2) },
    });
    r.dial.route("a.example", s.port);
    let stall = Duration::from_secs(1);
    let started = Instant::now();
    let mut sink = Poured::default();
    assert_eq!(
        r.engine.pour_into(&stream("http://a.example/stops", 4_000), 0, stall, &mut sink),
        Err(FetchError::Stalled { secs: 1 })
    );
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(sink.bytes.len(), 1_000);
    // About 2.8 s in all, 0.4 s between bytes.
    let mut sink = Poured::default();
    r.engine.pour_into(&stream("http://a.example/slow", 4_000), 0, stall, &mut sink).unwrap();
    assert!(sink.bytes == f);
}
