//! A handler that takes longer than reading and writing may: its answer
//! still goes out. The devnet's grant submission (S10 H3) ran past the
//! server's one 20-second budget for a whole connection under load, so the
//! grant was kept and published while the client read zero bytes.
//!
//! The first test runs the limits the server ships with; the others shorten
//! them ([`Limits`]) to reach the 504, the 500 and an answer the client
//! never reads in a second or two.

use node_ui::http::{serve_connection, serve_connection_with, Limits, Request, Response};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Mutex, Once};
use std::time::{Duration, Instant};

/// The warnings every test's server wrote, for [`logged`].
static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Capture;

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap_or_else(|p| p.into_inner()).extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The lines logged about `path` (each test uses a path of its own: the
/// tests share the process, so the subscriber is global).
fn logged(path: &str) -> String {
    let all = LOG.lock().unwrap_or_else(|p| p.into_inner()).clone();
    String::from_utf8_lossy(&all).lines().filter(|l| l.contains(path)).collect::<Vec<_>>().join("\n")
}

fn capture_logs() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let sub = tracing_subscriber::fmt().with_writer(|| Capture).finish();
        tracing::subscriber::set_global_default(sub).expect("one subscriber for the tests");
    });
}

/// Serves one connection on a fresh loopback port within `limits`.
fn one_connection(
    limits: Option<Limits>,
    handle: impl FnOnce(&Request) -> Response + Send + 'static,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    capture_logs();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let t = std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        socket2::SockRef::from(&s).set_send_buffer_size(SMALL_BUFFER).unwrap();
        match limits {
            Some(limits) => serve_connection_with(s, limits, handle),
            None => serve_connection(s, handle),
        }
    });
    (addr, t)
}

/// The socket buffers of the server's side and the client's, so a 4 MiB
/// answer the client doesn't read fills them: the system's own grow to
/// several MiB, and an answer large enough for them took seconds to build
/// and copy on a loaded machine.
const SMALL_BUFFER: usize = 64 * 1024;

/// A client connected to `addr` with a small receive buffer.
fn client(addr: SocketAddr) -> TcpStream {
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).unwrap();
    s.set_recv_buffer_size(SMALL_BUFFER).unwrap();
    s.connect(&addr.into()).unwrap();
    s.into()
}

/// A control command to `path`, sent whole.
fn command_to(addr: SocketAddr, path: &str) -> TcpStream {
    let body = r#"{"command":"submit_grant","account":"0x1","auth_version":1,"signature":"0xsecret-signature"}"#;
    let mut c = client(addr);
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer secret-token\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    c.write_all(req.as_bytes()).unwrap();
    c
}

/// Sends a control command and reads until the server closes.
fn send_command(addr: SocketAddr, path: &str, wait: Duration) -> Vec<u8> {
    let mut c = command_to(addr, path);
    c.set_read_timeout(Some(wait)).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("the server closes the connection after its answer");
    out
}

/// The status and the body of a whole answer.
fn split(out: &[u8]) -> (u16, String) {
    let text = String::from_utf8_lossy(out);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or_else(|| panic!("no whole answer: {text:?}"));
    let status = head.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or_else(|| panic!("{head}"));
    (status, body.to_string())
}

const SHORT: Limits =
    Limits { read: Duration::from_secs(10), handler: Duration::from_secs(1), write: Duration::from_secs(10) };

/// The shipped limits: a handler of 21 seconds, past the old budget of 20
/// for the whole connection, gets its answer to the client.
#[test]
fn a_handler_of_21_seconds_still_answers() {
    assert_eq!(Limits::SHIPPED.handler, node_ui::http::HANDLER_LIMIT);
    assert!(Limits::SHIPPED.handler > Duration::from_secs(21));
    let (addr, server) = one_connection(None, |_| {
        std::thread::sleep(Duration::from_secs(21));
        Response::json(200, &serde_json::json!({ "reply": "grant", "grant_hash": "0xab" }))
    });
    let started = Instant::now();
    let out = send_command(addr, "/api/v1/control", Duration::from_secs(120));
    server.join().unwrap();
    assert!(!out.is_empty(), "zero bytes after {:?}: the answer was dropped", started.elapsed());
    let (status, body) = split(&out);
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v, serde_json::json!({ "reply": "grant", "grant_hash": "0xab" }));
}

/// Past the handler's limit the client reads a 504 in words at once, while
/// the handler goes on; its late answer is logged as dropped, with the
/// method, the path and the time, and never the query, a header or the
/// body.
#[test]
fn past_the_handler_limit_the_client_reads_504_in_words() {
    let (addr, server) = one_connection(Some(SHORT), |_| {
        std::thread::sleep(Duration::from_secs(3));
        Response::json(200, &serde_json::json!({ "reply": "ok" }))
    });
    let started = Instant::now();
    let out = send_command(addr, "/api/v1/control/t504?token=secret-query", Duration::from_secs(30));
    let answered = started.elapsed();
    let (status, body) = split(&out);
    assert_eq!(status, 504, "{body}");
    assert!(answered < Duration::from_millis(2500), "answered at the limit, not with the handler: {answered:?}");
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["error"],
        "The validator worked on this for 1 second without finishing, and it goes on by itself. It may have gone \
         through. Look again in a minute."
    );
    server.join().unwrap();
    assert!(started.elapsed() >= Duration::from_secs(3), "the connection's thread waits for the handler");
    let log = logged("/api/v1/control/t504");
    assert!(log.contains("WARN") && log.contains("POST /api/v1/control/t504: its handler has run for 1."), "{log}");
    assert!(log.contains("the answer 200 to POST /api/v1/control/t504 was dropped: its handler took "), "{log}");
    assert!(log.contains("past the limit of 1.0 s, and the client had been answered 504"), "{log}");
    for secret in ["secret-query", "secret-token", "secret-signature", "token="] {
        assert!(!log.contains(secret), "{secret} in the log: {log}");
    }
}

/// A page's path past the limit: the same words, as plain text.
#[test]
fn a_page_past_the_limit_reads_the_words_as_text() {
    let (addr, server) = one_connection(Some(SHORT), |_| {
        std::thread::sleep(Duration::from_millis(1500));
        Response::text(200, "late")
    });
    let mut c = TcpStream::connect(addr).unwrap();
    c.write_all(format!("GET /t504page HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    let (status, body) = split(&out);
    assert_eq!(status, 504);
    assert!(body.starts_with("The validator worked on this for 1 second without finishing"), "{body}");
    server.join().unwrap();
}

/// A handler that panics: the client reads a 500 in words, never zero
/// bytes, and the log says so.
#[test]
fn a_handler_that_panics_is_answered_500() {
    let (addr, server) = one_connection(Some(SHORT), |_| panic!("a handler's bug, on purpose"));
    let out = send_command(addr, "/api/v1/control/t500", Duration::from_secs(30));
    let (status, body) = split(&out);
    assert_eq!(status, 500);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["error"], "The validator failed while answering this. Its log has the details.");
    server.join().unwrap();
    assert!(logged("/api/v1/control/t500").contains("POST /api/v1/control/t500: its handler failed after "));
}

/// An answer far larger than the two ends' buffers hold ([`SMALL_BUFFER`]),
/// made before the server starts, so the handler returns it at once. Built
/// in the handler, 48 MiB took 1.5 to 11 seconds on a loaded machine: past
/// a 1-second handler limit (a 504 instead), and inside the times measured.
fn big_answer() -> Response {
    Response::text(200, &"x".repeat(4 << 20))
}

/// How long the server thread took to end after `from`; a failure past
/// `limit`, when the write never ends.
fn ended(server: std::thread::JoinHandle<()>, from: Instant, limit: Duration) -> Duration {
    while !server.is_finished() {
        assert!(from.elapsed() < limit, "the write still runs after {:?}: no deadline ended it", from.elapsed());
        std::thread::sleep(Duration::from_millis(10));
    }
    let took = from.elapsed();
    server.join().unwrap();
    took
}

/// A client that never reads the answer: the write ends at its deadline,
/// 3 seconds, and the log says the answer was not written.
#[test]
fn an_answer_the_client_never_reads_is_logged() {
    let limits =
        Limits { read: Duration::from_secs(10), handler: Duration::from_secs(30), write: Duration::from_secs(3) };
    let answer = big_answer();
    let (addr, server) = one_connection(Some(limits), move |_| answer);
    let c = command_to(addr, "/api/v1/control/tunread");
    let took = ended(server, Instant::now(), Duration::from_secs(20));
    drop(c);
    // A margin of 1.5 seconds for a loaded machine; a deadline twice as
    // long would end at 6.
    assert!(
        took >= Duration::from_millis(2500) && took < Duration::from_millis(4500),
        "ended after {took:?}, not at 3 s"
    );
    let log = logged("/api/v1/control/tunread");
    assert!(log.contains("the answer 200 to POST /api/v1/control/tunread was not written: "), "{log}");
    assert!(log.contains("; its handler took ") && log.ends_with(" s"), "{log}");
}

/// A client slow at both ends holds its connection no longer than when one
/// budget covered the connection: the request's read and the answer's
/// write share `limits.write`, and only the handler's time is left out.
/// Measured from the request's last byte: 2.5 seconds of reading leave 1.5
/// of the 4 to write, where a budget of its own would give 4.
#[test]
fn the_read_and_the_write_share_one_budget() {
    let limits =
        Limits { read: Duration::from_secs(6), handler: Duration::from_secs(30), write: Duration::from_secs(4) };
    let answer = big_answer();
    let (addr, server) = one_connection(Some(limits), move |_| answer);
    let mut c = client(addr);
    // The request in two parts, 2.5 seconds apart; the answer never read.
    c.write_all(b"GET /tshared HTTP/1.1\r\n").unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    c.write_all(format!("Host: {addr}\r\n\r\n").as_bytes()).unwrap();
    let after = ended(server, Instant::now(), Duration::from_secs(20));
    drop(c);
    assert!(
        after >= Duration::from_millis(1000) && after < Duration::from_millis(2750),
        "the write ended {after:?} after the request: 1.5 s were left of the 4"
    );
    assert!(logged("/tshared").contains("the answer 200 to GET /tshared was not written: "));
}
