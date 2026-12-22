//! `eth::HttpTransport` against hostile loopback servers (security review
//! H1 and the direct-route redirects): the body limit counts decoded bytes,
//! and redirects never leave the call's host. Loopback only.

#![cfg(feature = "http")]

use eth::{HttpTransport, Transport};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::Duration;

const T: Duration = Duration::from_secs(10);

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

/// One request's head and body, as the server saw them.
fn read_request(s: &mut TcpStream) -> String {
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match s.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        data.extend_from_slice(&buf[..n]);
        let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
        let head = String::from_utf8_lossy(&data[..end]).to_ascii_lowercase();
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        if data.len() >= end + 4 + len {
            break;
        }
    }
    String::from_utf8_lossy(&data).into_owned()
}

/// A loopback server: each request goes to `answer`, which returns the
/// status line's code, extra headers and the body; every request is also
/// sent on the returned channel. Returns the port.
fn server(
    answer: impl Fn(&str) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + 'static,
) -> (u16, mpsc::Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let req = read_request(&mut s);
            let (status, headers, body) = answer(&req);
            let _ = tx.send(req);
            let mut head = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
            for (n, v) in headers {
                head.push_str(&format!("{n}: {v}\r\n"));
            }
            head.push_str("\r\n");
            let _ = s.write_all(head.as_bytes()).and_then(|_| s.write_all(&body));
        }
    });
    (port, rx)
}

fn gzip_server(body: Vec<u8>) -> u16 {
    server(move |_| (200, vec![("Content-Encoding".into(), "gzip".into())], body.clone())).0
}

/// Security review H1 (PoC `eth_transport_limit_is_on_compressed_bytes`):
/// 8 MiB of JSON whitespace gzipped to a few kilobytes passed a 64 KiB
/// limit and was buffered whole. Now the read stops one byte past the
/// limit, for GET and POST alike.
#[test]
fn a_gzip_bomb_stops_at_the_limit_after_decoding() {
    let gz = gzip_of_spaces(8 << 20);
    let limit: u64 = 64 * 1024;
    assert!((gz.len() as u64) < limit / 4, "{} bytes compressed", gz.len());
    let port = gzip_server(gz);
    let url = format!("http://127.0.0.1:{port}/eth/v1/beacon/light_client/finality_update");
    let t = HttpTransport::new();
    let e = t.get_json(&url, T, limit).unwrap_err();
    assert!(e.contains("over the limit") && e.contains("65536"), "{e}");
    let e = t.post_json(&format!("http://127.0.0.1:{port}/"), b"{}", T, limit).unwrap_err();
    assert!(e.contains("over the limit"), "{e}");
}

/// A gzip body up to the limit decodes whole; one byte more is refused.
#[test]
fn gzip_bodies_within_the_limit_read_whole() {
    let port = gzip_server(gzip_of_spaces(10_000));
    let t = HttpTransport::new();
    let r = t.get_json(&format!("http://127.0.0.1:{port}/"), T, 10_000).unwrap();
    assert_eq!((r.status, r.body.len()), (200, 10_000));
    assert!(r.body.iter().all(|&b| b == b' '));
    assert!(t.get_json(&format!("http://127.0.0.1:{port}/"), T, 9_999).is_err());
}

/// Plain bodies: the limit as before.
#[test]
fn plain_bodies_stop_at_the_limit() {
    let (port, _) = server(|_| (200, vec![], vec![b'x'; 5000]));
    let t = HttpTransport::new();
    assert_eq!(t.get_json(&format!("http://127.0.0.1:{port}/"), T, 5000).unwrap().body.len(), 5000);
    let e = t.get_json(&format!("http://127.0.0.1:{port}/"), T, 4999).unwrap_err();
    assert!(e.contains("at most 4999 bytes"), "{e}");
}

/// A redirect's target: a host name the system resolver answers
/// (`localhost`), on its own port. Every request it gets is reported.
fn target() -> (String, mpsc::Receiver<String>) {
    let (port, rx) = server(|_| (200, vec![], b"{}".to_vec()));
    (format!("http://localhost:{port}/elsewhere"), rx)
}

fn redirector(code: u16, to: String) -> u16 {
    server(move |_| (code, vec![("Location".into(), to.clone())], vec![])).0
}

/// Security review, Low "direct routes" (PoC
/// `beacon_get_is_redirected_to_another_host`): a server reached directly
/// sent a beacon GET to another host, which the node then reached from its
/// own address through the system resolver. Now that is an error, and the
/// other host sees nothing.
#[test]
fn a_redirect_to_another_host_is_refused() {
    let (to, seen) = target();
    let from = redirector(307, to);
    let e = HttpTransport::new()
        .get_json(&format!("http://127.0.0.1:{from}/eth/v1/beacon/light_client/finality_update"), T, 1024)
        .unwrap_err();
    assert!(e.contains("another host (localhost)") && e.contains("127.0.0.1"), "{e}");
    assert!(seen.recv_timeout(Duration::from_millis(500)).is_err(), "the other host was contacted");
}

/// The PoC `rpc_post_is_turned_into_a_get_to_another_host`: a 302 turned
/// the JSON-RPC POST into a GET to another host. A POST follows only 307
/// and 308, so the 302 is the reply, and nothing else is contacted.
#[test]
fn a_post_is_never_turned_into_a_get() {
    let (to, seen) = target();
    let from = redirector(302, to);
    let r = HttpTransport::new()
        .post_json(
            &format!("http://127.0.0.1:{from}/"),
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}"#,
            T,
            1024,
        )
        .unwrap();
    assert_eq!(r.status, 302);
    assert!(seen.recv_timeout(Duration::from_millis(500)).is_err());
}

/// Redirects on the call's own host are followed: a GET's path moves, a
/// POST keeps its method and body through a 307.
#[test]
fn redirects_on_the_same_host_are_followed() {
    let (port, seen) = server(|req| {
        let line = req.lines().next().unwrap_or("").to_string();
        if line.starts_with("GET /old ") {
            (301, vec![("Location".into(), "/new".into())], vec![])
        } else if line.starts_with("POST /rpc ") {
            (307, vec![("Location".into(), "/rpc2".into())], vec![])
        } else if line.starts_with("POST /rpc2 ") {
            let body = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
            (200, vec![], format!("posted {body}").into_bytes())
        } else {
            (200, vec![], line.into_bytes())
        }
    });
    let t = HttpTransport::new();
    let r = t.get_json(&format!("http://127.0.0.1:{port}/old"), T, 1024).unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, b"GET /new HTTP/1.1".as_slice()));
    let r = t.post_json(&format!("http://127.0.0.1:{port}/rpc"), b"{\"id\":7}", T, 1024).unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, b"posted {\"id\":7}".as_slice()));
    assert_eq!(seen.try_iter().count(), 4);
}

/// A chain of redirects stops after `MAX_REDIRECTS`: the last redirect is
/// the reply, as from a server that answers 3xx.
#[test]
fn redirect_chains_stop_at_the_limit() {
    let (port, seen) = server(|req| {
        let n: u32 = req.split_whitespace().nth(1).and_then(|p| p.trim_start_matches('/').parse().ok()).unwrap_or(0);
        (302, vec![("Location".into(), format!("/{}", n + 1))], vec![])
    });
    let r = HttpTransport::new().get_json(&format!("http://127.0.0.1:{port}/0"), T, 1024).unwrap();
    assert_eq!(r.status, 302);
    assert_eq!(seen.try_iter().count() as u32, eth::transport::MAX_REDIRECTS + 1);
}
