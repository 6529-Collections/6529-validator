//! The Tor transport over a real Arti client that cannot reach the Tor
//! network, offline: its only bridge is a closed loopback port, so every
//! attempt Arti makes fails on this machine and nothing leaves it (the
//! pattern of the p2p crate's tests/home.rs).
//!
//! What it shows: a call routed through Tor waits for Tor and then fails.
//! It never resolves a name here, never reaches a clearnet decoy standing
//! in for its target, and never falls back to a direct connection; the
//! operator's own node on loopback is still reached directly.

use eth::Transport;
use node_outbound::{OutboundFetcher, OutboundTransport, Route, RoutePolicy, TorHttp, TorHttpSettings};
use p2p::tor::{Tor, TorSettings};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A runtime and a Tor client whose only bridge is a closed loopback port.
fn offline_tor(name: &str) -> (tokio::runtime::Runtime, Tor, PathBuf) {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let dir = std::env::temp_dir().join(format!("node-outbound-offline-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut settings = TorSettings::in_dir(&dir);
    settings.trust_all_file_permissions = true;
    settings.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
    let tor = {
        let _guard = rt.enter();
        Tor::new(&settings).expect("tor client")
    };
    (rt, tor, dir)
}

fn settings(connect_secs: u64) -> TorHttpSettings {
    TorHttpSettings { connect_timeout: Duration::from_secs(connect_secs), ..TorHttpSettings::default() }
}

/// A loopback listener counting the connections it accepts.
fn decoy() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    std::thread::spawn(move || {
        for mut c in l.incoming().flatten() {
            h.fetch_add(1, Ordering::SeqCst);
            read_request(&mut c);
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        }
    });
    (port, hits)
}

/// Reads one request: the head, then `Content-Length` bytes.
fn read_request(c: &mut std::net::TcpStream) {
    let mut data = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = match c.read(&mut buf) {
            Ok(0) | Err(_) => return,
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
            return;
        }
    }
}

/// A failure that came from Tor, not from this machine's resolver or a
/// direct socket.
fn assert_tor_failure(e: &str) {
    let lower = e.to_ascii_lowercase();
    assert!(lower.contains("over tor"), "{e}");
    for local in ["dns", "lookup", "host not found", "no such host", "resolve"] {
        assert!(!lower.contains(local), "a local lookup? {e}");
    }
}

/// The Tor transport hands even a loopback address to Arti, which refuses
/// it: the decoy listening there is never reached.
#[test]
fn a_tor_call_never_reaches_a_local_decoy() {
    let (_rt, tor, dir) = offline_tor("decoy");
    let http = TorHttp::new(tor, settings(3));
    let (port, hits) = decoy();
    for url in
        [format!("http://127.0.0.1:{port}/"), format!("http://localhost:{port}/"), format!("http://[::1]:{port}/")]
    {
        let e = http.get_json(&url, Duration::from_secs(5), 1000).unwrap_err();
        assert_tor_failure(&e);
    }
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(hits.load(Ordering::SeqCst), 0, "a Tor call reached a local socket");
    let _ = std::fs::remove_dir_all(dir);
}

/// A name under `.invalid` cannot be resolved by any DNS server, so a local
/// lookup would fail at once with a lookup error. Through Tor the name goes
/// to Arti, which here cannot bootstrap: the call fails as a Tor failure,
/// after [`node_outbound::ATTEMPTS`] tries on new circuits, within the
/// connect timeouts.
#[test]
fn names_are_never_resolved_on_this_machine() {
    let (_rt, tor, dir) = offline_tor("names");
    let http = TorHttp::new(tor, settings(2));
    let t0 = Instant::now();
    let e = http.post_json("https://leak-canary.invalid/rpc", b"{}", Duration::from_secs(30), 1000).unwrap_err();
    let took = t0.elapsed();
    assert_tor_failure(&e);
    assert!(e.contains("leak-canary.invalid:443"), "{e}");
    assert!(took < Duration::from_secs(12), "{took:?}: at most three tries of 2 s");
    let st = http.stats();
    assert_eq!((st.calls, st.attempts, st.failures), (1, u64::from(node_outbound::ATTEMPTS), 1), "{st:?}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Home mode: remote servers through Tor (which cannot connect here, so
/// the call fails and nothing goes direct), the own node on loopback
/// directly.
#[test]
fn home_mode_routes_remote_through_tor_and_the_own_node_direct() {
    let (_rt, tor, dir) = offline_tor("home");
    let policy = RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] };
    let t = OutboundTransport::new(policy.clone(), Some(TorHttp::new(tor.clone(), settings(2))));
    let (port, hits) = decoy();

    let own = format!("http://127.0.0.1:{port}/");
    assert_eq!(t.route(&own), Route::Direct);
    let r = t.post_json(&own, b"{}", Duration::from_secs(5), 100).unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let remote = "https://ethereum-rpc.example/";
    assert_eq!(t.route(remote), Route::Tor);
    let e = t.post_json(remote, b"{}", Duration::from_secs(10), 100).unwrap_err();
    assert_tor_failure(&e);

    // The fetcher: the same rule for Arweave.
    let f = OutboundFetcher::new(policy).with_tor(TorHttp::new(tor, settings(2))).with_timeout(Duration::from_secs(10));
    let req = compare::fetch::Request {
        method: compare::fetch::Method::Get,
        url: "https://arweave.example/tx".into(),
        user_agent: compare::fetch::GENERIC_USER_AGENT.into(),
        max_bytes: 100,
    };
    match compare::Fetcher::fetch(&f, &req) {
        Err(compare::fetch::FetchError::Transport(e)) => assert_tor_failure(&e),
        other => panic!("{other:?}"),
    }
    let _ = std::fs::remove_dir_all(dir);
}
