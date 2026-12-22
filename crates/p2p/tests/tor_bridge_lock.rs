//! Bridges in an Arti client without the state lock (the patch to
//! tor-guardmgr in vendor/, see the workspace Cargo.toml), offline.
//!
//! A client made while another client of the process holds Arti's state
//! lock has none until it takes it over. Upstream Arti refused bridges to
//! such a client ("another instance of Arti has the lock: bridges
//! configured"), at setup and on a reconfigure, so for a holder who reaches
//! Tor only through bridges a Tor restart, a proxy change that keeps the
//! bridges, the speed test's second client and the bridge ladder's bridges
//! after a proxy change each failed at once. With the patch each gets as far
//! as connecting, and only ever to its bridge.
//!
//! Nothing leaves this machine: a bridge on a closed loopback port, or a
//! bridge in a documentation range reached through a SOCKS proxy in this
//! test that writes down where each connection was to go and refuses it.

#![cfg(feature = "tor")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arti_client::HasKind;
use p2p::tor::{Tor, TorSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Long enough that a refusal (at once) and a wait for the network (all of
/// it) are told apart.
const WAIT: Duration = Duration::from_secs(3);

/// A bridge no one runs, in a documentation range: only the recording
/// proxy is ever asked for it.
const BRIDGE: &str = "192.0.2.10:443";
const FINGERPRINT: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

/// The test's folder, removed however the test ends.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn offline(name: &str) -> (TorSettings, Folder) {
    let dir = std::env::temp_dir().join(format!("p2p-tor-bridge-lock-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = TorSettings::in_dir(dir.join("tor"));
    s.bridges = vec![format!("127.0.0.1:1 {FINGERPRINT}")];
    s.trust_all_file_permissions = true;
    (s, Folder(dir))
}

/// An error and its sources, as one line.
fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(": ");
        out.push_str(&s.to_string());
        src = s.source();
    }
    out
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
}

/// `bootstrap` either still waits for the network after [`WAIT`] or fails
/// on it; refused bridges fail at once with NotImplemented.
async fn gets_as_far_as_connecting(
    what: &str,
    bootstrap: impl std::future::Future<Output = Result<(), arti_client::Error>>,
) {
    let start = Instant::now();
    match tokio::time::timeout(WAIT, bootstrap).await {
        Err(_) => {}
        Ok(Ok(())) => panic!("{what}: connected offline"),
        Ok(Err(e)) => {
            let line = chain(&e);
            assert_ne!(e.kind(), arti_client::ErrorKind::NotImplemented, "{what}: refused its bridges: {line}");
            assert!(!line.contains("bridges configured"), "{what}: refused its bridges: {line}");
            assert!(start.elapsed() >= WAIT / 2, "{what}: failed at once: {line}");
        }
    }
}

/// A SOCKS5 proxy on loopback that writes down where each connection was
/// to go (`host:port`) and refuses it. Its address, and what it was asked.
async fn recording_proxy() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                if let Ok(target) = socks5_target(&mut c).await {
                    log.lock().unwrap().push(target);
                }
                // Connection refused.
                let _ = c.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            });
        }
    });
    (format!("socks5://{addr}"), asked)
}

/// Reads a SOCKS5 greeting (no authentication, or a user name and password,
/// which Arti may send to keep streams apart) and a CONNECT request.
async fn socks5_target(c: &mut tokio::net::TcpStream) -> std::io::Result<String> {
    let mut head = [0u8; 2];
    c.read_exact(&mut head).await?;
    let mut methods = vec![0u8; usize::from(head[1])];
    c.read_exact(&mut methods).await?;
    if methods.contains(&0) {
        c.write_all(&[5, 0]).await?;
    } else {
        c.write_all(&[5, 2]).await?;
        let mut ver_len = [0u8; 2];
        c.read_exact(&mut ver_len).await?;
        let mut user = vec![0u8; usize::from(ver_len[1])];
        c.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        c.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; usize::from(plen[0])];
        c.read_exact(&mut pass).await?;
        c.write_all(&[1, 0]).await?;
    }
    let mut req = [0u8; 4];
    c.read_exact(&mut req).await?;
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            c.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            c.read_exact(&mut a).await?;
            format!("[{}]", std::net::Ipv6Addr::from(a))
        }
        _ => {
            let mut len = [0u8; 1];
            c.read_exact(&mut len).await?;
            let mut name = vec![0u8; usize::from(len[0])];
            c.read_exact(&mut name).await?;
            String::from_utf8_lossy(&name).into_owned()
        }
    };
    let mut port = [0u8; 2];
    c.read_exact(&mut port).await?;
    Ok(format!("{host}:{}", u16::from_be_bytes(port)))
}

/// `s` with the bridge in a documentation range, reached only through a
/// recording proxy, and what the proxy was asked.
async fn behind_the_proxy(s: TorSettings) -> (TorSettings, Arc<Mutex<Vec<String>>>) {
    let (proxy, asked) = recording_proxy().await;
    let s = TorSettings { bridges: vec![format!("{BRIDGE} {FINGERPRINT}")], outbound_proxy: Some(proxy), ..s };
    (s, asked)
}

/// Every connection the proxy was asked for went to the bridge, and there
/// was at least one: the client tried its bridge and nothing else (no
/// fallback directory, no relay of the network's).
fn only_the_bridge(what: &str, asked: &Mutex<Vec<String>>) {
    let asked = asked.lock().unwrap().clone();
    assert!(!asked.is_empty(), "{what}: never tried its bridge");
    assert!(asked.iter().all(|a| a == BRIDGE), "{what}: tried {asked:?}");
}

/// The speed test's client beside the running one (`Tor::sibling`).
#[test]
fn a_second_client_uses_its_bridges_while_the_first_holds_the_state() {
    let (s, _folder) = offline("sibling");
    let rt = runtime();
    rt.block_on(async {
        let (s, asked) = behind_the_proxy(s).await;
        let tor = Tor::new(&s).unwrap();
        let sibling = tor.sibling(false).unwrap();
        gets_as_far_as_connecting("the sibling", sibling.client().bootstrap()).await;
        only_the_bridge("the sibling", &asked);
    });
}

/// A Tor restart: the new client connects while the old one runs on.
#[test]
fn a_restart_with_bridges_waits_for_the_network() {
    let (s, _folder) = offline("restart");
    let rt = runtime();
    rt.block_on(async {
        let (s, asked) = behind_the_proxy(s).await;
        let tor = Tor::new(&s).unwrap();
        let start = Instant::now();
        let e = tor.restart(WAIT).await.expect_err("offline: no connection");
        let line = chain(&e);
        assert!(!line.contains("bridges configured"), "refused its bridges: {line}");
        assert!(start.elapsed() >= WAIT / 2, "failed at once: {line}");
        assert_eq!(tor.restarts(), 0, "a restart that didn't connect changes nothing");
        only_the_bridge("the restart's client", &asked);
    });
}

/// A proxy change that keeps the holder's own bridges (`Tor::replace`):
/// the new client is made while the old one still holds the state, and it
/// goes only to its bridge, through the new proxy.
#[test]
fn a_proxy_change_that_keeps_the_bridges_goes_only_to_the_bridge() {
    let (s, _folder) = offline("proxy");
    let rt = runtime();
    rt.block_on(async {
        let (proxy, asked) = recording_proxy().await;
        let s = TorSettings { bridges: vec![format!("{BRIDGE} {FINGERPRINT}")], ..s };
        let tor = Tor::new(&s).unwrap();
        let old = tor.client();
        tor.replace(&TorSettings { outbound_proxy: Some(proxy), ..tor.settings() }).unwrap();
        assert_eq!(tor.settings().bridges, s.bridges, "the bridges stay");
        gets_as_far_as_connecting("the new client", tor.client().bootstrap()).await;
        only_the_bridge("the new client", &asked);
        drop(old);
    });
}

/// The bridge ladder after a proxy change: the new client starts without
/// bridges and is given some while the old one still holds the state
/// (`Tor::reconfigure`, which upstream refused too). It goes only to its
/// bridge.
#[test]
fn bridges_given_to_a_client_without_the_state_lock_are_its_only_way() {
    let (s, _folder) = offline("reconfigure");
    let rt = runtime();
    rt.block_on(async {
        let (proxy, asked) = recording_proxy().await;
        let none = TorSettings { bridges: Vec::new(), outbound_proxy: Some(proxy), ..s };
        let tor = Tor::new(&none).unwrap();
        let old = tor.client();
        tor.replace(&none).unwrap();
        // Its first use sets it up without bridges (and without the state
        // lock): it goes for the network's fallback directories, which the
        // proxy refuses.
        let _ = tokio::time::timeout(Duration::from_secs(1), tor.client().bootstrap()).await;
        let bridged = none.with_bridges(vec![format!("{BRIDGE} {FINGERPRINT}")], Vec::new());
        tor.reconfigure(&bridged).unwrap_or_else(|e| panic!("refused its bridges: {}", chain(&e)));
        tokio::time::sleep(Duration::from_millis(500)).await;
        asked.lock().unwrap().clear();
        // The bootstrap under way goes on, now through the bridge (a second
        // bootstrap call only joins it).
        let start = Instant::now();
        while asked.lock().unwrap().is_empty() && start.elapsed() < Duration::from_secs(20) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        tokio::time::sleep(WAIT).await;
        only_the_bridge("the new client", &asked);
        drop(old);
    });
}
