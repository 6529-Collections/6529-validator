//! yamux's own round-trip pings, read off the wire (the vendored yamux,
//! root `Cargo.toml`'s `[patch]`): a connection pings once at its start and
//! then every `Config::set_ping_interval` from the pong before, or never
//! with `None`. A Tor connection's yamux (`p2p::transport::tor_yamux`)
//! pings every 10 minutes, so within the test only its first ping goes; a
//! clearnet one keeps yamux's 10 s. The transport gives each of its stacks
//! one or the other by what it rides (`p2p::transport::mux_for`).
//!
//! These tests are the pin on the vendored yamux: without the `[patch]`
//! they don't build (no `set_ping_interval`), and without the vendored
//! change to its pings they fail.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures::{AsyncRead, AsyncWrite};

/// One direction of an in-memory pipe, and the task waiting to read it.
#[derive(Default)]
struct Half {
    bytes: VecDeque<u8>,
    reader: Option<Waker>,
}

/// One end of an in-memory pipe. What it writes is read as yamux frames,
/// and its pings (ping frames with SYN; a pong has ACK) are counted.
struct End {
    read: Arc<Mutex<Half>>,
    write: Arc<Mutex<Half>>,
    written: Vec<u8>,
    pings: Arc<AtomicUsize>,
}

/// A pipe's two ends, and the count of the first one's pings.
fn pipe() -> (End, End, Arc<AtomicUsize>) {
    let (a, b) = (Arc::new(Mutex::new(Half::default())), Arc::new(Mutex::new(Half::default())));
    let pings = Arc::new(AtomicUsize::new(0));
    let first = End { read: a.clone(), write: b.clone(), written: Vec::new(), pings: pings.clone() };
    let second = End { read: b, write: a, written: Vec::new(), pings: Arc::new(AtomicUsize::new(0)) };
    (first, second, pings)
}

/// yamux's frame header: version, type, flags (2 bytes), stream (4) and
/// length (4). Only a data frame has a body, of the length's bytes.
const HEADER: usize = 12;
const TYPE_DATA: u8 = 0;
const TYPE_PING: u8 = 2;
const FLAG_SYN: u16 = 1;

impl End {
    /// Reads the frames `buf` completes and counts the pings among them.
    fn count(&mut self, buf: &[u8]) {
        self.written.extend_from_slice(buf);
        while self.written.len() >= HEADER {
            let w = &self.written;
            let kind = w[1];
            let flags = u16::from_be_bytes([w[2], w[3]]);
            let len = u32::from_be_bytes([w[8], w[9], w[10], w[11]]) as usize;
            let body = if kind == TYPE_DATA { len } else { 0 };
            if w.len() < HEADER + body {
                return;
            }
            if kind == TYPE_PING && flags & FLAG_SYN != 0 {
                self.pings.fetch_add(1, Ordering::Relaxed);
            }
            self.written.drain(..HEADER + body);
        }
    }
}

impl AsyncRead for End {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let mut h = self.read.lock().unwrap();
        if h.bytes.is_empty() {
            h.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(h.bytes.len());
        for (slot, byte) in buf.iter_mut().zip(h.bytes.drain(..n)) {
            *slot = byte;
        }
        Poll::Ready(Ok(n))
    }
}

impl AsyncWrite for End {
    fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.count(buf);
        let mut h = self.write.lock().unwrap();
        h.bytes.extend(buf.iter().copied());
        if let Some(w) = h.reader.take() {
            w.wake();
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Polls `conn` every 5 ms for `span`, as a busy connection is polled:
/// yamux sends a ping only when it is polled.
async fn drive(mut conn: yamux::Connection<End>, span: Duration) {
    let end = tokio::time::Instant::now() + span;
    while tokio::time::Instant::now() < end {
        let poll = futures::future::poll_fn(|cx| conn.poll_next_inbound(cx));
        let _ = tokio::time::timeout(Duration::from_millis(5), poll).await;
    }
}

/// The pings a client connection with `cfg` sends in `span`, its server
/// answering each.
async fn pings_in(cfg: yamux::Config, span: Duration) -> usize {
    let (client, server, pings) = pipe();
    let client = yamux::Connection::new(client, cfg, yamux::Mode::Client);
    let server = yamux::Connection::new(server, yamux::Config::default(), yamux::Mode::Server);
    let answering = tokio::spawn(drive(server, span + Duration::from_millis(500)));
    drive(client, span).await;
    answering.abort();
    pings.load(Ordering::Relaxed)
}

fn every(interval: Option<Duration>) -> yamux::Config {
    let mut c = yamux::Config::default();
    c.set_ping_interval(interval);
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_pings_at_its_start_then_as_its_interval_says() {
    let span = Duration::from_millis(1_500);
    // Every 100 ms from each pong: about 14 in 1.5 s.
    let fast = pings_in(every(Some(Duration::from_millis(100))), span).await;
    assert!((8..=16).contains(&fast), "{fast} pings at 100 ms in 1.5 s");
    // yamux's own 10 s, and a Tor connection's 10 minutes: the first only.
    assert_eq!(pings_in(yamux::Config::default(), span).await, 1, "yamux's default");
    assert_eq!(pings_in(every(Some(p2p::provisional::TOR_YAMUX_PING_INTERVAL)), span).await, 1, "a Tor connection's");
    // None: no ping at all, so no round trip, and every stream keeps 256 KiB.
    assert_eq!(pings_in(every(None), span).await, 0, "none");
}

/// The transports' settings: a Tor connection's yamux pings every 10
/// minutes (rc.27; until rc.26 yamux's fixed 10 s), a clearnet one's every
/// 10 s.
#[test]
fn tor_connections_ping_every_ten_minutes_and_clearnet_ones_every_ten_seconds() {
    assert_eq!(p2p::provisional::TOR_YAMUX_PING_INTERVAL, Duration::from_secs(600));
    assert_eq!(p2p::transport::clearnet_yamux().ping_interval(), Some(Duration::from_secs(10)));
    assert_eq!(p2p::transport::tor_yamux().ping_interval(), Some(p2p::provisional::TOR_YAMUX_PING_INTERVAL));
}

/// A Tor client that never reaches Tor: its one bridge is a closed loopback
/// port (as `home.rs`'s).
#[cfg(feature = "tor")]
fn offline_tor() -> (p2p::tor::Tor, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!("p2p-yamux-pings-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut settings = p2p::tor::TorSettings::in_dir(&dir);
    settings.trust_all_file_permissions = true;
    settings.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
    (p2p::tor::Tor::new(&settings).expect("tor client"), dir)
}

/// Each of a transport's stacks gets the yamux of what it rides
/// (`transport::mux_for`, where `build` takes them from): a home's
/// connections through Tor and those it relays over them, and a rack's
/// onion ones, Tor's; memory, clearnet, a rack's clearnet ones and a relay
/// fallback's, clearnet's. (The onion stack's is Tor's for every kind; only
/// a rack has one.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_stack_gets_the_yamux_of_what_it_rides() {
    use p2p::transport::{mux_for, TransportKind};
    let tor = Some(p2p::provisional::TOR_YAMUX_PING_INTERVAL);
    let clear = Some(Duration::from_secs(10));
    let of = |kind: &TransportKind| {
        let m = mux_for(kind);
        (m.own.ping_interval(), m.onion.ping_interval(), m.relayed.ping_interval())
    };
    assert_eq!(of(&TransportKind::Memory), (clear, tor, clear));
    assert_eq!(of(&TransportKind::Clearnet), (clear, tor, clear));
    assert_eq!(of(&TransportKind::RelayFallback { relays: Vec::new() }), (clear, tor, clear));
    #[cfg(feature = "tor")]
    {
        let (t, dir) = offline_tor();
        let home = p2p::HostConfig::home(t.clone());
        assert_eq!(of(&home.transport), (tor, tor, tor), "a home");
        let onion = p2p::tor::OnionListen::open("p2p-yamux-rack", 4002);
        let rack = p2p::HostConfig::rack(p2p::Keypair::generate_ed25519(), Vec::new()).with_onion(t, onion);
        assert_eq!(of(&rack.transport), (clear, tor, clear), "a rack");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
