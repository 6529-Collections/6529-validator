//! The accept loop: a thread that hands each connection to a thread of its
//! own, at most [`MAX_ACTIVE`] at once, until stopped. Off loopback
//! (Settings › Access), only a peer on a private or local network, or this
//! computer itself, is served ([`crate::lan`]); any other connection is
//! closed unanswered.

use crate::http::{serve_connection, Held, Response, Throttle};
use crate::routes::{handle, Ctx};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Connections served at once; more are answered 503.
pub const MAX_ACTIVE: usize = 64;
const POLL: Duration = Duration::from_millis(25);

/// An accepted connection's two ends: the peer's address, and this
/// computer's own end of it (`local_addr`).
type Ends = (SocketAddr, Option<SocketAddr>);

/// A running accept loop.
#[derive(Debug)]
pub struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

struct Active(Arc<AtomicUsize>);

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    /// Starts serving `listener` from `ctx`.
    ///
    /// # Errors
    ///
    /// The listener cannot be made non-blocking, or no thread can start.
    pub fn spawn(listener: TcpListener, ctx: Arc<Ctx>) -> io::Result<Server> {
        Server::spawn_seeing(listener, ctx, |ends| ends)
    }

    /// [`Server::spawn`], with each accepted connection's ends as `seen`
    /// gives them: the ends themselves, except in the tests, whose
    /// connections all come from loopback.
    fn spawn_seeing(listener: TcpListener, ctx: Arc<Ctx>, seen: fn(Ends) -> Ends) -> io::Result<Server> {
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let thread = std::thread::Builder::new()
            .name(format!("node-ui {}", ctx.bind))
            .spawn(move || accept_loop(&listener, &ctx, &stop2, seen))?;
        Ok(Server { stop, thread: Some(thread) })
    }

    /// Stops accepting and waits for the loop to end. Connections already
    /// being served finish on their own threads.
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The log line for connections answered 503 because [`MAX_ACTIVE`] were
/// served, from what `seen` lets be said ([`Throttle`]): the first at
/// once, then at most one a minute with the count since the last. Every
/// check the desktop app made then was answered busy too, and it said the
/// service wasn't answering.
fn busy_line(held: Held, before: bool, now: bool) -> String {
    let what =
        if held.count == 1 { "1 connection was".to_string() } else { format!("{} connections were", held.count) };
    let since = if before { " since the last such line" } else { "" };
    let (are, get) = if now { ("are", "get") } else { ("were", "got") };
    format!(
        "all {MAX_ACTIVE} of the validator's page and API connections {are} in use: {what} answered 503 busy{since}; \
         the desktop app's checks {get} the same answer"
    )
}

fn accept_loop(listener: &TcpListener, ctx: &Arc<Ctx>, stop: &AtomicBool, seen: fn(Ends) -> Ends) {
    let active = Arc::new(AtomicUsize::new(0));
    let keeper = Keeper::start();
    let mut refused = Throttle::new();
    let mut outsiders = crate::lan::Outsiders::new();
    let mut flushed = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        // What the throttled lines held, once their minute has passed.
        if flushed.elapsed() >= Duration::from_secs(1) {
            flushed = Instant::now();
            if let Some(held) = refused.flush(flushed) {
                tracing::warn!("{}", busy_line(held, true, false));
            }
            if let Some(line) = crate::http::flush_slow_checks(flushed) {
                tracing::warn!("{line}");
            }
            if let Some(line) = outsiders.flush(flushed) {
                tracing::warn!("{line}");
            }
        }
        match listener.accept() {
            Ok((stream, peer)) => {
                let (peer, local) = seen((peer, stream.local_addr().ok()));
                // Settings › Access: off loopback, a peer on no private or
                // local network, and not this computer itself, gets no
                // answer at all, before it can take one of the MAX_ACTIVE
                // connections or a 503. Dropped here, the connection is
                // closed.
                if ctx.lan && !crate::lan::admitted(peer.ip(), local.map(|l| l.ip())) {
                    drop(stream);
                    if let Some(line) = outsiders.refused(peer.ip(), Instant::now()) {
                        tracing::warn!("{line}");
                    }
                    continue;
                }
                // Accepted sockets may inherit the listener's non-blocking mode.
                let _ = stream.set_nonblocking(false);
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_ACTIVE {
                    active.fetch_sub(1, Ordering::SeqCst);
                    busy(stream, keeper.as_ref());
                    let before = refused.said_before();
                    if let Some(held) = refused.hit(Instant::now(), Duration::ZERO) {
                        tracing::warn!("{}", busy_line(held, before, true));
                    }
                    continue;
                }
                // A second handle, to answer 503 when no thread can start
                // for the connection (the closure and its stream are
                // dropped then).
                let spare = stream.try_clone().ok();
                let guard = Active(active.clone());
                let ctx = ctx.clone();
                let spawned = std::thread::Builder::new().name(format!("node-ui conn {peer}")).spawn(move || {
                    let _guard = guard;
                    serve_connection(stream, |req| handle(&ctx, req));
                });
                if spawned.is_err() {
                    if let Some(s) = spare {
                        busy(s, keeper.as_ref());
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(POLL),
            Err(_) => std::thread::sleep(POLL),
        }
    }
    // The run ends: what the lines held is said now, whatever their minute.
    let end = Instant::now() + Throttle::EVERY;
    if let Some(held) = refused.flush(end) {
        tracing::warn!("{}", busy_line(held, true, false));
    }
    if let Some(line) = crate::http::flush_slow_checks(end) {
        tracing::warn!("{line}");
    }
    if let Some(line) = outsiders.flush(end) {
        tracing::warn!("{line}");
    }
}

/// Answers 503 on the accept thread without waiting on the client, then
/// hands the connection to the [`Keeper`], which reads the request away
/// until the client closes. Closed at once instead, a request that arrived
/// after the answer (a client slow between its connect and its write)
/// made the system reset the connection, and Windows then drops an answer
/// the client hasn't read: the client read zero bytes.
fn busy(mut stream: TcpStream, keeper: Option<&Keeper>) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    // What is here already, read away without waiting: closed with unread
    // bytes, a connection is reset (no keeper, or a full one).
    if stream.set_nonblocking(true).is_ok() {
        let mut sink = [0u8; 4096];
        let mut left = crate::http::MAX_HEAD + crate::http::MAX_BODY;
        while left > 0 {
            match stream.read(&mut sink) {
                Ok(n) if n > 0 => left = left.saturating_sub(n),
                _ => break,
            }
        }
        let _ = stream.set_nonblocking(false);
    }
    let _ = stream.write_all(&Response::text(503, "busy; try again").with_header("Retry-After", "5").to_bytes(false));
    let _ = stream.shutdown(std::net::Shutdown::Write);
    if let Some(k) = keeper {
        k.keep(stream);
    }
}

/// How long the [`Keeper`] holds a connection answered 503, unless the
/// client closes first.
const BUSY_HOLD: Duration = Duration::from_secs(2);
/// The most connections the [`Keeper`] has at once, queued and held
/// together: one more is closed after its answer, as before the keeper.
/// With the 64 served, well under the 256 files a macOS terminal lets a
/// process open by default.
const BUSY_KEPT: usize = 64;

/// One thread that holds the connections answered 503, reading their bytes
/// away until each client closes or [`BUSY_HOLD`] passes: the accept thread
/// never waits on a client.
struct Keeper {
    to: std::sync::mpsc::SyncSender<(TcpStream, std::time::Instant)>,
    /// Connections queued for the thread or held by it ([`BUSY_KEPT`]).
    kept: Arc<AtomicUsize>,
}

impl Keeper {
    /// The keeper's thread; `None` when it can't start (connections are
    /// then closed after their answer). It ends once the accept loop has
    /// ended and the last connection held is closed.
    fn start() -> Option<Keeper> {
        let (to, from) = std::sync::mpsc::sync_channel(BUSY_KEPT);
        let kept = Arc::new(AtomicUsize::new(0));
        let count = kept.clone();
        std::thread::Builder::new().name("node-ui busy".into()).spawn(move || hold(&from, &count)).ok()?;
        Some(Keeper { to, kept })
    }

    /// Takes `stream`; false when [`BUSY_KEPT`] are kept already, and the
    /// stream is dropped, so closed now.
    fn keep(&self, stream: TcpStream) -> bool {
        if self.kept.fetch_add(1, Ordering::SeqCst) >= BUSY_KEPT
            || stream.set_nonblocking(true).is_err()
            || self.to.try_send((stream, std::time::Instant::now() + BUSY_HOLD)).is_err()
        {
            self.kept.fetch_sub(1, Ordering::SeqCst);
            return false;
        }
        true
    }
}

fn hold(from: &std::sync::mpsc::Receiver<(TcpStream, std::time::Instant)>, kept: &AtomicUsize) {
    let mut held: Vec<(TcpStream, std::time::Instant)> = Vec::new();
    let mut sink = [0u8; 4096];
    loop {
        if held.is_empty() {
            match from.recv() {
                Ok(c) => held.push(c),
                Err(_) => return,
            }
        }
        // Never more than BUSY_KEPT queued: Keeper::keep counts them.
        while let Ok(c) = from.try_recv() {
            held.push(c);
        }
        let now = std::time::Instant::now();
        let before = held.len();
        held.retain_mut(|(s, until)| tend(s, &mut sink, now >= *until));
        kept.fetch_sub(before - held.len(), Ordering::SeqCst);
        std::thread::sleep(POLL);
    }
}

/// One pass over a connection the keeper holds: its bytes read away, at
/// most 64 KiB so a client that keeps sending can't hold the others up.
/// True to keep it: the client hasn't closed, and the hold isn't
/// `expired`. The read comes first on the last pass too, since bytes that
/// arrived after the pass before would make the close a reset.
fn tend(s: &mut TcpStream, sink: &mut [u8], expired: bool) -> bool {
    for _ in 0..16 {
        match s.read(sink) {
            Ok(0) => return false,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return !expired,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
    !expired
}

/// Where a client on this machine reaches a server bound to `bind`: an
/// unspecified bind (0.0.0.0, ::) is reached on loopback.
pub fn reach(bind: &SocketAddr) -> SocketAddr {
    match bind {
        SocketAddr::V4(a) if a.ip().is_unspecified() => SocketAddr::from(([127, 0, 0, 1], a.port())),
        SocketAddr::V6(a) if a.ip().is_unspecified() => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, a.port())),
        other => *other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A connected pair on loopback: the client, and the server's side.
    fn pair(l: &TcpListener) -> (TcpStream, TcpStream) {
        let c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (s, _) = l.accept().unwrap();
        (c, s)
    }

    /// The keeper has 64 connections at most, queued and held together:
    /// with the 64 served, under the 256 files a macOS terminal lets a
    /// process open. One more is closed after its answer. The count comes
    /// back as their clients close. The number is written out, so a bound
    /// raised or removed fails here.
    #[test]
    fn the_keeper_has_busy_kept_connections_at_most() {
        const MOST: usize = 64;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let k = Keeper::start().unwrap();
        let mut clients = Vec::new();
        for i in 0..MOST {
            let (c, s) = pair(&l);
            assert!(k.keep(s), "connection {i}");
            clients.push(c);
        }
        let (_c, s) = pair(&l);
        assert!(!k.keep(s), "the 65th is closed");
        assert_eq!(k.kept.load(Ordering::SeqCst), MOST);
        drop(clients);
        let t = Instant::now();
        while k.kept.load(Ordering::SeqCst) > 0 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(POLL);
        }
        assert_eq!(k.kept.load(Ordering::SeqCst), 0, "each closed at its client's end of stream");
    }

    /// The hold's last pass reads what arrived since the pass before, so
    /// the close is an end of stream for the client, never a reset, which
    /// drops an answer the client hasn't read yet.
    #[test]
    fn the_last_pass_reads_before_it_closes() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let (mut c, mut s) = pair(&l);
        s.set_nonblocking(true).unwrap();
        c.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let mut sink = [0u8; 4096];
        assert!(!tend(&mut s, &mut sink, true), "the hold is over");
        drop(s);
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(c.read(&mut buf).map_err(|e| e.kind()), Ok(0), "an end of stream, not a reset");
    }

    /// Connections answered busy are logged at once, then at most once a
    /// minute with how many there were, said once the minute has passed.
    #[test]
    fn connections_answered_busy_are_logged_once_a_minute() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut seen = Throttle::new();
        let before = seen.said_before();
        let first = seen.hit(at(0), Duration::ZERO).unwrap();
        assert_eq!(
            busy_line(first, before, true),
            "all 64 of the validator's page and API connections are in use: 1 connection was answered 503 busy; the \
             desktop app's checks get the same answer"
        );
        for s in 1..60 {
            assert_eq!(seen.hit(at(s), Duration::ZERO), None, "{s} s");
        }
        let held = seen.flush(at(60)).unwrap();
        assert!(
            busy_line(held, seen.said_before(), false)
                .starts_with("all 64 of the validator's page and API connections were in use: 59 connections were answered 503 busy since the last such line; the desktop app's checks got"),
            "{held:?}"
        );
        assert_eq!(seen.flush(at(61)), None, "nothing more held");
    }

    /// What `GET /` on `port` brings back, read until the server closes:
    /// nothing when it closed the connection without answering.
    fn page_bytes(port: u16) -> Vec<u8> {
        use std::io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset};
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let request = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        // Closed unanswered, the connection can meet the write with a reset.
        let _ = c.write_all(request.as_bytes());
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match c.read(&mut buf) {
                Ok(0) => return out,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if matches!(e.kind(), ConnectionReset | ConnectionAborted | BrokenPipe) => return out,
                Err(e) => panic!("left hanging: {e}"),
            }
        }
    }

    fn at(ip: &str, port: u16) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), port)
    }
    fn public((p, l): Ends) -> Ends {
        (at("203.0.113.7", p.port()), l)
    }
    fn public_mapped((p, l): Ends) -> Ends {
        (at("::ffff:203.0.113.7", p.port()), l)
    }
    fn private((p, l): Ends) -> Ends {
        (at("192.168.1.7", p.port()), l)
    }
    fn private_mapped((p, l): Ends) -> Ends {
        (at("::ffff:10.1.2.3", p.port()), l)
    }
    fn link_local((p, l): Ends) -> Ends {
        (at("fe80::7", p.port()), l)
    }
    fn itself(ends: Ends) -> Ends {
        ends
    }
    /// The CLI or the app on this computer, reaching a page on the holder's
    /// public `ui.bind` at that address: both ends are that address.
    fn here_on_a_public_address((p, l): Ends) -> Ends {
        (at("203.0.113.5", p.port()), l.map(|l| at("203.0.113.5", l.port())))
    }
    fn here_mapped((p, l): Ends) -> Ends {
        (at("::ffff:203.0.113.5", p.port()), l.map(|l| at("203.0.113.5", l.port())))
    }
    fn another_to_a_public_address((p, l): Ends) -> Ends {
        (at("203.0.113.7", p.port()), l.map(|l| at("203.0.113.5", l.port())))
    }

    /// Settings › Access on, the page bound on every interface: a peer on
    /// no private or local network has its connection closed without an
    /// answer; a private, link-local or loopback peer is answered, in
    /// either IPv4 form. On a holder's public `ui.bind`, this computer
    /// itself is answered (its connection comes from the page's own
    /// address) and any other public peer is not. A page on loopback
    /// serves as before. Real sockets here all come from loopback, so the
    /// loop is told to see each one's ends as the case's (`spawn_seeing`).
    #[test]
    fn with_access_on_only_private_and_local_peers_are_answered() {
        type Seen = fn(Ends) -> Ends;
        let every: [u8; 4] = [0, 0, 0, 0];
        let own: [u8; 4] = [203, 0, 113, 5];
        let lo: [u8; 4] = [127, 0, 0, 1];
        let cases: [(&str, [u8; 4], Seen, bool); 10] = [
            ("a public peer", every, public, false),
            ("a public peer, IPv4-mapped", every, public_mapped, false),
            ("a private peer", every, private, true),
            ("a private peer, IPv4-mapped", every, private_mapped, true),
            ("a link-local peer", every, link_local, true),
            ("this computer", every, itself, true),
            ("this computer on its public address", own, here_on_a_public_address, true),
            ("this computer on its public address, IPv4-mapped", own, here_mapped, true),
            ("another host to that public address", own, another_to_a_public_address, false),
            ("on loopback, no filter", lo, public, true),
        ];
        for (what, bind, seen, answered) in cases {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = l.local_addr().unwrap().port();
            let ctx = crate::context(
                SocketAddr::from((bind, port)),
                Arc::new(crate::fake::FakeNode::new(crate::fake::Scenario::Window)),
                crate::routes::Mode::Node,
                false,
                crate::memory::UiMemory::open(None),
                None,
            );
            assert_eq!(ctx.lan, bind != lo, "{what}");
            let server = Server::spawn_seeing(l, ctx, seen).unwrap();
            let got = page_bytes(port);
            if answered {
                assert!(got.starts_with(b"HTTP/1.1 200 "), "{what}: {:?}", String::from_utf8_lossy(&got));
            } else {
                assert!(got.is_empty(), "{what}: no answer at all, got {:?}", String::from_utf8_lossy(&got));
            }
            drop(server);
        }
    }
}
