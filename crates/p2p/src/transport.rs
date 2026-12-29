//! The host's transport stacks (P53 section 8.1).
//!
//! | Kind | Dials | Listens |
//! | --- | --- | --- |
//! | [`TransportKind::Memory`] | `/memory` | `/memory` |
//! | [`TransportKind::Clearnet`] | TCP (system DNS), QUIC, WebSocket over TLS (`/tls/ws`, [`crate::wss`]) | TCP, QUIC, `/tls/ws` with [`crate::HostConfig::wss`] |
//! | `TransportKind::Tor` (home) | every TCP address, through Tor | an optional onion service |
//! | `TransportKind::ClearnetAndOnion` (rack) | TCP, QUIC; `/onion3` through Tor | TCP, QUIC, an optional onion service |
//! | [`TransportKind::RelayFallback`] (home, Tor blocked) | clearnet to the named relays only; every other peer through a `/p2p-circuit` on one of them | nothing |
//!
//! Every stream transport is upgraded with Noise and yamux. A circuit relay
//! v2 client sits beside each stack, so a node can reach and be reached
//! through relays; over Tor, the connection to the relay goes through Tor too.
//! The Tor stack builds no clearnet transport and no DNS resolver at all, so
//! nothing can leave the machine outside Tor. The relay fallback's clearnet
//! stack sits behind [`RelayOnly`], which refuses every address but the
//! relays' before any socket is opened or any name resolved.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::{AsyncRead, AsyncWrite};
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::{Boxed, DialOpts, ListenerId, MemoryTransport, PortUse, TransportError, TransportEvent};
use libp2p::core::upgrade::Version;
use libp2p::core::Transport;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::{dns, noise, quic, relay, tcp, websocket, yamux, Multiaddr, PeerId};

use crate::host::HostError;
#[cfg(feature = "tor")]
use crate::provisional::TOR_UPGRADE_TIMEOUT;
use crate::provisional::{
    INBOUND_UPGRADE_TIMEOUT, MAX_WEBSOCKET_DATA_BYTES, QUIC_CONNECTION_RECEIVE_BYTES, QUIC_MAX_INBOUND_STREAMS,
    QUIC_STREAM_RECEIVE_BYTES, TOR_YAMUX_PING_INTERVAL, UPGRADE_TIMEOUT,
};
#[cfg(feature = "tor")]
use crate::tor::{DialPolicy, OnionListen, Tor, TorTransport};

/// Which network stack the host runs on.
#[derive(Clone, Debug)]
pub enum TransportKind {
    /// In-process memory transport: tests and simulations, no network.
    Memory,
    /// TCP with the system's DNS resolver, and QUIC if
    /// [`crate::HostConfig::quic`]. Peers see this node's IP address.
    Clearnet,
    /// Home (VA19): every connection through the built-in Tor client, and
    /// optionally an onion service to be reachable without a listening port.
    #[cfg(feature = "tor")]
    Tor {
        /// The Tor client.
        tor: Tor,
        /// An onion service to listen on.
        onion: Option<OnionListen>,
    },
    /// Rack: clearnet as [`TransportKind::Clearnet`], plus `/onion3`
    /// addresses dialed through Tor and an optional onion address beside
    /// the clearnet one.
    #[cfg(feature = "tor")]
    ClearnetAndOnion {
        /// The Tor client.
        tor: Tor,
        /// An onion service to listen on.
        onion: Option<OnionListen>,
    },
    /// Home where Tor is blocked and no bridge works (P53 section 8.1,
    /// VA19): clearnet connections go to the named relays only, each
    /// `<address>/p2p/<relay id>`; every other peer is reached through a
    /// `/p2p-circuit` on one of them. The relays see this node's IP address;
    /// no other peer does, and no other name is resolved.
    RelayFallback {
        /// The relays, each ending in `/p2p/<peer id>`.
        relays: Vec<Multiaddr>,
    },
}

impl TransportKind {
    /// Whether this stack can reveal the node's IP address to peers (to
    /// the named relays only, for [`TransportKind::RelayFallback`]).
    pub fn exposes_ip(&self) -> bool {
        match self {
            TransportKind::Memory => false,
            TransportKind::Clearnet => true,
            #[cfg(feature = "tor")]
            TransportKind::Tor { .. } => false,
            #[cfg(feature = "tor")]
            TransportKind::ClearnetAndOnion { .. } => true,
            TransportKind::RelayFallback { .. } => true,
        }
    }

    /// The relays of [`TransportKind::RelayFallback`]; empty for others.
    pub fn relays(&self) -> &[Multiaddr] {
        match self {
            TransportKind::RelayFallback { relays } => relays,
            _ => &[],
        }
    }
}

type BoxedTransport = Boxed<(PeerId, StreamMuxerBox)>;

/// A built stack.
pub(crate) struct Built {
    pub(crate) transport: BoxedTransport,
    pub(crate) relay_client: relay::client::Behaviour,
    /// Onion addresses to pass to `listen_on`.
    pub(crate) onion_addrs: Vec<Multiaddr>,
    #[cfg(feature = "tor")]
    pub(crate) onion_services: Vec<crate::tor::OnionService>,
}

/// Noise, then yamux (`mux`), over a stream transport: an outbound
/// connection must be set up within `outbound` (the dial included), an
/// inbound one within [`INBOUND_UPGRADE_TIMEOUT`] (security review M6: with
/// the outbound 60 s, 32 handshakes that never finish kept every new peer
/// out for a minute). Each connection's own bytes, below yamux and Noise,
/// count into `tally` if any ([`crate::traffic::TrafficCounts::connections`]).
fn secure<T>(
    transport: T,
    key: &Keypair,
    outbound: Duration,
    mux: yamux::Config,
    tally: Option<std::sync::Arc<crate::traffic::Traffic>>,
) -> Result<BoxedTransport, HostError>
where
    T: Transport + Send + Unpin + 'static,
    T::Output: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T::Error: Send + Sync + 'static,
    T::Dial: Send + 'static,
    T::ListenerUpgrade: Send + 'static,
{
    let noise = noise::Config::new(key).map_err(|e| HostError::Transport(format!("noise: {e}")))?;
    Ok(transport
        .map(move |io, _| crate::traffic::Tally::new(io, tally.clone()))
        .upgrade(Version::V1Lazy)
        .authenticate(noise)
        .multiplex(mux)
        .outbound_timeout(outbound)
        .inbound_timeout(INBOUND_UPGRADE_TIMEOUT)
        .boxed())
}

/// yamux on a connection through Tor (rc.27): its own round-trip pings
/// every [`TOR_YAMUX_PING_INTERVAL`] (10 minutes) from the pong before,
/// in place of yamux's 10 s (the vendored yamux's
/// `Config::set_ping_interval`, root `Cargo.toml`). Those pings measure only
/// the round trip that yamux's receive-window tuning reads: they test and
/// close nothing (the pinger's pings do, `crate::pinger`). Over Tor each
/// ping and each pong is a whole 514-byte cell, about 600 cells an hour
/// each way on every connection at 10 s.
///
/// The windows a Tor connection gets: each stream starts at yamux's 256 KiB
/// and doubles only when its sender used half of it within two round trips.
/// The first ping still goes at the connection's start, so the tuning has a
/// round trip from then on, renewed every 10 minutes. At the rates homes
/// measured over Tor (0.37 to 0.87 Mbit/s) and a 1 s round trip, 45 to 110
/// KB are in flight, well under 256 KiB: the window rarely holds a stream
/// back there, and one that does still grows as before.
pub fn tor_yamux() -> yamux::Config {
    let mut c = yamux::Config::default();
    c.set_ping_interval(Some(TOR_YAMUX_PING_INTERVAL));
    c
}

/// yamux on a clearnet or memory connection: yamux's own, round-trip pings
/// every 10 s. A rack serving a catch-up on a fast link tunes its streams'
/// windows past 256 KiB from those round trips (a 100 Mbit/s link at 50 ms
/// carries about 600 KB in one), and a ping there costs about 100 bytes.
pub fn clearnet_yamux() -> yamux::Config {
    yamux::Config::default()
}

/// The yamux settings [`build`] gives each of a transport kind's stacks
/// ([`mux_for`]).
#[derive(Clone, Debug)]
pub struct Muxes {
    /// Its own connections': memory, TCP, WebSocket and QUIC, a relay
    /// fallback's, or a home's every one through Tor.
    pub own: yamux::Config,
    /// The onion connections of a kind that has them beside clearnet ones
    /// (a rack's): through Tor, so Tor's for every kind; the others have no
    /// such stack and leave it unused.
    pub onion: yamux::Config,
    /// Its relayed connections': as their relays' connections ride.
    pub relayed: yamux::Config,
}

/// The yamux settings of each of `kind`'s stacks, as [`build`] gives them
/// (rc.27): [`tor_yamux`] for connections through Tor (a home's every one,
/// the ones it relays over them, a rack's onion ones), [`clearnet_yamux`]
/// for the rest. A memory host that stands in for a home over Tor
/// (`HostConfig::memory_rides_tor`) keeps clearnet's: its tests time the
/// pings and the probe, not yamux's.
pub fn mux_for(kind: &TransportKind) -> Muxes {
    let clearnet = Muxes { own: clearnet_yamux(), onion: tor_yamux(), relayed: clearnet_yamux() };
    match kind {
        TransportKind::Memory | TransportKind::Clearnet | TransportKind::RelayFallback { .. } => clearnet,
        #[cfg(feature = "tor")]
        TransportKind::Tor { .. } => Muxes { own: tor_yamux(), onion: tor_yamux(), relayed: tor_yamux() },
        #[cfg(feature = "tor")]
        TransportKind::ClearnetAndOnion { .. } => clearnet,
    }
}

fn either(a: BoxedTransport, b: BoxedTransport) -> BoxedTransport {
    a.or_transport(b).map(|e, _| e.into_inner()).boxed()
}

/// TCP with the system's DNS resolver, every dial from a port of its own
/// ([`NewPort`]).
fn tcp_dns() -> Result<dns::tokio::Transport<NewPort<tcp::tokio::Transport>>, HostError> {
    let tcp = NewPort(tcp::tokio::Transport::new(tcp::Config::default().nodelay(true)));
    dns::tokio::Transport::system(tcp).map_err(|e| HostError::Transport(format!("dns: {e}")))
}

/// A transport whose every dial takes a new local port ([`PortUse::New`]),
/// never the listener's. With libp2p's default, port reuse, a node that
/// starts again dials its peers from its listening port once more; where a
/// connection of that port to the same peer is still in TIME_WAIT, Windows
/// refuses the bind with WSAEADDRINUSE (os error 10048) for up to four
/// minutes, and libp2p-tcp 0.45 dials again from a new port only on
/// EADDRNOTAVAIL. The rc.9 devnets at the chain switch (the network D168),
/// where every node restarts its network in the same second: some nodes
/// reached none of their peers for two minutes, and missed the first day.
/// No dial here needs the listener's port: a rack announces its address,
/// and a home node listens on no TCP port.
pub(crate) struct NewPort<T>(pub(crate) T);

impl<T: Transport + Unpin> Transport for NewPort<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(&mut self, id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        self.0.listen_on(id, addr)
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.0.remove_listener(id)
    }

    fn dial(&mut self, addr: Multiaddr, opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        self.0.dial(addr, DialOpts { port_use: PortUse::New, ..opts })
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.get_mut().0).poll(cx)
    }
}

/// Configure the WebSocket layer before upgrading its byte stream to Noise.
fn websocket_transport<T>(inner: T, wss: Option<&crate::wss::WssServer>) -> Result<websocket::Config<T>, HostError>
where
    T: Transport + Send + Unpin + 'static,
    T::Output: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    T::Error: Send + 'static,
    T::Dial: Send + 'static,
    T::ListenerUpgrade: Send + 'static,
{
    let mut ws = websocket::Config::new(inner);
    ws.set_max_data_size(MAX_WEBSOCKET_DATA_BYTES);
    ws.set_tls_config(crate::wss::tls_config(wss).map_err(|e| HostError::Transport(format!("wss: {e}")))?);
    Ok(ws)
}

/// The QUIC listener and dialer use the same receive budgets.
fn quic_config(key: &Keypair) -> quic::Config {
    let mut config = quic::Config::new(key);
    config.max_stream_data = QUIC_STREAM_RECEIVE_BYTES;
    config.max_connection_data = QUIC_CONNECTION_RECEIVE_BYTES;
    config.max_concurrent_stream_limit = QUIC_MAX_INBOUND_STREAMS;
    config
}

/// TCP and WebSocket with Noise and yamux (`mux`, [`mux_for`]'s), plus
/// QUIC with its own multiplexing if `quic` is enabled.
fn clearnet(
    key: &Keypair,
    quic: bool,
    wss: Option<&crate::wss::WssServer>,
    tally: &std::sync::Arc<crate::traffic::Traffic>,
    mux: &yamux::Config,
) -> Result<BoxedTransport, HostError> {
    // WebSocket over TLS first: plain TCP refuses its addresses anyway.
    let ws = websocket_transport(tcp_dns()?, wss)?;
    let mut stack = either(
        secure(ws, key, UPGRADE_TIMEOUT, mux.clone(), Some(tally.clone()))?,
        secure(tcp_dns()?, key, UPGRADE_TIMEOUT, mux.clone(), Some(tally.clone()))?,
    );
    if quic {
        let q = quic::tokio::Transport::new(quic_config(key)).map(|(p, c), _| (p, StreamMuxerBox::new(c))).boxed();
        stack = either(q, stack);
    }
    Ok(stack)
}

/// `addr` without a trailing `/p2p/<id>`, and that id.
fn split_peer(addr: &Multiaddr) -> (Multiaddr, Option<PeerId>) {
    let mut base = addr.clone();
    match base.pop() {
        Some(Protocol::P2p(p)) => (base, Some(p)),
        _ => (addr.clone(), None),
    }
}

/// Whether `addr` goes through a circuit relay.
pub fn is_circuit(addr: &Multiaddr) -> bool {
    addr.iter().any(|p| matches!(p, Protocol::P2pCircuit))
}

/// Check a relay list: each entry is a direct address ending in
/// `/p2p/<relay id>`.
pub fn check_relays(relays: &[Multiaddr]) -> Result<(), HostError> {
    if relays.is_empty() {
        return Err(HostError::Config("the relay fallback needs at least one relay".into()));
    }
    for r in relays {
        if is_circuit(r) || split_peer(r).1.is_none() {
            return Err(HostError::Config(format!("relay {r} must be a direct address ending in /p2p/<peer id>")));
        }
    }
    Ok(())
}

/// The circuit addresses that reach `peer` through each of `relays`:
/// `<relay>/p2p-circuit/p2p/<peer>`.
pub fn circuits_to(peer: PeerId, relays: &[Multiaddr]) -> Vec<Multiaddr> {
    relays.iter().map(|r| r.clone().with(Protocol::P2pCircuit).with(Protocol::P2p(peer))).collect()
}

/// Whether `addr` is one of `relays`' own addresses: the same address, and
/// the same peer ID if `addr` names one. Circuit addresses never are.
pub fn is_relay_address(addr: &Multiaddr, relays: &[Multiaddr]) -> bool {
    if is_circuit(addr) {
        return false;
    }
    let (base, peer) = split_peer(addr);
    relays.iter().any(|r| match split_peer(r) {
        (b, Some(p)) if !is_circuit(r) => b == base && peer.is_none_or(|q| q == p),
        _ => false,
    })
}

/// The relay fallback's dial policy over a clearnet stack: it dials only the
/// named relays' own addresses (with their peer ID, if one is given), and
/// listens nowhere. Every other address is refused before the stack below
/// sees it, so no socket is opened and no name resolved for it. Circuit
/// addresses are the relay client's, beside this transport.
pub struct RelayOnly<T> {
    inner: T,
    relays: Vec<Multiaddr>,
}

impl<T> RelayOnly<T> {
    /// Wrap `inner`, allowing `relays` (checked by [`check_relays`]).
    pub fn new(inner: T, relays: &[Multiaddr]) -> Self {
        Self { inner, relays: relays.to_vec() }
    }

    /// Whether `addr` is one of the relays' own addresses.
    pub fn allows(&self, addr: &Multiaddr) -> bool {
        is_relay_address(addr, &self.relays)
    }
}

impl<T: Transport + Unpin> Transport for RelayOnly<T> {
    type Output = T::Output;
    type Error = T::Error;
    type ListenerUpgrade = T::ListenerUpgrade;
    type Dial = T::Dial;

    fn listen_on(&mut self, _: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        Err(TransportError::MultiaddrNotSupported(addr))
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(&mut self, addr: Multiaddr, opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        if !self.allows(&addr) {
            tracing::debug!("relay fallback: not dialing a non-relay address directly");
            return Err(TransportError::MultiaddrNotSupported(addr));
        }
        self.inner.dial(addr, opts)
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll(cx)
    }
}

/// A stream that hands over what it reads `delay` after it arrived, and
/// writes within an uplink shared by every connection of its host: a slow
/// link, on the memory transport, for tests (`HostConfig::memory_latency`,
/// `HostConfig::memory_uplink`, `HostConfig::memory_link`).
struct Delayed<S> {
    inner: S,
    delay: Duration,
    /// A stall of the host's connections, if the host has one.
    stall: Option<MemoryStall>,
    queue: std::collections::VecDeque<(tokio::time::Instant, Vec<u8>)>,
    eof: Option<tokio::time::Instant>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// The host's uplink, if it has a rate.
    uplink: Option<MemoryUplink>,
    write_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// On a FIFO uplink: bytes in the line, each with when it leaves.
    out: std::collections::VecDeque<(tokio::time::Instant, Vec<u8>)>,
    out_timer: Option<Pin<Box<tokio::time::Sleep>>>,
    /// On an Arti uplink: this connection's turn in the line; its stream's
    /// queue of cells above it, each up to [`CELL_DATA`] bytes; the open
    /// cell its writes fill, which a flush closes; and the writer waiting
    /// for room in the queue.
    id: u64,
    cells: std::collections::VecDeque<Vec<u8>>,
    open: Vec<u8>,
    writer: Option<std::task::Waker>,
    /// The connection's link, if it has one, and where its reads and writes
    /// stand.
    link: Option<MemoryLink>,
    /// The connection's far end: the address dialed, or the one an inbound
    /// connection came from.
    remote: Multiaddr,
    read_burst: Burst,
    write_burst: Burst,
    /// Bytes written, waiting for their time on the link.
    link_out: std::collections::VecDeque<(tokio::time::Instant, Vec<u8>)>,
    link_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

/// A memory link's one-way time for a chunk: told the connection's far end
/// and the chunk's size.
type LinkDraw = std::sync::Arc<dyn Fn(&Multiaddr, usize) -> Duration + Send + Sync>;

/// Test only: a slow link on the memory transport, for each connection of
/// the host it is given to, as a home's Tor circuit to its rack: each chunk
/// of bytes, read or written, is held for a one-way time the link gives it
/// (`read` and `write`, told the connection's far end and the chunk's
/// size), and what it reads comes in at `read_rate` bytes a second at most.
/// Bytes never pass each other. It counts the bytes read, and those read in
/// chunks of 4 KiB or more. Set through `HostConfig::memory_link`.
#[doc(hidden)]
#[derive(Clone)]
pub struct MemoryLink {
    read: LinkDraw,
    write: LinkDraw,
    read_rate: Option<f64>,
    read_bytes: std::sync::Arc<[std::sync::atomic::AtomicU64; 2]>,
}

impl std::fmt::Debug for MemoryLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryLink").field("read_rate", &self.read_rate).finish_non_exhaustive()
    }
}

impl MemoryLink {
    /// A link giving each chunk read its one-way time from `read` and each
    /// chunk written its own from `write`, told the connection's far end and
    /// the chunk's size, reading at most `read_rate` bytes a second if given.
    pub fn new(
        read: impl Fn(&Multiaddr, usize) -> Duration + Send + Sync + 'static,
        write: impl Fn(&Multiaddr, usize) -> Duration + Send + Sync + 'static,
        read_rate: Option<u64>,
    ) -> Self {
        Self {
            read: std::sync::Arc::new(read),
            write: std::sync::Arc::new(write),
            read_rate: read_rate.map(|r| r.max(1) as f64),
            read_bytes: std::sync::Arc::default(),
        }
    }

    /// The bytes read on the host's connections so far, and of them those
    /// read in chunks of 4 KiB or more (a block's).
    pub fn read_bytes(&self) -> (u64, u64) {
        use std::sync::atomic::Ordering::Relaxed;
        (self.read_bytes[0].load(Relaxed), self.read_bytes[1].load(Relaxed))
    }
}

/// Where one direction of a [`MemoryLink`] stands: when its last bytes
/// show.
#[derive(Default)]
struct Burst {
    done: Option<tokio::time::Instant>,
}

impl Burst {
    /// When `n` bytes that come `now` show: their one-way time from `draw`,
    /// then `n` bytes at `rate`, never before the bytes ahead of them.
    fn shows(
        &mut self,
        now: tokio::time::Instant,
        n: usize,
        draw: &dyn Fn(usize) -> Duration,
        rate: Option<f64>,
    ) -> tokio::time::Instant {
        let start = (now + draw(n)).max(self.done.unwrap_or(now));
        let at = start + rate.map_or(Duration::ZERO, |r| Duration::from_secs_f64(n as f64 / r));
        self.done = Some(at);
        at
    }
}

/// Test only: a stall of a host's memory connections, as a Tor circuit's:
/// while one holds, nothing a connection reads is handed on and nothing it
/// writes leaves; after, both carry on where they were. Every connection
/// of the host stalls together. Set through `HostConfig::memory_stall`;
/// [`MemoryStall::stall_for`] starts one.
#[doc(hidden)]
#[derive(Clone, Debug, Default)]
pub struct MemoryStall(std::sync::Arc<std::sync::Mutex<Option<tokio::time::Instant>>>);

impl MemoryStall {
    /// Stall the host's connections from now for `d`.
    pub fn stall_for(&self, d: Duration) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(tokio::time::Instant::now() + d);
    }

    /// When the stall now holding ends, if one is.
    fn until(&self) -> Option<tokio::time::Instant> {
        let now = tokio::time::Instant::now();
        self.0.lock().unwrap_or_else(|e| e.into_inner()).filter(|t| *t > now)
    }
}

/// Each memory stream's turn in an Arti uplink's line.
static NEXT_STREAM: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Test only: an upload throttle on the memory transport. A token bucket
/// of `rate` bytes a second, in bursts of a twentieth of a second's worth
/// (at least one packet), that shapes the bytes written, not the write
/// calls: a write takes what the bucket holds and is told it wrote that
/// much, or waits until a byte is there. Every connection of the hosts it is
/// given to draws on it together (a clone is the same uplink: a home's two
/// hosts on one line). Set through `HostConfig::memory_uplink`.
///
/// The bucket shares the link among the connections in small turns, as a
/// link that queues each flow apart does: a connection that sends little
/// waits little. [`MemoryUplink::fifo`] is the other kind of link.
#[doc(hidden)]
#[derive(Clone, Debug)]
pub struct MemoryUplink {
    /// Its bytes a second, an `f64`'s bits: every clone's, changed by
    /// [`MemoryUplink::set_rate`].
    rate: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// Bytes that may be written now, when that was counted, and the bytes
    /// written in all.
    state: std::sync::Arc<std::sync::Mutex<(f64, tokio::time::Instant, u64)>>,
    /// A FIFO uplink's line: when the bytes in it so far have all left.
    fifo: Option<std::sync::Arc<std::sync::Mutex<tokio::time::Instant>>>,
    /// The longest the line holds.
    depth: Duration,
    /// An Arti uplink's turns into its line ([`MemoryUplink::arti`]).
    turns: Option<std::sync::Arc<std::sync::Mutex<Turns>>>,
    /// Test only, a what-if: each connection holds a flush this long, so
    /// small writes share cells ([`MemoryUplink::holding_flushes`]).
    hold: Duration,
}

/// The turns into an Arti uplink's shared line.
#[derive(Debug)]
struct Turns {
    /// The most the line holds, bytes.
    depth: f64,
    /// The connections with a cell waiting for the line, in turn, each with
    /// its task's waker.
    waiting: std::collections::VecDeque<(u64, std::task::Waker)>,
}

/// An Arti uplink: the most stream data a cell carries (a relay data
/// cell's, 498 bytes)...
pub const CELL_DATA: usize = 498;
/// ...and what every cell costs on the wire, full or not: 514 bytes, a
/// connection's turn into the line.
pub const CELL: usize = 514;
/// A stream's own queue above the line, in cells: Arti 0.47's 128 messages
/// (tor-proto `circuit/circhop.rs`, `CIRCUIT_BUFFER_SIZE`).
pub const STREAM_CELLS: usize = 128;
/// The least an Arti uplink's shared line holds under a backlog, in wire
/// bytes: the guard channel's queue of 128 cells (tor-proto `channel.rs`,
/// `CHANNEL_BUFFER_SIZE`) and its 32 KB write buffer
/// (`set_send_high_water_mark`), before TLS's and the kernel's.
pub const ARTI_LINE: usize = 128 * CELL + 32 * 1024;

/// The longest a FIFO uplink's line holds, in time at its rate: a write
/// that would wait longer waits to join it.
pub const FIFO_DEPTH: Duration = Duration::from_secs(2);
/// The most a write joins a FIFO uplink's line with at once.
const FIFO_CHUNK: usize = 4096;

impl MemoryUplink {
    /// An uplink of `rate` bytes a second.
    pub fn new(rate: u64) -> Self {
        Self {
            rate: std::sync::Arc::new(std::sync::atomic::AtomicU64::new((rate as f64).to_bits())),
            state: std::sync::Arc::new(std::sync::Mutex::new((0.0, tokio::time::Instant::now(), 0))),
            fifo: None,
            depth: FIFO_DEPTH,
            turns: None,
            hold: Duration::ZERO,
        }
    }

    /// Test only, a what-if: each connection holds a flush up to `hold`
    /// (while a cell is open), so the small writes in that time share a
    /// cell. Nothing in the host does this; the cells measure what it would
    /// save and cost.
    pub fn holding_flushes(self, hold: Duration) -> Self {
        Self { hold, ..self }
    }

    /// Whether this is an Arti uplink, which carries cells.
    pub fn carries_cells(&self) -> bool {
        self.turns.is_some()
    }

    /// Test only: an uplink of `rate` bytes a second that sends every
    /// connection's bytes in one line, in the order they were written, as a
    /// modem with one deep queue does: a byte written now leaves after every
    /// byte written before it on any connection that shares the uplink. A
    /// write is taken at once while the line holds less than
    /// [`FIFO_DEPTH`]; its bytes reach the peer when they leave.
    pub fn fifo(rate: u64) -> Self {
        Self::fifo_with_depth(rate, FIFO_DEPTH)
    }

    /// [`MemoryUplink::fifo`] with a line `depth` deep, in time at its rate.
    /// A Tor client's queues are [`MemoryUplink::arti`]'s.
    pub fn fifo_with_depth(rate: u64, depth: Duration) -> Self {
        Self {
            fifo: Some(std::sync::Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()))),
            depth,
            ..Self::new(rate)
        }
    }

    /// Test only: an uplink of `rate` wire bytes a second with a Tor
    /// client's queues as Arti 0.47 has them (NOTE-delay-probe.md, "Where
    /// Tor's queue sits").
    /// - A connection's writes fill an open cell of [`CELL_DATA`] bytes; a
    ///   full one, or the open one at a flush, joins the stream's queue of
    ///   [`STREAM_CELLS`] cells (tor-proto `client/stream/data.rs`,
    ///   `flush_buf`: every flush sends what is pending as one cell). A
    ///   write waits while that queue is full.
    /// - Every cell costs [`CELL`] wire bytes of the line, however little it
    ///   carries, and cells are never merged.
    /// - The connections with cells waiting take turns, a cell at a time and
    ///   first come first, into one line `depth` wire bytes deep under every
    ///   circuit (the guard channel's queue, its write buffer, TLS's and the
    ///   kernel's send buffer), which leaves at `rate`. No scheduler sits
    ///   between the circuits and that line.
    /// - A connection that sends little waits for a cell from each of the
    ///   others with a backlog, then the line. The bytes a write is counted
    ///   for are its data, as the host counts them over Tor;
    ///   [`MemoryUplink::written`] counts wire bytes.
    pub fn arti(rate: u64, depth: usize) -> Self {
        Self {
            fifo: Some(std::sync::Arc::new(std::sync::Mutex::new(tokio::time::Instant::now()))),
            turns: Some(std::sync::Arc::new(std::sync::Mutex::new(Turns {
                depth: depth as f64,
                waiting: Default::default(),
            }))),
            ..Self::new(rate)
        }
    }

    /// An Arti uplink: connection `id` puts `n` bytes in the line at `now`
    /// if it is its turn and there is room, and they leave then. If not:
    /// when there will be room, its turn being next, or `None` behind
    /// another's turn, which wakes it once taken.
    fn take_turn(
        &self,
        turns: &std::sync::Mutex<Turns>,
        id: u64,
        n: usize,
        now: tokio::time::Instant,
        waker: &std::task::Waker,
    ) -> Result<tokio::time::Instant, Option<tokio::time::Instant>> {
        let line = self.fifo.as_ref().expect("an Arti uplink has a line");
        let mut t = turns.lock().unwrap_or_else(|e| e.into_inner());
        match t.waiting.iter().position(|(w, _)| *w == id) {
            Some(0) => t.waiting[0].1 = waker.clone(),
            Some(i) => {
                t.waiting[i].1 = waker.clone();
                return Err(None);
            }
            None if !t.waiting.is_empty() => {
                t.waiting.push_back((id, waker.clone()));
                return Err(None);
            }
            None => {}
        }
        let rate = self.rate();
        let mut busy = line.lock().unwrap_or_else(|e| e.into_inner());
        let start = (*busy).max(now);
        let held = start.saturating_duration_since(now).as_secs_f64() * rate;
        if held > 0.0 && held + n as f64 > t.depth {
            if t.waiting.is_empty() {
                t.waiting.push_back((id, waker.clone()));
            }
            return Err(Some(start - Duration::from_secs_f64((t.depth - n as f64).max(0.0) / rate)));
        }
        let leave = start + Duration::from_secs_f64(n as f64 / rate);
        *busy = leave;
        self.state.lock().unwrap_or_else(|e| e.into_inner()).2 += n as u64;
        if t.waiting.front().is_some_and(|(w, _)| *w == id) {
            t.waiting.pop_front();
        }
        if let Some((_, next)) = t.waiting.front() {
            next.wake_by_ref();
        }
        Ok(leave)
    }

    /// An Arti uplink: connection `id` is gone; the next in turn goes.
    fn leave_turns(&self, id: u64) {
        let Some(turns) = &self.turns else { return };
        let mut t = turns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = t.waiting.iter().position(|(w, _)| *w == id) {
            t.waiting.remove(i);
            if i == 0 {
                if let Some((_, next)) = t.waiting.front() {
                    next.wake_by_ref();
                }
            }
        }
    }

    /// Its bytes a second now.
    pub fn rate(&self) -> f64 {
        f64::from_bits(self.rate.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Test only: the link's rate changes to `rate` bytes a second (a link
    /// that degrades or recovers), for every clone; bytes already in a
    /// FIFO line leave as they were going to. An Arti uplink then counts
    /// the bytes in its line at the new rate, which a recovering link
    /// overstates for the few seconds the line takes to drain.
    pub fn set_rate(&self, rate: u64) {
        self.rate.store((rate as f64).to_bits(), std::sync::atomic::Ordering::Relaxed);
    }

    /// A FIFO uplink: how long a byte written now waits in the line before
    /// it leaves. Zero on the bucket's.
    pub fn line(&self) -> Duration {
        self.fifo.as_ref().map_or(Duration::ZERO, |l| {
            l.lock().unwrap_or_else(|e| e.into_inner()).saturating_duration_since(tokio::time::Instant::now())
        })
    }

    /// A FIFO uplink: `n` bytes join the line at `now`. When they leave, or
    /// when there is room for them.
    fn join(
        &self,
        line: &std::sync::Mutex<tokio::time::Instant>,
        n: usize,
        now: tokio::time::Instant,
    ) -> Result<tokio::time::Instant, tokio::time::Instant> {
        let mut busy = line.lock().unwrap_or_else(|e| e.into_inner());
        let start = (*busy).max(now);
        if start.saturating_duration_since(now) > self.depth {
            return Err(start - self.depth);
        }
        let leave = start + Duration::from_secs_f64(n as f64 / self.rate());
        *busy = leave;
        self.state.lock().unwrap_or_else(|e| e.into_inner()).2 += n as u64;
        Ok(leave)
    }

    /// The bytes written on it so far.
    pub fn written(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).2
    }

    /// The bytes that may be written now.
    fn allowance(&self, now: tokio::time::Instant) -> f64 {
        let rate = self.rate();
        let burst = (rate / 20.0).max(1500.0);
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let elapsed = now.saturating_duration_since(s.1).as_secs_f64();
        s.0 = (s.0 + elapsed * rate).min(burst);
        s.1 = now;
        s.0
    }

    fn spend(&self, n: usize) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.0 -= n as f64;
        s.2 += n as u64;
    }
}

/// Pending until `at`, on `timer`, the waker set.
fn wait_on<T>(
    timer: &mut Option<Pin<Box<tokio::time::Sleep>>>,
    at: tokio::time::Instant,
    cx: &mut Context<'_>,
) -> Poll<std::io::Result<T>> {
    let timer = timer.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
    timer.as_mut().reset(at);
    match std::future::Future::poll(timer.as_mut(), cx) {
        Poll::Ready(()) => {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
        Poll::Pending => Poll::Pending,
    }
}

impl<S> Delayed<S> {
    fn new(
        inner: S,
        delay: Duration,
        uplink: Option<MemoryUplink>,
        stall: Option<MemoryStall>,
        link: Option<MemoryLink>,
        remote: Multiaddr,
    ) -> Self {
        Self {
            inner,
            delay,
            stall,
            queue: Default::default(),
            eof: None,
            timer: None,
            uplink,
            write_timer: None,
            out: Default::default(),
            out_timer: None,
            id: NEXT_STREAM.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            cells: Default::default(),
            open: Vec::new(),
            writer: None,
            link,
            remote,
            read_burst: Burst::default(),
            write_burst: Burst::default(),
            link_out: Default::default(),
            link_timer: None,
        }
    }

    /// When bytes read `now` show.
    fn read_shows(&mut self, now: tokio::time::Instant, n: usize) -> tokio::time::Instant {
        match &self.link {
            Some(link) => {
                use std::sync::atomic::Ordering::Relaxed;
                link.read_bytes[0].fetch_add(n as u64, Relaxed);
                if n >= 4_096 {
                    link.read_bytes[1].fetch_add(n as u64, Relaxed);
                }
                let remote = &self.remote;
                self.read_burst.shows(now, n, &|n| (link.read)(remote, n), link.read_rate) + self.delay
            }
            None => now + self.delay,
        }
    }

    /// An Arti uplink: puts this connection's cells in the line in its turns
    /// while there is room, each [`CELL`] wire bytes, and wakes the writer
    /// if that made room in its stream's queue.
    fn pump(&mut self, cx: &mut Context<'_>) {
        let Some(uplink) = self.uplink.clone() else { return };
        let Some(turns) = uplink.turns.clone() else { return };
        let mut moved = false;
        while !self.cells.is_empty() {
            match uplink.take_turn(&turns, self.id, CELL, tokio::time::Instant::now(), cx.waker()) {
                Ok(leave) => {
                    let cell = self.cells.pop_front().unwrap_or_default();
                    self.out.push_back((leave, cell));
                    moved = true;
                }
                Err(Some(room)) => {
                    let _ = wait_on::<()>(&mut self.write_timer, room, cx);
                    break;
                }
                Err(None) => break,
            }
        }
        if moved {
            if let Some(w) = self.writer.take() {
                w.wake();
            }
        }
    }

    /// Pending until `at`, the waker set.
    fn wait_until(&mut self, at: tokio::time::Instant, cx: &mut Context<'_>) -> Poll<std::io::Result<usize>> {
        wait_on(&mut self.timer, at, cx)
    }
}

impl<S: AsyncWrite + Unpin> Delayed<S> {
    /// A link: hands the bytes whose time on the link has come to the stream
    /// below; ready once none waits.
    fn drain_link(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        while let Some((at, data)) = self.link_out.front_mut() {
            let now = tokio::time::Instant::now();
            if *at > now {
                let at = *at;
                return wait_on(&mut self.link_timer, at, cx);
            }
            match Pin::new(&mut self.inner).poll_write(cx, data) {
                Poll::Ready(Ok(0)) => return Poll::Ready(Err(std::io::ErrorKind::WriteZero.into())),
                Poll::Ready(Ok(k)) => {
                    data.drain(..k);
                    if data.is_empty() {
                        self.link_out.pop_front();
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    }

    /// A FIFO uplink: hands the bytes in the line that have left to the
    /// peer, and wakes the task when the next one leaves.
    fn send_due(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        let now = tokio::time::Instant::now();
        while let Some((at, data)) = self.out.front_mut() {
            if *at > now {
                let at = *at;
                let _ = wait_on::<()>(&mut self.out_timer, at, cx);
                break;
            }
            match Pin::new(&mut self.inner).poll_write(cx, data) {
                Poll::Ready(Ok(0)) => return Err(std::io::ErrorKind::WriteZero.into()),
                Poll::Ready(Ok(k)) => {
                    data.drain(..k);
                    if data.is_empty() {
                        self.out.pop_front();
                    }
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Delayed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if let Some(until) = this.stall.as_ref().and_then(MemoryStall::until) {
            return this.wait_until(until, cx);
        }
        // A FIFO uplink's bytes leave whatever the task was woken for, and
        // an Arti uplink's cells take their turns.
        if !this.cells.is_empty() {
            this.pump(cx);
        }
        if !this.out.is_empty() {
            let _ = this.send_due(cx);
        }
        // Take in all that has arrived, stamped with when it shows.
        while this.eof.is_none() {
            let mut chunk = [0u8; 16 * 1024];
            match Pin::new(&mut this.inner).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(0)) => {
                    let now = tokio::time::Instant::now();
                    this.eof = Some(this.read_shows(now, 0));
                }
                Poll::Ready(Ok(n)) => {
                    let at = this.read_shows(tokio::time::Instant::now(), n);
                    this.queue.push_back((at, chunk[..n].to_vec()))
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        let now = tokio::time::Instant::now();
        if let Some((at, data)) = this.queue.front_mut() {
            if *at > now {
                let at = *at;
                return this.wait_until(at, cx);
            }
            let n = buf.len().min(data.len());
            buf[..n].copy_from_slice(&data[..n]);
            data.drain(..n);
            if data.is_empty() {
                this.queue.pop_front();
            }
            return Poll::Ready(Ok(n));
        }
        match this.eof {
            Some(at) if at <= now => Poll::Ready(Ok(0)),
            Some(at) => this.wait_until(at, cx),
            None => Poll::Pending,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Delayed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if let Some(until) = this.stall.as_ref().and_then(MemoryStall::until) {
            return wait_on(&mut this.write_timer, until, cx);
        }
        // On a link, bytes wait for their time, then go below; the caller
        // is told they went, and its flush waits for them.
        if let Some(link) = this.link.clone() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let now = tokio::time::Instant::now();
            let remote = this.remote.clone();
            let at = this.write_burst.shows(now, buf.len(), &|n| (link.write)(&remote, n), None);
            this.link_out.push_back((at, buf.to_vec()));
            if let Poll::Ready(Err(e)) = this.drain_link(cx) {
                return Poll::Ready(Err(e));
            }
            return Poll::Ready(Ok(buf.len()));
        }
        let Some(uplink) = this.uplink.clone() else {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        };
        if buf.is_empty() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let now = tokio::time::Instant::now();
        if uplink.turns.is_some() {
            // The open cell takes what it has room for; a full one joins the
            // stream's queue, and the line takes the queue's cells in turn.
            this.pump(cx);
            this.send_due(cx)?;
            let mut taken = 0;
            while taken < buf.len() {
                if this.open.len() == CELL_DATA {
                    if this.cells.len() >= STREAM_CELLS {
                        break;
                    }
                    let full = std::mem::take(&mut this.open);
                    this.cells.push_back(full);
                }
                let n = (CELL_DATA - this.open.len()).min(buf.len() - taken);
                this.open.extend_from_slice(&buf[taken..taken + n]);
                taken += n;
            }
            if taken == 0 {
                this.writer = Some(cx.waker().clone());
                return Poll::Pending;
            }
            // A full cell goes at once, as Arti sends a full buffer.
            if this.open.len() == CELL_DATA && this.cells.len() < STREAM_CELLS {
                let full = std::mem::take(&mut this.open);
                this.cells.push_back(full);
            }
            this.pump(cx);
            this.send_due(cx)?;
            return Poll::Ready(Ok(taken));
        }
        if let Some(line) = uplink.fifo.clone() {
            this.send_due(cx)?;
            let n = buf.len().min(FIFO_CHUNK);
            return match uplink.join(&line, n, now) {
                Err(room) => wait_on(&mut this.write_timer, room, cx),
                Ok(leave) => {
                    this.out.push_back((leave, buf[..n].to_vec()));
                    this.send_due(cx)?;
                    Poll::Ready(Ok(n))
                }
            };
        }
        let tokens = uplink.allowance(now);
        if tokens < 1.0 {
            let wait = Duration::from_secs_f64((1.0 - tokens) / uplink.rate());
            return wait_on(&mut this.write_timer, now + wait, cx);
        }
        let n = buf.len().min(tokens as usize);
        match Pin::new(&mut this.inner).poll_write(cx, &buf[..n]) {
            Poll::Ready(Ok(k)) => {
                uplink.spend(k);
                Poll::Ready(Ok(k))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        // A link's bytes go below first.
        std::task::ready!(this.drain_link(cx))?;
        // A FIFO uplink's bytes are handed over once they are in the line,
        // as a socket's are once the kernel has them, and an Arti uplink's
        // once in the stream's queue: a flush doesn't wait for them to
        // leave. An Arti uplink's flush closes the open cell, however
        // little it holds, and waits for room for it in the queue.
        if !this.open.is_empty() {
            if this.cells.len() >= STREAM_CELLS {
                this.pump(cx);
                if this.cells.len() >= STREAM_CELLS {
                    this.writer = Some(cx.waker().clone());
                    return Poll::Pending;
                }
            }
            let cell = std::mem::take(&mut this.open);
            this.cells.push_back(cell);
        }
        this.pump(cx);
        this.send_due(cx)?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        std::task::ready!(this.drain_link(cx))?;
        // Closed once the line has let the last byte go.
        if !this.open.is_empty() && this.cells.len() < STREAM_CELLS {
            let cell = std::mem::take(&mut this.open);
            this.cells.push_back(cell);
        }
        this.pump(cx);
        this.send_due(cx)?;
        if !this.out.is_empty() || !this.cells.is_empty() || !this.open.is_empty() {
            return Poll::Pending;
        }
        Pin::new(&mut this.inner).poll_close(cx)
    }
}

impl<S> Drop for Delayed<S> {
    fn drop(&mut self) {
        if let Some(uplink) = &self.uplink {
            uplink.leave_turns(self.id);
        }
    }
}

/// The wire bytes `bytes` of data cost over Tor written in one go and
/// flushed: whole cells of [`CELL`] wire bytes, each carrying up to
/// [`CELL_DATA`].
pub(crate) fn cells_of(bytes: u64) -> u64 {
    bytes.div_ceil(CELL_DATA as u64) * CELL as u64
}

/// A stream that counts what is written on it into a host's count: what
/// the host handed down to the uplink, for the Tor ceiling
/// ([`crate::ceiling`]). Over Tor (and on an Arti uplink) it counts wire
/// bytes, as Tor sends them: a cell of [`CELL`] wire bytes each time
/// [`CELL_DATA`] bytes fill one, and one more for the partial cell at each
/// flush (tor-proto `client/stream/data.rs`, `flush_buf`).
struct Written<S> {
    inner: S,
    count: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// It counts cells; the data bytes in the open one.
    cells: bool,
    open: u64,
    /// A test's what-if: a flush is held this long while a cell is open
    /// ([`MemoryUplink::holding_flushes`]), until when, and its timer.
    hold: Duration,
    flush_at: Option<tokio::time::Instant>,
    hold_timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> Written<S> {
    fn new(inner: S, count: std::sync::Arc<std::sync::atomic::AtomicU64>, cells: bool, hold: Duration) -> Self {
        Written { inner, count, cells, open: 0, hold, flush_at: None, hold_timer: None }
    }
}

impl<S: AsyncWrite + Unpin> Written<S> {
    /// Flushes the stream below now, the open cell counted as sent.
    fn flush_now(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        if r.is_ready() {
            if self.cells && self.open > 0 {
                self.count.fetch_add(CELL as u64, std::sync::atomic::Ordering::Relaxed);
            }
            self.open = 0;
            self.flush_at = None;
        }
        r
    }

    /// A held flush whose time has come goes now.
    fn flush_due(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        let Some(at) = self.flush_at else { return Ok(()) };
        if tokio::time::Instant::now() >= at {
            if let Poll::Ready(Err(e)) = self.flush_now(cx) {
                return Err(e);
            }
        } else {
            let _ = wait_on::<()>(&mut self.hold_timer, at, cx);
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for Written<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        this.flush_due(cx)?;
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Written<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        this.flush_due(cx)?;
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            let n = *n as u64;
            if this.cells {
                this.open += n;
                let full = this.open / CELL_DATA as u64;
                this.open %= CELL_DATA as u64;
                this.count.fetch_add(full * CELL as u64, std::sync::atomic::Ordering::Relaxed);
            } else {
                this.count.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            }
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.hold.is_zero() || this.open == 0 {
            return this.flush_now(cx);
        }
        // The what-if: the flush waits, the open cell taking what comes.
        let at = *this.flush_at.get_or_insert_with(|| tokio::time::Instant::now() + this.hold);
        if tokio::time::Instant::now() >= at {
            return this.flush_now(cx);
        }
        let _ = wait_on::<()>(&mut this.hold_timer, at, cx);
        Poll::Ready(Ok(()))
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        if this.open > 0 {
            std::task::ready!(this.flush_now(cx))?;
        }
        Pin::new(&mut this.inner).poll_close(cx)
    }
}

/// Build the stack for `kind`; `latency` slows the memory transport's reads,
/// `uplink` its writes, `link` each connection and `stall` pauses them all
/// (tests; none for no limit).
/// The memory and Tor streams count the bytes written on them into `wire`
/// (clearnet ones don't: no ceiling runs there). Every connection's streams
/// count what they carry, by protocol, into `traffic` ([`crate::traffic`]).
// The link (the chain's delivery test), the stall (p2p-peers) and the wire
// count (the Tor ceiling) met here at the merges: each the host's own.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build(
    key: &Keypair,
    kind: &TransportKind,
    quic: bool,
    latency: Duration,
    uplink: Option<MemoryUplink>,
    link: Option<MemoryLink>,
    stall: Option<MemoryStall>,
    wss: Option<&crate::wss::WssServer>,
    wire: std::sync::Arc<std::sync::atomic::AtomicU64>,
    traffic: std::sync::Arc<crate::traffic::Traffic>,
) -> Result<Built, HostError> {
    let local = key.public().to_peer_id();
    let (relay_transport, relay_client) = relay::client::new(local);
    let mux = mux_for(kind);
    // Not tallied: its bytes ride its relay's connection, which is.
    let relay = secure(relay_transport, key, UPGRADE_TIMEOUT, mux.relayed.clone(), None)?;
    #[cfg(feature = "tor")]
    let mut onion_services = Vec::new();
    #[cfg_attr(not(feature = "tor"), allow(unused_mut))]
    let mut onion_addrs = Vec::new();

    let base = match kind {
        TransportKind::Memory if latency.is_zero() && uplink.is_none() && link.is_none() && stall.is_none() => {
            let wire = wire.clone();
            secure(
                MemoryTransport::default()
                    .map(move |inner, _| Written::new(inner, wire.clone(), false, Duration::ZERO)),
                key,
                UPGRADE_TIMEOUT,
                mux.own.clone(),
                Some(traffic.clone()),
            )?
        }
        TransportKind::Memory => {
            let wire = wire.clone();
            let (cells, hold) = uplink.as_ref().map_or((false, Duration::ZERO), |u| (u.carries_cells(), u.hold));
            secure(
                MemoryTransport::default().map(move |s, point| {
                    let remote = match point {
                        libp2p::core::ConnectedPoint::Dialer { address, .. } => address,
                        libp2p::core::ConnectedPoint::Listener { send_back_addr, .. } => send_back_addr,
                    };
                    let delayed = Delayed::new(s, latency, uplink.clone(), stall.clone(), link.clone(), remote);
                    Written::new(delayed, wire.clone(), cells, hold)
                }),
                key,
                UPGRADE_TIMEOUT,
                mux.own.clone(),
                Some(traffic.clone()),
            )?
        }
        TransportKind::Clearnet => clearnet(key, quic, wss, &traffic, &mux.own)?,
        #[cfg(feature = "tor")]
        TransportKind::Tor { tor, onion } => {
            let mut t = TorTransport::new(tor, DialPolicy::AllTcp);
            if let Some(o) = onion {
                let (addr, svc) = t.add_onion_service(o).map_err(HostError::Tor)?;
                onion_addrs.push(addr);
                onion_services.push(svc);
            }
            let wire = wire.clone();
            secure(
                t.map(move |inner, _| Written::new(inner, wire.clone(), true, Duration::ZERO)),
                key,
                TOR_UPGRADE_TIMEOUT,
                mux.own.clone(),
                Some(traffic.clone()),
            )?
        }
        #[cfg(feature = "tor")]
        TransportKind::ClearnetAndOnion { tor, onion } => {
            let mut t = TorTransport::new(tor, DialPolicy::OnionOnly);
            if let Some(o) = onion {
                let (addr, svc) = t.add_onion_service(o).map_err(HostError::Tor)?;
                onion_addrs.push(addr);
                onion_services.push(svc);
            }
            // A rack's onion connections ride Tor, as a home's: its homes'
            // links cost them cells both ways.
            either(
                secure(t, key, TOR_UPGRADE_TIMEOUT, mux.onion.clone(), Some(traffic.clone()))?,
                clearnet(key, quic, wss, &traffic, &mux.own)?,
            )
        }
        TransportKind::RelayFallback { relays } => {
            check_relays(relays)?;
            RelayOnly::new(clearnet(key, quic, wss, &traffic, &mux.own)?, relays).boxed()
        }
    };
    let transport = either(base, relay)
        .map(move |(peer, muxer), _| {
            (peer, StreamMuxerBox::new(crate::traffic::CountingMuxer::new(muxer, traffic.clone())))
        })
        .boxed();
    Ok(Built {
        transport,
        relay_client,
        onion_addrs,
        #[cfg(feature = "tor")]
        onion_services,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::core::transport::PortUse;
    use libp2p::core::Endpoint;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn p(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    #[test]
    fn websocket_size_limit_applies_with_and_without_a_listener() {
        let server = crate::wss::WssServer::self_signed().unwrap();
        for wss in [Some(&server), None] {
            let ws = websocket_transport(MemoryTransport::default(), wss).unwrap();
            assert_eq!(ws.max_data_size(), 1024 * 1024);
        }
    }

    #[test]
    fn quic_receive_budgets_apply_to_the_transport_config() {
        let config = quic_config(&Keypair::generate_ed25519());
        assert_eq!(config.max_stream_data, 256 * 1024);
        assert_eq!(config.max_connection_data, 512 * 1024);
        assert_eq!(config.max_concurrent_stream_limit, 128);
    }

    /// A transport that counts the dials and listens that reach it.
    #[derive(Default, Clone)]
    struct Counting(Arc<AtomicUsize>);

    impl Transport for Counting {
        type Output = ();
        type Error = std::io::Error;
        type ListenerUpgrade = futures::future::Ready<Result<(), std::io::Error>>;
        type Dial = futures::future::Ready<Result<(), std::io::Error>>;

        fn listen_on(&mut self, _: ListenerId, _: Multiaddr) -> Result<(), TransportError<Self::Error>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
        fn remove_listener(&mut self, _: ListenerId) -> bool {
            false
        }
        fn dial(&mut self, _: Multiaddr, _: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(futures::future::ready(Ok(())))
        }
        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
            Poll::Pending
        }
    }

    #[test]
    fn relay_fallback_dials_only_the_named_relays() {
        let relay = PeerId::random();
        let other = PeerId::random();
        let relays = [
            p(&format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}")),
            p(&format!("/dns4/relay.example/tcp/4001/p2p/{relay}")),
        ];
        check_relays(&relays).unwrap();
        let counter = Counting::default();
        let mut t = RelayOnly::new(counter.clone(), &relays);
        let opts = DialOpts { role: Endpoint::Dialer, port_use: PortUse::New };

        for ok in [
            "/ip4/192.0.2.7/tcp/4001".to_string(),
            format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}"),
            format!("/dns4/relay.example/tcp/4001/p2p/{relay}"),
        ] {
            assert!(t.dial(p(&ok), opts).is_ok(), "{ok}");
        }
        assert_eq!(counter.0.load(Ordering::Relaxed), 3);
        for refused in [
            // Another peer, by IP, by name, or claiming the relay's address.
            format!("/ip4/192.0.2.8/tcp/4001/p2p/{other}"),
            format!("/dns4/peer.example/tcp/4001/p2p/{other}"),
            format!("/ip4/192.0.2.7/tcp/4001/p2p/{other}"),
            "/ip4/192.0.2.7/tcp/4002".to_string(),
            "/ip4/192.0.2.7/udp/4001/quic-v1".to_string(),
            format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{other}"),
            "/dns4/relay.example/tcp/4001".to_string() + "/ws",
        ] {
            assert!(matches!(t.dial(p(&refused), opts), Err(TransportError::MultiaddrNotSupported(_))), "{refused}");
        }
        assert!(t.listen_on(ListenerId::next(), p("/ip4/0.0.0.0/tcp/4001")).is_err());
        // Nothing refused reached the stack below: no socket, no lookup.
        assert_eq!(counter.0.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn relays_must_name_their_peer() {
        let relay = PeerId::random();
        assert!(check_relays(&[]).is_err());
        assert!(check_relays(&[p("/ip4/192.0.2.7/tcp/4001")]).is_err());
        assert!(check_relays(&[p(&format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}/p2p-circuit"))]).is_err());
        let peer = PeerId::random();
        let r = p(&format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}"));
        assert_eq!(
            circuits_to(peer, std::slice::from_ref(&r)),
            vec![p(&format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{peer}"))]
        );
    }

    /// The throttle shapes bytes, not write calls: two writers on clones of
    /// one uplink together get their bytes through at its rate, from an
    /// empty bucket, each write taking what the bucket holds.
    #[tokio::test]
    async fn the_memory_uplink_takes_bytes_at_its_rate_for_every_writer() {
        use futures::AsyncWriteExt;
        let uplink = MemoryUplink::new(100_000);
        let started = tokio::time::Instant::now();
        let mut one = Delayed::new(
            futures::io::Cursor::new(Vec::new()),
            Duration::ZERO,
            Some(uplink.clone()),
            None,
            None,
            Multiaddr::empty(),
        );
        let mut two = Delayed::new(
            futures::io::Cursor::new(Vec::new()),
            Duration::ZERO,
            Some(uplink.clone()),
            None,
            None,
            Multiaddr::empty(),
        );
        let (a, b) = tokio::join!(one.write_all(&[1; 30_000]), two.write_all(&[2; 30_000]));
        a.unwrap();
        b.unwrap();
        // 60,000 bytes at 100,000 B/s.
        let took = started.elapsed();
        assert!(took >= Duration::from_millis(550) && took < Duration::from_millis(1500), "{took:?}");
        assert_eq!(uplink.written(), 60_000);
        assert_eq!((one.inner.get_ref().len(), two.inner.get_ref().len()), (30_000, 30_000));
    }

    /// A writer that keeps when each byte reached it.
    #[derive(Default)]
    struct Stamped(Vec<(tokio::time::Instant, usize)>);

    impl AsyncWrite for Stamped {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            self.get_mut().0.push((tokio::time::Instant::now(), buf.len()));
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The two kinds of link. On a FIFO uplink a byte written on one
    /// connection leaves after every byte written before it on another:
    /// 100 bytes written after 20,000 at 100,000 B/s reach their peer
    /// 0.2 s on. On the bucket's they wait their turn only. A FIFO write
    /// is taken at once, and one past the line's depth waits for room.
    #[tokio::test(start_paused = true)]
    async fn a_fifo_uplink_sends_every_connections_bytes_in_one_line() {
        use futures::AsyncWriteExt;
        for (uplink, fifo) in [(MemoryUplink::fifo(100_000), true), (MemoryUplink::new(100_000), false)] {
            let start = tokio::time::Instant::now();
            let mut big =
                Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink.clone()), None, None, Multiaddr::empty());
            let mut small =
                Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink.clone()), None, None, Multiaddr::empty());
            let filling = tokio::spawn(async move {
                big.write_all(&[1; 20_000]).await.unwrap();
                big.close().await.unwrap();
                big
            });
            tokio::time::sleep(Duration::from_millis(1)).await;
            small.write_all(&[2; 100]).await.unwrap();
            small.close().await.unwrap();
            let reached = small.inner.0.last().unwrap().0 - start;
            let big = filling.await.unwrap();
            assert_eq!(big.inner.0.iter().map(|(_, n)| n).sum::<usize>(), 20_000);
            if fifo {
                assert!(reached >= Duration::from_millis(200), "behind the line: {reached:?}");
            } else {
                assert!(reached < Duration::from_millis(50), "its own turn: {reached:?}");
            }
        }
        // The line's depth, 2 s: at 1,000 B/s, 2,500 bytes are taken at
        // once and fill it 0.5 s past it; the write after them waits that.
        let uplink = MemoryUplink::fifo(1_000);
        let mut w =
            Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink.clone()), None, None, Multiaddr::empty());
        let start = tokio::time::Instant::now();
        w.write_all(&[3; 2_500]).await.unwrap();
        assert!(start.elapsed() < Duration::from_millis(10), "taken at once");
        w.write_all(&[3; 100]).await.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(450), "waited for room: {:?}", start.elapsed());
    }

    /// An Arti uplink: a connection's writes fill cells, and its stream
    /// queue takes 128 of them at once; below it the connections take turns
    /// a cell at a time into one line. At 10,000 wire bytes a second with a
    /// line 2,000 deep, 100 bytes written after a 60,000-byte backlog on
    /// another connection wait for the line (0.2 s) and one of the backlog's
    /// cells (0.05 s), not for the backlog (6 s). With a line 20,000 deep
    /// they wait 2 s. Every cell is 514 wire bytes: the backlog's 121 (its
    /// last one partial, closed at its close) and the 100 bytes' one.
    #[tokio::test(start_paused = true)]
    async fn an_arti_uplink_takes_turns_a_cell_at_a_time_into_one_line() {
        use futures::AsyncWriteExt;
        for (depth, least, most) in [(2_000, 200, 330), (20_000, 2_000, 2_160)] {
            let uplink = MemoryUplink::arti(10_000, depth);
            let start = tokio::time::Instant::now();
            let mut big =
                Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink.clone()), None, None, Multiaddr::empty());
            let mut small =
                Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink.clone()), None, None, Multiaddr::empty());
            big.write_all(&[1; 60_000]).await.unwrap();
            assert!(start.elapsed() < Duration::from_millis(10), "its stream's queue took it at once");
            let filling = tokio::spawn(async move {
                big.close().await.unwrap();
                big
            });
            tokio::time::sleep(Duration::from_millis(1)).await;
            small.write_all(&[2; 100]).await.unwrap();
            small.close().await.unwrap();
            let reached = small.inner.0.last().unwrap().0 - start;
            assert!(
                reached >= Duration::from_millis(least) && reached <= Duration::from_millis(most),
                "depth {depth}: {reached:?}"
            );
            let big = filling.await.unwrap();
            assert_eq!(big.inner.0.iter().map(|(_, n)| n).sum::<usize>(), 60_000);
            assert!(big.inner.0.last().unwrap().0 - start >= Duration::from_millis(6_200));
            assert_eq!(uplink.written(), (121 + 1) * CELL as u64);
        }
        // A line of three cells: the stream's queue (128), the line (3) and
        // the open cell take 132 cells' data at once; 2 more wait for the
        // line to take two cells, 51.4 ms each.
        let uplink = MemoryUplink::arti(10_000, 3 * CELL);
        let mut w = Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink), None, None, Multiaddr::empty());
        let start = tokio::time::Instant::now();
        w.write_all(&vec![3; (STREAM_CELLS + 3 + 1 + 2) * CELL_DATA]).await.unwrap();
        let waited = start.elapsed();
        assert!(waited >= Duration::from_millis(95) && waited <= Duration::from_millis(130), "{waited:?}");
    }

    /// An Arti uplink charges a whole cell for every flush, however little
    /// it carries: ten 10-byte writes, each flushed, are ten cells (5,140
    /// wire bytes); ten unflushed, then one flush, are one. Cells are never
    /// merged, behind a backlog either.
    #[tokio::test(start_paused = true)]
    async fn an_arti_uplink_charges_a_whole_cell_a_flush() {
        use futures::AsyncWriteExt;
        let uplink = MemoryUplink::arti(10_000, 100_000);
        let mut w =
            Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink.clone()), None, None, Multiaddr::empty());
        for _ in 0..10 {
            w.write_all(&[4; 10]).await.unwrap();
            w.flush().await.unwrap();
        }
        assert_eq!(uplink.written(), 10 * CELL as u64);
        for _ in 0..10 {
            w.write_all(&[5; 10]).await.unwrap();
        }
        w.flush().await.unwrap();
        assert_eq!(uplink.written(), 11 * CELL as u64);
        w.close().await.unwrap();
        assert_eq!(w.inner.0.iter().map(|(_, n)| n).sum::<usize>(), 200);
    }

    /// Over Tor the host's count is in wire bytes, as Tor sends them: a cell
    /// each time 498 bytes fill one, and one for the partial cell at each
    /// flush. Three 10-byte writes, each flushed, are 3 cells; 1,000 bytes
    /// and a flush are 3 (two full, one partial). Held flushes (the
    /// what-if) let the three writes share one cell, sent when the hold
    /// ends.
    #[tokio::test(start_paused = true)]
    async fn written_counts_cells_and_a_held_flush_shares_one() {
        use futures::AsyncWriteExt;
        let count = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let read = |c: &std::sync::Arc<std::sync::atomic::AtomicU64>| c.load(std::sync::atomic::Ordering::Relaxed);
        let mut w = Written::new(Stamped::default(), count.clone(), true, Duration::ZERO);
        for _ in 0..3 {
            w.write_all(&[1; 10]).await.unwrap();
            w.flush().await.unwrap();
        }
        assert_eq!(read(&count), 3 * CELL as u64);
        w.write_all(&[1; 1_000]).await.unwrap();
        w.flush().await.unwrap();
        assert_eq!(read(&count), 6 * CELL as u64);
        // Bytes, not cells, where the link isn't Tor's.
        let bytes = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut b = Written::new(Stamped::default(), bytes.clone(), false, Duration::ZERO);
        b.write_all(&[1; 10]).await.unwrap();
        b.flush().await.unwrap();
        assert_eq!(read(&bytes), 10);
        // Held 25 ms: three flushed writes in 10 ms share a cell.
        let held = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let mut h = Written::new(Stamped::default(), held.clone(), true, Duration::from_millis(25));
        for _ in 0..3 {
            h.write_all(&[1; 10]).await.unwrap();
            h.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(read(&held), 0, "held");
        tokio::time::sleep(Duration::from_millis(20)).await;
        h.flush().await.unwrap();
        assert_eq!(read(&held), CELL as u64, "one cell for the three");
    }

    /// An Arti uplink's turns go round: two connections with 20,000 bytes
    /// each (41 cells, the last partial), at 10,000 wire bytes a second,
    /// take a cell each in turn. The first fills the empty line (3 cells)
    /// before the second comes, so they finish within that and a cell of
    /// each other, about 4.2 s on; with the line to one of them in turn, it
    /// would finish at 2.1 s.
    #[tokio::test(start_paused = true)]
    async fn an_arti_uplinks_backlogs_take_turns() {
        use futures::AsyncWriteExt;
        let uplink = MemoryUplink::arti(10_000, 2_000);
        let start = tokio::time::Instant::now();
        let writers = (0..2).map(|_| {
            let mut w =
                Delayed::new(Stamped::default(), Duration::ZERO, Some(uplink.clone()), None, None, Multiaddr::empty());
            tokio::spawn(async move {
                w.write_all(&[1; 20_000]).await.unwrap();
                w.close().await.unwrap();
                w.inner.0.last().unwrap().0 - start
            })
        });
        let done: Vec<Duration> = futures::future::try_join_all(writers).await.unwrap();
        let (first, last) = (done.iter().min().unwrap(), done.iter().max().unwrap());
        assert!(*first >= Duration::from_millis(3_700), "{done:?}");
        assert!(*last - *first <= Duration::from_millis(260), "{done:?}");
    }

    /// A memory link holds each chunk for the time its draw gives that
    /// chunk's size, adds the read rate, and keeps bytes in order: a chunk
    /// given a short time still shows after the bytes ahead of it.
    #[test]
    fn a_memory_link_holds_each_chunk_its_time_and_keeps_bytes_in_order() {
        let draw = |n: usize| if n >= 1_000 { Duration::from_secs(2) } else { Duration::from_millis(100) };
        let mut link = Burst::default();
        let t = tokio::time::Instant::now();
        // A small chunk, its 100 ms; at 1,000 B/s its 10 bytes add 10 ms.
        assert_eq!(link.shows(t, 10, &draw, Some(1_000.0)), t + Duration::from_millis(110));
        // A large one, its 2 s and a second of bytes.
        let next = t + Duration::from_millis(1);
        assert_eq!(link.shows(next, 1_000, &draw, Some(1_000.0)), next + Duration::from_secs(3));
        // A small one after it waits for it.
        let later = t + Duration::from_millis(50);
        assert_eq!(link.shows(later, 1, &draw, None), next + Duration::from_secs(3));
        // Once the line is clear, its own time.
        let much_later = t + Duration::from_secs(10);
        assert_eq!(link.shows(much_later, 1, &draw, None), much_later + Duration::from_millis(100));
    }
}
