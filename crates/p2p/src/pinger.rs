//! The host's pings on `/ipfs/ping/1.0.0`: libp2p-ping 0.48's behaviour,
//! handler and wire protocol, copied, with one addition, a ping on command
//! for the delay probe ([`crate::probe`]).
//!
//! As libp2p-ping: every connection is pinged on one outbound stream, every
//! [`Config::interval`] (15 s), each ping 32 bytes echoed back within
//! [`Config::timeout`]; a peer's pings are answered on its inbound stream;
//! a peer that doesn't speak the protocol is reported once, then left
//! alone. Only these pings' failures count toward a broken connection
//! (`HostConfig::broken_after_ping_failures`), as before.
//!
//! Added: [`Behaviour::probe`] pings one connection at once, on the same
//! stream, after any ping in flight. Its result comes back marked as a
//! probe: a delay reading, never a failure, whether it came back late or
//! not at all. Every ping is timed from before its bytes are written
//! (libp2p-ping times from after the flush). The two read the same queue:
//! yamux ends a stream's flush once the frame is in its command channel, so
//! the wait comes after it, and the echo carries it. Timed from before the
//! write, a ping that has to wait to be written counts that too. The wire
//! is libp2p-ping's: any peer answers our probes, and we answer its pings.

use std::collections::VecDeque;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures::future::{BoxFuture, Either};
use futures::prelude::*;
use futures_timer::Delay;
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::ReadyUpgrade;
use libp2p::core::Endpoint;
use libp2p::swarm::handler::{ConnectionEvent, DialUpgradeError, FullyNegotiatedInbound, FullyNegotiatedOutbound};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId, FromSwarm, NetworkBehaviour,
    NotifyHandler, Stream, StreamProtocol, StreamUpgradeError, SubstreamProtocol, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

/// libp2p-ping's protocol.
pub const PROTOCOL_NAME: StreamProtocol = StreamProtocol::new("/ipfs/ping/1.0.0");
const PING_SIZE: usize = 32;

/// libp2p-ping's settings: a ping every `interval` on each connection, and
/// `timeout` for its echo; a probe's echo has `probe_timeout`, and one that
/// runs out reads as that long a delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    timeout: Duration,
    interval: Duration,
    probe_timeout: Duration,
}

impl Default for Config {
    /// libp2p-ping's 20 s and 15 s ([`crate::provisional::PING_INTERVAL`]);
    /// 5 s for a probe.
    fn default() -> Self {
        Config {
            timeout: Duration::from_secs(20),
            interval: crate::provisional::PING_INTERVAL,
            probe_timeout: Duration::from_secs(5),
        }
    }
}

/// How long opening a stream may take before it fails: libp2p-swarm 0.48's
/// default for every outbound stream (`SubstreamProtocol::new`), which the
/// pinger keeps. A ping after a failed one opens a new stream, and over a
/// connection that stalls (a Tor circuit that carries nothing and never
/// closes) its negotiation is what fails, after this long.
pub const STREAM_NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

impl Config {
    /// Other timings (tests).
    #[doc(hidden)]
    pub fn new(timeout: Duration, interval: Duration, probe_timeout: Duration) -> Self {
        Config { timeout, interval, probe_timeout }
    }

    /// These timings with pings every `interval`, counted from each echo (or
    /// failure) to the next ping.
    #[must_use]
    pub fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// The time from an echo, or a failure, to the next ping.
    pub fn interval(&self) -> Duration {
        self.interval
    }

    /// How long a ping waits for its echo.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// A probe's time limit: a probe that runs out reads as this long.
    pub fn probe_timeout(&self) -> Duration {
        self.probe_timeout
    }

    /// The earliest and the latest a connection that stalls is closed after
    /// its stall begins, when the host closes a connection at
    /// `broken_after` failures in a row (`HostConfig::broken_after_ping_failures`);
    /// `None` when it never does (0). A stall: the connection stays open and
    /// carries nothing, as a Tor circuit that hangs.
    ///
    /// The next ping goes within `interval` of the stall's start and fails
    /// at its `timeout`; the first failure in a row isn't reported. Its
    /// stream is gone, so the next ping, `interval` later, opens a new one,
    /// whose negotiation fails after [`STREAM_NEGOTIATION_TIMEOUT`]; each
    /// later one goes at once and fails the same way. So the host closes it
    /// `timeout + interval + broken_after x STREAM_NEGOTIATION_TIMEOUT` after
    /// the ping that first met the stall: with a stall that begins just
    /// before a ping, that is the earliest, and one `interval` more the
    /// latest. A circuit that ends (closed by Tor, or by the peer) closes
    /// its connection at once; only a stall waits for the pings.
    ///
    /// While the delay probe pings the connection ([`Behaviour::probe`],
    /// every 2 s over Tor), a stall closes sooner than the earliest here,
    /// never later. A probe that fails doesn't count, but the stream the
    /// next probe opens fails its negotiation as a ping's does, and that
    /// counts (`on_dial_upgrade_error`): the host closes the connection
    /// `probe_timeout + (broken_after + 1) x STREAM_NEGOTIATION_TIMEOUT`
    /// after the probe that first met the stall, plus the waits for the
    /// probes: with 3 and the 5 s probe timeout, 45 to 50 s after the stall
    /// begins. A ping already out when the stall began fails first and
    /// counts: then up to its `timeout + 2 s + broken_after x
    /// STREAM_NEGOTIATION_TIMEOUT`, 52 s at a 20 s timeout.
    pub fn closes_a_stall_within(&self, broken_after: u32) -> Option<(Duration, Duration)> {
        if broken_after == 0 {
            return None;
        }
        let earliest = self.timeout + self.interval + STREAM_NEGOTIATION_TIMEOUT * broken_after;
        Some((earliest, earliest + self.interval))
    }
}

/// Why a ping failed (libp2p-ping's).
#[derive(Debug)]
pub enum Failure {
    /// No echo within the timeout.
    Timeout,
    /// The peer doesn't speak the protocol.
    Unsupported,
    /// The stream failed.
    Other(io::Error),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Timeout => f.write_str("ping timeout"),
            Failure::Unsupported => f.write_str("ping protocol not supported"),
            Failure::Other(e) => write!(f, "ping error: {e}"),
        }
    }
}

impl std::error::Error for Failure {}

/// A ping's end on one connection.
#[derive(Debug)]
pub struct Event {
    /// The peer.
    pub peer: PeerId,
    /// The connection pinged.
    pub connection: ConnectionId,
    /// The round trip, timed from before the bytes were written, or why it
    /// failed.
    pub result: Result<Duration, Failure>,
    /// It was a probe ([`Behaviour::probe`]): a delay reading only.
    pub probe: bool,
}

/// The behaviour: libp2p-ping's, and [`Behaviour::probe`].
pub struct Behaviour {
    config: Config,
    events: VecDeque<ToSwarm<Event, ()>>,
}

impl Behaviour {
    /// With `config`.
    pub fn new(config: Config) -> Self {
        Behaviour { config, events: VecDeque::new() }
    }

    /// Pings `connection` of `peer` now, on its stream, after any ping in
    /// flight: its result comes back as a probe.
    pub fn probe(&mut self, peer: PeerId, connection: ConnectionId) {
        self.events.push_back(ToSwarm::NotifyHandler {
            peer_id: peer,
            handler: NotifyHandler::One(connection),
            event: (),
        });
    }
}

impl NetworkBehaviour for Behaviour {
    type ConnectionHandler = Handler;
    type ToSwarm = Event;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(Handler::new(self.config))
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(Handler::new(self.config))
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, connection: ConnectionId, ended: THandlerOutEvent<Self>) {
        let (result, probe) = ended;
        self.events.push_back(ToSwarm::GenerateEvent(Event { peer, connection, result, probe }));
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        match self.events.pop_front() {
            Some(e) => Poll::Ready(e),
            None => Poll::Pending,
        }
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}
}

/// libp2p-ping's handler, with a ping on command.
pub struct Handler {
    config: Config,
    interval: Delay,
    pending_errors: VecDeque<Failure>,
    failures: u32,
    outbound: Option<Outbound>,
    inbound: Option<BoxFuture<'static, io::Result<Stream>>>,
    unsupported: Option<bool>,
    /// A probe asked for, not yet started.
    probe_wanted: bool,
}

/// The outbound stream's state; a ping under way knows whether it is a
/// probe.
enum Outbound {
    OpenStream,
    Idle(Stream),
    Ping(BoxFuture<'static, Result<(Stream, Duration), Failure>>, bool),
}

impl Handler {
    fn new(config: Config) -> Self {
        Handler {
            config,
            interval: Delay::new(Duration::ZERO),
            pending_errors: VecDeque::with_capacity(2),
            failures: 0,
            outbound: None,
            inbound: None,
            unsupported: None,
            probe_wanted: false,
        }
    }

    fn on_dial_upgrade_error(
        &mut self,
        DialUpgradeError { error, .. }: DialUpgradeError<(), ReadyUpgrade<StreamProtocol>>,
    ) {
        self.outbound = None;
        self.interval.reset(Duration::ZERO);
        let error = match error {
            StreamUpgradeError::NegotiationFailed => {
                self.unsupported = Some(false);
                return;
            }
            StreamUpgradeError::Timeout => {
                Failure::Other(io::Error::new(io::ErrorKind::TimedOut, "ping protocol negotiation timed out"))
            }
            StreamUpgradeError::Apply(e) => match e {},
            StreamUpgradeError::Io(e) => Failure::Other(e),
        };
        self.pending_errors.push_front(error);
    }
}

impl ConnectionHandler for Handler {
    type FromBehaviour = ();
    type ToBehaviour = (Result<Duration, Failure>, bool);
    type InboundProtocol = ReadyUpgrade<StreamProtocol>;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type OutboundOpenInfo = ();
    type InboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<ReadyUpgrade<StreamProtocol>> {
        SubstreamProtocol::new(ReadyUpgrade::new(PROTOCOL_NAME), ())
    }

    fn on_behaviour_event(&mut self, (): ()) {
        self.probe_wanted = true;
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ConnectionHandlerEvent<ReadyUpgrade<StreamProtocol>, (), (Result<Duration, Failure>, bool)>> {
        match self.unsupported {
            Some(true) => return Poll::Pending,
            Some(false) => {
                self.unsupported = Some(true);
                return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour((Err(Failure::Unsupported), false)));
            }
            None => {}
        }
        if let Some(fut) = self.inbound.as_mut() {
            match fut.poll_unpin(cx) {
                Poll::Pending => {}
                Poll::Ready(Err(e)) => {
                    tracing::debug!("inbound ping error: {e}");
                    self.inbound = None;
                }
                Poll::Ready(Ok(stream)) => self.inbound = Some(recv_ping(stream).boxed()),
            }
        }
        loop {
            // As libp2p-ping: the first failure in a row passes unreported.
            if let Some(error) = self.pending_errors.pop_back() {
                self.failures += 1;
                if self.failures > 1 {
                    return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour((Err(error), false)));
                }
            }
            match self.outbound.take() {
                Some(Outbound::Ping(mut ping, probe)) => match ping.poll_unpin(cx) {
                    Poll::Pending => {
                        self.outbound = Some(Outbound::Ping(ping, probe));
                        break;
                    }
                    Poll::Ready(Ok((stream, rtt))) => {
                        if !probe {
                            self.failures = 0;
                            self.interval.reset(self.config.interval);
                        }
                        self.outbound = Some(Outbound::Idle(stream));
                        return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour((Ok(rtt), probe)));
                    }
                    Poll::Ready(Err(e)) if probe => {
                        // A delay reading only: the stream is opened again,
                        // and nothing counts toward a broken connection.
                        return Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour((Err(e), true)));
                    }
                    Poll::Ready(Err(e)) => {
                        self.interval.reset(self.config.interval);
                        self.pending_errors.push_front(e);
                    }
                },
                Some(Outbound::Idle(stream)) => {
                    if self.probe_wanted {
                        self.probe_wanted = false;
                        self.outbound =
                            Some(Outbound::Ping(send_ping(stream, self.config.probe_timeout).boxed(), true));
                        continue;
                    }
                    match self.interval.poll_unpin(cx) {
                        Poll::Pending => {
                            self.outbound = Some(Outbound::Idle(stream));
                            break;
                        }
                        Poll::Ready(()) => {
                            self.outbound = Some(Outbound::Ping(send_ping(stream, self.config.timeout).boxed(), false));
                        }
                    }
                }
                Some(Outbound::OpenStream) => {
                    self.outbound = Some(Outbound::OpenStream);
                    break;
                }
                None => {
                    if self.probe_wanted || self.interval.poll_unpin(cx).is_ready() {
                        self.outbound = Some(Outbound::OpenStream);
                        let protocol = SubstreamProtocol::new(ReadyUpgrade::new(PROTOCOL_NAME), ());
                        return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol });
                    }
                    break;
                }
            }
        }
        Poll::Pending
    }

    fn on_connection_event(&mut self, event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol>) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound { protocol: mut stream, .. }) => {
                stream.ignore_for_keep_alive();
                self.inbound = Some(recv_ping(stream).boxed());
            }
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound { protocol: mut stream, .. }) => {
                stream.ignore_for_keep_alive();
                // The stream opened for a probe carries it; else the
                // interval's ping, as libp2p-ping.
                let probe = std::mem::take(&mut self.probe_wanted);
                let timeout = if probe { self.config.probe_timeout } else { self.config.timeout };
                self.outbound = Some(Outbound::Ping(send_ping(stream, timeout).boxed(), probe));
            }
            ConnectionEvent::DialUpgradeError(e) => self.on_dial_upgrade_error(e),
            _ => {}
        }
    }
}

/// 32 bytes no peer can guess: hashed from the process's random hasher
/// keys and a count.
fn payload() -> [u8; PING_SIZE] {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let keys = std::collections::hash_map::RandomState::new();
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut out = [0u8; PING_SIZE];
    for (i, chunk) in out.chunks_mut(8).enumerate() {
        let mut h = keys.build_hasher();
        h.write_u64(n);
        h.write_usize(i);
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    out
}

/// One ping on `stream`, timed from before its bytes are written; `timeout`
/// for its echo.
async fn send_ping(mut stream: Stream, timeout: Duration) -> Result<(Stream, Duration), Failure> {
    let ping = async move {
        let sent = payload();
        let started = Instant::now();
        stream.write_all(&sent).await?;
        stream.flush().await?;
        let mut got = [0u8; PING_SIZE];
        stream.read_exact(&mut got).await?;
        if got != sent {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "ping payload mismatch"));
        }
        Ok((stream, started.elapsed()))
    };
    futures::pin_mut!(ping);
    match future::select(ping, Delay::new(timeout)).await {
        Either::Left((Ok(done), _)) => Ok(done),
        Either::Left((Err(e), _)) => Err(Failure::Other(e)),
        Either::Right(((), _)) => Err(Failure::Timeout),
    }
}

/// Answers one ping on `stream` (libp2p-ping's).
async fn recv_ping(mut stream: Stream) -> io::Result<Stream> {
    let mut got = [0u8; PING_SIZE];
    stream.read_exact(&mut got).await?;
    stream.write_all(&got).await?;
    stream.flush().await?;
    Ok(stream)
}
