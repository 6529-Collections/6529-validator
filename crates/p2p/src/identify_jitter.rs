//! Identify's periodic request, spread over its interval. libp2p-identify
//! 0.48 asks a new connection's peer at once and then every interval (5
//! minutes), its timer reset each time it fires: connections that opened
//! together, as at a host's start or after the network came back, ask
//! together at every interval for as long as they stay up. [`Jittered`]
//! holds each connection's periodic requests, from the second on, by a
//! delay of the connection's own, uniform over the interval. The first
//! request still goes at once, and pushes (this host's own changes) and
//! answers (to the peer's requests) are never held. A retry after a failed
//! request is held the same way: identify sets its timer to the interval
//! at the failure, so the retry comes the interval and the delay later.
//!
//! This spreads the requests a host sends. A home's upload burst is mostly
//! its answers (about 1 KB each, against about 100 B for a request), and
//! when those go is up to the peers that ask: a home on this release with
//! rc.15 peers still answers them all at once every 5 minutes. The cure
//! reaches a home's upload only as its peers update.

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
#[cfg(test)]
use std::hash::{DefaultHasher, Hash, Hasher};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::FutureExt;
use futures_timer::Delay;
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::UpgradeInfo;
use libp2p::core::Endpoint;
use libp2p::identify;
use libp2p::swarm::handler::ConnectionEvent;
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionHandlerEvent, ConnectionId, FromSwarm, NetworkBehaviour,
    SubstreamProtocol, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

/// Identify's connection handler.
type Inner = <identify::Behaviour as NetworkBehaviour>::ConnectionHandler;
/// What it opens a stream with: its request, or a push.
type Outbound = <Inner as ConnectionHandler>::OutboundProtocol;

/// Identify, with each connection's periodic requests held by a delay of
/// its own (the module's doc).
pub(crate) struct Jittered {
    inner: identify::Behaviour,
    interval: Duration,
    /// Where the delays come from.
    source: Source,
    /// Connections established so far: each delay hashes its number.
    opened: u64,
}

/// Where a connection's delay comes from.
enum Source {
    /// Hash keys drawn once for the behaviour.
    Random(RandomState),
    /// Tests: a seed, for delays that come out the same each run.
    #[cfg(test)]
    Seeded(u64),
    /// Tests: every connection's delay.
    #[cfg(test)]
    Fixed(Duration),
}

impl Jittered {
    /// `inner`, whose periodic request comes every `interval`.
    pub(crate) fn new(inner: identify::Behaviour, interval: Duration) -> Self {
        Self { inner, interval, source: Source::Random(RandomState::new()), opened: 0 }
    }

    /// Tests: every connection held by `delay`.
    #[cfg(test)]
    fn with_delay(inner: identify::Behaviour, interval: Duration, delay: Duration) -> Self {
        Self { inner, interval, source: Source::Fixed(delay), opened: 0 }
    }

    /// Tests: the delays drawn as [`Jittered::new`] draws them, from `seed`.
    #[cfg(test)]
    fn seeded(inner: identify::Behaviour, interval: Duration, seed: u64) -> Self {
        Self { inner, interval, source: Source::Seeded(seed), opened: 0 }
    }

    /// Identify itself.
    #[cfg(test)]
    fn inner_mut(&mut self) -> &mut identify::Behaviour {
        &mut self.inner
    }

    /// A new connection's delay: uniform over [0, interval), from a hash of
    /// the connection's number under the behaviour's keys.
    fn delay(&mut self) -> Duration {
        self.opened += 1;
        let r = match &self.source {
            Source::Random(keys) => keys.hash_one(self.opened),
            #[cfg(test)]
            Source::Seeded(seed) => {
                let mut h = DefaultHasher::new();
                (seed, self.opened).hash(&mut h);
                h.finish()
            }
            #[cfg(test)]
            Source::Fixed(d) => return *d,
        };
        self.interval.mul_f64(r as f64 / (u64::MAX as f64 + 1.0))
    }
}

impl NetworkBehaviour for Jittered {
    type ConnectionHandler = Handler;
    type ToSwarm = identify::Event;

    fn handle_pending_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        self.inner.handle_pending_inbound_connection(connection_id, local_addr, remote_addr)
    }

    fn handle_established_inbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        local_addr: &Multiaddr,
        remote_addr: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let inner = self.inner.handle_established_inbound_connection(connection_id, peer, local_addr, remote_addr)?;
        Ok(Handler::new(inner, self.delay()))
    }

    fn handle_pending_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        maybe_peer: Option<PeerId>,
        addresses: &[Multiaddr],
        effective_role: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        self.inner.handle_pending_outbound_connection(connection_id, maybe_peer, addresses, effective_role)
    }

    fn handle_established_outbound_connection(
        &mut self,
        connection_id: ConnectionId,
        peer: PeerId,
        addr: &Multiaddr,
        role_override: Endpoint,
        port_use: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        let inner =
            self.inner.handle_established_outbound_connection(connection_id, peer, addr, role_override, port_use)?;
        Ok(Handler::new(inner, self.delay()))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        self.inner.on_swarm_event(event)
    }

    fn on_connection_handler_event(
        &mut self,
        peer_id: PeerId,
        connection_id: ConnectionId,
        event: THandlerOutEvent<Self>,
    ) {
        self.inner.on_connection_handler_event(peer_id, connection_id, event)
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.inner.poll(cx)
    }
}

/// Identify's handler, its periodic requests from the second on held by
/// `delay`.
pub(crate) struct Handler {
    inner: Inner,
    delay: Duration,
    /// The first request went.
    asked: bool,
    /// A request held, and when it goes.
    held: Option<(Delay, SubstreamProtocol<Outbound, ()>)>,
}

impl Handler {
    fn new(inner: Inner, delay: Duration) -> Self {
        Self { inner, delay, asked: false, held: None }
    }
}

/// Whether `protocol` opens identify's request (else a push).
fn is_request(protocol: &SubstreamProtocol<Outbound, ()>) -> bool {
    protocol.upgrade().protocol_info().into_iter().any(|p| AsRef::<str>::as_ref(&p) == identify::PROTOCOL_NAME.as_ref())
}

impl ConnectionHandler for Handler {
    type FromBehaviour = <Inner as ConnectionHandler>::FromBehaviour;
    type ToBehaviour = <Inner as ConnectionHandler>::ToBehaviour;
    type InboundProtocol = <Inner as ConnectionHandler>::InboundProtocol;
    type OutboundProtocol = Outbound;
    type InboundOpenInfo = <Inner as ConnectionHandler>::InboundOpenInfo;
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol, Self::InboundOpenInfo> {
        self.inner.listen_protocol()
    }

    fn connection_keep_alive(&self) -> bool {
        self.inner.connection_keep_alive()
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ConnectionHandlerEvent<Outbound, (), Self::ToBehaviour>> {
        if let Some((timer, _)) = self.held.as_mut() {
            if timer.poll_unpin(cx).is_ready() {
                let (_, protocol) = self.held.take().expect("held");
                return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol });
            }
        }
        loop {
            match self.inner.poll(cx) {
                Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol }) if is_request(&protocol) => {
                    if !self.asked || self.delay.is_zero() {
                        self.asked = true;
                        return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol });
                    }
                    let mut timer = Delay::new(self.delay);
                    if timer.poll_unpin(cx).is_ready() {
                        return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol });
                    }
                    // One held at a time: an earlier one (only if the delay
                    // came near the interval) goes now.
                    if let Some((_, earlier)) = self.held.replace((timer, protocol)) {
                        return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol: earlier });
                    }
                }
                other => return other,
            }
        }
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Option<Self::ToBehaviour>> {
        self.inner.poll_close(cx)
    }

    fn on_behaviour_event(&mut self, event: Self::FromBehaviour) {
        self.inner.on_behaviour_event(event)
    }

    fn on_connection_event(
        &mut self,
        event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol, Self::InboundOpenInfo, ()>,
    ) {
        self.inner.on_connection_event(event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::identity::Keypair;
    use libp2p::multiaddr::Protocol;
    use libp2p::swarm::{self, Swarm, SwarmEvent};
    use libp2p::{noise, yamux, Transport};
    use tokio::time::Instant;

    const INTERVAL: Duration = Duration::from_secs(2);
    const DELAY: Duration = Duration::from_millis(1500);

    fn swarm<B: NetworkBehaviour + Send>(key: Keypair, behaviour: B) -> Swarm<B> {
        let transport = MemoryTransport::default()
            .upgrade(Version::V1Lazy)
            .authenticate(noise::Config::new(&key).unwrap())
            .multiplex(yamux::Config::default())
            .boxed();
        let id = key.public().to_peer_id();
        let cfg = swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(60));
        Swarm::new(transport, behaviour, id, cfg)
    }

    fn identify(key: &Keypair, interval: Duration) -> identify::Behaviour {
        identify::Behaviour::new(identify::Config::new("/test/1".into(), key.public()).with_interval(interval))
    }

    fn jittered() -> Jittered {
        let key = Keypair::generate_ed25519();
        Jittered::with_delay(identify(&key, INTERVAL), INTERVAL, DELAY)
    }

    /// Host A's identify events, by their time since its connection to B.
    #[derive(Debug, PartialEq)]
    enum Seen {
        /// B's answer to A's request came.
        Answered,
        /// A answered B's request.
        Answering,
        /// A's push went.
        Pushed,
    }

    /// Host A on `behaviour` dials B (plain identify, asking every
    /// `b_interval`), runs for `run`, and pushes to B at `push_at`.
    async fn timeline<A>(
        behaviour: A,
        push: impl Fn(&mut A, PeerId),
        b_interval: Duration,
        run: Duration,
        push_at: Option<Duration>,
    ) -> Vec<(Duration, Seen)>
    where
        A: NetworkBehaviour<ToSwarm = identify::Event> + Send,
    {
        let (ka, kb) = (Keypair::generate_ed25519(), Keypair::generate_ed25519());
        let mut a = swarm(ka, behaviour);
        let mut b = swarm(kb.clone(), identify(&kb, b_interval));
        let port = RandomState::new().hash_one(0u8) | 1;
        let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
        b.listen_on(addr.clone()).unwrap();
        let b_id = *b.local_peer_id();
        a.dial(addr.with(Protocol::P2p(b_id))).unwrap();
        let (mut since, mut seen, mut pushed) = (None::<Instant>, Vec::new(), push_at.is_none());
        let give_up = Instant::now() + run + Duration::from_secs(10);
        loop {
            let push_due = since.zip(push_at).map_or(give_up, |(t, d)| t + d);
            let end = since.map_or(give_up, |t| t + run);
            tokio::select! {
                e = a.select_next_some() => {
                    // The time the event came, not the loop's turn.
                    let at = since.map_or(Duration::ZERO, |t| t.elapsed());
                    match e {
                        SwarmEvent::ConnectionEstablished { .. } => since = Some(Instant::now()),
                        SwarmEvent::Behaviour(identify::Event::Received { .. }) => seen.push((at, Seen::Answered)),
                        SwarmEvent::Behaviour(identify::Event::Sent { .. }) => seen.push((at, Seen::Answering)),
                        SwarmEvent::Behaviour(identify::Event::Pushed { .. }) => seen.push((at, Seen::Pushed)),
                        _ => {}
                    }
                }
                _ = b.select_next_some() => {}
                _ = tokio::time::sleep_until(push_due), if !pushed => {
                    pushed = true;
                    push(a.behaviour_mut(), b_id);
                }
                _ = tokio::time::sleep_until(end) => break,
            }
        }
        assert!(since.is_some(), "connected");
        seen
    }

    fn times(seen: &[(Duration, Seen)], what: Seen) -> Vec<Duration> {
        seen.iter().filter(|(_, s)| *s == what).map(|(t, _)| *t).collect()
    }

    /// The host's own source (keys drawn once, a hash of each connection's
    /// number): 1,000 delays, all under the interval, all but a few
    /// distinct, and each tenth of the interval holding 60 to 140 of them
    /// (100 expected; one of the ten falls outside that about 3 times in
    /// 10,000).
    #[test]
    fn the_hosts_delays_spread_over_the_interval() {
        let key = Keypair::generate_ed25519();
        let mut j = Jittered::new(identify(&key, INTERVAL), INTERVAL);
        let delays: Vec<Duration> = (0..1000).map(|_| j.delay()).collect();
        assert!(delays.iter().all(|d| *d < INTERVAL), "under the interval");
        let distinct: std::collections::HashSet<Duration> = delays.iter().copied().collect();
        assert!(distinct.len() >= 990, "{} distinct", distinct.len());
        let mut tenths = [0u32; 10];
        for d in &delays {
            tenths[(d.as_secs_f64() / INTERVAL.as_secs_f64() * 10.0) as usize] += 1;
        }
        assert!(tenths.iter().all(|n| (60..=140).contains(n)), "{tenths:?}");
    }

    fn push_jittered(j: &mut Jittered, peer: PeerId) {
        j.inner_mut().push([peer]);
    }

    const MS: fn(u64) -> Duration = Duration::from_millis;

    /// A connection's first request goes at once, whatever its delay.
    #[tokio::test]
    async fn the_first_request_goes_at_once() {
        let seen = timeline(jittered(), push_jittered, Duration::from_secs(3600), MS(1000), None).await;
        let answered = times(&seen, Seen::Answered);
        assert!(answered.first().is_some_and(|t| *t < MS(500)), "{seen:?}");
    }

    /// From the second on, a connection's requests wait its delay: every
    /// interval, shifted by the delay. Plain identify asks at the interval
    /// itself (the must-fail), so connections that opened together ask
    /// together.
    #[tokio::test]
    async fn later_requests_wait_the_connections_delay() {
        let run = MS(6200);
        let seen = timeline(jittered(), push_jittered, Duration::from_secs(3600), run, None).await;
        let answered = times(&seen, Seen::Answered);
        assert_eq!(answered.len(), 3, "{seen:?}");
        let second = answered[1];
        assert!(second >= INTERVAL + DELAY - MS(100) && second < INTERVAL + DELAY + MS(600), "{seen:?}");
        let gap = answered[2] - second;
        assert!(gap > INTERVAL - MS(300) && gap < INTERVAL + MS(300), "{seen:?}");

        let key = Keypair::generate_ed25519();
        let plain = timeline(identify(&key, INTERVAL), |i, p| i.push([p]), Duration::from_secs(3600), run, None).await;
        let answered = times(&plain, Seen::Answered);
        assert!(answered.len() >= 3 && answered[1] < INTERVAL + MS(600), "plain identify: {plain:?}");
    }

    /// When each of 12 connections, dialled together, had its second
    /// request answered, from the dials' start, earliest first.
    async fn second_requests<A>(behaviour: A, run: Duration) -> Vec<Duration>
    where
        A: NetworkBehaviour<ToSwarm = identify::Event> + Send,
    {
        let mut a = swarm(Keypair::generate_ed25519(), behaviour);
        for _ in 0..12 {
            let kb = Keypair::generate_ed25519();
            let mut b = swarm(kb.clone(), identify(&kb, Duration::from_secs(3600)));
            let port = RandomState::new().hash_one(0u8) | 1;
            let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
            b.listen_on(addr.clone()).unwrap();
            let id = *b.local_peer_id();
            tokio::spawn(async move {
                loop {
                    b.select_next_some().await;
                }
            });
            a.dial(addr.with(Protocol::P2p(id))).unwrap();
        }
        let start = Instant::now();
        let mut answers: std::collections::HashMap<ConnectionId, Vec<Duration>> = Default::default();
        let end = start + run;
        loop {
            tokio::select! {
                e = a.select_next_some() => {
                    if let SwarmEvent::Behaviour(identify::Event::Received { connection_id, .. }) = e {
                        answers.entry(connection_id).or_default().push(start.elapsed());
                    }
                }
                _ = tokio::time::sleep_until(end) => break,
            }
        }
        assert_eq!(answers.len(), 12, "every connection answered: {answers:?}");
        let mut second: Vec<Duration> = answers.values().map(|t| *t.get(1).expect("a second answer")).collect();
        second.sort();
        second
    }

    /// Whether `times` are spread: over at least half the interval, and no
    /// more than 5 within any 100 ms. For 12 delays drawn uniformly over a
    /// 2 s interval (simulated, 200,000 draws), the span falls under half of
    /// it about 3 times in 1,000, and 6 within 100 ms about 1 in 1,000; at 4
    /// within 100 ms it would be about 1 in 7. Plain identify puts all 12
    /// within a few tens of ms.
    fn spread(times: &[Duration]) -> bool {
        let span = times[times.len() - 1] - times[0];
        let crowd = (0..times.len()).map(|i| times[i..].iter().take_while(|t| **t - times[i] < MS(100)).count()).max();
        span >= INTERVAL / 2 && crowd.unwrap_or(0) <= 5
    }

    /// The cure for the synchronised burst: 12 connections opened together
    /// ask the second time spread over the interval, with each delay drawn
    /// as the host draws it (seeded here, so each run draws the same).
    /// Plain identify (the must-fail) asks on all 12 within a few
    /// milliseconds.
    #[tokio::test]
    async fn connections_opened_together_ask_apart() {
        let run = INTERVAL * 2 + MS(800);
        for seed in [1, 2, 3] {
            let key = Keypair::generate_ed25519();
            let times = second_requests(Jittered::seeded(identify(&key, INTERVAL), INTERVAL, seed), run).await;
            assert!(spread(&times), "seed {seed}: {times:?}");
        }
        let key = Keypair::generate_ed25519();
        let plain = second_requests(identify(&key, INTERVAL), run).await;
        assert!(!spread(&plain), "plain identify asks together: {plain:?}");
        assert!(plain[11] - plain[0] < MS(300), "{plain:?}");
    }

    /// While a request is held, the host answers the peer at once and its
    /// push goes at once.
    #[tokio::test]
    async fn pushes_and_answers_are_never_held() {
        // A's second request is held from 2 s to 3.5 s; B asks again at
        // 2.5 s, and A pushes at 2.6 s.
        let push_at = MS(2600);
        let seen = timeline(jittered(), push_jittered, MS(2500), MS(4000), Some(push_at)).await;
        let held_until = INTERVAL + DELAY;
        let answering = times(&seen, Seen::Answering);
        assert!(
            answering.iter().any(|t| *t > INTERVAL && *t < held_until - MS(300)),
            "answered B in the hold: {seen:?}"
        );
        let pushed = times(&seen, Seen::Pushed);
        assert!(pushed.first().is_some_and(|t| *t >= push_at && *t < push_at + MS(400)), "pushed at once: {seen:?}");
        let answered = times(&seen, Seen::Answered);
        assert!(answered.iter().any(|t| *t >= held_until - MS(100)), "the held request went after: {seen:?}");
    }
}
