//! A libp2p [`Transport`] over Arti: dials by Tor stream, listens on onion
//! services.
//!
//! Each dial is a fresh attempt in an isolation group of its own: for an
//! onion service, its own descriptor lookup, introduction and rendezvous
//! circuit. Arti keeps one connection attempt per service and isolation
//! group and makes every request in that group wait for it, through up to
//! six introduction and rendezvous attempts, each with timeouts estimated
//! from its circuit build times, so with one group per session a first
//! attempt that stalled held every redial for minutes (the rc.3 devnet: a
//! joiner's redials all waited on one attempt whose rendezvous never
//! completed; 6529's sentries logged one rendezvous from such a client in
//! five minutes, and only restarting the client helped). A libp2p
//! connection is also one Tor stream for its whole life, so the connection
//! that replaces one on a slow or stalled circuit never shares it.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use arti_client::config::onion_service::{OnionServiceConfig, OnionServiceConfigBuilder};
use arti_client::{DangerouslyIntoTorAddr, IntoTorAddr, StreamPrefs, TorAddr};
use futures::future::BoxFuture;
use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::Transport;
use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_hsservice::config::TokenBucketConfig;
use tor_proto::stream::IncomingStreamRequest;

use super::carry::CarriedStream;
use super::{OnionListen, OnionService, Tor, TorError};
use crate::onion::onion3_host;
use crate::provisional;

/// Which addresses the transport dials through Tor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialPolicy {
    /// Every TCP address: `/onion3`, `/dns*/../tcp`, `/ip*/../tcp`. Home
    /// validators dial everything this way. A `/dns` name is resolved by the
    /// exit relay, never locally; an IP literal goes to the exit as is.
    AllTcp,
    /// Only `/onion3` addresses; others are left to the clearnet transports.
    /// Rack validators use this beside TCP and QUIC.
    OnionOnly,
}

/// How long an onion connect may take before it is the service's failure:
/// below the dial's own time ([`crate::provisional::TOR_UPGRADE_TIMEOUT`],
/// noise and yamux included), so the dial ends with these words and not a
/// bare timeout.
pub(crate) const ONION_CONNECT_WAIT: Duration = Duration::from_secs(100);
const _: () = assert!(ONION_CONNECT_WAIT.as_secs() + 15 <= crate::provisional::TOR_UPGRADE_TIMEOUT.as_secs());

/// An onion connect, within `within`. Arti names a failing onion service in
/// its own words ("hidden service") when it gives up, but may still be
/// trying when the dial's time runs out; the bare timeout would then read
/// as this node's Tor failing (`FailKind::Timeout`, which can restart Tor).
/// A connect not done in time is the service's: the Bootstraps' side.
async fn onion_within<T>(
    within: Duration,
    connect: impl std::future::Future<Output = Result<T, arti_client::Error>>,
) -> Result<T, TorError> {
    match tokio::time::timeout(within, connect).await {
        Ok(r) => Ok(r?),
        Err(_) => {
            Err(TorError::OnionService(format!("no answer from the onion service within {} s", within.as_secs())))
        }
    }
}

/// Where a multiaddr points, for Arti.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
    /// An onion service or a DNS name, with its port.
    Host(String, u16),
    /// An IP literal and port.
    Ip(SocketAddr),
}

impl Target {
    fn tor_addr(&self) -> Result<TorAddr, TorError> {
        match self {
            Target::Host(h, p) => (h.as_str(), *p).into_tor_addr(),
            // Dangerous only in the sense that the caller may have resolved
            // the name itself; a literal from a multiaddr was never resolved
            // by this node.
            Target::Ip(sa) => sa.into_tor_addr_dangerously(),
        }
        .map_err(|e| TorError::Address(e.to_string()))
    }
}

/// Parse a dialable target. Only an optional trailing `/p2p/<id>` may follow
/// the TCP part; relay circuits, QUIC and websockets are not Tor's.
fn parse_target(addr: &Multiaddr, policy: DialPolicy) -> Option<Target> {
    let mut it = addr.iter();
    let target = match it.next()? {
        Protocol::Onion3(o) => Target::Host(onion3_host(&o), o.port()),
        _ if policy == DialPolicy::OnionOnly => return None,
        Protocol::Dns(h) | Protocol::Dns4(h) | Protocol::Dns6(h) => match it.next()? {
            Protocol::Tcp(port) => Target::Host(h.to_string(), port),
            _ => return None,
        },
        Protocol::Ip4(ip) => match it.next()? {
            Protocol::Tcp(port) => Target::Ip(SocketAddr::from((ip, port))),
            _ => return None,
        },
        Protocol::Ip6(ip) => match it.next()? {
            Protocol::Tcp(port) => Target::Ip(SocketAddr::from((ip, port))),
            _ => return None,
        },
        _ => return None,
    };
    match (it.next(), it.next()) {
        (None, _) | (Some(Protocol::P2p(_)), None) => Some(target),
        _ => None,
    }
}

/// Stream preferences for one dial: Arti's defaults, in an isolation group
/// of its own, so the dial builds its own circuits.
pub(crate) fn fresh_circuit() -> StreamPrefs {
    let mut prefs = StreamPrefs::new();
    prefs.new_isolation_group();
    prefs
}

/// Arti's configuration of the onion service `listen` describes.
pub(crate) fn service_config(listen: &OnionListen) -> Result<OnionServiceConfig, TorError> {
    // A rate of 0, or a burst under the rate, may leave the introduction
    // points' defense off.
    if listen.intro_rate == 0 || listen.intro_burst < listen.intro_rate {
        return Err(TorError::Config(format!(
            "onion introductions: a rate of {} a second with a burst of {}; the rate must be above 0 and the burst \
             at least the rate",
            listen.intro_rate, listen.intro_burst
        )));
    }
    let mut b = OnionServiceConfigBuilder::default();
    b.nickname(listen.nickname.parse().map_err(|e| TorError::Config(format!("onion nickname: {e}")))?)
        // Arti's defaults allow 65,535 streams per rendezvous circuit and
        // leave the introduction rate to the consensus: every introduction
        // costs this host a rendezvous circuit before any libp2p limit runs.
        .max_concurrent_streams_per_circuit(provisional::ONION_MAX_STREAMS_PER_CIRCUIT)
        .rate_limit_at_intro(Some(TokenBucketConfig::new(listen.intro_rate, listen.intro_burst)));
    if !listen.authorized_clients.is_empty() {
        // Restricted discovery (P53 section 8.1): the descriptor is
        // encrypted to the listed clients, so no one else learns the
        // introduction points. A defense against floods, not access control.
        let rd = b.restricted_discovery();
        rd.enabled(true);
        for c in &listen.authorized_clients {
            let nickname = c.nickname.parse().map_err(|e| TorError::Config(format!("onion client nickname: {e}")))?;
            let key = c.key.parse().map_err(|e| TorError::Config(format!("onion client key: {e}")))?;
            rd.static_keys().access().push((nickname, key));
        }
    }
    b.build().map_err(|e| TorError::Config(e.to_string()))
}

struct Listener {
    id: ListenerId,
    addr: Multiaddr,
    announced: bool,
    service: OnionService,
    /// The way into Tor when it started listening: a stream in may come
    /// on a rendezvous circuit built before a later change, so it carries
    /// only for this way.
    way: u64,
}

/// What an incoming stream to an onion service asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Incoming {
    /// The service's port: a peer, handed to libp2p.
    Peer,
    /// [`provisional::ONION_PROBE_PORT`]: the service's own reachability
    /// probe ([`OnionService::probe`]), answered and closed at once.
    Probe,
    /// Anything else: refused.
    Refused,
}

fn incoming(request: &IncomingStreamRequest, port: u16) -> Incoming {
    match request {
        IncomingStreamRequest::Begin(b) if b.port().get() == port => Incoming::Peer,
        IncomingStreamRequest::Begin(b) if b.port().get() == provisional::ONION_PROBE_PORT => Incoming::Probe,
        _ => Incoming::Refused,
    }
}

/// libp2p transport over the embedded Tor client.
///
/// Output is Arti's stream, whose reads tell the client Tor carries
/// ([`CarriedStream`]); upgrade it with Noise and yamux as any TCP stream.
pub struct TorTransport {
    tor: Tor,
    policy: DialPolicy,
    pending: HashMap<Multiaddr, OnionService>,
    listeners: Vec<Listener>,
    waker: Option<Waker>,
}

impl TorTransport {
    /// A transport dialing through `tor` under `policy`. Each dial uses the
    /// Tor client's current Arti client ([`Tor::restart`] replaces it) and
    /// an isolation group of its own.
    pub fn new(tor: &Tor, policy: DialPolicy) -> Self {
        Self { tor: tor.clone(), policy, pending: HashMap::new(), listeners: Vec::new(), waker: None }
    }

    /// Launch an onion service and return its `/onion3/...:<port>` address,
    /// which [`Transport::listen_on`] then accepts, and its handle. The
    /// service's key is kept in Arti's keystore under `listen.nickname`. It
    /// takes Tor a few minutes to publish the descriptor, after which peers
    /// can dial it. On a Tor client not yet connected it starts down instead
    /// and waits for [`OnionService::rebuild`] to launch it
    /// ([`OnionService::waiting`]).
    pub fn add_onion_service(&mut self, listen: &OnionListen) -> Result<(Multiaddr, OnionService), TorError> {
        let service = OnionService::launch(&self.tor, listen)?;
        let addr = service.address().clone();
        self.pending.insert(addr.clone(), service.clone());
        Ok((addr, service))
    }
}

impl Transport for TorTransport {
    type Output = CarriedStream;
    type Error = TorError;
    type ListenerUpgrade = BoxFuture<'static, Result<CarriedStream, TorError>>;
    type Dial = BoxFuture<'static, Result<CarriedStream, TorError>>;

    fn listen_on(&mut self, id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<TorError>> {
        let Some(service) = self.pending.remove(&addr) else {
            return Err(TransportError::MultiaddrNotSupported(addr));
        };
        let way = self.tor.carry_way();
        self.listeners.push(Listener { id, addr, announced: false, service, way });
        if let Some(w) = self.waker.take() {
            w.wake();
        }
        Ok(())
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        let before = self.listeners.len();
        self.listeners.retain(|l| {
            if l.id == id {
                l.service.close();
            }
            l.id != id
        });
        before != self.listeners.len()
    }

    fn dial(&mut self, addr: Multiaddr, _opts: DialOpts) -> Result<Self::Dial, TransportError<TorError>> {
        // Hole punching (dialing as listener) means nothing over Tor; the
        // stream is dialed either way.
        let Some(target) = parse_target(&addr, self.policy) else {
            return Err(TransportError::MultiaddrNotSupported(addr));
        };
        let client = self.tor.client();
        let tor = self.tor.clone();
        let onion = matches!(&target, Target::Host(h, _) if h.ends_with(".onion"));
        Ok(Box::pin(async move {
            let tor_addr = target.tor_addr()?;
            // The way the stream's circuit is built on.
            let way = tor.carry_way();
            let prefs = fresh_circuit();
            let connect = client.connect_with_prefs(tor_addr, &prefs);
            let stream = if onion { onion_within(ONION_CONNECT_WAIT, connect).await? } else { connect.await? };
            tracing::debug!("connected through tor");
            tor.note_carried_on(way);
            Ok(CarriedStream::new(stream, tor, way))
        }))
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, TorError>> {
        let this = self.get_mut();
        this.waker = Some(cx.waker().clone());
        let mut closed = None;
        for (i, l) in this.listeners.iter_mut().enumerate() {
            if !l.announced {
                l.announced = true;
                return Poll::Ready(TransportEvent::NewAddress { listener_id: l.id, listen_addr: l.addr.clone() });
            }
            let mut next = l.service.poll_request(cx);
            // The service's own probes are answered here, and the listener
            // polled on: libp2p never sees them.
            while let Poll::Ready(Some(req)) = &next {
                if incoming(req.request(), l.service.port()) != Incoming::Probe {
                    break;
                }
                if let Poll::Ready(Some(req)) = next {
                    // Connected, then closed: the probe only needs to reach
                    // the service.
                    tokio::spawn(async move {
                        let _ = req.accept(Connected::new_empty()).await;
                    });
                }
                next = l.service.poll_request(cx);
            }
            match next {
                Poll::Ready(Some(req)) => {
                    // A stream came in through Tor: it carries, for the way
                    // the listener started on.
                    let way = l.way;
                    this.tor.note_carried_on(way);
                    let kind = incoming(req.request(), l.service.port());
                    let upgrade: Self::ListenerUpgrade = if kind == Incoming::Peer {
                        let tor = this.tor.clone();
                        Box::pin(async move {
                            let stream = req
                                .accept(Connected::new_empty())
                                .await
                                .map_err(|e| TorError::OnionService(e.to_string()))?;
                            Ok(CarriedStream::new(stream, tor, way))
                        })
                    } else {
                        // Answer as other onion services do (END, DONE),
                        // then report the refused stream as a failed upgrade.
                        Box::pin(async move {
                            let _ = req.reject(End::new_with_reason(EndReason::DONE)).await;
                            Err(TorError::OnionService("stream to an unserved port refused".into()))
                        })
                    };
                    return Poll::Ready(TransportEvent::Incoming {
                        listener_id: l.id,
                        upgrade,
                        local_addr: l.addr.clone(),
                        // An onion client has no address; the service's own
                        // stands in.
                        send_back_addr: l.addr.clone(),
                    });
                }
                Poll::Ready(None) => {
                    closed = Some(i);
                    break;
                }
                Poll::Pending => {}
            }
        }
        if let Some(i) = closed {
            let l = this.listeners.remove(i);
            return Poll::Ready(TransportEvent::ListenerClosed { listener_id: l.id, reason: Ok(()) });
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An onion connect Arti is still on when its time runs out ends with
    /// words that name the onion service: a failure on the Bootstraps'
    /// side, never this node's Tor timing out. The dial's own timeout,
    /// which it used to meet first, reads as this node's.
    #[tokio::test]
    async fn an_onion_connect_still_trying_at_its_time_is_the_services() {
        use crate::sm::peer_table::FailKind;
        let still = std::future::pending::<Result<(), arti_client::Error>>();
        let words = onion_within(Duration::from_millis(50), still).await.unwrap_err().to_string();
        assert_eq!(FailKind::of_words(&words), FailKind::NotFound, "{words}");
        assert_eq!(FailKind::of_words("Timeout has been reached"), FailKind::Timeout);
    }

    const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:4001";

    fn p(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    #[test]
    fn home_policy_dials_every_tcp_address() {
        let pid = libp2p::PeerId::random();
        assert_eq!(
            parse_target(&p(ONION), DialPolicy::AllTcp),
            Some(Target::Host("2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion".into(), 4001))
        );
        assert_eq!(
            parse_target(&p(&format!("/dns/boot.example/tcp/4001/p2p/{pid}")), DialPolicy::AllTcp),
            Some(Target::Host("boot.example".into(), 4001))
        );
        assert_eq!(
            parse_target(&p("/ip4/192.0.2.1/tcp/4001"), DialPolicy::AllTcp),
            Some(Target::Ip("192.0.2.1:4001".parse().unwrap()))
        );
        assert_eq!(
            parse_target(&p("/ip6/2001:db8::1/tcp/4001"), DialPolicy::AllTcp),
            Some(Target::Ip("[2001:db8::1]:4001".parse().unwrap()))
        );
    }

    /// A stream to the service's port is a peer's; one to the probe port is
    /// the service's own probe, answered and closed; any other is refused.
    #[test]
    fn incoming_streams_by_port() {
        use std::num::NonZero;
        use tor_cell::relaycell::msg::{Begin, BeginAddr};
        let begin = |port: u16| {
            IncomingStreamRequest::Begin(Begin::new(BeginAddr::empty().encode(), NonZero::new(port).unwrap(), 0))
        };
        assert_eq!(incoming(&begin(6529), 6529), Incoming::Peer);
        assert_eq!(incoming(&begin(provisional::ONION_PROBE_PORT), 6529), Incoming::Probe);
        assert_eq!(incoming(&begin(80), 6529), Incoming::Refused);
    }

    #[test]
    fn rack_policy_dials_only_onions() {
        assert!(parse_target(&p(ONION), DialPolicy::OnionOnly).is_some());
        assert_eq!(parse_target(&p("/dns/boot.example/tcp/4001"), DialPolicy::OnionOnly), None);
        assert_eq!(parse_target(&p("/ip4/192.0.2.1/tcp/4001"), DialPolicy::OnionOnly), None);
    }

    /// Arti's own example of a service discovery key.
    const APP_KEY: &str = "descriptor:x25519:ZPRRMIV6DV6SJFL7SFBSVLJ5VUNPGCDFEVZ7M23LTLVTCCXJQBKA";

    fn app() -> crate::tor::OnionClient {
        crate::tor::OnionClient { nickname: "paired-app".into(), key: APP_KEY.into() }
    }

    /// P53 section 8.1: a home onion service meant only for the paired app
    /// runs in restricted discovery mode, with the app's key alone; an open
    /// one does not. Built offline: the feature is compiled in, or Arti
    /// would refuse the configuration.
    #[test]
    fn a_paired_app_service_uses_restricted_discovery() {
        let open = service_config(&OnionListen::open("validator", 4001)).unwrap();
        assert!(!open.restricted_discovery().enabled());
        let restricted = service_config(&OnionListen::for_paired_app("validator", 4001, app())).unwrap();
        assert!(restricted.restricted_discovery().enabled());
        assert_ne!(open, restricted);
        // A key or a nickname Tor cannot read is refused, never ignored.
        for bad in [
            crate::tor::OnionClient { key: "descriptor:x25519:aa==".into(), ..app() },
            crate::tor::OnionClient { key: APP_KEY.replace("descriptor", "foo"), ..app() },
            crate::tor::OnionClient { nickname: "paired app".into(), ..app() },
        ] {
            let listen = OnionListen { authorized_clients: vec![bad.clone()], ..OnionListen::open("validator", 4001) };
            assert!(matches!(service_config(&listen), Err(TorError::Config(_))), "{bad:?}");
        }
    }

    /// The introduction rate limit carries the service's rate and burst to
    /// Arti: a rack's 6 a second, bursts of 256, by default; a home's lower
    /// ones as given.
    #[test]
    fn the_intro_rate_and_burst_reach_arti() {
        let rack = service_config(&OnionListen::open("validator", 4001)).unwrap();
        let home = OnionListen {
            intro_rate: provisional::HOME_ONION_INTRO_RATE,
            intro_burst: provisional::HOME_ONION_INTRO_BURST,
            ..OnionListen::open("validator", 4001)
        };
        let home = service_config(&home).unwrap();
        let shown = |c: &OnionServiceConfig| format!("{c:?}");
        let limit = |r: u32, b: u32| format!("rate: {r}, burst: {b} }}");
        assert_eq!((provisional::ONION_INTRO_RATE, provisional::ONION_INTRO_BURST), (6, 256));
        assert!(shown(&rack).contains(&limit(6, 256)), "{}", shown(&rack));
        assert!(
            shown(&home).contains(&limit(provisional::HOME_ONION_INTRO_RATE, provisional::HOME_ONION_INTRO_BURST)),
            "{}",
            shown(&home)
        );
    }

    /// A rate of 0, or a burst under the rate, is refused: the introduction
    /// points could take it as no defense. A burst equal to the rate is
    /// taken.
    #[test]
    fn an_intro_rate_of_0_or_a_burst_under_it_is_refused() {
        let open = || OnionListen::open("validator", 4001);
        let zero = OnionListen { intro_rate: 0, ..open() };
        assert!(matches!(service_config(&zero), Err(TorError::Config(_))));
        let under = OnionListen { intro_rate: 6, intro_burst: 4, ..open() };
        assert!(matches!(service_config(&under), Err(TorError::Config(_))));
        let equal = OnionListen { intro_rate: 4, intro_burst: 4, ..open() };
        assert!(service_config(&equal).is_ok());
    }

    #[test]
    fn not_for_tor() {
        let relay = libp2p::PeerId::random();
        for a in [
            "/ip4/192.0.2.1/udp/4001/quic-v1".to_string(),
            "/ip4/192.0.2.1/tcp/4001/ws".to_string(),
            format!("/ip4/192.0.2.1/tcp/4001/p2p/{relay}/p2p-circuit"),
            "/memory/7".to_string(),
            "/dnsaddr/bootstrap.example".to_string(),
        ] {
            assert_eq!(parse_target(&p(&a), DialPolicy::AllTcp), None, "{a}");
        }
    }
}
