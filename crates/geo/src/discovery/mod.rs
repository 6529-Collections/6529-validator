//! Discovering the validator's public IP address, outside Tor.
//!
//! P53 §15.3 (D126): the validator "learns its public IP outside Tor, in a
//! way that does not link the IP to its identity. Preferred is the home
//! router (UPnP or NAT-PMP); otherwise a plain 'what is my address' query to
//! several unrelated public services, carrying no validator data."
//!
//! [`Discovery::run`]:
//! 0. reads this machine's own interfaces ([`Interfaces`]): a public
//!    address on one (a server's IPv4 address, a home line's global IPv6
//!    address) is accepted on its own, and nothing is sent anywhere;
//! 1. asks the router (UPnP IGD, NAT-PMP), in random order. The first
//!    public address a router reports is accepted on its own: no third
//!    party is asked anything. Both protocols speak for the same device, so
//!    the second is asked only if the first gave no usable answer;
//! 2. only when the router gives no usable public answer (no router, no
//!    answer, or a private, shared CGNAT 100.64/10 or other bogon address,
//!    as behind double NAT or carrier-grade NAT), asks echo services (STUN,
//!    DNS whoami, at most one HTTPS echo per run) in a random order, after a
//!    random delay before each, skipping services run by an operator that
//!    already answered;
//! 3. accepts an echo answer only when two services run by different
//!    operators report the same address.
//!
//! Only public unicast answers count. IPv4 is tried first, then IPv6.
//!
//! The two-operator rule guards against one service that lies or errs. It
//! does not guard against the network path: STUN and DNS whoami travel as
//! unauthenticated UDP, and the services' names are resolved through the
//! system's unauthenticated DNS, so an on-path attacker or a hostile
//! resolver can answer for both operators at once. Only the HTTPS echo is
//! authenticated (TLS to the service's name). The router's own answer is as
//! trustworthy as the local network. A wrong address yields a wrong
//! country, never a leak: nothing is sent anywhere because of it.
//!
//! The queries carry nothing about the validator: a STUN binding request,
//! a DNS question, an HTTPS GET without a User-Agent, or the router's own
//! UPnP and NAT-PMP requests. They are sent on plain sockets, never through
//! Tor or a proxy (Tor would report its exit; a proxy would see the
//! router's answer); proxy environment variables are ignored. No source
//! logs, and the crate's own HTTP and TLS client never logs a body or an
//! address. Callers see the address only as a [`SecretIp`]; the [`Event`]s
//! for logs and the errors carry source names, scopes and error kinds,
//! never an address.

mod dns;
mod http;
mod iface;
mod natpmp;
mod stun;
mod udp;
mod upnp;

#[cfg(feature = "system")]
mod https;

use std::fmt;
use std::io;
use std::time::Duration;

use serde::Serialize;

pub use dns::DnsWhoami;
#[cfg(feature = "system")]
pub use https::HttpsEcho;
pub use iface::{Interfaces, ListAddresses, THIS_MACHINE};
pub use natpmp::NatPmp;
pub use stun::Stun;
pub use upnp::Upnp;

use crate::ip::{AddressScope, Family, SecretIp};

/// The operator name every router source reports: UPnP and NAT-PMP answers
/// come from the same device, so they never count as independent.
pub const ROUTER: &str = "local router";

/// What kind of source a source is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum SourceKind {
    /// This machine's own interfaces. Read first; nothing is sent.
    Local,
    /// The home router: UPnP IGD or NAT-PMP. Asked first on the network.
    Router,
    /// A STUN server.
    Stun,
    /// A DNS "whoami" name.
    Dns,
    /// An HTTPS echo. At most one is asked per run.
    Https,
}

/// Why a source gave no usable answer. Carries no address.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SourceError {
    /// No answer in time.
    Timeout,
    /// A socket or connection error.
    Network(io::ErrorKind),
    /// The service's name did not resolve.
    Resolve,
    /// No default gateway, or no UPnP gateway answered.
    NoGateway,
    /// The answer did not parse.
    Malformed,
    /// The service answered without an address.
    NoAnswer,
    /// The router does not speak the protocol (for example a PCP-only
    /// gateway asked over NAT-PMP).
    Unsupported,
    /// An HTTP status other than 200.
    Status(u16),
    /// The TLS handshake or the certificate check failed.
    Tls,
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceError::Timeout => f.write_str("timed out"),
            SourceError::Network(kind) => write!(f, "network error: {kind}"),
            SourceError::Resolve => f.write_str("the service's name did not resolve"),
            SourceError::NoGateway => f.write_str("no gateway found"),
            SourceError::Malformed => f.write_str("malformed answer"),
            SourceError::NoAnswer => f.write_str("answer without an address"),
            SourceError::Unsupported => f.write_str("protocol not supported by the router"),
            SourceError::Status(code) => write!(f, "HTTP status {code}"),
            SourceError::Tls => f.write_str("TLS handshake or certificate check failed"),
        }
    }
}

impl std::error::Error for SourceError {}

impl From<io::Error> for SourceError {
    fn from(e: io::Error) -> SourceError {
        match e.kind() {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => SourceError::Timeout,
            kind => SourceError::Network(kind),
        }
    }
}

/// A way to learn the public address.
///
/// Implementations must send nothing that identifies the validator, and
/// must not log or keep the address.
pub trait AddressSource: Send + Sync {
    /// A stable name for logs and results, such as `"stun:cloudflare"`.
    fn name(&self) -> &str;
    /// The organization that runs the service. Answers count as
    /// independent only if their operators differ.
    fn operator(&self) -> &str;
    /// The kind of source.
    fn kind(&self) -> SourceKind;
    /// The address family it asks over and reports.
    fn family(&self) -> Family;
    /// Asks once, within `timeout`.
    fn query(&self, timeout: Duration) -> Result<SecretIp, SourceError>;
}

/// Progress, for logs. Carries no address.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// About to ask a source.
    Asking {
        /// The source.
        source: String,
        /// Its kind.
        kind: SourceKind,
        /// The family asked over.
        family: Family,
    },
    /// This machine has a public address on an interface, which is
    /// accepted on its own.
    LocalAccepted {
        /// The source.
        source: String,
    },
    /// A router reported a public address, which is accepted on its own.
    RouterAccepted {
        /// The source.
        source: String,
    },
    /// An echo service reported a public address.
    Answered {
        /// The source.
        source: String,
    },
    /// The source reported a public address that differs from every earlier
    /// answer.
    Disagreed {
        /// The source.
        source: String,
    },
    /// The source reported an address discovery does not accept.
    Refused {
        /// The source.
        source: String,
        /// The address's scope.
        scope: AddressScope,
    },
    /// The source gave no answer.
    Failed {
        /// The source.
        source: String,
        /// Why.
        error: SourceError,
    },
    /// Two echo services run by different operators agreed.
    Agreed {
        /// The sources that reported the agreed address.
        sources: Vec<String>,
    },
    /// Neither the router nor two independent echo services gave an
    /// address over this family.
    GaveUp {
        /// The family.
        family: Family,
    },
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Event::Asking { source, kind, family } => write!(f, "asking {source} ({kind:?}, {family})"),
            Event::LocalAccepted { source } => write!(f, "{source}: this machine's own public address is accepted"),
            Event::RouterAccepted { source } => write!(f, "{source} answered; the router's address is accepted"),
            Event::Answered { source } => write!(f, "{source} answered"),
            Event::Disagreed { source } => write!(f, "{source} answered with a different address"),
            Event::Refused { source, scope } => write!(f, "{source} reported a {scope} address; refused"),
            Event::Failed { source, error } => write!(f, "{source} failed: {error}"),
            Event::Agreed { sources } => write!(f, "agreed: {}", sources.join(", ")),
            Event::GaveUp { family } => write!(f, "no agreement over {family}"),
        }
    }
}

/// Discovery found no address. Carries counts only.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DiscoveryError {
    /// No sources are configured.
    NoSources,
    /// The router gave no public address and no two independent echo
    /// services agreed.
    NoAgreement {
        /// Sources asked.
        asked: usize,
        /// Public answers received.
        answered: usize,
        /// Answers refused for their scope.
        refused: usize,
        /// Sources that failed.
        failed: usize,
    },
}

impl fmt::Display for DiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DiscoveryError::NoSources => f.write_str("no address sources configured"),
            DiscoveryError::NoAgreement { asked, answered, refused, failed } => write!(
                f,
                "neither the router nor two independent services gave the public address \
                 ({asked} asked: {answered} answered, {refused} refused, {failed} failed)"
            ),
        }
    }
}

impl std::error::Error for DiscoveryError {}

/// The public address and the sources that reported it.
#[derive(Debug)]
pub struct Discovered {
    ip: SecretIp,
    sources: Vec<String>,
}

impl Discovered {
    /// The address, wrapped.
    pub fn ip(&self) -> &SecretIp {
        &self.ip
    }

    /// The sources that reported it: one router source, or two or more
    /// echo services run by different operators.
    pub fn sources(&self) -> &[String] {
        &self.sources
    }
}

/// SplitMix64: enough to shuffle sources and pick delays, seeded from the
/// operating system.
struct Rng(u64);

impl Rng {
    fn from_os() -> Rng {
        Rng(getrandom::u64().unwrap_or_else(|_| {
            use std::hash::{BuildHasher, Hasher};
            // std seeds RandomState from the operating system too.
            std::collections::hash_map::RandomState::new().build_hasher().finish()
        }))
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform enough in `0..n` for `n > 0`.
    fn below(&mut self, n: u64) -> u64 {
        ((u128::from(self.next()) * u128::from(n)) >> 64) as u64
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            items.swap(i, j);
        }
    }

    fn between(&mut self, min: Duration, max: Duration) -> Duration {
        if max <= min {
            return min;
        }
        let span = (max - min).as_millis().min(u128::from(u64::MAX)) as u64;
        min + Duration::from_millis(self.below(span + 1))
    }
}

type Sleeper = Box<dyn Fn(Duration) + Send + Sync>;
type Observer = Box<dyn Fn(&Event) + Send + Sync>;

/// Classifies an answer; discovery accepts only [`AddressScope::Public`].
pub type Classifier = fn(&SecretIp) -> AddressScope;

/// The documentation ranges as public, everything else by its scope: what
/// tests whose fake sources answer with documentation addresses use.
fn documentation_as_public(ip: &SecretIp) -> AddressScope {
    match ip.scope() {
        AddressScope::Documentation => AddressScope::Public,
        scope => scope,
    }
}

/// The discovery configuration. Build one with [`Discovery::new`] and the
/// builder methods, or take the default sources with `Discovery::system`.
pub struct Discovery {
    sources: Vec<Box<dyn AddressSource>>,
    timeout: Duration,
    start_delay: Duration,
    gap: (Duration, Duration),
    max_echo_queries: usize,
    seed: Option<u64>,
    sleep: Sleeper,
    observer: Option<Observer>,
    classify: Classifier,
}

impl fmt::Debug for Discovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Discovery")
            .field("sources", &self.sources.iter().map(|s| s.name()).collect::<Vec<_>>())
            .field("timeout", &self.timeout)
            .field("start_delay", &self.start_delay)
            .field("gap", &self.gap)
            .field("max_echo_queries", &self.max_echo_queries)
            .finish_non_exhaustive()
    }
}

impl Default for Discovery {
    fn default() -> Discovery {
        Discovery::new()
    }
}

struct Answer {
    ip: SecretIp,
    operator: String,
    source: String,
}

/// State across both families of one run.
#[derive(Default)]
struct Run {
    asked: usize,
    answered: usize,
    refused: usize,
    failed: usize,
    /// At most one HTTPS echo per run, whichever family asks it.
    https_asked: bool,
}

impl Discovery {
    /// No sources yet, and the default timing: up to 30 s before the first
    /// query, 0.2 to 3 s between echo queries, 3 s per query, at most four
    /// echo services per address family and one HTTPS echo per run.
    pub fn new() -> Discovery {
        Discovery {
            sources: Vec::new(),
            timeout: Duration::from_secs(3),
            start_delay: Duration::from_secs(30),
            gap: (Duration::from_millis(200), Duration::from_secs(3)),
            max_echo_queries: 4,
            seed: None,
            sleep: Box::new(std::thread::sleep),
            observer: None,
            classify: SecretIp::scope,
        }
    }

    /// Only what stays on the local network: this machine's interfaces,
    /// then the router over UPnP IGD and NAT-PMP. No third party sees
    /// anything, so a validator whose traffic goes through Tor may run it
    /// (owner, rc.5): an echo service would see the address Tor hides.
    #[cfg(feature = "system")]
    pub fn local() -> Discovery {
        let sources: Vec<Box<dyn AddressSource>> = vec![
            Box::new(Interfaces::system(Family::V4)),
            Box::new(Interfaces::system(Family::V6)),
            Box::new(Upnp::new()),
            Box::new(NatPmp::default_gateway()),
        ];
        sources.into_iter().fold(Discovery::new(), Discovery::source)
    }

    /// [`Discovery::local`]'s sources, then, only if they give no public
    /// address, STUN at Google, Cloudflare and Twilio, DNS whoami at
    /// OpenDNS and Cloudflare, and one HTTPS echo, Amazon's checkip, for
    /// IPv4. For IPv6, STUN at Google and Cloudflare and both DNS whoami
    /// names. The echo services see this machine's address.
    #[cfg(feature = "system")]
    pub fn system() -> Discovery {
        let v4 = Family::V4;
        let v6 = Family::V6;
        let sources: Vec<Box<dyn AddressSource>> = vec![
            Box::new(Interfaces::system(v4)),
            Box::new(Interfaces::system(v6)),
            Box::new(Upnp::new()),
            Box::new(NatPmp::default_gateway()),
            Box::new(Stun::google(v4)),
            Box::new(Stun::cloudflare(v4)),
            Box::new(Stun::twilio(v4)),
            Box::new(DnsWhoami::opendns(v4)),
            Box::new(DnsWhoami::cloudflare(v4)),
            Box::new(HttpsEcho::amazon()),
            Box::new(Stun::google(v6)),
            Box::new(Stun::cloudflare(v6)),
            Box::new(DnsWhoami::opendns(v6)),
            Box::new(DnsWhoami::cloudflare(v6)),
        ];
        sources.into_iter().fold(Discovery::new(), Discovery::source)
    }

    /// Adds a source.
    pub fn source(mut self, source: Box<dyn AddressSource>) -> Discovery {
        self.sources.push(source);
        self
    }

    /// The time limit for each query.
    pub fn timeout(mut self, timeout: Duration) -> Discovery {
        self.timeout = timeout;
        self
    }

    /// The longest random delay before the first query.
    pub fn start_delay(mut self, max: Duration) -> Discovery {
        self.start_delay = max;
        self
    }

    /// The random delay before each echo query, between `min` and `max`.
    pub fn gap(mut self, min: Duration, max: Duration) -> Discovery {
        self.gap = (min, max);
        self
    }

    /// The most echo services asked per address family (at least 2). The
    /// HTTPS echo counts here too, and at most one is asked per run.
    pub fn max_echo_queries(mut self, n: usize) -> Discovery {
        self.max_echo_queries = n.max(2);
        self
    }

    /// A fixed seed for the order and delays, for tests. By default each run
    /// draws a seed from the operating system.
    pub fn seed(mut self, seed: u64) -> Discovery {
        self.seed = Some(seed);
        self
    }

    /// Replaces `std::thread::sleep`, for tests.
    pub fn sleeper(mut self, sleep: impl Fn(Duration) + Send + Sync + 'static) -> Discovery {
        self.sleep = Box::new(sleep);
        self
    }

    /// Receives an [`Event`] at each step, for logs.
    pub fn observer(mut self, observer: impl Fn(&Event) + Send + Sync + 'static) -> Discovery {
        self.observer = Some(Box::new(observer));
        self
    }

    /// Replaces the classifier that decides which answers are public. For
    /// tests only; the default is [`SecretIp::scope`], the IANA registries.
    #[doc(hidden)]
    pub fn classifier(mut self, classify: Classifier) -> Discovery {
        self.classify = classify;
        self
    }

    /// Treats the documentation ranges (RFC 5737, RFC 3849) as public. For
    /// tests only, whose fake sources may answer with documentation
    /// addresses alone; a real service never does.
    #[doc(hidden)]
    pub fn accept_documentation_ranges_for_tests(self) -> Discovery {
        self.classifier(documentation_as_public)
    }

    fn emit(&self, event: Event) {
        if let Some(observer) = &self.observer {
            observer(&event);
        }
    }

    /// Asks the router, then, if it gives no public address, echo services
    /// until two independent ones agree.
    pub fn run(&self) -> Result<Discovered, DiscoveryError> {
        if self.sources.is_empty() {
            return Err(DiscoveryError::NoSources);
        }
        let mut rng = self.seed.map(Rng).unwrap_or_else(Rng::from_os);
        let mut run = Run::default();
        (self.sleep)(rng.between(Duration::ZERO, self.start_delay));
        for family in [Family::V4, Family::V6] {
            if let Some(found) = self.run_family(family, &mut rng, &mut run) {
                return Ok(found);
            }
        }
        Err(DiscoveryError::NoAgreement {
            asked: run.asked,
            answered: run.answered,
            refused: run.refused,
            failed: run.failed,
        })
    }

    fn run_family(&self, family: Family, rng: &mut Rng, run: &mut Run) -> Option<Discovered> {
        let of_family = || self.sources.iter().map(|s| s.as_ref()).filter(move |s| s.family() == family);
        let locals: Vec<&dyn AddressSource> = of_family().filter(|s| s.kind() == SourceKind::Local).collect();
        let mut routers: Vec<&dyn AddressSource> = of_family().filter(|s| s.kind() == SourceKind::Router).collect();
        let mut echoes: Vec<&dyn AddressSource> =
            of_family().filter(|s| !matches!(s.kind(), SourceKind::Router | SourceKind::Local)).collect();
        if locals.is_empty() && routers.is_empty() && echoes.is_empty() {
            return None;
        }
        rng.shuffle(&mut routers);
        rng.shuffle(&mut echoes);

        // This machine's own public address: nothing is sent anywhere.
        for local in locals {
            if let Some(ip) = self.ask(local, run) {
                let source = local.name().to_string();
                self.emit(Event::LocalAccepted { source: source.clone() });
                return Some(Discovered { ip, sources: vec![source] });
            }
        }

        // The router first: a public answer is accepted alone, and nothing
        // is sent to any third party.
        for router in routers {
            if let Some(ip) = self.ask(router, run) {
                let source = router.name().to_string();
                self.emit(Event::RouterAccepted { source: source.clone() });
                return Some(Discovered { ip, sources: vec![source] });
            }
        }

        // No usable router answer: two echo services run by different
        // operators must agree.
        let mut answers: Vec<Answer> = Vec::new();
        let mut asked = 0;
        for echo in echoes {
            if asked >= self.max_echo_queries {
                break;
            }
            if (echo.kind() == SourceKind::Https && run.https_asked)
                || answers.iter().any(|a| a.operator == echo.operator())
            {
                continue;
            }
            (self.sleep)(rng.between(self.gap.0, self.gap.1));
            asked += 1;
            run.https_asked |= echo.kind() == SourceKind::Https;
            let Some(ip) = self.ask(echo, run) else { continue };
            if let Some(found) = self.agree(echo, ip, &mut answers) {
                return Some(found);
            }
        }
        self.emit(Event::GaveUp { family });
        None
    }

    /// Asks one source; returns its address if it is public.
    fn ask(&self, source: &dyn AddressSource, run: &mut Run) -> Option<SecretIp> {
        let name = source.name().to_string();
        self.emit(Event::Asking { source: name.clone(), kind: source.kind(), family: source.family() });
        run.asked += 1;
        let ip = match source.query(self.timeout) {
            Ok(ip) => ip,
            Err(error) => {
                run.failed += 1;
                self.emit(Event::Failed { source: name, error });
                return None;
            }
        };
        if ip.family() != source.family() {
            run.failed += 1;
            self.emit(Event::Failed { source: name, error: SourceError::Malformed });
            return None;
        }
        let scope = (self.classify)(&ip);
        if scope != AddressScope::Public {
            run.refused += 1;
            self.emit(Event::Refused { source: name, scope });
            return None;
        }
        run.answered += 1;
        Some(ip)
    }

    /// Records an echo answer; returns the address once two services run by
    /// different operators report the same one.
    fn agree(&self, source: &dyn AddressSource, ip: SecretIp, answers: &mut Vec<Answer>) -> Option<Discovered> {
        let name = source.name().to_string();
        let differs = !answers.is_empty() && !answers.iter().any(|a| a.ip.same_as(&ip));
        self.emit(if differs {
            Event::Disagreed { source: name.clone() }
        } else {
            Event::Answered { source: name.clone() }
        });
        answers.push(Answer { ip, operator: source.operator().to_string(), source: name });

        let last = answers.last()?;
        let agreeing: Vec<&Answer> = answers.iter().filter(|a| a.ip.same_as(&last.ip)).collect();
        if !agreeing.iter().any(|a| a.operator != last.operator) {
            return None;
        }
        let sources: Vec<String> = agreeing.iter().map(|a| a.source.clone()).collect();
        self.emit(Event::Agreed { sources: sources.clone() });
        Some(Discovered { ip: SecretIp::new(last.ip.addr()), sources })
    }
}

#[cfg(test)]
mod tests {
    /// Owner, rc.5: the discovery a validator with Tor on runs sends
    /// nothing to a third party: only this machine's interfaces and the
    /// router. The full one adds the echo services after them.
    #[cfg(feature = "system")]
    #[test]
    fn local_discovery_asks_no_third_party() {
        use super::{Discovery, SourceKind};
        let kinds = |d: &Discovery| d.sources.iter().map(|s| s.kind()).collect::<Vec<_>>();
        let local = kinds(&Discovery::local());
        assert_eq!(local, [SourceKind::Local, SourceKind::Local, SourceKind::Router, SourceKind::Router]);
        let system = kinds(&Discovery::system());
        assert_eq!(system[..4], local[..]);
        assert!(system[4..].iter().all(|k| matches!(k, SourceKind::Stun | SourceKind::Dns | SourceKind::Https)));
        assert!(!system[4..].is_empty());
    }
    use super::*;

    #[test]
    fn shuffle_is_a_permutation_and_varies_with_the_seed() {
        let mut orders = std::collections::BTreeSet::new();
        for seed in 0..64 {
            let mut v: Vec<u8> = (0..6).collect();
            Rng(seed).shuffle(&mut v);
            let mut sorted = v.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..6).collect::<Vec<_>>());
            orders.insert(v);
        }
        assert!(orders.len() > 40, "{}", orders.len());
    }

    #[test]
    fn delays_stay_in_range() {
        let mut rng = Rng(7);
        let (min, max) = (Duration::from_millis(200), Duration::from_secs(3));
        let mut seen_low = false;
        let mut seen_high = false;
        for _ in 0..2000 {
            let d = rng.between(min, max);
            assert!(d >= min && d <= max);
            seen_low |= d < Duration::from_millis(500);
            seen_high |= d > Duration::from_millis(2700);
        }
        assert!(seen_low && seen_high);
        assert_eq!(rng.between(max, min), max);
        assert_eq!(rng.between(Duration::ZERO, Duration::ZERO), Duration::ZERO);
    }

    #[test]
    fn io_errors_keep_only_their_kind() {
        let e = io::Error::new(io::ErrorKind::ConnectionRefused, "192.0.2.1:3478 refused");
        assert_eq!(SourceError::from(e), SourceError::Network(io::ErrorKind::ConnectionRefused));
        let e = io::Error::new(io::ErrorKind::WouldBlock, "x");
        assert_eq!(SourceError::from(e), SourceError::Timeout);
    }
}
