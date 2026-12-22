//! Which address of a bootstrap peer to dial next ([`Book`]): the address
//! policy of the redial plan ([`crate::sm::redial`]).
//!
//! - A peer's addresses are its configured ones and those it announced
//!   (Kademlia's, learned through identify), its addresses that are not
//!   onion services first: an onion connection takes a descriptor lookup,
//!   an introduction and a rendezvous, and a sentry's onion service can be
//!   unreachable while the sentry is not (rc.1). Each dial takes the next
//!   one, so an address that does not answer costs one turn.
//! - Through Tor, addresses Tor cannot reach (loopback, private,
//!   link-local) are left out while the peer has others.
//! - After the host closed a peer's connections as broken
//!   ([`p2p::Event::PeerBroken`]), the address that broke is not first in
//!   line, if the peer has another.

use p2p::{Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Addresses learned per peer that are tried, at most.
pub const LEARNED_MAX: usize = 4;

/// `addr` without a trailing `/p2p/<id>`.
fn base(addr: &Multiaddr) -> Multiaddr {
    let mut a = addr.clone();
    if matches!(a.iter().last(), Some(p2p::multiaddr::Protocol::P2p(_))) {
        a.pop();
    }
    a
}

/// Whether a learned address is one a stream transport dials: TCP (by IP or
/// name) or an onion service. QUIC and relay circuits are left out.
fn dialable(addr: &Multiaddr) -> bool {
    use p2p::multiaddr::Protocol;
    let mut it = addr.iter();
    match it.next() {
        Some(Protocol::Onion3(_)) => true,
        Some(Protocol::Ip4(_) | Protocol::Ip6(_) | Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_)) => {
            matches!(it.next(), Some(Protocol::Tcp(_)))
                && !addr.iter().any(|p| matches!(p, Protocol::P2pCircuit | Protocol::Ws(_) | Protocol::Wss(_)))
        }
        _ => false,
    }
}

fn is_onion(addr: &Multiaddr) -> bool {
    p2p::onion::is_onion(addr)
}

/// Whether `addr` is an IP address Tor cannot reach: loopback, private,
/// link-local or unspecified (Arti refuses them; an exit would not).
fn local(addr: &Multiaddr) -> bool {
    use p2p::multiaddr::Protocol;
    match addr.iter().next() {
        Some(Protocol::Ip4(ip)) => ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified(),
        Some(Protocol::Ip6(ip)) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || (ip.segments()[0] & 0xfe00) == 0xfc00
                || ip.is_unicast_link_local()
        }
        _ => false,
    }
}

/// A bootstrap peer's addresses, and which is next.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    /// Configured (each ends in `/p2p/<peer id>`).
    #[serde(with = "wire::addrs")]
    pub addrs: Vec<Multiaddr>,
    /// Announced by the peer.
    #[serde(with = "wire::addrs")]
    pub learned: Vec<Multiaddr>,
    /// The next in turn.
    pub next: usize,
    /// The addresses of connections found broken: not first in line.
    #[serde(with = "wire::addrs")]
    pub avoid: Vec<Multiaddr>,
}

/// Peer IDs, addresses and dial outcomes in the transition log and the
/// vectors: as text (`12D3Koo…`, `/onion3/…`, `FAILED:NOT_FOUND`).
pub mod wire {
    use p2p::sm::peer_table::{FailKind, Outcome};
    use p2p::{Multiaddr, PeerId};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::str::FromStr;

    fn bad<E: serde::de::Error>(what: &str, s: &str) -> E {
        E::custom(format!("not {what}: {s}"))
    }

    /// A peer ID as its base58 text.
    pub mod peer {
        use super::*;
        /// Writes it.
        pub fn serialize<S: Serializer>(p: &PeerId, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&p.to_base58())
        }
        /// Reads it.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<PeerId, D::Error> {
            let t = String::deserialize(d)?;
            PeerId::from_str(&t).map_err(|_| bad("a peer ID", &t))
        }
    }

    /// Peer IDs as base58 texts.
    pub mod peers {
        use super::*;
        use std::collections::BTreeSet;
        /// Writes them.
        pub fn serialize<S: Serializer>(p: &BTreeSet<PeerId>, s: S) -> Result<S::Ok, S::Error> {
            p.iter().map(|p| p.to_base58()).collect::<Vec<_>>().serialize(s)
        }
        /// Reads them.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeSet<PeerId>, D::Error> {
            Vec::<String>::deserialize(d)?
                .iter()
                .map(|t| PeerId::from_str(t).map_err(|_| bad("a peer ID", t)))
                .collect()
        }
    }

    /// An address as its text.
    pub mod addr {
        use super::*;
        /// Writes it.
        pub fn serialize<S: Serializer>(a: &Multiaddr, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&a.to_string())
        }
        /// Reads it.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Multiaddr, D::Error> {
            let t = String::deserialize(d)?;
            t.parse().map_err(|_| bad("an address", &t))
        }
    }

    /// Addresses as texts.
    pub mod addrs {
        use super::*;
        /// Writes them.
        pub fn serialize<S: Serializer>(a: &[Multiaddr], s: S) -> Result<S::Ok, S::Error> {
            a.iter().map(ToString::to_string).collect::<Vec<_>>().serialize(s)
        }
        /// Reads them.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Multiaddr>, D::Error> {
            Vec::<String>::deserialize(d)?.iter().map(|t| t.parse().map_err(|_| bad("an address", t))).collect()
        }
    }

    /// A dial's outcome as its name.
    pub fn outcome_name(o: Outcome) -> &'static str {
        match o {
            Outcome::Identified => "IDENTIFIED",
            Outcome::ClosedBeforeIdentify => "CLOSED_BEFORE_IDENTIFY",
            Outcome::OtherNetwork => "OTHER_NETWORK",
            Outcome::Failed(FailKind::NotFound) => "FAILED:NOT_FOUND",
            Outcome::Failed(FailKind::Timeout) => "FAILED:TIMEOUT",
            Outcome::Failed(FailKind::Unreachable) => "FAILED:UNREACHABLE",
            Outcome::Failed(FailKind::Denied) => "FAILED:DENIED",
            Outcome::Failed(FailKind::Other) => "FAILED:OTHER",
        }
    }

    const OUTCOMES: [Outcome; 8] = [
        Outcome::Identified,
        Outcome::ClosedBeforeIdentify,
        Outcome::OtherNetwork,
        Outcome::Failed(FailKind::NotFound),
        Outcome::Failed(FailKind::Timeout),
        Outcome::Failed(FailKind::Unreachable),
        Outcome::Failed(FailKind::Denied),
        Outcome::Failed(FailKind::Other),
    ];

    fn outcome_of<E: serde::de::Error>(t: &str) -> Result<Outcome, E> {
        OUTCOMES.into_iter().find(|o| outcome_name(*o) == t).ok_or_else(|| bad("a dial outcome", t))
    }

    /// A dial's outcome.
    pub mod outcome {
        use super::*;
        /// Writes it.
        pub fn serialize<S: Serializer>(o: &Outcome, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(outcome_name(*o))
        }
        /// Reads it.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Outcome, D::Error> {
            outcome_of(&String::deserialize(d)?)
        }
    }

    /// A dial's outcome, or none.
    pub mod outcome_opt {
        use super::*;
        /// Writes it.
        pub fn serialize<S: Serializer>(o: &Option<Outcome>, s: S) -> Result<S::Ok, S::Error> {
            o.map(outcome_name).serialize(s)
        }
        /// Reads it.
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Outcome>, D::Error> {
            Option::<String>::deserialize(d)?.map(|t| outcome_of(&t)).transpose()
        }
    }
}

impl Book {
    /// A book with one configured address.
    pub fn new(addr: Multiaddr) -> Self {
        Self { addrs: vec![addr], learned: vec![], next: 0, avoid: vec![] }
    }

    /// Adds a configured address; returns whether it is new.
    pub fn add(&mut self, addr: Multiaddr) -> bool {
        if self.addrs.iter().any(|a| base(a) == base(&addr)) {
            return false;
        }
        self.addrs.push(addr);
        true
    }

    /// Takes a configured address out (and the same address if it was
    /// learned); returns whether none is left.
    pub fn drop(&mut self, addr: &Multiaddr) -> bool {
        let gone = base(addr);
        self.addrs.retain(|a| base(a) != gone);
        self.learned.retain(|a| base(a) != gone);
        self.next = 0;
        self.addrs.is_empty()
    }

    /// The addresses the peer announced: at most [`LEARNED_MAX`] of the TCP
    /// and onion ones.
    pub fn learn(&mut self, addrs: Vec<Multiaddr>) {
        self.learned = addrs.into_iter().filter(dialable).take(LEARNED_MAX).collect();
    }

    /// The addresses to dial in turn: configured, then learned; those that
    /// are not onion services first. Through Tor, never one Tor cannot
    /// reach (loopback, private, link-local), even when that leaves none:
    /// Tor refuses it at once, so such a peer isn't dialed at all.
    pub fn candidates(&self, through_tor: bool) -> Vec<&Multiaddr> {
        let configured: BTreeSet<Multiaddr> = self.addrs.iter().map(base).collect();
        let all: Vec<&Multiaddr> =
            self.addrs.iter().chain(self.learned.iter().filter(|l| !configured.contains(&base(l)))).collect();
        let usable: Vec<&Multiaddr> = all.iter().copied().filter(|a| !through_tor || !local(a)).collect();
        let usable = if usable.is_empty() && !through_tor { all } else { usable };
        let (onion, other): (Vec<&Multiaddr>, Vec<&Multiaddr>) = usable.into_iter().partition(|a| is_onion(a));
        other.into_iter().chain(onion).collect()
    }

    /// The next address in turn that did not just break, or the next one,
    /// ending in `/p2p/<peer>`.
    pub fn pick(&mut self, peer: PeerId, through_tor: bool) -> Multiaddr {
        let avoid: BTreeSet<Multiaddr> = self.avoid.drain(..).map(|a| base(&a)).collect();
        let cands = self.candidates(through_tor);
        let n = cands.len();
        let i =
            (0..n).map(|k| (self.next + k) % n).find(|&i| !avoid.contains(&base(cands[i]))).unwrap_or(self.next % n);
        let addr = cands[i].clone();
        self.next = i + 1;
        if p2p::peer_of(&addr).is_some() {
            addr
        } else {
            addr.with_p2p(peer).unwrap_or_else(|a| a)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str, peer: PeerId) -> Multiaddr {
        s.parse::<Multiaddr>().unwrap().with_p2p(peer).unwrap()
    }

    const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";

    #[test]
    fn addresses_are_kept_once_and_taken_in_turn() {
        let a = PeerId::random();
        let mut b = Book::new(addr(ONION, a));
        assert!(!b.add(addr(ONION, a)), "the same address again");
        assert!(b.add(addr("/dns4/sentry.example/tcp/6529", a)));
        // Its address that is not an onion service first, then the onion.
        assert_eq!(b.pick(a, false), addr("/dns4/sentry.example/tcp/6529", a));
        assert_eq!(b.pick(a, false), addr(ONION, a));
        assert_eq!(b.pick(a, false), addr("/dns4/sentry.example/tcp/6529", a));
    }

    #[test]
    fn a_learned_ip_address_comes_first_and_quic_is_left_out() {
        let a = PeerId::random();
        let mut b = Book::new(addr(ONION, a));
        b.learn(vec!["/ip4/192.0.2.7/tcp/6529".parse().unwrap(), "/ip4/192.0.2.7/udp/6529/quic-v1".parse().unwrap()]);
        assert_eq!(b.candidates(false).len(), 2);
        assert_eq!(b.pick(a, false), addr("/ip4/192.0.2.7/tcp/6529", a));
    }

    /// A peer whose connection broke is dialed by another address than the
    /// one that broke: its IP address after its onion address; with one
    /// address, that one (a fresh circuit).
    #[test]
    fn the_address_that_broke_is_not_first() {
        let a = PeerId::random();
        let onion = addr(ONION, a);
        let mut b = Book::new(onion.clone());
        b.learn(vec!["/ip4/192.0.2.7/tcp/6529".parse().unwrap()]);
        b.next = 1;
        b.avoid = vec![onion.clone()];
        assert_eq!(b.pick(a, false), addr("/ip4/192.0.2.7/tcp/6529", a));
        assert_eq!(b.pick(a, false), onion);
        let mut b = Book::new(onion.clone());
        b.avoid = vec![onion.clone()];
        assert_eq!(b.pick(a, false), onion);
    }

    /// Through Tor an address Tor cannot reach is never a candidate: left
    /// out beside others (a devnet node's loopback address beside its onion
    /// address), and alone it leaves none, so the peer isn't dialed.
    #[test]
    fn tor_never_picks_a_local_address() {
        let a = PeerId::random();
        let onion = addr(ONION, a);
        let loopback = addr("/ip4/127.0.0.1/tcp/44900", a);
        let mut b = Book::new(loopback.clone());
        b.add(onion.clone());
        let picks: BTreeSet<Multiaddr> = (0..6).map(|_| b.pick(a, true)).collect();
        assert_eq!(picks, [onion.clone()].into_iter().collect());
        // Without Tor (a devnet rack), the loopback address is first.
        assert_eq!(b.clone().candidates(false)[0], &loopback);
        // Alone, or with a private and a learned loopback only: none through Tor.
        let b = Book::new(loopback.clone());
        assert!(b.candidates(true).is_empty());
        assert_eq!(b.candidates(false), vec![&loopback]);
        let mut b = Book::new(addr("/ip4/192.168.1.7/tcp/44900", a));
        b.learn(vec![addr("/ip4/127.0.0.1/tcp/44901", a)]);
        assert!(b.candidates(true).is_empty());
        assert_eq!(b.candidates(false).len(), 2);
    }
}
