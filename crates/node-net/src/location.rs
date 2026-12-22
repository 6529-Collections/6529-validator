//! Where a peer is, in words, from the addresses of its open connections
//! (D156): a joining node shows where each machine that served its history
//! is. Never the address itself: no log line, status or page carries a
//! whole IP address of anyone.
//!
//! | Address | Words |
//! | --- | --- |
//! | an onion service | "Tor, location unknown" |
//! | loopback, private, link-local, shared (CGNAT), unique local IPv6, `localhost`, the memory transport | "this machine or a local network" |
//! | a public IPv4 or IPv6 address, with the IP data the release ships | its country, and "data center" for a provider's network ([`set_ip_place`]) |
//! | a public IPv4 address, without | its /16 network: `192.0.0.0/16` |
//! | a public IPv6 address | its /32 network: `2001:db8::/32` |
//! | a relayed circuit (`/p2p-circuit`) | "through a relay" |
//! | a host name, anything else | "location unknown" |
//!
//! The local ranges are those a Tor exit refuses, as node-ui's `peers`
//! module names them for the peer list.

pub use node_api::ports::{LOCATION_LOCAL, LOCATION_RELAYED, LOCATION_TOR, LOCATION_UNKNOWN};
use p2p::multiaddr::Protocol;
use p2p::Multiaddr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where an address is from the IP data the release ships (DB-IP's IP to
/// Country and IP to ASN Lite, in the `geo` crate), in words: set once at
/// start by `validator run` ([`set_ip_place`]), when the data is there.
type IpPlace = Box<dyn Fn(&IpAddr) -> Option<String> + Send + Sync>;

static IP_PLACE: std::sync::OnceLock<IpPlace> = std::sync::OnceLock::new();

/// Gives this process the IP data's lookup (`node::labels::ip_place`). The
/// first call wins; a node without the data never calls it, and the
/// address's network prefix stands in.
pub fn set_ip_place(place: IpPlace) {
    let _ = IP_PLACE.set(place);
}

/// Where `ip` is from the IP data ([`set_ip_place`]); `None` without it,
/// and the address's network prefix stands in ([`location_of`]).
pub fn place_from_ip_db(ip: &IpAddr) -> Option<String> {
    IP_PLACE.get().and_then(|f| f(ip))
}

fn local_v4(v4: &Ipv4Addr) -> bool {
    v4.is_loopback()
        || v4.is_private()
        || v4.is_unspecified()
        || v4.is_link_local()
        || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        || v4.is_broadcast()
        || v4.is_multicast()
}

fn local_v6(v6: &Ipv6Addr) -> bool {
    v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local() || v6.is_unicast_link_local() || v6.is_multicast()
}

/// Where an IP address is, in words: local, its country from the IP
/// database, else its network (/16 for IPv4, /32 for IPv6).
pub fn location_of_ip(ip: IpAddr) -> String {
    let ip = ip.to_canonical();
    let local = match &ip {
        IpAddr::V4(v4) => local_v4(v4),
        IpAddr::V6(v6) => local_v6(v6),
    };
    if local {
        return LOCATION_LOCAL.to_string();
    }
    if let Some(place) = place_from_ip_db(&ip) {
        return place;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.0.0/16", o[0], o[1])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{}/32", Ipv6Addr::new(s[0], s[1], 0, 0, 0, 0, 0, 0))
        }
    }
}

/// Where the peer at `addr` is, in words ([`location_of_ip`] for an IP
/// address).
pub fn location_of(addr: &Multiaddr) -> String {
    if addr.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
        return LOCATION_RELAYED.to_string();
    }
    match addr.iter().next() {
        Some(Protocol::Onion3(_) | Protocol::Onion(..)) => LOCATION_TOR.to_string(),
        Some(Protocol::Ip4(v4)) => location_of_ip(IpAddr::V4(v4)),
        Some(Protocol::Ip6(v6)) => location_of_ip(IpAddr::V6(v6)),
        Some(Protocol::Memory(_)) => LOCATION_LOCAL.to_string(),
        Some(Protocol::Dns(h) | Protocol::Dns4(h) | Protocol::Dns6(h)) if h.eq_ignore_ascii_case("localhost") => {
            LOCATION_LOCAL.to_string()
        }
        _ => LOCATION_UNKNOWN.to_string(),
    }
}

/// Where a peer is from the addresses of its open connections (as
/// `node_api::Network::peer_addresses` gives them): the one that says
/// most, a country or network over Tor, over a relay, over a local
/// network; "location unknown" with none, or none that parses.
pub fn location_of_peer(addresses: &[String]) -> String {
    let rank = |w: &str| match w {
        LOCATION_UNKNOWN => 0,
        LOCATION_LOCAL => 1,
        LOCATION_RELAYED => 2,
        LOCATION_TOR => 3,
        _ => 4,
    };
    addresses
        .iter()
        .filter_map(|a| a.parse::<Multiaddr>().ok())
        .map(|a| location_of(&a))
        .max_by_key(|w| rank(w))
        .unwrap_or_else(|| LOCATION_UNKNOWN.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(addr: &str) -> String {
        location_of(&addr.parse().unwrap())
    }

    #[test]
    fn an_ip_address_shows_as_its_network_only() {
        assert_eq!(at("/ip4/192.0.2.44/tcp/4001"), "192.0.0.0/16");
        let peer = p2p::Keypair::generate_ed25519().public().to_peer_id();
        assert_eq!(at(&format!("/ip4/192.0.2.44/tcp/4001/p2p/{peer}")), "192.0.0.0/16");
        assert_eq!(at("/ip6/2001:db8:85a3::8a2e:370:7334/tcp/4001"), "2001:db8::/32");
        // An IPv4 address carried in IPv6 is the IPv4 address's network.
        assert_eq!(at("/ip6/::ffff:192.0.2.44/tcp/4001"), "192.0.0.0/16");
        for w in [at("/ip4/192.0.2.44/tcp/4001"), at("/ip6/2001:db8:85a3::8a2e:370:7334/tcp/4001")] {
            assert!(!w.contains("44") && !w.contains("7334"), "never the whole address: {w}");
        }
    }

    #[test]
    fn tor_local_relayed_and_named_peers_say_so() {
        assert_eq!(at("/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529"), LOCATION_TOR);
        for local in [
            "/ip4/127.0.0.1/tcp/4001",
            "/ip4/10.1.2.3/tcp/4001",
            "/ip4/172.16.0.9/tcp/4001",
            "/ip4/192.168.1.20/tcp/4001",
            "/ip4/169.254.1.1/tcp/4001",
            "/ip4/100.64.0.1/tcp/4001",
            "/ip6/::1/tcp/4001",
            "/ip6/fd00::1/tcp/4001",
            "/ip6/fe80::1/tcp/4001",
            "/dns4/localhost/tcp/4001",
            "/memory/77",
        ] {
            assert_eq!(at(local), LOCATION_LOCAL, "{local}");
        }
        let relay = p2p::Keypair::generate_ed25519().public().to_peer_id();
        assert_eq!(at(&format!("/ip4/192.0.2.7/tcp/4001/p2p/{relay}/p2p-circuit")), LOCATION_RELAYED);
        assert_eq!(at("/dns4/validator.example.org/tcp/4001"), LOCATION_UNKNOWN);
        assert_eq!(place_from_ip_db(&"192.0.2.44".parse().unwrap()), None, "no IP database on this branch");
    }

    #[test]
    fn a_peer_shows_the_address_that_says_most() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(location_of_peer(&[]), LOCATION_UNKNOWN);
        assert_eq!(location_of_peer(&s(&["not an address"])), LOCATION_UNKNOWN);
        assert_eq!(location_of_peer(&s(&["/ip4/10.0.0.2/tcp/1", "/ip4/192.0.2.9/tcp/1"])), "192.0.0.0/16");
        assert_eq!(
            location_of_peer(&s(&[
                "/ip4/10.0.0.2/tcp/1",
                "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529"
            ])),
            LOCATION_TOR
        );
    }
}
