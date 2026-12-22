//! The node's network adapter (`docs/node/ARCHITECTURE.md`, sections 2.5,
//! 2.9 and 3.5): lane net.
//!
//! | Module | Contents |
//! | --- | --- |
//! | [`P2pNetwork`] ([`network`]) | node-api's [`Network`] over the p2p crate's host. It owns a tokio runtime; its methods are synchronous |
//! | [`gossip`] | Inbound gossip: decoded with `protocol::messages::Message::decode`, refused on the wrong topic, judged by the node's [`InboundValidator`] on the host's validation threads; `proofs` ignored in 0.1; `releases` (the signed release list) judged by the release check ([`node_api::ports::ReleaseFeed`]) |
//! | [`wire`] | The sync protocols' CE records, the answer limits, the history bundle's pages |
//! | [`hosts`] | [`host_config`]: the p2p crate's `HostConfig` for home (Tor), home via relays, home without Tor, rack, rack behind sentries and devnet (loopback TCP); the bootstrap list and the addresses dialed (the release's machines by onion address through Tor, by IP address without it); the stable identity |
//! | [`bridges`] | The bridge ladder (B119): Tor's relays, then the built-in bridges through the lyrebird every release ships, each try and its result in the status, and what worked remembered per network |
//! | [`fetch`] | Requests the node makes often over any [`node_api::Network`]: every page of a cycle's votes |
//! | [`history`] | D130 for a joining node: [`HistoryClient`] ([`node_api::HistoryPeers`]) asks the connected peers, bootstrap nodes first, for what they serve of a cycle (the node checks it against its checkpoint, D156; who serves is not counted), and puts the bundle together page by page |
//! | [`location`] | Where a peer is, in words, from its connections' addresses: Tor, a local network, a relay, or its network prefix (/16, /32), never the whole address (D156) |
//! | [`redial`] | Which address of a bootstrap peer to dial next: configured, then announced, not onion first, another than the one that broke |
//! | [`sm::redial`] | The redial plan of the bootstrap list: one dial in flight per peer, waits by how the last dial ended, a wake from sleep, and what the dials met while no peer is connected |
//! | [`sm::mesh_alert`] | `NO_MESH`: peers connected and none in the votes mesh for ten minutes |
//! | [`without_tor`] | "Connect without Tor on this network" (B119): the holder's choice per network, kept as a salted hash of the default route's gateway; [`P2pNetwork`] rebuilds its host without Tor on that network and over Tor on any other |
//! | [`sm`] | The state machines: [`sm::connect`] (whether and how this validator reaches the network: Tor, the bridge ladder's round [`sm::ladder`], the holder's choice to connect without Tor on one network, the relay fallback) and its status [`sm::view`] |
//! | [`sm::onion_health`] | The health of the node's own onion service: tests of its address from outside and Arti's state; a few failed tests rebuild it, then restart Tor, and an alert says so if the trouble lasts |
//! | [`traffic`] | The hourly log line of what the peer-to-peer streams carried, by host, protocol, gossip topic and control part |
//!
//! Sync requests are decoded from [`wire`] records and answered by the
//! node's [`SyncServer`] on blocking threads, a few at a time; a request on
//! the wrong protocol, malformed or out of bounds is refused without the
//! node seeing it, and a peer has one history request in flight at most.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod below_votes;
pub mod book;
pub mod bridges;
pub mod chain;
pub mod connect;
pub mod exchange;
pub mod fetch;
pub mod gossip;
pub mod history;
pub mod hosts;
pub mod location;
pub mod network;
pub mod records;
pub mod redial;
pub mod sm;
pub mod torspeed;
pub mod traffic;
mod turns_shown;
pub mod wire;
pub mod without_tor;

pub use history::{Agreement, HistoryClient};
pub use hosts::{
    bootstrap_addrs, bootstrap_list, host_config, operator_name, parse_bootstrap, BootstrapPeer, HostPlan,
};
pub use network::P2pNetwork;
pub use without_tor::{NetworkSense, SystemSense, WithoutTorHere};

use node_api::ports::TopicKind;
use node_api::{Clock, DataDir, NetworkParams, Validated};
use std::sync::Arc;

/// The release's bootstrap list (P53 §8.5): seven machines, each by its
/// onion address and by its fixed public IP address,
/// TCP and QUIC on port 4001 and, from rc.8, libp2p over WebSocket over TLS
/// on TCP port 443 (`/tls/ws`, [`p2p::wss`]) and QUIC on UDP port 443, for
/// networks that let only HTTPS out (B119), under the same peer ID. A node
/// through Tor dials the onion addresses only, as before rc.6; a node
/// without Tor dials the IP addresses ([`hosts::bootstrap_addrs`]), and
/// one that connects without Tor on one network by its holder's choice
/// dials the port-443 ones first ([`hosts::without_tor_config`]). (rc.5 kept the
/// first of rc.4's two machines and added three, by onion address only;
/// rc.6 adds the three's IP addresses, so that a node without Tor reaches
/// them; rc.13 adds four more machines in other parts of the world, by
/// both, and drops the first, which had its onion address only and is shut
/// down.) Trusted community
/// members run the next ones (VA15, D144): each release adds those that are
/// up and drops those that are gone. Each entry is a multiaddr ending in
/// `/p2p/<peer id>`, with no operator name: no
/// release labels a machine with who runs it (D156), so each machine counts
/// as its own, as an unnamed entry of `p2p.bootstrap` does. (rc.4 named
/// both "6529", one operator, and a validator 6529 runs behind them could
/// not take the history.) `p2p.bootstrap` adds to the list (`validator
/// peers add`, Settings › Peers), and `p2p.replace_bootstrap` replaces it.
pub const RELEASE_BOOTSTRAP: &[&str] = &[
    "/onion3/6srdp4bq3a46x2nctq4cwtgj42byhisphedhveqy4jzzevgb5ahld2ad:6529/p2p/12D3KooWJGxj3YhpdhVtYh7RjZ5iEvxVWk4wB5qv5zrZ5inNdWeT",
    "/ip4/100.60.44.180/tcp/4001/p2p/12D3KooWJGxj3YhpdhVtYh7RjZ5iEvxVWk4wB5qv5zrZ5inNdWeT",
    "/ip4/100.60.44.180/udp/4001/quic-v1/p2p/12D3KooWJGxj3YhpdhVtYh7RjZ5iEvxVWk4wB5qv5zrZ5inNdWeT",
    "/ip4/100.60.44.180/tcp/443/tls/ws/p2p/12D3KooWJGxj3YhpdhVtYh7RjZ5iEvxVWk4wB5qv5zrZ5inNdWeT",
    "/ip4/100.60.44.180/udp/443/quic-v1/p2p/12D3KooWJGxj3YhpdhVtYh7RjZ5iEvxVWk4wB5qv5zrZ5inNdWeT",
    "/onion3/5ctzvjnv7xzle32jkuqtxpozf7spomzqe5erz5qq4wrtzxribjnvqbqd:6529/p2p/12D3KooWMZckwAsa4H4ZCpLfTwzWMVgZhaijqjtTnBnuHZuwRkhn",
    "/ip4/3.122.28.197/tcp/4001/p2p/12D3KooWMZckwAsa4H4ZCpLfTwzWMVgZhaijqjtTnBnuHZuwRkhn",
    "/ip4/3.122.28.197/udp/4001/quic-v1/p2p/12D3KooWMZckwAsa4H4ZCpLfTwzWMVgZhaijqjtTnBnuHZuwRkhn",
    "/ip4/3.122.28.197/tcp/443/tls/ws/p2p/12D3KooWMZckwAsa4H4ZCpLfTwzWMVgZhaijqjtTnBnuHZuwRkhn",
    "/ip4/3.122.28.197/udp/443/quic-v1/p2p/12D3KooWMZckwAsa4H4ZCpLfTwzWMVgZhaijqjtTnBnuHZuwRkhn",
    "/onion3/v6p6jh2syeaol2k5gcf4fd65qgofoo7pr24ok4nkgidgkjve7jgdakad:6529/p2p/12D3KooWQnhEwwAJodCEB86DUr3pMRgHoLKrJYS62K4x6sCNwRwK",
    "/ip4/18.140.106.214/tcp/4001/p2p/12D3KooWQnhEwwAJodCEB86DUr3pMRgHoLKrJYS62K4x6sCNwRwK",
    "/ip4/18.140.106.214/udp/4001/quic-v1/p2p/12D3KooWQnhEwwAJodCEB86DUr3pMRgHoLKrJYS62K4x6sCNwRwK",
    "/ip4/18.140.106.214/tcp/443/tls/ws/p2p/12D3KooWQnhEwwAJodCEB86DUr3pMRgHoLKrJYS62K4x6sCNwRwK",
    "/ip4/18.140.106.214/udp/443/quic-v1/p2p/12D3KooWQnhEwwAJodCEB86DUr3pMRgHoLKrJYS62K4x6sCNwRwK",
    "/onion3/hq4og3u4axlivrga675dix446ulizh2utaq4otzlwrkire7sdm3lwqad:6529/p2p/12D3KooWQKSza9zBwD5KYYELmrZ5677N9Fbk8S5SdEN3DXgJ2g1o",
    "/ip4/32.187.74.42/tcp/4001/p2p/12D3KooWQKSza9zBwD5KYYELmrZ5677N9Fbk8S5SdEN3DXgJ2g1o",
    "/ip4/32.187.74.42/udp/4001/quic-v1/p2p/12D3KooWQKSza9zBwD5KYYELmrZ5677N9Fbk8S5SdEN3DXgJ2g1o",
    "/ip4/32.187.74.42/tcp/443/tls/ws/p2p/12D3KooWQKSza9zBwD5KYYELmrZ5677N9Fbk8S5SdEN3DXgJ2g1o",
    "/ip4/32.187.74.42/udp/443/quic-v1/p2p/12D3KooWQKSza9zBwD5KYYELmrZ5677N9Fbk8S5SdEN3DXgJ2g1o",
    "/onion3/ynapqhjubfq6b2vqex33liv5ekkjwlyi7hhzkw3eizocuorpyluie3qd:6529/p2p/12D3KooWFCtL5aCdmM7skXnBt92vRv5rjK3RLxurtBHuizS4WYU1",
    "/ip4/52.67.234.146/tcp/4001/p2p/12D3KooWFCtL5aCdmM7skXnBt92vRv5rjK3RLxurtBHuizS4WYU1",
    "/ip4/52.67.234.146/udp/4001/quic-v1/p2p/12D3KooWFCtL5aCdmM7skXnBt92vRv5rjK3RLxurtBHuizS4WYU1",
    "/ip4/52.67.234.146/tcp/443/tls/ws/p2p/12D3KooWFCtL5aCdmM7skXnBt92vRv5rjK3RLxurtBHuizS4WYU1",
    "/ip4/52.67.234.146/udp/443/quic-v1/p2p/12D3KooWFCtL5aCdmM7skXnBt92vRv5rjK3RLxurtBHuizS4WYU1",
    "/onion3/kceoiyooebgw2hxzlzzgg56bnjcakstrd3lb6wcjk2pgvlvg52r34uid:6529/p2p/12D3KooWQMwa6R7xQDQyshgKDz7Sa1UJrKhwfoJHt9vk5YBQpdcn",
    "/ip4/15.206.222.195/tcp/4001/p2p/12D3KooWQMwa6R7xQDQyshgKDz7Sa1UJrKhwfoJHt9vk5YBQpdcn",
    "/ip4/15.206.222.195/udp/4001/quic-v1/p2p/12D3KooWQMwa6R7xQDQyshgKDz7Sa1UJrKhwfoJHt9vk5YBQpdcn",
    "/ip4/15.206.222.195/tcp/443/tls/ws/p2p/12D3KooWQMwa6R7xQDQyshgKDz7Sa1UJrKhwfoJHt9vk5YBQpdcn",
    "/ip4/15.206.222.195/udp/443/quic-v1/p2p/12D3KooWQMwa6R7xQDQyshgKDz7Sa1UJrKhwfoJHt9vk5YBQpdcn",
    "/onion3/i5sq54r5ou7l2mnzly6tg3lapdine2d3tq4zqafzzxvavvjrzgefhkqd:6529/p2p/12D3KooWSgGsjs6uBaKN72wSEzwRZi9TKNrrouexH4z2H4DxBFri",
    "/ip4/3.115.246.162/tcp/4001/p2p/12D3KooWSgGsjs6uBaKN72wSEzwRZi9TKNrrouexH4z2H4DxBFri",
    "/ip4/3.115.246.162/udp/4001/quic-v1/p2p/12D3KooWSgGsjs6uBaKN72wSEzwRZi9TKNrrouexH4z2H4DxBFri",
    "/ip4/3.115.246.162/tcp/443/tls/ws/p2p/12D3KooWSgGsjs6uBaKN72wSEzwRZi9TKNrrouexH4z2H4DxBFri",
    "/ip4/3.115.246.162/udp/443/quic-v1/p2p/12D3KooWSgGsjs6uBaKN72wSEzwRZi9TKNrrouexH4z2H4DxBFri",
];

/// What the adapter is built from.
#[derive(Clone)]
pub struct NetParams {
    /// The network: topics and identify name its NETWORK_ID.
    pub network: NetworkParams,
    /// The validated configuration (mode, Tor, `[p2p]`).
    pub config: Validated,
    /// The data directory (the stable identity, Arti's directories).
    pub data: DataDir,
    /// Protocol time, for receipt times.
    pub clock: Arc<dyn Clock>,
    /// The Tor client shared with the outbound HTTP (node-outbound), when
    /// Tor is on.
    pub tor: Option<p2p::tor::Tor>,
}

/// The topic a message kind travels on, `None` for sync-only objects
/// (Roster).
pub fn topic_of(message: &protocol::messages::Message) -> Option<TopicKind> {
    use protocol::messages::Message as M;
    Some(match message {
        M::Vote(_) => TopicKind::Votes,
        M::Grant(_) | M::DelegateGrant(_) => TopicKind::Grants,
        M::Certificate(_) => TopicKind::Certs,
        M::CycleReport(_) | M::CompareReport(_) => TopicKind::Reports,
        M::Evidence(_) => TopicKind::Evidence,
        M::TProof(_) => TopicKind::Proofs,
        M::Roster(_) => return None,
    })
}

/// The p2p crate's topic for a [`TopicKind`].
pub fn p2p_topic(t: TopicKind) -> p2p::Topic {
    match t {
        TopicKind::Votes => p2p::Topic::Votes,
        TopicKind::Grants => p2p::Topic::Grants,
        TopicKind::Certs => p2p::Topic::Certs,
        TopicKind::Reports => p2p::Topic::Reports,
        TopicKind::Evidence => p2p::Topic::Evidence,
        TopicKind::Proofs => p2p::Topic::Proofs,
        TopicKind::Releases => p2p::Topic::Releases,
    }
}

/// The [`TopicKind`] of a p2p topic.
pub fn topic_kind(t: p2p::Topic) -> TopicKind {
    match t {
        p2p::Topic::Votes => TopicKind::Votes,
        p2p::Topic::Grants => TopicKind::Grants,
        p2p::Topic::Certs => TopicKind::Certs,
        p2p::Topic::Reports => TopicKind::Reports,
        p2p::Topic::Evidence => TopicKind::Evidence,
        p2p::Topic::Proofs => TopicKind::Proofs,
        p2p::Topic::Releases => TopicKind::Releases,
    }
}

/// A peer as node-api names it: its peer ID in base58.
pub fn peer_ref(peer: &p2p::PeerId) -> node_api::ports::PeerRef {
    node_api::ports::PeerRef(peer.to_base58())
}

/// A peer's release as node-api shows it
/// ([`node_api::ports::Network::peer_releases`]), from the agent string it
/// sent in identify as the host keeps it: the release
/// `p2p::protocols::agent_release` reads in it, else
/// [`node_api::status::AGENT_RELEASE_UNKNOWN`] (other software, the name
/// alone of a release up to 0.1.0-rc.8, or a release it can't read).
pub fn release_of_agent(agent: &str) -> String {
    use p2p::protocols::{agent_release, AgentRelease};
    match agent_release(agent) {
        AgentRelease::Release(r) => node_api::status::agent_release_shown(r),
        AgentRelease::Unversioned | AgentRelease::Other => node_api::status::AGENT_RELEASE_UNKNOWN.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_topic_maps_to_the_p2p_crates_and_back() {
        for t in [
            TopicKind::Votes,
            TopicKind::Grants,
            TopicKind::Certs,
            TopicKind::Reports,
            TopicKind::Evidence,
            TopicKind::Proofs,
            TopicKind::Releases,
        ] {
            assert_eq!(topic_kind(p2p_topic(t)), t);
        }
    }

    /// The release's list: every entry parses as the node reads it at start
    /// and names no operator (D156: no release labels a machine; each counts
    /// as its own, by its peer ID). Seven machines, each with one version-3
    /// onion address on port 6529, listed first, and one public IPv4 address
    /// (rc.6, for a node without Tor; rc.13 adds four machines and drops the
    /// one with an onion address only), TCP and QUIC on port 4001, and (rc.8,
    /// B119) WebSocket over TLS on TCP port 443 and QUIC on UDP port 443,
    /// under the onion entry's peer ID. No host name: the list
    /// needs no DNS (VX10). Each machine is a different peer at a different
    /// onion service and IP address.
    #[test]
    fn the_release_list_is_seven_machines_by_onion_and_ip_with_no_labels() {
        use p2p::multiaddr::Protocol;
        let peers: Vec<BootstrapPeer> = RELEASE_BOOTSTRAP.iter().map(|e| parse_bootstrap(e).unwrap()).collect();
        let mut machines: Vec<Vec<&BootstrapPeer>> = Vec::new();
        for (e, b) in RELEASE_BOOTSTRAP.iter().zip(&peers) {
            assert!(!e.contains('='), "{e}: no operator name");
            assert_eq!(b.operator, format!("peer:{}", b.peer), "{e}: its own, by its peer ID");
            assert_eq!(b.addr.to_string(), *e, "canonical form");
            assert!(e.contains("/p2p/12D3KooW") && !e.contains("/dns") && !e.contains("/ip6/"), "{e}");
            if p2p::onion::is_onion(&b.addr) {
                assert!(e.starts_with("/onion3/") && e.contains(":6529/p2p/"), "{e}");
                // The onion host as Arti dials it: 56 base32 characters, version 3.
                let host = e["/onion3/".len()..].split_once(':').unwrap().0;
                let mut onion = b.addr.clone();
                onion.pop();
                assert_eq!(p2p::onion::onion3_multiaddr(&format!("{host}.onion"), 6529), Some(onion), "{e}");
            } else {
                let parts: Vec<Protocol> = b.addr.iter().collect();
                let Some(Protocol::Ip4(ip)) = parts.first() else { panic!("{e}: an IPv4 address") };
                let shared = ip.octets()[0] == 100 && (ip.octets()[1] & 0xc0) == 64;
                assert!(
                    !(ip.is_private()
                        || ip.is_loopback()
                        || ip.is_link_local()
                        || ip.is_unspecified()
                        || ip.is_documentation()
                        || ip.is_broadcast()
                        || ip.is_multicast()
                        || shared),
                    "{e}: a public address"
                );
                assert!(
                    matches!(parts[1..], [Protocol::Tcp(4001), Protocol::P2p(_)])
                        || matches!(parts[1..], [Protocol::Udp(4001), Protocol::QuicV1, Protocol::P2p(_)])
                        || matches!(parts[1..], [Protocol::Tcp(443), Protocol::Tls, Protocol::Ws(_), Protocol::P2p(_)])
                        || matches!(parts[1..], [Protocol::Udp(443), Protocol::QuicV1, Protocol::P2p(_)]),
                    "{e}: TCP or QUIC on port 4001, or WebSocket over TLS or QUIC on port 443"
                );
            }
            match machines.iter_mut().find(|m| m[0].peer == b.peer) {
                Some(m) => m.push(b),
                None => machines.push(vec![b]),
            }
        }
        assert_eq!(machines.len(), 7, "seven machines");
        for (i, m) in machines.iter().enumerate() {
            assert!(p2p::onion::is_onion(&m[0].addr), "each machine's onion address comes first");
            assert_eq!(m.iter().filter(|b| p2p::onion::is_onion(&b.addr)).count(), 1, "one onion service a machine");
            let ip: Vec<String> = m[1..].iter().map(|b| b.addr.to_string()).collect();
            assert_eq!(ip.len(), 4, "TCP and QUIC on 4001, WebSocket over TLS and QUIC on 443: {ip:?}");
            let host = |s: &str| s.split('/').nth(2).unwrap().to_string();
            assert!(ip.iter().all(|a| host(a) == host(&ip[0])), "one IP address a machine");
            assert!(ip[0].contains("/tcp/4001/") && ip[1].contains("/udp/4001/quic-v1/"), "{ip:?}");
            assert!(ip[2].contains("/tcp/443/tls/ws/") && ip[3].contains("/udp/443/quic-v1/"), "{ip:?}");
            for n in &machines[i + 1..] {
                assert_ne!(m[0].peer, n[0].peer, "one peer ID a machine");
                assert_ne!(m[0].addr.iter().next(), n[0].addr.iter().next(), "one onion service a machine");
                assert_ne!(m[0].operator, n[0].operator, "each machine its own source");
                assert_ne!(m[1].addr.iter().next(), n[1].addr.iter().next(), "one IP address a machine");
            }
        }
    }

    /// 0.31.2: a peer's release from its agent string, as the host keeps
    /// it (`p2p::protocols::sanitized_agent`): the release a node's own
    /// agent names, else "unknown", never more of what the peer sent.
    #[test]
    fn a_peer_s_release_is_its_agent_s_or_unknown() {
        use node_api::status::AGENT_RELEASE_UNKNOWN;
        use p2p::protocols::{agent_version, sanitized_agent, AGENT_VERSION};
        assert_eq!(release_of_agent(&agent_version("0.31.2")), "0.31.2");
        assert_eq!(release_of_agent(&agent_version(node_api::RELEASE)), node_api::RELEASE);
        // A later release may add a comment after a space: the release alone.
        assert_eq!(release_of_agent("6529-validator/0.31.2 (anything at all)"), "0.31.2");
        let long = format!("6529-validator/0.31.2 {}", "x".repeat(10_000));
        assert_eq!(release_of_agent(&sanitized_agent(&long)), "0.31.2");
        // The parser's limit and the API's are one: a release of exactly 32
        // characters reaches the API whole, raw or as the host keeps it.
        let at_limit = "9".repeat(node_api::status::MAX_AGENT_RELEASE_CHARS);
        assert_eq!(at_limit.len(), 32);
        assert_eq!(release_of_agent(&agent_version(&at_limit)), at_limit);
        assert_eq!(release_of_agent(&sanitized_agent(&agent_version(&at_limit))), at_limit);
        for odd in [
            AGENT_VERSION.to_string(),
            String::new(),
            "rust-libp2p/0.57.0".into(),
            "6529-validator/".into(),
            "6529-validator/0.31.2;rm".into(),
            "6529-validator/0.31.2\u{1b}[2J".into(),
            "6529-validator/<b>0.31.2</b>".into(),
            format!("6529-validator/0.31.2{}", "x".repeat(10_000)),
            format!("6529-validator/{}", "9".repeat(33)),
        ] {
            assert_eq!(release_of_agent(&odd), AGENT_RELEASE_UNKNOWN, "{odd:?}");
            assert_eq!(release_of_agent(&sanitized_agent(&odd)), AGENT_RELEASE_UNKNOWN, "{odd:?}");
        }
    }
}
