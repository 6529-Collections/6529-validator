//! The route of each call: direct, or through the built-in Tor client
//! (ARCHITECTURE.md §8.1).

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Why a call is made: Tor is configured per purpose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// A remote Ethereum server (`tor.ethereum`).
    Ethereum,
    /// Content or release downloads (`tor.fetches`).
    Fetch,
}

/// How a call travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// From this machine's own address.
    Direct,
    /// Through the built-in Tor client; the exit resolves the name.
    Tor,
}

/// The routing rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePolicy {
    /// `tor.ethereum` resolved.
    pub tor_ethereum: bool,
    /// `tor.fetches` resolved.
    pub tor_fetches: bool,
    /// `tor.direct`: host names, IP addresses or CIDR blocks reached
    /// directly.
    pub direct: Vec<String>,
}

/// The holder's "Connect without Tor on this network" (B119), as node-net
/// turns it on and off while the computer moves between networks. While it
/// is on, every call the policy would send through Tor goes direct, except
/// to an onion service: the holder chose that peers and Ethereum servers
/// see this network's IP address. Off by default, and never turned on by
/// the node by itself.
#[derive(Clone, Debug, Default)]
pub struct WithoutTor(Arc<AtomicBool>);

impl WithoutTor {
    /// Over the switch node-net holds (`node_net::without_tor`).
    pub fn from_switch(on: Arc<AtomicBool>) -> Self {
        WithoutTor(on)
    }

    /// Whether calls go out without Tor now.
    pub fn is_on(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// `route`, unless the switch is on: then direct, but for an onion
    /// service (or a URL with no host, which no transport can call).
    pub(crate) fn apply(&self, url: &str, route: Route) -> Route {
        if route == Route::Tor && self.is_on() && host_of(url).is_some_and(|h| !is_onion(&h)) {
            Route::Direct
        } else {
            route
        }
    }
}

/// The host of an `http(s)://` URL, lower case, without brackets, port or
/// a trailing dot: the host ureq connects to, read by the same parser
/// (`http::Uri`), so the route and the connection can never disagree on a
/// tricky URL (`http://a.example\@127.0.0.1/`, a stray `@` or `#`). A URL
/// that parser refuses has no host: its route is Tor, and no transport
/// could connect to it anyway.
pub(crate) fn host_of(url: &str) -> Option<String> {
    let uri: ureq::http::Uri = url.parse().ok()?;
    if !matches!(uri.scheme_str().map(str::to_ascii_lowercase).as_deref(), Some("http" | "https")) {
        return None;
    }
    let host = uri.host()?;
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty()).then_some(host)
}

/// A `.onion` name: an onion service, reachable only through Tor.
pub fn is_onion(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "onion" || h.ends_with(".onion")
}

/// Loopback, private (RFC 1918, RFC 4193) and link-local addresses, and
/// the name `localhost`: never through Tor, whose exits cannot reach them
/// anyway.
///
/// Not `*.localhost` or `*.local` (security review, Low "direct routes"):
/// the system resolver may send such a name to the network's DNS server
/// (and `.local` to every machine on the LAN, by mDNS), so a call to one
/// would leak the name from this machine. Such a name is routed like any
/// other: with Tor on it is refused, never sent ([`local_name`],
/// `OutboundTransport`), unless `tor.direct` lists it.
pub fn always_direct(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => local_v4(a),
        Ok(IpAddr::V6(a)) => {
            if let Some(v4) = a.to_ipv4_mapped() {
                return local_v4(v4);
            }
            a.is_loopback()
                || a.is_unspecified()
                || (a.segments()[0] & 0xfe00) == 0xfc00
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// A name only this machine or its network can resolve: `*.localhost`
/// (RFC 6761) and `*.local` (mDNS, RFC 6762). No Tor exit can reach one,
/// and asking an exit would only show it the name, so a call that the
/// route sends through Tor is refused instead, with the fix: list the name
/// in `tor.direct`, or use the address.
pub fn local_name(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.ends_with(".localhost") || host.ends_with(".local")
}

/// The refusal of a Tor route to a [`local_name`].
pub(crate) fn local_name_refusal(host: &str) -> String {
    format!(
        "{host} is a local name, which no Tor exit can resolve: not calling it through Tor. List it in tor.direct \
         to reach it directly, or use its IP address"
    )
}

fn local_v4(a: std::net::Ipv4Addr) -> bool {
    a.is_loopback() || a.is_private() || a.is_link_local() || a.is_unspecified()
}

fn in_cidr(host: &str, entry: &str) -> bool {
    let Some((net, bits)) = entry.split_once('/') else { return false };
    let (Ok(h), Ok(n), Ok(bits)) = (host.parse::<IpAddr>(), net.parse::<IpAddr>(), bits.parse::<u32>()) else {
        return false;
    };
    match (h, n) {
        (IpAddr::V4(h), IpAddr::V4(n)) if bits <= 32 => {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            u32::from(h) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(h), IpAddr::V6(n)) if bits <= 128 => {
            let mask = if bits == 0 { 0 } else { u128::MAX << (128 - bits) };
            u128::from(h) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

impl RoutePolicy {
    /// The route of a call to `url` for `purpose`.
    ///
    /// - `.onion` hosts: Tor, always (with Tor off the call fails, never
    ///   goes direct).
    /// - Tor off for the purpose: direct.
    /// - Loopback, private, link-local, `localhost`, and every valid
    ///   `tor.direct` host, IP or CIDR: direct. An entry
    ///   `node_api::config::check_direct_entry` refuses (`0.0.0.0/0`, a
    ///   URL, a wildcard) is ignored: it never widens what goes direct.
    /// - Everything else, and an unparsable URL: Tor. Never leak by mistake.
    ///   (A Tor route to a [`local_name`] is refused by the transports.)
    pub fn route(&self, url: &str, purpose: Purpose) -> Route {
        let host = host_of(url);
        if host.as_deref().is_some_and(is_onion) {
            return Route::Tor;
        }
        let tor = match purpose {
            Purpose::Ethereum => self.tor_ethereum,
            Purpose::Fetch => self.tor_fetches,
        };
        if !tor {
            return Route::Direct;
        }
        let Some(host) = host else { return Route::Tor };
        let host_ip = host.parse::<IpAddr>().ok();
        let listed = self.direct.iter().filter(|d| node_api::config::check_direct_entry(d).is_ok()).any(|d| {
            let d = d.trim().trim_end_matches('.');
            let d = d.strip_prefix('[').and_then(|v6| v6.strip_suffix(']')).unwrap_or(d);
            d.eq_ignore_ascii_case(&host)
                || in_cidr(&host, d)
                || (host_ip.is_some() && d.parse::<IpAddr>().ok() == host_ip)
        });
        if always_direct(&host) || listed {
            Route::Direct
        } else {
            Route::Tor
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> RoutePolicy {
        RoutePolicy {
            tor_ethereum: true,
            tor_fetches: true,
            direct: vec!["198.51.100.0/24".into(), "node.example".into(), "2001:db8::7".into()],
        }
    }

    #[test]
    fn local_and_listed_hosts_go_direct_the_rest_through_tor() {
        let p = policy();
        for url in [
            "http://127.0.0.1:18545",
            "http://localhost:5052/eth/v1",
            "http://LOCALHOST.:5052/eth/v1",
            "http://192.168.1.10:8545",
            "http://10.0.0.5",
            "http://[::1]:8545",
            "http://[fd00::1]:8545",
            "http://[::ffff:127.0.0.1]:8545",
            "http://198.51.100.7:8545",
            "https://NODE.example/rpc",
            "https://node.example./rpc",
            "http://[2001:0db8::0007]:8545",
            "http://user:pw@127.0.0.1:8545/key",
        ] {
            assert_eq!(p.route(url, Purpose::Ethereum), Route::Direct, "{url}");
        }
        for url in [
            "https://ethereum-rpc.publicnode.com",
            "https://203.0.113.9",
            "not a url",
            "https://[2001:db8::1]",
            "https://node.example.attacker.example/",
            "https://127.0.0.1.attacker.example/",
            "http://[::ffff:203.0.113.9]/",
        ] {
            assert_eq!(p.route(url, Purpose::Ethereum), Route::Tor, "{url}");
        }
    }

    #[test]
    fn tor_off_for_a_purpose_is_direct() {
        let p = RoutePolicy { tor_ethereum: false, tor_fetches: true, direct: vec![] };
        assert_eq!(p.route("https://eth.example", Purpose::Ethereum), Route::Direct);
        assert_eq!(p.route("https://arweave.net/x", Purpose::Fetch), Route::Tor);
    }

    #[test]
    fn onion_services_are_always_tor_even_when_listed_or_tor_is_off() {
        let onion = "http://exampleexampleexampleexampleexampleexampleexampleexampl.onion/eth";
        let off = RoutePolicy { tor_ethereum: false, tor_fetches: false, direct: vec![] };
        assert_eq!(off.route(onion, Purpose::Ethereum), Route::Tor);
        assert_eq!(off.route(onion, Purpose::Fetch), Route::Tor);
        let listed = RoutePolicy {
            tor_ethereum: true,
            tor_fetches: true,
            direct: vec!["exampleexampleexampleexampleexampleexampleexampleexampl.onion".into()],
        };
        assert_eq!(listed.route(onion, Purpose::Ethereum), Route::Tor);
        assert_eq!(off.route("https://sub.example.ONION.:443/", Purpose::Ethereum), Route::Tor);
        assert!(!always_direct("abc.onion"));
    }

    #[test]
    fn hosts_parse_with_ports_user_info_brackets_and_case() {
        assert_eq!(host_of("https://User:Pw@Eth.Example:8443/p?q#f").as_deref(), Some("eth.example"));
        assert_eq!(host_of("http://[2001:DB8::1]:80/").as_deref(), Some("2001:db8::1"));
        assert_eq!(host_of("http://203.0.113.1").as_deref(), Some("203.0.113.1"));
        assert_eq!(host_of("http:///path"), None);
        assert_eq!(host_of("no scheme"), None);
    }

    /// Security review, Low "direct routes" (PoC
    /// `names_resolved_by_the_local_resolver_go_direct`): `*.localhost` and
    /// `*.local` went direct, through the system resolver, which may ask the
    /// network's DNS server. Now they route like any name (and the
    /// transports refuse a Tor route to one); `localhost` itself, local
    /// addresses and listed names stay direct, and with Tor off everything
    /// is direct as before.
    #[test]
    fn local_names_are_direct_only_when_listed() {
        let p = RoutePolicy { direct: vec!["mynode.local".into()], ..policy() };
        for url in ["https://rpc.attacker.localhost/", "https://evil.local/", "https://eth.example.local./"] {
            assert_eq!(p.route(url, Purpose::Ethereum), Route::Tor, "{url}");
            assert!(local_name(&host_of(url).unwrap()), "{url}");
        }
        for url in ["http://mynode.local:8545", "http://MyNode.Local.:8545", "http://localhost:8545"] {
            assert_eq!(p.route(url, Purpose::Ethereum), Route::Direct, "{url}");
        }
        assert!(!local_name("localhost") && !local_name("node.example") && !local_name("local"));
        let off = RoutePolicy { tor_ethereum: false, tor_fetches: false, direct: vec![] };
        assert_eq!(off.route("http://mynode.local:8545", Purpose::Ethereum), Route::Direct);
        assert!(!always_direct("x.localhost") && !always_direct("x.local") && always_direct("LOCALHOST."));
    }

    /// Security review, Low "direct routes": an unchecked `tor.direct` of
    /// `0.0.0.0/0` made every IP direct. Entries the configuration refuses
    /// are ignored by the route, so they never widen it.
    #[test]
    fn refused_direct_entries_never_widen_the_direct_route() {
        let p = RoutePolicy {
            tor_ethereum: true,
            tor_fetches: true,
            direct: vec![
                "0.0.0.0/0".into(),
                "::/0".into(),
                "203.0.113.0/8".into(),
                "::ffff:0:0/96".into(),
                "https://node.example:8545/".into(),
                "*.example".into(),
                "node.example:8545".into(),
            ],
        };
        for url in [
            "https://203.0.113.9/",
            "http://[2001:db8::1]:8545",
            "http://[::ffff:203.0.113.9]/",
            "https://node.example/",
            "https://a.example/",
        ] {
            assert_eq!(p.route(url, Purpose::Ethereum), Route::Tor, "{url}");
        }
        // Valid entries next to them still count; bracketed IPv6 too.
        let p = RoutePolicy { direct: vec!["0.0.0.0/0".into(), "[2001:db8::9]".into(), "10.0.0.0/8".into()], ..p };
        assert_eq!(p.route("http://[2001:db8::9]:8545", Purpose::Ethereum), Route::Direct);
        assert_eq!(p.route("https://203.0.113.9/", Purpose::Ethereum), Route::Tor);
    }

    /// The PoC `route_and_ureq_agree_on_the_host_for_tricky_urls`: the
    /// route reads the host ureq connects to, or none (Tor) when ureq
    /// cannot parse the URL either.
    #[test]
    fn the_route_and_ureq_agree_on_the_host_of_tricky_urls() {
        use std::str::FromStr;
        for u in [
            r"http://evil.example\@127.0.0.1/",
            "http://127.0.0.1:8545@evil.example/",
            "http://evil.example#@127.0.0.1/",
            "http://evil.example?@127.0.0.1/",
            "http://[::1]evil.example/",
            "http://evil.example:8:@127.0.0.1/",
            "http://u:p@127.0.0.1:8545/",
            "http://127.0.0.1#.evil.example/",
        ] {
            let ours = host_of(u);
            let theirs = ureq::http::Uri::from_str(u)
                .ok()
                .and_then(|x| x.host().map(|h| h.trim_matches(['[', ']']).trim_end_matches('.').to_ascii_lowercase()));
            assert_eq!(ours, theirs, "{u}");
            if ours.is_none() {
                assert_eq!(policy().route(u, Purpose::Ethereum), Route::Tor, "{u}");
            }
        }
        assert_eq!(policy().route("http://127.0.0.1:8545@evil.example/", Purpose::Ethereum), Route::Tor);
    }

    #[test]
    fn cidr_entries_match_by_prefix_only() {
        assert!(in_cidr("198.51.100.200", "198.51.100.0/24"));
        assert!(!in_cidr("203.0.113.1", "198.51.100.0/24"));
        assert!(in_cidr("2001:db8::5", "2001:db8::/32"));
        assert!(!in_cidr("fd00::5", "2001:db8::/32"));
        assert!(in_cidr("203.0.113.1", "0.0.0.0/0"));
        assert!(!in_cidr("203.0.113.1", "203.0.113.0/33"));
        assert!(!in_cidr("eth.example", "203.0.113.0/24"));
    }
}
