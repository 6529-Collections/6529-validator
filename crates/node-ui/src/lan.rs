//! Who may reach the page off loopback (Settings › Access, `ui.lan`).
//!
//! With Access on, the page listens on every interface (`0.0.0.0`) or on
//! the holder's own `ui.bind`, so on a server with a public address it
//! would answer the whole internet. The accept loop (server.rs) serves a
//! connection only when its peer is on one of this computer's private or
//! local networks, or is this computer itself ([`admitted`]); any other
//! is closed at once, unanswered, and logged once per address, in memory
//! that stays bounded.
//!
//! The peer is the address the system's accept gives: the page has no
//! proxy and no TLS layer of its own, so nothing in between can name
//! another one. A proxy the holder puts in front of the page is seen as
//! the proxy's own address.

use crate::http::Throttle;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Whether a connection from `ip` may be served with Access on: loopback;
/// the private ranges 10/8, 172.16/12, 192.168/16, 100.64/10 (carrier-grade
/// NAT, and VPNs such as Tailscale) and fc00::/7; the link-local ranges
/// 169.254/16 and fe80::/10; and the IPv4-mapped IPv6 form of each IPv4
/// one (`::ffff:192.168.1.7`, as a dual-stack socket names an IPv4 peer).
/// Nothing else: no public address, and no unspecified, multicast,
/// broadcast or other special one.
pub fn allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => v4_allowed(a),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => v4_allowed(v4),
            None => v6_allowed(a),
        },
    }
}

/// Whether the accept loop serves, with Access on, a connection from
/// `peer` whose own end on this computer is `local` (its `local_addr`): a
/// peer [`allowed`], or this computer itself. A program here that connects
/// to an address of this computer's own comes from that same address: the
/// CLI and the app reach a page on a holder's `ui.bind` that is a public
/// address that way. No other host can: the handshake's answer to such a
/// source would go to this computer, so the connection never opens.
pub fn admitted(peer: IpAddr, local: Option<IpAddr>) -> bool {
    allowed(peer) || local.is_some_and(|l| l.to_canonical() == peer.to_canonical())
}

/// Loopback 127/8; private 10/8, 172.16/12, 192.168/16; shared 100.64/10;
/// link-local 169.254/16.
fn v4_allowed(a: Ipv4Addr) -> bool {
    matches!(
        a.octets(),
        [127, ..] | [10, ..] | [172, 16..=31, ..] | [192, 168, ..] | [100, 64..=127, ..] | [169, 254, ..]
    )
}

/// Loopback ::1; unique local fc00::/7; link-local fe80::/10.
fn v6_allowed(a: Ipv6Addr) -> bool {
    a == Ipv6Addr::LOCALHOST || matches!(a.segments()[0], 0xfc00..=0xfdff | 0xfe80..=0xfebf)
}

/// How many refused addresses are remembered, each logged once: past it,
/// refusals from addresses not remembered are counted, and said at most
/// once a minute ([`Throttle`]).
pub(crate) const REMEMBERED: usize = 256;

/// The addresses whose connections were closed unanswered, so each is
/// logged once, in memory that does not grow past [`REMEMBERED`].
#[derive(Debug, Default)]
pub(crate) struct Outsiders {
    seen: HashSet<IpAddr>,
    more: Throttle,
}

impl Outsiders {
    pub(crate) fn new() -> Outsiders {
        Outsiders::default()
    }

    /// A connection from `ip` was closed: the line to log now, if any. An
    /// address said before is never said again; once [`REMEMBERED`] are
    /// kept, the rest are counted ([`Outsiders::flush`]).
    pub(crate) fn refused(&mut self, ip: IpAddr, now: Instant) -> Option<String> {
        let ip = ip.to_canonical();
        if self.seen.contains(&ip) {
            return None;
        }
        if self.seen.len() < REMEMBERED {
            self.seen.insert(ip);
            return Some(format!(
                "the page closed a connection from {ip} without answering: with Settings › Access on, it answers \
                 only on this computer's private and local networks; more from {ip} are closed without a line"
            ));
        }
        let before = self.more.said_before();
        self.more.hit(now, Duration::ZERO).map(|h| more_line(h.count, before))
    }

    /// The count held since the last line, once its minute has passed.
    pub(crate) fn flush(&mut self, now: Instant) -> Option<String> {
        self.more.flush(now).map(|h| more_line(h.count, true))
    }
}

fn more_line(count: u64, before: bool) -> String {
    let what = if count == 1 { "1 connection".to_string() } else { format!("{count} connections") };
    let since = if before { " since the last such line" } else { "" };
    format!(
        "the page closed {what} from other addresses outside this computer's private and local networks without \
         answering{since}"
    )
}

/// Where a browser on this computer's network opens the page, for
/// Settings › Access: a bind on one address is that address; a bind on
/// every IPv4 interface takes the address this computer sends from toward
/// the internet, which the system's routing picks for a UDP socket's
/// `connect` without a packet going out. Only a private or local address
/// ([`allowed`], loopback aside), since the page answers no other. None on
/// loopback, on every IPv6 interface, and when the system has no route.
/// On a computer on two networks (Wi-Fi and a VPN, say) it is the one
/// toward the internet; the page answers on the other too. The routing's
/// answer is kept for [`ROUTED_FOR`], so the session API, asked on every
/// page load, opens a socket at most once a minute.
pub(crate) fn address(bind: SocketAddr) -> Option<SocketAddr> {
    let ip = match bind.ip() {
        IpAddr::V4(a) if a.is_unspecified() => {
            let mut kept = ROUTED.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            routed(&mut kept, Instant::now(), toward_the_internet)?
        }
        ip => ip,
    };
    (!ip.is_unspecified() && !ip.is_loopback() && allowed(ip)).then_some(SocketAddr::new(ip, bind.port()))
}

/// How long the routing's answer is kept ([`address`]).
const ROUTED_FOR: Duration = Duration::from_secs(60);

/// The routing's last answer, and when it was asked.
static ROUTED: Mutex<Option<(Instant, Option<IpAddr>)>> = Mutex::new(None);

/// `kept`'s answer while it is younger than [`ROUTED_FOR`]; else `ask`'s,
/// kept from `now`.
fn routed(
    kept: &mut Option<(Instant, Option<IpAddr>)>,
    now: Instant,
    ask: impl FnOnce() -> Option<IpAddr>,
) -> Option<IpAddr> {
    if let Some((at, ip)) = *kept {
        if now.saturating_duration_since(at) < ROUTED_FOR {
            return ip;
        }
    }
    let ip = ask();
    *kept = Some((now, ip));
    ip
}

/// The address this computer sends from toward the internet.
fn toward_the_internet() -> Option<IpAddr> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // A documentation address (RFC 5737), routed as the internet is;
    // connecting a UDP socket sends nothing.
    s.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    s.local_addr().ok().map(|a| a.ip())
}

/// On Windows, Settings › Access needs a rule in Windows Firewall, which
/// the service's account can't make: the automatic updater's task makes it
/// as SYSTEM (`validator service firewall`, at boot and every 15 minutes)
/// and says what it did in this file in the data folder, as
/// `{"port": 41234, "ok": true}`: the page's port the rule is for (null
/// with Access off) and whether netsh did it.
pub const FIREWALL_FILE: &str = "firewall.json";

/// The most of [`FIREWALL_FILE`] read.
const FIREWALL_MAX: u64 = 4096;

/// What Windows Firewall does for the page on `port`, from
/// [`FIREWALL_FILE`]'s bytes: `open` once the rule is in place for that
/// port; `blocked` when netsh refused it, or when the sync couldn't read
/// what the node wrote (no port, not ok); `pending` otherwise (no sync
/// yet, a sync for another port or from before Access was on, or bytes
/// that aren't the file the sync writes).
pub fn firewall_state(bytes: Option<&[u8]>, port: u16) -> &'static str {
    #[derive(serde::Deserialize)]
    struct Seen {
        port: Option<u16>,
        ok: bool,
    }
    match bytes.and_then(|b| serde_json::from_slice::<Seen>(b).ok()) {
        Some(s) if s.port == Some(port) && s.ok => "open",
        Some(s) if !s.ok && (s.port == Some(port) || s.port.is_none()) => "blocked",
        _ => "pending",
    }
}

/// [`firewall_state`] for the file at `path`, read up to [`FIREWALL_MAX`]
/// bytes; a larger one is no file.
pub(crate) fn firewall_at(path: &std::path::Path, port: u16) -> &'static str {
    use std::io::Read as _;
    let read = std::fs::File::open(path).ok().and_then(|f| {
        let mut b = Vec::new();
        f.take(FIREWALL_MAX + 1).read_to_end(&mut b).ok()?;
        (b.len() as u64 <= FIREWALL_MAX).then_some(b)
    });
    firewall_state(read.as_deref(), port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Each range the page answers with Access on, at both its ends, and
    /// the address just outside each end; every IPv4 one in its
    /// IPv4-mapped IPv6 form too.
    #[test]
    fn only_private_and_local_peers_are_allowed() {
        // (first in the range, last in the range, just below, just above)
        let v4 = [
            ("127.0.0.0", "127.255.255.255", "126.255.255.255", "128.0.0.0"),
            ("10.0.0.0", "10.255.255.255", "9.255.255.255", "11.0.0.0"),
            ("172.16.0.0", "172.31.255.255", "172.15.255.255", "172.32.0.0"),
            ("192.168.0.0", "192.168.255.255", "192.167.255.255", "192.169.0.0"),
            ("100.64.0.0", "100.127.255.255", "100.63.255.255", "100.128.0.0"),
            ("169.254.0.0", "169.254.255.255", "169.253.255.255", "169.255.0.0"),
        ];
        for (first, last, below, above) in v4 {
            for (a, ok) in [(first, true), (last, true), (below, false), (above, false)] {
                assert_eq!(allowed(ip(a)), ok, "{a}");
                let mapped = format!("::ffff:{a}");
                assert_eq!(allowed(ip(&mapped)), ok, "{mapped}");
            }
        }
        let v6 = [
            ("fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::"),
            ("fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fec0::"),
        ];
        for (first, last, below, above) in v6 {
            for (a, ok) in [(first, true), (last, true), (below, false), (above, false)] {
                assert_eq!(allowed(ip(a)), ok, "{a}");
            }
        }
        assert!(allowed(ip("::1")), "IPv6 loopback");
        for a in ["::", "::2", "0.0.0.0", "255.255.255.255", "224.0.0.1", "ff02::1", "fec0::1", "2001:db8::7"] {
            assert!(!allowed(ip(a)), "{a}");
        }
        // Public peers, in the documentation ranges, in both forms.
        for a in ["192.0.2.7", "198.51.100.7", "203.0.113.7", "::ffff:203.0.113.7", "64:ff9b::cb00:7107"] {
            assert!(!allowed(ip(a)), "{a}");
        }
        // The deprecated IPv4-compatible form is not a mapped one: ::10.0.0.1
        // is a public IPv6 address.
        assert!(!allowed(ip("::10.0.0.1")));
        assert!(!allowed(ip("::127.0.0.1")));
    }

    /// This computer itself passes whatever its address: a connection whose
    /// peer is its own local address, in either IPv4 form. Any other public
    /// peer is refused, and the private and local ones pass as before.
    #[test]
    fn this_computer_passes_on_its_own_public_address() {
        let here = Some(ip("203.0.113.5"));
        assert!(admitted(ip("203.0.113.5"), here), "the CLI on a holder's public ui.bind");
        assert!(admitted(ip("::ffff:203.0.113.5"), here), "the same, IPv4-mapped");
        assert!(admitted(ip("203.0.113.5"), Some(ip("::ffff:203.0.113.5"))), "the same, the local end mapped");
        assert!(admitted(ip("2001:db8::5"), Some(ip("2001:db8::5"))), "on a public IPv6 address");
        assert!(!admitted(ip("203.0.113.7"), here), "another host on the internet");
        assert!(!admitted(ip("2001:db8::7"), Some(ip("2001:db8::5"))));
        assert!(!admitted(ip("203.0.113.7"), None), "no local end known: the ranges alone");
        assert!(admitted(ip("192.168.1.7"), here) && admitted(ip("127.0.0.1"), None));
    }

    /// Each refused address is logged once; the memory holds at most
    /// REMEMBERED, and the rest are counted, said at most once a minute.
    #[test]
    fn each_refused_address_is_logged_once_in_bounded_memory() {
        const MOST: usize = 256;
        assert_eq!(REMEMBERED, MOST, "the bound is written out, so raising or removing it fails here");
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut o = Outsiders::new();
        let first = o.refused(ip("203.0.113.7"), at(0)).unwrap();
        assert_eq!(
            first,
            "the page closed a connection from 203.0.113.7 without answering: with Settings › Access on, it answers \
             only on this computer's private and local networks; more from 203.0.113.7 are closed without a line"
        );
        assert_eq!(o.refused(ip("203.0.113.7"), at(1)), None, "said once");
        assert_eq!(o.refused(ip("::ffff:203.0.113.7"), at(1)), None, "the mapped form is the same address");
        for i in 1..MOST {
            let a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i as u16));
            assert!(o.refused(a, at(2)).is_some(), "{a}");
        }
        assert_eq!(o.seen.len(), MOST);
        // Full: a new address is counted, said at once the first time.
        assert_eq!(
            o.refused(ip("198.51.100.1"), at(3)).as_deref(),
            Some(
                "the page closed 1 connection from other addresses outside this computer's private and local \
                 networks without answering"
            )
        );
        for s in 4..30 {
            assert_eq!(o.refused(ip("198.51.100.2"), at(s)), None, "{s} s");
        }
        assert_eq!(o.refused(ip("203.0.113.7"), at(30)), None, "a remembered one stays said");
        assert_eq!(o.seen.len(), MOST, "the memory never grows past the bound");
        assert_eq!(o.flush(at(62)), None, "the minute isn't over");
        assert_eq!(
            o.flush(at(63)).as_deref(),
            Some(
                "the page closed 26 connections from other addresses outside this computer's private and local \
                 networks without answering since the last such line"
            )
        );
        assert_eq!(o.flush(at(200)), None, "nothing held");
    }

    /// The routing's answer is asked at most once a minute: the session API
    /// asks for the address on every page load.
    #[test]
    fn the_routings_answer_is_kept_for_a_minute() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let (a, b): (IpAddr, IpAddr) = ("192.168.1.20".parse().unwrap(), "10.0.1.5".parse().unwrap());
        let asked = &std::cell::Cell::new(0);
        let ask = move |ip: Option<IpAddr>| {
            move || {
                asked.set(asked.get() + 1);
                ip
            }
        };
        let mut kept = None;
        assert_eq!(routed(&mut kept, at(0), ask(Some(a))), Some(a));
        assert_eq!(routed(&mut kept, at(59), ask(Some(b))), Some(a), "kept for a minute");
        assert_eq!(asked.get(), 1, "one socket in that minute");
        assert_eq!(routed(&mut kept, at(60), ask(Some(b))), Some(b), "asked again once it has passed");
        assert_eq!(routed(&mut kept, at(61), ask(None)), Some(b));
        assert_eq!(routed(&mut kept, at(120), ask(None)), None, "no route, kept as well");
        assert_eq!(routed(&mut kept, at(150), ask(Some(a))), None);
        assert_eq!(asked.get(), 3);
    }

    /// rc.27: Windows Firewall's rule for the page, as `firewall.json` says:
    /// in place for the page's port, refused, or not yet; a file for
    /// another port, garbage or one over 4 KiB is not yet.
    #[test]
    fn what_windows_firewall_does_for_the_page() {
        let at = |b: &[u8]| firewall_state(Some(b), 41234);
        assert_eq!(at(br#"{"port":41234,"ok":true}"#), "open");
        assert_eq!(at(br#"{"port":41234,"ok":false}"#), "blocked");
        assert_eq!(at(br#"{"port":38000,"ok":true}"#), "pending", "the page moved since");
        assert_eq!(at(br#"{"port":38000,"ok":false}"#), "pending", "a failure for the port before");
        assert_eq!(at(br#"{"port":null,"ok":true}"#), "pending", "a sync from before Access was on");
        // What the node wrote couldn't be read: no port, and why.
        assert_eq!(at(br#"{"port":null,"ok":false,"why":"config.toml couldn't be read"}"#), "blocked");
        let garbage: [&[u8]; 5] = [b"garbage", b"", br#"{"port":"41234","ok":true}"#, br#"{"ok":true}"#, b"\xff"];
        for garbage in garbage {
            assert_eq!(at(garbage), "pending", "{}", String::from_utf8_lossy(garbage));
        }
        assert_eq!(firewall_state(None, 41234), "pending", "no sync yet");
        let dir = std::env::temp_dir().join(format!("node-ui-firewall-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join(FIREWALL_FILE);
        assert_eq!(firewall_at(&file, 41234), "pending");
        std::fs::write(&file, br#"{"port":41234,"ok":true}"#).unwrap();
        assert_eq!(firewall_at(&file, 41234), "open");
        let mut big = br#"{"port":41234,"ok":true}"#.to_vec();
        big.resize(4097, b' ');
        std::fs::write(&file, &big).unwrap();
        assert_eq!(firewall_at(&file, 41234), "pending", "over 4 KiB");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The address shown in Settings › Access: a bind on one private
    /// address is that one; a public or loopback bind has none; a bind on
    /// every interface finds one only on a private or local network.
    #[test]
    fn the_address_it_answers_at() {
        let at = |s: &str| address(s.parse().unwrap());
        assert_eq!(at("192.168.1.20:41234"), Some("192.168.1.20:41234".parse().unwrap()));
        assert_eq!(at("[fd00::20]:41234"), Some("[fd00::20]:41234".parse().unwrap()));
        assert_eq!(at("203.0.113.5:41234"), None, "a public address answers nobody but this computer");
        assert_eq!(at("127.0.0.1:41234"), None);
        assert_eq!(at("[::]:41234"), None);
        // Every interface: what this computer's routing gives, if anything,
        // is private or local, with the page's port.
        if let Some(a) = at("0.0.0.0:41234") {
            assert!(allowed(a.ip()) && !a.ip().is_loopback(), "{a}");
            assert_eq!(a.port(), 41234);
        }
    }
}
