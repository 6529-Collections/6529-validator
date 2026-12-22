//! The one type that holds an IP address, and the address scopes discovery
//! accepts or refuses.
//!
//! D126: "The IP address never leaves the machine." Inside the validator it
//! also never leaves this crate. [`SecretIp`] has no `Display`, no
//! `Serialize`, no accessor that returns the address, and no `PartialEq`,
//! `Ord` or `Hash` (each would let a caller test guesses). Its `Debug`
//! prints only the address family.
//!
//! The address is not zeroized when dropped: `IpAddr` is `Copy`, so the
//! compiler and the lookups may leave copies on the stack, and a wipe of the
//! one field would promise more than it delivers. What the crate does
//! guarantee is that no value it returns, prints or serializes carries the
//! address.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

/// IPv4 or IPv6.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl Family {
    pub(crate) fn of(addr: &IpAddr) -> Family {
        match addr {
            IpAddr::V4(_) => Family::V4,
            IpAddr::V6(_) => Family::V6,
        }
    }
}

impl fmt::Display for Family {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Family::V4 => "IPv4",
            Family::V6 => "IPv6",
        })
    }
}

/// An IP address the crate learned or was given. It cannot be read back out.
///
/// It cannot be printed:
///
/// ```compile_fail
/// fn show(ip: &geo::SecretIp) -> String {
///     format!("{ip}")
/// }
/// ```
///
/// converted back into an address:
///
/// ```compile_fail
/// fn raw(ip: geo::SecretIp) -> std::net::IpAddr {
///     ip.into()
/// }
/// ```
///
/// compared, which would let a caller test guesses:
///
/// ```compile_fail
/// fn same(a: &geo::SecretIp, b: &geo::SecretIp) -> bool {
///     a == b
/// }
/// ```
///
/// or serialized:
///
/// ```compile_fail
/// fn ser<T: serde::Serialize>(_: &T) {}
/// fn f(ip: &geo::SecretIp) {
///     ser(ip)
/// }
/// ```
///
/// The same serialization check passes for a type that may be published,
/// which shows the failure above is the missing implementation:
///
/// ```
/// fn ser<T: serde::Serialize>(_: &T) {}
/// ser(&geo::ProviderClass::Hetzner);
/// ```
pub struct SecretIp {
    addr: IpAddr,
}

impl SecretIp {
    /// Wraps an address. IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are
    /// stored as IPv4.
    pub fn new(addr: IpAddr) -> SecretIp {
        SecretIp { addr: addr.to_canonical() }
    }

    /// The address family.
    pub fn family(&self) -> Family {
        Family::of(&self.addr)
    }

    /// The address's scope: public, private, shared (CGNAT) and so on.
    pub fn scope(&self) -> AddressScope {
        scope(self.addr)
    }

    /// The address, for this crate's own lookups only.
    pub(crate) fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Whether two wrapped addresses are equal, for this crate only.
    pub(crate) fn same_as(&self, other: &SecretIp) -> bool {
        self.addr == other.addr
    }
}

impl fmt::Debug for SecretIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretIp({}, redacted)", self.family())
    }
}

/// Where an address sits in the address space. Discovery accepts only
/// [`AddressScope::Public`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressScope {
    /// Globally routable unicast.
    Public,
    /// RFC 1918 (10/8, 172.16/12, 192.168/16) or IPv6 unique local (fc00::/7).
    Private,
    /// RFC 6598 shared address space, 100.64.0.0/10: carrier-grade NAT.
    SharedCgnat,
    /// 127/8 or ::1.
    Loopback,
    /// 169.254/16 or fe80::/10.
    LinkLocal,
    /// 0.0.0.0 or ::.
    Unspecified,
    /// 224/4 or ff00::/8.
    Multicast,
    /// RFC 5737 (IPv4) and RFC 3849 / RFC 9637 (IPv6) documentation ranges.
    Documentation,
    /// Any other special-purpose or unallocated range (a bogon).
    Reserved,
}

impl fmt::Display for AddressScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            AddressScope::Public => "public",
            AddressScope::Private => "private",
            AddressScope::SharedCgnat => "shared (CGNAT)",
            AddressScope::Loopback => "loopback",
            AddressScope::LinkLocal => "link-local",
            AddressScope::Unspecified => "unspecified",
            AddressScope::Multicast => "multicast",
            AddressScope::Documentation => "documentation",
            AddressScope::Reserved => "reserved",
        })
    }
}

/// Classifies an address by the IANA special-purpose address registries.
pub fn scope(addr: IpAddr) -> AddressScope {
    match addr.to_canonical() {
        IpAddr::V4(v4) => scope_v4(v4),
        IpAddr::V6(v6) => scope_v6(v6),
    }
}

fn in_v4(addr: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    (u32::from(addr) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn scope_v4(a: Ipv4Addr) -> AddressScope {
    use AddressScope::*;
    if a.is_unspecified() {
        Unspecified
    } else if in_v4(a, [0, 0, 0, 0], 8) {
        Reserved
    } else if in_v4(a, [10, 0, 0, 0], 8) || in_v4(a, [172, 16, 0, 0], 12) || in_v4(a, [192, 168, 0, 0], 16) {
        Private
    } else if in_v4(a, [100, 64, 0, 0], 10) {
        SharedCgnat
    } else if in_v4(a, [127, 0, 0, 0], 8) {
        Loopback
    } else if in_v4(a, [169, 254, 0, 0], 16) {
        LinkLocal
    } else if in_v4(a, [192, 0, 2, 0], 24) || in_v4(a, [198, 51, 100, 0], 24) || in_v4(a, [203, 0, 113, 0], 24) {
        Documentation
    } else if in_v4(a, [224, 0, 0, 0], 4) {
        Multicast
    } else if in_v4(a, [192, 0, 0, 0], 24)
        || in_v4(a, [192, 88, 99, 0], 24)
        || in_v4(a, [198, 18, 0, 0], 15)
        || in_v4(a, [240, 0, 0, 0], 4)
    {
        // IETF protocol assignments, the retired 6to4 relay anycast,
        // benchmarking, and the reserved class E space with the broadcast
        // address.
        Reserved
    } else {
        Public
    }
}

fn in_v6(addr: Ipv6Addr, net: [u16; 8], len: u32) -> bool {
    let mask = if len == 0 { 0 } else { u128::MAX << (128 - len) };
    (u128::from(addr) & mask) == (u128::from(Ipv6Addr::from(net)) & mask)
}

fn scope_v6(a: Ipv6Addr) -> AddressScope {
    use AddressScope::*;
    if a.is_unspecified() {
        Unspecified
    } else if a.is_loopback() {
        Loopback
    } else if in_v6(a, [0xff00, 0, 0, 0, 0, 0, 0, 0], 8) {
        Multicast
    } else if in_v6(a, [0xfe80, 0, 0, 0, 0, 0, 0, 0], 10) {
        LinkLocal
    } else if in_v6(a, [0xfc00, 0, 0, 0, 0, 0, 0, 0], 7) {
        Private
    } else if in_v6(a, [0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32) || in_v6(a, [0x3fff, 0, 0, 0, 0, 0, 0, 0], 20) {
        Documentation
    } else if !in_v6(a, [0x2000, 0, 0, 0, 0, 0, 0, 0], 3)
        // IETF protocol assignments (Teredo, ORCHID, benchmarking, ...).
        || in_v6(a, [0x2001, 0, 0, 0, 0, 0, 0, 0], 23)
        // 6to4: an IPv4 address in disguise.
        || in_v6(a, [0x2002, 0, 0, 0, 0, 0, 0, 0], 16)
    {
        // Outside 2000::/3 nothing is allocated for global unicast; this also
        // covers ::ffff:0:0/96, 64:ff9b::/96 (NAT64), 100::/64 and fec0::/10.
        Reserved
    } else {
        Public
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every literal address below is special-purpose (private, shared,
    // loopback, documentation and so on). Public addresses are only ever
    // computed, as the neighbours of those ranges, so no real host's
    // address appears in this file.

    const V4_RANGES: &[([u8; 4], u32, AddressScope)] = &[
        ([0, 0, 0, 0], 8, AddressScope::Reserved),
        ([10, 0, 0, 0], 8, AddressScope::Private),
        ([100, 64, 0, 0], 10, AddressScope::SharedCgnat),
        ([127, 0, 0, 0], 8, AddressScope::Loopback),
        ([169, 254, 0, 0], 16, AddressScope::LinkLocal),
        ([172, 16, 0, 0], 12, AddressScope::Private),
        ([192, 0, 0, 0], 24, AddressScope::Reserved),
        ([192, 0, 2, 0], 24, AddressScope::Documentation),
        ([192, 88, 99, 0], 24, AddressScope::Reserved),
        ([192, 168, 0, 0], 16, AddressScope::Private),
        ([198, 18, 0, 0], 15, AddressScope::Reserved),
        ([198, 51, 100, 0], 24, AddressScope::Documentation),
        ([203, 0, 113, 0], 24, AddressScope::Documentation),
        ([224, 0, 0, 0], 4, AddressScope::Multicast),
        ([240, 0, 0, 0], 4, AddressScope::Reserved),
    ];

    /// The scope the table gives an address: its range's, or public.
    fn table_v4(a: u32) -> AddressScope {
        if a == 0 {
            return AddressScope::Unspecified;
        }
        V4_RANGES
            .iter()
            .find(|(net, len, _)| in_v4(Ipv4Addr::from(a), *net, *len))
            .map(|r| r.2)
            .unwrap_or(AddressScope::Public)
    }

    #[test]
    fn ipv4_ranges_and_their_neighbours() {
        let mut publics = 0;
        for &(net, len, expected) in V4_RANGES {
            let first = u32::from(Ipv4Addr::from(net));
            let last = first + (u32::MAX >> len);
            if first != 0 {
                assert_eq!(scope_v4(Ipv4Addr::from(first)), expected, "{net:?}/{len} first");
            }
            assert_eq!(scope_v4(Ipv4Addr::from(last)), expected, "{net:?}/{len} last");
            for neighbour in [first.checked_sub(1), last.checked_add(1)].into_iter().flatten() {
                let want = table_v4(neighbour);
                assert_eq!(scope_v4(Ipv4Addr::from(neighbour)), want, "neighbour of {net:?}/{len}");
                publics += usize::from(want == AddressScope::Public);
            }
        }
        // Most neighbours are public, so the Public branch is exercised.
        assert!(publics >= 20, "{publics}");
        assert_eq!(scope_v4(Ipv4Addr::UNSPECIFIED), AddressScope::Unspecified);
        assert_eq!(scope_v4(Ipv4Addr::BROADCAST), AddressScope::Reserved);
    }

    #[test]
    fn ipv4_examples() {
        let s = |t: &str| scope(t.parse().unwrap());
        assert_eq!(s("10.1.2.3"), AddressScope::Private);
        assert_eq!(s("172.31.255.255"), AddressScope::Private);
        assert_eq!(s("192.168.1.1"), AddressScope::Private);
        assert_eq!(s("100.64.0.1"), AddressScope::SharedCgnat);
        assert_eq!(s("100.127.255.254"), AddressScope::SharedCgnat);
        assert_eq!(s("127.0.0.1"), AddressScope::Loopback);
        assert_eq!(s("169.254.10.10"), AddressScope::LinkLocal);
        assert_eq!(s("192.0.2.7"), AddressScope::Documentation);
        assert_eq!(s("198.51.100.7"), AddressScope::Documentation);
        assert_eq!(s("203.0.113.7"), AddressScope::Documentation);
        assert_eq!(s("198.19.255.1"), AddressScope::Reserved);
        assert_eq!(s("224.0.0.251"), AddressScope::Multicast);
        assert_eq!(s("192.0.0.8"), AddressScope::Reserved);
    }

    const V6_RANGES: &[([u16; 8], u32, AddressScope)] = &[
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23, AddressScope::Reserved),
        ([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32, AddressScope::Documentation),
        ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16, AddressScope::Reserved),
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20, AddressScope::Documentation),
    ];

    #[test]
    fn ipv6_ranges_and_their_neighbours() {
        let mut publics = 0;
        for &(net, len, expected) in V6_RANGES {
            let first = u128::from(Ipv6Addr::from(net));
            let last = first + (u128::MAX >> len);
            assert_eq!(scope_v6(Ipv6Addr::from(first)), expected);
            assert_eq!(scope_v6(Ipv6Addr::from(last)), expected);
            for n in [first - 1, last + 1] {
                let inside = V6_RANGES.iter().find(|(m, l, _)| in_v6(Ipv6Addr::from(n), *m, *l)).map(|r| r.2);
                let outside_global = !in_v6(Ipv6Addr::from(n), [0x2000, 0, 0, 0, 0, 0, 0, 0], 3);
                let want = inside.unwrap_or(if outside_global { AddressScope::Reserved } else { AddressScope::Public });
                assert_eq!(scope_v6(Ipv6Addr::from(n)), want);
                publics += usize::from(want == AddressScope::Public);
            }
        }
        assert!(publics >= 4, "{publics}");
    }

    #[test]
    fn ipv6_examples() {
        let s = |t: &str| scope(t.parse().unwrap());
        assert_eq!(s("::"), AddressScope::Unspecified);
        assert_eq!(s("::1"), AddressScope::Loopback);
        assert_eq!(s("fe80::1"), AddressScope::LinkLocal);
        assert_eq!(s("fd00::1"), AddressScope::Private);
        assert_eq!(s("ff02::1"), AddressScope::Multicast);
        assert_eq!(s("2001:db8::1"), AddressScope::Documentation);
        assert_eq!(s("3fff::1"), AddressScope::Documentation);
        assert_eq!(s("2001::1"), AddressScope::Reserved);
        assert_eq!(s("2002:c000:0204::1"), AddressScope::Reserved);
        assert_eq!(s("64:ff9b::c000:201"), AddressScope::Reserved);
        assert_eq!(s("100::1"), AddressScope::Reserved);
        assert_eq!(s("5f00::1"), AddressScope::Reserved);
        assert_eq!(s("::ffff:10.0.0.1"), AddressScope::Private);
    }

    #[test]
    fn mapped_ipv4_is_stored_as_ipv4() {
        let ip = SecretIp::new("::ffff:100.64.1.1".parse().unwrap());
        assert_eq!(ip.family(), Family::V4);
        assert_eq!(ip.scope(), AddressScope::SharedCgnat);
    }

    #[test]
    fn debug_is_redacted() {
        let ip = SecretIp::new("203.0.113.9".parse().unwrap());
        assert_eq!(format!("{ip:?}"), "SecretIp(IPv4, redacted)");
        assert_eq!(format!("{ip:#?}"), "SecretIp(IPv4, redacted)");
        let ip = SecretIp::new("2001:db8::9".parse().unwrap());
        assert_eq!(format!("{ip:?}"), "SecretIp(IPv6, redacted)");
    }
}
