//! This machine's own interface addresses: a public address on an
//! interface (a server with a public IPv4 address, or a home connection's
//! global IPv6 address) is the public address, learned without sending
//! anything anywhere.
//!
//! The interfaces are read from the operating system (netdev); nothing goes
//! on the network. Loopback, link-local, private, shared and other
//! special-purpose addresses are not public, so discovery refuses them and
//! moves on to the router.

use std::time::Duration;

use super::{AddressSource, SourceError, SourceKind};
use crate::ip::{AddressScope, Family, SecretIp};

/// The operator name of this machine's own interfaces: never independent of
/// anything, and asked before the router.
pub const THIS_MACHINE: &str = "this machine";

/// What lists this machine's interface addresses: the system's, or a
/// test's. Its result stays inside the source, which hands out only a
/// [`SecretIp`].
pub type ListAddresses = Box<dyn Fn() -> Vec<std::net::IpAddr> + Send + Sync>;

/// This machine's interface addresses of one family.
pub struct Interfaces {
    family: Family,
    read: ListAddresses,
}

impl Interfaces {
    /// The system's interfaces (netdev), up and not loopback.
    #[cfg(feature = "system")]
    pub fn system(family: Family) -> Interfaces {
        Interfaces::with(
            family,
            Box::new(|| {
                netdev::get_interfaces()
                    .into_iter()
                    .filter(|i| i.is_up() && !i.is_loopback())
                    .flat_map(|i| {
                        let v4 = i.ipv4.iter().map(|n| std::net::IpAddr::V4(n.addr())).collect::<Vec<_>>();
                        let v6 = i.ipv6.iter().map(|n| std::net::IpAddr::V6(n.addr())).collect::<Vec<_>>();
                        v4.into_iter().chain(v6)
                    })
                    .collect()
            }),
        )
    }

    /// For tests: the addresses `read` returns.
    #[doc(hidden)]
    pub fn with(family: Family, read: ListAddresses) -> Interfaces {
        Interfaces { family, read }
    }
}

impl AddressSource for Interfaces {
    fn name(&self) -> &str {
        match self.family {
            Family::V4 => "interfaces:v4",
            Family::V6 => "interfaces:v6",
        }
    }

    fn operator(&self) -> &str {
        THIS_MACHINE
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Local
    }

    fn family(&self) -> Family {
        self.family
    }

    /// The address of this family most likely to be public: a public one,
    /// else one outside the private, shared, loopback and link-local
    /// ranges, else any; discovery refuses one that is not public.
    fn query(&self, _timeout: Duration) -> Result<SecretIp, SourceError> {
        let rank = |ip: &SecretIp| match ip.scope() {
            AddressScope::Public => 0,
            AddressScope::Private | AddressScope::SharedCgnat | AddressScope::Loopback | AddressScope::LinkLocal => 2,
            _ => 1,
        };
        let mut mine: Vec<SecretIp> =
            (self.read)().into_iter().map(SecretIp::new).filter(|ip| ip.family() == self.family).collect();
        mine.sort_by_key(rank);
        mine.into_iter().next().ok_or(SourceError::NoAnswer)
    }
}
