//! NAT-PMP (RFC 6886) external address requests to the default gateway.
//!
//! The request is two bytes and changes nothing on the router, so it is
//! sent directly rather than through a crate. PCP (RFC 6887), NAT-PMP's
//! successor, has no request that reports the external address without
//! creating a port mapping (`ANNOUNCE` carries none; `MAP` and `PEER` open
//! one), and this crate opens nothing. A PCP-only gateway answers a NAT-PMP
//! request with "unsupported version", which is reported as
//! [`SourceError::Unsupported`], and discovery moves on.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::{udp, AddressSource, SourceError, SourceKind, ROUTER};
use crate::ip::{Family, SecretIp};

const PORT: u16 = 5351;

/// The external address request: version 0, opcode 0.
pub(crate) const REQUEST: [u8; 2] = [0, 0];

/// NAT-PMP at the default gateway, or at a given address.
#[derive(Clone, Debug)]
pub struct NatPmp {
    gateway: Option<Ipv4Addr>,
    port: u16,
}

impl NatPmp {
    /// NAT-PMP at `gateway`.
    pub fn with_gateway(gateway: Ipv4Addr) -> NatPmp {
        NatPmp { gateway: Some(gateway), port: PORT }
    }

    /// For tests: NAT-PMP at `gateway` on another port than 5351.
    #[doc(hidden)]
    pub fn with_gateway_port(gateway: SocketAddr) -> Option<NatPmp> {
        match gateway {
            SocketAddr::V4(a) => Some(NatPmp { gateway: Some(*a.ip()), port: a.port() }),
            SocketAddr::V6(_) => None,
        }
    }

    /// NAT-PMP at the system's default IPv4 gateway, found when asked.
    #[cfg(feature = "system")]
    pub fn default_gateway() -> NatPmp {
        NatPmp { gateway: None, port: PORT }
    }

    fn gateway(&self) -> Result<Ipv4Addr, SourceError> {
        if let Some(gateway) = self.gateway {
            return Ok(gateway);
        }
        #[cfg(feature = "system")]
        {
            let device = netdev::get_default_gateway().map_err(|_| SourceError::NoGateway)?;
            device.ipv4.first().copied().ok_or(SourceError::NoGateway)
        }
        #[cfg(not(feature = "system"))]
        Err(SourceError::NoGateway)
    }
}

impl AddressSource for NatPmp {
    fn name(&self) -> &str {
        "nat-pmp"
    }

    fn operator(&self) -> &str {
        ROUTER
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Router
    }

    fn family(&self) -> Family {
        Family::V4
    }

    fn query(&self, timeout: Duration) -> Result<SecretIp, SourceError> {
        let gateway = SocketAddr::from((self.gateway()?, self.port));
        let addr = udp::exchange(gateway, &REQUEST, timeout, |reply| parse_response(reply).map(Some))?;
        Ok(SecretIp::new(IpAddr::V4(addr)))
    }
}

/// The external address in a response to [`REQUEST`].
pub(crate) fn parse_response(msg: &[u8]) -> Result<Ipv4Addr, SourceError> {
    match msg {
        // A NAT-PMP response: version 0, opcode 128 + 0, result, epoch,
        // address.
        [0, 128, r0, r1, _, _, _, _, a, b, c, d] => match u16::from_be_bytes([*r0, *r1]) {
            0 => Ok(Ipv4Addr::new(*a, *b, *c, *d)),
            // Unsupported version.
            1 => Err(SourceError::Unsupported),
            // Not authorized, network failure (no external address yet), out
            // of resources, unsupported opcode.
            _ => Err(SourceError::NoAnswer),
        },
        // Version 0 with result "unsupported version" in the short error
        // form, or a PCP (version 2) answer: the gateway does not speak
        // NAT-PMP.
        [0, 128, 0, 1, ..] | [2, ..] => Err(SourceError::Unsupported),
        _ => Err(SourceError::Malformed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(result: u16, addr: [u8; 4]) -> Vec<u8> {
        let mut msg = vec![0, 128];
        msg.extend_from_slice(&result.to_be_bytes());
        msg.extend_from_slice(&1234u32.to_be_bytes());
        msg.extend_from_slice(&addr);
        msg
    }

    #[test]
    fn success() {
        assert_eq!(parse_response(&response(0, [203, 0, 113, 9])), Ok(Ipv4Addr::new(203, 0, 113, 9)));
        // A router behind carrier-grade NAT reports its shared address; the
        // discovery engine refuses it by scope, not here.
        assert_eq!(parse_response(&response(0, [100, 64, 0, 9])), Ok(Ipv4Addr::new(100, 64, 0, 9)));
    }

    #[test]
    fn result_codes() {
        assert_eq!(parse_response(&response(1, [0; 4])), Err(SourceError::Unsupported));
        for code in [2, 3, 4, 5] {
            assert_eq!(parse_response(&response(code, [0; 4])), Err(SourceError::NoAnswer));
        }
    }

    #[test]
    fn pcp_and_garbage() {
        assert_eq!(parse_response(&[2, 0x80, 0, 1]), Err(SourceError::Unsupported));
        assert_eq!(parse_response(&[0, 128, 0, 1]), Err(SourceError::Unsupported));
        assert_eq!(parse_response(&[]), Err(SourceError::Malformed));
        assert_eq!(parse_response(&[0, 129, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4]), Err(SourceError::Malformed));
        let mut long = response(0, [203, 0, 113, 9]);
        long.push(0);
        assert_eq!(parse_response(&long), Err(SourceError::Malformed));
        assert_eq!(REQUEST, [0, 0]);
    }
}
