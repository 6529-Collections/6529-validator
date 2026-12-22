//! STUN binding requests (RFC 8489): the server reports the address and port
//! it saw the request come from.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::{udp, AddressSource, SourceError, SourceKind};
use crate::ip::{Family, SecretIp};

const MAGIC_COOKIE: u32 = 0x2112_a442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const BINDING_ERROR: u16 = 0x0111;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// A STUN server.
#[derive(Clone, Debug)]
pub struct Stun {
    name: String,
    operator: String,
    host: String,
    port: u16,
    family: Family,
}

impl Stun {
    /// A STUN server at `host:port`, asked over `family`.
    pub fn new(
        name: impl Into<String>,
        operator: impl Into<String>,
        host: impl Into<String>,
        port: u16,
        family: Family,
    ) -> Stun {
        Stun { name: name.into(), operator: operator.into(), host: host.into(), port, family }
    }

    /// Google's public STUN server.
    pub fn google(family: Family) -> Stun {
        Stun::new("stun:google", "Google", "stun.l.google.com", 19302, family)
    }

    /// Cloudflare's public STUN server.
    pub fn cloudflare(family: Family) -> Stun {
        Stun::new("stun:cloudflare", "Cloudflare", "stun.cloudflare.com", 3478, family)
    }

    /// Twilio's public STUN server.
    pub fn twilio(family: Family) -> Stun {
        Stun::new("stun:twilio", "Twilio", "global.stun.twilio.com", 3478, family)
    }
}

impl AddressSource for Stun {
    fn name(&self) -> &str {
        &self.name
    }

    fn operator(&self) -> &str {
        &self.operator
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Stun
    }

    fn family(&self) -> Family {
        self.family
    }

    fn query(&self, timeout: Duration) -> Result<SecretIp, SourceError> {
        let server = udp::resolve(&self.host, self.port, self.family)?;
        let tid: [u8; 12] = udp::random()?;
        let addr = udp::exchange(server, &request(&tid), timeout, |reply| parse_response(reply, &tid))?;
        Ok(SecretIp::new(addr))
    }
}

/// A binding request with no attributes: 20 bytes, nothing about the
/// sender.
pub(crate) fn request(tid: &[u8; 12]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // Message length 0.
    out[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    out[8..20].copy_from_slice(tid);
    out
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

/// The XOR-MAPPED-ADDRESS of a binding success response, `Ok(None)` for a
/// datagram that is not the answer to `tid`.
pub(crate) fn parse_response(msg: &[u8], tid: &[u8; 12]) -> Result<Option<IpAddr>, SourceError> {
    if msg.len() < 20 || msg[4..8] != MAGIC_COOKIE.to_be_bytes() {
        return Err(SourceError::Malformed);
    }
    if msg[8..20] != tid[..] {
        return Ok(None);
    }
    let kind = be16(msg, 0).ok_or(SourceError::Malformed)?;
    let len = usize::from(be16(msg, 2).ok_or(SourceError::Malformed)?);
    if len % 4 != 0 || msg.len() != 20 + len {
        return Err(SourceError::Malformed);
    }
    match kind {
        BINDING_SUCCESS => {}
        BINDING_ERROR => return Err(SourceError::NoAnswer),
        _ => return Err(SourceError::Malformed),
    }
    let mut at = 20;
    while at < msg.len() {
        let attr = be16(msg, at).ok_or(SourceError::Malformed)?;
        let attr_len = usize::from(be16(msg, at + 2).ok_or(SourceError::Malformed)?);
        let value = msg.get(at + 4..at + 4 + attr_len).ok_or(SourceError::Malformed)?;
        if attr == XOR_MAPPED_ADDRESS {
            return xor_mapped(value, tid).map(Some);
        }
        at += 4 + attr_len.next_multiple_of(4);
    }
    Err(SourceError::NoAnswer)
}

fn xor_mapped(value: &[u8], tid: &[u8; 12]) -> Result<IpAddr, SourceError> {
    let cookie = MAGIC_COOKIE.to_be_bytes();
    match (value.get(1), value.len()) {
        (Some(0x01), 8) => {
            let mut a = [0u8; 4];
            for (i, b) in a.iter_mut().enumerate() {
                *b = value[4 + i] ^ cookie[i];
            }
            Ok(IpAddr::V4(Ipv4Addr::from(a)))
        }
        (Some(0x02), 20) => {
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&cookie);
            key[4..].copy_from_slice(tid);
            let mut a = [0u8; 16];
            for (i, b) in a.iter_mut().enumerate() {
                *b = value[4 + i] ^ key[i];
            }
            Ok(IpAddr::V6(Ipv6Addr::from(a)))
        }
        _ => Err(SourceError::Malformed),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const TID: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    /// A binding success response carrying `addr`, as a server would build
    /// it, with an unrelated attribute first.
    pub(crate) fn response(addr: IpAddr, tid: &[u8; 12]) -> Vec<u8> {
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let mut attrs = Vec::new();
        // SOFTWARE, 5 bytes plus 3 of padding.
        attrs.extend_from_slice(&[0x80, 0x22, 0x00, 0x05, b'x', b'y', b'z', b'z', b'y', 0, 0, 0]);
        let mut value = vec![0u8, 0, 0x21 ^ 0x12, 0xa4 ^ 0x42];
        match addr {
            IpAddr::V4(a) => {
                value[1] = 0x01;
                value.extend(a.octets().iter().zip(cookie).map(|(b, k)| b ^ k));
            }
            IpAddr::V6(a) => {
                value[1] = 0x02;
                let key: Vec<u8> = cookie.iter().chain(tid.iter()).copied().collect();
                value.extend(a.octets().iter().zip(key).map(|(b, k)| b ^ k));
            }
        }
        attrs.extend_from_slice(&XOR_MAPPED_ADDRESS.to_be_bytes());
        attrs.extend_from_slice(&(value.len() as u16).to_be_bytes());
        attrs.extend_from_slice(&value);
        let mut msg = Vec::new();
        msg.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        msg.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
        msg.extend_from_slice(&cookie);
        msg.extend_from_slice(tid);
        msg.extend_from_slice(&attrs);
        msg
    }

    #[test]
    fn request_is_twenty_bytes_and_anonymous() {
        let r = request(&TID);
        assert_eq!(r[..8], [0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42]);
        assert_eq!(r[8..], TID);
    }

    #[test]
    fn parses_ipv4_and_ipv6() {
        for text in ["203.0.113.45", "2001:db8::7:8"] {
            let addr: IpAddr = text.parse().unwrap();
            assert_eq!(parse_response(&response(addr, &TID), &TID), Ok(Some(addr)));
        }
    }

    #[test]
    fn ignores_other_transactions() {
        let other = [9u8; 12];
        let addr: IpAddr = "203.0.113.45".parse().unwrap();
        assert_eq!(parse_response(&response(addr, &other), &TID), Ok(None));
    }

    #[test]
    fn rejects_malformed_messages() {
        let addr: IpAddr = "203.0.113.45".parse().unwrap();
        let good = response(addr, &TID);
        // Truncated anywhere.
        for n in 0..good.len() {
            assert!(parse_response(&good[..n], &TID).is_err(), "{n}");
        }
        // Wrong cookie.
        let mut bad = good.clone();
        bad[4] ^= 1;
        assert_eq!(parse_response(&bad, &TID), Err(SourceError::Malformed));
        // Length field disagrees with the datagram.
        let mut bad = good.clone();
        bad.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(parse_response(&bad, &TID), Err(SourceError::Malformed));
        // An error response.
        let mut bad = good.clone();
        bad[0..2].copy_from_slice(&BINDING_ERROR.to_be_bytes());
        assert_eq!(parse_response(&bad, &TID), Err(SourceError::NoAnswer));
        // A request, not a response.
        let mut bad = good.clone();
        bad[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
        assert_eq!(parse_response(&bad, &TID), Err(SourceError::Malformed));
        // No XOR-MAPPED-ADDRESS.
        let mut bare = good[..20].to_vec();
        bare[2..4].copy_from_slice(&[0, 0]);
        assert_eq!(parse_response(&bare, &TID), Err(SourceError::NoAnswer));
        // Unknown address family.
        let mut bad = good.clone();
        let family_at = good.len() - 8 + 1;
        bad[family_at] = 0x03;
        assert_eq!(parse_response(&bad, &TID), Err(SourceError::Malformed));
    }

    #[test]
    fn never_panics_on_noise() {
        let mut state = 0x1234_5678_u32;
        for len in 0..200 {
            let mut msg: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            if msg.len() >= 20 {
                msg[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
                msg[8..20].copy_from_slice(&TID);
            }
            let _ = parse_response(&msg, &TID);
        }
    }
}
