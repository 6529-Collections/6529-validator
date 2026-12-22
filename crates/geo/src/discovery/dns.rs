//! DNS "whoami" names: a resolver answers a special name with the address
//! the question came from. OpenDNS answers `myip.opendns.com` (A or AAAA)
//! and Cloudflare answers `whoami.cloudflare` (TXT, class CH).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use super::{udp, AddressSource, SourceError, SourceKind};
use crate::ip::{Family, SecretIp};

const TYPE_A: u16 = 1;
const TYPE_TXT: u16 = 16;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const CLASS_CH: u16 = 3;

/// A DNS whoami query to one resolver.
#[derive(Clone, Debug)]
pub struct DnsWhoami {
    name: String,
    operator: String,
    server: String,
    port: u16,
    qname: String,
    qtype: u16,
    qclass: u16,
    family: Family,
}

impl DnsWhoami {
    /// OpenDNS: `myip.opendns.com`, type A (IPv4) or AAAA (IPv6), asked
    /// directly of `resolver1.opendns.com`.
    pub fn opendns(family: Family) -> DnsWhoami {
        DnsWhoami {
            name: "dns:opendns".into(),
            operator: "Cisco OpenDNS".into(),
            server: "resolver1.opendns.com".into(),
            port: 53,
            qname: "myip.opendns.com".into(),
            qtype: match family {
                Family::V4 => TYPE_A,
                Family::V6 => TYPE_AAAA,
            },
            qclass: CLASS_IN,
            family,
        }
    }

    /// Cloudflare: `whoami.cloudflare`, type TXT, class CH, asked directly
    /// of `one.one.one.one`.
    pub fn cloudflare(family: Family) -> DnsWhoami {
        DnsWhoami {
            name: "dns:cloudflare".into(),
            operator: "Cloudflare".into(),
            server: "one.one.one.one".into(),
            port: 53,
            qname: "whoami.cloudflare".into(),
            qtype: TYPE_TXT,
            qclass: CLASS_CH,
            family,
        }
    }

    /// For tests: send the same question to `server` (a host name or
    /// address) on `port`.
    #[doc(hidden)]
    pub fn at(mut self, server: impl Into<String>, port: u16) -> DnsWhoami {
        self.server = server.into();
        self.port = port;
        self
    }
}

impl AddressSource for DnsWhoami {
    fn name(&self) -> &str {
        &self.name
    }

    fn operator(&self) -> &str {
        &self.operator
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Dns
    }

    fn family(&self) -> Family {
        self.family
    }

    fn query(&self, timeout: Duration) -> Result<SecretIp, SourceError> {
        let server = udp::resolve(&self.server, self.port, self.family)?;
        let id = u16::from_be_bytes(udp::random()?);
        let request = query(id, &self.qname, self.qtype, self.qclass).ok_or(SourceError::Malformed)?;
        let addr = udp::exchange(server, &request, timeout, |reply| {
            parse_response(reply, id, &self.qname, self.qtype, self.qclass)
        })?;
        Ok(SecretIp::new(addr))
    }
}

/// A query with one question and recursion desired; `None` for a name that
/// cannot be encoded.
pub(crate) fn query(id: u16, qname: &str, qtype: u16, qclass: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(32 + qname.len());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in qname.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&qclass.to_be_bytes());
    (out.len() <= 12 + 255 + 4).then_some(out)
}

fn be16(b: &[u8], at: usize) -> Result<u16, SourceError> {
    match (b.get(at), b.get(at + 1)) {
        (Some(&h), Some(&l)) => Ok(u16::from_be_bytes([h, l])),
        _ => Err(SourceError::Malformed),
    }
}

/// Reads a possibly compressed name at `at`; returns it in lower case and
/// the offset after it.
fn read_name(msg: &[u8], at: usize) -> Result<(String, usize), SourceError> {
    let mut name = String::new();
    let mut pos = at;
    let mut after: Option<usize> = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos).ok_or(SourceError::Malformed)?;
        match len & 0xc0 {
            0x00 if len == 0 => {
                return Ok((name, after.unwrap_or(pos + 1)));
            }
            0x00 => {
                let label = msg.get(pos + 1..pos + 1 + usize::from(len)).ok_or(SourceError::Malformed)?;
                if !label.iter().all(|b| b.is_ascii_graphic()) {
                    return Err(SourceError::Malformed);
                }
                if !name.is_empty() {
                    name.push('.');
                }
                name.extend(label.iter().map(|b| char::from(b.to_ascii_lowercase())));
                if name.len() > 255 {
                    return Err(SourceError::Malformed);
                }
                pos += 1 + usize::from(len);
            }
            0xc0 => {
                let target = usize::from(be16(msg, pos)? & 0x3fff);
                jumps += 1;
                // Only backwards pointers, so no loops.
                if target >= pos || jumps > 32 {
                    return Err(SourceError::Malformed);
                }
                after.get_or_insert(pos + 2);
                pos = target;
            }
            _ => return Err(SourceError::Malformed),
        }
    }
}

/// The address in the answer to query `id`; `Ok(None)` for a datagram that
/// answers another query.
pub(crate) fn parse_response(
    msg: &[u8],
    id: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
) -> Result<Option<IpAddr>, SourceError> {
    if be16(msg, 0)? != id {
        return Ok(None);
    }
    let flags = be16(msg, 2)?;
    let is_response = flags & 0x8000 != 0;
    let opcode = (flags >> 11) & 0xf;
    let truncated = flags & 0x0200 != 0;
    if !is_response || opcode != 0 || truncated {
        return Err(SourceError::Malformed);
    }
    if flags & 0x000f != 0 {
        return Err(SourceError::NoAnswer);
    }
    if be16(msg, 4)? != 1 {
        return Err(SourceError::Malformed);
    }
    let answers = be16(msg, 6)?;
    let (name, mut at) = read_name(msg, 12)?;
    if name != qname.to_ascii_lowercase() || be16(msg, at)? != qtype || be16(msg, at + 2)? != qclass {
        return Err(SourceError::Malformed);
    }
    at += 4;

    let mut found: Option<IpAddr> = None;
    for _ in 0..answers {
        let (owner, next) = read_name(msg, at)?;
        let rtype = be16(msg, next)?;
        let rclass = be16(msg, next + 2)?;
        let rdlen = usize::from(be16(msg, next + 8)?);
        let rdata = msg.get(next + 10..next + 10 + rdlen).ok_or(SourceError::Malformed)?;
        at = next + 10 + rdlen;
        if owner != qname.to_ascii_lowercase() || rtype != qtype || rclass != qclass {
            continue;
        }
        let addr = match rtype {
            TYPE_A => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(rdata).map_err(|_| SourceError::Malformed)?)),
            TYPE_AAAA => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(rdata).map_err(|_| SourceError::Malformed)?)),
            TYPE_TXT => txt_address(rdata)?,
            _ => return Err(SourceError::Malformed),
        };
        match found {
            Some(earlier) if earlier != addr => return Err(SourceError::Malformed),
            _ => found = Some(addr),
        }
    }
    found.map(Some).ok_or(SourceError::NoAnswer)
}

/// A TXT record's character strings, joined, as an address.
fn txt_address(rdata: &[u8]) -> Result<IpAddr, SourceError> {
    let mut text = Vec::new();
    let mut at = 0;
    while at < rdata.len() {
        let len = usize::from(rdata[at]);
        text.extend_from_slice(rdata.get(at + 1..at + 1 + len).ok_or(SourceError::Malformed)?);
        at += 1 + len;
    }
    std::str::from_utf8(&text).ok().and_then(|t| t.trim().parse().ok()).ok_or(SourceError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An answer as a resolver would build it: the question echoed, then
    /// `records` as (owner pointer or name, type, class, rdata).
    fn answer(id: u16, qname: &str, qtype: u16, qclass: u16, rcode: u16, records: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
        let mut msg = query(id, qname, qtype, qclass).unwrap();
        msg[2..4].copy_from_slice(&(0x8180 | rcode).to_be_bytes());
        msg[6..8].copy_from_slice(&(records.len() as u16).to_be_bytes());
        for (rtype, rclass, rdata) in records {
            // Owner: a pointer to the question's name at offset 12.
            msg.extend_from_slice(&[0xc0, 12]);
            msg.extend_from_slice(&rtype.to_be_bytes());
            msg.extend_from_slice(&rclass.to_be_bytes());
            msg.extend_from_slice(&[0, 0, 0, 0]);
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        msg
    }

    fn txt(s: &str) -> Vec<u8> {
        let mut v = vec![s.len() as u8];
        v.extend_from_slice(s.as_bytes());
        v
    }

    const Q: &str = "myip.opendns.com";

    #[test]
    fn query_encoding() {
        let q = query(0xabcd, "whoami.cloudflare", TYPE_TXT, CLASS_CH).unwrap();
        assert_eq!(q[..12], [0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], b"\x06whoami\x0acloudflare\x00\x00\x10\x00\x03");
        assert!(query(1, "a..b", TYPE_A, CLASS_IN).is_none());
        assert!(query(1, &"a".repeat(64), TYPE_A, CLASS_IN).is_none());
    }

    #[test]
    fn a_aaaa_and_txt_answers() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        let msg = answer(7, Q, TYPE_A, CLASS_IN, 0, &[(TYPE_A, CLASS_IN, vec![203, 0, 113, 5])]);
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Ok(Some(v4)));

        let v6: IpAddr = "2001:db8::5".parse().unwrap();
        let IpAddr::V6(a) = v6 else { unreachable!() };
        let msg = answer(8, Q, TYPE_AAAA, CLASS_IN, 0, &[(TYPE_AAAA, CLASS_IN, a.octets().to_vec())]);
        assert_eq!(parse_response(&msg, 8, Q, TYPE_AAAA, CLASS_IN), Ok(Some(v6)));

        let w = "whoami.cloudflare";
        let msg = answer(9, w, TYPE_TXT, CLASS_CH, 0, &[(TYPE_TXT, CLASS_CH, txt("198.51.100.20"))]);
        assert_eq!(parse_response(&msg, 9, w, TYPE_TXT, CLASS_CH), Ok(Some("198.51.100.20".parse().unwrap())));
        // Case-insensitive names.
        assert_eq!(
            parse_response(&msg, 9, "WHOAMI.Cloudflare", TYPE_TXT, CLASS_CH),
            Ok(Some("198.51.100.20".parse().unwrap()))
        );
    }

    #[test]
    fn other_ids_are_ignored() {
        let msg = answer(7, Q, TYPE_A, CLASS_IN, 0, &[(TYPE_A, CLASS_IN, vec![203, 0, 113, 5])]);
        assert_eq!(parse_response(&msg, 8, Q, TYPE_A, CLASS_IN), Ok(None));
    }

    #[test]
    fn refusals_and_oddities() {
        // NXDOMAIN, REFUSED.
        for rcode in [3, 5] {
            let msg = answer(7, Q, TYPE_A, CLASS_IN, rcode, &[]);
            assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::NoAnswer));
        }
        // No answer records.
        let msg = answer(7, Q, TYPE_A, CLASS_IN, 0, &[]);
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::NoAnswer));
        // The question for another name.
        let msg = answer(7, "example.org", TYPE_A, CLASS_IN, 0, &[(TYPE_A, CLASS_IN, vec![203, 0, 113, 5])]);
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::Malformed));
        // Two different addresses.
        let msg = answer(
            7,
            Q,
            TYPE_A,
            CLASS_IN,
            0,
            &[(TYPE_A, CLASS_IN, vec![203, 0, 113, 5]), (TYPE_A, CLASS_IN, vec![203, 0, 113, 6])],
        );
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::Malformed));
        // A record of another type is skipped.
        let msg =
            answer(7, Q, TYPE_A, CLASS_IN, 0, &[(5, CLASS_IN, vec![0]), (TYPE_A, CLASS_IN, vec![203, 0, 113, 5])]);
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Ok(Some("203.0.113.5".parse().unwrap())));
        // Wrong A length.
        let msg = answer(7, Q, TYPE_A, CLASS_IN, 0, &[(TYPE_A, CLASS_IN, vec![203, 0, 113])]);
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::Malformed));
        // TXT that is not an address.
        let w = "whoami.cloudflare";
        let msg = answer(9, w, TYPE_TXT, CLASS_CH, 0, &[(TYPE_TXT, CLASS_CH, txt("hello"))]);
        assert_eq!(parse_response(&msg, 9, w, TYPE_TXT, CLASS_CH), Err(SourceError::Malformed));
        // Truncated flag.
        let mut msg = answer(7, Q, TYPE_A, CLASS_IN, 0, &[(TYPE_A, CLASS_IN, vec![203, 0, 113, 5])]);
        msg[2] |= 0x02;
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::Malformed));
        // A query, not a response.
        let msg = query(7, Q, TYPE_A, CLASS_IN).unwrap();
        assert_eq!(parse_response(&msg, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::Malformed));
    }

    #[test]
    fn truncation_and_pointer_loops() {
        let msg = answer(7, Q, TYPE_A, CLASS_IN, 0, &[(TYPE_A, CLASS_IN, vec![203, 0, 113, 5])]);
        for n in 2..msg.len() {
            assert!(parse_response(&msg[..n], 7, Q, TYPE_A, CLASS_IN).is_err(), "{n}");
        }
        // An answer whose owner points at itself.
        let mut looped = msg.clone();
        let owner = query(7, Q, TYPE_A, CLASS_IN).unwrap().len();
        looped[owner] = 0xc0;
        looped[owner + 1] = owner as u8;
        assert_eq!(parse_response(&looped, 7, Q, TYPE_A, CLASS_IN), Err(SourceError::Malformed));
    }

    #[test]
    fn never_panics_on_noise() {
        let mut state = 0x9e37_79b9_u32;
        for len in 0..300 {
            let mut msg: Vec<u8> = (0..len)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 17;
                    state ^= state << 5;
                    state as u8
                })
                .collect();
            if msg.len() >= 2 {
                msg[0..2].copy_from_slice(&7u16.to_be_bytes());
            }
            let _ = parse_response(&msg, 7, Q, TYPE_A, CLASS_IN);
        }
    }
}
