//! One UDP request and its answer, with retransmission, for STUN, DNS and
//! NAT-PMP.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use super::SourceError;
use crate::ip::Family;

/// The first address of `host:port` in `family`, from the system resolver.
pub(crate) fn resolve(host: &str, port: u16, family: Family) -> Result<SocketAddr, SourceError> {
    (host, port)
        .to_socket_addrs()
        .map_err(|_| SourceError::Resolve)?
        .find(|a| match family {
            Family::V4 => a.is_ipv4(),
            Family::V6 => a.is_ipv6(),
        })
        .ok_or(SourceError::Resolve)
}

/// Random bytes for transaction IDs.
pub(crate) fn random<const N: usize>() -> Result<[u8; N], SourceError> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| SourceError::Network(std::io::ErrorKind::Other))?;
    Ok(out)
}

/// Sends `request` to `server` and returns the first datagram `parse`
/// accepts. `parse` returns `Ok(None)` for a datagram that is not the answer
/// (a stale transaction ID), which is skipped. The request is resent after
/// 250 ms, then after twice as long each time, until `timeout`.
pub(crate) fn exchange<T>(
    server: SocketAddr,
    request: &[u8],
    timeout: Duration,
    parse: impl Fn(&[u8]) -> Result<Option<T>, SourceError>,
) -> Result<T, SourceError> {
    let local: SocketAddr = match server {
        SocketAddr::V4(_) => (Ipv4Addr::UNSPECIFIED, 0).into(),
        SocketAddr::V6(_) => (Ipv6Addr::UNSPECIFIED, 0).into(),
    };
    let socket = UdpSocket::bind(local)?;
    // A connected socket drops datagrams from any other address.
    socket.connect(server)?;
    let deadline = Instant::now() + timeout;
    let mut wait = Duration::from_millis(250);
    let mut buf = [0u8; 1500];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(SourceError::Timeout);
        }
        socket.send(request)?;
        let resend_at = (now + wait).min(deadline);
        wait = wait.saturating_mul(2);
        loop {
            let left = resend_at.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(left))?;
            match socket.recv(&mut buf) {
                Ok(n) => {
                    if let Some(answer) = parse(&buf[..n])? {
                        return Ok(answer);
                    }
                }
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                // An ICMP port unreachable surfaces as ConnectionReset on
                // Windows and ConnectionRefused elsewhere.
                Err(e) => return Err(e.into()),
            }
        }
    }
}
