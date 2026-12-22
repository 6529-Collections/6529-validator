//! One HTTPS echo: a GET whose body is the caller's address.
//!
//! The request is `GET <path> HTTP/1.1` with only `Host` and `Connection:
//! close`: no User-Agent, no Accept, no cookies. It follows no redirects,
//! goes straight to the service's address (proxy settings in the
//! environment are never read: a proxy, like Tor, would report its own
//! address), verifies the service's certificate against the Mozilla roots
//! (webpki-roots) and never resumes a TLS session, so two runs cannot be
//! linked through a session ticket.
//!
//! The client is this crate's own ([`super::http`]) over rustls, built
//! without rustls's logging feature: no layer logs the response, whose body
//! is the address. (ureq, used before, logs every response's raw bytes at
//! trace level through ureq-proto.)

use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use super::{http, udp, AddressSource, SourceError, SourceKind};
use crate::ip::{Family, SecretIp};

/// The largest response accepted, headers included.
const LIMIT: usize = 8 * 1024;
/// The largest body accepted: an IPv6 address and some white space.
const BODY_LIMIT: usize = 64;

/// An HTTPS echo service.
#[derive(Clone, Debug)]
pub struct HttpsEcho {
    name: String,
    operator: String,
    url: String,
    family: Family,
    test_root: Option<Vec<u8>>,
    connect_to: Option<SocketAddr>,
}

struct Target {
    host: String,
    port: u16,
    path: String,
}

/// Splits `https://host[:port][/path]`; `None` for anything else.
fn parse_url(url: &str) -> Option<Target> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || path.contains(['#', ' ']) {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse().ok()?),
        _ => (authority, 443),
    };
    let valid = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    valid.then(|| Target { host: host.to_ascii_lowercase(), port, path: path.to_string() })
}

impl HttpsEcho {
    /// An echo at `url` (which must be `https://`), asked over `family`.
    pub fn new(
        name: impl Into<String>,
        operator: impl Into<String>,
        url: impl Into<String>,
        family: Family,
    ) -> HttpsEcho {
        HttpsEcho {
            name: name.into(),
            operator: operator.into(),
            url: url.into(),
            family,
            test_root: None,
            connect_to: None,
        }
    }

    /// Amazon's `checkip.amazonaws.com`, IPv4.
    pub fn amazon() -> HttpsEcho {
        HttpsEcho::new("https:amazon-checkip", "Amazon", "https://checkip.amazonaws.com/", Family::V4)
    }

    /// For tests: trust only `root` (a DER certificate) instead of the
    /// Mozilla roots, and connect to `addr` instead of resolving the URL's
    /// host. The certificate must still match the URL's host.
    #[doc(hidden)]
    pub fn for_tests(mut self, root: Vec<u8>, addr: SocketAddr) -> HttpsEcho {
        self.test_root = Some(root);
        self.connect_to = Some(addr);
        self
    }

    fn config(&self) -> Result<Arc<ClientConfig>, SourceError> {
        let mut roots = RootCertStore::empty();
        match &self.test_root {
            Some(der) => roots.add(CertificateDer::from(der.clone())).map_err(|_| SourceError::Tls)?,
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| SourceError::Tls)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        Ok(Arc::new(config))
    }
}

impl AddressSource for HttpsEcho {
    fn name(&self) -> &str {
        &self.name
    }

    fn operator(&self) -> &str {
        &self.operator
    }

    fn kind(&self) -> SourceKind {
        SourceKind::Https
    }

    fn family(&self) -> Family {
        self.family
    }

    fn query(&self, timeout: Duration) -> Result<SecretIp, SourceError> {
        let deadline = Instant::now() + timeout;
        let target = parse_url(&self.url).ok_or(SourceError::Unsupported)?;
        let server = match self.connect_to {
            Some(addr) => addr,
            None => udp::resolve(&target.host, target.port, self.family)?,
        };
        let name = ServerName::try_from(target.host.clone()).map_err(|_| SourceError::Unsupported)?;
        let connection = ClientConnection::new(self.config()?, name).map_err(|_| SourceError::Tls)?;
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(SourceError::Timeout);
        }
        let socket = TcpStream::connect_timeout(&server, left)?;
        let control = socket.try_clone()?;
        let mut stream = StreamOwned::new(connection, socket);
        let host = if target.port == 443 { target.host.clone() } else { format!("{}:{}", target.host, target.port) };
        let request = format!("GET {} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n", target.path);
        let response = http::round_trip(&mut stream, &control, request.as_bytes(), LIMIT, deadline).map_err(|e| {
            // A certificate or TLS protocol failure surfaces as an I/O error
            // of kind InvalidData; it is reported without its message.
            match e {
                SourceError::Network(std::io::ErrorKind::InvalidData) => SourceError::Tls,
                other => other,
            }
        })?;
        if response.status != 200 {
            return Err(SourceError::Status(response.status));
        }
        if response.body.len() > BODY_LIMIT {
            return Err(SourceError::Malformed);
        }
        let text = std::str::from_utf8(&response.body).map_err(|_| SourceError::Malformed)?;
        let addr: IpAddr = text.trim().parse().map_err(|_| SourceError::Malformed)?;
        Ok(SecretIp::new(addr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let t = parse_url("https://checkip.amazonaws.com/").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.path.as_str()), ("checkip.amazonaws.com", 443, "/"));
        let t = parse_url("https://Echo.Test:8443").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.path.as_str()), ("echo.test", 8443, "/"));
        let t = parse_url("https://echo.test/ip?format=text").unwrap();
        assert_eq!(t.path, "/ip?format=text");
        for bad in [
            "http://echo.test/",
            "https://",
            "https://user@echo.test/",
            "https://echo.test:x/",
            "https://[2001:db8::1]/",
            "https://echo test/",
            "https://echo.test/#frag",
            "ftp://echo.test/",
        ] {
            assert!(parse_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_bad_url_is_refused_before_any_packet() {
        let echo = HttpsEcho::new("h", "O", "http://echo.test/", Family::V4);
        assert_eq!(echo.query(Duration::from_millis(10)).unwrap_err(), SourceError::Unsupported);
    }
}
