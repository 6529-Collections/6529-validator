//! UPnP IGD: ask the home router for its external address
//! (`GetExternalIPAddress`).
//!
//! Three steps, all on the local network and all written here so that no
//! proxy setting is read and nothing is logged (the igd-next crate, used
//! before, fetched the gateway's pages through attohttpc, which sends them
//! to `HTTP_PROXY` when it is set):
//! 1. an SSDP M-SEARCH for an Internet Gateway Device to 239.255.255.250:1900;
//! 2. the device description at the answer's LOCATION, which must be a
//!    plain `http://` address equal to the address the answer came from,
//!    on the local network (private, link-local or loopback): an answer
//!    cannot send the request anywhere else;
//! 3. a SOAP `GetExternalIPAddress` to the WANIPConnection or
//!    WANPPPConnection service's control URL on that same host.
//!
//! Every connection goes straight to the gateway's address. Nothing is
//! opened, mapped or changed on the router.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use super::{http, AddressSource, SourceError, SourceKind, ROUTER};
use crate::ip::{scope, AddressScope, Family, SecretIp};

const SSDP: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);
const SEARCH_TARGETS: [&str; 2] =
    ["urn:schemas-upnp-org:device:InternetGatewayDevice:1", "urn:schemas-upnp-org:device:InternetGatewayDevice:2"];
const WAN_SERVICES: [&str; 2] = [":service:WANIPConnection:", ":service:WANPPPConnection:"];
/// The largest description or SOAP answer accepted.
const LIMIT: usize = 64 * 1024;
/// The most gateways tried per query.
const MAX_GATEWAYS: usize = 4;

/// The UPnP Internet Gateway Device on the local network.
#[derive(Clone, Debug)]
pub struct Upnp {
    ssdp: SocketAddr,
}

impl Default for Upnp {
    fn default() -> Upnp {
        Upnp::new()
    }
}

impl Upnp {
    /// The gateway found by SSDP on the local network.
    pub fn new() -> Upnp {
        Upnp { ssdp: SSDP }
    }

    /// For tests: send the M-SEARCH to `addr` instead of the SSDP multicast
    /// group.
    #[doc(hidden)]
    pub fn with_ssdp_target(addr: SocketAddr) -> Upnp {
        Upnp { ssdp: addr }
    }
}

/// An `http://` URL on the gateway: its port and path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Url {
    pub host: Ipv4Addr,
    pub port: u16,
    pub path: String,
}

/// Parses `http://a.b.c.d[:port][/path]`. Names are refused: resolving one
/// would ask a DNS server, and a gateway is reached by its address.
pub(crate) fn parse_url(text: &str) -> Option<Url> {
    let rest = text.trim().strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h, p.parse().ok().filter(|&p| p != 0)?),
        None => (authority, 80),
    };
    let host: Ipv4Addr = host.parse().ok()?;
    if path.bytes().any(|b| b.is_ascii_control() || b == b' ' || b == b'#') {
        return None;
    }
    Some(Url { host, port, path: path.to_string() })
}

/// The LOCATION of an SSDP answer, if the answer is a 200 and the location
/// is on the host that sent it, on the local network.
pub(crate) fn location(answer: &[u8], from: IpAddr) -> Option<Url> {
    let text = std::str::from_utf8(answer).ok()?;
    let mut lines = text.split("\r\n");
    if !lines.next()?.starts_with("HTTP/1.1 200") {
        return None;
    }
    let value = lines.find_map(|l| l.split_once(':').filter(|(n, _)| n.trim().eq_ignore_ascii_case("location")))?.1;
    let url = parse_url(value)?;
    let local = matches!(scope(from), AddressScope::Private | AddressScope::LinkLocal | AddressScope::Loopback);
    (local && IpAddr::V4(url.host) == from).then_some(url)
}

/// Decodes the five XML entities.
fn unescape(text: &str) -> String {
    text.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&apos;", "'").replace("&amp;", "&")
}

/// The text of every element named `name` (any namespace prefix), in
/// order. Elements with attributes are matched too; nested elements of the
/// same name are not expected in UPnP documents.
pub(crate) fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(open) = xml[at..].find('<').map(|i| at + i) {
        let Some(close) = xml[open..].find('>').map(|i| open + i) else { break };
        let tag = &xml[open + 1..close];
        at = close + 1;
        let tag_name = tag.split([' ', '\t', '\r', '\n', '/']).next().unwrap_or("");
        let local = tag_name.rsplit(':').next().unwrap_or("");
        if tag.starts_with(['/', '?', '!']) || local != name || tag.ends_with('/') {
            continue;
        }
        let end_tag = format!("</{tag_name}>");
        if let Some(end) = xml[at..].find(&end_tag) {
            out.push(&xml[at..at + end]);
            at += end + end_tag.len();
        }
    }
    out
}

/// The WAN connection services in a device description: (service type,
/// control URL), each control URL resolved against `base` and kept only if
/// it is on the same host.
pub(crate) fn wan_services(description: &str, location: &Url) -> Vec<(String, Url)> {
    // UPnP 1.0 descriptions may give a URLBase; it must be on the same host.
    let base = match elements(description, "URLBase").first() {
        Some(text) => match parse_url(&unescape(text)) {
            Some(url) if url.host == location.host => url,
            _ => return Vec::new(),
        },
        None => location.clone(),
    };
    let mut out = Vec::new();
    for service in elements(description, "service") {
        let Some(kind) = elements(service, "serviceType").first().map(|t| unescape(t.trim())) else { continue };
        if !WAN_SERVICES.iter().any(|w| kind.contains(w)) {
            continue;
        }
        let Some(control) = elements(service, "controlURL").first().map(|t| unescape(t.trim())) else { continue };
        // Both go into the request line, a header and the SOAP body: no
        // spaces, controls, quotes or markup.
        let clean = |t: &str| !t.bytes().any(|b| b.is_ascii_control() || b" \"<>".contains(&b));
        if !clean(&kind) || !clean(&control) {
            continue;
        }
        let url = if control.starts_with("http://") {
            match parse_url(&control) {
                Some(url) if url.host == location.host => url,
                _ => continue,
            }
        } else if control.starts_with('/') {
            Url { path: control, ..base.clone() }
        } else if control.contains("://") || control.is_empty() {
            continue;
        } else {
            let dir = &base.path[..base.path.rfind('/').map_or(0, |i| i + 1)];
            let dir = if dir.is_empty() { "/" } else { dir };
            Url { path: format!("{dir}{control}"), ..base.clone() }
        };
        out.push((kind, url));
    }
    out
}

fn soap_request(url: &Url, service: &str) -> Vec<u8> {
    let body = format!(
        "<?xml version=\"1.0\"?>\r\n<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
         <u:GetExternalIPAddress xmlns:u=\"{service}\"></u:GetExternalIPAddress></s:Body></s:Envelope>\r\n"
    );
    format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPAction: \"{service}#GetExternalIPAddress\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        url.path,
        url.host,
        url.port,
        body.len()
    )
    .into_bytes()
}

/// The address in a `GetExternalIPAddress` answer.
pub(crate) fn external_address(answer: &str) -> Result<IpAddr, SourceError> {
    let text = elements(answer, "NewExternalIPAddress").first().map(|t| t.trim()).ok_or(SourceError::Malformed)?;
    if text.is_empty() {
        // The router has no external address yet.
        return Err(SourceError::NoAnswer);
    }
    text.parse().map_err(|_| SourceError::Malformed)
}

/// One HTTP exchange with the gateway, straight to its address.
fn exchange(url: &Url, request: &[u8], deadline: Instant) -> Result<String, SourceError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(SourceError::Timeout);
    }
    let mut stream = TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(url.host), url.port), left)?;
    let control = stream.try_clone()?;
    let response = http::round_trip(&mut stream, &control, request, LIMIT, deadline)?;
    if response.status != 200 {
        return Err(SourceError::Status(response.status));
    }
    String::from_utf8(response.body).map_err(|_| SourceError::Malformed)
}

fn ask_gateway(location: &Url, deadline: Instant) -> Result<IpAddr, SourceError> {
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        location.path, location.host, location.port
    );
    let description = exchange(location, request.as_bytes(), deadline)?;
    let services = wan_services(&description, location);
    if services.is_empty() {
        return Err(SourceError::Unsupported);
    }
    let mut last = SourceError::Unsupported;
    for (kind, url) in services {
        match exchange(&url, &soap_request(&url, &kind), deadline).and_then(|a| external_address(&a)) {
            Ok(addr) => return Ok(addr),
            Err(e) => last = e,
        }
    }
    Err(last)
}

impl AddressSource for Upnp {
    fn name(&self) -> &str {
        "upnp-igd"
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
        let deadline = Instant::now() + timeout;
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        for target in SEARCH_TARGETS {
            let search = format!(
                "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {target}\r\n\r\n"
            );
            socket.send_to(search.as_bytes(), self.ssdp)?;
        }
        let mut tried: Vec<Url> = Vec::new();
        let mut last = SourceError::NoGateway;
        let mut buf = [0u8; 2048];
        while tried.len() < MAX_GATEWAYS {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(left))?;
            let (n, from) = match socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                // An ICMP error for the search (Windows reports one as a
                // reset on the next receive); keep listening.
                Err(_) => continue,
            };
            let Some(url) = location(&buf[..n], from.ip()) else { continue };
            if tried.contains(&url) {
                continue;
            }
            tried.push(url.clone());
            match ask_gateway(&url, deadline) {
                Ok(addr) => return Ok(SecretIp::new(addr)),
                Err(e) => last = e,
            }
        }
        Err(if tried.is_empty() { SourceError::NoGateway } else { last })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lan() -> IpAddr {
        "192.168.1.1".parse().unwrap()
    }

    #[test]
    fn urls() {
        assert_eq!(
            parse_url("http://192.168.1.1:5000/rootDesc.xml"),
            Some(Url { host: Ipv4Addr::new(192, 168, 1, 1), port: 5000, path: "/rootDesc.xml".into() })
        );
        assert_eq!(parse_url("http://192.168.1.1").unwrap().port, 80);
        for bad in [
            "https://192.168.1.1/",
            "http://router.lan/",
            "http://192.168.1.1:0/",
            "http://[fe80::1]/",
            "http://192.168.1.1/a b",
        ] {
            assert_eq!(parse_url(bad), None, "{bad}");
        }
    }

    #[test]
    fn ssdp_answers() {
        let ok = b"HTTP/1.1 200 OK\r\nST: x\r\nLocation: http://192.168.1.1:5000/desc.xml\r\n\r\n";
        assert_eq!(location(ok, lan()).unwrap().path, "/desc.xml");
        // The location must be the sender, on the local network.
        assert_eq!(location(ok, "192.168.1.2".parse().unwrap()), None);
        let public = b"HTTP/1.1 200 OK\r\nLOCATION: http://203.0.113.1:5000/desc.xml\r\n\r\n";
        assert_eq!(location(public, "203.0.113.1".parse().unwrap()), None);
        assert_eq!(location(b"NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1/\r\n\r\n", lan()), None);
        assert_eq!(location(b"HTTP/1.1 200 OK\r\nST: x\r\n\r\n", lan()), None);
        let link_local = b"HTTP/1.1 200 OK\r\nLOCATION: http://169.254.1.1/d.xml\r\n\r\n";
        assert!(location(link_local, "169.254.1.1".parse().unwrap()).is_some());
    }

    const DESC: &str = "<?xml version=\"1.0\"?><root xmlns=\"urn:schemas-upnp-org:device-1-0\"><device>\
        <serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType>\
        <controlURL>/l3f</controlURL></service></serviceList><deviceList><device><serviceList>\
        <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
        <controlURL>ppp?a=1&amp;b=2</controlURL></service>\
        <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>\
        <controlURL>http://192.168.1.1:5001/ip</controlURL></service>\
        <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
        <controlURL>http://192.168.1.9/elsewhere</controlURL></service>\
        </serviceList></device></deviceList></device></root>";

    #[test]
    fn description() {
        let loc = parse_url("http://192.168.1.1:5000/igd/desc.xml").unwrap();
        let services = wan_services(DESC, &loc);
        assert_eq!(services.len(), 2);
        assert!(services[0].0.ends_with("WANPPPConnection:1"));
        assert_eq!(services[0].1, Url { host: loc.host, port: 5000, path: "/igd/ppp?a=1&b=2".into() });
        assert_eq!(services[1].1, Url { host: loc.host, port: 5001, path: "/ip".into() });
        // A URLBase on another host disqualifies the description.
        let other = DESC.replace("<device>", "<URLBase>http://192.168.1.9/</URLBase><device>");
        assert!(wan_services(&other, &loc).is_empty());
        let same = DESC.replacen("<device>", "<URLBase>http://192.168.1.1:6000/base/</URLBase><device>", 1);
        assert_eq!(wan_services(&same, &loc)[0].1.path, "/base/ppp?a=1&b=2");
        // A control URL or service type that would break the request is
        // skipped.
        let injected = DESC
            .replace("ppp?a=1&amp;b=2", "ppp HTTP/1.1&#13;&#10;X: y")
            .replace(":WANIPConnection:2", ":WANIPConnection:2\"x");
        assert!(wan_services(&injected, &loc).is_empty());
        let spaced = DESC.replace("ppp?a=1&amp;b=2", "p p");
        assert_eq!(wan_services(&spaced, &loc).len(), 1);
    }

    #[test]
    fn soap() {
        let answer = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse xmlns:u=\"x\">\
            <NewExternalIPAddress> 203.0.113.9 </NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
        assert_eq!(external_address(answer), Ok("203.0.113.9".parse().unwrap()));
        let prefixed = "<m:NewExternalIPAddress>198.51.100.4</m:NewExternalIPAddress>";
        assert_eq!(external_address(prefixed), Ok("198.51.100.4".parse().unwrap()));
        assert_eq!(external_address("<NewExternalIPAddress></NewExternalIPAddress>"), Err(SourceError::NoAnswer));
        assert_eq!(external_address("<NewExternalIPAddress>x</NewExternalIPAddress>"), Err(SourceError::Malformed));
        assert_eq!(external_address("<s:Fault/>"), Err(SourceError::Malformed));
        let request = String::from_utf8(soap_request(
            &parse_url("http://192.168.1.1:5000/ctl").unwrap(),
            "urn:x:service:WANIPConnection:1",
        ))
        .unwrap();
        assert!(request.starts_with("POST /ctl HTTP/1.1\r\nHost: 192.168.1.1:5000\r\n"));
        assert!(request.contains("SOAPAction: \"urn:x:service:WANIPConnection:1#GetExternalIPAddress\"\r\n"));
        let length: usize =
            request.split("Content-Length: ").nth(1).unwrap().split("\r\n").next().unwrap().parse().unwrap();
        assert_eq!(request.split("\r\n\r\n").nth(1).unwrap().len(), length);
    }

    #[test]
    fn elements_by_local_name() {
        assert_eq!(elements("<a>1</a><b:a x=\"y\">2</b:a><a/>", "a"), ["1", "2"]);
        assert!(elements("<a>unclosed", "a").is_empty());
        assert!(elements("<<<>>>", "a").is_empty());
    }
}
