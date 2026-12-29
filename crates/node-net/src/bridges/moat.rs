//! The Tor Project's bridge service (Moat, the circumvention settings Tor
//! Browser's Connection Assist asks), the ladder's step after the built-in
//! bridges (D163).
//!
//! The request goes the way Tor Browser sends it: through lyrebird's
//! meek_lite, domain-fronted (the network sees an encrypted connection to a
//! content delivery network, under the front's name), then TLS to
//! `bridges.torproject.org` inside that, its certificate checked against
//! the Mozilla roots. It carries the transports wanted and the country code
//! when the holder set one (`[location] country`); without one, `null`, and
//! the service uses the address the request comes from, which it sees in
//! any case. Nothing else: no user agent, no key, no address of the
//! validator's.
//!
//! The answer: for a country where Tor is blocked, unlisted bridges picked
//! for it (WebTunnel and obfs4 lines from the service's pool); for another,
//! an empty list, and then the defaults (`/circumvention/defaults`). Lines
//! the answer marks `builtin` are the release's own, already tried.

use std::io::{Read, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use p2p::tor::lyrebird::Lyrebird;
use serde::Deserialize;

/// How to reach the service: `bridges.json`'s `moat`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct MoatSettings {
    /// The service, `https://bridges.torproject.org/moat`.
    pub service: String,
    /// meek_lite's `targets`: `url|front+front`, as Tor Browser's
    /// `extensions.torlauncher.bridgedb_targets`.
    pub targets: String,
    /// The transports asked for.
    pub transports: Vec<String>,
}

#[derive(Deserialize)]
struct Answer {
    #[serde(default)]
    settings: Option<Vec<Setting>>,
    #[serde(default)]
    errors: Option<Vec<ErrorItem>>,
}

#[derive(Deserialize)]
struct Setting {
    bridges: Bridges,
}

#[derive(Deserialize)]
struct Bridges {
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    source: String,
    #[serde(default)]
    bridge_strings: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct ErrorItem {
    #[serde(default)]
    code: Option<u32>,
    #[serde(default)]
    detail: Option<String>,
}

/// Asks the service for bridges for `country` (an ISO 3166-1 alpha-2 code;
/// None lets the service judge by the request's address): `/settings`,
/// then `/defaults` when that is empty. Returns the bridge lines in the
/// order of the answer, those of `builtin` sources left out. Both calls
/// together have `within` for connection setup and all request I/O.
///
/// # Errors
///
/// No connection through meek_lite, a TLS or HTTP failure, or an answer
/// that is not the service's JSON, in a few words.
pub fn ask(
    lyrebird: &Lyrebird,
    moat: &MoatSettings,
    country: Option<&str>,
    within: Duration,
) -> Result<Vec<String>, String> {
    request(moat, country, within, |endpoint, body, deadline| call(lyrebird, moat, endpoint, body, within, deadline))
}

fn request(
    moat: &MoatSettings,
    country: Option<&str>,
    within: Duration,
    mut fetch: impl FnMut(&str, &serde_json::Value, Instant) -> Result<Vec<String>, String>,
) -> Result<Vec<String>, String> {
    let deadline = Instant::now().checked_add(within).ok_or("timed out")?;
    let country = country.map(|c| c.trim().to_ascii_lowercase()).filter(|c| c.len() == 2);
    let transports = serde_json::to_value(&moat.transports).unwrap_or_default();
    let body = serde_json::json!({ "transports": transports, "country": country });
    let mut get = |endpoint: &str, body: &serde_json::Value| {
        if Instant::now() >= deadline {
            return Err("timed out".into());
        }
        fetch(endpoint, body, deadline)
    };
    let mut lines = get("circumvention/settings", &body)?;
    if lines.is_empty() {
        lines = get("circumvention/defaults", &serde_json::json!({ "transports": transports }))?;
    }
    let mut seen = std::collections::BTreeSet::new();
    lines.retain(|l| seen.insert(l.clone()));
    if Instant::now() >= deadline {
        return Err("timed out".into());
    }
    Ok(lines)
}

fn call(
    lyrebird: &Lyrebird,
    moat: &MoatSettings,
    endpoint: &str,
    body: &serde_json::Value,
    within: Duration,
    deadline: Instant,
) -> Result<Vec<String>, String> {
    let (host, base) = split_service(&moat.service)?;
    let args = [("targets".into(), moat.targets.clone())];
    let tcp =
        lyrebird.connect_blocking_until("meek_lite", &args, &host, 443, within, deadline).map_err(|e| words_of(&e))?;
    let body = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    let req = format!(
        "POST {base}/{endpoint} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/vnd.api+json\r\nContent-Length: \
         {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let answer = https(tcp, &host, req.as_bytes(), &body)?;
    parse(&answer)
}

/// `https://host/path` as (host, path).
fn split_service(service: &str) -> Result<(String, String), String> {
    let rest = service.strip_prefix("https://").ok_or("the bridge service's address is not https")?;
    let (host, path) = rest.split_once('/').map_or((rest, ""), |(h, p)| (h, p));
    Ok((host.to_string(), format!("/{}", path.trim_end_matches('/'))))
}

/// One request over TLS (certificate checked against the Mozilla roots),
/// the answer's body.
fn https(tcp: impl Read + Write, host: &str, head: &[u8], body: &[u8]) -> Result<Vec<u8>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(head).and_then(|()| tls.write_all(body)).and_then(|()| tls.flush()).map_err(|e| words_of(&e))?;
    let raw = read_response(tls)?;
    http_body(&raw)
}

// Cap the whole HTTP response, including headers and any chunk framing.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

fn read_response(reader: impl Read) -> Result<Vec<u8>, String> {
    let mut raw = Vec::new();
    // One extra byte distinguishes a complete response at the limit from a truncated one.
    match reader.take(MAX_RESPONSE_BYTES as u64 + 1).read_to_end(&mut raw) {
        Ok(_) => {}
        // A server that closes without TLS's close_notify: what came is kept.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(e) => return Err(words_of(&e)),
    }
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err("the bridge service's answer is too large".into());
    }
    Ok(raw)
}

/// The body of an HTTP/1.1 answer (Content-Length, chunked, or to the end).
fn http_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or("the bridge service's answer has no body")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status = head.split_whitespace().nth(1).unwrap_or_default().to_string();
    if status != "200" {
        return Err(format!("the bridge service answered HTTP {status}"));
    }
    let rest = &raw[split + 4..];
    if head.contains("transfer-encoding: chunked") {
        return chunked_body(rest);
    }
    Ok(rest.to_vec())
}

fn chunk_line(input: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let end = input.iter().position(|&b| b == b'\r' || b == b'\n').ok_or("a short chunked answer")?;
    let (line, rest) = input.split_at(end);
    Ok((line, rest.strip_prefix(b"\r\n").ok_or("a broken chunked answer")?))
}

fn chunked_body(mut input: &[u8]) -> Result<Vec<u8>, String> {
    const BROKEN: &str = "a broken chunked answer";
    let mut out = Vec::new();
    loop {
        let (line, rest) = chunk_line(input)?;
        let digits = line.split(|&b| b == b';').next().unwrap_or_default().trim_ascii_end();
        if !digits.iter().all(u8::is_ascii_hexdigit) {
            return Err(BROKEN.into());
        }
        let digits = std::str::from_utf8(digits).map_err(|_| BROKEN)?;
        let size = usize::from_str_radix(digits, 16).map_err(|_| BROKEN)?;
        if size == 0 {
            input = rest;
            break;
        }
        let (data, tail) = rest.split_at_checked(size).ok_or("a short chunked answer")?;
        input = tail.strip_prefix(b"\r\n").ok_or(BROKEN)?;
        out.extend_from_slice(data);
    }
    // A single response ends with optional trailer fields and an empty line.
    loop {
        let (line, rest) = chunk_line(input)?;
        if line.is_empty() && rest.is_empty() {
            return Ok(out);
        }
        if line.starts_with(b":") || !line.contains(&b':') {
            return Err(BROKEN.into());
        }
        input = rest;
    }
}

/// The lines of an answer, `builtin` ones left out.
fn parse(body: &[u8]) -> Result<Vec<String>, String> {
    let a: Answer = serde_json::from_slice(body).map_err(|_| "the bridge service's answer is not its JSON")?;
    if let Some(e) = a.errors.as_ref().and_then(|e| e.first()) {
        // 404: no transport asked is available for the country; 406: the
        // country could not be told. Neither is a failure of the request.
        return match e.code {
            Some(404 | 406) => Ok(vec![]),
            _ => Err(format!(
                "the bridge service refused the request{}",
                e.detail.as_ref().map(|d| format!(": {d}")).unwrap_or_default()
            )),
        };
    }
    let mut out = Vec::new();
    for s in a.settings.unwrap_or_default() {
        if s.bridges.source == "builtin" {
            continue;
        }
        for l in s.bridges.bridge_strings.unwrap_or_default() {
            let l = l.split_whitespace().collect::<Vec<_>>().join(" ");
            if l.starts_with(&format!("{} ", s.bridges.kind)) || s.bridges.kind.is_empty() {
                out.push(l);
            }
        }
    }
    Ok(out)
}

fn words_of(e: &std::io::Error) -> String {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "timed out".into(),
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
            "refused, or reset during the handshake".into()
        }
        _ => e.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_defaults_share_one_deadline() {
        let moat = MoatSettings { service: String::new(), targets: String::new(), transports: vec![] };
        let mut calls = Vec::new();
        request(&moat, None, Duration::from_secs(60), |endpoint, _, deadline| {
            calls.push((endpoint.to_string(), deadline));
            Ok(vec![])
        })
        .unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, "circumvention/settings");
        assert_eq!(calls[1].0, "circumvention/defaults");
        assert_eq!(calls[0].1, calls[1].1);
        let error = request(&moat, None, Duration::ZERO, |_, _, _| panic!("expired before I/O")).unwrap_err();
        assert_eq!(error, "timed out");
    }

    #[test]
    fn answers_are_read_as_the_service_writes_them() {
        let body = br#"{"settings":[
            {"bridges":{"type":"webtunnel","source":"bridgedb","bridge_strings":["webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.com/x ver=0.0.1"]}},
            {"bridges":{"type":"obfs4","source":"builtin"}},
            {"bridges":{"type":"obfs4","source":"bridgedb","bridge_strings":["obfs4 192.0.2.9:443 1123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0"]}}
        ],"country":"cn"}"#;
        let lines = parse(body).unwrap();
        assert_eq!(lines.len(), 2, "the built-in setting is left out");
        assert!(lines[0].starts_with("webtunnel ") && lines[1].starts_with("obfs4 "));
        assert_eq!(parse(br#"{"settings":[],"country":"gr"}"#).unwrap(), Vec::<String>::new());
        assert!(parse(br#"{"errors":[{"code":404,"detail":"No provided transport is available for this country"}]}"#)
            .unwrap()
            .is_empty());
        assert!(parse(br#"{"errors":[{"code":400,"detail":"Not valid request"}]}"#).is_err());
        assert!(parse(b"<html>").is_err());
    }

    #[test]
    fn response_at_the_limit_is_read_in_full() {
        let mut answer = b"HTTP/1.1 200 OK\r\n\r\n{}".to_vec();
        answer.resize(MAX_RESPONSE_BYTES, b' ');
        assert_eq!(read_response(answer.as_slice()).unwrap(), answer);
    }

    #[test]
    fn oversized_response_stops_after_one_extra_byte() {
        let answer = vec![b' '; MAX_RESPONSE_BYTES + 2];
        let mut input = answer.as_slice();
        assert_eq!(read_response(&mut input).unwrap_err(), "the bridge service's answer is too large");
        assert_eq!(input.len(), 1);
    }

    #[test]
    fn chunked_answers_require_complete_framing() {
        let body = b"2;part=1\r\n{}\r\n0\r\nX-Count: 1\r\n\r\n";
        assert_eq!(chunked_body(body).unwrap(), b"{}");
        assert!(chunked_body(b"0\r\n\r\n").unwrap().is_empty());
        assert_eq!(chunked_body(b"A\r\n0123456789\r\n0\r\n\r\n").unwrap(), b"0123456789");
        for end in 0..body.len() {
            assert!(chunked_body(&body[..end]).is_err(), "prefix length {end}");
        }
        assert!(chunked_body(b"2\r\n{}  0\r\n\r\n").is_err());
        assert!(chunked_body(b"2\n{}\r\n0\r\n\r\n").is_err());
        assert!(chunked_body(b"z\r\n").is_err());
        assert!(chunked_body(b"0\r\n\r\nextra").is_err());
        assert!(chunked_body(b"0\r\nIncomplete\r\n\r\n").is_err());
    }

    #[test]
    fn http_bodies_by_length_and_by_chunk() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(http_body(plain).unwrap(), b"{}");
        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        assert_eq!(http_body(chunked).unwrap(), b"{\"a\":1}");
        assert!(http_body(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").unwrap_err().contains("502"));
        assert_eq!(
            split_service("https://bridges.torproject.org/moat").unwrap(),
            ("bridges.torproject.org".into(), "/moat".into())
        );
    }
}
