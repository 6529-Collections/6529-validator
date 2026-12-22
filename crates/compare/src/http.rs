//! A plain HTTPS [`Fetcher`] (feature `http`): `ureq` 3 with rustls and
//! the webpki root certificates.
//!
//! It is for the opt-in API path, the manual run and live tests. It
//! connects directly (or through an HTTP proxy named by the usual
//! environment variables), so it shows the node's IP address to every
//! server it contacts: a home validator uses the binary's Tor-backed
//! fetcher instead (P53 §8.1, §12 item 2).
//!
//! HTTPS only: a URL that is not `https://` is refused before any
//! connection, and `ureq`'s `https_only` refuses a redirect to one. At
//! most [`MAX_REDIRECTS`] redirects are followed; one more is an error.

use crate::fetch::{require_https, FetchError, Fetcher, Method, Request, MAX_REDIRECTS};
use std::time::Duration;

/// Blocking HTTPS through `ureq`.
pub struct UreqFetcher {
    agent: ureq::Agent,
}

impl UreqFetcher {
    /// A fetcher whose every call ends within `timeout`.
    pub fn new(timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .https_only(true)
            .max_redirects(MAX_REDIRECTS)
            .max_redirects_will_error(true)
            .build();
        UreqFetcher { agent: ureq::Agent::new_with_config(config) }
    }
}

impl Fetcher for UreqFetcher {
    fn fetch(&self, request: &Request) -> Result<Vec<u8>, FetchError> {
        require_https(&request.url)?;
        let result = match &request.method {
            Method::Get => self.agent.get(&request.url).header("user-agent", request.user_agent.as_str()).call(),
            Method::Post { content_type, body } => self
                .agent
                .post(&request.url)
                .header("user-agent", request.user_agent.as_str())
                .content_type(content_type.as_str())
                .send(&body[..]),
        };
        let mut response = result.map_err(|e| match e {
            ureq::Error::RequireHttpsOnly(u) => FetchError::NotHttps(u),
            ureq::Error::TooManyRedirects => FetchError::Transport(format!("more than {} redirects", MAX_REDIRECTS)),
            other => FetchError::Transport(other.to_string()),
        })?;
        let status = response.status().as_u16();
        if !(200..300).contains(&status) {
            return Err(FetchError::Status(status));
        }
        read_capped(response.body_mut(), request.max_bytes).map_err(|e| match e {
            ureq::Error::BodyExceedsLimit(_) => FetchError::TooLarge { limit: request.max_bytes },
            other => FetchError::Transport(other.to_string()),
        })
    }
}

/// Reads `body` whole, at most `max` bytes after content decoding.
///
/// ureq's own limit (`BodyWithConfig::limit`) counts the bytes on the
/// wire, before gzip decoding (on in any build that also links the eth
/// crate: Cargo unifies ureq's features), so a body of 200 KB could decode
/// to 200 MB (security review H1). The decoded stream is read through
/// `take(max + 1)` instead, and a body of more than `max` bytes is
/// [`ureq::Error::BodyExceedsLimit`] without reading further. The wire
/// bytes keep a limit a little above `max`.
///
/// # Errors
///
/// [`ureq::Error::BodyExceedsLimit`] with `max` for a body over the limit;
/// ureq's error for a failed read.
pub fn read_capped(body: &mut ureq::Body, max: u64) -> Result<Vec<u8>, ureq::Error> {
    use std::io::Read;
    let wire = max.saturating_add(max / 8).saturating_add(64 * 1024);
    let mut out = Vec::new();
    if let Some(n) = body.content_length().filter(|&n| n <= max) {
        // Not compressed, and within the limit: the length is the body's.
        out.reserve_exact(usize::try_from(n).unwrap_or(0));
    }
    body.with_config().limit(wire).reader().take(max.saturating_add(1)).read_to_end(&mut out).map_err(|e| {
        match ureq::Error::from(e) {
            ureq::Error::BodyExceedsLimit(_) => ureq::Error::BodyExceedsLimit(max),
            other => other,
        }
    })?;
    if out.len() as u64 > max {
        return Err(ureq::Error::BodyExceedsLimit(max));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plain-HTTP URL is refused before any connection is made.
    #[test]
    fn refuses_plain_http_before_connecting() {
        let f = UreqFetcher::new(Duration::from_secs(1));
        let req =
            Request { method: Method::Get, url: "http://127.0.0.1:9/x".into(), user_agent: "t".into(), max_bytes: 10 };
        assert_eq!(f.fetch(&req), Err(FetchError::NotHttps("http://127.0.0.1:9/x".into())));
    }

    /// `n` spaces, gzipped.
    fn gzip_of_spaces(n: usize) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        let chunk = vec![b' '; 64 * 1024];
        let mut left = n;
        while left > 0 {
            let k = left.min(chunk.len());
            enc.write_all(&chunk[..k]).unwrap();
            left -= k;
        }
        enc.finish().unwrap()
    }

    /// A loopback server answering every request with `body` as
    /// `Content-Encoding: gzip`.
    fn serve_gzip(body: Vec<u8>) -> String {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).and_then(|_| s.write_all(&body));
            }
        });
        format!("http://{addr}/")
    }

    /// Security review H1 (PoC `compare_fetcher_limit_is_on_compressed_bytes_when_gzip_is_unified`):
    /// a 4 MiB body gzipped to a few kilobytes passed a 64 KiB limit, since
    /// ureq counts the bytes on the wire. `read_capped`, the fetcher's read,
    /// stops after the limit's worth of decoded bytes.
    #[test]
    fn a_gzip_bomb_stops_at_the_limit_after_decoding() {
        let decoded = 4 << 20;
        let limit: u64 = 64 * 1024;
        let gz = gzip_of_spaces(decoded);
        assert!((gz.len() as u64) < limit, "the compressed body is under the limit");
        let url = serve_gzip(gz);
        let agent = ureq::Agent::new_with_config(ureq::Agent::config_builder().http_status_as_error(false).build());

        // ureq's limit alone: the whole bomb is decoded (gzip is on here).
        let mut r = agent.get(&url).call().unwrap();
        assert_eq!(r.body_mut().with_config().limit(limit).read_to_vec().unwrap().len(), decoded);

        let mut r = agent.get(&url).call().unwrap();
        assert!(matches!(read_capped(r.body_mut(), limit), Err(ureq::Error::BodyExceedsLimit(l)) if l == limit));
    }

    /// A gzip body of exactly the limit reads whole; one byte over does not.
    #[test]
    fn gzip_bodies_up_to_the_limit_read_whole() {
        let url = serve_gzip(gzip_of_spaces(5000));
        let agent = ureq::Agent::new_with_config(ureq::Agent::config_builder().http_status_as_error(false).build());
        let mut r = agent.get(&url).call().unwrap();
        assert_eq!(read_capped(r.body_mut(), 5000).unwrap(), vec![b' '; 5000]);
        let mut r = agent.get(&url).call().unwrap();
        assert!(matches!(read_capped(r.body_mut(), 4999), Err(ureq::Error::BodyExceedsLimit(4999))));
    }
}
