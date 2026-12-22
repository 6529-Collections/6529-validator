//! A minimal HTTP/1.1 client for the UPnP gateway (plain TCP on the local
//! network) and the HTTPS echo (over rustls): one request, `Connection:
//! close`, one response.
//!
//! It is written here, not taken from a crate, so that no proxy setting is
//! read and nothing is logged: the gateway's answer and the echo's body are
//! the public address. It sends nothing it is not given: no User-Agent, no
//! Accept, no cookies, no redirects.

use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::time::Instant;

use super::SourceError;

/// A response: the status and the body.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// How the stream ended, if it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// Still open.
    Open,
    /// Closed cleanly: a TCP close, or a TLS close_notify.
    Clean,
    /// Closed without a TLS close_notify: a body that runs to the close may
    /// have been cut short, so only a body with a length or chunked
    /// encoding counts.
    Unclean,
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Parses a complete response from `buf`; `Ok(None)` if more bytes are
/// needed and the stream is still open.
pub(crate) fn parse(buf: &[u8], end: End) -> Result<Option<Response>, SourceError> {
    let Some(head_len) = find(buf, b"\r\n\r\n") else {
        return if end == End::Open { Ok(None) } else { Err(SourceError::Malformed) };
    };
    let head = std::str::from_utf8(&buf[..head_len]).map_err(|_| SourceError::Malformed)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(SourceError::Malformed)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !(version == "HTTP/1.1" || version == "HTTP/1.0") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SourceError::Malformed);
    }
    let status: u16 = code.parse().map_err(|_| SourceError::Malformed)?;
    if !(200..600).contains(&status) {
        return Err(SourceError::Malformed);
    }
    let mut length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(SourceError::Malformed)?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let n: usize = value.parse().map_err(|_| SourceError::Malformed)?;
            if length.is_some_and(|l| l != n) {
                return Err(SourceError::Malformed);
            }
            length = Some(n);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if !value.eq_ignore_ascii_case("chunked") {
                return Err(SourceError::Malformed);
            }
            chunked = true;
        }
    }
    let rest = &buf[head_len + 4..];
    let body = if chunked {
        if length.is_some() {
            return Err(SourceError::Malformed);
        }
        match dechunk(rest)? {
            Some(body) => body,
            None if end == End::Open => return Ok(None),
            None => return Err(SourceError::Malformed),
        }
    } else if let Some(n) = length {
        if rest.len() < n {
            return if end == End::Open { Ok(None) } else { Err(SourceError::Malformed) };
        }
        rest[..n].to_vec()
    } else {
        match end {
            End::Open => return Ok(None),
            End::Clean => rest.to_vec(),
            End::Unclean => return Err(SourceError::Malformed),
        }
    };
    Ok(Some(Response { status, body }))
}

/// Decodes a chunked body; `Ok(None)` if it is not complete yet.
fn dechunk(mut rest: &[u8]) -> Result<Option<Vec<u8>>, SourceError> {
    let mut body = Vec::new();
    loop {
        let Some(line_end) = find(rest, b"\r\n") else { return Ok(None) };
        let line = std::str::from_utf8(&rest[..line_end]).map_err(|_| SourceError::Malformed)?;
        let size_text = line.split(';').next().unwrap_or("").trim();
        if size_text.is_empty() || size_text.len() > 8 {
            return Err(SourceError::Malformed);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| SourceError::Malformed)?;
        rest = &rest[line_end + 2..];
        if size == 0 {
            // Trailers are not used here; the body ends at the first empty
            // line.
            return Ok(find(rest, b"\r\n").map(|_| body));
        }
        if rest.len() < size + 2 {
            return Ok(None);
        }
        if &rest[size..size + 2] != b"\r\n" {
            return Err(SourceError::Malformed);
        }
        body.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
}

/// Sends `request` on `stream` and reads one response of at most `limit`
/// bytes before `deadline`. `socket` is the TCP socket under `stream`,
/// used to apply the deadline to each read and write.
pub(crate) fn round_trip<S: Read + Write>(
    stream: &mut S,
    socket: &TcpStream,
    request: &[u8],
    limit: usize,
    deadline: Instant,
) -> Result<Response, SourceError> {
    let left = || {
        let d = deadline.saturating_duration_since(Instant::now());
        if d.is_zero() {
            Err(SourceError::Timeout)
        } else {
            Ok(d)
        }
    };
    socket.set_write_timeout(Some(left()?))?;
    stream.write_all(request)?;
    stream.flush()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        socket.set_read_timeout(Some(left()?))?;
        let end = match stream.read(&mut chunk) {
            Ok(0) => End::Clean,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > limit {
                    return Err(SourceError::Malformed);
                }
                End::Open
            }
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => End::Unclean,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        if let Some(response) = parse(&buf, end)? {
            return Ok(response);
        }
        if end != End::Open {
            return Err(SourceError::Malformed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str, end: End) -> Result<Option<Response>, SourceError> {
        parse(text.as_bytes(), end)
    }

    #[test]
    fn content_length() {
        let r = ok("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0.113.77", End::Open).unwrap().unwrap();
        assert_eq!(r, Response { status: 200, body: b"203.0.113.77".to_vec() });
        // Extra bytes after the body are ignored; a short body waits.
        assert!(ok("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcdef", End::Open).unwrap().is_some());
        assert_eq!(ok("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0", End::Open), Ok(None));
        assert_eq!(ok("HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n203.0", End::Clean), Err(SourceError::Malformed));
        assert_eq!(
            ok("HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Length: 3\r\n\r\n", End::Clean),
            Err(SourceError::Malformed)
        );
    }

    #[test]
    fn chunked() {
        let text = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n203.0.1\r\n5;x=y\r\n13.77\r\n0\r\n\r\n";
        assert_eq!(ok(text, End::Open).unwrap().unwrap().body, b"203.0.113.77");
        let cut = &text[..text.len() - 4];
        assert_eq!(ok(cut, End::Open), Ok(None));
        assert_eq!(ok(cut, End::Unclean), Err(SourceError::Malformed));
        assert!(ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n", End::Open).is_err());
        assert!(ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", End::Clean).is_err());
        assert!(ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n", End::Clean).is_err());
        assert!(ok("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcXY", End::Clean).is_err());
    }

    #[test]
    fn body_to_the_close_only_when_the_close_is_clean() {
        let text = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n203.0.113.77";
        assert_eq!(ok(text, End::Open), Ok(None));
        assert_eq!(ok(text, End::Clean).unwrap().unwrap().body, b"203.0.113.77");
        // A TLS stream closed without close_notify may have been truncated
        // (203.0.113.77 cut to 203.0.113.7): refused.
        assert_eq!(ok(text, End::Unclean), Err(SourceError::Malformed));
    }

    #[test]
    fn status_lines() {
        assert_eq!(ok("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", End::Clean).unwrap().unwrap().status, 404);
        assert_eq!(ok("HTTP/1.0 200 OK\r\nContent-Length: 0\r\n\r\n", End::Clean).unwrap().unwrap().status, 200);
        for bad in ["HTTP/2 200 OK", "HTTP/1.1 2000 OK", "HTTP/1.1 100 Continue", "ICY 200 OK", "HTTP/1.1 20x OK"] {
            assert!(ok(&format!("{bad}\r\nContent-Length: 0\r\n\r\n"), End::Clean).is_err(), "{bad}");
        }
        assert!(ok("HTTP/1.1 200 OK\r\nno colon\r\n\r\n", End::Clean).is_err());
        assert_eq!(ok("HTTP/1.1 200 OK\r\nContent-Le", End::Open), Ok(None));
        assert!(ok("HTTP/1.1 200 OK\r\nContent-Le", End::Clean).is_err());
    }

    #[test]
    fn errors_never_quote_the_response() {
        let e = ok("HTTP/1.1 200 OK\r\nContent-Length: x203.0.113.77\r\n\r\n", End::Clean).unwrap_err();
        assert!(!format!("{e:?} {e}").contains("203.0.113"));
    }
}
