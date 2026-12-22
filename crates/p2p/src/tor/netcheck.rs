//! Is there an internet connection at all? Asked before the bridge ladder
//! tries bridges, so that no internet, or a network that wants a sign-in
//! in a browser first, is not taken for a network that blocks Tor.
//!
//! The check is the one the computer's own system makes: a plain web page
//! whose words are known (Windows: www.msftconnecttest.com, macOS:
//! captive.apple.com, Linux: nmcheck.gnome.org). The page as expected:
//! online. Another answer (a redirect, a sign-in page): a captive portal.
//! No answer: an encrypted connection to a well-known site is tried, and
//! if its handshake completes the network is online (it filters plain web
//! pages only); if not, it is offline. Nothing else is sent: no cookie, no
//! user agent, nothing about the validator. These connections do not go
//! through Tor; the system makes the same ones by itself.

use std::time::Duration;

use futures::AsyncWriteExt as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tor_rtcompat::tls::TlsConnector as _;
use tor_rtcompat::{NetStreamProvider, TlsProvider};

use super::ways::NetState;
use super::TorRuntime;

/// One check: the plain page, and a site for the encrypted handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The plain page's host, port 80.
    pub host: &'static str,
    /// Its path.
    pub path: &'static str,
    /// Words its body holds.
    pub expect: &'static str,
    /// A site for the encrypted handshake, port 443.
    pub tls_host: &'static str,
}

/// This system's own check.
pub fn system_probe() -> Probe {
    if cfg!(windows) {
        Probe {
            host: "www.msftconnecttest.com",
            path: "/connecttest.txt",
            expect: "Microsoft Connect Test",
            tls_host: "www.microsoft.com",
        }
    } else if cfg!(target_os = "macos") {
        Probe {
            host: "captive.apple.com",
            path: "/hotspot-detect.html",
            expect: "Success",
            tls_host: "captive.apple.com",
        }
    } else {
        Probe {
            host: "nmcheck.gnome.org",
            path: "/check_network_status.txt",
            expect: "NetworkManager is online",
            tls_host: "nmcheck.gnome.org",
        }
    }
}

/// What the plain page gave.
#[derive(Debug, PartialEq, Eq)]
enum Plain {
    /// The expected page.
    Expected,
    /// Some other answer.
    Changed,
    /// None.
    Nothing,
}

/// Whether the network is online, each step within `within`: Ok, or
/// [`NetState::Portal`] or [`NetState::Offline`].
///
/// # Errors
///
/// No internet ([`NetState::Offline`]), or a captive portal
/// ([`NetState::Portal`]).
pub async fn check(probe: &Probe, within: Duration) -> Result<(), NetState> {
    match tokio::time::timeout(within, plain_page(probe)).await.unwrap_or(Plain::Nothing) {
        Plain::Expected => Ok(()),
        Plain::Changed => Err(NetState::Portal),
        Plain::Nothing => match tokio::time::timeout(within, tls_handshake(probe.tls_host)).await {
            Ok(true) => Ok(()),
            _ => Err(NetState::Offline),
        },
    }
}

async fn plain_page(p: &Probe) -> Plain {
    plain_page_at(p.host, 80, p.path, p.expect).await
}

async fn plain_page_at(host: &str, port: u16, path: &str, expect: &str) -> Plain {
    let Ok(mut s) = TcpStream::connect((host, port)).await else { return Plain::Nothing };
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).await.is_err() {
        return Plain::Nothing;
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match s.read(&mut chunk).await {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    judge(&buf, expect)
}

/// The expected page is a 200 whose body holds `expect`; any other answer
/// is the network's own page.
fn judge(answer: &[u8], expect: &str) -> Plain {
    if answer.is_empty() {
        return Plain::Nothing;
    }
    let text = String::from_utf8_lossy(answer);
    let ok_status = text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200");
    if ok_status && text.split("\r\n\r\n").nth(1).is_some_and(|body| body.contains(expect)) {
        Plain::Expected
    } else {
        Plain::Changed
    }
}

/// Whether a TLS handshake with `host:443` completes (its certificate is
/// not checked: the question is only whether encrypted connections get
/// through).
async fn tls_handshake(host: &str) -> bool {
    let Ok(rt) = TorRuntime::current() else { return false };
    let Ok(addrs) = tokio::net::lookup_host((host, 443)).await else { return false };
    // Each address in turn: an IPv6 answer first on a network without
    // IPv6 is not "offline".
    for addr in addrs {
        let Ok(Ok(tcp)) = tokio::time::timeout(Duration::from_secs(5), rt.connect(&addr, &Default::default())).await
        else {
            continue;
        };
        if let Ok(mut tls) = rt.tls_connector().negotiate_unvalidated(tcp, host).await {
            let _ = tls.close().await;
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local server stands in for the page: the expected words, a
    /// sign-in page, a redirect, and nothing at all.
    #[tokio::test]
    async fn a_changed_page_is_a_portal_and_no_answer_is_nothing() {
        async fn serve(body: &'static str, status: &'static str) -> u16 {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = l.accept().await {
                    let mut b = [0u8; 1024];
                    let _ = s.read(&mut b).await;
                    let r = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                    let _ = s.write_all(r.as_bytes()).await;
                }
            });
            port
        }
        let expect = "Microsoft Connect Test";
        let ok = serve("Microsoft Connect Test", "200 OK").await;
        let portal = serve("<html>Sign in to use this Wi-Fi</html>", "200 OK").await;
        let redirect = serve("", "302 Found").await;
        assert_eq!(plain_page_at("127.0.0.1", ok, "/connecttest.txt", expect).await, Plain::Expected);
        assert_eq!(plain_page_at("127.0.0.1", portal, "/connecttest.txt", expect).await, Plain::Changed);
        assert_eq!(plain_page_at("127.0.0.1", redirect, "/connecttest.txt", expect).await, Plain::Changed);
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        assert_eq!(plain_page_at("127.0.0.1", closed, "/", expect).await, Plain::Nothing);
        assert_eq!(judge(b"HTTP/1.1 511 Network Authentication Required\r\n\r\n", expect), Plain::Changed);
    }
}
