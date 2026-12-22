//! B119: an office network whose firewall inspects TLS, made up on
//! loopback. The fixture is an HTTP proxy that answers `CONNECT host:443`,
//! then ends the TLS itself with a certificate for that host signed by its
//! own root, as such a firewall does, and answers the request inside.
//!
//! The process trusts that root the way an IT department deploys one: in
//! the system's store, here through `SSL_CERT_FILE` (rustls-native-certs
//! reads it instead of the platform store), and finds the proxy in
//! `HTTPS_PROXY`. Both are set once, before the first direct call, so this
//! file runs as its own test binary.

use eth::direct::{DirectSettings, ProxySource, SystemProxy};
use eth::{Endpoint, HttpTransport, RetryPolicy, RpcClient, Transport};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The inspecting firewall's root: its certificate and key.
struct Root {
    cert: rcgen::Certificate,
    key: KeyPair,
}

impl Root {
    fn new() -> Root {
        let key = KeyPair::generate().unwrap();
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.distinguished_name.push(DnType::CommonName, "Test Inspection Root");
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        Root { cert: p.self_signed(&key).unwrap(), key }
    }

    /// A server certificate for `host`, made when the CONNECT names it.
    fn server_config(&self, host: &str) -> Arc<rustls::ServerConfig> {
        let key = KeyPair::generate().unwrap();
        let cert =
            CertificateParams::new(vec![host.to_string()]).unwrap().signed_by(&key, &self.cert, &self.key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        Arc::new(config)
    }
}

/// What the proxy saw: each CONNECT's target and each request line inside.
#[derive(Default)]
struct Seen {
    connects: Vec<String>,
    requests: Vec<String>,
}

/// The inspecting proxy on loopback; it answers every request with
/// `answer`.
fn inspecting_proxy(root: Arc<Root>, answer: &'static str) -> (u16, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let s = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (root, seen) = (root.clone(), s.clone());
            std::thread::spawn(move || {
                let _ = serve(stream, &root, &seen, answer);
            });
        }
    });
    (port, seen)
}

fn read_head(r: &mut impl BufRead) -> std::io::Result<Vec<String>> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        if r.read_line(&mut line)? == 0 || line == "\r\n" {
            return Ok(lines);
        }
        lines.push(line.trim_end().to_string());
    }
}

fn serve(mut tcp: TcpStream, root: &Root, seen: &Mutex<Seen>, answer: &str) -> std::io::Result<()> {
    tcp.set_read_timeout(Some(Duration::from_secs(10)))?;
    let head = read_head(&mut BufReader::new(&mut tcp))?;
    let target = head.first().and_then(|l| l.strip_prefix("CONNECT ")).and_then(|l| l.split(' ').next());
    let Some(target) = target.map(str::to_string) else {
        return tcp.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
    };
    seen.lock().unwrap().connects.push(target.clone());
    tcp.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")?;
    let host = target.rsplit_once(':').map_or(target.as_str(), |(h, _)| h);
    let conn = rustls::ServerConnection::new(root.server_config(host)).map_err(std::io::Error::other)?;
    let mut tls = BufReader::new(rustls::StreamOwned::new(conn, tcp));
    let head = read_head(&mut tls)?;
    seen.lock().unwrap().requests.push(head.first().cloned().unwrap_or_default());
    let length = head
        .iter()
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
        .unwrap_or(0usize);
    let mut body = vec![0; length];
    tls.read_exact(&mut body)?;
    let reply = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
        answer.len()
    );
    let tls = tls.get_mut();
    tls.write_all(reply.as_bytes())?;
    tls.flush()?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

/// A plain JSON-RPC server on loopback, as the operator's own node.
fn own_node(answer: &'static str) -> (u16, Arc<Mutex<u32>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let calls = Arc::new(Mutex::new(0));
    let c = calls.clone();
    std::thread::spawn(move || {
        for mut tcp in listener.incoming().flatten() {
            let mut r = BufReader::new(tcp.try_clone().unwrap());
            let Ok(head) = read_head(&mut r) else { continue };
            let n = head
                .iter()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                .unwrap_or(0usize);
            let mut body = vec![0; n];
            let _ = r.read_exact(&mut body);
            *c.lock().unwrap() += 1;
            let reply =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            let _ = tcp.write_all(reply.as_bytes());
        }
    });
    (port, calls)
}

const RESULT: &str = r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#;

#[test]
fn ethereum_reads_cross_a_firewall_that_inspects_tls() {
    let root = Arc::new(Root::new());
    let dir = std::env::temp_dir().join(format!("eth-corporate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pem = dir.join("inspection-root.pem");
    std::fs::write(&pem, root.cert.pem()).unwrap();
    let (port, seen) = inspecting_proxy(root, RESULT);
    for v in ["SSL_CERT_DIR", "NO_PROXY", "no_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        std::env::remove_var(v);
    }
    std::env::set_var("SSL_CERT_FILE", &pem);
    std::env::set_var("HTTPS_PROXY", format!("http://127.0.0.1:{port}"));

    // This machine's settings: the firewall's root from the system's store,
    // the proxy from the environment.
    let system = DirectSettings::system();
    assert_eq!(system.system_roots(), 1, "{system:?}");
    assert_eq!(system.proxy().map(|p| p.source), Some(ProxySource::Environment("HTTPS_PROXY")));
    assert_eq!(
        system.describe(),
        format!(
            "direct calls: Mozilla's roots and 1 from this system; through the proxy 127.0.0.1:{port} (HTTPS_PROXY)"
        )
    );

    // A JSON-RPC call to a public server goes through the proxy, and its
    // TLS, ended at the firewall, is trusted through the system's root.
    let t = Arc::new(HttpTransport::new());
    let retry = RetryPolicy { attempts: 1, ..RetryPolicy::default() };
    let rpc = RpcClient::new(t.clone(), vec![Endpoint::new("rpc", "https://rpc.example/v1")], retry).unwrap();
    assert_eq!(rpc.call("eth_blockNumber", serde_json::json!([])).unwrap(), "0x10");
    let r = t.get_json("https://beacon.example:5052/eth/v1/node/version", Duration::from_secs(10), 1 << 20).unwrap();
    assert_eq!((r.status, r.body.as_slice()), (200, RESULT.as_bytes()));
    {
        let s = seen.lock().unwrap();
        assert_eq!(s.connects, ["rpc.example:443", "beacon.example:5052"]);
        assert_eq!(s.requests, ["POST /v1 HTTP/1.1", "GET /eth/v1/node/version HTTP/1.1"]);
    }

    // With Mozilla's roots alone, as rc.6 had them, the same call fails,
    // and the error says what to do.
    let old = HttpTransport::with_settings(&DirectSettings::builtin().with_proxy(SystemProxy::detect()));
    let e = old.post_json("https://rpc.example/v1", b"{}", Duration::from_secs(10), 1 << 20).unwrap_err();
    assert!(e.contains("UnknownIssuer") && e.contains("certificate store"), "{e}");

    // The operator's own node on this machine is reached directly, never
    // through the proxy.
    let (node, calls) = own_node(RESULT);
    let connects = seen.lock().unwrap().connects.len();
    let r = t.post_json(&format!("http://127.0.0.1:{node}/"), b"{}", Duration::from_secs(10), 1 << 20).unwrap();
    assert_eq!((r.status, *calls.lock().unwrap()), (200, 1));
    assert_eq!(seen.lock().unwrap().connects.len(), connects, "no CONNECT for loopback");
    let _ = std::fs::remove_dir_all(&dir);
}
