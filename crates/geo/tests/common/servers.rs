//! Local fake services on 127.0.0.1 for the source tests: a UDP responder
//! (STUN, DNS, NAT-PMP, SSDP), a UPnP gateway, an HTTP proxy that only
//! counts connections, and an HTTPS echo signed by the test CA in
//! `tests/fixtures/tls`. Every address they report is a documentation
//! address chosen by the test.

#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

const POLL: Duration = Duration::from_millis(20);

/// Stops its threads on drop.
struct Stopper {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

impl Drop for Stopper {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

/// Answers each datagram with `handler`'s reply, if any.
pub struct UdpResponder {
    pub addr: SocketAddr,
    pub hits: Arc<AtomicUsize>,
    _stopper: Stopper,
}

impl UdpResponder {
    pub fn start(handler: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> UdpResponder {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(POLL)).unwrap();
        let addr = socket.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (h, s) = (hits.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while !s.load(Ordering::SeqCst) {
                let Ok((n, from)) = socket.recv_from(&mut buf) else { continue };
                h.fetch_add(1, Ordering::SeqCst);
                if let Some(reply) = handler(&buf[..n]) {
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        UdpResponder { addr, hits, _stopper: Stopper { stop, threads: vec![thread] } }
    }
}

/// Reads one HTTP request (headers and a Content-Length body).
fn read_request(stream: &mut impl Read) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).to_string();
            let length = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_string()))
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            while buf.len() < end + 4 + length {
                let n = stream.read(&mut chunk).ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            return Some((head, buf[end + 4..end + 4 + length].to_vec()));
        }
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Serves HTTP/1.1 on 127.0.0.1: `handler` maps the request head and body
/// to a status and a body.
pub struct HttpServer {
    pub addr: SocketAddr,
    pub requests: Arc<Mutex<Vec<String>>>,
    _stopper: Stopper,
}

impl HttpServer {
    pub fn start(handler: impl Fn(&str, &[u8]) -> (u16, String) + Send + 'static) -> HttpServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (r, s) = (requests.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(POLL);
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let Some((head, body)) = read_request(&mut stream) else { continue };
                r.lock().unwrap().push(head.lines().next().unwrap_or("").to_string());
                let (status, reply) = handler(&head, &body);
                let text = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                    reply.len()
                );
                let _ = stream.write_all(text.as_bytes());
            }
        });
        HttpServer { addr, requests, _stopper: Stopper { stop, threads: vec![thread] } }
    }
}

pub const IGD_SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

pub fn igd_description(control: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion>\
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><friendlyName>test gateway</friendlyName>\
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>\
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>\
<serviceList><service><serviceType>{IGD_SERVICE}</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>\
<controlURL>{control}</controlURL><eventSubURL>/evt</eventSubURL><SCPDURL>/scpd.xml</SCPDURL></service></serviceList>\
</device></deviceList></device></deviceList></device></root>"
    )
}

pub fn igd_soap_answer(external: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>\
<u:GetExternalIPAddressResponse xmlns:u=\"{IGD_SERVICE}\"><NewExternalIPAddress>{external}</NewExternalIPAddress>\
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
    )
}

const IGD_SCPD: &str = "<?xml version=\"1.0\"?><scpd xmlns=\"urn:schemas-upnp-org:service-1-0\">\
<specVersion><major>1</major><minor>0</minor></specVersion><actionList><action><name>GetExternalIPAddress</name>\
<argumentList><argument><name>NewExternalIPAddress</name><direction>out</direction>\
<relatedStateVariable>ExternalIPAddress</relatedStateVariable></argument></argumentList></action></actionList>\
<serviceStateTable><stateVariable sendEvents=\"yes\"><name>ExternalIPAddress</name><dataType>string</dataType>\
</stateVariable></serviceStateTable></scpd>";

/// A UPnP Internet Gateway Device on 127.0.0.1: an SSDP responder and the
/// HTTP server its LOCATION names, reporting `external` as the external
/// address.
pub struct FakeIgd {
    pub ssdp: UdpResponder,
    pub http: HttpServer,
}

impl FakeIgd {
    pub fn start(external: &str) -> FakeIgd {
        let external = external.to_string();
        let http = HttpServer::start(move |head, _body| {
            let line = head.lines().next().unwrap_or("");
            if line.starts_with("GET /desc.xml ") {
                (200, igd_description("/ctl"))
            } else if line.starts_with("GET /scpd.xml ") {
                (200, IGD_SCPD.to_string())
            } else if line.starts_with("POST /ctl ") && head.contains("#GetExternalIPAddress") {
                (200, igd_soap_answer(&external))
            } else {
                (404, String::new())
            }
        });
        let location = format!("http://{}/desc.xml", http.addr);
        let ssdp = UdpResponder::start(move |msg| {
            if !msg.starts_with(b"M-SEARCH * HTTP/1.1\r\n") {
                return None;
            }
            Some(
                format!(
                    "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
USN: uuid:00000000-0000-0000-0000-000000000000::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
EXT:\r\nSERVER: test UPnP/1.0\r\nLOCATION: {location}\r\n\r\n"
                )
                .into_bytes(),
            )
        });
        FakeIgd { ssdp, http }
    }
}

/// Accepts TCP connections and counts them; used as the HTTP proxy that
/// must never be contacted.
pub struct CountingListener {
    pub addr: SocketAddr,
    pub connections: Arc<AtomicUsize>,
    _stopper: Stopper,
}

impl CountingListener {
    pub fn start() -> CountingListener {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (c, s) = (connections.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        c.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                    Err(_) => std::thread::sleep(POLL),
                }
            }
        });
        CountingListener { addr, connections, _stopper: Stopper { stop, threads: vec![thread] } }
    }
}

fn tls_fixture(name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls").join(name);
    std::fs::read(path).unwrap()
}

/// The test CA's certificate (DER).
pub fn test_ca() -> Vec<u8> {
    tls_fixture("ca.der")
}

/// An HTTPS server on 127.0.0.1 for the name `echo.test`, signed by the
/// test CA, answering every GET with `body` and status 200.
pub struct TlsEcho {
    pub addr: SocketAddr,
    pub requests: Arc<Mutex<Vec<String>>>,
    _stopper: Stopper,
}

impl TlsEcho {
    pub fn start(body: &str) -> TlsEcho {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(tls_fixture("echo.test.der"))],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_fixture("echo.test.key.der"))),
            )
            .unwrap();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (r, s) = (requests.clone(), stop.clone());
        let body = body.to_string();
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let Ok((tcp, _)) = listener.accept() else {
                    std::thread::sleep(POLL);
                    continue;
                };
                let _ = tcp.set_nonblocking(false);
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                serve_tls(config.clone(), tcp, &body, &r);
            }
        });
        TlsEcho { addr, requests, _stopper: Stopper { stop, threads: vec![thread] } }
    }
}

fn serve_tls(config: Arc<rustls::ServerConfig>, tcp: TcpStream, body: &str, requests: &Mutex<Vec<String>>) {
    let Ok(conn) = rustls::ServerConnection::new(config) else { return };
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let Some((head, _)) = read_request(&mut tls) else { return };
    requests.lock().unwrap().push(head);
    let text = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = tls.write_all(text.as_bytes());
    tls.conn.send_close_notify();
    let _ = tls.flush();
}
