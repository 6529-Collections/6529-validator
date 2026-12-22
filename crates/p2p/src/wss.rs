//! libp2p over WebSocket over TLS (`/tls/ws`), for listening and dialing on
//! TCP port 443 where a firewall lets only HTTPS out (B119).
//!
//! A plain libp2p TCP connection opens with a clear-text multistream-select
//! header (`/multistream/1.0.0`) that a firewall can recognise. Over `wss`
//! the first bytes are a TLS handshake, then HTTP's WebSocket upgrade, as an
//! ordinary HTTPS client's are; Noise still authenticates the peer inside,
//! by its peer ID, and protects what is carried.
//!
//! **The certificate is not the trust anchor.** A listening node presents a
//! self-signed certificate it makes once and keeps ([`WssServer::load_or_create`]);
//! a dialing node accepts any certificate ([`AnyCertificate`]: the handshake's
//! signature is still checked against the certificate sent), because the
//! peer it reaches is checked by Noise against the `/p2p/<peer id>` it
//! dialed. A TLS-inspecting middlebox that re-signs the connection is
//! accepted too: it can read the WebSocket framing, never the Noise payload.
//! A listener may use a real certificate instead (`HostConfig::wss`): dialers
//! need no change.
//!
//! The upstream crate's client checks certificates against the web's roots
//! only; vendor/libp2p-websocket adds `tls::Config::with_client_config` (a
//! "6529validator patch") so the client here can take its own verifier.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// The key file under a listener's directory (DER, PKCS#8).
pub const KEY_FILE: &str = "wss-key.der";
/// The certificate file beside it (DER).
pub const CERT_FILE: &str = "wss-cert.der";

/// A listener's TLS key and certificate.
#[derive(Clone)]
pub struct WssServer {
    key_der: Vec<u8>,
    cert_der: Vec<u8>,
}

impl std::fmt::Debug for WssServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WssServer").field("cert_bytes", &self.cert_der.len()).finish_non_exhaustive()
    }
}

impl WssServer {
    /// A key (DER, PKCS#8 or PKCS#1) and its certificate (DER).
    pub fn from_der(key_der: Vec<u8>, cert_der: Vec<u8>) -> Self {
        WssServer { key_der, cert_der }
    }

    /// The key and certificate kept in `dir` ([`KEY_FILE`], [`CERT_FILE`]),
    /// or a new self-signed pair made and kept there (the key readable by
    /// the owner only on Unix). The certificate names no host: dialers do
    /// not check it.
    ///
    /// # Errors
    ///
    /// I/O, or files that do not hold a key and a certificate.
    pub fn load_or_create(dir: &Path) -> Result<Self, String> {
        let (key, cert) = (dir.join(KEY_FILE), dir.join(CERT_FILE));
        let io = |p: &PathBuf, e: std::io::Error| format!("{}: {e}", p.display());
        match (std::fs::read(&key), std::fs::read(&cert)) {
            (Ok(k), Ok(c)) => {
                rustls::pki_types::PrivateKeyDer::try_from(k.clone())
                    .map_err(|e| format!("{}: not a private key: {e}", key.display()))?;
                Ok(WssServer::from_der(k, c))
            }
            (Err(e), _) if e.kind() != std::io::ErrorKind::NotFound => Err(io(&key, e)),
            (_, Err(e)) if e.kind() != std::io::ErrorKind::NotFound => Err(io(&cert, e)),
            _ => {
                let made = Self::self_signed()?;
                std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
                write_private(&key, &made.key_der).map_err(|e| io(&key, e))?;
                std::fs::write(&cert, &made.cert_der).map_err(|e| io(&cert, e))?;
                Ok(made)
            }
        }
    }

    /// A new self-signed key and certificate (ECDSA P-256), valid from 2026
    /// for 30 years.
    ///
    /// # Errors
    ///
    /// The certificate could not be made.
    pub fn self_signed() -> Result<Self, String> {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        params.not_before = rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = rcgen::date_time_ymd(2056, 1, 1);
        let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
        Ok(WssServer { key_der: key.serialize_der(), cert_der: cert.der().to_vec() })
    }

    /// The certificate (DER).
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub(crate) fn tls(&self) -> Result<libp2p::websocket::tls::Config, String> {
        let key = libp2p::websocket::tls::PrivateKey::new(self.key_der.clone());
        let cert = libp2p::websocket::tls::Certificate::new(self.cert_der.clone());
        libp2p::websocket::tls::Config::new(key, [cert]).map_err(|e| e.to_string())
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Whether `addr` is a WebSocket-over-TLS address (`/tls/ws`, `/tls/sni/<name>/ws`
/// or `/wss`).
pub fn is_wss(addr: &Multiaddr) -> bool {
    let p: Vec<Protocol<'_>> = addr.iter().collect();
    p.iter().any(|x| matches!(x, Protocol::Wss(_)))
        || p.windows(2).any(|w| matches!(w, [Protocol::Tls, Protocol::Ws(_)] | [Protocol::Sni(_), Protocol::Ws(_)]))
}

/// Accepts the server's certificate whatever it names or whoever signed it,
/// and checks the handshake's signature against it: the peer is checked by
/// the libp2p security upgrade inside the connection (see the module).
#[derive(Debug)]
pub struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl AnyCertificate {
    /// Over ring's signature algorithms (the WebSocket transport's provider).
    pub fn new() -> Self {
        AnyCertificate(Arc::new(rustls::crypto::ring::default_provider()))
    }
}

impl Default for AnyCertificate {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The WebSocket transport's TLS: `server`'s key and certificate for
/// listening, if any, and a client that accepts any certificate.
pub(crate) fn tls_config(server: Option<&WssServer>) -> Result<libp2p::websocket::tls::Config, String> {
    let base = match server {
        Some(s) => s.tls()?,
        None => libp2p::websocket::tls::Config::client(),
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate::new()))
        .with_no_client_auth();
    Ok(base.with_client_config(Arc::new(client)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wss_addresses_are_told_from_others() {
        let p = |s: &str| s.parse::<Multiaddr>().unwrap();
        assert!(is_wss(&p("/ip4/192.0.2.1/tcp/443/tls/ws")));
        assert!(is_wss(&p("/ip4/192.0.2.1/tcp/443/tls/ws/p2p/12D3KooWJ3YcdGBJwiTLx8uvYUXyZQCVtusAydXw47Ae3N2NpUWo")));
        assert!(is_wss(&p("/dns4/node.example/tcp/443/tls/sni/node.example/ws")));
        assert!(is_wss(&p("/ip4/192.0.2.1/tcp/443/wss")));
        assert!(!is_wss(&p("/ip4/192.0.2.1/tcp/443")));
        assert!(!is_wss(&p("/ip4/192.0.2.1/tcp/8080/ws")));
        assert!(!is_wss(&p("/ip4/192.0.2.1/udp/443/quic-v1")));
    }

    #[test]
    fn a_listener_keeps_its_certificate() {
        let dir = std::env::temp_dir().join(format!("p2p-wss-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let a = WssServer::load_or_create(&dir).unwrap();
        let b = WssServer::load_or_create(&dir).unwrap();
        assert_eq!(a.cert_der(), b.cert_der(), "made once, then read back");
        assert!(tls_config(Some(&a)).is_ok());
        assert!(tls_config(None).is_ok());
        std::fs::write(dir.join(KEY_FILE), b"not a key").unwrap();
        assert!(WssServer::load_or_create(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
