//! Why a dial failed, from the transport's error: for a dial through Tor,
//! Arti's error kind. A redialer decides by it: an onion service with no
//! descriptor out is tried again minutes later, not at once, and a failed
//! rendezvous is tried again on a fresh circuit.

use std::error::Error;
use std::io;

/// Why a dial failed ([`crate::Event::DialFailed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialFailure {
    /// No descriptor for the onion address on Tor's directories (Arti's
    /// `OnionServiceNotFound`): the service is not running, or was launched
    /// a minute ago and has not published yet. Try again in minutes.
    OnionNotFound,
    /// A descriptor was found, but no introduction point answered
    /// (`OnionServiceNotRunning`): the service stopped.
    OnionNotRunning,
    /// The introduction or the rendezvous failed
    /// (`OnionServiceConnectionFailed`, `OnionServiceProtocolViolation`):
    /// another try, on a fresh circuit, can work.
    OnionUnreachable,
    /// This node's Tor can't build circuits now: not connected, no usable
    /// directory, the clock off, the network down, or shutting down.
    TorNotReady,
    /// Out of time: Tor's network, the exit, or the dial and its handshake
    /// together.
    Timeout,
    /// Anything else: refused by the remote or the exit, an address Tor
    /// can't reach, a failed handshake.
    Other,
}

impl DialFailure {
    /// Its name in logs and statuses: `ONION_NOT_FOUND`, ...
    pub fn as_str(self) -> &'static str {
        match self {
            DialFailure::OnionNotFound => "ONION_NOT_FOUND",
            DialFailure::OnionNotRunning => "ONION_NOT_RUNNING",
            DialFailure::OnionUnreachable => "ONION_UNREACHABLE",
            DialFailure::TorNotReady => "TOR_NOT_READY",
            DialFailure::Timeout => "TIMEOUT",
            DialFailure::Other => "OTHER",
        }
    }

    /// Why the dial whose transport error is `err` failed.
    ///
    /// libp2p wraps a transport's error in layers (the upgrade, its
    /// timeout, the choice between transports, each boxed in an
    /// `io::Error`), and some layers pass over the next one when asked for
    /// their source; the walk takes an `io::Error`'s own content instead,
    /// and looks for Tor's error at every layer. libp2p's own timeout on a
    /// dial and its handshake has no source: it is known by its words.
    pub fn of(err: &io::Error) -> Self {
        let mut layer: Option<&(dyn Error + 'static)> = Some(err);
        for _ in 0..32 {
            let Some(e) = layer else { break };
            if let Some(f) = tor_failure(e) {
                return f;
            }
            layer = match e.downcast_ref::<io::Error>() {
                Some(io) => io.get_ref().map(|inner| inner as &(dyn Error + 'static)),
                None => e.source(),
            };
        }
        if err.kind() == io::ErrorKind::TimedOut || err.to_string().contains(LIBP2P_TIMEOUT) {
            DialFailure::Timeout
        } else {
            DialFailure::Other
        }
    }
}

/// How libp2p's `TransportTimeoutError::Timeout` prints.
const LIBP2P_TIMEOUT: &str = "Timeout has been reached";

#[cfg(feature = "tor")]
fn tor_failure(e: &(dyn Error + 'static)) -> Option<DialFailure> {
    use arti_client::HasKind;
    if let Some(t) = e.downcast_ref::<crate::tor::TorError>() {
        return Some(match t {
            crate::tor::TorError::Arti(a) => of_kind(a.kind()),
            crate::tor::TorError::Io(io) if io.kind() == io::ErrorKind::TimedOut => DialFailure::Timeout,
            _ => DialFailure::Other,
        });
    }
    e.downcast_ref::<arti_client::Error>().map(|a| of_kind(a.kind()))
}

#[cfg(not(feature = "tor"))]
fn tor_failure(_: &(dyn Error + 'static)) -> Option<DialFailure> {
    None
}

/// Arti's error kind, as a [`DialFailure`].
#[cfg(feature = "tor")]
pub fn of_kind(kind: arti_client::ErrorKind) -> DialFailure {
    use arti_client::ErrorKind as K;
    match kind {
        K::OnionServiceNotFound => DialFailure::OnionNotFound,
        K::OnionServiceNotRunning => DialFailure::OnionNotRunning,
        K::OnionServiceConnectionFailed | K::OnionServiceProtocolViolation => DialFailure::OnionUnreachable,
        K::TorNetworkTimeout | K::RemoteNetworkTimeout | K::ExitTimeout => DialFailure::Timeout,
        K::BootstrapRequired
        | K::TorAccessFailed
        | K::TorDirectoryUnusable
        | K::DirectoryExpired
        | K::ClockSkew
        | K::LocalNetworkError
        | K::NoPath
        | K::ArtiShuttingDown
        | K::ReactorShuttingDown => DialFailure::TorNotReady,
        _ => DialFailure::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::core::transport::timeout::TransportTimeoutError;
    use libp2p::core::transport::upgrade::TransportUpgradeError;

    /// A layer that, asked for its source, passes over its content to the
    /// content's own source, as libp2p's choice between two transports
    /// (`Either`) does.
    #[derive(Debug)]
    struct PassesOver(io::Error);

    impl std::fmt::Display for PassesOver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            self.0.fmt(f)
        }
    }

    impl Error for PassesOver {
        fn source(&self) -> Option<&(dyn Error + 'static)> {
            self.0.source()
        }
    }

    /// The layers a dial's error comes through on a home host: the upgrade,
    /// its timeout, boxed, the choice with the relay transport, boxed.
    fn layered<E: Error + Send + Sync + 'static>(transport_error: E) -> io::Error {
        let upgrade: TransportUpgradeError<E, io::Error> = TransportUpgradeError::Transport(transport_error);
        let timeout = TransportTimeoutError::Other(upgrade);
        io::Error::other(PassesOver(io::Error::other(timeout)))
    }

    #[test]
    fn libp2ps_own_timeout_is_a_timeout() {
        let timeout: TransportTimeoutError<io::Error> = TransportTimeoutError::Timeout;
        assert_eq!(timeout.to_string(), LIBP2P_TIMEOUT, "libp2p's words");
        let e = io::Error::other(PassesOver(io::Error::other(timeout)));
        assert_eq!(DialFailure::of(&e), DialFailure::Timeout);
    }

    #[test]
    fn other_errors_are_other() {
        assert_eq!(DialFailure::of(&io::Error::other("refused")), DialFailure::Other);
        assert_eq!(DialFailure::of(&layered(io::Error::other("refused"))), DialFailure::Other);
        assert_eq!(DialFailure::of(&io::Error::from(io::ErrorKind::TimedOut)), DialFailure::Timeout);
    }

    #[cfg(feature = "tor")]
    #[test]
    fn tors_error_is_found_under_libp2ps_layers() {
        use crate::tor::TorError;
        // Tor's own timeout (an I/O one): found under every layer, where
        // the outer error's words and kind say nothing of it.
        let tor = TorError::Io(io::Error::from(io::ErrorKind::TimedOut));
        let e = layered(tor);
        assert_eq!(e.kind(), io::ErrorKind::Other);
        assert!(!e.to_string().contains(LIBP2P_TIMEOUT));
        assert_eq!(DialFailure::of(&e), DialFailure::Timeout);
        assert_eq!(DialFailure::of(&layered(TorError::Address("udp".into()))), DialFailure::Other);
    }

    #[cfg(feature = "tor")]
    #[test]
    fn arti_kinds_map() {
        use arti_client::ErrorKind as K;
        for (kind, want) in [
            (K::OnionServiceNotFound, DialFailure::OnionNotFound),
            (K::OnionServiceNotRunning, DialFailure::OnionNotRunning),
            (K::OnionServiceConnectionFailed, DialFailure::OnionUnreachable),
            (K::OnionServiceProtocolViolation, DialFailure::OnionUnreachable),
            (K::TorNetworkTimeout, DialFailure::Timeout),
            (K::RemoteNetworkTimeout, DialFailure::Timeout),
            (K::ExitTimeout, DialFailure::Timeout),
            (K::BootstrapRequired, DialFailure::TorNotReady),
            (K::ClockSkew, DialFailure::TorNotReady),
            (K::LocalNetworkError, DialFailure::TorNotReady),
            (K::RemoteConnectionRefused, DialFailure::Other),
            (K::ExitPolicyRejected, DialFailure::Other),
            (K::OnionServiceAddressInvalid, DialFailure::Other),
        ] {
            assert_eq!(of_kind(kind), want, "{kind:?}");
        }
    }

    #[test]
    fn names() {
        assert_eq!(DialFailure::OnionNotFound.as_str(), "ONION_NOT_FOUND");
        assert_eq!(DialFailure::Timeout.as_str(), "TIMEOUT");
    }
}
