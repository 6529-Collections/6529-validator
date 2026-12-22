//! Why the host's connections closed (0.28.1): each close counted by its
//! cause for the node's status ([`ConnectionCloses`],
//! `HostHandle::connection_closes`), and logged at INFO, at most one line
//! a cause in [`CLOSE_LOG_EVERY`] (`CloseLog`), so a holder can count
//! from the log or the status alone whether their peers drop because this
//! host closed them, because the other end did, or for something else.

use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use libp2p::swarm::ConnectionError;

/// One line a cause in this long at most; the closes between are told in
/// the next line.
pub const CLOSE_LOG_EVERY: Duration = Duration::from_secs(10);

/// yamux's error for a connection whose other end closed it
/// (`yamux::ConnectionError::Closed`), as its text reaches the swarm.
const YAMUX_CLOSED: &str = "connection is closed";

/// Why a connection closed, from what the swarm says of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloseCause {
    /// This host closed it: a ping limit, failed sync requests, no
    /// identify in time, a peer on another network, a disconnect asked, a
    /// ban, gossipsub's stream-attempt cap or a refusal of gossipsub. One
    /// it asked to close counts here though the close met an I/O error.
    Here,
    /// It ended from the other side: the peer closed it, or the path to it
    /// ended (a Tor circuit that closed); the connection read its end, or
    /// a reset, an end mid-frame or a broken pipe.
    ByPeer,
    /// Another I/O error, of this kind (that of the innermost I/O error).
    IoError(io::ErrorKind),
    /// Nothing kept it open for the host's idle time
    /// (`HostConfig::idle_connection_timeout`).
    Idle,
}

impl CloseCause {
    /// The cause of a close the swarm reported with `cause` (none for one
    /// this host made); `asked` when this host had asked to close it, so
    /// that an error met in closing (a peer already gone) still reads as
    /// closed here. An I/O error is judged by its innermost I/O error
    /// (`innermost`).
    pub fn of(asked: bool, cause: Option<&ConnectionError>) -> Self {
        if asked {
            return CloseCause::Here;
        }
        match cause {
            None => CloseCause::Here,
            Some(ConnectionError::KeepAliveTimeout) => CloseCause::Idle,
            Some(ConnectionError::IO(e)) => {
                let e = innermost(e);
                match e.kind() {
                    io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::NotConnected => CloseCause::ByPeer,
                    io::ErrorKind::Other if e.to_string() == YAMUX_CLOSED => CloseCause::ByPeer,
                    kind => CloseCause::IoError(kind),
                }
            }
        }
    }

    /// Its slot in [`CloseLog`]: the I/O errors, of any kind, share one.
    fn slot(self) -> usize {
        match self {
            CloseCause::Here => 0,
            CloseCause::ByPeer => 1,
            CloseCause::IoError(_) => 2,
            CloseCause::Idle => 3,
        }
    }
}

/// The innermost I/O error in `e`. A muxer's error reaches the swarm
/// wrapped: in `io::Error::other` by each `StreamMuxerBox` (two on this
/// host's connections, the transport's and the traffic count's), around
/// libp2p-yamux's error, whose source is yamux's own I/O or frame decoding
/// error, whose source is the I/O error read from the connection. The
/// error itself when nothing inside it is an I/O error (yamux's
/// "connection is closed").
pub(crate) fn innermost(e: &io::Error) -> &io::Error {
    let mut found = e;
    let mut next = e.get_ref().map(|r| r as &(dyn std::error::Error + 'static));
    while let Some(err) = next {
        match err.downcast_ref::<io::Error>() {
            Some(inner) => {
                found = inner;
                next = inner.get_ref().map(|r| r as &(dyn std::error::Error + 'static));
            }
            None => next = err.source(),
        }
    }
    found
}

impl fmt::Display for CloseCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CloseCause::Here => f.write_str("closed here"),
            CloseCause::ByPeer => f.write_str("closed by the peer or its path"),
            CloseCause::IoError(kind) => write!(f, "I/O error: {kind}"),
            CloseCause::Idle => f.write_str("idle"),
        }
    }
}

/// The host's closed connections by cause, each since the host started,
/// with the unix second of the last close.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConnectionCloses {
    /// [`CloseCause::Here`].
    pub here: u64,
    /// [`CloseCause::ByPeer`].
    pub by_peer: u64,
    /// [`CloseCause::IoError`], any kind.
    pub io_error: u64,
    /// [`CloseCause::Idle`].
    pub idle: u64,
    /// When the last one closed.
    pub last: Option<u64>,
}

impl ConnectionCloses {
    /// One more close of `cause` at unix second `unix`.
    pub fn add(&mut self, cause: CloseCause, unix: u64) {
        match cause {
            CloseCause::Here => self.here += 1,
            CloseCause::ByPeer => self.by_peer += 1,
            CloseCause::IoError(_) => self.io_error += 1,
            CloseCause::Idle => self.idle += 1,
        }
        self.last = Some(unix);
    }
}

/// When each cause last had its line, and the closes of it since that
/// went without one.
#[derive(Debug, Default)]
pub(crate) struct CloseLog {
    last: [Option<Instant>; 4],
    held: [u64; 4],
}

impl CloseLog {
    /// A close of `cause` at `now`: `Some(n)` when it gets a line, `n` the
    /// closes of that cause since its last line that had none; `None` when
    /// its line waits.
    pub(crate) fn due(&mut self, cause: CloseCause, now: Instant) -> Option<u64> {
        let i = cause.slot();
        if self.last[i].is_some_and(|t| now.saturating_duration_since(t) < CLOSE_LOG_EVERY) {
            self.held[i] += 1;
            return None;
        }
        self.last[i] = Some(now);
        Some(std::mem::take(&mut self.held[i]))
    }
}

/// The INFO line for a close of `cause`, with the swarm's I/O error
/// (`error`) as it reads for a close by the peer or another I/O error (so
/// an orderly close, yamux's "connection is closed", reads apart from a
/// path that died, a reset), `held` closes of that cause since its last
/// line that went unlogged (of any kind, for I/O errors), and `open`
/// connections left.
pub(crate) fn close_line(cause: CloseCause, error: Option<&io::Error>, open: usize, held: u64) -> String {
    let what = match (cause, error) {
        (CloseCause::ByPeer | CloseCause::IoError(_), Some(e)) => format!("{cause}: {e}"),
        _ => cause.to_string(),
    };
    let more = match (cause, held) {
        (_, 0) => String::new(),
        (CloseCause::IoError(_), n) => format!(", and {n} more on I/O errors since the last line"),
        (_, n) => format!(", and {n} more like it since the last line"),
    };
    format!("a connection closed ({what}){more}; {open} still open")
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures::{AsyncRead, AsyncWrite, FutureExt};
    use libp2p::core::muxing::{StreamMuxerBox, StreamMuxerExt};
    use libp2p::core::upgrade::InboundConnectionUpgrade;

    use super::*;
    use crate::traffic::{CountingMuxer, Traffic};

    /// A connection's far end in a test: `from_peer`'s bytes to read, then
    /// `end`, an error of that kind or (none) the end of the stream. What
    /// this side writes is taken.
    struct Peer {
        from_peer: futures::io::Cursor<Vec<u8>>,
        end: Option<io::ErrorKind>,
    }

    impl AsyncRead for Peer {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            match Pin::new(&mut this.from_peer).poll_read(cx, buf) {
                Poll::Ready(Ok(0)) if !buf.is_empty() => Poll::Ready(this.end.map_or(Ok(0), |k| Err(k.into()))),
                read => read,
            }
        }
    }

    impl AsyncWrite for Peer {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// What the swarm reports of a connection whose far end reads as
    /// `from_peer` then `end`, through this host's muxers
    /// (`transport::build`): yamux in its box, inside the traffic count's
    /// box.
    fn closed(from_peer: Vec<u8>, end: Option<io::ErrorKind>) -> ConnectionError {
        let peer = Peer { from_peer: futures::io::Cursor::new(from_peer), end };
        let yamux = libp2p::yamux::Config::default().upgrade_inbound(peer, "/yamux/1.0.0").now_or_never();
        let yamux = yamux.expect("yamux starts at once").expect("yamux starts");
        let mut muxer = StreamMuxerBox::new(CountingMuxer::new(StreamMuxerBox::new(yamux), Traffic::new()));
        match futures::future::poll_fn(|cx| muxer.poll_unpin(cx)).now_or_never() {
            Some(Err(e)) => ConnectionError::IO(e),
            _ => panic!("the muxer read no end"),
        }
    }

    /// The swarm's I/O error in a [`ConnectionError`].
    fn io_of(e: &ConnectionError) -> &io::Error {
        match e {
            ConnectionError::IO(e) => e,
            ConnectionError::KeepAliveTimeout => panic!("not an I/O error"),
        }
    }

    /// Through the host's own muxers, where every error arrives as an
    /// `Other` around the one read: the peer's close at a frame's
    /// boundary, an end mid-frame and a reset read as closed by the peer,
    /// the line telling the orderly close from the reset; a timeout as an
    /// I/O error of its kind, its text in the line.
    #[test]
    fn a_close_under_the_muxers_reads_as_its_cause() {
        let at_boundary = closed(vec![], None);
        assert_eq!(CloseCause::of(false, Some(&at_boundary)), CloseCause::ByPeer, "{at_boundary:?}");
        assert_eq!(
            close_line(CloseCause::ByPeer, Some(io_of(&at_boundary)), 0, 0),
            "a connection closed (closed by the peer or its path: connection is closed); 0 still open"
        );
        // 3 of a frame header's 12 bytes.
        let mid_frame = closed(vec![0, 0, 0], None);
        assert_eq!(CloseCause::of(false, Some(&mid_frame)), CloseCause::ByPeer, "{mid_frame:?}");
        let reset = closed(vec![], Some(io::ErrorKind::ConnectionReset));
        assert_eq!(io_of(&reset).kind(), io::ErrorKind::Other, "wrapped");
        assert_eq!(innermost(io_of(&reset)).kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(CloseCause::of(false, Some(&reset)), CloseCause::ByPeer);
        assert_eq!(
            close_line(CloseCause::ByPeer, Some(io_of(&reset)), 0, 0),
            "a connection closed (closed by the peer or its path: decode error: i/o error: connection reset); 0 \
             still open"
        );
        let timed_out = closed(vec![], Some(io::ErrorKind::TimedOut));
        let cause = CloseCause::of(false, Some(&timed_out));
        assert_eq!(cause, CloseCause::IoError(io::ErrorKind::TimedOut));
        assert_eq!(
            close_line(cause, Some(io_of(&timed_out)), 2, 0),
            "a connection closed (I/O error: timed out: decode error: i/o error: timed out); 2 still open"
        );
    }

    /// Each cause from the swarm's report, a close asked here reading as
    /// closed here whatever it met; each counted.
    #[test]
    fn a_close_reads_as_its_cause() {
        let error_of = |k: io::ErrorKind| ConnectionError::IO(io::Error::from(k));
        assert_eq!(CloseCause::of(false, None), CloseCause::Here);
        assert_eq!(CloseCause::of(false, Some(&ConnectionError::KeepAliveTimeout)), CloseCause::Idle);
        for k in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::NotConnected,
        ] {
            assert_eq!(CloseCause::of(false, Some(&error_of(k))), CloseCause::ByPeer, "{k:?}");
            // Asked here, the close then finding the peer gone.
            assert_eq!(CloseCause::of(true, Some(&error_of(k))), CloseCause::Here, "{k:?} asked");
        }
        let closed = ConnectionError::IO(io::Error::other("connection is closed"));
        assert_eq!(CloseCause::of(false, Some(&closed)), CloseCause::ByPeer);
        assert_eq!(CloseCause::of(true, None), CloseCause::Here);
        let timed_out = error_of(io::ErrorKind::TimedOut);
        assert_eq!(CloseCause::of(false, Some(&timed_out)), CloseCause::IoError(io::ErrorKind::TimedOut));
        let other = ConnectionError::IO(io::Error::other("decoding failed"));
        assert_eq!(CloseCause::of(false, Some(&other)), CloseCause::IoError(io::ErrorKind::Other));
        let mut c = ConnectionCloses::default();
        for cause in [CloseCause::Here, CloseCause::ByPeer, CloseCause::ByPeer, CloseCause::Idle] {
            c.add(cause, 7);
        }
        c.add(CloseCause::IoError(io::ErrorKind::TimedOut), 9);
        assert_eq!(c, ConnectionCloses { here: 1, by_peer: 2, io_error: 1, idle: 1, last: Some(9) });
    }

    /// One line a cause in 10 s at most, the next naming the closes held;
    /// each cause apart.
    #[test]
    fn the_lines_come_one_a_cause_in_ten_seconds() {
        let mut log = CloseLog::default();
        let t = Instant::now();
        assert_eq!(log.due(CloseCause::ByPeer, t), Some(0));
        assert_eq!(log.due(CloseCause::ByPeer, t + Duration::from_secs(3)), None);
        assert_eq!(log.due(CloseCause::ByPeer, t + Duration::from_secs(5)), None);
        assert_eq!(log.due(CloseCause::Here, t + Duration::from_secs(5)), Some(0), "another cause");
        assert_eq!(log.due(CloseCause::ByPeer, t + Duration::from_secs(10)), Some(2));
        assert_eq!(log.due(CloseCause::ByPeer, t + Duration::from_secs(21)), Some(0));
        assert_eq!(
            close_line(CloseCause::ByPeer, None, 3, 2),
            "a connection closed (closed by the peer or its path), and 2 more like it since the last line; 3 still \
             open"
        );
        assert_eq!(close_line(CloseCause::Here, None, 0, 0), "a connection closed (closed here); 0 still open");
        // A close asked here that met an error says only that.
        let e = io::Error::other("a frame too large");
        assert_eq!(close_line(CloseCause::Here, Some(&e), 0, 0), "a connection closed (closed here); 0 still open");
        assert_eq!(
            close_line(CloseCause::IoError(io::ErrorKind::Other), Some(&e), 1, 4),
            "a connection closed (I/O error: other error: a frame too large), and 4 more on I/O errors since the \
             last line; 1 still open"
        );
        assert_eq!(
            close_line(CloseCause::IoError(io::ErrorKind::TimedOut), None, 1, 0),
            "a connection closed (I/O error: timed out); 1 still open"
        );
    }
}
