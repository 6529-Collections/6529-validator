//! Streamed bodies (compare's `Fetcher::fetch_into`), for a download that
//! resumes: a limit on each wait for data, and the body poured into a sink
//! as it arrives.
//!
//! - **The stall.** [`Stall`] sits over every connection of a streamed
//!   call's agent and caps each wait to send or receive at its time. A body
//!   that keeps coming never times out, however slow; one that stops for
//!   that long ends with [`FetchError::Stalled`].
//! - **The range.** A 206 must start at the byte asked for (its
//!   `Content-Range`); a 200 is the whole file, from byte 0. The request's
//!   `max_bytes` bounds the whole file, counted after content decoding.

use compare::transport::{FetchError, Sink};
use std::io::Read;
use std::time::{Duration, Instant};
use ureq::unversioned::transport::{Buffers, ConnectionDetails, Connector, NextTimeout, Transport};

/// Bytes read from the body at a time.
const CHUNK: usize = 64 * 1024;

/// A connector that caps each wait of its connections at a time.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Stall(pub Duration);

impl<In: Transport> Connector<In> for Stall {
    type Out = Stalling<In>;

    fn connect(&self, _: &ConnectionDetails, chained: Option<In>) -> Result<Option<Self::Out>, ureq::Error> {
        Ok(chained.map(|inner| Stalling { inner, after: self.0 }))
    }
}

/// A connection whose every wait ends within [`Stall`]'s time.
#[derive(Debug)]
pub(crate) struct Stalling<T> {
    inner: T,
    after: Duration,
}

impl<T> Stalling<T> {
    fn cap(&self, t: NextTimeout) -> NextTimeout {
        let after = ureq::unversioned::transport::time::Duration::from(self.after);
        if after < t.after {
            NextTimeout { after, reason: t.reason }
        } else {
            t
        }
    }
}

impl<T: Transport> Transport for Stalling<T> {
    fn buffers(&mut self) -> &mut dyn Buffers {
        self.inner.buffers()
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        let t = self.cap(timeout);
        self.inner.transmit_output(amount, t)
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        let t = self.cap(timeout);
        self.inner.await_input(t)
    }

    fn is_open(&mut self) -> bool {
        self.inner.is_open()
    }

    fn is_tls(&self) -> bool {
        self.inner.is_tls()
    }
}

/// `bytes <start>-<end>/<total or *>`: the start, the end, the total.
pub(crate) fn content_range(v: &str) -> Option<(u64, u64, Option<u64>)> {
    let (range, total) = v.trim().strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = range.trim().split_once('-')?;
    let (start, end) = (start.trim().parse::<u64>().ok()?, end.trim().parse::<u64>().ok()?);
    let total = match total.trim() {
        "*" => None,
        t => Some(t.parse::<u64>().ok()?),
    };
    (start <= end && total.is_none_or(|t| end < t)).then_some((start, end, total))
}

/// Pours a reply's body into `sink`, from byte `from` of the file asked
/// for: a 206 from `from` (its `Content-Range` must say so), any other 2xx
/// from byte 0. At most `max` bytes of the whole file, counted after
/// content decoding. Returns the bytes poured.
///
/// # Errors
///
/// [`FetchError::Status`] for a reply other than 2xx (its body unread),
/// [`FetchError::Range`], [`FetchError::TooLarge`], [`FetchError::Sink`],
/// [`FetchError::Stalled`] when no byte came for `stall`, and
/// [`FetchError::Transport`] for a read that failed otherwise.
pub(crate) fn pour(
    reply: &mut ureq::http::Response<ureq::Body>,
    from: u64,
    max: u64,
    stall: Duration,
    sink: &mut dyn Sink,
) -> Result<u64, FetchError> {
    let status = reply.status().as_u16();
    let at = match status {
        206 => {
            let header = reply.headers().get("content-range").and_then(|v| v.to_str().ok()).unwrap_or("");
            let Some((start, end, total)) = content_range(header) else {
                return Err(FetchError::Range(format!("a 206 with Content-Range {header:?}")));
            };
            if start != from {
                return Err(FetchError::Range(format!("asked from byte {from}, the answer starts at byte {start}")));
            }
            if end >= max || total.is_some_and(|t| t > max) {
                return Err(FetchError::TooLarge { limit: max });
            }
            from
        }
        200..=299 => 0,
        s => return Err(FetchError::Status(s)),
    };
    if at > max {
        return Err(FetchError::TooLarge { limit: max });
    }
    sink.begin(at).map_err(FetchError::sink)?;
    let left = max - at;
    // On the wire, room for a little framing over the limit (as
    // `eth::read_capped`); the limit itself is counted after decoding.
    let wire = left.saturating_add(left / 8).saturating_add(64 * 1024);
    let mut reader = reply.body_mut().with_config().limit(wire).reader();
    let mut buf = vec![0u8; CHUNK];
    let mut poured = 0u64;
    let mut last = Instant::now();
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(poured),
            Ok(n) => {
                poured += n as u64;
                if poured > left {
                    return Err(FetchError::TooLarge { limit: max });
                }
                sink.write(&buf[..n]).map_err(FetchError::sink)?;
                last = Instant::now();
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                // The stall's cap, not the attempt's own time running out
                // (a little early allows for the timer's grain).
                let stalled = last.elapsed() + Duration::from_millis(250) >= stall;
                return Err(match ureq::Error::from(e) {
                    ureq::Error::BodyExceedsLimit(_) => FetchError::TooLarge { limit: max },
                    ureq::Error::Timeout(_) if stalled => FetchError::Stalled { secs: stall.as_secs() },
                    ureq::Error::Io(io) if io.kind() == std::io::ErrorKind::TimedOut && stalled => {
                        FetchError::Stalled { secs: stall.as_secs() }
                    }
                    other => FetchError::Transport(format!("reading the body: {other}")),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_ranges_parse_and_bad_ones_do_not() {
        assert_eq!(content_range("bytes 100-199/200"), Some((100, 199, Some(200))));
        assert_eq!(content_range("bytes 0-0/*"), Some((0, 0, None)));
        assert_eq!(content_range(" bytes 5-9/10 "), Some((5, 9, Some(10))));
        for bad in ["", "bytes */200", "bytes 10-5/20", "bytes 0-200/200", "items 0-1/2", "bytes 1-2", "bytes a-2/3"] {
            assert_eq!(content_range(bad), None, "{bad}");
        }
    }
}
