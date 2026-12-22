//! The sync protocols' wire framing: one request and one response per
//! stream, each a 4-byte big-endian length followed by that many opaque
//! bytes. The bytes are CE records (P53 section 7.1) that the protocol crate
//! decodes; this crate only bounds their size.
//!
//! A length prefix commits nothing. Bodies are read as they arrive, into a
//! buffer that grows with the bytes received, never to the announced length
//! up front and never past it: a body of `len` bytes ends in an allocation
//! of exactly `len`. In the host the codec also knows which peer the stream
//! belongs to: it admits an inbound request (a place in flight) when the
//! length prefix arrives, and charges its bytes to that peer's budgets and
//! to the host's ([`crate::limits::RequestLimiter`]) as they arrive, so a
//! length announced and never sent holds no budget (security review H6).
//!
//! An inbound request's prefix must arrive within
//! [`provisional::SYNC_PREFIX_TIME`] of its stream opening (a round trip
//! after it: the requester waits for the protocol to be agreed), and its
//! first body bytes within [`provisional::SYNC_FIRST_CHUNK_TIME`] of the
//! prefix; then the body, like an answer, must move at
//! [`provisional::SYNC_MIN_BYTES_PER_SEC`] or better after
//! [`provisional::SYNC_IO_BASE_TIME`] ([`io_deadline`]): a peer that stops
//! reading cannot keep an answer in memory for the whole request timeout. Answers are [`Bytes`], so one large object answered to many
//! peers is held once.

use std::fmt;
use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::request_response;
use libp2p::{PeerId, StreamProtocol};

use crate::chain::{ChainBudget, CHAIN_ANSWER_TIME, SHORT_ANSWER_BYTES};
use crate::limits::{Admission, Refusal, SharedLimiter};
use crate::provisional;

/// The buffer a body read starts with; it grows as bytes arrive.
const INITIAL_READ_CAPACITY: usize = 16 * 1024;
/// The chunk a body is read in.
const READ_CHUNK: usize = 8 * 1024;

/// The time allowed to move a sync body or answer of `len` bytes.
pub fn io_deadline(len: usize) -> Duration {
    provisional::SYNC_IO_BASE_TIME + Duration::from_secs_f64(len as f64 / provisional::SYNC_MIN_BYTES_PER_SEC as f64)
}

/// Run `f`, failing with [`io::ErrorKind::TimedOut`] after `limit`.
async fn within<T>(limit: Duration, f: impl Future<Output = io::Result<T>>) -> io::Result<T> {
    let f = std::pin::pin!(f);
    match futures::future::select(f, futures_timer::Delay::new(limit)).await {
        futures::future::Either::Left((r, _)) => r,
        futures::future::Either::Right(_) => {
            Err(io::Error::new(io::ErrorKind::TimedOut, format!("not done within {} s", limit.as_secs())))
        }
    }
}

/// A sync request as the codec carries it.
#[derive(Debug, Default)]
pub struct Request {
    /// The payload.
    pub data: Vec<u8>,
    /// For an inbound request in the host, its admission: the request is in
    /// flight for its peer until this is dropped.
    pub admission: Option<Admission>,
}

impl From<Vec<u8>> for Request {
    fn from(data: Vec<u8>) -> Self {
        Self { data, admission: None }
    }
}

/// Which peer a codec's inbound requests are charged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Binding {
    /// The behaviour's own codec, which each new connection clones.
    Prototype,
    /// A connection's codec, bound to its peer.
    Peer(PeerId),
    /// A connection's codec whose peer was not known: it refuses every
    /// inbound request (fails closed).
    Unknown,
}

#[derive(Clone)]
struct Gate {
    limiter: SharedLimiter,
    /// The peer of the connection being set up, set by the host's sync
    /// behaviour around the call that creates the connection's handler (and
    /// with it this codec's clone).
    connecting: Arc<Mutex<Option<PeerId>>>,
}

/// The chunk a paced answer is written in; a last piece of up to
/// [`PACE_TAIL`] more goes with the chunk before it, so a list of whole
/// blocks takes no chunk for its frame alone. Both together stay within the
/// largest send the budget counts on (17,000 bytes).
const PACE_CHUNK: usize = 16 * 1024;
const PACE_TAIL: usize = 512;
const _: () = assert!(SHORT_ANSWER_BYTES <= PACE_CHUNK + PACE_TAIL);

/// `data` in the chunks a paced answer is written in.
fn pace_chunks(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = data;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let n = if rest.len() <= PACE_CHUNK + PACE_TAIL { rest.len() } else { PACE_CHUNK };
        let (chunk, tail) = rest.split_at(n);
        rest = tail;
        Some(chunk)
    })
}

/// Write one frame of at most `max` payload bytes to `peer` by `deadline`,
/// each chunk after the chain's send budget allows it: the budget for all
/// peers and `peer`'s share of it, once the peer's earlier answers are
/// written and this one's turn at the floor has come. A `short` protocol's
/// answer (chain-status) within [`SHORT_ANSWER_BYTES`] goes as one chunk,
/// with no turn behind the peer's other answers, in the short answers' line
/// ([`ChainBudget::short_turn`]). An answer that could
/// not be written by the deadline at the floor's rate is given up before
/// its first byte, with nothing counted.
async fn write_frame_paced<T: AsyncWrite + Unpin>(
    io: &mut T,
    data: &[u8],
    max: usize,
    pace: &ChainBudget,
    peer: &PeerId,
    deadline: Instant,
    short: bool,
) -> io::Result<()> {
    if data.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame of {} bytes exceeds {max}", data.len()),
        ));
    }
    let len = u32::try_from(data.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too long"))?;
    // The peer's answers are written one at a time: this one waits its turn,
    // unless it is short.
    let short = short && data.len() <= SHORT_ANSWER_BYTES;
    let turn = if short { pace.short_turn(peer) } else { pace.answer_turn(peer) };
    let mut started = false;
    // An empty answer is its length prefix alone, paced as one chunk.
    let chunks: Vec<&[u8]> = if data.is_empty() { vec![data] } else { pace_chunks(data).collect() };
    // A chunk goes once nothing is owed and is paid for after, so what the
    // floor must still write in time is what follows the first chunk:
    // nothing, for an answer of one chunk.
    let after_first = data.len() - chunks[0].len();
    for chunk in chunks {
        // The first chunk carries the length prefix, and counts it.
        let bytes = chunk.len() + if started { 0 } else { 4 };
        // Answers come last in the budget's order, past their floor.
        loop {
            let now = Instant::now();
            // Before its first byte, at the floor's rate now: a ceiling may
            // fall while it waits its turn.
            let at_floor = Duration::from_secs_f64(after_first as f64 / pace.floor_bytes_per_sec().max(1) as f64);
            if !started && now + at_floor > deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no time left to write the answer at the floor"));
            }
            let wait = pace.ask_answer(&turn, bytes, now);
            if wait.is_zero() {
                break;
            }
            // Tokio's timer, as the gossip's pace uses (`chain/gossip.rs`).
            // Before the first byte a wait ends at the deadline at the
            // latest, so the give-up comes on time.
            let wait = if started { wait } else { wait.min(deadline.saturating_duration_since(now)) };
            tokio::time::sleep(wait).await;
        }
        if !started {
            io.write_all(&len.to_be_bytes()).await?;
            started = true;
        }
        io.write_all(chunk).await?;
        io.flush().await?;
    }
    io.flush().await
}

/// What paces an answer written in pieces ([`HostConfig::peers_pace`]): the
/// `/peers` answers' sender below daily votes, node-net's
/// `below_votes::AnswerSender`. Each piece waits for it, so the sender's
/// rules (its hold behind daily votes, its per-connection gate, its budget)
/// apply to every piece, and a vote waits behind one piece at most, never a
/// whole answer handed down at once. The shape is the chain node's paced
/// answer write's (`write_frame_paced`, a turn and a budget ask per chunk),
/// so one interface can serve both at the merge.
///
/// [`HostConfig::peers_pace`]: crate::HostConfig::peers_pace
pub trait AnswerPace: Send + Sync + 'static {
    /// The largest piece, in bytes.
    fn piece(&self) -> usize;
    /// Ends when a piece of `bytes` of an answer to `peer` may be written;
    /// `first` for an answer's first piece, which its sender has paced
    /// before handing the answer over.
    fn ready(&self, peer: PeerId, bytes: usize, first: bool) -> futures::future::BoxFuture<'static, ()>;
}

/// A shared [`AnswerPace`], for the host's settings.
#[derive(Clone)]
pub struct PaceRef(pub Arc<dyn AnswerPace>);

impl fmt::Debug for PaceRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AnswerPace(pieces of {})", self.0.piece())
    }
}

/// How long an answer written in pieces may take: the time an asker waits
/// for it (`provisional::REQUEST_TIMEOUT`), past which nobody reads it.
const PACED_ANSWER_TIME: Duration = provisional::REQUEST_TIMEOUT;

/// Writes one frame of at most `max` payload bytes to `peer` in pieces of
/// `pace`'s size, each once `pace` is ready for it; the length prefix goes
/// with the first.
async fn write_frame_in_pieces<T: AsyncWrite + Unpin>(
    io: &mut T,
    data: &[u8],
    max: usize,
    pace: &dyn AnswerPace,
    peer: PeerId,
) -> io::Result<()> {
    if data.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame of {} bytes exceeds {max}", data.len()),
        ));
    }
    let len = u32::try_from(data.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too long"))?;
    let piece = pace.piece().max(1);
    let mut pieces = data.chunks(piece).peekable();
    if pieces.peek().is_none() {
        io.write_all(&len.to_be_bytes()).await?;
        return io.flush().await;
    }
    let mut first = true;
    for chunk in pieces {
        pace.ready(peer, chunk.len(), first).await;
        if first {
            io.write_all(&len.to_be_bytes()).await?;
        }
        io.write_all(chunk).await?;
        io.flush().await?;
        first = false;
    }
    Ok(())
}

/// Request-response codec for opaque, length-prefixed payloads.
pub struct SyncCodec {
    max_request: usize,
    max_response: usize,
    gate: Option<Gate>,
    /// The send budget its answers are paced by, if any.
    pace: Option<ChainBudget>,
    /// Whether its answers are short ([`crate::chain::ChainProtocol::short_answers`]).
    short_answers: bool,
    /// The class its requests are admitted under, capped apart
    /// ([`crate::limits::RequestLimiter::with_class_caps`]).
    class: Option<usize>,
    /// What paces its answers piece by piece, if anything.
    pieces: Option<PaceRef>,
    binding: Binding,
    /// How long an inbound request's length prefix may take.
    prefix_time: Duration,
    /// How long its first body bytes may take after the prefix.
    first_chunk_time: Duration,
}

impl fmt::Debug for SyncCodec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncCodec")
            .field("max_request", &self.max_request)
            .field("max_response", &self.max_response)
            .field("gated", &self.gate.is_some())
            .field("binding", &self.binding)
            .finish()
    }
}

impl Clone for SyncCodec {
    /// A gated prototype's clone is a new connection's codec: it binds to the
    /// peer being connected. Every other clone keeps its binding.
    fn clone(&self) -> Self {
        let binding = match (&self.gate, self.binding) {
            (Some(g), Binding::Prototype) => match *g.connecting.lock().unwrap_or_else(|e| e.into_inner()) {
                Some(peer) => Binding::Peer(peer),
                None => Binding::Unknown,
            },
            (_, b) => b,
        };
        Self { gate: self.gate.clone(), pace: self.pace.clone(), pieces: self.pieces.clone(), binding, ..*self }
    }
}

impl SyncCodec {
    /// A codec with the given size limits and no per-peer admission: it
    /// bounds sizes and reads bodies incrementally, nothing else.
    pub fn new(max_request: usize, max_response: usize) -> Self {
        Self {
            max_request,
            max_response,
            gate: None,
            pace: None,
            short_answers: false,
            class: None,
            pieces: None,
            binding: Binding::Prototype,
            prefix_time: provisional::SYNC_PREFIX_TIME,
            first_chunk_time: provisional::SYNC_FIRST_CHUNK_TIME,
        }
    }

    /// The same codec with other deadlines for an inbound request's length
    /// prefix and its first body bytes (tests).
    #[doc(hidden)]
    pub fn with_deadlines(mut self, prefix: Duration, first_chunk: Duration) -> Self {
        self.prefix_time = prefix;
        self.first_chunk_time = first_chunk;
        self
    }

    /// A codec that charges every inbound request to its peer's budget in
    /// `limiter` before reading its body. `connecting` must hold the peer of
    /// each connection while its handler is created; a connection without
    /// one refuses every inbound request.
    pub(crate) fn gated(
        max_request: usize,
        max_response: usize,
        limiter: SharedLimiter,
        connecting: Arc<Mutex<Option<PeerId>>>,
    ) -> Self {
        Self { gate: Some(Gate { limiter, connecting }), ..Self::new(max_request, max_response) }
    }

    /// The same codec, its answers paced by `pace`, as short answers if
    /// `short` ([`crate::chain::ChainProtocol::short_answers`]).
    pub(crate) fn paced(mut self, pace: ChainBudget, short: bool) -> Self {
        self.pace = Some(pace);
        self.short_answers = short;
        self
    }

    /// The same codec, its requests admitted under `class`.
    pub(crate) fn classed(mut self, class: usize) -> Self {
        self.class = Some(class);
        self
    }

    /// The same codec, its answers written in pieces after `pace`.
    pub(crate) fn in_pieces(mut self, pace: PaceRef) -> Self {
        self.pieces = Some(pace);
        self
    }

    /// Admit an inbound request announcing `len` bytes, before reading its
    /// body: refused at once if they could not be charged now, else a place
    /// in flight and one byte; the body's bytes are charged as they arrive.
    fn admit(&self, len: usize) -> io::Result<Option<Admission>> {
        let Some(gate) = &self.gate else { return Ok(None) };
        let Binding::Peer(peer) = self.binding else {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "request from an unknown peer"));
        };
        Admission::admit_class(&gate.limiter, peer, self.class, 1, len, Instant::now()).map(Some).map_err(refused)
    }
}

fn refused(r: Refusal) -> io::Error {
    io::Error::new(io::ErrorKind::QuotaExceeded, format!("request refused: {r:?}"))
}

impl Default for SyncCodec {
    fn default() -> Self {
        Self::new(provisional::MAX_SYNC_REQUEST_BYTES, provisional::MAX_SYNC_RESPONSE_BYTES)
    }
}

/// Read a frame's 4-byte length and check it against `max`.
async fn read_len<T: AsyncRead + Unpin>(io: &mut T, max: usize) -> io::Result<usize> {
    let mut len = [0u8; 4];
    io.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("frame of {len} bytes exceeds {max}")));
    }
    Ok(len)
}

/// Read a body of exactly `len` bytes as it arrives: the buffer grows with
/// the bytes received, so an announced length alone commits no memory, and
/// never past `len`, so the finished body holds exactly `len` bytes of
/// capacity (no doubling at the end, as `read_to_end` does).
async fn read_body<T: AsyncRead + Unpin>(io: &mut T, len: usize) -> io::Result<Vec<u8>> {
    read_body_charged(io, len, None, |_| Ok(())).await
}

/// [`read_body`], with `charge` called on each chunk's length as it
/// arrives (an error ends the read), and the first chunk due within
/// `first`.
async fn read_body_charged<T: AsyncRead + Unpin>(
    io: &mut T,
    len: usize,
    first: Option<Duration>,
    mut charge: impl FnMut(usize) -> io::Result<()>,
) -> io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(len.min(INITIAL_READ_CAPACITY));
    let mut chunk = [0u8; READ_CHUNK];
    while buf.len() < len {
        let want = (len - buf.len()).min(READ_CHUNK);
        let n = match first {
            Some(limit) if buf.is_empty() => within(limit, io.read(&mut chunk[..want])).await?,
            _ => io.read(&mut chunk[..want]).await?,
        };
        charge(n)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("frame ended after {} of {len} bytes", buf.len()),
            ));
        }
        if buf.capacity() - buf.len() < n {
            // Double, but never past the announced length.
            let grow = buf.capacity().max(n).min(len - buf.len());
            buf.reserve_exact(grow);
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

/// Read one frame of at most `max` payload bytes.
pub async fn read_frame<T: AsyncRead + Unpin>(io: &mut T, max: usize) -> io::Result<Vec<u8>> {
    let len = read_len(io, max).await?;
    read_body(io, len).await
}

/// Write one frame of at most `max` payload bytes.
pub async fn write_frame<T: AsyncWrite + Unpin>(io: &mut T, data: &[u8], max: usize) -> io::Result<()> {
    if data.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("frame of {} bytes exceeds {max}", data.len()),
        ));
    }
    let len = u32::try_from(data.len()).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too long"))?;
    io.write_all(&len.to_be_bytes()).await?;
    io.write_all(data).await?;
    io.flush().await
}

impl request_response::Codec for SyncCodec {
    type Protocol = StreamProtocol;
    type Request = Request;
    type Response = Bytes;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        // The prefix comes a round trip after the stream opened (the
        // requester writes once the protocol is agreed); the body right
        // after the prefix.
        let len = within(self.prefix_time, read_len(io, self.max_request)).await?;
        let first = self.first_chunk_time;
        // Admitted before the body is read, its bytes charged as they
        // arrive (the byte charged on admission stands for the first, so a
        // request costs its length, at least one); all released if reading
        // fails.
        let mut admission = self.admit(len)?;
        let mut prepaid = 1;
        let charge = |n: usize| {
            let due = n.saturating_sub(prepaid);
            prepaid = prepaid.saturating_sub(n);
            match admission.as_mut() {
                Some(a) => a.charge(due, Instant::now()).map_err(refused),
                None => Ok(()),
            }
        };
        let data = within(io_deadline(len), read_body_charged(io, len, Some(first), charge)).await?;
        Ok(Request { data, admission })
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> io::Result<Bytes>
    where
        T: AsyncRead + Unpin + Send,
    {
        read_frame(io, self.max_response).await.map(Bytes::from)
    }

    async fn write_request<T>(&mut self, _: &StreamProtocol, io: &mut T, req: Request) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        within(io_deadline(req.data.len()), write_frame(io, &req.data, self.max_request)).await
    }

    async fn write_response<T>(&mut self, _: &StreamProtocol, io: &mut T, res: Bytes) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        // The answer stays in memory until it is written: a peer that stops
        // reading loses it after the deadline.
        match (&self.pace, &self.pieces, self.binding) {
            (Some(pace), _, Binding::Peer(peer)) => {
                // Paced: the turns and the bytes within the chain's answer
                // time, inside the requester's timeout.
                let deadline = Instant::now() + CHAIN_ANSWER_TIME;
                let short = self.short_answers;
                within(CHAIN_ANSWER_TIME, write_frame_paced(io, &res, self.max_response, pace, &peer, deadline, short))
                    .await
            }
            (None, Some(pace), Binding::Peer(peer)) => {
                within(PACED_ANSWER_TIME, write_frame_in_pieces(io, &res, self.max_response, &*pace.0, peer)).await
            }
            _ => within(io_deadline(res.len()), write_frame(io, &res, self.max_response)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run `f` on a runtime with a timer: paced answers wait on tokio's.
    fn on_tokio<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap().block_on(f)
    }

    /// A paced answer goes in chunks of 16 KiB, a small last piece with the
    /// chunk before it: a list of two whole blocks takes two chunks.
    #[test]
    fn a_small_tail_goes_with_the_chunk_before_it() {
        let sizes = |n: usize| pace_chunks(&vec![0u8; n]).map(<[u8]>::len).collect::<Vec<_>>();
        assert_eq!(sizes(32_780), [16_384, 16_396]);
        assert_eq!(sizes(16_384 + 512), [16_896]);
        assert_eq!(sizes(16_384 + 513), [16_384, 513]);
        assert_eq!(sizes(40_000), [16_384, 16_384, 7_232]);
        assert!(sizes(0).is_empty());
    }

    /// An answer whose chunks after its first could not be written by its
    /// deadline at the floor's rate is given up before its first byte; one
    /// that could is written.
    #[test]
    fn an_answer_without_time_at_the_floor_is_given_up_unsent() {
        // A floor of 10,000 B/s: 40,000 bytes are 23,616 after their first
        // chunk, 2.4 s; 5,000 are one chunk, nothing after it.
        let pace = ChainBudget::new(40_000);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut out = Vec::new();
        let e =
            on_tokio(write_frame_paced(&mut out, &[1u8; 40_000], 1 << 20, &pace, &PeerId::random(), deadline, false))
                .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(out.is_empty(), "{} bytes written", out.len());
        on_tokio(write_frame_paced(&mut out, &[1u8; 5_000], 1 << 20, &pace, &PeerId::random(), deadline, false))
            .unwrap();
        assert_eq!(out.len(), 4 + 5_000);
    }

    /// The give-up follows the running rate: an answer the floor would write
    /// in time at the budget's rate is given up at once, unsent, under a
    /// ceiling that leaves the floor too slow for it.
    #[test]
    fn under_a_ceiling_an_answer_without_time_at_the_floor_is_given_up() {
        // 40,000 bytes are 23,616 after their first chunk: 0.24 s at a
        // floor of 100,000 B/s; under a ceiling of 4,000 B/s, a floor of
        // 1,000, 23.6 s, past the deadline. Both budgets start from empty.
        let deadline = Instant::now() + Duration::from_secs(5);
        let free = ChainBudget::new(400_000).with_least(400);
        let mut out = Vec::new();
        on_tokio(write_frame_paced(&mut out, &[1u8; 40_000], 1 << 20, &free, &PeerId::random(), deadline, false))
            .unwrap();
        assert_eq!(out.len(), 4 + 40_000);
        let capped = ChainBudget::new(400_000).with_least(400);
        capped.set_ceiling(Some(4_000));
        let (mut out, started) = (Vec::new(), Instant::now());
        let e =
            on_tokio(write_frame_paced(&mut out, &[1u8; 40_000], 1 << 20, &capped, &PeerId::random(), deadline, false))
                .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(out.is_empty(), "{} bytes written", out.len());
        assert!(started.elapsed() < Duration::from_millis(300), "given up after {:?}", started.elapsed());
    }

    /// A ceiling that falls while an answer waits for its turn, before its
    /// first byte, gives it up unsent once its turn comes if the floor now
    /// can't write it in time. A floor of 100,000 B/s writes 40,000 bytes
    /// in 0.4 s, inside the 1 s deadline; under a ceiling of 40,000 the
    /// floor is 10,000, and they would take 4 s.
    #[test]
    fn a_ceiling_that_falls_while_an_answer_waits_gives_it_up_unsent() {
        let pace = ChainBudget::new(400_000).with_least(4_000);
        let peer = PeerId::random();
        let deadline = Instant::now() + Duration::from_secs(1);
        let ahead = pace.answer_turn(&peer);
        let p2 = pace.clone();
        let (r, written) = on_tokio(async move {
            let release = async {
                tokio::time::sleep(Duration::from_millis(200)).await;
                p2.set_ceiling(Some(40_000));
                drop(ahead);
            };
            let mut out = Vec::new();
            let write = write_frame_paced(&mut out, &[1u8; 40_000], 1 << 20, &pace, &peer, deadline, false);
            let (r, ()) = futures::join!(write, release);
            (r.map_err(|e| e.kind()), out.len())
        });
        assert_eq!((r, written), (Err(io::ErrorKind::TimedOut), 0));
    }

    /// An answer the least's floor writes in time is written whole though
    /// the ceiling falls to the least as it is written: here the least's
    /// floor writes it in 1 s, the deadline 1.5 s.
    #[test]
    fn an_answer_the_least_writes_in_time_is_written_whole_as_the_ceiling_falls() {
        let pace = ChainBudget::new(4_000_000).with_least(400_000);
        let peer = PeerId::random();
        // What the least's floor, 100,000 B/s, writes in 1 s.
        let len = (pace.least_bytes_per_sec() / 4) as usize;
        let started = Instant::now();
        let deadline = started + Duration::from_millis(1_500);
        let p2 = pace.clone();
        let (r, written) = on_tokio(async move {
            let fall = async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                p2.set_ceiling(Some(1));
            };
            let (mut out, data) = (Vec::new(), vec![1u8; len]);
            let write = write_frame_paced(&mut out, &data, 1 << 30, &pace, &peer, deadline, false);
            let (r, ()) = futures::join!(write, fall);
            (r.map_err(|e| e.kind()), out.len())
        });
        assert_eq!((r, written), (Ok(()), 4 + len));
        assert!(started.elapsed() < Duration::from_millis(1_500), "{:?}", started.elapsed());
    }

    /// A second one-chunk answer to a peer goes once the floor has paid
    /// for the first, not given up for the time its own chunk would take:
    /// the budget lets a chunk go once nothing is owed. Under a ceiling that
    /// leaves a floor of 10,000 B/s, two answers of one 16,392-byte chunk:
    /// the first goes at once, the second about 1.64 s later, inside its
    /// 2.5 s.
    #[test]
    fn a_second_one_chunk_answer_goes_once_the_floor_has_paid_for_the_first() {
        let pace = ChainBudget::new(400_000).with_least(4_000);
        pace.set_ceiling(Some(40_000));
        let peer = PeerId::random();
        let started = Instant::now();
        let deadline = started + Duration::from_millis(2_500);
        let (first, second) = on_tokio(async {
            let write = |pace: ChainBudget| async move {
                let mut out = Vec::new();
                let r = write_frame_paced(&mut out, &[3u8; 16_392], 1 << 20, &pace, &peer, deadline, false).await;
                (r.map_err(|e| e.kind()), out.len(), started.elapsed())
            };
            let (a, b) = (pace.clone(), pace.clone());
            let second = async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                write(b).await
            };
            futures::join!(write(a), second)
        });
        assert_eq!((first.0, first.1), (Ok(()), 4 + 16_392));
        assert_eq!((second.0, second.1), (Ok(()), 4 + 16_392), "{second:?}");
        assert!(second.2 > Duration::from_millis(1_400) && second.2 < Duration::from_millis(2_400), "{second:?}");
    }

    /// An answer that waits past its deadline is given up at the deadline,
    /// not when the wait it was told ends: the second of two one-chunk
    /// answers would wait 1.64 s, and its deadline is 1 s.
    #[test]
    fn an_answer_is_given_up_at_its_deadline_not_at_the_end_of_its_wait() {
        let pace = ChainBudget::new(400_000).with_least(4_000);
        pace.set_ceiling(Some(40_000));
        let peer = PeerId::random();
        let started = Instant::now();
        let deadline = started + Duration::from_secs(1);
        let (first, second) = on_tokio(async {
            let write = |pace: ChainBudget| async move {
                let mut out = Vec::new();
                let r = write_frame_paced(&mut out, &[3u8; 16_392], 1 << 20, &pace, &peer, deadline, false).await;
                (r.map_err(|e| e.kind()), out.len(), started.elapsed())
            };
            let (a, b) = (pace.clone(), pace.clone());
            let second = async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                write(b).await
            };
            futures::join!(write(a), second)
        });
        assert_eq!(first.0, Ok(()));
        assert_eq!((second.0, second.1), (Err(io::ErrorKind::TimedOut), 0), "{second:?}");
        assert!(second.2 < Duration::from_millis(1_300), "given up at {:?}", second.2);
    }

    /// A short protocol's answer takes no turn behind the peer's other
    /// answers; one over the short size takes its turn all the same.
    #[test]
    fn only_a_short_answer_within_the_short_size_skips_the_turn() {
        let pace = ChainBudget::new(4_000_000);
        let p = PeerId::random();
        // Another answer to p holds its turn throughout.
        let _held = pace.answer_turn(&p);
        let deadline = Instant::now() + Duration::from_millis(300);
        let mut out = Vec::new();
        on_tokio(write_frame_paced(&mut out, &[5u8; 255], 1 << 20, &pace, &p, deadline, true)).unwrap();
        assert_eq!(out.len(), 4 + 255);
        let mut out = Vec::new();
        let e =
            on_tokio(write_frame_paced(&mut out, &[5u8; SHORT_ANSWER_BYTES + 1], 1 << 20, &pace, &p, deadline, true))
                .unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(out.is_empty());
    }

    /// When each of `answers`, to a peer and of a length, all asked from
    /// `t`, is written: the codec's pacing ([`write_frame_paced`]) on a
    /// clock that moves only by the waits the budget asks for, so no late
    /// timer can change it. The answer that may ask earliest asks next.
    fn paced_for(pace: &ChainBudget, answers: &[(PeerId, usize)], t: Instant) -> Vec<Duration> {
        let mut turns: Vec<_> = answers.iter().map(|(peer, _)| Some(pace.answer_turn(peer))).collect();
        let chunks: Vec<Vec<usize>> =
            answers.iter().map(|(_, len)| pace_chunks(&vec![0u8; *len]).map(<[u8]>::len).collect()).collect();
        let (mut next, mut at, mut took) = (vec![0; answers.len()], vec![t; answers.len()], vec![None; answers.len()]);
        while let Some(i) = (0..answers.len()).filter(|i| took[*i].is_none()).min_by_key(|i| at[*i]) {
            let turn = turns[i].as_ref().expect("an answer not yet written holds its turn");
            let wait = pace.ask_answer(turn, chunks[i][next[i]], at[i]);
            if !wait.is_zero() {
                at[i] += wait;
                continue;
            }
            next[i] += 1;
            if next[i] == chunks[i].len() {
                took[i] = Some(at[i] - t);
                turns[i] = None;
            }
        }
        took.into_iter().flatten().collect()
    }

    /// A paced answer leaves at its peer's share of the budget (a quarter of
    /// 4 MB/s, from empty), and another peer's answer isn't held up by that
    /// share, only by the total: two answers to two peers go side by side,
    /// each at its own share. Timed on [`paced_for`]'s clock; the codec's
    /// own wait, on Tokio's timer, can only be longer.
    #[test]
    fn paced_answers_leave_at_the_peers_share() {
        let pace = ChainBudget::new(4_000_000);
        let (p, q) = (PeerId::random(), PeerId::random());
        // 400,000 bytes each at 1 MB/s: p's with the floor, q's behind it at
        // q's own share. Held up by p's share, the two would take 0.8 s.
        let took = paced_for(&pace, &[(p, 400_000), (q, 400_000)], Instant::now());
        println!("{took:?}");
        for took in &took {
            assert!(*took >= Duration::from_millis(350) && *took < Duration::from_millis(600), "{took:?}");
        }
        let pace = ChainBudget::new(4_000_000);
        let started = Instant::now();
        let mut out = Vec::new();
        let deadline = Instant::now() + CHAIN_ANSWER_TIME;
        on_tokio(write_frame_paced(&mut out, &vec![7u8; 400_000], 1 << 20, &pace, &p, deadline, false)).unwrap();
        assert!(started.elapsed() >= Duration::from_millis(350), "{:?}", started.elapsed());
        assert_eq!(out.len(), 4 + 400_000);
    }
    use crate::limits::RequestLimiter;
    use futures::executor::block_on;
    use futures::io::Cursor;
    use libp2p::request_response::Codec;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[test]
    fn round_trip() {
        block_on(async {
            let mut buf = Cursor::new(Vec::new());
            write_frame(&mut buf, b"hello", 16).await.unwrap();
            assert_eq!(buf.get_ref().as_slice(), b"\0\0\0\x05hello");
            buf.set_position(0);
            assert_eq!(read_frame(&mut buf, 16).await.unwrap(), b"hello");
        });
    }

    #[test]
    fn empty_frame() {
        block_on(async {
            let mut buf = Cursor::new(Vec::new());
            write_frame(&mut buf, b"", 0).await.unwrap();
            buf.set_position(0);
            assert!(read_frame(&mut buf, 0).await.unwrap().is_empty());
        });
    }

    #[test]
    fn oversize_is_refused_both_ways() {
        block_on(async {
            let mut buf = Cursor::new(Vec::new());
            assert!(write_frame(&mut buf, &[0u8; 17], 16).await.is_err());
            // A peer announcing a huge frame is refused before any allocation.
            let mut evil = Cursor::new(u32::MAX.to_be_bytes().to_vec());
            let err = read_frame(&mut evil, 16).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn a_read_body_holds_exactly_its_length() {
        block_on(async {
            for len in [0usize, 1, 100, INITIAL_READ_CAPACITY, INITIAL_READ_CAPACITY + 1, 1_000_000, 1 << 20] {
                let mut buf = Cursor::new(Vec::new());
                write_frame(&mut buf, &vec![9u8; len], 1 << 20).await.unwrap();
                buf.set_position(0);
                let body = read_frame(&mut buf, 1 << 20).await.unwrap();
                assert_eq!(body.len(), len);
                assert_eq!(body.capacity(), len, "{len}");
            }
        });
    }

    /// A sink that takes `n` bytes, then nothing more.
    struct StopsReading(usize);

    impl AsyncWrite for StopsReading {
        fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            if self.0 == 0 {
                return Poll::Pending;
            }
            let n = buf.len().min(self.0);
            self.0 -= n;
            Poll::Ready(Ok(n))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[test]
    fn an_answer_nobody_reads_times_out() {
        assert_eq!(io_deadline(0), provisional::SYNC_IO_BASE_TIME);
        assert_eq!(
            io_deadline(4 << 20),
            provisional::SYNC_IO_BASE_TIME + Duration::from_secs((4 << 20) / provisional::SYNC_MIN_BYTES_PER_SEC)
        );
        block_on(async {
            let mut sink = StopsReading(1000);
            let answer = vec![1u8; 4096];
            let t = Instant::now();
            let err = within(Duration::from_millis(200), write_frame(&mut sink, &answer, 1 << 20)).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut);
            assert!(t.elapsed() < Duration::from_secs(5));
        });
    }

    #[test]
    fn truncated_frame_fails() {
        block_on(async {
            let mut buf = Cursor::new(b"\0\0\0\x05hel".to_vec());
            assert_eq!(read_frame(&mut buf, 16).await.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        });
    }

    /// A stream that delivers `prefix`, then never another byte.
    struct Stalls(Cursor<Vec<u8>>);

    impl AsyncRead for Stalls {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            match Pin::new(&mut self.0).poll_read(cx, buf) {
                Poll::Ready(Ok(0)) => Poll::Pending,
                other => other,
            }
        }
    }

    #[test]
    fn an_announced_length_commits_no_memory() {
        // A prefix announcing 1 MiB and five body bytes: the read waits with
        // a buffer sized by what arrived, not by the announcement.
        let mut data = (1u32 << 20).to_be_bytes().to_vec();
        data.extend_from_slice(b"12345");
        let mut io = Stalls(Cursor::new(data));
        let mut fut = Box::pin(read_frame(&mut io, 1 << 20));
        let waker = futures::task::noop_waker();
        assert!(fut.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        drop(fut);
        // Everything was consumed: the prefix and the five bytes.
        assert_eq!(io.0.position(), 9);
    }

    fn gated(limiter: &SharedLimiter, peer: Option<PeerId>) -> SyncCodec {
        let connecting = Arc::new(Mutex::new(peer));
        let prototype = SyncCodec::gated(1 << 20, 1 << 20, limiter.clone(), connecting.clone());
        let conn = prototype.clone();
        *connecting.lock().unwrap() = None;
        conn
    }

    #[test]
    fn requests_are_charged_before_their_body_is_read() {
        block_on(async {
            let limiter: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(10, 1000)));
            let peer = PeerId::random();
            let mut codec = gated(&limiter, Some(peer));
            let proto = StreamProtocol::new("/test");
            // 800 bytes: admitted, read, in flight while the request lives.
            let mut io = Cursor::new([800u32.to_be_bytes().to_vec(), vec![7u8; 800]].concat());
            let req = codec.read_request(&proto, &mut io).await.unwrap();
            assert_eq!(req.data.len(), 800);
            assert_eq!(limiter.lock().unwrap().inflight(&peer), 1);
            // 800 more: over the budget, refused with the body unread.
            let mut io = Cursor::new([800u32.to_be_bytes().to_vec(), vec![7u8; 800]].concat());
            let err = codec.read_request(&proto, &mut io).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::QuotaExceeded);
            assert_eq!(io.position(), 4, "the body was read before the refusal");
            drop(req);
            assert_eq!(limiter.lock().unwrap().inflight(&peer), 0);
            // Clones of a connection's codec (one per stream) share its peer.
            let mut stream_codec = codec.clone();
            let mut io = Cursor::new([100u32.to_be_bytes().to_vec(), vec![7u8; 100]].concat());
            stream_codec.read_request(&proto, &mut io).await.unwrap();
        });
    }

    #[test]
    fn a_failed_read_releases_its_admission() {
        block_on(async {
            let limiter: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(10, 1000)));
            let peer = PeerId::random();
            let mut codec = gated(&limiter, Some(peer));
            let mut io = Cursor::new([10u32.to_be_bytes().to_vec(), vec![7u8; 3]].concat());
            assert!(codec.read_request(&StreamProtocol::new("/test"), &mut io).await.is_err());
            assert_eq!(limiter.lock().unwrap().inflight(&peer), 0);
        });
    }

    /// Security review H6: an announced length holds one byte of the
    /// budgets; the body's bytes are charged as they arrive.
    #[test]
    fn request_bytes_are_charged_as_they_arrive() {
        let limiter: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(10, 1 << 20)));
        let peer = PeerId::random();
        let mut codec = gated(&limiter, Some(peer));
        let mut data = (1u32 << 20).to_be_bytes().to_vec();
        data.extend_from_slice(b"12345");
        let mut io = Stalls(Cursor::new(data));
        let proto = StreamProtocol::new("/test");
        let mut fut = Box::pin(codec.read_request(&proto, &mut io));
        let waker = futures::task::noop_waker();
        assert!(fut.as_mut().poll(&mut Context::from_waker(&waker)).is_pending());
        // The admission's byte stands for the first: five bytes arrived.
        assert_eq!(limiter.lock().unwrap().pending_bytes(), 5);
        assert_eq!(limiter.lock().unwrap().inflight(&peer), 1);
        drop(fut);
        assert_eq!(limiter.lock().unwrap().pending_bytes(), 0);
        assert_eq!(limiter.lock().unwrap().inflight(&peer), 0);
    }

    /// Security review H6: a peer that announces a length and sends no body
    /// loses the request after [`provisional::SYNC_FIRST_CHUNK_TIME`]; one
    /// that opens a stream and sends nothing, or part of a prefix, after
    /// [`provisional::SYNC_PREFIX_TIME`]. Nothing stays admitted.
    #[test]
    fn a_stalled_request_fails_at_its_deadline() {
        let limiter: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(10, 1 << 20)));
        let peer = PeerId::random();
        let proto = StreamProtocol::new("/test");
        let (prefix, first) = (Duration::from_millis(900), Duration::from_millis(300));
        for (data, limit) in [((1u32 << 20).to_be_bytes().to_vec(), first), (Vec::new(), prefix), (vec![0, 0], prefix)]
        {
            let mut codec = gated(&limiter, Some(peer)).with_deadlines(prefix, first);
            let mut io = Stalls(Cursor::new(data.clone()));
            let t = Instant::now();
            let err = block_on(codec.read_request(&proto, &mut io)).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::TimedOut, "{data:?}");
            let took = t.elapsed();
            assert!(took >= limit && took < limit * 3, "{data:?}: {took:?}");
            assert_eq!(limiter.lock().unwrap().pending_bytes(), 0);
            assert_eq!(limiter.lock().unwrap().inflight(&peer), 0);
        }
        // The deadlines in force: the body's is H6's, the prefix's longer.
        assert!(provisional::SYNC_FIRST_CHUNK_TIME < Duration::from_secs(4));
        assert!(provisional::SYNC_PREFIX_TIME >= Duration::from_secs(10));
    }

    /// A stream that delivers its bytes only after `delay`: the requester's
    /// round trip before it writes (multistream-select V1).
    struct Late {
        data: Cursor<Vec<u8>>,
        at: Instant,
    }

    impl AsyncRead for Late {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            if Instant::now() < self.at {
                let (waker, at) = (cx.waker().clone(), self.at);
                std::thread::spawn(move || {
                    std::thread::sleep(at.saturating_duration_since(Instant::now()));
                    waker.wake();
                });
                return Poll::Pending;
            }
            Pin::new(&mut self.data).poll_read(cx, buf)
        }
    }

    /// The rc.3 devnet's Tor joiners: a request whose prefix comes a slow
    /// circuit's round trip after the stream opened, longer than the body's
    /// first-chunk deadline, is read whole (0.1.0 refused it at 2 s, every
    /// time, on that connection).
    #[test]
    fn a_request_after_a_slow_round_trip_is_read() {
        let limiter: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(10, 1 << 20)));
        let peer = PeerId::random();
        let (prefix, first) = (Duration::from_millis(1500), Duration::from_millis(300));
        let mut codec = gated(&limiter, Some(peer)).with_deadlines(prefix, first);
        let body = b"a sync request".to_vec();
        let data = [(body.len() as u32).to_be_bytes().to_vec(), body.clone()].concat();
        let mut io = Late { data: Cursor::new(data), at: Instant::now() + first * 2 };
        let req = block_on(codec.read_request(&StreamProtocol::new("/test"), &mut io)).unwrap();
        assert_eq!(req.data, body);
        assert_eq!(limiter.lock().unwrap().inflight(&peer), 1, "admitted until answered");
        drop(req);
        assert_eq!(limiter.lock().unwrap().inflight(&peer), 0);
    }

    #[test]
    fn an_unbound_connection_refuses_every_request() {
        block_on(async {
            let limiter: SharedLimiter = Arc::new(Mutex::new(RequestLimiter::new(10, 1000)));
            let mut codec = gated(&limiter, None);
            let mut io = Cursor::new([1u32.to_be_bytes().to_vec(), vec![7u8]].concat());
            let err = codec.read_request(&StreamProtocol::new("/test"), &mut io).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert!(limiter.lock().unwrap().is_empty());
        });
    }
}
