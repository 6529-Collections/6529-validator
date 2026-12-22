//! The keep protocol (P53 8.7; push-design.md's keep protocol, without the
//! push): a home tells each of its two kept racks that it keeps it, and the
//! rack serves that home's block IWANT replies ahead of strangers' and
//! outside the per-block reply cap, which applies to everyone else.
//!
//! **Wire** (`/6529/validator/1/<tag>/chain-keep`): one request and one
//! answer, one byte each. Request 0x01 is keep and 0x02 unkeep; answer
//! 0x01 is kept, 0x02 full and 0x03 refused. An unkeep is always answered
//! kept. It runs on a request behaviour of its own, answered by the host at
//! once and never handed to the engine: no pace, no answer turn, and it
//! counts toward neither the chain requests a host keeps open to a peer nor
//! those it takes from one (push-design review 1, Medium 4).
//!
//! **The rack's kept set** ([`KeptSet`]) and its bounds, each with the
//! review finding it answers:
//! - a cap: the homes whose block copies the rack's budget sends in 4 s
//!   ([`kept_cap`], 4,042 at the 16 MiB/s floor). At the cap a keep is
//!   answered full and nothing is evicted for it (review 1, Medium 6: what
//!   strangers can hold is bounded);
//! - a home told full or refused counts that rack as not kept (review 2,
//!   Low 10, as the coordinator ruled it on 11 November): it draws another
//!   rack in its place at the loss rule's pace, at most once a minute,
//!   never its other kept rack, with the 6-an-hour keep limit still in
//!   force, and keeps the connection for announce-and-fetch until the new
//!   one is kept. The draw is node-net's;
//! - no expiry and no eviction: an entry ends at the peer's last
//!   connection close, when it unsubscribes from chain-block, or on unkeep
//!   (review 1, Medium 4 and 5). Without the push a kept home's reply lane
//!   holds at most two live replies, so overflow has nothing to act on,
//!   and evicting for stale replies held back by the rack's own budget is
//!   what review 2, Low 9 forbids. Medium 5's IHAVE re-keep and its
//!   dropped-copy event are the push's: a home keeps again after a
//!   reconnect;
//! - only a host that runs as a rack keeps: its own peer ID on the
//!   release's relay list in force. A keep from another rack, by list
//!   membership, or from a peer not subscribed to chain-block, is refused
//!   (review 1, Low 11);
//! - only a connection that came in over the rack's onion listener gets a
//!   slot: homes reach a rack through its onion service, so a stranger pays
//!   a Tor introduction for its slots (the coordinator's ask, 11 November);
//! - one entry a peer: a second keep on the connection kept is answered
//!   kept and adds nothing, and a keep over another connection is refused;
//! - one keep open to a peer at a time and at most [`KEEPS_PER_HOUR`] from
//!   a peer an hour, at either end; past them a keep is refused at once:
//!   the asker opens no stream, and the rack answers none (review 1,
//!   Medium 4).
//!
//! **Privacy.** A keep tells the rack only what the kept connection already
//! shows: the home's onion host connects, stays and fetches every block
//! (review 2, Low 11). It carries no key.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::swarm::ConnectionId;
use libp2p::{PeerId, StreamProtocol};

use super::{ChainBudget, ChainTag};

/// The block copies a rack's kept set is sized to: what the budget sends
/// in this long (the push design's 4 s, one rule with the reply cap).
pub const KEPT_SEND_TIME: Duration = Duration::from_secs(4);
/// A block's bytes on the wire with the gossip framing (P53 8.7's 16,600).
pub const BLOCK_COPY_BYTES: u64 = 16_600;
/// Keeps from one peer an hour, at most, at either end.
pub const KEEPS_PER_HOUR: usize = 6;
/// The window [`KEEPS_PER_HOUR`] counts in.
pub const KEEP_WINDOW: Duration = Duration::from_secs(3_600);
/// How long a home waits for a rack's answer to a keep: Tor round trips.
pub const KEEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Peers whose keeps a host remembers for the hour's limit, at most; past
/// it the one heard from longest ago is forgotten.
const MAX_ASKERS: usize = 16_384;

/// The keep protocol's name for the chain `tag`.
pub fn keep_protocol(tag: &ChainTag) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/6529/validator/1/{tag}/chain-keep")).expect("a protocol name")
}

/// The homes a rack on `budget` keeps at most: those whose block copies it
/// sends in [`KEPT_SEND_TIME`].
pub fn kept_cap(budget: &ChainBudget) -> usize {
    (budget.bytes_per_sec().saturating_mul(KEPT_SEND_TIME.as_secs()) / BLOCK_COPY_BYTES) as usize
}

/// A keep request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepRequest {
    /// 0x01: the asker keeps this rack.
    Keep,
    /// 0x02: it no longer does.
    Unkeep,
}

/// A rack's answer to a keep, or how the asking failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepAnswer {
    /// 0x01: the asker is in the rack's kept set (an unkeep's answer too).
    Kept,
    /// 0x02: the kept set is at its cap.
    Full,
    /// 0x03: refused, or past the hour's keeps at either end. A home takes
    /// it as it takes full: that rack counts as not kept, and node-net draws
    /// another in its place (the module documentation).
    Refused,
    /// Never on the wire: the rack does not speak the protocol (an older
    /// release). The home stays on announce-and-fetch with it and does not
    /// redraw for it.
    Unsupported,
}

impl KeepRequest {
    fn byte(self) -> u8 {
        match self {
            KeepRequest::Keep => 0x01,
            KeepRequest::Unkeep => 0x02,
        }
    }

    fn of(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(KeepRequest::Keep),
            0x02 => Some(KeepRequest::Unkeep),
            _ => None,
        }
    }
}

impl KeepAnswer {
    fn byte(self) -> u8 {
        match self {
            KeepAnswer::Kept => 0x01,
            KeepAnswer::Full => 0x02,
            KeepAnswer::Refused | KeepAnswer::Unsupported => 0x03,
        }
    }

    fn of(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(KeepAnswer::Kept),
            0x02 => Some(KeepAnswer::Full),
            0x03 => Some(KeepAnswer::Refused),
            _ => None,
        }
    }
}

/// The keep protocol's codec: one byte each way, nothing else.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct KeepCodec;

/// Reads the one byte a keep stream carries; anything else is an error.
async fn read_one<T: AsyncRead + Unpin + Send>(io: &mut T) -> std::io::Result<u8> {
    let mut buf = Vec::with_capacity(2);
    io.take(2).read_to_end(&mut buf).await?;
    match buf[..] {
        [b] => Ok(b),
        _ => Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "a keep message is one byte")),
    }
}

fn invalid(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("not a keep {what}"))
}

impl libp2p::request_response::Codec for KeepCodec {
    type Protocol = StreamProtocol;
    type Request = KeepRequest;
    type Response = KeepAnswer;

    async fn read_request<T>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<KeepRequest>
    where
        T: AsyncRead + Unpin + Send,
    {
        KeepRequest::of(read_one(io).await?).ok_or_else(|| invalid("request"))
    }

    async fn read_response<T>(&mut self, _: &StreamProtocol, io: &mut T) -> std::io::Result<KeepAnswer>
    where
        T: AsyncRead + Unpin + Send,
    {
        KeepAnswer::of(read_one(io).await?).ok_or_else(|| invalid("answer"))
    }

    async fn write_request<T>(&mut self, _: &StreamProtocol, io: &mut T, r: KeepRequest) -> std::io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&[r.byte()]).await?;
        io.close().await
    }

    async fn write_response<T>(&mut self, _: &StreamProtocol, io: &mut T, a: KeepAnswer) -> std::io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        io.write_all(&[a.byte()]).await?;
        io.close().await
    }
}

/// When each peer's keeps came in the last hour, at one end: the hour's
/// limit, and at the asking end the one keep open at a time.
#[derive(Debug, Default)]
pub(crate) struct KeepLimits {
    asks: HashMap<PeerId, VecDeque<Instant>>,
    open: HashMap<PeerId, usize>,
}

impl KeepLimits {
    /// May a keep to or from `peer` go at `now`? If so it is counted.
    pub(crate) fn take(&mut self, peer: PeerId, now: Instant) -> bool {
        if self.open.get(&peer).copied().unwrap_or(0) > 0 {
            return false;
        }
        if !self.asks.contains_key(&peer) && self.asks.len() >= MAX_ASKERS {
            self.prune(now);
            if self.asks.len() >= MAX_ASKERS {
                let oldest = self.asks.iter().min_by_key(|(_, q)| q.back().copied()).map(|(p, _)| *p);
                if let Some(p) = oldest {
                    self.asks.remove(&p);
                }
            }
        }
        let q = self.asks.entry(peer).or_default();
        while q.front().is_some_and(|t| now.saturating_duration_since(*t) >= KEEP_WINDOW) {
            q.pop_front();
        }
        if q.len() >= KEEPS_PER_HOUR {
            return false;
        }
        q.push_back(now);
        true
    }

    /// A keep to `peer` is open until [`Self::closed`].
    pub(crate) fn opened(&mut self, peer: PeerId) {
        *self.open.entry(peer).or_default() += 1;
    }

    pub(crate) fn closed(&mut self, peer: PeerId) {
        if let Some(n) = self.open.get_mut(&peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.open.remove(&peer);
            }
        }
    }

    /// Forget the peers with no keep in the last hour.
    pub(crate) fn prune(&mut self, now: Instant) {
        self.asks.retain(|_, q| q.back().is_some_and(|t| now.saturating_duration_since(*t) < KEEP_WINDOW));
    }
}

/// What a rack knows of a peer asking it for a keep.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Asker {
    pub(crate) peer: PeerId,
    /// The connection the keep came on.
    pub(crate) conn: ConnectionId,
    /// That connection came in over the rack's onion listener.
    pub(crate) onion: bool,
    /// The peer has subscribed to chain-block.
    pub(crate) subscribed: bool,
    /// The peer is on the release's relay list.
    pub(crate) listed: bool,
}

/// A rack's kept homes: each peer once, with the connection it kept on.
#[derive(Debug)]
pub(crate) struct KeptSet {
    cap: usize,
    kept: HashMap<PeerId, ConnectionId>,
    /// The hour's limit on keeps from each peer.
    limits: KeepLimits,
}

impl KeptSet {
    pub(crate) fn new(cap: usize) -> Self {
        Self { cap, kept: HashMap::new(), limits: KeepLimits::default() }
    }

    /// A keep from `a` at `now`, on a host that runs as a rack (`rack`):
    /// the answer, or none if the peer is past the hour's keeps (the stream
    /// is then dropped unanswered).
    pub(crate) fn keep(&mut self, a: &Asker, rack: bool, now: Instant) -> Option<KeepAnswer> {
        if !self.limits.take(a.peer, now) {
            return None;
        }
        if !rack || a.listed || !a.subscribed || !a.onion {
            return Some(KeepAnswer::Refused);
        }
        match self.kept.get(&a.peer) {
            Some(conn) if *conn == a.conn => return Some(KeepAnswer::Kept),
            Some(_) => return Some(KeepAnswer::Refused),
            None => {}
        }
        if self.kept.len() >= self.cap {
            return Some(KeepAnswer::Full);
        }
        self.kept.insert(a.peer, a.conn);
        Some(KeepAnswer::Kept)
    }

    /// The peer's entry ends; whether it had one.
    pub(crate) fn remove(&mut self, peer: &PeerId) -> bool {
        self.kept.remove(peer).is_some()
    }

    #[cfg(test)]
    fn contains(&self, peer: &PeerId) -> bool {
        self.kept.contains_key(peer)
    }

    pub(crate) fn len(&self) -> usize {
        self.kept.len()
    }

    pub(crate) fn prune(&mut self, now: Instant) {
        self.limits.prune(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asker(peer: PeerId, conn: ConnectionId) -> Asker {
        Asker { peer, conn, onion: true, subscribed: true, listed: false }
    }

    /// The wire: one byte each way, the bytes of push-design.md.
    #[test]
    fn keep_bytes_are_push_designs() {
        assert_eq!((KeepRequest::Keep.byte(), KeepRequest::Unkeep.byte()), (0x01, 0x02));
        assert_eq!((KeepAnswer::Kept.byte(), KeepAnswer::Full.byte(), KeepAnswer::Refused.byte()), (0x01, 0x02, 0x03));
        for b in 0..=255u8 {
            assert_eq!(KeepRequest::of(b).map(KeepRequest::byte), (1..=2).contains(&b).then_some(b));
            assert_eq!(KeepAnswer::of(b).map(KeepAnswer::byte), (1..=3).contains(&b).then_some(b));
        }
        assert_eq!(keep_protocol(&ChainTag([0; 8])).as_ref(), "/6529/validator/1/0000000000000000/chain-keep");
    }

    /// The cap: the copies the budget sends in 4 s, 4,042 at the floor.
    #[test]
    fn the_kept_cap_is_four_seconds_of_the_budget() {
        assert_eq!(kept_cap(&ChainBudget::rack()), 4_042);
        assert_eq!(kept_cap(&ChainBudget::new(16_600)), 4);
    }

    /// Kept, then full at the cap with nothing evicted; refused off a rack,
    /// from a listed peer, from a peer not subscribed, and off the onion
    /// listener; one entry a peer.
    #[test]
    fn a_rack_keeps_up_to_its_cap_and_refuses_the_rest() {
        let now = Instant::now();
        let mut set = KeptSet::new(2);
        let (a, b, c) = (PeerId::random(), PeerId::random(), PeerId::random());
        let (ca, cb, cc) =
            (ConnectionId::new_unchecked(1), ConnectionId::new_unchecked(2), ConnectionId::new_unchecked(3));
        assert_eq!(set.keep(&asker(a, ca), true, now), Some(KeepAnswer::Kept));
        // A second keep on the same connection adds nothing; over another it
        // is refused.
        assert_eq!(set.keep(&asker(a, ca), true, now), Some(KeepAnswer::Kept));
        assert_eq!(set.keep(&asker(a, cb), true, now), Some(KeepAnswer::Refused));
        assert_eq!(set.len(), 1);
        assert_eq!(set.keep(&asker(b, cb), true, now), Some(KeepAnswer::Kept));
        assert_eq!(set.keep(&asker(c, cc), true, now), Some(KeepAnswer::Full));
        assert!(set.contains(&a) && set.contains(&b) && !set.contains(&c));
        for refuse in [
            Asker { listed: true, ..asker(c, cc) },
            Asker { subscribed: false, ..asker(c, cc) },
            Asker { onion: false, ..asker(c, cc) },
        ] {
            let mut empty = KeptSet::new(2);
            assert_eq!(empty.keep(&refuse, true, now), Some(KeepAnswer::Refused), "{refuse:?}");
            assert_eq!(empty.len(), 0);
        }
        let mut not_a_rack = KeptSet::new(2);
        assert_eq!(not_a_rack.keep(&asker(c, cc), false, now), Some(KeepAnswer::Refused));
        assert!(set.remove(&a) && !set.remove(&a));
        assert_eq!(set.keep(&asker(c, cc), true, now), Some(KeepAnswer::Kept));
    }

    /// At most 6 keeps from a peer an hour, and one open at a time; past
    /// them none is answered, and the hour frees them.
    #[test]
    fn keeps_are_six_an_hour_and_one_open_at_a_time() {
        let now = Instant::now();
        let mut l = KeepLimits::default();
        let p = PeerId::random();
        l.opened(p);
        assert!(!l.take(p, now));
        l.closed(p);
        for _ in 0..KEEPS_PER_HOUR {
            assert!(l.take(p, now));
        }
        assert!(!l.take(p, now));
        assert!(!l.take(p, now + KEEP_WINDOW - Duration::from_secs(1)));
        assert!(l.take(p, now + KEEP_WINDOW));
        let mut set = KeptSet::new(10);
        let a = asker(PeerId::random(), ConnectionId::new_unchecked(9));
        for _ in 0..KEEPS_PER_HOUR {
            assert!(set.keep(&a, true, now).is_some());
        }
        assert_eq!(set.keep(&a, true, now), None);
    }
}
