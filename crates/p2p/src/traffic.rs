//! What each protocol carried on a host's connections, for the node's
//! hourly line (node-net's `traffic`): the bytes read and written on every
//! stream, by the protocol multistream-select settled on for it, and within
//! each gossipsub by topic and by control part, with the delay probe's
//! pings apart from the others.
//!
//! **What is counted:** the streams' payload, what each protocol's own code
//! reads and writes, multistream-select's negotiation included: after Noise
//! has decrypted it and before yamux frames it. Not counted: yamux's frame
//! headers, window updates and its own round-trip pings, Noise's framing
//! and tags, and below them Tor's cells, TLS and TCP, none of which a stream
//! sees. Over Tor a small write costs a whole 514-byte cell on the wire, so
//! the wire carries more than these counts, the more so the smaller the
//! writes. Within a gossipsub, each part of each RPC counts its own
//! protobuf, without the field tag and length around it and the frame's
//! length prefix. Below the streams, each connection's own bytes are
//! counted too, yamux's and Noise's included ([`TrafficCounts::connections`]).
//! A connection relayed through a peer counts twice among the streams: its
//! own streams under their protocols, and the relay's stream that carries
//! it under "relay".
//!
//! **No text from a peer:** every name the counts carry comes from fixed
//! lists of this release's own: its protocols ([`LABELS`]), its gossip
//! topics and the gossip control parts ([`GOSSIP_PARTS`]). A protocol, a
//! topic or a part not on them counts under "other", and so does a chain
//! topic the host doesn't carry (chain-champion-keys off a devnet's
//! committee, [`Traffic::chain_gossip`]). On a stream this side
//! opened, the protocol is the one this side proposed, and only once the
//! peer's answer echoes it; one the peer opened is named by this side's own
//! answer.
//!
//! **What it costs:** an atomic add per read and per write, into a fixed
//! table: no lock and no allocation per message. A stream reads the
//! negotiation off its first bytes, at most [`SNIFF_MAX`] each way, and is
//! named once, when it settles. Each gossipsub RPC part adds one atomic, its
//! topic found among a few names.
//!
//! A host keeps one [`Traffic`] for its life, given in `HostConfig::traffic`,
//! so a node that builds a host again keeps counting where it was.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use futures::{AsyncRead, AsyncWrite};
use libp2p::core::muxing::{StreamMuxer, StreamMuxerBox, StreamMuxerEvent, SubstreamBox};
use libp2p::gossipsub::{RpcBytes, RpcPart};

use crate::chain::{ChainConfig, ChainProtocol, ChainTopic};
use crate::protocols::{SyncProtocol, KAD_PROTOCOL};
use crate::topics::Topic;

/// The bytes of a stream's negotiation read each way at most: past them,
/// or on bytes that aren't multistream-select's, the stream counts as
/// [`UNRECOGNISED`].
pub const SNIFF_MAX: usize = 1_024;
/// The bytes of one delay-probe ping each way (libp2p-ping's 32).
pub const PROBE_BYTES: u64 = 32;
/// The daily gossipsub's label.
pub const DAILY_GOSSIPSUB: &str = "gossipsub";
/// The chain's gossipsub's label.
pub const CHAIN_GOSSIPSUB: &str = "chain gossipsub";
/// The label of a protocol not on [`LABELS`]' list.
pub const OTHER: &str = "other";
/// The label of a stream that closed before its protocol settled.
pub const NOT_NEGOTIATED: &str = "not negotiated";
/// The label of a stream whose negotiation isn't multistream-select's,
/// didn't settle within [`SNIFF_MAX`] bytes, or on a stream this side
/// opened, settled on a protocol this side never proposed.
pub const UNRECOGNISED: &str = "unrecognised";

/// Every label a stream can count under, in the counts' slot order: this
/// release's protocols, then [`NOT_NEGOTIATED`], [`UNRECOGNISED`] and
/// [`OTHER`].
pub const LABELS: [&str; 23] = [
    DAILY_GOSSIPSUB,
    CHAIN_GOSSIPSUB,
    "chain-votes",
    "chain-home-block",
    "chain-keep",
    "chain-blocks",
    "chain-status",
    "chain-tdh-lists",
    "sync/votes",
    "sync/grants",
    "sync/objects",
    "sync/proofs",
    "sync/history",
    "/peers",
    "kad",
    "ping",
    "identify",
    "relay",
    "autonat",
    "dcutr",
    NOT_NEGOTIATED,
    UNRECOGNISED,
    OTHER,
];

/// The label of a stream of `protocol`: its name on [`LABELS`]' list when
/// it is one of this release's protocols, [`OTHER`] otherwise. A chain's
/// protocols name their chain's tag; any 16 hex digits there will do, and
/// the label never carries them.
pub fn label_of(protocol: &str) -> &'static str {
    use libp2p::{autonat, dcutr, identify, relay, StreamProtocol};
    // gossipsub's own ids (its `protocol.rs`), floodsub left out: the
    // daily gossipsub doesn't offer it.
    if matches!(protocol, "/meshsub/1.3.0" | "/meshsub/1.2.0" | "/meshsub/1.1.0" | "/meshsub/1.0.0") {
        return DAILY_GOSSIPSUB;
    }
    let named = [
        (crate::pinger::PROTOCOL_NAME, "ping"),
        (identify::PROTOCOL_NAME, "identify"),
        (identify::PUSH_PROTOCOL_NAME, "identify"),
        (relay::HOP_PROTOCOL_NAME, "relay"),
        (relay::STOP_PROTOCOL_NAME, "relay"),
        (autonat::DEFAULT_PROTOCOL_NAME, "autonat"),
        (dcutr::PROTOCOL_NAME, "dcutr"),
        (StreamProtocol::new(KAD_PROTOCOL), "kad"),
    ];
    if let Some((_, label)) = named.iter().find(|(p, _)| AsRef::<str>::as_ref(p) == protocol) {
        return label;
    }
    if let Some(p) = SyncProtocol::ALL.into_iter().find(|p| p.name() == protocol) {
        return match p {
            SyncProtocol::Votes => "sync/votes",
            SyncProtocol::Grants => "sync/grants",
            SyncProtocol::Objects => "sync/objects",
            SyncProtocol::Proofs => "sync/proofs",
            SyncProtocol::History => "sync/history",
            SyncProtocol::Peers => "/peers",
        };
    }
    // `/6529/validator/1/<tag>/<name>`, the chain's tag 16 hex digits.
    let tagged = protocol.strip_prefix("/6529/validator/1/").and_then(|rest| {
        let (tag, name) = rest.split_once('/')?;
        (tag.len() == 16 && tag.bytes().all(|b| b.is_ascii_hexdigit())).then_some(name)
    });
    match tagged {
        // Any version of the chain's gossip (`ChainConfig::gossip_protocol`):
        // a later wire takes a new one.
        Some(name) if name.starts_with("chain-gossip/") => CHAIN_GOSSIPSUB,
        Some("chain-votes") => "chain-votes",
        Some("chain-home-block") => "chain-home-block",
        Some("chain-keep") => "chain-keep",
        Some(name) => ChainProtocol::ALL.into_iter().map(ChainProtocol::name).find(|n| *n == name).unwrap_or(OTHER),
        None => OTHER,
    }
}

/// The slot of `label`, one of [`LABELS`]: [`OTHER`]'s for any other.
fn slot_of(label: &str) -> usize {
    LABELS.iter().position(|l| *l == label).unwrap_or(LABELS.len() - 1)
}

/// A count of bytes read and written.
#[derive(Default)]
struct Slot {
    read: AtomicU64,
    written: AtomicU64,
}

impl Slot {
    fn add(&self, read: u64, written: u64) {
        if read > 0 {
            self.read.fetch_add(read, Ordering::Relaxed);
        }
        if written > 0 {
            self.written.fetch_add(written, Ordering::Relaxed);
        }
    }

    fn get(&self) -> (u64, u64) {
        (self.read.load(Ordering::Relaxed), self.written.load(Ordering::Relaxed))
    }
}

/// One host's counts (the module's doc). Shared: the transport, both
/// gossipsubs and the host add to it; [`Traffic::counts`] reads it.
pub struct Traffic {
    /// One slot for each of [`LABELS`].
    slots: [Slot; LABELS.len()],
    daily: Arc<GossipBytes>,
    chain: Arc<GossipBytes>,
    probes: AtomicU64,
    /// The connections' own bytes, below yamux and Noise ([`Tally`]).
    connections: Slot,
}

impl std::fmt::Debug for Traffic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Traffic")
    }
}

impl Default for Traffic {
    fn default() -> Self {
        let daily: Vec<&'static str> = Topic::ALL.iter().map(|t| t.name()).collect();
        let chain: Vec<&'static str> = ChainTopic::ALL.iter().map(|t| t.name()).collect();
        Traffic {
            slots: std::array::from_fn(|_| Slot::default()),
            daily: Arc::new(GossipBytes::new(daily)),
            chain: Arc::new(GossipBytes::new(chain)),
            probes: AtomicU64::new(0),
            connections: Slot::default(),
        }
    }
}

impl Traffic {
    /// Fresh counts.
    pub fn new() -> Arc<Traffic> {
        Arc::new(Traffic::default())
    }

    /// What the daily gossipsub's RPCs carry, part by part
    /// (`gossipsub::ConfigBuilder::rpc_bytes`).
    pub(crate) fn daily_gossip(&self) -> Arc<GossipBytes> {
        self.daily.clone()
    }

    /// What the chain's gossipsub's RPCs carry, part by part, on a host of
    /// `chain`: a message on a chain topic the host doesn't carry
    /// (chain-champion-keys but on a devnet that turned it on) counts
    /// under "other topics", as one on a topic of no release does, so the
    /// hourly line names only the topics the host takes.
    pub(crate) fn chain_gossip(&self, chain: &ChainConfig) -> Arc<dyn RpcBytes> {
        let shown = self.chain.topics.iter().map(|name| chain.carried().any(|t| t.name() == *name)).collect();
        Arc::new(CarriedBytes { bytes: self.chain.clone(), shown })
    }

    /// The host sent one of the delay probe's pings.
    pub(crate) fn probe_sent(&self) {
        self.probes.fetch_add(1, Ordering::Relaxed);
    }

    /// The counts so far, since the host was first built with them: every
    /// label that carried a byte.
    pub fn counts(&self) -> TrafficCounts {
        let protocols = LABELS
            .iter()
            .zip(&self.slots)
            .map(|(label, s)| (label.to_string(), s.get()))
            .filter(|(_, c)| *c != (0, 0))
            .collect();
        let mut gossip = BTreeMap::new();
        gossip.insert(DAILY_GOSSIPSUB.to_string(), self.daily.counts());
        gossip.insert(CHAIN_GOSSIPSUB.to_string(), self.chain.counts());
        TrafficCounts {
            protocols,
            gossip,
            probes: self.probes.load(Ordering::Relaxed),
            connections: self.connections.get(),
        }
    }
}

/// What one host's streams carried, read and written, as
/// [`Traffic::counts`] gives it: each a running total.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrafficCounts {
    /// Each protocol's streams, by label (one of [`LABELS`]): bytes read
    /// and written. The delay probe's pings are in "ping". A connection
    /// relayed through a peer counts twice: its streams under their own
    /// protocols, and its bytes again under "relay", on the relay's
    /// connection, whose stream carries them (with its yamux's and Noise's).
    pub protocols: BTreeMap<String, (u64, u64)>,
    /// Within [`DAILY_GOSSIPSUB`] and [`CHAIN_GOSSIPSUB`]: each of its
    /// topics' messages, by the topic's last name component, and each other
    /// part of the RPCs ([`GOSSIP_PARTS`]), read and written.
    pub gossip: BTreeMap<String, BTreeMap<String, (u64, u64)>>,
    /// The delay probe's pings sent, each [`PROBE_BYTES`] each way.
    pub probes: u64,
    /// What the connections themselves read and wrote, below the streams:
    /// yamux's frames and Noise's included, as handed to TCP, a WebSocket
    /// or a Tor stream (before Tor's cells, TLS and TCP). A relayed
    /// connection's bytes count here once, on its relay's connection; a
    /// QUIC connection's are not counted here.
    pub connections: (u64, u64),
}

/// A connection counted below its streams into [`Traffic`]'s
/// connections' bytes: what yamux and Noise read and write on it.
pub(crate) struct Tally<S> {
    inner: S,
    traffic: Option<Arc<Traffic>>,
}

impl<S> Tally<S> {
    /// `inner`, counted into `traffic` if any.
    pub(crate) fn new(inner: S, traffic: Option<Arc<Traffic>>) -> Self {
        Tally { inner, traffic }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tally<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let (Poll::Ready(Ok(n)), Some(t)) = (&r, &this.traffic) {
            t.connections.add(*n as u64, 0);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tally<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let (Poll::Ready(Ok(n)), Some(t)) = (&r, &this.traffic) {
            t.connections.add(0, *n as u64);
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}

/// The names of a gossipsub's RPC parts other than messages, in
/// [`RpcPart`]'s order, and the messages on a topic none of its names is.
pub const GOSSIP_PARTS: [&str; 8] =
    ["subscriptions", "IHAVE", "IWANT", "IDONTWANT", "GRAFT", "PRUNE", "other control", "other topics"];

/// A gossipsub's counts, part by part: its RPCs' messages on each of its
/// topics, and each other part ([`GOSSIP_PARTS`]).
pub(crate) struct GossipBytes {
    /// Its topics' last name components, this release's own; a message on
    /// another counts under "other topics".
    topics: Vec<&'static str>,
    /// The topics' slots, then [`GOSSIP_PARTS`]'.
    slots: Vec<Slot>,
}

impl GossipBytes {
    fn new(topics: Vec<&'static str>) -> Self {
        let slots = (0..topics.len() + GOSSIP_PARTS.len()).map(|_| Slot::default()).collect();
        GossipBytes { topics, slots }
    }

    /// The slot of `part`, on `topic` for a message.
    fn slot(&self, part: RpcPart, topic: &str) -> usize {
        let n = self.topics.len();
        match part {
            RpcPart::Message => {
                let name = topic.rsplit('/').next().unwrap_or(topic);
                self.topics.iter().position(|t| *t == name).unwrap_or(n + 7)
            }
            RpcPart::Subscription => n,
            RpcPart::IHave => n + 1,
            RpcPart::IWant => n + 2,
            RpcPart::IDontWant => n + 3,
            RpcPart::Graft => n + 4,
            RpcPart::Prune => n + 5,
            RpcPart::Other => n + 6,
        }
    }

    fn counts(&self) -> BTreeMap<String, (u64, u64)> {
        let names = self.topics.iter().copied().chain(GOSSIP_PARTS);
        names.zip(&self.slots).map(|(name, s)| (name.to_string(), s.get())).filter(|(_, c)| *c != (0, 0)).collect()
    }

    /// `bytes` sent or received, into slot `at`.
    fn add(&self, sent: bool, at: usize, bytes: usize) {
        let s = &self.slots[at];
        if sent {
            s.add(0, bytes as u64);
        } else {
            s.add(bytes as u64, 0);
        }
    }
}

impl RpcBytes for GossipBytes {
    fn count(&self, sent: bool, part: RpcPart, topic: &str, bytes: usize) {
        self.add(sent, self.slot(part, topic), bytes);
    }
}

/// The chain gossipsub's counts as one host adds to them
/// ([`Traffic::chain_gossip`]): a message on a topic of the list the host
/// doesn't carry goes to "other topics".
struct CarriedBytes {
    bytes: Arc<GossipBytes>,
    /// For each of the list's topics, whether the host carries it.
    shown: Vec<bool>,
}

impl RpcBytes for CarriedBytes {
    fn count(&self, sent: bool, part: RpcPart, topic: &str, bytes: usize) {
        let at = self.bytes.slot(part, topic);
        let other_topics = self.bytes.topics.len() + GOSSIP_PARTS.len() - 1;
        let at = if self.shown.get(at) == Some(&false) { other_topics } else { at };
        self.bytes.add(sent, at, bytes);
    }
}

/// The transport's muxer with every stream counted ([`Counted`]).
pub(crate) struct CountingMuxer {
    inner: StreamMuxerBox,
    traffic: Arc<Traffic>,
}

impl CountingMuxer {
    pub(crate) fn new(inner: StreamMuxerBox, traffic: Arc<Traffic>) -> Self {
        CountingMuxer { inner, traffic }
    }
}

impl StreamMuxer for CountingMuxer {
    type Substream = Counted<SubstreamBox>;
    type Error = io::Error;

    fn poll_inbound(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_inbound(cx).map_ok(|s| Counted::new(s, false, this.traffic.clone()))
    }

    fn poll_outbound(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<Self::Substream, Self::Error>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_outbound(cx).map_ok(|s| Counted::new(s, true, this.traffic.clone()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<StreamMuxerEvent, Self::Error>> {
        Pin::new(&mut self.get_mut().inner).poll(cx)
    }
}

/// A stream counted under its protocol's label. On a stream this side
/// opened, the label is the protocol this side proposed that the peer's
/// answer echoes; on one the peer opened, the one this side's own answer
/// names. Until it settles, the bytes wait in `early`, and the
/// negotiation's bytes in `ours` (written) and `theirs` (read).
pub(crate) struct Counted<S> {
    inner: S,
    traffic: Arc<Traffic>,
    /// The label's slot, once it settled.
    slot: Option<usize>,
    /// This side opened the stream.
    opened: bool,
    /// The bytes read and written before the label settled.
    early: (u64, u64),
    /// The negotiation's bytes this side wrote, and those it read, while
    /// the label hasn't settled: at most [`SNIFF_MAX`] each.
    ours: Vec<u8>,
    theirs: Vec<u8>,
}

impl<S> Counted<S> {
    pub(crate) fn new(inner: S, opened: bool, traffic: Arc<Traffic>) -> Self {
        Counted { inner, traffic, slot: None, opened, early: (0, 0), ours: Vec::new(), theirs: Vec::new() }
    }

    /// `read` bytes came, or `written` went (their bytes `bytes`).
    fn count(&mut self, read: u64, written: u64, bytes: &[u8]) {
        if let Some(slot) = self.slot {
            self.traffic.slots[slot].add(read, written);
            return;
        }
        self.early.0 += read;
        self.early.1 += written;
        let into = if read > 0 { &mut self.theirs } else { &mut self.ours };
        let room = SNIFF_MAX.saturating_sub(into.len());
        into.extend_from_slice(&bytes[..bytes.len().min(room)]);
        let label = match self.settled() {
            Taken::More if self.answer().len() < SNIFF_MAX => return,
            Taken::Protocol(label) => label,
            Taken::More | Taken::Not => UNRECOGNISED,
        };
        let slot = slot_of(label);
        self.traffic.slots[slot].add(self.early.0, self.early.1);
        self.slot = Some(slot);
        self.early = (0, 0);
        self.ours = Vec::new();
        self.theirs = Vec::new();
    }

    /// The negotiation's answer so far: the peer's on a stream this side
    /// opened, this side's own on one the peer opened.
    fn answer(&self) -> &[u8] {
        if self.opened {
            &self.theirs
        } else {
            &self.ours
        }
    }

    /// The label so far: the first protocol the answer takes, on a stream
    /// this side opened only if this side proposed it.
    fn settled(&self) -> Taken<&'static str> {
        match taken(self.answer()) {
            Taken::Protocol(p) if !self.opened || proposed(&self.ours).any(|ours| ours == p.as_bytes()) => {
                Taken::Protocol(label_of(p))
            }
            Taken::Protocol(_) | Taken::Not => Taken::Not,
            Taken::More => Taken::More,
        }
    }
}

impl<S> Drop for Counted<S> {
    fn drop(&mut self) {
        if self.slot.is_none() && self.early != (0, 0) {
            self.traffic.slots[slot_of(NOT_NEGOTIATED)].add(self.early.0, self.early.1);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            if *n > 0 {
                this.count(*n as u64, 0, &buf[..*n]);
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            if *n > 0 {
                this.count(0, *n as u64, &buf[..*n]);
            }
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}

/// What a negotiation's answer says so far.
#[derive(Debug, PartialEq, Eq)]
enum Taken<P> {
    /// Not enough bytes yet.
    More,
    /// It took this protocol.
    Protocol(P),
    /// Its bytes aren't multistream-select's, or on a stream this side
    /// opened, it took a protocol this side never proposed.
    Not,
}

/// The header multistream-select's messages start with.
const HEADER: &[u8] = b"/multistream/1.0.0";

/// multistream-select's messages at the start of `buf`, in order, as far as
/// they go whole: each an unsigned varint length and a line ending in a
/// newline, given without it. An `Err` where the bytes can't be one, and
/// nothing after it.
fn messages(buf: &[u8]) -> impl Iterator<Item = Result<&[u8], ()>> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at > buf.len() {
            return None;
        }
        let (len, used) = varint(&buf[at..])?;
        let end = len.map(|len| at + used + len);
        let line = match end {
            Some(end) if end > buf.len() => return None,
            Some(end) => buf[at + used..end].strip_suffix(b"\n"),
            None => None,
        };
        // Past the end once a message can't be one, so nothing follows it.
        at = end.filter(|_| line.is_some()).unwrap_or(buf.len() + 1);
        Some(line.ok_or(()))
    })
}

/// The first protocol an answer in `buf` takes, its header and refusals
/// (`na`) passed over: a line that starts with a slash, in UTF-8.
fn taken(buf: &[u8]) -> Taken<&str> {
    for m in messages(buf) {
        match m {
            Ok(HEADER | b"na") => continue,
            Ok(line) if line.first() == Some(&b'/') => {
                return std::str::from_utf8(line).map_or(Taken::Not, Taken::Protocol);
            }
            _ => return Taken::Not,
        }
    }
    Taken::More
}

/// The protocols this side proposed in `buf`, up to the first bytes that
/// aren't a message.
fn proposed(buf: &[u8]) -> impl Iterator<Item = &[u8]> {
    messages(buf).map_while(Result::ok).filter(|line| line.first() == Some(&b'/') && *line != HEADER)
}

/// An unsigned varint at the start of `buf` and the bytes it took: `None`
/// while it may go on past `buf`'s end; a value of `None` past 2 bytes
/// (more than any line multistream-select sends).
fn varint(buf: &[u8]) -> Option<(Option<usize>, usize)> {
    let mut value = 0usize;
    for (i, b) in buf.iter().enumerate() {
        if i >= 2 {
            return Some((None, i));
        }
        value |= usize::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return Some((Some(value), i + 1));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use futures::{AsyncReadExt, AsyncWriteExt};

    fn msg(line: &str) -> Vec<u8> {
        let mut out = vec![u8::try_from(line.len() + 1).unwrap()];
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
        out
    }

    fn header() -> Vec<u8> {
        msg("/multistream/1.0.0")
    }

    /// Every label is one of this release's names, and anything else, a
    /// peer's text among it, is "other".
    #[test]
    fn labels_come_from_a_fixed_list() {
        let tagged = |s: &str| format!("/6529/validator/1/0123456789abcdef/{s}");
        let cases: Vec<(String, &str)> = vec![
            ("/meshsub/1.3.0".into(), "gossipsub"),
            ("/meshsub/1.1.0".into(), "gossipsub"),
            (tagged("chain-gossip/1.2"), "chain gossipsub"),
            (tagged("chain-gossip/1.3"), "chain gossipsub"),
            (tagged("chain-votes"), "chain-votes"),
            (tagged("chain-home-block"), "chain-home-block"),
            (tagged("chain-keep"), "chain-keep"),
            (tagged("chain-blocks"), "chain-blocks"),
            (tagged("chain-status"), "chain-status"),
            (tagged("chain-tdh-lists"), "chain-tdh-lists"),
            ("/6529/validator/1/sync/history".into(), "sync/history"),
            ("/6529/validator/1/sync/votes".into(), "sync/votes"),
            ("/6529/validator/1/peers".into(), "/peers"),
            ("/6529/validator/1/kad".into(), "kad"),
            ("/ipfs/ping/1.0.0".into(), "ping"),
            ("/ipfs/id/1.0.0".into(), "identify"),
            ("/ipfs/id/push/1.0.0".into(), "identify"),
            ("/libp2p/circuit/relay/0.2.0/hop".into(), "relay"),
            // Anything else: a made-up name, a peer's text under our
            // prefix, a bad tag, control characters, an address.
            ("/meshsub/9.9.9".into(), OTHER),
            ("/6529/validator/1/sync/evil\x1b[31m".into(), OTHER),
            ("/6529/validator/1/sync/votes\nINFO forged line".into(), OTHER),
            ("/6529/validator/1/0123456789abcdeg/chain-votes".into(), OTHER),
            (tagged("chain-votes/../x"), OTHER),
            (tagged("203.0.113.7"), OTHER),
            ("/203.0.113.7/12D3KooWPeer".into(), OTHER),
        ];
        for (protocol, label) in &cases {
            assert_eq!(label_of(protocol), *label, "{protocol:?}");
        }
        for l in LABELS {
            assert!(l.bytes().all(|b| b.is_ascii_graphic() || b == b' '), "{l:?}");
        }
        assert_eq!(slot_of("not on the list"), slot_of(OTHER));
    }

    /// Each of this release's protocols has a label of its own.
    #[test]
    fn our_protocols_each_have_a_label() {
        use libp2p::{autonat, dcutr, identify, relay};
        let tag = crate::chain::ChainTag([0xab; 8]);
        let mut ours: Vec<String> = SyncProtocol::ALL.iter().map(|p| p.name().to_string()).collect();
        ours.extend(ChainProtocol::ALL.iter().map(|p| p.full_name(&tag)));
        ours.extend(
            [
                crate::chain::votes::votes_protocol(&tag),
                crate::chain::home_block::home_block_protocol(&tag),
                crate::chain::keep::keep_protocol(&tag),
                crate::pinger::PROTOCOL_NAME,
                identify::PROTOCOL_NAME,
                identify::PUSH_PROTOCOL_NAME,
                relay::HOP_PROTOCOL_NAME,
                relay::STOP_PROTOCOL_NAME,
                autonat::DEFAULT_PROTOCOL_NAME,
                dcutr::PROTOCOL_NAME,
            ]
            .iter()
            .map(|p| p.to_string()),
        );
        let chain = crate::chain::ChainConfig::new(tag, crate::chain::ChainBudget::home_onion());
        ours.push(chain.gossip_protocol());
        ours.push(KAD_PROTOCOL.to_string());
        for p in &ours {
            assert_ne!(label_of(p), OTHER, "{p}");
            assert!(LABELS.contains(&label_of(p)), "{p}");
        }
        // The chain's gossip under any version: a later wire takes a new one.
        let protocol = chain.gossip_protocol();
        assert_eq!(label_of(&protocol), CHAIN_GOSSIPSUB);
        let (stem, _) = protocol.rsplit_once('/').expect("a versioned protocol");
        assert!(stem.ends_with("/chain-gossip"), "{stem}");
        for version in ["1.3", "2.0"] {
            assert_eq!(label_of(&format!("{stem}/{version}")), CHAIN_GOSSIPSUB, "{version}");
        }
    }

    #[test]
    fn the_answer_names_the_protocol() {
        let ping = msg("/ipfs/ping/1.0.0");
        let both: Vec<u8> = [header(), ping.clone()].concat();
        assert_eq!(taken(&both), Taken::Protocol("/ipfs/ping/1.0.0"));
        assert_eq!(taken(&both[..both.len() - 1]), Taken::More, "a line cut short");
        assert_eq!(taken(&header()), Taken::More, "the header alone");
        let refused: Vec<u8> = [header(), msg("na"), ping.clone(), b"\x02ab".to_vec()].concat();
        assert_eq!(taken(&refused), Taken::Protocol("/ipfs/ping/1.0.0"), "after a refusal, data after it");
        assert_eq!(taken(b"\x02ab"), Taken::Not, "a whole message with no newline");
        assert_eq!(taken(b"\x03ab"), Taken::More, "a message cut short");
        assert_eq!(taken(&[0xff, 0xff, 0x01]), Taken::Not, "a length past two bytes");
        assert_eq!(taken(&[header(), msg("ls")].concat()), Taken::Not, "not a protocol");
        assert_eq!(taken(&[header(), vec![3, b'/', 0xff, b'\n']].concat()), Taken::Not, "not UTF-8");
        assert_eq!(taken(&[]), Taken::More);
        let ours: Vec<u8> = [header(), msg("/a"), msg("na"), msg("/b"), b"\x02ab".to_vec(), msg("/c")].concat();
        assert_eq!(proposed(&ours).collect::<Vec<_>>(), vec![&b"/a"[..], b"/b"], "up to the first non-message");
    }

    /// A stream's far end in a test: the peer's bytes to read, and what
    /// this side wrote.
    struct Pipe {
        from_peer: futures::io::Cursor<Vec<u8>>,
        to_peer: Vec<u8>,
    }

    impl Pipe {
        fn counted(from_peer: Vec<u8>, opened: bool, traffic: &Arc<Traffic>) -> Counted<Pipe> {
            let pipe = Pipe { from_peer: futures::io::Cursor::new(from_peer), to_peer: Vec::new() };
            Counted::new(pipe, opened, traffic.clone())
        }
    }

    impl AsyncRead for Pipe {
        fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().from_peer).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for Pipe {
        fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            self.get_mut().to_peer.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// Reads `n` of the peer's bytes on `s`, or all that are left.
    fn read(s: &mut Counted<Pipe>, n: Option<usize>) {
        block_on(async {
            match n {
                Some(n) => s.read_exact(&mut vec![0; n]).await.unwrap(),
                None => {
                    s.read_to_end(&mut Vec::new()).await.unwrap();
                }
            }
        });
    }

    fn write(s: &mut Counted<Pipe>, bytes: &[u8]) {
        block_on(s.write_all(bytes)).unwrap();
    }

    /// A stream this side opened counts under the protocol it proposed once
    /// the peer's answer echoes it, its negotiation's bytes with it; one the
    /// peer opened under the one this side's answer names. One that closes
    /// first counts as not negotiated.
    #[test]
    fn a_stream_counts_under_its_protocol() {
        fn len(b: &[u8]) -> u64 {
            b.len() as u64
        }
        let traffic = Traffic::new();
        // Opened here: our proposal out, the echo and 32 bytes in, 32 out.
        let proposal: Vec<u8> = [header(), msg("/ipfs/ping/1.0.0")].concat();
        let peer: Vec<u8> = [proposal.clone(), vec![7; 32]].concat();
        let mut s = Pipe::counted(peer.clone(), true, &traffic);
        write(&mut s, &proposal);
        read(&mut s, None);
        write(&mut s, &[1; 32]);
        let c = traffic.counts();
        assert_eq!(c.protocols.get("ping"), Some(&(len(&peer), len(&proposal) + 32)), "{c:?}");
        // Opened here, the first proposal refused: the second counts.
        let first: Vec<u8> = [header(), msg("/meshsub/1.3.0")].concat();
        let refused: Vec<u8> = [header(), msg("na")].concat();
        let peer: Vec<u8> = [refused.clone(), msg("/meshsub/1.2.0"), vec![5; 10]].concat();
        let mut s = Pipe::counted(peer.clone(), true, &traffic);
        write(&mut s, &first);
        read(&mut s, Some(refused.len()));
        write(&mut s, &msg("/meshsub/1.2.0"));
        read(&mut s, None);
        let c = traffic.counts();
        assert_eq!(c.protocols.get(DAILY_GOSSIPSUB), Some(&(len(&peer), len(&first) + len(&msg("/meshsub/1.2.0")))));
        // Opened by the peer: its proposal in, our answer out.
        let theirs: Vec<u8> = [header(), msg("/6529/validator/1/sync/votes")].concat();
        let mut s = Pipe::counted(theirs.clone(), false, &traffic);
        read(&mut s, None);
        write(&mut s, &theirs);
        write(&mut s, &[2; 100]);
        let c = traffic.counts();
        assert_eq!(c.protocols.get("sync/votes"), Some(&(len(&theirs), len(&theirs) + 100)));
        // Closed before it settled.
        let mut s = Pipe::counted(Vec::new(), true, &traffic);
        write(&mut s, &proposal);
        drop(s);
        assert_eq!(traffic.counts().protocols.get(NOT_NEGOTIATED), Some(&(0, len(&proposal))));
    }

    /// The peer's answer never names the label: one that takes a protocol
    /// this side never proposed counts as unrecognised, whatever it says,
    /// control characters and a forged log line among it.
    #[test]
    fn a_peers_answer_never_names_the_label() {
        for answer in [
            "/6529/validator/1/sync/votes",
            "/x\x1b[31mred\x1b[0m",
            "/ipfs/ping/1.0.0\r\n2026-11-23T00:00:00Z INFO forged",
            "/ipfs/ping/1.0.0\x00",
        ] {
            let traffic = Traffic::new();
            let proposal: Vec<u8> = [header(), msg("/ipfs/ping/1.0.0")].concat();
            let peer: Vec<u8> = [header(), msg(answer), vec![9; 40]].concat();
            let mut s = Pipe::counted(peer.clone(), true, &traffic);
            write(&mut s, &proposal);
            read(&mut s, None);
            let c = traffic.counts();
            let labels: Vec<&str> = c.protocols.keys().map(String::as_str).collect();
            assert_eq!(labels, vec![UNRECOGNISED], "{answer:?}: {c:?}");
            assert_eq!(c.protocols[UNRECOGNISED], (peer.len() as u64, proposal.len() as u64));
        }
        // A peer that answers before this side proposed anything.
        let traffic = Traffic::new();
        let mut s = Pipe::counted([header(), msg("/ipfs/ping/1.0.0")].concat(), true, &traffic);
        read(&mut s, None);
        drop(s);
        assert_eq!(traffic.counts().protocols.keys().collect::<Vec<_>>(), vec![UNRECOGNISED]);
    }

    #[test]
    fn gossip_parts_count_by_topic_and_kind() {
        let traffic = Traffic::new();
        let daily = traffic.daily_gossip();
        daily.count(false, RpcPart::Message, "/6529/validator/1/305a60a8/votes", 300);
        daily.count(true, RpcPart::Message, "/6529/validator/1/305a60a8/votes", 200);
        daily.count(false, RpcPart::Message, "/made/up/topic\x1b[0m", 50);
        daily.count(true, RpcPart::IHave, "/6529/validator/1/305a60a8/certs", 40);
        let chain = traffic.chain_gossip(&chain_config());
        chain.count(false, RpcPart::Message, "/6529/validator/1/0123456789abcdef/chain-block", 900);
        chain.count(false, RpcPart::Graft, "/6529/validator/1/0123456789abcdef/chain-block", 10);
        traffic.probe_sent();
        let c = traffic.counts();
        let d = &c.gossip[DAILY_GOSSIPSUB];
        assert_eq!(d.get("votes"), Some(&(300, 200)));
        assert_eq!(d.get("other topics"), Some(&(50, 0)));
        assert_eq!(d.get("IHAVE"), Some(&(0, 40)));
        assert_eq!(d.len(), 3, "{d:?}");
        let ch = &c.gossip[CHAIN_GOSSIPSUB];
        assert_eq!((ch.get("chain-block"), ch.get("GRAFT")), (Some(&(900, 0)), Some(&(10, 0))));
        assert_eq!(c.probes, 1);
    }

    /// A release host's chain config: chain-champion-keys not carried.
    fn chain_config() -> ChainConfig {
        ChainConfig::new(crate::chain::ChainTag([0; 8]), crate::chain::ChainBudget::home_onion())
    }

    /// chain-champion-keys is named only on a host that carries it, a
    /// devnet's: elsewhere a peer's messages on it count under "other
    /// topics", as a topic of no release does, and the hourly line never
    /// names it. The two hosts' counts add up in the one table.
    #[test]
    fn the_champion_topic_is_named_only_where_carried() {
        let champion = "/6529/validator/1/0123456789abcdef/chain-champion-keys";
        let tx = "/6529/validator/1/0123456789abcdef/chain-tx";
        let traffic = Traffic::new();
        let release = traffic.chain_gossip(&chain_config());
        release.count(false, RpcPart::Message, champion, 70);
        release.count(true, RpcPart::Message, tx, 30);
        let ch = &traffic.counts().gossip[CHAIN_GOSSIPSUB];
        assert_eq!((ch.get("other topics"), ch.get("chain-tx")), (Some(&(70, 0)), Some(&(0, 30))), "{ch:?}");
        assert!(!ch.contains_key("chain-champion-keys"), "{ch:?}");
        let devnet = traffic.chain_gossip(&chain_config().with_champion_keys());
        devnet.count(false, RpcPart::Message, champion, 5);
        devnet.count(true, RpcPart::Message, tx, 1);
        let ch = &traffic.counts().gossip[CHAIN_GOSSIPSUB];
        assert_eq!(ch.get("chain-champion-keys"), Some(&(5, 0)), "{ch:?}");
        assert_eq!((ch.get("other topics"), ch.get("chain-tx")), (Some(&(70, 0)), Some(&(0, 31))), "{ch:?}");
    }
}
