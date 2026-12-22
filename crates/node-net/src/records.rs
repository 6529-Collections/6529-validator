//! Signed peer records and the `/peers` wire (the peer-to-peer release,
//! step 2).
//!
//! A peer record says where a host that takes connections can be reached:
//! a home's onion host, a rack, a relay. Its host signs it with its stable
//! libp2p identity, so whoever hands it on can't change it. A home's
//! session host has no record and never signs one.
//!
//! **The record** (CE, P28 §2.6; schema 0x5320, version 1), every field
//! fixed and in this order, nothing optional:
//!
//! | Field | Encoding | |
//! | --- | --- | --- |
//! | schema, version | `uint16 0x5320`, `uint16 1` | |
//! | `networkId` | `bytes32` | The chain's |
//! | `peerKey` | `bytes32` | The host's Ed25519 public key; the peer ID is its identity hash |
//! | `state` | `uint8` | 1 open, 2 full (at its inbound cap), 3 unreachable |
//! | `roles` | `uint8` | Bit 0 relay, bit 1 archive; no other bit. 0 at home |
//! | `seq` | `uint64` | Rises with each record the host makes |
//! | `expires` | `uint64` | Protocol time, a multiple of 600 s, at most 6 h ahead |
//! | `addrs` | `uint8` count (1 or 2), each `bytes` (at most 64) | Multiaddrs, without `/p2p` |
//! | `sig` | `bytes64` | Ed25519 over [`SIGN_TAG`] `‖ networkId ‖` the record before `sig` |
//!
//! **What a record never holds:** an account, a key ID or a key statement;
//! the session host's identity; the release; an IP address at home, or a
//! private, loopback or local one anywhere; a time finer than 10 minutes.
//! The fields above are all there is.
//!
//! **`/6529/validator/1/peers`**: the request is `uint16 0x5321, uint16 1`
//! and nothing else; the answer is `0x5322 PeersAnswer { list<bytes>
//! records (<= 32) }` or `0x5323 PeersRefused {}`, which says nothing of
//! why. These schemas are this crate's, outside P53 §7.1's ranges.
//!
//! [`verify`] is the one check of a received record, pure, with vectors in
//! `vectors/sm/peer_record`.

use p2p::identity::{ed25519, Keypair, PublicKey};
use p2p::multiaddr::Protocol;
use p2p::{Multiaddr, PeerId};
use protocol::ce::{CeError, Reader, Writer};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

/// The record's rules, as the vectors name them.
pub const VERSION: u32 = 1;
/// The record's schema.
pub const PEER_RECORD: u16 = 0x5320;
/// The `/peers` request's schema.
pub const PEERS_REQUEST: u16 = 0x5321;
/// The `/peers` answer's schema.
pub const PEERS_ANSWER: u16 = 0x5322;
/// The `/peers` refusal's schema.
pub const PEERS_REFUSED: u16 = 0x5323;
/// The schema version of the record, the request and the answers.
pub const SCHEMA_VERSION: u16 = 1;

/// What a record's signature starts with: no other message this key signs
/// (libp2p's Noise handshake, its own signed records) starts with it.
pub const SIGN_TAG: &[u8] = b"6529/validator/1/peer-record";

/// The grid of a record's times, in seconds: no record says the time to
/// better than 10 minutes.
pub const GRID: u64 = 600;
/// How far ahead a record may expire, in seconds.
pub const MAX_AHEAD: u64 = 6 * 3600;
/// Addresses a record holds, at most.
pub const MAX_ADDRS: usize = 2;
/// The longest address, in bytes: an onion address is 39.
pub const ADDR_MAX_BYTES: usize = 64;
/// The longest record, in bytes.
pub const RECORD_MAX_BYTES: usize = 4 + 32 + 32 + 1 + 1 + 8 + 8 + 1 + MAX_ADDRS * (4 + ADDR_MAX_BYTES) + 64;
/// Records one answer holds, at most: a relay's.
pub const ANSWER_MAX_RECORDS: usize = 32;

const ROLE_RELAY: u8 = 0x01;
const ROLE_ARCHIVE: u8 = 0x02;

/// What a host says of itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordState {
    /// It takes connections.
    Open,
    /// It is at its inbound cap.
    Full,
    /// Its onion service is in trouble, or it has no address now: this
    /// record supersedes the last one.
    Unreachable,
}

impl RecordState {
    fn code(self) -> u8 {
        match self {
            RecordState::Open => 1,
            RecordState::Full => 2,
            RecordState::Unreachable => 3,
        }
    }

    fn of(code: u8) -> Result<Self, CeError> {
        match code {
            1 => Ok(RecordState::Open),
            2 => Ok(RecordState::Full),
            3 => Ok(RecordState::Unreachable),
            _ => Err(CeError::BadEnum("record state")),
        }
    }
}

/// A rack's or a relay's hints; none at home.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roles {
    /// It introduces new validators: it takes connections at a public
    /// address and answers `/peers` with up to 32 records.
    pub relay: bool,
    /// It keeps the chain's history to serve.
    pub archive: bool,
}

impl Roles {
    fn bits(self) -> u8 {
        (if self.relay { ROLE_RELAY } else { 0 }) | (if self.archive { ROLE_ARCHIVE } else { 0 })
    }

    fn of(bits: u8) -> Result<Self, CeError> {
        if bits & !(ROLE_RELAY | ROLE_ARCHIVE) != 0 {
            return Err(CeError::BadEnum("record roles"));
        }
        Ok(Roles { relay: bits & ROLE_RELAY != 0, archive: bits & ROLE_ARCHIVE != 0 })
    }

    /// No role: a home's record.
    pub fn none(self) -> bool {
        !self.relay && !self.archive
    }
}

/// A signed peer record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    /// The chain's network ID.
    pub network_id: [u8; 32],
    /// The host's Ed25519 public key.
    pub key: [u8; 32],
    /// What it says of itself.
    pub state: RecordState,
    /// Its roles.
    pub roles: Roles,
    /// Its sequence number.
    pub seq: u64,
    /// When it expires, protocol time.
    pub expires: u64,
    /// Where it can be reached.
    pub addrs: Vec<Multiaddr>,
    /// The signature.
    pub sig: [u8; 64],
}

/// A record's fields before it is signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsigned {
    /// The chain's network ID.
    pub network_id: [u8; 32],
    /// What the host says of itself.
    pub state: RecordState,
    /// Its roles.
    pub roles: Roles,
    /// Its sequence number.
    pub seq: u64,
    /// When it expires, protocol time.
    pub expires: u64,
    /// Where it can be reached.
    pub addrs: Vec<Multiaddr>,
}

fn put_body(w: &mut Writer, r: &Unsigned, key: &[u8; 32]) -> Result<(), CeError> {
    if r.addrs.is_empty() || r.addrs.len() > MAX_ADDRS {
        return Err(CeError::TooLong("record addresses"));
    }
    w.u16(PEER_RECORD);
    w.u16(SCHEMA_VERSION);
    w.fixed(&r.network_id);
    w.fixed(key);
    w.u8(r.state.code());
    w.u8(r.roles.bits());
    w.u64(r.seq);
    w.u64(r.expires);
    w.u8(r.addrs.len() as u8);
    for a in &r.addrs {
        w.bytes(&a.to_vec(), ADDR_MAX_BYTES, "record address")?;
    }
    Ok(())
}

/// The bytes a record's signature covers: [`SIGN_TAG`], the network ID,
/// then the record up to its signature.
fn signed_message(network_id: &[u8; 32], body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGN_TAG.len() + 32 + body.len());
    m.extend_from_slice(SIGN_TAG);
    m.extend_from_slice(network_id);
    m.extend_from_slice(body);
    m
}

impl PeerRecord {
    /// Signs `r` with `key`, an Ed25519 identity: the record and its bytes.
    ///
    /// # Errors
    ///
    /// A key of another kind; addresses out of bounds.
    pub fn sign(r: &Unsigned, key: &Keypair) -> Result<(PeerRecord, Vec<u8>), String> {
        let ed = key.clone().try_into_ed25519().map_err(|_| "a peer record needs an Ed25519 identity".to_string())?;
        let public = ed.public().to_bytes();
        let mut w = Writer::new();
        put_body(&mut w, r, &public).map_err(|e| format!("peer record: {e}"))?;
        let body = w.into_bytes();
        let sig: [u8; 64] = ed
            .sign(&signed_message(&r.network_id, &body))
            .try_into()
            .map_err(|_| "an Ed25519 signature".to_string())?;
        let mut bytes = body;
        bytes.extend_from_slice(&sig);
        let record = PeerRecord {
            network_id: r.network_id,
            key: public,
            state: r.state,
            roles: r.roles,
            seq: r.seq,
            expires: r.expires,
            addrs: r.addrs.clone(),
            sig,
        };
        Ok((record, bytes))
    }

    /// Decodes a record's bytes: its form only. [`verify`] checks the rest.
    ///
    /// # Errors
    ///
    /// Anything but one record of this schema and version, with a known
    /// state, known roles, one or two addresses that parse and re-encode to
    /// their bytes, and nothing after the signature.
    pub fn decode(bytes: &[u8]) -> Result<PeerRecord, CeError> {
        if bytes.len() > RECORD_MAX_BYTES {
            return Err(CeError::TooLarge { max: RECORD_MAX_BYTES, got: bytes.len() });
        }
        let mut r = Reader::new(bytes);
        let id = r.u16()?;
        if id != PEER_RECORD {
            return Err(CeError::WrongSchema { expected: PEER_RECORD, got: id });
        }
        let v = r.u16()?;
        if v != SCHEMA_VERSION {
            return Err(CeError::UnknownVersion(v));
        }
        let network_id = r.fixed::<32>()?;
        let key = r.fixed::<32>()?;
        let state = RecordState::of(r.u8()?)?;
        let roles = Roles::of(r.u8()?)?;
        let seq = r.u64()?;
        let expires = r.u64()?;
        let n = usize::from(r.u8()?);
        if n == 0 || n > MAX_ADDRS {
            return Err(CeError::Invalid("record address count"));
        }
        let mut addrs = Vec::with_capacity(n);
        for _ in 0..n {
            let raw = r.bytes(ADDR_MAX_BYTES, "record address")?;
            let a = Multiaddr::try_from(raw.to_vec()).map_err(|_| CeError::Invalid("record address"))?;
            if a.to_vec() != raw {
                return Err(CeError::Invalid("record address"));
            }
            addrs.push(a);
        }
        let sig = r.fixed::<64>()?;
        r.finish()?;
        Ok(PeerRecord { network_id, key, state, roles, seq, expires, addrs, sig })
    }

    /// The record's bytes.
    ///
    /// # Errors
    ///
    /// Addresses out of bounds.
    pub fn encode(&self) -> Result<Vec<u8>, CeError> {
        let mut w = Writer::new();
        put_body(&mut w, &self.unsigned(), &self.key)?;
        w.fixed(&self.sig);
        Ok(w.into_bytes())
    }

    fn unsigned(&self) -> Unsigned {
        Unsigned {
            network_id: self.network_id,
            state: self.state,
            roles: self.roles,
            seq: self.seq,
            expires: self.expires,
            addrs: self.addrs.clone(),
        }
    }

    /// The host's peer ID, if its key is an Ed25519 point.
    pub fn peer_id(&self) -> Option<PeerId> {
        ed25519::PublicKey::try_from_bytes(&self.key).ok().map(|k| PublicKey::from(k).to_peer_id())
    }

    fn signature_ok(&self) -> bool {
        let Ok(key) = ed25519::PublicKey::try_from_bytes(&self.key) else { return false };
        let mut w = Writer::new();
        if put_body(&mut w, &self.unsigned(), &self.key).is_err() {
            return false;
        }
        key.verify(&signed_message(&self.network_id, &w.into_bytes()), &self.sig)
    }
}

/// Why a received record is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// It doesn't decode as a record.
    Malformed,
    /// Another chain's.
    WrongNetwork,
    /// Its signature doesn't check against its key, or its key is no
    /// Ed25519 point.
    BadSignature,
    /// An address of a form no record holds: a private, loopback, local or
    /// reserved IP address, a `/p2p` part, a protocol other than an onion
    /// address or an IP address with TCP or QUIC, or two of one kind.
    BadAddress,
    /// A home's record (no role) with anything but one onion address.
    NotOnion,
    /// Its expiry is not on the 10-minute grid.
    OffGrid,
    /// It expires more than 6 hours ahead.
    TooFar,
    /// It has expired.
    Expired,
    /// Its sequence number is below the record held for its peer, or equal
    /// to it with other bytes.
    SeqBack,
    /// The record held for its peer, again: neither taken nor counted
    /// against the sender.
    Same,
}

impl Refusal {
    /// Whether it counts against the peer that sent it.
    pub fn counts(self) -> bool {
        self != Refusal::Same
    }
}

/// An address a record may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrKind {
    /// `/onion3/<address>:<port>`.
    Onion,
    /// A public IP address, with TCP, or UDP and QUIC.
    Public,
}

/// What kind of address `a` is, or `None` for one no record holds.
pub fn addr_kind(a: &Multiaddr) -> Option<AddrKind> {
    let parts: Vec<Protocol> = a.iter().collect();
    match parts[..] {
        [Protocol::Onion3(ref o)] if o.port() != 0 => Some(AddrKind::Onion),
        [Protocol::Ip4(ip), Protocol::Tcp(p)] | [Protocol::Ip4(ip), Protocol::Udp(p), Protocol::QuicV1]
            if p != 0 && public_v4(ip) =>
        {
            Some(AddrKind::Public)
        }
        [Protocol::Ip6(ip), Protocol::Tcp(p)] | [Protocol::Ip6(ip), Protocol::Udp(p), Protocol::QuicV1]
            if p != 0 && public_v6(ip) =>
        {
            Some(AddrKind::Public)
        }
        _ => None,
    }
}

/// An IPv4 address on no private, loopback, link-local, shared (CGNAT),
/// benchmarking, reserved, broadcast or multicast range. The documentation
/// ranges pass: they are on no one's network.
fn public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        || o[0] >= 240)
}

/// An IPv6 address on no loopback, unique local, link-local or site-local
/// range, not multicast; one that carries an IPv4 address is judged by it.
fn public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let s = ip.segments();
    let v4 = |hi: u16, lo: u16| Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8);
    // NAT64's well-known prefix, 64:ff9b::/96.
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return public_v4(v4(s[6], s[7]));
    }
    // 6to4, 2002::/16 (RFC 3056): the IPv4 address in its next 32 bits.
    if s[0] == 0x2002 {
        return public_v4(v4(s[1], s[2]));
    }
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
        || s[..6] == [0; 6]
        // NAT64's local-use prefix, 64:ff9b:1::/48 (RFC 8215): a
        // network's own, never a public address.
        || s[..3] == [0x64, 0xff9b, 1]
        // IPv4-translated, ::ffff:0:0:0/96 (RFC 2765): not routed.
        || s[..6] == [0, 0, 0, 0, 0xffff, 0]
        // Teredo, 2001::/32 (RFC 4380), and benchmarking, 2001:2::/48
        // (RFC 5180), as IPv4's 198.18/15 is refused.
        || s[..2] == [0x2001, 0]
        || s[..3] == [0x2001, 2, 0]
        // Discard-only, 100::/64 (RFC 6666).
        || s[..4] == [0x100, 0, 0, 0])
}

/// Whether `r`'s addresses are what its roles allow: at home exactly one
/// onion address; a rack or a relay one or two, an onion address and a
/// public one at most.
fn addrs_ok(r: &PeerRecord) -> Result<(), Refusal> {
    let kinds: Vec<Option<AddrKind>> = r.addrs.iter().map(addr_kind).collect();
    if r.roles.none() {
        return if kinds == [Some(AddrKind::Onion)] { Ok(()) } else { Err(Refusal::NotOnion) };
    }
    let onions = kinds.iter().filter(|k| **k == Some(AddrKind::Onion)).count();
    let public = kinds.iter().filter(|k| **k == Some(AddrKind::Public)).count();
    if kinds.contains(&None) || onions > 1 || public > 1 {
        return Err(Refusal::BadAddress);
    }
    Ok(())
}

/// The check of a received record, at protocol time `now`, against the
/// record held for its peer (`held`: its sequence number and bytes), in
/// this order: it decodes; it is this chain's; its signature checks; its
/// addresses are allowed; it expires on the grid, within 6 hours, and not
/// yet; its sequence number is above the one held. Pure.
///
/// # Errors
///
/// The first rule it breaks ([`Refusal`]).
pub fn verify(
    bytes: &[u8],
    network_id: &[u8; 32],
    now: u64,
    held: Option<(u64, &[u8])>,
) -> Result<PeerRecord, Refusal> {
    let r = PeerRecord::decode(bytes).map_err(|_| Refusal::Malformed)?;
    if &r.network_id != network_id {
        return Err(Refusal::WrongNetwork);
    }
    if !r.signature_ok() {
        return Err(Refusal::BadSignature);
    }
    addrs_ok(&r)?;
    if r.expires % GRID != 0 {
        return Err(Refusal::OffGrid);
    }
    if r.expires > now.saturating_add(MAX_AHEAD) {
        return Err(Refusal::TooFar);
    }
    if r.expires <= now {
        return Err(Refusal::Expired);
    }
    if let Some((seq, held_bytes)) = held {
        if r.seq == seq && bytes == held_bytes {
            return Err(Refusal::Same);
        }
        if r.seq <= seq {
            return Err(Refusal::SeqBack);
        }
    }
    Ok(r)
}

/// `t` rounded down to the grid.
pub fn on_grid(t: u64) -> u64 {
    t - t % GRID
}

// -------------------------------------------------------------------- store

/// A record kept, with who gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// The record.
    pub record: PeerRecord,
    /// Its bytes, as signed.
    pub bytes: Vec<u8>,
    /// The peer that gave it.
    pub from: PeerId,
}

/// Where a record came from, which decides its bucket (design 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A peer this host dialed: handed on to others.
    Dialed,
    /// A peer that came in: kept apart, and never handed on until this
    /// host has dialed the record's own address (step 3's feelers).
    Inbound,
}

/// What [`RecordStore::take`] did with a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// Kept, for this peer.
    Stored(PeerId),
    /// About this host itself: not kept, not counted.
    Own,
    /// A record a peer that came in gave of a third peer the dialed bucket
    /// doesn't hold: verified, but not kept and not counted.
    NotKept,
    /// Refused.
    Refused(Refusal),
}

/// Records kept for step 3's address book: the newest for each peer, in
/// two buckets by where they came from.
///
/// - Records from peers this host dialed: at most [`STORE_CAP`], at most
///   [`PER_SOURCE`] from one peer.
/// - Records from peers that came in: at most [`INBOUND_CAP`], each the
///   sender's own record. None of these is handed on. A newer record a
///   peer that came in gives of a peer the dialed bucket holds replaces
///   that copy in the dialed bucket ([`RecordStore::take`]).
///
/// Past a cap, the record that expires first goes (the sender's own first,
/// past its share). An expired record is dropped. The last sequence number
/// taken of each peer is kept apart from the records ([`SEQS_KEPT`] peers,
/// never one whose record either bucket holds), so a record that goes
/// doesn't let an older one of its peer back in. A record is checked
/// against the higher of that number and the copy held, so an older record
/// never replaces a copy, from any source.
/// Refused records are counted against the peer that sent them, for step
/// 3's choice of sources; a count is forgotten an hour after its last
/// refusal, and past [`REFUSALS_KEPT`] senders the one refused longest ago
/// goes.
#[derive(Clone, Debug, Default)]
pub struct RecordStore {
    dialed: BTreeMap<PeerId, Stored>,
    inbound: BTreeMap<PeerId, Stored>,
    /// The last sequence number taken of each peer, with that record's
    /// expiry and bytes.
    seqs: BTreeMap<PeerId, (u64, u64, Vec<u8>)>,
    /// Refusals by sender: how many, and the time of the last.
    refused: BTreeMap<PeerId, (u32, u64)>,
}

/// Records kept from peers this host dialed, at most.
pub const STORE_CAP: usize = 256;
/// Records kept from peers that came in, at most (design 4.5's bucket).
pub const INBOUND_CAP: usize = 16;
/// Records kept from any one peer, in each bucket.
pub const PER_SOURCE: usize = 8;
/// Peers whose last sequence number is kept, at most.
pub const SEQS_KEPT: usize = 1024;
/// Senders whose refusals are counted, at most.
pub const REFUSALS_KEPT: usize = 256;
/// How long a sender's refusal count is kept after its last refusal, in
/// seconds.
pub const REFUSALS_FOR: u64 = 3600;

/// Puts `stored` in `bucket` for `peer`, under the caps: past `from`'s
/// share, its record that expires first goes; past `cap`, the bucket's.
fn put(bucket: &mut BTreeMap<PeerId, Stored>, cap: usize, peer: PeerId, stored: Stored) {
    bucket.remove(&peer);
    let from = stored.from;
    let theirs: Vec<(u64, PeerId)> =
        bucket.iter().filter(|(_, s)| s.from == from).map(|(p, s)| (s.record.expires, *p)).collect();
    if theirs.len() >= PER_SOURCE {
        if let Some((_, p)) = theirs.iter().min() {
            bucket.remove(p);
        }
    }
    if bucket.len() >= cap {
        let first = bucket.iter().min_by_key(|(p, s)| (s.record.expires, **p)).map(|(p, _)| *p);
        if let Some(p) = first {
            bucket.remove(&p);
        }
    }
    bucket.insert(peer, stored);
}

impl RecordStore {
    /// Records kept, both buckets.
    pub fn len(&self) -> usize {
        self.dialed.len() + self.inbound.len()
    }

    /// Whether it keeps none.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The record kept for `peer` from a peer this host dialed.
    pub fn get(&self, peer: &PeerId) -> Option<&Stored> {
        self.dialed.get(peer)
    }

    /// The record kept for `peer` from a peer that came in.
    pub fn get_inbound(&self, peer: &PeerId) -> Option<&Stored> {
        self.inbound.get(peer)
    }

    /// The records that may be handed on: those from peers this host
    /// dialed.
    pub fn iter(&self) -> impl Iterator<Item = (&PeerId, &Stored)> {
        self.dialed.iter()
    }

    /// Refusals counted against `from` and not yet forgotten.
    pub fn refused_from(&self, from: &PeerId) -> u32 {
        self.refused.get(from).map_or(0, |(n, _)| *n)
    }

    /// Counts a refusal against `from` at protocol time `now`: a record
    /// refused, or an answer that isn't one.
    pub fn refuse(&mut self, from: PeerId, now: u64) {
        self.refused.retain(|_, (_, at)| now.saturating_sub(*at) < REFUSALS_FOR);
        if !self.refused.contains_key(&from) && self.refused.len() >= REFUSALS_KEPT {
            let oldest = self.refused.iter().min_by_key(|(p, (_, at))| (*at, **p)).map(|(p, _)| *p);
            if let Some(p) = oldest {
                self.refused.remove(&p);
            }
        }
        let e = self.refused.entry(from).or_insert((0, now));
        *e = (e.0.saturating_add(1), now);
    }

    /// Checks `bytes`, a record `from` gave at protocol time `now`
    /// ([`verify`], against the higher of the last sequence number noted
    /// of its peer and the copy a bucket holds),
    /// and keeps it if it passes:
    /// - from a peer this host dialed, in the dialed bucket (an older copy
    ///   in the inbound bucket goes);
    /// - from a peer that came in: a newer record of a peer the dialed
    ///   bucket holds replaces that copy there, whoever carried it (it is
    ///   signed by its peer, so an `unreachable` record withdraws the open
    ///   one this host hands on); otherwise only the sender's own record is
    ///   kept, in the inbound bucket, and a record of a third peer is not
    ///   kept ([`Taken::NotKept`]). A peer that came in can tell this host
    ///   about itself and bring records it holds up to date, but can't
    ///   move one out of what it hands on.
    ///
    /// The same record again from a peer this host dialed moves a copy
    /// held only from a peer that came in (or no longer held) into the
    /// dialed bucket. A record about one of `own` (this host) is not kept.
    /// A refusal is counted against `from`, unless it was the same record
    /// again. A peer's last sequence number is noted only for a record
    /// kept.
    pub fn take(
        &mut self,
        from: PeerId,
        source: Source,
        bytes: &[u8],
        network_id: &[u8; 32],
        now: u64,
        own: &[PeerId],
    ) -> Taken {
        let peer = PeerRecord::decode(bytes).ok().and_then(|r| r.peer_id());
        if peer.is_some_and(|p| own.contains(&p)) {
            return Taken::Own;
        }
        self.prune(now);
        let held = peer.and_then(|p| self.held_seq(&p));
        let record = match verify(bytes, network_id, now, held) {
            Ok(r) => r,
            Err(Refusal::Same) => {
                if source == Source::Dialed {
                    if let (Some(p), Ok(record)) = (peer, PeerRecord::decode(bytes)) {
                        if !self.dialed.contains_key(&p) {
                            self.inbound.remove(&p);
                            put(&mut self.dialed, STORE_CAP, p, Stored { record, bytes: bytes.to_vec(), from });
                            return Taken::Stored(p);
                        }
                    }
                }
                return Taken::Refused(Refusal::Same);
            }
            Err(r) => {
                if r.counts() {
                    self.refuse(from, now);
                }
                return Taken::Refused(r);
            }
        };
        let Some(peer) = record.peer_id() else { return Taken::Refused(Refusal::BadSignature) };
        let (seq, expires) = (record.seq, record.expires);
        let stored = Stored { record, bytes: bytes.to_vec(), from };
        match source {
            Source::Dialed => {
                self.inbound.remove(&peer);
                put(&mut self.dialed, STORE_CAP, peer, stored);
            }
            Source::Inbound => {
                if let Some(kept) = self.dialed.get_mut(&peer) {
                    // Kept under the source the dialed copy came from: a
                    // peer that came in takes no share of the dialed bucket.
                    let was = kept.from;
                    *kept = Stored { from: was, ..stored };
                } else if peer == from {
                    put(&mut self.inbound, INBOUND_CAP, peer, stored);
                } else {
                    return Taken::NotKept;
                }
            }
        }
        self.note_seq(peer, seq, expires, bytes);
        Taken::Stored(peer)
    }

    /// What a record of `peer` is checked against: the higher of its last
    /// sequence number noted and the copy a bucket holds (the dialed one,
    /// then the inbound one), with that record's bytes.
    fn held_seq(&self, peer: &PeerId) -> Option<(u64, &[u8])> {
        let noted = self.seqs.get(peer).map(|(seq, _, b)| (*seq, b.as_slice()));
        let copy = self.dialed.get(peer).or_else(|| self.inbound.get(peer)).map(|s| (s.record.seq, s.bytes.as_slice()));
        match (noted, copy) {
            (Some(n), Some(c)) => Some(if c.0 > n.0 { c } else { n }),
            (n, c) => n.or(c),
        }
    }

    /// Notes `seq` as the last sequence number taken of `peer`, kept until
    /// the latest expiry seen of it (an older record made by a clock that
    /// went back can expire after a newer one); past [`SEQS_KEPT`] peers,
    /// the one that expires first goes, never one whose record a bucket
    /// holds (they hold 272 at most).
    fn note_seq(&mut self, peer: PeerId, seq: u64, expires: u64, bytes: &[u8]) {
        if !self.seqs.contains_key(&peer) && self.seqs.len() >= SEQS_KEPT {
            let (dialed, inbound) = (&self.dialed, &self.inbound);
            let first = self
                .seqs
                .iter()
                .filter(|(p, _)| !dialed.contains_key(p) && !inbound.contains_key(p))
                .min_by_key(|(p, (_, exp, _))| (*exp, **p))
                .map(|(p, _)| *p);
            if let Some(p) = first {
                self.seqs.remove(&p);
            }
        }
        let until = self.seqs.get(&peer).map_or(expires, |(_, e, _)| (*e).max(expires));
        self.seqs.insert(peer, (seq, until, bytes.to_vec()));
    }

    /// Drops what has expired at `now`. A peer's last sequence number goes
    /// with the latest expiry seen of it.
    pub fn prune(&mut self, now: u64) {
        self.dialed.retain(|_, s| s.record.expires > now);
        self.inbound.retain(|_, s| s.record.expires > now);
        self.seqs.retain(|_, (_, exp, _)| *exp > now);
    }
}

// --------------------------------------------------------------------- wire

/// A `/peers` answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Signed records, each as its bytes.
    Records(Vec<Vec<u8>>),
    /// Refused, with no reason given.
    Refused,
}

fn header(id: u16) -> Writer {
    let mut w = Writer::new();
    w.u16(id);
    w.u16(SCHEMA_VERSION);
    w
}

/// The `/peers` request: its header alone.
pub fn encode_request() -> Vec<u8> {
    header(PEERS_REQUEST).into_bytes()
}

/// Whether `bytes` are the `/peers` request.
pub fn is_request(bytes: &[u8]) -> bool {
    bytes == encode_request().as_slice()
}

/// Encodes an answer.
///
/// # Errors
///
/// More than [`ANSWER_MAX_RECORDS`] records, or one over
/// [`RECORD_MAX_BYTES`].
pub fn encode_answer(a: &Answer) -> Result<Vec<u8>, CeError> {
    match a {
        Answer::Refused => Ok(header(PEERS_REFUSED).into_bytes()),
        Answer::Records(rs) => {
            let mut w = header(PEERS_ANSWER);
            w.count(rs.len(), ANSWER_MAX_RECORDS, "peer records")?;
            for r in rs {
                w.bytes(r, RECORD_MAX_BYTES, "peer record")?;
            }
            Ok(w.into_bytes())
        }
    }
}

/// Decodes an answer. The records' bytes are not checked here: each goes
/// through [`verify`].
///
/// # Errors
///
/// Anything but one answer of these schemas, within its bounds.
pub fn decode_answer(bytes: &[u8]) -> Result<Answer, CeError> {
    let mut r = Reader::new(bytes);
    let id = r.u16()?;
    let v = r.u16()?;
    if v != SCHEMA_VERSION {
        return Err(CeError::UnknownVersion(v));
    }
    let a = match id {
        PEERS_REFUSED => Answer::Refused,
        PEERS_ANSWER => {
            let n = r.count(ANSWER_MAX_RECORDS, 4, "peer records")?;
            let mut rs = Vec::with_capacity(n);
            for _ in 0..n {
                rs.push(r.bytes(RECORD_MAX_BYTES, "peer record")?.to_vec());
            }
            Answer::Records(rs)
        }
        other => return Err(CeError::UnknownSchema(other)),
    };
    r.finish()?;
    Ok(a)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NID: [u8; 32] = [0x30; 32];
    /// Protocol time of the tests: a multiple of the grid, plus 7 minutes.
    const NOW: u64 = 1_794_000_000 + 420;
    const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";

    fn key(seed: u8) -> Keypair {
        Keypair::ed25519_from_bytes([seed; 32]).unwrap()
    }

    fn home(seq: u64, expires: u64) -> Unsigned {
        Unsigned {
            network_id: NID,
            state: RecordState::Open,
            roles: Roles::default(),
            seq,
            expires,
            addrs: vec![ONION.parse().unwrap()],
        }
    }

    fn good_expiry() -> u64 {
        on_grid(NOW + MAX_AHEAD - GRID)
    }

    fn signed(u: &Unsigned, k: &Keypair) -> Vec<u8> {
        PeerRecord::sign(u, k).unwrap().1
    }

    /// The record's bytes are exactly the listed fields, in order, and
    /// nothing else: the schema and version, the network, the key, the
    /// state, the roles, seq, expires, the addresses, the signature. A
    /// field added (an account, a key ID, the release, a time) would break
    /// this.
    #[test]
    fn a_records_bytes_are_exactly_its_fields() {
        let k = key(1);
        let u = Unsigned {
            network_id: NID,
            state: RecordState::Full,
            roles: Roles { relay: true, archive: false },
            seq: 0x0102_0304_0506_0708,
            expires: 1_794_021_000,
            addrs: vec![ONION.parse().unwrap(), "/ip4/198.51.100.7/tcp/4001".parse().unwrap()],
        };
        let (r, bytes) = PeerRecord::sign(&u, &k).unwrap();
        let public = k.clone().try_into_ed25519().unwrap().public().to_bytes();
        let mut want = Vec::new();
        want.extend_from_slice(&[0x53, 0x20, 0x00, 0x01]);
        want.extend_from_slice(&NID);
        want.extend_from_slice(&public);
        want.push(2);
        want.push(1);
        want.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        want.extend_from_slice(&1_794_021_000u64.to_be_bytes());
        want.push(2);
        for a in &u.addrs {
            let raw = a.to_vec();
            want.extend_from_slice(&(raw.len() as u32).to_be_bytes());
            want.extend_from_slice(&raw);
        }
        want.extend_from_slice(&r.sig);
        assert_eq!(bytes, want);
        assert_eq!(bytes.len(), 4 + 32 + 32 + 1 + 1 + 8 + 8 + 1 + (4 + 39) + (4 + 8) + 64);
        assert!(bytes.len() <= RECORD_MAX_BYTES);
        // It decodes to itself and re-encodes to its bytes; its peer ID is
        // the signer's.
        assert_eq!(PeerRecord::decode(&bytes).unwrap(), r);
        assert_eq!(r.encode().unwrap(), bytes);
        assert_eq!(r.peer_id(), Some(k.public().to_peer_id()));
        assert_eq!(verify(&bytes, &NID, NOW, None).map(|x| x.seq), Ok(u.seq));
    }

    /// Every way a record can be forged or altered is refused, and each
    /// refusal names the rule it broke.
    #[test]
    fn a_forged_or_altered_record_is_refused() {
        let k = key(2);
        let good = signed(&home(1_794_000_000, good_expiry()), &k);
        assert!(verify(&good, &NID, NOW, None).is_ok());

        // Any byte changed under the signature, or in it.
        for i in [40, 69, 70, 75, 80, 90, good.len() - 1] {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            let r = verify(&bad, &NID, NOW, None);
            assert!(matches!(r, Err(Refusal::BadSignature | Refusal::Malformed)), "byte {i}: {r:?}");
        }
        // Signed by another key than the one it names.
        let mut swapped = PeerRecord::decode(&signed(&home(1_794_000_000, good_expiry()), &key(3))).unwrap();
        swapped.key = PeerRecord::decode(&good).unwrap().key;
        assert_eq!(verify(&swapped.encode().unwrap(), &NID, NOW, None), Err(Refusal::BadSignature));
        // Another chain's.
        assert_eq!(verify(&good, &[0x31; 32], NOW, None), Err(Refusal::WrongNetwork));
        let other = Unsigned { network_id: [0x31; 32], ..home(1, good_expiry()) };
        assert_eq!(verify(&signed(&other, &k), &NID, NOW, None), Err(Refusal::WrongNetwork));

        // A home's record with an IP address, public or private, or two
        // addresses.
        for a in ["/ip4/203.0.113.9/tcp/4001", "/ip4/192.168.1.20/tcp/4001", "/ip6/::1/tcp/4001"] {
            let u = Unsigned { addrs: vec![a.parse().unwrap()], ..home(1, good_expiry()) };
            assert_eq!(verify(&signed(&u, &k), &NID, NOW, None), Err(Refusal::NotOnion), "{a}");
        }
        let two = Unsigned {
            addrs: vec![ONION.parse().unwrap(), "/ip4/203.0.113.9/tcp/4001".parse().unwrap()],
            ..home(1, good_expiry())
        };
        assert_eq!(verify(&signed(&two, &k), &NID, NOW, None), Err(Refusal::NotOnion));
        // A relay's with a private, loopback, shared or local address, a
        // `/p2p` part, two public addresses, or an unknown protocol.
        let relay = |a: &[&str]| Unsigned {
            roles: Roles { relay: true, archive: false },
            addrs: a.iter().map(|s| s.parse().unwrap()).collect(),
            ..home(1, good_expiry())
        };
        for a in [
            "/ip4/10.0.0.5/tcp/4001",
            "/ip4/127.0.0.1/tcp/4001",
            "/ip4/100.64.1.1/tcp/4001",
            "/ip4/169.254.1.1/tcp/4001",
            "/ip4/0.1.2.3/tcp/4001",
            "/ip4/240.0.0.1/tcp/4001",
            "/ip6/fd00::1/tcp/4001",
            "/ip6/fe80::1/tcp/4001",
            "/ip6/::ffff:192.168.1.1/tcp/4001",
            "/ip6/64:ff9b:1::c633:6407/tcp/4001",
            "/ip6/::ffff:0:c633:6407/tcp/4001",
            "/ip6/2002:c0a8:101::1/tcp/4001",
            "/ip6/2001:2::7/tcp/4001",
            "/ip6/100::7/tcp/4001",
            "/ip6/2001:0:c633:6407::1/tcp/4001",
            "/ip4/198.51.100.7/tcp/0",
            "/ip4/198.51.100.7/udp/4001",
            "/memory/4001",
            "/dns4/validator.example/tcp/4001",
        ] {
            assert_eq!(verify(&signed(&relay(&[a]), &k), &NID, NOW, None), Err(Refusal::BadAddress), "{a}");
        }
        let with_p2p = format!("/ip4/198.51.100.7/tcp/4001/p2p/{}", k.public().to_peer_id());
        assert_eq!(verify(&signed(&relay(&[&with_p2p]), &k), &NID, NOW, None), Err(Refusal::BadAddress));
        let two_public = relay(&["/ip4/198.51.100.7/tcp/4001", "/ip4/203.0.113.9/tcp/4001"]);
        assert_eq!(verify(&signed(&two_public, &k), &NID, NOW, None), Err(Refusal::BadAddress));
        // A relay's with an onion and a public address, or a public one
        // alone, passes.
        assert!(verify(&signed(&relay(&[ONION, "/ip4/198.51.100.7/udp/4001/quic-v1"]), &k), &NID, NOW, None).is_ok());
        assert!(verify(&signed(&relay(&["/ip6/2001:db8::7/tcp/4001"]), &k), &NID, NOW, None).is_ok());
        // 6to4 is judged by the IPv4 address inside: a public one passes.
        assert!(verify(&signed(&relay(&["/ip6/2002:c633:6407::1/tcp/4001"]), &k), &NID, NOW, None).is_ok());

        // Expiry: off the grid, too far ahead, past.
        let off = signed(&home(1, good_expiry() + 1), &k);
        assert_eq!(verify(&off, &NID, NOW, None), Err(Refusal::OffGrid));
        let far = signed(&home(1, on_grid(NOW + MAX_AHEAD) + GRID), &k);
        assert_eq!(verify(&far, &NID, NOW, None), Err(Refusal::TooFar));
        let past = signed(&home(1, on_grid(NOW)), &k);
        assert_eq!(verify(&past, &NID, NOW, None), Err(Refusal::Expired));
        // At its expiry it has expired; a second before, it hasn't.
        assert_eq!(verify(&past, &NID, on_grid(NOW), None), Err(Refusal::Expired));
        assert!(verify(&past, &NID, on_grid(NOW) - 1, None).is_ok());

        // seq going back, or the same seq with other bytes; the same record
        // again is no fault of the sender.
        let newer = signed(&home(1_794_000_001, good_expiry()), &k);
        let held = (1_794_000_001, newer.as_slice());
        assert_eq!(verify(&good, &NID, NOW, Some(held)), Err(Refusal::SeqBack));
        let full = Unsigned { state: RecordState::Full, ..home(1_794_000_001, good_expiry()) };
        assert_eq!(verify(&signed(&full, &k), &NID, NOW, Some(held)), Err(Refusal::SeqBack));
        assert_eq!(verify(&newer, &NID, NOW, Some(held)), Err(Refusal::Same));
        assert!(!Refusal::Same.counts() && Refusal::SeqBack.counts());
        assert!(verify(&newer, &NID, NOW, Some((1_794_000_000, good.as_slice()))).is_ok());

        // Bytes that are no record at all.
        for junk in [&b""[..], &[0x53, 0x20, 0, 1][..], &good[..good.len() - 1], &[good.clone(), vec![0]].concat()] {
            assert_eq!(verify(junk, &NID, NOW, None), Err(Refusal::Malformed));
        }
        let mut v2 = good.clone();
        v2[3] = 2;
        assert_eq!(verify(&v2, &NID, NOW, None), Err(Refusal::Malformed));
    }

    /// The store keeps the newest record of each peer, never one about this
    /// host, counts refusals against the sender (not the same record
    /// again), and drops expired records.
    #[test]
    fn the_store_keeps_the_newest_verified_record_of_each_peer() {
        let (relay, me) = (PeerId::random(), key(9).public().to_peer_id());
        let mut s = RecordStore::default();
        let k = key(4);
        let peer = k.public().to_peer_id();
        let a = signed(&home(10, good_expiry()), &k);
        let b = signed(&home(11, good_expiry()), &k);
        let take = |s: &mut RecordStore, r: &[u8]| s.take(relay, Source::Dialed, r, &NID, NOW, &[me]);
        assert_eq!(take(&mut s, &a), Taken::Stored(peer));
        assert_eq!(take(&mut s, &a), Taken::Refused(Refusal::Same));
        assert_eq!(s.refused_from(&relay), 0);
        assert_eq!(take(&mut s, &b), Taken::Stored(peer));
        assert_eq!(take(&mut s, &a), Taken::Refused(Refusal::SeqBack));
        assert_eq!(s.refused_from(&relay), 1);
        assert_eq!(s.get(&peer).unwrap().record.seq, 11);
        // A record about this host is not kept and not counted.
        let mine = signed(&home(12, good_expiry()), &key(9));
        assert_eq!(take(&mut s, &mine), Taken::Own);
        assert_eq!(s.refused_from(&relay), 1);
        // A forged one is counted and not kept.
        let mut forged = b.clone();
        forged[70] ^= 1;
        assert!(matches!(take(&mut s, &forged), Taken::Refused(_)));
        assert_eq!(s.refused_from(&relay), 2);
        assert_eq!(s.len(), 1);
        // Expired ones are dropped.
        s.prune(good_expiry());
        assert!(s.is_empty());
    }

    /// A key of its own for each `n`.
    fn key_n(n: u32) -> Keypair {
        let mut b = [7u8; 32];
        b[..4].copy_from_slice(&n.to_be_bytes());
        Keypair::ed25519_from_bytes(b).unwrap()
    }

    /// One sender can't fill the store: past 8 of its records, its record
    /// that expires first goes. Past 256 in all, the one that expires first
    /// goes.
    #[test]
    fn a_sender_keeps_eight_records_and_the_store_two_hundred_fifty_six() {
        let mut s = RecordStore::default();
        let src = PeerId::random();
        for n in 0..12u32 {
            let r = signed(&home(1, on_grid(NOW) + 3600 + u64::from(n) * 600), &key_n(n));
            assert!(matches!(s.take(src, Source::Dialed, &r, &NID, NOW, &[]), Taken::Stored(_)));
        }
        assert_eq!(s.len(), 8);
        let kept: Vec<bool> = (0..12).map(|n| s.get(&key_n(n).public().to_peer_id()).is_some()).collect();
        assert_eq!(kept, [false, false, false, false, true, true, true, true, true, true, true, true], "the last 8");
        // 40 senders of 8: 256 kept, those that expire last.
        let mut s = RecordStore::default();
        for src in 0..40u32 {
            let from = PeerId::random();
            for i in 0..8u32 {
                let n = 1000 + src * 8 + i;
                let r = signed(&home(1, on_grid(NOW) + 600 * (1 + u64::from(src % 30))), &key_n(n));
                assert!(matches!(s.take(from, Source::Dialed, &r, &NID, NOW, &[]), Taken::Stored(_)));
            }
        }
        assert_eq!(s.len(), 256);
        assert!(s.get(&key_n(1000).public().to_peer_id()).is_none(), "the first to expire went");
        assert!(s.get(&key_n(1000 + 39 * 8).public().to_peer_id()).is_some());
    }

    /// From peers that came in, only each sender's own record is kept, in
    /// a bucket of 16, never among those handed on; a record such a peer
    /// gives of a third peer is not kept. A newer record of the same peer
    /// from a peer this host dialed takes its place in the dialed bucket.
    #[test]
    fn records_from_peers_that_came_in_are_their_own_sixteen_at_most() {
        let mut s = RecordStore::default();
        for n in 0..20u32 {
            let k = key_n(n);
            let r = signed(&home(1, good_expiry()), &k);
            let from = k.public().to_peer_id();
            assert!(matches!(s.take(from, Source::Inbound, &r, &NID, NOW, &[]), Taken::Stored(_)));
        }
        assert_eq!(s.len(), 16);
        assert_eq!(s.iter().count(), 0, "none is handed on");
        let third = signed(&home(1, good_expiry()), &key_n(99));
        assert_eq!(s.take(key_n(19).public().to_peer_id(), Source::Inbound, &third, &NID, NOW, &[]), Taken::NotKept);
        assert!(s.get_inbound(&key_n(99).public().to_peer_id()).is_none());
        assert_eq!(s.refused_from(&key_n(19).public().to_peer_id()), 0, "not counted");
        let p = key_n(19).public().to_peer_id();
        assert!(s.get_inbound(&p).is_some());
        let newer = signed(&home(2, good_expiry()), &key_n(19));
        assert!(matches!(s.take(PeerId::random(), Source::Dialed, &newer, &NID, NOW, &[]), Taken::Stored(_)));
        assert!(s.get_inbound(&p).is_none() && s.get(&p).is_some());
    }

    /// A peer that came in can't move a record out of what this host hands
    /// on (the second review's N-H1). R1 holds R2's record from R2, which it
    /// dialed. A newer copy carried by a peer that came in replaces it in
    /// the dialed bucket, under R2 as its source; R2 giving the same record
    /// again changes nothing; an `unreachable` record carried in withdraws
    /// the open one R1 hands on. A record held only from a peer that came
    /// in moves to the dialed bucket when a peer this host dialed gives the
    /// same record.
    #[test]
    fn a_peer_that_came_in_cant_take_a_record_out_of_the_answers() {
        let mut s = RecordStore::default();
        let k2 = key_n(200);
        let r2 = k2.public().to_peer_id();
        let home_peer = PeerId::random();
        let v100 = signed(&home(100, good_expiry()), &k2);
        let v101 = signed(&home(101, good_expiry()), &k2);
        assert_eq!(s.take(r2, Source::Dialed, &v100, &NID, NOW, &[]), Taken::Stored(r2));
        assert_eq!(s.take(home_peer, Source::Inbound, &v101, &NID, NOW, &[]), Taken::Stored(r2));
        let kept = s.get(&r2).expect("still in the dialed bucket");
        assert_eq!((kept.record.seq, kept.from), (101, r2));
        assert!(s.get_inbound(&r2).is_none());
        assert_eq!(s.iter().count(), 1, "still handed on");
        assert_eq!(s.take(r2, Source::Dialed, &v101, &NID, NOW, &[]), Taken::Refused(Refusal::Same));
        assert_eq!(s.get(&r2).unwrap().record.seq, 101);
        let gone = signed(&Unsigned { state: RecordState::Unreachable, ..home(102, good_expiry()) }, &k2);
        assert_eq!(s.take(home_peer, Source::Inbound, &gone, &NID, NOW, &[]), Taken::Stored(r2));
        assert_eq!(s.get(&r2).unwrap().record.state, RecordState::Unreachable, "the withdrawal reaches the answers");
        // Held only from a peer that came in, then given by a dialed peer.
        let k3 = key_n(300);
        let p3 = k3.public().to_peer_id();
        let own3 = signed(&home(5, good_expiry()), &k3);
        assert_eq!(s.take(p3, Source::Inbound, &own3, &NID, NOW, &[]), Taken::Stored(p3));
        assert!(s.get(&p3).is_none());
        assert_eq!(s.take(r2, Source::Dialed, &own3, &NID, NOW, &[]), Taken::Stored(p3));
        assert!(s.get(&p3).is_some() && s.get_inbound(&p3).is_none());
        assert_eq!(s.get(&p3).unwrap().from, r2);
    }

    /// A record that goes from the store doesn't let an older record of its
    /// peer back in: the peer's last sequence number is kept apart.
    #[test]
    fn a_record_that_goes_keeps_its_peers_sequence_number() {
        let mut s = RecordStore::default();
        let src = PeerId::random();
        let k = key_n(500);
        let older = signed(&home(10, good_expiry()), &k);
        let newer = signed(&home(11, on_grid(NOW) + 1800), &k);
        assert!(matches!(s.take(src, Source::Dialed, &newer, &NID, NOW, &[]), Taken::Stored(_)));
        // Eight more from the same sender push it out: it expires first.
        for n in 0..8u32 {
            let r = signed(&home(1, good_expiry()), &key_n(n));
            assert!(matches!(s.take(src, Source::Dialed, &r, &NID, NOW, &[]), Taken::Stored(_)));
        }
        assert!(s.get(&k.public().to_peer_id()).is_none());
        let other = PeerId::random();
        assert_eq!(s.take(other, Source::Dialed, &older, &NID, NOW, &[]), Taken::Refused(Refusal::SeqBack));
    }

    /// Refusals are counted per sender, a count is forgotten an hour after
    /// its sender's last refusal, and past 256 senders a new one is still
    /// counted.
    #[test]
    fn refusal_counts_age_and_new_senders_are_still_counted() {
        let mut s = RecordStore::default();
        for i in 0..300u64 {
            s.refuse(PeerId::random(), NOW + i);
        }
        let late = PeerId::random();
        s.refuse(late, NOW + 300);
        s.refuse(late, NOW + 301);
        assert_eq!(s.refused_from(&late), 2, "counted past 256 senders");
        assert!(s.refused.len() <= 256);
        s.refuse(late, NOW + 301 + REFUSALS_FOR);
        assert_eq!(s.refused_from(&late), 1, "an hour after its last, forgotten");
        assert_eq!(s.refused.len(), 1, "every other count aged out");
    }

    /// The review's probe: R2's `open` record 100, then its `unreachable`
    /// 101, from R2, a peer this host dialed; then 1,024 peers that came
    /// in, each giving its own record; then a peer that came in carries
    /// R2's 100 again. It is refused as older, the copy handed on stays 101
    /// `unreachable`, and R2's number is still noted: a peer a bucket holds
    /// is never the one forgotten.
    #[test]
    fn an_older_record_never_replaces_a_copy_after_many_peers() {
        let mut s = RecordStore::default();
        let k2 = key_n(9000);
        let r2 = k2.public().to_peer_id();
        let soon = on_grid(NOW) + 3600;
        let open = signed(&home(100, soon), &k2);
        let gone = signed(&Unsigned { state: RecordState::Unreachable, ..home(101, soon) }, &k2);
        assert_eq!(s.take(r2, Source::Dialed, &open, &NID, NOW, &[]), Taken::Stored(r2));
        assert_eq!(s.take(r2, Source::Dialed, &gone, &NID, NOW, &[]), Taken::Stored(r2));
        for n in 0..1024u32 {
            let k = key_n(10_000 + n);
            let p = k.public().to_peer_id();
            let own = signed(&home(1, good_expiry()), &k);
            assert_eq!(s.take(p, Source::Inbound, &own, &NID, NOW, &[]), Taken::Stored(p));
        }
        assert!(s.seqs.contains_key(&r2), "the number of a peer the dialed bucket holds is kept");
        let carrier = PeerId::random();
        assert_eq!(s.take(carrier, Source::Inbound, &open, &NID, NOW, &[]), Taken::Refused(Refusal::SeqBack));
        let kept = &s.get(&r2).unwrap().record;
        assert_eq!((kept.seq, kept.state), (101, RecordState::Unreachable));
        assert_eq!(s.refused_from(&carrier), 1);
    }

    /// A record is checked against the copy a bucket holds as well as the
    /// number noted: with the number gone, an older record is still
    /// refused, against the dialed copy and against the inbound one.
    #[test]
    fn an_older_record_is_checked_against_the_copy_held() {
        let mut s = RecordStore::default();
        let k2 = key_n(9100);
        let r2 = k2.public().to_peer_id();
        let (old, new) = (signed(&home(10, good_expiry()), &k2), signed(&home(11, good_expiry()), &k2));
        assert_eq!(s.take(r2, Source::Dialed, &new, &NID, NOW, &[]), Taken::Stored(r2));
        s.seqs.remove(&r2);
        assert_eq!(s.take(PeerId::random(), Source::Inbound, &old, &NID, NOW, &[]), Taken::Refused(Refusal::SeqBack));
        assert_eq!(s.take(r2, Source::Dialed, &old, &NID, NOW, &[]), Taken::Refused(Refusal::SeqBack));
        assert_eq!(s.get(&r2).unwrap().record.seq, 11);
        let kp = key_n(9101);
        let p = kp.public().to_peer_id();
        let (old, new) = (signed(&home(20, good_expiry()), &kp), signed(&home(21, good_expiry()), &kp));
        assert_eq!(s.take(p, Source::Inbound, &new, &NID, NOW, &[]), Taken::Stored(p));
        s.seqs.remove(&p);
        assert_eq!(s.take(p, Source::Inbound, &old, &NID, NOW, &[]), Taken::Refused(Refusal::SeqBack));
        assert_eq!(s.get_inbound(&p).unwrap().record.seq, 21);
    }

    /// The `/peers` request is its header alone; an answer lists at most
    /// 32 records; a refusal says nothing more.
    #[test]
    fn the_peers_wire_reads_back_and_refuses_anything_else() {
        assert_eq!(encode_request(), [0x53, 0x21, 0, 1]);
        assert!(is_request(&encode_request()));
        assert!(!is_request(&[0x53, 0x21, 0, 1, 0]) && !is_request(&[0x53, 0x21, 0, 2]));
        let rec = signed(&home(1, good_expiry()), &key(1));
        let a = Answer::Records(vec![rec.clone(); 3]);
        assert_eq!(decode_answer(&encode_answer(&a).unwrap()).unwrap(), a);
        assert_eq!(encode_answer(&Answer::Refused).unwrap(), [0x53, 0x23, 0, 1]);
        assert_eq!(decode_answer(&[0x53, 0x23, 0, 1]).unwrap(), Answer::Refused);
        assert!(encode_answer(&Answer::Records(vec![rec.clone(); 33])).is_err());
        let full = encode_answer(&Answer::Records(vec![vec![0; RECORD_MAX_BYTES]; ANSWER_MAX_RECORDS])).unwrap();
        assert!(full.len() <= p2p::provisional::MAX_PEERS_RESPONSE_BYTES, "{}", full.len());
        assert!(encode_request().len() <= p2p::provisional::MAX_PEERS_REQUEST_BYTES);
        for junk in [&[0x53, 0x23, 0, 1, 0][..], &[0x53, 0x22, 0, 1][..], &[0x53, 0x21, 0, 1][..], &[][..]] {
            assert!(decode_answer(junk).is_err(), "{junk:?}");
        }
    }
}
