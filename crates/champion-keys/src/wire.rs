//! The signed message envelope.
//!
//! Every message of key creation and signing travels on one gossip topic,
//! signed by the sender's message key. A seat sends at most one message of
//! each kind per session, lists and endorsements apart, which it sends at
//! most once a turn; two different signed ones are proof that its holder
//! cheated. The one exception is a dealer's answer, which grows as
//! complaints come: a later answer covers every complainer of the earlier
//! one with the same piece, and more ([`Inbox::add`]). The encoding is the
//! chain's canonical encoding: fixed
//! big-endian integers, a uint32 length before variable bytes, nothing
//! after the last field.
//!
//! `kind (1) | network_id (32) | champion_id (32) | term (8) | attempt (4) |
//! seat (2) | body length (4) | body | signature (64) | counter (4)`
//!
//! The signature is over `H("6529.ChampionKeysMessage.v1", network_id,
//! champion_id, term, attempt, kind, seat, bytes body)`.
//!
//! The counter is not signed, and nothing a node checks, compares or keeps
//! reads it: a message decodes without it, so two copies of one message
//! under different counters are one message, a repeat where they land and
//! never two versions. It is there so that a message sent again has new
//! bytes: a host refuses to publish bytes it published within the hour, and
//! gossip drops bytes it saw within two minutes. The sender writes an
//! index counted on the chain's clock ([`Envelope::encode_with`]): for a
//! message of key creation or signing, the index of the wait it sends in;
//! for a message of the lists, the index of the turn. A peer can write any
//! counter on a copy it relays; the copy is still a repeat. Decoding takes
//! exactly 4 bytes after the signature, no fewer and no more.

use std::collections::BTreeMap;

use chain_tx::hash::{Abi, B32};
use chain_tx::schema::Reader;

use crate::dkg::RESULT_LEN;
use crate::encrypt::{ENTRY_LEN, HEAD_LEN, SHARE_LEN};
use crate::msgkey::MessageKey;
use crate::{exact, put_bytes, Error, Seat, Session, MAX_SEATS};

/// The tag of a message's signed digest.
pub const MESSAGE_TAG: &str = "6529.ChampionKeysMessage.v1";

/// The largest body: a gossip message carries at most 64 KiB, and the
/// envelope's other fields take [`ENVELOPE_FIXED_LEN`] bytes, the counter
/// among them. Each kind has its own cap, at most this one ([`body_cap`]).
pub const MAX_BODY: u32 = 60 * 1024;

/// Whether the crate runs a committee of `seats` seats that needs
/// `threshold` of them to sign. Every place that takes a committee asks
/// this ([`crate::lists::Turns::new`]), so the committee's limits are
/// stated here once, each as a check of its own:
/// - a committee the seat table can hold: 1 to [`MAX_SEATS`] seats, and a
///   threshold from 1 to the seats;
/// - [`lists_fit`]: a first list naming every seat, each with a holder of
///   its own, fits one body: up to 626 seats;
/// - [`packages_fit`]: a collector's package of the threshold's
///   commitments fits one body: a threshold up to 533;
/// - [`memory_fits`]: what a node holds for the committee under messages
///   of the largest size from every seat, with every seat its own, fits
///   [`MEMORY_BUDGET`]: 128 seats that need 86 run, and at a threshold of
///   two thirds of the seats and one, up to 130 seats.
///
/// Every other kind's largest body fits one body at the most seats.
pub fn admits(seats: u16, threshold: u16) -> Result<(), Error> {
    if seats == 0 || seats > MAX_SEATS || threshold == 0 || threshold > seats {
        return Err(Error::Params("committee size"));
    }
    lists_fit(seats)?;
    packages_fit(threshold)?;
    memory_fits(seats, threshold)
}

/// The lists' check of [`admits`]: the largest first list of a committee of
/// `seats` fits in [`MAX_BODY`]. A list a lister can't send would leave the
/// committee no first list, and so no key.
pub fn lists_fit(seats: u16) -> Result<(), Error> {
    if largest_body(Kind::List, seats, 0) > MAX_BODY as usize {
        return Err(Error::TooManySeats { seats, most: crate::lists::most_listed_seats() });
    }
    Ok(())
}

/// The packages' check of [`admits`]: a collector's package of the
/// threshold's commitments fits in [`MAX_BODY`]. A package over it is
/// refused as it comes, so no round would sign. While [`MEMORY_BUDGET`]
/// stands, no committee this refuses would pass [`memory_fits`]: a
/// threshold over 533 needs as many seats, far more than the budget runs.
/// It guards the bodies should the budget grow.
pub fn packages_fit(threshold: u16) -> Result<(), Error> {
    if largest_body(Kind::Package, 0, threshold) > MAX_BODY as usize {
        return Err(Error::TooHighThreshold { threshold, most: most_packaged_threshold() });
    }
    Ok(())
}

/// The highest threshold whose largest package ([`largest_body`]) fits in
/// [`MAX_BODY`], 533.
pub fn most_packaged_threshold() -> u16 {
    (1..=MAX_SEATS).rev().find(|t| largest_body(Kind::Package, 0, *t) <= MAX_BODY as usize).unwrap_or(0)
}

/// What a node may hold for one committee at most: 448 MiB, which a
/// validator node's memory covers. A committee runs only if its worst
/// case, under messages of the largest size from every seat, fits
/// ([`memory_fits`]). It counts the data the service keeps and what each
/// map entry and each block takes beyond it
/// ([`crate::service::largest_held`]), not the process's resident memory,
/// which the allocator's fragmentation and the rest of the node add to.
pub const MEMORY_BUDGET: usize = 448 << 20;

/// The memory check of [`admits`]: the most a node holds for a committee
/// of `seats` that needs `threshold`, under messages of the largest size
/// from every seat, store by store ([`crate::service::largest_held`]),
/// fits [`MEMORY_BUDGET`].
pub fn memory_fits(seats: u16, threshold: u16) -> Result<(), Error> {
    let held = crate::service::largest_held(seats, threshold).total();
    if held > MEMORY_BUDGET {
        return Err(Error::OverMemory { seats, threshold, held });
    }
    Ok(())
}

/// The counter's length: 4 bytes after the signature of a record or an
/// envelope on the topic, outside what is signed (the module doc).
pub const COUNTER_LEN: usize = 4;

/// An envelope's length other than its body: the kind, the network, the
/// champion, the term, the attempt, the seat, the body's length, the
/// signature and the counter (the module doc).
pub const ENVELOPE_FIXED_LEN: usize = 1 + 32 + 32 + 8 + 4 + 2 + 4 + 64 + COUNTER_LEN;

/// What the library's encoding adds to one of its structures at most: the
/// version and ciphersuite header and the lengths before its parts.
const LIB_FRAME: usize = 16;
/// A point or scalar in the library's encoding: 32 bytes, and a length
/// byte if the encoding writes one.
const LIB_POINT: usize = 33;
/// A signature or proof in the library's encoding: 64 bytes, and a length
/// byte if the encoding writes one.
const LIB_SIG: usize = 65;

/// The largest body a message of `kind` has in a committee of `seats`
/// seats with threshold `threshold`, before any cap: the size the kind's
/// encoding has at most.
/// - Round 1: the library's package, a point for each of the threshold's
///   coefficients and the proof.
/// - Round 2: the head and a sealed piece for every other seat
///   ([`crate::encrypt`]).
/// - Complaint: the count and every other seat as dealer.
/// - Answer: the count and every other seat's piece in the clear, with
///   its seat and length.
/// - Result: exactly [`crate::dkg::RESULT_LEN`]; a shorter one is a false
///   result, a longer one is refused.
/// - Commit: the message and the library's two nonce points.
/// - Package: the library's package, the message and the threshold's
///   commitments, each with its seat's identifier.
/// - Share: the library's partial signature, one scalar.
/// - Signature: 64 bytes.
/// - List: a first list naming every seat, each with a holder of its own
///   ([`crate::lists::largest_list_body`]).
/// - Endorse: [`crate::lists::ENDORSE_BYTES`].
pub fn largest_body(kind: Kind, seats: u16, threshold: u16) -> usize {
    let (others, t) = (usize::from(seats).saturating_sub(1), usize::from(threshold));
    let commitments = LIB_FRAME + 2 * LIB_POINT;
    match kind {
        Kind::Round1 => LIB_FRAME + t * LIB_POINT + LIB_SIG,
        Kind::Round2 => HEAD_LEN + others * ENTRY_LEN,
        Kind::Complaint => 4 + others * 2,
        Kind::Answer => 4 + others * (2 + 4 + SHARE_LEN),
        Kind::Result => RESULT_LEN,
        Kind::Commit => 32 + commitments,
        Kind::Package => LIB_FRAME + LIB_POINT + t * (LIB_POINT + commitments),
        Kind::Share => LIB_FRAME + LIB_POINT,
        Kind::Signature => 64,
        Kind::List => crate::lists::largest_list_body(seats),
        Kind::Endorse => crate::lists::ENDORSE_BYTES,
    }
}

/// The largest body of `kind` in a committee of `seats` seats with
/// threshold `threshold`: its largest size ([`largest_body`]), and never
/// above [`MAX_BODY`]. A peer's message over its kind's cap is refused as
/// it comes ([`crate::service::Service::on_message`]), so what a seat can
/// make a node keep for one kind is that kind's real size, not 60 KiB.
pub fn body_cap(kind: Kind, seats: u16, threshold: u16) -> usize {
    largest_body(kind, seats, threshold).min(MAX_BODY as usize)
}

/// What a message carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// Key creation, round 1: the seat's points and proof of knowledge.
    Round1,
    /// Key creation, round 2: the seat's pieces, encrypted.
    Round2,
    /// The dealers whose pieces to this seat failed.
    Complaint,
    /// A dealer's answer: the pieces complained about, in the clear. A
    /// dealer answers again when a complaint comes after its answer, with
    /// every complainer so far.
    Answer,
    /// The key a seat ended with and the transcript hash it saw, with the
    /// view they come from ([`crate::dkg::Outcome`]).
    Result,
    /// Signing, round 1: a seat's nonce commitment for one message.
    Commit,
    /// The collector's signing package.
    Package,
    /// Signing, round 2: a seat's partial signature.
    Share,
    /// The collector's finished signature.
    Signature,
    /// Key creation: a lister's list of the seats that deal, or of the
    /// dealers that stay ([`crate::lists::List`]). One a turn, not one a
    /// session: the inbox, which keeps one message of a kind for each seat,
    /// is not for lists ([`crate::lists::Turns`] keeps them).
    List,
    /// Key creation: a member's endorsement of a list, sent under its
    /// holder's lowest seat, with the holder's partial over the list's record
    /// digest ([`crate::lists::Endorsement`]). One a turn, as lists.
    Endorse,
}

impl Kind {
    /// Every kind, by its code.
    pub const ALL: [Kind; 11] = [
        Kind::Round1,
        Kind::Round2,
        Kind::Complaint,
        Kind::Answer,
        Kind::Result,
        Kind::Commit,
        Kind::Package,
        Kind::Share,
        Kind::Signature,
        Kind::List,
        Kind::Endorse,
    ];

    pub fn code(self) -> u8 {
        match self {
            Kind::Round1 => 1,
            Kind::Round2 => 2,
            Kind::Complaint => 3,
            Kind::Answer => 4,
            Kind::Result => 5,
            Kind::Commit => 6,
            Kind::Package => 7,
            Kind::Share => 8,
            Kind::Signature => 9,
            Kind::List => 10,
            Kind::Endorse => 11,
        }
    }

    pub fn from_code(code: u8) -> Option<Kind> {
        Some(match code {
            1 => Kind::Round1,
            2 => Kind::Round2,
            3 => Kind::Complaint,
            4 => Kind::Answer,
            5 => Kind::Result,
            6 => Kind::Commit,
            7 => Kind::Package,
            8 => Kind::Share,
            9 => Kind::Signature,
            10 => Kind::List,
            11 => Kind::Endorse,
            _ => return None,
        })
    }
}

/// One signed message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub session: Session,
    pub kind: Kind,
    pub seat: Seat,
    pub body: Vec<u8>,
    pub sig: [u8; 64],
}

impl Envelope {
    /// The digest the sender signs.
    pub fn digest(session: &Session, kind: Kind, seat: Seat, body: &[u8]) -> B32 {
        Abi::tagged(MESSAGE_TAG)
            .bytes32(&session.network_id)
            .bytes32(&session.champion_id)
            .uint(u128::from(session.term))
            .uint(u128::from(session.attempt))
            .uint(u128::from(kind.code()))
            .uint(u128::from(seat))
            .hash_with_bytes(body)
    }

    /// A message signed with the sender's message key.
    pub fn new(session: Session, kind: Kind, seat: Seat, body: Vec<u8>, key: &MessageKey) -> Result<Envelope, Error> {
        if body.len() > MAX_BODY as usize {
            return Err(Error::Params("message body above 60 KiB"));
        }
        let sig = key.sign(&Envelope::digest(&session, kind, seat, &body));
        Ok(Envelope { session, kind, seat, body, sig })
    }

    /// Checks the signature against the message key of the seat's holder.
    pub fn verify(&self, holder_key: &[u8; 32]) -> Result<(), Error> {
        let digest = Envelope::digest(&self.session, self.kind, self.seat, &self.body);
        chain_tx::sig::verify_ed25519(holder_key, &digest, &self.sig)
            .map_err(|_| Error::BadMessageSignature { seat: self.seat })
    }

    /// The wire form with a counter of 0: for a copy kept on disk, and for
    /// tests. What a node sends takes its counter from the sender
    /// ([`Envelope::encode_with`]).
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.encode_with(0)
    }

    /// The wire form with `counter` after the signature. The sender passes
    /// an index on the chain's clock: for key creation and signing the
    /// index of the wait it sends in, as the service does, and for the
    /// lists the index of the turn. A message sent again a wait or turn
    /// later has new bytes, and one sent again within the same wait or
    /// turn, after a restart too, has the bytes peers hold already.
    pub fn encode_with(&self, counter: u32) -> Result<Vec<u8>, Error> {
        if self.body.len() > MAX_BODY as usize {
            return Err(Error::Params("message body above 60 KiB"));
        }
        let mut out = Vec::with_capacity(ENVELOPE_FIXED_LEN + self.body.len());
        out.push(self.kind.code());
        out.extend_from_slice(&self.session.network_id);
        out.extend_from_slice(&self.session.champion_id);
        out.extend_from_slice(&self.session.term.to_be_bytes());
        out.extend_from_slice(&self.session.attempt.to_be_bytes());
        out.extend_from_slice(&self.seat.to_be_bytes());
        put_bytes(&mut out, &self.body)?;
        out.extend_from_slice(&self.sig);
        out.extend_from_slice(&counter.to_be_bytes());
        Ok(out)
    }

    /// Strict decoding: every field, then exactly the counter's 4 bytes,
    /// which are dropped. The signature is not checked here (see
    /// [`Envelope::verify`]).
    pub fn decode(bytes: &[u8]) -> Result<Envelope, Error> {
        let bad = |_: u16| Error::Malformed("message");
        let mut r = Reader::new(bytes);
        let kind = Kind::from_code(r.u8().map_err(bad)?).ok_or(Error::Malformed("message kind"))?;
        let network_id = r.b32().map_err(bad)?;
        let champion_id = r.b32().map_err(bad)?;
        let term = r.u64().map_err(bad)?;
        let attempt = r.u32().map_err(bad)?;
        let seat = r.u16().map_err(bad)?;
        let len = r.len_prefix(MAX_BODY).map_err(bad)?;
        let body = r.take(len).map_err(bad)?.to_vec();
        let sig = exact::<64>(r.take(64).map_err(bad)?, "message signature")?;
        let _counter = r.u32().map_err(bad)?;
        r.finish().map_err(bad)?;
        Ok(Envelope { session: Session { network_id, champion_id, term, attempt }, kind, seat, body, sig })
    }
}

/// Whether two messages prove that a seat's holder cheated: one seat, one
/// session, one kind, for lists and endorsements one step and turn (their
/// bodies' first five bytes), two different bodies, both signed by the
/// holder. Two answers of one dealer prove it only when neither grows into
/// the other: a dealer answers again as complaints come, with the same
/// pieces and more, and [`Inbox::add`] keeps the fuller one.
pub fn is_equivocation(a: &Envelope, b: &Envelope, holder_key: &[u8; 32]) -> bool {
    let one_turn = !matches!(a.kind, Kind::List | Kind::Endorse) || a.body.get(..5) == b.body.get(..5);
    a.session == b.session
        && a.kind == b.kind
        && a.seat == b.seat
        && one_turn
        && a.body != b.body
        && (a.kind != Kind::Answer || answer_grows(&a.body, &b.body).is_none())
        && a.verify(holder_key).is_ok()
        && b.verify(holder_key).is_ok()
}

/// What [`Inbox::add`] did with a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    /// The first message of its kind from its seat: kept.
    New,
    /// The same message again: dropped.
    Repeat,
    /// A different message of the same kind from the same seat: both are
    /// kept as evidence, and the seat is out.
    Equivocation,
    /// A dealer's answer that covers every complainer of the one kept, with
    /// the same pieces, and more: kept in its place, also once a second
    /// version is here. A second version it covers too is then no proof,
    /// and goes.
    Grown,
    /// A further version from a seat whose two versions of this kind are
    /// kept already, other than an answer that grows the one kept: dropped,
    /// as it proves nothing more. One pair is kept per kind and seat.
    Proven,
    /// A message of another session: dropped.
    OtherSession,
    /// A list or an endorsement: dropped. A seat sends one of each a turn,
    /// not one a session, so two of them from one seat are no proof here;
    /// [`crate::lists::Turns`] keeps them, by turn.
    NotForInbox,
}

/// Whether a dealer's answer `new` grows the answer `kept`: `Some(true)`
/// when it holds every piece of `kept`, the same bytes for each
/// complainer, and more; `Some(false)` when every piece of it is in
/// `kept`, so it adds nothing; `None` when the two give a complainer
/// different pieces or either doesn't parse, which is two versions.
pub(crate) fn answer_grows(kept: &[u8], new: &[u8]) -> Option<bool> {
    let kept = crate::dkg::parse_answer(kept).ok()?;
    let new = crate::dkg::parse_answer(new).ok()?;
    let within = |a: &BTreeMap<Seat, Vec<u8>>, b: &BTreeMap<Seat, Vec<u8>>| a.iter().all(|(s, p)| b.get(s) == Some(p));
    if within(&kept, &new) && new.len() > kept.len() {
        Some(true)
    } else if within(&new, &kept) {
        Some(false)
    } else {
        None
    }
}

/// The messages of one session, at most one per kind and seat. Messages
/// added must have passed [`Envelope::verify`]. A dealer's answer is kept
/// at its fullest: one that grows the answer kept takes its place, and one
/// within it is a repeat. Two answers that give one complainer different
/// pieces, or neither within the other, are two versions; but an answer
/// that grows the one kept and covers the second version too leaves the
/// pair no proof, and the second goes. So the answers of a dealer that one
/// of them covers leave the same inbox whatever order they come in: that
/// one, and no pair. The one kept is the first of the pair that proves the
/// seat's holder cheated, so the pair holds no copy of it
/// ([`Inbox::evidence`]); an answer that grows it leaves the pair proof, as
/// the second still gives a complainer another piece or holds one the
/// grown answer doesn't. Lists and endorsements, which a seat sends one a
/// turn, are not kept here ([`Added::NotForInbox`]).
#[derive(Clone, Debug)]
pub struct Inbox {
    session: Session,
    kept: BTreeMap<(Kind, Seat), Envelope>,
    /// For each kind and seat that sent two versions, the second.
    second: BTreeMap<(Kind, Seat), Envelope>,
}

impl Inbox {
    pub fn new(session: Session) -> Inbox {
        Inbox { session, kept: BTreeMap::new(), second: BTreeMap::new() }
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub fn add(&mut self, e: Envelope) -> Added {
        if e.session != self.session {
            return Added::OtherSession;
        }
        if matches!(e.kind, Kind::List | Kind::Endorse) {
            return Added::NotForInbox;
        }
        let place = (e.kind, e.seat);
        match self.kept.get(&place) {
            None => {
                self.kept.insert(place, e);
                Added::New
            }
            Some(first) if first.body == e.body => Added::Repeat,
            Some(first) => {
                let grows = if e.kind == Kind::Answer { answer_grows(&first.body, &e.body) } else { None };
                match grows {
                    Some(true) => {
                        if self.second.get(&place).is_some_and(|s| answer_grows(&e.body, &s.body) == Some(false)) {
                            self.second.remove(&place);
                        }
                        self.kept.insert(place, e);
                        Added::Grown
                    }
                    Some(false) => Added::Repeat,
                    None if self.second.contains_key(&place) => Added::Proven,
                    None => {
                        self.second.insert(place, e);
                        Added::Equivocation
                    }
                }
            }
        }
    }

    /// The pairs of signed messages that prove a seat's holder cheated, by
    /// kind and seat: the one kept, then the second version.
    pub fn evidence(&self) -> Vec<(&Envelope, &Envelope)> {
        self.second.iter().filter_map(|(place, second)| self.kept.get(place).map(|first| (first, second))).collect()
    }

    /// The seats whose holders sent two versions of a message.
    pub fn cheaters(&self) -> Vec<Seat> {
        let mut seats: Vec<Seat> = self.second.keys().map(|(_, seat)| *seat).collect();
        seats.sort_unstable();
        seats.dedup();
        seats
    }

    pub fn count(&self, kind: Kind) -> usize {
        self.kept.keys().filter(|(k, _)| *k == kind).count()
    }

    /// The bodies of one kind, by seat.
    pub fn bodies(&self, kind: Kind) -> BTreeMap<Seat, Vec<u8>> {
        self.kept.iter().filter(|((k, _), _)| *k == kind).map(|((_, seat), e)| (*seat, e.body.clone())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> Session {
        Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 0 }
    }

    #[test]
    fn a_message_round_trips_and_verifies() {
        let key = MessageKey::from_seed(&[9; 32]);
        let e = Envelope::new(session(), Kind::Round1, 5, b"points".to_vec(), &key).unwrap();
        let bytes = e.encode().unwrap();
        assert_eq!(bytes.len(), ENVELOPE_FIXED_LEN + 6);
        let back = Envelope::decode(&bytes).unwrap();
        assert_eq!(back, e);
        back.verify(&key.public()).unwrap();
        let other = MessageKey::from_seed(&[8; 32]);
        assert_eq!(back.verify(&other.public()), Err(Error::BadMessageSignature { seat: 5 }));
    }

    #[test]
    fn every_field_is_signed() {
        let key = MessageKey::from_seed(&[9; 32]);
        let e = Envelope::new(session(), Kind::Commit, 5, b"c".to_vec(), &key).unwrap();
        let mut changed = vec![e; 7];
        changed[0].kind = Kind::Share;
        changed[1].seat = 6;
        changed[2].body = b"d".to_vec();
        changed[3].session.attempt = 1;
        changed[4].session.term = 4;
        changed[5].session.champion_id = [3; 32];
        changed[6].session.network_id = [4; 32];
        for c in &changed {
            assert!(c.verify(&key.public()).is_err(), "{c:?}");
        }
    }

    #[test]
    fn decoding_is_strict() {
        let key = MessageKey::from_seed(&[9; 32]);
        let bytes = Envelope::new(session(), Kind::Share, 1, vec![7; 40], &key).unwrap().encode().unwrap();
        assert!(Envelope::decode(&bytes[..bytes.len() - 1]).is_err(), "short");
        let mut long = bytes.clone();
        long.push(0);
        assert!(Envelope::decode(&long).is_err(), "trailing byte");
        let mut kind = bytes.clone();
        kind[0] = 0;
        assert_eq!(Envelope::decode(&kind), Err(Error::Malformed("message kind")));
        let big = Envelope { body: vec![0; MAX_BODY as usize + 1], ..Envelope::decode(&bytes).unwrap() };
        assert!(big.encode().is_err());
        assert!(Envelope::new(session(), Kind::Share, 1, vec![0; MAX_BODY as usize + 1], &key).is_err());
        for code in 1..=11u8 {
            assert_eq!(Kind::from_code(code).map(Kind::code), Some(code));
        }
    }

    /// Two copies of one message under counters 1 and 2: their bytes
    /// differ in the last 4 alone, they decode to one message whose
    /// signature holds, and an inbox takes the second as a repeat, never
    /// as a second version.
    #[test]
    fn a_copy_under_another_counter_is_the_same_message() {
        let key = MessageKey::from_seed(&[9; 32]);
        let e = Envelope::new(session(), Kind::Round1, 2, b"points".to_vec(), &key).unwrap();
        let (one, two) = (e.encode_with(1).unwrap(), e.encode_with(2).unwrap());
        let signed = one.len() - COUNTER_LEN;
        assert_eq!(one.len(), ENVELOPE_FIXED_LEN + 6);
        assert_eq!((&one[signed..], &two[signed..]), (&[0, 0, 0, 1][..], &[0, 0, 0, 2][..]));
        assert_eq!(one[..signed], two[..signed]);
        assert_eq!(e.encode().unwrap(), e.encode_with(0).unwrap());
        let (a, b) = (Envelope::decode(&one).unwrap(), Envelope::decode(&two).unwrap());
        assert_eq!(a, e);
        assert_eq!(b, e);
        b.verify(&key.public()).unwrap();
        assert!(!is_equivocation(&a, &b, &key.public()));
        let mut inbox = Inbox::new(session());
        assert_eq!(inbox.add(a), Added::New);
        assert_eq!(inbox.add(b), Added::Repeat);
        assert!(inbox.evidence().is_empty() && inbox.cheaters().is_empty());
    }

    /// A message decodes with exactly 4 bytes after its signature: none,
    /// 1 to 3, or 5 and more are refused.
    #[test]
    fn decoding_takes_exactly_the_counter_after_the_signature() {
        let key = MessageKey::from_seed(&[9; 32]);
        let bytes = Envelope::new(session(), Kind::Share, 1, vec![7; 40], &key).unwrap().encode_with(7).unwrap();
        let signed = &bytes[..bytes.len() - COUNTER_LEN];
        for after in 0..=9usize {
            let mut m = signed.to_vec();
            m.extend((0..after).map(|i| i as u8));
            assert_eq!(Envelope::decode(&m).is_ok(), after == COUNTER_LEN, "{after} bytes after the signature");
        }
    }

    #[test]
    fn two_versions_of_one_message_are_evidence() {
        let key = MessageKey::from_seed(&[9; 32]);
        let a = Envelope::new(session(), Kind::Round1, 2, b"one".to_vec(), &key).unwrap();
        let b = Envelope::new(session(), Kind::Round1, 2, b"two".to_vec(), &key).unwrap();
        assert!(is_equivocation(&a, &b, &key.public()));
        assert!(!is_equivocation(&a, &a, &key.public()), "the same message twice");
        let other_kind = Envelope::new(session(), Kind::Round2, 2, b"two".to_vec(), &key).unwrap();
        assert!(!is_equivocation(&a, &other_kind, &key.public()), "two steps");

        let mut inbox = Inbox::new(session());
        assert_eq!(inbox.add(a.clone()), Added::New);
        assert_eq!(inbox.add(a.clone()), Added::Repeat);
        assert_eq!(inbox.add(b), Added::Equivocation);
        assert_eq!(inbox.add(other_kind), Added::New);
        let mut later = a.clone();
        later.session.attempt = 1;
        assert_eq!(inbox.add(later), Added::OtherSession);
        assert_eq!(inbox.cheaters(), vec![2]);
        assert_eq!(inbox.count(Kind::Round1), 1);
        assert_eq!(inbox.bodies(Kind::Round1).get(&2), Some(&b"one".to_vec()));
        let (first, second) = inbox.evidence()[0];
        assert!(is_equivocation(first, second, &key.public()));
    }

    /// A seat's endorsements of turns 0 and 1, and its lists of two turns,
    /// are honest: one a turn. The inbox, which keeps one message of a
    /// kind per seat, keeps none of them, so they are never taken for two
    /// versions.
    #[test]
    fn lists_and_endorsements_of_two_turns_are_no_evidence() {
        use crate::lists::{Endorsement, Step};
        let key = MessageKey::from_seed(&[9; 32]);
        let endorse = |turn| Endorsement { step: Step::First, turn, list: [7; 32], partial: [9; 96] }.encode();
        let signed = |kind, body: Vec<u8>| Envelope::new(session(), kind, 2, body, &key).unwrap();
        let mut inbox = Inbox::new(session());
        for e in [
            signed(Kind::Endorse, endorse(0)),
            signed(Kind::Endorse, endorse(1)),
            signed(Kind::List, b"turn 2".to_vec()),
            signed(Kind::List, b"turn 18".to_vec()),
        ] {
            assert_eq!(inbox.add(e), Added::NotForInbox);
        }
        assert_eq!(inbox.cheaters(), Vec::<Seat>::new());
        assert!(inbox.evidence().is_empty());
        assert_eq!((inbox.count(Kind::Endorse), inbox.count(Kind::List)), (0, 0));
    }

    /// An answer body: `count (4) | count x (seat (2) | piece)`.
    fn answer(pieces: &[(Seat, &str)]) -> Vec<u8> {
        let mut out = (pieces.len() as u32).to_be_bytes().to_vec();
        for (seat, piece) in pieces {
            out.extend_from_slice(&seat.to_be_bytes());
            put_bytes(&mut out, piece.as_bytes()).unwrap();
        }
        out
    }

    /// A dealer's answer that covers more complainers with the same pieces
    /// takes the kept one's place, in either order, and is no evidence; an
    /// answer that changes a complainer's piece is.
    #[test]
    fn a_dealers_answer_may_grow_but_not_change() {
        let key = MessageKey::from_seed(&[9; 32]);
        let signed = |body: Vec<u8>| Envelope::new(session(), Kind::Answer, 4, body, &key).unwrap();
        let one = signed(answer(&[(3, "three")]));
        let two = signed(answer(&[(3, "three"), (7, "seven")]));
        let changed = signed(answer(&[(3, "other"), (7, "seven")]));

        let mut inbox = Inbox::new(session());
        assert_eq!(inbox.add(one.clone()), Added::New);
        assert_eq!(inbox.add(two.clone()), Added::Grown);
        assert_eq!(inbox.add(one.clone()), Added::Repeat);
        assert_eq!(inbox.bodies(Kind::Answer).get(&4), Some(&two.body));
        assert!(inbox.evidence().is_empty());
        assert_eq!(inbox.add(changed), Added::Equivocation);
        assert_eq!(inbox.cheaters(), vec![4]);

        let mut later_first = Inbox::new(session());
        assert_eq!(later_first.add(two.clone()), Added::New);
        assert_eq!(later_first.add(one), Added::Repeat);
        assert_eq!(later_first.bodies(Kind::Answer).get(&4), Some(&two.body));
        assert!(later_first.evidence().is_empty());

        // Another kind gets no such rule: a second Round 1 is two versions.
        let r1 = Envelope::new(session(), Kind::Round1, 4, answer(&[(3, "three")]), &key).unwrap();
        let r1_more = Envelope::new(session(), Kind::Round1, 4, two.body, &key).unwrap();
        let mut round1 = Inbox::new(session());
        assert_eq!(round1.add(r1), Added::New);
        assert_eq!(round1.add(r1_more), Added::Equivocation);
    }

    /// Two answers of one dealer where one grows into the other prove
    /// nothing, in either order, as the inbox keeps the fuller one. Two
    /// that give one complainer different pieces are proof, and so is one
    /// that doesn't parse.
    #[test]
    fn a_grown_answer_pair_is_no_proof() {
        let key = MessageKey::from_seed(&[9; 32]);
        let holder = key.public();
        let signed = |body: Vec<u8>| Envelope::new(session(), Kind::Answer, 4, body, &key).unwrap();
        let one = signed(answer(&[(3, "three")]));
        let two = signed(answer(&[(3, "three"), (7, "seven")]));
        let changed = signed(answer(&[(3, "other"), (7, "seven")]));
        let malformed = signed(vec![0xff; 3]);
        assert!(!is_equivocation(&one, &two, &holder));
        assert!(!is_equivocation(&two, &one, &holder));
        assert!(is_equivocation(&one, &changed, &holder));
        assert!(is_equivocation(&two, &changed, &holder));
        assert!(is_equivocation(&one, &malformed, &holder));
    }

    /// Each kind's cap is its real size: a complaint of every other seat,
    /// an answer to every other seat and a round 2 for every other seat
    /// fill theirs exactly, and a result's is its fixed length. The
    /// library's kinds grow with the threshold. At 128 seats and threshold
    /// 86 every cap is below the outer bound, so none is cut to it.
    #[test]
    fn each_kinds_cap_is_its_real_size() {
        let others: Vec<Seat> = (1..16).collect();
        let complaint = crate::dkg::complaint_body(&others).unwrap();
        assert_eq!(body_cap(Kind::Complaint, 16, 11), complaint.len());
        let piece = "a piece of thirty-two bytes, yes";
        assert_eq!(piece.len(), SHARE_LEN);
        let pieces: Vec<(Seat, &str)> = others.iter().map(|s| (*s, piece)).collect();
        assert_eq!(body_cap(Kind::Answer, 16, 11), answer(&pieces).len());
        assert_eq!(body_cap(Kind::Round2, 16, 11), HEAD_LEN + 15 * ENTRY_LEN);
        assert_eq!(body_cap(Kind::Result, 16, 11), RESULT_LEN);
        assert_eq!(body_cap(Kind::Signature, 16, 11), 64);
        for kind in [Kind::Round1, Kind::Package] {
            assert!(body_cap(kind, 16, 11) < body_cap(kind, 16, 12), "{kind:?}");
        }
        for kind in (1..=9).filter_map(Kind::from_code) {
            assert!(body_cap(kind, 128, 86) < MAX_BODY as usize, "{kind:?}");
        }
    }

    /// What a node holds at most for 128 seats that need 86, store by
    /// store, and the total against [`MEMORY_BUDGET`], with what is to
    /// spare: the worst case under messages of the largest size from every
    /// seat, with every seat the node's own. At a threshold of two thirds
    /// of the seats and one, 130 seats fit and 131 don't, each endorsement
    /// kept with its holder's partial.
    #[test]
    fn a_committee_of_128_seats_fits_the_memory_budget() {
        let held = crate::service::largest_held(128, 86);
        assert_eq!(held.early, 170_263_296, "waiting to be filed");
        assert_eq!(held.inboxes, 166_451_200, "inboxes");
        assert_eq!(held.proposals, 4_074_368, "proposals");
        assert_eq!(held.turns, 20_735_196, "lists and endorsements of two attempts");
        assert_eq!(held.records_checked, 7_108_280, "records and the stores of their checks");
        assert_eq!(held.rounds, 3_463_296, "signing rounds");
        assert_eq!(held.creation, 10_516_992, "key creation");
        assert_eq!(held.transient, 4_202_656, "for a moment, as round 2 is dealt");
        assert_eq!(held.maps, 170_027, "the other maps");
        assert_eq!(held.caps, 3_969_024, "requests and lines said");
        assert_eq!(held.bookkeeping, 60_655_019, "bookkeeping");
        assert_eq!(held.total(), 451_609_354);
        assert_eq!(MEMORY_BUDGET, 469_762_048);
        assert_eq!(MEMORY_BUDGET - held.total(), 18_152_694, "to spare");
        assert_eq!(admits(128, 86), Ok(()));
        let threshold = |seats: u16| seats * 2 / 3 + 1;
        assert_eq!(admits(130, threshold(130)), Ok(()));
        let over = crate::service::largest_held(131, threshold(131)).total();
        assert_eq!(over, 469_803_826);
        assert_eq!(memory_fits(131, 88), Err(Error::OverMemory { seats: 131, threshold: 88, held: over }));
        assert_eq!(admits(131, 88), memory_fits(131, 88));
    }

    /// An endorsement's body is 133 bytes: the step, the turn, the list's
    /// hash and the holder's partial. Its cap is that at every committee
    /// size ([`body_cap`]).
    #[test]
    fn an_endorsements_cap_is_133_bytes_at_every_size() {
        use crate::lists::{Endorsement, Step, ENDORSE_BYTES};
        assert_eq!(ENDORSE_BYTES, 133);
        for (seats, threshold) in [(1, 1), (16, 11), (128, 86), (MAX_SEATS, MAX_SEATS)] {
            assert_eq!(body_cap(Kind::Endorse, seats, threshold), 133, "{seats} seats");
        }
        let e = Endorsement { step: Step::Second, turn: 7, list: [7; 32], partial: [9; 96] };
        assert_eq!(e.encode().len(), 133);
    }

    /// A collector's package of 533 commitments fits one body and one of
    /// 534 doesn't: a threshold over 533 is refused, in words that name the
    /// most, before the memory a committee of 600 seats would need is
    /// weighed.
    #[test]
    fn a_package_fits_one_body_up_to_a_threshold_of_533() {
        assert_eq!(largest_body(Kind::Package, 0, 533), 61_344);
        assert_eq!(largest_body(Kind::Package, 0, 534), 61_459);
        assert_eq!(most_packaged_threshold(), 533);
        assert_eq!(packages_fit(533), Ok(()));
        let over = packages_fit(534).unwrap_err();
        assert_eq!(over, Error::TooHighThreshold { threshold: 534, most: 533 });
        let words = "a committee needing 534 seats can't run: a signing package carries at most 533";
        assert_eq!(over.to_string(), words);
        assert_eq!(admits(600, 534), packages_fit(534), "checked before the memory");
    }

    /// Every kind but the list and the package fits one body at the most
    /// seats and the highest threshold, so none needs a check of its own.
    /// [`Kind::ALL`] holds every kind, by its code.
    #[test]
    fn every_other_kind_fits_one_body_at_the_most_seats() {
        for kind in Kind::ALL.into_iter().filter(|k| !matches!(k, Kind::List | Kind::Package)) {
            assert!(largest_body(kind, MAX_SEATS, MAX_SEATS) <= MAX_BODY as usize, "{kind:?}");
        }
        assert_eq!(Kind::ALL.map(Kind::code).to_vec(), (1..=11).collect::<Vec<u8>>());
        assert!(Kind::from_code(12).is_none());
    }

    /// A list's cap is the committee's largest list, a first list naming
    /// every seat with a holder of its own, and an endorsement's is its
    /// fixed size. A committee whose largest list can't fit one body has
    /// the outer bound, and isn't admitted at all.
    #[test]
    fn a_lists_cap_is_its_largest_list_and_an_endorsements_its_size() {
        use crate::lists::{largest_list_body, ENDORSE_BYTES};
        assert_eq!(body_cap(Kind::List, 16, 11), largest_list_body(16));
        assert_eq!(body_cap(Kind::List, 128, 86), largest_list_body(128));
        assert_eq!(body_cap(Kind::List, 626, 418), largest_list_body(626));
        assert_eq!(body_cap(Kind::List, 627, 419), MAX_BODY as usize);
        assert!(admits(627, 419).is_err());
        assert_eq!(body_cap(Kind::Endorse, 16, 11), ENDORSE_BYTES);
        assert_eq!(body_cap(Kind::Endorse, 128, 86), ENDORSE_BYTES);
    }

    /// A seat that signs 100 versions of one message leaves one pair of
    /// evidence: every version after the second is dropped. Another kind
    /// from the same seat gets its own pair.
    #[test]
    fn many_versions_keep_one_evidence_pair() {
        let key = MessageKey::from_seed(&[9; 32]);
        let signed = |kind, n: u32| Envelope::new(session(), kind, 2, n.to_be_bytes().to_vec(), &key).unwrap();
        let mut inbox = Inbox::new(session());
        let added: Vec<Added> = (0..100).map(|n| inbox.add(signed(Kind::Round1, n))).collect();
        assert_eq!(added[..2], [Added::New, Added::Equivocation]);
        assert!(added[2..].iter().all(|a| *a == Added::Proven), "{added:?}");
        assert_eq!(inbox.evidence().len(), 1);
        assert_eq!(inbox.cheaters(), vec![2]);
        assert_eq!(inbox.bodies(Kind::Round1).get(&2), Some(&0u32.to_be_bytes().to_vec()));
        for n in 0..3 {
            inbox.add(signed(Kind::Round2, n));
        }
        assert_eq!(inbox.evidence().len(), 2);
        assert_eq!(inbox.cheaters(), vec![2]);
    }

    /// A dealer's answer to complainer 3, then one to complainer 7 alone,
    /// are two versions. A third, to both with the same pieces, grows the
    /// one kept and covers the second, so the pair is no proof and goes:
    /// in all six orders the inbox ends with the third alone. A second
    /// version the grown answer doesn't cover stays, and the pair is still
    /// proof: here the one kept grows to complainer 5, and the second gives
    /// complainer 7 another piece.
    #[test]
    fn a_dealers_answers_that_one_covers_leave_one_inbox_in_any_order() {
        let key = MessageKey::from_seed(&[9; 32]);
        let signed = |body: Vec<u8>| Envelope::new(session(), Kind::Answer, 4, body, &key).unwrap();
        let (three, seven) = (signed(answer(&[(3, "three")])), signed(answer(&[(7, "seven")])));
        let both = signed(answer(&[(3, "three"), (7, "seven")]));
        assert!(is_equivocation(&three, &seven, &key.public()));
        assert!(!is_equivocation(&both, &seven, &key.public()), "the third and the second are no proof");
        let mut inbox = Inbox::new(session());
        assert_eq!(inbox.add(three.clone()), Added::New);
        assert_eq!(inbox.add(seven.clone()), Added::Equivocation);
        assert_eq!(inbox.add(both.clone()), Added::Grown);
        let answers = [three.clone(), seven, both.clone()];
        let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
        let ends: Vec<bool> = orders
            .iter()
            .map(|order| {
                let mut inbox = Inbox::new(session());
                for i in order {
                    inbox.add(answers[*i].clone());
                }
                let alone = inbox.bodies(Kind::Answer).get(&4) == Some(&both.body);
                alone && inbox.evidence().is_empty() && inbox.cheaters().is_empty()
            })
            .collect();
        assert_eq!(ends, [true; 6], "the answer to both alone, no pair, by order of {orders:?}");

        let (other, five) = (signed(answer(&[(7, "other")])), signed(answer(&[(3, "three"), (5, "five")])));
        let mut pair = Inbox::new(session());
        assert_eq!(pair.add(three), Added::New);
        assert_eq!(pair.add(other.clone()), Added::Equivocation);
        assert_eq!(pair.add(five.clone()), Added::Grown);
        assert_eq!(pair.add(both), Added::Proven);
        assert_eq!(pair.evidence(), [(&five, &other)]);
        assert!(is_equivocation(&five, &other, &key.public()));
        assert_eq!(pair.cheaters(), vec![4]);
    }
}
