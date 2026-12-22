//! Threshold Ed25519 keys for released AI champions.
//!
//! A released champion has no person behind it to hold its key. A committee
//! of validators holds it instead. They create the key together (the
//! distributed key generation of the paper that introduced FROST, with a
//! proof of knowledge in round 1) and sign with it (RFC 9591's two rounds),
//! and no member ever holds the whole key. Any `threshold` of the
//! committee's seats can sign; fewer learn nothing about the key.
//!
//! A FROST(Ed25519, SHA-512) signature is an ordinary Ed25519 signature.
//! The chain checks it with the ZIP-215 code it runs for keyType 2 session
//! keys (`chain_tx::sig`), and this crate's tests check every signature
//! with that code.
//!
//! - [`seats`]: the committee draw, by weight with replacement, from a
//!   roster and a mix fixed in advance.
//! - [`msgkey`]: a signing service's two keys of its own: an Ed25519 key
//!   that signs its messages and a Ristretto255 key its pieces are sealed
//!   to.
//! - [`wire`]: the signed message envelope, in the chain's canonical
//!   encoding, and an inbox that keeps two versions of one message as
//!   evidence.
//! - [`encrypt`]: round 2's pieces, each sealed to its seat's holder.
//! - [`complaint`]: complaints anyone can check: a piece's shared point,
//!   with a Chaum-Pedersen proof over Ristretto255 that it is the right
//!   one.
//! - [`dkg`]: key creation for one seat: rounds 1 and 2, the piece checks,
//!   the complaint flow (the proof itself is in [`complaint`]), the
//!   transcript hash and the endorsement digest.
//! - [`floor`]: the fewest seats that must finish an attempt for its key to
//!   count, stepping down with time and never at the threshold alone.
//! - [`lists`]: the agreed lists of key creation, which seats deal and whose
//!   pieces count, each signed by one seat in turn and endorsed by the
//!   members, so that every node follows the same sets whatever its own
//!   clock says.
//! - [`schedule`]: the slots of key creation: its waits, turns and
//!   attempts, counted in the chain's slots, the same at every node.
//! - [`decide`]: the deciding records of key creation, the first valid
//!   CHAMPION_LIST record of each step in finalized order, and the attempts
//!   whose start and end follow from them.
//! - [`sign`]: a seat's share of the key, signing for one seat, and adding
//!   up partial signatures with the name of any seat whose part is wrong.
//! - [`store`]: piece files, encrypted at rest with one scrypt run per
//!   term, deleted after the term.
//! - [`checks`]: when a member refuses to sign, from a view of chain state.
//! - [`service`]: a validator's signing service for one champion, as a
//!   state machine the node drives: the holders' records, key creation and
//!   signing, from the messages it receives and a reading of the chain.
//! - [`gate`]: the check each message passes before a node forwards it,
//!   against a view of what the service holds.
//!
//! The party that gathers commitments and adds up partial signatures, a
//! role RFC 9591 names, is called the collector here. Any member, or the
//! champion's runner, can be it: it holds nothing secret.
//!
//! The crate is pure apart from OS randomness and the piece files. The node
//! gives it a view of chain state and carries its messages. No chain rule
//! reads this crate.

#![forbid(unsafe_code)]

pub mod checks;
pub mod complaint;
pub mod decide;
pub mod dkg;
pub mod encrypt;
pub mod floor;
pub mod gate;
pub mod lists;
pub mod msgkey;
pub mod schedule;
pub mod seats;
pub mod service;
pub mod sign;
pub mod store;
pub mod wire;

#[cfg(test)]
mod test_bls;

pub use frost_ed25519 as frost;

use std::borrow::Borrow;
use std::fmt;

use chain_tx::hash::B32;

/// A seat in a committee, numbered from 0. Its FROST identifier is the seat
/// number plus one.
pub type Seat = u16;

/// The most seats a committee may have. The design draws 128; 6529 AI's
/// champions page proposes 1,024.
pub const MAX_SEATS: u16 = 1024;

/// What a key creation or a signing round belongs to. Every message and
/// every encrypted piece is bound to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    /// The chain's network id.
    pub network_id: B32,
    /// The champion's id.
    pub champion_id: B32,
    /// The term whose key is created, or whose key signs.
    pub term: u64,
    /// Key creation: the attempt, from 0, one more at each restart.
    /// Signing: the round, from 0, one more at each retry.
    pub attempt: u32,
}

/// Why an operation failed. Where a seat is at fault, the error names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A parameter out of range: a seat count, a threshold, a seat number.
    Params(&'static str),
    /// A committee of more seats than its lists can carry: a first list
    /// naming every seat would not fit one message
    /// ([`crate::wire::lists_fit`]).
    TooManySeats { seats: u16, most: u16 },
    /// A committee whose threshold is over what a signing package carries:
    /// a collector's package of the threshold's commitments would not fit
    /// one message ([`crate::wire::packages_fit`]).
    TooHighThreshold { threshold: u16, most: u16 },
    /// A committee for which a node would hold more than its budget at
    /// most, under messages of the largest size from every seat
    /// ([`crate::wire::memory_fits`]).
    OverMemory { seats: u16, threshold: u16, held: usize },
    /// Bytes that do not decode.
    Malformed(&'static str),
    /// A message whose signature fails against its seat holder's key.
    BadMessageSignature { seat: Seat },
    /// Two different signed messages from one seat for one step.
    Equivocation { seat: Seat },
    /// A seat's message for this step never came, or its round 2 breaks
    /// the format, a fresh point that doesn't decode or is the identity
    /// point included, or its fresh point's proof fails. A message that
    /// never came ends the attempt after the wait, and key creation
    /// restarts without the seat until its holder is heard from again; a
    /// round 2 that fails its check ends the attempt at once, and its
    /// dealer is out for the term ([`crate::service`]).
    Missing { seat: Seat },
    /// A round-1 message that does not decode, whose commitment holds
    /// another number of points than the threshold, or whose proof of
    /// knowledge fails: anyone can check it ([`crate::dkg::check_round1`]),
    /// and the seat is out.
    BadRound1 { seat: Seat },
    /// A dealer whose piece, published after a complaint, does not fit its
    /// round-1 points: the dealer is out.
    DealerOut { dealer: Seat },
    /// A commitment in signing that does not decode, names another message
    /// or comes from a seat that may not sign: the seat is left out of the
    /// round.
    BadCommitment { seat: Seat },
    /// A partial signature that fails against the seat's public check
    /// value: the seat is left out and the round is done again.
    BadShare { seat: Seat },
    /// Fewer seats than the threshold.
    TooFewSigners,
    /// The created key is one the chain would not enroll (not canonical,
    /// or of small order).
    NotEnrollable,
    /// A signature the chain's ZIP-215 check refuses.
    ChainCheck,
    /// An error of the FROST library that names no seat.
    Frost(String),
    /// A piece file that could not be written, read or deleted.
    Io(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Params(what) => write!(f, "parameter out of range: {what}"),
            Error::TooManySeats { seats, most } => {
                write!(f, "a committee of {seats} seats can't run: lists carry at most {most} seats")
            }
            Error::TooHighThreshold { threshold, most } => {
                write!(f, "a committee needing {threshold} seats can't run: a signing package carries at most {most}")
            }
            Error::OverMemory { seats, threshold, held } => write!(
                f,
                "a committee of {seats} seats needing {threshold} can't run: a node would hold up to {held} bytes, over \
                 its {} MiB",
                crate::wire::MEMORY_BUDGET >> 20
            ),
            Error::Malformed(what) => write!(f, "malformed: {what}"),
            Error::BadMessageSignature { seat } => write!(f, "seat {seat}: message signature fails"),
            Error::Equivocation { seat } => write!(f, "seat {seat}: two different messages for one step"),
            Error::Missing { seat } => write!(f, "seat {seat}: message missing"),
            Error::BadRound1 { seat } => write!(f, "seat {seat}: round 1 fails"),
            Error::DealerOut { dealer } => write!(f, "dealer {dealer} is out"),
            Error::BadCommitment { seat } => write!(f, "seat {seat}: bad commitment"),
            Error::BadShare { seat } => write!(f, "seat {seat}: partial signature fails"),
            Error::TooFewSigners => write!(f, "fewer seats than the threshold"),
            Error::NotEnrollable => write!(f, "the key is not one the chain enrolls"),
            Error::ChainCheck => write!(f, "the chain's Ed25519 check refuses the signature"),
            Error::Frost(e) => write!(f, "FROST: {e}"),
            Error::Io(e) => write!(f, "piece file: {e}"),
        }
    }
}

impl std::error::Error for Error {}

/// The FROST identifier of a seat: the seat number plus one, since an
/// identifier is never zero.
pub fn identifier(seat: Seat) -> Result<frost::Identifier, Error> {
    if seat >= MAX_SEATS {
        return Err(Error::Params("seat number"));
    }
    frost::Identifier::try_from(seat + 1).map_err(|_| Error::Params("seat number"))
}

/// A FROST error that names no seat.
pub(crate) fn frost_error(e: frost::Error) -> Error {
    Error::Frost(format!("{e:?}"))
}

/// The seat among `seats` that a FROST error names as its culprit, if any.
pub(crate) fn culprit_seat(e: &frost::Error, seats: impl IntoIterator<Item = Seat>) -> Option<Seat> {
    let named = e.culprit()?;
    let named: &frost::Identifier = Borrow::borrow(&named);
    seats.into_iter().find(|s| identifier(*s).is_ok_and(|id| id == *named))
}

/// The session of a key creation attempt, as its hashes take it: the
/// network id, the champion, the term, the attempt's context (the seat
/// table's hash, the draw, with the first list's:
/// [`crate::dkg::DkgParams::context`]) and the attempt. The design's
/// session for key creation, for the complaint proof's challenge, the
/// round-2 fresh point's proof and the piece keys alike.
pub(crate) fn attempt_bytes(session: &Session, context: &B32) -> [u8; 108] {
    let mut out = [0u8; 108];
    out[..32].copy_from_slice(&session.network_id);
    out[32..64].copy_from_slice(&session.champion_id);
    out[64..72].copy_from_slice(&session.term.to_be_bytes());
    out[72..104].copy_from_slice(context);
    out[104..].copy_from_slice(&session.attempt.to_be_bytes());
    out
}

/// Bytes from a FROST `serialize`, which gives plain bytes for some types
/// and a `Result` for others.
pub(crate) trait ToWire {
    fn to_wire(self) -> Result<Vec<u8>, Error>;
}

impl ToWire for Vec<u8> {
    fn to_wire(self) -> Result<Vec<u8>, Error> {
        Ok(self)
    }
}

impl<E: fmt::Debug> ToWire for Result<Vec<u8>, E> {
    fn to_wire(self) -> Result<Vec<u8>, Error> {
        self.map_err(|e| Error::Frost(format!("serialize: {e:?}")))
    }
}

impl<const N: usize> ToWire for [u8; N] {
    fn to_wire(self) -> Result<Vec<u8>, Error> {
        Ok(self.to_vec())
    }
}

/// Exactly `N` bytes, or `what` is malformed.
pub(crate) fn exact<const N: usize>(bytes: &[u8], what: &'static str) -> Result<[u8; N], Error> {
    bytes.try_into().map_err(|_| Error::Malformed(what))
}

/// Appends a uint32 length, then the bytes (the canonical encoding's
/// `bytes`).
pub(crate) fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let n = u32::try_from(bytes.len()).map_err(|_| Error::Params("field above 4 GiB"))?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seat_s_identifier_is_s_plus_one_and_seats_stay_below_the_bound() {
        assert_eq!(identifier(0).unwrap(), frost::Identifier::try_from(1u16).unwrap());
        assert_eq!(identifier(127).unwrap(), frost::Identifier::try_from(128u16).unwrap());
        assert!(identifier(MAX_SEATS - 1).is_ok());
        assert_eq!(identifier(MAX_SEATS), Err(Error::Params("seat number")));
        assert_ne!(identifier(3).unwrap(), identifier(4).unwrap());
    }

    #[test]
    fn attempt_bytes_put_each_field_in_its_place() {
        let session = Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 4 };
        let out = attempt_bytes(&session, &[5; 32]);
        assert_eq!(out[..32], [1; 32]);
        assert_eq!(out[32..64], [2; 32]);
        assert_eq!(out[64..72], 3u64.to_be_bytes());
        assert_eq!(out[72..104], [5; 32]);
        assert_eq!(out[104..], 4u32.to_be_bytes());
    }

    #[test]
    fn put_bytes_writes_a_big_endian_length_first() {
        let mut out = Vec::new();
        put_bytes(&mut out, b"abc").unwrap();
        assert_eq!(out, [0, 0, 0, 3, b'a', b'b', b'c']);
    }
}
