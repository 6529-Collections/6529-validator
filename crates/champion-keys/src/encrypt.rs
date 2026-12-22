//! Round 2's pieces, each sealed to the encryption key of its seat's holder.
//!
//! A dealer's round-2 message carries one piece for every other seat, all
//! sealed, so nobody needs a private line to anyone, and anyone can open a
//! piece once a complaint shows its shared point ([`crate::complaint`]).
//! The dealer picks a fresh secret `e` for the message and publishes its
//! point `E = eB` on Ristretto255. For the seat `r` whose holder's key, on
//! the record the first list names, is `P = xB`, the shared point is
//! `S = eP = xE`, and the piece key is the first 32 bytes of
//! `SHA-512("6529.ChampionKeysPiece.v2" | S | attempt | dealer | r)`, the
//! attempt being the network id, the champion, the term, the attempt's
//! context (the seat table's hash with the first list's,
//! [`crate::dkg::DkgParams::context`]) and the attempt number. Each piece
//! key seals one piece, so ChaCha20-Poly1305 runs with the zero nonce.
//!
//! The dealer proves it knows `e`: a Schnorr proof over Ristretto255. It
//! picks `k` and makes `K = kB`; the challenge `c` is a SHA-512 hash,
//! reduced to a scalar, of the proof's own tag, the attempt, the dealer's
//! seat, `E` and `K`; the answer is `z = k + ce`. A checker remakes
//! `K = zB - cE`, hashes again and accepts only if it gets `c`. The
//! dealer's seat is the seat whose signature the round 2 carries, never a
//! field of the body. Every receiver checks the proof before it opens a
//! piece or complains about one ([`checked`]), so a dealer that copies
//! another's `E`, from this attempt, an earlier one or another champion's,
//! fails it and counts as missing, and no honest receiver publishes a
//! shared point of a fresh point its dealer doesn't own: a complaint's
//! shared point is then one its dealer already knew.
//!
//! A piece in the clear is the dealer's 32-byte signing share for the seat;
//! sealed, it is 48 bytes. Body: `E (32) | c (32) | z (32) | count (4) |
//! count x (seat (2) | sealed piece (48))`, seats strictly ascending. A
//! body whose `E` doesn't decode or is the identity point, whose proof
//! fails, whose length isn't the one its count gives, whose seats don't
//! ascend, or that holds a piece for a seat past the seat table or for
//! its own dealer counts as missing: nobody opens it, and a
//! complaint about it counts for nothing. The identity point would make
//! every shared point the identity, known to all, so anyone could open the
//! pieces.

use std::collections::BTreeMap;

use chacha20poly1305::aead::Aead;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use chain_tx::hash::B32;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::complaint::{point, scalar};
use crate::msgkey::EncKey;
use crate::{attempt_bytes, Error, Seat, Session, MAX_SEATS};

/// The tag of a piece key's hash.
pub const PIECE_TAG: &[u8] = b"6529.ChampionKeysPiece.v2";
/// The tag of the challenge of a round 2's proof that its dealer knows the
/// secret of its fresh point.
pub const FRESH_TAG: &[u8] = b"6529.ChampionKeysRound2Fresh.v1";
/// The tag of the hash the proof's `k` comes from.
const FRESH_NONCE_TAG: &[u8] = b"6529.ChampionKeysRound2FreshNonce.v1";
/// The proof's bytes: `c` and `z`.
pub const PROOF_LEN: usize = 64;
/// A piece in the clear: the dealer's signing share for the seat.
pub const SHARE_LEN: usize = 32;
/// A sealed piece: the share and ChaCha20-Poly1305's 16-byte tag.
pub const SEALED_LEN: usize = SHARE_LEN + 16;
/// A body's bytes before its pieces: `E`, the proof and the count.
pub const HEAD_LEN: usize = 32 + PROOF_LEN + 4;
/// One piece's bytes in a body: its seat and the sealed piece.
pub const ENTRY_LEN: usize = 2 + SEALED_LEN;
/// The most pieces in one body.
const MAX_PIECES: usize = MAX_SEATS as usize;

/// A point a key may be: a canonical Ristretto255 encoding of any point but
/// the identity.
pub fn usable_point(bytes: &[u8; 32]) -> Option<RistrettoPoint> {
    point(bytes).filter(|p| !p.is_identity())
}

fn piece_cipher(
    shared: &[u8; 32],
    session: &Session,
    context: &B32,
    dealer: Seat,
    receiver: Seat,
) -> Result<ChaCha20Poly1305, Error> {
    let mut h = Sha512::new();
    h.update(PIECE_TAG);
    h.update(shared);
    h.update(attempt_bytes(session, context));
    h.update(dealer.to_be_bytes());
    h.update(receiver.to_be_bytes());
    let mut wide = Zeroizing::new([0u8; 64]);
    wide.copy_from_slice(h.finalize().as_slice());
    ChaCha20Poly1305::new_from_slice(&wide[..32]).map_err(|_| Error::Params("piece key"))
}

/// The dealer's fresh secret for one message. Never zero, so `E` is never
/// the identity point.
fn fresh_secret<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    loop {
        let mut wide = Zeroizing::new([0u8; 64]);
        rng.fill_bytes(&mut wide[..]);
        let e = Scalar::from_bytes_mod_order_wide(&wide);
        if e != Scalar::ZERO {
            return e;
        }
    }
}

/// The challenge of the fresh point's proof.
fn fresh_challenge(session: &Session, context: &B32, dealer: Seat, fresh: &[u8; 32], k: &RistrettoPoint) -> Scalar {
    let mut h = Sha512::new();
    h.update(FRESH_TAG);
    h.update(attempt_bytes(session, context));
    h.update(dealer.to_be_bytes());
    h.update(fresh);
    h.update(k.compress().as_bytes());
    let mut wide = [0u8; 64];
    wide.copy_from_slice(h.finalize().as_slice());
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// The proof that the dealer knows `e` for its fresh point: `c | z`. Its
/// `k` is a hash of fresh randomness, `e` and the statement, so a weak
/// random source alone doesn't give `k` away.
fn prove_fresh<R: RngCore + CryptoRng>(
    rng: &mut R,
    session: &Session,
    context: &B32,
    dealer: Seat,
    e: &Scalar,
    fresh: &[u8; 32],
) -> [u8; PROOF_LEN] {
    let mut random = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut random[..]);
    let secret = Zeroizing::new(e.to_bytes());
    let mut h = Sha512::new();
    h.update(FRESH_NONCE_TAG);
    h.update(&random[..]);
    h.update(&secret[..]);
    h.update(attempt_bytes(session, context));
    h.update(dealer.to_be_bytes());
    h.update(fresh);
    let mut wide = Zeroizing::new([0u8; 64]);
    wide.copy_from_slice(h.finalize().as_slice());
    let k = Scalar::from_bytes_mod_order_wide(&wide);
    let c = fresh_challenge(session, context, dealer, fresh, &RistrettoPoint::mul_base(&k));
    let z = k + c * e;
    let mut out = [0u8; PROOF_LEN];
    out[..32].copy_from_slice(&c.to_bytes());
    out[32..].copy_from_slice(&z.to_bytes());
    out
}

/// Whether a parsed round 2's proof holds for this attempt and dealer.
/// False for a scalar that isn't canonical.
fn fresh_proof_holds(session: &Session, context: &B32, dealer: Seat, sealed: &Sealed<'_>) -> bool {
    let Some(e) = usable_point(&sealed.fresh) else { return false };
    let mut c = [0u8; 32];
    let mut z = [0u8; 32];
    c.copy_from_slice(&sealed.proof[..32]);
    z.copy_from_slice(&sealed.proof[32..]);
    let (Some(c), Some(z)) = (scalar(&c), scalar(&z)) else { return false };
    let k = RistrettoPoint::mul_base(&z) - e * c;
    fresh_challenge(session, context, dealer, &sealed.fresh, &k) == c
}

/// One piece to seal: its receiving seat, the encryption key on the record
/// the first list names for that seat's holder, and the share in the clear.
pub struct Piece<'a> {
    pub receiver: Seat,
    pub holder_key: [u8; 32],
    pub share: &'a [u8; SHARE_LEN],
}

/// A dealer's round-2 body: every piece, sealed to its receiver's holder.
/// Receivers must be strictly ascending, and each holder's key a usable
/// point.
pub fn seal<R: RngCore + CryptoRng>(
    rng: &mut R,
    session: &Session,
    context: &B32,
    dealer: Seat,
    pieces: &[Piece<'_>],
) -> Result<Vec<u8>, Error> {
    if pieces.len() > MAX_PIECES {
        return Err(Error::Params("piece count"));
    }
    let count = u32::try_from(pieces.len()).map_err(|_| Error::Params("piece count"))?;
    let e = fresh_secret(rng);
    let fresh = RistrettoPoint::mul_base(&e).compress().to_bytes();
    let mut out = Vec::with_capacity(HEAD_LEN + pieces.len() * ENTRY_LEN);
    out.extend_from_slice(&fresh);
    out.extend_from_slice(&prove_fresh(rng, session, context, dealer, &e, &fresh));
    out.extend_from_slice(&count.to_be_bytes());
    let mut last: Option<Seat> = None;
    for p in pieces {
        if last.is_some_and(|l| p.receiver <= l) {
            return Err(Error::Params("receivers not strictly ascending"));
        }
        last = Some(p.receiver);
        let holder = usable_point(&p.holder_key).ok_or(Error::Params("a receiver's key is no usable point"))?;
        let shared = Zeroizing::new((holder * e).compress().to_bytes());
        let cipher = piece_cipher(&shared, session, context, dealer, p.receiver)?;
        let sealed = cipher.encrypt(&Nonce::default(), &p.share[..]).map_err(|_| Error::Params("piece encryption"))?;
        if sealed.len() != SEALED_LEN {
            return Err(Error::Params("sealed piece length"));
        }
        out.extend_from_slice(&p.receiver.to_be_bytes());
        out.extend_from_slice(&sealed);
    }
    Ok(out)
}

/// A round-2 body, parsed: the dealer's fresh point, its proof and each
/// seat's sealed piece.
pub struct Sealed<'a> {
    /// `E`: a canonical encoding of a point other than the identity.
    pub fresh: [u8; 32],
    /// `c | z`, unchecked until [`checked`].
    pub proof: [u8; PROOF_LEN],
    pub pieces: BTreeMap<Seat, &'a [u8]>,
}

/// Parses a round-2 body's format, without its proof, for a committee of
/// `seats` seats. An error means the body breaks the format, which anyone
/// can see: its dealer counts as missing. More pieces than the other seats,
/// or a piece for a seat at or past `seats`, the seat table's length,
/// breaks it, so a dealer can't pad its round 2 with pieces nobody
/// opens. Only [`checked`] says whether its pieces may be opened.
pub fn parse(body: &[u8], seats: u16) -> Result<Sealed<'_>, Error> {
    let seats = seats.min(MAX_SEATS);
    if body.len() < HEAD_LEN {
        return Err(Error::Malformed("round 2 body"));
    }
    let mut fresh = [0u8; 32];
    fresh.copy_from_slice(&body[..32]);
    if usable_point(&fresh).is_none() {
        return Err(Error::Malformed("round 2 fresh point"));
    }
    let mut proof = [0u8; PROOF_LEN];
    proof.copy_from_slice(&body[32..32 + PROOF_LEN]);
    let at = 32 + PROOF_LEN;
    let count = u32::from_be_bytes([body[at], body[at + 1], body[at + 2], body[at + 3]]);
    let most = usize::from(seats).saturating_sub(1);
    let count = usize::try_from(count).ok().filter(|c| *c <= most).ok_or(Error::Malformed("round 2 count"))?;
    if body.len() != HEAD_LEN + count * ENTRY_LEN {
        return Err(Error::Malformed("round 2 piece lengths"));
    }
    let mut pieces = BTreeMap::new();
    let mut last: Option<Seat> = None;
    for entry in body[HEAD_LEN..].chunks_exact(ENTRY_LEN) {
        let seat = u16::from_be_bytes([entry[0], entry[1]]);
        if seat >= seats {
            return Err(Error::Malformed("round 2 seat out of range"));
        }
        if last.is_some_and(|l| seat <= l) {
            return Err(Error::Malformed("round 2 seats not strictly ascending"));
        }
        last = Some(seat);
        pieces.insert(seat, &entry[2..]);
    }
    Ok(Sealed { fresh, proof, pieces })
}

/// Parses a round-2 body and checks its fresh point's proof for this
/// attempt and dealer, the seat whose signature the message carries: the
/// check every receiver makes before it opens a piece or complains about
/// one, and every checker before it settles a complaint, in a committee of
/// `seats` seats ([`parse`]). A piece for the dealer's own seat fails it.
/// An error means the round 2 counts as missing: nobody opens it, and a
/// complaint about it counts for nothing.
pub fn checked<'a>(
    session: &Session,
    context: &B32,
    dealer: Seat,
    body: &'a [u8],
    seats: u16,
) -> Result<Sealed<'a>, Error> {
    let sealed = parse(body, seats)?;
    if sealed.pieces.contains_key(&dealer) {
        return Err(Error::Malformed("round 2 piece for its own dealer"));
    }
    if !fresh_proof_holds(session, context, dealer, &sealed) {
        return Err(Error::Malformed("round 2 fresh point's proof"));
    }
    Ok(sealed)
}

fn open_parsed(
    sealed: &Sealed<'_>,
    session: &Session,
    context: &B32,
    dealer: Seat,
    receiver: Seat,
    shared: &[u8; 32],
) -> Result<Option<Zeroizing<[u8; SHARE_LEN]>>, Error> {
    let Some(ciphertext) = sealed.pieces.get(&receiver) else {
        return Ok(None);
    };
    let cipher = piece_cipher(shared, session, context, dealer, receiver)?;
    let Ok(plain) = cipher.decrypt(&Nonce::default(), *ciphertext) else {
        return Ok(None);
    };
    let plain = Zeroizing::new(plain);
    if plain.len() != SHARE_LEN {
        return Ok(None);
    }
    let mut share = Zeroizing::new([0u8; SHARE_LEN]);
    share.copy_from_slice(&plain);
    Ok(Some(share))
}

/// The receiver's share from a dealer's round-2 body. `Err` when the body
/// breaks the format or its proof fails ([`checked`]: its dealer counts as
/// missing, and the receiver doesn't complain); `Ok(None)` when it holds no
/// piece for this seat or the piece doesn't open (the receiver
/// complains). `seats` is the committee's size.
pub fn open(
    session: &Session,
    context: &B32,
    dealer: Seat,
    receiver: Seat,
    key: &EncKey,
    body: &[u8],
    seats: u16,
) -> Result<Option<Zeroizing<[u8; SHARE_LEN]>>, Error> {
    let sealed = checked(session, context, dealer, body, seats)?;
    let shared = key.shared(&sealed.fresh).ok_or(Error::Malformed("round 2 fresh point"))?;
    open_parsed(&sealed, session, context, dealer, receiver, &shared)
}

/// The same, opened by anyone with the shared point `S` of the receiver's
/// holder, once a complaint's proof shows it ([`crate::complaint::check`]).
/// `Err` for a round 2 that breaks the format or whose proof fails: the
/// complaint counts for nothing.
pub fn open_shared(
    session: &Session,
    context: &B32,
    dealer: Seat,
    receiver: Seat,
    shared: &[u8; 32],
    body: &[u8],
    seats: u16,
) -> Result<Option<Zeroizing<[u8; SHARE_LEN]>>, Error> {
    let sealed = checked(session, context, dealer, body, seats)?;
    open_parsed(&sealed, session, context, dealer, receiver, shared)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    const TABLE: B32 = [3; 32];
    /// The committee's size here.
    const SEATS: u16 = 16;

    fn session() -> Session {
        Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 0 }
    }

    fn piece<'a>(receiver: Seat, key: &EncKey, share: &'a [u8; SHARE_LEN]) -> Piece<'a> {
        Piece { receiver, holder_key: key.public(), share }
    }

    #[test]
    fn each_receiver_opens_only_its_own_piece() {
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        let keys: Vec<EncKey> = (0..3).map(|_| EncKey::generate(&mut rng)).collect();
        let shares = [[1u8; SHARE_LEN], [2; SHARE_LEN], [4; SHARE_LEN]];
        let seats = [1u16, 2, 4];
        let pieces: Vec<Piece<'_>> = (0..3).map(|i| piece(seats[i], &keys[i], &shares[i])).collect();
        let body = seal(&mut rng, &session(), &TABLE, 0, &pieces).unwrap();
        assert_eq!(body.len(), HEAD_LEN + 3 * ENTRY_LEN);
        for ((seat, key), want) in seats.iter().zip(&keys).zip(&shares) {
            let got = open(&session(), &TABLE, 0, *seat, key, &body, SEATS).unwrap().unwrap();
            assert_eq!(*got, *want);
        }
        // Seat 2's piece under seat 1's key: nothing opens.
        assert!(open(&session(), &TABLE, 0, 2, &keys[0], &body, SEATS).unwrap().is_none());
        // Read as another dealer's, another attempt's or another draw's,
        // the proof fails: the round 2 counts as missing, nothing opens and
        // nobody complains.
        assert!(open(&session(), &TABLE, 1, 1, &keys[0], &body, SEATS).is_err());
        let later = Session { attempt: 1, ..session() };
        assert!(open(&later, &TABLE, 0, 1, &keys[0], &body, SEATS).is_err());
        assert!(open(&session(), &[9; 32], 0, 1, &keys[0], &body, SEATS).is_err());
        // Past the proof, the piece key alone binds them too.
        let sealed = parse(&body, SEATS).unwrap();
        let shared = keys[0].shared(&sealed.fresh).unwrap();
        assert!(open_parsed(&sealed, &session(), &TABLE, 0, 1, &shared).unwrap().is_some());
        assert!(open_parsed(&sealed, &session(), &TABLE, 1, 1, &shared).unwrap().is_none());
        assert!(open_parsed(&sealed, &later, &TABLE, 0, 1, &shared).unwrap().is_none());
        assert!(open_parsed(&sealed, &session(), &[9; 32], 0, 1, &shared).unwrap().is_none());
        // No piece for seat 3.
        assert!(open(&session(), &TABLE, 0, 3, &keys[0], &body, SEATS).unwrap().is_none());
    }

    #[test]
    fn anyone_with_the_shared_point_opens_the_piece() {
        let mut rng = ChaCha20Rng::from_seed([2; 32]);
        let holder = EncKey::generate(&mut rng);
        let share = [5u8; SHARE_LEN];
        let body = seal(&mut rng, &session(), &TABLE, 7, &[piece(1, &holder, &share)]).unwrap();
        let fresh = parse(&body, SEATS).unwrap().fresh;
        let shared = holder.shared(&fresh).unwrap();
        let got = open_shared(&session(), &TABLE, 7, 1, &shared, &body, SEATS).unwrap().unwrap();
        assert_eq!(*got, share);
        // Another point opens nothing.
        let other = EncKey::generate(&mut rng).shared(&fresh).unwrap();
        assert!(open_shared(&session(), &TABLE, 7, 1, &other, &body, SEATS).unwrap().is_none());
    }

    #[test]
    fn a_changed_byte_is_caught() {
        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let k = EncKey::generate(&mut rng);
        let share = [6u8; SHARE_LEN];
        let body = seal(&mut rng, &session(), &TABLE, 0, &[piece(1, &k, &share)]).unwrap();
        let mut changed = body.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(
            open(&session(), &TABLE, 0, 1, &k, &changed, SEATS).unwrap().is_none(),
            "a complaint, not a format error"
        );
    }

    #[test]
    fn bodies_that_break_the_format_count_as_missing() {
        let mut rng = ChaCha20Rng::from_seed([4; 32]);
        let k = EncKey::generate(&mut rng);
        let share = [7u8; SHARE_LEN];
        let body = seal(&mut rng, &session(), &TABLE, 0, &[piece(1, &k, &share), piece(2, &k, &share)]).unwrap();
        assert!(parse(&body, SEATS).is_ok());
        // Short, long, or a count that doesn't match the pieces.
        assert!(parse(&body[..body.len() - 1], SEATS).is_err());
        let mut longer = body.clone();
        longer.push(0);
        assert!(parse(&longer, SEATS).is_err());
        let mut fewer = body.clone();
        fewer[HEAD_LEN - 1] = 1;
        assert!(parse(&fewer, SEATS).is_err());
        assert!(parse(&body[..HEAD_LEN - 1], SEATS).is_err());
        // The identity point, or bytes that aren't a canonical encoding.
        for fresh in [[0u8; 32], [0xff; 32]] {
            let mut bad = body.clone();
            bad[..32].copy_from_slice(&fresh);
            assert_eq!(parse(&bad, SEATS).err(), Some(Error::Malformed("round 2 fresh point")));
            assert!(open(&session(), &TABLE, 0, 1, &k, &bad, SEATS).is_err());
        }
        // Seats out of order.
        let mut swapped = body.clone();
        let (a, b) = (HEAD_LEN, HEAD_LEN + ENTRY_LEN);
        swapped[a + 1] = 2;
        swapped[b + 1] = 1;
        assert!(parse(&swapped, SEATS).is_err());
    }

    /// A dealer that copies another's fresh point, with or without its
    /// proof, or a related point, fails the check: its round 2 counts as
    /// missing, no receiver opens it or complains, and a complaint about it
    /// settles nothing.
    #[test]
    fn a_copied_fresh_point_fails_its_proof() {
        let mut rng = ChaCha20Rng::from_seed([6; 32]);
        let holder = EncKey::generate(&mut rng);
        let share = [9u8; SHARE_LEN];
        // Dealer 2's honest round 2 passes.
        let honest = seal(&mut rng, &session(), &TABLE, 2, &[piece(5, &holder, &share)]).unwrap();
        assert!(checked(&session(), &TABLE, 2, &honest, SEATS).is_ok());
        assert!(open(&session(), &TABLE, 2, 5, &holder, &honest, SEATS).unwrap().is_some());
        // Dealer 3's round 2 with dealer 2's fresh point and proof.
        let own = seal(&mut rng, &session(), &TABLE, 3, &[piece(5, &holder, &share)]).unwrap();
        let mut copied = own.clone();
        copied[..32 + PROOF_LEN].copy_from_slice(&honest[..32 + PROOF_LEN]);
        assert_eq!(
            checked(&session(), &TABLE, 3, &copied, SEATS).err(),
            Some(Error::Malformed("round 2 fresh point's proof"))
        );
        assert!(open(&session(), &TABLE, 3, 5, &holder, &copied, SEATS).is_err());
        // The shared point a complaint would publish settles nothing.
        let shared = holder.shared(&honest[..32].try_into().unwrap()).unwrap();
        assert!(open_shared(&session(), &TABLE, 3, 5, &shared, &copied, SEATS).is_err());
        // Dealer 2's fresh point with dealer 3's own proof.
        let mut point_only = own.clone();
        point_only[..32].copy_from_slice(&honest[..32]);
        assert!(checked(&session(), &TABLE, 3, &point_only, SEATS).is_err());
        // A related point, E + B, with dealer 2's proof.
        let e = point(&honest[..32].try_into().unwrap()).unwrap();
        let mut related = honest.clone();
        related[..32].copy_from_slice((e + RistrettoPoint::mul_base(&Scalar::ONE)).compress().as_bytes());
        assert!(checked(&session(), &TABLE, 2, &related, SEATS).is_err());
        // Dealer 2's own round 2 sent again in a later attempt, or for
        // another champion.
        assert!(checked(&Session { attempt: 1, ..session() }, &TABLE, 2, &honest, SEATS).is_err());
        assert!(checked(&Session { champion_id: [8; 32], ..session() }, &TABLE, 2, &honest, SEATS).is_err());
        // c + l and z + l: the same scalars, written past the group order.
        // A decoder that reduced would take them and the proof would hold.
        for at in [32, 64] {
            let canonical: [u8; 32] = honest[at..at + 32].try_into().unwrap();
            let big = plus_order(&canonical);
            assert_eq!(Scalar::from_bytes_mod_order(big), Scalar::from_bytes_mod_order(canonical));
            let mut bad = honest.clone();
            bad[at..at + 32].copy_from_slice(&big);
            assert_eq!(
                checked(&session(), &TABLE, 2, &bad, SEATS).err(),
                Some(Error::Malformed("round 2 fresh point's proof")),
                "scalar at {at}"
            );
        }
    }

    /// The group order, little-endian.
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    /// `bytes + l`, little-endian: for `bytes` below `l`, the same scalar,
    /// not canonical.
    fn plus_order(bytes: &[u8; 32]) -> [u8; 32] {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for ((o, a), b) in out.iter_mut().zip(bytes).zip(ORDER) {
            let sum = u16::from(*a) + u16::from(b) + carry;
            *o = sum.to_le_bytes()[0];
            carry = sum >> 8;
        }
        out
    }

    /// The challenge, hashed here field by field: the proof's tag, the
    /// attempt (its layout pinned in the crate root's tests), the dealer,
    /// `E` and `K = zB - cE` remade from the body.
    #[test]
    fn the_fresh_points_challenge_hashes_each_field_in_order() {
        let mut rng = ChaCha20Rng::from_seed([10; 32]);
        let holder = EncKey::generate(&mut rng);
        let share = [3u8; SHARE_LEN];
        let body = seal(&mut rng, &session(), &TABLE, 2, &[piece(5, &holder, &share)]).unwrap();
        let fresh = point(&body[..32].try_into().unwrap()).unwrap();
        let c = scalar(&body[32..64].try_into().unwrap()).unwrap();
        let z = scalar(&body[64..96].try_into().unwrap()).unwrap();
        let k = RistrettoPoint::mul_base(&z) - fresh * c;
        let mut h = Sha512::new();
        h.update(b"6529.ChampionKeysRound2Fresh.v1");
        h.update(attempt_bytes(&session(), &TABLE));
        h.update(2u16.to_be_bytes());
        h.update(&body[..32]);
        h.update(k.compress().as_bytes());
        let mut wide = [0u8; 64];
        wide.copy_from_slice(h.finalize().as_slice());
        assert_eq!(Scalar::from_bytes_mod_order_wide(&wide), c);
    }

    /// The forgery a challenge without `E` would let through. Dealer 3
    /// takes `K` to be dealer 2's fresh point `E2`, picks `z`, hashes the
    /// tag, the attempt, its seat and `K`, and solves for
    /// `E' = (zB - E2) / c`. Then `zB - cE' = E2`, and a receiver's
    /// complaint about `E'` would publish the shared point of dealer 2's
    /// piece. With `E` in the challenge, the proof fails.
    #[test]
    fn a_fresh_point_forged_against_a_challenge_without_it_is_refused() {
        let mut rng = ChaCha20Rng::from_seed([11; 32]);
        let holder = EncKey::generate(&mut rng);
        let share = [4u8; SHARE_LEN];
        let honest = seal(&mut rng, &session(), &TABLE, 2, &[piece(5, &holder, &share)]).unwrap();
        let e2 = point(&honest[..32].try_into().unwrap()).unwrap();
        let mut h = Sha512::new();
        h.update(FRESH_TAG);
        h.update(attempt_bytes(&session(), &TABLE));
        h.update(3u16.to_be_bytes());
        h.update(&honest[..32]);
        let mut wide = [0u8; 64];
        wide.copy_from_slice(h.finalize().as_slice());
        let c = Scalar::from_bytes_mod_order_wide(&wide);
        rng.fill_bytes(&mut wide);
        let z = Scalar::from_bytes_mod_order_wide(&wide);
        let forged = (RistrettoPoint::mul_base(&z) - e2) * c.invert();
        assert_eq!(RistrettoPoint::mul_base(&z) - forged * c, e2, "the proof holds without E in the challenge");
        // What it would give away: z P - c S' = x E2, dealer 2's shared point.
        let p = point(&holder.public()).unwrap();
        let s_forged = point(&holder.shared(&forged.compress().to_bytes()).unwrap()).unwrap();
        let s2 = *holder.shared(&honest[..32].try_into().unwrap()).unwrap();
        assert_eq!((p * z - s_forged * c).compress().to_bytes(), s2);
        let mut body = seal(&mut rng, &session(), &TABLE, 3, &[piece(5, &holder, &share)]).unwrap();
        body[..32].copy_from_slice(forged.compress().as_bytes());
        body[32..64].copy_from_slice(&c.to_bytes());
        body[64..96].copy_from_slice(&z.to_bytes());
        assert!(parse(&body, SEATS).is_ok());
        assert_eq!(
            checked(&session(), &TABLE, 3, &body, SEATS).err(),
            Some(Error::Malformed("round 2 fresh point's proof"))
        );
    }

    /// One holder with two seats in one body. Each piece key names its
    /// receiver, so the two pieces never share a key under the zero nonce:
    /// swapped, they open for neither seat.
    #[test]
    fn one_holders_two_pieces_open_only_in_their_own_places() {
        let mut rng = ChaCha20Rng::from_seed([12; 32]);
        let holder = EncKey::generate(&mut rng);
        let (one, two) = ([1u8; SHARE_LEN], [2u8; SHARE_LEN]);
        let body = seal(&mut rng, &session(), &TABLE, 0, &[piece(1, &holder, &one), piece(2, &holder, &two)]).unwrap();
        assert_eq!(*open(&session(), &TABLE, 0, 1, &holder, &body, SEATS).unwrap().unwrap(), one);
        assert_eq!(*open(&session(), &TABLE, 0, 2, &holder, &body, SEATS).unwrap().unwrap(), two);
        let (a, b) = (HEAD_LEN + 2, HEAD_LEN + ENTRY_LEN + 2);
        let mut swapped = body.clone();
        swapped[a..a + SEALED_LEN].copy_from_slice(&body[b..b + SEALED_LEN]);
        swapped[b..b + SEALED_LEN].copy_from_slice(&body[a..a + SEALED_LEN]);
        assert!(checked(&session(), &TABLE, 0, &swapped, SEATS).is_ok(), "the format and the proof still hold");
        for seat in [1, 2] {
            assert!(open(&session(), &TABLE, 0, seat, &holder, &swapped, SEATS).unwrap().is_none(), "seat {seat}");
        }
        // Seat 2's piece, opened with a key built here: the first 32 bytes
        // of SHA-512 of the tag, S, the attempt, the dealer and the seat.
        let shared = holder.shared(&body[..32].try_into().unwrap()).unwrap();
        let mut h = Sha512::new();
        h.update(b"6529.ChampionKeysPiece.v2");
        h.update(*shared);
        h.update(attempt_bytes(&session(), &TABLE));
        h.update(0u16.to_be_bytes());
        h.update(2u16.to_be_bytes());
        let cipher = ChaCha20Poly1305::new_from_slice(&h.finalize()[..32]).unwrap();
        let plain = cipher.decrypt(&Nonce::default(), &body[b..b + SEALED_LEN]).unwrap();
        assert_eq!(plain, two);
    }

    /// A piece for a seat at or past the committee's size breaks the
    /// format; a piece for the dealer's own seat fails the check.
    #[test]
    fn a_piece_for_a_seat_out_of_range_or_for_its_dealer_counts_as_missing() {
        let mut rng = ChaCha20Rng::from_seed([13; 32]);
        let k = EncKey::generate(&mut rng);
        let share = [5u8; SHARE_LEN];
        let last = seal(&mut rng, &session(), &TABLE, 0, &[piece(SEATS - 1, &k, &share)]).unwrap();
        assert!(checked(&session(), &TABLE, 0, &last, SEATS).is_ok());
        let past = seal(&mut rng, &session(), &TABLE, 0, &[piece(SEATS, &k, &share)]).unwrap();
        assert_eq!(parse(&past, SEATS).err(), Some(Error::Malformed("round 2 seat out of range")));
        let own = seal(&mut rng, &session(), &TABLE, 2, &[piece(1, &k, &share), piece(2, &k, &share)]).unwrap();
        assert!(parse(&own, SEATS).is_ok());
        assert_eq!(
            checked(&session(), &TABLE, 2, &own, SEATS).err(),
            Some(Error::Malformed("round 2 piece for its own dealer"))
        );
        assert!(open(&session(), &TABLE, 2, 1, &k, &own, SEATS).is_err());
    }

    /// A dealer can't pad its round 2 with pieces for seats past the seat
    /// table, as it could up to the most a committee has. In a committee of
    /// 16, a round 2 for seats 1 to 15 counts; one that also holds a piece
    /// for seat 16 or 1,000 is refused, though it would count in a
    /// committee of 1,024; one with more pieces than the other 15 seats is
    /// refused for its count.
    #[test]
    fn a_round_2_with_pieces_past_the_table_is_refused() {
        let mut rng = ChaCha20Rng::from_seed([14; 32]);
        let k = EncKey::generate(&mut rng);
        let share = [6u8; SHARE_LEN];
        let others: Vec<Piece<'_>> = (1..SEATS).map(|r| piece(r, &k, &share)).collect();
        let body = seal(&mut rng, &session(), &TABLE, 0, &others).unwrap();
        assert!(checked(&session(), &TABLE, 0, &body, SEATS).is_ok());
        let refused = Some(Error::Malformed("round 2 seat out of range"));
        for past in [SEATS, 1_000] {
            let body = seal(&mut rng, &session(), &TABLE, 0, &[piece(1, &k, &share), piece(past, &k, &share)]).unwrap();
            assert_eq!(parse(&body, SEATS).err(), refused, "seat {past}");
            assert_eq!(checked(&session(), &TABLE, 0, &body, SEATS).err(), refused, "seat {past}");
            assert!(open(&session(), &TABLE, 0, 1, &k, &body, SEATS).is_err(), "seat {past}");
            assert!(checked(&session(), &TABLE, 0, &body, MAX_SEATS).is_ok(), "seat {past}");
        }
        let every: Vec<Piece<'_>> = (1..=SEATS).map(|r| piece(r, &k, &share)).collect();
        let body = seal(&mut rng, &session(), &TABLE, 0, &every).unwrap();
        assert_eq!(parse(&body, SEATS).err(), Some(Error::Malformed("round 2 count")));
    }

    #[test]
    fn seal_refuses_unordered_receivers_and_unusable_keys() {
        let mut rng = ChaCha20Rng::from_seed([5; 32]);
        let k = EncKey::generate(&mut rng);
        let share = [8u8; SHARE_LEN];
        let p = |receiver| piece(receiver, &k, &share);
        assert!(seal(&mut rng, &session(), &TABLE, 0, &[p(2), p(1)]).is_err());
        assert!(seal(&mut rng, &session(), &TABLE, 0, &[p(1), p(1)]).is_err());
        for holder_key in [[0u8; 32], [0xff; 32]] {
            let bad = Piece { receiver: 1, holder_key, share: &share };
            assert!(seal(&mut rng, &session(), &TABLE, 0, &[bad]).is_err());
        }
    }
}
