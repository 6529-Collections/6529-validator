//! Complaints anyone can check.
//!
//! A receiver whose piece from a dealer doesn't open or doesn't fit
//! publishes a complaint: the piece's shared point `S`, with a
//! Chaum-Pedersen proof that one secret `x`, its holder's encryption
//! secret, turns the base point `B` into `P`, the encryption key on the
//! record the first list named for the holder, and the dealer's fresh
//! point `E` into `S`. The dealer sealed the piece under a key derived from
//! `S`, so with `S` anyone can open the piece and check it against the
//! dealer's round-1 points, and nobody waits for the dealer. The proof
//! keeps a complainer from naming a made-up point.
//!
//! `S` opens nothing else. The dealer's round 2 carries a proof that it
//! knows `e` for `E` ([`crate::encrypt`]), and every receiver checks it
//! before it opens a piece or complains, so `E` is the dealer's own and
//! `S = eP` is a value the dealer already knew. It opens only the pieces
//! that dealer sealed to the same holder's seats in that attempt, which the
//! holder already has, and no other dealer's.
//!
//! The proof, over Ristretto255 (curve25519-dalek, chain-tx's version):
//! the prover picks a random `k` and makes `K1 = kB` and `K2 = kE`. The
//! challenge `c` is a SHA-512 hash, reduced to a scalar, of the tag, the
//! attempt (the network id, the champion, the term, the attempt's context,
//! the seat table's hash with the first list's, and the attempt number),
//! the dealer's and the receiver's seats, the named record's hash, `P`,
//! `E`, `S`, `K1` and `K2`. The answer is `z = k + cx`. A checker remakes
//! `K1 = zB - cP` and `K2 = zE - cS`, hashes again and accepts only if it
//! gets `c`. With the record's hash and both seats in the challenge, a
//! proof holds for one piece under one record: one made under a later
//! record of the same holder, or for another seat, dealer, attempt or
//! first list, fails.
//!
//! Bytes: `S (32) | c (32) | z (32)`, `S` a canonical Ristretto255 encoding
//! and both scalars canonical.

use chain_tx::hash::B32;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::{attempt_bytes, exact, Error, Seat, Session};

/// The tag of the challenge's hash.
pub const COMPLAINT_TAG: &[u8] = b"6529.ChampionKeysComplaint.v1";
/// The tag of the hash the prover's `k` comes from.
const NONCE_TAG: &[u8] = b"6529.ChampionKeysComplaintNonce.v1";

/// A complaint's length in bytes.
pub const COMPLAINT_LEN: usize = 96;

/// What a complaint is about: one dealer's piece for one seat in one
/// attempt, under the record the first list named for the seat's holder.
/// Every field is public. A checker takes `record` and `holder_key` from
/// the first list and `fresh` from the dealer's round 2, never from the
/// complaint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub session: Session,
    /// The attempt's context: the seat table's hash, the draw, with the
    /// first list's ([`crate::dkg::DkgParams::context`]).
    pub context: B32,
    pub dealer: Seat,
    pub receiver: Seat,
    /// The hash of the record the first list named for the receiver's
    /// holder.
    pub record: B32,
    /// `P`: the encryption key on that record.
    pub holder_key: [u8; 32],
    /// `E`: the dealer's fresh point, from its round 2.
    pub fresh: [u8; 32],
}

/// A complaint: the shared point of one piece and the proof that it is the
/// right one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Complaint {
    shared: [u8; 32],
    c: [u8; 32],
    z: [u8; 32],
}

impl Complaint {
    /// `S`, the point the piece's key comes from.
    pub fn shared(&self) -> [u8; 32] {
        self.shared
    }

    pub fn to_bytes(&self) -> [u8; COMPLAINT_LEN] {
        let mut out = [0u8; COMPLAINT_LEN];
        out[..32].copy_from_slice(&self.shared);
        out[32..64].copy_from_slice(&self.c);
        out[64..].copy_from_slice(&self.z);
        out
    }

    /// Parses a complaint. Bytes of another length, a shared point that
    /// isn't a canonical encoding, or a scalar that isn't canonical are
    /// malformed, and the complaint counts for nothing.
    pub fn from_bytes(bytes: &[u8]) -> Result<Complaint, Error> {
        let bytes: [u8; COMPLAINT_LEN] = exact(bytes, "complaint")?;
        let mut complaint = Complaint { shared: [0; 32], c: [0; 32], z: [0; 32] };
        complaint.shared.copy_from_slice(&bytes[..32]);
        complaint.c.copy_from_slice(&bytes[32..64]);
        complaint.z.copy_from_slice(&bytes[64..]);
        if point(&complaint.shared).is_none() || scalar(&complaint.c).is_none() || scalar(&complaint.z).is_none() {
            return Err(Error::Malformed("complaint"));
        }
        Ok(complaint)
    }
}

/// The complaint about `st`'s piece by the receiver whose holder's
/// encryption secret is `x`: the shared point `xE` and its proof. Refused
/// when `P` or `E` doesn't decode, or when `P` is not `x` times the base
/// point (the secret is another record's).
pub fn prove<R: RngCore + CryptoRng>(rng: &mut R, st: &Statement, x: &Scalar) -> Result<Complaint, Error> {
    let p = point(&st.holder_key).ok_or(Error::Malformed("holder's encryption key"))?;
    let e = point(&st.fresh).ok_or(Error::Malformed("dealer's fresh point"))?;
    if RistrettoPoint::mul_base(x) != p {
        return Err(Error::Params("the secret is not the named record's"));
    }
    let shared = (e * x).compress().to_bytes();
    let k = nonce(rng, st, x);
    let k1 = RistrettoPoint::mul_base(&k);
    let k2 = e * k;
    let c = challenge(st, &shared, &k1, &k2);
    let z = k + c * x;
    Ok(Complaint { shared, c: c.to_bytes(), z: z.to_bytes() })
}

/// Anyone: whether `complaint` proves, for `st`, that its shared point is
/// `x` times `E` for the `x` with `P = xB`. False for a proof made under
/// any other record or for any other piece, and for a point or scalar that
/// doesn't decode.
pub fn check(st: &Statement, complaint: &Complaint) -> bool {
    let (Some(p), Some(e), Some(s)) = (point(&st.holder_key), point(&st.fresh), point(&complaint.shared)) else {
        return false;
    };
    let (Some(c), Some(z)) = (scalar(&complaint.c), scalar(&complaint.z)) else {
        return false;
    };
    let k1 = RistrettoPoint::mul_base(&z) - p * c;
    let k2 = e * z - s * c;
    challenge(st, &complaint.shared, &k1, &k2) == c
}

/// A canonical Ristretto255 encoding, decoded.
pub(crate) fn point(bytes: &[u8; 32]) -> Option<RistrettoPoint> {
    CompressedRistretto(*bytes).decompress()
}

/// A canonical scalar, decoded.
pub(crate) fn scalar(bytes: &[u8; 32]) -> Option<Scalar> {
    Option::from(Scalar::from_canonical_bytes(*bytes))
}

/// The statement's fields, in the order the hashes take them.
fn statement_into(h: &mut Sha512, st: &Statement) {
    h.update(attempt_bytes(&st.session, &st.context));
    h.update(st.dealer.to_be_bytes());
    h.update(st.receiver.to_be_bytes());
    h.update(st.record);
    h.update(st.holder_key);
    h.update(st.fresh);
}

/// The challenge `c`.
fn challenge(st: &Statement, shared: &[u8; 32], k1: &RistrettoPoint, k2: &RistrettoPoint) -> Scalar {
    let mut h = Sha512::new();
    h.update(COMPLAINT_TAG);
    statement_into(&mut h, st);
    h.update(shared);
    h.update(k1.compress().as_bytes());
    h.update(k2.compress().as_bytes());
    let mut wide = [0u8; 64];
    wide.copy_from_slice(h.finalize().as_slice());
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// The prover's `k`: a hash of fresh randomness, the secret and the
/// statement, so a weak random source alone doesn't give `k` away.
fn nonce<R: RngCore + CryptoRng>(rng: &mut R, st: &Statement, x: &Scalar) -> Scalar {
    let mut fresh = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut fresh[..]);
    let secret = Zeroizing::new(x.to_bytes());
    let mut h = Sha512::new();
    h.update(NONCE_TAG);
    h.update(&fresh[..]);
    h.update(&secret[..]);
    statement_into(&mut h, st);
    let mut wide = Zeroizing::new([0u8; 64]);
    wide.copy_from_slice(h.finalize().as_slice());
    Scalar::from_bytes_mod_order_wide(&wide)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    /// The group order, little-endian: the smallest scalar encoding that
    /// isn't canonical.
    const ORDER: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    fn random_scalar(rng: &mut ChaCha20Rng) -> Scalar {
        let mut wide = [0u8; 64];
        rng.fill_bytes(&mut wide);
        Scalar::from_bytes_mod_order_wide(&wide)
    }

    fn public(secret: &Scalar) -> [u8; 32] {
        RistrettoPoint::mul_base(secret).compress().to_bytes()
    }

    /// A holder's encryption secret `x`, a dealer's fresh secret `e`, and
    /// the statement about dealer 2's piece for seat 5.
    fn setup(rng: &mut ChaCha20Rng) -> (Scalar, Scalar, Statement) {
        let x = random_scalar(rng);
        let e = random_scalar(rng);
        let st = Statement {
            session: Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 1 },
            context: [4; 32],
            dealer: 2,
            receiver: 5,
            record: [6; 32],
            holder_key: public(&x),
            fresh: public(&e),
        };
        (x, e, st)
    }

    #[test]
    fn a_true_complaint_holds_and_names_the_dealer_s_shared_point() {
        let mut rng = ChaCha20Rng::from_seed([1; 32]);
        let (x, e, st) = setup(&mut rng);
        let complaint = prove(&mut rng, &st, &x).unwrap();
        assert!(check(&st, &complaint));
        // The dealer reached the same point from its side: e times P.
        let p = point(&st.holder_key).unwrap();
        assert_eq!(complaint.shared(), (p * e).compress().to_bytes());
        let back = Complaint::from_bytes(&complaint.to_bytes()).unwrap();
        assert_eq!(back, complaint);
        assert!(check(&st, &back));
        // A second proof of the same point also holds.
        assert!(check(&st, &prove(&mut rng, &st, &x).unwrap()));
    }

    #[test]
    fn a_proof_fails_for_every_other_statement() {
        let mut rng = ChaCha20Rng::from_seed([2; 32]);
        let (x, _, st) = setup(&mut rng);
        let complaint = prove(&mut rng, &st, &x).unwrap();
        let other = public(&random_scalar(&mut rng));
        let changed = [
            ("network", Statement { session: Session { network_id: [9; 32], ..st.session }, ..st.clone() }),
            ("champion", Statement { session: Session { champion_id: [9; 32], ..st.session }, ..st.clone() }),
            ("term", Statement { session: Session { term: 4, ..st.session }, ..st.clone() }),
            ("attempt", Statement { session: Session { attempt: 2, ..st.session }, ..st.clone() }),
            ("context", Statement { context: [9; 32], ..st.clone() }),
            ("dealer", Statement { dealer: 3, ..st.clone() }),
            ("receiver", Statement { receiver: 6, ..st.clone() }),
            ("record", Statement { record: [9; 32], ..st.clone() }),
            ("holder key", Statement { holder_key: other, ..st.clone() }),
            ("fresh point", Statement { fresh: other, ..st.clone() }),
        ];
        for (what, other_st) in &changed {
            assert!(!check(other_st, &complaint), "{what}");
        }
        assert!(check(&st, &complaint));
    }

    #[test]
    fn a_later_record_of_the_same_holder_proves_nothing_about_the_named_one() {
        let mut rng = ChaCha20Rng::from_seed([3; 32]);
        let (x, _, named) = setup(&mut rng);
        let later_x = random_scalar(&mut rng);
        let later = Statement { record: [7; 32], holder_key: public(&later_x), ..named.clone() };
        assert_eq!(prove(&mut rng, &named, &later_x), Err(Error::Params("the secret is not the named record's")));
        let under_later = prove(&mut rng, &later, &later_x).unwrap();
        assert!(check(&later, &under_later));
        assert!(!check(&named, &under_later), "the first list named the earlier record");
        let under_named = prove(&mut rng, &named, &x).unwrap();
        assert!(!check(&later, &under_named));
    }

    #[test]
    fn a_made_up_point_or_a_changed_proof_fails() {
        let mut rng = ChaCha20Rng::from_seed([4; 32]);
        let (x, _, st) = setup(&mut rng);
        let complaint = prove(&mut rng, &st, &x).unwrap();
        let mut made_up = complaint.to_bytes();
        made_up[..32].copy_from_slice(&public(&random_scalar(&mut rng)));
        assert!(!check(&st, &Complaint::from_bytes(&made_up).unwrap()));
        for at in [32, 63, 64, 95] {
            let mut changed = complaint.to_bytes();
            changed[at] ^= 1;
            match Complaint::from_bytes(&changed) {
                Ok(c) => assert!(!check(&st, &c), "byte {at}"),
                Err(e) => assert_eq!(e, Error::Malformed("complaint")),
            }
        }
    }

    #[test]
    fn bytes_that_break_the_format_are_refused() {
        let mut rng = ChaCha20Rng::from_seed([5; 32]);
        let (x, _, st) = setup(&mut rng);
        let bytes = prove(&mut rng, &st, &x).unwrap().to_bytes();
        let malformed: Result<Complaint, Error> = Err(Error::Malformed("complaint"));
        assert_eq!(Complaint::from_bytes(&bytes[..COMPLAINT_LEN - 1]), malformed);
        let mut longer = bytes.to_vec();
        longer.push(0);
        assert_eq!(Complaint::from_bytes(&longer), malformed);
        // Shared points that aren't canonical encodings: the high bit set,
        // the field's p + 1 with the high bit clear, and a negative s.
        let mut p_plus_one = [0xffu8; 32];
        p_plus_one[0] = 0xee;
        p_plus_one[31] = 0x7f;
        let mut negative = [0u8; 32];
        negative[0] = 1;
        for bad in [[0xffu8; 32], p_plus_one, negative] {
            let mut bad_point = bytes;
            bad_point[..32].copy_from_slice(&bad);
            assert_eq!(Complaint::from_bytes(&bad_point), malformed);
        }
        for at in [32, 64] {
            let mut big = bytes;
            big[at..at + 32].copy_from_slice(&ORDER);
            assert_eq!(Complaint::from_bytes(&big), malformed, "scalar at {at}");
        }
        // A fresh point or a holder's key that doesn't decode: no proof is
        // made, and none holds.
        let complaint = Complaint::from_bytes(&bytes).unwrap();
        let bad_fresh = Statement { fresh: [0xff; 32], ..st.clone() };
        assert_eq!(prove(&mut rng, &bad_fresh, &x), Err(Error::Malformed("dealer's fresh point")));
        assert!(!check(&bad_fresh, &complaint));
        let bad_key = Statement { holder_key: [0xff; 32], ..st.clone() };
        assert_eq!(prove(&mut rng, &bad_key, &x), Err(Error::Malformed("holder's encryption key")));
        assert!(!check(&bad_key, &complaint));
    }

    /// The challenge written out byte by byte, with the values `setup`
    /// uses: the tag, the attempt (network id, champion, term, the seat
    /// table's hash, the attempt number), the dealer's and the receiver's
    /// seats, the record, P, E, S, K1 and K2. A field dropped or moved in
    /// `challenge` fails here.
    #[test]
    fn the_challenge_hashes_each_field_in_order() {
        let mut rng = ChaCha20Rng::from_seed([6; 32]);
        let (x, _, st) = setup(&mut rng);
        let complaint = prove(&mut rng, &st, &x).unwrap();
        let (c, z) = (scalar(&complaint.c).unwrap(), scalar(&complaint.z).unwrap());
        let p = point(&st.holder_key).unwrap();
        let e = point(&st.fresh).unwrap();
        let s = point(&complaint.shared).unwrap();
        let k1 = RistrettoPoint::mul_base(&z) - p * c;
        let k2 = e * z - s * c;
        let mut h = Sha512::new();
        h.update(b"6529.ChampionKeysComplaint.v1");
        h.update([1u8; 32]);
        h.update([2u8; 32]);
        h.update(3u64.to_be_bytes());
        h.update([4u8; 32]);
        h.update(1u32.to_be_bytes());
        h.update(2u16.to_be_bytes());
        h.update(5u16.to_be_bytes());
        h.update([6u8; 32]);
        h.update(st.holder_key);
        h.update(st.fresh);
        h.update(complaint.shared);
        h.update(k1.compress().to_bytes());
        h.update(k2.compress().to_bytes());
        let mut wide = [0u8; 64];
        wide.copy_from_slice(h.finalize().as_slice());
        assert_eq!(Scalar::from_bytes_mod_order_wide(&wide), c);
    }

    /// A complainer that knows x picks k and a, commits K1 = kB and
    /// K2 = aE, takes c from the true S, and answers z = k + cx for
    /// S' = xE + (k - a)/c E. Both points then remake to K1 and K2, so only
    /// S in the challenge refuses the forged point.
    #[test]
    fn a_shared_point_forged_against_the_challenge_is_refused() {
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let (x, _, st) = setup(&mut rng);
        let p = point(&st.holder_key).unwrap();
        let e = point(&st.fresh).unwrap();
        let true_s = (e * x).compress().to_bytes();
        let (k, a) = (random_scalar(&mut rng), random_scalar(&mut rng));
        assert_ne!(k, a);
        let (k1, k2) = (RistrettoPoint::mul_base(&k), e * a);
        let c = challenge(&st, &true_s, &k1, &k2);
        let z = k + c * x;
        let forged_s = e * x + e * ((k - a) * c.invert());
        assert_ne!(forged_s.compress().to_bytes(), true_s);
        assert_eq!(RistrettoPoint::mul_base(&z) - p * c, k1);
        assert_eq!(e * z - forged_s * c, k2);
        let forged = Complaint { shared: forged_s.compress().to_bytes(), c: c.to_bytes(), z: z.to_bytes() };
        assert!(!check(&st, &forged));
    }

    /// The proof refuses no identity point: with E the identity, S is the
    /// identity for every x and the proof holds; with P the identity, x = 0
    /// proves. Key creation refuses both before any complaint: a round 2
    /// whose fresh point is the identity counts as missing
    /// ([`crate::encrypt::parse`]), and a record whose encryption key is the
    /// identity is no record (`Record::keys_usable` in the service).
    #[test]
    fn identity_points_are_left_to_the_round_2_and_record_checks() {
        let mut rng = ChaCha20Rng::from_seed([8; 32]);
        let (x, _, st) = setup(&mut rng);
        let identity = [0u8; 32];
        let at_identity = Statement { fresh: identity, ..st.clone() };
        let complaint = prove(&mut rng, &at_identity, &x).unwrap();
        assert_eq!(complaint.shared(), identity);
        assert!(check(&at_identity, &complaint));
        let mut moved = complaint.to_bytes();
        moved[..32].copy_from_slice(&public(&random_scalar(&mut rng)));
        assert!(!check(&at_identity, &Complaint::from_bytes(&moved).unwrap()));
        let zero_key = Statement { holder_key: identity, ..st.clone() };
        let complaint = prove(&mut rng, &zero_key, &Scalar::ZERO).unwrap();
        assert_eq!(complaint.shared(), identity);
        assert!(check(&zero_key, &complaint));
    }
}
