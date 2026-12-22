//! A seat's share of the key, and signing.
//!
//! Signing is RFC 9591's two rounds. Each signing seat publishes a nonce
//! commitment for one message (round 1). The collector takes `threshold`
//! commitments and publishes the signing package. Each chosen seat checks
//! the package and publishes its partial signature (round 2). Anyone with
//! the public part adds them up, and a wrong partial signature names its
//! seat.
//!
//! Nonces live in memory only. [`Nonces`] can't be cloned, written or
//! sent, and signing consumes it. A nonce used twice reveals the piece, and
//! a machine restored from an old copy could repeat one if nonces were on
//! disk; so after a restart a member's earlier commitments are void and it
//! makes fresh ones.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::B32;
use chain_tx::schema::Reader;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::frost;
use crate::{culprit_seat, exact, frost_error, identifier, put_bytes, Error, Seat, ToWire};

/// The public part of a committee's key: the group key and every seat's
/// public check value. It holds nothing secret, and anyone holding it can
/// add up partial signatures and name a seat whose part is wrong.
#[derive(Clone, Debug)]
pub struct PublicPart {
    package: frost::keys::PublicKeyPackage,
    group_key: [u8; 32],
}

impl PublicPart {
    /// Refuses a group key the chain would not enroll.
    pub(crate) fn new(package: frost::keys::PublicKeyPackage) -> Result<PublicPart, Error> {
        let group_key = exact::<32>(&package.verifying_key().serialize().to_wire()?, "group key")?;
        if !chain_tx::sig::is_enrollable_ed25519_key(&group_key) {
            return Err(Error::NotEnrollable);
        }
        Ok(PublicPart { package, group_key })
    }

    /// The champion's public key: what KEY_INSTALL or TERM_SWITCH carries,
    /// and what every signature is checked against.
    pub fn group_key(&self) -> [u8; 32] {
        self.group_key
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.package.serialize().to_wire()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<PublicPart, Error> {
        let package = frost::keys::PublicKeyPackage::deserialize(bytes).map_err(|_| Error::Malformed("public part"))?;
        PublicPart::new(package)
    }
}

/// A seat's share of the champion's key: its secret piece, with the public
/// part.
pub struct KeyShare {
    seat: Seat,
    key_package: frost::keys::KeyPackage,
    public: PublicPart,
}

/// The largest encoded public part or key package accepted from a file.
const MAX_PACKAGE: u32 = 256 * 1024;

impl KeyShare {
    pub(crate) fn new(seat: Seat, key_package: frost::keys::KeyPackage, public: PublicPart) -> Result<KeyShare, Error> {
        let id = identifier(seat)?;
        if *key_package.identifier() != id {
            return Err(Error::Malformed("a key share of another seat"));
        }
        if key_package.verifying_key() != public.package.verifying_key() {
            return Err(Error::Malformed("a key share of another key"));
        }
        if public.package.verifying_shares().get(&id) != Some(key_package.verifying_share()) {
            return Err(Error::Malformed("a key share whose check value is not the public one"));
        }
        Ok(KeyShare { seat, key_package, public })
    }

    pub fn seat(&self) -> Seat {
        self.seat
    }

    pub fn group_key(&self) -> [u8; 32] {
        self.public.group_key
    }

    pub fn public(&self) -> &PublicPart {
        &self.public
    }

    /// How many seats must sign.
    pub fn threshold(&self) -> u16 {
        *self.key_package.min_signers()
    }

    /// For the piece file: `seat (2) | public part | key package`, each part
    /// with a uint32 length.
    pub fn to_bytes(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        let key = Zeroizing::new(self.key_package.serialize().to_wire()?);
        let public = self.public.to_bytes()?;
        let mut out = Zeroizing::new(Vec::with_capacity(10 + public.len() + key.len()));
        out.extend_from_slice(&self.seat.to_be_bytes());
        put_bytes(&mut out, &public)?;
        put_bytes(&mut out, &key)?;
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<KeyShare, Error> {
        let bad = |_: u16| Error::Malformed("key share");
        let mut r = Reader::new(bytes);
        let seat = r.u16().map_err(bad)?;
        let n = r.len_prefix(MAX_PACKAGE).map_err(bad)?;
        let public = PublicPart::from_bytes(r.take(n).map_err(bad)?)?;
        let n = r.len_prefix(MAX_PACKAGE).map_err(bad)?;
        let key_package =
            frost::keys::KeyPackage::deserialize(r.take(n).map_err(bad)?).map_err(|_| Error::Malformed("key share"))?;
        r.finish().map_err(bad)?;
        KeyShare::new(seat, key_package, public)
    }
}

/// A seat's nonces for one signing round. In memory only: not Clone,
/// never written, consumed by [`sign`].
pub struct Nonces {
    seat: Seat,
    message: B32,
    nonces: frost::round1::SigningNonces,
}

impl Nonces {
    pub fn seat(&self) -> Seat {
        self.seat
    }
}

/// Round 1: fresh nonces for one message, and the commitment to publish,
/// `message (32) | commitments`.
pub fn commit<R: RngCore + CryptoRng>(
    share: &KeyShare,
    message: &B32,
    rng: &mut R,
) -> Result<(Nonces, Vec<u8>), Error> {
    let (nonces, commitments) = frost::round1::commit(share.key_package.signing_share(), rng);
    let mut body = message.to_vec();
    body.extend_from_slice(&commitments.serialize().to_wire()?);
    Ok((Nonces { seat: share.seat, message: *message, nonces }, body))
}

fn parse_commitment(seat: Seat, body: &[u8]) -> Result<(B32, frost::round1::SigningCommitments), Error> {
    let (message, rest) = body.split_first_chunk::<32>().ok_or(Error::BadCommitment { seat })?;
    let commitments =
        frost::round1::SigningCommitments::deserialize(rest).map_err(|_| Error::BadCommitment { seat })?;
    Ok((*message, commitments))
}

/// The collector: the signing package for `message`, from the first
/// `threshold` commitments by seat. Only the seats in `allowed` sign: the
/// key's seats, less any the collector leaves out. A commitment from any
/// other seat, or one that does not decode or names another message, is
/// refused with its seat, and the collector goes on without it.
pub fn package(
    message: &B32,
    commitments: &BTreeMap<Seat, Vec<u8>>,
    threshold: u16,
    allowed: &BTreeSet<Seat>,
) -> Result<Vec<u8>, Error> {
    if threshold < 2 {
        return Err(Error::Params("threshold"));
    }
    if let Some(seat) = commitments.keys().find(|s| !allowed.contains(*s)) {
        return Err(Error::BadCommitment { seat: *seat });
    }
    let mut chosen = BTreeMap::new();
    for (seat, body) in commitments {
        if chosen.len() == usize::from(threshold) {
            break;
        }
        let (m, c) = parse_commitment(*seat, body)?;
        if m != *message {
            return Err(Error::BadCommitment { seat: *seat });
        }
        chosen.insert(identifier(*seat)?, c);
    }
    if chosen.len() < usize::from(threshold) {
        return Err(Error::TooFewSigners);
    }
    frost::SigningPackage::new(chosen, &message[..]).serialize().to_wire()
}

/// The seats a signing package chose.
pub fn package_seats(package: &[u8], seats: impl IntoIterator<Item = Seat>) -> Result<Vec<Seat>, Error> {
    let pkg = frost::SigningPackage::deserialize(package).map_err(|_| Error::Malformed("signing package"))?;
    let mut chosen = Vec::new();
    for seat in seats {
        if pkg.signing_commitments().contains_key(&identifier(seat)?) {
            chosen.push(seat);
        }
    }
    Ok(chosen)
}

/// Round 2: checks the signing package and signs. The package must be for
/// `message`, the message these nonces were made for, hold at least the
/// threshold of commitments and hold this seat's own (the library checks
/// that it matches these nonces). The nonces are consumed whatever happens.
pub fn sign(share: &KeyShare, nonces: Nonces, package: &[u8], message: &B32) -> Result<Vec<u8>, Error> {
    let Nonces { seat, message: committed, nonces } = nonces;
    if seat != share.seat || committed != *message {
        return Err(Error::Params("nonces for another seat or message"));
    }
    let pkg = frost::SigningPackage::deserialize(package).map_err(|_| Error::Malformed("signing package"))?;
    if pkg.message()[..] != message[..] {
        return Err(Error::Params("a signing package for another message"));
    }
    if pkg.signing_commitments().len() < usize::from(share.threshold()) {
        return Err(Error::TooFewSigners);
    }
    let part = frost::round2::sign(&pkg, &nonces, &share.key_package).map_err(frost_error)?;
    part.serialize().to_wire()
}

/// Adds up partial signatures into the champion's signature, then checks it
/// with the chain's ZIP-215 check against the group key. A partial
/// signature that fails against its seat's check value is named by its
/// seat; the round is then done again without it.
pub fn aggregate(public: &PublicPart, package: &[u8], parts: &BTreeMap<Seat, Vec<u8>>) -> Result<[u8; 64], Error> {
    let pkg = frost::SigningPackage::deserialize(package).map_err(|_| Error::Malformed("signing package"))?;
    let mut shares = BTreeMap::new();
    for (seat, bytes) in parts {
        let share = frost::round2::SignatureShare::deserialize(bytes).map_err(|_| Error::BadShare { seat: *seat })?;
        shares.insert(identifier(*seat)?, share);
    }
    let sig = frost::aggregate(&pkg, &shares, &public.package).map_err(|e| {
        match culprit_seat(&e, parts.keys().copied()) {
            Some(seat) => Error::BadShare { seat },
            None => frost_error(e),
        }
    })?;
    let sig = exact::<64>(&sig.serialize().to_wire()?, "signature")?;
    chain_tx::sig::verify_ed25519(&public.group_key, &pkg.message()[..], &sig).map_err(|_| Error::ChainCheck)?;
    Ok(sig)
}
