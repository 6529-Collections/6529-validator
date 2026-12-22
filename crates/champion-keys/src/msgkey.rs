//! A signing service's two keys of its own, published once in a record
//! signed by its roster key: an Ed25519 key that signs its messages, and a
//! Ristretto255 encryption key that dealers seal its pieces to. Neither is
//! the validator's BLS key, its network identity key or its limited key.
//!
//! Both are written over curve25519-dalek, the library and version of
//! chain-tx's Ed25519 checks, and message signatures are checked with
//! chain-tx's ZIP-215 check.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::complaint::{self, Complaint, Statement};
use crate::encrypt::usable_point;
use crate::Error;

/// The tag of the hash an encryption key's secret scalar comes from.
const ENC_SECRET_TAG: &[u8] = b"6529.ChampionKeysEncSecret.v1";

fn sha512(parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    let mut out = Zeroizing::new([0u8; 64]);
    out.copy_from_slice(h.finalize().as_slice());
    out
}

/// An RFC 8032 Ed25519 key that signs a service's messages.
pub struct MessageKey {
    /// The clamped scalar `a`, little-endian.
    a: [u8; 32],
    /// The second half of SHA-512(seed): the nonce prefix.
    prefix: [u8; 32],
    public: [u8; 32],
}

impl MessageKey {
    /// The key of a 32-byte seed (RFC 8032 section 5.1.5).
    pub fn from_seed(seed: &[u8; 32]) -> MessageKey {
        let h = sha512(&[&seed[..]]);
        let mut a = [0u8; 32];
        a.copy_from_slice(&h[..32]);
        a[0] &= 248;
        a[31] &= 127;
        a[31] |= 64;
        let mut prefix = [0u8; 32];
        prefix.copy_from_slice(&h[32..]);
        let public = EdwardsPoint::mul_base(&Scalar::from_bytes_mod_order(a)).compress().to_bytes();
        MessageKey { a, prefix, public }
    }

    /// A new key from OS or test randomness.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> MessageKey {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut seed[..]);
        MessageKey::from_seed(&seed)
    }

    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    /// An RFC 8032 signature of `msg` (section 5.1.6).
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        let r = Scalar::from_bytes_mod_order_wide(&sha512(&[&self.prefix[..], msg]));
        let big_r = EdwardsPoint::mul_base(&r).compress().to_bytes();
        let k = Scalar::from_bytes_mod_order_wide(&sha512(&[&big_r[..], &self.public[..], msg]));
        let s = r + k * Scalar::from_bytes_mod_order(self.a);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&big_r);
        sig[32..].copy_from_slice(&s.to_bytes());
        sig
    }
}

impl Drop for MessageKey {
    fn drop(&mut self) {
        self.a.zeroize();
        self.prefix.zeroize();
    }
}

/// Whether `sig` is a signature of `msg` by `public` under the chain's
/// ZIP-215 rules.
pub fn verify(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    chain_tx::sig::verify_ed25519(public, msg, sig).is_ok()
}

/// A Ristretto255 key that pieces are sealed to ([`crate::encrypt`]): a
/// secret scalar `x` and its point `P = xB`, the key a record names.
pub struct EncKey {
    /// `x`, canonical, little-endian.
    x: [u8; 32],
    public: [u8; 32],
}

impl EncKey {
    /// The key of a 32-byte secret: `x` is SHA-512 of a tag and the secret,
    /// reduced to a scalar.
    pub fn from_secret(secret: &[u8; 32]) -> EncKey {
        let x = Scalar::from_bytes_mod_order_wide(&sha512(&[ENC_SECRET_TAG, &secret[..]]));
        EncKey { x: x.to_bytes(), public: RistrettoPoint::mul_base(&x).compress().to_bytes() }
    }

    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> EncKey {
        let mut secret = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut secret[..]);
        EncKey::from_secret(&secret)
    }

    pub fn public(&self) -> [u8; 32] {
        self.public
    }

    fn scalar(&self) -> Scalar {
        Scalar::from_bytes_mod_order(self.x)
    }

    /// The shared point `xE` with a dealer's fresh point `E`, or None when
    /// `E` doesn't decode or is the identity point.
    pub fn shared(&self, fresh: &[u8; 32]) -> Option<Zeroizing<[u8; 32]>> {
        let e = usable_point(fresh)?;
        Some(Zeroizing::new((e * self.scalar()).compress().to_bytes()))
    }

    /// The complaint about the piece `st` names, proved with this key.
    /// Refused unless `st`'s holder key is this key's point.
    pub fn complain<R: RngCore + CryptoRng>(&self, rng: &mut R, st: &Statement) -> Result<Complaint, Error> {
        complaint::prove(rng, st, &self.scalar())
    }
}

impl Drop for EncKey {
    fn drop(&mut self) {
        self.x.zeroize();
    }
}

/// Whether a record's message key is usable: a key the chain would enroll
/// (strictly encoded, not of small order) that is also of prime order,
/// with no small-order part. The chain's enroll test admits a key with a
/// small-order part; this one doesn't. Message signatures are checked with
/// the chain's ZIP-215 check alone ([`verify`]), which gives the same
/// answer singly or in a batch.
pub fn message_key_usable(public: &[u8; 32]) -> bool {
    chain_tx::sig::is_enrollable_ed25519_key(public)
        && CompressedEdwardsY(*public).decompress().is_some_and(|p| p.is_torsion_free())
}

/// Whether pieces can be sealed to an encryption key: a canonical
/// Ristretto255 encoding of a point other than the identity
/// ([`usable_point`]). The answer depends on the key's bytes alone, so
/// every node gives the same one.
pub fn enc_key_usable(public: &[u8; 32]) -> bool {
    usable_point(public).is_some()
}

/// A service's two secrets: the message key's seed and the encryption
/// key's secret.
/// They are kept on disk with the record that names their public keys, so
/// a node that restarts keeps the keys its record names
/// ([`crate::store::ShareStore::save_service_keys`]).
pub struct ServiceKeys {
    seed: [u8; 32],
    secret: [u8; 32],
}

impl ServiceKeys {
    /// Two new secrets from OS or test randomness.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> ServiceKeys {
        let mut keys = ServiceKeys { seed: [0; 32], secret: [0; 32] };
        rng.fill_bytes(&mut keys.seed);
        rng.fill_bytes(&mut keys.secret);
        keys
    }

    /// The seed, then the secret.
    pub fn from_bytes(bytes: &[u8; 64]) -> ServiceKeys {
        let mut keys = ServiceKeys { seed: [0; 32], secret: [0; 32] };
        keys.seed.copy_from_slice(&bytes[..32]);
        keys.secret.copy_from_slice(&bytes[32..]);
        keys
    }

    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.seed);
        out[32..].copy_from_slice(&self.secret);
        out
    }

    pub fn message_key(&self) -> MessageKey {
        MessageKey::from_seed(&self.seed)
    }

    pub fn enc_key(&self) -> EncKey {
        EncKey::from_secret(&self.secret)
    }
}

impl Drop for ServiceKeys {
    fn drop(&mut self) {
        self.seed.zeroize();
        self.secret.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::SeedableRng;

    fn hex32(s: &str) -> [u8; 32] {
        chain_tx::hash::unhex32(s).unwrap()
    }

    fn hex64(s: &str) -> [u8; 64] {
        chain_tx::hash::unhex(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn rfc_8032_test_vectors_1_and_2() {
        let k = MessageKey::from_seed(&hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
        assert_eq!(k.public(), hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"));
        let sig = hex64(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        assert_eq!(k.sign(b""), sig);
        assert!(verify(&k.public(), b"", &sig));

        let k = MessageKey::from_seed(&hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"));
        assert_eq!(k.public(), hex32("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"));
        let sig = hex64(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        );
        assert_eq!(k.sign(&[0x72]), sig);
        assert!(verify(&k.public(), &[0x72], &sig));
        assert!(!verify(&k.public(), &[0x73], &sig));
    }

    #[test]
    fn both_sides_reach_the_same_shared_point() {
        let mut rng = ChaCha20Rng::from_seed([7; 32]);
        let holder = EncKey::generate(&mut rng);
        let dealer = EncKey::generate(&mut rng);
        assert_ne!(holder.public(), dealer.public());
        assert_eq!(*holder.shared(&dealer.public()).unwrap(), *dealer.shared(&holder.public()).unwrap());
        assert_eq!(EncKey::from_secret(&[7; 32]).public(), EncKey::from_secret(&[7; 32]).public());
        assert_ne!(EncKey::from_secret(&[7; 32]).public(), EncKey::from_secret(&[8; 32]).public());
        assert!(usable_point(&holder.public()).is_some());
    }

    /// A fixed vector, worked outside the crate with RFC 9496's encoding
    /// (checked there against the RFC's encodings of B, 2B, 3B and 4B): the
    /// same key file gives the same published key on every build.
    #[test]
    fn an_encryption_key_from_a_fixed_secret_is_the_same_on_every_build() {
        let k = EncKey::from_secret(&[7; 32]);
        assert_eq!(k.x, hex32("2ea379c352a02f68f5224e920e0db8780e341300d6ce1f9d4eec5e43d6c28a0e"));
        assert_eq!(k.public(), hex32("e85341b580a67eded71c9d6c5ec482f14fd6b37b28bed33052c0296e95b9b578"));
    }

    #[test]
    fn a_complaint_made_with_the_key_checks() {
        let mut rng = ChaCha20Rng::from_seed([8; 32]);
        let holder = EncKey::generate(&mut rng);
        let fresh = EncKey::generate(&mut rng).public();
        let st = Statement {
            session: crate::Session { network_id: [1; 32], champion_id: [2; 32], term: 3, attempt: 0 },
            context: [4; 32],
            dealer: 1,
            receiver: 2,
            record: [5; 32],
            holder_key: holder.public(),
            fresh,
        };
        let c = holder.complain(&mut rng, &st).unwrap();
        assert!(complaint::check(&st, &c));
        assert_eq!(c.shared(), *holder.shared(&fresh).unwrap());
        assert!(EncKey::generate(&mut rng).complain(&mut rng, &st).is_err(), "another key's secret");
    }

    #[test]
    fn service_keys_read_back_give_the_same_public_keys() {
        let keys = ServiceKeys::generate(&mut rand_core::OsRng);
        let back = ServiceKeys::from_bytes(&keys.to_bytes());
        assert_eq!(back.message_key().public(), keys.message_key().public());
        assert_eq!(back.enc_key().public(), keys.enc_key().public());
        assert_ne!(keys.message_key().public(), ServiceKeys::generate(&mut rand_core::OsRng).message_key().public());
    }

    #[test]
    fn a_fresh_point_that_is_the_identity_or_does_not_decode_gives_nothing() {
        let k = EncKey::from_secret(&[7; 32]);
        assert!(k.shared(&[0; 32]).is_none(), "the identity point");
        assert!(k.shared(&[0xff; 32]).is_none(), "not a canonical encoding");
        let mut odd = [0u8; 32];
        odd[0] = 1;
        assert!(k.shared(&odd).is_none(), "a negative field element");
        for bad in [[0; 32], [0xff; 32], odd] {
            assert!(!enc_key_usable(&bad));
        }
        assert!(enc_key_usable(&k.public()));
        assert!(enc_key_usable(&EncKey::generate(&mut rand_core::OsRng).public()));
    }

    /// (0, -1), the point of order 2: y = p - 1.
    fn order_two() -> [u8; 32] {
        let mut y = [0xff; 32];
        y[0] = 0xec;
        y[31] = 0x7f;
        y
    }

    #[test]
    fn a_message_key_with_a_small_order_part_is_not_usable() {
        assert!(message_key_usable(&MessageKey::generate(&mut rand_core::OsRng).public()));
        let two = CompressedEdwardsY(order_two()).decompress().unwrap();
        assert!(two.is_small_order());
        let mixed = (curve25519_dalek::constants::ED25519_BASEPOINT_POINT + two).compress().to_bytes();
        // The chain's enroll test admits it; the record check doesn't.
        assert!(chain_tx::sig::is_enrollable_ed25519_key(&mixed));
        assert!(!message_key_usable(&mixed));
        assert!(!message_key_usable(&order_two()));
    }
}
