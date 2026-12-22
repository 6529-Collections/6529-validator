//! Signatures over txId (the network P28 §7.8).
//!
//! - keyType 1, secp256k1: 65 bytes `r || s || v`, `v` in {27, 28} and
//!   `s <= n/2`; `ecrecover(txId)` must give the keyId's address. The
//!   EIP-2098 64-byte form is refused, so each signature has one encoding.
//! - keyType 2, Ed25519 under ZIP-215: `S` must be below the group order;
//!   `A` and `R` may be any encoding that decodes, canonical or not; the
//!   check is the cofactored equation `[8][S]B = [8]R + [8][k]A` with
//!   `k = SHA-512(R || A || M)` over the encodings as given. The batch
//!   check is a random linear combination of the same equation, so it
//!   agrees with the single checks except with probability 2^-128, and a
//!   node that batches can't split from one that doesn't.
//! - keyType 5, raw P-256 (rule version 9, proposed): 64 bytes `r || s`,
//!   `1 <= r < n`, `1 <= s <= n/2`, ECDSA over `e = SHA-256(txId)`; the
//!   proof is the key, SEC1 compressed (`verify_p256_tx`).
//! - keyType 6, a passkey (WebAuthn assertion, ES256; rule version 9,
//!   proposed): 64 bytes `r || s` as keyType 5's, over `authenticatorData
//!   || SHA-256(clientDataJSON)`, which the chain rebuilds byte by byte from
//!   the proof's fields (`WebAuthnProof`, `verify_webauthn_tx`). It never
//!   parses JSON.
//!
//! A key of type 5 or 6 is named by its key address,
//! `ids::key_address(keyType, keyDesc)`: the proof carries the key
//! description, so the check needs no state.
//!
//! The Ed25519 checks are written over curve25519-dalek, in a fixed order,
//! so the result is a function of the inputs alone. The executor reaches
//! the curve arithmetic through `Verifier`, so a zkVM build can swap in its
//! own precompiles without touching the rules: every rule on an encoding,
//! a key description or client data is checked here, outside it.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{IsIdentity, VartimeMultiscalarMul};
use k256::ecdsa::{RecoveryId, Signature as EcdsaSignature, VerifyingKey};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

use crate::codes;
use crate::hash::{keccak256, keccak256_parts, Abi, B32};
use crate::ids;
use crate::passkeys::{self, KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use crate::schema::Reader;

/// Why a signature was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigError {
    /// keyType 1: `v` not in {27, 28}. A non-canonical encoding.
    BadV,
    /// keyType 1, 5 and 6: `s` above `n/2`. A non-canonical encoding.
    HighS,
    /// keyType 2: `S` at or above the group order. A non-canonical encoding.
    NonCanonicalS,
    /// The encoding is canonical but the signature is not valid: `r` or `s`
    /// out of range, no key recovers, the key or `R` does not decode, or the
    /// equation fails.
    Invalid,
    /// keyType 5 and 6: the key description does not decode: a keyType-5
    /// proof that is not 33 bytes, a point prefix other than 2 or 3, an `x`
    /// that names no point of P-256, a keyType-6 proof that does not frame
    /// a WebAuthnProof, a keyDesc6 of the wrong length, `req` other than 0
    /// or 1, or an rpId outside its grammar. KEY_DESC (`passkeys`).
    KeyDesc,
    /// keyType 6: the authenticator's flags: UP clear, UV clear on a key
    /// that requires it, or AT or ED set. AUTH_FLAGS (`passkeys`).
    AuthFlags,
    /// keyType 6: the client data the chain rebuilds: a port on an https
    /// rpId, a batch that is not 2 to 8 ascending txIds holding this one, a
    /// form other than 0 or 1, or a tail outside its rules. CLIENT_DATA
    /// (`passkeys`).
    ClientData,
}

impl SigError {
    /// Whether the refusal is about the encoding (P40's 0x0202, found
    /// without the key) rather than validity (0x0201) or a passkey's own
    /// codes.
    pub fn is_encoding(self) -> bool {
        matches!(self, SigError::BadV | SigError::HighS | SigError::NonCanonicalS)
    }

    /// The code step 8 refuses with: 0x0202 for an encoding, 0x0201 for an
    /// invalid signature, and KEY_DESC, AUTH_FLAGS or CLIENT_DATA for a key
    /// of type 5 or 6 (`passkeys`).
    pub fn code(self) -> u16 {
        match self {
            SigError::BadV | SigError::HighS | SigError::NonCanonicalS => codes::NONCANONICAL_SIGNATURE,
            SigError::Invalid => codes::BAD_SIGNATURE,
            SigError::KeyDesc => passkeys::KEY_DESC,
            SigError::AuthFlags => passkeys::AUTH_FLAGS,
            SigError::ClientData => passkeys::CLIENT_DATA,
        }
    }
}

impl core::fmt::Display for SigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            SigError::BadV => "v not in {27, 28}",
            SigError::HighS => "s above n/2",
            SigError::NonCanonicalS => "Ed25519 S not below the group order",
            SigError::Invalid => "signature does not verify",
            SigError::KeyDesc => "key description does not decode",
            SigError::AuthFlags => "authenticator flags refused",
            SigError::ClientData => "client data refused",
        })
    }
}

impl std::error::Error for SigError {}

/// secp256k1's group order `n`, big-endian.
const SECP256K1_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
    0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];

/// `n/2` rounded down, big-endian: the largest low `s`.
const SECP256K1_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e,
    0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// keyType 1's encoding rules (P28 §7.8, P40 §2.1): `v` in {27, 28} and
/// `s <= n/2`, read as integers whatever their range. `r` and `s` outside
/// `1..n` are invalid signatures, found when recovering.
pub fn check_secp256k1_encoding(sig: &[u8; 65]) -> Result<(), SigError> {
    if sig[64] != 27 && sig[64] != 28 {
        return Err(SigError::BadV);
    }
    if sig[32..64] > SECP256K1_HALF_N[..] {
        return Err(SigError::HighS);
    }
    Ok(())
}

/// Whether a 65-byte secp256k1 signature is one a wallet signs under
/// keyType 1's rules, read without recovering: `v` 27 or 28, `r` from 1
/// to `n - 1` and `s` from 1 to `n / 2`. SERVING_GRANT's step 6 holds its
/// body signature to this (P61 1.17, check 6), and `recover_secp256k1`
/// refuses every signature it refuses.
pub fn is_canonical_secp256k1(sig: &[u8; 65]) -> bool {
    let in_range = |x: &[u8]| x.iter().any(|&b| b != 0) && x < &SECP256K1_N[..];
    check_secp256k1_encoding(sig).is_ok() && in_range(&sig[..32]) && in_range(&sig[32..64])
}

/// `ecrecover(digest)` under keyType 1's rules: the signer's address.
pub fn recover_secp256k1(digest: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
    check_secp256k1_encoding(sig)?;
    let in_range = |x: &[u8]| x.iter().any(|&b| b != 0) && x < &SECP256K1_N[..];
    if !in_range(&sig[..32]) || !in_range(&sig[32..64]) {
        return Err(SigError::Invalid);
    }
    let s = EcdsaSignature::from_slice(&sig[..64]).map_err(|_| SigError::Invalid)?;
    let rid = RecoveryId::new(sig[64] == 28, false);
    let vk = VerifyingKey::recover_from_prehash(digest, &s, rid).map_err(|_| SigError::Invalid)?;
    let point = vk.to_encoded_point(false);
    let h = keccak256(&point.as_bytes()[1..]);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    Ok(a)
}

/// The order of Ed25519's prime-order subgroup, little-endian.
const ED25519_L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// Whether an Ed25519 signature's `S` (its last 32 bytes, little-endian)
/// is below the group order: ZIP-215's one encoding rule for signatures.
pub fn is_canonical_ed25519(sig: &[u8; 64]) -> bool {
    for i in (0..32).rev() {
        let (a, b) = (sig[32 + i], ED25519_L[i]);
        if a != b {
            return a < b;
        }
    }
    false
}

/// Whether a session key may be enrolled with this public key: its
/// encoding is canonical and decodes to a point that is not of small
/// order. ZIP-215 accepts a small-order key, and under the cofactored
/// equation an identity `R` with `S` = 0 is then a valid signature of every
/// message, so anyone could sign as that key; and a non-canonical encoding
/// would give one point a second keyId. Checked once, when a grant enrolls
/// the key; verification itself stays ZIP-215.
pub fn is_enrollable_ed25519_key(public_key: &[u8; 32]) -> bool {
    match CompressedEdwardsY(*public_key).decompress() {
        Some(p) => p.compress().0 == *public_key && !p.is_small_order(),
        None => false,
    }
}

/// A signature's parts, decoded under ZIP-215: `A`, `R`, `S` and `k`.
struct Parts {
    a: EdwardsPoint,
    r: EdwardsPoint,
    s: Scalar,
    k: Scalar,
}

fn decode_ed25519(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<Parts, SigError> {
    let s_bytes: [u8; 32] = sig[32..].try_into().expect("32 bytes");
    let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(s_bytes)).ok_or(SigError::NonCanonicalS)?;
    // ZIP-215: any encoding that decodes, including y >= p and x = 0 with
    // the sign bit set; dalek's decompression accepts exactly those.
    let a = CompressedEdwardsY(*public_key).decompress().ok_or(SigError::Invalid)?;
    let r = CompressedEdwardsY(sig[..32].try_into().expect("32 bytes")).decompress().ok_or(SigError::Invalid)?;
    let mut h = Sha512::new();
    h.update(&sig[..32]);
    h.update(public_key);
    h.update(msg);
    let wide: [u8; 64] = h.finalize().as_slice().try_into().expect("SHA-512 is 64 bytes");
    let k = Scalar::from_bytes_mod_order_wide(&wide);
    Ok(Parts { a, r, s, k })
}

/// ZIP-215 verification of one Ed25519 signature: `[8]([S]B - R - [k]A)`
/// is the identity.
pub fn verify_ed25519(public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SigError> {
    let p = decode_ed25519(public_key, msg, sig)?;
    let sb_minus_ka = EdwardsPoint::vartime_double_scalar_mul_basepoint(&(-p.k), &p.a, &p.s);
    if (sb_minus_ka - p.r).mul_by_cofactor().is_identity() {
        Ok(())
    } else {
        Err(SigError::Invalid)
    }
}

/// A batch of Ed25519 checks, in the order pushed.
#[derive(Clone, Debug, Default)]
pub struct Ed25519Batch {
    items: Vec<([u8; 32], Vec<u8>, [u8; 64])>,
}

impl Ed25519Batch {
    pub fn new() -> Ed25519Batch {
        Ed25519Batch::default()
    }

    pub fn push(&mut self, public_key: [u8; 32], msg: &[u8], sig: [u8; 64]) {
        self.items.push((public_key, msg.to_vec(), sig));
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// True when every item passes `verify_ed25519`, up to the batch
    /// equation's chance of 2^-128 of accepting a batch with a bad item:
    /// `[8]([sum z_i S_i]B - sum [z_i]R_i - sum [z_i k_i]A_i)` is the
    /// identity, with 128-bit coefficients `z_i`. The coefficients come from
    /// keccak in counter mode, seeded with a hash of every item in order,
    /// so the verdict is a function of the batch alone: no OS randomness,
    /// the same computation on every node and in a zkVM, and a forger would
    /// have to find items whose own hash cancels their errors.
    pub fn verify(&self) -> bool {
        if self.items.is_empty() {
            return true;
        }
        let mut seed = Vec::with_capacity(self.items.len() * 128);
        for (pk, msg, sig) in &self.items {
            seed.extend_from_slice(pk);
            seed.extend_from_slice(&keccak256(msg));
            seed.extend_from_slice(sig);
        }
        let mut rng = SeededRng::new(Abi::tagged("6529.Ed25519Batch.v1").bytes32(&keccak256(&seed)).hash());
        let n = self.items.len();
        let mut scalars = Vec::with_capacity(2 * n + 1);
        let mut points = Vec::with_capacity(2 * n + 1);
        let mut b_coeff = Scalar::ZERO;
        scalars.push(Scalar::ZERO);
        points.push(ED25519_BASEPOINT_POINT);
        for (pk, msg, sig) in &self.items {
            let Ok(p) = decode_ed25519(pk, msg, sig) else { return false };
            let z = Scalar::from(rng.next_u128());
            b_coeff += z * p.s;
            scalars.push(-z);
            points.push(p.r);
            scalars.push(-(z * p.k));
            points.push(p.a);
        }
        scalars[0] = b_coeff;
        EdwardsPoint::vartime_multiscalar_mul(scalars, points).mul_by_cofactor().is_identity()
    }
}

/// keccak-256 in counter mode: the batch check's coefficients.
struct SeededRng {
    seed: B32,
    counter: u64,
}

impl SeededRng {
    fn new(seed: B32) -> SeededRng {
        SeededRng { seed, counter: 0 }
    }

    /// The next 128 bits: the first 16 bytes of `keccak256(seed ||
    /// counter)`.
    fn next_u128(&mut self) -> u128 {
        let block = keccak256_parts(&[&self.seed, &self.counter.to_be_bytes()]);
        self.counter += 1;
        u128::from_le_bytes(block[..16].try_into().expect("16 bytes"))
    }
}

/// P-256's group order `n`, big-endian.
const P256_N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `n/2` rounded down, big-endian: P-256's largest low `s`.
const P256_HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xde, 0x73, 0x7d,
    0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// SHA-256 of the concatenation of `parts`.
fn sha256(parts: &[&[u8]]) -> B32 {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().as_slice().try_into().expect("SHA-256 is 32 bytes")
}

/// A P-256 public key that decoded from its 33-byte SEC1 compressed form:
/// keyDesc5, and the first 33 bytes of keyDesc6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct P256Key {
    sec1: [u8; 33],
    key: P256VerifyingKey,
}

impl P256Key {
    /// keyType 5's checks 1 and 2: the prefix is 2 or 3, `x < p`, and
    /// `x^3 - 3x + b` has a square root mod p, the root of the prefix's
    /// parity being `y`. `None` otherwise (KEY_DESC). A compressed encoding
    /// cannot name the identity.
    pub fn decode(q: &[u8; 33]) -> Option<P256Key> {
        if q[0] != 2 && q[0] != 3 {
            return None;
        }
        P256VerifyingKey::from_sec1_bytes(q).ok().map(|key| P256Key { sec1: *q, key })
    }

    /// The 33 bytes it decoded from.
    pub fn sec1(&self) -> &[u8; 33] {
        &self.sec1
    }

    /// The decoded point, for a verifier.
    pub fn verifying_key(&self) -> &P256VerifyingKey {
        &self.key
    }
}

/// The range and encoding rules of a P-256 `r || s` (keyType 5's check 3,
/// keyType 6's check 7), both read big-endian: `1 <= r < n` and `1 <= s`,
/// else the signature is invalid (0x0201); then `s <= n/2`, else it is the
/// second encoding of a valid signature (0x0202), as keyType 1's high `s`
/// is. A client replaces `s` by `n - s` before it submits; `(r, n - s)`
/// verifies under standard ECDSA.
pub fn check_p256_scalars(sig: &[u8; 64]) -> Result<(), SigError> {
    let (r, s) = sig.split_at(32);
    let zero = |x: &[u8]| x.iter().all(|&b| b == 0);
    if zero(r) || r >= &P256_N[..] || zero(s) {
        return Err(SigError::Invalid);
    }
    if s > &P256_HALF_N[..] {
        return Err(SigError::HighS);
    }
    Ok(())
}

/// ECDSA verification over P-256 (FIPS 186-4) of `e`, a SHA-256 output read
/// as the integer of its 256 bits, by `key`, for an `r || s` that passed
/// `check_p256_scalars`: `Verifier::verify_p256`'s default. p256 checks the
/// equation only; the range and low-`s` rules are `check_p256_scalars`'s.
pub fn verify_p256(key: &P256Key, e: &B32, sig: &[u8; 64]) -> Result<(), SigError> {
    let s = P256Signature::from_slice(sig).map_err(|_| SigError::Invalid)?;
    key.key.verify_prehash(e, &s).map_err(|_| SigError::Invalid)
}

/// keyType 5, a raw P-256 key (rule version 9, proposed): the key address
/// that signed `tx_id`, or why the signature is refused, in the order of
/// the checks:
/// 1. the proof is keyDesc5, 33 bytes, prefix 2 or 3 (KEY_DESC);
/// 2. it decodes to a point of P-256 (KEY_DESC);
/// 3. `r` and `s` (0x0201, then 0x0202 for a high `s`);
/// 4. ECDSA with `e = SHA-256(txId)` (0x0201);
/// 5. the key address, `ids::key_address(5, keyDesc5)`.
///
/// The Secure Enclave, StrongBox and WebCrypto all sign "ECDSA with SHA-256
/// over a message", so signing the 32-byte txId as the message needs no
/// special API.
pub fn verify_p256_tx(v: &impl Verifier, tx_id: &B32, sig: &[u8; 64], proof: &[u8]) -> Result<[u8; 20], SigError> {
    let q: &[u8; 33] = proof.try_into().map_err(|_| SigError::KeyDesc)?;
    let key = P256Key::decode(q).ok_or(SigError::KeyDesc)?;
    check_p256_scalars(sig)?;
    v.verify_p256(&key, &sha256(&[tx_id]), sig)?;
    Ok(ids::key_address(KEY_TYPE_P256, q))
}

/// authenticatorData's flag bits that keyType 6 reads (WebAuthn's
/// authenticator data, byte 32).
pub mod auth_flag {
    /// User present: always required.
    pub const UP: u8 = 0x01;
    /// User verified: required when keyDesc6's `req` bit 0 is set.
    pub const UV: u8 = 0x04;
    /// Backup eligible and backed up: read by apps only, never by
    /// consensus, as they can change over a passkey's life.
    pub const BE: u8 = 0x08;
    pub const BS: u8 = 0x10;
    /// Attested credential data and extension data: never in an assertion
    /// the chain takes, so authenticatorData is always 37 bytes.
    pub const AT: u8 = 0x40;
    pub const ED: u8 = 0x80;
}

/// keyDesc6's bounds: `Q` (33) and `req` and `rpIdLen` (1 each), then an
/// rpId of 1 to 64 bytes. A WebAuthnProof's keyDesc6 outside them fails
/// KEY_DESC as it decodes.
pub const KEY_DESC6_MIN: usize = 36;
pub const KEY_DESC6_MAX: usize = 99;
/// The most txIds one batch approval covers.
pub const WEBAUTHN_BATCH_MAX: usize = 8;
/// The longest client data tail.
pub const WEBAUTHN_TAIL_MAX: usize = 160;
/// The longest WebAuthnProof that passes: a 99-byte keyDesc6, eight batch
/// ids and a full tail, each length and count a uint32, so
/// `4 + 99 + 1 + 4 + 1 + 2 + 4 + 8 * 32 + 4 + 160` bytes, and 609 for the
/// whole entry. Step 5 bounds no proof of key type 5 or 6 beyond the
/// list's own maximum; step 8 decodes it.
pub const WEBAUTHN_PROOF_MAX: usize = 535;

/// keyType 6's proof (rule version 9, proposed), CE-encoded: `(bytes
/// keyDesc6, uint8 flags, uint32 signCount, uint8 form, uint16 port,
/// list<bytes32> batch, bytes tail)`. The chain rebuilds clientDataJSON and
/// authenticatorData from it and the txId.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebAuthnProof {
    /// keyDesc6 = `bytes33 Q || uint8 req || uint8 rpIdLen || bytes rpId`:
    /// the key, whether it requires user verification (`req` bit 0), and
    /// its relying party.
    pub key_desc: Vec<u8>,
    /// authenticatorData's flags byte (`auth_flag`).
    pub flags: u8,
    /// authenticatorData's signature counter: carried, never compared.
    /// Synced passkeys always report 0, and nonces stop replay.
    pub sign_count: u32,
    /// 0: no crossOrigin member, as Safari writes it; 1:
    /// `,"crossOrigin":false`, as Chrome, Edge and Firefox write it.
    pub form: u8,
    /// The port of a page on "localhost"; 0 for none, and always for an
    /// https rpId.
    pub port: u16,
    /// Empty when the challenge is the txId; else 2 to 8 txIds, strictly
    /// ascending, one of them this transaction's, and the challenge is
    /// `batch_challenge(batch)`.
    pub batch: Vec<B32>,
    /// clientDataJSON after the members the chain writes: `}`, or `,` up to
    /// a closing `}` (`check_tail`).
    pub tail: Vec<u8>,
}

impl WebAuthnProof {
    /// CE of the proof: each `bytes` and `list` a uint32 length or count
    /// and its items, the integers big-endian.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.key_desc.len() + 32 * self.batch.len() + self.tail.len());
        out.extend_from_slice(&(self.key_desc.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.key_desc);
        out.push(self.flags);
        out.extend_from_slice(&self.sign_count.to_be_bytes());
        out.push(self.form);
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&(self.batch.len() as u32).to_be_bytes());
        for id in &self.batch {
            out.extend_from_slice(id);
        }
        out.extend_from_slice(&(self.tail.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.tail);
        out
    }

    /// Step 8's first part for keyType 6: the proof decoded field by
    /// field, with no bytes left over. A keyDesc6 outside 36 to 99
    /// bytes, or a proof too short to hold it, is KEY_DESC; any other
    /// failure (a field cut short, more than 8 batch ids, a tail outside 1
    /// to 160 bytes, trailing bytes) is CLIENT_DATA.
    pub fn decode(bytes: &[u8]) -> Result<WebAuthnProof, SigError> {
        let mut r = Reader::new(bytes);
        let n = r.u32().map_err(|_| SigError::KeyDesc)? as usize;
        if !(KEY_DESC6_MIN..=KEY_DESC6_MAX).contains(&n) {
            return Err(SigError::KeyDesc);
        }
        let key_desc = r.take(n).map_err(|_| SigError::KeyDesc)?.to_vec();
        let cut = |_: u16| SigError::ClientData;
        let flags = r.u8().map_err(cut)?;
        let sign_count = r.u32().map_err(cut)?;
        let form = r.u8().map_err(cut)?;
        let port = r.u16().map_err(cut)?;
        let count = r.u32().map_err(cut)? as usize;
        if count > WEBAUTHN_BATCH_MAX {
            return Err(SigError::ClientData);
        }
        let mut batch = Vec::with_capacity(count);
        for _ in 0..count {
            batch.push(r.b32().map_err(cut)?);
        }
        let n = r.u32().map_err(cut)? as usize;
        if !(1..=WEBAUTHN_TAIL_MAX).contains(&n) {
            return Err(SigError::ClientData);
        }
        let tail = r.take(n).map_err(cut)?.to_vec();
        r.finish().map_err(cut)?;
        Ok(WebAuthnProof { key_desc, flags, sign_count, form, port, batch, tail })
    }
}

/// keyDesc6, decoded (keyType 6's check 1).
struct KeyDesc6<'a> {
    key: P256Key,
    uv_required: bool,
    rp_id: &'a [u8],
}

/// keyType 6's check 1: `Q` decodes as keyType 5's does, `req` is 0 or 1,
/// `rpIdLen` is the rpId's length and the rpId follows its grammar
/// (`is_rp_id`); else KEY_DESC. The point, the costly part, is decoded
/// last.
fn decode_key_desc6(d: &[u8]) -> Result<KeyDesc6<'_>, SigError> {
    if !(KEY_DESC6_MIN..=KEY_DESC6_MAX).contains(&d.len()) {
        return Err(SigError::KeyDesc);
    }
    let (req, rp_id) = (d[33], &d[35..]);
    if req > 1 || usize::from(d[34]) != rp_id.len() || !is_rp_id(rp_id) {
        return Err(SigError::KeyDesc);
    }
    let q: &[u8; 33] = d[..33].try_into().expect("33 bytes");
    let key = P256Key::decode(q).ok_or(SigError::KeyDesc)?;
    Ok(KeyDesc6 { key, uv_required: req == 1, rp_id })
}

/// Whether `(x, y)`, each 32 bytes big-endian, is a point of P-256 (SEC1's
/// uncompressed form, `0x04 || x || y`): a public key, never a scalar.
/// Off the consensus path: the node's page uses it to keep only public
/// keys among what it remembers.
pub fn is_p256_point(x: &B32, y: &B32) -> bool {
    let mut q = [0u8; 65];
    q[0] = 4;
    q[1..33].copy_from_slice(x);
    q[33..].copy_from_slice(y);
    P256VerifyingKey::from_sec1_bytes(&q).is_ok()
}

/// The rpId grammar of keyDesc6: 1 to 64 bytes of lowercase DNS labels of
/// `[a-z0-9-]`, 1 to 63 bytes each, joined by ".", no label starting or
/// ending with "-". "localhost" is one.
pub fn is_rp_id(rp_id: &[u8]) -> bool {
    (1..=64).contains(&rp_id.len())
        && rp_id.split(|&b| b == b'.').all(|label| {
            (1..=63).contains(&label.len())
                && label.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && label.first() != Some(&b'-')
                && label.last() != Some(&b'-')
        })
}

/// keyType 6's check 2: UP set; UV set when the key requires it; AT and ED
/// clear. Else AUTH_FLAGS. BE and BS, and the other bits, are not read.
pub fn check_auth_flags(flags: u8, uv_required: bool) -> Result<(), SigError> {
    use auth_flag::{AT, ED, UP, UV};
    if flags & UP == 0 || (uv_required && flags & UV == 0) || flags & (AT | ED) != 0 {
        return Err(SigError::AuthFlags);
    }
    Ok(())
}

/// keyType 6's check 3: the origin of a page on the rpId's own host. For
/// "localhost", "http://localhost" when `port` is 0, else
/// "http://localhost:" and the port in decimal, port 80 refused (a browser
/// writes no default port); for any other rpId, `port` is 0 and the
/// origin is "https://" and the rpId. Else CLIENT_DATA. A
/// page on a subdomain that uses a parent's rpId writes another origin,
/// which no proof can carry, so its signature fails.
pub fn webauthn_origin(rp_id: &[u8], port: u16) -> Result<Vec<u8>, SigError> {
    if rp_id == b"localhost" {
        // A page at port 80 has the origin "http://localhost", which port
        // 0 writes: refusing 80 keeps one proof for one origin.
        if port == 80 {
            return Err(SigError::ClientData);
        }
        let mut origin = b"http://localhost".to_vec();
        if port != 0 {
            origin.push(b':');
            origin.extend_from_slice(port.to_string().as_bytes());
        }
        Ok(origin)
    } else if port == 0 {
        Ok([&b"https://"[..], rp_id].concat())
    } else {
        Err(SigError::ClientData)
    }
}

/// A batch's challenge: `H("6529.TxBatch.v1", list<bytes32> batch)`, the
/// list laid out as `abi.encode` lays out a `bytes32[]`.
pub fn batch_challenge(batch: &[B32]) -> B32 {
    Abi::tagged("6529.TxBatch.v1").hash_with_words(batch)
}

/// keyType 6's check 4: the challenge. The txId when `batch` is empty; else
/// `batch_challenge(batch)`, for 2 to 8 txIds, strictly ascending, one of
/// them `tx_id`. Else CLIENT_DATA. One approval then signs several
/// transactions shown together; each is still checked alone, with its own
/// nonce, so a relay can drop some, never add any.
pub fn webauthn_challenge(tx_id: &B32, batch: &[B32]) -> Result<B32, SigError> {
    if batch.is_empty() {
        return Ok(*tx_id);
    }
    let ascending = batch.windows(2).all(|w| w[0] < w[1]);
    if !(2..=WEBAUTHN_BATCH_MAX).contains(&batch.len()) || !ascending || !batch.contains(tx_id) {
        return Err(SigError::ClientData);
    }
    Ok(batch_challenge(batch))
}

/// The members a tail may not repeat, with their quotes.
const TAIL_FORBIDDEN: [&[u8]; 5] = [b"\"type\"", b"\"challenge\"", b"\"origin\"", b"\"crossOrigin\"", b"\"topOrigin\""];

/// keyType 6's check 5, the tail: exactly `}`, or `,` first and `}` last,
/// at most 160 bytes, every byte in 0x20 to 0x7E but the backslash 0x5C,
/// holding none of `"type"`, `"challenge"`, `"origin"`, `"crossOrigin"`
/// and `"topOrigin"`. Else CLIENT_DATA. With no backslash, no JSON escape
/// (`"\u006frigin"`) can spell a checked member's name for an app that
/// parses the client data. Chrome's occasional extra member
/// (`"other_keys_can_be_added_here":...`) fits it.
pub fn check_tail(tail: &[u8]) -> Result<(), SigError> {
    if tail == b"}" {
        return Ok(());
    }
    let shaped = tail.len() <= WEBAUTHN_TAIL_MAX && tail.first() == Some(&b',') && tail.last() == Some(&b'}');
    let printable = tail.iter().all(|&b| (0x20..=0x7e).contains(&b) && b != b'\\');
    let repeats = TAIL_FORBIDDEN.iter().any(|f| tail.windows(f.len()).any(|w| w == *f));
    if shaped && printable && !repeats {
        Ok(())
    } else {
        Err(SigError::ClientData)
    }
}

/// base64url without padding of 32 bytes: 43 characters.
fn base64url_32(b: &B32) -> [u8; 43] {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = [0u8; 43];
    let mut o = 0;
    for chunk in b.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let v = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for k in 0..=chunk.len() {
            out[o] = ALPHABET[((v >> (18 - 6 * k)) & 63) as usize];
            o += 1;
        }
    }
    out
}

/// clientDataJSON as a browser writes it for this assertion (check 5):
/// `{"type":"webauthn.get","challenge":"` and the challenge in base64url
/// (43 characters, no padding), `","origin":"`, the origin, `"`, then
/// `,"crossOrigin":false` when `form` is 1, then the tail.
pub fn client_data_json(challenge: &B32, origin: &[u8], form: u8, tail: &[u8]) -> Vec<u8> {
    let mut c = Vec::with_capacity(112 + origin.len() + tail.len());
    c.extend_from_slice(b"{\"type\":\"webauthn.get\",\"challenge\":\"");
    c.extend_from_slice(&base64url_32(challenge));
    c.extend_from_slice(b"\",\"origin\":\"");
    c.extend_from_slice(origin);
    c.push(b'"');
    if form == 1 {
        c.extend_from_slice(b",\"crossOrigin\":false");
    }
    c.extend_from_slice(tail);
    c
}

/// authenticatorData (check 6): `SHA-256(rpId) || flags ||
/// uint32be(signCount)`, 37 bytes. Extensions are refused (ED clear), so
/// the length is fixed.
pub fn authenticator_data(rp_id: &[u8], flags: u8, sign_count: u32) -> [u8; 37] {
    let mut ad = [0u8; 37];
    ad[..32].copy_from_slice(&sha256(&[rp_id]));
    ad[32] = flags;
    ad[33..].copy_from_slice(&sign_count.to_be_bytes());
    ad
}

/// keyType 6's checks 1 to 6 for a proof over `tx_id`: the key, and the
/// `e` its signature must verify for, `SHA-256(authenticatorData ||
/// SHA-256(clientDataJSON))`. A signer reaches the same bytes through it.
pub fn webauthn_prehash(tx_id: &B32, proof: &WebAuthnProof) -> Result<(P256Key, B32), SigError> {
    let d = decode_key_desc6(&proof.key_desc)?;
    check_auth_flags(proof.flags, d.uv_required)?;
    let origin = webauthn_origin(d.rp_id, proof.port)?;
    let challenge = webauthn_challenge(tx_id, &proof.batch)?;
    if proof.form > 1 {
        return Err(SigError::ClientData);
    }
    check_tail(&proof.tail)?;
    let client_data = client_data_json(&challenge, &origin, proof.form, &proof.tail);
    let ad = authenticator_data(d.rp_id, proof.flags, proof.sign_count);
    Ok((d.key, sha256(&[&ad, &sha256(&[&client_data])])))
}

/// keyType 6's checks 1 to 3 alone: the key description, the flags and the
/// origin. A WALLET_COSIGNER entry (role 8, P61 "Co-signing through a
/// wallet's own rules: rule version 17") runs them before check 4 refuses
/// any batch (`cosign::verify_entry`).
pub fn webauthn_checks_1_to_3(proof: &WebAuthnProof) -> Result<(), SigError> {
    let d = decode_key_desc6(&proof.key_desc)?;
    check_auth_flags(proof.flags, d.uv_required)?;
    webauthn_origin(d.rp_id, proof.port)?;
    Ok(())
}

/// keyType 6, a passkey (rule version 9, proposed): the key address that
/// signed `tx_id`, or why the signature is refused, in the order of the
/// checks: the proof decodes (`WebAuthnProof::decode`); 1, keyDesc6
/// (KEY_DESC); 2, the flags (AUTH_FLAGS); 3, the origin; 4, the challenge;
/// 5, the form and tail (each CLIENT_DATA); 6, authenticatorData; 7, `r`
/// and `s` (0x0201, 0x0202), then ECDSA over P-256 of `authenticatorData
/// || SHA-256(clientDataJSON)` (0x0201); 8, the key address,
/// `ids::key_address(6, keyDesc6)`. The rpId is inside the key address, so
/// a passkey made for one site never signs as one made for another.
pub fn verify_webauthn_tx(v: &impl Verifier, tx_id: &B32, sig: &[u8; 64], proof: &[u8]) -> Result<[u8; 20], SigError> {
    let p = WebAuthnProof::decode(proof)?;
    let (key, e) = webauthn_prehash(tx_id, &p)?;
    check_p256_scalars(sig)?;
    v.verify_p256(&key, &e, sig)?;
    Ok(ids::key_address(KEY_TYPE_WEBAUTHN, &p.key_desc))
}

/// The P-256 key `Q` (SEC1 compressed, 33 bytes) a keyType 5 or 6 entry's
/// proof carries: keyDesc5 itself, or keyDesc6's first 33 bytes. None for
/// another key type or a proof that does not decode. A passkey's
/// assertion signs neither keyDesc6's `req` nor, for software that makes
/// assertions, its rpId, and a keyType 5 entry signs with the bare key:
/// one key verifies under several key addresses. So step 8 refuses a list
/// in which two entries carry the same `Q`
/// (`envelope::verify_signature_with`), and one key is one signer. Its
/// caller verifies the entry first, so a keyType 5 or 6 proof it is given
/// decodes; `None` then means another key type.
pub fn p256_key_bytes(key_type: u8, proof: &[u8]) -> Option<[u8; 33]> {
    match key_type {
        KEY_TYPE_P256 => proof.try_into().ok(),
        KEY_TYPE_WEBAUTHN => WebAuthnProof::decode(proof).ok()?.key_desc.get(..33)?.try_into().ok(),
        _ => None,
    }
}

/// The key a signature is checked against, as state resolves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerKey<'a> {
    /// keyType 1: the address the keyId names.
    Address([u8; 20]),
    /// keyType 2: the public key the session key's grant enrolled.
    Ed25519(&'a [u8; 32]),
    /// keyType 5: the key address the keyId names. The proof carries the
    /// key (keyDesc5).
    P256([u8; 20]),
    /// keyType 6: the key address the keyId names. The proof carries the
    /// key, its rpId and the rest of the assertion (`WebAuthnProof`).
    WebAuthn([u8; 20]),
}

/// Signature checks the executor needs. A zkVM build may implement it with
/// its own precompiles; `Native` uses k256, curve25519-dalek and p256.
pub trait Verifier {
    /// The address that signed `digest` under keyType 1's rules.
    fn recover_secp256k1(&self, digest: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError>;
    /// ZIP-215 verification of one signature.
    fn verify_ed25519(&self, public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SigError>;
    /// ZIP-215 verification of a batch; true when every item passes. The
    /// default checks each item with `verify_ed25519`.
    fn verify_ed25519_batch(&self, batch: &Ed25519Batch) -> bool {
        batch.items.iter().all(|(pk, msg, sig)| self.verify_ed25519(pk, msg, sig).is_ok())
    }
    /// ECDSA over P-256 of the SHA-256 output `e` by `key` (keyTypes 5 and
    /// 6), the equation alone: `verify_p256_tx` and `verify_webauthn_tx`
    /// have checked the key, `r`, `s` and the client data first. The
    /// default is p256's (`verify_p256`).
    fn verify_p256(&self, key: &P256Key, e: &B32, sig: &[u8; 64]) -> Result<(), SigError> {
        verify_p256(key, e, sig)
    }
}

/// The default verifier.
#[derive(Clone, Copy, Debug, Default)]
pub struct Native;

impl Verifier for Native {
    fn recover_secp256k1(&self, digest: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
        recover_secp256k1(digest, sig)
    }

    fn verify_ed25519(&self, public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SigError> {
        verify_ed25519(public_key, msg, sig)
    }

    fn verify_ed25519_batch(&self, batch: &Ed25519Batch) -> bool {
        batch.verify()
    }
}

/// The key address a wallet's signature over `tx_id` proves, for the key
/// types a wallet signs with: 1 (`ecrecover`, the proof unread: step 5
/// holds it empty), 5 (`verify_p256_tx`) and 6 (`verify_webauthn_tx`).
/// Any other key type, or a signature of the wrong length, is invalid.
pub fn wallet_signer(
    v: &impl Verifier,
    tx_id: &B32,
    key_type: u8,
    sig: &[u8],
    proof: &[u8],
) -> Result<[u8; 20], SigError> {
    match key_type {
        1 => {
            let s: &[u8; 65] = sig.try_into().map_err(|_| SigError::Invalid)?;
            v.recover_secp256k1(tx_id, s)
        }
        KEY_TYPE_P256 => {
            let s: &[u8; 64] = sig.try_into().map_err(|_| SigError::Invalid)?;
            verify_p256_tx(v, tx_id, s, proof)
        }
        KEY_TYPE_WEBAUTHN => {
            let s: &[u8; 64] = sig.try_into().map_err(|_| SigError::Invalid)?;
            verify_webauthn_tx(v, tx_id, s, proof)
        }
        _ => Err(SigError::Invalid),
    }
}

/// Checks a signature over `tx_id`, with its entry's proof, against the key
/// state resolved (P40 §2.3; CHAIN-SPEC §1.5 step 8). The entry has passed
/// the signature-list rules. A wallet's key, of type 1, 5 or 6, must prove
/// the address `key` names (`wallet_signer`), else 0x0201.
pub fn verify_tx_signature(
    v: &impl Verifier,
    tx_id: &B32,
    sig: &[u8],
    proof: &[u8],
    key: SignerKey<'_>,
) -> Result<(), SigError> {
    let wallet = |key_type: u8, addr: [u8; 20]| -> Result<(), SigError> {
        if wallet_signer(v, tx_id, key_type, sig, proof)? == addr {
            Ok(())
        } else {
            Err(SigError::Invalid)
        }
    };
    match key {
        SignerKey::Address(addr) => wallet(1, addr),
        SignerKey::Ed25519(pk) => {
            let s: &[u8; 64] = sig.try_into().map_err(|_| SigError::Invalid)?;
            v.verify_ed25519(pk, tx_id, s)
        }
        SignerKey::P256(addr) => wallet(KEY_TYPE_P256, addr),
        SignerKey::WebAuthn(addr) => wallet(KEY_TYPE_WEBAUTHN, addr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_p256_point_is_a_public_key_and_nothing_else_is() {
        const GX: &str = "0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
        const GY: &str = "0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
        let (x, y) = (crate::hash::unhex32(GX).unwrap(), crate::hash::unhex32(GY).unwrap());
        assert!(is_p256_point(&x, &y), "the generator");
        let mut y1 = y;
        y1[31] ^= 1;
        assert!(!is_p256_point(&x, &y1), "off the curve");
        assert!(!is_p256_point(&[0; 32], &[0; 32]), "not the identity");
        assert!(!is_p256_point(&[0xff; 32], &y), "x not below p");
    }

    #[test]
    fn s_bound() {
        let mut sig = [0u8; 64];
        sig[32..].copy_from_slice(&ED25519_L);
        assert!(!is_canonical_ed25519(&sig), "S = L");
        sig[32] -= 1;
        assert!(is_canonical_ed25519(&sig), "S = L - 1");
        sig[63] = 0xff;
        assert!(!is_canonical_ed25519(&sig), "S far above L");
        assert!(is_canonical_ed25519(&[0u8; 64]), "S = 0");
    }

    /// `2 * half + 1`, big-endian, and the carry out.
    fn twice_plus_one(half: &[u8; 32]) -> ([u8; 32], u16) {
        let mut twice = [0u8; 32];
        let mut carry = 1u16;
        for i in (0..32).rev() {
            let v = 2 * half[i] as u16 + carry;
            twice[i] = v as u8;
            carry = v >> 8;
        }
        (twice, carry)
    }

    #[test]
    fn half_n_is_n_div_2() {
        // Both orders are odd: n = 2 * halfN + 1.
        assert_eq!(twice_plus_one(&SECP256K1_HALF_N), (SECP256K1_N, 0));
        assert_eq!(twice_plus_one(&P256_HALF_N), (P256_N, 0));
    }

    /// `x` big-endian, plus `d` (which may be negative), as 32 bytes.
    fn add(x: &[u8; 32], d: i16) -> [u8; 32] {
        let mut out = *x;
        let mut carry = d as i32;
        for i in (0..32).rev() {
            let v = out[i] as i32 + carry;
            out[i] = v.rem_euclid(256) as u8;
            carry = v.div_euclid(256);
        }
        out
    }

    fn rs(r: &[u8; 32], s: &[u8; 32]) -> [u8; 64] {
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(r);
        sig[32..].copy_from_slice(s);
        sig
    }

    #[test]
    fn p256_r_and_s_ranges_then_low_s() {
        let one = add(&[0; 32], 1);
        let zero = [0u8; 32];
        assert_eq!(check_p256_scalars(&rs(&one, &one)), Ok(()));
        assert_eq!(check_p256_scalars(&rs(&add(&P256_N, -1), &P256_HALF_N)), Ok(()), "r = n - 1, s = n/2");
        // r = 0, r = n, s = 0: invalid (0x0201), before the low-s rule.
        assert_eq!(check_p256_scalars(&rs(&zero, &one)), Err(SigError::Invalid));
        assert_eq!(check_p256_scalars(&rs(&P256_N, &one)), Err(SigError::Invalid));
        assert_eq!(check_p256_scalars(&rs(&[0xff; 32], &one)), Err(SigError::Invalid));
        assert_eq!(check_p256_scalars(&rs(&one, &zero)), Err(SigError::Invalid));
        assert_eq!(check_p256_scalars(&rs(&zero, &add(&P256_HALF_N, 1))), Err(SigError::Invalid));
        // s above n/2, up to and past n: the second encoding (0x0202).
        for s in [add(&P256_HALF_N, 1), add(&P256_N, -1), P256_N, [0xff; 32]] {
            assert_eq!(check_p256_scalars(&rs(&one, &s)), Err(SigError::HighS));
        }
        assert_eq!(SigError::HighS.code(), codes::NONCANONICAL_SIGNATURE);
        assert_eq!(SigError::Invalid.code(), codes::BAD_SIGNATURE);
    }

    #[test]
    fn the_refusals_keep_their_codes() {
        // keyType 1 and 2's as before; the passkey codes are no encoding.
        for e in [SigError::BadV, SigError::HighS, SigError::NonCanonicalS] {
            assert!(e.is_encoding());
            assert_eq!(e.code(), codes::NONCANONICAL_SIGNATURE);
        }
        for e in [SigError::Invalid, SigError::KeyDesc, SigError::AuthFlags, SigError::ClientData] {
            assert!(!e.is_encoding(), "{e}");
        }
        assert_eq!(SigError::KeyDesc.code(), passkeys::KEY_DESC);
        assert_eq!(SigError::AuthFlags.code(), 0x0211);
        assert_eq!(SigError::ClientData.code(), 0x0210);
    }

    #[test]
    fn a_compressed_point_decodes_on_the_curve_only() {
        // P-256's generator, compressed: its y is odd.
        let g: [u8; 33] = crate::hash::unhex("036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
            .unwrap()
            .try_into()
            .unwrap();
        let key = P256Key::decode(&g).expect("the generator");
        assert_eq!(key.sec1(), &g);
        assert_eq!(key.verifying_key().to_encoded_point(true).as_bytes(), &g[..]);
        // The other parity is the other point; prefixes 0, 1, 4 and 5 name
        // none.
        let mut other = g;
        other[0] = 2;
        assert!(P256Key::decode(&other).is_some_and(|k| k != key));
        for prefix in [0, 1, 4, 5, 0xff] {
            let mut q = g;
            q[0] = prefix;
            assert_eq!(P256Key::decode(&q), None, "prefix {prefix}");
        }
        // x = p, x = 2^256 - 1: not below p.
        let p = crate::hash::unhex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff").unwrap();
        for x in [p, vec![0xff; 32]] {
            let mut q = [2u8; 33];
            q[1..].copy_from_slice(&x);
            assert_eq!(P256Key::decode(&q), None);
        }
        // x^3 - 3x + b is a square mod p for x = 0 and 5, and for no x from
        // 1 to 4: those name no point, under either prefix.
        for x in 0u8..=5 {
            for prefix in [2u8, 3] {
                let mut q = [0u8; 33];
                q[0] = prefix;
                q[32] = x;
                assert_eq!(P256Key::decode(&q).is_some(), x == 0 || x == 5, "x = {x}");
            }
        }
    }

    #[test]
    fn rp_id_grammar() {
        let (label63, dotted, label64) = ("a".repeat(63), ["b"; 32].join("."), "a".repeat(64));
        assert_eq!(dotted.len(), 63);
        let long = format!("{}.{}", "a".repeat(32), "b".repeat(31));
        assert_eq!(long.len(), 64);
        let oks: [&str; 9] = ["6529.io", "localhost", "a", "a-b.c0", "x.y.z", "127.0.0.1", &label63, &dotted, &long];
        for ok in oks {
            assert!(is_rp_id(ok.as_bytes()), "{ok}");
        }
        let too_long = format!("{long}c");
        let bads: [&str; 14] = [
            "",
            "6529.IO",
            "Localhost",
            ".io",
            "6529.",
            "6529..io",
            "-a.io",
            "a-.io",
            "a_b.io",
            "6529.io:443",
            "a b",
            "caf\u{e9}.io",
            &label64,
            &too_long,
        ];
        for bad in bads {
            assert!(!is_rp_id(bad.as_bytes()), "{bad}");
        }
    }

    #[test]
    fn origin_from_the_rp_id() {
        let origin = |rp: &str, port| webauthn_origin(rp.as_bytes(), port).map(|o| String::from_utf8(o).unwrap());
        assert_eq!(origin("localhost", 0).as_deref(), Ok("http://localhost"));
        assert_eq!(origin("localhost", 3101).as_deref(), Ok("http://localhost:3101"));
        assert_eq!(origin("localhost", 1).as_deref(), Ok("http://localhost:1"));
        assert_eq!(origin("localhost", 65535).as_deref(), Ok("http://localhost:65535"));
        assert_eq!(origin("localhost", 80), Err(SigError::ClientData), "port 0 writes http://localhost");
        assert_eq!(origin("6529.io", 0).as_deref(), Ok("https://6529.io"));
        assert_eq!(origin("6529.io", 443), Err(SigError::ClientData));
        assert_eq!(origin("www.example.com", 0).as_deref(), Ok("https://www.example.com"));
    }

    #[test]
    fn auth_flags() {
        use auth_flag::*;
        assert_eq!(check_auth_flags(UP, false), Ok(()));
        assert_eq!(check_auth_flags(UP | UV, true), Ok(()));
        // BE, BS and the unnamed bits 1 and 5 are not read.
        assert_eq!(check_auth_flags(UP | UV | BE | BS | 0x02 | 0x20, true), Ok(()));
        for (flags, uv) in [(0, false), (UV, true), (UP, true), (UP | AT, false), (UP | ED, false), (0xff, true)] {
            assert_eq!(check_auth_flags(flags, uv), Err(SigError::AuthFlags), "{flags:#04x}");
        }
    }

    #[test]
    fn batch_challenge_rules() {
        let id = |b: u8| [b; 32];
        let t = id(5);
        assert_eq!(webauthn_challenge(&t, &[]), Ok(t));
        let three = [id(1), id(5), id(9)];
        assert_eq!(webauthn_challenge(&t, &three), Ok(batch_challenge(&three)));
        assert_ne!(batch_challenge(&three), batch_challenge(&[id(1), id(5)]));
        let eight: Vec<B32> = (1..=8).map(id).collect();
        assert!(webauthn_challenge(&t, &eight).is_ok());
        let nine: Vec<B32> = (1..=9).map(id).collect();
        let bads: [&[B32]; 5] = [&[t], &[id(1), id(9)], &[id(5), id(1)], &[id(5), id(5)], &nine];
        for bad in bads {
            assert_eq!(webauthn_challenge(&t, bad), Err(SigError::ClientData), "{bad:?}");
        }
    }

    #[test]
    fn tail_rules() {
        let chrome = concat!(
            r#","other_keys_can_be_added_here":"#,
            r#""do not compare clientDataJSON against a template. See https://goo.gl/yabPex"}"#
        );
        let full = [vec![b','], vec![b'x'; 158], vec![b'}']].concat();
        let long = [vec![b','], vec![b'x'; 159], vec![b'}']].concat();
        assert_eq!((full.len(), long.len()), (160, 161));
        let oks: [&[u8]; 5] = [b"}", b",}", br#","a":1}"#, chrome.as_bytes(), &full];
        for ok in oks {
            assert_eq!(check_tail(ok), Ok(()), "{}", String::from_utf8_lossy(ok));
        }
        let bads: [&[u8]; 16] = [
            &b""[..],
            b"}}",
            b",",
            br#","a":1"#,
            br#"x"a":1}"#,
            br#","origin":"https://evil.example"}"#,
            br#","type":"webauthn.create"}"#,
            br#","challenge":"x"}"#,
            br#","crossOrigin":true}"#,
            br#","topOrigin":"https://evil.example"}"#,
            br#","\u006frigin":"https://evil.example"}"#,
            br#","a":"\\"}"#,
            b",\"a\":\"\x7f\"}",
            b",\"a\":\"\x1f\"}",
            ",\"a\":\"\u{e9}\"}".as_bytes(),
            &long,
        ];
        for bad in bads {
            assert_eq!(check_tail(bad), Err(SigError::ClientData), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn client_data_bytes() {
        // base64url without padding, as Node's Buffer writes it.
        let counting: B32 = core::array::from_fn(|i| i as u8);
        assert_eq!(&base64url_32(&counting), b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        assert_eq!(&base64url_32(&[0xff; 32]), b"__________________________________________8");
        assert_eq!(&base64url_32(&[0xfb; 32]), b"-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s");
        let c = client_data_json(&[0xff; 32], b"https://6529.io", 1, b"}");
        let want = concat!(
            r#"{"type":"webauthn.get","challenge":"__________________________________________8","#,
            r#""origin":"https://6529.io","crossOrigin":false}"#
        );
        assert_eq!(String::from_utf8(c).unwrap(), want);
        let c = client_data_json(&[0xff; 32], b"http://localhost:3101", 0, br#","x":1}"#);
        let want = concat!(
            r#"{"type":"webauthn.get","challenge":"__________________________________________8","#,
            r#""origin":"http://localhost:3101","x":1}"#
        );
        assert_eq!(String::from_utf8(c).unwrap(), want);
        // authenticatorData: SHA-256("6529.io"), the flags, the counter.
        let ad = authenticator_data(b"6529.io", 0x05, 7);
        let want = "0x2a6da6f2a563a8f22768d1b1ba81137b5800da0722750873f195a4f2c04583390500000007";
        assert_eq!(crate::hash::hex(&ad), want);
    }

    #[test]
    fn a_proof_frames_or_does_not() {
        let p = WebAuthnProof {
            key_desc: vec![7; 40],
            flags: 5,
            sign_count: 0x0102_0304,
            form: 1,
            port: 3101,
            batch: vec![[1; 32], [2; 32]],
            tail: b"}".to_vec(),
        };
        let bytes = p.encode();
        assert_eq!(bytes.len(), 4 + 40 + 1 + 4 + 1 + 2 + 4 + 64 + 4 + 1);
        assert_eq!(WebAuthnProof::decode(&bytes), Ok(p.clone()));
        // No room for keyDesc6, or one outside 36 to 99 bytes: KEY_DESC.
        assert_eq!(WebAuthnProof::decode(&[]), Err(SigError::KeyDesc));
        assert_eq!(WebAuthnProof::decode(&bytes[..43]), Err(SigError::KeyDesc));
        for n in [0, 35, 100] {
            let short = WebAuthnProof { key_desc: vec![7; n], ..p.clone() };
            assert_eq!(WebAuthnProof::decode(&short.encode()), Err(SigError::KeyDesc), "{n}");
        }
        assert!(WebAuthnProof::decode(&WebAuthnProof { key_desc: vec![7; 99], ..p.clone() }.encode()).is_ok());
        // Short by a byte, a byte over, nine ids, a count past the bytes
        // left, an empty or a 161-byte tail: CLIENT_DATA.
        assert_eq!(WebAuthnProof::decode(&bytes[..bytes.len() - 1]), Err(SigError::ClientData));
        assert_eq!(WebAuthnProof::decode(&bytes[..44]), Err(SigError::ClientData));
        assert_eq!(WebAuthnProof::decode(&[&bytes[..], &[0]].concat()), Err(SigError::ClientData));
        let nine = WebAuthnProof { batch: vec![[1; 32]; 9], ..p.clone() };
        assert_eq!(WebAuthnProof::decode(&nine.encode()), Err(SigError::ClientData));
        let mut huge = bytes.clone();
        huge[52..56].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(WebAuthnProof::decode(&huge), Err(SigError::ClientData));
        for n in [0, 161] {
            let tail = WebAuthnProof { tail: vec![b'}'; n], ..p.clone() };
            assert_eq!(WebAuthnProof::decode(&tail.encode()), Err(SigError::ClientData), "{n}");
        }
        // The largest proof that can pass, and its entry of 609 bytes.
        let max = WebAuthnProof {
            key_desc: vec![0; KEY_DESC6_MAX],
            batch: vec![[0; 32]; WEBAUTHN_BATCH_MAX],
            tail: vec![b'}'; WEBAUTHN_TAIL_MAX],
            ..p
        };
        assert_eq!(max.encode().len(), WEBAUTHN_PROOF_MAX);
        assert_eq!(1 + 1 + 4 + 64 + 4 + WEBAUTHN_PROOF_MAX, 609);
    }

    #[test]
    fn seeded_rng_is_deterministic() {
        let mut a = SeededRng::new([1; 32]);
        let mut b = SeededRng::new([1; 32]);
        let mut c = SeededRng::new([2; 32]);
        let (x, y, z) = (a.next_u128(), b.next_u128(), c.next_u128());
        assert_eq!(x, y);
        assert_ne!(x, z);
        assert_ne!(a.next_u128(), x);
    }
}
