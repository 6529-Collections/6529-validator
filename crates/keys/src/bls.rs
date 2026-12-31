//! BLS12-381 validator keys (P53 §3.2, §5.1).
//!
//! - Minimal-pubkey-size: public keys are 48-byte compressed G1 points,
//!   signatures 96-byte compressed G2 points (ZCash serialization, as
//!   Ethereum's consensus layer uses).
//! - The proof-of-possession ciphersuite: votes and reports are signed under
//!   [`SIG_DST`], possession proofs under [`POP_DST`], so neither can verify
//!   as the other (P53 §3.2).
//! - Decoders accept exactly one encoding per point: the compressed form,
//!   canonical, not the point at infinity, and in the prime-order subgroup
//!   (P28 §7.8). Every [`PublicKey`] and [`Signature`] value has passed them.
//! - [`fast_aggregate_verify`] is safe only because every key in a roster has
//!   proved possession (P53 §3.2; P61 §8.1 on the chain); callers check PoPs
//!   when they accept grants, and the chain when it accepts an authorization
//!   ([`PublicKey::verify_chain_pop`]). So are [`key_sum`] and
//!   [`verify_sum`], the same check in pieces: a counted key sum built a
//!   piece at a time, then one pairing against it (P61 8.3's check 7, 6.5's
//!   running bundle check).

use crate::digests::{
    chain_pop_digest, champion_holder_digest, champion_list, peer_key_digest, pop_digest, report_digest, ChampionList,
    ReportKind,
};
use crate::{Address, B32};
use blst::min_pk as bls;
use blst::BLST_ERROR;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use zeroize::Zeroizing;

/// The signature DST of the PoP ciphersuite (P53 §3.2).
pub const SIG_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
/// The possession-proof DST (P53 §3.2, §5.1).
pub const POP_DST: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
/// IETF KeyGen's salt (draft-irtf-cfrg-bls-signature-05 §2.3).
pub const KEYGEN_SALT: &[u8] = b"BLS-SIG-KEYGEN-SALT-";

/// Compressed public key length.
pub const PUBKEY_LEN: usize = 48;
/// Compressed signature length.
pub const SIGNATURE_LEN: usize = 96;
/// Secret key length (big-endian scalar).
pub const SECRET_LEN: usize = 32;
/// The least input keying material KeyGen accepts.
pub const MIN_IKM_LEN: usize = 32;

/// Why a key, a signature or an operation was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlsError {
    /// Wrong byte length (uncompressed encodings are rejected here).
    Length,
    /// The compression flag is clear, or the bytes are not a curve point.
    Encoding,
    /// The point at infinity.
    Infinity,
    /// Not in the prime-order subgroup.
    NotInGroup,
    /// A point whose re-encoding differs from the input.
    NotCanonical,
    /// A secret scalar that is zero or not below the group order.
    BadSecret,
    /// Fewer than 32 bytes of input keying material.
    ShortIkm,
    /// The operating system's random source failed.
    Randomness,
    /// An aggregate of no signatures, or one that sums to infinity.
    Aggregate,
}

impl fmt::Display for BlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            BlsError::Length => "wrong length",
            BlsError::Encoding => "not a compressed curve point",
            BlsError::Infinity => "point at infinity",
            BlsError::NotInGroup => "not in the prime-order subgroup",
            BlsError::NotCanonical => "non-canonical encoding",
            BlsError::BadSecret => "invalid secret scalar",
            BlsError::ShortIkm => "key material shorter than 32 bytes",
            BlsError::Randomness => "OS randomness unavailable",
            BlsError::Aggregate => "invalid aggregate",
        };
        f.write_str(s)
    }
}

impl std::error::Error for BlsError {}

fn map_err(e: BLST_ERROR) -> BlsError {
    match e {
        BLST_ERROR::BLST_PK_IS_INFINITY => BlsError::Infinity,
        BLST_ERROR::BLST_POINT_NOT_IN_GROUP => BlsError::NotInGroup,
        _ => BlsError::Encoding,
    }
}

/// A validator secret key. Clones share one scalar. When the last handle
/// drops, `blst` zeroizes the scalar. `Debug` never prints it.
///
/// No public function of this crate returns the scalar: with it, any code
/// could sign any digest outside the signer state (P53 §5.6). Keystores
/// read it here, and leave the crate only encrypted under the password the
/// caller gave (`keystore::Keystore::encrypt_secret_key`); tests reach it
/// through `keys::test_utils`, which exists only with the `test-utils`
/// feature. A boundary of the API, not a sandbox (see the crate's
/// documentation).
///
/// ```
/// let sk = keys::bls::SecretKey::from_ikm(&[7u8; 32]).unwrap();
/// let _ = sk.public_key();
/// ```
///
/// ```compile_fail
/// let sk = keys::bls::SecretKey::from_ikm(&[7u8; 32]).unwrap();
/// let _ = sk.to_bytes();
/// ```
#[derive(Clone)]
pub struct SecretKey(Arc<bls::SecretKey>);

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretKey(pubkey {:?})", self.public_key())
    }
}

impl SecretKey {
    /// Generate a key on this machine: IETF KeyGen over 32 bytes of OS
    /// randomness (P53 §5.1).
    pub fn generate() -> Result<Self, BlsError> {
        let mut ikm = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(ikm.as_mut()).map_err(|_| BlsError::Randomness)?;
        Self::from_ikm(ikm.as_ref())
    }

    /// IETF KeyGen (draft-irtf-cfrg-bls-signature-05 §2.3) from at least 32
    /// bytes of keying material, with an empty `key_info`. Deterministic, for
    /// tests and vectors; real keys come from [`SecretKey::generate`].
    pub fn from_ikm(ikm: &[u8]) -> Result<Self, BlsError> {
        if ikm.len() < MIN_IKM_LEN {
            return Err(BlsError::ShortIkm);
        }
        bls::SecretKey::key_gen_v5(ikm, KEYGEN_SALT, &[]).map(|key| Self(Arc::new(key))).map_err(|_| BlsError::ShortIkm)
    }

    /// The 32-byte big-endian scalar, as EIP-2335 stores it. Rejects zero and
    /// values not below the group order.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlsError> {
        if bytes.len() != SECRET_LEN {
            return Err(BlsError::Length);
        }
        bls::SecretKey::from_bytes(bytes).map(|key| Self(Arc::new(key))).map_err(|_| BlsError::BadSecret)
    }

    /// The scalar's bytes, zeroized when dropped. Crate-private (see the
    /// type's documentation).
    pub(crate) fn to_bytes(&self) -> Zeroizing<[u8; SECRET_LEN]> {
        Zeroizing::new(self.0.to_bytes())
    }

    pub fn public_key(&self) -> PublicKey {
        let point = self.0.sk_to_pk();
        PublicKey { bytes: point.compress(), point }
    }

    /// Sign any 32-byte digest under [`SIG_DST`]. Crate-private: a vote
    /// signature leaves this crate only through
    /// [`crate::signer::SignerState::sign_vote`], which enforces one vote per
    /// key per cycle (P53 §5.6), and a chain proposal, vote or RANDAO reveal
    /// only through [`crate::chain_signer::ChainSigner`], which enforces
    /// P61 §8.6's records. Nothing outside the crate can sign a
    /// `voteDigest` or a chain digest without them.
    pub(crate) fn sign_digest(&self, digest: &B32) -> Signature {
        Signature::from_point(self.0.sign(digest, SIG_DST, &[]))
    }

    /// Sign a report (P53 §7.5): this key signs `reportDigest` for its own
    /// keyId, computed here from the report's fields. The tag
    /// `6529.TdhReport.v1` keeps a report signature from ever verifying as a
    /// vote.
    pub fn sign_report(&self, network_id: &B32, cycle_day: u32, kind: ReportKind, body_hash: &B32) -> Signature {
        let key_id = self.public_key().key_id();
        self.sign_digest(&report_digest(network_id, cycle_day, &key_id, kind, body_hash))
    }

    /// The possession proof for `account` (P53 §5.1): this key signs
    /// `popDigest(registryDomain, its own keyId, account)` under [`POP_DST`].
    pub fn sign_pop(&self, registry_domain: &B32, account: &Address) -> Signature {
        let d = pop_digest(registry_domain, &self.public_key().key_id(), account);
        Signature::from_point(self.0.sign(&d, POP_DST, &[]))
    }

    /// The possession proof for the chain's one authorization that `wallet`
    /// signs (P61 §8.1): this key signs P61's `popDigest(NETWORK_ID, its own
    /// keyId, wallet)`, built by [`crate::digests::chain_pop_digest`], under
    /// [`POP_DST`]. The tag `6529.ChainKeyPoP.v1` keeps it from verifying as
    /// [`SecretKey::sign_pop`]'s proof, and [`POP_DST`] from verifying as a
    /// vote, a report or a peer key. A verifier checks it with
    /// [`PublicKey::verify_chain_pop`].
    pub fn sign_chain_pop(&self, network_id: &B32, wallet: &Address) -> Signature {
        let d = chain_pop_digest(network_id, &self.public_key().key_id(), wallet);
        Signature::from_point(self.0.sign(&d, POP_DST, &[]))
    }

    /// The statement that this key runs on the machine whose libp2p peer ID
    /// is `peer_id` (its base58 text's bytes), D156: this key signs
    /// `peerKeyDigest(NETWORK_ID, keccak256(peer_id), its own keyId)` under
    /// [`SIG_DST`]. The tag keeps it from ever verifying as a vote or a
    /// report.
    pub fn sign_peer_key(&self, network_id: &B32, peer_id: &[u8]) -> Signature {
        let key_id = self.public_key().key_id();
        self.sign_digest(&peer_key_digest(network_id, &crate::keccak256(peer_id), &key_id))
    }

    /// The statement that a champion signing service with message key
    /// `message_key` and X25519 key `enc_key` holds this key's seats (a
    /// devnet's prototype): this key signs
    /// [`crate::digests::champion_holder_digest`] for its own keyId under
    /// [`SIG_DST`]. The tag keeps it from ever verifying as a vote, a
    /// report or a peer key.
    pub fn sign_champion_holder(&self, network_id: &B32, message_key: &B32, enc_key: &B32) -> Signature {
        let key_id = self.public_key().key_id();
        self.sign_digest(&champion_holder_digest(network_id, &key_id, message_key, enc_key))
    }

    /// This key's endorsement of a champion's key-creation list, a
    /// CHAMPION_LIST record's: it signs `listDigest`, built here by
    /// [`crate::digests::champion_list`] from the list's fields, under
    /// [`SIG_DST`]. A roster key signs a list only through this, so only
    /// ever a digest under the record's own tag, `6529.ChampionList.v1`:
    /// distinct tags make distinct first words, so it never verifies as
    /// any other tagged digest a roster key signs under [`SIG_DST`]; and as
    /// a possession proof never, those being under [`POP_DST`]. Every
    /// endorser's key has proved possession, so the record's aggregate over
    /// one digest is safe.
    pub fn sign_champion_list(&self, network_id: &B32, list: &ChampionList<'_>) -> Signature {
        self.sign_digest(&champion_list(network_id, list))
    }
}

/// A validated public key: compressed, canonical, not infinity, in the
/// subgroup. Ordered and compared by its 48 bytes.
#[derive(Clone, Copy)]
pub struct PublicKey {
    point: bls::PublicKey,
    bytes: [u8; PUBKEY_LEN],
}

impl PublicKey {
    /// Decode the 48-byte compressed form, rejecting every other encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlsError> {
        if bytes.len() != PUBKEY_LEN {
            return Err(BlsError::Length);
        }
        if bytes[0] & 0x80 == 0 {
            return Err(BlsError::Encoding);
        }
        let point = bls::PublicKey::uncompress(bytes).map_err(map_err)?;
        point.validate().map_err(map_err)?;
        let canon = point.compress();
        if canon[..] != bytes[..] {
            return Err(BlsError::NotCanonical);
        }
        Ok(PublicKey { point, bytes: canon })
    }

    pub fn to_bytes(&self) -> [u8; PUBKEY_LEN] {
        self.bytes
    }

    pub fn as_bytes(&self) -> &[u8; PUBKEY_LEN] {
        &self.bytes
    }

    /// `keyId` (P53 §5.1).
    pub fn key_id(&self) -> B32 {
        crate::digests::key_id(&self.bytes)
    }

    /// Verify a signature over a digest under [`SIG_DST`].
    pub fn verify(&self, digest: &B32, sig: &Signature) -> bool {
        sig.point.verify(true, digest, SIG_DST, &[], &self.point, false) == BLST_ERROR::BLST_SUCCESS
    }

    /// Verify a possession proof over `popDigest` under [`POP_DST`].
    ///
    /// It checks whatever digest it is given. The chain checks its proofs
    /// with [`PublicKey::verify_chain_pop`]: P53's popDigest here would
    /// accept a daily grant's proof, which P61 §8.1 refuses.
    pub fn verify_pop(&self, pop_digest: &B32, pop: &Signature) -> bool {
        pop.point.verify(true, pop_digest, POP_DST, &[], &self.point, false) == BLST_ERROR::BLST_SUCCESS
    }

    /// Verify [`SecretKey::sign_peer_key`]'s statement: this key says it
    /// runs on the machine whose peer ID is `peer_id`, on the network of
    /// `network_id`.
    pub fn verify_peer_key(&self, network_id: &B32, peer_id: &[u8], sig: &Signature) -> bool {
        self.verify(&peer_key_digest(network_id, &crate::keccak256(peer_id), &self.key_id()), sig)
    }

    /// Verify [`SecretKey::sign_chain_pop`]'s proof (P61 §8.1, check 5):
    /// this key proves possession for the one authorization that `wallet`
    /// signs, on the network of `network_id`. It builds the chain's
    /// popDigest from this key's own keyId and checks it under [`POP_DST`],
    /// so a P53 proof made for a daily grant never passes.
    pub fn verify_chain_pop(&self, network_id: &B32, wallet: &Address, pop: &Signature) -> bool {
        self.verify_pop(&chain_pop_digest(network_id, &self.key_id(), wallet), pop)
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for PublicKey {}
impl PartialOrd for PublicKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for PublicKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.bytes.cmp(&other.bytes)
    }
}
impl Hash for PublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state)
    }
}
impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::hex::encode0x(&self.bytes))
    }
}

/// A validated signature or aggregate: compressed, canonical, not infinity,
/// in the subgroup. Compared by its 96 bytes.
#[derive(Clone, Copy)]
pub struct Signature {
    point: bls::Signature,
    bytes: [u8; SIGNATURE_LEN],
}

impl Signature {
    fn from_point(point: bls::Signature) -> Self {
        Signature { bytes: point.compress(), point }
    }

    /// Decode the 96-byte compressed form, rejecting every other encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BlsError> {
        if bytes.len() != SIGNATURE_LEN {
            return Err(BlsError::Length);
        }
        if bytes[0] & 0x80 == 0 {
            return Err(BlsError::Encoding);
        }
        let point = bls::Signature::uncompress(bytes).map_err(map_err)?;
        point.validate(true).map_err(map_err)?;
        let canon = point.compress();
        if canon[..] != bytes[..] {
            return Err(BlsError::NotCanonical);
        }
        Ok(Signature { point, bytes: canon })
    }

    pub fn to_bytes(&self) -> [u8; SIGNATURE_LEN] {
        self.bytes
    }

    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.bytes
    }
}

impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}
impl Eq for Signature {}
impl Hash for Signature {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state)
    }
}
impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::hex::encode0x(&self.bytes))
    }
}

/// The sum of one or more signatures. An aggregate that sums to the point at
/// infinity is rejected, since no decoder would accept it.
pub fn aggregate(sigs: &[&Signature]) -> Result<Signature, BlsError> {
    if sigs.is_empty() {
        return Err(BlsError::Aggregate);
    }
    let points: Vec<&bls::Signature> = sigs.iter().map(|s| &s.point).collect();
    let agg = bls::AggregateSignature::aggregate(&points, false).map_err(|_| BlsError::Aggregate)?;
    let sig = agg.to_signature();
    let bytes = sig.compress();
    // Re-decode, so the result satisfies every rule a received one must.
    Signature::from_bytes(&bytes).map_err(|_| BlsError::Aggregate)
}

/// `agg - sig`: an aggregate without one of the signatures in it. A
/// superseding certificate drops a void vote this way (P53 §9.3). The
/// negation of a compressed G2 point is the same point with its sign bit
/// (`0x20` of the first byte) flipped. A difference at the point at
/// infinity, which no decoder accepts, is rejected.
pub fn subtract(agg: &Signature, sig: &Signature) -> Result<Signature, BlsError> {
    let mut neg = sig.bytes;
    neg[0] ^= 0x20;
    let neg = Signature::from_point(bls::Signature::uncompress(&neg).map_err(map_err)?);
    aggregate(&[agg, &neg])
}

/// `FastAggregateVerify(pks, digest, aggregate)` under [`SIG_DST`]: every key
/// signed the same digest. False for an empty key list.
pub fn fast_aggregate_verify(pks: &[&PublicKey], digest: &B32, agg: &Signature) -> bool {
    if pks.is_empty() {
        return false;
    }
    let points: Vec<&bls::PublicKey> = pks.iter().map(|p| &p.point).collect();
    agg.point.fast_aggregate_verify(true, digest, SIG_DST, &points) == BLST_ERROR::BLST_SUCCESS
}

/// The compressed point at infinity: the key sum of no key.
pub const INFINITY_SUM: [u8; PUBKEY_LEN] = {
    let mut b = [0u8; PUBKEY_LEN];
    b[0] = 0xc0;
    b
};

/// A counted key sum, a piece at a time (P61 8.3's check 7; 6.5's running
/// bundle check yields between pieces of at most 512 keys): `start`, the
/// sum so far as this function returned it (`None` before the first
/// piece), plus each key of `keys` times its count. The keys are decoded
/// already: a [`PublicKey`] is one that passed [`PublicKey::from_bytes`]'s
/// checks, and 8.3 prices a signer at 218 RU because "a node keeps the
/// points" ([`KeyPoints`]). So no key can fail here; `None` only when
/// `start` is not a point. A count of 0 adds nothing. The sum of no key is
/// the point at infinity, [`INFINITY_SUM`]. The order of the keys, and of
/// the pieces, does not change the result.
///
/// A key is added `count` times, each an affine addition, up to
/// `REPEAT_MAX`; a larger count by doubling and adding (`count` in binary,
/// at most 16 doublings for a uint16). Both go through blst's
/// `add_or_double`, which handles a key added to itself and a sum at
/// infinity, and give the same bytes; blst's multi-scalar multiplication,
/// faster only for large counts, runs on a thread pool that execution has
/// no use for. `key_sums_and_counted_verifies_timed` measures them.
///
/// Assumption: `start` is only ever this function's own output, kept by
/// the caller between pieces, never bytes read from a peer, a block or
/// state. Its point is then a sum of keys that each passed the subgroup
/// check, and the subgroup is closed under addition, so it is in the
/// subgroup too; reading it back checks only that it is a point (on the
/// curve, `uncompress`), not the subgroup again, which would cost as much
/// as decoding a key. A caller that took the bytes from elsewhere would
/// lose that check; none does (chain-exec's bundle check and FAULTS keep
/// them in memory). The sum stays bytes, not an opaque type only this
/// function makes: execution stays behind its `Bls` trait with no BLS
/// library (chain-exec takes keys in its tests alone), so the sum crosses
/// that trait as 48 bytes, both from `key_sum` and into `verify_sum`, and
/// the tests' stand-in BLS writes sums of its own in the same bytes.
pub fn key_sum(start: Option<[u8; PUBKEY_LEN]>, keys: &[(&PublicKey, u16)]) -> Option<[u8; PUBKEY_LEN]> {
    let mut sum = match start {
        None => None,
        Some(bytes) => Some(bls::AggregatePublicKey::from_public_key(&bls::PublicKey::uncompress(&bytes).ok()?)),
    };
    for &(key, count) in keys {
        if count <= REPEAT_MAX {
            for _ in 0..count {
                match sum.as_mut() {
                    None => sum = Some(bls::AggregatePublicKey::from_public_key(&key.point)),
                    // A PublicKey passed every check: no second one.
                    Some(s) => s.add_public_key(&key.point, false).ok()?,
                }
            }
        } else if let Some(times) = times(&key.point, count) {
            match sum.as_mut() {
                None => sum = Some(times),
                Some(s) => s.add_aggregate(&times),
            }
        }
    }
    Some(sum.map_or(INFINITY_SUM, |s| s.to_public_key().compress()))
}

/// The largest count `key_sum` adds a key by repeated additions.
const REPEAT_MAX: u16 = 8;

/// `count` times `point`, by doubling and adding; `None` for a count of 0.
fn times(point: &bls::PublicKey, count: u16) -> Option<bls::AggregatePublicKey> {
    let mut base = bls::AggregatePublicKey::from_public_key(point);
    let mut acc: Option<bls::AggregatePublicKey> = None;
    let mut c = count;
    while c > 0 {
        if c & 1 == 1 {
            match acc.as_mut() {
                None => acc = Some(base),
                Some(a) => a.add_aggregate(&base),
            }
        }
        c >>= 1;
        if c > 0 {
            let twice = base;
            base.add_aggregate(&twice);
        }
    }
    acc
}

/// 8.3's counted check in one call, over kept points: `sig` over `digest`
/// against the keys each times its count, [`key_sum`] then [`verify_sum`].
/// The rule of [`fast_aggregate_verify`] over the keys repeated by their
/// counts: false for no key (or counts of 0 alone), and for keys that sum
/// to infinity. VOTES and FAULTS read it.
pub fn verify_counted(digest: &B32, keys: &[(&PublicKey, u16)], sig: &Signature) -> bool {
    key_sum(None, keys).is_some_and(|sum| verify_sum(digest, &sum, sig))
}

/// Decoded keys kept by their 48 bytes: the points a node keeps, so a
/// check costs what 8.3 prices it at, a signer 218 RU, not a key's
/// decoding, 24,500 (P61 8.3: "Roster keys were
/// decoded when their authorization was checked, and a node keeps the
/// points"; 8.5: of a kind-3 key, "a node keeps its decoded point while the
/// record lives"). Only a [`PublicKey`] gets in, which only
/// [`PublicKey::from_bytes`]'s checks or a secret key make: `keep_bytes`
/// keeps what `from_bytes` returned, and `keep` takes a `PublicKey`, never
/// bytes. So a kept point is a valid key, and the one its bytes name.
///
/// **What is kept is the head's.** The store holds the points of the keys
/// the node's head reads (`consensus::points::sync` in chain-exec, run
/// after each new head against its post-state): a key on a roster of days
/// D - w - 1 to D, D the day of the head's latest fix and w the largest
/// faultWindowDays in force over those days, or a live ForeignKey's.
/// FAULTS' check 5 sums each vote's keys from its own day's roster, any
/// day from p - faultWindowDays to the block's day p (8.5); VOTES reads
/// days p - 1 and p (8.3); a ForeignKey makes an aggregate verifiable
/// while the record lives (8.5). The sync drops what the head's set no
/// longer names, then decodes and keeps what it names and the store lacks,
/// so after each sync the store holds exactly that head's set, and nothing
/// changes it until the next.
///
/// Nothing else keeps. A block that executes keeps nothing: it may never
/// become the head (another fork's, or an equivocating proposer's, whose
/// kind-3 items cost it nothing), and a block after a gap runs every fix
/// the gap holds (8.1). Every check reads a kept point when there is one
/// and otherwise decodes without keeping (`decode`): a bundle's foreign
/// keys, which check 4 decodes before any signature and which any peer
/// can send again after a failed signature drops (6.5); a kind-3 key
/// before its record is on the head; an authorization's keys, before a
/// roster of the head carries them.
///
/// Assumption, on 8.3's wording: a roster key's point is kept once a
/// roster of the head carries it, not when its authorization is checked.
/// AUTH's possession proof decodes the key once, at its price, and keeps
/// nothing; the next sync decodes each key it is the first held roster to
/// carry, once, outside every block. Keeping at AUTH would hold every
/// candidate's keys until the next fix, up to maxCandidates accounts'
/// worth beside the rosters, which the bound does not count.
///
/// Assumption: past its bound (`max`) it keeps nothing more: `keep` and
/// `keep_bytes` decline, and a check decodes as it would with no point; a
/// verdict never depends on what is kept, only the speed does. The node
/// raises the bound (`raise_max`) when an entry raises maxRosterKeys or
/// faultWindowDays, to `bound` at the largest values in force over the
/// window. `LAUNCH_MAX` is the bound at the launch values.
#[derive(Debug)]
pub struct KeyPoints {
    points: std::collections::HashMap<[u8; PUBKEY_LEN], PublicKey>,
    max: usize,
    decoded: u64,
}

impl KeyPoints {
    /// The points a node keeps at most at the launch values (P61 3.2),
    /// faultWindowDays 5 and maxRosterKeys 13,796 (P53's roster limit),
    /// one head's set (the type's doc):
    /// - the rosters of days D - 5 - 1 to D, 5 + 2 of them (8.1's
    ///   `retention` vector), 7 x 13,796 = 96,572;
    /// - the most live ForeignKeys, 24 a block (8.5: FAULTS' 4,096 bytes,
    ///   a value 3.2 fixes, hold at most 24 registrations, chain-tx's
    ///   `Rules::max_registrations`) times their life of 1,024 slots:
    ///   24,576.
    ///
    /// The sync drops before it keeps, so no fix and no expiry needs room
    /// beyond the head's set. 121,148 in all. Its memory, in std's HashMap
    /// (hashbrown): a bucket a point, 193 bytes, its 48-byte key and a
    /// `PublicKey` (the 96-byte affine point and its 48 bytes), 192, and
    /// one control byte; the buckets a power of two, at most 7/8 full.
    /// 131,072 buckets hold 114,688, so 121,148 points take 262,144:
    /// 262,144 x 193 + 16 bytes, about 50.6 MB.
    pub const LAUNCH_MAX: usize = Self::bound(13_796, 5);

    /// The bound for `max_roster_keys` and `fault_window_days`, each the
    /// largest in force over the window: the rosters of days D -
    /// fault_window_days - 1 to D, `fault_window_days + 2` of them, and the
    /// most live ForeignKeys, as `LAUNCH_MAX`.
    pub const fn bound(max_roster_keys: usize, fault_window_days: usize) -> usize {
        (fault_window_days + 2) * max_roster_keys + 24 * 1_024
    }

    /// An empty store of at most `max` points.
    pub fn new(max: usize) -> KeyPoints {
        KeyPoints { points: std::collections::HashMap::new(), max, decoded: 0 }
    }

    /// The point `bytes` name for a check: the kept one, or decoded now
    /// with every check of [`PublicKey::from_bytes`] and not kept. `None`
    /// when the bytes are no valid key. Only the node's sync keeps
    /// (`keep_bytes`, `keep`).
    pub fn decode(&mut self, bytes: &[u8; PUBKEY_LEN]) -> Option<PublicKey> {
        if let Some(k) = self.points.get(bytes) {
            return Some(*k);
        }
        self.decoded += 1;
        PublicKey::from_bytes(bytes).ok()
    }

    /// The sync's keep of the key `bytes` name, one of the head's set:
    /// kept already, or decoded now and kept while there is room. `Some(true)` when it is kept, `Some(false)` when
    /// the store is full and it is not, `None` when the bytes are no valid
    /// key, and nothing is kept.
    pub fn keep_bytes(&mut self, bytes: &[u8; PUBKEY_LEN]) -> Option<bool> {
        if self.points.contains_key(bytes) {
            return Some(true);
        }
        let key = self.decode(bytes)?;
        Some(self.keep(key))
    }

    /// The point `bytes` name, if kept.
    pub fn get(&self, bytes: &[u8; PUBKEY_LEN]) -> Option<&PublicKey> {
        self.points.get(bytes)
    }

    /// The sync's keep of a point the caller has decoded: false when the
    /// store is full and it is not kept.
    pub fn keep(&mut self, key: PublicKey) -> bool {
        if self.points.contains_key(&key.bytes) {
            return true;
        }
        if self.points.len() >= self.max {
            return false;
        }
        self.points.insert(key.bytes, key);
        true
    }

    /// Keeps only the points `keep` is true for, by their bytes: the
    /// sync's drop of what the head's set no longer names (the type's
    /// doc).
    pub fn retain(&mut self, mut keep: impl FnMut(&[u8; PUBKEY_LEN]) -> bool) {
        self.points.retain(|bytes, _| keep(bytes));
    }

    /// Raises the bound to `max` when that is larger: an entry that raises
    /// maxRosterKeys or faultWindowDays (`bound`). A bound never falls, so
    /// no kept point is lost to a lowering.
    pub fn raise_max(&mut self, max: usize) {
        self.max = self.max.max(max);
    }

    pub fn len(&self) -> usize {
        self.points.len()
    }

    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    /// The bound it holds now.
    pub fn max(&self) -> usize {
        self.max
    }

    /// How many times a key was decoded here, by `decode` or the sync's
    /// `keep_bytes`: a miss.
    pub fn decoded(&self) -> u64 {
        self.decoded
    }
}

/// One pairing: `sig` over `digest` under [`SIG_DST`] against a counted key
/// sum, [`key_sum`]'s output (P61 8.3's check 7). False when the sum is the
/// point at infinity, as 8.3 has it, or its bytes are not a point. The
/// sum's subgroup is not checked again ([`key_sum`]'s Assumption). Over a
/// sum of keys repeated by their counts it agrees with
/// [`fast_aggregate_verify`] over those keys.
pub fn verify_sum(digest: &B32, sum: &[u8; PUBKEY_LEN], sig: &Signature) -> bool {
    // The infinity flag: the sum of no key, or of keys that cancel.
    if sum[0] & 0x40 != 0 {
        return false;
    }
    let Ok(point) = bls::PublicKey::uncompress(sum) else {
        return false;
    };
    sig.point.verify(true, digest, SIG_DST, &[], &point, false) == BLST_ERROR::BLST_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keccak256;

    fn key(i: u8) -> SecretKey {
        SecretKey::from_ikm(&keccak256(&[i; 7])).unwrap()
    }

    #[test]
    fn clones_share_the_key_until_the_last_handle_drops() {
        let original = key(1);
        let public = original.public_key();
        let handle = original.clone();
        assert!(Arc::ptr_eq(&original.0, &handle.0));

        let weak = Arc::downgrade(&original.0);
        drop(original);
        assert_eq!(handle.public_key(), public);
        drop(handle);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn sign_verify_and_domain_separation() {
        let sk = key(1);
        let pk = sk.public_key();
        let d = keccak256(b"digest");
        let s = sk.sign_digest(&d);
        assert!(pk.verify(&d, &s));
        assert!(!pk.verify(&keccak256(b"other"), &s));
        assert!(!key(2).public_key().verify(&d, &s));
        // A signature never verifies as a possession proof, and back.
        let rd = [3u8; 32];
        let account = Address([4; 20]);
        let pd = pop_digest(&rd, &pk.key_id(), &account);
        let p = sk.sign_pop(&rd, &account);
        assert!(pk.verify_pop(&pd, &p));
        assert!(!pk.verify_pop(&pd, &sk.sign_digest(&pd)));
        assert!(!pk.verify(&pd, &p));
        // A PoP for one account does not verify for another.
        assert!(!pk.verify_pop(&pop_digest(&rd, &pk.key_id(), &Address([5; 20])), &p));
        // A report signature is over reportDigest for this key's own keyId.
        let body = keccak256(b"body");
        let r = sk.sign_report(&rd, 7, ReportKind::Cycle, &body);
        assert!(pk.verify(&report_digest(&rd, 7, &pk.key_id(), ReportKind::Cycle, &body), &r));
        // Deterministic.
        assert_eq!(sk.sign_digest(&d), s);
    }

    #[test]
    fn a_chain_pop_is_no_daily_pop_and_no_vote() {
        use crate::digests::{vote_digest, SourceClass};
        let sk = key(1);
        let pk = sk.public_key();
        let kid = pk.key_id();
        let (nid, other_nid) = ([7u8; 32], [8u8; 32]);
        let (wallet, other_wallet) = (Address([4; 20]), Address([5; 20]));
        let cd = chain_pop_digest(&nid, &kid, &wallet);
        let p = sk.sign_chain_pop(&nid, &wallet);
        assert!(pk.verify_pop(&cd, &p));
        assert!(pk.verify_chain_pop(&nid, &wallet, &p));
        // One wallet, one network, one key.
        assert!(!pk.verify_chain_pop(&nid, &other_wallet, &p));
        assert!(!pk.verify_chain_pop(&other_nid, &wallet, &p));
        assert!(!key(2).public_key().verify_chain_pop(&nid, &wallet, &p));
        // Not P53's proof, even with NETWORK_ID as its registryDomain, and back.
        let q = sk.sign_pop(&nid, &wallet);
        assert_ne!(p, q);
        assert!(!pk.verify_pop(&pop_digest(&nid, &kid, &wallet), &p));
        assert!(!pk.verify_pop(&cd, &q));
        assert!(!pk.verify_chain_pop(&nid, &wallet, &q));
        // The DSTs keep a proof and a signature apart over one digest: a
        // proof is no signature, and a signature, as a vote's, is no proof.
        assert!(!pk.verify(&cd, &p));
        assert!(!pk.verify_pop(&cd, &sk.sign_digest(&cd)));
        let vd = vote_digest(&nid, 20_737, &keccak256(b"root"), SourceClass::Verified);
        let v = sk.sign_digest(&vd);
        assert!(pk.verify(&vd, &v));
        assert!(!pk.verify_pop(&vd, &v));
        // Deterministic.
        assert_eq!(sk.sign_chain_pop(&nid, &wallet), p);
    }

    #[test]
    fn a_peer_key_statement_names_one_machine_on_one_network() {
        let sk = key(1);
        let pk = sk.public_key();
        let (nid, other_nid) = ([7u8; 32], [8u8; 32]);
        let peer = b"12D3KooWExamplePeerA";
        let s = sk.sign_peer_key(&nid, peer);
        assert!(pk.verify_peer_key(&nid, peer, &s));
        assert!(pk.verify(&peer_key_digest(&nid, &keccak256(peer), &pk.key_id()), &s));
        // Another machine, another network, another key: no.
        assert!(!pk.verify_peer_key(&nid, b"12D3KooWExamplePeerB", &s));
        assert!(!pk.verify_peer_key(&other_nid, peer, &s));
        assert!(!key(2).public_key().verify_peer_key(&nid, peer, &s));
        // It is no report and no possession proof.
        assert!(!pk.verify(&report_digest(&nid, 0, &pk.key_id(), ReportKind::Cycle, &keccak256(peer)), &s));
        assert!(!pk.verify_pop(&peer_key_digest(&nid, &keccak256(peer), &pk.key_id()), &s));
        // Deterministic.
        assert_eq!(sk.sign_peer_key(&nid, peer), s);
    }

    #[test]
    fn a_champion_holder_statement_is_over_its_own_digest() {
        let sk = key(1);
        let pk = sk.public_key();
        let (nid, mk, ek) = ([7u8; 32], [0x4d; 32], [0x45; 32]);
        let s = sk.sign_champion_holder(&nid, &mk, &ek);
        assert!(pk.verify(&champion_holder_digest(&nid, &pk.key_id(), &mk, &ek), &s));
        // Another network, other keys, another validator key: no.
        assert!(!pk.verify(&champion_holder_digest(&[8; 32], &pk.key_id(), &mk, &ek), &s));
        assert!(!pk.verify(&champion_holder_digest(&nid, &pk.key_id(), &ek, &mk), &s));
        assert!(!key(2).public_key().verify(&champion_holder_digest(&nid, &pk.key_id(), &mk, &ek), &s));
        // It is no peer key statement and no possession proof.
        assert!(!pk.verify(&peer_key_digest(&nid, &mk, &pk.key_id()), &s));
        assert!(!pk.verify_pop(&champion_holder_digest(&nid, &pk.key_id(), &mk, &ek), &s));
        assert_eq!(sk.sign_champion_holder(&nid, &mk, &ek), s);
    }

    /// A list endorsement verifies over the list's own `listDigest` and over
    /// nothing else: not another network's, another field's, another key's,
    /// and not as the digest the list names or as a possession proof.
    #[test]
    fn a_champion_list_endorsement_is_over_its_own_digest() {
        let sk = key(1);
        let pk = sk.public_key();
        let (seats, out) = ([0xef, 0xf7], [0x00, 0x02]);
        let list = ChampionList {
            champion: [0x11; 32],
            term: 2,
            seat_table: [0x22; 32],
            attempt: 1,
            step: 1,
            turn: 3,
            digest: [0x33; 32],
            mark: 0,
            seats: &seats,
            out: &out,
        };
        let nid = [7u8; 32];
        let s = sk.sign_champion_list(&nid, &list);
        assert!(pk.verify(&champion_list(&nid, &list), &s));
        assert!(!pk.verify(&champion_list(&[8; 32], &list), &s));
        assert!(!pk.verify(&champion_list(&nid, &ChampionList { turn: 4, ..list }), &s));
        assert!(!pk.verify(&champion_list(&nid, &ChampionList { seats: &out, out: &seats, ..list }), &s));
        assert!(!key(2).public_key().verify(&champion_list(&nid, &list), &s));
        assert!(!pk.verify(&list.digest, &s));
        assert!(!pk.verify_pop(&champion_list(&nid, &list), &s));
        assert_eq!(sk.sign_champion_list(&nid, &list), s);
    }

    #[test]
    fn generated_keys_differ_and_round_trip() {
        let a = SecretKey::generate().unwrap();
        let b = SecretKey::generate().unwrap();
        assert_ne!(a.public_key(), b.public_key());
        let a2 = SecretKey::from_bytes(a.to_bytes().as_ref()).unwrap();
        assert_eq!(a2.public_key(), a.public_key());
        assert!(SecretKey::from_bytes(&[0u8; 32]).is_err());
        assert!(SecretKey::from_bytes(&[0xffu8; 32]).is_err());
        assert!(SecretKey::from_ikm(&[1u8; 31]).is_err());
        assert!(!format!("{:?}", a).contains(&crate::hex::encode(a.to_bytes().as_ref())));
    }

    #[test]
    fn aggregate_and_fast_aggregate_verify() {
        let d = keccak256(b"vote");
        let keys: Vec<SecretKey> = (1..=5).map(key).collect();
        let pks: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
        let sigs: Vec<Signature> = keys.iter().map(|k| k.sign_digest(&d)).collect();
        let agg = aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
        let pk_refs: Vec<&PublicKey> = pks.iter().collect();
        assert!(fast_aggregate_verify(&pk_refs, &d, &agg));
        assert!(!fast_aggregate_verify(&pk_refs[..4], &d, &agg));
        assert!(!fast_aggregate_verify(&pk_refs, &keccak256(b"x"), &agg));
        assert!(!fast_aggregate_verify(&[], &d, &agg));
        assert_eq!(aggregate(&[]), Err(BlsError::Aggregate));
        // One signature aggregates to itself.
        assert_eq!(aggregate(&[&sigs[0]]).unwrap(), sigs[0]);
        // Aggregates of disjoint sets add up.
        let a1 = aggregate(&[&sigs[0], &sigs[1]]).unwrap();
        let a2 = aggregate(&[&sigs[2], &sigs[3], &sigs[4]]).unwrap();
        assert_eq!(aggregate(&[&a1, &a2]).unwrap(), agg);
    }

    #[test]
    fn subtract_removes_one_signature() {
        let d = keccak256(b"vote");
        let keys: Vec<SecretKey> = (1..=4).map(key).collect();
        let sigs: Vec<Signature> = keys.iter().map(|k| k.sign_digest(&d)).collect();
        let agg = aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
        let rest = aggregate(&[&sigs[0], &sigs[2], &sigs[3]]).unwrap();
        assert_eq!(subtract(&agg, &sigs[1]).unwrap(), rest);
        let pks: Vec<PublicKey> = [0, 2, 3].iter().map(|&i| keys[i].public_key()).collect();
        assert!(fast_aggregate_verify(&pks.iter().collect::<Vec<_>>(), &d, &rest));
        // Down to one, and then to nothing, which is no signature.
        let one = subtract(&subtract(&rest, &sigs[0]).unwrap(), &sigs[3]).unwrap();
        assert_eq!(one, sigs[2]);
        assert_eq!(subtract(&one, &sigs[2]), Err(BlsError::Aggregate));
        // Subtracting a signature that is not in the aggregate gives one
        // that does not verify for the signers that remain.
        let wrong = subtract(&rest, &sigs[1]).unwrap();
        assert!(!fast_aggregate_verify(&pks.iter().collect::<Vec<_>>(), &d, &wrong));
    }

    #[test]
    fn decoders_reject_other_encodings() {
        let sk = key(9);
        let pk = sk.public_key();
        let sig = sk.sign_digest(&[7u8; 32]);
        assert_eq!(PublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
        assert_eq!(Signature::from_bytes(&sig.to_bytes()).unwrap(), sig);

        // Uncompressed forms and wrong lengths.
        assert_eq!(PublicKey::from_bytes(&[0u8; 96]), Err(BlsError::Length));
        assert_eq!(Signature::from_bytes(&[0u8; 192]), Err(BlsError::Length));
        assert_eq!(PublicKey::from_bytes(&pk.to_bytes()[..47]), Err(BlsError::Length));

        // Compression flag cleared.
        let mut b = pk.to_bytes();
        b[0] &= 0x7f;
        assert_eq!(PublicKey::from_bytes(&b), Err(BlsError::Encoding));
        let mut s = sig.to_bytes();
        s[0] &= 0x7f;
        assert_eq!(Signature::from_bytes(&s), Err(BlsError::Encoding));

        // The point at infinity, canonical and with stray bits.
        let mut inf = [0u8; 48];
        inf[0] = 0xc0;
        assert_eq!(PublicKey::from_bytes(&inf), Err(BlsError::Infinity));
        let mut sinf = [0u8; 96];
        sinf[0] = 0xc0;
        assert_eq!(Signature::from_bytes(&sinf), Err(BlsError::Infinity));
        let mut inf_bad = inf;
        inf_bad[0] = 0xe0;
        assert!(PublicKey::from_bytes(&inf_bad).is_err());

        // x not below p: all ones in the field bits.
        let mut big = [0xffu8; 48];
        big[0] = 0x9f;
        assert!(PublicKey::from_bytes(&big).is_err());
    }

    #[test]
    fn decoder_rejects_points_off_the_subgroup() {
        // Search x = 0, 1, 2, ... for compressed G1 points on the curve that
        // are outside the prime-order subgroup (the cofactor is large, so
        // almost every curve point is one).
        let mut off_subgroup = 0;
        for x in 0u8..64 {
            let mut b = [0u8; 48];
            b[0] = 0x80;
            b[47] = x;
            match PublicKey::from_bytes(&b) {
                Err(BlsError::NotInGroup) => off_subgroup += 1,
                Err(_) => {}
                Ok(_) => panic!("small x accepted as a subgroup point"),
            }
        }
        assert!(off_subgroup > 0);
        let mut found = 0;
        for x in 0u8..64 {
            let mut b = [0u8; 96];
            b[0] = 0x80;
            b[95] = x;
            if Signature::from_bytes(&b) == Err(BlsError::NotInGroup) {
                found += 1;
            }
        }
        assert!(found > 0);
    }

    /// A deterministic stream for the sums' tests (xorshift64*).
    struct Stream(u64);
    impl Stream {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// `keys` repeated by their counts, summed by blst in one call: the
    /// bytes `fast_aggregate_verify` pairs against.
    fn repeated_sum(keys: &[(PublicKey, u16)]) -> [u8; PUBKEY_LEN] {
        let points: Vec<&bls::PublicKey> =
            keys.iter().flat_map(|(k, c)| std::iter::repeat_n(&k.point, usize::from(*c))).collect();
        if points.is_empty() {
            return INFINITY_SUM;
        }
        bls::AggregatePublicKey::aggregate(&points, false).unwrap().to_public_key().compress()
    }

    fn in_pieces(keys: &[(&PublicKey, u16)], piece: usize) -> Option<[u8; PUBKEY_LEN]> {
        keys.chunks(piece).try_fold(None, |sum, p| key_sum(sum, p).map(Some)).map(|s| s.unwrap_or(INFINITY_SUM))
    }

    /// The decode-every-time oracle: each key decoded from its bytes on
    /// every call, then `fast_aggregate_verify` over the keys repeated by
    /// their counts. `None` where a key does not decode.
    fn oracle(digest: &B32, keys: &[([u8; PUBKEY_LEN], u16)], sig: &Signature) -> Option<bool> {
        let decoded: Vec<(PublicKey, u16)> =
            keys.iter().map(|(b, c)| PublicKey::from_bytes(b).ok().map(|k| (k, *c))).collect::<Option<_>>()?;
        let pks: Vec<&PublicKey> = decoded.iter().flat_map(|(k, c)| std::iter::repeat_n(k, usize::from(*c))).collect();
        Some(fast_aggregate_verify(&pks, digest, sig))
    }

    /// The kept-point form: each key through `points`, then
    /// `verify_counted`. `None` where a key does not decode, refused at
    /// `decode`.
    fn kept(points: &mut KeyPoints, digest: &B32, keys: &[([u8; PUBKEY_LEN], u16)], sig: &Signature) -> Option<bool> {
        let got: Vec<(PublicKey, u16)> =
            keys.iter().map(|(b, c)| points.decode(b).map(|k| (k, *c))).collect::<Option<_>>()?;
        let refs: Vec<(&PublicKey, u16)> = got.iter().map(|(k, c)| (k, *c)).collect();
        Some(verify_counted(digest, &refs, sig))
    }

    /// 6.5's running check: for every piece size from 1 to 512, a random
    /// list of keys and counts (1 to 4, and now and then one above
    /// `REPEAT_MAX`) summed in pieces of that size is the sum of the keys
    /// repeated by their counts, byte for byte; `verify_sum` over it and
    /// `verify_counted` agree with `fast_aggregate_verify` over those keys,
    /// for the aggregate of their signatures, for one missing a signer and
    /// for another digest.
    #[test]
    fn a_key_sum_in_pieces_is_the_counted_sum() {
        let d = keccak256(b"8.3 vote digest");
        let pool: Vec<(PublicKey, Signature)> = (0..520u32)
            .map(|i| {
                let sk = SecretKey::from_ikm(&keccak256(&i.to_be_bytes())).unwrap();
                (sk.public_key(), sk.sign_digest(&d))
            })
            .collect();
        let mut r = Stream(0x6529_0008_0005);
        for piece in 1..=512usize {
            let len = (piece + 1 + piece % 7).min(pool.len());
            let at = r.below((pool.len() - len + 1) as u64) as usize;
            let chosen = &pool[at..at + len];
            let counts: Vec<u16> = (0..len)
                .map(|_| if r.below(64) == 0 { REPEAT_MAX + 1 + r.below(40) as u16 } else { 1 + r.below(4) as u16 })
                .collect();
            let list: Vec<(&PublicKey, u16)> = chosen.iter().zip(&counts).map(|((k, _), c)| (k, *c)).collect();
            let sum = in_pieces(&list, piece).unwrap();
            let keyed: Vec<(PublicKey, u16)> = list.iter().map(|(k, c)| (**k, *c)).collect();
            assert_eq!(sum, repeated_sum(&keyed), "pieces of {piece}");
            let pks: Vec<&PublicKey> =
                keyed.iter().flat_map(|(k, c)| std::iter::repeat_n(k, usize::from(*c))).collect();
            let sigs: Vec<&Signature> =
                chosen.iter().zip(&counts).flat_map(|((_, s), c)| std::iter::repeat_n(s, usize::from(*c))).collect();
            let good = aggregate(&sigs).unwrap();
            let short = aggregate(&sigs[1..]).unwrap();
            let other = keccak256(&(piece as u64).to_be_bytes());
            for (digest, sig, want) in [(&d, &good, true), (&d, &short, false), (&other, &good, false)] {
                assert_eq!(fast_aggregate_verify(&pks, digest, sig), want, "pieces of {piece}");
                assert_eq!(verify_sum(digest, &sum, sig), want, "pieces of {piece}");
                assert_eq!(verify_counted(digest, &list, sig), want, "pieces of {piece}");
            }
        }
    }

    /// The pieces' order, and the keys' within them, does not change the
    /// sum's bytes; a count of 0 adds nothing, and a large count is the key
    /// repeated.
    #[test]
    fn a_key_sum_is_the_same_in_any_order() {
        let keys: Vec<PublicKey> = (0..100u8).map(|i| key(i).public_key()).collect();
        let mut r = Stream(0x8_0005_0006_0005);
        let counts: Vec<u16> = (0..keys.len()).map(|_| 1 + r.below(30) as u16).collect();
        let list: Vec<(&PublicKey, u16)> = keys.iter().zip(&counts).map(|(k, c)| (k, *c)).collect();
        let whole = key_sum(None, &list).unwrap();
        let mut backward = list.clone();
        backward.reverse();
        let mut shuffled = list.clone();
        for i in (1..shuffled.len()).rev() {
            shuffled.swap(i, r.below(i as u64 + 1) as usize);
        }
        assert_eq!(in_pieces(&list, 7).unwrap(), whole);
        assert_eq!(in_pieces(&backward, 7).unwrap(), whole);
        assert_eq!(in_pieces(&shuffled, 13).unwrap(), whole);
        assert_eq!(in_pieces(&list, 1).unwrap(), whole);
        // The same pieces in another order.
        let pieces: Vec<&[(&PublicKey, u16)]> = list.chunks(9).collect();
        let reversed = pieces.iter().rev().try_fold(None, |sum, p| key_sum(sum, p).map(Some)).unwrap().unwrap();
        assert_eq!(reversed, whole);
        // A count of 0 adds nothing; no key at all is infinity, and
        // verifies nothing.
        let (a, b) = (key(1).public_key(), key(2).public_key());
        assert_eq!(key_sum(None, &[(&a, 0), (&b, 1)]), key_sum(None, &[(&b, 1)]));
        assert_eq!(key_sum(None, &[]), Some(INFINITY_SUM));
        assert_eq!(key_sum(None, &[(&a, 0)]), Some(INFINITY_SUM));
        let d = keccak256(b"d");
        assert!(!verify_counted(&d, &[], &key(1).sign_digest(&d)));
        assert!(!verify_counted(&d, &[(&a, 0)], &key(1).sign_digest(&d)));
        // Counts at and past REPEAT_MAX, and a uint16's most, are the key
        // repeated.
        for c in [1, REPEAT_MAX, REPEAT_MAX + 1, 300, u16::MAX] {
            assert_eq!(key_sum(None, &[(&a, c)]).unwrap(), repeated_sum(&[(a, c)]), "count {c}");
            let start = b.to_bytes();
            assert_eq!(key_sum(Some(start), &[(&a, c)]).unwrap(), key_sum(None, &[(&b, 1), (&a, c)]).unwrap());
        }
    }

    /// 8.3: a sum at infinity verifies nothing. Keys that cancel (a key and
    /// its negation, each a valid key) sum to it, and a sum read back from
    /// it goes on from there.
    #[test]
    fn a_key_sum_at_infinity_fails() {
        let sk = key(9);
        let pk = sk.public_key();
        let mut neg_bytes = pk.to_bytes();
        neg_bytes[0] ^= 0x20;
        let neg = PublicKey::from_bytes(&neg_bytes).expect("the negation is a key too");
        let zero = key_sum(None, &[(&pk, 3), (&neg, 3)]).unwrap();
        assert_eq!(zero, INFINITY_SUM);
        let d = keccak256(b"x");
        for s in [sk.sign_digest(&d), key(10).sign_digest(&d)] {
            assert!(!verify_sum(&d, &zero, &s));
            assert!(!verify_counted(&d, &[(&pk, 3), (&neg, 3)], &s));
        }
        // blst refuses a key at infinity itself, and no pairing can hold
        // for it with a signature off infinity, which no decoder gives: the
        // check in `verify_sum` says 8.3's rule where it is read.
        let at_infinity = bls::PublicKey::uncompress(&zero).unwrap();
        let s = sk.sign_digest(&d);
        assert_ne!(s.point.verify(true, &d, SIG_DST, &[], &at_infinity, false), BLST_ERROR::BLST_SUCCESS);
        assert_eq!(key_sum(Some(zero), &[(&pk, 1)]), Some(pk.to_bytes()));
        assert!(verify_sum(&d, &key_sum(Some(zero), &[(&pk, 1)]).unwrap(), &s));
    }

    /// Bytes that are no valid key, by each of `PublicKey::from_bytes`'s
    /// rules, are refused at `decode` and at the sync's `keep_bytes`, and
    /// never kept; the
    /// decode-every-time oracle refuses them too, at its decoding. A start
    /// that is not a point gives None, and verifies nothing.
    #[test]
    fn what_does_not_decode_is_refused_and_not_kept() {
        let good = key(3).public_key().to_bytes();
        let mut off_subgroup = None;
        for x in 0u8..64 {
            let mut b = [0u8; PUBKEY_LEN];
            b[0] = 0x80;
            b[47] = x;
            if PublicKey::from_bytes(&b) == Err(BlsError::NotInGroup) {
                off_subgroup = Some(b);
                break;
            }
        }
        let off_subgroup = off_subgroup.expect("a curve point off the subgroup");
        let mut uncompressed_flag = good;
        uncompressed_flag[0] &= 0x7f;
        let mut big = [0xffu8; PUBKEY_LEN];
        big[0] = 0x9f;
        let d = keccak256(b"x");
        let sig = key(3).sign_digest(&d);
        let mut points = KeyPoints::new(10);
        let bad_keys = [off_subgroup, INFINITY_SUM, uncompressed_flag, big];
        for (n, bad) in bad_keys.iter().enumerate() {
            assert_eq!(points.decode(bad), None, "{bad:02x?}");
            assert_eq!(points.keep_bytes(bad), None, "{bad:02x?}");
            assert_eq!(points.get(bad), None);
            assert_eq!((points.len(), points.decoded()), (0, 2 * n as u64 + 2));
        }
        assert!(points.keep_bytes(&good) == Some(true), "the good key, kept by the sync");
        // In a list, both forms refuse at the bad key's decoding; the good
        // key the sync kept stays, the bad one is never kept.
        for bad in bad_keys {
            let list = [(good, 1), (bad, 2)];
            assert_eq!(oracle(&d, &list, &sig), None);
            assert_eq!(kept(&mut points, &d, &list, &sig), None);
            assert_eq!(points.len(), 1);
            assert_eq!(points.get(&bad), None);
        }
        // A start whose x is no curve point's.
        let mut not_a_point = [0u8; PUBKEY_LEN];
        not_a_point[0] = 0x80;
        not_a_point[47] = (0..64u8)
            .find(|x| {
                let mut b = not_a_point;
                b[47] = *x;
                bls::PublicKey::uncompress(&b).is_err()
            })
            .unwrap();
        assert_eq!(key_sum(Some(not_a_point), &[(&key(3).public_key(), 1)]), None);
        assert!(!verify_sum(&d, &not_a_point, &sig));
    }

    /// A check's decode keeps nothing: each decode of a key not kept
    /// decodes again and the store stays empty (N1: a bundle's foreign
    /// keys, a kind-3 key before its record is on the head, an
    /// authorization's keys). The sync's `keep_bytes` decodes once and
    /// keeps, and a check's decode of a kept key decodes nothing and gives
    /// the point its bytes name, not another's. `keep` takes a decoded
    /// key. `retain` drops what its predicate refuses.
    #[test]
    fn a_check_decodes_without_keeping_and_the_sync_keeps() {
        let keys: Vec<PublicKey> = (0..20u8).map(|i| key(i).public_key()).collect();
        let mut points = KeyPoints::new(KeyPoints::LAUNCH_MAX);
        for round in 1..=2u64 {
            for (i, k) in keys.iter().enumerate().take(10) {
                assert_eq!(points.decode(k.as_bytes()), Some(*k));
                assert_eq!((points.len(), points.decoded()), (0, (round - 1) * 10 + i as u64 + 1), "kept nothing");
            }
        }
        for (i, k) in keys.iter().enumerate().take(10) {
            assert_eq!(points.keep_bytes(k.as_bytes()), Some(true));
            assert_eq!((points.len(), points.decoded()), (i + 1, 21 + i as u64));
        }
        assert_eq!(points.keep_bytes(keys[0].as_bytes()), Some(true), "kept already");
        for k in keys.iter().take(10) {
            assert_eq!(points.decode(k.as_bytes()).map(|p| p.to_bytes()), Some(k.to_bytes()));
            assert_eq!(points.get(k.as_bytes()), Some(k));
        }
        assert_eq!(points.decoded(), 30, "a kept key decodes nothing");
        for k in &keys[10..] {
            assert!(points.keep(*k));
        }
        for k in &keys[10..] {
            assert_eq!(points.decode(k.as_bytes()), Some(*k));
        }
        assert_eq!((points.len(), points.decoded()), (20, 30), "kept points decode nothing");
        // Retain: the even ones only.
        let even: Vec<[u8; PUBKEY_LEN]> = keys.iter().step_by(2).map(|k| k.to_bytes()).collect();
        points.retain(|b| even.contains(b));
        assert_eq!(points.len(), 10);
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(points.get(k.as_bytes()).is_some(), i % 2 == 0, "{i}");
        }
        // The kept form gives the oracle's verdicts, and its checks keep
        // nothing more.
        let d = keccak256(b"kept");
        let list: Vec<([u8; PUBKEY_LEN], u16)> = keys.iter().map(|k| (k.to_bytes(), 2)).collect();
        let sigs: Vec<Signature> = (0..20u8).map(|i| key(i).sign_digest(&d)).collect();
        let twice: Vec<&Signature> = sigs.iter().flat_map(|s| [s, s]).collect();
        let good = aggregate(&twice).unwrap();
        let once = aggregate(&sigs.iter().collect::<Vec<_>>()).unwrap();
        for sig in [&good, &once] {
            assert_eq!(kept(&mut points, &d, &list, sig), oracle(&d, &list, sig));
        }
        assert_eq!(kept(&mut points, &d, &list, &good), Some(true));
        assert_eq!(kept(&mut points, &d, &list, &once), Some(false));
        assert_eq!(points.len(), 10, "the checks kept nothing");
    }

    /// The bound: full, the sync's keep declines and a check decodes as it
    /// would with no point, so verdicts hold and only the speed drops; a
    /// retain of a whole roster frees its points for the next; a raised
    /// bound keeps more, and a lower one changes nothing. `LAUNCH_MAX` is
    /// the arithmetic its doc gives, and a point's size the 192 bytes it
    /// counts.
    ///
    /// The bucket count is std's HashMap (hashbrown) capacity rounding at
    /// the pinned toolchain (rust-toolchain.toml): it holds while that pin
    /// does, and a new toolchain that rounds otherwise fails here first.
    #[test]
    fn kept_points_stay_within_their_bound() {
        assert_eq!(KeyPoints::LAUNCH_MAX, (5 + 2) * 13_796 + 24 * 1_024);
        assert_eq!(KeyPoints::LAUNCH_MAX, 121_148);
        assert_eq!(KeyPoints::bound(14_920, 6), 8 * 14_920 + 24_576);
        // The memory LAUNCH_MAX's doc gives: 193 bytes a bucket, and
        // std's buckets for 134,968 points, 262,144, of which 7/8 hold.
        assert_eq!(std::mem::size_of::<([u8; PUBKEY_LEN], PublicKey)>(), 192);
        let map: std::collections::HashMap<[u8; PUBKEY_LEN], PublicKey> =
            std::collections::HashMap::with_capacity(KeyPoints::LAUNCH_MAX);
        let buckets = map.capacity() / 7 * 8;
        assert_eq!(buckets, 262_144);
        assert!(buckets / 2 / 8 * 7 < KeyPoints::LAUNCH_MAX, "half as many buckets would not hold them");
        let bucket = std::mem::size_of::<([u8; PUBKEY_LEN], PublicKey)>() + 1;
        assert_eq!(buckets * bucket + 16, 50_593_808);
        drop(map);
        let roster: Vec<PublicKey> = (0..8u8).map(|i| key(i).public_key()).collect();
        let next: Vec<PublicKey> = (8..16u8).map(|i| key(i).public_key()).collect();
        let mut points = KeyPoints::new(8);
        for k in &roster {
            assert_eq!(points.keep_bytes(k.as_bytes()), Some(true));
        }
        assert_eq!((points.len(), points.max(), points.decoded()), (8, 8, 8));
        // One more: the sync's keep declines; a check decodes it, every
        // time.
        assert_eq!(points.keep_bytes(next[0].as_bytes()), Some(false));
        assert_eq!(points.get(next[0].as_bytes()), None);
        assert_eq!(points.decode(next[0].as_bytes()), Some(next[0]));
        assert_eq!((points.len(), points.decoded()), (8, 10));
        assert!(!points.keep(next[1]));
        assert!(points.keep(roster[0]), "a kept key is kept still");
        assert_eq!(points.len(), 8);
        // The verdict past the bound is the oracle's.
        let d = keccak256(b"full");
        let list: Vec<([u8; PUBKEY_LEN], u16)> = next.iter().map(|k| (k.to_bytes(), 1)).collect();
        let sig = aggregate(&(8..16u8).map(|i| key(i).sign_digest(&d)).collect::<Vec<_>>().iter().collect::<Vec<_>>())
            .unwrap();
        assert_eq!(kept(&mut points, &d, &list, &sig), Some(true));
        assert_eq!(oracle(&d, &list, &sig), Some(true));
        assert_eq!(points.len(), 8);
        // An entry that raises maxRosterKeys or faultWindowDays: the node
        // raises the bound, and one more is kept; a lower bound is ignored.
        points.raise_max(9);
        assert_eq!(points.keep_bytes(next[0].as_bytes()), Some(true));
        points.raise_max(4);
        assert_eq!((points.len(), points.max()), (9, 9));
        // The day's roster leaves: retain frees its points, and the next
        // day's are kept.
        let leaving: Vec<[u8; PUBKEY_LEN]> = roster.iter().map(|k| k.to_bytes()).collect();
        points.retain(|b| !leaving.contains(b));
        assert_eq!(points.len(), 1);
        for k in &next {
            assert_eq!(points.keep_bytes(k.as_bytes()), Some(true));
        }
        assert_eq!(points.len(), 8);
        assert!(next.iter().all(|k| points.get(k.as_bytes()) == Some(k)));
    }

    /// Timings, run in release (`cargo test -p keys --release --lib
    /// key_sums_and_counted_verifies_timed -- --ignored --nocapture`): 512
    /// kept points summed, 1,725 signers counted-verified over kept points
    /// (counts 1 to 3), and the decode-every-time path over the same keys.
    #[test]
    #[ignore]
    fn key_sums_and_counted_verifies_timed() {
        use std::time::Instant;
        let d = keccak256(b"8.3 timing");
        let sks: Vec<SecretKey> =
            (0..1_725u32).map(|i| SecretKey::from_ikm(&keccak256(&i.to_be_bytes())).unwrap()).collect();
        let keys: Vec<PublicKey> = sks.iter().map(|s| s.public_key()).collect();
        let counts: Vec<u16> = (0..keys.len()).map(|i| 1 + (i % 3) as u16).collect();
        let sigs: Vec<Signature> = sks.iter().map(|s| s.sign_digest(&d)).collect();
        let repeated: Vec<&Signature> =
            sigs.iter().zip(&counts).flat_map(|(s, c)| std::iter::repeat_n(s, usize::from(*c))).collect();
        let sig = aggregate(&repeated).unwrap();
        let mut points = KeyPoints::new(KeyPoints::LAUNCH_MAX);
        for k in &keys {
            points.keep(*k);
        }
        let list: Vec<(&PublicKey, u16)> = keys.iter().zip(&counts).map(|(k, c)| (k, *c)).collect();
        let n = 20;
        let t = Instant::now();
        for _ in 0..n {
            key_sum(None, &list[..512]).unwrap();
        }
        let sum512 = t.elapsed() / n;
        let t = Instant::now();
        for _ in 0..n {
            let got: Vec<(PublicKey, u16)> =
                list.iter().map(|(k, c)| (points.decode(k.as_bytes()).unwrap(), *c)).collect();
            let refs: Vec<(&PublicKey, u16)> = got.iter().map(|(k, c)| (k, *c)).collect();
            assert!(verify_counted(&d, &refs, &sig));
        }
        let kept_1725 = t.elapsed() / n;
        let bytes: Vec<([u8; PUBKEY_LEN], u16)> = keys.iter().zip(&counts).map(|(k, c)| (k.to_bytes(), *c)).collect();
        let t = Instant::now();
        for _ in 0..n {
            assert_eq!(oracle(&d, &bytes, &sig), Some(true));
        }
        let decoded_1725 = t.elapsed() / n;
        let t = Instant::now();
        for _ in 0..n {
            for (b, _) in &bytes[..512] {
                PublicKey::from_bytes(b).unwrap();
            }
        }
        let decode512 = t.elapsed() / n;
        let t = Instant::now();
        for _ in 0..n {
            assert!(verify_sum(&d, &key_sum(None, &list).unwrap(), &sig));
        }
        let pairing = t.elapsed() / n;
        eprintln!("512 kept points summed (counts 1 to 3): {sum512:?}");
        eprintln!("512 keys decoded: {decode512:?}");
        eprintln!("1,725 signers counted-verified over kept points (with the store's lookups): {kept_1725:?}");
        eprintln!("1,725 signers, sum and one pairing alone: {pairing:?}");
        eprintln!("1,725 signers decoded every time (the oracle): {decoded_1725:?}");
    }
}

/// Ethereum's BLS12-381 test cases for this ciphersuite
/// (`tests/vectors/bls12-381-tests.json`, which says where each value comes
/// from), run through this module: an external check of the wrapper beside
/// the crate's own `keys.json`. A unit test, because signing an arbitrary
/// message is crate-private.
#[cfg(test)]
mod eth_vectors {
    use super::*;
    use serde_json::Value;

    const FILE: &str = include_str!("../tests/vectors/bls12-381-tests.json");

    fn bytes(v: &Value) -> Vec<u8> {
        crate::hex::decode(v.as_str().unwrap()).unwrap()
    }

    fn b32(v: &Value) -> B32 {
        bytes(v).try_into().unwrap()
    }

    fn cases<'a>(all: &'a Value, kind: &str) -> &'a Vec<Value> {
        all[kind].as_array().unwrap()
    }

    #[test]
    fn sign_and_public_keys() {
        let all: Value = serde_json::from_str(FILE).unwrap();
        for k in cases(&all, "public_keys") {
            let sk = SecretKey::from_bytes(&bytes(&k["privkey"])).unwrap();
            assert_eq!(sk.public_key().to_bytes().to_vec(), bytes(&k["pubkey"]));
        }
        let sign = cases(&all, "sign");
        assert_eq!(sign.len(), 9);
        for c in sign {
            let sk = SecretKey::from_bytes(&bytes(&c["input"]["privkey"])).unwrap();
            let sig = sk.sign_digest(&b32(&c["input"]["message"]));
            assert_eq!(sig.to_bytes().to_vec(), bytes(&c["output"]), "{}", c["name"]);
        }
    }

    #[test]
    fn aggregate_cases() {
        let all: Value = serde_json::from_str(FILE).unwrap();
        for c in cases(&all, "aggregate") {
            let sigs: Vec<Signature> =
                c["input"].as_array().unwrap().iter().map(|s| Signature::from_bytes(&bytes(s)).unwrap()).collect();
            let got = aggregate(&sigs.iter().collect::<Vec<_>>());
            match &c["output"] {
                Value::Null => assert_eq!(got, Err(BlsError::Aggregate), "{}", c["name"]),
                out => assert_eq!(got.unwrap().to_bytes().to_vec(), bytes(out), "{}", c["name"]),
            }
        }
    }

    #[test]
    fn verify() {
        let all: Value = serde_json::from_str(FILE).unwrap();
        let (mut yes, mut no) = (0, 0);
        for c in cases(&all, "verify") {
            let i = &c["input"];
            // A key or signature no decoder accepts verifies nothing.
            let got =
                match (PublicKey::from_bytes(&bytes(&i["pubkey"])), Signature::from_bytes(&bytes(&i["signature"]))) {
                    (Ok(pk), Ok(sig)) => pk.verify(&b32(&i["message"]), &sig),
                    _ => false,
                };
            assert_eq!(got, c["output"].as_bool().unwrap(), "{}", c["name"]);
            if got {
                yes += 1
            } else {
                no += 1
            }
        }
        assert_eq!((yes, no), (9, 28));
    }

    #[test]
    fn fast_aggregate_verify_cases() {
        let all: Value = serde_json::from_str(FILE).unwrap();
        for c in cases(&all, "fast_aggregate_verify") {
            let i = &c["input"];
            let pks: Result<Vec<PublicKey>, BlsError> =
                i["pubkeys"].as_array().unwrap().iter().map(|p| PublicKey::from_bytes(&bytes(p))).collect();
            let got = match (pks, Signature::from_bytes(&bytes(&i["signature"]))) {
                (Ok(pks), Ok(sig)) => fast_aggregate_verify(&pks.iter().collect::<Vec<_>>(), &b32(&i["message"]), &sig),
                _ => false,
            };
            assert_eq!(got, c["output"].as_bool().unwrap(), "{}", c["name"]);
        }
    }

    #[test]
    fn deserialization() {
        let all: Value = serde_json::from_str(FILE).unwrap();
        for c in cases(&all, "deserialization_G1") {
            let ok = PublicKey::from_bytes(&bytes(&c["input"]["pubkey"])).is_ok();
            assert_eq!(ok, c["output"].as_bool().unwrap(), "{}", c["name"]);
        }
        for c in cases(&all, "deserialization_G2") {
            let ok = Signature::from_bytes(&bytes(&c["input"]["signature"])).is_ok();
            assert_eq!(ok, c["output"].as_bool().unwrap(), "{}", c["name"]);
        }
        // The one deliberate difference: infinity, which the suite decodes
        // as a point and P53 rejects as a key or signature encoding.
        let differ: Vec<&str> = ["deserialization_G1", "deserialization_G2"]
            .iter()
            .flat_map(|k| cases(&all, k))
            .filter(|c| c.get("suite_output").is_some())
            .map(|c| c["name"].as_str().unwrap())
            .collect();
        assert_eq!(differ, vec!["deserialization_fails_infinity_with_true_b_flag"; 2]);
    }
}
