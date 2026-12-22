//! Sync-aggregate signature verification.
//!
//! Ethereum signs with the IETF BLS signature draft's proof-of-possession
//! ciphersuite on BLS12-381, public keys in G1 and signatures in G2:
//! `BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_`. A sync aggregate is
//! checked with `FastAggregateVerify` over the participants' keys.
//!
//! The check is a trait so that a zkVM guest (D119, program A) can supply
//! its own BLS12-381 implementation; [`BlstVerifier`] is the native one.

use crate::types::{BlsPublicKey, BlsSignature, Root};

/// The domain separation tag of Ethereum's BLS ciphersuite.
pub const ETH_BLS_DST: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// `bls.FastAggregateVerify(pubkeys, message, signature)` as Ethereum
/// defines it (consensus-specs phase0 `bls` section, IETF draft section
/// 3.3.4): every public key must pass `KeyValidate` (a valid, non-identity
/// G1 point in the prime-order subgroup), the signature must decode to a
/// G2 point in the subgroup, at least one key is required, and the
/// aggregate key must verify the signature over `message` with
/// [`ETH_BLS_DST`]. Any decoding failure returns `false`.
pub trait BlsVerifier {
    /// Returns whether the signature verifies; never panics on bad input.
    fn fast_aggregate_verify(&self, pubkeys: &[&BlsPublicKey], message: &Root, signature: &BlsSignature) -> bool;
}

/// [`BlsVerifier`] backed by supranational's `blst`.
#[cfg(feature = "blst")]
#[derive(Clone, Copy, Debug, Default)]
pub struct BlstVerifier;

#[cfg(feature = "blst")]
impl BlsVerifier for BlstVerifier {
    fn fast_aggregate_verify(&self, pubkeys: &[&BlsPublicKey], message: &Root, signature: &BlsSignature) -> bool {
        use alloc::vec::Vec;
        use blst::min_pk::{PublicKey, Signature};
        use blst::BLST_ERROR;

        if pubkeys.is_empty() {
            return false;
        }
        // Decompress, reject the identity, and check the subgroup.
        let Ok(sig) = Signature::sig_validate(signature, true) else {
            return false;
        };
        let mut keys = Vec::with_capacity(pubkeys.len());
        for pk in pubkeys {
            match PublicKey::key_validate(&pk[..]) {
                Ok(key) => keys.push(key),
                Err(_) => return false,
            }
        }
        let refs: Vec<&PublicKey> = keys.iter().collect();
        // The signature was group-checked by sig_validate above.
        sig.fast_aggregate_verify(false, message, ETH_BLS_DST, &refs) == BLST_ERROR::BLST_SUCCESS
    }
}

#[cfg(all(test, feature = "blst"))]
mod tests {
    use super::*;
    use blst::min_pk::SecretKey;

    fn key(seed: u8) -> SecretKey {
        SecretKey::key_gen(&[seed; 32], &[]).unwrap()
    }

    #[test]
    fn fast_aggregate_verify_round_trip() {
        let msg = [0x42u8; 32];
        let sks = [key(1), key(2), key(3)];
        let pks: alloc::vec::Vec<BlsPublicKey> = sks.iter().map(|s| s.sk_to_pk().to_bytes()).collect();
        let sigs: alloc::vec::Vec<_> = sks.iter().map(|s| s.sign(&msg, ETH_BLS_DST, &[])).collect();
        let refs: alloc::vec::Vec<_> = sigs.iter().collect();
        let agg = blst::min_pk::AggregateSignature::aggregate(&refs, true).unwrap().to_signature().to_bytes();
        let pk_refs: alloc::vec::Vec<&BlsPublicKey> = pks.iter().collect();
        let v = BlstVerifier;
        assert!(v.fast_aggregate_verify(&pk_refs, &msg, &agg));
        // Wrong message, missing key, empty set, garbage signature, garbage key.
        assert!(!v.fast_aggregate_verify(&pk_refs, &[0x43; 32], &agg));
        assert!(!v.fast_aggregate_verify(&pk_refs[..2], &msg, &agg));
        assert!(!v.fast_aggregate_verify(&[], &msg, &agg));
        assert!(!v.fast_aggregate_verify(&pk_refs, &msg, &[0u8; 96]));
        let bad_key = [0xffu8; 48];
        assert!(!v.fast_aggregate_verify(&[&bad_key, pk_refs[1], pk_refs[2]], &msg, &agg));
        // A signature under another DST does not verify.
        let other: alloc::vec::Vec<_> =
            sks.iter().map(|s| s.sign(&msg, b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_", &[])).collect();
        let orefs: alloc::vec::Vec<_> = other.iter().collect();
        let oagg = blst::min_pk::AggregateSignature::aggregate(&orefs, true).unwrap().to_signature().to_bytes();
        assert!(!v.fast_aggregate_verify(&pk_refs, &msg, &oagg));
    }
}
