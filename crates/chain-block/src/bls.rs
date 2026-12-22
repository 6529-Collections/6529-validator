//! The BLS checks a block needs (CHAIN-SPEC 1.2, 2.3, 8.1, 8.3), behind a trait the node implements.
//!
//! The trait is chain-exec's (`consensus::Bls`), so a block's own checks
//! and its section 8 work take one verifier. The node gives `keys::bls`. A
//! block's own signatures, the proposal (header field 14) and the reveal
//! (field 7), are one key's: `verify_counted` with that key at count 1.
//! `Undecodable` is 1.2's encoding failure: a public key is 48 bytes and a
//! signature 96, compressed, canonical, in the prime-order subgroup and not
//! the point at infinity; every other byte string is refused.

pub use chain_exec::consensus::{Bls, Counted, NoBls};
use chain_tx::hash::B32;

/// One key's signature over a 32-byte digest under the signature DST
/// (1.2).
pub fn verify_one(bls: &dyn Bls, digest: &B32, pubkey: &[u8; 48], sig: &[u8; 96]) -> Counted {
    bls.verify_counted(digest, &[(pubkey, 1)], sig)
}
