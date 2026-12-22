//! Validator keys of the network P53 (`the validator rules`), and their
//! possession proof for the chain's one authorization (P61 §8.1), which the
//! chain checks when it accepts an authorization.
//!
//! | Module | Source |
//! | --- | --- |
//! | [`provisional`] | P53 §18: the owner's decided items VA1-VA4, VA6, VA17, VA18 (D144) in one place |
//! | [`tags`] | P53 §3.3's proposed tags, P61's chain tags (§8.1's `6529.ChainKeyPoP.v1`, §2.3's proposal and RANDAO tags, §8.3's vote tag) and the `bls12_381` key type |
//! | [`bls`] | P53 §3.2, §5.1: BLS12-381 minimal-pubkey-size, PoP ciphersuite, `blst` |
//! | [`digests`] | P53 §5.1 `keyId` and `popDigest`, §7.2 `voteDigest`, §7.5 `reportDigest`; P61's chain `popDigest` (§8.1), `proposalDigest` and `randaoDigest` (§2.3) and `voteDigest` (§8.3) |
//! | [`eip712`] | P53 §5.2 grant hashing; P28 §7.6 domains; P28 §7.8 keyType 1 recovery |
//! | [`keystore`] | P53 §5.6 storage: EIP-2335 keystores |
//! | [`signer`] | P53 §5.6 signer state: one vote per key per cycle, under an OS lock, on disk before release |
//! | [`chain_signer`] | P61 §8.6 chain signer records: one proposal per key per slot, no double or surround vote, under the same lock, on disk before release |
//!
//! Only [`signer`] and [`chain_signer`] touch the file system, through the
//! lock and durable write they share (`durable`), besides
//! [`replace_file_durably`], that write's move, which the chain's index
//! uses for a log it writes again. Only
//! [`bls::SecretKey::generate`], [`keystore::Keystore::encrypt_secret_key`],
//! [`keystore::new_seed`], [`keystore::Keystore::encrypt_seed`] and the
//! signers' temporary file names read OS randomness. The rest is pure and
//! deterministic.
//!
//! Through this crate's API a daily vote signature is made only by
//! [`signer::SignerState::sign_vote`], and a chain proposal, vote or RANDAO
//! reveal only by [`chain_signer::ChainSigner`]: raw signing under the
//! signature DST is crate-private, and no public function returns a secret
//! key's scalar.
//! `SecretKey::to_bytes` and `Keystore::decrypt` are crate-private, and so is
//! `Keystore::encrypt`, which with chosen bytes would reveal a keystore's
//! keystream. The one secret a keystore opens to as bytes is a session
//! key's Ed25519 seed ([`keystore::Keystore::decrypt_seed`]), and only from
//! a keystore whose secret is 64 bytes, the seed and its public key, which
//! a validator key's never is. Reports and possession proofs have their own
//! entry points, which compute their digests from their fields. Tests that
//! play equivocating validators read the scalar through `test_utils`,
//! behind the `test-utils` feature, which only dev-dependencies enable.
//!
//! This is a boundary of the API against misuse, not a sandbox: EIP-2335 is
//! a public format, so code holding a keystore and its password can decrypt
//! it without this crate, and code in the same process can read its memory.
//!
//! The crate has one `unsafe` call, Windows' `MoveFileExW` in the signers'
//! durable write (`durable`); everything else is denied `unsafe`.

#![deny(unsafe_code)]

pub mod bls;
pub mod chain_signer;
pub mod digests;
mod durable;
pub mod eip712;
pub mod hex;
pub mod keystore;
pub mod provisional;
pub mod signer;
pub mod tags;
#[cfg(feature = "test-utils")]
pub mod test_utils;

pub use commit::{keccak256, B32};
pub use tdh_core::types::Address;

/// Moves the file `tmp` over `path`, both in folder `dir`, so that the
/// move is on disk when this returns: on Windows `MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`, then a flush of
/// the moved file; on Unix `rename`, then an `fsync` of the folder. A
/// crash leaves the old file or the new one whole. The caller closes every
/// handle on `path` first: one left open would go on writing the old file,
/// and Windows may refuse the move.
pub fn replace_file_durably(
    tmp: &std::path::Path,
    path: &std::path::Path,
    dir: &std::path::Path,
) -> std::io::Result<()> {
    durable::replace_durably(tmp, path, dir)
}
