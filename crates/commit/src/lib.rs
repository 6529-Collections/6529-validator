//! Commitments of the network P28 (canonical encodings) that
//! validator v1 (P53, the validator rules) needs.
//!
//! | Module | Source |
//! | --- | --- |
//! | `abi` | P28 §1, §2.7: `H(name, fields) = keccak256(abi.encode(TAG(name), fields))` |
//! | `tree` | P28 §3.3 list tree (LT), §3.4 Merkle-sum list tree (LT-sum) |
//! | `network` | P28 §3.1 NETWORK_ID and registryDomain; P53 §3.1 values |
//! | `tdh` | P28 §2.4 cid, §4.3-§4.4 export tree, §4.12 token tree, §4.5 tdhRuleId; P53 §4.2 cycle root |
//! | `accounting` | P28 §5.3 accounting root in P53 §4.4's v1-draft layout (diagnostic only) |
//!
//! Keccak-256 comes from `tdh_core::keccak`, which the P26 registry-hash
//! vector already checks. Standard library only.

#![forbid(unsafe_code)]

pub mod abi;
pub mod accounting;
pub mod network;
pub mod tdh;
pub mod tree;

pub use tdh_core::keccak::keccak256;

/// A 32-byte hash or word.
pub type B32 = [u8; 32];

/// Lowercase `0x` hex of a 32-byte value.
pub fn hex32(b: &B32) -> String {
    format!("0x{}", tdh_core::types::hex(b))
}

/// Parse `0x` and 64 hex digits.
pub fn parse32(s: &str) -> Result<B32, String> {
    tdh_core::types::parse_word(s)
}
