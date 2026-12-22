//! The address set A_N and the floor contract of TDH v1.4 (P26 §2, §10; P27
//! §2.4; P52 §3.2), with the code each must have.
//!
//! The addresses are P26 §2's. The deployment blocks are not in P26; they
//! were read on 2026-10-15 from two independent sources that agree: the
//! creation transaction Sourcify records for each verified contract, and a
//! binary search of `eth_getCode` over an archive endpoint (the first block
//! at which each address has code). A_N's history starts at the earliest,
//! Gradients' block 13,360,863, which is also the block of the first
//! eligible transfer (P53 §11.4, P52 §3.4).
//!
//! # Code hashes
//!
//! P27 §4.4 and P52 §3.2 read, for every address of A_N, its account proof
//! with its code hash at B_N, and for a proxy its implementation slot, so
//! that a change of code is caught at the next cutoff. The hashes below
//! were read on 2026-10-15 twice: as `codeHash` in PublicNode's
//! `eth_getProof`, and as keccak256 of dRPC's `eth_getCode`. The Memes is a
//! Manifold creator proxy of 807 bytes whose EIP-1967 implementation slot
//! names [`MEMES_IMPLEMENTATION`]; it held that value at block 14,933,640,
//! eight blocks after deployment, and at the 2026-10-11 cutoff. Gradients,
//! NextGen core and the delegation contract are not proxies (their EIP-1967
//! slot is zero, and their code is 12-25 KB of their own logic).

use ethverify::alloy_primitives::{address, b256};
use ethverify::{Address, B256};

/// One contract whose every log is an input (P26 §3.1, P27 §2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogSource {
    /// The registry name (P26 §10).
    pub name: &'static str,
    /// The address.
    pub address: Address,
    /// The block of its creation transaction.
    pub deployment_block: u64,
    /// Its creation transaction.
    pub deployment_tx: B256,
    /// keccak256 of its runtime code.
    pub code_hash: B256,
    /// For a proxy: the implementation its EIP-1967 slot must name, and
    /// that contract's code hash.
    pub implementation: Option<(Address, B256)>,
}

/// The EIP-1967 implementation slot, `keccak256("eip1967.proxy.implementation") - 1`.
pub const EIP1967_IMPLEMENTATION_SLOT: B256 =
    b256!("0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc");

/// The Memes' implementation: Manifold's ERC1155 creator implementation.
pub const MEMES_IMPLEMENTATION: Address = address!("0x142fd5b9d67721efda3a5e2e9be47a96c9b724a4");

/// The Memes, ERC-1155: `TransferSingle`, `TransferBatch`.
pub const MEMES: LogSource = LogSource {
    name: "memes",
    address: address!("0x33fd426905f149f8376e227d0c9d3340aad17af1"),
    deployment_block: 14_933_632,
    deployment_tx: b256!("0x92e271fb8e1145a14ba26adeef556d0f6019fc5ee0351a8010252c6c00152c8f"),
    code_hash: b256!("0x68f6cfcc8f592c79c6a029d4f1f6f6184e1d1ad7b3b8e7499e9a794491858c86"),
    implementation: Some((
        MEMES_IMPLEMENTATION,
        b256!("0xb1ba0e1917ebdc972443e72347f0d73ef1ce26d06650f821a2a92910c2d91036"),
    )),
};

/// Gradients, ERC-721: `Transfer` with four topics.
pub const GRADIENTS: LogSource = LogSource {
    name: "gradients",
    address: address!("0x0c58ef43ff3032005e472cb5709f8908acb00205"),
    deployment_block: 13_360_863,
    deployment_tx: b256!("0x51dd94e11a593be96e7be2e41e9c2da4ad9b5a1e4f17ba8541a56644a1f8c264"),
    code_hash: b256!("0x261d5ad74851706710b245ca1538e02f534e2c63e7c7ada836363672ce42526e"),
    implementation: None,
};

/// NextGen core, ERC-721: `Transfer` with four topics.
pub const NEXTGEN: LogSource = LogSource {
    name: "nextgen",
    address: address!("0x45882f9bc325e14fbb298a1df930c43a874b83ae"),
    deployment_block: 19_133_750,
    deployment_tx: b256!("0xc031d4ca0b18ac6e85fe47bc9b0bdd7c4e99d6852d582ca9a4e0b593837ab53e"),
    code_hash: b256!("0x5c71cc704d6d97f0cc25356517b2e72462498d399acf8aa3e16327fffb33164a"),
    implementation: None,
};

/// NFTDelegation: the consolidation events of P26 §6.1.
pub const DELEGATION: LogSource = LogSource {
    name: "delegation",
    address: address!("0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d"),
    deployment_block: 17_114_433,
    deployment_tx: b256!("0x5c5e8d06ed3de487a2f4c1b994b00e099a4c4ce1efb0521856dc571a66953f75"),
    code_hash: b256!("0x28e32b740f699e25d2a1afac207a84e31197c0d4b87c1432c9c5c52c4c1e74e0"),
    implementation: None,
};

/// A_N for `tdh-v1.4`, ascending by address (the order of P28 §5.4's
/// `addressSetRoot`).
pub const LOG_SOURCES: [LogSource; 4] = [GRADIENTS, DELEGATION, MEMES, NEXTGEN];

/// The first block that can hold an input log: Gradients' deployment.
pub const HISTORY_START: u64 = 13_360_863;

/// P53 §4.6's chain start: block 13,360,862, the block
/// before the first deployment, and its hash, proven against Ethereum's
/// pre-merge accumulator (epoch 1,630; `tests/era1.rs`). A statement's
/// empty previous history is allowed at this cut and nowhere else.
pub const CHAIN_START: (u64, B256) =
    (HISTORY_START - 1, b256!("0x4859dd745a40fe20cf1db1471bc9882230cf2aea6775be48e982ed965136d363"));

/// The addresses of A_N, ascending.
#[must_use]
pub fn address_set() -> Vec<Address> {
    LOG_SOURCES.iter().map(|s| s.address).collect()
}

/// The log source at `address`, if it is one.
#[must_use]
pub fn source_of(address: &Address) -> Option<&'static LogSource> {
    LOG_SOURCES.iter().find(|s| s.address == *address)
}

/// Manifold's lazy-claim extension, the floor source (P26 §2, §5.2).
pub const MANIFOLD_LAZY_CLAIM: Address = address!("0x26bbea7803dcac346d5f5f135b57cf2c752a02be");

/// Its creation block (Sourcify and `eth_getCode` agree).
pub const MANIFOLD_DEPLOYMENT_BLOCK: u64 = 19_159_652;

/// keccak256 of its runtime code, which the adapter requires of the
/// account proof (P27 §5 rule 3). The contract is not a proxy: its code is
/// the verified ERC1155LazyPayableClaim (see [`crate::floors`]).
pub const MANIFOLD_CODE_HASH: B256 = b256!("0x3034e6a10a999c2a34a8f66c9df664cf37a6f7297b63ffa750e63c2fb5fdaabc");

/// Converts an alloy address to tdh-core's.
#[must_use]
pub fn tdh_address(a: &Address) -> tdh_core::types::Address {
    tdh_core::types::Address(a.0 .0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tdh_core::registry::Registry;

    /// The set is P26 §2's, as tdh-core's registry holds it.
    #[test]
    fn addresses_are_the_registrys() {
        let reg = Registry::v1_0();
        assert_eq!(tdh_address(&MEMES.address), reg.memes);
        assert_eq!(tdh_address(&GRADIENTS.address), reg.gradients);
        assert_eq!(tdh_address(&NEXTGEN.address), reg.nextgen);
        assert_eq!(tdh_address(&DELEGATION.address), reg.delegation);
        assert_eq!(tdh_address(&MANIFOLD_LAZY_CLAIM), reg.manifold_lazy_claim);
    }

    #[test]
    fn set_is_ascending_and_starts_at_the_first_deployment() {
        let set = address_set();
        assert!(set.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(HISTORY_START, LOG_SOURCES.iter().map(|s| s.deployment_block).min().unwrap());
        assert!(!set.contains(&ethverify::SYSTEM_ADDRESS));
    }

    #[test]
    fn the_implementation_slot_is_eip_1967s() {
        let h = ethverify::alloy_primitives::keccak256("eip1967.proxy.implementation");
        let slot = ethverify::U256::from_be_bytes(h.0) - ethverify::U256::from(1u8);
        assert_eq!(B256::from(slot), EIP1967_IMPLEMENTATION_SLOT);
    }
}
