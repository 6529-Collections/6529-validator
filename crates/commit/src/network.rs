//! Network identity (P28 §3.1) and validator v1's values (P53 §3.1).

use crate::abi::Abi;
use crate::{keccak256, B32};

/// `NETWORK_ID = H("6529.Network.v1", keccak256(chainId), genesisCommitment)`.
pub fn network_id(chain_id: &str, genesis_commitment: &B32) -> B32 {
    Abi::tagged("6529.Network.v1").bytes32(&keccak256(chain_id.as_bytes())).bytes32(genesis_commitment).hash()
}

/// `registryDomain = H("6529.RegistryDomain.v1", keccak256(networkFamily))`.
pub fn registry_domain(network_family: &str) -> B32 {
    Abi::tagged("6529.RegistryDomain.v1").bytes32(&keccak256(network_family.as_bytes())).hash()
}

/// Validator v1's chain ID (P53 §3.1, owner item VA2).
pub const V1_CHAIN_ID: &str = "6529-validator-1";
/// Its network family: the chain ID without the `-<n>` suffix.
pub const V1_NETWORK_FAMILY: &str = "6529-validator";

/// v1 has no genesis: `keccak256("6529-validator-1 no genesis")`.
pub fn v1_genesis_commitment() -> B32 {
    keccak256(format!("{} no genesis", V1_CHAIN_ID).as_bytes())
}

/// v1's NETWORK_ID.
pub fn v1_network_id() -> B32 {
    network_id(V1_CHAIN_ID, &v1_genesis_commitment())
}

/// v1's registryDomain, which grants and possession proofs bind.
pub fn v1_registry_domain() -> B32 {
    registry_domain(V1_NETWORK_FAMILY)
}

/// The second chain of the same family (the network D168): signed TDH starts
/// again on it, with the burn addresses in the export. Grants carry over,
/// since they bind the family's `registryDomain`; votes do not, since they
/// bind NETWORK_ID.
pub const V2_CHAIN_ID: &str = "6529-validator-2";

/// The Ethereum history a chain starts from: the `historyRoot` and
/// `historyCount` of P53 §4.6 through one cycle's B_N.
/// `H("6529.HistoryPin.v1", uint32 cycleDay, uint64 cutoffNumber,
/// bytes32 historyRoot, uint64 historyCount)`.
pub fn history_pin_hash(cycle_day: u32, cutoff_number: u64, history_root: &B32, history_count: u64) -> B32 {
    Abi::tagged("6529.HistoryPin.v1")
        .uint(u64::from(cycle_day))
        .uint(cutoff_number)
        .bytes32(history_root)
        .uint(history_count)
        .hash()
}

/// A chain's genesis commitment when it starts on a given day (D168):
/// `H("6529.Genesis.v1", keccak256(chainId), uint32 firstSignedDay,
/// bytes32 tdhRuleId, bytes32 historyPinHash)`. The first signed day is
/// the first cycle whose votes the chain counts; the rule is the TDH rule
/// it computes; the pin is the Ethereum history it starts from (zero on a
/// devnet, which replays its own).
pub fn genesis_commitment(chain_id: &str, first_signed_day: u32, tdh_rule_id: &B32, history_pin: &B32) -> B32 {
    Abi::tagged("6529.Genesis.v1")
        .bytes32(&keccak256(chain_id.as_bytes()))
        .uint(u64::from(first_signed_day))
        .bytes32(tdh_rule_id)
        .bytes32(history_pin)
        .hash()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex32;

    #[test]
    fn p28_appendix_a_devnet_example() {
        let genesis = keccak256(b"example genesis commitment");
        assert_eq!(hex32(&genesis), "0x142b99b0a73b278bc1fefb70e9eb7da7a2d8c0b695e70fca04799a067ca1212c");
        assert_eq!(
            hex32(&network_id("6529-devnet-1", &genesis)),
            "0x53929f81f84ac199d1155e0cff0ae25cc43ca45d7434abdabf675c583f1c02b5"
        );
    }

    #[test]
    fn p38_shadow_network_id() {
        let g = keccak256(b"6529-shadow-1 no genesis");
        assert_eq!(hex32(&g), "0x1ac848c8c04ab1b95416a49336496c5086e85ded2a3e8e01e1cdcd47614abef0");
        assert_eq!(
            hex32(&network_id("6529-shadow-1", &g)),
            "0x4b0cb541d733a88fa94e9ce4258de571a8fa560b67be656c47c1218a659094f1"
        );
    }

    #[test]
    fn p53_v1_values() {
        assert_eq!(
            hex32(&v1_genesis_commitment()),
            "0x05eb09bc3525f6e121674468220dd8c766451772faa99763fb20fd17bad7dee8"
        );
        assert_eq!(hex32(&v1_network_id()), "0x305a60a8768fcb3908a775373e58a0f8c60642dba778d8158c8cbd75284cd102");
        assert_eq!(hex32(&v1_registry_domain()), "0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0");
    }
}
