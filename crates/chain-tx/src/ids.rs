//! Identifiers (the network P28 §2.4, §3.1; P31 §6.1; P40 §3.5, §5.2), the
//! networks the chain runs on, and the assets it knows.

use crate::hash::{keccak256, Abi, B32, ZERO32};

/// Object kinds: the P31 family that holds the object (P40 §3.5).
pub mod kind {
    pub const PRINCIPAL: u16 = 0x0101;
    /// Scopes only: an address word.
    pub const ADDRESS: u16 = 0x0102;
    /// A profile statement (D192): Statement's family, so a slot's
    /// statement is `DerivedId(principalId, slot, STATEMENT)`.
    pub const STATEMENT: u16 = 0x0106;
    /// A proposal of a shared account (CHAIN-SPEC 1.12).
    pub const PROPOSAL: u16 = 0x010B;
    /// An identity merge (P61, rule version 10): MergeWork's family, so a
    /// merge's id, its reserve's holder, is `ObjectId(txId, 0, MERGE)` of
    /// its IDENTITY_MERGE.
    pub const MERGE: u16 = 0x0113;
    pub const CAPABILITY: u16 = 0x0301;
    pub const GROUP: u16 = 0x0401;
    pub const WAVE: u16 = 0x0501;
    /// A wave's curation (P61 "Curation", proposed): Curation's family, so
    /// a CURATION_CREATE's curation is `ObjectId(txId, 0, CURATION)`.
    pub const CURATION: u16 = 0x0504;
    /// A private group's handle (P61 "Private groups"): PrivateGroup's
    /// family, so PRIVATE_GROUP_CREATE's or a restart's group is
    /// `ObjectId(txId, 0, PRIVATE_GROUP)`. It names no principal: only the
    /// key-epoch envelope takes it as a header principal.
    pub const PRIVATE_GROUP: u16 = 0x0509;
    pub const DECISION: u16 = 0x0601;
    pub const ENTRY: u16 = 0x0603;
    pub const RESULT: u16 = 0x060A;
    /// A wave's poll (P61 1.16, the catalogue's C.9; rule version 7).
    pub const POLL: u16 = 0x060B;
    /// A pTDH grant (P65 section 10): PtdhGrant's family, so a PTDH_GRANT's
    /// i-th grant is `ObjectId(txId, i, PTDH_GRANT)`.
    pub const PTDH_GRANT: u16 = 0x0811;
    pub const AWARD: u16 = 0x0680;
    pub const ASSET: u16 = 0x0902;
    /// A pending credit (CHAIN-SPEC 1.10).
    pub const PENDING: u16 = 0x0905;
    pub const SPONSOR_ALLOWANCE: u16 = 0x0A01;
    /// A model list entry (6529 AI's part A): ModelEntry's family, so an
    /// entry's ID is `DerivedId(keccak256 of its body, 0, MODEL)`
    /// (`ai_models::model_id`). No capability scope names it.
    pub const MODEL: u16 = 0x1201;
    /// A paid channel (6529 AI's paid channels, rule version 15): Channel's
    /// family, so a channel's id is `ObjectId(txId, 0, CHANNEL)` of its
    /// CHANNEL_OPEN (`ai_channels::channel_id`). No capability scope names
    /// it.
    pub const CHANNEL: u16 = 0x1204;
    /// An escrow (P61 "Escrow: rule version 11"): Escrow's family, so an
    /// ESCROW_CREATE's escrow is `ObjectId(txId, 0, ESCROW)`.
    pub const ESCROW: u16 = 0x0B01;
    /// The 6529 NFT (catalogue NF1.2, rule version 12): a collection and a
    /// work, each `ObjectId(txId, 0, kind)` of the transaction that makes
    /// it.
    pub const COLLECTION: u16 = 0x1702;
    pub const WORK: u16 = 0x1703;
    /// A receipt of the held sends: `ObjectId(txId, k, kind)`, the k-th
    /// receipt its transaction opens (`receipt_id`).
    pub const RECEIPT: u16 = 0x1713;
    /// The 6529 NFT market (catalogue NF2.2, rule version 14): a stored
    /// order, and a fill held for its block's clearing step, whose id is
    /// its escrow's holder; each `ObjectId(txId, 0, kind)`.
    pub const ORDER: u16 = 0x1705;
    pub const FILL: u16 = 0x1729;

    /// The kinds a capability scope may name.
    pub const SCOPE_KINDS: [u16; 11] =
        [PRINCIPAL, ADDRESS, CAPABILITY, GROUP, WAVE, DECISION, ENTRY, RESULT, AWARD, ASSET, SPONSOR_ALLOWANCE];
}

/// An escrow's id (P61 "Escrow: rule version 11"): `ObjectId(txId, 0,
/// 0x0B01)` of its ESCROW_CREATE.
pub fn escrow_id(tx_id: &B32) -> B32 {
    object_id(tx_id, 0, kind::ESCROW)
}

/// A fee allowance's id (P61 "Fee sponsors: rule version 11"):
/// `ObjectId(txId, 0, 0x0A01)` of its FEE_SPONSOR_SET.
pub fn allowance_id(tx_id: &B32) -> B32 {
    object_id(tx_id, 0, kind::SPONSOR_ALLOWANCE)
}

/// `ObjectId = H("6529.ObjectId.v1", bytes32 txId, uint32 subIndex, uint16
/// kind)`: an object a transaction creates.
pub fn object_id(tx_id: &B32, sub_index: u32, kind: u16) -> B32 {
    Abi::tagged("6529.ObjectId.v1").bytes32(tx_id).uint(sub_index.into()).uint(kind.into()).hash()
}

/// A receipt's id (rule version 12): `ObjectId(txId, k, 0x1713)`, k its
/// place among the receipts its transaction opens, from 1, in the body's
/// order.
pub fn receipt_id(tx_id: &B32, k: u32) -> B32 {
    object_id(tx_id, k, kind::RECEIPT)
}

/// `DerivedId = H("6529.DerivedId.v1", bytes32 parent, uint64 index, uint16
/// kind)`: an object a system transition creates.
pub fn derived_id(parent: &B32, index: u64, kind: u16) -> B32 {
    Abi::tagged("6529.DerivedId.v1").bytes32(parent).uint(index.into()).uint(kind.into()).hash()
}

/// A pending credit's ID (CHAIN-SPEC 1.10): `DerivedId(sender, seq,
/// PENDING)`, `seq` the sender's `nextSeq` when the credit pends. A sender
/// never reuses a sequence number, so never an ID.
pub fn pending_id(sender: &B32, seq: u64) -> B32 {
    derived_id(sender, seq, kind::PENDING)
}

/// A proposal's ID (CHAIN-SPEC 1.12): `ObjectId(txId, 0, PROPOSAL)` of
/// its PROPOSAL_CREATE.
pub fn proposal_id(create_tx_id: &B32) -> B32 {
    object_id(create_tx_id, 0, kind::PROPOSAL)
}

/// A key ID for key types other than 1 and 3: `H("6529.KeyId.v1", uint8
/// keyType, bytes32 keccak256(publicKey))` (P28 §2.4).
pub fn key_id(key_type: u8, public_key: &[u8]) -> B32 {
    Abi::tagged("6529.KeyId.v1").uint(key_type.into()).bytes32(&keccak256(public_key)).hash()
}

/// The key address of a key of key type 5 (raw P-256) or 6 (passkey):
/// `last20(keccak256(H("6529.KeyAddress.v1", uint8 keyType, bytes
/// keyDesc)))`, `keyDesc` the key description its signatures' proofs
/// carry (rule version 9, proposed). `bytes` is laid out as `abi.encode`
/// lays out a dynamic field (`Abi::hash_with_bytes`). A key address has an
/// Ethereum address's shape and no Ethereum key; a wallet born from a
/// passkey is at it, and records that name a signer hold it.
pub fn key_address(key_type: u8, key_desc: &[u8]) -> [u8; 20] {
    let h = keccak256(&Abi::tagged("6529.KeyAddress.v1").uint(key_type.into()).hash_with_bytes(key_desc));
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

/// A REP category's ID: `H("6529.RepCategory.v1", keccak256(key))`, the key
/// being the name in ASCII lowercase (P40 §5.3).
pub fn category_id(name: &str) -> B32 {
    let key = crate::text::category_key(name);
    Abi::tagged("6529.RepCategory.v1").bytes32(&keccak256(key.as_bytes())).hash()
}

/// `NETWORK_ID = H("6529.Network.v1", keccak256(chainId), genesisCommitment)`
/// (P28 §3.1).
pub fn network_id(chain_id: &str, genesis_commitment: &B32) -> B32 {
    Abi::tagged("6529.Network.v1").bytes32(&keccak256(chain_id.as_bytes())).bytes32(genesis_commitment).hash()
}

/// The principal of an imported 6529.io profile (P31 §2.4): the 16-byte
/// legacy ID, zero-padded on the right, is the parent.
pub fn holder_id(legacy_id: &[u8; 16]) -> B32 {
    let mut parent = ZERO32;
    parent[..16].copy_from_slice(legacy_id);
    derived_id(&parent, 0, kind::PRINCIPAL)
}

/// LegacyId kinds (P61 1.15, 1.6): what a `LegacyId[(kind, uuid)]` record
/// maps a 6529.io object to. Kind 1 is rule version 6's; 2 to 6 are rule
/// version 7's, written by the waves import, and never hold a reservation.
pub mod legacy {
    pub const PROFILE: u8 = 1;
    pub const GROUP: u8 = 2;
    pub const WAVE: u8 = 3;
    pub const DECISION: u8 = 4;
    pub const ENTRY: u8 = 5;
    pub const POLL: u8 = 6;

    /// The object kind each LegacyId kind of rule version 7 names, as
    /// `legacy_object_id` derives it.
    pub const fn object_kind(legacy_kind: u8) -> Option<u16> {
        Some(match legacy_kind {
            GROUP => super::kind::GROUP,
            WAVE => super::kind::WAVE,
            DECISION => super::kind::DECISION,
            ENTRY => super::kind::ENTRY,
            POLL => super::kind::POLL,
            _ => return None,
        })
    }
}

/// An imported 6529.io object's id (P61 1.15, 4.5): `DerivedId(uuid ||
/// 16 zero bytes, 0, kind)`, `kind` its object kind (GROUP, WAVE,
/// DECISION, ENTRY, POLL).
pub fn legacy_object_id(uuid: &[u8; 16], object_kind: u16) -> B32 {
    let mut parent = ZERO32;
    parent[..16].copy_from_slice(uuid);
    derived_id(&parent, 0, object_kind)
}

/// A decision's result at its scheduled time `d_ms` (P31 0x060A).
pub fn result_id(decision_id: &B32, d_ms: u64) -> B32 {
    derived_id(decision_id, d_ms, kind::RESULT)
}

/// $6529's asset ID: `DerivedId(0, 0, ASSET)` (P31 0x0902). The currency
/// from the switch on (3.6); before it, $fake6529 is.
pub fn asset_6529() -> B32 {
    derived_id(&ZERO32, 0, kind::ASSET)
}

/// $fake6529's asset ID: `DerivedId(0, 1, ASSET)`, asset number 1, 18
/// decimals (CHAIN-SPEC).
pub fn asset_fake6529() -> B32 {
    derived_id(&ZERO32, 1, kind::ASSET)
}

/// The chain the blocks run on: `6529-validator-2`.
pub const CHAIN_ID_VALIDATOR_2: &str = "6529-validator-2";

/// `6529-validator-2`'s NETWORK_ID. The validator computes it as
/// `keys::provisional::network_id_2()`; the test below rebuilds it from its
/// parts, so a change on either side shows.
pub const NETWORK_ID_VALIDATOR_2: B32 = [
    0x25, 0xe6, 0xb1, 0x7a, 0x93, 0x2e, 0xf0, 0xac, 0x9e, 0xe3, 0xd4, 0x93, 0x1c, 0x7f, 0xa4, 0x3f, 0x6a, 0x90, 0x75,
    0x84, 0x93, 0xf8, 0x93, 0x96, 0x17, 0xd2, 0x8d, 0xbf, 0xe0, 0x43, 0xa0, 0x70,
];

/// DAILY_NETWORK_ID (1.1): the daily network's, chain 2's, which the
/// daily network keeps when the block chain relaunches. The chain reads it
/// for the daily cycle root alone (5.3); every chain digest binds the
/// block chain's NETWORK_ID.
pub const DAILY_NETWORK_ID: B32 = NETWORK_ID_VALIDATOR_2;

/// The first block chain's chain ID (1.1, 2.7): `6529-chain-k`, k 1.
pub const CHAIN_ID_CHAIN_1: &str = "6529-chain-1";

/// The first block chain's NETWORK_ID (1.1): `H("6529.Network.v1",
/// bytes32 keccak256("6529-chain-1"), bytes32 genesisCommitment)`, over
/// chain 2's genesis commitment. The test below rebuilds it.
pub const NETWORK_ID_CHAIN_1: B32 = [
    0xf2, 0xda, 0x16, 0x73, 0x2d, 0x8b, 0x18, 0x07, 0xcf, 0x34, 0x15, 0x22, 0x82, 0x4d, 0x99, 0x42, 0xbe, 0x9c, 0x3d,
    0x21, 0xde, 0xf6, 0x6a, 0xc1, 0xee, 0x79, 0x61, 0x01, 0x91, 0xc7, 0xde, 0xdf,
];

/// P28 appendix A's devnet: the network every P28 and P40 vector uses.
pub fn network_id_p28_devnet() -> B32 {
    network_id("6529-devnet-1", &keccak256(b"example genesis commitment"))
}

/// A content identifier (P40 §5.2): CIDv1, a one- or two-byte codec
/// varint, then the sha2-256 multihash `0x12 0x20` and its 32 bytes.
pub fn is_cid(c: &[u8]) -> bool {
    if !(c.len() == 36 || c.len() == 37) || c[0] != 0x01 || c[c.len() - 34..c.len() - 32] != [0x12, 0x20] {
        return false;
    }
    if c.len() == 36 {
        c[1] & 0x80 == 0
    } else {
        // A minimal varint: its last byte is never zero.
        c[1] & 0x80 != 0 && c[2] & 0x80 == 0 && c[2] != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hex, unhex32};

    #[test]
    fn validator_2_network_id_from_its_parts() {
        // keys::provisional: CHAIN_ID_2, FIRST_SIGNED_DAY_2 = 20765,
        // TDH_RULE_ID_2 and GENESIS_PIN_2 (cycle 20762's history).
        let rule = unhex32("0x772d61ed465c80ed3a801927d81183895e4d1f37b069bb9ceaef959a7418ab3f").unwrap();
        let root = unhex32("0x4866d84ac6fffa87c41b0a8361fb7d8718333dd99f48ca37cef72e83e51e48d9").unwrap();
        let pin = Abi::tagged("6529.HistoryPin.v1").uint(20_762).uint(26_344_898).bytes32(&root).uint(417_475).hash();
        let genesis = Abi::tagged("6529.Genesis.v1")
            .bytes32(&keccak256(CHAIN_ID_VALIDATOR_2.as_bytes()))
            .uint(20_765)
            .bytes32(&rule)
            .bytes32(&pin)
            .hash();
        assert_eq!(hex(&genesis), "0xe97d178382e428ca19ee6db38cd96002a1f7d1d1addb1b04210f7fcfb91b1392");
        assert_eq!(network_id(CHAIN_ID_VALIDATOR_2, &genesis), NETWORK_ID_VALIDATOR_2);
        // The first block chain's own (1.1), over the same commitment, and
        // the daily network's, which stays chain 2's.
        assert_eq!(network_id(CHAIN_ID_CHAIN_1, &genesis), NETWORK_ID_CHAIN_1);
        assert_eq!(hex(&NETWORK_ID_CHAIN_1), "0xf2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf");
        assert_eq!(DAILY_NETWORK_ID, NETWORK_ID_VALIDATOR_2);
        assert_ne!(NETWORK_ID_CHAIN_1, DAILY_NETWORK_ID);
    }

    #[test]
    fn assets_differ() {
        assert_ne!(asset_6529(), asset_fake6529());
        assert_eq!(hex(&asset_6529()), "0x34c978fe5753ff0a2194f725a939ac51d19e0f2af73cdb90364101112175396d");
    }

    #[test]
    fn cids() {
        let mut c = vec![0x01, 0x55, 0x12, 0x20];
        c.extend([7u8; 32]);
        assert!(is_cid(&c));
        let mut two = vec![0x01, 0x81, 0x01, 0x12, 0x20];
        two.extend([7u8; 32]);
        assert!(is_cid(&two));
        let mut non_minimal = vec![0x01, 0x80, 0x00, 0x12, 0x20];
        non_minimal.extend([7u8; 32]);
        assert!(!is_cid(&non_minimal), "codec 0 in two bytes");
        let mut bad_varint = c.clone();
        bad_varint[1] = 0x81;
        assert!(!is_cid(&bad_varint));
        let mut v0 = c.clone();
        v0[0] = 0x00;
        assert!(!is_cid(&v0));
        let mut sha3 = c.clone();
        sha3[2] = 0x16;
        assert!(!is_cid(&sha3));
        assert!(!is_cid(&c[..35]));
        assert!(!is_cid(&[]));
    }

    #[test]
    fn categories_fold_case() {
        assert_eq!(category_id("Example Category"), category_id("example category"));
        assert_ne!(category_id("Example Category"), category_id("Example  Category"));
    }

    /// 5.5's lowercase maps the bytes A to Z alone (P61 4.7; the reference's
    /// `ascii_lower`): a name's other bytes, the Kelvin
    /// sign's and an Ä's among them, stay as they are, so no Unicode case
    /// rule enters an id.
    #[test]
    fn a_category_id_lowercases_a_to_z_alone() {
        let id_of_key = |key: &str| Abi::tagged("6529.RepCategory.v1").bytes32(&keccak256(key.as_bytes())).hash();
        for (name, key) in [
            ("Art", "art"),
            ("\u{212A}elvin", "\u{212A}elvin"),
            ("\u{C4}rt", "\u{C4}rt"),
            ("\u{C4}RT", "\u{C4}rt"),
            ("\u{E4}rt", "\u{E4}rt"),
        ] {
            assert_eq!(category_id(name), id_of_key(key), "{name}");
        }
        assert_ne!(category_id("\u{212A}elvin"), category_id("kelvin"), "the Kelvin sign is not K");
        assert_ne!(category_id("\u{C4}rt"), category_id("\u{E4}rt"), "no Unicode lowercase");
    }
}
