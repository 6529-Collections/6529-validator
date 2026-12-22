//! SignedBlockHeader v1 (CHAIN-SPEC 2.2) and its roots (2.3): the one copy
//! of the header codec, for chain-exec's fault evidence and the node's
//! block crate. chain-block (the reference and frame5) imports
//! `chain_tx::block`: its codec.rs re-exports the header codec and the
//! three schema IDs, its roots.rs the roots and the proposal digest, and
//! its frame calls `check_slot_above_parent`.
//!
//! ```text
//! SignedBlockHeader v1 = uint16 0x4101 || uint16 1 || networkId bytes32 || ruleVersion uint32
//!                        || slot uint64 || height uint64 || parentRoot bytes32
//!                        || proposerKeyId bytes32 || randaoReveal bytes96
//!                        || stateCommitment bytes32 || bodyRoot bytes32 || resultsRoot bytes32
//!                        || bodyBytes uint32 || bodyEncoding uint16
//!                        || resources list<ResourceUse>, at most 8 || signature bytes96
//! ResourceUse          = (uint8 resource, uint64 used, uint128 baseFee)
//! headerFieldsHash     = H("6529.BlockHeaderFields.v1", bytes32 networkId, uint32 ruleVersion,
//!                          uint64 slot, uint64 height, bytes32 parentRoot, bytes32 proposerKeyId,
//!                          bytes32 keccak256(randaoReveal), bytes32 bodyRoot, bytes32 resultsRoot,
//!                          uint32 bodyBytes, uint16 bodyEncoding, bytes32 keccak256(CE(resources)))
//! blockRoot            = H("6529.BlockRoot.v1", uint16 headerVersion, bytes32 stateCommitment,
//!                          bytes32 headerFieldsHash)
//! proposalDigest       = H("6529.ChainProposal.v1", bytes32 NETWORK_ID, uint64 slot, bytes32 blockRoot)
//! ```
//!
//! Decoding is strict: one byte string for each header, so encoding what
//! was decoded gives back the same bytes. Only the codec and its roots are
//! here, with one pure comparison the frame calls first at 2.8's copy step
//! 4 (`check_slot_above_parent`). Whether a header is valid (its network,
//! rule version, slot, height, parent, proposer, signature, the body and
//! results it commits to) is the frame's to judge: the node's block crate,
//! and chain-exec for fault evidence.

use crate::codes::{self, Reject};
use crate::hash::{keccak256, Abi, B32};
use crate::rules::MAX_FEE_RESOURCES;
use crate::schema::Reader;

/// SignedBlockHeader's schema ID and the one header version (2.2).
pub const SCHEMA_SIGNED_BLOCK_HEADER: u16 = 0x4101;
pub const HEADER_VERSION: u16 = 1;
/// BlockBody's schema ID (2.4): `uint16 0x4102 || uint16 bodyEncoding`,
/// then the body's sections. The body's codec is the node's block crate's.
pub const SCHEMA_BLOCK_BODY: u16 = 0x4102;
/// Block's schema ID (2.4): `uint16 0x4103 || uint16 1 ||
/// SignedBlockHeader || BlockBody`. The node's block crate's codec.
pub const SCHEMA_BLOCK: u16 = 0x4103;

/// A header's bytes before field 13's list: the schema ID and version, then
/// fields 1 to 12.
pub const HEADER_FIXED_LEN: usize = 4 + 32 + 4 + 8 + 8 + 32 + 32 + 96 + 32 + 32 + 32 + 4 + 2;
/// One ResourceUse in CE.
pub const RESOURCE_LEN: usize = 1 + 8 + 16;

/// Why bytes are not a SignedBlockHeader v1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderError {
    /// The schema is not (0x4101, 1).
    Schema,
    /// Field 13 lists more than 8 resources (2.2).
    TooManyResources,
    /// The bytes end inside a field.
    Truncated,
    /// Bytes are left after the signature (`SignedBlockHeader::decode`).
    TrailingBytes,
}

impl core::fmt::Display for HeaderError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            HeaderError::Schema => "the header's schema is not 0x4101 version 1",
            HeaderError::TooManyResources => "header field 13 lists more than 8 resources",
            HeaderError::Truncated => "the bytes end inside a header field",
            HeaderError::TrailingBytes => "bytes after the header's signature",
        })
    }
}

impl std::error::Error for HeaderError {}

/// One entry of header field 13 (2.2, 6.1): a fee resource, the block's
/// metered use of it and the base fee its transactions paid.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceUse {
    pub resource: u8,
    pub used: u64,
    pub base_fee: u128,
}

/// CE of field 13, `list<ResourceUse>`: a uint32 count, then each entry.
pub fn encode_resources(resources: &[ResourceUse], out: &mut Vec<u8>) {
    out.extend_from_slice(&(resources.len() as u32).to_be_bytes());
    for r in resources {
        out.push(r.resource);
        out.extend_from_slice(&r.used.to_be_bytes());
        out.extend_from_slice(&r.base_fee.to_be_bytes());
    }
}

/// `keccak256(CE(resources))`, field 13's word in `headerFieldsHash`.
pub fn resources_hash(resources: &[ResourceUse]) -> B32 {
    let mut ce = Vec::with_capacity(4 + RESOURCE_LEN * resources.len());
    encode_resources(resources, &mut ce);
    keccak256(&ce)
}

/// SignedBlockHeader v1 (2.2): its 14 fields in order. The header version
/// is the schema's, 1, so no field holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedBlockHeader {
    pub network_id: B32,
    pub rule_version: u32,
    pub slot: u64,
    pub height: u64,
    pub parent_root: B32,
    pub proposer_key_id: B32,
    pub randao_reveal: [u8; 96],
    pub state_commitment: B32,
    pub body_root: B32,
    pub results_root: B32,
    pub body_bytes: u32,
    pub body_encoding: u16,
    /// At most 8 entries: the decoder refuses more, `try_encode` refuses
    /// them, and `encode` writes them to bytes that do not decode.
    pub resources: Vec<ResourceUse>,
    pub signature: [u8; 96],
}

/// `Reader`'s one failure here: the bytes end inside a field.
fn short(_: u16) -> HeaderError {
    HeaderError::Truncated
}

fn b96(r: &mut Reader<'_>) -> Result<[u8; 96], HeaderError> {
    Ok(r.take(96).map_err(short)?.try_into().expect("96 bytes"))
}

impl SignedBlockHeader {
    /// Its length in CE, schema header included: 468 bytes with two
    /// resources.
    pub fn encoded_len(&self) -> usize {
        HEADER_FIXED_LEN + 4 + RESOURCE_LEN * self.resources.len() + 96
    }

    /// Its CE bytes, or `TooManyResources` past 8 resources, which
    /// `decode` refuses: every header it writes decodes back.
    pub fn try_encode(&self) -> Result<Vec<u8>, HeaderError> {
        if self.resources.len() > MAX_FEE_RESOURCES {
            return Err(HeaderError::TooManyResources);
        }
        Ok(self.encode())
    }

    /// Its CE bytes, schema header included: every resource it holds, past
    /// 8 too, so a reader's tests can build what `decode` refuses.
    /// `try_encode` refuses those.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Appends its CE bytes to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&SCHEMA_SIGNED_BLOCK_HEADER.to_be_bytes());
        out.extend_from_slice(&HEADER_VERSION.to_be_bytes());
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.rule_version.to_be_bytes());
        out.extend_from_slice(&self.slot.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.parent_root);
        out.extend_from_slice(&self.proposer_key_id);
        out.extend_from_slice(&self.randao_reveal);
        out.extend_from_slice(&self.state_commitment);
        out.extend_from_slice(&self.body_root);
        out.extend_from_slice(&self.results_root);
        out.extend_from_slice(&self.body_bytes.to_be_bytes());
        out.extend_from_slice(&self.body_encoding.to_be_bytes());
        encode_resources(&self.resources, out);
        out.extend_from_slice(&self.signature);
    }

    /// A header from bytes that hold it and nothing more.
    pub fn decode(bytes: &[u8]) -> Result<SignedBlockHeader, HeaderError> {
        let mut r = Reader::new(bytes);
        let h = SignedBlockHeader::read(&mut r)?;
        r.finish().map_err(|_| HeaderError::TrailingBytes)?;
        Ok(h)
    }

    /// Reads one header, schema header included, leaving `r` after its
    /// signature: a Block's header, its body next.
    pub fn read(r: &mut Reader<'_>) -> Result<SignedBlockHeader, HeaderError> {
        if (r.u16().map_err(short)?, r.u16().map_err(short)?) != (SCHEMA_SIGNED_BLOCK_HEADER, HEADER_VERSION) {
            return Err(HeaderError::Schema);
        }
        let network_id = r.b32().map_err(short)?;
        let rule_version = r.u32().map_err(short)?;
        let slot = r.u64().map_err(short)?;
        let height = r.u64().map_err(short)?;
        let parent_root = r.b32().map_err(short)?;
        let proposer_key_id = r.b32().map_err(short)?;
        let randao_reveal = b96(r)?;
        let state_commitment = r.b32().map_err(short)?;
        let body_root = r.b32().map_err(short)?;
        let results_root = r.b32().map_err(short)?;
        let body_bytes = r.u32().map_err(short)?;
        let body_encoding = r.u16().map_err(short)?;
        let n = r.u32().map_err(short)?;
        if n as usize > MAX_FEE_RESOURCES {
            return Err(HeaderError::TooManyResources);
        }
        let mut resources = Vec::with_capacity(n as usize);
        for _ in 0..n {
            resources.push(ResourceUse {
                resource: r.u8().map_err(short)?,
                used: r.u64().map_err(short)?,
                base_fee: r.u128().map_err(short)?,
            });
        }
        let signature = b96(r)?;
        Ok(SignedBlockHeader {
            network_id,
            rule_version,
            slot,
            height,
            parent_root,
            proposer_key_id,
            randao_reveal,
            state_commitment,
            body_root,
            results_root,
            body_bytes,
            body_encoding,
            resources,
            signature,
        })
    }

    /// `headerFieldsHash` (2.3): `header_fields_hash`.
    pub fn fields_hash(&self) -> B32 {
        header_fields_hash(self)
    }

    /// `blockRoot` (2.3): `block_root`.
    pub fn block_root(&self) -> B32 {
        block_root(self)
    }

    /// `proposalDigest` (2.3) under the node's `network_id`, of this
    /// header's slot and block root: what its signature, field 14, must
    /// sign. 2.8 checks the signature at copy step 4, before field 1, so
    /// the digest is the node's network's, never the header's own field.
    pub fn proposal_digest(&self, network_id: &B32) -> B32 {
        proposal_digest(network_id, self.slot, &self.block_root())
    }
}

/// `headerFieldsHash` (2.3): every field but the state commitment and the
/// signature.
pub fn header_fields_hash(h: &SignedBlockHeader) -> B32 {
    Abi::tagged("6529.BlockHeaderFields.v1")
        .bytes32(&h.network_id)
        .uint(h.rule_version.into())
        .uint(h.slot.into())
        .uint(h.height.into())
        .bytes32(&h.parent_root)
        .bytes32(&h.proposer_key_id)
        .bytes32(&keccak256(&h.randao_reveal))
        .bytes32(&h.body_root)
        .bytes32(&h.results_root)
        .uint(h.body_bytes.into())
        .uint(h.body_encoding.into())
        .bytes32(&resources_hash(&h.resources))
        .hash()
}

/// `blockRoot` (2.3): the header version, the state commitment and
/// `headerFieldsHash`. A block is known by its root.
pub fn block_root(h: &SignedBlockHeader) -> B32 {
    Abi::tagged("6529.BlockRoot.v1")
        .uint(HEADER_VERSION.into())
        .bytes32(&h.state_commitment)
        .bytes32(&header_fields_hash(h))
        .hash()
}

/// 2.8 copy step 4's slot rule, which the frame checks first, before the
/// signature and before slot processing: header field 3 above the
/// parent's slot. The block root binds the slot and the parent, so a
/// failure judges the block, not the copy: 0x0415 SLOT_NOT_ABOVE_PARENT
/// naming header field 3. `parent_slot` is the slot of the block whose
/// root `h.parent_root` names, which the frame looks up.
pub fn check_slot_above_parent(h: &SignedBlockHeader, parent_slot: u64) -> Result<(), Reject> {
    if h.slot <= parent_slot {
        return Err(Reject::header(codes::SLOT_NOT_ABOVE_PARENT, 3));
    }
    Ok(())
}

/// `proposalDigest` (2.3): what the slot's proposer signs, header field 14.
/// It binds the block root, and through it the body, never the body's
/// bytes.
pub fn proposal_digest(network_id: &B32, slot: u64, block_root: &B32) -> B32 {
    Abi::tagged("6529.ChainProposal.v1").bytes32(network_id).uint(slot.into()).bytes32(block_root).hash()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> SignedBlockHeader {
        SignedBlockHeader {
            network_id: [1; 32],
            rule_version: 1,
            slot: 121,
            height: 1,
            parent_root: [2; 32],
            proposer_key_id: [3; 32],
            randao_reveal: [4; 96],
            state_commitment: [5; 32],
            body_root: [6; 32],
            results_root: [7; 32],
            body_bytes: 1_728,
            body_encoding: 1,
            resources: vec![
                ResourceUse { resource: 1, used: 1_560, base_fee: 160_000_000_000_000 },
                ResourceUse { resource: 2, used: 120_006, base_fee: 1_600_000_000_000 },
            ],
            signature: [8; 96],
        }
    }

    /// The proposal digest is under the node's NETWORK_ID, which 2.8 checks
    /// the signature with at copy step 4, before field 1: a header carrying
    /// another network's ID is signed, or not, under the node's.
    #[test]
    fn the_proposal_digest_is_the_nodes_network() {
        let h = sample();
        let node = [9; 32];
        assert_eq!(h.proposal_digest(&node), proposal_digest(&node, h.slot, &h.block_root()));
        assert_ne!(h.proposal_digest(&node), proposal_digest(&h.network_id, h.slot, &h.block_root()));
    }

    /// A header of more than 8 resources: `encode` writes it, for a
    /// reader's own tests, and `decode` refuses it; `try_encode` refuses it
    /// first, so a header it writes always decodes.
    #[test]
    fn try_encode_refuses_what_decode_refuses() {
        let h = sample();
        assert_eq!(h.try_encode(), Ok(h.encode()));
        let full = SignedBlockHeader { resources: vec![ResourceUse::default(); MAX_FEE_RESOURCES], ..h.clone() };
        assert_eq!(SignedBlockHeader::decode(&full.try_encode().unwrap()), Ok(full));
        let over = SignedBlockHeader { resources: vec![ResourceUse::default(); MAX_FEE_RESOURCES + 1], ..h };
        assert_eq!(over.try_encode(), Err(HeaderError::TooManyResources));
        assert_eq!(SignedBlockHeader::decode(&over.encode()), Err(HeaderError::TooManyResources));
    }

    #[test]
    fn round_trip_and_refusals() {
        let h = sample();
        let ce = h.encode();
        assert_eq!((ce.len(), h.encoded_len()), (468, 468));
        assert_eq!(SignedBlockHeader::decode(&ce), Ok(h.clone()));
        // Each cut ends inside a field; a byte more trails the signature.
        for cut in 0..ce.len() {
            assert_eq!(SignedBlockHeader::decode(&ce[..cut]), Err(HeaderError::Truncated), "{cut}");
        }
        assert_eq!(SignedBlockHeader::decode(&[&ce[..], &[0]].concat()), Err(HeaderError::TrailingBytes));
        // The schema ID and the version, each.
        for at in [1, 3] {
            let mut bad = ce.clone();
            bad[at] ^= 1;
            assert_eq!(SignedBlockHeader::decode(&bad), Err(HeaderError::Schema), "{at}");
        }
        // Nine resources are refused before any is read; eight decode.
        let nine = SignedBlockHeader { resources: vec![ResourceUse::default(); 9], ..h.clone() };
        assert_eq!(SignedBlockHeader::decode(&nine.encode()), Err(HeaderError::TooManyResources));
        let eight = SignedBlockHeader { resources: vec![ResourceUse::default(); 8], ..h.clone() };
        assert_eq!(SignedBlockHeader::decode(&eight.encode()), Ok(eight.clone()));
        // `read` leaves the reader after the signature.
        let tail = [&ce[..], &[9, 9]].concat();
        let mut r = Reader::new(&tail);
        assert_eq!(SignedBlockHeader::read(&mut r), Ok(h));
        assert_eq!(r.remaining(), 2);
    }

    #[test]
    fn every_field_moves_the_root_but_the_signature() {
        // headerFieldsHash covers fields 1-7 and 9-13, blockRoot field 8
        // too; the signature, field 14, signs the digest and so is in
        // neither.
        let h = sample();
        let (fields, root) = (h.fields_hash(), h.block_root());
        let changes: Vec<SignedBlockHeader> = vec![
            SignedBlockHeader { network_id: [9; 32], ..h.clone() },
            SignedBlockHeader { rule_version: 2, ..h.clone() },
            SignedBlockHeader { slot: 122, ..h.clone() },
            SignedBlockHeader { height: 2, ..h.clone() },
            SignedBlockHeader { parent_root: [9; 32], ..h.clone() },
            SignedBlockHeader { proposer_key_id: [9; 32], ..h.clone() },
            SignedBlockHeader { randao_reveal: [9; 96], ..h.clone() },
            SignedBlockHeader { body_root: [9; 32], ..h.clone() },
            SignedBlockHeader { results_root: [9; 32], ..h.clone() },
            SignedBlockHeader { body_bytes: 1_729, ..h.clone() },
            SignedBlockHeader { body_encoding: 2, ..h.clone() },
            SignedBlockHeader { resources: h.resources[..1].to_vec(), ..h.clone() },
        ];
        for (i, c) in changes.iter().enumerate() {
            assert_ne!(c.fields_hash(), fields, "field change {i}");
            assert_ne!(c.block_root(), root, "field change {i}");
        }
        let state = SignedBlockHeader { state_commitment: [9; 32], ..h.clone() };
        assert_eq!(state.fields_hash(), fields);
        assert_ne!(state.block_root(), root);
        let signed = SignedBlockHeader { signature: [9; 96], ..h.clone() };
        assert_eq!((signed.fields_hash(), signed.block_root()), (fields, root));
        assert_eq!(h.proposal_digest(&h.network_id), proposal_digest(&h.network_id, h.slot, &root));
        assert_ne!(proposal_digest(&h.network_id, h.slot + 1, &root), h.proposal_digest(&h.network_id));
    }
}
