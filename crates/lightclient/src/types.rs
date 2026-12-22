//! Light-client containers (consensus-specs Altair, Capella and Deneb
//! `light-client/sync-protocol.md`, unchanged through Fulu) and their
//! `hash_tree_root`.
//!
//! One in-memory form serves every fork: a header always has the Deneb
//! execution payload header shape. Pre-Capella headers carry the empty
//! payload header and a zero branch, pre-Deneb ones zero blob gas fields,
//! exactly as the specification's upgrade functions fill them. Which root a
//! header's execution data has is decided by its slot (see
//! [`crate::sync::is_valid_light_client_header`]).

use alloc::boxed::Box;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::ssz::{bytes_root, hash_pair, merkleize, mix_in_length, u64_chunk, ZERO};

/// A slot number.
pub type Slot = u64;
/// An epoch number.
pub type Epoch = u64;
/// A 32-byte SSZ root.
pub type Root = [u8; 32];
/// A 32-byte execution-layer hash.
pub type Hash32 = [u8; 32];
/// A 4-byte fork version.
pub type Version = [u8; 4];
/// A 4-byte domain type.
pub type DomainType = [u8; 4];
/// A 32-byte signing domain.
pub type Domain = [u8; 32];
/// A compressed BLS12-381 G1 public key.
pub type BlsPublicKey = [u8; 48];
/// A compressed BLS12-381 G2 signature.
pub type BlsSignature = [u8; 96];

/// `SYNC_COMMITTEE_SIZE`, mainnet preset.
pub const SYNC_COMMITTEE_SIZE: usize = 512;
/// `MAX_EXTRA_DATA_BYTES`.
pub const MAX_EXTRA_DATA_BYTES: usize = 32;
/// `BYTES_PER_LOGS_BLOOM`.
pub const BYTES_PER_LOGS_BLOOM: usize = 256;
/// Length of `ExecutionBranch`: `floorlog2(EXECUTION_PAYLOAD_GINDEX)`.
pub const EXECUTION_BRANCH_LEN: usize = 4;

/// `BeaconBlockHeader`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BeaconBlockHeader {
    /// `slot`.
    pub slot: Slot,
    /// `proposer_index`.
    pub proposer_index: u64,
    /// `parent_root`.
    pub parent_root: Root,
    /// `state_root`.
    pub state_root: Root,
    /// `body_root`.
    pub body_root: Root,
}

impl BeaconBlockHeader {
    /// `hash_tree_root(BeaconBlockHeader)`: the beacon block root.
    pub fn hash_tree_root(&self) -> Root {
        merkleize(
            &[u64_chunk(self.slot), u64_chunk(self.proposer_index), self.parent_root, self.state_root, self.body_root],
            8,
        )
    }
}

/// `ExtraData`: `ByteList[MAX_EXTRA_DATA_BYTES]`, at most 32 bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtraData(Vec<u8>);

impl ExtraData {
    /// Wraps `bytes`, rejecting more than 32.
    pub fn new(bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() > MAX_EXTRA_DATA_BYTES {
            return Err(Error::Decode("extra_data longer than 32 bytes".to_string()));
        }
        Ok(ExtraData(bytes))
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn hash_tree_root(&self) -> Root {
        // limit = 1 chunk: the single chunk holds up to 32 bytes.
        let mut chunk = ZERO;
        chunk[..self.0.len()].copy_from_slice(&self.0);
        mix_in_length(&chunk, self.0.len() as u64)
    }
}

/// `ExecutionPayloadHeader` in its Deneb shape (unchanged in Electra and
/// Fulu). For a Capella-era header `blob_gas_used` and `excess_blob_gas`
/// are zero and are left out of its root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionPayloadHeader {
    /// `parent_hash`.
    pub parent_hash: Hash32,
    /// `fee_recipient`.
    pub fee_recipient: [u8; 20],
    /// `state_root`.
    pub state_root: Root,
    /// `receipts_root`.
    pub receipts_root: Root,
    /// `logs_bloom`.
    pub logs_bloom: Box<[u8; BYTES_PER_LOGS_BLOOM]>,
    /// `prev_randao`.
    pub prev_randao: Root,
    /// `block_number`.
    pub block_number: u64,
    /// `gas_limit`.
    pub gas_limit: u64,
    /// `gas_used`.
    pub gas_used: u64,
    /// `timestamp`.
    pub timestamp: u64,
    /// `extra_data`.
    pub extra_data: ExtraData,
    /// `base_fee_per_gas`, a `uint256` in little-endian bytes.
    pub base_fee_per_gas: [u8; 32],
    /// `block_hash`: the execution block hash.
    pub block_hash: Hash32,
    /// `transactions_root`.
    pub transactions_root: Root,
    /// `withdrawals_root`.
    pub withdrawals_root: Root,
    /// `blob_gas_used` (Deneb).
    pub blob_gas_used: u64,
    /// `excess_blob_gas` (Deneb).
    pub excess_blob_gas: u64,
}

impl Default for ExecutionPayloadHeader {
    fn default() -> Self {
        ExecutionPayloadHeader {
            parent_hash: ZERO,
            fee_recipient: [0; 20],
            state_root: ZERO,
            receipts_root: ZERO,
            logs_bloom: Box::new([0; BYTES_PER_LOGS_BLOOM]),
            prev_randao: ZERO,
            block_number: 0,
            gas_limit: 0,
            gas_used: 0,
            timestamp: 0,
            extra_data: ExtraData::default(),
            base_fee_per_gas: ZERO,
            block_hash: ZERO,
            transactions_root: ZERO,
            withdrawals_root: ZERO,
            blob_gas_used: 0,
            excess_blob_gas: 0,
        }
    }
}

impl ExecutionPayloadHeader {
    /// `ExecutionPayloadHeader.empty()`.
    pub fn empty() -> Self {
        Self::default()
    }

    fn capella_fields(&self) -> Vec<Root> {
        let mut fee_recipient = ZERO;
        fee_recipient[..20].copy_from_slice(&self.fee_recipient);
        alloc::vec![
            self.parent_hash,
            fee_recipient,
            self.state_root,
            self.receipts_root,
            bytes_root(&self.logs_bloom[..]),
            self.prev_randao,
            u64_chunk(self.block_number),
            u64_chunk(self.gas_limit),
            u64_chunk(self.gas_used),
            u64_chunk(self.timestamp),
            self.extra_data.hash_tree_root(),
            self.base_fee_per_gas,
            self.block_hash,
            self.transactions_root,
            self.withdrawals_root,
        ]
    }

    /// `hash_tree_root(capella.ExecutionPayloadHeader)`: the first 15 fields.
    pub fn hash_tree_root_capella(&self) -> Root {
        merkleize(&self.capella_fields(), 16)
    }

    /// `hash_tree_root(deneb.ExecutionPayloadHeader)`: all 17 fields (also
    /// the Electra and Fulu root).
    pub fn hash_tree_root_deneb(&self) -> Root {
        let mut fields = self.capella_fields();
        fields.push(u64_chunk(self.blob_gas_used));
        fields.push(u64_chunk(self.excess_blob_gas));
        merkleize(&fields, 32)
    }
}

/// `LightClientHeader` (Capella and later; an Altair header is the same
/// with the empty execution payload header and a zero branch).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LightClientHeader {
    /// `beacon`.
    pub beacon: BeaconBlockHeader,
    /// `execution`.
    pub execution: ExecutionPayloadHeader,
    /// `execution_branch`: proves `execution` within the beacon block body.
    pub execution_branch: [Root; EXECUTION_BRANCH_LEN],
}

impl LightClientHeader {
    /// `LightClientHeader.empty()`.
    pub fn empty() -> Self {
        Self::default()
    }
}

/// `SyncCommittee`: 512 public keys and their aggregate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncCommittee {
    /// `pubkeys`.
    pub pubkeys: Box<[BlsPublicKey; SYNC_COMMITTEE_SIZE]>,
    /// `aggregate_pubkey`.
    pub aggregate_pubkey: BlsPublicKey,
}

impl SyncCommittee {
    /// Builds a committee, rejecting any count but 512.
    pub fn new(pubkeys: Vec<BlsPublicKey>, aggregate_pubkey: BlsPublicKey) -> Result<Self> {
        let pubkeys: Box<[BlsPublicKey; SYNC_COMMITTEE_SIZE]> = pubkeys
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Error::Decode("sync committee must have 512 public keys".to_string()))?;
        Ok(SyncCommittee { pubkeys, aggregate_pubkey })
    }

    /// `SyncCommittee.empty()`: all zero.
    pub fn empty() -> Self {
        SyncCommittee { pubkeys: Box::new([[0u8; 48]; SYNC_COMMITTEE_SIZE]), aggregate_pubkey: [0u8; 48] }
    }

    /// Whether this is `SyncCommittee.empty()`.
    pub fn is_empty(&self) -> bool {
        self.aggregate_pubkey == [0u8; 48] && self.pubkeys.iter().all(|k| *k == [0u8; 48])
    }

    /// `hash_tree_root(SyncCommittee)`.
    pub fn hash_tree_root(&self) -> Root {
        let keys: Vec<Root> = self.pubkeys.iter().map(|k| bytes_root(k)).collect();
        hash_pair(&merkleize(&keys, SYNC_COMMITTEE_SIZE), &bytes_root(&self.aggregate_pubkey))
    }
}

/// `SyncAggregate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncAggregate {
    /// `sync_committee_bits`: `Bitvector[512]`, bit `i` is bit `i % 8` of
    /// byte `i / 8`.
    pub sync_committee_bits: [u8; SYNC_COMMITTEE_SIZE / 8],
    /// `sync_committee_signature`.
    pub sync_committee_signature: BlsSignature,
}

impl SyncAggregate {
    /// Whether committee member `i` signed.
    pub fn bit(&self, i: usize) -> bool {
        (self.sync_committee_bits[i / 8] >> (i % 8)) & 1 == 1
    }

    /// `get_set_bit_count(sync_committee_bits)`.
    pub fn num_participants(&self) -> usize {
        self.sync_committee_bits.iter().map(|b| b.count_ones() as usize).sum()
    }
}

/// `LightClientBootstrap`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClientBootstrap {
    /// `header`: the header of the trusted block root.
    pub header: LightClientHeader,
    /// `current_sync_committee`.
    pub current_sync_committee: SyncCommittee,
    /// `current_sync_committee_branch`.
    pub current_sync_committee_branch: Vec<Root>,
}

/// `LightClientUpdate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClientUpdate {
    /// `attested_header`: the header the sync committee signed.
    pub attested_header: LightClientHeader,
    /// `next_sync_committee`, or the empty committee.
    pub next_sync_committee: SyncCommittee,
    /// `next_sync_committee_branch`, or all zero.
    pub next_sync_committee_branch: Vec<Root>,
    /// `finalized_header`, or the empty header.
    pub finalized_header: LightClientHeader,
    /// `finality_branch`, or all zero.
    pub finality_branch: Vec<Root>,
    /// `sync_aggregate`.
    pub sync_aggregate: SyncAggregate,
    /// `signature_slot`: untrusted until checked.
    pub signature_slot: Slot,
}

impl LightClientUpdate {
    /// `is_sync_committee_update`: the branch is not all zero.
    pub fn is_sync_committee_update(&self) -> bool {
        self.next_sync_committee_branch.iter().any(|n| *n != ZERO)
    }

    /// `is_finality_update`: the branch is not all zero.
    pub fn is_finality_update(&self) -> bool {
        self.finality_branch.iter().any(|n| *n != ZERO)
    }
}

/// `LightClientFinalityUpdate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LightClientFinalityUpdate {
    /// `attested_header`.
    pub attested_header: LightClientHeader,
    /// `finalized_header`.
    pub finalized_header: LightClientHeader,
    /// `finality_branch`.
    pub finality_branch: Vec<Root>,
    /// `sync_aggregate`.
    pub sync_aggregate: SyncAggregate,
    /// `signature_slot`.
    pub signature_slot: Slot,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_data_limit() {
        assert!(ExtraData::new(alloc::vec![1; 32]).is_ok());
        assert!(ExtraData::new(alloc::vec![1; 33]).is_err());
    }

    #[test]
    fn committee_size_is_enforced() {
        assert!(SyncCommittee::new(alloc::vec![[1u8; 48]; 511], [0; 48]).is_err());
        let c = SyncCommittee::new(alloc::vec![[1u8; 48]; 512], [0; 48]).unwrap();
        assert!(!c.is_empty());
        assert!(SyncCommittee::empty().is_empty());
    }

    #[test]
    fn participation_bits() {
        let mut agg = SyncAggregate { sync_committee_bits: [0; 64], sync_committee_signature: [0; 96] };
        agg.sync_committee_bits[0] = 0b0000_0101;
        agg.sync_committee_bits[63] = 0x80;
        assert_eq!(agg.num_participants(), 3);
        assert!(agg.bit(0) && !agg.bit(1) && agg.bit(2) && agg.bit(511) && !agg.bit(510));
    }

    #[test]
    fn empty_payload_header_roots_differ_by_shape() {
        let e = ExecutionPayloadHeader::empty();
        assert_ne!(e.hash_tree_root_capella(), e.hash_tree_root_deneb());
    }
}
