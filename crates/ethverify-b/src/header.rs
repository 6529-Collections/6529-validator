//! Execution block headers: strict decoding under the block's schema, encoding,
//! and the header hash keccak256(rlp(header)).
//!
//! P27 §2.5's rules, as applied here:
//!
//! 1. The schema is selected from the number (item 8) and timestamp (item 11),
//!    which every layout holds at the same positions.
//! 2. Hash first: [`decode_authenticated_header`] checks keccak256 of the
//!    received bytes before decoding them, and [`rebuild_header`] hashes the
//!    encoding of the fields a source gave, as given, before decoding that
//!    under the schema. Fields are never dropped, reordered or invented to
//!    make a hash match.
//! 3. Decoding is strict: canonical RLP, exactly the schema's field count,
//!    each field of its type and width, no trailing bytes.
//!
//! The types carry the difference. [`decode_header`] gives an
//! [`UncheckedHeader`], which nothing that verifies accepts. Only a hash
//! check makes a [`VerifiedHeader`], whose fields cannot be built or changed
//! from outside the crate; receipts, transactions, blooms, proofs and the
//! cutoff all require one.

use crate::error::{authenticated_header, Error, FormatError, HeaderError, Unauthenticated};
use crate::fork::{BloomRule, HeaderLayout, Registry, Schema};
use crate::keccak::{keccak256, EMPTY_OMMERS_HASH};
use crate::rlp::{self, Item, ListBuilder, RlpError};
use crate::types::{Address, Hash32, U256};

/// An execution block header. Fields that a layout lacks are `None`.
///
/// Widths: integers that the execution specifications type as unbounded
/// (`number`, `gasLimit`, `gasUsed`, `timestamp`) are held as `u64`, as are
/// the `U64` fields; `difficulty` and `baseFeePerGas` are 256-bit. A value
/// wider than its field is a format error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// 0: `parentHash`.
    pub parent_hash: Hash32,
    /// 1: `ommersHash` (`sha3Uncles` in JSON-RPC).
    pub ommers_hash: Hash32,
    /// 2: `beneficiary` (`miner` in JSON-RPC).
    pub beneficiary: Address,
    /// 3: `stateRoot`.
    pub state_root: Hash32,
    /// 4: `transactionsRoot`.
    pub transactions_root: Hash32,
    /// 5: `receiptsRoot`.
    pub receipts_root: Hash32,
    /// 6: `logsBloom`; 256 bytes wherever the bloom is defined.
    pub logs_bloom: Vec<u8>,
    /// 7: `difficulty`; zero from Paris on.
    pub difficulty: U256,
    /// 8: `number`.
    pub number: u64,
    /// 9: `gasLimit`.
    pub gas_limit: u64,
    /// 10: `gasUsed`.
    pub gas_used: u64,
    /// 11: `timestamp`.
    pub timestamp: u64,
    /// 12: `extraData`, at most 32 bytes.
    pub extra_data: Vec<u8>,
    /// 13: `mixHash`; `prevRandao` from Paris on.
    pub mix_hash: Hash32,
    /// 14: `nonce`; zero from Paris on.
    pub nonce: [u8; 8],
    /// 15: `baseFeePerGas` (London).
    pub base_fee_per_gas: Option<U256>,
    /// 16: `withdrawalsRoot` (Shanghai).
    pub withdrawals_root: Option<Hash32>,
    /// 17: `blobGasUsed` (Cancun).
    pub blob_gas_used: Option<u64>,
    /// 18: `excessBlobGas` (Cancun).
    pub excess_blob_gas: Option<u64>,
    /// 19: `parentBeaconBlockRoot` (Cancun).
    pub parent_beacon_block_root: Option<Hash32>,
    /// 20: `requestsHash` (Prague).
    pub requests_hash: Option<Hash32>,
    /// 21: `blockAccessListHash` (Amsterdam).
    pub block_access_list_hash: Option<Hash32>,
    /// 22: `slotNumber` (Amsterdam).
    pub slot_number: Option<u64>,
}

/// Header bytes decoded under a schema but not authenticated: nothing in it
/// is evidence, and no verifying function accepts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncheckedHeader {
    /// The decoded fields.
    pub header: Header,
    /// keccak256 of `raw`, not compared with anything.
    pub hash: Hash32,
    /// The registry entry it was decoded under.
    pub schema: Schema,
    /// The canonical RLP encoding.
    pub raw: Vec<u8>,
}

/// A header whose bytes hashed to an authenticated value (an anchor, or the
/// parent hash of a verified child) and then decoded strictly under its
/// schema. Only [`decode_authenticated_header`], [`rebuild_header`] and
/// [`crate::verify_chain`] make one, and its parts cannot be changed:
///
/// ```compile_fail,E0308
/// # use ethverify_b::{decode_header, verify_receipts, Registry};
/// // An unchecked header is not a verified one.
/// let unchecked = decode_header(&[0xc0], &Registry::mainnet()).unwrap();
/// let _ = verify_receipts(&unchecked, &[]);
/// ```
///
/// ```compile_fail,E0616
/// # use ethverify_b::VerifiedHeader;
/// # fn f(v: VerifiedHeader) {
/// // Fields are private: a verified header cannot be edited...
/// let mut v = v;
/// v.header.receipts_root = [0; 32];
/// # }
/// ```
///
/// ```compile_fail,E0451
/// # use ethverify_b::{UncheckedHeader, VerifiedHeader};
/// # fn f(u: UncheckedHeader) -> VerifiedHeader {
/// // ...or assembled from an unchecked one.
/// VerifiedHeader { header: u.header, hash: u.hash, schema: u.schema, raw: u.raw }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHeader {
    header: Header,
    hash: Hash32,
    schema: Schema,
    raw: Vec<u8>,
}

impl VerifiedHeader {
    /// Wraps a decoded header whose hash the caller has just authenticated.
    pub(crate) fn authenticated(h: UncheckedHeader) -> VerifiedHeader {
        VerifiedHeader { header: h.header, hash: h.hash, schema: h.schema, raw: h.raw }
    }

    /// The decoded fields.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// keccak256 of the header bytes: the authenticated block hash.
    pub fn hash(&self) -> &Hash32 {
        &self.hash
    }

    /// The registry entry the header was decoded under.
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    /// The canonical RLP encoding.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The block number.
    pub fn number(&self) -> u64 {
        self.header.number
    }

    /// The header timestamp.
    pub fn timestamp(&self) -> u64 {
        self.header.timestamp
    }

    /// The parent's header, from its bytes, authenticated by this header's
    /// `parentHash`.
    pub fn parent(&self, raw: &[u8], registry: &Registry) -> Result<VerifiedHeader, Error> {
        decode_authenticated_header(raw, &self.header.parent_hash, registry)
    }
}

impl Header {
    /// The layout that the present optional fields describe, or `None` if
    /// they are not one of the layouts (a field missing in the middle).
    pub fn layout(&self) -> Option<HeaderLayout> {
        let present = [
            self.base_fee_per_gas.is_some(),
            self.withdrawals_root.is_some(),
            self.blob_gas_used.is_some(),
            self.excess_blob_gas.is_some(),
            self.parent_beacon_block_root.is_some(),
            self.requests_hash.is_some(),
            self.block_access_list_hash.is_some(),
            self.slot_number.is_some(),
        ];
        let n = present.iter().take_while(|&&p| p).count();
        if present[n..].iter().any(|&p| p) {
            return None;
        }
        match n {
            0 => Some(HeaderLayout::Frontier15),
            1 => Some(HeaderLayout::London16),
            2 => Some(HeaderLayout::Shanghai17),
            5 => Some(HeaderLayout::Cancun20),
            6 => Some(HeaderLayout::Prague21),
            8 => Some(HeaderLayout::Amsterdam23),
            _ => None,
        }
    }

    /// The RLP list of the present fields in their layout order, as given:
    /// no field dropped or invented, no schema consulted. `None` if the
    /// present fields are not a layout.
    pub fn encode_present(&self) -> Option<Vec<u8>> {
        self.layout()?;
        let mut l = ListBuilder::new();
        l.bytes(&self.parent_hash)
            .bytes(&self.ommers_hash)
            .bytes(&self.beneficiary)
            .bytes(&self.state_root)
            .bytes(&self.transactions_root)
            .bytes(&self.receipts_root)
            .bytes(&self.logs_bloom)
            .u256(&self.difficulty)
            .u64(self.number)
            .u64(self.gas_limit)
            .u64(self.gas_used)
            .u64(self.timestamp)
            .bytes(&self.extra_data)
            .bytes(&self.mix_hash)
            .bytes(&self.nonce);
        if let Some(v) = &self.base_fee_per_gas {
            l.u256(v);
        }
        if let Some(v) = &self.withdrawals_root {
            l.bytes(v);
        }
        if let Some(v) = self.blob_gas_used {
            l.u64(v);
        }
        if let Some(v) = self.excess_blob_gas {
            l.u64(v);
        }
        if let Some(v) = &self.parent_beacon_block_root {
            l.bytes(v);
        }
        if let Some(v) = &self.requests_hash {
            l.bytes(v);
        }
        if let Some(v) = &self.block_access_list_hash {
            l.bytes(v);
        }
        if let Some(v) = self.slot_number {
            l.u64(v);
        }
        Some(l.finish())
    }

    /// The canonical encoding under `schema`. Fails if the present fields are
    /// not exactly the schema's, or a value breaks the schema's rules.
    pub fn encode(&self, schema: &Schema) -> Result<Vec<u8>, FormatError> {
        if self.layout() != Some(schema.header) {
            return Err(FormatError::FieldPresence { fork: schema.fork });
        }
        check_values(self, schema)?;
        Ok(self.encode_present().expect("the layout was checked"))
    }
}

fn check_values(h: &Header, schema: &Schema) -> Result<(), FormatError> {
    let bloom_ok = match schema.bloom {
        BloomRule::Defined => h.logs_bloom.len() == 256,
        // A removed bloom is ignored whatever it holds; accept the empty
        // value EIP-7668 proposes and a zeroed one of the old width.
        BloomRule::Removed => h.logs_bloom.is_empty() || h.logs_bloom.len() == 256,
    };
    if !bloom_ok {
        return Err(FormatError::BloomLength { actual: h.logs_bloom.len() });
    }
    if h.extra_data.len() > 32 {
        return Err(FormatError::ExtraDataTooLong { actual: h.extra_data.len() });
    }
    if schema.proof_of_stake {
        if !h.difficulty.is_zero() {
            return Err(FormatError::ProofOfStakeConstant { field: "difficulty" });
        }
        if h.nonce != [0; 8] {
            return Err(FormatError::ProofOfStakeConstant { field: "nonce" });
        }
        if h.ommers_hash != EMPTY_OMMERS_HASH {
            return Err(FormatError::ProofOfStakeConstant { field: "ommersHash" });
        }
    }
    Ok(())
}

fn field<T>(index: usize, r: Result<T, RlpError>) -> Result<T, FormatError> {
    r.map_err(|error| FormatError::Field { index, error })
}

fn opt_hash(fields: &[Item<'_>], index: usize) -> Result<Option<Hash32>, FormatError> {
    fields.get(index).map(|f| field(index, f.fixed::<32>())).transpose()
}

fn opt_u64(fields: &[Item<'_>], index: usize) -> Result<Option<u64>, FormatError> {
    fields.get(index).map(|f| field(index, f.u64())).transpose()
}

/// Decodes header bytes strictly under the schema the registry selects for
/// them. Nothing is authenticated: the result is an [`UncheckedHeader`] and
/// the error a [`HeaderError`], which says nothing about Ethereum's formats
/// until the bytes are authenticated. Use [`decode_authenticated_header`] or
/// [`crate::verify_chain`] for evidence.
pub fn decode_header(raw: &[u8], registry: &Registry) -> Result<UncheckedHeader, HeaderError> {
    let item = rlp::decode(raw).map_err(FormatError::Rlp)?;
    let fields = item.list().map_err(|_| FormatError::NotAList)?;
    if fields.len() < 15 {
        return Err(FormatError::TooFewFields { actual: fields.len() }.into());
    }
    let number = field(8, fields[8].u64())?;
    let timestamp = field(11, fields[11].u64())?;
    let schema = *registry.select(number, timestamp)?;
    let expected = schema.header.field_count();
    if fields.len() != expected {
        return Err(FormatError::FieldCount { fork: schema.fork, expected, actual: fields.len() }.into());
    }
    let header = Header {
        parent_hash: field(0, fields[0].fixed())?,
        ommers_hash: field(1, fields[1].fixed())?,
        beneficiary: field(2, fields[2].fixed())?,
        state_root: field(3, fields[3].fixed())?,
        transactions_root: field(4, fields[4].fixed())?,
        receipts_root: field(5, fields[5].fixed())?,
        logs_bloom: field(6, fields[6].bytes())?.to_vec(),
        difficulty: field(7, fields[7].u256())?,
        number,
        gas_limit: field(9, fields[9].u64())?,
        gas_used: field(10, fields[10].u64())?,
        timestamp,
        extra_data: field(12, fields[12].bytes())?.to_vec(),
        mix_hash: field(13, fields[13].fixed())?,
        nonce: field(14, fields[14].fixed())?,
        base_fee_per_gas: fields.get(15).map(|f| field(15, f.u256())).transpose()?,
        withdrawals_root: opt_hash(fields, 16)?,
        blob_gas_used: opt_u64(fields, 17)?,
        excess_blob_gas: opt_u64(fields, 18)?,
        parent_beacon_block_root: opt_hash(fields, 19)?,
        requests_hash: opt_hash(fields, 20)?,
        block_access_list_hash: opt_hash(fields, 21)?,
        slot_number: opt_u64(fields, 22)?,
    };
    check_values(&header, &schema)?;
    Ok(UncheckedHeader { header, hash: keccak256(raw), schema, raw: raw.to_vec() })
}

/// Hash first, then decode: the bytes must hash to `expected`, an
/// authenticated hash (a finalized anchor, or the parent hash of an
/// authenticated child). A decoding failure after that is UNKNOWN_FORMAT.
pub fn decode_authenticated_header(
    raw: &[u8],
    expected: &Hash32,
    registry: &Registry,
) -> Result<VerifiedHeader, Error> {
    let actual = keccak256(raw);
    if actual != *expected {
        return Err(Error::HeaderHash { expected: *expected, actual });
    }
    decode_header(raw, registry).map(VerifiedHeader::authenticated).map_err(authenticated_header)
}

/// Accepts a header rebuilt from JSON-RPC fields only if its encoding
/// hashes to `expected`, then decodes those bytes strictly under their
/// schema.
///
/// The fields are encoded as the source gave them: fields that fit no layout
/// are [`Unauthenticated::HeaderFields`], and an encoding that does not hash
/// to `expected` is [`Error::HeaderHash`]. Both are the source's fault, so a
/// source that adds, drops or reorders a field, or claims a timestamp past
/// the horizon, cannot start a schema pause. Once the hash matches, the
/// bytes are Ethereum's, and a schema failure is UNKNOWN_FORMAT: a 23-field
/// header under a registry without Amsterdam, for example. A header that
/// fits its schema hashes the same either way, so this accepts exactly the
/// headers whose encoding under S(b) hashes to the authenticated value
/// (P27 §2.5 rule 2).
pub fn rebuild_header(header: Header, expected: &Hash32, registry: &Registry) -> Result<VerifiedHeader, Error> {
    let raw = header.encode_present().ok_or(Unauthenticated::HeaderFields)?;
    decode_authenticated_header(&raw, expected, registry)
}

/// The parent hash of raw header bytes of any layout: the first item of a
/// canonical RLP list. Used for the hash-link walk, which must not interpret
/// anything else (P52 TP11 lets the walk to an anchor pass the horizon).
pub fn raw_parent_hash(raw: &[u8]) -> Result<Hash32, FormatError> {
    let item = rlp::decode(raw).map_err(FormatError::Rlp)?;
    let fields = item.list().map_err(|_| FormatError::NotAList)?;
    let first = fields.first().ok_or(FormatError::TooFewFields { actual: 0 })?;
    field(0, first.fixed::<32>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fork::{Registry, SchemaError, MAINNET_HORIZON};

    fn sample() -> Header {
        Header {
            parent_hash: [1; 32],
            ommers_hash: EMPTY_OMMERS_HASH,
            beneficiary: [2; 20],
            state_root: [3; 32],
            transactions_root: [4; 32],
            receipts_root: [5; 32],
            logs_bloom: vec![0; 256],
            difficulty: U256::ZERO,
            number: 30_000_000,
            gas_limit: 60_000_000,
            gas_used: 21_000,
            timestamp: 1_795_000_000,
            extra_data: b"test".to_vec(),
            mix_hash: [6; 32],
            nonce: [0; 8],
            base_fee_per_gas: Some(U256::from_u64(7)),
            withdrawals_root: Some([8; 32]),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some([9; 32]),
            requests_hash: Some([10; 32]),
            block_access_list_hash: None,
            slot_number: None,
        }
    }

    #[test]
    fn layout_from_presence() {
        let mut h = sample();
        assert_eq!(h.layout(), Some(HeaderLayout::Prague21));
        h.withdrawals_root = None;
        assert_eq!(h.layout(), None);
        assert_eq!(h.encode_present(), None);
        let mut h = sample();
        h.block_access_list_hash = Some([11; 32]);
        assert_eq!(h.layout(), None);
        h.slot_number = Some(5);
        assert_eq!(h.layout(), Some(HeaderLayout::Amsterdam23));
    }

    #[test]
    fn round_trip_and_raw_parent() {
        let r = Registry::mainnet();
        let h = sample();
        let schema = *r.select(h.number, h.timestamp).unwrap();
        let raw = h.encode(&schema).unwrap();
        assert_eq!(h.encode_present().unwrap(), raw);
        let d = decode_header(&raw, &r).unwrap();
        assert_eq!(d.header, h);
        assert_eq!(d.hash, keccak256(&raw));
        assert_eq!(raw_parent_hash(&raw).unwrap(), [1; 32]);
        let v = decode_authenticated_header(&raw, &d.hash, &r).unwrap();
        assert_eq!((v.header(), v.hash(), v.schema(), v.raw()), (&d.header, &d.hash, &d.schema, &d.raw[..]));
        assert!(matches!(decode_authenticated_header(&raw, &[0; 32], &r), Err(Error::HeaderHash { .. })));
        assert_eq!(rebuild_header(h, &d.hash, &r).unwrap(), v);
    }

    #[test]
    fn amsterdam_needs_explicit_entry() {
        let mut h = sample();
        h.block_access_list_hash = Some(crate::keccak::EMPTY_OMMERS_HASH);
        h.slot_number = Some(12_345_678);
        let r = Registry::mainnet().with_amsterdam(1_790_000_000).unwrap();
        let schema = *r.select(h.number, h.timestamp).unwrap();
        let raw = h.encode(&schema).unwrap();
        let d = decode_header(&raw, &r).unwrap();
        assert_eq!(d.header, h);
        assert_eq!(d.schema.fork, crate::Fork::Amsterdam);
        // The default registry refuses the 23-field header outright; with
        // its hash authenticated, that is UNKNOWN_FORMAT.
        let fc = FormatError::FieldCount { fork: crate::Fork::Bpo2, expected: 21, actual: 23 };
        assert_eq!(decode_header(&raw, &Registry::mainnet()).unwrap_err(), HeaderError::Format(fc));
        let err = decode_authenticated_header(&raw, &keccak256(&raw), &Registry::mainnet()).unwrap_err();
        assert_eq!(err, Error::Format(fc));
        assert!(err.is_unknown_format());
        // And will not encode it under a 21-field schema either.
        let bpo2 = *Registry::mainnet().select(h.number, h.timestamp).unwrap();
        assert_eq!(h.encode(&bpo2), Err(FormatError::FieldPresence { fork: crate::Fork::Bpo2 }));
    }

    #[test]
    fn proof_of_stake_constants() {
        let r = Registry::mainnet();
        let mut h = sample();
        h.difficulty = U256::from_u64(1);
        let schema = *r.select(h.number, h.timestamp).unwrap();
        assert_eq!(h.encode(&schema), Err(FormatError::ProofOfStakeConstant { field: "difficulty" }));
        let mut h = sample();
        h.nonce = [0, 0, 0, 0, 0, 0, 0, 1];
        assert!(h.encode(&schema).is_err());
        let mut h = sample();
        h.ommers_hash = [0; 32];
        assert!(h.encode(&schema).is_err());
        let mut h = sample();
        h.extra_data = vec![0; 33];
        assert_eq!(h.encode(&schema), Err(FormatError::ExtraDataTooLong { actual: 33 }));
    }

    #[test]
    fn source_claims_never_start_a_schema_pause() {
        // The HIGH finding: before authentication, nothing a source says is
        // UNKNOWN_FORMAT. Each claim below used to be (FieldPresence,
        // BeyondHorizon); now each is a source fault.
        let r = Registry::mainnet();
        let real = sample();
        let schema = *r.select(real.number, real.timestamp).unwrap();
        let hash = keccak256(&real.encode(&schema).unwrap());

        // Two invented fields.
        let mut extra = real.clone();
        extra.block_access_list_hash = Some([0x44; 32]);
        extra.slot_number = Some(1);
        let err = rebuild_header(extra, &hash, &r).unwrap_err();
        assert!(matches!(err, Error::HeaderHash { .. }), "{err:?}");
        assert!(!err.is_unknown_format());

        // A field gap: nothing to hash.
        let mut gap = real.clone();
        gap.withdrawals_root = None;
        let err = rebuild_header(gap, &hash, &r).unwrap_err();
        assert_eq!(err, Error::Unauthenticated(Unauthenticated::HeaderFields));
        assert!(!err.is_unknown_format());

        // A timestamp past the horizon, or before any schema.
        for (number, timestamp) in [(real.number, MAINNET_HORIZON), (1, real.timestamp)] {
            let mut moved = real.clone();
            moved.number = number;
            moved.timestamp = timestamp;
            let err = rebuild_header(moved, &hash, &r).unwrap_err();
            assert!(matches!(err, Error::HeaderHash { .. }), "{err:?}");
            assert!(!err.is_unknown_format());
        }

        // The same horizon failure on authenticated bytes is UNKNOWN_FORMAT.
        let mut late = real.clone();
        late.timestamp = MAINNET_HORIZON;
        let raw = late.encode_present().unwrap();
        let err = rebuild_header(late, &keccak256(&raw), &r).unwrap_err();
        assert_eq!(
            err,
            Error::Schema(SchemaError::BeyondHorizon { timestamp: MAINNET_HORIZON, horizon: MAINNET_HORIZON })
        );
        assert!(err.is_unknown_format());
    }
}
