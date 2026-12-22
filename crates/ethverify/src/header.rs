//! Strict header decoding and hashing under an explicit schema (P27 §2.5).
//!
//! A [`Header`] exists only for RLP that decodes canonically under its
//! schema with exactly the schema's fields and no trailing byte; its hash is
//! keccak256 of those bytes, so the hash link is checked on the raw RLP
//! (rule 2), and nothing is dropped, reordered or invented to make a hash
//! match.
//!
//! A decoding failure is [`Error::UnknownFormat`] only when a hash has
//! already authenticated the bytes ([`Header::decode_linked`]); otherwise it
//! is [`Error::UnauthenticatedFormat`], the source's fault.

use crate::schema::{Schedule, Schema, HEADER_FIELDS, NUMBER_INDEX, TIMESTAMP_INDEX};
use crate::Error;
use alloy_primitives::{keccak256, Bloom, Bytes, B256};
use alloy_rlp::Decodable;

/// Longest extraData a header may carry (the Yellow Paper's Hx).
pub const MAX_EXTRA_DATA: usize = 32;

/// A header that decoded strictly under its schema, with its hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    schema: Schema,
    inner: alloy_consensus::Header,
    hash: B256,
    rlp: Bytes,
}

impl Header {
    /// Decodes header RLP under an explicit schema. No hash has vouched for
    /// the bytes yet, so a failure is the source's (P27 §2.5 rule 2): use
    /// [`Header::decode_linked`] where the hash is known.
    ///
    /// # Errors
    ///
    /// [`Error::UnauthenticatedFormat`] unless `rlp` is one canonical RLP
    /// list of exactly the schema's fields, each of its type and width, with
    /// nothing after it.
    pub fn decode(rlp: &[u8], schema: Schema) -> Result<Self, Error> {
        decode_exact(rlp, schema).map_err(Error::unauthenticated)
    }

    /// Decodes header RLP under the schema the schedule selects for it: the
    /// number and timestamp are read first (P27 §2.5 rule 1), then the whole
    /// header is decoded strictly under that schema. The bytes are not
    /// authenticated, as for [`Header::decode`].
    ///
    /// # Errors
    ///
    /// [`Error::UnauthenticatedFormat`] if the number or timestamp cannot be
    /// read, the schedule has no schema for the block, or strict decoding
    /// fails.
    pub fn decode_scheduled(rlp: &[u8], schedule: &Schedule) -> Result<Self, Error> {
        decode_by_schedule(rlp, schedule).map_err(Error::unauthenticated)
    }

    /// Hash first (P27 §2.5 rule 2): checks that `rlp` hashes to `expected`,
    /// an authenticated hash such as an anchor or a verified child's
    /// parentHash, and only then decodes it by schedule.
    ///
    /// The order decides what a failure means. A hash mismatch is the
    /// source's fault ([`Error::HeaderHashMismatch`], UNAVAILABLE from that
    /// source). A decoding failure after the hash matched concerns a header
    /// Ethereum really produced, so it is [`Error::UnknownFormat`], a schema
    /// error and grounds for a schema pause; the same failure on bytes not
    /// yet linked is [`Error::UnauthenticatedFormat`], only a bad answer.
    ///
    /// # Errors
    ///
    /// [`Error::HeaderHashMismatch`], or [`Error::UnknownFormat`] for the
    /// failures of [`Header::decode_scheduled`].
    pub fn decode_linked(rlp: &[u8], schedule: &Schedule, expected: B256) -> Result<Self, Error> {
        let computed = keccak256(rlp);
        if computed != expected {
            let number = peek_number_and_timestamp(rlp).map_or(0, |(n, _)| n);
            return Err(Error::HeaderHashMismatch { number, expected, computed });
        }
        decode_by_schedule(rlp, schedule).map_err(Error::unknown)
    }

    /// Builds a header from fields, for a source that did not supply RLP
    /// (JSON-RPC): it is encoded and then decoded strictly, so the result
    /// is exactly what [`Header::decode`] would give for those bytes. Its
    /// hash is computed, never read, and it is authenticated only once it
    /// links to an anchor ([`crate::verify_chain`]).
    ///
    /// # Errors
    ///
    /// [`Error::UnauthenticatedFormat`] if the optional fields present are
    /// not exactly the schema's, or the encoding does not decode strictly.
    pub fn from_fields(inner: alloy_consensus::Header, schema: Schema) -> Result<Self, Error> {
        let present = [
            inner.base_fee_per_gas.is_some(),
            inner.withdrawals_root.is_some(),
            inner.blob_gas_used.is_some(),
            inner.excess_blob_gas.is_some(),
            inner.parent_beacon_block_root.is_some(),
            inner.requests_hash.is_some(),
            inner.block_access_list_hash.is_some(),
            inner.slot_number.is_some(),
        ];
        for (i, &is_present) in present.iter().enumerate() {
            let index = 15 + i;
            if is_present != (index < schema.header_field_count()) {
                let state = if is_present { "present" } else { "missing" };
                return Err(Error::unauthenticated(format!("{schema} header with {} {state}", HEADER_FIELDS[index])));
            }
        }
        Header::decode(&alloy_rlp::encode(&inner), schema)
    }

    /// The schema the header decoded under.
    #[must_use]
    pub fn schema(&self) -> Schema {
        self.schema
    }

    /// keccak256 of the header's RLP.
    #[must_use]
    pub fn hash(&self) -> B256 {
        self.hash
    }

    /// The header's RLP, exactly as decoded.
    #[must_use]
    pub fn rlp(&self) -> &Bytes {
        &self.rlp
    }

    /// The decoded fields. Optional fields are present exactly as the schema has them.
    #[must_use]
    pub fn fields(&self) -> &alloy_consensus::Header {
        &self.inner
    }

    /// The block number.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.inner.number
    }

    /// The header timestamp, POSIX seconds.
    #[must_use]
    pub fn timestamp(&self) -> u64 {
        self.inner.timestamp
    }

    /// The parent's hash.
    #[must_use]
    pub fn parent_hash(&self) -> B256 {
        self.inner.parent_hash
    }

    /// The state root, which EIP-1186 proofs verify against.
    #[must_use]
    pub fn state_root(&self) -> B256 {
        self.inner.state_root
    }

    /// The transactions root: the ordered trie of the block's transactions,
    /// each under its EIP-2718 encoding.
    #[must_use]
    pub fn transactions_root(&self) -> B256 {
        self.inner.transactions_root
    }

    /// The receipts root.
    #[must_use]
    pub fn receipts_root(&self) -> B256 {
        self.inner.receipts_root
    }

    /// The header's 256-byte logs bloom.
    #[must_use]
    pub fn logs_bloom(&self) -> &Bloom {
        &self.inner.logs_bloom
    }

    /// Gas used by the block.
    #[must_use]
    pub fn gas_used(&self) -> u64 {
        self.inner.gas_used
    }
}

/// The two things a header past the horizon may be read for (P52 TP11): its
/// hash and its parentHash. Nothing else in it is interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawLink {
    /// keccak256 of the header's RLP.
    pub hash: B256,
    /// The header's first field.
    pub parent_hash: B256,
}

impl RawLink {
    /// Reads the hash and parentHash of header RLP of any schema. The bytes
    /// are not authenticated; [`crate::verify_raw_links`] checks each hash
    /// before it reads the parentHash.
    ///
    /// # Errors
    ///
    /// [`Error::UnauthenticatedFormat`] unless `rlp` is one canonical RLP
    /// list, with nothing after it, whose first item is a 32-byte string.
    pub fn from_rlp(rlp: &[u8]) -> Result<Self, Error> {
        Ok(RawLink { hash: keccak256(rlp), parent_hash: parent_hash_of(rlp).map_err(Error::unauthenticated)? })
    }
}

/// The first item of header RLP of any schema: exactly one RLP list, with
/// nothing after it, whose first item is a 32-byte string.
pub(crate) fn parent_hash_of(rlp: &[u8]) -> Result<B256, String> {
    let mut payload = list_payload(rlp)?;
    B256::decode(&mut payload).map_err(|e| format!("parentHash: {e}"))
}

/// The payload of `rlp`, which must be exactly one RLP list.
fn list_payload(rlp: &[u8]) -> Result<&[u8], String> {
    let mut buf = rlp;
    let head = alloy_rlp::Header::decode(&mut buf).map_err(|e| format!("header list: {e}"))?;
    if !head.list {
        return Err("a header must be an RLP list".into());
    }
    if buf.len() != head.payload_length {
        return Err(format!("{} bytes after the header list", buf.len().saturating_sub(head.payload_length)));
    }
    Ok(buf)
}

/// Reads items 8 (number) and 11 (timestamp) without interpreting the rest.
fn peek_number_and_timestamp(rlp: &[u8]) -> Result<(u64, u64), String> {
    let mut payload = list_payload(rlp)?;
    let mut number = 0;
    for (index, name) in HEADER_FIELDS.iter().enumerate().take(TIMESTAMP_INDEX + 1) {
        let err = |e: alloy_rlp::Error| format!("{name}: {e}");
        match index {
            NUMBER_INDEX => number = u64::decode(&mut payload).map_err(err)?,
            TIMESTAMP_INDEX => return Ok((number, u64::decode(&mut payload).map_err(err)?)),
            _ => {
                alloy_rlp::Header::decode_bytes(&mut payload, false).map_err(err)?;
            }
        }
    }
    Err("header has no timestamp".into())
}

/// Decoding under the schedule's schema. The caller decides whether a
/// failure is UNKNOWN_FORMAT (authenticated bytes) or not.
fn decode_by_schedule(rlp: &[u8], schedule: &Schedule) -> Result<Header, String> {
    let (number, timestamp) = peek_number_and_timestamp(rlp)?;
    decode_exact(rlp, schedule.lookup(number, timestamp)?)
}

/// Strict decoding, checked by re-encoding. The caller decides whether a
/// failure is UNKNOWN_FORMAT (authenticated bytes) or not.
fn decode_exact(rlp: &[u8], schema: Schema) -> Result<Header, String> {
    let inner = decode_strict(rlp, schema)?;
    // Strict decoding makes the encoding unique; re-encoding is a
    // self-check of that claim, not a repair.
    if alloy_rlp::encode(&inner) != rlp {
        return Err(format!("{schema} header does not re-encode to its own bytes"));
    }
    Ok(Header { schema, inner, hash: keccak256(rlp), rlp: Bytes::copy_from_slice(rlp) })
}

/// Strict decoding under `schema`: exactly its fields, canonical, nothing after.
fn decode_strict(rlp: &[u8], schema: Schema) -> Result<alloy_consensus::Header, String> {
    let mut f = Fields { payload: list_payload(rlp)?, index: 0, schema };
    // Struct fields are evaluated in the order written, which is RLP order.
    let header = alloy_consensus::Header {
        parent_hash: f.next()?,
        ommers_hash: f.next()?,
        beneficiary: f.next()?,
        state_root: f.next()?,
        transactions_root: f.next()?,
        receipts_root: f.next()?,
        logs_bloom: f.next()?,
        difficulty: f.next()?,
        number: f.next()?,
        gas_limit: f.next()?,
        gas_used: f.next()?,
        timestamp: f.next()?,
        extra_data: f.extra_data()?,
        mix_hash: f.next()?,
        nonce: f.next()?,
        base_fee_per_gas: f.optional()?,
        withdrawals_root: f.optional()?,
        blob_gas_used: f.optional()?,
        excess_blob_gas: f.optional()?,
        parent_beacon_block_root: f.optional()?,
        requests_hash: f.optional()?,
        block_access_list_hash: f.optional()?,
        slot_number: f.optional()?,
    };
    if f.index != schema.header_field_count() {
        return Err("header field table and schema disagree".into());
    }
    if !f.payload.is_empty() {
        return Err(format!("{schema} header has more than {} fields", schema.header_field_count()));
    }
    Ok(header)
}

/// A cursor over a header's fields. Fixed-width types check their width
/// (`[u8; N]` decoding), integers reject leading zeros and non-canonical
/// lengths (alloy-rlp), so each accepted field has exactly one encoding.
struct Fields<'a> {
    payload: &'a [u8],
    index: usize,
    schema: Schema,
}

impl Fields<'_> {
    fn next<T: Decodable>(&mut self) -> Result<T, String> {
        let name = HEADER_FIELDS[self.index];
        if self.payload.is_empty() {
            return Err(format!(
                "{} header has {} fields; {name} (field {}) is missing",
                self.schema,
                self.schema.header_field_count(),
                self.index
            ));
        }
        let value = T::decode(&mut self.payload).map_err(|e| format!("{} {name}: {e}", self.schema))?;
        self.index += 1;
        Ok(value)
    }

    /// A field after `nonce`: decoded if the schema has it, absent otherwise.
    fn optional<T: Decodable>(&mut self) -> Result<Option<T>, String> {
        if self.index < self.schema.header_field_count() {
            self.next().map(Some)
        } else {
            Ok(None)
        }
    }

    fn extra_data(&mut self) -> Result<Bytes, String> {
        let bytes: Bytes = self.next()?;
        if bytes.len() > MAX_EXTRA_DATA {
            return Err(format!("extraData of {} bytes, more than {MAX_EXTRA_DATA}", bytes.len()));
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_rlp::Encodable;

    fn sample(schema: Schema) -> alloy_consensus::Header {
        let n = schema.header_field_count();
        alloy_consensus::Header {
            number: 26_165_481,
            timestamp: 1_791_676_799,
            gas_limit: 60_000_000,
            gas_used: 18_923_105,
            extra_data: Bytes::from_static(b"6529"),
            base_fee_per_gas: (n > 15).then_some(7),
            withdrawals_root: (n > 16).then_some(B256::repeat_byte(1)),
            blob_gas_used: (n > 17).then_some(131_072),
            excess_blob_gas: (n > 18).then_some(0),
            parent_beacon_block_root: (n > 19).then_some(B256::repeat_byte(2)),
            requests_hash: (n > 20).then_some(B256::repeat_byte(3)),
            block_access_list_hash: (n > 21).then_some(B256::repeat_byte(4)),
            slot_number: (n > 22).then_some(14_000_000),
            ..Default::default()
        }
    }

    #[test]
    fn every_schema_round_trips_and_rejects_the_others_where_shapes_differ() {
        for schema in Schema::ALL {
            let rlp = alloy_rlp::encode(sample(schema));
            let h = Header::decode(&rlp, schema).unwrap();
            assert_eq!(h.hash(), keccak256(&rlp));
            assert_eq!(h.fields(), &sample(schema));
            for other in Schema::ALL {
                let same_shape = other.header_field_count() == schema.header_field_count();
                assert_eq!(Header::decode(&rlp, other).is_ok(), same_shape, "{schema} bytes under {other}");
            }
        }
    }

    #[test]
    fn peek_reads_number_and_timestamp() {
        let rlp = alloy_rlp::encode(sample(Schema::Osaka));
        assert_eq!(peek_number_and_timestamp(&rlp).unwrap(), (26_165_481, 1_791_676_799));
    }

    #[test]
    fn from_fields_requires_exactly_the_schema_fields() {
        let mut h = sample(Schema::Osaka);
        assert!(Header::from_fields(h.clone(), Schema::Osaka).is_ok());
        let err = Header::from_fields(h.clone(), Schema::Cancun).unwrap_err();
        assert!(matches!(err, Error::UnauthenticatedFormat(_)), "{err}");
        h.slot_number = Some(1);
        let err = Header::from_fields(h, Schema::Osaka).unwrap_err();
        assert!(matches!(err, Error::UnauthenticatedFormat(_)), "{err}");
    }

    #[test]
    fn long_extra_data_is_rejected() {
        let mut h = sample(Schema::Osaka);
        h.extra_data = Bytes::from(vec![7u8; 33]);
        let mut rlp = Vec::new();
        h.encode(&mut rlp);
        assert!(matches!(Header::decode(&rlp, Schema::Osaka), Err(Error::UnauthenticatedFormat(_))));
        let linked = Header::decode_linked(&rlp, &Schedule::mainnet(), keccak256(&rlp)).unwrap_err();
        assert!(linked.is_unknown_format(), "{linked}");
    }

    #[test]
    fn raw_link_reads_parent_only() {
        let mut h = sample(Schema::Amsterdam);
        h.parent_hash = B256::repeat_byte(9);
        let rlp = alloy_rlp::encode(&h);
        let link = RawLink::from_rlp(&rlp).unwrap();
        assert_eq!(link, RawLink { hash: keccak256(&rlp), parent_hash: B256::repeat_byte(9) });
        let mut trailing = rlp.clone();
        trailing.push(0);
        let err = RawLink::from_rlp(&trailing).unwrap_err();
        assert!(matches!(err, Error::UnauthenticatedFormat(_)), "{err}");
    }
}
