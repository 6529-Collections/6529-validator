//! Block v1, SignedBlockHeader v1, BlockBody v1 and BlockContext (CHAIN-SPEC 2.2, 2.4, 2.5).
//!
//! ```text
//! Block v1             = uint16 0x4103 || uint16 1 || SignedBlockHeader || BlockBody
//! SignedBlockHeader v1 = uint16 0x4101 || uint16 1 || the 14 fields of 2.2
//! BlockBody v1         = uint16 0x4102 || uint16 bodyEncoding (1)
//!                        || uint32 sectionCount || Section ...
//! Section              = uint16 sectionId || uint32 itemCount || Item ...
//! Item                 = uint32 length || the item's CE bytes
//! BlockContext         = (uint64 slot, uint64 timeMs, uint64 epoch, uint32 cycleDay,
//!                         uint32 ruleVersion, bytes32 parentRoot,
//!                         bytes32 proposerKeyId, bytes32 randaoMix)
//! ```
//!
//! Decoding is strict: one byte string for each value, so encoding what was
//! decoded gives back the same bytes. A body is split into sections and
//! items by its length prefixes before any item is decoded, so a node can
//! cap a body first (2.4). What an item holds is checked elsewhere: a TXS
//! item by the copy check (`copy`), every other item by the container rules
//! (`validity`).
//!
//! Decoding never allocates by a count the bytes carry: every section and
//! item costs input bytes, so the work stays bounded by the input's size.

use chain_tx::hash::{keccak256, B32};
use chain_tx::schema::Reader;

/// The header's codec is chain-tx's, the one copy chain-exec's fault
/// evidence reads too, and so are the schema IDs of the header, the
/// BlockBody (0x4102) and the Block (0x4103).
pub use chain_tx::block::{
    encode_resources, HeaderError, ResourceUse, SignedBlockHeader, HEADER_VERSION, SCHEMA_BLOCK, SCHEMA_BLOCK_BODY,
    SCHEMA_SIGNED_BLOCK_HEADER as SCHEMA_HEADER,
};

/// The one body encoding rule version 1 defines (2.4, header field 12).
pub const BODY_ENCODING: u16 = 1;
/// The Block's version (2.4).
pub const BLOCK_VERSION: u16 = 1;

/// The body sections (2.4). 1 to 6 are open in rule version 1 under their
/// `sectionCap`. Sections 7 to 12 are reserved on the first chain.
/// The registered storage profile opens STORE_ATTACHMENT at 13.
pub const SEC_CONTEXT: u16 = 1;
pub const SEC_SYSTEM: u16 = 2;
pub const SEC_VOTES: u16 = 3;
pub const SEC_AUTH: u16 = 4;
pub const SEC_FAULTS: u16 = 5;
pub const SEC_TXS: u16 = 6;

/// BlockContext's length in CE (2.5).
pub const CONTEXT_LEN: usize = 128;

/// A BlockBody with no section: schema ID, encoding and section count.
pub const EMPTY_BODY_LEN: usize = 8;

/// Why bytes are not a Block, a header, a body or a BlockContext. Each is
/// 2.8's copy check step 1 failing: a bad copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The Block's schema is not (0x4103, 1).
    BlockSchema,
    /// The header's schema is not (0x4101, 1).
    HeaderSchema,
    /// Field 13 lists more than 8 resources (2.2).
    TooManyResources,
    /// The body's schema is not 0x4102.
    BodySchema,
    /// The body's own encoding field differs from header field 12.
    BodyEncodingMismatch,
    /// The body's encoding is not one rule version 1 defines (only 1 is).
    BodyEncoding,
    /// The bytes end inside a value.
    Truncated,
    /// Bytes are left after the value: after the last section of a body, or
    /// past a BlockContext's 128 bytes.
    TrailingBytes,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            DecodeError::BlockSchema => "the block's schema is not 0x4103 version 1",
            DecodeError::HeaderSchema => "the header's schema is not 0x4101 version 1",
            DecodeError::TooManyResources => "header field 13 lists more than 8 resources",
            DecodeError::BodySchema => "the body's schema is not 0x4102",
            DecodeError::BodyEncodingMismatch => "the body's encoding differs from header field 12",
            DecodeError::BodyEncoding => "the body's encoding is not 1",
            DecodeError::Truncated => "the bytes end inside a value",
            DecodeError::TrailingBytes => "bytes after the end of the value",
        })
    }
}

impl std::error::Error for DecodeError {}

impl From<HeaderError> for DecodeError {
    fn from(e: HeaderError) -> DecodeError {
        match e {
            HeaderError::Schema => DecodeError::HeaderSchema,
            HeaderError::TooManyResources => DecodeError::TooManyResources,
            HeaderError::Truncated => DecodeError::Truncated,
            HeaderError::TrailingBytes => DecodeError::TrailingBytes,
        }
    }
}

/// Reader's one failure here: the bytes end inside a value.
fn short(_: u16) -> DecodeError {
    DecodeError::Truncated
}

/// A body section: its id and its items' bytes, in order, each an item's
/// CE value without its length prefix.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Section {
    pub id: u16,
    pub items: Vec<Vec<u8>>,
}

impl Section {
    /// The sum of its items' lengths, prefixes not counted: what
    /// `maxBytes` caps (2.4).
    pub fn item_bytes(&self) -> u64 {
        self.items.iter().map(|i| i.len() as u64).sum()
    }
}

/// BlockBody v1 in encoding 1 (2.4): its sections in the order carried.
/// Whether they are in order, open and within their caps is the container
/// rules' (`validity::check_body`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockBody {
    pub sections: Vec<Section>,
}

impl BlockBody {
    /// The first section with this id.
    pub fn section(&self, id: u16) -> Option<&Section> {
        self.sections.iter().find(|s| s.id == id)
    }

    /// Its length in CE: what header field 11 counts.
    pub fn encoded_len(&self) -> usize {
        EMPTY_BODY_LEN
            + self.sections.iter().map(|s| 6 + s.items.iter().map(|i| 4 + i.len()).sum::<usize>()).sum::<usize>()
    }

    /// Its CE bytes, schema header included.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode_into(&mut out);
        out
    }

    /// Appends its CE bytes to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&SCHEMA_BLOCK_BODY.to_be_bytes());
        out.extend_from_slice(&BODY_ENCODING.to_be_bytes());
        out.extend_from_slice(&(self.sections.len() as u32).to_be_bytes());
        for s in &self.sections {
            out.extend_from_slice(&s.id.to_be_bytes());
            out.extend_from_slice(&(s.items.len() as u32).to_be_bytes());
            for i in &s.items {
                out.extend_from_slice(&(i.len() as u32).to_be_bytes());
                out.extend_from_slice(i);
            }
        }
    }

    /// A body from bytes that hold it and nothing more, in encoding 1.
    pub fn decode(bytes: &[u8]) -> Result<BlockBody, DecodeError> {
        let mut r = Reader::new(bytes);
        let encoding = BlockBody::read_schema(&mut r)?;
        BlockBody::read_sections(&mut r, encoding)
    }

    /// The schema ID, which must be 0x4102, and the encoding field.
    fn read_schema(r: &mut Reader<'_>) -> Result<u16, DecodeError> {
        if r.u16().map_err(short)? != SCHEMA_BLOCK_BODY {
            return Err(DecodeError::BodySchema);
        }
        r.u16().map_err(short)
    }

    /// The sections after the schema header, in `encoding`, with nothing
    /// after the last.
    fn read_sections(r: &mut Reader<'_>, encoding: u16) -> Result<BlockBody, DecodeError> {
        if encoding != BODY_ENCODING {
            return Err(DecodeError::BodyEncoding);
        }
        let count = r.u32().map_err(short)?;
        // A section takes at least 6 bytes and an item at least 4, so no
        // vector grows past what the input can fill.
        let mut sections = Vec::with_capacity((count as usize).min(r.remaining() / 6));
        for _ in 0..count {
            let id = r.u16().map_err(short)?;
            let n = r.u32().map_err(short)?;
            let mut items = Vec::with_capacity((n as usize).min(r.remaining() / 4));
            for _ in 0..n {
                let len = r.u32().map_err(short)?;
                items.push(r.take(len as usize).map_err(short)?.to_vec());
            }
            sections.push(Section { id, items });
        }
        r.finish().map_err(|_| DecodeError::TrailingBytes)?;
        Ok(BlockBody { sections })
    }
}

/// Block v1 (2.4): a header and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub header: SignedBlockHeader,
    pub body: BlockBody,
}

impl Block {
    /// Its length in CE: what `blockMaxBytes` caps.
    pub fn encoded_len(&self) -> usize {
        4 + self.header.encoded_len() + self.body.encoded_len()
    }

    /// Its CE bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        out.extend_from_slice(&SCHEMA_BLOCK.to_be_bytes());
        out.extend_from_slice(&BLOCK_VERSION.to_be_bytes());
        self.header.encode_into(&mut out);
        self.body.encode_into(&mut out);
        out
    }

    /// 2.8's copy check step 1, less the signature, which `copy` checks
    /// with step 4: the Block and its header decode; the body's schema is
    /// 0x4102 with its encoding equal to header field 12; its sections,
    /// counts and item lengths decode, with nothing after the last section.
    /// An item's own bytes are not read here.
    pub fn decode(bytes: &[u8]) -> Result<Block, DecodeError> {
        let mut r = Reader::new(bytes);
        if (r.u16().map_err(short)?, r.u16().map_err(short)?) != (SCHEMA_BLOCK, BLOCK_VERSION) {
            return Err(DecodeError::BlockSchema);
        }
        let header = SignedBlockHeader::read(&mut r).map_err(DecodeError::from)?;
        let encoding = BlockBody::read_schema(&mut r)?;
        if encoding != header.body_encoding {
            return Err(DecodeError::BodyEncodingMismatch);
        }
        let body = BlockBody::read_sections(&mut r, encoding)?;
        Ok(Block { header, body })
    }
}

/// BlockContext (2.5), the block's first item: what execution and a later
/// proof read of the block's slot, time and randomness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BlockContext {
    pub slot: u64,
    pub time_ms: u64,
    pub epoch: u64,
    pub cycle_day: u32,
    pub rule_version: u32,
    pub parent_root: B32,
    pub proposer_key_id: B32,
    pub randao_mix: B32,
}

impl BlockContext {
    /// Its 128 CE bytes.
    pub fn encode(&self) -> [u8; CONTEXT_LEN] {
        let mut out = [0u8; CONTEXT_LEN];
        out[0..8].copy_from_slice(&self.slot.to_be_bytes());
        out[8..16].copy_from_slice(&self.time_ms.to_be_bytes());
        out[16..24].copy_from_slice(&self.epoch.to_be_bytes());
        out[24..28].copy_from_slice(&self.cycle_day.to_be_bytes());
        out[28..32].copy_from_slice(&self.rule_version.to_be_bytes());
        out[32..64].copy_from_slice(&self.parent_root);
        out[64..96].copy_from_slice(&self.proposer_key_id);
        out[96..128].copy_from_slice(&self.randao_mix);
        out
    }

    /// A context from an item that holds exactly one.
    pub fn decode(bytes: &[u8]) -> Result<BlockContext, DecodeError> {
        let mut r = Reader::new(bytes);
        let c = BlockContext {
            slot: r.u64().map_err(short)?,
            time_ms: r.u64().map_err(short)?,
            epoch: r.u64().map_err(short)?,
            cycle_day: r.u32().map_err(short)?,
            rule_version: r.u32().map_err(short)?,
            parent_root: r.b32().map_err(short)?,
            proposer_key_id: r.b32().map_err(short)?,
            randao_mix: r.b32().map_err(short)?,
        };
        r.finish().map_err(|_| DecodeError::TrailingBytes)?;
        Ok(c)
    }

    /// `contextHash = keccak256(CE(BlockContext))`, which the block's
    /// transaction history leaf takes (2.5, 2.6).
    pub fn hash(&self) -> B32 {
        keccak256(&self.encode())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(resources: usize) -> SignedBlockHeader {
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
            body_bytes: 8,
            body_encoding: 1,
            resources: (0..resources).map(|i| ResourceUse { resource: i as u8 + 1, used: 9, base_fee: 10 }).collect(),
            signature: [11; 96],
        }
    }

    #[test]
    fn a_header_with_two_resources_is_468_bytes() {
        // 2.2: "With two resources the header is 468 bytes."
        let h = header(2);
        assert_eq!(h.encode().len(), 468);
        assert_eq!(h.encoded_len(), 468);
        assert_eq!(SignedBlockHeader::decode(&h.encode()), Ok(h));
    }

    /// chain-tx's header decoding, its refusals as the copy check's.
    fn decode_header(b: &[u8]) -> Result<SignedBlockHeader, DecodeError> {
        SignedBlockHeader::decode(b).map_err(DecodeError::from)
    }

    #[test]
    fn field_13_holds_at_most_8_resources() {
        // 2.2 field 13: list<ResourceUse>, at most 8.
        let h = header(8);
        assert_eq!(decode_header(&h.encode()), Ok(h));
        assert_eq!(decode_header(&header(9).encode()), Err(DecodeError::TooManyResources));
    }

    #[test]
    fn a_header_refuses_another_schema_and_trailing_bytes() {
        let mut b = header(2).encode();
        b[1] = 0x02;
        assert_eq!(decode_header(&b), Err(DecodeError::HeaderSchema));
        let mut b = header(2).encode();
        b[3] = 2;
        assert_eq!(decode_header(&b), Err(DecodeError::HeaderSchema));
        let mut b = header(2).encode();
        b.push(0);
        assert_eq!(decode_header(&b), Err(DecodeError::TrailingBytes));
        let b = header(2).encode();
        for n in 0..b.len() {
            assert!(decode_header(&b[..n]).is_err(), "{n}");
        }
    }

    fn body() -> BlockBody {
        BlockBody {
            sections: vec![
                Section { id: SEC_CONTEXT, items: vec![vec![0x11; CONTEXT_LEN]] },
                Section { id: SEC_TXS, items: vec![vec![1, 2, 3], vec![], vec![4]] },
            ],
        }
    }

    #[test]
    fn a_body_frames_its_sections_and_items() {
        // 2.4: sectionCount, then each section's id, item count and items,
        // each behind its uint32 length.
        let b = body();
        let bytes = b.encode();
        assert_eq!(bytes.len(), b.encoded_len());
        assert_eq!(&bytes[..8], &[0x41, 0x02, 0, 1, 0, 0, 0, 2]);
        assert_eq!(&bytes[8..18], &[0, 1, 0, 0, 0, 1, 0, 0, 0, 128]);
        assert_eq!(BlockBody::decode(&bytes), Ok(b.clone()));
        assert_eq!(b.section(SEC_TXS).map(Section::item_bytes), Some(4));
        // The anchor's empty body is 8 bytes (2.7).
        assert_eq!(BlockBody::default().encode(), vec![0x41, 0x02, 0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn a_body_refuses_bytes_after_its_last_section() {
        // 2.8 copy step 1: "with nothing after the last section".
        let mut bytes = body().encode();
        bytes.push(0);
        assert_eq!(BlockBody::decode(&bytes), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn a_body_refuses_another_schema_or_encoding() {
        let mut bytes = body().encode();
        bytes[0] = 0x40;
        assert_eq!(BlockBody::decode(&bytes), Err(DecodeError::BodySchema));
        let mut bytes = body().encode();
        bytes[3] = 2;
        assert_eq!(BlockBody::decode(&bytes), Err(DecodeError::BodyEncoding));
    }

    #[test]
    fn an_item_length_past_the_end_is_refused() {
        // An item must fit inside the body; a count or length that runs
        // past the end is a bad copy, however large.
        let bytes = body().encode();
        for n in 0..bytes.len() {
            assert!(BlockBody::decode(&bytes[..n]).is_err(), "{n}");
        }
        let mut huge = vec![0x41, 0x02, 0, 1, 0xff, 0xff, 0xff, 0xff];
        assert_eq!(BlockBody::decode(&huge), Err(DecodeError::Truncated));
        huge.extend_from_slice(&[0, 6, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(BlockBody::decode(&huge), Err(DecodeError::Truncated));
    }

    #[test]
    fn a_block_matches_its_body_encoding_to_field_12() {
        // 2.8 copy step 1: the body's encoding equals header field 12.
        let block = Block { header: header(2), body: body() };
        let bytes = block.encode();
        assert_eq!(bytes.len(), block.encoded_len());
        assert_eq!(Block::decode(&bytes), Ok(block.clone()));
        let at = 4 + block.header.encoded_len() + 3;
        let mut changed = bytes.clone();
        changed[at] = 2;
        assert_eq!(Block::decode(&changed), Err(DecodeError::BodyEncodingMismatch));
        // A header and body that agree on an encoding rule version 1 does
        // not define: no body can be framed.
        let mut both = Block { header: SignedBlockHeader { body_encoding: 2, ..header(2) }, body: body() }.encode();
        both[at] = 2;
        assert_eq!(Block::decode(&both), Err(DecodeError::BodyEncoding));
        let mut b = bytes.clone();
        b[0] = 0x41;
        b[1] = 0x01;
        assert_eq!(Block::decode(&b), Err(DecodeError::BlockSchema));
    }

    #[test]
    fn a_context_is_128_bytes_exactly() {
        // 2.5: 128 bytes; an item must decode to exactly its length (2.4).
        let c = BlockContext {
            slot: 121,
            time_ms: 1_794_445_230_000,
            epoch: 15,
            cycle_day: 20_769,
            rule_version: 1,
            parent_root: [1; 32],
            proposer_key_id: [2; 32],
            randao_mix: [3; 32],
        };
        let b = c.encode();
        assert_eq!(BlockContext::decode(&b), Ok(c));
        assert_eq!(c.hash(), keccak256(&b));
        assert_eq!(BlockContext::decode(&b[..127]), Err(DecodeError::Truncated));
        let mut long = b.to_vec();
        long.push(0);
        assert_eq!(BlockContext::decode(&long), Err(DecodeError::TrailingBytes));
    }
}
