//! A bounded, indexed proof for one immutable script or library chunk.
use super::*;
use crate::hash::{keccak256, Abi};

pub const WIDTH: usize = 3072;
pub const SCRIPT: u8 = 1;
pub const LIBRARY: u8 = 2;

pub fn fields() -> Fields {
    vec![
        ("kind", Ty::Uint(8)),
        ("size", Ty::Uint(32)),
        ("merkleRoot", Ty::BytesN(32)),
        ("index", Ty::Uint(16)),
        ("chunk", Ty::Bytes(WIDTH as u32)),
        ("proof", Ty::List(Box::new(Ty::BytesN(32)), 10)),
    ]
}

#[derive(Debug, PartialEq, Eq)]
pub struct Chunk {
    pub kind: u8,
    pub size: u32,
    pub merkle_root: B32,
    pub index: u16,
    pub bytes: Vec<u8>,
    pub proof: Vec<B32>,
}
pub fn parse(fields: &[Value]) -> Result<Chunk, Reject> {
    parse_with(fields, 24_576, 2_097_152)
}

pub fn parse_at(body: &Value, rules: &Rules) -> Result<Chunk, Reject> {
    if !rules.joint_19() || !rules.accepts_op(BLOB_PUT, 1) {
        return Err(Reject::new(codes::RULE_VERSION_NOT_ACCEPTED));
    }
    parse_with(body.as_struct().ok_or(Reject::new(codes::MALFORMED))?, rules.max_script_bytes, rules.max_library_bytes)
}

fn parse_with(fields: &[Value], script: u32, library: u32) -> Result<Chunk, Reject> {
    let [kind, size, root, index, bytes, proof] = fields else { return Err(Reject::new(codes::MALFORMED)) };
    let kind = kind.as_uint().filter(|v| matches!(*v, 1 | 2)).ok_or(Reject::field(codes::BAD_ENUM, 1, 0))? as u8;
    let limit = u128::from(if kind == SCRIPT { script } else { library });
    let size =
        size.as_uint().filter(|n| (1..=limit).contains(n)).ok_or(Reject::field(codes::FIELD_BOUND, 2, 0))? as u32;
    let merkle_root = word(root, 3, 0)?;
    let count = (size as usize).div_ceil(WIDTH);
    let index = index.as_uint().filter(|i| *i < count as u128).ok_or(Reject::field(codes::FIELD_BOUND, 4, 0))? as u16;
    let expected = WIDTH.min(size as usize - WIDTH * usize::from(index));
    let bytes =
        bytes.as_bytes().filter(|b| b.len() == expected).ok_or(Reject::field(codes::FIELD_RULE, 5, 0))?.to_vec();
    let depth = count.next_power_of_two().trailing_zeros() as usize;
    let siblings = proof.as_list().filter(|a| a.len() == depth).ok_or(Reject::field(codes::FIELD_RULE, 6, 0))?;
    let proof = siblings
        .iter()
        .enumerate()
        .map(|(i, v)| v.as_b32().ok_or(Reject::field(codes::FIELD_RULE, 6, i as u32 + 1)))
        .collect::<Result<_, _>>()?;
    Ok(Chunk { kind, size, merkle_root, index, bytes, proof })
}
fn node(left: &B32, right: &B32) -> B32 {
    Abi::tagged("6529.NftBlobNode.v1").bytes32(left).bytes32(right).hash()
}
fn leaf(index: u16, bytes: &[u8]) -> B32 {
    Abi::tagged("6529.NftBlobLeaf.v1").uint(index.into()).bytes32(&keccak256(bytes)).hash()
}
impl Chunk {
    pub fn count(&self) -> u16 {
        (self.size as usize).div_ceil(WIDTH) as u16
    }
    pub fn root(&self, currency: &B32) -> B32 {
        Abi::tagged("6529.NftBlob.v1")
            .bytes32(currency)
            .uint(self.kind.into())
            .uint(self.size.into())
            .bytes32(&self.merkle_root)
            .hash()
    }
    pub fn verified(&self) -> bool {
        let mut current = leaf(self.index, &self.bytes);
        let mut padding = ZERO32;
        for (level, sibling) in self.proof.iter().enumerate() {
            let pos = self.index >> level;
            if ((pos ^ 1) << level) >= self.count() && sibling != &padding {
                return false;
            }
            current = if pos & 1 == 0 { node(&current, sibling) } else { node(sibling, &current) };
            padding = node(&padding, &padding);
        }
        current == self.merkle_root
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nft_works_last_chunk_checks_length_index_depth_and_padding() {
        let mut args = vec![
            Value::Uint(1),
            Value::Uint(6145),
            Value::b32(&[2; 32]),
            Value::Uint(2),
            Value::Bytes(vec![3]),
            Value::List(vec![Value::b32(&ZERO32), Value::b32(&[1; 32])]),
        ];
        let mut c = parse(&args).unwrap();
        c.merkle_root = node(&[1; 32], &node(&leaf(2, &[3]), &ZERO32));
        assert!(c.verified());
        assert_eq!(
            c.root(&[7; 32]),
            [
                137, 194, 46, 39, 240, 170, 18, 132, 30, 133, 237, 5, 188, 122, 25, 249, 54, 83, 29, 15, 177, 180, 36,
                115, 17, 238, 42, 248, 253, 61, 3, 138
            ]
        );
        c.proof[0] = [5; 32];
        c.merkle_root = node(&[1; 32], &node(&leaf(2, &[3]), &[5; 32]));
        assert!(!c.verified());
        args[5] = Value::List(vec![]);
        assert_eq!(parse(&args), Err(Reject::field(codes::FIELD_RULE, 6, 0)));
        args[4] = Value::Bytes(vec![]);
        assert_eq!(parse(&args), Err(Reject::field(codes::FIELD_RULE, 5, 0)));
        args[3] = Value::Uint(3);
        assert_eq!(parse(&args), Err(Reject::field(codes::FIELD_BOUND, 4, 0)));
        args[1] = Value::Uint(24577);
        assert_eq!(parse(&args), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    }
}
