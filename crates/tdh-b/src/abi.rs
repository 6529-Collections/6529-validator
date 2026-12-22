//! P28 §1 and §2.7: `H(name, fields) = keccak256(abi.encode(TAG(name), fields))`.
//!
//! Only the Solidity ABI types P28 and P26 §10 use are supported: static
//! 32-byte words (`uintN`, `intN`, `address`, `bool`, `bytes32`) and dynamic
//! arrays of static words (`address[]`, `uint256[]`).

use crate::primitives::{keccak256, Address, B256};
use crate::u256::U256;

/// One `abi.encode` argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    /// A static type, encoded as one 32-byte word.
    Word(B256),
    /// A dynamic array `T[]` of a static type, each element one word.
    Array(Vec<B256>),
}

/// `uintN` for N <= 64, zero-extended.
pub fn uint(v: u64) -> Field {
    Field::Word(U256::from_u64(v).to_be_bytes())
}

/// `uint256`.
pub fn uint256(v: &U256) -> Field {
    Field::Word(v.to_be_bytes())
}

/// `intN`, sign-extended two's complement.
pub fn int(v: i64) -> Field {
    let fill = if v < 0 { 0xff } else { 0x00 };
    let mut w = [fill; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    Field::Word(w)
}

/// `address`.
pub fn address(a: &Address) -> Field {
    Field::Word(a.to_word())
}

/// `bool`.
pub fn boolean(b: bool) -> Field {
    uint(u64::from(b))
}

/// `bytes32`.
pub fn bytes32(b: &B256) -> Field {
    Field::Word(*b)
}

/// `address[]`.
pub fn address_array(list: &[Address]) -> Field {
    Field::Array(list.iter().map(Address::to_word).collect())
}

/// `uint256[]`.
pub fn uint256_array(list: &[U256]) -> Field {
    Field::Array(list.iter().map(U256::to_be_bytes).collect())
}

/// `abi.encode(fields...)`: heads in order, a dynamic field's head is the
/// byte offset of its tail from the start of the encoding, and tails follow
/// in field order as `length || elements`.
pub fn encode(fields: &[Field]) -> Vec<u8> {
    let head_len = 32 * fields.len();
    let mut head = Vec::with_capacity(head_len);
    let mut tail = Vec::new();
    for f in fields {
        match f {
            Field::Word(w) => head.extend_from_slice(w),
            Field::Array(items) => {
                let offset = (head_len + tail.len()) as u64;
                head.extend_from_slice(&U256::from_u64(offset).to_be_bytes());
                tail.extend_from_slice(&U256::from_u64(items.len() as u64).to_be_bytes());
                for w in items {
                    tail.extend_from_slice(w);
                }
            }
        }
    }
    head.extend_from_slice(&tail);
    head
}

/// `TAG(name) = keccak256(ASCII name)` (P28 §3.1).
pub fn tag(name: &str) -> B256 {
    keccak256(name.as_bytes())
}

/// `H(name, f1, ..., fk) = keccak256(abi.encode(TAG(name), f1, ..., fk))`.
pub fn h(name: &str, fields: &[Field]) -> B256 {
    let mut all = Vec::with_capacity(fields.len() + 1);
    all.push(Field::Word(tag(name)));
    all.extend_from_slice(fields);
    keccak256(&encode(&all))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_offsets() {
        let a = Address([0x11; 20]);
        let enc = encode(&[uint(7), address_array(&[a]), uint256_array(&[U256::from_u64(5), U256::from_u64(6)])]);
        // heads: 7, offset 96, offset 160; tails: [1, a], [2, 5, 6]
        assert_eq!(enc.len(), 32 * 8);
        assert_eq!(enc[63], 96);
        assert_eq!(enc[95], 160);
        assert_eq!(enc[127], 1);
        assert_eq!(&enc[140..160], &a.0);
        assert_eq!(enc[191], 2);
        assert_eq!(enc[255], 6);
    }

    #[test]
    fn signed_words() {
        let Field::Word(w) = int(-2588) else { panic!() };
        assert_eq!(&w[..30], &[0xff; 30]);
        assert_eq!(&w[30..], &(-2588i16).to_be_bytes());
    }
}
