//! EIP-712 for the fixed types this client signs and verifies: each struct's
//! type string is a constant and its members are encoded to 32-byte words by
//! the helpers below. Mirrors 6529validator's `keys::eip712` encoding.

use crate::eth::keccak256;
use crate::{Address, B32};

/// A `string` or `bytes` member: keccak256 of its bytes.
pub fn word_dynamic(contents: &[u8]) -> B32 {
    keccak256(contents)
}

/// A `uint<N>` member up to 64 bits, big-endian in 32 bytes.
pub fn word_u64(v: u64) -> B32 {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// An `address` member, left-padded.
pub fn word_address(a: &Address) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// A `string[]` member: keccak256 of the concatenated keccak256 of each.
pub fn word_string_array(items: &[String]) -> B32 {
    let mut buf = Vec::with_capacity(32 * items.len());
    for s in items {
        buf.extend_from_slice(&keccak256(s.as_bytes()));
    }
    keccak256(&buf)
}

/// A `uint<N>[]` member (N up to 64): keccak256 of the concatenated
/// 32-byte words, as viem and ethers encode it.
pub fn word_uint_array(items: &[u64]) -> B32 {
    let mut buf = Vec::with_capacity(32 * items.len());
    for v in items {
        buf.extend_from_slice(&word_u64(*v));
    }
    keccak256(&buf)
}

/// `hashStruct = keccak256(typeHash || words)`.
pub fn hash_struct(type_string: &str, words: &[B32]) -> B32 {
    let mut buf = Vec::with_capacity(32 * (words.len() + 1));
    buf.extend_from_slice(&keccak256(type_string.as_bytes()));
    for w in words {
        buf.extend_from_slice(w);
    }
    keccak256(&buf)
}

/// The domain separator of `EIP712Domain(string name,string version,bytes32 salt)`,
/// the only domain shape 6529's off-chain messages use.
pub fn domain_name_version_salt(name: &str, version: &str, salt: &B32) -> B32 {
    hash_struct(
        "EIP712Domain(string name,string version,bytes32 salt)",
        &[word_dynamic(name.as_bytes()), word_dynamic(version.as_bytes()), *salt],
    )
}

/// The digest a wallet or key signs: `keccak256(0x1901 || domain || struct)`.
pub fn digest(domain_separator: &B32, struct_hash: &B32) -> B32 {
    let mut buf = [0u8; 66];
    buf[0] = 0x19;
    buf[1] = 0x01;
    buf[2..34].copy_from_slice(domain_separator);
    buf[34..].copy_from_slice(struct_hash);
    keccak256(&buf)
}

/// keccak256("6529 Network pre-genesis interim 1"): the salt of every
/// interim (pre-genesis) 6529 domain, shared by events and grants.
pub fn interim_salt() -> B32 {
    keccak256(b"6529 Network pre-genesis interim 1")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    /// EIP-712's own "Mail" example, encoded with these helpers.
    #[test]
    fn eip712_mail_example() {
        let person = "Person(string name,address wallet)";
        let mail = "Mail(Person from,Person to,string contents)Person(string name,address wallet)";
        let addr = |s: &str| crate::eth::parse_address(s).unwrap();
        let from = hash_struct(
            person,
            &[word_dynamic(b"Cow"), word_address(&addr("0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826"))],
        );
        let to = hash_struct(
            person,
            &[word_dynamic(b"Bob"), word_address(&addr("0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB"))],
        );
        let mail_hash = hash_struct(mail, &[from, to, word_dynamic(b"Hello, Bob!")]);
        let mut chain_id = [0u8; 32];
        chain_id[31] = 1;
        let domain = hash_struct(
            "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
            &[
                word_dynamic(b"Ether Mail"),
                word_dynamic(b"1"),
                chain_id,
                word_address(&addr("0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC")),
            ],
        );
        assert_eq!(hex::encode(&domain), "f2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
        assert_eq!(
            hex::encode(&digest(&domain, &mail_hash)),
            "be609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2"
        );
    }

    #[test]
    fn interim_salt_matches_the_web() {
        // lib/device-signing/app-grant.ts APP_GRANT_DOMAIN.salt
        assert_eq!(
            hex::encode_0x(&interim_salt()),
            "0x4887f15a22b96f574a9f835b87e01e293dc7587acbfc13b5f224b89cd2d8c8aa"
        );
    }
}
