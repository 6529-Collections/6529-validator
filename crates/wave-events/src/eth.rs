//! Ethereum primitives: keccak256, EIP-191 `personal_sign` hashing,
//! addresses (EIP-55) and secp256k1 public-key recovery.
//!
//! Recovery only: private keys and signing live in the signer crate.

use crate::{Address, B32, hex};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use tiny_keccak::{Hasher, Keccak};

/// `keccak256(data)`.
pub fn keccak256(data: &[u8]) -> B32 {
    let mut h = Keccak::v256();
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// The EIP-191 version 0x45 hash that `personal_sign` signs:
/// `keccak256("\x19Ethereum Signed Message:\n" || len || message)`.
pub fn eip191_hash(message: &[u8]) -> B32 {
    let mut buf = Vec::with_capacity(32 + message.len());
    buf.extend_from_slice(b"\x19Ethereum Signed Message:\n");
    buf.extend_from_slice(message.len().to_string().as_bytes());
    buf.extend_from_slice(message);
    keccak256(&buf)
}

/// The address of a public key: the last 20 bytes of keccak256 of the
/// uncompressed point without its 0x04 tag.
pub fn address_of(key: &VerifyingKey) -> Address {
    let point = key.to_encoded_point(false);
    let h = keccak256(&point.as_bytes()[1..]);
    let mut out = [0u8; 20];
    out.copy_from_slice(&h[12..]);
    out
}

/// EIP-55 mixed-case form.
pub fn checksum(address: &Address) -> String {
    let lower = hex::encode(address);
    let h = keccak256(lower.as_bytes());
    let mut s = String::with_capacity(42);
    s.push_str("0x");
    for (i, c) in lower.chars().enumerate() {
        let nib = (h[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 0x0f;
        s.push(if c.is_ascii_alphabetic() && nib >= 8 { c.to_ascii_uppercase() } else { c });
    }
    s
}

/// Lower-case `0x` form, the form 6529.io stores.
pub fn lower(address: &Address) -> String {
    hex::encode_0x(address)
}

/// Parses `0x` + 40 hex digits of any case. The checksum is not enforced:
/// callers compare addresses, they do not type them.
pub fn parse_address(s: &str) -> Option<Address> {
    if s.len() != 42 {
        return None;
    }
    hex::decode_fixed::<20>(s)
}

/// Splits a 65-byte `r || s || v` signature, accepting `v` as 0/1 or 27/28.
fn split_signature(sig: &[u8]) -> Option<(Signature, RecoveryId)> {
    if sig.len() != 65 {
        return None;
    }
    let v = match sig[64] {
        0 | 1 => sig[64],
        27 | 28 => sig[64] - 27,
        _ => return None,
    };
    let signature = Signature::from_slice(&sig[..64]).ok()?;
    Some((signature, RecoveryId::from_byte(v)?))
}

/// The address that signed `digest` with a 65-byte signature, or `None`.
/// High-`s` signatures are rejected (EIP-2), as wallets never produce them.
pub fn recover_prehash(digest: &B32, sig: &[u8]) -> Option<Address> {
    let (signature, recid) = split_signature(sig)?;
    // k256 0.13: `normalize_s` is `Some` only for a high `s`.
    if signature.normalize_s().is_some() {
        return None;
    }
    let key = VerifyingKey::recover_from_prehash(digest, &signature, recid).ok()?;
    Some(address_of(&key))
}

/// The address that `personal_sign`ed `message`, or `None`.
pub fn recover_personal(message: &[u8], sig: &[u8]) -> Option<Address> {
    recover_prehash(&eip191_hash(message), sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keccak_of_empty() {
        assert_eq!(hex::encode(&keccak256(b"")), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
    }

    #[test]
    fn eip55_vectors() {
        // From EIP-55.
        for a in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        ] {
            assert_eq!(checksum(&parse_address(a).unwrap()), a);
        }
    }

    #[test]
    fn eip191_prefix() {
        // keccak256("\x19Ethereum Signed Message:\n5hello"), as viem's hashMessage("hello").
        assert_eq!(
            hex::encode(&eip191_hash(b"hello")),
            "50b2c43fd39106bafbba0da34fc430e1f91e3c96ea2acee2bc34119f92b37750"
        );
    }

    #[test]
    fn rejects_malformed_signatures() {
        let d = [7u8; 32];
        assert!(recover_prehash(&d, &[0u8; 64]).is_none());
        let mut sig = [1u8; 65];
        sig[64] = 29;
        assert!(recover_prehash(&d, &sig).is_none());
    }
}
