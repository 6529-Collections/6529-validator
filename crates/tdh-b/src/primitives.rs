//! Byte-level primitives: hex, Keccak-256, 20-byte addresses and 32-byte words.

use core::fmt;
use tiny_keccak::{Hasher, Keccak};

/// A 32-byte value: a hash, a topic or an ABI word.
pub type B256 = [u8; 32];

/// The all-zero word.
pub const ZERO_B256: B256 = [0u8; 32];

/// Keccak-256 (the Ethereum variant, not SHA3-256).
pub fn keccak256(data: &[u8]) -> B256 {
    let mut k = Keccak::v256();
    k.update(data);
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

/// Keccak-256 over several byte strings, concatenated.
pub fn keccak256_concat(parts: &[&[u8]]) -> B256 {
    let mut k = Keccak::v256();
    for p in parts {
        k.update(p);
    }
    let mut out = [0u8; 32];
    k.finalize(&mut out);
    out
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hex with a `0x` prefix.
pub fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(2 + 2 * bytes.len());
    s.push_str("0x");
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parses hex with an optional `0x` prefix and an even number of digits.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        out.push(hex_digit(pair[0])? << 4 | hex_digit(pair[1])?);
    }
    Some(out)
}

/// Parses exactly 32 bytes of hex.
pub fn b256_from_hex(s: &str) -> Option<B256> {
    let v = from_hex(s)?;
    v.try_into().ok()
}

const fn const_hex_digit(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("invalid hex digit"),
    }
}

/// Compile-time parse of a `0x`-prefixed 32-byte hex constant.
pub(crate) const fn b256_const(s: &str) -> B256 {
    let b = s.as_bytes();
    assert!(b.len() == 66 && b[0] == b'0' && b[1] == b'x');
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (const_hex_digit(b[2 + 2 * i]) << 4) | const_hex_digit(b[3 + 2 * i]);
        i += 1;
    }
    out
}

/// A 20-byte Ethereum address, ordered as an unsigned 160-bit integer (P28 §2.4).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Address(pub [u8; 20]);

impl Address {
    /// `0x0000000000000000000000000000000000000000`.
    pub const ZERO: Address = Address([0u8; 20]);

    /// Compile-time parse of a `0x`-prefixed 40-digit constant.
    pub(crate) const fn from_const(s: &str) -> Address {
        let b = s.as_bytes();
        assert!(b.len() == 42 && b[0] == b'0' && b[1] == b'x');
        let mut out = [0u8; 20];
        let mut i = 0;
        while i < 20 {
            out[i] = (const_hex_digit(b[2 + 2 * i]) << 4) | const_hex_digit(b[3 + 2 * i]);
            i += 1;
        }
        Address(out)
    }

    /// Parses `0x` and 40 hex digits. All-lowercase and all-uppercase digits are
    /// accepted; mixed case must carry a valid EIP-55 checksum (P28 §2.4).
    pub fn from_hex(s: &str) -> Option<Address> {
        let digits = s.strip_prefix("0x")?;
        if digits.len() != 40 {
            return None;
        }
        let bytes: [u8; 20] = from_hex(digits)?.try_into().ok()?;
        let has_lower = digits.bytes().any(|c| c.is_ascii_lowercase());
        let has_upper = digits.bytes().any(|c| c.is_ascii_uppercase());
        if has_lower && has_upper {
            let lower = digits.to_ascii_lowercase();
            let h = keccak256(lower.as_bytes());
            for (i, c) in digits.bytes().enumerate() {
                if c.is_ascii_alphabetic() {
                    let nibble = if i % 2 == 0 { h[i / 2] >> 4 } else { h[i / 2] & 15 };
                    if (nibble >= 8) != c.is_ascii_uppercase() {
                        return None;
                    }
                }
            }
        }
        Some(Address(bytes))
    }

    /// Lowercase `0x` hex, P26's comparison form.
    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    /// The ABI word: 12 zero bytes, then the address.
    pub fn to_word(&self) -> B256 {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&self.0);
        w
    }

    /// Reads an address word; `None` unless its 12 high bytes are zero.
    pub fn from_word(w: &B256) -> Option<Address> {
        if w[..12].iter().any(|&b| b != 0) {
            return None;
        }
        let mut a = [0u8; 20];
        a.copy_from_slice(&w[12..]);
        Some(Address(a))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// `0x000000000000000000000000000000000000dead`.
pub const DEAD: Address = Address::from_const("0x000000000000000000000000000000000000dead");
