//! Addresses, collections and canonical transfers (P26 §1, §2, §3.2-§3.4).

use crate::bignum::U256;
use std::fmt;

/// A 20-byte Ethereum address. Ordering is byte order, which equals the
/// lowercase-hex order P26 §1 and §6.5 use.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub [u8; 20]);

/// `ZERO` (P26 §1).
pub const ZERO: Address = Address([0u8; 20]);
/// `DEAD = 0x...dead` (P26 §1).
pub const DEAD: Address = Address([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad]);

impl Address {
    /// Parse `0x` and 40 hex digits (either case; compared as bytes).
    pub fn parse(s: &str) -> Result<Self, String> {
        let b = parse_hex(s)?;
        if b.len() != 20 {
            return Err(format!("address {:?} is not 20 bytes", s));
        }
        let mut a = [0u8; 20];
        a.copy_from_slice(&b);
        Ok(Address(a))
    }

    /// An address from an ABI word. Non-zero upper bytes make the log
    /// malformed (P26 §3.2, §6.1).
    pub fn from_word(w: &[u8; 32]) -> Result<Self, String> {
        if w[..12].iter().any(|&b| b != 0) {
            return Err(format!("address word 0x{} has non-zero upper bytes", hex(w)));
        }
        let mut a = [0u8; 20];
        a.copy_from_slice(&w[12..]);
        Ok(Address(a))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex(&self.0))
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Lowercase hex without prefix.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Parse `0x`-prefixed hex bytes of even length.
pub fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let body = s.strip_prefix("0x").ok_or_else(|| format!("{:?} lacks the 0x prefix", s))?;
    if body.len() % 2 != 0 {
        return Err(format!("{:?} has an odd number of hex digits", s));
    }
    // `from_str_radix` would take a sign such as "+f" as a digit pair
    if !body.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{:?} is not hex", s));
    }
    (0..body.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&body[i..i + 2], 16).map_err(|_| format!("{:?} is not hex", s)))
        .collect()
}

/// Parse a 32-byte word (topic, transaction hash).
pub fn parse_word(s: &str) -> Result<[u8; 32], String> {
    let b = parse_hex(s)?;
    if b.len() != 32 {
        return Err(format!("{:?} is not 32 bytes", s));
    }
    let mut w = [0u8; 32];
    w.copy_from_slice(&b);
    Ok(w)
}

/// Parse a JSON-RPC hex quantity such as `0x1f4`.
pub fn parse_quantity(s: &str) -> Result<u64, String> {
    let body = s.strip_prefix("0x").ok_or_else(|| format!("{:?} lacks the 0x prefix", s))?;
    if body.is_empty() || !body.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{:?} is not a hex quantity", s));
    }
    u64::from_str_radix(body, 16).map_err(|_| format!("{:?} is not a hex quantity below 2^64", s))
}

/// The three eligible collections of P26 §2.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Collection {
    Memes,
    Gradients,
    NextGen,
}

impl Collection {
    pub fn name(&self) -> &'static str {
        match self {
            Collection::Memes => "memes",
            Collection::Gradients => "gradients",
            Collection::NextGen => "nextgen",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "memes" => Some(Collection::Memes),
            "gradients" => Some(Collection::Gradients),
            "nextgen" => Some(Collection::NextGen),
            _ => None,
        }
    }
}

/// `(contract, tokenId)`: an asset (P26 §5.1).
pub type TokenKey = (Collection, U256);

pub fn token_label(k: &TokenKey) -> String {
    format!("{}#{}", k.0.name(), k.1)
}

/// One decoded transfer (P26 §3.2):
/// `(block, txIndex, logIndex, batchPos, timestamp, txHash, contract,
/// tokenId, from, to, amount)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub block: u64,
    pub tx_index: u64,
    pub log_index: u64,
    pub batch_pos: u64,
    pub timestamp: u64,
    pub tx_hash: [u8; 32],
    pub collection: Collection,
    pub token: U256,
    pub from: Address,
    pub to: Address,
    /// `uint256` on chain; an amount of `2^64` or more makes the log
    /// malformed (P26 §3.2).
    pub amount: u128,
}

impl Transfer {
    /// The canonical order key `(block, txIndex, logIndex, batchPos)` (§3.3).
    pub fn order_key(&self) -> (u64, u64, u64, u64) {
        (self.block, self.tx_index, self.log_index, self.batch_pos)
    }

    pub fn token_key(&self) -> TokenKey {
        (self.collection, self.token)
    }
}
