//! Fixed-width Ethereum values.

/// A 32-byte hash or root.
pub type Hash32 = [u8; 32];

/// A 20-byte account address.
pub type Address = [u8; 20];

/// A 2,048-bit log bloom, as the yellow paper defines it (section 4.3.1).
pub type Bloom = [u8; 256];

/// An unsigned 256-bit integer, held big-endian. Only what verification needs:
/// exact comparison and the minimal big-endian form that RLP encodes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct U256([u8; 32]);

impl U256 {
    /// Zero.
    pub const ZERO: U256 = U256([0; 32]);

    /// From 32 big-endian bytes.
    pub const fn from_be_bytes(bytes: [u8; 32]) -> U256 {
        U256(bytes)
    }

    /// From at most 32 big-endian bytes; leading zeros are allowed here.
    pub fn from_be_slice(bytes: &[u8]) -> Option<U256> {
        if bytes.len() > 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out[32 - bytes.len()..].copy_from_slice(bytes);
        Some(U256(out))
    }

    /// From a `u64`.
    pub fn from_u64(v: u64) -> U256 {
        let mut out = [0u8; 32];
        out[24..].copy_from_slice(&v.to_be_bytes());
        U256(out)
    }

    /// The 32 big-endian bytes.
    pub const fn to_be_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The big-endian bytes without leading zeros; empty for zero. This is
    /// the payload RLP encodes for an integer.
    pub fn minimal_be(&self) -> &[u8] {
        let first = self.0.iter().position(|&b| b != 0).unwrap_or(32);
        &self.0[first..]
    }

    /// Whether the value is zero.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 32]
    }

    /// The value as `u64`, if it fits.
    pub fn to_u64(&self) -> Option<u64> {
        if self.0[..24].iter().any(|&b| b != 0) {
            return None;
        }
        Some(u64::from_be_bytes(self.0[24..].try_into().expect("8 bytes")))
    }
}

impl std::fmt::Debug for U256 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "U256({self})")
    }
}

impl std::fmt::Display for U256 {
    /// Hex quantity form, as JSON-RPC writes it: `0x0`, `0x1f`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let m = self.minimal_be();
        if m.is_empty() {
            return f.write_str("0x0");
        }
        write!(f, "0x{:x}", m[0])?;
        for b in &m[1..] {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_form() {
        assert_eq!(U256::ZERO.minimal_be(), &[] as &[u8]);
        assert_eq!(U256::from_u64(0x0102).minimal_be(), &[1, 2]);
        assert_eq!(U256::from_be_slice(&[0, 0, 7]).unwrap(), U256::from_u64(7));
        assert!(U256::from_be_slice(&[0; 33]).is_none());
        assert_eq!(U256::from_u64(u64::MAX).to_u64(), Some(u64::MAX));
        let mut big = [0u8; 32];
        big[0] = 1;
        assert_eq!(U256::from_be_bytes(big).to_u64(), None);
        assert_eq!(U256::from_u64(0xabc).to_string(), "0xabc");
        assert_eq!(U256::ZERO.to_string(), "0x0");
    }
}
