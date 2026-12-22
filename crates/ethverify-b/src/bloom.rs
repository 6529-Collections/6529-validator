//! Log blooms (yellow paper §4.3.1) and the rules for when a header's bloom
//! is evidence: P27 §4.5, as P53 §4.6 tightens it (draft A).
//!
//! A log adds its address and each topic. An item sets three of the 2,048
//! bits: for k in 0, 2, 4, bit `(h[k] * 256 + h[k + 1]) mod 2048` of
//! h = keccak256(item), counting from the least significant bit of the bloom
//! read as a big-endian number. A bloom has no false negatives, so where the
//! fork defines it, a bloom that lacks an address proves the block holds no
//! log of that address. It is never evidence of presence, and only a
//! verified header's bloom is evidence of anything.
//!
//! A bloom of 256 zero bytes is never evidence of absence, whatever the
//! block's gas (P53 §4.6, and §11.2's checked reads): such a block
//! gives its receipts, an empty list for a block with no transaction, and
//! the receipt trie proves the same absence. This is stricter than P27 §4.5
//! rule 4, which accepted a zero bloom on a block of at most
//! `ZERO_BLOOM_GAS`; no threshold is needed, and none is kept.

use crate::error::Error;
use crate::fork::BloomRule;
use crate::header::VerifiedHeader;
use crate::keccak::keccak256;
use crate::receipt::{Log, Receipt};
use crate::types::{Address, Bloom};

fn bits(item: &[u8]) -> [(usize, u8); 3] {
    let h = keccak256(item);
    [0, 2, 4].map(|k| {
        let bit = ((usize::from(h[k]) << 8) | usize::from(h[k + 1])) & 0x7ff;
        (255 - bit / 8, 1u8 << (bit % 8))
    })
}

/// Adds `item` (an address or a topic) to `bloom`.
pub fn bloom_add(bloom: &mut Bloom, item: &[u8]) {
    for (byte, mask) in bits(item) {
        bloom[byte] |= mask;
    }
}

/// Whether `bloom` may contain `item`. A bloom that is not 256 bytes contains
/// nothing that can be tested, and returns `true`: it never shows absence.
pub fn bloom_contains(bloom: &[u8], item: &[u8]) -> bool {
    if bloom.len() != 256 {
        return true;
    }
    bits(item).iter().all(|&(byte, mask)| bloom[byte] & mask != 0)
}

/// The bloom of a sequence of logs: each address and topic added.
pub fn logs_bloom<'a, I: IntoIterator<Item = &'a Log>>(logs: I) -> Bloom {
    let mut bloom = [0u8; 256];
    for log in logs {
        bloom_add(&mut bloom, &log.address);
        for topic in &log.topics {
            bloom_add(&mut bloom, topic);
        }
    }
    bloom
}

/// The rule of `bloom_usable` on its inputs.
fn usable(rule: BloomRule, bloom: &[u8]) -> bool {
    rule == BloomRule::Defined && bloom.len() == 256 && bloom.iter().any(|&b| b != 0)
}

/// `bloom_usable` (P27 §4.5, P53 §4.6): the fork defines blooms, and the
/// header's bloom is exactly 256 bytes and not all zero.
pub fn bloom_usable(h: &VerifiedHeader) -> bool {
    usable(h.schema().bloom, &h.header().logs_bloom)
}

/// Whether the verified header's bloom proves that the block holds no log
/// emitted by any of `addresses`: the bloom is usable and matches none of
/// them. Then the bloom is the block's evidence, and only it (P53 §4.6:
/// [`crate::block_logs`] refuses receipts for such a block). When this is
/// `false` the block's receipts must be read.
pub fn bloom_proves_absence(h: &VerifiedHeader, addresses: &[Address]) -> bool {
    bloom_usable(h) && !addresses.iter().any(|a| bloom_contains(&h.header().logs_bloom, a))
}

/// P27 §4.5 `bloom_consistent`, for receipts already checked against the
/// header's `receiptsRoot`: under a DEFINED rule, the bloom of all their logs
/// must equal the header's. Both sides are authenticated, so a difference is
/// a schema error: [`Error::BloomMismatch`], UNKNOWN_FORMAT. Crate-private:
/// only [`crate::verify_receipts`] knows the receipts are authenticated.
pub(crate) fn check_bloom_consistent(h: &VerifiedHeader, receipts: &[Receipt]) -> Result<(), Error> {
    if h.schema().bloom != BloomRule::Defined {
        return Ok(());
    }
    let computed = logs_bloom(receipts.iter().flat_map(|r| r.logs.iter()));
    if h.header().logs_bloom.as_slice() != computed.as_slice() {
        return Err(Error::BloomMismatch { number: h.number() });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_bits_per_item() {
        let mut bloom = [0u8; 256];
        bloom_add(&mut bloom, b"item");
        let set: u32 = bloom.iter().map(|b| b.count_ones()).sum();
        assert!((1..=3).contains(&set));
        assert!(bloom_contains(&bloom, b"item"));
        assert!(!bloom_contains(&[0u8; 256], b"item"));
        // Wrong widths never show absence.
        assert!(bloom_contains(&[], b"item"));
        assert!(bloom_contains(&[0u8; 255], b"item"));
    }

    #[test]
    fn bit_position_matches_the_yellow_paper() {
        // Bit m of the 2,048-bit big-endian number is bit m mod 8 of byte
        // 255 - m div 8. The real blocks in tests/ check the whole rule
        // against mainnet headers.
        let mut bloom = [0u8; 256];
        bloom_add(&mut bloom, &[0u8; 20]);
        let h = keccak256(&[0u8; 20]);
        let first = ((usize::from(h[0]) << 8) | usize::from(h[1])) & 0x7ff;
        assert_ne!(bloom[255 - first / 8] & (1 << (first % 8)), 0);
    }

    #[test]
    fn malformed_blooms_are_never_usable() {
        // A verified header cannot carry these under a DEFINED rule (strict
        // decoding refuses them), so the length rule is checked here.
        for len in [0usize, 255, 257] {
            assert!(!usable(BloomRule::Defined, &vec![0; len]), "len {len}");
            assert!(!usable(BloomRule::Defined, &vec![0xff; len]), "len {len}");
        }
        assert!(!usable(BloomRule::Removed, &[0xff; 256]));
    }

    #[test]
    fn a_zero_bloom_is_never_usable() {
        // P53 §4.6: whatever the block's gas, which the rule no longer reads
        assert!(!usable(BloomRule::Defined, &[0; 256]));
        let mut one_bit = [0u8; 256];
        one_bit[255] = 1;
        assert!(usable(BloomRule::Defined, &one_bit));
    }
}
