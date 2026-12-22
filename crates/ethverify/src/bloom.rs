//! Bloom semantics under fork rules (P27 §4.5).
//!
//! A bloom has no false negatives, so a bloom that the fork defines, read
//! from an authenticated header, proves that no log of an address it
//! excludes is in the block. It never proves presence. Anything that is not
//! a well-formed bloom of a DEFINED fork proves nothing, and the block's
//! receipts must be read.

use crate::schema::BloomRule;
use crate::Header;
use alloy_primitives::{keccak256, Address, Bloom, Log};

/// Bytes in a defined bloom.
pub const BLOOM_BYTES: usize = 256;

/// The three bloom bits of `item`: three 11-bit indices taken from the
/// first six bytes of keccak256(item), as (byte, mask) pairs (Yellow Paper M3:2048).
fn bits(item: &[u8]) -> [(usize, u8); 3] {
    let h = keccak256(item);
    core::array::from_fn(|i| {
        let bit = (usize::from(h[2 * i]) << 8 | usize::from(h[2 * i + 1])) & 0x7ff;
        (BLOOM_BYTES - 1 - bit / 8, 1u8 << (bit % 8))
    })
}

/// Whether the bloom has all three bits of `item` set (P27 §4.1 `bloom_has`).
#[must_use]
pub fn bloom_has(bloom: &[u8; BLOOM_BYTES], item: &[u8]) -> bool {
    bits(item).iter().all(|&(byte, mask)| bloom[byte] & mask != 0)
}

/// Sets the bits of `item` in `bloom`.
pub fn bloom_accrue(bloom: &mut [u8; BLOOM_BYTES], item: &[u8]) {
    for (byte, mask) in bits(item) {
        bloom[byte] |= mask;
    }
}

/// The bloom of a list of logs: each log's address and each of its topics.
#[must_use]
pub fn bloom_of_logs<'a>(logs: impl IntoIterator<Item = &'a Log>) -> Bloom {
    let mut bloom = [0u8; BLOOM_BYTES];
    for log in logs {
        bloom_accrue(&mut bloom, log.address.as_slice());
        for topic in log.topics() {
            bloom_accrue(&mut bloom, topic.as_slice());
        }
    }
    Bloom::from(bloom)
}

/// Whether `bloom`, under `rule`, proves that no log of any address in
/// `addresses` is in its block.
///
/// True only when all hold:
/// - the address set is not empty;
/// - the fork defines blooms (`rule` is [`BloomRule::Defined`]);
/// - the bloom is exactly 256 bytes;
/// - the bloom is not all zero;
/// - it excludes every address of the set.
///
/// An empty set proves nothing: "every address is excluded" would hold
/// vacuously, and a caller whose set came out empty by mistake would skip
/// every block. Absence of the empty set needs no proof, so refusing it
/// costs nothing.
///
/// An all-zero bloom proves nothing here. P27 §4.5 rule 4 would accept one
/// on a block that used at most ZERO_BLOOM_GAS; refusing it is stricter and
/// costs only reading that block's receipts, whose trie then proves the
/// same absence.
#[must_use]
pub fn bloom_proves_absence_under(rule: BloomRule, bloom: &[u8], addresses: &[Address]) -> bool {
    if addresses.is_empty() || rule != BloomRule::Defined {
        return false;
    }
    let Ok(bloom) = <&[u8; BLOOM_BYTES]>::try_from(bloom) else {
        return false;
    };
    if bloom.iter().all(|&b| b == 0) {
        return false;
    }
    addresses.iter().all(|a| !bloom_has(bloom, a.as_slice()))
}

/// [`bloom_proves_absence_under`] for an authenticated header, under its
/// own schema's bloom rule. The header must be linked to an anchor before
/// its bloom counts as evidence.
#[must_use]
pub fn bloom_proves_absence(header: &Header, addresses: &[Address]) -> bool {
    bloom_proves_absence_under(header.schema().bloom(), header.logs_bloom().as_slice(), addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{b256, Bytes, B256};
    use alloy_primitives::{BloomInput, LogData};

    fn log(address: Address, topics: Vec<B256>) -> Log {
        Log { address, data: LogData::new_unchecked(topics, Bytes::new()) }
    }

    #[test]
    fn matches_alloy_bloom() {
        let mut ours = [0u8; BLOOM_BYTES];
        let mut theirs = Bloom::ZERO;
        for i in 0u8..200 {
            let item = [i, i.wrapping_mul(31), 7];
            bloom_accrue(&mut ours, &item);
            theirs.accrue(BloomInput::Raw(&item));
            assert!(bloom_has(&ours, &item));
            assert_eq!(theirs.contains_input(BloomInput::Raw(&[i, 1, 2, 3])), bloom_has(&ours, &[i, 1, 2, 3]));
        }
        assert_eq!(ours, theirs.0 .0);
        let logs = [
            log(
                Address::repeat_byte(1),
                vec![b256!("ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")],
            ),
            log(Address::repeat_byte(2), vec![]),
        ];
        let mut expected = Bloom::ZERO;
        for l in &logs {
            expected.accrue_log(l);
        }
        assert_eq!(bloom_of_logs(&logs), expected);
    }

    #[test]
    fn rules() {
        let present = Address::repeat_byte(0xaa);
        let absent = Address::repeat_byte(0xbb);
        let bloom = bloom_of_logs(&[log(present, vec![])]);
        assert!(!bloom_has(&bloom.0 .0, absent.as_slice()), "test addresses collide");
        assert!(bloom_proves_absence_under(BloomRule::Defined, bloom.as_slice(), &[absent]));
        assert!(!bloom_proves_absence_under(BloomRule::Defined, bloom.as_slice(), &[absent, present]));
        assert!(!bloom_proves_absence_under(BloomRule::Removed, bloom.as_slice(), &[absent]));
        assert!(!bloom_proves_absence_under(BloomRule::Defined, &[0u8; 256], &[absent]));
        assert!(!bloom_proves_absence_under(BloomRule::Defined, &[], &[absent]));
        assert!(!bloom_proves_absence_under(BloomRule::Defined, &bloom.as_slice()[..255], &[absent]));
        let mut long = bloom.as_slice().to_vec();
        long.push(0);
        assert!(!bloom_proves_absence_under(BloomRule::Defined, &long, &[absent]));
    }

    /// The empty set is excluded by every bloom, vacuously: that proves
    /// nothing, so it is refused.
    #[test]
    fn empty_address_set_proves_nothing() {
        let bloom = bloom_of_logs(&[log(Address::repeat_byte(0xaa), vec![])]);
        assert!(!bloom_proves_absence_under(BloomRule::Defined, bloom.as_slice(), &[]));
    }
}
