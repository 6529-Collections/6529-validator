//! Bloom absence under fork rules (P52 §3.3 step 3, P27 §4.5), checked
//! against the full receipts of real blocks.

mod common;

use common::{altered, block, B_N, RECEIPT_BLOCKS};
use ethverify::{
    bloom_has, bloom_proves_absence, bloom_proves_absence_under, verify_receipts, Address, Bloom, BloomRule, B256,
};
use std::collections::BTreeSet;

/// P27 §2.4's address set A_N: The Memes, Gradients, NextGen core and NFTDelegation.
const A_N: [&str; 4] = [
    "0x33FD426905F149f8376e227d0C9D3340AaD17aF1",
    "0x0c58Ef43fF3032005e472cB5709f8908aCb00205",
    "0x45882f9bc325E14FBb298a1Df930C43a874B83ae",
    "0x2202CB9c00487e7e8EF21e6d8E914B32e709f43d",
];

fn a_n() -> Vec<Address> {
    A_N.iter().map(|a| a.parse().unwrap()).collect()
}

fn emitters(n: u64) -> BTreeSet<Address> {
    block(n).receipts.iter().flat_map(|r| r.logs().iter().map(|l| l.address)).collect()
}

/// Blooms have no false negatives: an address or topic that logged is
/// always in the header's bloom, so its absence is never "proven".
#[test]
fn no_false_negatives() {
    for n in RECEIPT_BLOCKS {
        let b = block(n);
        let bloom = &b.header.logs_bloom().0 .0;
        for r in &b.receipts {
            for log in r.logs() {
                assert!(bloom_has(bloom, log.address.as_slice()), "block {n}");
                for t in log.topics() {
                    assert!(bloom_has(bloom, t.as_slice()), "block {n}");
                }
                assert!(!bloom_proves_absence(&b.header, &[log.address]));
            }
        }
    }
}

/// Where a real bloom excludes an address, the verified receipts indeed
/// hold no log of it; and blooms do exclude addresses often enough to matter.
#[test]
fn absence_is_sound_on_real_blocks() {
    for n in RECEIPT_BLOCKS {
        let b = block(n);
        let logged = emitters(n);
        let candidates: Vec<Address> = (0u8..=255).map(Address::repeat_byte).chain(a_n()).collect();
        // The candidates that logged, from receipts verified against the header.
        let verified: BTreeSet<Address> = verify_receipts(&b.header, &b.receipts, &candidates)
            .unwrap()
            .into_logs(Some(&b.transactions))
            .unwrap()
            .iter()
            .map(|l| l.address)
            .collect();
        let mut proven = 0;
        for a in &candidates {
            if bloom_proves_absence(&b.header, &[*a]) {
                proven += 1;
                assert!(!logged.contains(a), "block {n}: bloom excluded {a}, which logged");
                assert!(!verified.contains(a), "block {n}: bloom excluded {a}, which logged");
            }
        }
        assert!(proven > 0, "block {n}: no candidate excluded by a {}-bit bloom", bits_set(b.header.logs_bloom()));
        // A set is proven absent only if every member is.
        let excluded: Vec<Address> =
            candidates.iter().copied().filter(|a| bloom_proves_absence(&b.header, &[*a])).take(3).collect();
        assert!(bloom_proves_absence(&b.header, &excluded));
        let mut with_emitter = excluded.clone();
        with_emitter.push(*logged.iter().next().unwrap());
        assert!(!bloom_proves_absence(&b.header, &with_emitter));
    }
}

fn bits_set(bloom: &Bloom) -> u32 {
    bloom.0.iter().map(|b| b.count_ones()).sum()
}

/// The P26 address set on the cutoff blocks: whatever the bloom says is
/// consistent with the receipts.
#[test]
fn a_n_on_the_cutoff_blocks() {
    for n in common::CUTOFF_BLOCKS {
        let b = block(n);
        let logs = verify_receipts(&b.header, &b.receipts, &a_n()).unwrap();
        if bloom_proves_absence(&b.header, &a_n()) {
            assert!(!logs.needs_transactions(), "block {n}");
        }
    }
}

/// The empty set is excluded by every bloom, vacuously; a caller whose set
/// came out empty must not skip the block on that. Before the fix this
/// held for every real header.
#[test]
fn empty_set_proves_nothing() {
    for n in RECEIPT_BLOCKS {
        let b = block(n);
        assert!(!bloom_proves_absence(&b.header, &[]), "block {n}");
        assert!(!bloom_proves_absence_under(BloomRule::Defined, b.header.logs_bloom().as_slice(), &[]));
    }
}

/// An all-zero bloom proves nothing, even on a DEFINED fork.
#[test]
fn zero_bloom_proves_nothing() {
    let b = block(B_N);
    let zero = altered(&b.header, |f| f.logs_bloom = Bloom::ZERO);
    let anyone = Address::repeat_byte(0x42);
    assert!(!bloom_proves_absence(&zero, &[anyone]));
    assert!(!bloom_proves_absence_under(BloomRule::Defined, &[0u8; 256], &[anyone]));
}

/// Under a fork that removes the bloom, no bloom proves anything, however
/// well formed (EIP-7668; no schema of this crate removes it yet).
#[test]
fn removed_bloom_proves_nothing() {
    let b = block(B_N);
    let bloom = b.header.logs_bloom().as_slice();
    let excluded = (0u8..=255)
        .map(Address::repeat_byte)
        .find(|a| bloom_proves_absence_under(BloomRule::Defined, bloom, &[*a]))
        .expect("an excluded address");
    assert!(!bloom_proves_absence_under(BloomRule::Removed, bloom, &[excluded]));
    assert!(!bloom_proves_absence_under(BloomRule::Removed, &[], &[excluded]));
    assert!(!bloom_proves_absence_under(BloomRule::Removed, &[0u8; 256], &[excluded]));
}

/// A bloom that is not exactly 256 bytes proves nothing.
#[test]
fn malformed_blooms_prove_nothing() {
    let b = block(B_N);
    let bloom = b.header.logs_bloom().as_slice();
    let excluded = (0u8..=255)
        .map(Address::repeat_byte)
        .find(|a| bloom_proves_absence_under(BloomRule::Defined, bloom, &[*a]))
        .expect("an excluded address");
    for bad in [&[][..], &bloom[..255], &[bloom, &[0u8][..]].concat()[..], &bloom[..32]] {
        assert!(!bloom_proves_absence_under(BloomRule::Defined, bad, &[excluded]), "{} bytes", bad.len());
    }
}

/// A saturated bloom matches everything, so it never proves absence.
#[test]
fn saturated_bloom_proves_nothing() {
    let full = [0xffu8; 256];
    assert!(!bloom_proves_absence_under(BloomRule::Defined, &full, &[Address::repeat_byte(1)]));
    assert!(bloom_has(&full, B256::repeat_byte(9).as_slice()));
}
