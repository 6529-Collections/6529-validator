//! P27 §4.5's bloom rules on real blocks, as P53 §4.6 tightens them: an
//! all-zero bloom is never evidence, and each block has one form of
//! evidence.

mod support;

use ethverify_b::bloom::bloom_contains;
use ethverify_b::fork::MAINNET;
use ethverify_b::{
    block_logs, bloom_proves_absence, bloom_usable, logs_bloom, receipts_root, verify_receipts, verify_transactions,
    Activation, BlockLogs, BloomRule, Error, Header, Registry, Schema, VerifiedHeader, EMPTY_TRIE_ROOT,
    MAINNET_HORIZON,
};
use support::*;

/// Addresses to probe: P26's log sources, the claim contract and a few
/// arbitrary ones.
fn probes() -> Vec<[u8; 20]> {
    let mut v: Vec<[u8; 20]> = P26_LOG_SOURCES.iter().map(|a| address(a)).collect();
    v.push(address(CLAIM_CONTRACT));
    for i in 0..40u8 {
        v.push([i.wrapping_mul(37).wrapping_add(1); 20]);
    }
    v
}

#[test]
fn header_bloom_is_the_bloom_of_all_logs() {
    for n in full_blocks() {
        let b = block(n);
        let header = b.decoded();
        // verify_receipts runs the cross-check of P27 §4.5 rule 5.
        verify_receipts(&header, &b.receipts).unwrap();
        let all = logs_bloom(b.receipts.iter().flat_map(|r| r.logs.iter()));
        assert_eq!(header.header().logs_bloom, all.to_vec());
        // Every receipt's own bloom is contained in the block's.
        for r in &b.receipts {
            let rb = r.bloom();
            assert!(rb.iter().zip(&all).all(|(x, y)| x & !y == 0));
        }
    }
}

#[test]
fn no_false_negatives() {
    for n in full_blocks() {
        let b = block(n);
        let bloom = &b.header.logs_bloom;
        for log in b.receipts.iter().flat_map(|r| r.logs.iter()) {
            assert!(bloom_contains(bloom, &log.address));
            for t in &log.topics {
                assert!(bloom_contains(bloom, t));
            }
        }
    }
}

#[test]
fn absence_by_bloom_is_sound_and_equals_the_full_run() {
    let mut skipped = 0;
    for n in full_blocks() {
        let b = block(n);
        let header = b.decoded();
        assert!(bloom_usable(&header));
        let verified = verify_receipts(&header, &b.receipts).unwrap();
        let txs = verify_transactions(&header, &b.transactions).unwrap();
        for a in probes() {
            if bloom_proves_absence(&header, &[a]) {
                skipped += 1;
                assert_eq!(block_logs(&header, None, None, &[a]).unwrap(), BlockLogs::AbsentByBloom);
                // The full-receipts run agrees: nothing from that address,
                // so no transactions are needed either.
                assert_eq!(verified.logs_of(&[a], None).unwrap(), vec![]);
                // The bloom is this block's one form of evidence: receipts
                // given for it are refused (P53 §4.6).
                assert_eq!(
                    block_logs(&header, Some(&b.receipts), None, &[a]).unwrap_err(),
                    Error::ReceiptsWhereBloomProvesAbsence { number: n }
                );
            } else {
                // A match is not evidence of presence; receipts are required.
                assert_eq!(block_logs(&header, None, None, &[a]).unwrap_err(), Error::ReceiptsRequired { number: n });
            }
        }
        // One full run through block_logs with receipts and transactions,
        // for the whole set, unless the bloom excludes all of it: then the
        // bloom is the block's evidence and the receipts are refused.
        let set = probes();
        let run = block_logs(&header, Some(&b.receipts), Some(&b.transactions), &set);
        if bloom_proves_absence(&header, &set) {
            assert_eq!(run.unwrap_err(), Error::ReceiptsWhereBloomProvesAbsence { number: n });
            assert_eq!(verified.logs_of(&set, None).unwrap(), vec![]);
            continue;
        }
        let BlockLogs::Verified(logs) = run.unwrap() else {
            panic!("receipts given, so they are verified");
        };
        assert_eq!(logs, verified.logs_of(&set, Some(&txs)).unwrap());
    }
    assert!(skipped > 0, "some probe should be excluded by some bloom");
}

#[test]
fn an_address_with_logs_always_needs_receipts() {
    let b = block(CUTOFF_NUMBER);
    let header = b.decoded();
    let emitter = b.receipts.iter().flat_map(|r| r.logs.iter()).next().unwrap().address;
    assert!(!bloom_proves_absence(&header, &[emitter]));
    assert!(!bloom_proves_absence(&header, &[[0x01; 20], emitter]));
    match block_logs(&header, Some(&b.receipts), Some(&b.transactions), &[emitter]).unwrap() {
        BlockLogs::Verified(logs) => assert!(!logs.is_empty()),
        other => panic!("{other:?}"),
    }
}

/// The real header with another bloom, gas figure and receipts root, made
/// verified under its own hash so the rules can be run on it.
fn variant(real: &Header, bloom: Vec<u8>, gas_used: u64, receipts_root: [u8; 32], r: &Registry) -> VerifiedHeader {
    let mut h = real.clone();
    h.logs_bloom = bloom;
    h.gas_used = gas_used;
    h.receipts_root = receipts_root;
    self_verified(&h, r)
}

#[test]
fn zero_blooms() {
    let r = Registry::mainnet();
    let b = block(CUTOFF_NUMBER);
    let real = b.decoded();
    let h = real.header();
    let probe = [[0x42u8; 20]];

    // An all-zero bloom on a busy block is not evidence...
    let zero_busy = variant(h, vec![0; 256], h.gas_used, h.receipts_root, &r);
    assert!(!bloom_usable(&zero_busy));
    assert!(!bloom_proves_absence(&zero_busy, &probe));
    // ...and with the block's real receipts, which its root vouches for, the
    // cross-check fails as a schema error (P27 §12: UNKNOWN_FORMAT).
    let err = verify_receipts(&zero_busy, &b.receipts).unwrap_err();
    assert_eq!(err, Error::BloomMismatch { number: CUTOFF_NUMBER });
    assert!(err.is_unknown_format());

    // Nor on a quiet block, whatever its gas (P53 §4.6; P27 §4.5 rule 4's
    // ZERO_BLOOM_GAS is gone): a block without logs gives its receipts, an
    // empty list for a block with no transaction, and the receipt trie
    // proves the same absence.
    for gas in [0, 21_000, 1_000_000, 1_000_001] {
        let zero_quiet = variant(h, vec![0; 256], gas, EMPTY_TRIE_ROOT, &r);
        assert!(!bloom_usable(&zero_quiet), "gas {gas}");
        assert!(!bloom_proves_absence(&zero_quiet, &probe), "gas {gas}");
        assert_eq!(
            block_logs(&zero_quiet, None, None, &probe).unwrap_err(),
            Error::ReceiptsRequired { number: CUTOFF_NUMBER }
        );
        assert_eq!(block_logs(&zero_quiet, Some(&[]), None, &probe).unwrap(), BlockLogs::Verified(vec![]));
    }

    // One bit flipped: the cross-check catches it.
    let mut flipped = h.logs_bloom.clone();
    flipped[100] ^= 0x10;
    let wrong = variant(h, flipped, h.gas_used, h.receipts_root, &r);
    assert_eq!(verify_receipts(&wrong, &b.receipts).unwrap_err(), Error::BloomMismatch { number: CUTOFF_NUMBER });
}

#[test]
fn a_removed_bloom_is_never_evidence() {
    // Under a fork that removes blooms (EIP-7668's proposal; no mainnet fork
    // yet), empty, zeroed and real blooms all fall back to receipts, and the
    // receipts encode their blooms empty.
    let removed = Schema { activation: Activation::Block(0), bloom: BloomRule::Removed, ..MAINNET[19] };
    let r = Registry::new(vec![removed], MAINNET_HORIZON).unwrap();
    let b = block(CUTOFF_NUMBER);
    let real = b.decoded();
    let h = real.header();
    let root = receipts_root(&b.receipts, &removed).unwrap();
    assert_ne!(root, h.receipts_root, "the receipt encoding changes with the rule");
    let probe = [[0x42u8; 20]];
    for bloom in [vec![], vec![0u8; 256], h.logs_bloom.clone()] {
        let d = variant(h, bloom, h.gas_used, root, &r);
        assert_eq!(d.schema().bloom, BloomRule::Removed);
        assert!(!bloom_usable(&d));
        assert!(!bloom_proves_absence(&d, &probe));
        assert_eq!(block_logs(&d, None, None, &probe).unwrap_err(), Error::ReceiptsRequired { number: CUTOFF_NUMBER });
        // No cross-check: the header's bloom means nothing.
        assert!(verify_receipts(&d, &b.receipts).is_ok());
    }
}
