//! Receipt-trie completeness (P52 §3.3 step 2, P27 §4.1) on every
//! transaction's real receipt in five mainnet blocks.

mod common;

use common::{altered, block, B_N, RECEIPT_BLOCKS, TYPED_BLOCK};
use ethverify::alloy_consensus::{Eip658Value, ReceiptEnvelope};
use ethverify::alloy_primitives::{Log, LogData};
use ethverify::{
    bloom_of_logs, receipts_root, verify_receipts, Address, Bloom, Error, Header, Schema, VerifiedLog, B256,
    SYSTEM_ADDRESS,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn hex_u64(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

fn type_of(r: &ReceiptEnvelope) -> u8 {
    use ethverify::alloy_consensus::Typed2718 as _;
    r.ty()
}

fn all_addresses(receipts: &[ReceiptEnvelope]) -> Vec<Address> {
    let set: BTreeSet<Address> = receipts.iter().flat_map(|r| r.logs().iter().map(|l| l.address)).collect();
    set.into_iter().collect()
}

#[test]
fn every_real_receipts_root_matches() {
    for n in RECEIPT_BLOCKS {
        let b = block(n);
        let txs = b.header_json["transactions"].as_array().unwrap().len();
        assert_eq!(b.receipts.len(), txs, "block {n}: one receipt per transaction");
        assert_eq!(receipts_root(&b.receipts), b.header.receipts_root(), "block {n}");
        let verified = verify_receipts(&b.header, &b.receipts, &[]).unwrap();
        assert_eq!(verified.receipt_count(), txs);
        assert!(!verified.needs_transactions());
        assert_eq!(verified.into_logs(None).unwrap(), vec![]);
    }
}

/// The logs of a set, with their authenticated transaction hashes.
fn logs_of(b: &common::Block, addresses: &[Address]) -> Vec<VerifiedLog> {
    verify_receipts(&b.header, &b.receipts, addresses).unwrap().into_logs(Some(&b.transactions)).unwrap()
}

#[test]
fn fixtures_cover_every_receipt_type() {
    let types = |n: u64| block(n).receipts.iter().map(type_of).collect::<BTreeSet<u8>>();
    let typed = types(TYPED_BLOCK);
    assert!(typed.contains(&3) && typed.contains(&4), "block {TYPED_BLOCK} types {typed:?}");
    let all: BTreeSet<u8> = common::CUTOFF_BLOCKS.iter().flat_map(|&n| types(n)).collect();
    assert_eq!(all, BTreeSet::from([0, 1, 2, 3, 4]));
}

/// Every log comes back with the block-wide index, transaction index,
/// transaction hash and contents the source's own JSON reports, and the
/// filter keeps exactly the set.
#[test]
fn logs_carry_their_real_positions() {
    for n in RECEIPT_BLOCKS {
        let b = block(n);
        let expected: Vec<&Value> = b.receipts_json.iter().flat_map(|r| r["logs"].as_array().unwrap()).collect();
        let logs = logs_of(b, &all_addresses(&b.receipts));
        assert_eq!(logs.len(), expected.len(), "block {n}");
        for (log, json) in logs.iter().zip(&expected) {
            assert_eq!(log.block_number, n);
            assert_eq!(log.block_hash, b.header.hash());
            assert_eq!(log.block_hash, json["blockHash"].as_str().unwrap().parse::<B256>().unwrap());
            assert_eq!(log.log_index, hex_u64(&json["logIndex"]));
            assert_eq!(log.tx_index, hex_u64(&json["transactionIndex"]));
            assert_eq!(log.tx_hash, json["transactionHash"].as_str().unwrap().parse::<B256>().unwrap());
            assert_eq!(log.address, json["address"].as_str().unwrap().parse::<Address>().unwrap());
            let topics: Vec<B256> =
                json["topics"].as_array().unwrap().iter().map(|t| t.as_str().unwrap().parse().unwrap()).collect();
            assert_eq!(log.topics, topics);
        }

        // Filter on the busiest address of the block.
        let mut counts: BTreeMap<Address, usize> = BTreeMap::new();
        for log in &logs {
            *counts.entry(log.address).or_default() += 1;
        }
        let (&busiest, &count) = counts.iter().max_by_key(|(_, c)| **c).unwrap();
        let only = logs_of(b, &[busiest]);
        assert_eq!(only.len(), count);
        assert!(only.iter().all(|l| l.address == busiest));
        assert_eq!(only, logs.iter().filter(|l| l.address == busiest).cloned().collect::<Vec<_>>());
    }
}

fn expect_root_mismatch(header: &Header, receipts: &[ReceiptEnvelope], what: &str) {
    match verify_receipts(header, receipts, &[]) {
        Err(Error::ReceiptsRootMismatch { .. }) => {}
        other => panic!("{what}: expected a receipts-root mismatch, got {other:?}"),
    }
}

fn first_receipt_with_logs(receipts: &[ReceiptEnvelope]) -> usize {
    receipts.iter().position(|r| !r.logs().is_empty()).expect("a receipt with logs")
}

fn logs_mut(r: &mut ReceiptEnvelope) -> &mut Vec<Log> {
    &mut r.as_receipt_with_bloom_mut().unwrap().receipt.logs
}

/// Every kind of tampering changes the root, in every block.
#[test]
fn tampering_fails_each_time() {
    for n in RECEIPT_BLOCKS {
        let b = block(n);
        let (h, real) = (&b.header, &b.receipts);
        let i = first_receipt_with_logs(real);

        let mut dropped = real.clone();
        logs_mut(&mut dropped[i]).pop();
        expect_root_mismatch(h, &dropped, "drop a log");
        // Even with the receipt's bloom recomputed to match.
        let bloom = bloom_of_logs(dropped[i].logs());
        dropped[i].as_receipt_with_bloom_mut().unwrap().logs_bloom = bloom;
        expect_root_mismatch(h, &dropped, "drop a log, fix its bloom");

        let mut data = real.clone();
        let (j, k) = data
            .iter()
            .enumerate()
            .find_map(|(j, r)| r.logs().iter().position(|l| !l.data.data.is_empty()).map(|k| (j, k)))
            .expect("a log with data");
        let log = &mut logs_mut(&mut data[j])[k];
        let mut bytes = log.data.data.to_vec();
        bytes[0] ^= 1;
        log.data = LogData::new_unchecked(log.data.topics().to_vec(), bytes.into());
        expect_root_mismatch(h, &data, "flip a byte of log data");

        let mut topic = real.clone();
        let log = &mut logs_mut(&mut topic[i])[0];
        if let Some(t) = log.data.topics_mut().first_mut() {
            t.0[31] ^= 0x80;
            expect_root_mismatch(h, &topic, "flip a byte of a topic");
        }

        let mut address = real.clone();
        logs_mut(&mut address[i])[0].address.0[0] ^= 1;
        expect_root_mismatch(h, &address, "flip a byte of a log address");

        let mut gas = real.clone();
        gas[0].as_receipt_with_bloom_mut().unwrap().receipt.cumulative_gas_used ^= 1;
        expect_root_mismatch(h, &gas, "flip a bit of cumulative gas");

        let mut status = real.clone();
        let s = &mut status[0].as_receipt_with_bloom_mut().unwrap().receipt.status;
        *s = Eip658Value::Eip658(!s.coerce_status());
        expect_root_mismatch(h, &status, "flip a status");

        let mut bloom = real.clone();
        bloom[i].as_receipt_with_bloom_mut().unwrap().logs_bloom.0[0] ^= 1;
        expect_root_mismatch(h, &bloom, "flip a bit of a receipt bloom");

        let mut retyped = real.clone();
        retyped[0] = match retyped[0].clone() {
            ReceiptEnvelope::Eip1559(r) => ReceiptEnvelope::Legacy(r),
            ReceiptEnvelope::Legacy(r) => ReceiptEnvelope::Eip1559(r),
            ReceiptEnvelope::Eip2930(r) | ReceiptEnvelope::Eip4844(r) | ReceiptEnvelope::Eip7702(r) => {
                ReceiptEnvelope::Eip1559(r)
            }
        };
        expect_root_mismatch(h, &retyped, "change a receipt's type");

        let mut reordered = real.clone();
        let other = (1..reordered.len()).find(|&j| reordered[j] != reordered[0]).expect("two different receipts");
        reordered.swap(0, other);
        expect_root_mismatch(h, &reordered, "reorder two receipts");

        let mut added = real.clone();
        added.push(real[real.len() - 1].clone());
        expect_root_mismatch(h, &added, "add a receipt at the end");
        let mut inserted = real.clone();
        inserted.insert(1, real[0].clone());
        expect_root_mismatch(h, &inserted, "add a receipt in the middle");

        expect_root_mismatch(h, &real[..real.len() - 1], "remove the last receipt");
        expect_root_mismatch(h, &real[1..], "remove the first receipt");
        let mut removed = real.clone();
        removed.remove(real.len() / 2);
        expect_root_mismatch(h, &removed, "remove a middle receipt");
        expect_root_mismatch(h, &[], "remove every receipt");
    }
}

/// Receipts of another block do not verify against this one's header.
#[test]
fn receipts_belong_to_their_block() {
    let a = block(26_165_480);
    let b = block(26_165_481);
    assert!(matches!(verify_receipts(&b.header, &a.receipts, &[]), Err(Error::ReceiptsRootMismatch { .. })));
}

/// P27 §4.5 rule 5: authenticated receipts whose logs do not give the
/// header's bloom are a schema error (UNKNOWN_FORMAT), not a source fault.
#[test]
fn bloom_cross_check_is_a_schema_error() {
    let b = block(B_N);
    let zero_bloom = altered(&b.header, |f| f.logs_bloom = Bloom::ZERO);
    let err = verify_receipts(&zero_bloom, &b.receipts, &[]).unwrap_err();
    assert!(matches!(err, Error::HeaderBloomMismatch { .. }) && err.is_unknown_format(), "{err}");
}

/// A receipt type the header's fork does not have is UNKNOWN_FORMAT.
#[test]
fn receipt_types_follow_the_fork() {
    let b = block(B_N);
    assert!(b.receipts.iter().any(|r| type_of(r) == 4));
    let cancun = Header::from_fields(
        {
            let mut f = b.header.fields().clone();
            f.requests_hash = None;
            f
        },
        Schema::Cancun,
    )
    .unwrap();
    assert_eq!(cancun.receipts_root(), b.header.receipts_root());
    let err = verify_receipts(&cancun, &b.receipts, &[]).unwrap_err();
    assert!(err.is_unknown_format(), "{err}");
}

#[test]
fn the_system_address_is_never_in_the_set() {
    let b = block(B_N);
    let err = verify_receipts(&b.header, &b.receipts, &[SYSTEM_ADDRESS]).unwrap_err();
    assert!(matches!(err, Error::InvalidInput(_)), "{err}");
}

#[test]
fn empty_block_has_the_empty_root() {
    let b = block(B_N);
    let empty = altered(&b.header, |f| {
        f.receipts_root = receipts_root(&[]);
        f.logs_bloom = Bloom::ZERO;
    });
    let verified = verify_receipts(&empty, &[], &[Address::ZERO]).unwrap();
    assert!(!verified.needs_transactions());
    assert_eq!(verified.into_logs(None).unwrap(), vec![]);
}
