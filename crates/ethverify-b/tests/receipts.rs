//! Real receipt lists rebuild their blocks' `receiptsRoot`; tampering fails;
//! a receipt format the schema does not know is UNKNOWN_FORMAT only once the
//! root vouches for it.

mod support;

use ethverify_b::rlp::ListBuilder;
use ethverify_b::{
    receipts_root, verify_chain, verify_receipt_encodings, verify_receipts, verify_transactions, Error, Outcome,
    Receipt, ReceiptError, Registry, Unauthenticated, VerifiedHeader,
};
use support::*;

#[test]
fn real_receipt_roots_match() {
    for n in full_blocks() {
        let b = block(n);
        let header = b.decoded();
        assert_eq!(b.receipts.len(), b.json.at("block").at("transactionCount").to_compact().parse::<usize>().unwrap());
        let verified = verify_receipts(&header, &b.receipts).unwrap_or_else(|e| panic!("block {n}: {e:?}"));
        assert_eq!(verified.receipts().len(), b.receipts.len());
    }
}

#[test]
fn pre_byzantium_receipts_carry_state_roots() {
    // Real state-root receipts (before EIP-658) rebuild the root too.
    for n in HISTORY {
        let b = block(n);
        assert!(b.receipts.iter().all(|r| matches!(r.outcome, Outcome::PostState(_))), "block {n}");
        verify_receipts(&b.decoded(), &b.receipts).unwrap();
    }
    let b = block(HISTORY[1]);
    assert!(b.receipts.iter().any(|r| !r.logs.is_empty()), "the bloom cross-check sees logs");
}

#[test]
fn receipts_verify_against_a_chain_linked_header() {
    // The full checked read: headers linked to the anchor, then each block's
    // receipts against its authenticated receiptsRoot.
    let raws = cutoff_raw_headers();
    let anchor = ethverify_b::keccak256(raws.last().unwrap());
    let headers = verify_chain(&raws, &anchor, &Registry::mainnet()).unwrap();
    for (d, &n) in headers.iter().zip(CUTOFF_BLOCKS.iter()) {
        verify_receipts(d, &block(n).receipts).unwrap();
    }
}

#[test]
fn every_transaction_type_is_covered() {
    let mut seen = [0usize; 5];
    for n in full_blocks() {
        for r in block(n).receipts {
            seen[r.tx_type as usize] += 1;
        }
    }
    for (ty, count) in seen.iter().enumerate() {
        assert!(*count > 0, "no receipt of type {ty} in the fixtures");
    }
    let recent = block(RECENT);
    assert!(recent.receipts.iter().any(|r| r.tx_type == 3));
    assert!(recent.receipts.iter().any(|r| r.tx_type == 4));
}

#[test]
fn real_receipts_round_trip_their_encoding() {
    for n in full_blocks() {
        let b = block(n);
        let header = b.decoded();
        let schema = header.schema();
        let encoded: Vec<Vec<u8>> = b.receipts.iter().map(|r| r.encode(schema).unwrap()).collect();
        for (r, enc) in b.receipts.iter().zip(&encoded) {
            assert_eq!(&Receipt::decode(enc, schema).unwrap(), r);
        }
        // The raw path verifies the same list.
        let raw = verify_receipt_encodings(&header, &encoded).unwrap();
        assert_eq!(raw.receipts(), b.receipts.as_slice());
    }
}

#[test]
fn log_positions_match_the_reported_indices() {
    for n in full_blocks() {
        let b = block(n);
        let header = b.decoded();
        let verified = verify_receipts(&header, &b.receipts).unwrap();
        let txs = verify_transactions(&header, &b.transactions).unwrap();
        let logs = verified.all_logs(&txs).unwrap();
        let reported: Vec<(u32, u64)> = b
            .reported_log_indices
            .iter()
            .enumerate()
            .flat_map(|(tx, idx)| idx.iter().map(move |&i| (tx as u32, i)))
            .collect();
        assert_eq!(logs.len(), reported.len());
        for (log, (tx, idx)) in logs.iter().zip(reported) {
            assert_eq!(log.tx_index, tx);
            assert_eq!(u64::from(log.log_index), idx);
            assert_eq!(log.block_number, n);
            assert_eq!(log.block_hash, *header.hash());
            assert_eq!(log.tx_hash, b.reported_tx_hashes[tx as usize]);
        }
    }
}

#[test]
fn logs_of_an_address_set() {
    let b = block(CUTOFF_NUMBER);
    let header = b.decoded();
    let verified = verify_receipts(&header, &b.receipts).unwrap();
    let txs = verify_transactions(&header, &b.transactions).unwrap();
    let all = verified.all_logs(&txs).unwrap();
    // The busiest emitter in the block, and one address that emits nothing.
    let mut counts: Vec<([u8; 20], usize)> = Vec::new();
    for l in &all {
        match counts.iter_mut().find(|(a, _)| *a == l.address) {
            Some((_, c)) => *c += 1,
            None => counts.push((l.address, 1)),
        }
    }
    counts.sort_by_key(|&(_, c)| std::cmp::Reverse(c));
    let (busiest, count) = counts[0];
    assert!(count > 1);
    let quiet = [0x77u8; 20];
    let picked = verified.logs_of(&[busiest, quiet], Some(&txs)).unwrap();
    assert_eq!(picked.len(), count);
    assert!(picked.iter().all(|l| l.address == busiest));
    assert!(picked.windows(2).all(|w| w[0].log_index < w[1].log_index));
    let expected: Vec<_> = all.iter().filter(|l| l.address == busiest).cloned().collect();
    assert_eq!(picked, expected);
    // P26's four log sources, as a set, give exactly the matching logs.
    let p26: Vec<[u8; 20]> = P26_LOG_SOURCES.iter().map(|a| address(a)).collect();
    let mine = verified.logs_of(&p26, Some(&txs)).unwrap();
    assert_eq!(mine, all.iter().filter(|l| p26.contains(&l.address)).cloned().collect::<Vec<_>>());
}

fn assert_root_fails(header: &VerifiedHeader, receipts: &[Receipt], what: &str) {
    let err = verify_receipts(header, receipts).unwrap_err();
    assert!(matches!(err, Error::ReceiptsRoot { .. }), "{what}: {err:?}");
    assert!(!err.is_unknown_format(), "{what}: a bad receipt list is a source fault");
}

#[test]
fn tampering_fails() {
    let b = block(CUTOFF_NUMBER);
    let header = b.decoded();
    let good = b.receipts.clone();
    verify_receipts(&header, &good).unwrap();
    let with_logs = good.iter().position(|r| r.logs.len() >= 2).expect("a receipt with two logs");
    let with_data = good.iter().position(|r| r.logs.iter().any(|l| !l.data.is_empty())).expect("log data");

    let mut t = good.clone();
    t[with_logs].logs.remove(0);
    assert_root_fails(&header, &t, "drop a log");

    let mut t = good.clone();
    t[with_logs].logs.swap(0, 1);
    assert_root_fails(&header, &t, "reorder two logs");

    let mut t = good.clone();
    let log = t[with_data].logs.iter_mut().find(|l| !l.data.is_empty()).unwrap();
    log.data[0] ^= 0x01;
    assert_root_fails(&header, &t, "flip a data byte");

    let mut t = good.clone();
    t[with_logs].logs[0].topics[0][31] ^= 0x01;
    assert_root_fails(&header, &t, "flip a topic byte");

    let mut t = good.clone();
    t[with_logs].logs[0].address[0] ^= 0x01;
    assert_root_fails(&header, &t, "flip an address byte");

    let mut t = good.clone();
    t[0].outcome = match t[0].outcome {
        Outcome::Status(s) => Outcome::Status(!s),
        other => other,
    };
    assert_root_fails(&header, &t, "flip a status");

    let mut t = good.clone();
    t[3].cumulative_gas_used += 1;
    assert_root_fails(&header, &t, "change cumulative gas");

    let mut t = good.clone();
    let typed = t.iter().position(|r| r.tx_type == 2).unwrap();
    t[typed].tx_type = 1;
    assert_root_fails(&header, &t, "change a type");

    let mut t = good.clone();
    t.swap(1, 2);
    assert_root_fails(&header, &t, "reorder two receipts");

    let mut t = good.clone();
    t.push(good[good.len() - 1].clone());
    assert_root_fails(&header, &t, "add a receipt");

    let mut t = good.clone();
    t.pop();
    assert_root_fails(&header, &t, "remove the last receipt");

    let mut t = good.clone();
    t.remove(0);
    assert_root_fails(&header, &t, "remove the first receipt");

    assert_root_fails(&header, &[], "no receipts");
    assert_root_fails(&header, &block(CUTOFF_BLOCKS[0]).receipts, "another block's receipts");

    // A source claiming a type or outcome the fork does not define is at
    // fault, not a new format: the root fails before the schema is read.
    let mut t = good.clone();
    t[5].tx_type = 5;
    assert_root_fails(&header, &t, "claim type 5");
    let mut t = good.clone();
    t[7].outcome = Outcome::PostState([0; 32]);
    assert_root_fails(&header, &t, "claim a state root");
    // A type with no EIP-2718 encoding cannot be hashed at all.
    let mut t = good.clone();
    t[5].tx_type = 0x80;
    let err = verify_receipts(&header, &t).unwrap_err();
    assert_eq!(err, Error::Unauthenticated(Unauthenticated::ReceiptType { index: 5, tx_type: 0x80 }));
    assert!(!err.is_unknown_format());

    // Raw encodings: a flipped byte fails the root; an empty one is refused.
    let mut raw: Vec<Vec<u8>> = good.iter().map(|r| r.encode(header.schema()).unwrap()).collect();
    raw[4][1] ^= 1;
    assert!(matches!(verify_receipt_encodings(&header, &raw), Err(Error::ReceiptsRoot { .. })));
    raw[4] = vec![];
    assert_eq!(
        verify_receipt_encodings(&header, &raw).unwrap_err(),
        Error::Unauthenticated(Unauthenticated::EmptyReceipt { index: 4 })
    );
}

/// A synthetic block over the real one's header whose `receiptsRoot` is
/// that of `receipts` as given, verified under its own hash: its receipts
/// are authenticated.
fn header_over(receipts: &[Receipt]) -> VerifiedHeader {
    let real = block(CUTOFF_NUMBER).decoded();
    let mut h = real.header().clone();
    h.receipts_root = receipts_root(receipts, real.schema()).unwrap();
    self_verified(&h, &Registry::mainnet())
}

#[test]
fn authenticated_unknown_receipt_formats_are_unknown_format() {
    // P27 §6.1: a receipt format the registry does not know is
    // UNKNOWN_FORMAT. Here the root vouches for each receipt list.
    let good = block(CUTOFF_NUMBER).receipts;

    let mut t = good.clone();
    t[5].tx_type = 5;
    let err = verify_receipts(&header_over(&t), &t).unwrap_err();
    assert_eq!(err, Error::Receipt(ReceiptError::Type { index: 5, tx_type: 5 }));
    assert!(err.is_unknown_format());

    let mut t = good.clone();
    t[7].outcome = Outcome::PostState([0; 32]);
    let err = verify_receipts(&header_over(&t), &t).unwrap_err();
    assert_eq!(err, Error::Receipt(ReceiptError::Outcome { index: 7 }));
    assert!(err.is_unknown_format());

    // Raw encodings the root vouches for that do not decode under the
    // schema: an unknown type byte, an impossible one, a wrong bloom.
    let header = block(CUTOFF_NUMBER).decoded();
    let schema = *header.schema();
    let raw: Vec<Vec<u8>> = good.iter().map(|r| r.encode(&schema).unwrap()).collect();
    let with_logs = good.iter().position(|r| !r.logs.is_empty() && r.tx_type == 2).unwrap();
    let mut bad_bloom = raw.clone();
    let body = ethverify_b::rlp::decode(&bad_bloom[with_logs][1..]).unwrap();
    let fields = body.list().unwrap();
    let mut l = ListBuilder::new();
    l.raw(fields[0].raw()).raw(fields[1].raw()).bytes(&[0u8; 256]).raw(fields[3].raw());
    bad_bloom[with_logs] = [vec![good[with_logs].tx_type], l.finish()].concat();
    let mut type5 = raw.clone();
    type5[5][0] = 5;
    let mut type0 = raw.clone();
    let typed = good.iter().position(|r| r.tx_type == 2).unwrap();
    type0[typed][0] = 0;
    let cases = [
        (bad_bloom, ReceiptError::Bloom { index: with_logs }),
        (type5, ReceiptError::Type { index: 5, tx_type: 5 }),
        (type0, ReceiptError::TypeByte { index: typed }),
    ];
    for (encoded, expected) in cases {
        let mut h = header.header().clone();
        h.receipts_root = ethverify_b::trie::ordered_trie_root(&encoded).unwrap();
        let authenticated = self_verified(&h, &Registry::mainnet());
        let err = verify_receipt_encodings(&authenticated, &encoded).unwrap_err();
        assert_eq!(err, Error::Receipt(expected));
        assert!(err.is_unknown_format(), "{expected:?}");
        // The same bytes under the real header fail the root: a source fault.
        let err = verify_receipt_encodings(&header, &encoded).unwrap_err();
        assert!(matches!(err, Error::ReceiptsRoot { .. }) && !err.is_unknown_format());
    }
}

#[test]
fn the_root_is_order_sensitive_but_deterministic() {
    let b = block(RECENT);
    let schema = *b.decoded().schema();
    let a = receipts_root(&b.receipts, &schema).unwrap();
    let again = receipts_root(&b.receipts.clone(), &schema).unwrap();
    assert_eq!(a, again);
    assert_eq!(a, b.header.receipts_root);
    let mut reversed = b.receipts.clone();
    reversed.reverse();
    assert_ne!(receipts_root(&reversed, &schema).unwrap(), a);
}
