//! Transaction tries on real blocks: JSON transactions converted to their
//! canonical encodings rebuild `transactionsRoot`, their hashes are the
//! reported ones, and the hashes reach the logs (P26 §3.2, §3.4).

mod support;

use ethverify_b::rlp::{self, ListBuilder};
use ethverify_b::{
    block_logs, bloom_proves_absence, keccak256, transactions_root, verify_receipts, verify_transaction_encodings,
    verify_transactions, BlockLogs, Error, Registry, Transaction, TransactionError, Unauthenticated, MAINNET_HORIZON,
};
use support::*;

/// P26 §10's `firstgm_burn_tx`, and its block.
const FIRSTGM_BURN_TX: &str = "0xa6c27335d3c4f87064a938e987e36525885cc3d136ebb726f4c5d374c0d2d854";
const FIRSTGM_BURN_BLOCK: u64 = 16_059_814;
const MEMES: &str = "0x33fd426905f149f8376e227d0c9d3340aad17af1";

fn all_blocks() -> Vec<u64> {
    full_blocks().into_iter().chain([FIRSTGM_BURN_BLOCK]).collect()
}

#[test]
fn real_transaction_roots_and_hashes_match() {
    for n in all_blocks() {
        let b = block(n);
        let header = b.decoded();
        let count = b.json.at("block").at("transactionCount").to_compact().parse::<usize>().unwrap();
        assert_eq!(b.transactions.len(), count, "block {n}");
        assert_eq!(transactions_root(&b.transactions), header.header().transactions_root, "block {n}");
        let verified = verify_transactions(&header, &b.transactions).unwrap_or_else(|e| panic!("block {n}: {e:?}"));
        assert_eq!(verified.block_hash(), header.hash());
        // Each computed hash is the hash the endpoint reported for the
        // transaction and for its receipt: the conversion is exact.
        assert_eq!(verified.hashes(), b.reported_tx_hashes.as_slice(), "block {n}");
        assert_eq!(verified.hashes(), b.reported_receipt_tx_hashes.as_slice(), "block {n}");
    }
}

#[test]
fn the_fixtures_cover_every_transaction_form() {
    let mut types = [0usize; 5];
    let (mut pre_155, mut eip_155, mut creations) = (0, 0, 0);
    for n in all_blocks() {
        for tx in block(n).transactions {
            types[tx.tx_type() as usize] += 1;
            if let Transaction::Legacy(t) = &tx {
                match t.v.to_u64() {
                    Some(27 | 28) => pre_155 += 1,
                    Some(37 | 38) => eip_155 += 1,
                    other => panic!("legacy v {other:?}"),
                }
                creations += usize::from(t.to.is_none());
            }
        }
    }
    for (ty, count) in types.iter().enumerate() {
        assert!(*count > 0, "no transaction of type {ty}");
    }
    assert!(pre_155 > 0 && eip_155 > 0 && creations > 0);
    let recent = block(RECENT);
    assert!(recent.transactions.iter().any(|t| t.tx_type() == 3));
    assert!(recent.transactions.iter().any(|t| t.tx_type() == 4));
}

#[test]
fn real_encodings_round_trip_and_verify_raw() {
    for n in all_blocks() {
        let b = block(n);
        let header = b.decoded();
        let raw: Vec<Vec<u8>> = b.transactions.iter().map(Transaction::encode).collect();
        for (tx, enc) in b.transactions.iter().zip(&raw) {
            assert_eq!(&Transaction::decode(enc).unwrap(), tx);
        }
        let from_raw = verify_transaction_encodings(&header, &raw).unwrap();
        assert_eq!(from_raw, verify_transactions(&header, &b.transactions).unwrap());
    }
}

fn assert_root_fails(header: &ethverify_b::VerifiedHeader, txs: &[Transaction], what: &str) {
    let err = verify_transactions(header, txs).unwrap_err();
    assert!(matches!(err, Error::TransactionsRoot { .. }), "{what}: {err:?}");
    assert!(!err.is_unknown_format(), "{what}: a bad transaction list is a source fault");
}

#[test]
fn tampering_fails_closed() {
    let b = block(RECENT);
    let header = b.decoded();
    let good = b.transactions.clone();
    verify_transactions(&header, &good).unwrap();
    let index_of = |ty: u8| good.iter().position(|t| t.tx_type() == ty).unwrap();

    let mut t = good.clone();
    match &mut t[index_of(2)] {
        Transaction::DynamicFee(tx) => tx.nonce += 1,
        _ => unreachable!(),
    }
    assert_root_fails(&header, &t, "change a nonce");

    let mut t = good.clone();
    match &mut t[index_of(3)] {
        Transaction::Blob(tx) => tx.blob_versioned_hashes[0][31] ^= 1,
        _ => unreachable!(),
    }
    assert_root_fails(&header, &t, "change a blob hash");

    let mut t = good.clone();
    match &mut t[index_of(4)] {
        Transaction::SetCode(tx) => tx.authorization_list[0].nonce += 1,
        _ => unreachable!(),
    }
    assert_root_fails(&header, &t, "change an authorization");

    let mut t = good.clone();
    match &mut t[index_of(0)] {
        Transaction::Legacy(tx) => tx.data.push(0),
        _ => unreachable!(),
    }
    assert_root_fails(&header, &t, "extend call data");

    let mut t = good.clone();
    t.swap(0, 1);
    assert_root_fails(&header, &t, "reorder two transactions");
    let mut t = good.clone();
    t.pop();
    assert_root_fails(&header, &t, "drop the last transaction");
    let mut t = good.clone();
    t.push(good[0].clone());
    assert_root_fails(&header, &t, "add a transaction");
    assert_root_fails(&header, &block(CUTOFF_NUMBER).transactions, "another block's transactions");
    assert_root_fails(&header, &[], "no transactions");

    // Raw bytes: one flipped byte, and an empty value.
    let mut raw: Vec<Vec<u8>> = good.iter().map(Transaction::encode).collect();
    let last = raw[5].len() - 1;
    raw[5][last] ^= 1;
    assert!(matches!(verify_transaction_encodings(&header, &raw), Err(Error::TransactionsRoot { .. })));
    raw[5] = vec![];
    assert_eq!(
        verify_transaction_encodings(&header, &raw).unwrap_err(),
        Error::Unauthenticated(Unauthenticated::EmptyTransaction { index: 5 })
    );
}

/// A synthetic header with `transactions_root` set to the root of `raw`,
/// verified under its own hash: its transactions are authenticated, so a
/// schema failure in them is UNKNOWN_FORMAT.
fn header_over(raw: &[Vec<u8>], registry: &Registry) -> ethverify_b::VerifiedHeader {
    let mut h = block(RECENT).header;
    h.transactions_root = ethverify_b::trie::ordered_trie_root(raw).unwrap();
    if registry.select(h.number, h.timestamp).unwrap().header == ethverify_b::HeaderLayout::Cancun20 {
        h.requests_hash = None;
    }
    self_verified(&h, registry)
}

#[test]
fn authenticated_unknown_types_and_encodings_are_unknown_format() {
    let registry = Registry::mainnet();
    let good: Vec<Vec<u8>> = block(RECENT).transactions.iter().map(Transaction::encode).collect();

    // A type-5 envelope that Ethereum's root vouches for: UNKNOWN_FORMAT.
    let mut five = good.clone();
    five[2][0] = 0x05;
    let header = header_over(&five, &registry);
    let err = verify_transaction_encodings(&header, &five).unwrap_err();
    assert_eq!(err, Error::Transaction(TransactionError::Type { index: 2, tx_type: 5 }));
    assert!(err.is_unknown_format());
    // The same bytes against the real header: the root fails first, so a
    // source that sends them is at fault and nothing pauses.
    let err = verify_transaction_encodings(&block(RECENT).decoded(), &five).unwrap_err();
    assert!(matches!(err, Error::TransactionsRoot { .. }));
    assert!(!err.is_unknown_format());

    // An authenticated body that is not its type's shape.
    let mut short = good.clone();
    let body = rlp::decode(&short[2][1..]).unwrap();
    let mut l = ListBuilder::new();
    for f in &body.list().unwrap()[..11] {
        l.raw(f.raw());
    }
    short[2] = [vec![2u8], l.finish()].concat();
    let header = header_over(&short, &registry);
    let err = verify_transaction_encodings(&header, &short).unwrap_err();
    assert!(matches!(err, Error::Transaction(TransactionError::Encoding { index: 2, .. })), "{err:?}");
    assert!(err.is_unknown_format());

    // A type-4 transaction in a Cancun block, structured or raw.
    let cancun = Registry::new(vec![ethverify_b::fork::MAINNET[15]], MAINNET_HORIZON).unwrap();
    let txs = block(RECENT).transactions;
    let header = header_over(&good, &cancun);
    assert_eq!(header.schema().fork, ethverify_b::Fork::Cancun);
    let first4 = txs.iter().position(|t| t.tx_type() == 4).unwrap();
    for err in
        [verify_transactions(&header, &txs).unwrap_err(), verify_transaction_encodings(&header, &good).unwrap_err()]
    {
        assert_eq!(err, Error::Transaction(TransactionError::Type { index: first4, tx_type: 4 }));
        assert!(err.is_unknown_format());
    }
}

#[test]
fn logs_carry_authenticated_transaction_hashes() {
    for n in all_blocks() {
        let b = block(n);
        let header = b.decoded();
        let receipts = verify_receipts(&header, &b.receipts).unwrap();
        let txs = verify_transactions(&header, &b.transactions).unwrap();
        for log in receipts.all_logs(&txs).unwrap() {
            assert_eq!(log.tx_hash, b.reported_receipt_tx_hashes[log.tx_index as usize], "block {n}");
            assert_eq!(log.tx_hash, keccak256(&b.transactions[log.tx_index as usize].encode()));
        }
    }
}

#[test]
fn the_firstgm_burn_is_identified_by_its_hash() {
    // P26 §3.4 and §7.1: the FirstGM burn transaction is not credited to
    // ZERO, which needs its hash on the transfer. Through block_logs, with
    // The Memes in the address set, the burn's log carries the hash.
    let b = block(FIRSTGM_BURN_BLOCK);
    let header = b.decoded();
    let memes = [address(MEMES)];
    let BlockLogs::Verified(logs) = block_logs(&header, Some(&b.receipts), Some(&b.transactions), &memes).unwrap()
    else {
        panic!("receipts given")
    };
    let burn: Vec<_> = logs.iter().filter(|l| l.tx_hash == h32(FIRSTGM_BURN_TX)).collect();
    assert_eq!(burn.len(), 1);
    assert_eq!(burn[0].tx_index, 116);
    assert_eq!(burn[0].address, address(MEMES));
    // TransferSingle(operator, from, to = ZERO, ...): a burn.
    assert_eq!(burn[0].topics[0], h32("0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62"));
    assert_eq!(burn[0].topics[3], [0u8; 32]);
}

#[test]
fn transactions_are_required_only_where_the_set_has_logs() {
    let b = block(FIRSTGM_BURN_BLOCK);
    let header = b.decoded();
    let memes = [address(MEMES)];
    // Logs of the set, no transactions: the hashes cannot be authenticated.
    assert_eq!(
        block_logs(&header, Some(&b.receipts), None, &memes).unwrap_err(),
        Error::TransactionsRequired { number: FIRSTGM_BURN_BLOCK }
    );
    let receipts = verify_receipts(&header, &b.receipts).unwrap();
    assert!(receipts.has_logs_of(&memes));
    assert_eq!(receipts.logs_of(&memes, None).unwrap_err(), Error::TransactionsRequired { number: FIRSTGM_BURN_BLOCK });
    // No logs of the set: nothing to authenticate, so none needed. Where the
    // bloom proves that absence, it is the block's one form of evidence and
    // receipts are refused (P53 §4.6); an address the bloom matches without
    // a log needs the receipts, and no transactions.
    let quiet = [[0x77u8; 20]];
    assert!(!receipts.has_logs_of(&quiet));
    assert_eq!(receipts.logs_of(&quiet, None).unwrap(), vec![]);
    if bloom_proves_absence(&header, &quiet) {
        assert_eq!(
            block_logs(&header, Some(&b.receipts), None, &quiet).unwrap_err(),
            Error::ReceiptsWhereBloomProvesAbsence { number: FIRSTGM_BURN_BLOCK }
        );
    }
    let quiet = (0..=255u8)
        .map(|i| [[i; 20]])
        .find(|a| !bloom_proves_absence(&header, a) && !receipts.has_logs_of(a))
        .expect("an address the bloom matches without a log");
    assert_eq!(block_logs(&header, Some(&b.receipts), None, &quiet).unwrap(), BlockLogs::Verified(vec![]));
    // Another block's verified transactions are refused.
    let other = block(RECENT);
    let other_header = other.decoded();
    let other_txs = verify_transactions(&other_header, &other.transactions).unwrap();
    assert_eq!(
        receipts.logs_of(&memes, Some(&other_txs)).unwrap_err(),
        Error::BlockMismatch { expected: *header.hash(), actual: *other_header.hash() }
    );
    // Wrong transactions for the block fail their root, even where unneeded.
    assert!(matches!(
        block_logs(&header, Some(&b.receipts), Some(&other.transactions), &quiet),
        Err(Error::TransactionsRoot { .. })
    ));
}
