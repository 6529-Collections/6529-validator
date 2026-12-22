//! Transaction hashes authenticated by the transactions trie (P26 §3.2,
//! §3.4, §7.1): every transaction of five mainnet blocks and one Sepolia
//! Glamsterdam block, rebuilt from `eth_getBlockByNumber(n, true)` into its
//! canonical EIP-2718 encoding, hashes to the hash the source reports, and
//! the list rebuilds the header's transactionsRoot.

mod common;

use common::{altered, block, json_u64, sepolia_block, Block, B_N, RECEIPT_BLOCKS, TYPED_BLOCK};
use ethverify::alloy_primitives::keccak256;
use ethverify::json::{transaction_from_json, transactions_from_json};
use ethverify::{transactions_root, verify_receipts, verify_transactions, Address, Bytes, Error, Header, Schema, B256};
use serde_json::{json, Value};
use std::collections::BTreeSet;

fn json_hash(v: &Value) -> B256 {
    v["hash"].as_str().unwrap().parse().unwrap()
}

fn all_blocks() -> Vec<&'static Block> {
    RECEIPT_BLOCKS.iter().map(|&n| block(n)).chain([sepolia_block()]).collect()
}

fn emitters(b: &Block) -> Vec<Address> {
    let set: BTreeSet<Address> = b.receipts.iter().flat_map(|r| r.logs().iter().map(|l| l.address)).collect();
    set.into_iter().filter(|a| *a != ethverify::SYSTEM_ADDRESS).collect()
}

/// Every real transaction hashes to the source's hash, every list to the
/// header's root, and the verified types are the source's.
#[test]
fn every_real_transactions_root_and_hash_matches() {
    for b in all_blocks() {
        let n = b.header.number();
        assert_eq!(b.transactions.len(), b.transactions_json.len(), "block {n}");
        assert_eq!(b.transactions.len(), b.receipts.len(), "block {n}: one receipt per transaction");
        assert_eq!(transactions_root(&b.transactions), b.header.transactions_root(), "block {n}");
        let verified = verify_transactions(&b.header, &b.transactions).unwrap();
        for (i, (tx, json)) in verified.iter().zip(&b.transactions_json).enumerate() {
            assert_eq!(tx.hash, json_hash(json), "block {n} transaction {i}");
            assert_eq!(tx.hash, keccak256(&b.transactions[i]));
            assert_eq!(u64::from(tx.tx_type), json_u64(&json["type"]), "block {n} transaction {i}");
        }
        // The header's own list of hashes (eth_getBlockByNumber(n, false)), where the fixture has it.
        if let Some(hashes) = b.header_json["transactions"].as_array().filter(|h| h.iter().all(Value::is_string)) {
            let listed: Vec<B256> = hashes.iter().map(|h| h.as_str().unwrap().parse().unwrap()).collect();
            assert_eq!(listed, verified.iter().map(|t| t.hash).collect::<Vec<_>>(), "block {n}");
        }
    }
}

/// The fixtures hold every EIP-2718 type, 0-4; the type-3 and type-4
/// encodings start with their type byte and hash to the real hash.
#[test]
fn types_three_and_four_hash_exactly() {
    let mut types = BTreeSet::new();
    for &n in &RECEIPT_BLOCKS {
        types.extend(verify_transactions(&block(n).header, &block(n).transactions).unwrap().iter().map(|t| t.tx_type));
    }
    assert_eq!(types, BTreeSet::from([0, 1, 2, 3, 4]));

    let b = block(TYPED_BLOCK);
    for ty in [3u8, 4] {
        let i = b.transactions_json.iter().position(|t| json_u64(&t["type"]) == u64::from(ty)).unwrap();
        let encoded = &b.transactions[i];
        assert_eq!(encoded[0], ty);
        assert_eq!(keccak256(encoded), json_hash(&b.transactions_json[i]), "type {ty}");
    }
    // A type-3 transaction carries blob hashes, a type-4 one an authorization list.
    let t3 = b.transactions_json.iter().find(|t| t["type"] == "0x3").unwrap();
    assert!(!t3["blobVersionedHashes"].as_array().unwrap().is_empty());
    let t4 = b.transactions_json.iter().find(|t| t["type"] == "0x4").unwrap();
    assert!(!t4["authorizationList"].as_array().unwrap().is_empty());
}

fn expect_root_mismatch(header: &Header, transactions: &[Bytes], what: &str) {
    match verify_transactions(header, transactions) {
        Err(Error::TransactionsRootMismatch { .. }) => {}
        other => panic!("{what}: expected a transactions-root mismatch, got {other:?}"),
    }
}

/// Every change to the list changes the root: a source cannot swap in a
/// hash, drop, add or reorder a transaction (fail closed).
#[test]
fn tampering_fails_each_time() {
    for b in all_blocks() {
        let (h, real) = (&b.header, &b.transactions);
        let mut flipped = real.clone();
        let mut bytes = flipped[0].to_vec();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        flipped[0] = bytes.into();
        expect_root_mismatch(h, &flipped, "flip a byte of a transaction");
        let mut swapped = real.clone();
        swapped.swap(0, 1);
        expect_root_mismatch(h, &swapped, "swap two transactions");
        expect_root_mismatch(h, &real[1..], "drop the first transaction");
        expect_root_mismatch(h, &real[..real.len() - 1], "drop the last transaction");
        let mut added = real.clone();
        added.push(real[0].clone());
        expect_root_mismatch(h, &added, "repeat a transaction");
        expect_root_mismatch(h, &[], "no transactions");
    }
    let other = block(26_165_480);
    expect_root_mismatch(&block(B_N).header, &other.transactions, "another block's transactions");
}

/// P26 needs each transfer's transaction hash, and a receipt does not bind
/// it: logs of the set are released only with transactions that match the
/// header's transactionsRoot, and each then carries its real hash.
#[test]
fn logs_are_released_only_with_authenticated_transactions() {
    for b in all_blocks() {
        let n = b.header.number();
        let set = emitters(b);
        let verified = verify_receipts(&b.header, &b.receipts, &set).unwrap();
        assert!(verified.needs_transactions(), "block {n}");
        assert_eq!(verified.clone().into_logs(None), Err(Error::TransactionsRequired { number: n }));

        // Transactions that do not match the root release nothing.
        let mut forged = b.transactions.clone();
        forged.swap(0, 1);
        let err = verified.clone().into_logs(Some(&forged)).unwrap_err();
        assert!(matches!(err, Error::TransactionsRootMismatch { .. }), "block {n}: {err}");

        let logs = verified.into_logs(Some(&b.transactions)).unwrap();
        assert!(!logs.is_empty());
        let expected: Vec<B256> = b
            .receipts_json
            .iter()
            .flat_map(|r| r["logs"].as_array().unwrap())
            .filter(|l| set.contains(&l["address"].as_str().unwrap().parse().unwrap()))
            .map(|l| l["transactionHash"].as_str().unwrap().parse().unwrap())
            .collect();
        assert_eq!(logs.iter().map(|l| l.tx_hash).collect::<Vec<_>>(), expected, "block {n}");
        for log in &logs {
            assert_eq!(log.tx_hash, keccak256(&b.transactions[log.tx_index as usize]));
        }
    }
}

/// Authenticated transactions and authenticated receipts that do not pair,
/// or a type the fork does not have, are a schema error (UNKNOWN_FORMAT).
#[test]
fn authenticated_mismatches_are_unknown_format() {
    let b = block(B_N);
    let set = emitters(b);
    let types: Vec<u8> = verify_transactions(&b.header, &b.transactions).unwrap().iter().map(|t| t.tx_type).collect();

    // One transaction fewer than receipts, under a header whose root says so.
    let fewer = &b.transactions[..b.transactions.len() - 1];
    let header = altered(&b.header, |f| f.transactions_root = transactions_root(fewer));
    let err = verify_receipts(&header, &b.receipts, &set).unwrap().into_logs(Some(fewer)).unwrap_err();
    assert!(err.is_unknown_format(), "{err}");

    // Two transactions of different types swapped: each pairs with a receipt of another type.
    let j = types.iter().position(|&t| t != types[0]).unwrap();
    let mut swapped = b.transactions.clone();
    swapped.swap(0, j);
    let header = altered(&b.header, |f| f.transactions_root = transactions_root(&swapped));
    let err = verify_receipts(&header, &b.receipts, &set).unwrap().into_logs(Some(&swapped)).unwrap_err();
    assert!(err.is_unknown_format(), "{err}");

    // A type-4 transaction in a block decoded as Cancun, which has no type 4.
    assert!(types.contains(&4));
    let cancun = Header::from_fields(
        {
            let mut f = b.header.fields().clone();
            f.requests_hash = None;
            f
        },
        Schema::Cancun,
    )
    .unwrap();
    let err = verify_transactions(&cancun, &b.transactions).unwrap_err();
    assert!(err.is_unknown_format(), "{err}");

    // An encoding that is no EIP-2718 envelope, under a root that binds it.
    let mut junk = b.transactions.clone();
    junk[0] = Bytes::from_static(&[0x80]);
    let header = altered(&b.header, |f| f.transactions_root = transactions_root(&junk));
    let err = verify_transactions(&header, &junk).unwrap_err();
    assert!(err.is_unknown_format(), "{err}");
    // The same junk under the real header is only the source's fault.
    let err = verify_transactions(&b.header, &junk).unwrap_err();
    assert!(matches!(err, Error::TransactionsRootMismatch { .. }), "{err}");
}

fn real_tx(ty: &str) -> Value {
    let b = block(TYPED_BLOCK);
    b.transactions_json.iter().find(|t| t["type"] == ty).cloned().unwrap()
}

/// The JSON conversion reads exactly the fields the encoding holds: the
/// source's `hash` is checked when present and is not needed.
#[test]
fn json_conversion_is_exact() {
    for ty in ["0x0", "0x2", "0x3", "0x4"] {
        let tx = real_tx(ty);
        let encoded = transaction_from_json(&tx).unwrap();
        assert_eq!(keccak256(&encoded), json_hash(&tx), "type {ty}");
        let mut without_hash = tx.clone();
        for key in ["hash", "from", "blockHash", "blockNumber", "transactionIndex"] {
            without_hash.as_object_mut().unwrap().remove(key);
        }
        assert_eq!(transaction_from_json(&without_hash).unwrap(), encoded, "type {ty}");
        // A changed field gives another encoding, which the source's hash refuses.
        let mut changed = tx.clone();
        changed["nonce"] = json!(format!("0x{:x}", json_u64(&tx["nonce"]) + 1));
        assert!(matches!(transaction_from_json(&changed), Err(Error::Json(_))), "type {ty}");
        // Without the hash, the change is caught by the root instead.
        changed.as_object_mut().unwrap().remove("hash");
        assert_ne!(transaction_from_json(&changed).unwrap(), encoded);
    }
    let type1 = block(26_165_482).transactions_json.iter().find(|t| t["type"] == "0x1").cloned().unwrap();
    assert_eq!(keccak256(transaction_from_json(&type1).unwrap()), json_hash(&type1));
}

#[test]
fn json_conversion_refuses_what_no_node_returns() {
    let expect_json = |v: &Value, what: &str| {
        let err = transaction_from_json(v).unwrap_err();
        assert!(matches!(err, Error::Json(_)), "{what}: {err}");
    };
    // An unknown type is a format no hash has vouched for: never UNKNOWN_FORMAT.
    let mut five = real_tx("0x2");
    five["type"] = json!("0x5");
    let err = transaction_from_json(&five).unwrap_err();
    assert!(matches!(err, Error::UnauthenticatedFormat(_)) && !err.is_unknown_format(), "{err}");

    let mut upper_value = real_tx("0x0");
    upper_value["value"] = json!("0xAB");
    expect_json(&upper_value, "uppercase value");
    let mut upper_r = real_tx("0x2");
    upper_r["r"] = json!(upper_r["r"].as_str().unwrap().to_ascii_uppercase().replacen("0X", "0x", 1));
    expect_json(&upper_r, "uppercase r");

    let mut parity = real_tx("0x2");
    parity["v"] = json!(if parity["yParity"] == "0x0" { "0x1" } else { "0x0" });
    expect_json(&parity, "v and yParity disagree");

    let mut blob_create = real_tx("0x3");
    blob_create["to"] = Value::Null;
    expect_json(&blob_create, "a blob transaction without a recipient");

    let mut setcode_create = real_tx("0x4");
    setcode_create["to"] = Value::Null;
    expect_json(&setcode_create, "a set-code transaction without a recipient");

    let mut legacy = real_tx("0x0");
    legacy["chainId"] = json!("0x5");
    expect_json(&legacy, "a legacy chainId that v contradicts");

    let mut missing = real_tx("0x2");
    missing.as_object_mut().unwrap().remove("maxFeePerGas");
    expect_json(&missing, "a missing fee");

    // A block fetched without full transactions, or out of order.
    let b = block(TYPED_BLOCK);
    let hashes: Vec<Value> = b.transactions_json.iter().map(|t| t["hash"].clone()).collect();
    assert!(matches!(transactions_from_json(&hashes), Err(Error::Json(_))));
    let mut reordered = b.transactions_json.clone();
    reordered.swap(0, 1);
    assert!(matches!(transactions_from_json(&reordered), Err(Error::Json(_))));
}
