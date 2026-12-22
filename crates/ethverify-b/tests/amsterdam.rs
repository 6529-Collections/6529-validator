//! The explicit Amsterdam (Glamsterdam) entry on real Sepolia data.
//!
//! Glamsterdam has been live on Sepolia since timestamp 1,791,294,816
//! (P27 §2.5) and is not scheduled on mainnet. These fixtures are the
//! transition pair and a recent Amsterdam block with transactions and
//! receipts, fetched from a public Sepolia endpoint. They check the field
//! order the entry uses (`blockAccessListHash` 22nd, `slotNumber` 23rd)
//! against real hashes.

mod support;

use ethverify_b::fork::MAINNET;
use ethverify_b::{
    decode_authenticated_header, decode_header, keccak256, rebuild_header, verify_chain, verify_receipts,
    verify_transactions, Activation, Error, Fork, FormatError, HeaderError, HeaderLayout, Registry, Schema,
    MAINNET_HORIZON,
};
use support::*;

const ACTIVATION: u64 = 1_791_294_816;
const BEFORE: u64 = 11_856_336;
const AFTER: u64 = 11_856_337;
const RECENT_SEPOLIA: u64 = 11_916_199;
/// EIP-7708's emitter of ETH-transfer logs.
const SYSTEM_ADDRESS: &str = "0xfffffffffffffffffffffffffffffffffffffffe";

/// A registry for Sepolia's recent blocks: the 21-field post-Prague schema
/// (mainnet's BPO2 entry, from block 0 as a stand-in for Sepolia's own
/// earlier forks, which share its formats), then Amsterdam, selected
/// explicitly at Sepolia's activation. The horizon is mainnet's, which the
/// fixtures precede.
fn sepolia_tail(with_amsterdam: bool) -> Registry {
    let base =
        Registry::new(vec![Schema { activation: Activation::Block(0), ..MAINNET[19] }], MAINNET_HORIZON).unwrap();
    if with_amsterdam {
        base.with_amsterdam(ACTIVATION).unwrap()
    } else {
        base
    }
}

#[test]
fn transition_pair_hashes_under_the_explicit_entry() {
    let registry = sepolia_tail(true);
    let before = sepolia_block(BEFORE);
    let after = sepolia_block(AFTER);
    assert!(before.header.timestamp < ACTIVATION);
    assert_eq!(after.header.timestamp, ACTIVATION, "the first Amsterdam block sits exactly on the activation");

    let b = rebuild_header(before.header.clone(), &before.reported_hash, &registry).unwrap();
    assert_eq!(b.schema().header, HeaderLayout::Prague21);
    let a = rebuild_header(after.header.clone(), &after.reported_hash, &registry).unwrap();
    assert_eq!(a.schema().fork, Fork::Amsterdam);
    assert_eq!(a.schema().header, HeaderLayout::Amsterdam23);
    assert!(a.header().block_access_list_hash.is_some() && a.header().slot_number.is_some());

    // The pair is a chain across the fork boundary.
    let chain = verify_chain(&[b.raw().to_vec(), a.raw().to_vec()], a.hash(), &registry).unwrap();
    assert_eq!(chain[1].header().parent_hash, *chain[0].hash());
}

#[test]
fn field_order_matters() {
    // Swapping the two new fields cannot reproduce the hash.
    let registry = sepolia_tail(true);
    let after = sepolia_block(AFTER);
    let real = rebuild_header(after.header.clone(), &after.reported_hash, &registry).unwrap();
    let mut l = ethverify_b::rlp::ListBuilder::new();
    let item = ethverify_b::rlp::decode(real.raw()).unwrap();
    let fields = item.list().unwrap();
    for f in &fields[..21] {
        l.raw(f.raw());
    }
    l.raw(fields[22].raw()).raw(fields[21].raw());
    let swapped = l.finish();
    assert_ne!(keccak256(&swapped), after.reported_hash);
    // Read under the schema, the swapped bytes do not even decode: the
    // 32-byte hash is too wide for slotNumber's 64 bits.
    assert!(matches!(
        decode_header(&swapped, &registry),
        Err(HeaderError::Format(FormatError::Field { index: 21, .. }))
    ));
}

#[test]
fn without_the_entry_the_amsterdam_header_is_an_unknown_format() {
    // The JSON's 23 fields hash to the real block hash, so they are
    // Ethereum's; a registry without Amsterdam then cannot decode them:
    // UNKNOWN_FORMAT, the schema pause of P27 §2.5 rule 4.
    let registry = sepolia_tail(false);
    let after = sepolia_block(AFTER);
    let fc = FormatError::FieldCount { fork: Fork::Bpo2, expected: 21, actual: 23 };
    let err = rebuild_header(after.header.clone(), &after.reported_hash, &registry).unwrap_err();
    assert_eq!(err, Error::Format(fc));
    assert!(err.is_unknown_format());
    // The raw bytes, hash-authenticated, fail the same way.
    let raw = rebuild_header(after.header, &after.reported_hash, &sepolia_tail(true)).unwrap().raw().to_vec();
    assert_eq!(decode_header(&raw, &registry).unwrap_err(), HeaderError::Format(fc));
    let err = decode_authenticated_header(&raw, &after.reported_hash, &registry).unwrap_err();
    assert_eq!(err, Error::Format(fc));
    assert!(err.is_unknown_format());
    // The block before the activation is unaffected.
    let before = sepolia_block(BEFORE);
    assert!(rebuild_header(before.header, &before.reported_hash, &registry).is_ok());
}

#[test]
fn amsterdam_receipts_transactions_and_eip7708_logs() {
    let registry = sepolia_tail(true);
    let b = sepolia_block(RECENT_SEPOLIA);
    let header = rebuild_header(b.header.clone(), &b.reported_hash, &registry).unwrap();
    assert_eq!(header.schema().fork, Fork::Amsterdam);
    // Receipt and transaction encodings are unchanged by Amsterdam: both
    // rebuilt tries match, and the hashes are the reported ones.
    let verified = verify_receipts(&header, &b.receipts).unwrap();
    let txs = verify_transactions(&header, &b.transactions).unwrap();
    assert_eq!(txs.hashes(), b.reported_tx_hashes.as_slice());
    let all = verified.all_logs(&txs).unwrap();
    let system = address(SYSTEM_ADDRESS);
    let transfers = all.iter().filter(|l| l.address == system).count();
    assert!(transfers > 0, "EIP-7708 transfer logs expected");
    // Block-wide log indices come from the receipts and match the source's,
    // with the transfer logs counted.
    let reported: Vec<u64> = b.reported_log_indices.iter().flatten().copied().collect();
    assert_eq!(all.iter().map(|l| u64::from(l.log_index)).collect::<Vec<_>>(), reported);
    // The system address is never in an eligible set, so its logs never
    // enter Logs_N (P27 §4.1); eligible logs keep their real indices.
    let others: Vec<[u8; 20]> = all.iter().map(|l| l.address).filter(|a| *a != system).take(1).collect();
    let picked = verified.logs_of(&others, Some(&txs)).unwrap();
    assert!(picked.iter().all(|l| l.address != system));
    assert!(!picked.is_empty());
    assert_eq!(picked, all.iter().filter(|l| l.address == others[0]).cloned().collect::<Vec<_>>());
}
