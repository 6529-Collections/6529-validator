//! Loads the real Ethereum data in `tests/fixtures` (see its README).
#![allow(dead_code)] // each test binary uses part of this module

use ethverify::json::{header_from_json_scheduled, receipts_from_json, transactions_from_json};
use ethverify::{Activation, Bytes, Header, ReceiptEnvelope, Schedule, Schema};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// The blocks around the 2026-10-11 cutoff; 26,165,481 is B_N, stamped 23:59:59.
pub const CUTOFF_BLOCKS: [u64; 4] = [26_165_479, 26_165_480, 26_165_481, 26_165_482];
/// B_N of cycle 20,737 (P27 §2.2).
pub const B_N: u64 = 26_165_481;
/// t_N of cycle 20,737: 2026-10-11T00:00:00Z.
pub const T_N: u64 = 1_791_676_800;
/// A finalized block of 2026-10-14 holding type-3 and type-4 transactions.
pub const TYPED_BLOCK: u64 = 26_193_563;
/// Every block whose full receipt list and full transaction list are fixtures.
pub const RECEIPT_BLOCKS: [u64; 5] = [26_165_479, 26_165_480, 26_165_481, 26_165_482, TYPED_BLOCK];
/// The fixture holding eth_getProof of a made-up account on a local devnet,
/// DEEP, and its block's header.
pub const PROOF_FIXTURE: &str = "proof-devnet.json";
/// A finalized Sepolia block under Glamsterdam with EIP-7708 logs.
pub const SEPOLIA_BLOCK: u64 = 11_916_429;
/// Osaka (Fusaka) on Sepolia: 2025-10-14 07:36:00 UTC, epoch 272,640 (EIP-7607).
pub const SEPOLIA_OSAKA_TIME: u64 = 1_760_427_360;
/// Amsterdam (Glamsterdam) on Sepolia: 2026-10-06 13:53:36 UTC (P27 §2.5).
pub const SEPOLIA_AMSTERDAM_TIME: u64 = 1_791_294_816;

pub struct Block {
    pub header_json: Value,
    pub header: Header,
    pub receipts_json: Vec<Value>,
    pub receipts: Vec<ReceiptEnvelope>,
    /// The full transactions of `eth_getBlockByNumber(n, true)`.
    pub transactions_json: Vec<Value>,
    /// Their EIP-2718 encodings, rebuilt from the JSON.
    pub transactions: Vec<Bytes>,
}

pub fn fixture(name: &str) -> Value {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn transactions_of(number: u64, block: &Value) -> (Vec<Value>, Vec<Bytes>) {
    let json = block["transactions"].as_array().expect("transactions").clone();
    let encoded = transactions_from_json(&json).unwrap_or_else(|e| panic!("block {number} transactions: {e}"));
    (json, encoded)
}

fn load_block(number: u64) -> Block {
    let doc = fixture(&format!("block-{number}.json"));
    let header_json = doc["header"].clone();
    let header = header_from_json_scheduled(&header_json, &Schedule::mainnet())
        .unwrap_or_else(|e| panic!("block {number} header: {e}"));
    let receipts_json = doc["receipts"].as_array().expect("receipts").clone();
    let receipts = receipts_from_json(&receipts_json).unwrap_or_else(|e| panic!("block {number} receipts: {e}"));
    let full = fixture(&format!("transactions-{number}.json"));
    assert_eq!(full["block"]["hash"], header_json["hash"], "transactions-{number}.json is another block");
    let (transactions_json, transactions) = transactions_of(number, &full["block"]);
    Block { header_json, header, receipts_json, receipts, transactions_json, transactions }
}

/// The fixture blocks, decoded once per test binary.
pub fn block(number: u64) -> &'static Block {
    static BLOCKS: OnceLock<BTreeMap<u64, Block>> = OnceLock::new();
    BLOCKS.get_or_init(|| RECEIPT_BLOCKS.iter().map(|&n| (n, load_block(n))).collect()).get(&number).expect("fixture")
}

pub fn cutoff_headers() -> Vec<Header> {
    CUTOFF_BLOCKS.iter().map(|&n| block(n).header.clone()).collect()
}

/// Sepolia from Osaka on, with Amsterdam at its Sepolia activation.
pub fn sepolia_schedule() -> Schedule {
    Schedule::new(vec![
        (Activation::Timestamp(SEPOLIA_OSAKA_TIME), Schema::Osaka),
        (Activation::Timestamp(SEPOLIA_AMSTERDAM_TIME), Schema::Amsterdam),
    ])
    .expect("Sepolia schedule")
}

/// The proof fixture's devnet: every fork to Osaka (Fusaka) from its
/// genesis.
pub fn devnet_schedule() -> Schedule {
    Schedule::new(vec![(Activation::Block(0), Schema::Osaka)]).expect("devnet schedule")
}

/// The Sepolia Glamsterdam block, decoded once per test binary.
pub fn sepolia_block() -> &'static Block {
    static BLOCK: OnceLock<Block> = OnceLock::new();
    BLOCK.get_or_init(|| {
        let doc = fixture(&format!("sepolia-block-{SEPOLIA_BLOCK}.json"));
        let header_json = doc["block"].clone();
        let header = header_from_json_scheduled(&header_json, &sepolia_schedule())
            .unwrap_or_else(|e| panic!("Sepolia block header: {e}"));
        let receipts_json = doc["receipts"].as_array().expect("receipts").clone();
        let receipts = receipts_from_json(&receipts_json).unwrap_or_else(|e| panic!("Sepolia receipts: {e}"));
        let (transactions_json, transactions) = transactions_of(SEPOLIA_BLOCK, &header_json);
        Block { header_json, header, receipts_json, receipts, transactions_json, transactions }
    })
}

/// The raw encodings of the items of one RLP list.
pub fn rlp_items(rlp: &[u8]) -> Vec<Vec<u8>> {
    use ethverify::alloy_rlp::Header as RlpHeader;
    let mut buf = rlp;
    let head = RlpHeader::decode(&mut buf).expect("list header");
    assert!(head.list && buf.len() == head.payload_length);
    let mut items = Vec::new();
    while !buf.is_empty() {
        let start = buf;
        let h = RlpHeader::decode(&mut buf).expect("item header");
        buf = &buf[h.payload_length..];
        items.push(start[..start.len() - buf.len()].to_vec());
    }
    items
}

/// An RLP list of already-encoded items.
pub fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.concat();
    let mut out = Vec::new();
    ethverify::alloy_rlp::Header { list: true, payload_length: payload.len() }.encode(&mut out);
    out.extend_from_slice(&payload);
    out
}

/// The header's fields with some changed, re-encoded under the same schema:
/// a different header, with a different hash.
pub fn altered(header: &Header, change: impl FnOnce(&mut ethverify::alloy_consensus::Header)) -> Header {
    let mut fields = header.fields().clone();
    change(&mut fields);
    Header::from_fields(fields, header.schema()).expect("altered header")
}

/// A hex string's bytes.
pub fn unhex(s: &str) -> Vec<u8> {
    ethverify::alloy_primitives::hex::decode(s.trim_start_matches("0x")).expect("hex")
}

/// A JSON quantity.
pub fn json_u64(v: &Value) -> u64 {
    u64::from_str_radix(v.as_str().expect("quantity").trim_start_matches("0x"), 16).expect("quantity")
}
