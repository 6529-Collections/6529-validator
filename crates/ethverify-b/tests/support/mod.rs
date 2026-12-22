//! Fixture loading for the integration tests: JSON-RPC values into the
//! library's types. Nothing here is trusted; every test checks it.

#![allow(dead_code)]

pub mod json;

use ethverify_b::hex::{decode, decode_fixed, quantity_u256, quantity_u64};
use ethverify_b::{
    decode_authenticated_header, keccak256, rebuild_header, AccessListItem, AccessListTx, AccountClaim, Authorization,
    BlobTx, DynamicFeeTx, Hash32, Header, LegacyTx, Log, Outcome, Receipt, Registry, SetCodeTx, StorageClaim,
    Transaction, VerifiedHeader, U256,
};
use json::Json;
use std::path::PathBuf;

/// P27 appendix A's cutoff pair with two parents.
pub const CUTOFF_BLOCKS: [u64; 4] = [26_165_479, 26_165_480, 26_165_481, 26_165_482];
/// B_N for cycle day 20,737 (t_N = 2026-10-11T00:00:00Z).
pub const CUTOFF_DAY: u32 = 20_737;
pub const CUTOFF_NUMBER: u64 = 26_165_481;
/// The recent finalized block with type-3 and type-4 transactions, and the
/// block of the proof fixtures.
pub const RECENT: u64 = 26_193_946;
/// Pre-Byzantium blocks with state-root receipts: Homestead's first block
/// (a contract creation) and the last block before Byzantium.
pub const HISTORY: [u64; 2] = [1_150_000, 4_369_999];
/// The Manifold lazy-claim contract of the proof fixture.
pub const CLAIM_CONTRACT: &str = "0x26bbea7803dcac346d5f5f135b57cf2c752a02be";
/// The address of the absence-proof fixture.
pub const ABSENT_ACCOUNT: &str = "0x6529652965296529652965296529652965296529";

/// P26 §2's four log-source contracts.
pub const P26_LOG_SOURCES: [&str; 4] = [
    "0x33fd426905f149f8376e227d0c9d3340aad17af1",
    "0x0c58ef43ff3032005e472cb5709f8908acb00205",
    "0x45882f9bc325e14fbb298a1df930c43a874b83ae",
    "0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d",
];

/// Every mainnet block fixture with transactions and receipts.
pub fn full_blocks() -> Vec<u64> {
    HISTORY.iter().chain(CUTOFF_BLOCKS.iter()).copied().chain([RECENT]).collect()
}

pub fn address(s: &str) -> [u8; 20] {
    decode_fixed::<20>(s).expect("address hex")
}

pub fn h32(s: &str) -> Hash32 {
    decode_fixed::<32>(s).expect("32-byte hex")
}

fn q64(v: &Json) -> u64 {
    quantity_u64(v.str()).expect("quantity")
}

fn q256(v: &Json) -> U256 {
    quantity_u256(v.str()).expect("quantity")
}

pub fn load(name: &str) -> Json {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    Json::parse(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

/// The header fields of a JSON-RPC block object. Only header fields are read;
/// the optional ones are present exactly when the JSON has them, so nothing
/// is dropped or invented.
pub fn header_from_json(b: &Json) -> Header {
    let hash = |k: &str| h32(b.at(k).str());
    let opt_hash = |k: &str| b.get(k).map(|v| h32(v.str()));
    let opt_u64 = |k: &str| b.get(k).map(q64);
    Header {
        parent_hash: hash("parentHash"),
        ommers_hash: hash("sha3Uncles"),
        beneficiary: address(b.at("miner").str()),
        state_root: hash("stateRoot"),
        transactions_root: hash("transactionsRoot"),
        receipts_root: hash("receiptsRoot"),
        logs_bloom: decode(b.at("logsBloom").str()).expect("bloom hex"),
        difficulty: q256(b.at("difficulty")),
        number: q64(b.at("number")),
        gas_limit: q64(b.at("gasLimit")),
        gas_used: q64(b.at("gasUsed")),
        timestamp: q64(b.at("timestamp")),
        extra_data: decode(b.at("extraData").str()).expect("extraData hex"),
        mix_hash: hash("mixHash"),
        nonce: decode_fixed::<8>(b.at("nonce").str()).expect("nonce"),
        base_fee_per_gas: b.get("baseFeePerGas").map(q256),
        withdrawals_root: opt_hash("withdrawalsRoot"),
        blob_gas_used: opt_u64("blobGasUsed"),
        excess_blob_gas: opt_u64("excessBlobGas"),
        parent_beacon_block_root: opt_hash("parentBeaconBlockRoot"),
        requests_hash: opt_hash("requestsHash"),
        block_access_list_hash: opt_hash("blockAccessListHash"),
        slot_number: opt_u64("slotNumber"),
    }
}

/// A JSON-RPC receipt as the consensus receipt.
pub fn receipt_from_json(r: &Json) -> Receipt {
    let tx_type = u8::try_from(q64(r.at("type"))).expect("type fits a byte");
    let outcome = match r.get("status") {
        Some(s) => match q64(s) {
            0 => Outcome::Status(false),
            1 => Outcome::Status(true),
            other => panic!("status {other}"),
        },
        None => Outcome::PostState(h32(r.at("root").str())),
    };
    let logs = r
        .at("logs")
        .arr()
        .iter()
        .map(|l| Log {
            address: address(l.at("address").str()),
            topics: l.at("topics").arr().iter().map(|t| h32(t.str())).collect(),
            data: decode(l.at("data").str()).expect("data hex"),
        })
        .collect();
    Receipt { tx_type, outcome, cumulative_gas_used: q64(r.at("cumulativeGasUsed")), logs }
}

fn access_list(t: &Json) -> Vec<AccessListItem> {
    t.at("accessList")
        .arr()
        .iter()
        .map(|e| AccessListItem {
            address: address(e.at("address").str()),
            storage_keys: e.at("storageKeys").arr().iter().map(|k| h32(k.str())).collect(),
        })
        .collect()
}

/// `to`: JSON `null` (or absent) for a contract creation.
fn to(t: &Json) -> Option<[u8; 20]> {
    match t.get("to") {
        None | Some(Json::Null) => None,
        Some(v) => Some(address(v.str())),
    }
}

/// The typed transactions' parity: `yParity`, which equals `v` for them.
fn y_parity(t: &Json) -> U256 {
    let y = q256(t.at("yParity"));
    assert_eq!(y, q256(t.at("v")), "yParity and v disagree");
    y
}

/// A JSON-RPC transaction object as the consensus transaction, field for
/// field: every value is a quantity or data string parsed strictly, so the
/// canonical encoding is exactly what the JSON says.
pub fn transaction_from_json(t: &Json) -> Transaction {
    let data = || decode(t.at("input").str()).expect("input hex");
    match q64(t.at("type")) {
        0 => Transaction::Legacy(LegacyTx {
            nonce: q64(t.at("nonce")),
            gas_price: q256(t.at("gasPrice")),
            gas_limit: q64(t.at("gas")),
            to: to(t),
            value: q256(t.at("value")),
            data: data(),
            v: q256(t.at("v")),
            r: q256(t.at("r")),
            s: q256(t.at("s")),
        }),
        1 => Transaction::AccessList(AccessListTx {
            chain_id: q64(t.at("chainId")),
            nonce: q64(t.at("nonce")),
            gas_price: q256(t.at("gasPrice")),
            gas_limit: q64(t.at("gas")),
            to: to(t),
            value: q256(t.at("value")),
            data: data(),
            access_list: access_list(t),
            y_parity: y_parity(t),
            r: q256(t.at("r")),
            s: q256(t.at("s")),
        }),
        2 => Transaction::DynamicFee(DynamicFeeTx {
            chain_id: q64(t.at("chainId")),
            nonce: q64(t.at("nonce")),
            max_priority_fee_per_gas: q256(t.at("maxPriorityFeePerGas")),
            max_fee_per_gas: q256(t.at("maxFeePerGas")),
            gas_limit: q64(t.at("gas")),
            to: to(t),
            value: q256(t.at("value")),
            data: data(),
            access_list: access_list(t),
            y_parity: y_parity(t),
            r: q256(t.at("r")),
            s: q256(t.at("s")),
        }),
        3 => Transaction::Blob(BlobTx {
            chain_id: q64(t.at("chainId")),
            nonce: q64(t.at("nonce")),
            max_priority_fee_per_gas: q256(t.at("maxPriorityFeePerGas")),
            max_fee_per_gas: q256(t.at("maxFeePerGas")),
            gas_limit: q64(t.at("gas")),
            to: to(t).expect("a blob transaction has a recipient"),
            value: q256(t.at("value")),
            data: data(),
            access_list: access_list(t),
            max_fee_per_blob_gas: q256(t.at("maxFeePerBlobGas")),
            blob_versioned_hashes: t.at("blobVersionedHashes").arr().iter().map(|h| h32(h.str())).collect(),
            y_parity: y_parity(t),
            r: q256(t.at("r")),
            s: q256(t.at("s")),
        }),
        4 => Transaction::SetCode(SetCodeTx {
            chain_id: q64(t.at("chainId")),
            nonce: q64(t.at("nonce")),
            max_priority_fee_per_gas: q256(t.at("maxPriorityFeePerGas")),
            max_fee_per_gas: q256(t.at("maxFeePerGas")),
            gas_limit: q64(t.at("gas")),
            to: to(t).expect("a set-code transaction has a recipient"),
            value: q256(t.at("value")),
            data: data(),
            access_list: access_list(t),
            authorization_list: t
                .at("authorizationList")
                .arr()
                .iter()
                .map(|a| Authorization {
                    chain_id: q256(a.at("chainId")),
                    address: address(a.at("address").str()),
                    nonce: q64(a.at("nonce")),
                    y_parity: u8::try_from(q64(a.at("yParity"))).expect("parity fits a byte"),
                    r: q256(a.at("r")),
                    s: q256(a.at("s")),
                })
                .collect(),
            y_parity: y_parity(t),
            r: q256(t.at("r")),
            s: q256(t.at("s")),
        }),
        other => panic!("transaction type {other}"),
    }
}

/// One block fixture.
pub struct Block {
    pub json: Json,
    pub header: Header,
    /// The hash the provider reported (data, not evidence).
    pub reported_hash: Hash32,
    pub receipts: Vec<Receipt>,
    /// The provider's `logIndex` of each log, per receipt.
    pub reported_log_indices: Vec<Vec<u64>>,
    /// The provider's `transactionHash` of each receipt.
    pub reported_receipt_tx_hashes: Vec<Hash32>,
    pub transactions: Vec<Transaction>,
    /// The provider's `hash` of each transaction.
    pub reported_tx_hashes: Vec<Hash32>,
}

impl Block {
    /// The header rebuilt under the mainnet registry and checked against the
    /// reported hash. In the validator the expected hash comes from the
    /// chain walk to a finalized anchor; here the chain tests do that.
    pub fn decoded(&self) -> VerifiedHeader {
        rebuild_header(self.header.clone(), &self.reported_hash, &Registry::mainnet()).expect("real header rebuilds")
    }
}

/// A mainnet block fixture.
pub fn block(number: u64) -> Block {
    block_file(&format!("block-{number}.json"))
}

/// A Sepolia block fixture.
pub fn sepolia_block(number: u64) -> Block {
    block_file(&format!("sepolia-block-{number}.json"))
}

/// A block fixture by file name; receipts and transactions are empty when
/// the file has none.
pub fn block_file(name: &str) -> Block {
    let json = load(name);
    let b = json.at("block");
    let header = header_from_json(b);
    let reported_hash = h32(b.at("hash").str());
    let none: [Json; 0] = [];
    let receipts_json = json.get("receipts").map_or(&none[..], |r| r.arr());
    let receipts = receipts_json.iter().map(receipt_from_json).collect();
    let reported_log_indices =
        receipts_json.iter().map(|r| r.at("logs").arr().iter().map(|l| q64(l.at("logIndex"))).collect()).collect();
    let reported_receipt_tx_hashes = receipts_json.iter().map(|r| h32(r.at("transactionHash").str())).collect();
    let txs_json = json.get("transactions").map_or(&none[..], |t| t.arr());
    let transactions = txs_json.iter().map(transaction_from_json).collect();
    let reported_tx_hashes = txs_json.iter().map(|t| h32(t.at("hash").str())).collect();
    Block {
        json,
        header,
        reported_hash,
        receipts,
        reported_log_indices,
        reported_receipt_tx_hashes,
        transactions,
        reported_tx_hashes,
    }
}

/// The raw RLP of the cutoff blocks' headers, rebuilt from JSON, oldest first.
pub fn cutoff_raw_headers() -> Vec<Vec<u8>> {
    CUTOFF_BLOCKS.iter().map(|&n| block(n).decoded().raw().to_vec()).collect()
}

/// A synthetic header made verified under its own hash. Tests use it to
/// exercise rules on headers no real block has; the trust is in the hash
/// passed, as in the validator it is in the anchor.
pub fn self_verified(header: &Header, registry: &Registry) -> VerifiedHeader {
    let raw = header.encode_present().expect("a layout");
    decode_authenticated_header(&raw, &keccak256(&raw), registry).expect("synthetic header decodes")
}

/// A proof fixture by file name: block number, account claim and storage
/// claims.
pub fn proof_file(name: &str) -> (u64, AccountClaim, Vec<StorageClaim>) {
    let json = load(name);
    let number = q64(json.at("blockNumber"));
    let p = json.at("proof");
    let nodes = |v: &Json| v.arr().iter().map(|n| decode(n.str()).expect("node hex")).collect::<Vec<_>>();
    let account = AccountClaim {
        address: address(p.at("address").str()),
        nonce: q64(p.at("nonce")),
        balance: q256(p.at("balance")),
        storage_hash: h32(p.at("storageHash").str()),
        code_hash: h32(p.at("codeHash").str()),
        proof: nodes(p.at("accountProof")),
    };
    let storage = p
        .at("storageProof")
        .arr()
        .iter()
        .map(|s| {
            // The answer echoes the requested key ("0x0"); slots are 32 bytes.
            StorageClaim {
                slot: q256(s.at("key")).to_be_bytes(),
                value: q256(s.at("value")),
                proof: nodes(s.at("proof")),
            }
        })
        .collect();
    (number, account, storage)
}

/// The claim-contract proof fixture.
pub fn proof() -> (u64, AccountClaim, Vec<StorageClaim>) {
    proof_file(&format!("proof-{RECENT}.json"))
}

/// The absence-proof fixture, as the endpoint served it.
pub fn absent_proof() -> (u64, AccountClaim, Vec<StorageClaim>) {
    proof_file(&format!("proof-absent-{RECENT}.json"))
}
