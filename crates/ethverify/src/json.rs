//! Ethereum JSON-RPC objects to the consensus types the verifiers take
//! (feature `json`). Pure: it converts values handed to it and fetches nothing.
//!
//! A JSON-RPC answer is a source's claim, never evidence. Headers are
//! rebuilt under an explicit schema and accepted only through strict
//! decoding, so their hash is computed, not read (P27 §2.5 rule 2); a header
//! member the schema does not know is refused, never dropped. Receipts and
//! transactions are rebuilt in their consensus encoding; any field this
//! conversion does not read cannot change the receipts or transactions
//! root, and a wrong guess about one fails closed at the trie check
//! (P52 §3.3 step 5).
//!
//! No hash has vouched for an answer yet, so a format this conversion does
//! not know (an unknown header member, a receipt or transaction type other
//! than 0-4) is [`Error::UnauthenticatedFormat`]: UNAVAILABLE from that
//! source, never a schema pause. Only authenticated data is UNKNOWN_FORMAT
//! (see [`crate::Error`]); to tell a new fork from a faulty source, read the
//! raw header and decode it with [`crate::Header::decode_linked`].
//!
//! Hex follows the execution-apis encoding. A QUANTITY is `0x0`, or `0x`
//! and lowercase hex digits without a leading zero: uppercase digits are
//! refused. DATA is `0x` and an even number of hex digits, of either case,
//! since some clients write addresses with EIP-55 checksum capitals.

use crate::schema::{Schedule, Schema};
use crate::state::{AccountProof, StorageProof};
use crate::{bloom::bloom_of_logs, Error, Header};
use alloy_consensus::{
    Eip658Value, Receipt, ReceiptEnvelope, ReceiptWithBloom, Signed, TxEip1559, TxEip2930, TxEip4844, TxEip7702,
    TxLegacy,
};
use alloy_eips::eip2930::{AccessList, AccessListItem};
use alloy_eips::eip7702::{Authorization, SignedAuthorization};
use alloy_primitives::{keccak256, Address, Bloom, Bytes, Log, LogData, Signature, TxKind, B256, B64, U256};
use serde_json::{Map, Value};

/// JSON-RPC member names of the header fields, in RLP order (as
/// [`crate::schema::HEADER_FIELDS`]).
pub const HEADER_JSON_FIELDS: [&str; 23] = [
    "parentHash",
    "sha3Uncles",
    "miner",
    "stateRoot",
    "transactionsRoot",
    "receiptsRoot",
    "logsBloom",
    "difficulty",
    "number",
    "gasLimit",
    "gasUsed",
    "timestamp",
    "extraData",
    "mixHash",
    "nonce",
    "baseFeePerGas",
    "withdrawalsRoot",
    "blobGasUsed",
    "excessBlobGas",
    "parentBeaconBlockRoot",
    "requestsHash",
    "blockAccessListHash",
    "slotNumber",
];

/// Members of an `eth_getBlockBy*` answer that are not header fields: the
/// block's hash and size, the body, and the pre-merge total difficulty.
pub const BLOCK_JSON_NON_HEADER: [&str; 6] =
    ["hash", "size", "totalDifficulty", "transactions", "uncles", "withdrawals"];

fn bad(msg: impl Into<String>) -> Error {
    Error::Json(msg.into())
}

fn object<'a>(v: &'a Value, what: &str) -> Result<&'a Map<String, Value>, Error> {
    v.as_object().ok_or_else(|| bad(format!("{what} is not an object")))
}

fn member<'a>(m: &'a Map<String, Value>, key: &str) -> Result<&'a Value, Error> {
    m.get(key).ok_or_else(|| bad(format!("missing {key}")))
}

fn hex_digits<'a>(v: &'a Value, key: &str) -> Result<&'a str, Error> {
    let s = v.as_str().ok_or_else(|| bad(format!("{key} is not a string")))?;
    let digits = s.strip_prefix("0x").ok_or_else(|| bad(format!("{key} lacks 0x: {s}")))?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad(format!("{key} is not hex: {s}")));
    }
    Ok(digits)
}

/// A JSON-RPC QUANTITY: `0x0`, or `0x` and lowercase hex digits without a
/// leading zero (execution-apis `uint`: `^0x(0|[1-9a-f][0-9a-f]*)$`).
fn quantity_digits<'a>(v: &'a Value, key: &str) -> Result<&'a str, Error> {
    let digits = hex_digits(v, key)?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return Err(bad(format!("{key} is not a canonical quantity: 0x{digits}")));
    }
    if digits.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(bad(format!("{key} has uppercase hex digits: 0x{digits}")));
    }
    Ok(digits)
}

fn quantity_u64(v: &Value, key: &str) -> Result<u64, Error> {
    let digits = quantity_digits(v, key)?;
    u64::from_str_radix(digits, 16).map_err(|_| bad(format!("{key} exceeds 64 bits: 0x{digits}")))
}

fn quantity_u128(v: &Value, key: &str) -> Result<u128, Error> {
    let digits = quantity_digits(v, key)?;
    u128::from_str_radix(digits, 16).map_err(|_| bad(format!("{key} exceeds 128 bits: 0x{digits}")))
}

fn quantity_u256(v: &Value, key: &str) -> Result<U256, Error> {
    let digits = quantity_digits(v, key)?;
    U256::from_str_radix(digits, 16).map_err(|_| bad(format!("{key} exceeds 256 bits: 0x{digits}")))
}

/// A JSON-RPC DATA value: `0x` and an even number of hex digits.
fn data(v: &Value, key: &str) -> Result<Vec<u8>, Error> {
    let digits = hex_digits(v, key)?;
    alloy_primitives::hex::decode(digits).map_err(|_| bad(format!("{key} has an odd number of hex digits")))
}

fn fixed<const N: usize>(v: &Value, key: &str) -> Result<[u8; N], Error> {
    let bytes = data(v, key)?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| bad(format!("{key} has {} bytes, not {N}", bytes.len())))
}

fn address(v: &Value, key: &str) -> Result<Address, Error> {
    fixed::<20>(v, key).map(Address::from)
}

fn hash(v: &Value, key: &str) -> Result<B256, Error> {
    fixed::<32>(v, key).map(B256::from)
}

fn array<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>, Error> {
    v.as_array().ok_or_else(|| bad(format!("{key} is not an array")))
}

/// Rebuilds a header from an `eth_getBlockByNumber`/`eth_getBlockByHash`
/// answer under an explicit schema.
///
/// The members must be exactly the schema's header fields, plus any of
/// [`BLOCK_JSON_NON_HEADER`]. If the answer carries `hash`, it must equal
/// the computed hash; it is a consistency check only, since the hash that
/// counts is the one linked to an anchor.
///
/// # Errors
///
/// [`Error::UnauthenticatedFormat`] for a member the schema does not have
/// (a later fork's field, or one no schema knows) or a schema field that is
/// missing; [`Error::Json`] for a malformed value;
/// [`Error::HeaderHashMismatch`] if the answer's own `hash` differs.
pub fn header_from_json(v: &Value, schema: Schema) -> Result<Header, Error> {
    let m = object(v, "block")?;
    let n = schema.header_field_count();
    for key in m.keys() {
        match HEADER_JSON_FIELDS.iter().position(|f| f == key) {
            Some(i) if i >= n => return Err(Error::unauthenticated(format!("{schema} header has no {key}"))),
            Some(_) => {}
            None if BLOCK_JSON_NON_HEADER.contains(&key.as_str()) => {}
            None => return Err(Error::unauthenticated(format!("unknown header member {key}"))),
        }
    }
    let field = |i: usize| -> Result<&Value, Error> {
        let key = HEADER_JSON_FIELDS[i];
        m.get(key).ok_or_else(|| Error::unauthenticated(format!("{schema} header needs {key}")))
    };
    let word = |i: usize| -> Result<B256, Error> { hash(field(i)?, HEADER_JSON_FIELDS[i]) };
    let int = |i: usize| -> Result<u64, Error> { quantity_u64(field(i)?, HEADER_JSON_FIELDS[i]) };
    let opt_hash = |i: usize| -> Result<Option<B256>, Error> { (i < n).then(|| word(i)).transpose() };
    let opt_int = |i: usize| -> Result<Option<u64>, Error> { (i < n).then(|| int(i)).transpose() };

    let inner = alloy_consensus::Header {
        parent_hash: word(0)?,
        ommers_hash: word(1)?,
        beneficiary: address(field(2)?, "miner")?,
        state_root: word(3)?,
        transactions_root: word(4)?,
        receipts_root: word(5)?,
        logs_bloom: Bloom::from(fixed::<256>(field(6)?, "logsBloom")?),
        difficulty: quantity_u256(field(7)?, "difficulty")?,
        number: int(8)?,
        gas_limit: int(9)?,
        gas_used: int(10)?,
        timestamp: int(11)?,
        extra_data: Bytes::from(data(field(12)?, "extraData")?),
        mix_hash: word(13)?,
        nonce: B64::from(fixed::<8>(field(14)?, "nonce")?),
        base_fee_per_gas: opt_int(15)?,
        withdrawals_root: opt_hash(16)?,
        blob_gas_used: opt_int(17)?,
        excess_blob_gas: opt_int(18)?,
        parent_beacon_block_root: opt_hash(19)?,
        requests_hash: opt_hash(20)?,
        block_access_list_hash: opt_hash(21)?,
        slot_number: opt_int(22)?,
    };
    let header = Header::from_fields(inner, schema)?;
    if let Some(claimed) = m.get("hash") {
        let claimed = B256::from(fixed::<32>(claimed, "hash")?);
        if claimed != header.hash() {
            return Err(Error::HeaderHashMismatch {
                number: header.number(),
                expected: claimed,
                computed: header.hash(),
            });
        }
    }
    Ok(header)
}

/// [`header_from_json`] under the schema the schedule selects for the
/// answer's number and timestamp.
///
/// # Errors
///
/// As [`header_from_json`], and [`Error::UnauthenticatedFormat`] if the
/// schedule has no schema for the block the answer claims to be.
pub fn header_from_json_scheduled(v: &Value, schedule: &Schedule) -> Result<Header, Error> {
    let m = object(v, "block")?;
    let number = quantity_u64(member(m, "number")?, "number")?;
    let timestamp = quantity_u64(member(m, "timestamp")?, "timestamp")?;
    header_from_json(v, schedule.lookup(number, timestamp).map_err(Error::unauthenticated)?)
}

fn log_from_json(v: &Value) -> Result<Log, Error> {
    let m = object(v, "log")?;
    let address = address(member(m, "address")?, "address")?;
    let topics =
        array(member(m, "topics")?, "topics")?.iter().map(|t| hash(t, "topic")).collect::<Result<Vec<_>, _>>()?;
    let data = Bytes::from(data(member(m, "data")?, "data")?);
    let data = LogData::new(topics, data).ok_or_else(|| Error::unauthenticated("a log with more than four topics"))?;
    Ok(Log { address, data })
}

/// Rebuilds one `eth_getTransactionReceipt` answer in its consensus form:
/// its EIP-2718 type, EIP-658 status, cumulative gas, bloom and logs.
///
/// The bloom is recomputed from the logs, as a source may omit it (eth/69);
/// if the answer carries `logsBloom`, it must agree.
///
/// # Errors
///
/// [`Error::UnauthenticatedFormat`] for a type other than 0-4, a
/// pre-Byzantium `root` instead of `status`, or a log with more than four
/// topics; [`Error::Json`] for anything malformed.
pub fn receipt_from_json(v: &Value) -> Result<ReceiptEnvelope, Error> {
    let m = object(v, "receipt")?;
    let ty = quantity_u64(member(m, "type")?, "type")?;
    if m.contains_key("root") {
        return Err(Error::unauthenticated("a pre-Byzantium receipt (root, not status)"));
    }
    let status = match quantity_u64(member(m, "status")?, "status")? {
        0 => false,
        1 => true,
        s => return Err(bad(format!("status {s}"))),
    };
    let cumulative_gas_used = quantity_u64(member(m, "cumulativeGasUsed")?, "cumulativeGasUsed")?;
    let logs = array(member(m, "logs")?, "logs")?.iter().map(log_from_json).collect::<Result<Vec<_>, _>>()?;
    let logs_bloom = bloom_of_logs(&logs);
    if let Some(claimed) = m.get("logsBloom") {
        if Bloom::from(fixed::<256>(claimed, "logsBloom")?) != logs_bloom {
            return Err(bad("logsBloom is not the bloom of the receipt's logs"));
        }
    }
    let r = ReceiptWithBloom {
        receipt: Receipt { status: Eip658Value::Eip658(status), cumulative_gas_used, logs },
        logs_bloom,
    };
    Ok(match ty {
        0 => ReceiptEnvelope::Legacy(r),
        1 => ReceiptEnvelope::Eip2930(r),
        2 => ReceiptEnvelope::Eip1559(r),
        3 => ReceiptEnvelope::Eip4844(r),
        4 => ReceiptEnvelope::Eip7702(r),
        other => return Err(Error::unauthenticated(format!("receipt type {other}"))),
    })
}

/// [`receipt_from_json`] for a block's receipts in transaction order. Where
/// an answer carries `transactionIndex`, it must equal its position.
///
/// # Errors
///
/// As [`receipt_from_json`], and [`Error::Json`] for a receipt out of place.
pub fn receipts_from_json(values: &[Value]) -> Result<Vec<ReceiptEnvelope>, Error> {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            check_index(v, i, "receipt")?;
            receipt_from_json(v)
        })
        .collect()
}

fn check_index(v: &Value, i: usize, what: &str) -> Result<(), Error> {
    if let Some(index) = object(v, what)?.get("transactionIndex") {
        if quantity_u64(index, "transactionIndex")? != i as u64 {
            return Err(bad(format!("{what} at position {i} has another transactionIndex")));
        }
    }
    Ok(())
}

/// A transaction's `to`: `null` for a contract creation.
fn tx_kind(v: &Value) -> Result<TxKind, Error> {
    if v.is_null() {
        Ok(TxKind::Create)
    } else {
        address(v, "to").map(TxKind::Call)
    }
}

fn access_list(v: &Value) -> Result<AccessList, Error> {
    let items = array(v, "accessList")?
        .iter()
        .map(|item| {
            let m = object(item, "access list item")?;
            Ok(AccessListItem {
                address: address(member(m, "address")?, "address")?,
                storage_keys: array(member(m, "storageKeys")?, "storageKeys")?
                    .iter()
                    .map(|k| hash(k, "storageKey"))
                    .collect::<Result<_, Error>>()?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(AccessList(items))
}

fn authorization_list(v: &Value) -> Result<Vec<SignedAuthorization>, Error> {
    array(v, "authorizationList")?
        .iter()
        .map(|a| {
            let m = object(a, "authorization")?;
            let inner = Authorization {
                chain_id: quantity_u256(member(m, "chainId")?, "chainId")?,
                address: address(member(m, "address")?, "address")?,
                nonce: quantity_u64(member(m, "nonce")?, "nonce")?,
            };
            // EIP-7702 bounds an authorization's y_parity by 2^8 only.
            let y_parity = u8::try_from(quantity_u64(member(m, "yParity")?, "yParity")?)
                .map_err(|_| bad("authorization yParity exceeds 8 bits"))?;
            let r = quantity_u256(member(m, "r")?, "r")?;
            let s = quantity_u256(member(m, "s")?, "s")?;
            Ok(SignedAuthorization::new_unchecked(inner, y_parity, r, s))
        })
        .collect()
}

/// The signature parity of a typed transaction: `yParity`, 0 or 1, and `v`
/// equal to it where both are given.
fn y_parity(m: &Map<String, Value>) -> Result<bool, Error> {
    let y = m.get("yParity").map(|v| quantity_u64(v, "yParity")).transpose()?;
    let v = m.get("v").map(|v| quantity_u64(v, "v")).transpose()?;
    let parity = match (y, v) {
        (Some(y), Some(v)) if y != v => return Err(bad(format!("yParity {y} but v {v}"))),
        (Some(p), _) | (None, Some(p)) => p,
        (None, None) => return Err(bad("missing yParity")),
    };
    match parity {
        0 => Ok(false),
        1 => Ok(true),
        p => Err(bad(format!("yParity {p}"))),
    }
}

/// A legacy transaction's chain id and parity from its `v`: 27 or 28
/// before EIP-155, chainId * 2 + 35 + parity after it.
fn legacy_v(m: &Map<String, Value>) -> Result<(Option<u64>, bool), Error> {
    let v = quantity_u256(member(m, "v")?, "v")?;
    let (chain_id, parity) = if v == U256::from(27) || v == U256::from(28) {
        (None, v == U256::from(28))
    } else if v >= U256::from(35) {
        let eip155 = v - U256::from(35);
        let chain_id = u64::try_from(eip155 >> 1).map_err(|_| bad(format!("v {v} gives a chain id over 64 bits")))?;
        (Some(chain_id), eip155.bit(0))
    } else {
        return Err(bad(format!("legacy v {v} is neither 27, 28 nor EIP-155")));
    };
    if let (Some(derived), Some(claimed)) = (chain_id, m.get("chainId")) {
        let claimed = quantity_u64(claimed, "chainId")?;
        if claimed != derived {
            return Err(bad(format!("chainId {claimed} but v gives {derived}")));
        }
    }
    Ok((chain_id, parity))
}

/// Rebuilds one transaction of an `eth_getBlockByNumber(n, true)` or
/// `eth_getTransactionByHash` answer in its canonical EIP-2718 encoding:
/// the RLP list of a legacy transaction (EIP-155 `v` derived from the
/// chain id), or the type byte and the RLP list of a type 1-4 transaction,
/// signature last.
///
/// Members the encoding does not hold (`hash`, `from`, `blockHash`, the
/// effective `gasPrice` of a fee-market transaction) are not read, except
/// that `hash`, if present, must be keccak256 of the encoding. The result is
/// still only a claim: [`crate::verify_transactions`] authenticates it
/// against the header's transactionsRoot.
///
/// # Errors
///
/// [`Error::UnauthenticatedFormat`] for a type other than 0-4;
/// [`Error::Json`] for a malformed or missing member, a value out of range,
/// or a `hash` that is not the encoding's.
pub fn transaction_from_json(v: &Value) -> Result<Bytes, Error> {
    let m = object(v, "transaction")?;
    let ty = quantity_u64(member(m, "type")?, "type")?;
    let q64 = |key: &str| quantity_u64(member(m, key)?, key);
    let q128 = |key: &str| quantity_u128(member(m, key)?, key);
    let rs = || -> Result<(U256, U256), Error> {
        Ok((quantity_u256(member(m, "r")?, "r")?, quantity_u256(member(m, "s")?, "s")?))
    };
    let to_address = || -> Result<Address, Error> { address(member(m, "to")?, "to") };
    let nonce = q64("nonce")?;
    let gas_limit = q64("gas")?;
    let value = quantity_u256(member(m, "value")?, "value")?;
    let input = Bytes::from(data(member(m, "input")?, "input")?);
    let mut out = Vec::new();
    match ty {
        0 => {
            let (chain_id, parity) = legacy_v(m)?;
            let tx = TxLegacy {
                chain_id,
                nonce,
                gas_price: q128("gasPrice")?,
                gas_limit,
                to: tx_kind(member(m, "to")?)?,
                value,
                input,
            };
            let (r, s) = rs()?;
            Signed::new_unhashed(tx, Signature::new(r, s, parity)).eip2718_encode(&mut out);
        }
        1..=4 => {
            let chain_id = q64("chainId")?;
            let access_list = access_list(member(m, "accessList")?)?;
            let (r, s) = rs()?;
            let signature = Signature::new(r, s, y_parity(m)?);
            match ty {
                1 => {
                    let tx = TxEip2930 {
                        chain_id,
                        nonce,
                        gas_price: q128("gasPrice")?,
                        gas_limit,
                        to: tx_kind(member(m, "to")?)?,
                        value,
                        access_list,
                        input,
                    };
                    Signed::new_unhashed(tx, signature).eip2718_encode(&mut out);
                }
                2 => {
                    let tx = TxEip1559 {
                        chain_id,
                        nonce,
                        gas_limit,
                        max_fee_per_gas: q128("maxFeePerGas")?,
                        max_priority_fee_per_gas: q128("maxPriorityFeePerGas")?,
                        to: tx_kind(member(m, "to")?)?,
                        value,
                        access_list,
                        input,
                    };
                    Signed::new_unhashed(tx, signature).eip2718_encode(&mut out);
                }
                3 => {
                    let tx = TxEip4844 {
                        chain_id,
                        nonce,
                        gas_limit,
                        max_fee_per_gas: q128("maxFeePerGas")?,
                        max_priority_fee_per_gas: q128("maxPriorityFeePerGas")?,
                        to: to_address()?,
                        value,
                        access_list,
                        blob_versioned_hashes: array(member(m, "blobVersionedHashes")?, "blobVersionedHashes")?
                            .iter()
                            .map(|h| hash(h, "blobVersionedHash"))
                            .collect::<Result<_, _>>()?,
                        max_fee_per_blob_gas: q128("maxFeePerBlobGas")?,
                        input,
                    };
                    Signed::new_unhashed(tx, signature).eip2718_encode(&mut out);
                }
                _ => {
                    let tx = TxEip7702 {
                        chain_id,
                        nonce,
                        gas_limit,
                        max_fee_per_gas: q128("maxFeePerGas")?,
                        max_priority_fee_per_gas: q128("maxPriorityFeePerGas")?,
                        to: to_address()?,
                        value,
                        access_list,
                        authorization_list: authorization_list(member(m, "authorizationList")?)?,
                        input,
                    };
                    Signed::new_unhashed(tx, signature).eip2718_encode(&mut out);
                }
            }
        }
        other => return Err(Error::unauthenticated(format!("transaction type {other}"))),
    }
    if let Some(claimed) = m.get("hash") {
        let claimed = hash(claimed, "hash")?;
        let computed = keccak256(&out);
        if claimed != computed {
            return Err(bad(format!("transaction hash {claimed} is not keccak256 of its encoding, {computed}")));
        }
    }
    Ok(Bytes::from(out))
}

/// [`transaction_from_json`] for the `transactions` array of an
/// `eth_getBlockByNumber(n, true)` answer, in block order. Where a
/// transaction carries `transactionIndex`, it must equal its position.
///
/// # Errors
///
/// As [`transaction_from_json`]; [`Error::Json`] for a transaction out of
/// place, or for a bare hash (an answer to `eth_getBlockByNumber(n, false)`).
pub fn transactions_from_json(values: &[Value]) -> Result<Vec<Bytes>, Error> {
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            if v.is_string() {
                return Err(bad(format!("transaction {i} is a hash: fetch the block with full transactions")));
            }
            check_index(v, i, "transaction")?;
            transaction_from_json(v)
        })
        .collect()
}

/// A storage key: a 32-byte word, given as up to 64 hex digits.
fn slot_key(v: &Value) -> Result<B256, Error> {
    let digits = hex_digits(v, "key")?;
    if digits.is_empty() || digits.len() > 64 {
        return Err(bad(format!("storage key of {} hex digits", digits.len())));
    }
    let padded = format!("{digits:0>64}");
    alloy_primitives::hex::decode(padded)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .map(B256::from)
        .ok_or_else(|| bad("storage key is not hex"))
}

fn nodes(v: &Value, key: &str) -> Result<Vec<Bytes>, Error> {
    array(v, key)?.iter().map(|n| data(n, key).map(Bytes::from)).collect()
}

/// Converts an `eth_getProof` answer (EIP-1186).
///
/// # Errors
///
/// [`Error::Json`] for a missing or malformed member.
pub fn account_proof_from_json(v: &Value) -> Result<AccountProof, Error> {
    let m = object(v, "proof")?;
    let storage_proof = array(member(m, "storageProof")?, "storageProof")?
        .iter()
        .map(|s| {
            let s = object(s, "storage proof")?;
            Ok(StorageProof {
                key: slot_key(member(s, "key")?)?,
                value: quantity_u256(member(s, "value")?, "value")?,
                proof: nodes(member(s, "proof")?, "proof")?,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(AccountProof {
        address: address(member(m, "address")?, "address")?,
        balance: quantity_u256(member(m, "balance")?, "balance")?,
        nonce: quantity_u64(member(m, "nonce")?, "nonce")?,
        code_hash: hash(member(m, "codeHash")?, "codeHash")?,
        storage_hash: hash(member(m, "storageHash")?, "storageHash")?,
        account_proof: nodes(member(m, "accountProof")?, "accountProof")?,
        storage_proof,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quantities_are_canonical() {
        assert_eq!(quantity_u64(&json!("0x0"), "q").unwrap(), 0);
        assert_eq!(quantity_u64(&json!("0x1f"), "q").unwrap(), 31);
        for bad in ["0x", "0x01", "1f", "0xg", "0x10000000000000000"] {
            assert!(quantity_u64(&json!(bad), "q").is_err(), "{bad}");
        }
        assert!(quantity_u64(&json!(5), "q").is_err());
    }

    /// The execution-apis `uint` is lowercase: an uppercase digit is refused
    /// in every quantity width, even where its value is unambiguous.
    #[test]
    fn quantities_refuse_uppercase_hex() {
        for bad in ["0x1F", "0xA", "0X1f", "0xaB"] {
            assert!(matches!(quantity_u64(&json!(bad), "q"), Err(Error::Json(_))), "{bad}");
            assert!(matches!(quantity_u128(&json!(bad), "q"), Err(Error::Json(_))), "{bad}");
            assert!(matches!(quantity_u256(&json!(bad), "q"), Err(Error::Json(_))), "{bad}");
        }
        // DATA keeps either case: EIP-55 checksum capitals are valid.
        assert_eq!(fixed::<2>(&json!("0xABcd"), "d").unwrap(), [0xab, 0xcd]);
    }

    #[test]
    fn data_and_fixed_widths() {
        assert_eq!(data(&json!("0x"), "d").unwrap(), Vec::<u8>::new());
        assert!(data(&json!("0xabc"), "d").is_err());
        assert!(fixed::<2>(&json!("0xabcdef"), "d").is_err());
        assert_eq!(fixed::<2>(&json!("0xabcd"), "d").unwrap(), [0xab, 0xcd]);
    }

    #[test]
    fn slot_keys_pad_left() {
        assert_eq!(slot_key(&json!("0x0")).unwrap(), B256::ZERO);
        assert_eq!(slot_key(&json!("0x01")).unwrap(), B256::with_last_byte(1));
        assert!(slot_key(&json!(format!("0x{}", "1".repeat(65)))).is_err());
    }

    /// Formats a JSON answer cannot be converted into are the source's
    /// fault: never UNKNOWN_FORMAT, which needs authenticated data.
    #[test]
    fn receipt_types_and_status() {
        let r =
            |ty: &str, status: &str| json!({"type": ty, "status": status, "cumulativeGasUsed": "0x5208", "logs": []});
        assert!(matches!(receipt_from_json(&r("0x4", "0x1")).unwrap(), ReceiptEnvelope::Eip7702(_)));
        let err = receipt_from_json(&r("0x5", "0x1")).unwrap_err();
        assert!(matches!(err, Error::UnauthenticatedFormat(_)) && !err.is_unknown_format(), "{err}");
        assert!(receipt_from_json(&r("0x2", "0x2")).is_err());
        let mut legacy = r("0x0", "0x1");
        legacy["root"] = json!(format!("0x{}", "00".repeat(32)));
        let err = receipt_from_json(&legacy).unwrap_err();
        assert!(matches!(err, Error::UnauthenticatedFormat(_)) && !err.is_unknown_format(), "{err}");
        let mut five_topics = r("0x2", "0x1");
        let topic = format!("0x{}", "11".repeat(32));
        five_topics["logs"] = json!([{"address": format!("0x{}", "22".repeat(20)), "topics": [topic, topic, topic, topic, topic], "data": "0x"}]);
        let err = receipt_from_json(&five_topics).unwrap_err();
        assert!(matches!(err, Error::UnauthenticatedFormat(_)) && !err.is_unknown_format(), "{err}");
    }

    #[test]
    fn legacy_v_values() {
        let v = |v: &str| legacy_v(json!({ "v": v }).as_object().unwrap());
        assert_eq!(v("0x1b").unwrap(), (None, false));
        assert_eq!(v("0x1c").unwrap(), (None, true));
        assert_eq!(v("0x25").unwrap(), (Some(1), false));
        assert_eq!(v("0x26").unwrap(), (Some(1), true));
        // Sepolia: 11,155,111 * 2 + 35 = 22,310,257.
        assert_eq!(v("0x1546d71").unwrap(), (Some(11_155_111), false));
        for bad in ["0x0", "0x1", "0x1d", "0x22"] {
            assert!(v(bad).is_err(), "{bad}");
        }
        let m = json!({"v": "0x25", "chainId": "0x5"});
        assert!(legacy_v(m.as_object().unwrap()).is_err());
    }

    #[test]
    fn typed_parity() {
        let p = |v: Value| y_parity(v.as_object().unwrap());
        assert!(p(json!({"yParity": "0x1", "v": "0x1"})).unwrap());
        assert!(!p(json!({"v": "0x0"})).unwrap());
        assert!(p(json!({"yParity": "0x1", "v": "0x0"})).is_err());
        assert!(p(json!({"yParity": "0x2"})).is_err());
        assert!(p(json!({})).is_err());
    }
}
