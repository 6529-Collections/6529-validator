//! The Ethereum JSON-RPC methods the crate uses, with their answers
//! converted strictly into `ethverify`'s types (P27 §3.3):
//!
//! | Method | Use | Evidence? |
//! | --- | --- | --- |
//! | `eth_getBlockByNumber(n, false)` | Headers, linked to the anchor (or `eth_getHeaderByNumber` where configured) | Once linked |
//! | `eth_getBlockByNumber(n, true)` | Full transactions of blocks with a counted log | Once their root matches |
//! | `eth_getBlockReceipts(hash)` | All receipts of a block | Once their root matches |
//! | `eth_getProof(.., {blockHash})` | Floor reads at B_N (P53 §11.3) | Once the proof verifies |
//! | `eth_getLogs` | A hint of which blocks to read; history in the unchecked development mode only | Never |
//! | `eth_call(.., {blockHash})` | A cross-check of the floor adapter | Never |
//!
//! Every function here returns the server's claim. Nothing is evidence
//! until a check of `ethverify` accepts it against an authenticated header.

use crate::error::{Error, Result};
use crate::rpc::{quantity, Call, RpcClient};
use ethverify::json::{
    account_proof_from_json, header_from_json_scheduled, receipts_from_json, transactions_from_json,
};
use ethverify::{AccountProof, Address, Bytes, Header, ReceiptEnvelope, Schedule, B256};
use serde_json::{json, Value};

/// The header-only method some servers offer (Geth, Reth).
pub const HEADER_METHOD: &str = "eth_getHeaderByNumber";

/// A block named by number and, where known, by its authenticated hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRef {
    /// The block number.
    pub number: u64,
    /// The block hash.
    pub hash: B256,
}

/// EIP-1898's block parameter by hash.
fn by_hash(hash: B256) -> Value {
    json!({ "blockHash": format!("{hash:#x}") })
}

/// Decodes a header answer under the schedule. The header is the server's
/// claim until it links to an anchor.
fn header_of(endpoint: &str, value: &Value, schedule: &Schedule) -> Result<Header> {
    if value.is_null() {
        return Err(Error::bad(endpoint, "no such block"));
    }
    header_from_json_scheduled(value, schedule).map_err(|e| Error::verify(Some(endpoint), e))
}

/// The headers of `numbers`, batched on endpoint `ep`, in the order given:
/// `eth_getBlockByNumber(n, false)`, or `eth_getHeaderByNumber(n)` where the
/// endpoint is configured for it ([`crate::rpc::Endpoint::header_method`];
/// about a tenth of the bytes, since the block's list of transaction hashes
/// is left out). A server that reports the header method missing is
/// remembered and asked with `eth_getBlockByNumber` instead.
///
/// # Errors
///
/// The first failed call or conversion.
pub fn headers(rpc: &RpcClient, ep: usize, numbers: &[u64], schedule: &Schedule) -> Result<Vec<Header>> {
    let header_only = rpc.endpoint(ep).header_method && rpc.supports(ep, HEADER_METHOD);
    let calls: Vec<Call> = numbers
        .iter()
        .map(|&n| {
            if header_only {
                Call::new(HEADER_METHOD, json!([quantity(n)]))
            } else {
                Call::new("eth_getBlockByNumber", json!([quantity(n), false]))
            }
        })
        .collect();
    let name = rpc.endpoint(ep).name.clone();
    let answers = rpc.batch_on(ep, &calls)?;
    if header_only && !rpc.supports(ep, HEADER_METHOD) {
        return headers(rpc, ep, numbers, schedule);
    }
    answers
        .into_iter()
        .zip(numbers)
        .map(|(answer, &n)| {
            let h = header_of(&name, &answer?, schedule)?;
            if h.number() != n {
                return Err(Error::bad(&name, format!("asked for block {n}, got {}", h.number())));
            }
            Ok(h)
        })
        .collect()
}

/// `eth_getBlockByNumber(tag, false)` for a tag such as `"finalized"`: a
/// hint only, since a server's finalized tag is not evidence (P27 §2.3).
///
/// # Errors
///
/// A failed call or conversion.
pub fn header_by_tag(rpc: &RpcClient, ep: usize, tag: &str, schedule: &Schedule) -> Result<Header> {
    let name = rpc.endpoint(ep).name.clone();
    let v = rpc.call_on(ep, "eth_getBlockByNumber", json!([tag, false]))?;
    header_of(&name, &v, schedule)
}

/// A block's receipts as served. Their size is counted from the response
/// bodies as received ([`crate::rpc::RpcStats`]), never by encoding them
/// again.
#[derive(Debug, Clone)]
pub struct ServedReceipts {
    /// The receipts in their consensus form, in transaction order.
    pub receipts: Vec<ReceiptEnvelope>,
}

fn receipts_of(endpoint: &str, value: Value) -> Result<ServedReceipts> {
    let items = match value {
        Value::Array(items) => items,
        Value::Null => return Err(Error::bad(endpoint, "eth_getBlockReceipts: no such block")),
        _ => return Err(Error::bad(endpoint, "eth_getBlockReceipts: not an array")),
    };
    let receipts = receipts_from_json(&items).map_err(|e| Error::verify(Some(endpoint), e))?;
    Ok(ServedReceipts { receipts })
}

/// The most bytes the JSON of one block's receipts may take, from the
/// block's authenticated gas use: a log costs at least 375 gas (LOG0
/// without data) and is about 380 bytes of JSON, data costs 8 gas a byte
/// and two hex digits, and a transaction at least 21,000 gas for about a
/// kilobyte, so an honest answer is at most about one byte per gas. The
/// cap allows twice that and 256 KiB more; a server cannot make the node
/// buffer more than a block's own gas could produce.
#[must_use]
pub fn receipts_cap(gas_used: u64) -> u64 {
    gas_used.saturating_mul(2).saturating_add(256 * 1024)
}

/// `eth_getBlockReceipts` for each block, by hash (so a server cannot
/// answer for another block at the same height), batched on `ep`, with
/// the endpoint's answer limit.
///
/// # Errors
///
/// An error for the whole batch; each block's own failure is in its entry.
pub fn block_receipts(rpc: &RpcClient, ep: usize, blocks: &[BlockRef]) -> Result<Vec<Result<ServedReceipts>>> {
    let caps = vec![rpc.endpoint(ep).max_response_bytes; blocks.len()];
    block_receipts_capped(rpc, ep, blocks, &caps)
}

/// [`block_receipts`] where block `i`'s receipts may take at most
/// `caps[i]` bytes of JSON ([`receipts_cap`]).
///
/// # Errors
///
/// As [`block_receipts`].
pub fn block_receipts_capped(
    rpc: &RpcClient,
    ep: usize,
    blocks: &[BlockRef],
    caps: &[u64],
) -> Result<Vec<Result<ServedReceipts>>> {
    let calls: Vec<Call> =
        blocks.iter().map(|b| Call::new("eth_getBlockReceipts", json!([format!("{:#x}", b.hash)]))).collect();
    let name = rpc.endpoint(ep).name.clone();
    Ok(rpc.batch_on_capped(ep, &calls, caps)?.into_iter().map(|a| a.and_then(|v| receipts_of(&name, v))).collect())
}

/// `eth_getBlockByNumber(n, true)`: the block's transactions in their
/// EIP-2718 encodings. The answer's `hash` must be the expected hash, so a
/// server answering for another block fails here rather than at the root.
///
/// # Errors
///
/// A failed call or conversion, or another block's answer.
pub fn block_transactions(rpc: &RpcClient, ep: usize, block: BlockRef) -> Result<Vec<Bytes>> {
    let name = rpc.endpoint(ep).name.clone();
    let v = rpc.call_on(ep, "eth_getBlockByNumber", json!([quantity(block.number), true]))?;
    transactions_of(&name, &v, block)
}

/// [`block_transactions`] for several blocks in one batch.
///
/// # Errors
///
/// An error for the whole batch; each block's own failure is in its entry.
pub fn blocks_transactions(rpc: &RpcClient, ep: usize, blocks: &[BlockRef]) -> Result<Vec<Result<Vec<Bytes>>>> {
    let calls: Vec<Call> =
        blocks.iter().map(|b| Call::new("eth_getBlockByNumber", json!([quantity(b.number), true]))).collect();
    let name = rpc.endpoint(ep).name.clone();
    Ok(rpc
        .batch_on(ep, &calls)?
        .into_iter()
        .zip(blocks)
        .map(|(a, &b)| a.and_then(|v| transactions_of(&name, &v, b)))
        .collect())
}

fn transactions_of(endpoint: &str, v: &Value, block: BlockRef) -> Result<Vec<Bytes>> {
    let m = v.as_object().ok_or_else(|| Error::bad(endpoint, format!("block {}: no such block", block.number)))?;
    let hash = m.get("hash").and_then(Value::as_str).unwrap_or_default();
    if !hash.eq_ignore_ascii_case(&format!("{:#x}", block.hash)) {
        return Err(Error::bad(endpoint, format!("block {}: answered for {hash}", block.number)));
    }
    let txs = m
        .get("transactions")
        .and_then(Value::as_array)
        .ok_or_else(|| Error::bad(endpoint, format!("block {}: no transactions array", block.number)))?;
    transactions_from_json(txs).map_err(|e| Error::verify(Some(endpoint), e))
}

/// `eth_getProof(address, keys, {blockHash})` (EIP-1186, EIP-1898).
///
/// # Errors
///
/// A failed call or conversion.
pub fn get_proof(rpc: &RpcClient, ep: usize, address: Address, keys: &[B256], block: B256) -> Result<AccountProof> {
    let name = rpc.endpoint(ep).name.clone();
    let keys: Vec<String> = keys.iter().map(|k| format!("{k:#x}")).collect();
    let v = rpc.call_on(ep, "eth_getProof", json!([format!("{address:#x}"), keys, by_hash(block)]))?;
    account_proof_from_json(&v).map_err(|e| Error::verify(Some(&name), e))
}

/// `eth_call` at a block named by hash: never evidence (P27 §5 rule 2);
/// only a cross-check of an adapter.
///
/// # Errors
///
/// A failed call or an answer that is not hex.
pub fn eth_call(rpc: &RpcClient, ep: usize, to: Address, data: &[u8], block: B256) -> Result<Vec<u8>> {
    let name = rpc.endpoint(ep).name.clone();
    let call =
        json!({"to": format!("{to:#x}"), "data": format!("0x{}", ethverify::alloy_primitives::hex::encode(data))});
    let v = rpc.call_on(ep, "eth_call", json!([call, by_hash(block)]))?;
    let s = v.as_str().ok_or_else(|| Error::bad(&name, "eth_call: not a string"))?;
    ethverify::alloy_primitives::hex::decode(s.trim_start_matches("0x"))
        .map_err(|e| Error::bad(&name, format!("eth_call: {e}")))
}

/// `eth_getLogs` over `[from, to]` for `addresses`: never evidence (P27
/// §3.3). The answer is returned as served.
///
/// # Errors
///
/// A failed call, or an answer that is not an array.
pub fn get_logs(rpc: &RpcClient, ep: usize, from: u64, to: u64, addresses: &[Address]) -> Result<Vec<Value>> {
    let name = rpc.endpoint(ep).name.clone();
    let addrs: Vec<String> = addresses.iter().map(|a| format!("{a:#x}")).collect();
    let v = rpc.call_on(
        ep,
        "eth_getLogs",
        json!([{"fromBlock": quantity(from), "toBlock": quantity(to), "address": addrs}]),
    )?;
    match v {
        Value::Array(items) => Ok(items),
        _ => Err(Error::bad(&name, "eth_getLogs: not an array")),
    }
}
