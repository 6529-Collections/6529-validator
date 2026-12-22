//! Log selection and decoding (P26 §3.1-§3.2) and the delegation event
//! layouts (P26 §6.1).

use crate::bignum::U256;
use crate::consolidation::{DelegationEvent, EventKind};
use crate::registry::Registry;
use crate::types::{parse_word, Address, Collection, Transfer};
use std::collections::BTreeMap;

pub const TOPIC_TRANSFER_SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
pub const TOPIC_TRANSFER_BATCH: &str = "0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb";
pub const TOPIC_TRANSFER: &str = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
pub const TOPIC_REGISTER: &str = "0xcf23f2b40be0e08bb0a6b6d6bef575e6441f3137f93730338475a86920fd2217";
pub const TOPIC_REVOKE: &str = "0xeb2716ae908a1e27125f13f2a948ee7b067d22f92b1fc0152355e0085d80177e";
pub const TOPIC_REGISTER_SUB: &str = "0xbd5af040fa27449f00e35a368bb558ba6b619f0da43b8f35722fe7f8de754b5f";
pub const TOPIC_REVOKE_SUB: &str = "0x3fc9853b549d505712a2e247960ed1ec823b23c592b38d4b438cc603c2c55d70";

/// One Ethereum log as returned by `eth_getLogs`.
#[derive(Clone, Debug)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
    pub block: u64,
    pub tx_index: u64,
    pub log_index: u64,
    pub tx_hash: [u8; 32],
    /// `eth_getLogs`' `removed`: the log is not on the canonical chain, so
    /// it is not an input (§3.1).
    pub removed: bool,
}

fn topic(s: &str) -> [u8; 32] {
    parse_word(s).expect("topic constant")
}

fn word(data: &[u8], index: usize) -> Result<[u8; 32], String> {
    let start = index * 32;
    let slice = data.get(start..start + 32).ok_or("ABI data too short")?;
    let mut w = [0u8; 32];
    w.copy_from_slice(slice);
    Ok(w)
}

fn word_u256(data: &[u8], index: usize) -> Result<U256, String> {
    Ok(U256(word(data, index)?))
}

/// A transfer amount: one of `2^64` or more makes the log malformed
/// (P26 §3.2).
fn amount_of(v: &U256) -> Result<u128, String> {
    v.to_u128()
        .filter(|&x| x < 1 << 64)
        .ok_or_else(|| format!("amount {} is 2^64 or more", v))
}

/// A small `uint256` used as an ABI offset or length.
fn small(v: &U256) -> Result<usize, String> {
    v.to_u128()
        .and_then(|x| usize::try_from(x).ok())
        .filter(|&x| x <= 1 << 32)
        .ok_or_else(|| "ABI offset or length out of range".to_string())
}

/// Decode `TransferBatch` data, the canonical ABI encoding of two
/// `uint256[]` of equal length (P26 §3.2); anything else is malformed.
fn decode_batch(data: &[u8]) -> Result<(Vec<U256>, Vec<U256>), String> {
    if data.len() % 32 != 0 || data.len() < 128 {
        return Err("TransferBatch data is not a canonical encoding of two arrays".into());
    }
    let off_ids = small(&word_u256(data, 0)?)?;
    let off_values = small(&word_u256(data, 1)?)?;
    if off_ids != 64 {
        return Err("TransferBatch ids offset is not 0x40".into());
    }
    let n_ids = small(&word_u256(data, 2)?)?;
    if off_values != 64 + 32 + 32 * n_ids {
        return Err("TransferBatch values offset is not canonical".into());
    }
    let n_values = small(&word_u256(data, off_values / 32)?)?;
    if n_ids != n_values {
        return Err("TransferBatch arrays differ in length".into());
    }
    if data.len() != 64 + 64 + 32 * (n_ids + n_values) {
        return Err("TransferBatch data length is not canonical".into());
    }
    let ids = (0..n_ids).map(|k| word_u256(data, 3 + k)).collect::<Result<Vec<_>, _>>()?;
    let values = (0..n_values)
        .map(|k| word_u256(data, off_values / 32 + 1 + k))
        .collect::<Result<Vec<_>, _>>()?;
    Ok((ids, values))
}

/// Decode one log into zero or more transfers (§3.2). `timestamp` is the
/// header timestamp of the log's block. Logs of other contracts, other
/// topic0 values or other topic counts yield nothing (§3.1); a malformed
/// transfer log is an error, never skipped (§3.2).
pub fn decode_transfer_log(log: &Log, timestamp: u64, reg: &Registry) -> Result<Vec<Transfer>, String> {
    let collection = match reg.collection_at(&log.address) {
        Some(c) => c,
        None => return Ok(Vec::new()),
    };
    let topic0 = match log.topics.first() {
        Some(t) => *t,
        None => return Ok(Vec::new()),
    };
    let make = |batch_pos: u64, token: U256, from: Address, to: Address, amount: u128| Transfer {
        block: log.block,
        tx_index: log.tx_index,
        log_index: log.log_index,
        batch_pos,
        timestamp,
        tx_hash: log.tx_hash,
        collection,
        token,
        from,
        to,
        amount,
    };
    let ctx = |e: String| format!("malformed log (block {}, log {}): {}", log.block, log.log_index, e);
    match collection {
        Collection::Memes => {
            if log.topics.len() != 4 {
                return Ok(Vec::new());
            }
            if topic0 == topic(TOPIC_TRANSFER_SINGLE) || topic0 == topic(TOPIC_TRANSFER_BATCH) {
                // §3.2: every address topic, the operator included.
                Address::from_word(&log.topics[1]).map_err(ctx)?;
            }
            if topic0 == topic(TOPIC_TRANSFER_SINGLE) {
                let from = Address::from_word(&log.topics[2]).map_err(ctx)?;
                let to = Address::from_word(&log.topics[3]).map_err(ctx)?;
                if log.data.len() != 64 {
                    return Err(ctx("TransferSingle data is not exactly id || value".into()));
                }
                let id = word_u256(&log.data, 0).map_err(ctx)?;
                let value = amount_of(&word_u256(&log.data, 1).map_err(ctx)?).map_err(ctx)?;
                Ok(vec![make(0, id, from, to, value)])
            } else if topic0 == topic(TOPIC_TRANSFER_BATCH) {
                let from = Address::from_word(&log.topics[2]).map_err(ctx)?;
                let to = Address::from_word(&log.topics[3]).map_err(ctx)?;
                let (ids, values) = decode_batch(&log.data).map_err(ctx)?;
                let mut out = Vec::with_capacity(ids.len());
                for (k, (id, value)) in ids.iter().zip(values.iter()).enumerate() {
                    out.push(make(k as u64, *id, from, to, amount_of(value).map_err(ctx)?));
                }
                Ok(out)
            } else {
                Ok(Vec::new())
            }
        }
        Collection::Gradients | Collection::NextGen => {
            if topic0 != topic(TOPIC_TRANSFER) || log.topics.len() != 4 {
                return Ok(Vec::new());
            }
            if !log.data.is_empty() {
                return Err(ctx("ERC-721 Transfer with non-empty data".into()));
            }
            let from = Address::from_word(&log.topics[1]).map_err(ctx)?;
            let to = Address::from_word(&log.topics[2]).map_err(ctx)?;
            Ok(vec![make(0, U256(log.topics[3]), from, to, 1)])
        }
    }
}

/// §3.1: within a block, `txIndex` never decreases as `logIndex` increases,
/// so the canonical order `(block, txIndex, logIndex)` equals the on-chain
/// order `(block, logIndex)`. `positions` maps `(block, logIndex)`, which
/// identifies one log, to its `txIndex`.
pub fn check_log_order(positions: &BTreeMap<(u64, u64), u64>) -> Result<(), String> {
    let mut prev: Option<(u64, u64)> = None;
    for (&(block, log_index), &tx_index) in positions {
        if let Some((b, tx)) = prev {
            if b == block && tx_index < tx {
                return Err(format!(
                    "input invalid: block {}, logIndex {} has txIndex {}, below that of an earlier log (P26 §3.1)",
                    block, log_index, tx_index
                ));
            }
        }
        prev = Some((block, tx_index));
    }
    Ok(())
}

/// The inputs decoded from raw logs (§3.1, §3.2, §6.1).
#[derive(Clone, Debug, Default)]
pub struct DecodedLogs {
    pub transfers: Vec<Transfer>,
    /// Every delegation event, kept or not.
    pub events: Vec<DelegationEvent>,
    /// `(block, logIndex)` to `txIndex` of every selected log that yields no
    /// transfer and no delegation event (an ignored log, or a
    /// `TransferBatch` of no ids). It is an input all the same (§3.1), so
    /// the position checks count it.
    pub ignored: BTreeMap<(u64, u64), u64>,
}

/// §3.1: each log is given once, raw or decoded, never both. `raw` is what
/// [`decode_logs`] returned for an input's raw logs; `transfers` and
/// `events` are the input's decoded items. A decoded transfer or delegation
/// event in a block `<= B` at the `(block, logIndex)` of a raw log makes the
/// input invalid, whatever the raw log yields: nothing (vector 63), a
/// delegation event, or transfers, even when the decoded transfer has
/// another `batchPos` and so reads as one more element of the raw log's
/// batch (vector 72).
pub fn check_raw_or_decoded(
    raw: &DecodedLogs,
    transfers: &[Transfer],
    events: &[DelegationEvent],
    cutoff_block: u64,
) -> Result<(), String> {
    let mut given: std::collections::BTreeSet<(u64, u64)> = raw.ignored.keys().copied().collect();
    given.extend(raw.transfers.iter().map(|t| (t.block, t.log_index)));
    given.extend(raw.events.iter().map(|e| (e.position.0, e.position.2)));
    let decoded = transfers
        .iter()
        .map(|t| ("transfer", t.block, t.log_index))
        .chain(events.iter().map(|e| ("delegation event", e.position.0, e.position.2)));
    for (what, block, log_index) in decoded {
        if block <= cutoff_block && given.contains(&(block, log_index)) {
            return Err(format!(
                "input invalid: a decoded {} at block {}, logIndex {}, a raw log's position: a log is given raw or decoded, never both (P26 §3.1)",
                what, block, log_index
            ));
        }
    }
    Ok(())
}

/// §4.2's header order on the headers of decoded blocks: the header set is
/// the blocks whose logs were decoded, with the cutoff block `B` stamped
/// `T`. Ordered by block number, the timestamps strictly increase, so a
/// decoded block below `B` is stamped before `T` and block `B` at `T`.
pub fn check_header_order(headers: &BTreeMap<u64, u64>, cutoff_block: u64, cutoff_timestamp: u64) -> Result<(), String> {
    let mut set: BTreeMap<u64, u64> = headers.range(..=cutoff_block).map(|(&b, &t)| (b, t)).collect();
    let at_b = *set.entry(cutoff_block).or_insert(cutoff_timestamp);
    if at_b != cutoff_timestamp {
        return Err(format!(
            "input invalid: block B = {} has header timestamp {}, not T = {} (P26 §4.2)",
            cutoff_block, at_b, cutoff_timestamp
        ));
    }
    let mut prev: Option<(u64, u64)> = None;
    for (&b, &ts) in &set {
        if let Some((pb, pts)) = prev {
            if ts <= pts {
                return Err(format!("input invalid: header timestamps do not increase from block {} to {} (P26 §4.2)", pb, b));
            }
        }
        prev = Some((b, ts));
    }
    Ok(())
}

/// P26 §3.1, §3.2, §4.2 and §6.1 on raw `eth_getLogs` entries. Selects the
/// logs of the four log-source contracts in blocks `<= B`. Later logs are
/// not inputs, and neither is a log marked `removed`, which is not on the
/// canonical chain (§3.1); they are neither decoded nor checked. Every
/// selected log, ignored ones included, must be present once: two logs at
/// one `(block, logIndex)` make the input invalid, as does a `txIndex` that
/// decreases as `logIndex` increases within a block. The header set (§4.2)
/// is the selected logs' blocks with `B` stamped `T`; its timestamps must
/// strictly increase with the block number.
pub fn decode_logs(
    logs: &[Log],
    stamps: &BTreeMap<u64, u64>,
    cutoff_block: u64,
    cutoff_timestamp: u64,
    reg: &Registry,
) -> Result<DecodedLogs, String> {
    let selected: Vec<&Log> = logs
        .iter()
        .filter(|l| {
            l.block <= cutoff_block && !l.removed && (reg.collection_at(&l.address).is_some() || l.address == reg.delegation)
        })
        .collect();
    let mut positions: BTreeMap<(u64, u64), u64> = BTreeMap::new();
    for l in &selected {
        if let Some(&tx) = positions.get(&(l.block, l.log_index)) {
            let what = if tx == l.tx_index { "a log given twice" } else { "two logs" };
            return Err(format!("input invalid: block {}, logIndex {}: {} (P26 §3.1)", l.block, l.log_index, what));
        }
        positions.insert((l.block, l.log_index), l.tx_index);
    }
    check_log_order(&positions)?;
    let mut headers: BTreeMap<u64, u64> = BTreeMap::new();
    for &(b, _) in positions.keys() {
        let ts = *stamps.get(&b).ok_or_else(|| format!("input invalid: no header timestamp for block {}", b))?;
        headers.insert(b, ts);
    }
    check_header_order(&headers, cutoff_block, cutoff_timestamp)?;
    let mut out = DecodedLogs::default();
    for l in selected {
        let mut transfers = decode_transfer_log(l, stamps[&l.block], reg)?;
        // a delegation event's time is its block's header timestamp (§6.2)
        let event =
            decode_delegation_log(l, reg)?.map(|e| DelegationEvent { timestamp: Some(stamps[&l.block]), ..e });
        if transfers.is_empty() && event.is_none() {
            out.ignored.insert((l.block, l.log_index), l.tx_index);
        }
        out.transfers.append(&mut transfers);
        out.events.extend(event);
    }
    Ok(out)
}

/// §6.1: the delegation events. Topics are always `[topic0, from or
/// delegator, collection, delegate]`; the data words are, in order:
/// `RegisterDelegation` useCase, allTokens, tokenId;
/// `RegisterDelegationUsingSubDelegation` from, useCase, allTokens, tokenId;
/// `RevokeDelegation` useCase; `RevokeDelegationUsingSubDelegation` from,
/// useCase. `w1` is topic 1, `w2` topic 3.
struct DelegationLayout {
    kind: EventKind,
    words: usize,
    use_case: usize,
    all_tokens: Option<usize>,
    from: Option<usize>,
}

fn delegation_layout(topic0: &[u8; 32]) -> Option<DelegationLayout> {
    let l = |kind, words, use_case, all_tokens, from| Some(DelegationLayout { kind, words, use_case, all_tokens, from });
    if *topic0 == topic(TOPIC_REGISTER) {
        l(EventKind::Register, 3, 0, Some(1), None)
    } else if *topic0 == topic(TOPIC_REGISTER_SUB) {
        l(EventKind::Register, 4, 1, Some(2), Some(0))
    } else if *topic0 == topic(TOPIC_REVOKE) {
        l(EventKind::Revoke, 1, 0, None, None)
    } else if *topic0 == topic(TOPIC_REVOKE_SUB) {
        l(EventKind::Revoke, 2, 1, None, Some(0))
    } else {
        None
    }
}

/// Decode one log of the delegation contract (§6.1). Other addresses, other
/// topic0 values (such as `UpdateDelegation`) and other topic counts yield
/// `None`; a malformed delegation event is an error. The event has no time
/// here: [`decode_logs`] gives it its block's header timestamp. The use-case,
/// collection and `w1 != w2` filters are applied later
/// (`consolidation::kept_events`).
pub fn decode_delegation_log(log: &Log, reg: &Registry) -> Result<Option<DelegationEvent>, String> {
    if log.address != reg.delegation || log.topics.len() != 4 {
        return Ok(None);
    }
    let layout = match delegation_layout(&log.topics[0]) {
        Some(l) => l,
        None => return Ok(None),
    };
    let ctx = |e: String| format!("malformed delegation log (block {}, log {}): {}", log.block, log.log_index, e);
    let w1 = Address::from_word(&log.topics[1]).map_err(ctx)?;
    let collection = Address::from_word(&log.topics[2]).map_err(ctx)?;
    let w2 = Address::from_word(&log.topics[3]).map_err(ctx)?;
    if log.data.len() != 32 * layout.words {
        return Err(ctx(format!("data is {} bytes, expected {} words", log.data.len(), layout.words)));
    }
    if let Some(i) = layout.from {
        Address::from_word(&word(&log.data, i).map_err(ctx)?).map_err(ctx)?;
    }
    if let Some(i) = layout.all_tokens {
        let b = word(&log.data, i).map_err(ctx)?;
        if b[..31].iter().any(|&x| x != 0) || b[31] > 1 {
            return Err(ctx("allTokens is not a bool".into()));
        }
    }
    let use_case = word_u256(&log.data, layout.use_case).map_err(ctx)?;
    Ok(Some(DelegationEvent {
        position: (log.block, log.tx_index, log.log_index),
        kind: layout.kind,
        w1,
        w2,
        collection,
        use_case,
        timestamp: None,
    }))
}
