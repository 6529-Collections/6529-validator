//! One cycle from canonical inputs to records and totals (P26 §7-§9).

use crate::bignum::U256;
use crate::consolidation::{ClusterMap, DelegationEvent, Source};
use crate::decode::check_log_order;
use crate::eligibility::{self, Eligibility};
use crate::holdings::{self, TokenValues};
use crate::registry::Registry;
use crate::scores::{make_record, Record};
use crate::types::{hex, token_label, Address, Collection, TokenKey, Transfer};
use std::collections::{BTreeMap, BTreeSet};

/// Canonical inputs of one cycle (§2), already decoded.
#[derive(Clone, Debug, Default)]
pub struct CycleInput {
    /// `B` (§4.2).
    pub cutoff_block: u64,
    /// `T = ts(B)` (§4.2).
    pub cutoff_timestamp: u64,
    pub transfers: Vec<Transfer>,
    pub delegation_events: Vec<DelegationEvent>,
    /// `totalMax` of the Manifold lazy claim at `B`, per Meme id (§5.2).
    pub claim_total_max: BTreeMap<U256, u128>,
    /// `(block, logIndex)` to `txIndex` of the raw logs that yield no
    /// transfer and no delegation event ([`crate::decode::DecodedLogs`]).
    /// They are inputs (§3.1), and the position checks count them.
    pub ignored_logs: BTreeMap<(u64, u64), u64>,
    /// §6.0: where the clusters come from; the events up to `B` by default.
    pub consolidation: Source,
}

/// Network totals (§8.5) over identity records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub final_tdh: u128,
    pub final_excluding_sinks: u128,
    /// Diagnostic sums of identity base and raw (P26 §8.5).
    pub base: u128,
    pub raw: u128,
}

#[derive(Clone, Debug)]
pub struct CycleOutput {
    pub eligibility: Eligibility,
    pub clusters: ClusterMap,
    pub wallets: BTreeMap<Address, Record>,
    pub identities: BTreeMap<String, Record>,
    pub totals: Totals,
}

/// §3.3: transfers in blocks `<= B`, in ascending
/// `(block, txIndex, logIndex, batchPos)`. A repeated key means a log was
/// included twice: the input is invalid (P26 §3.1). So is an amount of
/// `2^64` or more, or a transaction `(block, txIndex)` whose transfers differ
/// in timestamp or txHash (P26 §3.2).
pub fn canonical_transfers(transfers: &[Transfer], cutoff_block: u64) -> Result<Vec<&Transfer>, String> {
    let mut v: Vec<&Transfer> = transfers.iter().filter(|t| t.block <= cutoff_block).collect();
    v.sort_by_key(|t| t.order_key());
    if let Some(t) = v.iter().find(|t| t.amount >= 1 << 64) {
        return Err(format!("input invalid: amount {} is 2^64 or more (tx 0x{}, P26 §3.2)", t.amount, hex(&t.tx_hash)));
    }
    for w in v.windows(2) {
        if w[0].order_key() == w[1].order_key() {
            return Err(format!("two transfers share the canonical key {:?} (tx 0x{})", w[0].order_key(), hex(&w[0].tx_hash)));
        }
        if (w[0].block, w[0].tx_index) == (w[1].block, w[1].tx_index)
            && (w[0].timestamp, w[0].tx_hash) != (w[1].timestamp, w[1].tx_hash)
        {
            return Err(format!(
                "input invalid: transaction (block {}, txIndex {}) has transfers with different timestamps or txHashes (P26 §3.2)",
                w[0].block, w[0].tx_index
            ));
        }
    }
    Ok(v)
}

/// §3.1 on decoded inputs in blocks `<= B`. On chain a log is identified by
/// `(block, logIndex)`: the transfers of one log share it and its
/// `txIndex`, and no other transfer or delegation event has it, so two
/// delegation events at one position, kept or not, make the input invalid;
/// and within a block `txIndex` never decreases as `logIndex` increases.
/// `ignored` holds the raw logs that yield no transfer and no delegation
/// event: they are inputs too, so no item may share one's position, and they
/// count in the order. An input may give some logs raw and others decoded,
/// as the vectors do; the rules then apply across both. The transfers at one
/// position are the elements of one log, as one `TransferBatch` yields
/// them: they share its `txIndex`, contract, `from` and `to` (vectors
/// 85-87); their number and `batchPos` values are not otherwise checked.
pub fn check_positions(
    canonical: &[&Transfer],
    events: &[DelegationEvent],
    ignored: &BTreeMap<(u64, u64), u64>,
    cutoff_block: u64,
) -> Result<(), String> {
    // (block, logIndex) -> (txIndex, from a transfer); ignored logs first
    let mut seen: BTreeMap<(u64, u64), (u64, bool)> =
        ignored.range(..=(cutoff_block, u64::MAX)).map(|(&k, &tx)| (k, (tx, false))).collect();
    // (block, logIndex) -> the contract, `from` and `to` of its transfers
    let mut log_of: BTreeMap<(u64, u64), (Collection, Address, Address)> = BTreeMap::new();
    for t in canonical {
        let v = *seen.entry((t.block, t.log_index)).or_insert((t.tx_index, true));
        if v != (t.tx_index, true) {
            return Err(format!("input invalid: two logs at block {}, logIndex {} (P26 §3.1)", t.block, t.log_index));
        }
        let parts = (t.collection, t.from, t.to);
        if *log_of.entry((t.block, t.log_index)).or_insert(parts) != parts {
            return Err(format!(
                "input invalid: transfers at block {}, logIndex {} differ in contract, from or to, so no one log yields them (P26 §3.1)",
                t.block, t.log_index
            ));
        }
    }
    for e in events.iter().filter(|e| e.position.0 <= cutoff_block) {
        let (block, tx_index, log_index) = e.position;
        if seen.insert((block, log_index), (tx_index, false)).is_some() {
            return Err(format!(
                "input invalid: a delegation event shares block {}, logIndex {} with another log (P26 §3.1)",
                block, log_index
            ));
        }
    }
    check_log_order(&seen.iter().map(|(k, v)| (*k, v.0)).collect())
}

/// Compute the cycle result (§9).
pub fn compute(input: &CycleInput, reg: &Registry) -> Result<CycleOutput, String> {
    reg.validate()?;
    let b = input.cutoff_block;
    let t = input.cutoff_timestamp;
    let canonical = canonical_transfers(&input.transfers, b)?;
    // §4.2: a block <= B is stamped at or before T on a valid chain.
    if let Some(x) = canonical.iter().find(|x| x.timestamp > t) {
        return Err(format!(
            "input invalid: a transfer in block {} <= B is stamped after T (tx 0x{}, P26 §4.2)",
            x.block,
            hex(&x.tx_hash)
        ));
    }
    check_positions(&canonical, &input.delegation_events, &input.ignored_logs, b)?;
    let clusters = ClusterMap::of_source(&input.consolidation, &input.delegation_events, reg, b, t)?;
    let mints = eligibility::mint_info(&canonical)?;
    let elig = eligibility::evaluate(&mints, &input.claim_total_max, reg, t)?;
    let stacks = holdings::replay(&canonical, &clusters, reg)?;

    // §7.2: per wallet values of eligible tokens with a non-empty stack.
    let mut wallet_tokens: BTreeMap<Address, BTreeMap<TokenKey, TokenValues>> = BTreeMap::new();
    for (key, per_wallet) in &stacks {
        if !elig.eligible.contains(key) {
            continue; // non-eligible tokens contribute nothing (§7.2)
        }
        let rate = elig.rates.get(key).copied();
        for (w, stack) in per_wallet {
            if stack.len() == 0 {
                continue;
            }
            // §5.2: a copy of a Meme whose effective edition is 0 (no rate)
            // makes the input invalid.
            let rate = rate.ok_or_else(|| {
                format!("input invalid: {} holds {}, whose effective edition is 0 (P26 §5.2)", w, token_label(key))
            })?;
            let v = holdings::token_values(stack, t, reg, rate)?;
            wallet_tokens.entry(*w).or_default().insert(*key, v);
        }
    }

    // §7.3: a wallet record exists when its eligible balance is positive or
    // its cluster has more than one wallet.
    let mut record_wallets: BTreeSet<Address> = wallet_tokens.keys().copied().collect();
    for c in &clusters.clusters {
        if c.len() > 1 {
            record_wallets.extend(c.iter().copied());
        }
    }
    let mut wallets = BTreeMap::new();
    for w in &record_wallets {
        let tokens = wallet_tokens.get(w).cloned().unwrap_or_default();
        wallets.insert(*w, make_record(w.to_string(), vec![*w], tokens, &elig, reg)?);
    }

    // §7.3: identity records sum balance, raw and base per token over the
    // identity's wallets; boost and final are computed on the identity.
    let mut grouped: BTreeMap<String, (Vec<Address>, BTreeMap<TokenKey, TokenValues>)> = BTreeMap::new();
    for w in &record_wallets {
        let key = clusters.identity_key(w);
        let entry = grouped.entry(key).or_insert_with(|| (clusters.members(w), BTreeMap::new()));
        if let Some(toks) = wallet_tokens.get(w) {
            for (k, v) in toks {
                let sum = entry.1.get(k).copied().unwrap_or_default().add(v)?;
                entry.1.insert(*k, sum);
            }
        }
    }
    let mut identities = BTreeMap::new();
    for (key, (members, tokens)) in grouped {
        identities.insert(key.clone(), make_record(key, members, tokens, &elig, reg)?);
    }

    // §8.5: totals over identities; the sink identities are the registry's
    // sinks, each a single address, since a sink is never consolidated (§6.1).
    let sink_keys: Vec<String> = reg.sinks.iter().map(|a| a.to_string()).collect();
    let mut totals = Totals::default();
    for (key, r) in &identities {
        totals.final_tdh += r.final_tdh;
        totals.base += r.base;
        totals.raw += r.raw;
        if !sink_keys.contains(key) {
            totals.final_excluding_sinks += r.final_tdh;
        }
    }
    if totals.final_tdh >= 1 << 53 {
        return Err(format!("total_final is outside the {} range (P26 §8.7)", input.consolidation.rule_version()));
    }

    Ok(CycleOutput { eligibility: elig, clusters, wallets, identities, totals })
}
